//! `index_build`: load a snapshot JSON into a SQLite DB via the system
//! `sqlite3` CLI. One transaction. Injection-safe escaping only
//! (`crate::db::sql_text`, hex-blob). No SQL string interpolation of data.
//!
//! `scan_complete=false` snapshots are refused unless `allow_incomplete=true`.
//! Keeps newest `retain` snapshots per root (default 5); `ON DELETE CASCADE`.

use std::path::{Path, PathBuf};

use crate::json::{self, Value};
use crate::rpc::RpcError;
use crate::tools::{Annotations, Tool};

use crate::db::{self, sql_int, sql_text};
use crate::fsutil;

pub const DEFAULT_RETAIN: i64 = 5;

struct SnapshotEntry {
    path: String,
    size: i64,
    mtime: i64,
    kind: String,
    nlink: i64,
}

struct Snapshot {
    root: String,
    created_at: i64,
    entries: Vec<SnapshotEntry>,
    scan_complete: bool,
}

pub fn tool() -> Tool {
    Tool {
        name: "index_build",
        description: "Load a snapshot JSON (snapshot schema) into a SQLite DB via sqlite3 CLI; WAL, busy_timeout=5000, foreign_keys=ON, one transaction, injection-safe escaping; keep newest `retain` snapshots per root (default 5); refuses incomplete scans unless allow_incomplete=true.",
        input_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "snapshot_path",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string("Path to snapshot JSON written by scan_disk `out`"),
                            ),
                        ]),
                    ),
                    (
                        "db",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string(
                                    "SQLite DB path; default <snapshot_dir>/maintenance-index.db; parent must exist; deny list applies to parent",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "retain",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("minimum", Value::number(1)),
                            ("default", Value::number(DEFAULT_RETAIN)),
                            (
                                "description",
                                Value::string(
                                    "Keep newest N snapshots per root; older deleted (cascade)",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "allow_incomplete",
                        Value::obj(vec![
                            ("type", Value::string("boolean")),
                            ("default", Value::boolean(false)),
                            (
                                "description",
                                Value::string("Allow snapshots with scan_complete=false"),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("required", Value::arr(vec![Value::string("snapshot_path")])),
            ("additionalProperties", Value::boolean(false)),
        ]),
        output_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "db_path",
                        Value::obj(vec![("type", Value::string("string"))]),
                    ),
                    ("rows", Value::obj(vec![("type", Value::string("integer"))])),
                    (
                        "total_bytes",
                        Value::obj(vec![("type", Value::string("integer"))]),
                    ),
                ]),
            ),
        ]),
        annotations: Annotations {
            read_only_hint: false,
            destructive_hint: false, // adds rows; retention prunes only OUR index rows, not user data
            idempotent_hint: false,
            open_world_hint: false,
        },
        handler,
    }
}

fn handler(input: &Value) -> Result<Value, RpcError> {
    let snapshot_path_raw = input
        .get("snapshot_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RpcError::invalid_params("missing required string field 'snapshot_path'".to_string())
        })?;
    let snapshot_path = fsutil::check_existing_path(Path::new(snapshot_path_raw), false)
        .map_err(RpcError::invalid_params)?;
    if !snapshot_path.is_file() {
        return Err(RpcError::invalid_params(format!(
            "snapshot_path is not a file: {}",
            snapshot_path.to_string_lossy()
        )));
    }

    let retain = match input.get("retain") {
        None | Some(Value::Null) => DEFAULT_RETAIN,
        Some(Value::Number(raw)) => {
            let parsed: i64 = raw.parse().map_err(|_| {
                RpcError::invalid_params(format!("retain must be a positive integer, got {raw}"))
            })?;
            if parsed < 1 {
                return Err(RpcError::invalid_params(format!(
                    "retain must be >= 1, got {parsed}"
                )));
            }
            parsed
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "retain must be a positive integer".to_string(),
            ));
        }
    };

    let allow_incomplete = match input.get("allow_incomplete") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(RpcError::invalid_params(
                "allow_incomplete must be a boolean".to_string(),
            ));
        }
    };

    let snapshot = read_snapshot(&snapshot_path)?;
    if !snapshot.scan_complete && !allow_incomplete {
        return Err(RpcError::invalid_params(
            "snapshot has scan_complete=false; refusing incomplete scan (pass allow_incomplete=true to override)".to_string(),
        ));
    }

    let sqlite3 = db::find_sqlite3()?;

    // DB path policy: parent exists + deny list on parent. `*.db` name itself
    // is ours to create; policy checks parent + name patterns on the DB name.
    let db_path = match input.get("db") {
        None | Some(Value::Null) => {
            let parent = snapshot_path.parent().unwrap_or_else(|| Path::new("."));
            parent.join("maintenance-index.db")
        }
        Some(Value::String(path)) => PathBuf::from(path),
        Some(_) => return Err(RpcError::invalid_params("db must be a string".to_string())),
    };
    let db_path = db::check_db_path(&db_path)?;

    // Snapshot schema.
    db::run_script(&sqlite3, &db_path, db::SCHEMA_SQL)?;

    // One transaction: insert snapshot, entries, prune retention.
    let mut script = String::new();
    script.push_str("BEGIN IMMEDIATE;\n");
    script.push_str(&format!(
        "INSERT INTO snapshots(root, created_at) VALUES ({}, {});\n",
        sql_text(&snapshot.root),
        sql_int(snapshot.created_at)
    ));
    // Snapshot PK(snapshot_id, path): lossy-UTF-8 collisions -> last wins.
    // NOTE: `last_insert_rowid()` would be reset by the first entry insert, so
    // the snapshot id is selected explicitly (the snapshot was just inserted).
    let snap_sel = "(SELECT id FROM snapshots ORDER BY id DESC LIMIT 1)";
    for entry in &snapshot.entries {
        script.push_str(&format!(
            "INSERT OR REPLACE INTO entries(snapshot_id, path, size, mtime, kind, nlink) \
             VALUES ({snap_sel}, {}, {}, {}, {}, {});\n",
            sql_text(&entry.path),
            sql_int(entry.size),
            sql_int(entry.mtime),
            sql_text(&entry.kind),
            sql_int(entry.nlink),
        ));
    }
    let root_hex = sql_text(&snapshot.root);
    script.push_str(&format!(
        "DELETE FROM snapshots WHERE root = {root_hex} AND id NOT IN \
         (SELECT id FROM snapshots WHERE root = {root_hex} ORDER BY id DESC LIMIT {retain});\n"
    ));
    // schema_version row (single), inside the same transaction.
    script.push_str(&format!(
        "INSERT INTO schema_version(version) SELECT {v} WHERE NOT EXISTS (SELECT 1 FROM schema_version);\n",
        v = sql_int(db::SCHEMA_VERSION)
    ));
    script.push_str("COMMIT;\n");

    db::run_script(&sqlite3, &db_path, &script)?;

    // Report actual persisted counts for THIS snapshot (last inserted id).
    let stats = db::query_json(
        &sqlite3,
        &db_path,
        "SELECT COUNT(*) AS rows, COALESCE(SUM(size),0) AS total_bytes FROM entries \
         WHERE snapshot_id = (SELECT MAX(id) FROM snapshots);",
    )?;
    let row = stats.first().cloned().unwrap_or_else(Value::object);
    let rows = row.get("rows").and_then(Value::as_i64).unwrap_or(0);
    let total_bytes = row.get("total_bytes").and_then(Value::as_i64).unwrap_or(0);

    Ok(Value::obj(vec![
        ("db_path", Value::string(&db_path.to_string_lossy())),
        ("rows", Value::number(rows)),
        ("total_bytes", Value::number(total_bytes)),
    ]))
}

fn read_snapshot(path: &Path) -> Result<Snapshot, RpcError> {
    let bytes = std::fs::read(path).map_err(|e| {
        RpcError::internal(format!(
            "cannot read snapshot {}: {e}",
            path.to_string_lossy()
        ))
    })?;
    let value = json::parse(&bytes)
        .map_err(|e| RpcError::invalid_params(format!("snapshot is not valid JSON: {e}")))?;

    let root = value
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("snapshot missing 'root' string".to_string()))?
        .to_string();
    let created_at = value
        .get("created_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            RpcError::invalid_params("snapshot missing integer 'created_at'".to_string())
        })?;
    let scan_complete = value
        .get("scan_complete")
        .and_then(Value::as_bool)
        .unwrap_or(false); // absent => treat as incomplete (fail safe)
    let entries_value = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("snapshot missing 'entries' array".to_string()))?;

    let mut entries = Vec::with_capacity(entries_value.len());
    for (index, entry) in entries_value.iter().enumerate() {
        let path = entry.get("path").and_then(Value::as_str).ok_or_else(|| {
            RpcError::invalid_params(format!("entries[{index}] missing 'path' string"))
        })?;
        let size = entry.get("size").and_then(Value::as_i64).ok_or_else(|| {
            RpcError::invalid_params(format!("entries[{index}] missing integer 'size'"))
        })?;
        let mtime = entry.get("mtime").and_then(Value::as_i64).ok_or_else(|| {
            RpcError::invalid_params(format!("entries[{index}] missing integer 'mtime'"))
        })?;
        let kind = entry.get("kind").and_then(Value::as_str).ok_or_else(|| {
            RpcError::invalid_params(format!("entries[{index}] missing 'kind' string"))
        })?;
        let nlink = entry.get("nlink").and_then(Value::as_i64).ok_or_else(|| {
            RpcError::invalid_params(format!("entries[{index}] missing integer 'nlink'"))
        })?;
        if size < 0 || nlink < 0 {
            return Err(RpcError::invalid_params(format!(
                "entries[{index}] size/nlink must be non-negative"
            )));
        }
        entries.push(SnapshotEntry {
            path: path.to_string(),
            size,
            mtime,
            kind: kind.to_string(),
            nlink,
        });
    }

    Ok(Snapshot {
        root,
        created_at,
        entries,
        scan_complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-build-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&base).unwrap();
            TempDir(base)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn read_err(body: &str) -> RpcError {
        let dir = TempDir::new("snap");
        let path = dir.path().join("snapshot.json");
        fs::write(&path, body).unwrap();
        match read_snapshot(&path) {
            Err(error) => error,
            Ok(_) => panic!("expected an error for {body}"),
        }
    }

    #[test]
    fn read_snapshot_requires_root_created_at_entries() {
        for body in [
            r#"{"created_at":1,"entries":[]}"#,
            r#"{"root":"/x","entries":[]}"#,
            r#"{"root":"/x","created_at":1}"#,
            r#"{"root":7,"created_at":1,"entries":[]}"#,
        ] {
            assert_eq!(read_err(body).code, -32602, "{body}");
        }
    }

    #[test]
    fn read_snapshot_entry_requires_size_and_mtime() {
        for body in [
            r#"{"root":"/x","created_at":1,"entries":[{"path":"/x/a","mtime":1,"kind":"file","nlink":1}]}"#,
            r#"{"root":"/x","created_at":1,"entries":[{"path":"/x/a","size":1,"kind":"file","nlink":1}]}"#,
        ] {
            assert_eq!(read_err(body).code, -32602, "{body}");
        }
    }

    #[test]
    fn read_snapshot_rejects_negative_size_and_nlink() {
        for body in [
            r#"{"root":"/x","created_at":1,"entries":[{"path":"/x/a","size":-1,"mtime":1,"kind":"file","nlink":1}]}"#,
            r#"{"root":"/x","created_at":1,"entries":[{"path":"/x/a","size":1,"mtime":1,"kind":"file","nlink":-1}]}"#,
        ] {
            assert_eq!(read_err(body).code, -32602, "{body}");
        }
    }

    #[test]
    fn read_snapshot_accepts_valid_shape() {
        let dir = TempDir::new("valid");
        let path = dir.path().join("snapshot.json");
        fs::write(
            &path,
            r#"{"root":"/x","created_at":1,"scan_complete":true,"entries":[{"path":"/x/a","size":1,"mtime":2,"kind":"file","nlink":1}]}"#,
        )
        .unwrap();
        let snapshot = read_snapshot(&path).unwrap();
        assert_eq!(snapshot.root, "/x");
        assert_eq!(snapshot.created_at, 1);
        assert!(snapshot.scan_complete);
        assert_eq!(snapshot.entries.len(), 1);
    }
}
