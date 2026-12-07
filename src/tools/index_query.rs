//! `index_query`: keyset-paginated query over the SQLite index built by
//! `index_build`. Typed values; injection-safe escaping; `case_sensitive_like=ON`.
//!
//! Cursor = opaque base64 of `{"k":sort_key,"p":path,"r":rowid}`, `;`-safe.
//! Keyset over `(sort_key, path, rowid)`, stable under concurrent inserts.
//! Glob filtering in Rust after a bounded SQL prefilter; literal-prefix
//! optimization when no `*`/`?` precedes the first `*`.
//!
//! Scope note: no snapshot selector in the tool input; queries scan ALL
//! snapshots in the DB (that's why `rowid` is the final tiebreaker and why
//! `retain` matters).

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Value};
use crate::rpc::RpcError;
use crate::tools::{Annotations, Tool};

use crate::base64;
use crate::db::{self, sql_int, sql_text};
use crate::fsutil::{self, DEFAULT_LIMIT, MAX_LIMIT};

pub const SORTS: &[&str] = &["size_desc", "size_asc", "mtime_desc", "mtime_asc", "path"];
const KINDS: &[&str] = &["file", "dir", "symlink", "other"];
/// Internal raw-scan batch size (then Rust glob filtering).
const RAW_BATCH: usize = 512;

pub fn tool() -> Tool {
    Tool {
        name: "index_query",
        description: "Query the SQLite index (read-only): filter min_size, older_than_days, path_glob, kind; sort size/mtime/path; limit 10/50; opaque keyset cursor; db from index_build.",
        input_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "db",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string("SQLite DB built by index_build"),
                            ),
                        ]),
                    ),
                    (
                        "min_size",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("minimum", Value::number(0)),
                            (
                                "description",
                                Value::string("minimum allocated size in bytes"),
                            ),
                        ]),
                    ),
                    (
                        "older_than_days",
                        Value::obj(vec![
                            ("type", Value::string("number")),
                            ("minimum", Value::number(0)),
                            ("description", Value::string("mtime older than N days")),
                        ]),
                    ),
                    (
                        "path_glob",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            ("description", Value::string("glob on full path")),
                        ]),
                    ),
                    (
                        "kind",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "enum",
                                Value::arr(KINDS.iter().map(|k| Value::string(k)).collect()),
                            ),
                        ]),
                    ),
                    (
                        "sort",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "enum",
                                Value::arr(SORTS.iter().map(|s| Value::string(s)).collect()),
                            ),
                            ("default", Value::string("size_desc")),
                        ]),
                    ),
                    (
                        "limit",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("minimum", Value::number(1)),
                            ("maximum", Value::number(MAX_LIMIT as i64)),
                            ("default", Value::number(DEFAULT_LIMIT as i64)),
                        ]),
                    ),
                    (
                        "cursor",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string("opaque cursor from next_cursor; invalid -> -32602"),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("required", Value::arr(vec![Value::string("db")])),
            ("additionalProperties", Value::boolean(false)),
        ]),
        output_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    ("items", Value::obj(vec![("type", Value::string("array"))])),
                    (
                        "next_cursor",
                        Value::obj(vec![(
                            "type",
                            Value::arr(vec![Value::string("string"), Value::string("null")]),
                        )]),
                    ),
                ]),
            ),
        ]),
        annotations: Annotations {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
        handler,
    }
}

/// Sort key value in the keyset tuple.
#[derive(Clone, Debug, PartialEq)]
pub enum SortKey {
    Int(i64),
    Str(String),
}

#[derive(Clone, Debug)]
pub struct Cursor {
    pub k: SortKey,
    pub p: String,
    pub r: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sort {
    SizeDesc,
    SizeAsc,
    MtimeDesc,
    MtimeAsc,
    Path,
}

impl Sort {
    fn name(self) -> &'static str {
        match self {
            Sort::SizeDesc => "size_desc",
            Sort::SizeAsc => "size_asc",
            Sort::MtimeDesc => "mtime_desc",
            Sort::MtimeAsc => "mtime_asc",
            Sort::Path => "path",
        }
    }
    fn column(self) -> &'static str {
        match self {
            Sort::SizeDesc | Sort::SizeAsc => "size",
            Sort::MtimeDesc | Sort::MtimeAsc => "mtime",
            Sort::Path => "path",
        }
    }
    fn direction(self) -> &'static str {
        match self {
            Sort::SizeDesc | Sort::MtimeDesc => "DESC",
            _ => "ASC",
        }
    }
    fn int_keyed(self) -> bool {
        !matches!(self, Sort::Path)
    }
}

fn handler(input: &Value) -> Result<Value, RpcError> {
    let db_raw = input.get("db").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'db'".to_string())
    })?;
    let db_path = db::check_db_path(Path::new(db_raw))?;
    if !db_path.is_file() {
        return Err(RpcError::invalid_params(format!(
            "db is not a file: {}",
            db_path.to_string_lossy()
        )));
    }

    let min_size = match input.get("min_size") {
        None | Some(Value::Null) => None,
        Some(Value::Number(raw)) => {
            let parsed: i64 = raw.parse().map_err(|_| {
                RpcError::invalid_params(format!(
                    "min_size must be a non-negative integer, got {raw}"
                ))
            })?;
            if parsed < 0 {
                return Err(RpcError::invalid_params(format!(
                    "min_size must be >= 0, got {parsed}"
                )));
            }
            Some(parsed)
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "min_size must be a non-negative integer".to_string(),
            ));
        }
    };

    let older_than_days = match input.get("older_than_days") {
        None | Some(Value::Null) => None,
        Some(Value::Number(raw)) => {
            let parsed: f64 = raw.parse().map_err(|_| {
                RpcError::invalid_params(format!("older_than_days must be a number, got {raw}"))
            })?;
            if !parsed.is_finite() || parsed < 0.0 {
                return Err(RpcError::invalid_params(format!(
                    "older_than_days must be >= 0, got {raw}"
                )));
            }
            Some(parsed)
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "older_than_days must be a number".to_string(),
            ));
        }
    };

    let path_glob = match input.get("path_glob") {
        None | Some(Value::Null) => None,
        Some(Value::String(glob)) => Some(glob.clone()),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "path_glob must be a string".to_string(),
            ));
        }
    };

    let kind = match input.get("kind") {
        None | Some(Value::Null) => None,
        Some(Value::String(k)) => {
            if !KINDS.contains(&k.as_str()) {
                return Err(RpcError::invalid_params(format!(
                    "kind must be one of {KINDS:?}, got {k}"
                )));
            }
            Some(k.clone())
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "kind must be a string".to_string(),
            ));
        }
    };

    let sort = match input.get("sort") {
        None | Some(Value::Null) => Sort::SizeDesc,
        Some(Value::String(s)) => match s.as_str() {
            "size_desc" => Sort::SizeDesc,
            "size_asc" => Sort::SizeAsc,
            "mtime_desc" => Sort::MtimeDesc,
            "mtime_asc" => Sort::MtimeAsc,
            "path" => Sort::Path,
            other => {
                return Err(RpcError::invalid_params(format!(
                    "sort must be one of {SORTS:?}, got {other}"
                )));
            }
        },
        Some(_) => {
            return Err(RpcError::invalid_params(
                "sort must be a string".to_string(),
            ));
        }
    };

    let limit = match input.get("limit") {
        None | Some(Value::Null) => DEFAULT_LIMIT,
        Some(Value::Number(raw)) => {
            let parsed: i64 = raw.parse().map_err(|_| {
                RpcError::invalid_params(format!("limit must be a positive integer, got {raw}"))
            })?;
            if parsed < 1 {
                return Err(RpcError::invalid_params(format!(
                    "limit must be >= 1, got {parsed}"
                )));
            }
            (parsed as usize).min(MAX_LIMIT)
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "limit must be a positive integer".to_string(),
            ));
        }
    };

    let cursor = match input.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(encoded)) => Some(decode_cursor(encoded, sort)?),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "cursor must be a string".to_string(),
            ));
        }
    };

    let sqlite3 = db::find_sqlite3()?;

    // cutoff for older_than_days
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cutoff_mtime = older_than_days.map(|days| {
        let secs = (days * 86_400.0).floor() as i64;
        now - secs
    });

    // SQL prefilter fragments (all data escaped / ints validated).
    let mut base_where = String::from("1=1");
    if let Some(min_size) = min_size {
        base_where.push_str(&format!(" AND size >= {}", sql_int(min_size)));
    }
    if let Some(cutoff) = cutoff_mtime {
        base_where.push_str(&format!(" AND mtime < {}", sql_int(cutoff)));
    }
    if let Some(kind) = &kind {
        base_where.push_str(&format!(" AND kind = {}", sql_text(kind)));
    }

    // Literal-prefix optimization: no metacharacter before first `*`/`?`.
    let mut prefix_prefilter = String::new();
    if let Some(glob) = &path_glob {
        let prefix = fsutil::glob_literal_prefix(glob);
        if !prefix.is_empty() {
            prefix_prefilter = format!(
                " AND path >= {p} AND substr(path, 1, {n}) = {p}",
                p = sql_text(prefix),
                n = sql_int(fsutil::char_len(prefix) as i64),
            );
        }
    }

    let sort_col = sort.column();
    let direction = sort.direction();
    let order_sql = format!("ORDER BY {sort_col} {direction}, path ASC, rowid ASC");

    // Page loop: raw keyset scan + Rust glob filter until `limit` matches.
    let mut items: Vec<Value> = Vec::new();
    let mut raw_keyset: Option<Cursor> = cursor.clone();
    let mut last_returned: Option<Cursor> = None;

    while items.len() < limit {
        let mut where_sql = format!("{base_where}{prefix_prefilter}");
        if let Some(keyset) = &raw_keyset {
            where_sql.push_str(&keyset_predicate(sort, keyset));
        }
        let script = format!(
            "SELECT snapshot_id, path, size, mtime, kind, nlink, rowid FROM entries \
             WHERE {where_sql} {order_sql} LIMIT {RAW_BATCH};"
        );
        let rows = db::query_json(&sqlite3, &db_path, &script)?;
        if rows.is_empty() {
            break;
        }
        let raw_count = rows.len();
        for row in rows {
            let keyset = row_keyset(&row, sort)?;
            // advance raw keyset past every examined row
            raw_keyset = Some(keyset.clone());

            let path = keyset.p.clone();
            if let Some(glob) = &path_glob
                && !fsutil::glob_match(glob, &path)
            {
                continue;
            }

            if items.len() < limit {
                let item = Value::obj(vec![
                    (
                        "snapshot_id",
                        Value::number(row.get("snapshot_id").and_then(Value::as_i64).unwrap_or(0)),
                    ),
                    ("path", Value::string(&path)),
                    (
                        "size",
                        Value::number(row.get("size").and_then(Value::as_i64).unwrap_or(0)),
                    ),
                    (
                        "mtime",
                        Value::number(row.get("mtime").and_then(Value::as_i64).unwrap_or(0)),
                    ),
                    (
                        "kind",
                        Value::string(row.get("kind").and_then(Value::as_str).unwrap_or("")),
                    ),
                    (
                        "nlink",
                        Value::number(row.get("nlink").and_then(Value::as_i64).unwrap_or(0)),
                    ),
                ]);
                items.push(item);
                last_returned = Some(keyset);
                if items.len() >= limit {
                    break;
                }
            }
        }
        if raw_count < RAW_BATCH {
            break;
        }
    }

    let next_cursor = if items.len() >= limit {
        last_returned
            .as_ref()
            .map(|cursor| encode_cursor(cursor, sort))
    } else {
        None
    };

    Ok(Value::obj(vec![
        ("items", Value::arr(items)),
        (
            "next_cursor",
            next_cursor
                .as_deref()
                .map(Value::string)
                .unwrap_or(Value::Null),
        ),
    ]))
}

fn row_keyset(row: &Value, sort: Sort) -> Result<Cursor, RpcError> {
    let path = row
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::internal("row missing path".to_string()))?
        .to_string();
    let rowid = row
        .get("rowid")
        .and_then(Value::as_i64)
        .ok_or_else(|| RpcError::internal("row missing rowid".to_string()))?;
    let k = if sort.int_keyed() {
        let col = sort.column();
        let v = row
            .get(col)
            .and_then(Value::as_i64)
            .ok_or_else(|| RpcError::internal(format!("row missing integer {col}")))?;
        SortKey::Int(v)
    } else {
        SortKey::Str(path.clone())
    };
    Ok(Cursor {
        k,
        p: path,
        r: rowid,
    })
}

/// Keyset predicate appended to WHERE. Tiebreakers `path`, `rowid` ASC;
/// primary key direction matches `sort`.
fn keyset_predicate(sort: Sort, keyset: &Cursor) -> String {
    let k_col = sort.column();
    let k_val = match &keyset.k {
        SortKey::Int(n) => sql_int(*n),
        SortKey::Str(s) => sql_text(s),
    };
    let p = sql_text(&keyset.p);
    let r = sql_int(keyset.r);
    let after = if sort.direction() == "DESC" { "<" } else { ">" };
    if matches!(sort, Sort::Path) {
        // sort_key IS path; keyset (k=p, path, rowid)
        format!(" AND (path > {p} OR (path = {p} AND rowid > {r}))")
    } else {
        format!(
            " AND ({k_col} {after} {k_val} \
             OR ({k_col} = {k_val} AND (path > {p} OR (path = {p} AND rowid > {r}))))"
        )
    }
}

/// Opaque `;`-safe base64 of `{"s":sort,"k":..,"p":..,"r":..}`. The sort name
/// binds the cursor to the ordering it was produced under.
pub fn encode_cursor(cursor: &Cursor, sort: Sort) -> String {
    let k = match &cursor.k {
        SortKey::Int(n) => Value::number(*n),
        SortKey::Str(s) => Value::string(s),
    };
    let payload = Value::obj(vec![
        ("s", Value::string(sort.name())),
        ("k", k),
        ("p", Value::string(&cursor.p)),
        ("r", Value::number(cursor.r)),
    ]);
    base64::encode(json::to_string(&payload).as_bytes())
}

/// Strict decode + validate; invalid -> `-32602`.
pub fn decode_cursor(encoded: &str, sort: Sort) -> Result<Cursor, RpcError> {
    let raw = base64::decode(encoded)
        .map_err(|e| RpcError::invalid_params(format!("invalid cursor (base64): {e}")))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| RpcError::invalid_params("invalid cursor (utf8)".to_string()))?;
    let value = json::parse(text.as_bytes())
        .map_err(|e| RpcError::invalid_params(format!("invalid cursor (json): {e}")))?;
    // A cursor is only valid for the sort it was issued for: the keyset
    // predicate depends on the sort column and direction.
    let cursor_sort = value.get("s").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("invalid cursor: missing 's' (sort)".to_string())
    })?;
    if cursor_sort != sort.name() {
        return Err(RpcError::invalid_params(format!(
            "invalid cursor: issued for sort {cursor_sort:?}, requested {:?}",
            sort.name()
        )));
    }
    let p = value
        .get("p")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("invalid cursor: missing 'p'".to_string()))?
        .to_string();
    let r = value.get("r").and_then(Value::as_i64).ok_or_else(|| {
        RpcError::invalid_params("invalid cursor: missing integer 'r'".to_string())
    })?;
    let k_raw = value
        .get("k")
        .ok_or_else(|| RpcError::invalid_params("invalid cursor: missing 'k'".to_string()))?;
    let k = if sort.int_keyed() {
        match k_raw {
            Value::Number(n) => {
                let parsed: i64 = n.parse().map_err(|_| {
                    RpcError::invalid_params("invalid cursor: 'k' must be integer".to_string())
                })?;
                SortKey::Int(parsed)
            }
            _ => {
                return Err(RpcError::invalid_params(
                    "invalid cursor: 'k' must be integer".to_string(),
                ));
            }
        }
    } else {
        match k_raw {
            Value::String(s) => SortKey::Str(s.clone()),
            _ => {
                return Err(RpcError::invalid_params(
                    "invalid cursor: 'k' must be string".to_string(),
                ));
            }
        }
    };
    Ok(Cursor { k, p, r })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn cursor_roundtrip_and_semicolon_safe() {
        let cursor = Cursor {
            k: SortKey::Int(42),
            p: "weird ';.parameter\n\0%_".to_string(),
            r: 7,
        };
        let encoded = encode_cursor(&cursor, Sort::SizeDesc);
        assert!(!encoded.contains(';'));
        let decoded = decode_cursor(&encoded, Sort::SizeDesc).unwrap();
        assert_eq!(decoded.k, SortKey::Int(42));
        assert_eq!(decoded.p, cursor.p);
        assert_eq!(decoded.r, 7);
    }

    #[test]
    fn cursor_is_bound_to_its_sort() {
        let cursor = Cursor {
            k: SortKey::Int(42),
            p: "x".into(),
            r: 7,
        };
        let encoded = encode_cursor(&cursor, Sort::SizeDesc);
        assert!(decode_cursor(&encoded, Sort::SizeDesc).is_ok());
        // Same key shape, different ordering -> rejected.
        let err = decode_cursor(&encoded, Sort::MtimeDesc).unwrap_err();
        assert_eq!(err.code, -32602);
        // Old cursors without `s` are rejected (opaque/ephemeral).
        let legacy = base64::encode(br#"{"k":42,"p":"x","r":7}"#);
        assert_eq!(
            decode_cursor(&legacy, Sort::SizeDesc).unwrap_err().code,
            -32602
        );
    }

    #[test]
    fn invalid_cursor_rejected() {
        assert!(decode_cursor("!!!not base64!!!", Sort::Path).is_err());
        assert!(decode_cursor(&base64::encode(b"{}"), Sort::Path).is_err());
        assert!(decode_cursor(&base64::encode(b"not json"), Sort::Path).is_err());
        // k type mismatch
        let cursor = Cursor {
            k: SortKey::Int(1),
            p: "x".into(),
            r: 1,
        };
        let enc = encode_cursor(&cursor, Sort::SizeDesc);
        assert!(decode_cursor(&enc, Sort::Path).is_err()); // path sort wants string k
    }

    #[test]
    fn keyset_predicate_shape() {
        let keyset = Cursor {
            k: SortKey::Int(5),
            p: "a".into(),
            r: 9,
        };
        let sql = keyset_predicate(Sort::SizeDesc, &keyset);
        assert!(sql.contains("size <"), "{sql}");
        assert!(sql.contains("path >"), "{sql}");
        assert!(sql.contains("rowid >"), "{sql}");
        assert!(sql.contains("CAST(X'61' AS TEXT)"), "{sql}"); // 'a' hex-escaped
        let sql = keyset_predicate(Sort::SizeAsc, &keyset);
        assert!(sql.contains("size >"), "{sql}");
    }

    #[test]
    fn sort_helpers_map_all_variants() {
        let rows = [
            (Sort::SizeDesc, "size_desc", "size", "DESC", true),
            (Sort::SizeAsc, "size_asc", "size", "ASC", true),
            (Sort::MtimeDesc, "mtime_desc", "mtime", "DESC", true),
            (Sort::MtimeAsc, "mtime_asc", "mtime", "ASC", true),
            (Sort::Path, "path", "path", "ASC", false),
        ];
        for (sort, name, column, direction, int_keyed) in rows {
            assert_eq!(sort.name(), name);
            assert_eq!(sort.column(), column);
            assert_eq!(sort.direction(), direction);
            assert_eq!(sort.int_keyed(), int_keyed);
        }
    }

    #[test]
    fn keyset_predicate_path_and_mtime() {
        let keyset = Cursor {
            k: SortKey::Str("/a".into()),
            p: "/a".into(),
            r: 3,
        };
        let sql = keyset_predicate(Sort::Path, &keyset);
        assert!(!sql.contains("size"), "{sql}");
        assert!(sql.contains("path > CAST(X'2f61' AS TEXT)"), "{sql}");
        assert!(sql.contains("rowid > 3"), "{sql}");

        let keyset = Cursor {
            k: SortKey::Int(9),
            p: "b".into(),
            r: 1,
        };
        let sql = keyset_predicate(Sort::MtimeDesc, &keyset);
        assert!(sql.contains("mtime < 9"), "{sql}");
        assert!(sql.contains("path >"), "{sql}");
        let sql = keyset_predicate(Sort::MtimeAsc, &keyset);
        assert!(sql.contains("mtime > 9"), "{sql}");
    }

    #[test]
    fn cursor_decode_rejects_malformed_payloads() {
        let enc = |payload: &[u8]| base64::encode(payload);
        // invalid base64 / invalid utf8 / invalid json
        assert_eq!(
            decode_cursor("!!!", Sort::SizeDesc).unwrap_err().code,
            -32602
        );
        assert_eq!(
            decode_cursor(&enc(&[0xff, 0xfe]), Sort::SizeDesc)
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            decode_cursor(&enc(b"not json"), Sort::SizeDesc)
                .unwrap_err()
                .code,
            -32602
        );
        // missing each required field
        for payload in [
            br#"{"k":1,"p":"x","r":1}"#.as_slice(),
            br#"{"s":"size_desc","p":"x","r":1}"#.as_slice(),
            br#"{"s":"size_desc","k":1,"r":1}"#.as_slice(),
            br#"{"s":"size_desc","k":1,"p":"x"}"#.as_slice(),
        ] {
            assert_eq!(
                decode_cursor(&enc(payload), Sort::SizeDesc)
                    .unwrap_err()
                    .code,
                -32602
            );
        }
        // k type must match the sort's key type
        let int_cursor = Cursor {
            k: SortKey::Int(1),
            p: "x".into(),
            r: 1,
        };
        assert!(decode_cursor(&encode_cursor(&int_cursor, Sort::Path), Sort::Path).is_err());
        let str_cursor = Cursor {
            k: SortKey::Str("x".into()),
            p: "x".into(),
            r: 1,
        };
        assert!(
            decode_cursor(&encode_cursor(&str_cursor, Sort::SizeDesc), Sort::SizeDesc).is_err()
        );
        // k is a Number token but not an integer
        let bad_k = enc(br#"{"s":"size_desc","k":1.5,"p":"x","r":1}"#);
        assert_eq!(
            decode_cursor(&bad_k, Sort::SizeDesc).unwrap_err().code,
            -32602
        );
        // path-sort cursor round trips with a hostile path
        let path_cursor = Cursor {
            k: SortKey::Str("weird ';.parameter\n\0%_".into()),
            p: "weird ';.parameter\n\0%_".into(),
            r: 5,
        };
        let encoded = encode_cursor(&path_cursor, Sort::Path);
        assert!(!encoded.contains(';'));
        let decoded = decode_cursor(&encoded, Sort::Path).unwrap();
        assert_eq!(decoded.k, path_cursor.k);
        assert_eq!(decoded.p, path_cursor.p);
        assert_eq!(decoded.r, 5);
    }

    #[test]
    fn row_keyset_validates_columns() {
        assert_eq!(
            row_keyset(&Value::obj(vec![]), Sort::SizeDesc)
                .unwrap_err()
                .code,
            -32603
        );
        assert_eq!(
            row_keyset(
                &Value::obj(vec![("path", Value::string("p"))]),
                Sort::SizeDesc
            )
            .unwrap_err()
            .code,
            -32603
        );
        // rowid present, sort column missing / wrong type
        let row = Value::obj(vec![
            ("path", Value::string("p")),
            ("rowid", Value::number(3)),
        ]);
        assert_eq!(row_keyset(&row, Sort::SizeDesc).unwrap_err().code, -32603);
        let row = Value::obj(vec![
            ("path", Value::string("p")),
            ("rowid", Value::number(3)),
            ("size", Value::string("nope")),
        ]);
        assert_eq!(row_keyset(&row, Sort::SizeDesc).unwrap_err().code, -32603);

        let row = Value::obj(vec![
            ("path", Value::string("p")),
            ("rowid", Value::number(3)),
            ("size", Value::number(9)),
        ]);
        let keyset = row_keyset(&row, Sort::SizeAsc).unwrap();
        assert_eq!(keyset.k, SortKey::Int(9));
        assert_eq!(keyset.p, "p");
        assert_eq!(keyset.r, 3);
        // Path sort uses the path itself as key.
        let keyset = row_keyset(&row, Sort::Path).unwrap();
        assert_eq!(keyset.k, SortKey::Str("p".into()));
    }

    // ---- handler against a real sqlite index ----

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> TestDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-iq-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&base).expect("create temp dir");
            TestDir(base)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn insert_entry(
        sqlite3: &Path,
        db_path: &Path,
        path: &str,
        size: i64,
        mtime: i64,
        kind: &str,
        nlink: i64,
    ) {
        db::run_script(
            sqlite3,
            db_path,
            &format!(
                "INSERT INTO entries(snapshot_id, path, size, mtime, kind, nlink) \
                 VALUES (1, {}, {}, {}, {}, {});",
                sql_text(path),
                sql_int(size),
                sql_int(mtime),
                sql_text(kind),
                sql_int(nlink)
            ),
        )
        .unwrap();
    }

    fn fixture(tag: &str) -> (TestDir, PathBuf, PathBuf) {
        let dir = TestDir::new(tag);
        let db_path = dir.path().join("index.db");
        let sqlite3 = db::find_sqlite3().expect("sqlite3 available");
        db::run_script(&sqlite3, &db_path, db::SCHEMA_SQL).unwrap();
        db::run_script(
            &sqlite3,
            &db_path,
            &format!(
                "INSERT INTO snapshots(id, root, created_at) VALUES (1, {}, 0);",
                sql_text("/root")
            ),
        )
        .unwrap();
        insert_entry(&sqlite3, &db_path, "/root/a.txt", 100, 1_000, "file", 1);
        insert_entry(&sqlite3, &db_path, "/root/b.bin", 300, 3_000, "file", 1);
        insert_entry(&sqlite3, &db_path, "/root/c.log", 200, 2_000, "file", 1);
        insert_entry(&sqlite3, &db_path, "/root/sub/d.txt", 400, 500, "dir", 2);
        (dir, db_path, sqlite3)
    }

    fn call(db_path: &Path, extra: Vec<(&str, Value)>) -> Result<Value, RpcError> {
        let mut pairs = vec![("db", Value::string(db_path.to_str().unwrap()))];
        pairs.extend(extra);
        handler(&Value::obj(pairs))
    }

    fn item_paths(v: &Value) -> Vec<String> {
        v.get("items")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|i| i.get("path").and_then(Value::as_str).unwrap().to_string())
            .collect()
    }

    #[test]
    fn handler_rejects_invalid_params() {
        let dir = TestDir::new("bad");
        let db_path = dir.path().join("index.db");
        std::fs::write(&db_path, b"").unwrap();

        assert_eq!(handler(&Value::obj(vec![])).unwrap_err().code, -32602);
        assert_eq!(
            call(&dir.path().join("missing.db"), vec![])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("min_size", Value::number(-1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("min_size", Value::string("x"))])
                .unwrap_err()
                .code,
            -32602
        );
        // A Number token that is not an integer.
        assert_eq!(
            call(&db_path, vec![("min_size", Value::Number("x".into()))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("older_than_days", Value::number(-1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(
                &db_path,
                vec![("older_than_days", Value::Number("NaN".into()))]
            )
            .unwrap_err()
            .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("older_than_days", Value::string("x"))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(
                &db_path,
                vec![("older_than_days", Value::Number("x".into()))]
            )
            .unwrap_err()
            .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("path_glob", Value::number(1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("kind", Value::string("bogus"))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("kind", Value::number(1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("sort", Value::string("bogus"))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("sort", Value::number(1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("limit", Value::number(0))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("limit", Value::string("x"))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("limit", Value::Number("x".into()))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("cursor", Value::number(1))])
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            call(&db_path, vec![("cursor", Value::string("!!!"))])
                .unwrap_err()
                .code,
            -32602
        );
        // Deny-listed db parent.
        assert_eq!(
            call(Path::new("/proc/index.db"), vec![]).unwrap_err().code,
            -32602
        );
        // A file that is not a valid index DB: sqlite3 error surfaces as -32603.
        assert_eq!(call(&db_path, vec![]).unwrap_err().code, -32603);
    }

    #[test]
    fn handler_paginates_and_filters() {
        let (_dir, db_path, _sqlite3) = fixture("query");

        // Default sort size_desc, page size 2, then keyset continuation.
        let page1 = call(&db_path, vec![("limit", Value::number(2))]).unwrap();
        assert_eq!(item_paths(&page1), vec!["/root/sub/d.txt", "/root/b.bin"]);
        let cursor = page1
            .get("next_cursor")
            .and_then(Value::as_str)
            .expect("next cursor")
            .to_string();
        let page2 = call(
            &db_path,
            vec![
                ("limit", Value::number(2)),
                ("cursor", Value::string(&cursor)),
            ],
        )
        .unwrap();
        assert_eq!(item_paths(&page2), vec!["/root/c.log", "/root/a.txt"]);
        let cursor = page2
            .get("next_cursor")
            .and_then(Value::as_str)
            .expect("cursor while page is full")
            .to_string();
        let page3 = call(
            &db_path,
            vec![
                ("limit", Value::number(2)),
                ("cursor", Value::string(&cursor)),
            ],
        )
        .unwrap();
        assert!(item_paths(&page3).is_empty());
        assert_eq!(page3.get("next_cursor"), Some(&Value::Null));

        // sort path and mtime_asc.
        let out = call(
            &db_path,
            vec![
                ("sort", Value::string("path")),
                ("limit", Value::number(50)),
            ],
        )
        .unwrap();
        assert_eq!(
            item_paths(&out),
            vec![
                "/root/a.txt",
                "/root/b.bin",
                "/root/c.log",
                "/root/sub/d.txt"
            ]
        );
        let out = call(&db_path, vec![("sort", Value::string("mtime_asc"))]).unwrap();
        assert_eq!(
            item_paths(&out),
            vec![
                "/root/sub/d.txt",
                "/root/a.txt",
                "/root/c.log",
                "/root/b.bin"
            ]
        );
        let out = call(&db_path, vec![("sort", Value::string("size_asc"))]).unwrap();
        assert_eq!(
            item_paths(&out),
            vec![
                "/root/a.txt",
                "/root/c.log",
                "/root/b.bin",
                "/root/sub/d.txt"
            ]
        );
        let out = call(&db_path, vec![("sort", Value::string("mtime_desc"))]).unwrap();
        assert_eq!(
            item_paths(&out),
            vec![
                "/root/b.bin",
                "/root/c.log",
                "/root/a.txt",
                "/root/sub/d.txt"
            ]
        );

        // Filters: min_size, kind, glob with literal prefix, older_than_days.
        let out = call(&db_path, vec![("min_size", Value::number(250))]).unwrap();
        assert_eq!(item_paths(&out), vec!["/root/sub/d.txt", "/root/b.bin"]);
        let out = call(&db_path, vec![("kind", Value::string("dir"))]).unwrap();
        assert_eq!(item_paths(&out), vec!["/root/sub/d.txt"]);
        let out = call(&db_path, vec![("path_glob", Value::string("/root/sub/**"))]).unwrap();
        assert_eq!(item_paths(&out), vec!["/root/sub/d.txt"]);
        // Literal prefix passes the SQL prefilter, but `*` never crosses `/`:
        // /root/sub/d.txt is rejected by the Rust glob.
        let out = call(&db_path, vec![("path_glob", Value::string("/root/*.txt"))]).unwrap();
        assert_eq!(item_paths(&out), vec!["/root/a.txt"]);
        // Leading metacharacter: no prefix prefilter at all.
        let out = call(&db_path, vec![("path_glob", Value::string("**/*.log"))]).unwrap();
        assert_eq!(item_paths(&out), vec!["/root/c.log"]);
        let out = call(&db_path, vec![("older_than_days", Value::number(1))]).unwrap();
        assert_eq!(item_paths(&out).len(), 4);
        // Hostile glob is data, never SQL.
        let out = call(&db_path, vec![("path_glob", Value::string("' OR 1=1 --"))]).unwrap();
        assert!(item_paths(&out).is_empty());
        // limit above MAX is clamped, not rejected.
        let out = call(&db_path, vec![("limit", Value::number(1000))]).unwrap();
        assert_eq!(item_paths(&out).len(), 4);
    }
}
