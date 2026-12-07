//! SQLite via the **system `sqlite3` CLI** (never linked; zero crates).
//!
//! ## Injection-safety choice (documented, tested): hex-blob escaping
//!
//! We do NOT use `sqlite3` dot-command `.parameter` binding, because sqlite3
//! dot-commands are **line-based** and C-string based: a bound value containing
//! a newline or NUL cannot be passed through `.parameter set`. Instead every
//! data string is emitted through the single documented escaping function
//! [`sql_text`]:
//!
//! ```text
//! sql_text(s)  =>  CAST(X'<hex of UTF-8 bytes>' AS TEXT)
//! ```
//!
//! Hex output contains only `[0-9a-f]`; it cannot contain quotes, `;`, `--`,
//! `.parameter`, newlines, or NUL, so no input can break out of a string
//! literal or inject a dot-command. Integers are emitted only after parsing to
//! `i64` (never as strings). The hostile-path corpus test proves `'`, `"`,
//! newline, NUL, `%`, `_`, `;`, `--`, `.parameter` inside a PATH cannot inject
//! or break. NOTE: a real Unix path cannot contain NUL; NUL safety is proven
//! on the escaping function itself and on synthetic snapshot input.
//!
//! Results come back as `sqlite3 -json` output parsed by our own JSON parser.
//! `journal_mode=WAL` is a persistent property of the DB file, set by
//! [`SCHEMA_SQL`]; per-connection PRAGMAs are `busy_timeout=5000`,
//! `foreign_keys=ON`, `case_sensitive_like=ON`, `synchronous=NORMAL`.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::fsutil;
use std::process::{Command, Stdio};

use crate::json::{self, Value};
use crate::rpc::{INTERNAL_ERROR, RpcError};

pub const SCHEMA_VERSION: i64 = 1;
pub const DEFAULT_SQLITE3: &str = "/usr/bin/sqlite3";

/// The ONE documented escaping function for string data. Never interpolate raw
/// data. `s` must be valid UTF-8 (all our strings are; lossy paths are lossy
/// UTF-8).
pub fn sql_text(s: &str) -> String {
    let mut hex = String::with_capacity(s.len() * 2 + 12);
    hex.push_str("CAST(X'");
    for byte in s.as_bytes() {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex.push_str("' AS TEXT)");
    hex
}

/// Escape an `i64` integer. Numbers are not strings; still never formatted
/// from user text (callers parse to `i64` first).
pub fn sql_int(n: i64) -> String {
    n.to_string()
}

/// Locate the `sqlite3` executable at runtime. Prefers `/usr/bin/sqlite3`,
/// then `$PATH`. Returns a clear `-32603` error with a hint if missing.
pub fn find_sqlite3() -> Result<PathBuf, RpcError> {
    let default = Path::new(DEFAULT_SQLITE3);
    let candidate = if is_executable(default) {
        default.to_path_buf()
    } else if let Some(found) = search_path("sqlite3") {
        found
    } else {
        return Err(RpcError::new(
            INTERNAL_ERROR,
            format!(
                "sqlite3 CLI not found (looked for {DEFAULT_SQLITE3} and PATH); \
                 install sqlite3 (e.g. `pacman -S sqlite`) — this tool has no bundled fallback"
            ),
        ));
    };
    // Verify it runs.
    let output = Command::new(&candidate)
        .arg("--version")
        .output()
        .map_err(|e| {
            RpcError::new(
                INTERNAL_ERROR,
                format!("sqlite3 failed to execute: {e}; hint: check {candidate:?}"),
            )
        })?;
    if !output.status.success() {
        return Err(RpcError::new(
            INTERNAL_ERROR,
            format!(
                "sqlite3 --version failed (exit {:?}); hint: reinstall sqlite3",
                output.status.code()
            ),
        ));
    }
    Ok(candidate)
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn search_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Connection preamble applied to every invocation.
const PREAMBLE: &str = "\
.bail on
.output /dev/null
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA case_sensitive_like=ON;
PRAGMA synchronous=NORMAL;
.output stdout
";

/// Run a SQL script (batch mode, no output parsing). Fails on any sqlite error.
pub fn run_script(sqlite3: &Path, db: &Path, script: &str) -> Result<(), RpcError> {
    let output = spawn(sqlite3, db, &format!("{PREAMBLE}{script}"))?;
    if !output.status.success() {
        return Err(RpcError::new(
            INTERNAL_ERROR,
            format!(
                "sqlite3 failed (exit {:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(())
}

/// Run a script ending in a single SELECT; return parsed rows (JSON array).
pub fn query_json(sqlite3: &Path, db: &Path, script: &str) -> Result<Vec<Value>, RpcError> {
    let output = spawn(sqlite3, db, &format!("{PREAMBLE}{script}"))?;
    if !output.status.success() {
        return Err(RpcError::new(
            INTERNAL_ERROR,
            format!(
                "sqlite3 failed (exit {:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    parse_query_output(output.stdout)
}

/// Parse `sqlite3 -json` stdout into rows. Split out from [`query_json`] so all
/// output-shape branches are testable without a fake sqlite3 binary.
fn parse_query_output(stdout: Vec<u8>) -> Result<Vec<Value>, RpcError> {
    let stdout = String::from_utf8(stdout).map_err(|e| {
        RpcError::new(
            INTERNAL_ERROR,
            format!("sqlite3 produced invalid UTF-8: {e}"),
        )
    })?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = json::parse(trimmed.as_bytes()).map_err(|e| {
        RpcError::new(
            INTERNAL_ERROR,
            format!("sqlite3 -json output unparsable: {e}"),
        )
    })?;
    match value {
        Value::Array(items) => Ok(items),
        other => Err(RpcError::new(
            INTERNAL_ERROR,
            format!("sqlite3 -json output not an array: {other:?}"),
        )),
    }
}

fn spawn(sqlite3: &Path, db: &Path, script: &str) -> Result<std::process::Output, RpcError> {
    let mut child = Command::new(sqlite3)
        .arg("-batch")
        .arg("-init")
        .arg(if cfg!(unix) { "/dev/null" } else { "NUL" })
        .arg("-noheader")
        .arg("-json")
        .arg(db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("failed to spawn sqlite3: {e}")))?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(script.as_bytes()).map_err(|e| {
            RpcError::new(
                INTERNAL_ERROR,
                format!("failed to write sqlite3 script: {e}"),
            )
        })?;
    }
    child
        .wait_with_output()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("sqlite3 wait failed: {e}")))
}

/// Snapshot schema, applied idempotently. `schema_version` + tables + indexes +
/// `ON DELETE CASCADE`. WAL is persistent in the DB file; it is re-set on
/// every open.
pub const SCHEMA_SQL: &str = "\
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER);
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY,
  root TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entries(
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime INTEGER NOT NULL,
  kind TEXT NOT NULL,
  nlink INTEGER NOT NULL,
  PRIMARY KEY(snapshot_id, path)
);
CREATE INDEX IF NOT EXISTS entries_size ON entries(size);
CREATE INDEX IF NOT EXISTS entries_mtime ON entries(mtime);
CREATE INDEX IF NOT EXISTS entries_path ON entries(path);
";

/// DB path policy for OUR OWN index DB: parent must exist; parent not
/// deny-listed; not a `-wal`/`-shm` shadow; `*.db`/`*.sqlite*` NAME is allowed
/// (we create it). `out` snapshots, by contrast, may not be `*.db`.
pub fn check_db_path(path: &Path) -> Result<PathBuf, RpcError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| {
            RpcError::invalid_params(format!("invalid db path: {}", path.to_string_lossy()))
        })?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_canonical = std::fs::canonicalize(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
    .map_err(|e| {
        RpcError::invalid_params(format!(
            "db parent directory does not exist for {}: {e}",
            path.to_string_lossy()
        ))
    })?;
    if !parent_canonical.is_dir() {
        return Err(RpcError::invalid_params(format!(
            "db parent is not a directory: {}",
            parent_canonical.to_string_lossy()
        )));
    }
    let full = parent_canonical.join(&name);
    if fsutil::is_denied(&parent_canonical, false) {
        return Err(RpcError::invalid_params(format!(
            "db parent is in the deny list: {}",
            parent_canonical.to_string_lossy()
        )));
    }
    if name == ".git" || name.ends_with("-wal") || name.ends_with("-shm") {
        return Err(RpcError::invalid_params(format!("invalid db name: {name}")));
    }
    Ok(full)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// THE hostile-path corpus: none of these can inject or break SQL.
    pub const HOSTILE_CORPUS: &[&str] = &[
        "'",
        "\"",
        "'; DROP TABLE entries;--",
        "' OR 1=1 --",
        "\n",
        "\r\n",
        "\t",
        "\0",
        "nul\0mid",
        "%",
        "_",
        ";",
        "--",
        ".parameter",
        ".parameter set @p evil",
        ".read /etc/passwd",
        ".bail off",
        "COMMIT;",
        "BEGIN;",
        "x'); DROP TABLE snapshots;--",
        "'\\",
        "\\'",
        "$(rm -rf /)",
        "`id`",
        "weird '\".md",
        "a'b\"c\nd\0e",
        "%_\\",
        "'%_\"",
        ";--\n\0'\"",
    ];

    #[test]
    fn sql_text_is_pure_hex_blob() {
        for hostile in HOSTILE_CORPUS {
            let escaped = sql_text(hostile);
            assert!(escaped.starts_with("CAST(X'"), "{escaped}");
            assert!(escaped.ends_with("' AS TEXT)"), "{escaped}");
            let inner = &escaped[7..escaped.len() - 10];
            assert!(
                inner.chars().all(|c| c.is_ascii_hexdigit()),
                "non-hex output: {escaped}"
            );
            // No raw hostile byte survives.
            assert!(!escaped.contains(';'), "{escaped}");
            assert!(!escaped.contains('\n'), "{escaped}");
            assert!(!escaped.contains('\0'), "{escaped}");
            assert!(!escaped.contains(".parameter"), "{escaped}");
        }
    }

    #[test]
    fn sql_text_empty_and_plain() {
        assert_eq!(sql_text(""), "CAST(X'' AS TEXT)");
        assert_eq!(sql_text("abc"), "CAST(X'616263' AS TEXT)");
    }

    #[test]
    fn sql_int_only_digits() {
        assert_eq!(sql_int(0), "0");
        assert_eq!(sql_int(-5), "-5");
        assert_eq!(sql_int(i64::MAX), "9223372036854775807");
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> TestDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-db-{tag}-{}-{}",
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

    #[test]
    fn check_db_path_accepts_own_db_name() {
        let dir = TestDir::new("ok");
        let full = check_db_path(&dir.path().join("index.db")).expect("valid db path");
        assert!(full.is_absolute());
        assert_eq!(full.file_name().unwrap(), "index.db");
        assert_eq!(full.parent().unwrap(), dir.path().canonicalize().unwrap());
    }

    #[test]
    fn check_db_path_rejects_bad_parents() {
        let dir = TestDir::new("parents");
        let err = check_db_path(&dir.path().join("missing/index.db")).unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        assert!(
            err.message.contains("parent directory does not exist"),
            "{err:?}"
        );

        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        let err = check_db_path(&file.join("index.db")).unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        assert!(err.message.contains("not a directory"), "{err:?}");

        // Deny-listed parent (component-wise).
        let err = check_db_path(Path::new("/proc/index.db")).unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        assert!(err.message.contains("deny list"), "{err:?}");
    }

    #[test]
    fn check_db_path_rejects_bad_names() {
        let dir = TestDir::new("names");
        for name in [".git", "index-wal", "index-shm"] {
            let err = check_db_path(&dir.path().join(name)).unwrap_err();
            assert_eq!(err.code, crate::rpc::INVALID_PARAMS, "{name}");
            assert!(err.message.contains("invalid db name"), "{name}: {err:?}");
        }
        // No file name component at all.
        let err = check_db_path(Path::new("/")).unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        assert!(err.message.contains("invalid db path"), "{err:?}");
    }

    #[test]
    fn script_and_query_roundtrip_hostile_paths() {
        let dir = TestDir::new("sqlite");
        let sqlite3 = find_sqlite3().expect("sqlite3 available");
        let db = dir.path().join("t.db");

        run_script(&sqlite3, &db, SCHEMA_SQL).expect("schema");
        run_script(
            &sqlite3,
            &db,
            &format!(
                "INSERT INTO schema_version(version) VALUES ({});",
                sql_int(SCHEMA_VERSION)
            ),
        )
        .expect("schema version");
        run_script(
            &sqlite3,
            &db,
            &format!(
                "INSERT INTO snapshots(id, root, created_at) VALUES (1, {}, 0);",
                sql_text("/tmp/root")
            ),
        )
        .expect("snapshot");

        // NUL is excluded from the round trip: the sqlite3 CLI is C-string
        // based, so embedded NUL cannot survive its JSON output. NUL safety is
        // proven on `sql_text` itself (above); a real Unix path has no NUL.
        let corpus: Vec<&str> = HOSTILE_CORPUS
            .iter()
            .copied()
            .filter(|s| !s.contains('\0'))
            .collect();
        for (i, hostile) in corpus.iter().enumerate() {
            run_script(
                &sqlite3,
                &db,
                &format!(
                    "INSERT INTO entries(snapshot_id, path, size, mtime, kind, nlink) \
                     VALUES (1, {}, {}, 0, 'file', 1);",
                    sql_text(hostile),
                    sql_int(i as i64)
                ),
            )
            .unwrap_or_else(|e| panic!("insert {hostile:?}: {e:?}"));
        }

        // Empty result set is an empty vec, not a parse error.
        let empty = query_json(&sqlite3, &db, "SELECT path FROM entries WHERE size < 0;")
            .expect("empty query");
        assert!(empty.is_empty());

        let rows = query_json(
            &sqlite3,
            &db,
            "SELECT path, size FROM entries ORDER BY rowid;",
        )
        .expect("query back");
        assert_eq!(rows.len(), corpus.len());
        for (row, hostile) in rows.iter().zip(&corpus) {
            assert_eq!(row.get("path").and_then(Value::as_str), Some(*hostile));
        }
        // Injection did not drop or alter the table.
        let count = query_json(&sqlite3, &db, "SELECT count(*) AS n FROM entries;").unwrap();
        assert_eq!(
            count[0].get("n").and_then(Value::as_i64),
            Some(corpus.len() as i64)
        );
    }

    #[test]
    fn script_and_query_errors_are_internal() {
        let dir = TestDir::new("errors");
        let sqlite3 = find_sqlite3().expect("sqlite3 available");
        let db = dir.path().join("t.db");
        let err = run_script(&sqlite3, &db, "THIS IS NOT SQL;").unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("sqlite3 failed"), "{err:?}");

        let err = query_json(&sqlite3, &db, "SELECT * FROM no_such_table;").unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("sqlite3 failed"), "{err:?}");
    }

    #[test]
    fn find_sqlite3_returns_executable() {
        let path = find_sqlite3().expect("sqlite3 available");
        assert!(path.is_absolute());
        assert!(is_executable(&path), "{path:?}");
    }

    #[test]
    fn search_path_and_spawn_errors() {
        // `sh` exists in every POSIX PATH; a bogus name never resolves.
        let found = search_path("sh").expect("sh on PATH");
        assert!(is_executable(&found));
        assert!(search_path("definitely-not-a-real-binary-xyz").is_none());

        // Spawning a missing executable is an internal error with a hint.
        let err = run_script(
            Path::new("/nonexistent-sqlite3"),
            Path::new("x.db"),
            "SELECT 1;",
        )
        .unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("failed to spawn sqlite3"), "{err:?}");
    }

    #[test]
    fn query_output_parsing_branches() {
        // Empty / whitespace-only output -> no rows.
        assert!(parse_query_output(Vec::new()).unwrap().is_empty());
        assert!(parse_query_output(b"  \n".to_vec()).unwrap().is_empty());

        // JSON array -> rows.
        let rows = parse_query_output(br#"[{"path":"a","size":1}]"#.to_vec()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("path").and_then(Value::as_str), Some("a"));

        // Not JSON.
        let err = parse_query_output(b"not json".to_vec()).unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("unparsable"), "{err:?}");

        // Valid JSON, wrong shape.
        let err = parse_query_output(br#""str""#.to_vec()).unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("not an array"), "{err:?}");

        // Not UTF-8 at all.
        let err = parse_query_output(vec![0xff, 0xfe]).unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("invalid UTF-8"), "{err:?}");
    }

    #[test]
    #[cfg(unix)]
    fn query_json_reports_sqlite_exit_failure() {
        let dir = TestDir::new("false-sqlite");
        let err = query_json(
            Path::new("/bin/false"),
            &dir.path().join("x.db"),
            "SELECT 1;",
        )
        .unwrap_err();
        assert_eq!(err.code, INTERNAL_ERROR);
        assert!(err.message.contains("sqlite3 failed"), "{err:?}");
    }
}
