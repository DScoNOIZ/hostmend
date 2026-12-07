//! End-to-end tests (std-only, no crates): temp tree incl. `weird '".md`,
//! nested dir, symlink, hardlink, unreadable subdir (when possible), non-UTF-8
//! name on Linux; scan -> index_build -> index_query; counts, keyset pagination
//! stability, no SQL injection; hostile-path corpus through real sqlite3.

#[path = "../src/json.rs"]
mod json;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use json::Value;

const SQLITE3: &str = "/usr/bin/sqlite3";

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let base = std::env::temp_dir().join(format!(
            "maintenance-mcp-p3-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).expect("create temp dir");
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

/// Drive the built binary over stdio (real MCP path).
fn mcp_call(server: &mut Server, name: &str, arguments: Value) -> Result<Value, i64> {
    let id = server.next_id;
    server.next_id += 1;
    server.send(&Value::obj(vec![
        ("jsonrpc", Value::string("2.0")),
        ("id", Value::number(id)),
        ("method", Value::string("tools/call")),
        (
            "params",
            Value::obj(vec![
                ("name", Value::string(name)),
                ("arguments", arguments),
            ]),
        ),
    ]));
    let response = server.recv();
    if let Some(error) = response.get("error") {
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        return Err(code);
    }
    let result = response.get("result").cloned().unwrap_or(Value::Null);
    if let Some(structured) = result.get("structuredContent") {
        return Ok(structured.clone());
    }
    // error payload inside content when isError
    Ok(result)
}

struct Server {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    next_id: i64,
}

impl Server {
    fn start() -> Server {
        let mut child = Command::new(env!("CARGO_BIN_EXE_maintenance-mcp"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn server");
        let stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        Server {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, value: &Value) {
        use std::io::Write;
        let line = json::to_string(value);
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        use std::io::BufRead;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read line");
        assert!(n > 0, "server closed stdout");
        json::parse(line.as_bytes()).unwrap_or_else(|e| panic!("non-JSON stdout ({e}): {line:?}"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sqlite3_query(db: &Path, sql: &str) -> String {
    let output = Command::new(SQLITE3)
        .arg("-batch")
        .arg("-init")
        .arg("/dev/null")
        .arg("-noheader")
        .arg(db)
        .arg(sql)
        .output()
        .expect("run sqlite3");
    assert!(
        output.status.success(),
        "sqlite3 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// end-to-end
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_scan_build_query() {
    let tmp = TempDir::new("e2e");
    let root = tmp.path().join("tree");
    fs::create_dir_all(root.join("nested").join("deep")).unwrap();

    // file named weird '".md
    let weird = root.join("weird '\".md");
    fs::write(&weird, b"weird content here").unwrap();
    // nested file
    let nested = root.join("nested").join("file.txt");
    fs::write(&nested, b"nested").unwrap();
    fs::write(
        root.join("nested").join("deep").join("x.bin"),
        vec![0u8; 100],
    )
    .unwrap();
    // hardlink (nlink=2)
    fs::hard_link(&weird, root.join("hardlink.md")).unwrap();
    // symlink (kind=symlink, no descent) incl. symlink to a directory
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&nested, root.join("symfile")).unwrap();
        std::os::unix::fs::symlink(root.join("nested"), root.join("symdir")).unwrap();
    }
    // unreadable subdir (when possible)
    let noperm = root.join("noperm");
    fs::create_dir_all(&noperm).unwrap();
    fs::write(noperm.join("secret.txt"), b"x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&noperm, fs::Permissions::from_mode(0o000)).unwrap();
    }
    // non-UTF-8 name on Linux
    #[cfg(unix)]
    let nonutf8_name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'f', 0xFF, b'o', b'o'])
    };
    #[cfg(unix)]
    fs::write(root.join(&nonutf8_name), b"nonutf8").unwrap();

    let snapshot_path = tmp.path().join("snapshot.json");
    let db_path = tmp.path().join("index.db");

    let mut server = Server::start();

    // --- scan_disk ---
    let scan = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            (
                "out",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("limit", Value::number(5)),
        ]),
    )
    .expect("scan_disk ok");

    assert_eq!(
        scan.get("scan_complete").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        scan.get("snapshot_path").and_then(Value::as_str),
        Some(snapshot_path.to_string_lossy().as_ref())
    );
    let total_bytes = scan.get("total_bytes").and_then(Value::as_i64).unwrap();
    assert!(total_bytes >= 0);
    // returned sample bounded; scan itself complete
    assert!(scan.get("entries").and_then(Value::as_array).unwrap().len() <= 5);
    assert_eq!(scan.get("truncated").and_then(Value::as_bool), Some(true));
    assert!(snapshot_path.is_file(), "snapshot written");

    // snapshot schema
    let snapshot: Value = json::parse(&fs::read(&snapshot_path).unwrap()).unwrap();
    let entries = snapshot
        .get("entries")
        .and_then(Value::as_array)
        .unwrap()
        .to_vec();
    assert_eq!(
        snapshot.get("scan_complete").and_then(Value::as_bool),
        Some(true)
    );
    assert!(snapshot.get("root").and_then(Value::as_str).is_some());
    assert!(snapshot.get("created_at").and_then(Value::as_i64).is_some());
    assert_eq!(
        snapshot.get("total_bytes").and_then(Value::as_i64),
        Some(total_bytes)
    );

    // `truncated` reflects output truncation, NOT scan completeness:
    // full snapshot has everything even though returned sample was truncated.
    let total_in_snapshot = entries.len();
    assert!(
        total_in_snapshot > 5,
        "snapshot has full walk, sample was truncated"
    );

    // symlinks recorded kind=symlink, no descent
    let sym_entries: Vec<&Value> = entries
        .iter()
        .filter(|e| e.get("kind").and_then(Value::as_str) == Some("symlink"))
        .collect();
    #[cfg(unix)]
    assert!(sym_entries.len() >= 2, "symlinks recorded");
    for sym in &sym_entries {
        let p = sym.get("path").and_then(Value::as_str).unwrap();
        // no descent: nothing recorded under the symlinked dir via symlink name
        assert!(!p.contains("symdir/"), "no symlink descent: {p}");
    }
    // hardlink count
    let weird_name = "weird '\".md";
    let weird_entry = entries
        .iter()
        .find(|e| {
            e.get("path")
                .and_then(Value::as_str)
                .map(|p| p.ends_with(weird_name))
                == Some(true)
        })
        .expect("weird file");
    assert_eq!(
        weird_entry.get("nlink").and_then(Value::as_i64),
        Some(2),
        "hardlink nlink=2"
    );
    assert!(
        weird_entry
            .get("apparent_size")
            .and_then(Value::as_i64)
            .is_some()
    );
    assert!(weird_entry.get("size").and_then(Value::as_i64).is_some()); // allocated st_blocks*512

    // non-UTF-8: lossy + path_b64
    #[cfg(unix)]
    {
        let b64_entries: Vec<&Value> = entries
            .iter()
            .filter(|e| e.get("path_b64").and_then(Value::as_str).is_some())
            .collect();
        assert!(!b64_entries.is_empty(), "non-UTF-8 path has path_b64");
        let raw = entries
            .iter()
            .find(|e| e.get("path_b64").is_some())
            .unwrap();
        assert!(
            raw.get("path")
                .and_then(Value::as_str)
                .unwrap()
                .contains('\u{FFFD}')
                || raw
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap()
                    .contains("foo")
        );
    }

    // unreadable subdir -> skipped list (not fatal) when not root
    let skipped = scan.get("skipped").and_then(Value::as_array).unwrap();
    let scan_skipped_len = skipped.len();
    if !is_root() {
        assert!(
            scan_skipped_len >= 1,
            "permission-denied dir in skipped list"
        );
    }

    // --- index_build ---
    let built = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
        ]),
    )
    .expect("index_build ok");
    assert_eq!(
        built.get("db_path").and_then(Value::as_str),
        Some(db_path.to_string_lossy().as_ref())
    );
    let rows = built.get("rows").and_then(Value::as_i64).unwrap();
    assert!(rows > 0);
    assert!(built.get("total_bytes").and_then(Value::as_i64).is_some());

    // schema verification via sqlite3 itself
    let tables = sqlite3_query(
        &db_path,
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;",
    );
    assert!(tables.contains("schema_version"), "{tables}");
    assert!(tables.contains("snapshots"), "{tables}");
    assert!(tables.contains("entries"), "{tables}");
    let sv = sqlite3_query(&db_path, "SELECT version FROM schema_version;");
    assert_eq!(sv, "1", "schema_version table populated");
    let journal = sqlite3_query(&db_path, "PRAGMA journal_mode;");
    assert_eq!(journal, "wal", "WAL mode");
    // foreign_keys is per-connection; sqlite3 CLI here didn't set it. Check schema FK instead:
    let schema = sqlite3_query(
        &db_path,
        "SELECT sql FROM sqlite_master WHERE name='entries';",
    );
    assert!(
        schema.contains("REFERENCES snapshots(id) ON DELETE CASCADE"),
        "{schema}"
    );
    let indexes = sqlite3_query(
        &db_path,
        "SELECT name FROM sqlite_master WHERE type='index';",
    );
    assert!(indexes.contains("entries_size"), "{indexes}");
    assert!(indexes.contains("entries_mtime"), "{indexes}");
    assert!(indexes.contains("entries_path"), "{indexes}");
    // counts match
    let db_rows: i64 = sqlite3_query(&db_path, "SELECT COUNT(*) FROM entries;")
        .parse()
        .unwrap();
    assert_eq!(db_rows, rows, "DB rows == reported rows");

    // --- index_query ---
    // basic query
    let q = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("limit", Value::number(3)),
        ]),
    )
    .expect("index_query ok");
    let items = q.get("items").and_then(Value::as_array).unwrap().to_vec();
    assert!(!items.is_empty());
    for item in &items {
        assert!(item.get("path").and_then(Value::as_str).is_some());
        assert!(item.get("size").and_then(Value::as_i64).is_some());
    }

    // kind filter
    let dirs = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("kind", Value::string("dir")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("kind filter");
    for item in dirs.get("items").and_then(Value::as_array).unwrap() {
        assert_eq!(item.get("kind").and_then(Value::as_str), Some("dir"));
    }

    // min_size filter
    let big = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("min_size", Value::number(100)),
            ("sort", Value::string("size_desc")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("min_size");
    for item in big.get("items").and_then(Value::as_array).unwrap() {
        assert!(item.get("size").and_then(Value::as_i64).unwrap() >= 100);
    }

    // path_glob (literal-prefix + glob)
    let globbed = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("path_glob", Value::string("**/nested/**")),
            ("sort", Value::string("path")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("path_glob");
    let glob_items = globbed
        .get("items")
        .and_then(Value::as_array)
        .unwrap()
        .to_vec();
    assert!(!glob_items.is_empty());
    for item in &glob_items {
        assert!(
            item.get("path")
                .and_then(Value::as_str)
                .unwrap()
                .contains("/nested/")
        );
    }

    // ---- keyset pagination stability ----
    // page through sort=path limit=2; collect; verify no dup, no missing, sorted.
    let full = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("path")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("full listing");
    let full_paths: Vec<String> = full
        .get("items")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|i| i.get("path").and_then(Value::as_str).unwrap().to_string())
        .collect();

    let mut paged: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut args = vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("path")),
            ("limit", Value::number(2)),
        ];
        if let Some(c) = &cursor {
            args.push(("cursor", Value::string(c)));
        }
        let page = mcp_call(&mut server, "index_query", Value::obj(args)).expect("page");
        let items = page
            .get("items")
            .and_then(Value::as_array)
            .unwrap()
            .to_vec();
        for item in &items {
            paged.push(
                item.get("path")
                    .and_then(Value::as_str)
                    .unwrap()
                    .to_string(),
            );
        }
        pages += 1;
        match page.get("next_cursor").and_then(Value::as_str) {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
        assert!(pages < 10_000, "runaway pagination");
    }
    // no duplicates, none missing, sorted
    let mut dedup = paged.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(dedup.len(), paged.len(), "no duplicates across pages");
    let mut expected_sorted = full_paths.clone();
    expected_sorted.sort();
    assert_eq!(dedup, expected_sorted, "pagination == full sorted set");
    assert!(
        paged.windows(2).all(|w| w[0] <= w[1]),
        "keyset order stable"
    );

    // cursor `;`-safe base64
    if let Some(c) = &cursor {
        assert!(!c.contains(';'), "cursor ;-safe: {c}");
    }

    // stability under concurrent insert: insert a row sorted BEFORE current
    // position, then next page keyset still stable (no duplicate of returned).
    let page1 = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("path")),
            ("limit", Value::number(1)),
        ]),
    )
    .expect("page1");
    let first_item = page1.get("items").and_then(Value::as_array).unwrap()[0]
        .get("path")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    let cursor = page1
        .get("next_cursor")
        .and_then(Value::as_str)
        .map(|s| s.to_string());

    // concurrent insert of a row with path sorting before the returned first item
    let inject_db = db_path.clone();
    let output = Command::new(SQLITE3)
        .arg("-batch")
        .arg("-init")
        .arg("/dev/null")
        .arg(&inject_db)
        .arg(
            "INSERT INTO entries(snapshot_id,path,size,mtime,kind,nlink) \
             SELECT MAX(id),'/aaa-zzz-inserted-concurrently',1,1,'file',1 FROM snapshots;",
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut args = vec![
        ("db", Value::string(db_path.to_string_lossy().as_ref())),
        ("sort", Value::string("path")),
        ("limit", Value::number(50)),
    ];
    if let Some(c) = &cursor {
        args.push(("cursor", Value::string(c)));
    }
    let page2 = mcp_call(&mut server, "index_query", Value::obj(args)).expect("page2");
    let page2_paths: Vec<&str> = page2
        .get("items")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|i| i.get("path").and_then(Value::as_str).unwrap())
        .collect();
    assert!(
        !page2_paths.contains(&first_item.as_str()),
        "no re-emit of already-returned item"
    );
    // concurrently inserted row before cursor is not retroactively re-emitted
    assert!(
        !page2_paths.contains(&"/aaa-zzz-inserted-concurrently"),
        "insert before cursor not re-emitted"
    );

    // invalid cursor -> -32602
    let bad = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("cursor", Value::string("not!base64!;")),
        ]),
    );
    assert_eq!(bad, Err(-32602), "invalid cursor -32602");

    // A cursor is bound to the sort that produced it: size_desc cursor is
    // rejected under mtime_desc.
    let size_page = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("size_desc")),
            ("limit", Value::number(1)),
        ]),
    )
    .expect("size_desc page");
    let size_cursor = size_page
        .get("next_cursor")
        .and_then(Value::as_str)
        .expect("cursor from size_desc page")
        .to_string();
    let mismatched = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("mtime_desc")),
            ("cursor", Value::string(&size_cursor)),
        ]),
    );
    assert_eq!(mismatched, Err(-32602), "cursor bound to sort");

    // bad input -> -32602
    let bad = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![("root", Value::string("relative"))]),
    );
    assert_eq!(bad, Err(-32602));
    let bad = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![("root", Value::string("/proc"))]),
    );
    assert_eq!(bad, Err(-32602));
    let bad = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![("root", Value::string("/sys"))]),
    );
    assert_eq!(bad, Err(-32602));
    let bad = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![("root", Value::string("/dev"))]),
    );
    assert_eq!(bad, Err(-32602));
    let bad = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![("db", Value::string("/nonexistent/x.db"))]),
    );
    assert_eq!(bad, Err(-32602));
    let bad = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string("evil")),
        ]),
    );
    assert_eq!(bad, Err(-32602));

    // scan_complete=false snapshot refused unless allow_incomplete
    let incomplete = tmp.path().join("incomplete.json");
    fs::write(
        &incomplete,
        json::to_string(&Value::obj(vec![
            ("root", Value::string("/tmp")),
            ("created_at", Value::number(1)),
            ("entries", Value::arr(vec![])),
            ("total_bytes", Value::number(0)),
            ("scan_complete", Value::boolean(false)),
        ])),
    )
    .unwrap();
    let refused = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(incomplete.to_string_lossy().as_ref()),
            ),
            (
                "db",
                Value::string(tmp.path().join("inc.db").to_string_lossy().as_ref()),
            ),
        ]),
    );
    assert_eq!(refused, Err(-32602));
    let allowed = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(incomplete.to_string_lossy().as_ref()),
            ),
            (
                "db",
                Value::string(tmp.path().join("inc.db").to_string_lossy().as_ref()),
            ),
            ("allow_incomplete", Value::boolean(true)),
        ]),
    );
    assert!(allowed.is_ok(), "allow_incomplete overrides: {allowed:?}");

    // retention: build 6 snapshots, retain=5 default; verify count.
    // (rebuild same db repeatedly)
    for _ in 0..6 {
        mcp_call(
            &mut server,
            "index_build",
            Value::obj(vec![
                (
                    "snapshot_path",
                    Value::string(snapshot_path.to_string_lossy().as_ref()),
                ),
                ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ]),
        )
        .expect("rebuild");
    }
    let snap_count: i64 = sqlite3_query(&db_path, "SELECT COUNT(*) FROM snapshots;")
        .parse()
        .unwrap();
    assert!(
        snap_count <= 5,
        "retain=5 keeps newest 5 per root, got {snap_count}"
    );
    // cascade delete: entries count consistent with snapshot count
    let orphans: i64 = sqlite3_query(
        &db_path,
        "SELECT COUNT(*) FROM entries e WHERE NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.id=e.snapshot_id);",
    ).parse().unwrap();
    assert_eq!(orphans, 0, "cascade delete, no orphans");
}

// ---------------------------------------------------------------------------
// hostile-path corpus (through real sqlite3)
// ---------------------------------------------------------------------------

const HOSTILE: &[&str] = &[
    "'",
    "\"",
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
    ".output /etc/x",
    "x'); DROP TABLE snapshots;--",
    "'; DROP TABLE entries;--",
    "' OR '1'='1",
    "\\",
    "\\'",
    "'%_\"",
    "weird '\".md",
    "a;b\nc\0d",
    ";--\n\0'\"",
    "$(id)",
    "`id`",
    "%_;",
    "COMMIT;",
    "BEGIN;",
];

#[test]
fn hostile_path_corpus_cannot_inject_or_break() {
    let tmp = TempDir::new("hostile");
    let snapshot_path = tmp.path().join("snap.json");
    let db_path = tmp.path().join("index.db");

    let mut entries = Vec::new();
    for (i, hostile) in HOSTILE.iter().enumerate() {
        entries.push(Value::obj(vec![
            ("path", Value::string(hostile)),
            ("size", Value::number(i as i64)),
            ("apparent_size", Value::number(i as i64)),
            ("mtime", Value::number(1_700_000_000 + i as i64)),
            ("kind", Value::string("file")),
            ("nlink", Value::number(1)),
        ]));
    }
    let snapshot = Value::obj(vec![
        ("root", Value::string("/tmp/hostile-root")),
        ("created_at", Value::number(1_700_000_000)),
        ("entries", Value::arr(entries)),
        ("total_bytes", Value::number(0)),
        ("scan_complete", Value::boolean(true)),
    ]);
    fs::write(&snapshot_path, json::to_string(&snapshot)).unwrap();

    let mut server = Server::start();
    let built = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
        ]),
    )
    .expect("index_build hostile");
    assert!(built.get("rows").and_then(Value::as_i64).unwrap() > 0);

    // tables intact (no injection dropped anything)
    let tables = sqlite3_query(
        &db_path,
        "SELECT group_concat(name,',') FROM (SELECT name FROM sqlite_master WHERE type='table' ORDER BY name);",
    );
    assert!(tables.contains("schema_version"), "{tables}");
    assert!(tables.contains("snapshots"), "{tables}");
    assert!(tables.contains("entries"), "{tables}");
    assert_eq!(
        sqlite3_query(&db_path, "SELECT COUNT(*) FROM schema_version;"),
        "1"
    );
    // no extra snapshots injected
    assert_eq!(
        sqlite3_query(&db_path, "SELECT COUNT(*) FROM snapshots;"),
        "1"
    );

    // snapshot row intact
    assert_eq!(
        sqlite3_query(&db_path, "SELECT root FROM snapshots;"),
        "/tmp/hostile-root"
    );

    // hostile paths round-trip where SQLite can represent them; no breakage.
    // query everything back, page through, no panic, no injection.
    let q = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("limit", Value::number(50)),
            ("sort", Value::string("path")),
        ]),
    )
    .expect("query hostile");
    assert!(!q.get("items").and_then(Value::as_array).unwrap().is_empty());

    // hostile path_glob cannot inject
    let g = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("path_glob", Value::string("'; DROP TABLE entries;--")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("hostile glob");
    // either zero matches or the literal hostile path; table still intact
    assert_eq!(
        sqlite3_query(&db_path, "SELECT COUNT(*) FROM snapshots;"),
        "1"
    );
    let _ = g;
    assert!(!tables.is_empty());

    // % and _ are literal in glob semantics (not SQL LIKE wildcards)
    let pct = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("path_glob", Value::string("%")),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("pct glob");
    for item in pct.get("items").and_then(Value::as_array).unwrap() {
        assert_eq!(
            item.get("path").and_then(Value::as_str),
            Some("%"),
            "% is literal in glob, not LIKE wildcard"
        );
    }
}

// ---------------------------------------------------------------------------
// real hostile FILENAMES on disk
// ---------------------------------------------------------------------------

#[test]
fn hostile_filenames_on_disk() {
    let tmp = TempDir::new("names");
    let root = tmp.path().join("tree");
    fs::create_dir_all(&root).unwrap();

    let names = [
        "weird '\".md",
        "semi;colon",
        "dash--dash",
        "pct%under_score",
        "line\nbreak",
        ".parameter",
        "'; DROP TABLE entries;--",
        "dot.db",
        "x.sqlite3",
        "a-kdbx.kdbx",
    ];
    for name in names {
        // skip names that are denied from SCANNING visibility? scanning records everything;
        // but `*.db`/`*.sqlite*`/`*.kdbx` on disk are still scanned (only deny list is for policy paths)
        fs::write(root.join(name), b"x").unwrap();
    }
    // non-UTF-8
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        fs::write(
            root.join(std::ffi::OsString::from_vec(vec![b'n', 0x80, 0x81, b'x'])),
            b"y",
        )
        .unwrap();
    }

    let snapshot_path = tmp.path().join("snap.json");
    let mut server = Server::start();
    let scan = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            (
                "out",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("limit", Value::number(50)),
        ]),
    )
    .expect("scan hostile names");

    let entries = scan
        .get("entries")
        .and_then(Value::as_array)
        .unwrap()
        .to_vec();
    let returned = entries.len();
    assert!(returned >= names.len(), "all hostile names scanned");

    // build index from hostile snapshot; no injection; no break
    let db_path = tmp.path().join("index.db");
    let built = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
        ]),
    )
    .expect("build hostile");
    assert!(built.get("rows").and_then(Value::as_i64).unwrap() >= names.len() as i64);
    assert_eq!(
        sqlite3_query(&db_path, "SELECT COUNT(*) FROM snapshots;"),
        "1"
    );

    // `weird '".md` specifically queryable + glob-escaped
    let w = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("path_glob", Value::string("**/weird '\".md")),
        ]),
    )
    .expect("query weird name");
    assert_eq!(w.get("items").and_then(Value::as_array).unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// maxDepth / exclude / cancellation surface
// ---------------------------------------------------------------------------

#[test]
fn max_depth_exclude_and_bounds() {
    let tmp = TempDir::new("depth");
    let root = tmp.path().join("t");
    fs::create_dir_all(root.join("a").join("b").join("c")).unwrap();
    fs::write(root.join("a").join("x"), b"1").unwrap();
    fs::write(root.join("a").join("b").join("y"), b"1").unwrap();
    fs::write(root.join("a").join("b").join("c").join("z"), b"1").unwrap();

    let mut server = Server::start();

    // max_depth=1: only direct children
    let d1 = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            ("max_depth", Value::number(1)),
            ("limit", Value::number(50)),
        ]),
    )
    .unwrap();
    let paths1: Vec<String> = d1
        .get("entries")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|e| e.get("path").and_then(Value::as_str).unwrap().to_string())
        .collect();
    assert!(
        paths1.iter().all(|p| !p.contains("/b/")),
        "max_depth=1 prunes deeper"
    );
    assert!(
        paths1.iter().any(|p| p.ends_with("/a")),
        "direct child recorded"
    );

    // exclude glob on full path
    let ex = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            (
                "exclude",
                Value::arr(vec![Value::string("**/b"), Value::string("**/b/**")]),
            ),
            ("limit", Value::number(50)),
        ]),
    )
    .unwrap();
    let paths: Vec<String> = ex
        .get("entries")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|e| e.get("path").and_then(Value::as_str).unwrap().to_string())
        .collect();
    assert!(
        paths.iter().all(|p| !p.contains("/b")),
        "excluded subtree pruned"
    );

    // limit clamps; truncated reflects output truncation
    let lim = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            ("limit", Value::number(1)),
        ]),
    )
    .unwrap();
    assert_eq!(
        lim.get("entries").and_then(Value::as_array).unwrap().len(),
        1
    );
    assert_eq!(lim.get("truncated").and_then(Value::as_bool), Some(true));
    assert_eq!(
        lim.get("scan_complete").and_then(Value::as_bool),
        Some(true)
    );

    // bad max_depth
    assert_eq!(
        mcp_call(
            &mut server,
            "scan_disk",
            Value::obj(vec![
                ("root", Value::string(root.to_string_lossy().as_ref())),
                ("max_depth", Value::number(-1)),
            ])
        ),
        Err(-32602)
    );

    // `out` policy: parent must exist; deny list
    let bad_out = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            (
                "out",
                Value::string(
                    tmp.path()
                        .join("nope")
                        .join("snap.json")
                        .to_string_lossy()
                        .as_ref(),
                ),
            ),
        ]),
    );
    assert_eq!(bad_out, Err(-32602), "out parent must exist");
    let denied_out = mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            ("out", Value::string("/etc/snap.json")),
        ]),
    );
    assert_eq!(denied_out, Err(-32602), "out in deny list rejected");
}

#[test]
fn sorts_and_older_than_days() {
    let tmp = TempDir::new("sorts");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    // Distinct sizes AND distinct mtimes: a=(1, now-300), b=(100000, now-200),
    // c=(200000, now-100).
    let now = std::time::SystemTime::now();
    let set_mtime = |path: &Path, secs_ago: u64| {
        let mtime = now - std::time::Duration::from_secs(secs_ago);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(mtime).unwrap();
    };
    fs::write(root.join("a"), vec![0u8; 1]).unwrap();
    fs::write(root.join("b"), vec![0u8; 100_000]).unwrap();
    fs::write(root.join("c"), vec![0u8; 200_000]).unwrap();
    set_mtime(&root.join("a"), 300);
    set_mtime(&root.join("b"), 200);
    set_mtime(&root.join("c"), 100);
    let snapshot_path = tmp.path().join("snap.json");
    let db_path = tmp.path().join("index.db");
    let mut server = Server::start();

    mcp_call(
        &mut server,
        "scan_disk",
        Value::obj(vec![
            ("root", Value::string(root.to_string_lossy().as_ref())),
            (
                "out",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
        ]),
    )
    .unwrap();
    mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(snapshot_path.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
        ]),
    )
    .unwrap();

    let get_paths = |server: &mut Server, sort: &str, extra: Vec<(&str, Value)>| -> Vec<String> {
        let mut args = vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("sort", Value::string(sort)),
            ("kind", Value::string("file")),
            ("limit", Value::number(50)),
        ];
        args.extend(extra);
        let r = mcp_call(server, "index_query", Value::obj(args)).unwrap();
        r.get("items")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|i| i.get("path").and_then(Value::as_str).unwrap().to_string())
            .collect()
    };

    let sizes = |paths: &[String]| -> Vec<String> {
        paths
            .iter()
            .map(|p| p.rsplit('/').next().unwrap().to_string())
            .collect()
    };

    // size_desc / size_asc: allocated size
    let sd = sizes(&get_paths(&mut server, "size_desc", vec![]));
    let sa = sizes(&get_paths(&mut server, "size_asc", vec![]));
    assert_eq!(sd, vec!["c", "b", "a"], "size_desc");
    assert_eq!(sa, vec!["a", "b", "c"], "size_asc");
    let mut rev = sa.clone();
    rev.reverse();
    assert_eq!(sd, rev, "size desc == reverse(asc)");

    // mtime_desc / mtime_asc: c newest, a oldest
    let md = sizes(&get_paths(&mut server, "mtime_desc", vec![]));
    let ma = sizes(&get_paths(&mut server, "mtime_asc", vec![]));
    assert_eq!(md, vec!["c", "b", "a"], "mtime_desc");
    assert_eq!(ma, vec!["a", "b", "c"], "mtime_asc");
    let mut rev = ma.clone();
    rev.reverse();
    assert_eq!(md, rev, "mtime desc == reverse(asc)");

    // path sort
    let p = sizes(&get_paths(&mut server, "path", vec![]));
    let mut sorted = p.clone();
    sorted.sort();
    assert_eq!(p, sorted, "path sort");

    // older_than_days=0 includes mtime < now (all just-created files have mtime <= now; strictly older than now-0...)
    let _ = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("older_than_days", Value::number(0)),
        ]),
    )
    .unwrap();
    // older_than_days huge -> nothing older
    let none = mcp_call(
        &mut server,
        "index_query",
        Value::obj(vec![
            ("db", Value::string(db_path.to_string_lossy().as_ref())),
            ("older_than_days", Value::number(100000)),
        ]),
    )
    .unwrap();
    assert!(
        none.get("items")
            .and_then(Value::as_array)
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// index_build: validation failures never write; retention is per root
// ---------------------------------------------------------------------------

#[test]
fn index_build_validation_forces_no_writes_and_retains_per_root() {
    let tmp = TempDir::new("build");
    let root_a = tmp.path().join("a");
    let root_b = tmp.path().join("b");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    fs::write(root_a.join("f"), b"data").unwrap();
    fs::write(root_b.join("f"), b"data").unwrap();
    let snap = tmp.path().join("snap.json");
    let db = tmp.path().join("index.db");
    let mut server = Server::start();

    let write_snapshot = |created: i64, root: &Path| {
        fs::write(
            &snap,
            json::to_string(&Value::obj(vec![
                ("root", Value::string(&root.to_string_lossy())),
                ("created_at", Value::number(created)),
                (
                    "entries",
                    Value::arr(vec![Value::obj(vec![
                        ("path", Value::string(&root.join("f").to_string_lossy())),
                        ("size", Value::number(4)),
                        ("mtime", Value::number(1)),
                        ("kind", Value::string("file")),
                        ("nlink", Value::number(1)),
                    ])]),
                ),
                ("total_bytes", Value::number(4)),
                ("scan_complete", Value::boolean(true)),
            ])),
        )
        .unwrap();
    };
    let build = |server: &mut Server, extra: Vec<(&str, Value)>| {
        let mut args = vec![
            (
                "snapshot_path",
                Value::string(snap.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db.to_string_lossy().as_ref())),
        ];
        args.extend(extra);
        mcp_call(server, "index_build", Value::obj(args))
    };
    let counts = || -> (i64, i64) {
        (
            sqlite3_query(&db, "SELECT COUNT(*) FROM snapshots;")
                .parse()
                .unwrap(),
            sqlite3_query(&db, "SELECT COUNT(*) FROM entries;")
                .parse()
                .unwrap(),
        )
    };

    // Seed the DB with one snapshot.
    write_snapshot(1, &root_a);
    build(&mut server, vec![]).expect("seed build");
    let before = counts();
    assert_eq!(before, (1, 1));

    // retain 0 / -1 / "x" -> -32602 and no DB change.
    for bad in [Value::number(0), Value::number(-1), Value::string("x")] {
        let out = build(&mut server, vec![("retain", bad)]);
        assert_eq!(out, Err(-32602), "invalid retain must be rejected");
        assert_eq!(counts(), before, "failed retain validation wrote nothing");
    }

    // DB parent /etc -> -32602, nothing created there.
    let etc_db = Path::new("/etc/maintenance-index.db");
    let existed_before = etc_db.exists();
    let denied = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(snap.to_string_lossy().as_ref()),
            ),
            ("db", Value::string("/etc/maintenance-index.db")),
        ]),
    );
    assert_eq!(denied, Err(-32602), "denied db parent");
    assert_eq!(
        etc_db.exists(),
        existed_before,
        "denied build must not create the DB"
    );
    assert_eq!(counts(), before, "denied build wrote nothing");

    // Malformed snapshot (missing root) -> -32602 and no DB change.
    let bad_snap = tmp.path().join("bad.json");
    fs::write(&bad_snap, r#"{"created_at":1,"entries":[]}"#).unwrap();
    let malformed = mcp_call(
        &mut server,
        "index_build",
        Value::obj(vec![
            (
                "snapshot_path",
                Value::string(bad_snap.to_string_lossy().as_ref()),
            ),
            ("db", Value::string(db.to_string_lossy().as_ref())),
        ]),
    );
    assert_eq!(malformed, Err(-32602), "missing root");
    assert_eq!(counts(), before, "malformed snapshot wrote nothing");

    // retain=1 keeps the newest snapshot PER ROOT.
    write_snapshot(1, &root_b);
    build(&mut server, vec![("retain", Value::number(1))]).expect("b@1");
    write_snapshot(2, &root_a);
    build(&mut server, vec![("retain", Value::number(1))]).expect("a@2");
    write_snapshot(2, &root_b);
    build(&mut server, vec![("retain", Value::number(1))]).expect("b@2");
    let kept = sqlite3_query(
        &db,
        "SELECT root || '|' || created_at FROM snapshots ORDER BY root;",
    );
    let kept_lines: Vec<&str> = kept.lines().collect();
    assert_eq!(kept_lines.len(), 2, "one snapshot per root: {kept}");
    assert!(
        kept_lines.iter().all(|line| line.ends_with("|2")),
        "newest per root kept: {kept}"
    );
    assert_eq!(counts().0, 2, "two roots retained");
}
