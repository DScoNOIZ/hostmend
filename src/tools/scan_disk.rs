//! `scan_disk`: recursive filesystem walk (no symlink following) producing a
//! bounded sample plus an optional full snapshot JSON (snapshot schema).
//!
//! ## Non-UTF-8 paths (decided + tested)
//! See [`crate::fsutil`] docs. Lossy UTF-8 `path` + `path_b64` (raw bytes,
//! base64) when not valid UTF-8. Scan always walks everything; `truncated`
//! reflects OUTPUT truncation only; `scan_complete` says the walk finished.
//!
//! ## Cancellation
//! `AtomicBool`, checked between directories and entries; no external cancel
//! source is wired yet (`notifications/cancelled` is accepted and ignored).

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::json::Value;
use crate::rpc::RpcError;
use crate::tools::{Annotations, Tool};

use crate::fsutil::{self, DEFAULT_LIMIT, MAX_LIMIT};

pub const KIND_FILE: &str = "file";
pub const KIND_DIR: &str = "dir";
pub const KIND_SYMLINK: &str = "symlink";
pub const KIND_OTHER: &str = "other";

/// One filesystem object.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Lossy UTF-8 full path.
    pub path: String,
    /// Base64 raw bytes when the path is not valid UTF-8.
    pub path_b64: Option<String>,
    /// Raw bytes for stable ordering.
    pub raw: Vec<u8>,
    /// Allocated size: `st_blocks * 512`.
    pub size: u64,
    /// Apparent size: `st_size`.
    pub apparent_size: u64,
    /// mtime, seconds since epoch (may be negative).
    pub mtime: i64,
    pub kind: &'static str,
    /// Hard-link count (`st_nlink`).
    pub nlink: u64,
}

/// Skipped (e.g. permission-denied directory).
#[derive(Clone, Debug)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// Non-fatal I/O error.
#[derive(Clone, Debug)]
pub struct ScanError {
    pub path: String,
    pub error: String,
}

/// Result of a completed scan.
#[derive(Clone, Debug)]
pub struct ScanResult {
    pub root: String,
    pub entries: Vec<Entry>,
    pub total_bytes: u64,
    pub scan_complete: bool,
    pub skipped: Vec<Skipped>,
    pub errors: Vec<ScanError>,
}

pub struct ScanOptions {
    pub max_depth: Option<usize>,
    pub excludes: Vec<String>,
}

pub fn tool() -> Tool {
    Tool {
        name: "scan_disk",
        description: "Walk a directory tree without following symlinks; record allocated (st_blocks*512) + apparent sizes, mtime, kind, nlink; emit bounded sample + optional full snapshot JSON (snapshot schema).",
        input_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "root",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string(
                                    "Required existing ABSOLUTE directory; canonicalized; /proc /sys /dev + virtual mounts rejected",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "max_depth",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("minimum", Value::number(0)),
                            (
                                "description",
                                Value::string(
                                    "Maximum relative depth of recorded entries (0 = nothing); default unlimited",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "exclude",
                        Value::obj(vec![
                            ("type", Value::string("array")),
                            ("items", Value::obj(vec![("type", Value::string("string"))])),
                            (
                                "description",
                                Value::string(
                                    "Glob strings applied to full path: `*` no `/`, `**` any, `?` one non-`/`",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "out",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string(
                                    "Optional snapshot JSON output path; path policy applies; parent must exist",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "limit",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("minimum", Value::number(0)),
                            ("maximum", Value::number(MAX_LIMIT as i64)),
                            ("default", Value::number(DEFAULT_LIMIT as i64)),
                            (
                                "description",
                                Value::string(
                                    "Bound on RETURNED sample only; scan always walks everything",
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("required", Value::arr(vec![Value::string("root")])),
            ("additionalProperties", Value::boolean(false)),
        ]),
        output_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "snapshot_path",
                        Value::obj(vec![(
                            "type",
                            Value::arr(vec![Value::string("string"), Value::string("null")]),
                        )]),
                    ),
                    (
                        "entries",
                        Value::obj(vec![("type", Value::string("array"))]),
                    ),
                    (
                        "total_bytes",
                        Value::obj(vec![("type", Value::string("integer"))]),
                    ),
                    (
                        "elapsed_ms",
                        Value::obj(vec![("type", Value::string("integer"))]),
                    ),
                    (
                        "truncated",
                        Value::obj(vec![("type", Value::string("boolean"))]),
                    ),
                    (
                        "scan_complete",
                        Value::obj(vec![("type", Value::string("boolean"))]),
                    ),
                    (
                        "skipped",
                        Value::obj(vec![("type", Value::string("array"))]),
                    ),
                    ("errors", Value::obj(vec![("type", Value::string("array"))])),
                ]),
            ),
        ]),
        annotations: Annotations {
            read_only_hint: false, // may write `out` snapshot
            destructive_hint: false,
            idempotent_hint: false,
            open_world_hint: false,
        },
        handler,
    }
}

fn handler(input: &Value) -> Result<Value, RpcError> {
    let started = Instant::now();

    let root_raw = input.get("root").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'root'".to_string())
    })?;
    let root = fsutil::check_scan_root(Path::new(root_raw)).map_err(RpcError::invalid_params)?;

    let max_depth = match input.get("max_depth") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_u64(value, "max_depth")? as usize),
    };

    let excludes = match input.get("exclude") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let pattern = item.as_str().ok_or_else(|| {
                    RpcError::invalid_params("exclude entries must be strings".to_string())
                })?;
                out.push(pattern.to_string());
            }
            out
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "exclude must be an array of strings".to_string(),
            ));
        }
    };

    let limit = match input.get("limit") {
        None | Some(Value::Null) => DEFAULT_LIMIT,
        Some(value) => (parse_u64(value, "limit")? as usize).min(MAX_LIMIT),
    };

    let out_path = match input.get("out") {
        None | Some(Value::Null) => None,
        Some(Value::String(path)) => {
            Some(fsutil::check_out_path(Path::new(path), false).map_err(RpcError::invalid_params)?)
        }
        Some(_) => return Err(RpcError::invalid_params("out must be a string".to_string())),
    };

    let cancel = fsutil::cancel_flag();
    let options = ScanOptions {
        max_depth,
        excludes,
    };
    let result = scan(&root, &options, &cancel);

    let snapshot_path = match &out_path {
        Some(path) => {
            let snapshot = snapshot_json(&result);
            write_atomic(path, snapshot.as_bytes()).map_err(RpcError::internal)?;
            Some(fsutil::lossy(path))
        }
        None => None,
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let total_entries = result.entries.len();
    let sample: Vec<Value> = result.entries.iter().take(limit).map(entry_json).collect();
    let truncated = total_entries > limit;

    let output = Value::obj(vec![
        (
            "snapshot_path",
            snapshot_path
                .as_deref()
                .map(Value::string)
                .unwrap_or(Value::Null),
        ),
        ("entries", Value::arr(sample)),
        (
            "total_bytes",
            Value::number(result.total_bytes.min(i64::MAX as u64) as i64),
        ),
        ("elapsed_ms", Value::number(elapsed_ms as i64)),
        ("truncated", Value::boolean(truncated)),
        ("scan_complete", Value::boolean(result.scan_complete)),
        (
            "skipped",
            Value::arr(
                result
                    .skipped
                    .iter()
                    .map(|s| {
                        Value::obj(vec![
                            ("path", Value::string(&s.path)),
                            ("reason", Value::string(&s.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "errors",
            Value::arr(
                result
                    .errors
                    .iter()
                    .map(|e| {
                        Value::obj(vec![
                            ("path", Value::string(&e.path)),
                            ("error", Value::string(&e.error)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    Ok(output)
}

fn parse_u64(value: &Value, field: &str) -> Result<u64, RpcError> {
    match value {
        Value::Number(raw) => {
            let parsed: i128 = raw.parse().map_err(|_| {
                RpcError::invalid_params(format!(
                    "{field} must be a non-negative integer, got {raw}"
                ))
            })?;
            if parsed < 0 || parsed > i64::MAX as i128 {
                return Err(RpcError::invalid_params(format!(
                    "{field} out of range: {raw}"
                )));
            }
            Ok(parsed as u64)
        }
        _ => Err(RpcError::invalid_params(format!(
            "{field} must be a non-negative integer"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

/// Scan `root`. Never follows symlinks. Deterministic order. `cancel` checked
/// between directories and entries. Permission-denied → `skipped`; other I/O
/// errors → `errors`; neither aborts the walk.
pub fn scan(root: &Path, options: &ScanOptions, cancel: &AtomicBool) -> ScanResult {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let mut complete = true;

    // Iterative DFS with explicit stack. (dir_path, depth)
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    'outer: while let Some((dir, depth)) = stack.pop() {
        if fsutil::cancelled(cancel) {
            complete = false;
            break;
        }

        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                let kind = e.kind();
                let record = Skipped {
                    path: fsutil::lossy(&dir),
                    reason: e.to_string(),
                };
                if kind == std::io::ErrorKind::PermissionDenied {
                    skipped.push(record);
                } else {
                    errors.push(ScanError {
                        path: record.path,
                        error: record.reason,
                    });
                }
                continue;
            }
        };

        // Collect children names; sort for determinism.
        let mut children: Vec<OsString> = Vec::new();
        for child in read_dir {
            match child {
                Ok(entry) => children.push(entry.file_name()),
                Err(e) => {
                    let kind = e.kind();
                    let msg = e.to_string();
                    if kind == std::io::ErrorKind::PermissionDenied {
                        skipped.push(Skipped {
                            path: fsutil::lossy(&dir),
                            reason: msg,
                        });
                    } else {
                        errors.push(ScanError {
                            path: fsutil::lossy(&dir),
                            error: msg,
                        });
                    }
                }
            }
        }
        children.sort_by(|a, b| {
            fsutil::path_bytes(Path::new(a)).cmp(&fsutil::path_bytes(Path::new(b)))
        });

        let child_depth = depth + 1;
        let within_depth = options
            .max_depth
            .map(|max| child_depth <= max)
            .unwrap_or(true);

        for name in children {
            if fsutil::cancelled(cancel) {
                complete = false;
                break 'outer;
            }
            let full = dir.join(&name);
            let raw = fsutil::path_bytes(&full);
            let full_lossy = fsutil::lossy(&full);

            // Exclusion globs on full path; excluded dirs are pruned.
            if options
                .excludes
                .iter()
                .any(|pat| fsutil::glob_match(pat, &full_lossy))
            {
                continue;
            }

            if !within_depth {
                continue;
            }

            // NEVER follow symlinks: symlink_metadata, no descent.
            let metadata = match fs::symlink_metadata(&full) {
                Ok(md) => md,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        skipped.push(Skipped {
                            path: full_lossy.clone(),
                            reason: e.to_string(),
                        });
                    } else {
                        errors.push(ScanError {
                            path: full_lossy.clone(),
                            error: e.to_string(),
                        });
                    }
                    continue;
                }
            };

            let file_type = metadata.file_type();
            let kind = if file_type.is_symlink() {
                KIND_SYMLINK
            } else if file_type.is_dir() {
                KIND_DIR
            } else if file_type.is_file() {
                KIND_FILE
            } else {
                KIND_OTHER
            };

            let (size, apparent_size, nlink, mtime) = stat_sizes(&metadata);

            entries.push(Entry {
                path: full_lossy.clone(),
                path_b64: fsutil::path_b64_if_non_utf8(&full),
                raw,
                size,
                apparent_size,
                mtime,
                kind,
                nlink,
            });

            // Descend into real directories only; symlinks never descended.
            if kind == KIND_DIR {
                let can_descend = options
                    .max_depth
                    .map(|max| child_depth < max)
                    .unwrap_or(true);
                if can_descend {
                    stack.push((full, child_depth));
                }
            }
        }
    }

    entries.sort_by(|a, b| a.raw.cmp(&b.raw));
    let total_bytes = entries.iter().map(|e| e.size).sum();

    ScanResult {
        root: fsutil::lossy(root),
        entries,
        total_bytes,
        scan_complete: complete,
        skipped,
        errors,
    }
}

#[cfg(unix)]
fn stat_sizes(md: &fs::Metadata) -> (u64, u64, u64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        md.blocks().saturating_mul(512),
        md.len(),
        md.nlink(),
        md.mtime(),
    )
}

#[cfg(not(unix))]
fn stat_sizes(md: &fs::Metadata) -> (u64, u64, u64, i64) {
    let len = md.len();
    let blocks = len.div_ceil(512) * 512;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    (blocks, len, 1, mtime)
}

fn entry_json(entry: &Entry) -> Value {
    let mut pairs = vec![
        ("path", Value::string(&entry.path)),
        (
            "size",
            Value::number(entry.size.min(i64::MAX as u64) as i64),
        ),
        (
            "apparent_size",
            Value::number(entry.apparent_size.min(i64::MAX as u64) as i64),
        ),
        ("mtime", Value::number(entry.mtime)),
        ("kind", Value::string(entry.kind)),
        (
            "nlink",
            Value::number(entry.nlink.min(i64::MAX as u64) as i64),
        ),
    ];
    if let Some(b64) = &entry.path_b64 {
        pairs.push(("path_b64", Value::string(b64)));
    }
    Value::obj(pairs)
}

/// Snapshot JSON schema.
pub fn snapshot_json(result: &ScanResult) -> String {
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let value = Value::obj(vec![
        ("root", Value::string(&result.root)),
        ("created_at", Value::number(created_at)),
        (
            "entries",
            Value::arr(result.entries.iter().map(entry_json).collect()),
        ),
        (
            "total_bytes",
            Value::number(result.total_bytes.min(i64::MAX as u64) as i64),
        ),
        ("scan_complete", Value::boolean(result.scan_complete)),
    ]);
    crate::json::to_string(&value)
}

/// Unique temp-name component: pid + nanoseconds + process-local counter.
fn temp_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}.{}.{}", std::process::id(), nanos, seq)
}

/// Write atomically: unique temp file in the same directory (`create_new` =
/// O_EXCL, no clobbering another writer's temp), write all, `sync_all`, rename.
/// On error only our own temp file is removed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("invalid output path: {}", path.to_string_lossy()))?;
    // Keep `.tmp` as the final suffix: `cleanup` risk classification treats
    // `*.tmp` crash leftovers as low-risk. Uniqueness comes from the middle.
    let tmp = path.with_file_name(format!(".{file_name}.{}.tmp", temp_suffix()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("cannot create {}: {e}", tmp.to_string_lossy()))?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp); // only our own temp
        return Err(format!("cannot write {}: {e}", tmp.to_string_lossy()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "cannot rename {} -> {}: {e}",
            tmp.to_string_lossy(),
            path.to_string_lossy()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> TestDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-scan-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&base).expect("create temp dir");
            TestDir(base)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp() {
        let dir = TestDir::new("atomic");
        let target = dir.path().join("snapshot.json");
        write_atomic(&target, br#"{"n":1}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"n":1}"#);
        write_atomic(&target, br#"{"n":2}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"n":2}"#);
        assert_eq!(dir_names(dir.path()), vec!["snapshot.json".to_string()]);
    }

    #[test]
    fn concurrent_write_atomic_never_interleaves() {
        let dir = TestDir::new("concurrent");
        let target = dir.path().join("snapshot.json");
        let mut handles = Vec::new();
        for t in 0..8u8 {
            let target = target.clone();
            handles.push(std::thread::spawn(move || {
                let pad = "x".repeat(128 * 1024);
                let payload = format!("{{\"t\":{t},\"pad\":\"{pad}\"}}");
                write_atomic(&target, payload.as_bytes()).unwrap();
                payload
            }));
        }
        let payloads: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let text = fs::read_to_string(&target).unwrap();
        assert!(
            payloads.contains(&text),
            "final content is exactly one complete write"
        );
        assert!(crate::json::parse(text.as_bytes()).is_ok(), "valid JSON");
        assert_eq!(dir_names(dir.path()), vec!["snapshot.json".to_string()]);
    }

    // ---- scan() on real temp trees ----

    fn write_len(path: &Path, len: usize) {
        fs::write(path, vec![b'x'; len]).unwrap();
    }

    fn run_scan(root: &Path, max_depth: Option<usize>, excludes: Vec<String>) -> ScanResult {
        scan(
            root,
            &ScanOptions {
                max_depth,
                excludes,
            },
            &AtomicBool::new(false),
        )
    }

    fn file_names(result: &ScanResult) -> Vec<String> {
        let mut names: Vec<String> = result
            .entries
            .iter()
            .filter(|e| e.kind == KIND_FILE)
            .map(|e| {
                Path::new(&e.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn scan_records_kinds_sizes_and_order() {
        let dir = TestDir::new("scan-basic");
        fs::create_dir(dir.path().join("sub")).unwrap();
        write_len(&dir.path().join("a.txt"), 100);
        write_len(&dir.path().join("sub/b.txt"), 7);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("sub"), dir.path().join("link")).unwrap();
            fs::hard_link(dir.path().join("a.txt"), dir.path().join("a-hard.txt")).unwrap();
            // A socket is neither file, dir nor symlink -> KIND_OTHER.
            let _socket = std::os::unix::net::UnixListener::bind(dir.path().join("sock")).unwrap();
        }

        let res = run_scan(dir.path(), None, Vec::new());
        assert!(res.scan_complete);
        assert!(res.skipped.is_empty(), "{:?}", res.skipped);
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(res.root, dir.path().to_string_lossy());

        // Sorted by raw bytes.
        let raw: Vec<&Vec<u8>> = res.entries.iter().map(|e| &e.raw).collect();
        let mut sorted = raw.clone();
        sorted.sort();
        assert_eq!(raw, sorted, "entries are raw-byte sorted");

        // total_bytes is the sum of allocated sizes.
        assert_eq!(
            res.total_bytes,
            res.entries.iter().map(|e| e.size).sum::<u64>()
        );
        assert!(res.total_bytes > 0);

        let sub = res
            .entries
            .iter()
            .find(|e| e.path.ends_with("/sub"))
            .expect("sub dir entry");
        assert_eq!(sub.kind, KIND_DIR);

        #[cfg(unix)]
        {
            let link = res
                .entries
                .iter()
                .find(|e| e.path.ends_with("/link"))
                .expect("symlink entry");
            assert_eq!(link.kind, KIND_SYMLINK);
            // Never descended through the symlink.
            assert!(
                !res.entries.iter().any(|e| e.path.contains("/link/")),
                "symlink must not be followed"
            );
            let a = res
                .entries
                .iter()
                .find(|e| e.path.ends_with("/a.txt"))
                .unwrap();
            assert_eq!(a.nlink, 2, "hardlink count is recorded");
            assert_eq!(a.apparent_size, 100);
            let sock = res
                .entries
                .iter()
                .find(|e| e.path.ends_with("/sock"))
                .expect("socket entry");
            assert_eq!(sock.kind, KIND_OTHER);
        }
    }

    #[test]
    fn scan_max_depth_bounds_recorded_entries() {
        let dir = TestDir::new("depth");
        fs::create_dir_all(dir.path().join("sub/deeper")).unwrap();
        write_len(&dir.path().join("a.txt"), 1);
        write_len(&dir.path().join("sub/b.txt"), 1);
        write_len(&dir.path().join("sub/deeper/c.txt"), 1);

        assert!(run_scan(dir.path(), Some(0), Vec::new()).entries.is_empty());
        assert_eq!(
            file_names(&run_scan(dir.path(), Some(1), Vec::new())),
            vec!["a.txt"]
        );
        assert_eq!(
            file_names(&run_scan(dir.path(), Some(2), Vec::new())),
            vec!["a.txt", "b.txt"]
        );
        assert_eq!(
            file_names(&run_scan(dir.path(), None, Vec::new())),
            vec!["a.txt", "b.txt", "c.txt"]
        );
    }

    #[test]
    fn scan_excludes_prune_files_and_dirs() {
        let dir = TestDir::new("excludes");
        fs::create_dir(dir.path().join("sub")).unwrap();
        write_len(&dir.path().join("keep.txt"), 1);
        write_len(&dir.path().join("skip.txt"), 1);
        write_len(&dir.path().join("sub/keep2.txt"), 1);
        write_len(&dir.path().join("sub/skip2.txt"), 1);

        let res = run_scan(dir.path(), None, vec!["**/skip*".to_string()]);
        assert_eq!(file_names(&res), vec!["keep.txt", "keep2.txt"]);

        let res = run_scan(dir.path(), None, vec!["**/sub".to_string()]);
        assert_eq!(file_names(&res), vec!["keep.txt", "skip.txt"]);
        assert!(!res.entries.iter().any(|e| e.path.ends_with("/sub")));
        assert!(!res.entries.iter().any(|e| e.path.contains("/sub/")));
    }

    #[test]
    fn scan_non_utf8_path_carries_b64() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let dir = TestDir::new("nonutf");
            let mut bytes = b"nonutf".to_vec();
            bytes.push(0xff);
            bytes.extend_from_slice(b".bin");
            let name = OsString::from_vec(bytes);
            fs::write(dir.path().join(&name), b"x").unwrap();
            write_len(&dir.path().join("plain.txt"), 1);

            let res = run_scan(dir.path(), None, Vec::new());
            let weird = res
                .entries
                .iter()
                .find(|e| e.path_b64.is_some())
                .expect("non-UTF-8 entry has path_b64");
            assert!(weird.path.contains('\u{FFFD}'));
            assert_eq!(
                crate::base64::decode(weird.path_b64.as_deref().unwrap()).unwrap(),
                weird.raw
            );
            // Valid-UTF-8 entries never carry path_b64.
            let plain = res
                .entries
                .iter()
                .find(|e| e.path.ends_with("plain.txt"))
                .unwrap();
            assert!(plain.path_b64.is_none());
        }
    }

    #[test]
    fn scan_cancel_and_io_errors() {
        let dir = TestDir::new("cancel");
        write_len(&dir.path().join("a.txt"), 1);

        let cancelled = AtomicBool::new(true);
        let res = scan(
            dir.path(),
            &ScanOptions {
                max_depth: None,
                excludes: Vec::new(),
            },
            &cancelled,
        );
        assert!(!res.scan_complete);
        assert!(res.entries.is_empty());

        // Missing root is a recorded non-fatal error, not a panic.
        let res = run_scan(
            Path::new("/nonexistent-maintenance-mcp-root"),
            None,
            Vec::new(),
        );
        assert!(res.scan_complete);
        assert!(res.entries.is_empty());
        assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
        assert!(
            res.errors[0]
                .path
                .contains("nonexistent-maintenance-mcp-root")
        );
    }

    #[test]
    fn scan_unreadable_dir_is_skipped() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = TestDir::new("unreadable");
            let locked = dir.path().join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            // As root the dir stays readable; only assert the skip when the
            // OS actually denies us.
            let denied = fs::read_dir(&locked).is_err();
            let res = run_scan(dir.path(), None, Vec::new());
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            if denied {
                assert!(
                    res.skipped.iter().any(|s| s.path.ends_with("/locked")),
                    "{:?}",
                    res.skipped
                );
            }
        }
    }

    // ---- handler: validation, bounds, snapshot output ----

    #[test]
    fn handler_rejects_invalid_params() {
        let h = tool().handler;
        let dir = TestDir::new("handler-bad");
        let root = dir.path().to_string_lossy().into_owned();

        assert_eq!(h(&Value::obj(vec![])).unwrap_err().code, -32602);
        assert_eq!(
            h(&Value::obj(vec![("root", Value::string("relative"))]))
                .unwrap_err()
                .code,
            -32602
        );
        assert_eq!(
            h(&Value::obj(vec![("root", Value::string("/proc"))]))
                .unwrap_err()
                .code,
            -32602
        );

        let bad = |field: &str, value: Value| {
            h(&Value::obj(vec![
                ("root", Value::string(&root)),
                (field, value),
            ]))
            .unwrap_err()
            .code
        };
        assert_eq!(bad("max_depth", Value::string("x")), -32602);
        assert_eq!(bad("max_depth", Value::number(-1)), -32602);
        assert_eq!(
            bad("max_depth", Value::Number("9223372036854775808".into())),
            -32602
        );
        assert_eq!(bad("exclude", Value::string("*")), -32602);
        assert_eq!(bad("exclude", Value::arr(vec![Value::number(1)])), -32602);
        assert_eq!(bad("limit", Value::string("x")), -32602);
        assert_eq!(bad("out", Value::number(1)), -32602);
        assert_eq!(
            bad(
                "out",
                Value::string(dir.path().join("snap.db").to_str().unwrap())
            ),
            -32602
        );
    }

    #[test]
    fn handler_bounds_sample_and_writes_snapshot() {
        let h = tool().handler;
        let dir = TestDir::new("handler-ok");
        write_len(&dir.path().join("a.txt"), 3);
        write_len(&dir.path().join("b.txt"), 4);
        write_len(&dir.path().join("c.txt"), 5);
        let root = dir.path().to_string_lossy().into_owned();
        let canonical = dir.path().canonicalize().unwrap();
        let out_path = dir.path().join("snap.json");

        let out = h(&Value::obj(vec![
            ("root", Value::string(&root)),
            ("limit", Value::number(1)),
            ("out", Value::string(out_path.to_str().unwrap())),
        ]))
        .expect("scan ok");
        assert_eq!(
            out.get("entries").and_then(Value::as_array).unwrap().len(),
            1
        );
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
        assert_eq!(
            out.get("scan_complete").and_then(Value::as_bool),
            Some(true)
        );
        assert!(out.get("snapshot_path").and_then(Value::as_str).is_some());

        let text = fs::read_to_string(&out_path).unwrap();
        let snap = crate::json::parse(text.as_bytes()).expect("snapshot is JSON");
        assert_eq!(
            snap.get("root").and_then(Value::as_str),
            Some(canonical.to_string_lossy().as_ref())
        );
        assert_eq!(
            snap.get("entries").and_then(Value::as_array).unwrap().len(),
            3
        );
        assert_eq!(
            snap.get("scan_complete").and_then(Value::as_bool),
            Some(true)
        );
        assert!(snap.get("created_at").and_then(Value::as_i64).unwrap() >= 0);
    }

    #[test]
    fn handler_valid_exclude_and_bad_number_text() {
        let h = tool().handler;
        let dir = TestDir::new("handler-exclude");
        write_len(&dir.path().join("keep.txt"), 1);
        write_len(&dir.path().join("skip.txt"), 1);
        let out = h(&Value::obj(vec![
            ("root", Value::string(dir.path().to_str().unwrap())),
            ("exclude", Value::arr(vec![Value::string("**/skip*")])),
        ]))
        .expect("scan ok");
        assert_eq!(
            out.get("entries").and_then(Value::as_array).unwrap().len(),
            1
        );

        // A JSON number token that is not an integer.
        let err = h(&Value::obj(vec![
            ("root", Value::string(dir.path().to_str().unwrap())),
            ("max_depth", Value::Number("x".into())),
        ]))
        .unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("got x"), "{err:?}");
    }

    #[test]
    fn handler_reports_skipped_dirs() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let h = tool().handler;
            let dir = TestDir::new("handler-skip");
            let locked = dir.path().join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let denied = fs::read_dir(&locked).is_err();
            let out = h(&Value::obj(vec![(
                "root",
                Value::string(dir.path().to_str().unwrap()),
            )]));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            let out = out.expect("scan ok");
            if denied {
                let skipped = out.get("skipped").and_then(Value::as_array).unwrap();
                assert_eq!(skipped.len(), 1, "{out:?}");
                assert!(
                    skipped[0]
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap()
                        .ends_with("/locked")
                );
                assert!(skipped[0].get("reason").and_then(Value::as_str).is_some());
            }
        }
    }

    #[test]
    fn handler_clamps_limit_to_max() {
        let h = tool().handler;
        let dir = TestDir::new("handler-clamp");
        for i in 0..(MAX_LIMIT + 5) {
            write_len(&dir.path().join(format!("f{i:03}.txt")), 1);
        }
        let out = h(&Value::obj(vec![
            ("root", Value::string(dir.path().to_str().unwrap())),
            ("limit", Value::number(1000)),
        ]))
        .expect("scan ok");
        assert_eq!(
            out.get("entries").and_then(Value::as_array).unwrap().len(),
            MAX_LIMIT
        );
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn entry_json_shape_and_clamping() {
        let entry = Entry {
            path: "p".into(),
            path_b64: Some("cA==".into()),
            raw: b"p".to_vec(),
            size: u64::MAX,
            apparent_size: 5,
            mtime: -1,
            kind: KIND_FILE,
            nlink: 3,
        };
        let v = entry_json(&entry);
        assert_eq!(v.get("path").and_then(Value::as_str), Some("p"));
        assert_eq!(v.get("size").and_then(Value::as_i64), Some(i64::MAX));
        assert_eq!(v.get("apparent_size").and_then(Value::as_i64), Some(5));
        assert_eq!(v.get("mtime").and_then(Value::as_i64), Some(-1));
        assert_eq!(v.get("kind").and_then(Value::as_str), Some(KIND_FILE));
        assert_eq!(v.get("nlink").and_then(Value::as_i64), Some(3));
        assert_eq!(v.get("path_b64").and_then(Value::as_str), Some("cA=="));

        let plain = Entry {
            path_b64: None,
            ..entry
        };
        assert!(entry_json(&plain).get("path_b64").is_none());
    }

    #[test]
    fn snapshot_json_shape() {
        let result = ScanResult {
            root: "/r".into(),
            entries: vec![Entry {
                path: "/r/f".into(),
                path_b64: None,
                raw: b"/r/f".to_vec(),
                size: 10,
                apparent_size: 10,
                mtime: 0,
                kind: KIND_FILE,
                nlink: 1,
            }],
            total_bytes: u64::MAX,
            scan_complete: false,
            skipped: Vec::new(),
            errors: Vec::new(),
        };
        let text = snapshot_json(&result);
        let v = crate::json::parse(text.as_bytes()).expect("valid JSON");
        assert_eq!(v.get("root").and_then(Value::as_str), Some("/r"));
        assert_eq!(v.get("total_bytes").and_then(Value::as_i64), Some(i64::MAX));
        assert_eq!(v.get("scan_complete").and_then(Value::as_bool), Some(false));
        assert_eq!(v.get("entries").and_then(Value::as_array).unwrap().len(), 1);
        assert!(v.get("created_at").and_then(Value::as_i64).is_some());
    }

    #[test]
    fn write_atomic_error_paths_leave_no_temp() {
        let dir = TestDir::new("atomic-err");
        let err = write_atomic(&dir.path().join("missing/out.json"), b"x").unwrap_err();
        assert!(err.contains("cannot create"), "{err}");
        assert!(dir_names(dir.path()).is_empty());

        let err = write_atomic(Path::new("/"), b"x").unwrap_err();
        assert!(err.contains("invalid output path"), "{err}");

        // Rename onto an existing directory fails; our temp file is removed.
        let target = dir.path().join("existing-dir");
        fs::create_dir(&target).unwrap();
        let err = write_atomic(&target, b"x").unwrap_err();
        assert!(err.contains("cannot rename"), "{err}");
        assert_eq!(dir_names(dir.path()), vec!["existing-dir".to_string()]);
    }
}
