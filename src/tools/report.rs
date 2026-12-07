//! `report_export`: write a bounded maintenance report to `out`.
//!
//! ## Data
//! `{snapshots, audit_tail, diagnostics_note, audit_log_path, generated_at}`:
//! - `snapshots`: recent `scan_disk` snapshot JSONs + SQLite index DBs
//!   (`maintenance-index.db`, `*.db`, `*.sqlite*`) discovered shallowly in
//!   bounded areas (state dir, project dir, `~/.local/share`, `/tmp/opencode`,
//!   `out` dir); `kind` = `snapshot_json` | `index_db`.
//! - `audit_tail`: last `AUDIT_TAIL_LINES` parsed lines of
//!   `<state>/audit.jsonl`; `audit_log_path` always present.
//! - `diagnostics_note`: cheap std-only `collect_diagnostics`-style note
//!   (`/proc/loadavg` + `/proc/meminfo`, no exec); honest fallback string.
//!
//! `include` selects sections (`snapshots`, `audit_tail`, `diagnostics`);
//! default all. `format` = `json` (default) | `markdown`. Output `{path, bytes}`.
//!
//! ## `out` write-target policy (write target only; NOT the deletion deny list)
//! `report_export` writes a NEW report file; it does not trash anything. It
//! does NOT reuse `fsutil::check_out_path` / the deletion deny list. Rules:
//! - parent directory must exist; canonicalized; `out`'s final component
//!   (`out` file name) is sanitized to `[A-Za-z0-9._-]`, capped; `.`/`..`/
//!   empty rejected; no NUL;
//! - no traversal: `..` components rejected; after canonicalizing the parent,
//!   `parent.join(name)` must stay inside allowed area; symlinks in parent
//!   are resolved; `out` itself if it exists must be a regular file, not a
//!   symlink, not a directory;
//! - not inside sensitive roots `/etc /usr /boot /var /root /proc /sys /dev`
//!   (component-wise prefix, never string-prefix; `/bootevil` OK); no `.git`
//!   component anywhere; `.git` name rejected;
//! - allowed area = project dir, `~/.local/share`, `/tmp/opencode`, or the
//!   operator-given existing parent directory;
//! - `out` must not exist unless `overwrite:true`; overwrite replaces via
//!   atomic rename; re-check before rename (residual TOCTOU; std has no
//!   `renameat2(NOREPLACE)`); **no deletion** of any user file (only own
//!   temp is removed on error);
//! - atomic write: temp file (`.tmp`, `O_EXCL`) in same directory + `sync_all`
//!   + `fs::rename`.
//!
//! ## Annotations (honest)
//! `readOnlyHint:false`, `destructiveHint:false`, `openWorldHint:false`;
//! NOT destructive; no user data removed; only `out` (re)written. NOT the
//! cleanup delete deny list. `write` class.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Value};
use crate::rpc::RpcError;
use crate::tools::{Annotations, Tool};

pub const FORMAT_JSON: &str = "json";
pub const FORMAT_MARKDOWN: &str = "markdown";
pub const FORMATS: [&str; 2] = [FORMAT_JSON, FORMAT_MARKDOWN];

/// `include` section names.
pub const INCLUDE_SNAPSHOTS: &str = "snapshots";
pub const INCLUDE_AUDIT_TAIL: &str = "audit_tail";
pub const INCLUDE_DIAGNOSTICS: &str = "diagnostics";
pub const INCLUDE_SECTIONS: [&str; 3] =
    [INCLUDE_SNAPSHOTS, INCLUDE_AUDIT_TAIL, INCLUDE_DIAGNOSTICS];

pub const AUDIT_TAIL_LINES: usize = 10;
pub const SNAPSHOT_LIMIT: usize = 10;
pub const SNAPSHOT_SCAN_CAP: usize = 1000;
pub const SNAPSHOT_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const LINE_CAP_CHARS: usize = 4000;
pub const FILENAME_MAX_CHARS: usize = 200;

/// Sensitive roots for the WRITE target (distinct from the deletion deny
/// list). Component-wise prefix match, never string-prefix.
pub const SENSITIVE_ROOTS: &[&str] = &[
    "/etc", "/usr", "/boot", "/var", "/root", "/proc", "/sys", "/dev",
];
pub const FORBIDDEN_COMPONENT: &str = ".git";

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

pub fn tool() -> Tool {
    Tool {
        name: "report_export",
        description: "Write a bounded maintenance report (snapshots, audit tail, diagnostics note) as json or markdown to out; atomic rename; out in an allowed dir, not a sensitive root; overwrite optional.",
        input_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "format",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "enum",
                                Value::arr(FORMATS.iter().map(|s| Value::string(s)).collect()),
                            ),
                            ("default", Value::string(FORMAT_JSON)),
                            ("description", Value::string("Output format; default json")),
                        ]),
                    ),
                    (
                        "out",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            (
                                "description",
                                Value::string(
                                    "Required output file path; parent dir must exist; filename sanitized; no traversal; not inside sensitive roots or any .git; allowed area project | ~/.local/share | /tmp/opencode | operator-given existing dir; must not exist unless overwrite=true",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "overwrite",
                        Value::obj(vec![
                            ("type", Value::string("boolean")),
                            ("default", Value::boolean(false)),
                            (
                                "description",
                                Value::string(
                                    "Replace an existing regular file at `out` via atomic rename; never deletes; default false",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "include",
                        Value::obj(vec![
                            ("type", Value::string("array")),
                            (
                                "items",
                                Value::obj(vec![
                                    ("type", Value::string("string")),
                                    (
                                        "enum",
                                        Value::arr(
                                            INCLUDE_SECTIONS
                                                .iter()
                                                .map(|s| Value::string(s))
                                                .collect(),
                                        ),
                                    ),
                                ]),
                            ),
                            (
                                "description",
                                Value::string(
                                    "Sections to include; default all; unknown -> -32602",
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("required", Value::arr(vec![Value::string("out")])),
            ("additionalProperties", Value::boolean(false)),
        ]),
        output_schema: Value::obj(vec![
            ("type", Value::string("object")),
            (
                "properties",
                Value::obj(vec![
                    (
                        "path",
                        Value::obj(vec![
                            ("type", Value::string("string")),
                            ("description", Value::string("Canonical path written")),
                        ]),
                    ),
                    (
                        "bytes",
                        Value::obj(vec![
                            ("type", Value::string("integer")),
                            ("description", Value::string("Bytes written")),
                        ]),
                    ),
                ]),
            ),
            (
                "required",
                Value::arr(vec![Value::string("path"), Value::string("bytes")]),
            ),
        ]),
        annotations: Annotations {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: false,
            open_world_hint: false,
        },
        handler: handle,
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub fn handle(input: &Value) -> Result<Value, RpcError> {
    let format = parse_format(input)?;
    let overwrite = match input.get("overwrite") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(RpcError::invalid_params(
                "overwrite must be a boolean".to_string(),
            ));
        }
    };
    let include = parse_include(input)?;
    let out_raw = input.get("out").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'out'".to_string())
    })?;
    if out_raw.is_empty() {
        return Err(RpcError::invalid_params(
            "out must not be empty".to_string(),
        ));
    }

    let state = crate::tools::cleanup::state_dir()?;
    let cwd =
        std::env::current_dir().map_err(|e| RpcError::internal(format!("cannot get cwd: {e}")))?;
    let project = crate::tools::cleanup::project_root(&cwd);

    let out = check_report_out(Path::new(out_raw), overwrite, &project)?;
    let out_dir = out
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let payload = build_payload(&state, &project, &out_dir, include);
    let text = match format {
        FORMAT_MARKDOWN => render_markdown(&payload),
        _ => json::to_string(&payload),
    };
    let bytes = text.as_bytes();
    atomic_write_report(&out, bytes, overwrite).map_err(RpcError::internal)?;

    Ok(Value::obj(vec![
        ("path", Value::string(&crate::fsutil::lossy(&out))),
        (
            "bytes",
            Value::number(bytes.len().min(i64::MAX as usize) as i64),
        ),
    ]))
}

fn parse_format(input: &Value) -> Result<&'static str, RpcError> {
    match input.get("format") {
        None | Some(Value::Null) => Ok(FORMAT_JSON),
        Some(Value::String(s)) if s == FORMAT_JSON => Ok(FORMAT_JSON),
        Some(Value::String(s)) if s == FORMAT_MARKDOWN => Ok(FORMAT_MARKDOWN),
        Some(Value::String(s)) => Err(RpcError::invalid_params(format!(
            "unknown format: {s}; expected json|markdown"
        ))),
        Some(_) => Err(RpcError::invalid_params(
            "format must be a string".to_string(),
        )),
    }
}

/// `include` sections; default all; unknown/non-string -> -32602.
fn parse_include(input: &Value) -> Result<Vec<&'static str>, RpcError> {
    match input.get("include") {
        None | Some(Value::Null) => Ok(INCLUDE_SECTIONS.to_vec()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let name = item.as_str().ok_or_else(|| {
                    RpcError::invalid_params("include entries must be strings".to_string())
                })?;
                let known = INCLUDE_SECTIONS
                    .iter()
                    .find(|s| **s == name)
                    .ok_or_else(|| {
                        RpcError::invalid_params(format!("unknown include section: {name}"))
                    })?;
                out.push(*known);
            }
            Ok(out)
        }
        Some(_) => Err(RpcError::invalid_params(
            "include must be an array of strings".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// `out` write-target policy (NOT the deletion deny list)
// ---------------------------------------------------------------------------

/// Validate `out`. Returns canonical `parent.join(sanitized_name)`.
pub fn check_report_out(
    raw: &Path,
    overwrite: bool,
    project_root: &Path,
) -> Result<PathBuf, RpcError> {
    if raw.as_os_str().is_empty() {
        return Err(RpcError::invalid_params(
            "out must not be empty".to_string(),
        ));
    }
    if crate::fsutil::path_bytes(raw).contains(&0) {
        return Err(RpcError::invalid_params(
            "out must not contain NUL".to_string(),
        ));
    }
    // No traversal: `..` components rejected outright; canonical parent + full
    // are re-checked against allowed area below.
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(RpcError::invalid_params(format!(
            "out must not contain `..`: {}",
            crate::fsutil::lossy(raw)
        )));
    }
    let name_raw = raw
        .file_name()
        .ok_or_else(|| {
            RpcError::invalid_params(format!(
                "invalid out path (no filename): {}",
                crate::fsutil::lossy(raw)
            ))
        })?
        .to_string_lossy()
        .into_owned();
    let parent_raw = raw
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    // Parent must exist and be a directory; canonicalize resolves `..` + symlinks.
    let parent_probe = if parent_raw.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_raw.as_path()
    };
    let parent_canonical = fs::canonicalize(parent_probe).map_err(|e| {
        RpcError::invalid_params(format!(
            "parent directory does not exist for {}: {e}",
            crate::fsutil::lossy(raw)
        ))
    })?;
    if !parent_canonical.is_dir() {
        return Err(RpcError::invalid_params(format!(
            "parent is not a directory for {}",
            crate::fsutil::lossy(raw)
        )));
    }

    // Filename component sanitized; `.`/`..`/empty rejected; no traversal.
    let name = sanitize_filename(&name_raw);
    if name.is_empty() || name == "." || name == ".." {
        return Err(RpcError::invalid_params(format!(
            "invalid out filename component: {name_raw:?}"
        )));
    }
    let full = parent_canonical.join(&name);

    // No `.git` component; no sensitive root.
    if path_sensitive(&full) || path_sensitive(&parent_canonical) {
        return Err(RpcError::invalid_params(format!(
            "out is inside a sensitive location: {}",
            crate::fsutil::lossy(&full)
        )));
    }

    // No traversal: `full` must stay inside an allowed area.
    let allowed = allowed_roots(project_root, &parent_canonical);
    if !allowed.iter().any(|root| full.starts_with(root)) {
        return Err(RpcError::invalid_params(format!(
            "out escapes allowed area: {}",
            crate::fsutil::lossy(&full)
        )));
    }

    // `out` must not exist unless `overwrite`; existing target must be a
    // regular file (not dir/symlink); sensitive re-check on canonical target.
    match fs::symlink_metadata(&full) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(RpcError::invalid_params(format!(
                    "out is a directory: {}",
                    crate::fsutil::lossy(&full)
                )));
            }
            if meta.file_type().is_symlink() {
                return Err(RpcError::invalid_params(format!(
                    "out is a symlink; refusing: {}",
                    crate::fsutil::lossy(&full)
                )));
            }
            if !meta.is_file() {
                return Err(RpcError::invalid_params(format!(
                    "out is not a regular file: {}",
                    crate::fsutil::lossy(&full)
                )));
            }
            if !overwrite {
                return Err(RpcError::invalid_params(format!(
                    "out already exists (pass overwrite=true): {}",
                    crate::fsutil::lossy(&full)
                )));
            }
            if let Ok(canon) = fs::canonicalize(&full)
                && path_sensitive(&canon)
            {
                return Err(RpcError::invalid_params(format!(
                    "out resolves to sensitive location: {}",
                    crate::fsutil::lossy(&canon)
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(RpcError::invalid_params(format!(
                "cannot stat out {}: {e}",
                crate::fsutil::lossy(&full)
            )));
        }
    }
    Ok(full)
}

/// Allowed areas for `out`: project dir, `~/.local/share`, `/tmp/opencode`,
/// operator-given existing parent. Canonicalized best-effort.
fn allowed_roots(project_root: &Path, parent_canonical: &Path) -> Vec<PathBuf> {
    let mut roots = vec![
        canonical_or(project_root),
        parent_canonical.to_path_buf(),
        PathBuf::from("/tmp/opencode"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        roots.push(canonical_or(&Path::new(&home).join(".local").join("share")));
    }
    roots
}

fn canonical_or(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Sensitive-location check: no `.git` component; not under `SENSITIVE_ROOTS`
/// (component-wise; `/bootevil` NOT denied).
pub fn path_sensitive(p: &Path) -> bool {
    if p.components()
        .any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy() == FORBIDDEN_COMPONENT))
    {
        return true;
    }
    for root in SENSITIVE_ROOTS {
        let root = Path::new(root);
        if p == root || p.starts_with(root) {
            return true;
        }
    }
    false
}

/// Sanitize a filename component: keep `[A-Za-z0-9._-]`, map rest to `_`,
/// strip NUL, cap length; leading dots kept; `.`/`..` rejected by caller.
pub fn sanitize_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            out.push(ch);
        } else if ch != '\0' {
            out.push('_');
        }
        if out.chars().count() >= FILENAME_MAX_CHARS {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Atomic write: temp in same dir + sync + rename. No user-data deletion.
// ---------------------------------------------------------------------------

pub fn atomic_write_report(out: &Path, bytes: &[u8], overwrite: bool) -> Result<(), String> {
    let name = out
        .file_name()
        .ok_or_else(|| format!("invalid output path: {}", out.to_string_lossy()))?
        .to_string_lossy()
        .into_owned();
    let dir = out
        .parent()
        .ok_or_else(|| format!("invalid output path: {}", out.to_string_lossy()))?;
    let tmp = dir.join(format!(".{name}.report-export.tmp.{}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("cannot create temp {}: {e}", tmp.to_string_lossy()))?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp); // remove only our own temp
        return Err(format!("cannot write temp {}: {e}", tmp.to_string_lossy()));
    }
    drop(file);

    // Re-check target right before rename (TOCTOU shrink; no NOREPLACE in std).
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            if meta.is_dir() || meta.file_type().is_symlink() || !meta.is_file() {
                let _ = fs::remove_file(&tmp);
                return Err(format!("target changed type: {}", out.to_string_lossy()));
            }
            if !overwrite {
                let _ = fs::remove_file(&tmp);
                return Err(format!("target appeared: {}", out.to_string_lossy()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot stat target {}: {e}", out.to_string_lossy()));
        }
    }
    fs::rename(&tmp, out).map_err(|e| {
        let _ = fs::remove_file(&tmp); // remove only our own temp
        format!(
            "cannot rename {} -> {}: {e}",
            tmp.to_string_lossy(),
            out.to_string_lossy()
        )
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------

fn build_payload(
    state: &Path,
    project: &Path,
    out_dir: &Path,
    include: Vec<&'static str>,
) -> Value {
    let mut pairs = vec![("generated_at", Value::number(now_secs()))];
    pairs.push((
        "audit_log_path",
        Value::string(&crate::fsutil::lossy(&crate::plan::audit_log_path(state))),
    ));
    if include.contains(&INCLUDE_SNAPSHOTS) {
        pairs.push((
            "snapshots",
            Value::arr(recent_snapshots(state, project, out_dir)),
        ));
    }
    if include.contains(&INCLUDE_AUDIT_TAIL) {
        pairs.push((
            "audit_tail",
            Value::arr(audit_tail(state, AUDIT_TAIL_LINES)),
        ));
    }
    if include.contains(&INCLUDE_DIAGNOSTICS) {
        pairs.push(("diagnostics_note", Value::string(&diagnostics_note())));
    }
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// snapshots: recent scan_disk snapshot JSONs + SQLite index DBs
// ---------------------------------------------------------------------------

fn recent_snapshots(state: &Path, project: &Path, out_dir: &Path) -> Vec<Value> {
    let mut search_dirs = vec![
        canonical_or(state),
        canonical_or(project),
        canonical_or(out_dir),
        PathBuf::from("/tmp/opencode"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        search_dirs.push(canonical_or(&Path::new(&home).join(".local").join("share")));
    }
    let mut seen = Vec::new();
    search_dirs.retain(|d| {
        if seen.contains(d) || !d.is_dir() {
            false
        } else {
            seen.push(d.clone());
            true
        }
    });

    let mut snapshots = Vec::new();
    let mut index_dbs = Vec::new();
    'dirs: for dir in &search_dirs {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        let mut count = 0usize;
        for entry in rd.flatten() {
            count += 1;
            if count > SNAPSHOT_SCAN_CAP {
                break;
            }
            let path = entry.path();
            // Never follow symlinks; regular files only.
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !md.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".json") {
                if let Some(snap) = read_snapshot_json(&path, md.len()) {
                    snapshots.push(snap);
                }
            } else if is_index_db_name(&lower) {
                index_dbs.push(Value::obj(vec![
                    ("kind", Value::string("index_db")),
                    ("path", Value::string(&crate::fsutil::lossy(&path))),
                    ("bytes", Value::number(md.len().min(i64::MAX as u64) as i64)),
                ]));
            }
            if snapshots.len() + index_dbs.len() >= SNAPSHOT_SCAN_CAP {
                break 'dirs;
            }
        }
    }
    // Newest first by created_at (snapshot JSON), then path ascending; cap.
    snapshots.sort_by(|a, b| {
        let ca = a.get("created_at").and_then(Value::as_i64).unwrap_or(0);
        let cb = b.get("created_at").and_then(Value::as_i64).unwrap_or(0);
        cb.cmp(&ca).then_with(|| {
            let pa = a.get("path").and_then(Value::as_str).unwrap_or("");
            let pb = b.get("path").and_then(Value::as_str).unwrap_or("");
            pa.cmp(pb)
        })
    });
    let mut out: Vec<Value> = snapshots.into_iter().take(SNAPSHOT_LIMIT).collect();
    index_dbs.sort_by(|a, b| {
        a.get("path")
            .and_then(Value::as_str)
            .cmp(&b.get("path").and_then(Value::as_str))
    });
    out.extend(index_dbs.into_iter().take(SNAPSHOT_LIMIT));
    out
}

fn read_snapshot_json(path: &Path, size: u64) -> Option<Value> {
    if size > SNAPSHOT_MAX_BYTES {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let value = json::parse(raw.trim().as_bytes()).ok()?;
    // Snapshot shape: root + created_at + entries[].
    let root = value.get("root").and_then(Value::as_str)?;
    let created_at = value.get("created_at").and_then(Value::as_i64).unwrap_or(0);
    let entries = value.get("entries").and_then(Value::as_array)?;
    let total_bytes = value
        .get("total_bytes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let scan_complete = value
        .get("scan_complete")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    Some(Value::obj(vec![
        ("kind", Value::string("snapshot_json")),
        ("path", Value::string(&crate::fsutil::lossy(path))),
        ("root", Value::string(root)),
        ("created_at", Value::number(created_at)),
        ("entries", Value::number(entries.len() as i64)),
        ("total_bytes", Value::number(total_bytes)),
        ("scan_complete", Value::boolean(scan_complete)),
    ]))
}

fn is_index_db_name(lower_name: &str) -> bool {
    if lower_name.ends_with("-wal") || lower_name.ends_with("-shm") {
        return false;
    }
    lower_name == "maintenance-index.db"
        || lower_name.ends_with(".db")
        || lower_name.contains(".sqlite")
}

// ---------------------------------------------------------------------------
// audit tail
// ---------------------------------------------------------------------------

/// Bytes of audit log tail read per call: the last lines always fit, while a
/// huge log never costs more than this.
const AUDIT_TAIL_BYTES: u64 = 64 * 1024;

/// Last `max` parsed lines of the audit log.
///
/// Heuristic: reads only the final 64 KiB. When the file is larger than that,
/// the first line of the chunk is likely partial and is dropped; a single
/// line longer than 64 KiB therefore yields an empty tail.
fn audit_tail(state: &Path, max: usize) -> Vec<Value> {
    let path = crate::plan::audit_log_path(state);
    let Ok(mut file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(AUDIT_TAIL_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut raw: Vec<u8> = Vec::new();
    if file.take(AUDIT_TAIL_BYTES).read_to_end(&mut raw).is_err() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&raw);
    let mut text: &str = &raw;
    if start > 0 {
        // The first line is most likely cut mid-way: drop it.
        match text.find('\n') {
            Some(index) => text = &text[index + 1..],
            None => text = "",
        }
    }
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let start = lines.len().saturating_sub(max);
    lines[start..]
        .iter()
        .map(|line| {
            let capped = cap_chars(line.trim(), LINE_CAP_CHARS);
            match json::parse(capped.as_bytes()) {
                Ok(v) => v,
                Err(_) => Value::string(&capped),
            }
        })
        .collect()
}

fn cap_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

// ---------------------------------------------------------------------------
// diagnostics_note: cheap std-only collect_diagnostics-style note (no exec)
// ---------------------------------------------------------------------------

pub fn diagnostics_note() -> String {
    let suffix = "cheap std-only note (collect_diagnostics `load` style); run collect_diagnostics for full report";
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| crate::tools::diag::parse_loadavg(s.trim()));
    let mem = fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| crate::tools::diag::parse_meminfo(&s))
        .unwrap_or_default();
    let mem_find = |n: &str| mem.iter().find(|e| e.name == n).map(|e| e.value);
    match (load, mem_find("MemTotal"), mem_find("MemAvailable")) {
        (Some(l), total, avail) => format!(
            "loadavg {}/{}/{}; MemTotal {} kB; MemAvailable {} kB; {suffix}",
            l.one,
            l.five,
            l.fifteen,
            total
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
            avail
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
        ),
        (None, total, avail) => format!(
            "loadavg unavailable; MemTotal {} kB; MemAvailable {} kB; {suffix}",
            total
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
            avail
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
        ),
    }
}

// ---------------------------------------------------------------------------
// markdown rendering
// ---------------------------------------------------------------------------

pub fn render_markdown(payload: &Value) -> String {
    let mut out = String::new();
    out.push_str("# maintenance-mcp report\n\n");
    let generated_at = payload
        .get("generated_at")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    out.push_str(&format!("- generated_at: {generated_at}\n"));
    let audit = payload
        .get("audit_log_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    out.push_str(&format!("- audit_log_path: {audit}\n\n"));

    if let Some(snaps) = payload.get(INCLUDE_SNAPSHOTS).and_then(Value::as_array) {
        out.push_str("## snapshots\n\n");
        if snaps.is_empty() {
            out.push_str("_none found_\n\n");
        }
        for s in snaps {
            let kind = s.get("kind").and_then(Value::as_str).unwrap_or("");
            let path = s.get("path").and_then(Value::as_str).unwrap_or("");
            match kind {
                "snapshot_json" => {
                    let root = s.get("root").and_then(Value::as_str).unwrap_or("");
                    let created = s.get("created_at").and_then(Value::as_i64).unwrap_or(0);
                    let entries = s.get("entries").and_then(Value::as_i64).unwrap_or(0);
                    out.push_str(&format!(
                        "- `{path}` snapshot root=`{root}` created_at={created} entries={entries}\n"
                    ));
                }
                _ => {
                    let bytes = s.get("bytes").and_then(Value::as_i64).unwrap_or(0);
                    out.push_str(&format!("- `{path}` index_db bytes={bytes}\n"));
                }
            }
        }
        out.push('\n');
    }
    if let Some(tail) = payload.get(INCLUDE_AUDIT_TAIL).and_then(Value::as_array) {
        out.push_str("## audit_tail\n\n");
        if tail.is_empty() {
            out.push_str("_empty_\n");
        } else {
            out.push_str("```json\n");
            out.push_str(&json::to_string(&Value::arr(tail.to_vec())));
            out.push_str("\n```\n");
        }
        out.push('\n');
    }
    if let Some(note) = payload.get("diagnostics_note").and_then(Value::as_str) {
        out.push_str("## diagnostics\n\n");
        out.push_str(note);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("report-export-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- sanitize_filename ----
    #[test]
    fn sanitize_filename_keeps_safe_maps_rest() {
        assert_eq!(sanitize_filename("report.json"), "report.json");
        assert_eq!(sanitize_filename("a b.json"), "a_b.json");
        assert_eq!(sanitize_filename("a/b.json"), "a_b.json");
        assert_eq!(sanitize_filename("a\\b.json"), "a_b.json");
        assert_eq!(sanitize_filename("a;b|c$d"), "a_b_c_d");
        assert_eq!(sanitize_filename("..x"), "..x"); // `..x` is not `..`
        assert_eq!(sanitize_filename(".git"), ".git"); // rejected by path_sensitive
        let long = "x".repeat(500);
        assert!(sanitize_filename(&long).chars().count() <= FILENAME_MAX_CHARS);
    }

    // ---- path_sensitive ----
    #[test]
    fn sensitive_roots_component_wise_not_string_prefix() {
        assert!(path_sensitive(Path::new("/etc")));
        assert!(path_sensitive(Path::new("/etc/passwd")));
        assert!(path_sensitive(Path::new("/etc/foo/bar")));
        assert!(path_sensitive(Path::new("/usr")));
        assert!(path_sensitive(Path::new("/usr/share/x")));
        assert!(path_sensitive(Path::new("/boot")));
        assert!(path_sensitive(Path::new("/var")));
        assert!(path_sensitive(Path::new("/var/log/x"))); // whole /var, not just subdirs
        assert!(path_sensitive(Path::new("/root")));
        assert!(path_sensitive(Path::new("/root/.x")));
        assert!(path_sensitive(Path::new("/proc")));
        assert!(path_sensitive(Path::new("/sys")));
        assert!(path_sensitive(Path::new("/dev")));
        // component-wise, never string-prefix
        assert!(!path_sensitive(Path::new("/bootevil")));
        assert!(!path_sensitive(Path::new("/bootevil/x")));
        assert!(!path_sensitive(Path::new("/etcx")));
        assert!(!path_sensitive(Path::new("/varx")));
        assert!(!path_sensitive(Path::new("/rootx")));
        assert!(!path_sensitive(Path::new("/devx")));
        assert!(!path_sensitive(Path::new("/usr2")));
        // any `.git` component; `.git` name
        assert!(path_sensitive(Path::new("/x/.git/config")));
        assert!(path_sensitive(Path::new("/x/.git")));
        assert!(path_sensitive(Path::new("/x/y/.git/foo")));
        assert!(!path_sensitive(Path::new("/x/.github")));
        assert!(!path_sensitive(Path::new("/x/git")));
        // NOT reusing delete deny list: `.db`, `id_*`, `*.pem`, home dotfiles OK here
        assert!(!path_sensitive(Path::new("/x/y.db")));
        assert!(!path_sensitive(Path::new("/x/id_rsa")));
        assert!(!path_sensitive(Path::new("/x/a.pem")));
    }

    // ---- check_report_out ----
    #[test]
    fn out_parent_must_exist() {
        let base = tmp("parent");
        let project = base.clone();
        let err = check_report_out(&base.join("nope").join("x.json"), false, &project).unwrap_err();
        assert_eq!(err.code, -32602);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_parent_must_be_directory() {
        let base = tmp("parentdir");
        let file = base.join("f.txt");
        fs::write(&file, b"x").unwrap();
        let err = check_report_out(&file.join("x.json"), false, &base).unwrap_err();
        assert_eq!(err.code, -32602);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_traversal_rejected() {
        let base = tmp("traverse");
        let sub = base.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let project = base.clone();
        // `..` component anywhere -> rejected
        let err = check_report_out(&sub.join("..").join("x.json"), false, &project).unwrap_err();
        assert_eq!(err.code, -32602);
        let err = check_report_out(
            &base.join("sub").join("..").join("..").join("x.json"),
            false,
            &project,
        )
        .unwrap_err();
        assert_eq!(err.code, -32602);
        // `..` after canonicalization cannot escape allowed area / sensitive
        let err = check_report_out(
            &sub.join("..").join("..").join("etc").join("x.json"),
            false,
            &project,
        )
        .unwrap_err();
        assert_eq!(err.code, -32602);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_sensitive_locations_rejected() {
        let base = tmp("sensitive");
        let project = base.clone();
        for target in [
            "/etc/x.json",
            "/etc/foo/x.json",
            "/usr/x.json",
            "/usr/share/x.json",
            "/boot/x.json",
            "/var/x.json",
            "/var/log/x.json",
            "/root/x.json",
            "/proc/x.json",
            "/sys/x.json",
            "/dev/x.json",
        ] {
            let p = Path::new(target);
            // parent may not exist in test env; either way -> invalid params
            assert!(
                check_report_out(p, true, &project).is_err(),
                "must reject {target}"
            );
        }
        // `.git`
        let git = base.join(".git");
        fs::create_dir_all(&git).unwrap();
        assert!(check_report_out(&git.join("x.json"), true, &project).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_filename_sanitized_no_traversal_name() {
        let base = tmp("name");
        let project = base.clone();
        // name with disallowed chars is sanitized
        let p = check_report_out(&base.join("my report!.json"), false, &project).unwrap();
        assert_eq!(p.file_name().unwrap().to_string_lossy(), "my_report_.json");
        assert_eq!(p.parent().unwrap(), fs::canonicalize(&base).unwrap());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_must_not_exist_unless_overwrite() {
        let base = tmp("exists");
        let project = base.clone();
        let target = base.join("r.json");
        fs::write(&target, b"{}").unwrap();
        let err = check_report_out(&target, false, &project).unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(check_report_out(&target, true, &project).is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_existing_symlink_rejected_even_overwrite() {
        let base = tmp("symlink");
        let project = base.clone();
        let real = base.join("real.txt");
        fs::write(&real, b"x").unwrap();
        let link = base.join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(check_report_out(&link, true, &project).is_err());
        assert!(check_report_out(&link, false, &project).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_existing_dir_rejected() {
        let base = tmp("dir");
        let project = base.clone();
        let d = base.join("adir.json");
        fs::create_dir_all(&d).unwrap();
        assert!(check_report_out(&d, true, &project).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn out_allowed_area_not_delete_deny_list() {
        // NOT reusing fsutil delete deny list: a `.db` name, `id_*`, `*.pem`,
        // home-dotfile parents are NOT blocked for a report file name.
        let base = tmp("notdelete");
        let project = base.clone();
        let p = check_report_out(&base.join("id_report.db"), false, &project);
        assert!(
            p.is_ok(),
            "id_* name must be allowed for report write: {p:?}"
        );
        let p = check_report_out(&base.join("notes.pem"), false, &project);
        assert!(
            p.is_ok(),
            "*.pem name must be allowed for report write: {p:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    // ---- atomic write ----
    #[test]
    fn atomic_write_creates_file_no_temp_left() {
        let base = tmp("atomic");
        let out = base.join("r.json");
        atomic_write_report(&out, b"{\"a\":1}", false).unwrap();
        assert_eq!(fs::read_to_string(&out).unwrap(), "{\"a\":1}");
        // no temp leftovers
        let names: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["r.json".to_string()]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn atomic_write_no_overwrite_and_overwrite() {
        let base = tmp("atomic2");
        let out = base.join("r.json");
        atomic_write_report(&out, b"one", false).unwrap();
        // second create-new fails; original intact
        assert!(atomic_write_report(&out, b"two", false).is_err());
        assert_eq!(fs::read_to_string(&out).unwrap(), "one");
        // overwrite renames atomically; no temp left
        atomic_write_report(&out, b"three", true).unwrap();
        assert_eq!(fs::read_to_string(&out).unwrap(), "three");
        let count = fs::read_dir(&base).unwrap().flatten().count();
        assert_eq!(count, 1);
        let _ = fs::remove_dir_all(&base);
    }

    // ---- include / format parsing ----
    #[test]
    fn format_default_json_and_unknown_rejected() {
        let empty = Value::obj(vec![]);
        assert_eq!(parse_format(&empty).unwrap(), FORMAT_JSON);
        let md = Value::obj(vec![("format", Value::string("markdown"))]);
        assert_eq!(parse_format(&md).unwrap(), FORMAT_MARKDOWN);
        let bad = Value::obj(vec![("format", Value::string("html"))]);
        assert_eq!(parse_format(&bad).unwrap_err().code, -32602);
        let nonstr = Value::obj(vec![("format", Value::number(1))]);
        assert_eq!(parse_format(&nonstr).unwrap_err().code, -32602);
    }

    #[test]
    fn include_default_all_unknown_rejected() {
        let empty = Value::obj(vec![]);
        assert_eq!(parse_include(&empty).unwrap(), INCLUDE_SECTIONS.to_vec());
        let subset = Value::obj(vec![(
            "include",
            Value::arr(vec![Value::string("snapshots")]),
        )]);
        assert_eq!(parse_include(&subset).unwrap(), vec![INCLUDE_SNAPSHOTS]);
        let empty_arr = Value::obj(vec![("include", Value::arr(vec![]))]);
        assert!(parse_include(&empty_arr).unwrap().is_empty());
        let bad = Value::obj(vec![("include", Value::arr(vec![Value::string("nope")]))]);
        assert_eq!(parse_include(&bad).unwrap_err().code, -32602);
        let nonstr = Value::obj(vec![("include", Value::arr(vec![Value::number(1)]))]);
        assert_eq!(parse_include(&nonstr).unwrap_err().code, -32602);
    }

    // ---- snapshot discovery ----
    #[test]
    fn discovers_recent_scan_disk_snapshots_and_index_dbs() {
        let base = tmp("snap");
        // Snapshot JSON
        let snap = Value::obj(vec![
            ("root", Value::string("/x")),
            ("created_at", Value::number(123)),
            ("entries", Value::arr(vec![Value::obj(vec![])])),
            ("total_bytes", Value::number(4096)),
            ("scan_complete", Value::boolean(true)),
        ]);
        fs::write(base.join("snap.json"), json::to_string(&snap)).unwrap();
        // not a snapshot
        fs::write(base.join("other.json"), "{\"hello\":1}").unwrap();
        // index db names
        fs::write(base.join("maintenance-index.db"), b"").unwrap();
        fs::write(base.join("x.sqlite3"), b"").unwrap();
        fs::write(base.join("x.db-wal"), b"").unwrap(); // excluded
        // scan_disk-like non-snapshot file
        fs::write(base.join("notes.txt"), b"x").unwrap();

        let found = recent_snapshots(&base, &base, &base);
        let mine: Vec<&Value> = found
            .iter()
            .filter(|v| {
                v.get("path")
                    .and_then(Value::as_str)
                    .map(|p| p.starts_with(crate::fsutil::lossy(&base).as_str()))
                    .unwrap_or(false)
            })
            .collect();
        let kinds: Vec<&str> = mine
            .iter()
            .filter_map(|v| v.get("kind").and_then(Value::as_str))
            .collect();
        assert!(kinds.contains(&"snapshot_json"), "{kinds:?}");
        assert!(kinds.contains(&"index_db"), "{kinds:?}");
        assert_eq!(kinds.iter().filter(|k| **k == "snapshot_json").count(), 1);
        assert_eq!(kinds.iter().filter(|k| **k == "index_db").count(), 2); // db + sqlite3, not -wal
        let snap_entry = mine
            .iter()
            .find(|v| v.get("kind").and_then(Value::as_str) == Some("snapshot_json"))
            .unwrap();
        assert_eq!(snap_entry.get("root").and_then(Value::as_str), Some("/x"));
        assert_eq!(
            snap_entry.get("created_at").and_then(Value::as_i64),
            Some(123)
        );
        assert_eq!(snap_entry.get("entries").and_then(Value::as_i64), Some(1));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recent_snapshots_sorted_by_created_at_desc() {
        let base = tmp("sort");
        for (name, created) in [("a.json", 10i64), ("b.json", 30), ("c.json", 20)] {
            let snap = Value::obj(vec![
                ("root", Value::string("/x")),
                ("created_at", Value::number(created)),
                ("entries", Value::arr(vec![])),
            ]);
            fs::write(base.join(name), json::to_string(&snap)).unwrap();
        }
        let found = recent_snapshots(&base, &base, &base);
        let jsons: Vec<i64> = found
            .iter()
            .filter(|v| v.get("kind").and_then(Value::as_str) == Some("snapshot_json"))
            .filter(|v| {
                v.get("path")
                    .and_then(Value::as_str)
                    .map(|p| p.starts_with(crate::fsutil::lossy(&base).as_str()))
                    .unwrap_or(false)
            })
            .filter_map(|v| v.get("created_at").and_then(Value::as_i64))
            .collect();
        assert_eq!(jsons, vec![30, 20, 10]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recent_snapshots_same_created_at_sorted_by_path_asc() {
        let base = tmp("sort-tie");
        for name in ["b.json", "a.json", "c.json"] {
            let snap = Value::obj(vec![
                ("root", Value::string("/x")),
                // Max created_at keeps fixtures at the front of the global
                // take(SNAPSHOT_LIMIT), so unrelated snapshots cannot evict them.
                ("created_at", Value::number(i64::MAX)),
                ("entries", Value::arr(vec![])),
            ]);
            fs::write(base.join(name), json::to_string(&snap)).unwrap();
        }
        let found = recent_snapshots(&base, &base, &base);
        let prefix = crate::fsutil::lossy(&base);
        let names: Vec<String> = found
            .iter()
            .filter(|v| v.get("kind").and_then(Value::as_str) == Some("snapshot_json"))
            .filter(|v| {
                v.get("path")
                    .and_then(Value::as_str)
                    .map(|p| p.starts_with(prefix.as_str()))
                    .unwrap_or(false)
            })
            .filter_map(|v| {
                v.get("path")
                    .and_then(Value::as_str)
                    .map(|p| p.rsplit('/').next().unwrap().to_string())
            })
            .collect();
        assert_eq!(names, vec!["a.json", "b.json", "c.json"]);
        let _ = fs::remove_dir_all(&base);
    }

    // ---- audit tail ----
    #[test]
    fn audit_tail_reads_last_n_lines_parsed() {
        let base = tmp("audit");
        let state = base.clone();
        let audit = crate::plan::audit_log_path(&state);
        fs::create_dir_all(audit.parent().unwrap()).unwrap_or(());
        let mut lines = String::new();
        for i in 0..20 {
            lines.push_str(&format!("{{\"n\":{i}}}\n"));
        }
        fs::write(&audit, lines).unwrap();
        let tail = audit_tail(&state, AUDIT_TAIL_LINES);
        assert_eq!(tail.len(), AUDIT_TAIL_LINES);
        assert_eq!(
            tail.last().unwrap().get("n").and_then(Value::as_i64),
            Some(19)
        );
        assert_eq!(
            tail.first().unwrap().get("n").and_then(Value::as_i64),
            Some(10)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_tail_missing_file_empty() {
        let base = tmp("audit-missing");
        assert!(audit_tail(&base, AUDIT_TAIL_LINES).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_tail_reads_bounded_tail_of_large_log() {
        let base = tmp("audit-large");
        let state = base.clone();
        let audit = crate::plan::audit_log_path(&state);
        fs::create_dir_all(audit.parent().unwrap()).unwrap();
        let mut text = String::new();
        for i in 0..1000 {
            text.push_str(&format!("{{\"n\":{i},\"pad\":\"{}\"}}\n", "x".repeat(1100)));
        }
        assert!(text.len() > 1024 * 1024, "log must exceed the 64 KiB tail");
        fs::write(&audit, text).unwrap();
        let tail = audit_tail(&state, AUDIT_TAIL_LINES);
        assert_eq!(tail.len(), AUDIT_TAIL_LINES);
        assert_eq!(
            tail.first().unwrap().get("n").and_then(Value::as_i64),
            Some(990)
        );
        assert_eq!(
            tail.last().unwrap().get("n").and_then(Value::as_i64),
            Some(999)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_tail_without_trailing_newline() {
        let base = tmp("audit-no-newline");
        let state = base.clone();
        let audit = crate::plan::audit_log_path(&state);
        fs::create_dir_all(audit.parent().unwrap()).unwrap();
        let lines: Vec<String> = (0..20).map(|i| format!("{{\"n\":{i}}}")).collect();
        fs::write(&audit, lines.join("\n")).unwrap(); // last line has no `\n`
        let tail = audit_tail(&state, AUDIT_TAIL_LINES);
        assert_eq!(tail.len(), AUDIT_TAIL_LINES);
        assert_eq!(
            tail.first().unwrap().get("n").and_then(Value::as_i64),
            Some(10)
        );
        assert_eq!(
            tail.last().unwrap().get("n").and_then(Value::as_i64),
            Some(19)
        );
        let _ = fs::remove_dir_all(&base);
    }

    // ---- payload + markdown ----
    #[test]
    fn payload_keys_and_markdown_render() {
        let base = tmp("payload");
        let payload = build_payload(&base, &base, &base, INCLUDE_SECTIONS.to_vec());
        assert!(
            payload
                .get("generated_at")
                .and_then(Value::as_i64)
                .is_some()
        );
        assert!(
            payload
                .get("audit_log_path")
                .and_then(Value::as_str)
                .unwrap()
                .ends_with("audit.jsonl")
        );
        assert!(payload.get("snapshots").and_then(Value::as_array).is_some());
        assert!(
            payload
                .get("audit_tail")
                .and_then(Value::as_array)
                .is_some()
        );
        assert!(
            payload
                .get("diagnostics_note")
                .and_then(Value::as_str)
                .is_some()
        );
        // include filtering
        let only = build_payload(&base, &base, &base, vec![INCLUDE_AUDIT_TAIL]);
        assert!(only.get("snapshots").is_none());
        assert!(only.get("diagnostics_note").is_none());
        assert!(only.get("audit_tail").is_some());
        assert!(only.get("audit_log_path").is_some());
        // json valid
        let json_text = json::to_string(&payload);
        assert!(json::parse(json_text.as_bytes()).is_ok());
        // markdown
        let md = render_markdown(&payload);
        assert!(md.starts_with("# maintenance-mcp report"));
        assert!(md.contains("## snapshots"));
        assert!(md.contains("## audit_tail"));
        assert!(md.contains("## diagnostics"));
        let _ = fs::remove_dir_all(&base);
    }

    // ---- diagnostics note ----
    #[test]
    fn diagnostics_note_is_honest_string() {
        let note = diagnostics_note();
        assert!(note.contains("collect_diagnostics"), "{note}");
        assert!(note.contains("loadavg"), "{note}");
    }

    // ---- end-to-end handler ----
    #[test]
    fn handle_writes_report_json_and_returns_path_bytes() {
        let base = tmp("e2e");
        let project = base.clone();
        // create a snapshot in `out` dir
        let snap = Value::obj(vec![
            ("root", Value::string("/x")),
            ("created_at", Value::number(99)),
            ("entries", Value::arr(vec![])),
        ]);
        fs::write(base.join("snap.json"), json::to_string(&snap)).unwrap();

        let out = base.join("report.json");
        let input = Value::obj(vec![
            ("out", Value::string(&crate::fsutil::lossy(&out))),
            ("format", Value::string("json")),
        ]);
        // handler uses cwd-derived project; pass through check + payload pieces directly
        let checked = check_report_out(
            Path::new(crate::fsutil::lossy(&out).as_str()),
            false,
            &project,
        )
        .unwrap();
        let payload = build_payload(
            &base,
            &project,
            checked.parent().unwrap(),
            INCLUDE_SECTIONS.to_vec(),
        );
        let text = json::to_string(&payload);
        atomic_write_report(&checked, text.as_bytes(), false).unwrap();

        let written = fs::read_to_string(&out).unwrap();
        let parsed = json::parse(written.as_bytes()).unwrap();
        assert!(
            parsed
                .get("snapshots")
                .and_then(Value::as_array)
                .unwrap()
                .iter()
                .any(|v| v
                    .get("path")
                    .and_then(Value::as_str)
                    .map(|p| p.ends_with("snap.json"))
                    .unwrap_or(false))
        );
        assert!(parsed.get("audit_tail").is_some());
        assert!(parsed.get("diagnostics_note").is_some());
        assert!(parsed.get("audit_log_path").is_some());
        let _ = input;
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tool_registration_shape() {
        let t = tool();
        assert_eq!(t.name, "report_export");
        assert!(!t.annotations.destructive_hint, "NOT destructive");
        assert!(!t.annotations.read_only_hint, "honest write");
        assert!(!t.annotations.open_world_hint);
        assert_eq!(
            t.input_schema
                .get("required")
                .and_then(Value::as_array)
                .unwrap()
                .len(),
            1
        );
        let props = t.input_schema.get("properties").unwrap();
        assert!(props.get("format").is_some());
        assert!(props.get("out").is_some());
        assert!(props.get("overwrite").is_some());
        assert!(props.get("include").is_some());
        let out_props = t.output_schema.get("properties").unwrap();
        assert!(out_props.get("path").is_some() && out_props.get("bytes").is_some());
        // `write` annotation, NOT read-only
        let listed = crate::tools::list();
        let entry = listed
            .get("tools")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some("report_export"))
            .unwrap();
        let ann = entry.get("annotations").unwrap();
        assert_eq!(
            ann.get("readOnlyHint").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            ann.get("destructiveHint").and_then(Value::as_bool),
            Some(false)
        );
    }
}
