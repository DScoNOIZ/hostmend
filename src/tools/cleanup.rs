//! Safe cleanup (cleanup safety model): `cleanup_plan`, `cleanup_apply`,
//! `trash_list`, `trash_restore`, `pkg_cache_prune`, `journal_vacuum`.
//!
//! ## No `rm`
//! No `rm`/`rm -rf`, never shell out to `rm`, no `remove_dir_all`, no
//! `remove_dir`, no user-data deletion. User data is removed only reversibly
//! via system `gio trash`, or irreversibly by `paccache -r` / `journalctl
//! --vacuum-size` when `apply=true` (never in tests). `fs::remove_file`
//! removes only trash bookkeeping (`.trashinfo`) after a successful restore,
//! plus files this module created. See [`crate::plan`].
//!
//! ## Trash backend
//! Runtime-detected system **`gio trash <path>`** (no fallback `rm`). Missing
//! `gio` => `-32603`. `gio trash` output ignored; `!path.exists()` verified
//! afterwards. **Trash-by-path after re-check; residual TOCTOU window
//! remains** (no `renameat2`/`openat2` in std); `O_NOFOLLOW` + re-stat +
//! re-check shrinks it. `nlink > 1` warned. `gio trash` itself moves user
//! data (reversible); we never `rm`.
//!
//! ## `cleanup_apply` pipeline (exact)
//! 1. `confirm == "YES"` **format check only**; require operator approval
//!    artifact `state/approvals/<id>.approved` (server never creates it).
//! 2. Re-run the deny list; re-read `(dev,ino)`,`nlink`,`size`,`mtime`; abort
//!    item if changed; never trust stored `allowed`. `plan.allow_hidden` is
//!    policy input only: it lifts the dot-directory rule, never explicit deny
//!    entries (`.git`, `id_*`, `*.pem`, `/boot`, ...).
//! 3. `O_CREAT|O_EXCL` lock; stale-lock (>300s) reported, not auto-deleted.
//! 4. Atomic `rename(plan -> plan.applied)` before work; double-apply fails.
//! 5. Open `O_NOFOLLOW`; re-stat opened fd; re-check `(dev,ino)`; re-check
//!    deny on resolved path; then `gio trash`.
//! 6. Append JSON line per item + summary to `state/audit.jsonl`, `sync_all`;
//!    no secrets. `bytes_moved` = bytes moved to Trash, **not** `freed_bytes`
//!    (space is reclaimed only when Trash is emptied).
//!
//! ## Irreversible applies (`pkg_cache_prune`, `journal_vacuum`)
//! `apply=true` requires a one-time operator artifact
//! `<state>/approvals/op-<operation>.approved` (JSON `{operation, params,
//! approved_at, pid}`), created by the operator-facing
//! `maintenance-mcp approve-op` CLI from a TTY. The artifact is an
//! unauthenticated same-uid file: a human-process gate, not a cryptographic
//! boundary (any same-uid process can write it). The server never creates it.
//! The server verifies operation + params equality, atomically renames
//! the artifact to `...approved.claimed.<unix_nanos>.<pid>`, appends an
//! `irreversible_apply` audit line, and only then runs the command. Dry-run
//! needs no approval and stays read-only.
//!
//! ## Annotations (honest, `openWorldHint:false` everywhere)
//! `cleanup_plan` write; `cleanup_apply` **destructive**; `trash_list`
//! read-only; `trash_restore` write; `pkg_cache_prune` write+destructive when
//! `apply`; `journal_vacuum` write+destructive when `apply`. PKG prune /
//! journal vacuum are dry-run by default; `apply=true` irreversible and needs
//! operator order; **not executed in tests**. No `reflector`.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::fsutil;
use crate::json::{self, Value};
use crate::plan::{self, Plan, PlanItem, PlanLock};
use crate::rpc::RpcError;
use crate::tools::{Annotations, Tool};

/// `cleanup_apply` confirmation token (format check only).
pub const CONFIRM_TOKEN: &str = "YES";
/// Default pacman cache dir.
pub const PACMAN_CACHE_DIR: &str = "/var/cache/pacman/pkg";
/// Default `pkg_cache_prune keep`.
pub const DEFAULT_KEEP: u32 = 3;
/// Default `journal_vacuum max_size`.
pub const DEFAULT_MAX_SIZE: &str = "100M";
/// Honest note: `bytes_moved` counts moved bytes, not freed space.
pub const BYTES_MOVED_NOTE: &str = "bytes_moved counts bytes moved to Trash, NOT freed; space is reclaimed only when Trash is emptied";

/// Linux `O_NOFOLLOW` (no `libc`; zero crates). 0o400000.
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(unix, not(target_os = "linux")))]
const O_NOFOLLOW: i32 = 0x0100;

// ---------------------------------------------------------------------------
// registry
// ---------------------------------------------------------------------------

/// Cleanup tool registry entries. (Not wired into `tools::registry`;
/// exposed for callers/tests.)
pub fn registry_entries() -> Vec<Tool> {
    vec![
        cleanup_plan_tool(),
        cleanup_apply_tool(),
        trash_list_tool(),
        trash_restore_tool(),
        pkg_cache_prune_tool(),
        journal_vacuum_tool(),
    ]
}

fn ann(read_only: bool, destructive: bool) -> Annotations {
    Annotations {
        read_only_hint: read_only,
        destructive_hint: destructive,
        idempotent_hint: false,
        open_world_hint: false,
    }
}

fn schema(props: Vec<(&str, Value)>, required: &[&str]) -> Value {
    Value::obj(vec![
        ("type", Value::string("object")),
        ("properties", Value::obj(props)),
        (
            "required",
            Value::arr(required.iter().map(|s| Value::string(s)).collect()),
        ),
        ("additionalProperties", Value::boolean(false)),
    ])
}

fn obj_schema() -> Value {
    Value::obj(vec![("type", Value::string("object"))])
}

fn cleanup_plan_tool() -> Tool {
    Tool {
        name: "cleanup_plan",
        description: "Canonicalize each path; reject nonexistent; apply component-wise deletion deny list (re-verified); classify risk; store atomic plan. write (plan store).",
        input_schema: schema(
            vec![
                (
                    "paths",
                    Value::obj(vec![
                        ("type", Value::string("array")),
                        ("items", Value::obj(vec![("type", Value::string("string"))])),
                        ("description", Value::string("Paths to plan for trashing")),
                    ]),
                ),
                (
                    "reason",
                    Value::obj(vec![
                        ("type", Value::string("string")),
                        ("description", Value::string("Why cleanup is proposed")),
                    ]),
                ),
                (
                    "allow_hidden",
                    Value::obj(vec![
                        ("type", Value::string("boolean")),
                        ("default", Value::boolean(false)),
                        (
                            "description",
                            Value::string(
                                "Allow paths under dot-directories (e.g. ~/.cache). High risk: deny list still applies to sensitive names.",
                            ),
                        ),
                    ]),
                ),
            ],
            &["paths", "reason"],
        ),
        output_schema: obj_schema(),
        annotations: ann(false, false),
        handler: handle_cleanup_plan,
    }
}

fn cleanup_apply_tool() -> Tool {
    Tool {
        name: "cleanup_apply",
        description: "Apply a plan: confirm=YES (format only) + operator approval file + lock + atomic transition + TOCTOU re-check + gio trash + audit. DESTRUCTIVE.",
        input_schema: schema(
            vec![
                (
                    "plan_id",
                    Value::obj(vec![("type", Value::string("string"))]),
                ),
                (
                    "confirm",
                    Value::obj(vec![
                        ("type", Value::string("string")),
                        (
                            "description",
                            Value::string("Must equal \"YES\" (format check only)"),
                        ),
                    ]),
                ),
            ],
            &["plan_id", "confirm"],
        ),
        output_schema: obj_schema(),
        annotations: ann(false, true),
        handler: handle_cleanup_apply,
    }
}

fn trash_list_tool() -> Tool {
    Tool {
        name: "trash_list",
        description: "List freedesktop Trash entries from ~/.local/share/Trash/info/*.trashinfo (limit max 20). read-only.",
        input_schema: schema(
            vec![(
                "limit",
                Value::obj(vec![
                    ("type", Value::string("integer")),
                    ("minimum", Value::number(0)),
                    ("maximum", Value::number(20)),
                ]),
            )],
            &[],
        ),
        output_schema: obj_schema(),
        annotations: ann(true, false),
        handler: handle_trash_list,
    }
}

fn trash_restore_tool() -> Tool {
    Tool {
        name: "trash_restore",
        description: "Restore trashed items; re-check target deny list + no-clobber + parent exists; remove trashinfo. write.",
        input_schema: schema(
            vec![
                (
                    "paths",
                    Value::obj(vec![
                        ("type", Value::string("array")),
                        ("items", Value::obj(vec![("type", Value::string("string"))])),
                    ]),
                ),
                (
                    "allow_hidden",
                    Value::obj(vec![
                        ("type", Value::string("boolean")),
                        ("default", Value::boolean(false)),
                        (
                            "description",
                            Value::string(
                                "Allow restoring under dot-directories. High risk: deny list still applies to sensitive names.",
                            ),
                        ),
                    ]),
                ),
            ],
            &["paths"],
        ),
        output_schema: obj_schema(),
        annotations: ann(false, false),
        handler: handle_trash_restore,
    }
}

fn pkg_cache_prune_tool() -> Tool {
    Tool {
        name: "pkg_cache_prune",
        description: "Prune pacman cache keeping `keep` versions/package. dry-run default; apply=true runs `paccache -k keep -r` (irreversible, NOT trash) and requires the operator approval artifact created by `approve-op`. NOT in tests.",
        input_schema: schema(
            vec![
                (
                    "keep",
                    Value::obj(vec![
                        ("type", Value::string("integer")),
                        ("minimum", Value::number(0)),
                        ("default", Value::number(DEFAULT_KEEP as i64)),
                    ]),
                ),
                (
                    "apply",
                    Value::obj(vec![
                        ("type", Value::string("boolean")),
                        ("default", Value::boolean(false)),
                    ]),
                ),
            ],
            &[],
        ),
        output_schema: obj_schema(),
        annotations: ann(false, true), // write when apply; destructive when apply
        handler: handle_pkg_cache_prune,
    }
}

fn journal_vacuum_tool() -> Tool {
    Tool {
        name: "journal_vacuum",
        description: "Report `journalctl --disk-usage`; dry-run default; apply=true runs `journalctl --vacuum-size=<max_size>` (root, destructive) and requires the operator approval artifact created by `approve-op`. NOT in tests.",
        input_schema: schema(
            vec![
                (
                    "max_size",
                    Value::obj(vec![
                        ("type", Value::string("string")),
                        ("default", Value::string(DEFAULT_MAX_SIZE)),
                    ]),
                ),
                (
                    "apply",
                    Value::obj(vec![
                        ("type", Value::string("boolean")),
                        ("default", Value::boolean(false)),
                    ]),
                ),
            ],
            &[],
        ),
        output_schema: obj_schema(),
        annotations: ann(false, true), // write when apply; destructive when apply
        handler: handle_journal_vacuum,
    }
}

// ---------------------------------------------------------------------------
// state dir
// ---------------------------------------------------------------------------

/// State directory, stable across invocations.
/// - `MAINTENANCE_MCP_STATE_DIR` overrides everything.
/// - Inside a Rust project (Cargo.toml ancestor): `<project>/state` (dev/tests).
/// - Otherwise (deployed binary, hub launcher): `<XDG data>/maintenance-mcp/state`,
///   default `~/.local/share/maintenance-mcp/state`, so the MCP server and the
///   operator `approve` CLI always share one directory regardless of cwd.
pub fn state_dir() -> Result<PathBuf, RpcError> {
    if let Some(custom) = std::env::var_os("MAINTENANCE_MCP_STATE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(custom));
    }
    let cwd =
        std::env::current_dir().map_err(|e| RpcError::internal(format!("cannot get cwd: {e}")))?;
    let root = project_root(&cwd);
    if root != cwd {
        return Ok(root.join("state"));
    }
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or(cwd);
    Ok(data_home.join("maintenance-mcp").join("state"))
}

/// Project root: nearest ancestor with `Cargo.toml`, else `start`.
pub fn project_root(start: &Path) -> PathBuf {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

// ---------------------------------------------------------------------------
// `cleanup_plan`
// ---------------------------------------------------------------------------

pub fn handle_cleanup_plan(input: &Value) -> Result<Value, RpcError> {
    let paths = string_array(input.get("paths"), "paths")?;
    let reason = input.get("reason").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'reason'".to_string())
    })?;
    let allow_hidden = parse_allow_hidden(input)?;
    let state = state_dir()?;
    cleanup_plan_full(&state, &paths, reason, allow_hidden)
}

/// `cleanup_plan.allow_hidden`: absent -> `false`; strict JSON boolean;
/// anything else (string/number/null/array/object) -> `-32602`.
fn parse_allow_hidden(input: &Value) -> Result<bool, RpcError> {
    match input.get("allow_hidden") {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::invalid_params(
            "allow_hidden must be a boolean".to_string(),
        )),
    }
}

/// Build a plan item for an existing path, or `Err(Blocked)`.
fn build_item(raw: &Path, allow_hidden: bool) -> Result<PlanItem, Blocked> {
    // canonicalize; reject nonexistent
    let canonical = fs::canonicalize(raw).map_err(|_| Blocked {
        path: fsutil::lossy(raw),
        why: "nonexistent or cannot canonicalize".into(),
    })?;
    // component-wise deny list on canonical path (reuse fsutil; stored verdicts irrelevant)
    if fsutil::is_denied(&canonical, allow_hidden) {
        return Err(Blocked {
            path: fsutil::lossy(&canonical),
            why: "deny list".into(),
        });
    }
    let md = fs::symlink_metadata(&canonical).map_err(|e| Blocked {
        path: fsutil::lossy(&canonical),
        why: e.to_string(),
    })?;
    let (size, kind, nlink, mtime, mtime_nsec, dev, ino) = stat_fields(&md);
    let risk = classify_risk(&canonical, &kind, size);
    Ok(PlanItem {
        canonical: fsutil::lossy(&canonical),
        size,
        kind,
        risk,
        allowed: true,
        reason: String::new(),
        dev,
        ino,
        nlink,
        mtime,
        mtime_nsec,
    })
}

/// A blocked candidate.
#[derive(Debug)]
pub struct Blocked {
    pub path: String,
    pub why: String,
}

fn item_json(i: &PlanItem) -> Value {
    Value::obj(vec![
        ("path", Value::string(&i.canonical)),
        ("size", Value::number(i.size.min(i64::MAX as u64) as i64)),
        ("kind", Value::string(&i.kind)),
        ("risk", Value::string(&i.risk)),
        ("allowed", Value::boolean(i.allowed)),
        ("reason", Value::string(&i.reason)),
    ])
}

/// `cleanup_plan` core; `state_dir` explicit for tests. Returns
/// `{plan_id, items, total_bytes, blocked}`.
pub fn cleanup_plan_full(
    state_dir: &Path,
    raw_paths: &[String],
    reason: &str,
    allow_hidden: bool,
) -> Result<Value, RpcError> {
    if raw_paths.is_empty() {
        return Err(RpcError::invalid_params(
            "paths must not be empty".to_string(),
        ));
    }
    let project = project_root(state_dir);
    let mut items = Vec::new();
    let mut blocked = Vec::new();
    for raw in raw_paths {
        match build_item(Path::new(raw), allow_hidden) {
            Ok(item) => items.push(item),
            Err(b) => blocked.push(Value::obj(vec![
                ("path", Value::string(&b.path)),
                ("why", Value::string(&b.why)),
            ])),
        }
    }
    let plan = Plan {
        version: plan::PLAN_VERSION,
        plan_id: plan::new_plan_id(),
        created_at: plan::now_secs(),
        reason: reason.to_string(),
        project: fsutil::lossy(&project),
        allow_hidden,
        items,
    };
    plan::store_plan(state_dir, &plan).map_err(RpcError::internal)?;
    let total: u64 = plan.allowed_items().map(|i| i.size).sum();
    Ok(Value::obj(vec![
        ("plan_id", Value::string(&plan.plan_id)),
        (
            "items",
            Value::arr(plan.items.iter().map(item_json).collect()),
        ),
        (
            "total_bytes",
            Value::number(total.min(i64::MAX as u64) as i64),
        ),
        ("blocked", Value::arr(blocked)),
    ]))
}

// ---------------------------------------------------------------------------
// `cleanup_apply`
// ---------------------------------------------------------------------------

pub fn handle_cleanup_apply(input: &Value) -> Result<Value, RpcError> {
    let plan_id = input
        .get("plan_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RpcError::invalid_params("missing required string field 'plan_id'".to_string())
        })?;
    let confirm = input.get("confirm").and_then(Value::as_str).unwrap_or("");
    let state = state_dir()?;
    cleanup_apply_in(&state, plan_id, confirm)
}

/// Core apply; `state_dir` explicit for tests.
pub fn cleanup_apply_in(state_dir: &Path, plan_id: &str, confirm: &str) -> Result<Value, RpcError> {
    let gio = find_gio().ok_or_else(|| {
        RpcError::internal("gio not found (no fallback rm); cannot trash".to_string())
    })?;
    cleanup_apply_in_with_gio(state_dir, plan_id, confirm, &gio)
}

/// `cleanup_apply` core with explicit `gio` binary (tests inject a **fake**
/// `gio`; never create real trash). Runtime `cleanup_apply_in` resolves `gio`.
pub fn cleanup_apply_in_with_gio(
    state_dir: &Path,
    plan_id: &str,
    confirm: &str,
    gio: &Path,
) -> Result<Value, RpcError> {
    // (0) confirm format check only
    if confirm != CONFIRM_TOKEN {
        return Err(RpcError::invalid_params(format!(
            "confirm must equal \"{CONFIRM_TOKEN}\""
        )));
    }
    if !plan::valid_plan_id(plan_id) {
        return Err(RpcError::invalid_params(format!(
            "invalid plan_id: {plan_id:?}"
        )));
    }
    // (1) approval authenticity: operator artifact; server never creates it
    if !plan::approval_present(state_dir, plan_id) {
        return Err(RpcError::internal(format!(
            "approval required: operator must create {} (server never creates it; confirm:YES is format only)",
            plan::approval_path(state_dir, plan_id).display()
        )));
    }
    // load plan BEFORE transition to validate id
    let plan = plan::load_plan(state_dir, plan_id).map_err(RpcError::internal)?;

    // (3) lock O_CREAT|O_EXCL; stale-lock recovery
    let _lock = match PlanLock::acquire(state_dir, plan_id) {
        Ok(l) => l,
        Err(plan::LockError::Stale { path, age_secs }) => {
            return Err(RpcError::internal(format!(
                "stale lock at {} (age {age_secs}s > {}s); do not auto-delete; require manual clear",
                path.display(),
                plan::STALE_LOCK_SECS
            )));
        }
        Err(plan::LockError::Locked { path, .. }) => {
            return Err(RpcError::internal(format!("lock held: {}", path.display())));
        }
        Err(plan::LockError::Io(m)) => return Err(RpcError::internal(format!("lock error: {m}"))),
    };

    // (3) atomic transition rename plan->applied BEFORE work; double-apply fails
    plan::transition_to_applied(state_dir, plan_id).map_err(RpcError::internal)?;

    let log_path = plan::audit_log_path(state_dir);
    let mut trashed: Vec<Value> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();
    let mut bytes_moved: u64 = 0;

    let _ = plan::append_audit(
        state_dir,
        &Value::obj(vec![
            ("ts", Value::number(plan::now_secs())),
            ("event", Value::string("apply_begin")),
            ("plan_id", Value::string(plan_id)),
            ("items", Value::number(plan.items.len() as i64)),
        ]),
    );

    for item in &plan.items {
        // NOTE: re-verify; never trust stored allowed verdict.
        let outcome = apply_one(state_dir, plan_id, item, gio, plan.allow_hidden);
        match outcome {
            Ok(applied) => {
                bytes_moved += applied.size;
                if applied.nlink_warning {
                    let w = format!("nlink>1 ({}): {}", applied.nlink, applied.path);
                    warnings.push(Value::string(&w));
                    let _ = plan::append_audit(
                        state_dir,
                        &audit_line(
                            plan_id,
                            &applied.path,
                            "warn",
                            applied.size,
                            Some("nlink>1"),
                        ),
                    );
                }
                trashed.push(Value::obj(vec![
                    ("path", Value::string(&applied.path)),
                    (
                        "bytes",
                        Value::number(applied.size.min(i64::MAX as u64) as i64),
                    ),
                ]));
                let _ = plan::append_audit(
                    state_dir,
                    &audit_line(plan_id, &applied.path, "trashed", applied.size, None),
                );
            }
            Err((path, why)) => {
                failed.push(Value::obj(vec![
                    ("path", Value::string(&path)),
                    ("error", Value::string(&why)),
                ]));
                let _ = plan::append_audit(
                    state_dir,
                    &audit_line(plan_id, &path, "failed", 0, Some(&why)),
                );
            }
        }
    }

    let _ = plan::append_audit(
        state_dir,
        &Value::obj(vec![
            ("ts", Value::number(plan::now_secs())),
            ("event", Value::string("summary")),
            ("plan_id", Value::string(plan_id)),
            ("trashed", Value::number(trashed.len() as i64)),
            ("failed", Value::number(failed.len() as i64)),
            (
                "bytes_moved",
                Value::number(bytes_moved.min(i64::MAX as u64) as i64),
            ),
        ]),
    );

    Ok(Value::obj(vec![
        ("trashed", Value::arr(trashed)),
        ("failed", Value::arr(failed)),
        (
            "bytes_moved",
            Value::number(bytes_moved.min(i64::MAX as u64) as i64),
        ),
        ("bytes_moved_note", Value::string(BYTES_MOVED_NOTE)),
        ("warnings", Value::arr(warnings)),
        ("log_path", Value::string(&fsutil::lossy(&log_path))),
    ]))
}

struct Applied {
    path: String,
    size: u64,
    nlink: u64,
    nlink_warning: bool,
}

/// TOCTOU-safe single item. Re-runs deny; re-stats; `O_NOFOLLOW`; trash.
fn apply_one(
    state_dir: &Path,
    plan_id: &str,
    item: &PlanItem,
    gio: &Path,
    allow_hidden: bool,
) -> Result<Applied, (String, String)> {
    let _ = state_dir;
    let _ = plan_id;
    let path = PathBuf::from(&item.canonical);
    let lossy_path = fsutil::lossy(&path);

    // re-canonicalize; reject if now nonexistent; re-check deny on resolved
    let canonical = fs::canonicalize(&path)
        .map_err(|e| (lossy_path.clone(), format!("cannot canonicalize: {e}")))?;
    let canonical_lossy = fsutil::lossy(&canonical);
    if fsutil::is_denied(&canonical, allow_hidden) {
        return Err((canonical_lossy, "deny list".into()));
    }
    // symlink-escape guard: canonical target must not be a symlink itself & not newly denied
    if fs::symlink_metadata(&canonical)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err((canonical_lossy, "symlink".into()));
    }

    // re-stat before open; compare identity (dev,ino,nlink,size,mtime)
    let pre =
        fs::symlink_metadata(&canonical).map_err(|e| (canonical_lossy.clone(), e.to_string()))?;
    verify_unchanged(item, &pre).map_err(|w| (canonical_lossy.clone(), w))?;

    // O_NOFOLLOW open; re-stat opened fd; re-check (dev,ino); re-check deny
    let opened = open_nofollow(&canonical)
        .map_err(|e| (canonical_lossy.clone(), format!("open O_NOFOLLOW: {e}")))?;
    let fd_md = opened
        .metadata()
        .map_err(|e| (canonical_lossy.clone(), e.to_string()))?;
    verify_unchanged(item, &fd_md).map_err(|w| (canonical_lossy.clone(), w))?;
    // re-check deny on the path resolved again post-open
    if let Ok(resolved) = fs::canonicalize(&canonical)
        && (resolved != canonical || fsutil::is_denied(&resolved, allow_hidden))
    {
        return Err((canonical_lossy, "deny list re-check".into()));
    }
    drop(opened); // close before handing path to gio; trash-by-path after re-check

    let nlink = stat_fields(&fd_md).2.max(1); // nlink (dirs typically >=2)
    let nlink_warning = nlink > 1;
    let size = fd_md.len();

    // `gio trash <path>`; output ignored; verify !exists afterwards. NO rm.
    trash_path(gio, &canonical).map_err(|w| (canonical_lossy.clone(), w))?;

    Ok(Applied {
        path: canonical_lossy,
        size,
        nlink,
        nlink_warning,
    })
}

fn verify_unchanged(item: &PlanItem, md: &fs::Metadata) -> Result<(), String> {
    let (size, _kind, nlink, mtime, mtime_nsec, dev, ino) = stat_fields(md);
    if dev != item.dev || ino != item.ino {
        return Err(format!(
            "identity changed (dev,ino) {dev},{ino} != {},{}",
            item.dev, item.ino
        ));
    }
    if nlink != item.nlink {
        return Err(format!("nlink changed {nlink} != {}", item.nlink));
    }
    if size != item.size {
        return Err(format!("size changed {size} != {}", item.size));
    }
    if mtime != item.mtime || mtime_nsec != item.mtime_nsec {
        return Err("mtime changed".into());
    }
    Ok(())
}

/// Open with `O_NOFOLLOW` (Linux value; zero crates). Read-only.
#[cfg(unix)]
fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    OpenOptions::new().read(true).open(path)
}

#[cfg(unix)]
fn stat_fields(md: &fs::Metadata) -> (u64, String, u64, i64, i64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let kind = kind_of(md);
    (
        md.len(),
        kind,
        md.nlink(),
        md.mtime(),
        md.mtime_nsec(),
        md.dev(),
        md.ino(),
    )
}

#[cfg(not(unix))]
fn stat_fields(md: &fs::Metadata) -> (u64, String, u64, i64, i64, u64, u64) {
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    (md.len(), kind_of(md), 1, mtime, 0, 0, 0)
}

fn kind_of(md: &fs::Metadata) -> String {
    let ft = md.file_type();
    if ft.is_symlink() {
        "symlink".into()
    } else if ft.is_dir() {
        "dir".into()
    } else if ft.is_file() {
        "file".into()
    } else {
        "other".into()
    }
}

/// Risk classification: caches=low, large=medium, config=high. (dirs note)
pub fn classify_risk(path: &Path, kind: &str, size: u64) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let s = path.to_string_lossy().to_lowercase();
    let cache = s.contains("/cache/")
        || s.ends_with("/cache")
        || name.contains("cache")
        || name.ends_with(".tmp")
        || name.ends_with(".cache");
    if cache {
        return "low".into();
    }
    let config_ext = [
        ".toml", ".yaml", ".yml", ".json", ".conf", ".cfg", ".ini", ".service", ".desktop",
        ".list", ".rules",
    ];
    let config_name = matches!(
        name.as_str(),
        "makefile" | "dockerfile" | ".gitignore" | "known_hosts" | "authorized_keys"
    );
    if config_name || config_ext.iter().any(|e| name.ends_with(e)) {
        return "high".into();
    }
    if kind == "dir" {
        return "high".into();
    } // trashing a dir trashes contents
    const LARGE_THRESHOLD: u64 = 50 * 1024 * 1024; // 50 MiB
    if size >= LARGE_THRESHOLD {
        return "medium".into();
    }
    "low".into()
}

fn audit_line(plan_id: &str, path: &str, result: &str, bytes: u64, error: Option<&str>) -> Value {
    let mut pairs = vec![
        ("ts", Value::number(plan::now_secs())),
        ("event", Value::string("item")),
        ("plan_id", Value::string(plan_id)),
        ("path", Value::string(path)),
        ("result", Value::string(result)),
        ("bytes", Value::number(bytes.min(i64::MAX as u64) as i64)),
    ];
    if let Some(e) = error {
        pairs.push(("error", Value::string(e)));
    }
    Value::obj(pairs)
}

// ---------------------------------------------------------------------------
// runtime tool detection + trash
// ---------------------------------------------------------------------------

fn search_path(exe: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Runtime-detect `gio`. None => `-32603`. (Tests inject a fake `gio` on PATH.)
pub fn find_gio() -> Option<PathBuf> {
    // `GIO` env override; then PATH (tests inject a fake `gio` on PATH); then /usr/bin.
    if let Some(custom) = std::env::var_os("GIO").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(custom);
        if is_executable(&p) {
            return Some(p);
        }
    }
    if let Some(found) = search_path("gio") {
        return Some(found);
    }
    let default = Path::new("/usr/bin/gio");
    if is_executable(default) {
        return Some(default.to_path_buf());
    }
    None
}

/// Runtime-detect `paccache` (pacman-contrib).
pub fn find_paccache() -> Option<PathBuf> {
    let default = Path::new("/usr/bin/paccache");
    if is_executable(default) {
        return Some(default.to_path_buf());
    }
    search_path("paccache")
}

/// Runtime-detect `journalctl`.
pub fn find_journalctl() -> Option<PathBuf> {
    let default = Path::new("/usr/bin/journalctl");
    if is_executable(default) {
        return Some(default.to_path_buf());
    }
    search_path("journalctl")
}

/// `gio trash <path>`; output ignored; verify `!path.exists()`. NO `rm`.
pub fn trash_path(gio: &Path, path: &Path) -> Result<(), String> {
    let status = Command::new(gio)
        .arg("trash")
        .arg(path)
        .output()
        .map_err(|e| format!("gio trash failed to run: {e}"))?;
    if !status.status.success() {
        return Err(format!("gio trash exited {}", status.status));
    }
    // verify !path.exists() afterwards (symlink_metadata catches dangling too)
    if fs::symlink_metadata(path).is_ok() {
        return Err("gio trash returned success but path still exists".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// trash_list / trash_restore (freedesktop Trash)
// ---------------------------------------------------------------------------

fn trash_root() -> Result<PathBuf, RpcError> {
    let home =
        std::env::var_os("HOME").ok_or_else(|| RpcError::internal("HOME not set".to_string()))?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("Trash"))
}

/// Schema maximum for `trash_list.limit`; also the default.
pub const TRASH_LIST_MAX_LIMIT: usize = 20;

/// `trash_list.limit`: absent/null -> [`TRASH_LIST_MAX_LIMIT`]; a JSON number
/// must parse as i64 and be `0..=TRASH_LIST_MAX_LIMIT`; anything else
/// (non-number, non-integer, out of range) -> `-32602`.
fn parse_trash_limit(input: &Value) -> Result<usize, RpcError> {
    match input.get("limit") {
        None | Some(Value::Null) => Ok(TRASH_LIST_MAX_LIMIT),
        Some(Value::Number(raw)) => {
            let n = raw.parse::<i64>().map_err(|_| {
                RpcError::invalid_params(format!(
                    "limit must be an integer 0..={TRASH_LIST_MAX_LIMIT}"
                ))
            })?;
            if !(0..=TRASH_LIST_MAX_LIMIT as i64).contains(&n) {
                return Err(RpcError::invalid_params(format!(
                    "limit must be an integer 0..={TRASH_LIST_MAX_LIMIT}"
                )));
            }
            Ok(n as usize)
        }
        Some(_) => Err(RpcError::invalid_params(format!(
            "limit must be an integer 0..={TRASH_LIST_MAX_LIMIT}"
        ))),
    }
}

pub fn handle_trash_list(input: &Value) -> Result<Value, RpcError> {
    let limit = parse_trash_limit(input)?;
    let trash = trash_root()?;
    let items = trash_list_in(&trash, limit);
    Ok(Value::obj(vec![("items", Value::arr(items))]))
}

/// `trash_list` core; `trash` root explicit for tests.
pub fn trash_list_in(trash: &Path, limit: usize) -> Vec<Value> {
    let info_dir = trash.join("info");
    let files_dir = trash.join("files");
    let mut entries: Vec<(String, Value)> = Vec::new();
    let rd = match fs::read_dir(&info_dir) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().map(|e| e == "trashinfo").unwrap_or(false) {
            if let Some((name, original, trashed_at)) = parse_trashinfo(&p) {
                let trashed_file = files_dir.join(&name);
                let size = fs::symlink_metadata(&trashed_file)
                    .map(|m| m.len())
                    .unwrap_or(0);
                entries.push((
                    name.clone(),
                    Value::obj(vec![
                        ("original", Value::string(&original)),
                        ("trashed_at", Value::string(&trashed_at)),
                        ("size", Value::number(size.min(i64::MAX as u64) as i64)),
                        ("name", Value::string(&name)),
                    ]),
                ));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.into_iter().take(limit).map(|(_, v)| v).collect()
}

/// Parse `[Trash Info]`, `Path=` (URL-decoded), `DeletionDate=`. Returns
/// `(trashed_name, original, trashed_at)`.
pub fn parse_trashinfo(path: &Path) -> Option<(String, String, String)> {
    // trashed payload in `files/` keeps the original basename; trashinfo
    // filename is percent-encoded. Decode to find payload + report name.
    let name = url_decode(&path.file_stem()?.to_string_lossy());
    let body = fs::read_to_string(path).ok()?;
    let mut original = None;
    let mut trashed_at = String::new();
    let mut in_section = false;
    for line in body.lines() {
        let line = line.trim_end();
        if line.eq_ignore_ascii_case("[Trash Info]") {
            in_section = true;
            continue;
        }
        if line.starts_with('[') {
            in_section = false;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(v) = line.strip_prefix("Path=") {
            original = Some(url_decode(v.trim()));
        } else if let Some(v) = line.strip_prefix("DeletionDate=") {
            trashed_at = v.trim().to_string();
        }
    }
    Some((name, original?, trashed_at))
}

/// Percent-decode a trashinfo `Path=`. `+` NOT space (path, not form).
pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn handle_trash_restore(input: &Value) -> Result<Value, RpcError> {
    let paths = string_array(input.get("paths"), "paths")?;
    let allow_hidden = parse_allow_hidden(input)?;
    let trash = trash_root()?;
    trash_restore_in_with(&trash, &paths, allow_hidden)
}

/// `trash_restore` core; `trash` root explicit for tests, `allow_hidden`
/// default false. Re-checks target deny list + no-clobber + parent exists;
/// removes trashinfo after success.
pub fn trash_restore_in(trash: &Path, paths: &[String]) -> Result<Value, RpcError> {
    trash_restore_in_with(trash, paths, false)
}

/// `trash_restore` core with explicit `allow_hidden` (lifts ONLY the
/// dot-directory rule; explicit deny entries still block).
pub fn trash_restore_in_with(
    trash: &Path,
    paths: &[String],
    allow_hidden: bool,
) -> Result<Value, RpcError> {
    let mut restored = Vec::new();
    let mut failed = Vec::new();
    for raw in paths {
        match restore_one(trash, raw, allow_hidden) {
            Ok(original) => restored.push(Value::obj(vec![("path", Value::string(&original))])),
            Err((p, why)) => failed.push(Value::obj(vec![
                ("path", Value::string(&p)),
                ("error", Value::string(&why)),
            ])),
        }
    }
    Ok(Value::obj(vec![
        ("restored", Value::arr(restored)),
        ("failed", Value::arr(failed)),
    ]))
}

fn restore_one(
    trash: &Path,
    identifier: &str,
    allow_hidden: bool,
) -> Result<String, (String, String)> {
    let fail = |why: &str| (identifier.to_string(), why.to_string());
    let trashinfo = resolve_trashinfo(trash, identifier)
        .ok_or_else(|| fail("no matching trashinfo under <trash>/info"))?;
    let (name, original, _ts) =
        parse_trashinfo(&trashinfo).ok_or_else(|| fail("malformed trashinfo"))?;
    // payload name decoded from the trashinfo filename: one normal component
    let name = single_component(&name)
        .ok_or_else(|| fail("trashinfo payload name is not one normal component"))?;

    // payload must really live directly under <trash>/files (no symlink escape)
    let files = trash.join("files");
    let files_real = fs::canonicalize(&files)
        .map_err(|e| fail(&format!("cannot canonicalize files dir: {e}")))?;
    let payload = files.join(&name);
    let payload_real =
        fs::canonicalize(&payload).map_err(|e| fail(&format!("trashed payload missing: {e}")))?;
    if payload_real.parent() != Some(files_real.as_path()) {
        return Err(fail("trashed payload escapes <trash>/files"));
    }

    // Path= target: absolute, no `..`, has a normal file name
    let target = PathBuf::from(&original);
    let target_lossy = original.clone();
    if !target.is_absolute() {
        return Err((
            target_lossy,
            "trashinfo Path= target is not absolute".into(),
        ));
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err((target_lossy, "trashinfo Path= target contains '..'".into()));
    }
    let file_name = target
        .file_name()
        .ok_or_else(|| (target_lossy.clone(), "target has no file name".into()))?
        .to_os_string();
    // target parent must exist
    let parent = target
        .parent()
        .ok_or_else(|| (target_lossy.clone(), "target has no parent".into()))?;
    if !parent.is_dir() {
        return Err((target_lossy, "target parent does not exist".into()));
    }
    // resolve parent once; never rename through a symlinked parent
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        (
            target_lossy.clone(),
            format!("cannot canonicalize parent: {e}"),
        )
    })?;
    let resolved_target = canon_parent.join(&file_name);
    // no-clobber (and no dangling symlink)
    if fs::symlink_metadata(&resolved_target).is_ok() {
        return Err((target_lossy, "no-clobber: target already exists".into()));
    }
    // re-check target deny list on the resolved path
    if fsutil::is_denied(&resolved_target, allow_hidden) {
        return Err((target_lossy, "target deny list".into()));
    }

    // no-clobber re-assert just before rename
    if fs::symlink_metadata(&resolved_target).is_ok() {
        return Err((target_lossy, "no-clobber: target appeared".into()));
    }
    fs::rename(&payload, &resolved_target)
        .map_err(|e| (target_lossy.clone(), format!("restore rename failed: {e}")))?;
    // trashinfo removal (own trash bookkeeping; not user data; no `rm`) only
    // after success and only when its validated realpath is under info
    remove_trashinfo_contained(trash, &trashinfo);
    Ok(original)
}

/// One normal path component: no absolute path, no `.`/`..`, no separator,
/// non-empty, no NUL.
fn single_component(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    let path = Path::new(name);
    if path.is_absolute() {
        return None;
    }
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(part)), None) => {
            let s = part.to_str()?.to_string();
            // rejects trailing separators and `.` forms that normalize away
            if s == name { Some(s) } else { None }
        }
        _ => None,
    }
}

/// Remove a trashinfo only if its realpath still resolves directly inside
/// `<trash>/info`. Best-effort bookkeeping; never touches user data.
fn remove_trashinfo_contained(trash: &Path, trashinfo: &Path) {
    let Ok(info_real) = fs::canonicalize(trash.join("info")) else {
        return;
    };
    let Ok(ti_real) = fs::canonicalize(trashinfo) else {
        return;
    };
    if ti_real.parent() == Some(info_real.as_path()) && ti_real.is_file() {
        let _ = fs::remove_file(trashinfo);
    }
}

fn resolve_trashinfo(trash: &Path, identifier: &str) -> Option<PathBuf> {
    // identifier: one normal component only; no absolute path, `.`/`..`,
    // separators. Candidates are ONLY under <trash>/info.
    let name = single_component(identifier)?;
    let info = trash.join("info");
    let info_real = fs::canonicalize(&info).ok()?;
    let mut candidates = Vec::new();
    if name.ends_with(".trashinfo") {
        candidates.push(info.join(&name));
    }
    // name inside info/ (also covers a trashed payload name in files/)
    candidates.push(info.join(format!("{name}.trashinfo")));
    for cand in candidates {
        let Ok(real) = fs::canonicalize(&cand) else {
            continue;
        };
        if !real.is_file() || real.parent() != Some(info_real.as_path()) {
            continue;
        }
        if real.extension().map(|e| e == "trashinfo").unwrap_or(false) {
            return Some(cand);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// irreversible operation approvals (`pkg_cache_prune`, `journal_vacuum`)
// ---------------------------------------------------------------------------

/// Fixed irreversible operation name. Also the artifact filename component;
/// user input never reaches the filename.
pub const OP_PKG_CACHE_PRUNE: &str = "pkg_cache_prune";
/// See [`OP_PKG_CACHE_PRUNE`].
pub const OP_JOURNAL_VACUUM: &str = "journal_vacuum";
/// Operations that require a one-time operator approval when `apply=true`.
pub const IRREVERSIBLE_OPERATIONS: [&str; 2] = [OP_PKG_CACHE_PRUNE, OP_JOURNAL_VACUUM];

/// One irreversible operation requesting operator approval.
///
/// The `approve-op` CLI (creator) and the apply-time verifier both build this
/// value, and [`IrreversibleOp::params`] is the ONE params builder, so stored
/// and expected objects have identical keys, order and values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrreversibleOp {
    /// `paccache -k <keep> -r --cachedir <cache_dir>`.
    PkgCachePrune { cache_dir: PathBuf, keep: u32 },
    /// `journalctl --vacuum-size=<max_size>`.
    JournalVacuum { max_size: String },
}

impl IrreversibleOp {
    /// Fixed operation string (also the artifact filename component).
    pub fn operation(&self) -> &'static str {
        match self {
            IrreversibleOp::PkgCachePrune { .. } => OP_PKG_CACHE_PRUNE,
            IrreversibleOp::JournalVacuum { .. } => OP_JOURNAL_VACUUM,
        }
    }

    /// Canonical `params` object shared by the approval creator and verifier.
    /// `keep` is a decimal string. A non-UTF-8 `cache_dir` is rejected with
    /// `-32602` (the production cache dir is ASCII).
    pub fn params(&self) -> Result<Value, RpcError> {
        match self {
            IrreversibleOp::PkgCachePrune { cache_dir, keep } => {
                let dir = cache_dir.to_str().ok_or_else(|| {
                    RpcError::invalid_params(
                        "cache_dir must be valid UTF-8 for an irreversible approval".to_string(),
                    )
                })?;
                Ok(Value::obj(vec![
                    ("cache_dir", Value::string(dir)),
                    ("keep", Value::string(&keep.to_string())),
                ]))
            }
            IrreversibleOp::JournalVacuum { max_size } => {
                Ok(Value::obj(vec![("max_size", Value::string(max_size))]))
            }
        }
    }
}

/// Parse `approve-op <operation> [key=value ...]`, applying defaults
/// [`PACMAN_CACHE_DIR`], [`DEFAULT_KEEP`], [`DEFAULT_MAX_SIZE`].
pub fn op_from_args(operation: &str, pairs: &[String]) -> Result<IrreversibleOp, RpcError> {
    if !IRREVERSIBLE_OPERATIONS.contains(&operation) {
        return Err(RpcError::invalid_params(format!(
            "unknown operation {operation:?}; expected one of {IRREVERSIBLE_OPERATIONS:?}"
        )));
    }
    let mut cache_dir: Option<PathBuf> = None;
    let mut keep: Option<u32> = None;
    let mut max_size: Option<String> = None;
    for pair in pairs {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| RpcError::invalid_params(format!("expected key=value, got {pair:?}")))?;
        match (operation, key) {
            (OP_PKG_CACHE_PRUNE, "cache_dir") => {
                if value.is_empty() {
                    return Err(RpcError::invalid_params(
                        "cache_dir must not be empty".to_string(),
                    ));
                }
                if cache_dir.replace(PathBuf::from(value)).is_some() {
                    return Err(duplicate_param(key));
                }
            }
            (OP_PKG_CACHE_PRUNE, "keep") => {
                let n = parse_keep_arg(value)?;
                if keep.replace(n).is_some() {
                    return Err(duplicate_param(key));
                }
            }
            (OP_JOURNAL_VACUUM, "max_size") => {
                if !valid_max_size(value) {
                    return Err(RpcError::invalid_params(format!(
                        "invalid max_size: {value:?} (e.g. 100M)"
                    )));
                }
                if max_size.replace(value.to_string()).is_some() {
                    return Err(duplicate_param(key));
                }
            }
            _ => {
                return Err(RpcError::invalid_params(format!(
                    "unknown parameter {key:?} for {operation}"
                )));
            }
        }
    }
    Ok(match operation {
        OP_PKG_CACHE_PRUNE => IrreversibleOp::PkgCachePrune {
            cache_dir: cache_dir.unwrap_or_else(|| PathBuf::from(PACMAN_CACHE_DIR)),
            keep: keep.unwrap_or(DEFAULT_KEEP),
        },
        _ => IrreversibleOp::JournalVacuum {
            max_size: max_size.unwrap_or_else(|| DEFAULT_MAX_SIZE.to_string()),
        },
    })
}

fn duplicate_param(key: &str) -> RpcError {
    RpcError::invalid_params(format!("duplicate parameter {key:?}"))
}

/// Strict non-negative decimal `u32` (`+3`, `-1`, `3.0` rejected).
fn parse_keep_arg(value: &str) -> Result<u32, RpcError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RpcError::invalid_params(format!(
            "keep must be a non-negative integer, got {value:?}"
        )));
    }
    value
        .parse::<u32>()
        .map_err(|_| RpcError::invalid_params(format!("keep out of range: {value:?}")))
}

/// `<state>/approvals/op-<operation>.approved` (operation is a fixed string).
pub fn op_approval_path(state_dir: &Path, operation: &str) -> PathBuf {
    plan::approvals_dir(state_dir).join(format!("op-{operation}.approved"))
}

/// Operator-side: write the one-time artifact atomically. The server never
/// calls this during apply; `maintenance-mcp approve-op` does.
pub fn create_op_approval(state_dir: &Path, op: &IrreversibleOp) -> Result<PathBuf, RpcError> {
    let path = op_approval_path(state_dir, op.operation());
    let body = Value::obj(vec![
        ("operation", Value::string(op.operation())),
        ("params", op.params()?),
        ("approved_at", Value::number(plan::now_secs())),
        ("pid", Value::number(std::process::id() as i64)),
    ]);
    plan::atomic_write(&path, json::to_string(&body).as_bytes()).map_err(|e| {
        RpcError::internal(format!("cannot write approval {}: {e}", path.display()))
    })?;
    Ok(path)
}

fn op_approval_error(path: &Path) -> RpcError {
    RpcError::internal(format!(
        "approval required: operator must create {} (server never creates it); \
         run `maintenance-mcp approve-op <operation> [key=value ...]` from an interactive TTY",
        path.display()
    ))
}

/// Recursively sort object pairs by key so equality is key-order-insensitive
/// (arrays keep their order; the JSON parser already rejects duplicate keys).
fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(pairs) => {
            let mut sorted: Vec<(String, Value)> = pairs
                .iter()
                .map(|(key, item)| (key.clone(), canonical_value(item)))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

/// Nanoseconds since the Unix epoch: collision-safe claim suffix (two claims
/// by the same pid within one second must not overwrite each other).
fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Verify the operator artifact: operation AND canonical params must match.
/// Missing, malformed or mismatched -> `-32603` naming the exact path.
///
/// Trust boundary: the artifact is an unauthenticated same-uid JSON file.
/// This is a human-process gate, not a cryptographic boundary; any process
/// running as the same user (including an agent shell) can write it. The TTY
/// gate binds the `approve-op` CLI, not the file. A hard boundary needs a
/// separate uid or an operator-held signature.
pub fn verify_op_approval(state_dir: &Path, op: &IrreversibleOp) -> Result<(), RpcError> {
    let path = op_approval_path(state_dir, op.operation());
    let expected = op.params()?;
    // Require a regular file: fs::read follows symlinks and could block on a
    // FIFO/device. Residual TOCTOU between this check and the read remains
    // (a same-uid attacker can swap the path anyway).
    let metadata = fs::symlink_metadata(&path).map_err(|_| op_approval_error(&path))?;
    if !metadata.file_type().is_file() {
        return Err(op_approval_error(&path));
    }
    let bytes = fs::read(&path).map_err(|_| op_approval_error(&path))?;
    let value = json::parse(&bytes).map_err(|_| op_approval_error(&path))?;
    let operation_ok = value.get("operation").and_then(Value::as_str) == Some(op.operation());
    let params_ok = value
        .get("params")
        .map(|stored| canonical_value(stored) == canonical_value(&expected))
        .unwrap_or(false);
    if !operation_ok || !params_ok {
        return Err(op_approval_error(&path));
    }
    Ok(())
}

/// Atomically claim a verified one-time artifact (`rename` to
/// `op-<operation>.approved.claimed.<unix_nanos>.<pid>`) and append the
/// `irreversible_apply` audit line. MUST run before the destructive command;
/// any failure refuses. Returns the claimed path.
pub fn claim_op_approval(state_dir: &Path, op: &IrreversibleOp) -> Result<PathBuf, RpcError> {
    let source = op_approval_path(state_dir, op.operation());
    let claimed = plan::approvals_dir(state_dir).join(format!(
        "op-{}.approved.claimed.{}.{}",
        op.operation(),
        now_nanos(),
        std::process::id()
    ));
    fs::rename(&source, &claimed).map_err(|e| {
        RpcError::internal(format!(
            "approval claim failed: cannot rename {} -> {}: {e} (already consumed?)",
            source.display(),
            claimed.display()
        ))
    })?;
    let params = op.params()?;
    plan::append_audit(
        state_dir,
        &Value::obj(vec![
            ("ts", Value::number(plan::now_secs())),
            ("event", Value::string("irreversible_apply")),
            ("operation", Value::string(op.operation())),
            ("params", params),
            ("claimed", Value::string(&fsutil::lossy(&claimed))),
            ("pid", Value::number(std::process::id() as i64)),
        ]),
    )
    .map_err(|e| {
        RpcError::internal(format!(
            "audit append failed; refusing irreversible apply: {e}"
        ))
    })?;
    Ok(claimed)
}

/// Verify then claim. `rename` is atomic, so exactly one concurrent caller can
/// claim a given artifact.
pub fn consume_op_approval(state_dir: &Path, op: &IrreversibleOp) -> Result<PathBuf, RpcError> {
    verify_op_approval(state_dir, op)?;
    claim_op_approval(state_dir, op)
}

// ---------------------------------------------------------------------------
// pkg_cache_prune
// ---------------------------------------------------------------------------

pub fn handle_pkg_cache_prune(input: &Value) -> Result<Value, RpcError> {
    let keep = parse_keep(input)?;
    let apply = input.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let state = state_dir()?;
    pkg_cache_prune_in(&state, Path::new(PACMAN_CACHE_DIR), keep, apply)
}

/// `pkg_cache_prune.keep`: absent/null -> [`DEFAULT_KEEP`]; strict non-negative
/// JSON integer `<= u32::MAX`. A plain `as u32` cast would wrap
/// `4294967296` to `0` (prune everything), so the bound is explicit.
fn parse_keep(input: &Value) -> Result<u32, RpcError> {
    match input.get("keep") {
        None | Some(Value::Null) => Ok(DEFAULT_KEEP),
        Some(Value::Number(raw)) => raw.parse::<u32>().map_err(|_| {
            RpcError::invalid_params(format!("keep must be an integer 0..={}", u32::MAX))
        }),
        Some(_) => Err(RpcError::invalid_params(format!(
            "keep must be an integer 0..={}",
            u32::MAX
        ))),
    }
}

/// Core; `state_dir` and `cache_dir` explicit for tests. `apply=true` is
/// irreversible and requires a claimed operator approval artifact.
pub fn pkg_cache_prune_in(
    state_dir: &Path,
    cache_dir: &Path,
    keep: u32,
    apply: bool,
) -> Result<Value, RpcError> {
    let paccache = find_paccache();
    pkg_cache_prune_in_with(state_dir, cache_dir, keep, apply, paccache.as_deref())
}

/// Core with explicit `paccache` (tests inject a fake; `None` = not found).
pub fn pkg_cache_prune_in_with(
    state_dir: &Path,
    cache_dir: &Path,
    keep: u32,
    apply: bool,
    paccache: Option<&Path>,
) -> Result<Value, RpcError> {
    let candidates = pkg_prune_candidates(cache_dir, keep);
    let bytes: u64 = candidates.iter().map(|c| c.size).sum();
    let mut candidate_json = Vec::new();
    for c in &candidates {
        candidate_json.push(Value::obj(vec![
            ("path", Value::string(&fsutil::lossy(&c.path))),
            ("name", Value::string(&c.name)),
            ("version", Value::string(&c.version)),
            ("size", Value::number(c.size.min(i64::MAX as u64) as i64)),
        ]));
    }

    if apply {
        // Irreversible; NOT via trash.
        let op = IrreversibleOp::PkgCachePrune {
            cache_dir: cache_dir.to_path_buf(),
            keep,
        };
        // Non-UTF-8 cache_dir -> -32602 before looking at any approval.
        op.params()?;
        // Resolve the binary BEFORE consuming the one-time approval: a
        // missing binary must not burn it.
        let paccache = paccache.ok_or_else(|| {
            RpcError::internal("paccache not found (pacman-contrib); apply unavailable".to_string())
        })?;
        consume_op_approval(state_dir, &op)?;
        let status = Command::new(paccache)
            .arg("-k")
            .arg(keep.to_string())
            .arg("-r")
            .arg("--cachedir")
            .arg(cache_dir)
            .output()
            .map_err(|e| RpcError::internal(format!("paccache -r failed: {e}")))?;
        if !status.status.success() {
            return Err(RpcError::internal(format!(
                "paccache -r exited {}",
                status.status
            )));
        }
    }

    // prefer shelling `paccache -k keep -d` dry-run listing when available;
    // pure-stdlib parsed `candidates` always provided; `paccache_dry_run_listing`
    // carries raw `paccache -d` output when pacman-contrib is present.
    let paccache_listing = if apply {
        None
    } else {
        paccache.and_then(|p| paccache_dry_run(p, cache_dir, keep))
    };
    let dry = !apply;
    Ok(Value::obj(vec![
        ("dry_run", Value::boolean(dry)),
        ("apply", Value::boolean(apply)),
        ("keep", Value::number(keep as i64)),
        ("candidates", Value::arr(candidate_json)),
        ("bytes", Value::number(bytes.min(i64::MAX as u64) as i64)),
        (
            "paccache_dry_run_listing",
            paccache_listing
                .map(|s| Value::string(&s))
                .unwrap_or(Value::Null),
        ),
        (
            "note",
            Value::string(if apply {
                "applied paccache -r (irreversible, not trash)"
            } else {
                "dry-run; no changes; apply=true requires operator approval (approve-op)"
            }),
        ),
    ]))
}

/// A prunable cached package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgCandidate {
    pub path: PathBuf,
    pub name: String,
    pub version: String,
    pub size: u64,
}

/// `*.pkg.tar.*` older versions beyond `keep` per package (parsed from name).
pub fn pkg_prune_candidates(cache_dir: &Path, keep: u32) -> Vec<PkgCandidate> {
    let mut by_pkg: std::collections::BTreeMap<String, Vec<PkgCandidate>> =
        std::collections::BTreeMap::new();
    let rd = match fs::read_dir(cache_dir) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let fname = match p.file_name().and_then(|n| n.to_str()) {
            Some(f) => f,
            None => continue,
        };
        if !is_pkg_tar(fname) {
            continue;
        }
        if let Some((name, version)) = parse_pkg_filename(fname) {
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            by_pkg.entry(name.clone()).or_default().push(PkgCandidate {
                path: p,
                name,
                version,
                size,
            });
        }
    }
    let mut out = Vec::new();
    for (_name, mut versions) in by_pkg {
        // newest first: keep first `keep`, prune rest. alpm/rpm-style
        // comparison (epoch, numeric/alpha segments, pkgrel); no paccache
        // dependency for ordering (paccache still used for apply).
        versions.sort_by(|a, b| vercmp(&b.version, &a.version));
        for cand in versions.into_iter().skip(keep as usize) {
            out.push(cand);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// `paccache -k keep -d` dry-run listing (raw stdout). None on failure.
pub fn paccache_dry_run(paccache: &Path, cache_dir: &Path, keep: u32) -> Option<String> {
    let out = Command::new(paccache)
        .arg("-k")
        .arg(keep.to_string())
        .arg("-d")
        .arg("--cachedir")
        .arg(cache_dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(s)
}

/// `*.pkg.tar.*` (e.g. `.zst`, `.xz`, `.gz`); excludes `.sig`.
pub fn is_pkg_tar(fname: &str) -> bool {
    !fname.ends_with(".sig") && fname.contains(".pkg.tar.")
}

/// Parse Arch `name-version-pkgrel-arch.pkg.tar.*`. `name` may contain `-`;
/// `version` = `pkgver-pkgrel`. Split from the right. Version ordering is
/// [`vercmp`] (alpm/rpm-style); `paccache` is still used for apply.
pub fn parse_pkg_filename(fname: &str) -> Option<(String, String)> {
    let stem = fname.split(".pkg.tar.").next()?;
    // stem = name-version-pkgrel-arch ; drop trailing arch
    let (rest, _arch) = stem.rsplit_once('-')?;
    // rest = name-version-pkgrel ; split version from right: name-version + pkgrel
    let (name_ver, pkgrel) = rest.rsplit_once('-')?;
    let (name, pkgver) = name_ver.rsplit_once('-')?;
    if name.is_empty() || pkgver.is_empty() || pkgrel.is_empty() {
        return None;
    }
    let version = format!("{pkgver}-{pkgrel}");
    Some((name.to_string(), version))
}

/// alpm/rpm-style version comparison (std-only): epoch, then pkgver, then
/// pkgrel, comparing alternating numeric/alpha segments. Numeric segments are
/// newer than alpha; a remaining alpha suffix is a pre-release.
pub fn vercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn split_epoch(v: &str) -> (u64, &str) {
        match v.split_once(':') {
            Some((e, rest)) if !e.is_empty() && e.bytes().all(|x| x.is_ascii_digit()) => {
                (e.parse().unwrap_or(u64::MAX), rest)
            }
            _ => (0, v),
        }
    }
    fn split_pkgrel(v: &str) -> (&str, &str) {
        match v.rsplit_once('-') {
            Some((ver, rel)) if !ver.is_empty() && !rel.is_empty() => (ver, rel),
            _ => (v, ""),
        }
    }
    let (ea, va) = split_epoch(a);
    let (eb, vb) = split_epoch(b);
    match ea.cmp(&eb) {
        Ordering::Equal => {}
        ord => return ord,
    }
    let (va, ra) = split_pkgrel(va);
    let (vb, rb) = split_pkgrel(vb);
    match vercmp_part(va, vb) {
        Ordering::Equal => {}
        ord => return ord,
    }
    vercmp_part(ra, rb)
}

fn vercmp_part(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < ab.len() && j < bb.len() {
        while i < ab.len() && !ab[i].is_ascii_alphanumeric() {
            i += 1;
        }
        while j < bb.len() && !bb[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if i >= ab.len() || j >= bb.len() {
            break;
        }
        let (si, sj) = (i, j);
        let numeric = ab[i].is_ascii_digit();
        if numeric {
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < ab.len() && ab[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        let seg_a = &a[si..i];
        let seg_b = &b[sj..j];
        if seg_b.is_empty() {
            // segment type mismatch: numeric is always newer than alpha
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let ord = if numeric {
            // leading zeros are insignificant; more digits = larger
            let na = seg_a.trim_start_matches('0');
            let nb = seg_b.trim_start_matches('0');
            na.len().cmp(&nb.len()).then_with(|| na.cmp(nb))
        } else {
            seg_a.cmp(seg_b)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    while i < ab.len() && !ab[i].is_ascii_alphanumeric() {
        i += 1;
    }
    while j < bb.len() && !bb[j].is_ascii_alphanumeric() {
        j += 1;
    }
    match (i < ab.len(), j < bb.len()) {
        (false, false) => Ordering::Equal,
        // remaining alpha = pre-release (older); remaining numeric = newer
        (true, false) => {
            if ab[i].is_ascii_alphabetic() {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (false, true) => {
            if bb[j].is_ascii_alphabetic() {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (true, true) => Ordering::Equal, // unreachable: the loop continues
    }
}

// ---------------------------------------------------------------------------
// journal_vacuum
// ---------------------------------------------------------------------------

pub fn handle_journal_vacuum(input: &Value) -> Result<Value, RpcError> {
    let max_size = match input.get("max_size") {
        None | Some(Value::Null) => DEFAULT_MAX_SIZE.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "max_size must be a string".to_string(),
            ));
        }
    };
    if !valid_max_size(&max_size) {
        return Err(RpcError::invalid_params(format!(
            "invalid max_size: {max_size:?} (e.g. 100M)"
        )));
    }
    let apply = input.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let state = state_dir()?;
    journal_vacuum_in(&state, &max_size, apply)
}

/// Core. dry-run reports `journalctl --disk-usage` before. `apply=true` runs
/// `journalctl --vacuum-size=...` (root, destructive) only after a verified,
/// claimed operator approval artifact.
pub fn journal_vacuum_in(state_dir: &Path, max_size: &str, apply: bool) -> Result<Value, RpcError> {
    let journalctl = find_journalctl();
    journal_vacuum_in_with(state_dir, max_size, apply, journalctl.as_deref())
}

/// Core with explicit `journalctl` (tests inject a fake; `None` = not found).
pub fn journal_vacuum_in_with(
    state_dir: &Path,
    max_size: &str,
    apply: bool,
    journalctl: Option<&Path>,
) -> Result<Value, RpcError> {
    let journalctl =
        journalctl.ok_or_else(|| RpcError::internal("journalctl not found".to_string()))?;
    let before = disk_usage(journalctl).unwrap_or_else(|| "unknown".into());
    let mut after: Option<String> = None;
    if apply {
        // Irreversible; root. The binary is resolved above, BEFORE the
        // one-time approval is consumed.
        let op = IrreversibleOp::JournalVacuum {
            max_size: max_size.to_string(),
        };
        op.params()?;
        consume_op_approval(state_dir, &op)?;
        let status = Command::new(journalctl)
            .arg(format!("--vacuum-size={max_size}"))
            .output()
            .map_err(|e| RpcError::internal(format!("journalctl --vacuum-size failed: {e}")))?;
        if !status.status.success() {
            return Err(RpcError::internal(format!(
                "journalctl --vacuum-size exited {}",
                status.status
            )));
        }
        after = disk_usage(journalctl);
    }
    Ok(Value::obj(vec![
        ("dry_run", Value::boolean(!apply)),
        ("apply", Value::boolean(apply)),
        ("max_size", Value::string(max_size)),
        ("before", Value::string(&before)),
        (
            "after",
            after.map(|s| Value::string(&s)).unwrap_or(Value::Null),
        ),
        (
            "note",
            Value::string(if apply {
                "applied journalctl --vacuum-size (root, destructive)"
            } else {
                "dry-run; no changes; apply=true requires operator approval (approve-op) and root"
            }),
        ),
    ]))
}

fn disk_usage(journalctl: &Path) -> Option<String> {
    let out = Command::new(journalctl).arg("--disk-usage").output().ok()?;
    let mut s = String::new();
    s.push_str(&String::from_utf8_lossy(&out.stdout));
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    let s = s.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// `max_size` like `100M`, `50K`, `1G`, `1048576`. No flags/injection.
pub fn valid_max_size(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let (digits, suffix) = match s.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (&s[..s.len() - 1], c),
        _ => (s, ' '),
    };
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && matches!(suffix, ' ' | 'K' | 'M' | 'G' | 'T' | 'k' | 'm' | 'g' | 't')
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn string_array(v: Option<&Value>, field: &str) -> Result<Vec<String>, RpcError> {
    match v {
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(
                    item.as_str()
                        .ok_or_else(|| {
                            RpcError::invalid_params(format!("{field} entries must be strings"))
                        })?
                        .to_string(),
                );
            }
            Ok(out)
        }
        _ => Err(RpcError::invalid_params(format!(
            "missing required array field '{field}'"
        ))),
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let base = std::env::temp_dir().join(format!(
                "mcp-cleanup-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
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

    // ---- registry ----
    #[test]
    fn registry_entries_six_honest_open_world_false() {
        let entries = registry_entries();
        assert_eq!(entries.len(), 6);
        let names: Vec<_> = entries.iter().map(|t| t.name).collect();
        for n in [
            "cleanup_plan",
            "cleanup_apply",
            "trash_list",
            "trash_restore",
            "pkg_cache_prune",
            "journal_vacuum",
        ] {
            assert!(names.contains(&n), "missing {n}");
        }
        for t in &entries {
            assert!(!t.annotations.open_world_hint);
        }
        let ca = entries.iter().find(|t| t.name == "cleanup_apply").unwrap();
        assert!(ca.annotations.destructive_hint);
        let tl = entries.iter().find(|t| t.name == "trash_list").unwrap();
        assert!(tl.annotations.read_only_hint && !tl.annotations.destructive_hint);
    }

    // ---- deny list (reuse fsutil; re-verify) ----
    #[test]
    fn plan_blocks_denied_components() {
        let dir = TempDir::new("deny");
        // create real dirs/files inside a temp home-like tree
        let allowed = dir.path().join("work");
        fs::create_dir_all(&allowed).unwrap();
        fs::write(allowed.join("file.txt"), b"hello").unwrap();
        // denied components that exist:
        let git = allowed.join(".git");
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("config"), b"x").unwrap();
        let pem = allowed.join("key.pem");
        fs::write(&pem, b"x").unwrap();
        let key = allowed.join("id_rsa");
        fs::write(&key, b"x").unwrap();
        let db = allowed.join("data.db");
        fs::write(&db, b"x").unwrap();
        let hidden = allowed.join(".hidden");
        fs::write(&hidden, b"x").unwrap();

        let state = TempDir::new("state");
        let res = cleanup_plan_full(
            state.path(),
            &[
                allowed.join("file.txt").to_string_lossy().into(),
                git.join("config").to_string_lossy().into(),
                pem.to_string_lossy().into(),
                key.to_string_lossy().into(),
                db.to_string_lossy().into(),
                hidden.to_string_lossy().into(),
            ],
            "test",
            false,
        )
        .unwrap();
        let blocked = res.get("blocked").unwrap().as_array().unwrap();
        assert!(!blocked.is_empty());
        let items = res.get("items").unwrap().as_array().unwrap();
        assert!(items.iter().any(|i| {
            i.get("path")
                .unwrap()
                .as_str()
                .unwrap()
                .ends_with("file.txt")
        }));
        // blocked contains .git, *.pem, id_*, *.db, home dotfile
        let blocked_paths: Vec<String> = blocked
            .iter()
            .map(|b| b.get("path").unwrap().as_str().unwrap().to_string())
            .collect();
        assert!(blocked_paths.iter().any(|p| p.contains(".git")));
        assert!(blocked_paths.iter().any(|p| p.ends_with("key.pem")));
        assert!(blocked_paths.iter().any(|p| p.ends_with("id_rsa")));
        assert!(blocked_paths.iter().any(|p| p.ends_with("data.db")));
        assert!(blocked_paths.iter().any(|p| p.ends_with(".hidden")));
    }

    // ---- allow_hidden ----

    #[test]
    fn allow_hidden_default_false_strict_boolean() {
        // absent -> false
        let base = vec![
            ("paths", Value::arr(vec![Value::string("/x")])),
            ("reason", Value::string("t")),
        ];
        assert!(!parse_allow_hidden(&Value::obj(base.clone())).unwrap());
        // explicit booleans accepted
        let mut with_true = base.clone();
        with_true.push(("allow_hidden", Value::Bool(true)));
        assert!(parse_allow_hidden(&Value::obj(with_true)).unwrap());
        let mut with_false = base.clone();
        with_false.push(("allow_hidden", Value::Bool(false)));
        assert!(!parse_allow_hidden(&Value::obj(with_false)).unwrap());
        // strict type: string/number/null/array/object -> -32602 invalid params
        let invalids = vec![
            Value::string("true"),
            Value::string("false"),
            Value::string("yes"),
            Value::string("1"),
            Value::string(""),
            Value::Number("1".into()),
            Value::Number("0".into()),
            Value::Number("1.0".into()),
            Value::Null,
            Value::Array(vec![Value::Bool(true)]),
            Value::obj(vec![("x", Value::Bool(true))]),
        ];
        for bad in invalids {
            let mut input = base.clone();
            input.push(("allow_hidden", bad.clone()));
            let err = parse_allow_hidden(&Value::obj(input)).expect_err("invalid allow_hidden");
            assert_eq!(
                err.code,
                crate::rpc::INVALID_PARAMS,
                "bad allow_hidden {bad:?}"
            );
        }
    }

    #[test]
    fn allow_hidden_invalid_rejected_by_cleanup_plan_handler() {
        // handler-level: -32602 before touching state
        let invalids = vec![
            Value::string("true"),
            Value::Number("1".into()),
            Value::Null,
            Value::Array(vec![]),
        ];
        for bad in invalids {
            let input = Value::obj(vec![
                ("paths", Value::arr(vec![Value::string("/nonexistent-xyz")])),
                ("reason", Value::string("t")),
                ("allow_hidden", bad.clone()),
            ]);
            let err = handle_cleanup_plan(&input).expect_err("invalid allow_hidden");
            assert_eq!(err.code, crate::rpc::INVALID_PARAMS, "{bad:?}");
        }
    }

    #[test]
    fn allow_hidden_lifts_dotdir_only_not_explicit_deny() {
        let dir = TempDir::new("hidden");
        let state = TempDir::new("hidden-state");
        let hidden = dir.path().join(".cache");
        fs::create_dir_all(hidden.join(".git")).unwrap();
        fs::write(hidden.join("note.txt"), b"x").unwrap();
        fs::write(hidden.join(".secret"), b"x").unwrap();
        fs::write(hidden.join("id_rsa"), b"x").unwrap();
        fs::write(hidden.join("key.pem"), b"x").unwrap();
        fs::write(hidden.join("key.key"), b"x").unwrap();
        fs::write(hidden.join("vault.kdbx"), b"x").unwrap();
        fs::write(hidden.join("data.db"), b"x").unwrap();
        fs::write(hidden.join(".git").join("config"), b"x").unwrap();

        let note = hidden.join("note.txt").to_string_lossy().into_owned();
        // allow_hidden=false: dot-directory component blocked
        let res = cleanup_plan_full(state.path(), std::slice::from_ref(&note), "t", false).unwrap();
        assert!(res.get("items").unwrap().as_array().unwrap().is_empty());
        assert!(!res.get("blocked").unwrap().as_array().unwrap().is_empty());
        // allow_hidden=true: dot-directory component allowed
        let res = cleanup_plan_full(state.path(), &[note], "t", true).unwrap();
        assert_eq!(res.get("items").unwrap().as_array().unwrap().len(), 1);
        // ...and stored in the plan
        let id = res.get("plan_id").unwrap().as_str().unwrap();
        let stored = plan::load_plan(state.path(), id).unwrap();
        assert!(stored.allow_hidden, "allow_hidden stored in Plan");
        // ...and hidden dotfile names are no longer blocked by the hidden rule
        let dot = hidden.join(".secret").to_string_lossy().into_owned();
        let res = cleanup_plan_full(state.path(), &[dot], "t", true).unwrap();
        assert_eq!(res.get("items").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn allow_hidden_true_still_blocks_explicit_deny() {
        let dir = TempDir::new("hidden-deny");
        let state = TempDir::new("hidden-deny-state");
        let hidden = dir.path().join(".cache");
        fs::create_dir_all(hidden.join(".git")).unwrap();
        fs::write(hidden.join("id_rsa"), b"x").unwrap();
        fs::write(hidden.join("key.pem"), b"x").unwrap();
        fs::write(hidden.join("key.key"), b"x").unwrap();
        fs::write(hidden.join("vault.kdbx"), b"x").unwrap();
        fs::write(hidden.join("data.db"), b"x").unwrap();
        fs::write(hidden.join(".git").join("config"), b"x").unwrap();

        let paths = vec![
            hidden.join("id_rsa").to_string_lossy().into_owned(),
            hidden.join("key.pem").to_string_lossy().into_owned(),
            hidden.join("key.key").to_string_lossy().into_owned(),
            hidden.join("vault.kdbx").to_string_lossy().into_owned(),
            hidden.join("data.db").to_string_lossy().into_owned(),
            hidden
                .join(".git")
                .join("config")
                .to_string_lossy()
                .into_owned(),
        ];
        let res = cleanup_plan_full(state.path(), &paths, "t", true).unwrap();
        assert!(
            res.get("items").unwrap().as_array().unwrap().is_empty(),
            "explicit deny stays blocked with allow_hidden=true: {res:?}"
        );
        assert_eq!(
            res.get("blocked").unwrap().as_array().unwrap().len(),
            paths.len()
        );

        // pure deny check: system dirs stay blocked with allow_hidden=true
        for p in [
            "/etc/passwd",
            "/usr/bin/x",
            "/boot/x",
            "/var/lib/x",
            "/etc",
            "/usr",
            "/boot",
            "/var/lib",
        ] {
            assert!(
                fsutil::is_denied(Path::new(p), true),
                "{p} must stay denied with allow_hidden=true"
            );
        }
        // ...and explicit deny names stay blocked inside hidden dirs
        for p in [
            "/tmp/.h/id_x",
            "/tmp/.h/a.pem",
            "/tmp/.h/a.key",
            "/tmp/.h/a.kdbx",
            "/tmp/.h/a.db",
            "/tmp/.h/.git/config",
        ] {
            assert!(
                fsutil::is_denied(Path::new(p), true),
                "{p} must stay denied with allow_hidden=true"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn apply_deny_recheck_with_allow_hidden_true_still_blocks_explicit_deny() {
        let dir = TempDir::new("apply-deny");
        let hidden = dir.path().join(".work");
        fs::create_dir_all(&hidden).unwrap();
        let pem = hidden.join("key.pem");
        fs::write(&pem, b"x").unwrap();
        let item = PlanItem {
            canonical: pem.to_string_lossy().into(),
            size: 1,
            kind: "file".into(),
            risk: "low".into(),
            allowed: true,
            reason: String::new(),
            dev: 0,
            ino: 0,
            nlink: 1,
            mtime: 0,
            mtime_nsec: 0,
        };
        // deny re-check runs before identity verify / gio; allow_hidden=true does NOT lift it
        let err = apply_one(dir.path(), "p", &item, Path::new("/nonexistent-gio"), true)
            .err()
            .expect("must block explicit deny with allow_hidden=true");
        assert!(err.1.contains("deny"), "{err:?}");
    }

    #[test]
    fn bootevil_not_blocked_but_boot_is() {
        // pure deny logic via fsutil; /bootevil sibling NOT denied
        assert!(!fsutil::is_denied(Path::new("/bootevil/x"), false));
        assert!(fsutil::is_denied(Path::new("/boot/x"), false));
    }

    #[test]
    fn nonexistent_rejected() {
        let state = TempDir::new("nonexistent");
        let res = cleanup_plan_full(
            state.path(),
            &["/definitely/not/here/xyz".into()],
            "t",
            false,
        )
        .unwrap();
        assert!(res.get("items").unwrap().as_array().unwrap().is_empty());
        assert!(!res.get("blocked").unwrap().as_array().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_rejected_after_canonicalize() {
        let dir = TempDir::new("symlink");
        // denied target tree
        let denied = dir.path().join(".git");
        fs::create_dir_all(&denied).unwrap();
        fs::write(denied.join("secret"), b"x").unwrap();
        // allowed dir containing symlink pointing to denied target
        let allowed = dir.path().join("work");
        fs::create_dir_all(&allowed).unwrap();
        let link = allowed.join("escape");
        std::os::unix::fs::symlink(denied.join("secret"), &link).unwrap();
        let state = TempDir::new("symstate");
        let res =
            cleanup_plan_full(state.path(), &[link.to_string_lossy().into()], "t", false).unwrap();
        assert!(
            res.get("items").unwrap().as_array().unwrap().is_empty(),
            "symlink escape must not be allowed"
        );
        assert!(!res.get("blocked").unwrap().as_array().unwrap().is_empty());
    }

    // ---- risk ----
    #[test]
    fn risk_classification() {
        assert_eq!(classify_risk(Path::new("/x/cache/foo"), "file", 10), "low");
        assert_eq!(classify_risk(Path::new("/x/foo.cache"), "file", 10), "low");
        assert_eq!(
            classify_risk(Path::new("/x/config.toml"), "file", 10),
            "high"
        );
        assert_eq!(classify_risk(Path::new("/x/app.json"), "file", 10), "high");
        assert_eq!(classify_risk(Path::new("/x/subdir"), "dir", 10), "high");
        assert_eq!(
            classify_risk(Path::new("/x/big.bin"), "file", 100 * 1024 * 1024),
            "medium"
        );
        assert_eq!(classify_risk(Path::new("/x/small.txt"), "file", 10), "low");
    }

    // ---- trashinfo parsing ----
    #[test]
    fn parse_trashinfo_url_decoded() {
        let dir = TempDir::new("trashinfo");
        let info = dir.path().join("info");
        fs::create_dir_all(&info).unwrap();
        let p = info.join("my%20file.txt.trashinfo");
        fs::write(
            &p,
            "[Trash Info]\nPath=/home/u/a%20b%2Fc.txt\nDeletionDate=2026-12-05T10:00:00\n",
        )
        .unwrap();
        let (name, original, ts) = parse_trashinfo(&p).unwrap();
        assert_eq!(name, "my file.txt");
        assert_eq!(original, "/home/u/a b/c.txt");
        assert_eq!(ts, "2026-12-05T10:00:00");
    }

    #[test]
    fn url_decode_percent() {
        assert_eq!(url_decode("a%20b"), "a b");
        assert_eq!(url_decode("%2F"), "/");
        assert_eq!(url_decode("%41%42"), "AB");
        assert_eq!(url_decode("a+b"), "a+b"); // + not space
        assert_eq!(url_decode("100%"), "100%"); // dangling %
        assert_eq!(url_decode("%zz"), "%zz"); // invalid hex kept
    }

    // ---- trash_list / trash_restore (fake trash, no real trash) ----
    #[cfg(unix)]
    #[test]
    fn trash_list_and_restore_no_clobber_deny() {
        let trash = TempDir::new("trash");
        let trashdir = trash.path();
        fs::create_dir_all(trashdir.join("info")).unwrap();
        fs::create_dir_all(trashdir.join("files")).unwrap();
        // original parent (allowed, not denied)
        let home = TempDir::new("home");
        let original = home.path().join("note.txt");
        // trashed payload
        fs::write(trashdir.join("files").join("note.txt"), b"hello").unwrap();
        // trashinfo
        let target = original.to_string_lossy();
        let encoded = target.replace(' ', "%20");
        fs::write(
            trashdir.join("info").join("note.txt.trashinfo"),
            format!("[Trash Info]\nPath={encoded}\nDeletionDate=2026-12-05T09:00:00\n"),
        )
        .unwrap();

        // list
        let items = trash_list_in(trashdir, usize::MAX);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].get("original").unwrap().as_str().unwrap(), target);
        assert_eq!(items[0].get("size").unwrap().as_i64().unwrap(), 5);

        // no-clobber: create target first -> fail
        fs::write(&original, b"existing").unwrap();
        let r = trash_restore_in(trashdir, &["note.txt".to_string()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(!r.get("failed").unwrap().as_array().unwrap().is_empty());
        // remove existing target (test-local temp; not user data) then restore
        let _ = fs::remove_file(&original);
        let r = trash_restore_in(trashdir, &["note.txt".to_string()]).unwrap();
        assert_eq!(
            r.get("restored").unwrap().as_array().unwrap().len(),
            1,
            "{r:?}"
        );
        assert_eq!(fs::read_to_string(&original).unwrap(), "hello");
        // trashinfo removed; payload moved
        assert!(!trashdir.join("info").join("note.txt.trashinfo").exists());
        assert!(!trashdir.join("files").join("note.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn trash_restore_deny_recheck_and_parent_missing() {
        let trash = TempDir::new("trash2");
        let trashdir = trash.path();
        fs::create_dir_all(trashdir.join("info")).unwrap();
        fs::create_dir_all(trashdir.join("files")).unwrap();
        fs::write(trashdir.join("files").join("x"), b"x").unwrap();
        // target inside denied .git
        let denied_parent = trash.path().join(".git");
        fs::create_dir_all(&denied_parent).unwrap();
        let target = denied_parent.join("config");
        fs::write(
            trashdir.join("info").join("x.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                target.to_string_lossy()
            ),
        )
        .unwrap();
        let r = trash_restore_in(trashdir, &["x".to_string()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(
            !r.get("failed").unwrap().as_array().unwrap().is_empty(),
            "deny re-check"
        );
        // payload untouched on deny
        assert!(trashdir.join("files").join("x").exists());

        // parent missing
        let trash3 = TempDir::new("trash3");
        fs::create_dir_all(trash3.path().join("info")).unwrap();
        fs::create_dir_all(trash3.path().join("files")).unwrap();
        fs::write(trash3.path().join("files").join("y"), b"y").unwrap();
        let missing_parent = trash3.path().join("no-such-dir").join("y");
        fs::write(
            trash3.path().join("info").join("y.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                missing_parent.to_string_lossy()
            ),
        )
        .unwrap();
        let r = trash_restore_in(trash3.path(), &["y".to_string()]).unwrap();
        assert!(
            !r.get("failed").unwrap().as_array().unwrap().is_empty(),
            "parent missing"
        );
    }

    // ---- pkg_cache_prune ----
    #[test]
    fn parse_pkg_filename_arch() {
        assert_eq!(
            parse_pkg_filename("foo-1.0-1-x86_64.pkg.tar.zst"),
            Some(("foo".into(), "1.0-1".into()))
        );
        assert_eq!(
            parse_pkg_filename("libwebp-utils-1.6.0-2-x86_64.pkg.tar.zst"),
            Some(("libwebp-utils".into(), "1.6.0-2".into()))
        );
        assert_eq!(
            parse_pkg_filename("a-b-c-1.0-1-any.pkg.tar.xz"),
            Some(("a-b-c".into(), "1.0-1".into()))
        );
        assert!(parse_pkg_filename("not-a-package").is_none());
        assert!(!is_pkg_tar("foo.pkg.tar.zst.sig"));
        assert!(is_pkg_tar("foo.pkg.tar.zst"));
    }

    #[test]
    fn pkg_cache_prune_keeps_n_dryrun() {
        let dir = TempDir::new("pkgcache");
        // 4 versions of foo + 1 of bar
        for v in ["1.0-1", "1.1-1", "1.2-1", "1.3-1"] {
            fs::write(dir.path().join(format!("foo-{v}-x86_64.pkg.tar.zst")), b"x").unwrap();
        }
        fs::write(dir.path().join("bar-2.0-1-x86_64.pkg.tar.zst"), b"xx").unwrap();
        // pure core (no paccache dependency in test)
        let pure = pkg_prune_candidates(dir.path(), 3);
        assert_eq!(pure.len(), 1, "foo has 4 versions, keep 3 -> 1; bar kept");
        assert_eq!(pure[0].name, "foo");
        // dry-run shape (state_dir is not touched without apply)
        let state = TempDir::new("pkgcache-state");
        let res = pkg_cache_prune_in(state.path(), dir.path(), 3, false).unwrap();
        assert!(res.get("dry_run").unwrap().as_bool().unwrap());
        assert!(!res.get("apply").unwrap().as_bool().unwrap());
        assert!(res.get("candidates").unwrap().as_array().is_some());
        // nothing removed (dry-run)
        assert!(dir.path().join("foo-1.0-1-x86_64.pkg.tar.zst").exists());
    }

    #[test]
    fn vercmp_alpm_style() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        assert_eq!(vercmp("1.10-1", "1.9-1"), Greater);
        assert_eq!(vercmp("1.9-1", "1.10-1"), Less);
        assert_eq!(vercmp("1.0a", "1.0"), Less);
        assert_eq!(vercmp("1.0", "1.0.1"), Less);
        assert_eq!(vercmp("1.0-1", "1.0-2"), Less);
        assert_eq!(vercmp("1.0-1", "1.0-1"), Equal);
        assert_eq!(vercmp("1.0", "1.0"), Equal);
        // epoch wins over pkgver
        assert_eq!(vercmp("2:1.0-1", "1:9.9-9"), Greater);
        assert_eq!(vercmp("1:1.0-1", "2.0-1"), Greater);
        assert_eq!(vercmp("1:1.0-1", "1:1.0-2"), Less);
        // numeric pkgrel beats absent pkgrel
        assert_eq!(vercmp("1.0-0", "1.0"), Greater);
    }

    #[test]
    fn pkg_prune_uses_version_order_not_lexicographic() {
        let dir = TempDir::new("pkgorder");
        for v in ["1.9-1", "1.10-1"] {
            fs::write(dir.path().join(format!("foo-{v}-x86_64.pkg.tar.zst")), b"x").unwrap();
        }
        let cand = pkg_prune_candidates(dir.path(), 1);
        assert_eq!(cand.len(), 1);
        assert_eq!(cand[0].version, "1.9-1", "keep newest 1.10, prune 1.9");
    }

    #[test]
    fn trash_list_limit_strict() {
        let lim = |v: Option<Value>| {
            let input = match v {
                Some(v) => Value::obj(vec![("limit", v)]),
                None => Value::obj(vec![]),
            };
            parse_trash_limit(&input)
        };
        assert_eq!(lim(None).unwrap(), 20);
        assert_eq!(lim(Some(Value::Null)).unwrap(), 20);
        assert_eq!(lim(Some(Value::number(0))).unwrap(), 0);
        assert_eq!(lim(Some(Value::number(20))).unwrap(), 20);
        for bad in [
            Value::number(-1),
            Value::number(21),
            Value::Number("1.5".into()),
            Value::string("1"),
            Value::Bool(true),
            Value::arr(vec![]),
        ] {
            assert_eq!(
                lim(Some(bad.clone())).unwrap_err().code,
                crate::rpc::INVALID_PARAMS,
                "bad limit {bad:?}"
            );
        }
    }

    #[test]
    fn trash_list_limit_caps_entries() {
        let trash = TempDir::new("trashcap");
        fs::create_dir_all(trash.path().join("info")).unwrap();
        fs::create_dir_all(trash.path().join("files")).unwrap();
        for i in 0..21 {
            let name = format!("f{i:02}.txt");
            fs::write(trash.path().join("files").join(&name), b"x").unwrap();
            fs::write(
                trash.path().join("info").join(format!("{name}.trashinfo")),
                format!("[Trash Info]\nPath=/home/u/{name}\nDeletionDate=t\n"),
            )
            .unwrap();
        }
        assert_eq!(trash_list_in(trash.path(), 20).len(), 20);
        assert_eq!(trash_list_in(trash.path(), 21).len(), 21);
    }

    #[test]
    fn string_array_validation() {
        let err = string_array(None, "paths").unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        for bad in [
            Value::Null,
            Value::obj(vec![("a", Value::string("b"))]),
            Value::string("x"),
            Value::arr(vec![Value::number(1)]),
        ] {
            let err = string_array(Some(&bad), "paths").unwrap_err();
            assert_eq!(err.code, crate::rpc::INVALID_PARAMS, "{bad:?}");
        }
        assert_eq!(
            string_array(Some(&Value::arr(vec![Value::string("a")])), "paths").unwrap(),
            vec!["a".to_string()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn trash_restore_containment_rejects_external_traversal_symlink() {
        let trash = TempDir::new("trashsec");
        let info = trash.path().join("info");
        let files = trash.path().join("files");
        fs::create_dir_all(&info).unwrap();
        fs::create_dir_all(&files).unwrap();
        let outside = TempDir::new("outside");
        let external_info = outside.path().join("evil.trashinfo");
        let dest = outside.path().join("victim.txt");
        fs::write(
            &external_info,
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                dest.to_string_lossy()
            ),
        )
        .unwrap();
        fs::write(files.join("evil"), b"payload").unwrap();

        // absolute identifier to an external trashinfo -> rejected, untouched
        let r = trash_restore_in(trash.path(), &[external_info.to_string_lossy().into()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(!r.get("failed").unwrap().as_array().unwrap().is_empty());
        assert!(external_info.exists(), "external trashinfo left intact");
        assert!(files.join("evil").exists());

        // `..` / separator / absolute identifiers -> rejected
        for id in [
            "../evil.trashinfo",
            "a/../evil.trashinfo",
            "./evil.trashinfo",
            "/etc/passwd",
            "",
        ] {
            let r = trash_restore_in(trash.path(), &[id.into()]).unwrap();
            assert!(
                r.get("restored").unwrap().as_array().unwrap().is_empty(),
                "identifier {id:?}"
            );
        }
        assert!(external_info.exists());

        // symlink inside info/ pointing outside -> rejected
        std::os::unix::fs::symlink(&external_info, info.join("evil.trashinfo")).unwrap();
        let r = trash_restore_in(trash.path(), &["evil.trashinfo".into()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(external_info.exists());
        assert!(files.join("evil").exists());
        fs::remove_file(info.join("evil.trashinfo")).unwrap();

        // payload name traversal decoded from trashinfo name -> rejected
        fs::write(
            info.join("..%2Fvictim.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                dest.to_string_lossy()
            ),
        )
        .unwrap();
        let r = trash_restore_in(trash.path(), &["..%2Fvictim.trashinfo".into()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(!r.get("failed").unwrap().as_array().unwrap().is_empty());
        assert!(!dest.exists(), "target must not be created");

        // payload symlink escaping files/ -> rejected
        let secret = outside.path().join("secret");
        fs::write(&secret, b"s").unwrap();
        std::os::unix::fs::symlink(&secret, files.join("link")).unwrap();
        let link_target = outside.path().join("out-link");
        fs::write(
            info.join("link.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                link_target.to_string_lossy()
            ),
        )
        .unwrap();
        let r = trash_restore_in(trash.path(), &["link".into()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(secret.exists());
        assert!(!link_target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn trash_restore_allow_hidden_dotdir() {
        let trash = TempDir::new("trashhidden");
        fs::create_dir_all(trash.path().join("info")).unwrap();
        fs::create_dir_all(trash.path().join("files")).unwrap();
        let home = TempDir::new("homehidden");
        let hidden_dir = home.path().join(".cache");
        fs::create_dir_all(&hidden_dir).unwrap();
        let target = hidden_dir.join("note.txt");
        fs::write(trash.path().join("files").join("note.txt"), b"hi").unwrap();
        fs::write(
            trash.path().join("info").join("note.txt.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=t\n",
                target.to_string_lossy()
            ),
        )
        .unwrap();

        // allow_hidden=false: dot-directory denied
        let r = trash_restore_in(trash.path(), &["note.txt".into()]).unwrap();
        assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
        assert!(!target.exists());
        // allow_hidden=true: restored
        let r = trash_restore_in_with(trash.path(), &["note.txt".into()], true).unwrap();
        assert_eq!(
            r.get("restored").unwrap().as_array().unwrap().len(),
            1,
            "{r:?}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "hi");
    }

    // ---- journal_vacuum ----
    #[test]
    fn journal_max_size_validation() {
        assert!(valid_max_size("100M"));
        assert!(valid_max_size("50K"));
        assert!(valid_max_size("1G"));
        assert!(valid_max_size("1048576"));
        assert!(!valid_max_size(""));
        assert!(!valid_max_size("100X"));
        assert!(!valid_max_size("M100"));
        assert!(!valid_max_size("100M --rotate"));
        assert!(!valid_max_size("100M;rm"));
        assert!(!valid_max_size("--vacuum-time"));
    }

    #[test]
    fn no_rm_command_in_code() {
        // structural: this module never shells out to `rm`.
        let src = include_str!("cleanup.rs");
        assert!(
            !src.contains("Command::new(\"rm\")"),
            "never shell out to rm"
        );
        assert!(
            !src.contains("Command::new(\"rm -"),
            "never shell out to rm"
        );
    }

    // ---- irreversible operation approvals ----

    fn assert_op_refusal(err: &RpcError, path: &Path) {
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR, "{}", err.message);
        let shown = path.display().to_string();
        assert!(
            err.message.contains(&shown),
            "refusal must name {shown}: {}",
            err.message
        );
        assert!(
            err.message.contains("approve-op"),
            "refusal must say how to create it: {}",
            err.message
        );
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perm = fs::metadata(&path).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&path, perm).unwrap();
        path
    }

    #[test]
    fn op_approval_missing_refused_names_path_and_creation() {
        let state = TempDir::new("op-missing");
        let op = IrreversibleOp::PkgCachePrune {
            cache_dir: state.path().join("cache"),
            keep: 3,
        };
        let path = op_approval_path(state.path(), OP_PKG_CACHE_PRUNE);
        let err = verify_op_approval(state.path(), &op).unwrap_err();
        assert_op_refusal(&err, &path);
        // the server never creates the artifact
        assert!(!path.exists());
        // consumption is refused too
        let err = consume_op_approval(state.path(), &op).unwrap_err();
        assert_op_refusal(&err, &path);
        assert!(!path.exists());
    }

    #[test]
    fn op_approval_malformed_refused() {
        let state = TempDir::new("op-malformed");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        let path = op_approval_path(state.path(), OP_JOURNAL_VACUUM);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for body in [
            &b"not json"[..],
            br#"{"operation":"journal_vacuum"}"#,
            br#"{"operation":"journal_vacuum","params":"100M","approved_at":1,"pid":2}"#,
            br#"[]"#,
        ] {
            fs::write(&path, body).unwrap();
            assert_op_refusal(&verify_op_approval(state.path(), &op).unwrap_err(), &path);
        }
    }

    #[test]
    fn op_approval_params_key_order_insensitive() {
        let state = TempDir::new("op-order");
        let cache = state.path().join("cache");
        let path = op_approval_path(state.path(), OP_PKG_CACHE_PRUNE);
        // Hand-written artifact with params keys in the opposite order.
        let body = Value::obj(vec![
            ("operation", Value::string(OP_PKG_CACHE_PRUNE)),
            (
                "params",
                Value::obj(vec![
                    ("keep", Value::string("3")),
                    ("cache_dir", Value::string(cache.to_str().unwrap())),
                ]),
            ),
            ("approved_at", Value::number(1)),
            ("pid", Value::number(2)),
        ]);
        plan::atomic_write(&path, json::to_string(&body).as_bytes()).unwrap();
        let op = IrreversibleOp::PkgCachePrune {
            cache_dir: cache.clone(),
            keep: 3,
        };
        verify_op_approval(state.path(), &op).unwrap();
        // Values still matter: a different keep is refused.
        let op4 = IrreversibleOp::PkgCachePrune {
            cache_dir: cache,
            keep: 4,
        };
        assert!(verify_op_approval(state.path(), &op4).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn op_approval_symlink_rejected() {
        let state = TempDir::new("op-symlink");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        let artifact = create_op_approval(state.path(), &op).unwrap();
        let real = state.path().join("real.json");
        fs::rename(&artifact, &real).unwrap();
        std::os::unix::fs::symlink(&real, &artifact).unwrap();
        let err = verify_op_approval(state.path(), &op).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        assert!(consume_op_approval(state.path(), &op).is_err());
        assert!(real.is_file(), "symlink target must not be consumed");
    }

    #[test]
    fn apply_with_valid_approval_and_no_binary_keeps_approval() {
        let state = TempDir::new("op-nobin");
        let cache = state.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        let pkg = IrreversibleOp::PkgCachePrune {
            cache_dir: cache.clone(),
            keep: 3,
        };
        create_op_approval(state.path(), &pkg).unwrap();
        let err = pkg_cache_prune_in_with(state.path(), &cache, 3, true, None).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        assert!(
            err.message.contains("paccache not found"),
            "{}",
            err.message
        );
        assert!(
            op_approval_path(state.path(), OP_PKG_CACHE_PRUNE).is_file(),
            "missing binary must not burn the approval"
        );

        let journal = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &journal).unwrap();
        let err = journal_vacuum_in_with(state.path(), "100M", true, None).unwrap_err();
        assert!(
            err.message.contains("journalctl not found"),
            "{}",
            err.message
        );
        assert!(
            op_approval_path(state.path(), OP_JOURNAL_VACUUM).is_file(),
            "missing binary must not burn the approval"
        );
    }

    #[test]
    fn keep_bounds_reject_u32_overflow() {
        assert_eq!(parse_keep(&Value::obj(vec![])).unwrap(), DEFAULT_KEEP);
        assert_eq!(
            parse_keep(&Value::obj(vec![("keep", Value::number(u32::MAX as i64))])).unwrap(),
            u32::MAX
        );
        for bad in [
            Value::number(u32::MAX as i64 + 1),
            Value::number(-1),
            Value::Number("4294967296".into()),
            Value::Number("3.0".into()),
            Value::string("3"),
        ] {
            let err = parse_keep(&Value::obj(vec![("keep", bad.clone())])).unwrap_err();
            assert_eq!(err.code, crate::rpc::INVALID_PARAMS, "{bad:?}");
        }
    }

    #[test]
    fn op_approval_wrong_operation_refused() {
        let state = TempDir::new("op-wrongop");
        let pkg = IrreversibleOp::PkgCachePrune {
            cache_dir: state.path().join("cache"),
            keep: 3,
        };
        let journal = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        // an approval for one operation does not authorize the other
        create_op_approval(state.path(), &journal).unwrap();
        let pkg_path = op_approval_path(state.path(), OP_PKG_CACHE_PRUNE);
        assert_op_refusal(
            &verify_op_approval(state.path(), &pkg).unwrap_err(),
            &pkg_path,
        );
        // tampered operation field (right params, wrong operation)
        let journal_path = op_approval_path(state.path(), OP_JOURNAL_VACUUM);
        fs::write(
            &journal_path,
            br#"{"operation":"pkg_cache_prune","params":{"max_size":"100M"},"approved_at":1,"pid":2}"#,
        )
        .unwrap();
        assert_op_refusal(
            &verify_op_approval(state.path(), &journal).unwrap_err(),
            &journal_path,
        );
    }

    #[test]
    fn op_approval_wrong_params_refused() {
        let state = TempDir::new("op-params");
        let cache_a = state.path().join("cache-a");
        let cache_b = state.path().join("cache-b");
        let pkg3 = IrreversibleOp::PkgCachePrune {
            cache_dir: cache_a.clone(),
            keep: 3,
        };
        create_op_approval(state.path(), &pkg3).unwrap();
        let pkg_path = op_approval_path(state.path(), OP_PKG_CACHE_PRUNE);
        // identical params still verify
        verify_op_approval(state.path(), &pkg3).unwrap();
        // keep mismatch
        let pkg4 = IrreversibleOp::PkgCachePrune {
            cache_dir: cache_a,
            keep: 4,
        };
        assert_op_refusal(
            &verify_op_approval(state.path(), &pkg4).unwrap_err(),
            &pkg_path,
        );
        // cache_dir mismatch
        let pkg_other = IrreversibleOp::PkgCachePrune {
            cache_dir: cache_b,
            keep: 3,
        };
        assert_op_refusal(
            &verify_op_approval(state.path(), &pkg_other).unwrap_err(),
            &pkg_path,
        );
        // journal max_size mismatch
        let journal = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &journal).unwrap();
        let journal2 = IrreversibleOp::JournalVacuum {
            max_size: "50M".into(),
        };
        assert_op_refusal(
            &verify_op_approval(state.path(), &journal2).unwrap_err(),
            &op_approval_path(state.path(), OP_JOURNAL_VACUUM),
        );
    }

    #[test]
    fn op_approval_consumed_exactly_once() {
        let state = TempDir::new("op-once");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        let path = create_op_approval(state.path(), &op).unwrap();
        let claimed = consume_op_approval(state.path(), &op).unwrap();
        assert!(!path.exists(), "artifact renamed away");
        let claimed_name = claimed.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            claimed_name.starts_with("op-journal_vacuum.approved.claimed."),
            "{claimed_name}"
        );
        assert!(
            claimed_name.ends_with(&format!(".{}", std::process::id())),
            "{claimed_name}"
        );
        assert!(claimed.is_file());
        // second attempt refused (already consumed)
        let err = consume_op_approval(state.path(), &op).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        // exactly one audit line: event, operation, params, claimed path, pid
        let audit = fs::read_to_string(plan::audit_log_path(state.path())).unwrap();
        let lines: Vec<&str> = audit.lines().collect();
        assert_eq!(lines.len(), 1, "{audit}");
        let value = json::parse(lines[0].as_bytes()).unwrap();
        assert_eq!(
            value.get("event").and_then(Value::as_str),
            Some("irreversible_apply")
        );
        assert_eq!(
            value.get("operation").and_then(Value::as_str),
            Some(OP_JOURNAL_VACUUM)
        );
        assert_eq!(
            value.get("params"),
            Some(&Value::obj(vec![("max_size", Value::string("100M"))]))
        );
        let claimed_s = claimed.to_string_lossy().into_owned();
        assert_eq!(
            value.get("claimed").and_then(Value::as_str),
            Some(claimed_s.as_str())
        );
        assert_eq!(
            value.get("pid").and_then(Value::as_i64),
            Some(std::process::id() as i64)
        );
    }

    #[test]
    fn op_approval_audit_failure_refuses_after_claim() {
        let state = TempDir::new("op-audit-fail");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &op).unwrap();
        // A directory at the audit path makes the append fail.
        fs::create_dir_all(plan::audit_log_path(state.path())).unwrap();
        let err = consume_op_approval(state.path(), &op).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        assert!(
            err.message.contains("audit append failed"),
            "{}",
            err.message
        );
        // The artifact was claimed (one-time) but the caller must not run the
        // command; the next attempt has no approval.
        assert!(!op_approval_path(state.path(), OP_JOURNAL_VACUUM).exists());
        assert!(consume_op_approval(state.path(), &op).is_err());
    }

    #[test]
    fn op_approval_isolated_per_operation() {
        let state = TempDir::new("op-isolation");
        let pkg = IrreversibleOp::PkgCachePrune {
            cache_dir: state.path().join("cache"),
            keep: 3,
        };
        let journal = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &pkg).unwrap();
        assert!(verify_op_approval(state.path(), &journal).is_err());
        consume_op_approval(state.path(), &pkg).unwrap();
        assert!(verify_op_approval(state.path(), &journal).is_err());
        create_op_approval(state.path(), &journal).unwrap();
        assert!(verify_op_approval(state.path(), &pkg).is_err());
        verify_op_approval(state.path(), &journal).unwrap();
    }

    #[test]
    fn op_approval_concurrent_claim_single_winner() {
        use std::sync::{Arc, Barrier};
        let state = TempDir::new("op-race");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &op).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let state = state.path().to_path_buf();
                let op = op.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    consume_op_approval(&state, &op).is_ok()
                })
            })
            .collect();
        let winners = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(winners, 1, "exactly one thread may claim the artifact");
        // only the winner wrote an audit line
        let audit = fs::read_to_string(plan::audit_log_path(state.path())).unwrap();
        assert_eq!(audit.lines().count(), 1);
    }

    #[test]
    fn op_from_args_defaults_and_validation() {
        let pkg = op_from_args(OP_PKG_CACHE_PRUNE, &[]).unwrap();
        assert_eq!(
            pkg,
            IrreversibleOp::PkgCachePrune {
                cache_dir: PathBuf::from(PACMAN_CACHE_DIR),
                keep: DEFAULT_KEEP,
            }
        );
        assert_eq!(
            pkg.params().unwrap(),
            Value::obj(vec![
                ("cache_dir", Value::string(PACMAN_CACHE_DIR)),
                ("keep", Value::string("3")),
            ])
        );
        // argument order never changes canonical params
        let a = op_from_args(
            OP_PKG_CACHE_PRUNE,
            &["keep=5".to_string(), "cache_dir=/tmp/x".to_string()],
        )
        .unwrap();
        let b = op_from_args(
            OP_PKG_CACHE_PRUNE,
            &["cache_dir=/tmp/x".to_string(), "keep=5".to_string()],
        )
        .unwrap();
        assert_eq!(a.params().unwrap(), b.params().unwrap());
        let journal = op_from_args(OP_JOURNAL_VACUUM, &[]).unwrap();
        assert_eq!(
            journal,
            IrreversibleOp::JournalVacuum {
                max_size: DEFAULT_MAX_SIZE.to_string(),
            }
        );
        assert_eq!(
            op_from_args(OP_JOURNAL_VACUUM, &["max_size=50M".to_string()])
                .unwrap()
                .params()
                .unwrap(),
            Value::obj(vec![("max_size", Value::string("50M"))])
        );
        for (operation, pairs) in [
            ("nope", Vec::new()),
            (OP_PKG_CACHE_PRUNE, vec!["keep=-1".to_string()]),
            (OP_PKG_CACHE_PRUNE, vec!["keep=+3".to_string()]),
            (OP_PKG_CACHE_PRUNE, vec!["keep=3.0".to_string()]),
            (OP_PKG_CACHE_PRUNE, vec!["keep=".to_string()]),
            (OP_PKG_CACHE_PRUNE, vec!["max_size=100M".to_string()]),
            (
                OP_PKG_CACHE_PRUNE,
                vec!["keep=3".to_string(), "keep=4".to_string()],
            ),
            (OP_PKG_CACHE_PRUNE, vec!["cache_dir=".to_string()]),
            (OP_PKG_CACHE_PRUNE, vec!["noequals".to_string()]),
            (OP_JOURNAL_VACUUM, vec!["max_size=100X".to_string()]),
            (
                OP_JOURNAL_VACUUM,
                vec!["max_size=100M".to_string(), "max_size=50M".to_string()],
            ),
            (OP_JOURNAL_VACUUM, vec!["keep=3".to_string()]),
        ] {
            assert!(
                op_from_args(operation, &pairs).is_err(),
                "{operation} {pairs:?}"
            );
        }
        // Same u32 bound as the tool handler.
        let max = op_from_args(OP_PKG_CACHE_PRUNE, &[format!("keep={}", u32::MAX)]).unwrap();
        assert!(matches!(
            max,
            IrreversibleOp::PkgCachePrune { keep: u32::MAX, .. }
        ));
        assert!(
            op_from_args(
                OP_PKG_CACHE_PRUNE,
                &[format!("keep={}", u32::MAX as u64 + 1)]
            )
            .is_err()
        );
    }

    #[test]
    fn op_approval_artifact_shape() {
        let state = TempDir::new("op-shape");
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        let path = create_op_approval(state.path(), &op).unwrap();
        let value = json::parse(&fs::read(&path).unwrap()).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(keys, ["operation", "params", "approved_at", "pid"]);
        assert_eq!(
            value.get("operation").and_then(Value::as_str),
            Some(OP_JOURNAL_VACUUM)
        );
        assert_eq!(
            value.get("params"),
            Some(&Value::obj(vec![("max_size", Value::string("100M"))]))
        );
        assert!(value.get("approved_at").and_then(Value::as_i64).is_some());
        assert!(value.get("pid").and_then(Value::as_i64).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn apply_without_approval_refuses_and_runs_no_command() {
        let state = TempDir::new("op-nocmd");
        let work = TempDir::new("op-nocmd-work");
        let bin = work.path().join("bin");
        let record = work.path().join("record");
        let paccache = fake_binary(
            &bin,
            "paccache",
            &format!("printf '%s\\n' \"$@\" > '{}'\nexit 0", record.display()),
        );
        let cache = work.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        for v in ["1.0-1", "1.1-1", "1.2-1", "1.3-1"] {
            fs::write(cache.join(format!("foo-{v}-x86_64.pkg.tar.zst")), b"x").unwrap();
        }
        let err =
            pkg_cache_prune_in_with(state.path(), &cache, 3, true, Some(&paccache)).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        assert!(err.message.contains("approval required"), "{}", err.message);
        assert!(!record.exists(), "paccache must not run");
        assert!(!op_approval_path(state.path(), OP_PKG_CACHE_PRUNE).exists());
        assert!(cache.join("foo-1.0-1-x86_64.pkg.tar.zst").exists());

        let jrecord = work.path().join("jrecord");
        let journalctl = fake_binary(
            &bin,
            "journalctl",
            &format!(
                "case \"$1\" in\n  --disk-usage) echo '1M' ;;\n  --vacuum-size=*) printf '%s\\n' \"$1\" > '{}' ;;\nesac\nexit 0",
                jrecord.display()
            ),
        );
        let err =
            journal_vacuum_in_with(state.path(), "100M", true, Some(&journalctl)).unwrap_err();
        assert_eq!(err.code, crate::rpc::INTERNAL_ERROR);
        assert!(err.message.contains("approval required"), "{}", err.message);
        assert!(!jrecord.exists(), "journalctl vacuum must not run");
        assert!(!op_approval_path(state.path(), OP_JOURNAL_VACUUM).exists());
    }

    #[cfg(unix)]
    #[test]
    fn apply_with_approval_runs_fake_paccache_and_consumes() {
        let state = TempDir::new("op-pkg-apply");
        let work = TempDir::new("op-pkg-apply-work");
        let bin = work.path().join("bin");
        let record = work.path().join("record");
        let paccache = fake_binary(
            &bin,
            "paccache",
            &format!("printf '%s\\n' \"$@\" > '{}'\nexit 0", record.display()),
        );
        let cache = work.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        for v in ["1.0-1", "1.1-1", "1.2-1", "1.3-1"] {
            fs::write(cache.join(format!("foo-{v}-x86_64.pkg.tar.zst")), b"x").unwrap();
        }
        let op = IrreversibleOp::PkgCachePrune {
            cache_dir: cache.clone(),
            keep: 3,
        };
        create_op_approval(state.path(), &op).unwrap();
        let out = pkg_cache_prune_in_with(state.path(), &cache, 3, true, Some(&paccache)).unwrap();
        assert!(out.get("apply").unwrap().as_bool().unwrap());
        let argv = fs::read_to_string(&record).unwrap();
        let argv: Vec<&str> = argv.lines().collect();
        assert_eq!(
            argv,
            vec!["-k", "3", "-r", "--cachedir", cache.to_str().unwrap()]
        );
        // one-time artifact consumed
        assert!(!op_approval_path(state.path(), OP_PKG_CACHE_PRUNE).exists());
        // the fake touched nothing in the cache
        assert!(cache.join("foo-1.0-1-x86_64.pkg.tar.zst").exists());
    }

    #[cfg(unix)]
    #[test]
    fn apply_with_approval_runs_fake_journalctl_and_consumes() {
        let state = TempDir::new("op-journal-apply");
        let work = TempDir::new("op-journal-apply-work");
        let bin = work.path().join("bin");
        let record = work.path().join("record");
        let journalctl = fake_binary(
            &bin,
            "journalctl",
            &format!(
                "case \"$1\" in\n  --disk-usage) echo 'Archived and active journals take up 1M.' ;;\n  --vacuum-size=*) printf '%s\\n' \"$1\" > '{}'; echo 'Vacuuming done.' ;;\nesac\nexit 0",
                record.display()
            ),
        );
        let op = IrreversibleOp::JournalVacuum {
            max_size: "100M".into(),
        };
        create_op_approval(state.path(), &op).unwrap();
        let out = journal_vacuum_in_with(state.path(), "100M", true, Some(&journalctl)).unwrap();
        assert_eq!(
            fs::read_to_string(&record).unwrap().trim(),
            "--vacuum-size=100M"
        );
        assert!(out.get("after").unwrap().as_str().is_some());
        assert!(!op_approval_path(state.path(), OP_JOURNAL_VACUUM).exists());
    }

    #[cfg(unix)]
    #[test]
    fn apply_rejects_non_utf8_cache_dir_with_invalid_params() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let state = TempDir::new("op-nonutf8");
        let bad = PathBuf::from(OsString::from_vec(b"/tmp/cache-\xff".to_vec()));
        let op = IrreversibleOp::PkgCachePrune {
            cache_dir: bad.clone(),
            keep: 3,
        };
        assert_eq!(op.params().unwrap_err().code, crate::rpc::INVALID_PARAMS);
        let err = pkg_cache_prune_in_with(state.path(), &bad, 3, true, None).unwrap_err();
        assert_eq!(err.code, crate::rpc::INVALID_PARAMS);
        assert!(!op_approval_path(state.path(), OP_PKG_CACHE_PRUNE).exists());
    }
}
