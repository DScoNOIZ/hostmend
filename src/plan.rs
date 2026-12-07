//! Cleanup plan store (cleanup safety model).
//!
//! `cleanup_plan` writes a [`Plan`] **atomically** to `<state>/plans/<id>.json`
//! (`O_EXCL` temp + `rename`, `fsync`). Nothing in a stored plan is trusted at
//! apply time: `cleanup_apply` re-canonicalizes, re-runs the deny list,
//! re-stats `(dev,ino)`, `nlink`, `size`, `mtime`, and re-opens with
//! `O_NOFOLLOW`. Stored `allowed` verdicts are advisory only.
//!
//! ## Locking
//! `<state>/plans/<id>.lock` via `O_CREAT|O_EXCL`. On contention, if the lock
//! is older than [`STALE_LOCK_SECS`] it is reported `stale lock` and **not**
//! auto-deleted; a human must clear it. A fresh lock is a hard error.
//!
//! ## Atomic transition
//! `rename(plan -> plan.applied)` happens **before** any work; a concurrent
//! second apply finds the source gone. Combined with the lock.
//!
//! ## Approval
//! A separate operator artifact `<state>/approvals/<id>.approved`. The server
//! **never** creates it during `cleanup_apply`. [`create_approval`] /
//! [`approve_cli`] are operator-side helpers; [`approve_cli`] refuses unless
//! `interactive_tty_check == true` (caller passes
//! `std::io::IsTerminal::is_terminal(&std::io::stdin())`; agent shells are
//! pipes). `confirm:"YES"` in `cleanup_apply` is a **format check only**.
//!
//! ## No `rm`
//! No `rm`/`rm -rf`, no `Command::new("rm")`, no `remove_dir_all`, no
//! `remove_dir`, no user-data removal. `fs::remove_file` removes only files
//! **this module created** (own temp, own lock) or trash bookkeeping; user data
//! is removed only by `gio trash` (reversible) / `paccache` / `journalctl`.
//!
//! ## Audit
//! [`append_audit`] appends one JSON line to `<state>/audit.jsonl` and
//! `sync_all()`s. No secrets. One line per item + summary. Log is
//! agent-writable; we only append.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Value};

/// Lock older than this (seconds) is reported `stale lock`, not auto-cleared.
pub const STALE_LOCK_SECS: u64 = 300;
/// Plan schema version.
pub const PLAN_VERSION: i64 = 1;

static PLAN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One filesystem object recorded in a plan. Re-verified at apply time.
#[derive(Clone, Debug)]
pub struct PlanItem {
    /// Canonical (realpath) absolute path, lossy UTF-8.
    pub canonical: String,
    /// Apparent size in bytes (`st_size`).
    pub size: u64,
    /// `file` / `dir` / `symlink` / `other`.
    pub kind: String,
    /// `low` / `medium` / `high`.
    pub risk: String,
    /// Advisory; never trusted at apply time.
    pub allowed: bool,
    /// Human reason (deny reason when `!allowed`).
    pub reason: String,
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// `st_nlink`.
    pub nlink: u64,
    /// `st_mtime` seconds since epoch.
    pub mtime: i64,
    /// `st_mtime_nsec`.
    pub mtime_nsec: i64,
}

/// A cleanup plan persisted at `<state>/plans/<id>.json`.
#[derive(Clone, Debug)]
pub struct Plan {
    pub version: i64,
    pub plan_id: String,
    pub created_at: i64,
    pub reason: String,
    pub project: String,
    /// Policy input from `cleanup_plan`: allow paths under dot-directories.
    /// Never a verdict: apply re-runs the deny list with this flag, and
    /// explicit deny entries (`.git`, `id_*`, `*.pem`, `/boot`, ...) still block.
    pub allow_hidden: bool,
    pub items: Vec<PlanItem>,
}

impl PlanItem {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("path", Value::string(&self.canonical)),
            ("size", Value::number(clamp_u64(self.size))),
            ("kind", Value::string(&self.kind)),
            ("risk", Value::string(&self.risk)),
            ("allowed", Value::boolean(self.allowed)),
            ("reason", Value::string(&self.reason)),
            ("dev", Value::number(clamp_u64(self.dev))),
            ("ino", Value::number(clamp_u64(self.ino))),
            ("nlink", Value::number(clamp_u64(self.nlink))),
            ("mtime", Value::number(self.mtime)),
            ("mtime_nsec", Value::number(self.mtime_nsec)),
            ("canonical", Value::string(&self.canonical)),
        ])
    }

    fn from_json(v: &Value) -> Option<PlanItem> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let n = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(0);
        let un = |k: &str| n(k).max(0) as u64;
        Some(PlanItem {
            canonical: {
                let c = s("canonical");
                if c.is_empty() { s("path") } else { c }
            },
            size: un("size"),
            kind: s("kind"),
            risk: s("risk"),
            allowed: v.get("allowed").and_then(Value::as_bool).unwrap_or(false),
            reason: s("reason"),
            dev: un("dev"),
            ino: un("ino"),
            nlink: un("nlink"),
            mtime: n("mtime"),
            mtime_nsec: n("mtime_nsec"),
        })
    }
}

impl Plan {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("version", Value::number(self.version)),
            ("plan_id", Value::string(&self.plan_id)),
            ("created_at", Value::number(self.created_at)),
            ("reason", Value::string(&self.reason)),
            ("project", Value::string(&self.project)),
            ("allow_hidden", Value::boolean(self.allow_hidden)),
            (
                "items",
                Value::arr(self.items.iter().map(PlanItem::to_json).collect()),
            ),
        ])
    }

    pub fn from_json(v: &Value) -> Option<Plan> {
        let items = v
            .get("items")
            .and_then(Value::as_array)?
            .iter()
            .filter_map(PlanItem::from_json)
            .collect();
        Some(Plan {
            version: v
                .get("version")
                .and_then(Value::as_i64)
                .unwrap_or(PLAN_VERSION),
            plan_id: v.get("plan_id").and_then(Value::as_str)?.to_string(),
            created_at: v.get("created_at").and_then(Value::as_i64).unwrap_or(0),
            reason: v
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            project: v
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            // Old plans (schema without the field) default to the strict policy.
            allow_hidden: v
                .get("allow_hidden")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            items,
        })
    }

    /// Allowed items only (apply re-verifies everything anyway).
    pub fn allowed_items(&self) -> impl Iterator<Item = &PlanItem> {
        self.items.iter().filter(|i| i.allowed)
    }
}

// ---------------------------------------------------------------------------
// state dirs
// ---------------------------------------------------------------------------

/// `<state>/plans`.
pub fn plans_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("plans")
}

/// `<state>/approvals`.
pub fn approvals_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("approvals")
}

/// `<state>/audit.jsonl`.
pub fn audit_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join("audit.jsonl")
}

/// Approval artifact path.
pub fn approval_path(state_dir: &Path, plan_id: &str) -> PathBuf {
    approvals_dir(state_dir).join(format!("{plan_id}.approved"))
}

/// Persisted plan path.
pub fn plan_path(state_dir: &Path, plan_id: &str) -> PathBuf {
    plans_dir(state_dir).join(format!("{plan_id}.json"))
}

/// `rename` target after atomic transition.
pub fn applied_path(state_dir: &Path, plan_id: &str) -> PathBuf {
    plans_dir(state_dir).join(format!("{plan_id}.json.applied"))
}

/// Lock path.
pub fn lock_path(state_dir: &Path, plan_id: &str) -> PathBuf {
    plans_dir(state_dir).join(format!("{plan_id}.lock"))
}

// ---------------------------------------------------------------------------
// plan id
// ---------------------------------------------------------------------------

/// Random-ish id: time + pid + counter, no external crate. Filename-safe.
pub fn new_plan_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let counter = PLAN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:032x}-{pid:08x}-{counter:08x}")
}

/// Reject path traversal / separators in a caller-supplied `plan_id`.
pub fn valid_plan_id(plan_id: &str) -> bool {
    !plan_id.is_empty()
        && plan_id.len() <= 128
        && !plan_id.contains("..")
        && plan_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !plan_id.starts_with('.')
}

// ---------------------------------------------------------------------------
// atomic write
// ---------------------------------------------------------------------------

/// Atomically write `bytes` to `path`: unique `O_EXCL` temp + `rename`, `fsync`.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "plan".into());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), nanos));
    let write_result = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create temp {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("cannot write temp {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("cannot fsync temp {}: {e}", tmp.display()))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp); // own temp file only; no user data
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp); // own temp file only
        return Err(format!(
            "cannot rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Persist a plan atomically.
pub fn store_plan(state_dir: &Path, plan: &Plan) -> Result<(), String> {
    let json = json::to_string(&plan.to_json());
    atomic_write(&plan_path(state_dir, &plan.plan_id), json.as_bytes())
}

/// Load a stored plan. `plan_id` validated (no traversal).
pub fn load_plan(state_dir: &Path, plan_id: &str) -> Result<Plan, String> {
    if !valid_plan_id(plan_id) {
        return Err(format!("invalid plan_id: {plan_id:?}"));
    }
    let path = plan_path(state_dir, plan_id);
    let bytes = fs::read(&path).map_err(|e| format!("cannot read plan {}: {e}", path.display()))?;
    let value =
        json::parse(&bytes).map_err(|e| format!("cannot parse plan {}: {e}", path.display()))?;
    Plan::from_json(&value).ok_or_else(|| format!("malformed plan {}", path.display()))
}

// ---------------------------------------------------------------------------
// locking
// ---------------------------------------------------------------------------

/// RAII `O_CREAT|O_EXCL` lock. Released (removed) on drop; stale locks never
/// auto-cleared by acquisition. On Unix, the opened lock file is retained while
/// held (an unlinked-but-open file keeps its inode allocated, so a reacquired
/// lock cannot reuse it) and Drop removes the path only if it is still the
/// exact file this lock created (`dev`,`ino` match).
#[derive(Debug)]
pub struct PlanLock {
    path: PathBuf,
    /// Opened lock file, kept until drop to pin the inode.
    #[cfg(unix)]
    _file: fs::File,
    /// `(dev, ino)` of the opened lock file; `None` if unknown.
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

impl PlanLock {
    /// Acquire. `Err(StaleLock)` if a stale lock exists; `Err(Locked)` if fresh.
    pub fn acquire(state_dir: &Path, plan_id: &str) -> Result<PlanLock, LockError> {
        let lock = lock_path(state_dir, plan_id);
        if let Some(parent) = lock.parent() {
            let _ = fs::create_dir_all(parent);
        }
        match OpenOptions::new().write(true).create_new(true).open(&lock) {
            Ok(mut f) => {
                let _ = writeln!(f, "pid={} ts={}", std::process::id(), now_secs());
                let _ = f.sync_all();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let identity = f.metadata().ok().map(|m| (m.dev(), m.ino()));
                    Ok(PlanLock {
                        path: lock,
                        _file: f,
                        identity,
                    })
                }
                #[cfg(not(unix))]
                {
                    Ok(PlanLock { path: lock })
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let age = lock_age_secs(&lock).unwrap_or(u64::MAX);
                if age > STALE_LOCK_SECS {
                    Err(LockError::Stale {
                        path: lock,
                        age_secs: age,
                    })
                } else {
                    Err(LockError::Locked {
                        path: lock,
                        age_secs: age,
                    })
                }
            }
            Err(e) => Err(LockError::Io(e.to_string())),
        }
    }
}

impl Drop for PlanLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Remove only the exact lock file we created: a lock unlinked and
            // reacquired meanwhile has a different (dev, ino) and is kept.
            if let Some((dev, ino)) = self.identity
                && let Ok(md) = fs::symlink_metadata(&self.path)
                && md.dev() == dev
                && md.ino() == ino
            {
                let _ = fs::remove_file(&self.path);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fs::remove_file(&self.path); // own lock only
        }
    }
}

/// Lock acquisition failure.
#[derive(Debug)]
pub enum LockError {
    /// Fresh lock held by another run.
    Locked { path: PathBuf, age_secs: u64 },
    /// Lock older than [`STALE_LOCK_SECS`]; report, do not auto-delete.
    Stale { path: PathBuf, age_secs: u64 },
    /// Other I/O error.
    Io(String),
}

fn lock_age_secs(lock: &Path) -> Option<u64> {
    let modified = fs::metadata(lock).ok()?.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    Some(age.as_secs())
}

// ---------------------------------------------------------------------------
// atomic transition
// ---------------------------------------------------------------------------

/// `rename(plan -> plan.applied)` before work; fails if source already gone.
pub fn transition_to_applied(state_dir: &Path, plan_id: &str) -> Result<PathBuf, String> {
    let src = plan_path(state_dir, plan_id);
    let dst = applied_path(state_dir, plan_id);
    fs::rename(&src, &dst).map_err(|e| {
        format!(
            "atomic transition failed (already applied?): {}: {e}",
            src.display()
        )
    })?;
    Ok(dst)
}

// ---------------------------------------------------------------------------
// approval (operator-side; server never creates during cleanup_apply)
// ---------------------------------------------------------------------------

/// Whether a valid approval artifact exists.
pub fn approval_present(state_dir: &Path, plan_id: &str) -> bool {
    approval_path(state_dir, plan_id).is_file()
}

/// Operator-side: create `<state>/approvals/<id>.approved`. NOT called by
/// `cleanup_apply`. Requires the plan to exist.
pub fn create_approval(state_dir: &Path, plan_id: &str) -> Result<PathBuf, String> {
    if !valid_plan_id(plan_id) {
        return Err(format!("invalid plan_id: {plan_id:?}"));
    }
    // plan may be pending or already transitioned
    if !plan_path(state_dir, plan_id).exists() && !applied_path(state_dir, plan_id).exists() {
        return Err(format!("unknown plan_id: {plan_id}"));
    }
    let path = approval_path(state_dir, plan_id);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let body = format!("approved_at={} pid={}\n", now_secs(), std::process::id());
    atomic_write(&path, body.as_bytes())?;
    Ok(path)
}

/// Operator approval CLI logic (documented; `main` is not edited).
///
/// **Refuses to run unless `interactive_tty_check == true`.** The real wiring
/// passes `std::io::IsTerminal::is_terminal(&std::io::stdin())`; agent shells
/// are pipes, so an agent cannot self-approve. Creates the approval artifact.
pub fn approve_cli(
    plan_id: &str,
    state_dir: &Path,
    interactive_tty_check: bool,
) -> Result<PathBuf, String> {
    if !interactive_tty_check {
        return Err(
            "approve_cli refuses to run without an interactive TTY; agent shells are pipes; \
             a real operator terminal is required"
                .to_string(),
        );
    }
    create_approval(state_dir, plan_id)
}

// ---------------------------------------------------------------------------
// audit (append + fsync; no secrets; agent-writable noted)
// ---------------------------------------------------------------------------

/// Append one JSON line to `<state>/audit.jsonl`, `sync_all`.
pub fn append_audit(state_dir: &Path, value: &Value) -> Result<(), String> {
    let path = audit_log_path(state_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut line = json::to_string(value);
    line.push('\n');
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .open(&path)
        .map_err(|e| format!("cannot open audit {}: {e}", path.display()))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("cannot append audit {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("cannot fsync audit {}: {e}", path.display()))?;
    Ok(())
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn clamp_u64(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-plan-{tag}-{}-{}",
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

    fn sample_plan(id: &str) -> Plan {
        Plan {
            version: PLAN_VERSION,
            plan_id: id.to_string(),
            created_at: now_secs(),
            reason: "test".into(),
            project: "/proj".into(),
            allow_hidden: true,
            items: vec![PlanItem {
                canonical: "/tmp/x".into(),
                size: 12,
                kind: "file".into(),
                risk: "low".into(),
                allowed: true,
                reason: String::new(),
                dev: 1,
                ino: 2,
                nlink: 1,
                mtime: 3,
                mtime_nsec: 4,
            }],
        }
    }

    #[test]
    fn plan_id_validation_rejects_traversal() {
        assert!(valid_plan_id("abc-123_DEF.4"));
        assert!(!valid_plan_id(".."));
        assert!(!valid_plan_id("a/.."));
        assert!(!valid_plan_id("a/b"));
        assert!(!valid_plan_id("a\\b"));
        assert!(!valid_plan_id(".hidden"));
        assert!(!valid_plan_id(""));
        assert!(!valid_plan_id(&"x".repeat(200)));
    }

    #[test]
    fn new_plan_id_is_safe_and_unique() {
        let a = new_plan_id();
        let b = new_plan_id();
        assert!(valid_plan_id(&a));
        assert_ne!(a, b);
        assert!(!a.contains('/'));
    }

    #[test]
    fn store_and_load_roundtrip_atomic() {
        let dir = TempDir::new("rt");
        let plan = sample_plan("p1");
        store_plan(dir.path(), &plan).unwrap();
        let loaded = load_plan(dir.path(), "p1").unwrap();
        assert_eq!(loaded.plan_id, "p1");
        assert_eq!(loaded.items.len(), 1);
        assert_eq!(loaded.items[0].ino, 2);
        assert_eq!(loaded.items[0].nlink, 1);
        assert_eq!(loaded.items[0].mtime_nsec, 4);
        assert!(loaded.allow_hidden, "allow_hidden must roundtrip");
        // no stray temp
        let leftovers: Vec<_> = fs::read_dir(plans_dir(dir.path()))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn old_plan_json_without_allow_hidden_defaults_false() {
        let value = json::parse(
            br#"{"version":1,"plan_id":"old","created_at":1,"reason":"r","project":"/p","items":[]}"#,
        )
        .unwrap();
        let plan = Plan::from_json(&value).unwrap();
        assert!(!plan.allow_hidden);
        // And the field survives an explicit true.
        let value = json::parse(br#"{"version":1,"plan_id":"new","allow_hidden":true,"items":[]}"#)
            .unwrap();
        assert!(Plan::from_json(&value).unwrap().allow_hidden);
    }

    #[test]
    fn load_rejects_traversal() {
        let dir = TempDir::new("trav");
        assert!(load_plan(dir.path(), "../../etc").is_err());
    }

    #[test]
    fn atomic_write_no_clobber_temp_and_rename() {
        let dir = TempDir::new("atomic");
        let target = dir.path().join("plans").join("x.json");
        atomic_write(&target, b"{}").unwrap();
        atomic_write(&target, b"{\"a\":1}").unwrap(); // rename over ok
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"a\":1}");
    }

    #[test]
    fn lock_exclusive_then_release() {
        let dir = TempDir::new("lock");
        let state = dir.path();
        fs::create_dir_all(plans_dir(state)).unwrap();
        {
            let _l = PlanLock::acquire(state, "p").unwrap();
            // second acquire while held -> Locked
            assert!(matches!(
                PlanLock::acquire(state, "p"),
                Err(LockError::Locked { .. })
            ));
        }
        // released on drop
        let _l2 = PlanLock::acquire(state, "p").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lock_drop_keeps_reacquired_lock() {
        let dir = TempDir::new("lockre");
        let state = dir.path();
        fs::create_dir_all(plans_dir(state)).unwrap();
        let lock = lock_path(state, "p");
        let first = PlanLock::acquire(state, "p").unwrap();
        // simulate a manual clear + reacquire by another holder
        fs::remove_file(&lock).unwrap();
        let second = PlanLock::acquire(state, "p").unwrap();
        drop(first); // must NOT remove the new holder's lock
        assert!(lock.exists(), "drop of stale handle must keep new lock");
        // the lock is still held by `second`, not silently freed
        assert!(matches!(
            PlanLock::acquire(state, "p"),
            Err(LockError::Locked { .. })
        ));
        drop(second);
        assert!(!lock.exists(), "own lock removed on drop");
        // and a fresh acquisition succeeds afterwards
        let _third = PlanLock::acquire(state, "p").unwrap();
    }

    #[test]
    fn stale_lock_reported_not_deleted() {
        let dir = TempDir::new("stale");
        let state = dir.path();
        fs::create_dir_all(plans_dir(state)).unwrap();
        let lock = lock_path(state, "p");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
            .unwrap();
        let _ = writeln!(f, "old");
        drop(f);
        // backdate mtime beyond STALE_LOCK_SECS
        let old = SystemTime::now() - std::time::Duration::from_secs(STALE_LOCK_SECS + 10);
        if let Ok(file) = OpenOptions::new().write(true).open(&lock) {
            let _ = file.set_times(std::fs::FileTimes::new().set_modified(old));
        }
        match PlanLock::acquire(state, "p") {
            Err(LockError::Stale { .. }) => {}
            other => panic!("expected stale lock, got {other:?}"),
        }
        // not auto-deleted
        assert!(lock.exists());
    }

    #[test]
    fn atomic_transition_rename_blocks_double() {
        let dir = TempDir::new("trans");
        let state = dir.path();
        store_plan(state, &sample_plan("p")).unwrap();
        let applied = transition_to_applied(state, "p").unwrap();
        assert!(applied.exists());
        assert!(!plan_path(state, "p").exists());
        // second transition fails: source gone
        assert!(transition_to_applied(state, "p").is_err());
    }

    #[test]
    fn approval_requires_operator_and_tty() {
        let dir = TempDir::new("appr");
        let state = dir.path();
        store_plan(state, &sample_plan("p")).unwrap();
        // not created implicitly
        assert!(!approval_present(state, "p"));
        // approve_cli refuses without TTY
        assert!(approve_cli("p", state, false).is_err());
        assert!(!approval_present(state, "p"));
        // with TTY flag -> creates
        approve_cli("p", state, true).unwrap();
        assert!(approval_present(state, "p"));
        // operator-side create_approval
        let dir2 = TempDir::new("appr2");
        store_plan(dir2.path(), &sample_plan("p")).unwrap();
        create_approval(dir2.path(), "p").unwrap();
        assert!(approval_present(dir2.path(), "p"));
        // unknown plan
        assert!(create_approval(dir2.path(), "nope").is_err());
    }

    #[test]
    fn append_audit_appends_fsync_jsonl_no_partial() {
        let dir = TempDir::new("audit");
        append_audit(dir.path(), &Value::obj(vec![("event", Value::string("x"))])).unwrap();
        append_audit(dir.path(), &Value::obj(vec![("event", Value::string("y"))])).unwrap();
        let content = fs::read_to_string(audit_log_path(dir.path())).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(json::parse(lines[0].as_bytes()).is_ok());
        assert!(json::parse(lines[1].as_bytes()).is_ok());
    }
}
