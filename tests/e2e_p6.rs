//! End-to-end tests (std-only, no crates; tempdir; NO network).
//!
//! `#[path] mod` includes the real sources (no shared-crate edits needed).
//! **Never create real trash:** a fake `gio` shell script on a temp bin uses
//! `mv` (never `rm`) into a temp trash dir; `cleanup_apply_in_with_gio`
//! injects it. `apply=true` for pkg/journal is NOT exercised.
//!
//! Required coverage (deny list + path policy): plan blocks `/boot` `/etc` `/usr` `/var/lib`
//! `.git` `id_*` `*.pem` `*.key` `*.db` home dotfile; `/bootevil` NOT blocked;
//! symlink escape rejected after canonicalize; TOCTOU change between plan and
//! apply -> item skipped; double-apply second call fails; stale lock reported;
//! `confirm` wrong -> error; apply REFUSES without approval file; trashinfo
//! removal; `trash_restore` no-clobber + deny re-check; `pkg_cache_prune`
//! parsing + dry-run; `journal_vacuum` dry-run shape. No `rm`. No real trash.

#[path = "../src/base64.rs"]
mod base64;
#[path = "../src/db.rs"]
mod db;
#[path = "../src/fsutil.rs"]
mod fsutil;
#[path = "../src/json.rs"]
mod json;
#[path = "../src/plan.rs"]
mod plan;
#[path = "../src/rpc.rs"]
mod rpc;
#[path = "../src/tools/mod.rs"]
mod tools;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use json::Value;
use tools::cleanup::*;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        let base = std::env::temp_dir().join(format!(
            "maintenance-mcp-p6-{tag}-{}-{}",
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

fn state() -> TempDir {
    TempDir::new("state")
}

/// Write a fake `gio` (trash = `mv` into temp trash dir; never `rm`).
#[cfg(unix)]
fn fake_gio(bin: &Path, trash: &Path) -> PathBuf {
    fs::create_dir_all(bin).unwrap();
    fs::create_dir_all(trash).unwrap();
    let gio = bin.join("gio");
    let script = format!(
        "#!/bin/sh\n# fake gio for tests: reversible mv, never rm\nif [ \"$1\" = \"trash\" ]; then\n  mv -- \"$2\" \"{trash}/\" 2>/dev/null || exit 1\nfi\nexit 0\n",
        trash = trash.to_string_lossy()
    );
    fs::write(&gio, script).unwrap();
    set_executable(&gio);
    gio
}

#[cfg(unix)]
fn set_executable(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(p, perm).unwrap();
}

/// Build plan + operator approval; returns `(state, plan_id)`.
fn plan_and_approve(state_dir: &Path, target: &Path) -> String {
    let res = cleanup_plan_full(
        state_dir,
        &[target.to_string_lossy().into_owned()],
        "test",
        false,
    )
    .unwrap();
    let id = res.get("plan_id").unwrap().as_str().unwrap().to_string();
    plan::create_approval(state_dir, &id).unwrap();
    id
}

// ---------------------------------------------------------------------------
// registry + no-rm
// ---------------------------------------------------------------------------

#[test]
fn registry_entries_and_no_rm() {
    let entries = registry_entries();
    assert_eq!(entries.len(), 6);
    for t in &entries {
        assert!(!t.annotations.open_world_hint);
    }
    let names: Vec<_> = entries.iter().map(|t| t.name).collect();
    assert_eq!(names.iter().filter(|n| **n == "cleanup_apply").count(), 1);
    let ca = entries.iter().find(|t| t.name == "cleanup_apply").unwrap();
    assert!(ca.annotations.destructive_hint);
    // handlers are wired
    let _ = handle_trash_list(&Value::obj(vec![]));
}

// ---------------------------------------------------------------------------
// cleanup_plan: deny list
// ---------------------------------------------------------------------------

#[test]
fn plan_blocks_denied_components_and_bootevil_ok() {
    // pure component-wise checks (reuse fsutil; canonicalization done separately)
    for denied in [
        "/boot",
        "/etc",
        "/usr",
        "/var/lib",
        "/boot/x",
        "/etc/passwd",
        "/usr/bin",
        "/var/lib/foo",
    ] {
        assert!(
            fsutil::is_denied(Path::new(denied), false),
            "should deny {denied}"
        );
    }
    assert!(
        !fsutil::is_denied(Path::new("/bootevil"), false),
        "/bootevil NOT blocked"
    );
    assert!(!fsutil::is_denied(Path::new("/bootevil/x"), false));
    // single-component globs
    assert!(fsutil::is_denied(Path::new("/x/.git/config"), false));
    assert!(fsutil::is_denied(Path::new("/x/id_rsa"), false));
    assert!(fsutil::is_denied(Path::new("/x/a.pem"), false));
    assert!(fsutil::is_denied(Path::new("/x/a.key"), false));
    assert!(fsutil::is_denied(Path::new("/x/a.db"), false));
    assert!(fsutil::is_denied(Path::new("/x/a.sqlite3"), false));
    // home dotfile
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        assert!(fsutil::is_denied(&home.join(".config").join("x"), false));
        assert!(!fsutil::is_denied(&home.join(".config").join("x"), true)); // allow_hidden
    }
}

#[test]
fn plan_real_system_paths_blocked_and_bootevil_tmp_allowed() {
    let st = state();
    // real denied system paths (read-only canonicalize; nothing modified)
    for p in ["/boot", "/etc", "/usr", "/var/lib"] {
        if Path::new(p).exists() {
            let r = cleanup_plan_full(st.path(), &[p.to_string()], "t", false).unwrap();
            assert!(
                r.get("items").unwrap().as_array().unwrap().is_empty(),
                "{p} items"
            );
            assert!(
                !r.get("blocked").unwrap().as_array().unwrap().is_empty(),
                "{p} blocked"
            );
        }
    }
    // /bootevil NOT blocked (temp sibling named bootevil, not root /boot)
    let dir = TempDir::new("work");
    let bootevil = dir.path().join("bootevil");
    fs::create_dir_all(&bootevil).unwrap();
    fs::write(bootevil.join("f"), b"x").unwrap();
    let r = cleanup_plan_full(
        st.path(),
        &[bootevil.join("f").to_string_lossy().into()],
        "t",
        false,
    )
    .unwrap();
    assert!(
        !r.get("items").unwrap().as_array().unwrap().is_empty(),
        "bootevil allowed"
    );
    assert!(r.get("blocked").unwrap().as_array().unwrap().is_empty());
}

#[test]
fn plan_blocks_inner_git_pem_key_db_dotfile() {
    let st = state();
    let dir = TempDir::new("deny");
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("ok.txt"), b"ok").unwrap();
    fs::write(work.join("id_ed25519"), b"x").unwrap();
    fs::write(work.join("cert.pem"), b"x").unwrap();
    fs::write(work.join("secret.key"), b"x").unwrap();
    fs::write(work.join("store.db"), b"x").unwrap();
    fs::write(work.join(".dotfile"), b"x").unwrap();
    let git = work.join(".git");
    fs::create_dir_all(&git).unwrap();
    fs::write(git.join("HEAD"), b"x").unwrap();

    let paths: Vec<String> = [
        "ok.txt",
        "id_ed25519",
        "cert.pem",
        "secret.key",
        "store.db",
        ".dotfile",
        ".git/HEAD",
    ]
    .iter()
    .map(|n| work.join(n).to_string_lossy().into_owned())
    .collect();
    let r = cleanup_plan_full(st.path(), &paths, "t", false).unwrap();
    let items = r.get("items").unwrap().as_array().unwrap();
    let blocked = r.get("blocked").unwrap().as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i.get("path").unwrap().as_str().unwrap().ends_with("ok.txt"))
    );
    let bp: Vec<String> = blocked
        .iter()
        .map(|b| b.get("path").unwrap().as_str().unwrap().to_string())
        .collect();
    assert!(bp.iter().any(|p| p.ends_with("id_ed25519")));
    assert!(bp.iter().any(|p| p.ends_with("cert.pem")));
    assert!(bp.iter().any(|p| p.ends_with("secret.key")));
    assert!(bp.iter().any(|p| p.ends_with("store.db")));
    assert!(bp.iter().any(|p| p.ends_with(".dotfile")));
    assert!(bp.iter().any(|p| p.contains(".git")));
}

#[test]
fn plan_rejects_nonexistent_and_records_identity() {
    let st = state();
    let r = cleanup_plan_full(st.path(), &["/no/such/path/zzz".into()], "t", false).unwrap();
    assert!(r.get("items").unwrap().as_array().unwrap().is_empty());
    assert!(!r.get("blocked").unwrap().as_array().unwrap().is_empty());

    // recorded identity in stored plan
    let dir = TempDir::new("id");
    let f = dir.path().join("file.txt");
    fs::write(&f, b"12345").unwrap();
    let res = cleanup_plan_full(st.path(), &[f.to_string_lossy().into()], "t", false).unwrap();
    let id = res.get("plan_id").unwrap().as_str().unwrap();
    let stored = plan::load_plan(st.path(), id).unwrap();
    let item = &stored.items[0];
    assert!(item.dev > 0 && item.ino > 0);
    assert_eq!(item.size, 5);
    assert!(item.nlink >= 1);
    assert!(item.mtime > 0);
    assert!(item.canonical.starts_with('/'));
    // plan stored atomically at state/plans/<id>.json
    assert!(st.path().join("plans").join(format!("{id}.json")).is_file());
}

#[cfg(unix)]
#[test]
fn plan_symlink_escape_rejected_after_canonicalize() {
    let st = state();
    let dir = TempDir::new("sym");
    let denied = dir.path().join(".git");
    fs::create_dir_all(&denied).unwrap();
    fs::write(denied.join("secret"), b"x").unwrap();
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let link = work.join("escape");
    std::os::unix::fs::symlink(denied.join("secret"), &link).unwrap();
    let r = cleanup_plan_full(st.path(), &[link.to_string_lossy().into()], "t", false).unwrap();
    assert!(r.get("items").unwrap().as_array().unwrap().is_empty());
    assert!(!r.get("blocked").unwrap().as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// cleanup_apply: cleanup pipeline (fake gio; no real trash)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn apply_confirm_format_only_and_requires_approval() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"hi").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());

    // plan only (no approval)
    let res = cleanup_plan_full(st.path(), &[f.to_string_lossy().into()], "t", false).unwrap();
    let id = res.get("plan_id").unwrap().as_str().unwrap().to_string();

    // confirm wrong -> error (checked first)
    assert!(cleanup_apply_in_with_gio(st.path(), &id, "yes", &gio).is_err());
    assert!(cleanup_apply_in_with_gio(st.path(), &id, "", &gio).is_err());
    assert!(cleanup_apply_in_with_gio(st.path(), &id, "yes please", &gio).is_err());

    // confirm=YES but NO approval file -> refuse
    let err = cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap_err();
    assert!(err.message.contains("approval"), "{}", err.message);
    // nothing trashed
    assert!(f.exists());
    // plan still pending (not transitioned)
    assert!(st.path().join("plans").join(format!("{id}.json")).exists());
    // server did NOT create approval
    assert!(!plan::approval_present(st.path(), &id));

    // operator creates approval; now apply works
    plan::create_approval(st.path(), &id).unwrap();
    let out = cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap();
    assert_eq!(out.get("trashed").unwrap().as_array().unwrap().len(), 1);
    assert!(!f.exists(), "file moved to (fake) trash");
    assert!(out.get("bytes_moved").unwrap().as_i64().unwrap() == 2);
    assert!(
        out.get("bytes_moved_note")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("not freed")
            || out
                .get("bytes_moved_note")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("NOT")
    );
    assert!(
        out.get("log_path")
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with("audit.jsonl")
    );
}

#[cfg(unix)]
#[test]
fn apply_atomic_transition_double_apply_second_fails() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"hi").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());
    let id = plan_and_approve(st.path(), &f);

    // first apply ok
    assert!(cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).is_ok());
    // applied artifact present; source gone
    assert!(
        st.path()
            .join("plans")
            .join(format!("{id}.json.applied"))
            .exists()
    );
    assert!(!st.path().join("plans").join(format!("{id}.json")).exists());
    // second call fails (double-apply; source gone / already applied)
    assert!(cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).is_err());
}

#[cfg(unix)]
#[test]
fn apply_toctou_change_between_plan_and_apply_skips_item() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"original").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());
    let id = plan_and_approve(st.path(), &f);

    // TOCTOU: change file after plan (size+mtime change)
    std::thread::sleep(std::time::Duration::from_millis(10));
    fs::write(&f, b"CHANGED-LONGER-CONTENT").unwrap();

    let out = cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap();
    assert_eq!(
        out.get("trashed").unwrap().as_array().unwrap().len(),
        0,
        "changed item must be skipped"
    );
    assert_eq!(out.get("failed").unwrap().as_array().unwrap().len(), 1);
    assert!(f.exists(), "changed file NOT trashed");
    // nothing in fake trash
    assert!(trash.path().read_dir().unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn apply_stale_lock_reported_not_deleted() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"hi").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());
    let id = plan_and_approve(st.path(), &f);

    // pre-create a stale lock (> STALE_LOCK_SECS old)
    let lock = plan::lock_path(st.path(), &id);
    fs::create_dir_all(lock.parent().unwrap()).unwrap();
    let lf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .unwrap();
    drop(lf);
    let old = SystemTime::now() - std::time::Duration::from_secs(plan::STALE_LOCK_SECS + 60);
    let _ = OpenOptions::new()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(old);

    let err = cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap_err();
    assert!(err.message.contains("stale lock"), "{}", err.message);
    // not auto-deleted
    assert!(lock.exists());
    // nothing trashed
    assert!(f.exists());
}

#[cfg(unix)]
#[test]
fn apply_audit_jsonl_one_line_per_item_plus_summary_no_secrets() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"hi").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());
    let id = plan_and_approve(st.path(), &f);
    cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap();

    let log = plan::audit_log_path(st.path());
    let content = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        lines.len() >= 2,
        "one line per item + summary (+apply_begin)"
    );
    for l in &lines {
        assert!(json::parse(l.as_bytes()).is_ok(), "valid jsonl: {l}");
    }
    assert!(lines.iter().any(|l| l.contains("\"summary\"")));
    assert!(lines.iter().any(|l| l.contains("\"item\"")));
    // no secrets markers
    assert!(!content.to_lowercase().contains("password"));
    assert!(!content.contains("BEGIN RSA"));
}

// ---------------------------------------------------------------------------
// trash_restore: no-clobber + deny re-check + trashinfo removal
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn trash_restore_no_clobber_deny_recheck_parent_trashinfo() {
    let trash = TempDir::new("trash");
    fs::create_dir_all(trash.path().join("info")).unwrap();
    fs::create_dir_all(trash.path().join("files")).unwrap();
    let home = TempDir::new("home");
    let original = home.path().join("note.txt");
    fs::write(trash.path().join("files").join("note.txt"), b"hello").unwrap();
    fs::write(
        trash.path().join("info").join("note.txt.trashinfo"),
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=2026-12-05T09:00:00\n",
            original.to_string_lossy()
        ),
    )
    .unwrap();

    // no-clobber
    fs::write(&original, b"existing").unwrap();
    let r = trash_restore_in(trash.path(), &["note.txt".into()]).unwrap();
    assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
    assert!(!r.get("failed").unwrap().as_array().unwrap().is_empty());
    let _ = fs::remove_file(&original);

    // restore ok; trashinfo removed; payload moved
    let r = trash_restore_in(trash.path(), &["note.txt".into()]).unwrap();
    assert_eq!(r.get("restored").unwrap().as_array().unwrap().len(), 1);
    assert_eq!(fs::read_to_string(&original).unwrap(), "hello");
    assert!(
        !trash
            .path()
            .join("info")
            .join("note.txt.trashinfo")
            .exists()
    );

    // deny re-check on target
    let trash2 = TempDir::new("trash2");
    fs::create_dir_all(trash2.path().join("info")).unwrap();
    fs::create_dir_all(trash2.path().join("files")).unwrap();
    fs::write(trash2.path().join("files").join("x"), b"x").unwrap();
    let denied = trash2.path().join(".git");
    fs::create_dir_all(&denied).unwrap();
    fs::write(
        trash2.path().join("info").join("x.trashinfo"),
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=t\n",
            denied.join("config").to_string_lossy()
        ),
    )
    .unwrap();
    let r = trash_restore_in(trash2.path(), &["x".into()]).unwrap();
    assert!(r.get("restored").unwrap().as_array().unwrap().is_empty());
    assert!(!r.get("failed").unwrap().as_array().unwrap().is_empty());
    assert!(trash2.path().join("files").join("x").exists());
}

// ---------------------------------------------------------------------------
// trash_list: parse .trashinfo (URL-decoded Path=, DeletionDate=)
// ---------------------------------------------------------------------------

#[test]
fn trash_list_parses_trashinfo() {
    let trash = TempDir::new("trashlist");
    fs::create_dir_all(trash.path().join("info")).unwrap();
    fs::create_dir_all(trash.path().join("files")).unwrap();
    fs::write(trash.path().join("files").join("a b.txt"), b"hello").unwrap();
    fs::write(
        trash.path().join("info").join("a%20b.txt.trashinfo"),
        "[Trash Info]\nPath=/home/u/a%20b.txt\nDeletionDate=2026-12-05T10:00:00\n",
    )
    .unwrap();
    let items = trash_list_in(trash.path(), usize::MAX);
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].get("original").unwrap().as_str().unwrap(),
        "/home/u/a b.txt"
    );
    assert_eq!(
        items[0].get("trashed_at").unwrap().as_str().unwrap(),
        "2026-12-05T10:00:00"
    );
    assert_eq!(items[0].get("size").unwrap().as_i64().unwrap(), 5);
}

// ---------------------------------------------------------------------------
// pkg_cache_prune: parsing + dry-run; apply NOT exercised
// ---------------------------------------------------------------------------

#[test]
fn pkg_cache_prune_parsing_and_dryrun() {
    assert_eq!(
        parse_pkg_filename("foo-1.0-1-x86_64.pkg.tar.zst"),
        Some(("foo".into(), "1.0-1".into()))
    );
    assert_eq!(
        parse_pkg_filename("libwebp-utils-1.6.0-2-x86_64.pkg.tar.zst"),
        Some(("libwebp-utils".into(), "1.6.0-2".into()))
    );
    assert!(parse_pkg_filename("garbage").is_none());
    assert!(!is_pkg_tar("foo.pkg.tar.zst.sig"));

    let dir = TempDir::new("pkg");
    for v in ["1.0-1", "1.1-1", "1.2-1", "1.3-1"] {
        fs::write(dir.path().join(format!("foo-{v}-x86_64.pkg.tar.zst")), b"x").unwrap();
    }
    fs::write(dir.path().join("bar-9.9-1-x86_64.pkg.tar.xz"), b"xx").unwrap();
    fs::write(dir.path().join("bar-9.9-1-x86_64.pkg.tar.xz.sig"), b"sig").unwrap();

    let pure = pkg_prune_candidates(dir.path(), 3);
    assert_eq!(pure.len(), 1);
    assert_eq!(pure[0].name, "foo");

    let res = pkg_cache_prune_in(state().path(), dir.path(), 3, false).unwrap(); // apply NOT true
    assert!(res.get("dry_run").unwrap().as_bool().unwrap());
    assert!(!res.get("apply").unwrap().as_bool().unwrap());
    assert!(res.get("candidates").unwrap().as_array().is_some());
    assert!(res.get("bytes").unwrap().as_i64().is_some());
    // nothing removed
    assert!(dir.path().join("foo-1.0-1-x86_64.pkg.tar.zst").exists());
}

// ---------------------------------------------------------------------------
// journal_vacuum: dry-run shape; apply NOT exercised
// ---------------------------------------------------------------------------

#[test]
fn journal_vacuum_dryrun_shape() {
    let res = journal_vacuum_in(state().path(), "100M", false).unwrap(); // apply NOT true
    assert!(res.get("dry_run").unwrap().as_bool().unwrap());
    assert!(!res.get("apply").unwrap().as_bool().unwrap());
    assert_eq!(res.get("max_size").unwrap().as_str().unwrap(), "100M");
    assert!(res.get("before").is_some());
    assert!(res.get("after").is_some()); // null on dry-run
    assert!(res.get("after").unwrap().is_null());
    assert!(valid_max_size("100M") && !valid_max_size("100M;rm -rf"));
}

// ---------------------------------------------------------------------------
// operator approval CLI: TTY enforcement
// ---------------------------------------------------------------------------

#[test]
fn approve_cli_tty_enforcement_and_not_server_created() {
    let st = state();
    let dir = TempDir::new("work");
    let f = dir.path().join("a.txt");
    fs::write(&f, b"hi").unwrap();
    let res = cleanup_plan_full(st.path(), &[f.to_string_lossy().into()], "t", false).unwrap();
    let id = res.get("plan_id").unwrap().as_str().unwrap().to_string();
    // not created implicitly
    assert!(!plan::approval_present(st.path(), &id));
    // refuses without TTY
    assert!(plan::approve_cli(&id, st.path(), false).is_err());
    assert!(!plan::approval_present(st.path(), &id));
    // real operator terminal
    plan::approve_cli(&id, st.path(), true).unwrap();
    assert!(plan::approval_present(st.path(), &id));
}

// ---------------------------------------------------------------------------
// allow_hidden: policy input on cleanup_plan; re-applied at cleanup_apply
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn apply_allow_hidden_stored_in_plan_trashes_hidden_file() {
    let st = state();
    let dir = TempDir::new("hidden");
    let hidden = dir.path().join(".cache");
    fs::create_dir_all(&hidden).unwrap();
    let f = hidden.join("note.txt");
    fs::write(&f, b"hi").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());

    // allow_hidden=true: dot-directory component allowed at plan time...
    let res = cleanup_plan_full(st.path(), &[f.to_string_lossy().into()], "t", true).unwrap();
    let id = res.get("plan_id").unwrap().as_str().unwrap().to_string();
    assert_eq!(res.get("items").unwrap().as_array().unwrap().len(), 1);
    // ...stored in the plan...
    assert!(plan::load_plan(st.path(), &id).unwrap().allow_hidden);
    // ...and applied at cleanup_apply deny re-check (identity still re-verified)
    plan::create_approval(st.path(), &id).unwrap();
    let out = cleanup_apply_in_with_gio(st.path(), &id, "YES", &gio).unwrap();
    assert_eq!(
        out.get("trashed").unwrap().as_array().unwrap().len(),
        1,
        "{out:?}"
    );
    assert!(out.get("failed").unwrap().as_array().unwrap().is_empty());
    assert!(!f.exists(), "hidden file trashed via reversible mv");
    assert!(trash.path().join("note.txt").exists());
}

#[cfg(unix)]
#[test]
fn apply_old_plan_without_allow_hidden_defaults_false() {
    let st = state();
    let dir = TempDir::new("hidden-old");
    let hidden = dir.path().join(".hidden");
    fs::write(&hidden, b"x").unwrap();
    let bin = TempDir::new("bin");
    let trash = TempDir::new("trash");
    let gio = fake_gio(bin.path(), trash.path());

    // old-schema plan JSON: no `allow_hidden` field; targets a hidden file
    let plans = st.path().join("plans");
    fs::create_dir_all(&plans).unwrap();
    let canonical = fs::canonicalize(&hidden).unwrap();
    let old_plan = format!(
        r#"{{"version":1,"plan_id":"old","created_at":1,"reason":"r","project":"/p","items":[{{"canonical":"{}","path":"{}","size":1,"kind":"file","risk":"low","allowed":true,"reason":"","dev":0,"ino":0,"nlink":1,"mtime":0,"mtime_nsec":0}}]}}"#,
        canonical.to_string_lossy(),
        canonical.to_string_lossy()
    );
    fs::write(plans.join("old.json"), old_plan).unwrap();

    // backward-compat parse: missing field -> allow_hidden=false
    assert!(!plan::load_plan(st.path(), "old").unwrap().allow_hidden);

    plan::create_approval(st.path(), "old").unwrap();
    let out = cleanup_apply_in_with_gio(st.path(), "old", "YES", &gio).unwrap();
    assert!(
        out.get("trashed").unwrap().as_array().unwrap().is_empty(),
        "{out:?}"
    );
    let failed = out.get("failed").unwrap().as_array().unwrap();
    assert_eq!(failed.len(), 1);
    assert!(
        failed[0]
            .get("error")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("deny"),
        "hidden blocked when allow_hidden=false: {out:?}"
    );
    assert!(hidden.exists(), "nothing trashed");
}

// ---------------------------------------------------------------------------
// input validation: -32602
// ---------------------------------------------------------------------------

#[test]
fn validation_invalid_params() {
    let invalid = rpc::INVALID_PARAMS;
    // cleanup_plan: empty paths
    let err = handle_cleanup_plan(&Value::obj(vec![
        ("paths", Value::arr(vec![])),
        ("reason", Value::string("t")),
    ]))
    .unwrap_err();
    assert_eq!(err.code, invalid);
    // cleanup_plan: non-string path
    let err = handle_cleanup_plan(&Value::obj(vec![
        ("paths", Value::arr(vec![Value::number(1)])),
        ("reason", Value::string("t")),
    ]))
    .unwrap_err();
    assert_eq!(err.code, invalid);
    // trash_restore: non-string path
    let err = handle_trash_restore(&Value::obj(vec![(
        "paths",
        Value::arr(vec![Value::number(1)]),
    )]))
    .unwrap_err();
    assert_eq!(err.code, invalid);
    // trash_list: strict integer 0..=20 (default/max 20)
    for bad in [
        Value::number(-1),
        Value::number(21),
        Value::Number("1.5".into()),
        Value::string("1"),
    ] {
        let err = handle_trash_list(&Value::obj(vec![("limit", bad)])).unwrap_err();
        assert_eq!(err.code, invalid);
    }
}

// ---------------------------------------------------------------------------
// stdio: pkg_cache_prune apply=true without approval -> -32603, no side effects
// ---------------------------------------------------------------------------

#[test]
fn stdio_pkg_cache_prune_apply_without_approval_is_internal_error() {
    let st = state();
    let mut child = Command::new(env!("CARGO_BIN_EXE_maintenance-mcp"))
        .env("MAINTENANCE_MCP_STATE_DIR", st.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let request = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pkg_cache_prune","arguments":{"keep":3,"apply":true}}}"#,
        "\n",
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(request.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.contains("\"id\":2"))
        .expect("tools/call response");
    let value = json::parse(line.as_bytes()).unwrap();
    let error = value.get("error").expect("error response");
    assert_eq!(
        error.get("code").and_then(Value::as_i64),
        Some(-32603),
        "{line}"
    );
    let message = error.get("message").and_then(Value::as_str).unwrap();
    if find_paccache().is_some() {
        assert!(message.contains("approval required"), "{message}");
    }
    // The server created no approval, claimed nothing and audited nothing.
    let approvals = st.path().join("approvals");
    assert!(
        !approvals.exists() || fs::read_dir(&approvals).unwrap().next().is_none(),
        "server must never create an approval artifact"
    );
    assert!(!st.path().join("audit.jsonl").exists());
}
