//! CLI surface tests: `--version`, `approve` TTY refusal, stdio default.
//!
//! Spawns the built binary. Pseudo-TTY approval is only exercised when the
//! host provides `script` (util-linux); otherwise it is skipped (UNVERIFIED).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_maintenance-mcp");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let base = std::env::temp_dir().join(format!(
            "maintenance-mcp-cli-{tag}-{}-{}",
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

/// State dir containing a pending plan `<plan_id>.json`.
fn state_with_plan(tag: &str, plan_id: &str) -> TempDir {
    let dir = TempDir::new(tag);
    let plans = dir.path().join("plans");
    fs::create_dir_all(&plans).unwrap();
    let plan = format!(
        r#"{{"version":1,"plan_id":"{plan_id}","created_at":0,"reason":"test","project":"/p","items":[]}}"#
    );
    fs::write(plans.join(format!("{plan_id}.json")), plan).unwrap();
    dir
}

#[test]
fn version_flag_prints_name_and_version() {
    let output = Command::new(BIN).arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "maintenance-mcp 0.1.0\n"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn approve_refuses_non_tty_with_exit_2() {
    let state = state_with_plan("nontty", "plan-1");
    let child = Command::new(BIN)
        .args(["approve", "plan-1"])
        .env("MAINTENANCE_MCP_STATE_DIR", state.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Piped stdin is not a TTY; no YES is sent.
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("TTY"));
    assert!(
        !state
            .path()
            .join("approvals")
            .join("plan-1.approved")
            .exists()
    );
}

#[test]
fn approve_rejects_invalid_plan_id_with_exit_1() {
    let output = Command::new(BIN)
        .args(["approve", "../etc"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn approve_unknown_plan_exits_1() {
    let state = TempDir::new("unknown");
    let output = Command::new(BIN)
        .args(["approve", "missing"])
        .env("MAINTENANCE_MCP_STATE_DIR", state.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn no_args_runs_stdio_mode_and_exits_clean_on_eof() {
    let output = Command::new(BIN).stdin(Stdio::null()).output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

/// Pseudo-TTY path via `script -qec`; skipped when `script` is unavailable.
#[test]
fn approve_with_yes_on_pseudo_tty() {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("SKIP: script(1) unavailable; pseudo-TTY approval UNVERIFIED");
        return;
    }
    let state = state_with_plan("tty", "plan-2");
    let command = format!("{BIN} approve plan-2");
    let mut child = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .env("MAINTENANCE_MCP_STATE_DIR", state.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"YES\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "status {:?} stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        state
            .path()
            .join("approvals")
            .join("plan-2.approved")
            .is_file()
    );
}

#[test]
fn approve_op_refuses_non_tty_with_exit_2() {
    let state = TempDir::new("op-nontty");
    let child = Command::new(BIN)
        .args(["approve-op", "pkg_cache_prune", "keep=3"])
        .env("MAINTENANCE_MCP_STATE_DIR", state.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("TTY"));
    assert!(
        !state
            .path()
            .join("approvals")
            .join("op-pkg_cache_prune.approved")
            .exists()
    );
}

#[test]
fn approve_op_rejects_bad_arguments_with_exit_1() {
    for args in [
        vec!["approve-op", "rm-rf", "keep=3"],
        vec!["approve-op", "pkg_cache_prune", "keep=-1"],
        vec!["approve-op", "pkg_cache_prune", "keep=3", "keep=4"],
        vec!["approve-op", "journal_vacuum", "max_size=100X"],
        vec!["approve-op", "journal_vacuum", "unknown=1"],
    ] {
        let output = Command::new(BIN).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
    }
}

/// Pseudo-TTY `approve-op`: exact `YES` writes the artifact with canonical
/// params; anything else refuses.
#[test]
fn approve_op_pseudo_tty_yes_writes_artifact() {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("SKIP: script(1) unavailable; pseudo-TTY approve-op UNVERIFIED");
        return;
    }
    let state = TempDir::new("op-tty");
    let command = format!("{BIN} approve-op journal_vacuum max_size=50M");
    let mut child = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .env("MAINTENANCE_MCP_STATE_DIR", state.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"YES\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "status {:?} stdout {} stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let artifact = state
        .path()
        .join("approvals")
        .join("op-journal_vacuum.approved");
    let body = fs::read_to_string(&artifact).unwrap();
    assert!(body.contains("\"operation\":\"journal_vacuum\""), "{body}");
    assert!(body.contains("\"max_size\":\"50M\""), "{body}");

    // A wrong answer refuses and writes nothing.
    let state2 = TempDir::new("op-tty-no");
    let command = format!("{BIN} approve-op pkg_cache_prune keep=2");
    let mut child = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .env("MAINTENANCE_MCP_STATE_DIR", state2.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"yes\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        !state2
            .path()
            .join("approvals")
            .join("op-pkg_cache_prune.approved")
            .exists()
    );
}
