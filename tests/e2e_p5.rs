//! `collect_diagnostics` end-to-end tests: standalone `#[path]` module,
//! pure helpers + section filtering + registry shape. No external commands run
//! in these tests (unknown section rejected before any exec; empty set no-op).
//!
//! Runs against `src/tools/diag.rs` WITHOUT any shared edits; `cargo test`
//! must pass with only `src/tools/diag.rs` + this file added.

#[path = "../src/json.rs"]
mod json;

#[path = "../src/rpc.rs"]
mod rpc;

#[path = "../src/tools/diag.rs"]
mod diag;

use std::fs;

use json::Value;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let base = std::env::temp_dir().join(format!(
            "maintenance-mcp-p5-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).expect("create temp dir");
        TempDir(base)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// registry_entry
// ---------------------------------------------------------------------------

#[test]
fn registry_entry_shape() {
    let (name, desc, input_schema, output_schema, annotations) = diag::registry_entry();
    assert_eq!(name, "collect_diagnostics");
    assert!(!desc.is_empty());

    // input schema: object, optional `sections` array of section-enum strings.
    assert_eq!(
        input_schema.get("type").and_then(Value::as_str),
        Some("object")
    );
    let sections = input_schema
        .get("properties")
        .and_then(|p| p.get("sections"))
        .expect("sections property");
    assert_eq!(sections.get("type").and_then(Value::as_str), Some("array"));
    let item_enum = sections
        .get("items")
        .and_then(|i| i.get("enum"))
        .and_then(Value::as_array)
        .expect("items enum");
    let names: Vec<&str> = item_enum.iter().filter_map(Value::as_str).collect();
    for s in diag::SECTIONS {
        assert!(names.contains(&s), "missing section {s}");
    }
    assert_eq!(names.len(), 10);
    // `sections` not required.
    match input_schema.get("required") {
        None => {}
        Some(Value::Array(items)) => assert!(items.is_empty(), "sections must be optional"),
        other => panic!("unexpected required: {other:?}"),
    }

    // output schema present.
    assert_eq!(
        output_schema.get("type").and_then(Value::as_str),
        Some("object")
    );

    // read-only honest hints.
    assert!(annotations.read_only_hint);
    assert!(!annotations.destructive_hint);
    assert!(annotations.idempotent_hint);
    assert!(!annotations.open_world_hint);
}

// ---------------------------------------------------------------------------
// handle: section filtering + unknown -> -32602 (no exec on these paths)
// ---------------------------------------------------------------------------

#[test]
fn handle_empty_sections_is_empty_object() {
    let params = Value::obj(vec![("sections", Value::arr(vec![]))]);
    let out = diag::handle(&params).expect("ok");
    assert_eq!(out, Value::obj(vec![]));
}

#[test]
fn handle_unknown_section_is_invalid_params() {
    let params = Value::obj(vec![(
        "sections",
        Value::arr(vec![Value::string("definitely_not_a_section")]),
    )]);
    let err = diag::handle(&params).expect_err("unknown section");
    assert_eq!(err.code, -32602, "unknown section -> -32602");
}

#[test]
fn handle_non_string_section_is_invalid_params() {
    let params = Value::obj(vec![("sections", Value::arr(vec![Value::number(7)]))]);
    let err = diag::handle(&params).expect_err("non-string section");
    assert_eq!(err.code, -32602);
}

#[test]
fn handle_sections_wrong_type_is_invalid_params() {
    let params = Value::obj(vec![("sections", Value::string("disk"))]);
    let err = diag::handle(&params).expect_err("sections not array");
    assert_eq!(err.code, -32602);
}

// ---------------------------------------------------------------------------
// parse_df
// ---------------------------------------------------------------------------

#[test]
fn parse_df_realistic() {
    let sample = concat!(
        "Filesystem     Type      1B-blocks         Used        Avail Use% Mounted on\n",
        "/dev/sdb2      ext4     134089482240 121027888640  6217662464  96% /\n",
        "dev            devtmpfs   8126386176            0   8126386176   0% /dev\n",
        "tmpfs          tmpfs      8314691584     38088704   8276602880   1% /dev/shm\n",
    );
    let rows = diag::parse_df(sample);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].source, "/dev/sdb2");
    assert_eq!(rows[0].fstype, "ext4");
    assert_eq!(rows[0].size, 134_089_482_240);
    assert_eq!(rows[0].used, 121_027_888_640);
    assert_eq!(rows[0].avail, 6_217_662_464);
    assert_eq!(rows[0].pcent, "96%");
    assert_eq!(rows[0].target, "/");
    assert_eq!(rows[2].source, "tmpfs");
    assert_eq!(rows[2].target, "/dev/shm");
}

#[test]
fn parse_df_wrapped_source() {
    let sample = "Filesystem Type 1B-blocks Used Avail Use% Mounted on\n\
/dev/averyveryverylongsourcename\n     ext4 2048 1024 1024 50% /data\n";
    let rows = diag::parse_df(sample);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source, "/dev/averyveryverylongsourcename");
    assert_eq!(rows[0].fstype, "ext4");
    assert_eq!(rows[0].size, 2048);
    assert_eq!(rows[0].target, "/data");
}

// ---------------------------------------------------------------------------
// parse_loadavg
// ---------------------------------------------------------------------------

#[test]
fn parse_loadavg_realistic() {
    let l = diag::parse_loadavg("1.23 0.98 0.76 2/456 7890\n").expect("parse");
    assert!((l.one - 1.23).abs() < 1e-9);
    assert!((l.five - 0.98).abs() < 1e-9);
    assert!((l.fifteen - 0.76).abs() < 1e-9);
    assert_eq!(l.running, 2);
    assert_eq!(l.total, 456);
    assert_eq!(l.last_pid, 7890);
    assert!(diag::parse_loadavg("").is_none());
    assert!(diag::parse_loadavg("x y z a b").is_none());
}

// ---------------------------------------------------------------------------
// parse_meminfo
// ---------------------------------------------------------------------------

#[test]
fn parse_meminfo_realistic() {
    let sample = "MemTotal:       32792444 kB\nMemFree:        12345678 kB\nMemAvailable:   20000000 kB\nBuffers:          524288 kB\nSwapTotal:             0 kB\nHugePages_Total:       0\n";
    let m = diag::parse_meminfo(sample);
    let get = |n: &str| m.iter().find(|e| e.name == n);
    assert_eq!(get("MemTotal").map(|e| e.value), Some(32_792_444));
    assert_eq!(get("MemTotal").map(|e| e.unit.as_str()), Some("kB"));
    assert_eq!(get("MemAvailable").map(|e| e.value), Some(20_000_000));
    assert_eq!(get("SwapTotal").map(|e| e.value), Some(0));
    assert_eq!(get("HugePages_Total").map(|e| e.unit.as_str()), Some(""));
    assert!(m.iter().all(|e| !e.name.is_empty()));
}

// ---------------------------------------------------------------------------
// parse_pacman_orphan
// ---------------------------------------------------------------------------

#[test]
fn parse_pacman_orphan_realistic() {
    // `pacman -Qdtq`: empty output = no orphans.
    assert!(diag::parse_pacman_orphan("").is_empty());
    assert!(diag::parse_pacman_orphan("\n").is_empty());
    let v = diag::parse_pacman_orphan("ada\nchrpath\npython-httpx-sse\n");
    assert_eq!(v, vec!["ada", "chrpath", "python-httpx-sse"]);
}

// ---------------------------------------------------------------------------
// scan_pacnew (read-only scan; pure w.r.t. external system calls)
// ---------------------------------------------------------------------------

#[test]
fn scan_pacnew_finds_pacnew_and_pacsave_readonly() {
    let t = TempDir::new("pacnew");
    let root = t.path();
    let etc = root.join("etc");
    let nested = etc.join("nested");
    fs::create_dir_all(&nested).unwrap();

    fs::write(etc.join("app.conf"), b"live").unwrap();
    fs::write(etc.join("app.conf.pacnew"), b"new").unwrap();
    fs::write(etc.join("app.conf.pacsave"), b"old").unwrap();
    fs::write(etc.join("notpac.pacsave.orig"), b"x").unwrap();
    fs::write(nested.join("deep.conf.pacnew"), b"x").unwrap();
    fs::write(root.join("outside.pacnew"), b"x").unwrap(); // outside scanned root

    let found = diag::scan_pacnew(&etc);
    let names: Vec<String> = found
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();

    assert!(names.contains(&"app.conf.pacnew".to_string()));
    assert!(names.contains(&"app.conf.pacsave".to_string()));
    assert!(names.contains(&"deep.conf.pacnew".to_string()));
    assert!(!names.contains(&"app.conf".to_string()));
    assert!(!names.contains(&"notpac.pacsave.orig".to_string()));
    assert!(
        !names.contains(&"outside.pacnew".to_string()),
        "must not escape root"
    );

    // read-only: nothing created/removed; originals intact.
    assert!(etc.join("app.conf.pacnew").exists());
    assert!(etc.join("app.conf").exists());
    assert!(!etc.join("app.conf.pacnew").join("x").exists());
}

// ---------------------------------------------------------------------------
// parse_systemctl_failed
// ---------------------------------------------------------------------------

#[test]
fn parse_systemctl_failed_realistic() {
    let sample = concat!(
        "systemd-networkd.service loaded failed failed Network Service\n",
        "foo.service            loaded failed failed A failing foo daemon\n",
        "bar.timer              loaded failed failed Bar timer unit\n",
    );
    let units = diag::parse_systemctl_failed(sample);
    assert_eq!(units.len(), 3);
    assert_eq!(units[0].unit, "systemd-networkd.service");
    assert_eq!(units[0].load, "loaded");
    assert_eq!(units[0].active, "failed");
    assert_eq!(units[0].sub, "failed");
    assert_eq!(units[0].description, "Network Service");
    assert_eq!(units[1].description, "A failing foo daemon");
    assert!(diag::parse_systemctl_failed("").is_empty());
}

// ---------------------------------------------------------------------------
// parse_zramctl
// ---------------------------------------------------------------------------

#[test]
fn parse_zramctl_realistic() {
    let sample = "/dev/zram0 lz4 4G 1.5G 250M 270M 4 /swap\n/dev/zram1 zstd 8G 0B 0B 0B 4 [SWAP]\n";
    let z = diag::parse_zramctl(sample);
    assert_eq!(z.len(), 2);
    assert_eq!(z[0].name, "/dev/zram0");
    assert_eq!(z[0].algorithm, "lz4");
    assert_eq!(z[0].disksize, "4G");
    assert_eq!(z[0].data, "1.5G");
    assert_eq!(z[0].compr, "250M");
    assert_eq!(z[0].total, "270M");
    assert_eq!(z[0].streams, "4");
    assert_eq!(z[0].mountpoint, "/swap");
    assert!(diag::parse_zramctl("").is_empty());
    // empty output (no zram devices) -> empty, not error at parse level
    assert!(diag::parse_zramctl("\n").is_empty());
}

// ---------------------------------------------------------------------------
// ansi_strip
// ---------------------------------------------------------------------------

#[test]
fn ansi_strip_removes_escapes() {
    assert_eq!(diag::ansi_strip("\u{1b}[31mFAIL\u{1b}[0m"), "FAIL");
    assert_eq!(diag::ansi_strip("\u{1b}[1;33;44mwarn\u{1b}[m"), "warn");
    assert_eq!(diag::ansi_strip("\u{1b}[2J\u{1b}[Hscreen"), "screen");
    assert_eq!(diag::ansi_strip("\u{1b}]0;title\u{7}body"), "body");
    assert_eq!(
        diag::ansi_strip("\u{1b}]8;;http://example\u{1b}\\link\u{1b}]8;;\u{1b}\\"),
        "link"
    );
    assert_eq!(diag::ansi_strip("clean text"), "clean text");
    assert_eq!(diag::ansi_strip(""), "");
    assert_eq!(diag::ansi_strip("end\u{1b}"), "end");
}

// ---------------------------------------------------------------------------
// bound
// ---------------------------------------------------------------------------

#[test]
fn bound_truncates_char_safe() {
    assert_eq!(diag::bound("hello world", 5), "hello");
    assert_eq!(diag::bound("hello", 5), "hello");
    assert_eq!(diag::bound("hello", 100), "hello");
    assert_eq!(diag::bound("", 10), "");
    assert_eq!(diag::bound("abc", 0), "");
    // multibyte safe (no split inside a codepoint)
    assert_eq!(diag::bound("héllo", 2), "hé");
    assert_eq!(diag::bound("日本語テスト", 3), "日本語");
    let long = "x".repeat(50000);
    assert_eq!(
        diag::bound(&long, diag::MAX_OUTPUT_CHARS).chars().count(),
        diag::MAX_OUTPUT_CHARS
    );
}
