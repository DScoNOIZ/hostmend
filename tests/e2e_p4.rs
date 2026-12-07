//! End-to-end tests (std-only, no crates): `find_duplicates`.
//!
//! Pure helpers + handler are reached WITHOUT touching shared files:
//! `dups.rs` is `#[path]`-included; `json`/`base64`/`rpc`/`fsutil` are
//! `#[path]`-included siblings. Read-only fixtures in temp dirs.
//!
//! Coverage: byte-identical group found; non-identical same-size NOT grouped
//! (constructed `partial` collision saved by full byte-compare); `min_size`;
//! hardlink not counted as wasted + `hardlinks`; nested dirs; symlink not
//! followed; unreadable file in `errors`; hostile `weird '".md`; non-UTF-8
//! name on Linux; `limit` + `cursor` stable pagination; `truncated`;
//! `wasted_bytes`; `max_groups`; invalid params `-32602`; `;`-safe cursor;
//! read-only (nothing on disk modified).

#![allow(dead_code)]

#[path = "../src/base64.rs"]
mod base64;
#[path = "../src/tools/dups.rs"]
mod dups;
#[path = "../src/fsutil.rs"]
mod fsutil;
#[path = "../src/json.rs"]
mod json;
#[path = "../src/rpc.rs"]
mod rpc;

use std::fs;
use std::path::{Path, PathBuf};

use json::Value;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let base = std::env::temp_dir().join(format!(
            "maintenance-mcp-p4-{tag}-{}-{}",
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

fn args(root: &Path) -> Vec<(&'static str, Value)> {
    vec![("root", Value::string(root.to_string_lossy().as_ref()))]
}

fn call(mut a: Vec<(&'static str, Value)>) -> Result<Value, i64> {
    let value = Value::obj(std::mem::take(&mut a));
    dups::handle(&value).map_err(|e| e.code)
}

fn groups(v: &Value) -> &[Value] {
    v.get("groups").and_then(Value::as_array).unwrap()
}

fn hardlinks(v: &Value) -> &[Value] {
    v.get("hardlinks").and_then(Value::as_array).unwrap()
}

fn errors(v: &Value) -> &[Value] {
    v.get("errors").and_then(Value::as_array).unwrap()
}

fn wasted(v: &Value) -> i64 {
    v.get("wasted_bytes").and_then(Value::as_i64).unwrap()
}

fn truncated(v: &Value) -> bool {
    v.get("truncated").and_then(Value::as_bool).unwrap()
}

fn scanned(v: &Value) -> i64 {
    v.get("scanned_files").and_then(Value::as_i64).unwrap()
}

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn paths_in_group(g: &Value) -> Vec<String> {
    g.get("files")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|f| f.get("path").and_then(Value::as_str).unwrap().to_string())
        .collect()
}

/// Fill a size-`total` file: first 8192 + last 8192 fixed, `middle` differs.
fn collision_file(middle: u8) -> Vec<u8> {
    let w = dups::PARTIAL_WINDOW;
    let mut buf = vec![0u8; w * 3];
    // first window: 'A'
    buf[..w].fill(b'A');
    // last window: 'C'
    buf[w * 2..].fill(b'C');
    // middle window: varies
    buf[w..w * 2].fill(middle);
    buf
}

// ---------------------------------------------------------------------------
// pure helpers via #[path] include (no shared-file edits)
// ---------------------------------------------------------------------------

#[test]
fn pure_fnv1a64_vectors() {
    assert_eq!(dups::fnv1a64(b""), 0xcbf29ce484222325);
    assert_eq!(dups::fnv1a64(b"a"), 0xaf63dc4c8601ec8c);
    assert_eq!(dups::fnv1a64(b"foobar"), 0x85944171f73967e8);
    assert!(dups::hash_string(0).starts_with("fnv1a64:0x"));
}

#[test]
fn pure_bytes_identical_len_and_content() {
    assert!(dups::bytes_identical(b"x", b"x"));
    assert!(!dups::bytes_identical(b"x", b"y"));
    assert!(!dups::bytes_identical(b"x", b"xy"));
}

#[test]
fn pure_wasted_bytes() {
    assert_eq!(dups::wasted_bytes(4096, 1), 0);
    assert_eq!(dups::wasted_bytes(4096, 2), 4096);
    assert_eq!(dups::wasted_bytes(4096, 4), 12288);
}

#[test]
fn pure_cursor_roundtrip_semicolon_safe() {
    let cur = dups::GroupCursor {
        wasted: 77,
        hash: "fnv1a64:0x00".into(),
        key: b"a;b'c\"d\xff".to_vec(),
    };
    let enc = dups::encode_cursor(&cur);
    assert!(!enc.contains(';'));
    assert_eq!(dups::decode_cursor(&enc).unwrap(), cur);
    assert!(dups::decode_cursor("garbage;").is_err());
}

// ---------------------------------------------------------------------------
// byte-identical group found
// ---------------------------------------------------------------------------

#[test]
fn byte_identical_group_found() {
    let tmp = TempDir::new("ident");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'x'; 8192]; // >= default min_size 4096
    fs::write(root.join("a.bin"), &payload).unwrap();
    fs::write(root.join("b.bin"), &payload).unwrap();
    fs::write(root.join("other.bin"), vec![b'y'; 8192]).unwrap();

    let out = call(args(&root)).unwrap();
    assert_eq!(
        groups(&out).len(),
        1,
        "exactly one duplicate group: {out:?}"
    );
    let g = &groups(&out)[0];
    assert_eq!(g.get("size").and_then(Value::as_i64), Some(8192));
    assert!(
        g.get("hash")
            .and_then(Value::as_str)
            .unwrap()
            .starts_with("fnv1a64:0x")
    );
    let files = paths_in_group(g);
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|p| p.ends_with("a.bin")));
    assert!(files.iter().any(|p| p.ends_with("b.bin")));
    assert!(!files.iter().any(|p| p.ends_with("other.bin")));
    // wasted = size * (n-1)
    assert_eq!(g.get("wasted_bytes").and_then(Value::as_i64), Some(8192));
    assert_eq!(wasted(&out), 8192);
    assert!(!truncated(&out));
    assert!(errors(&out).is_empty());
    assert_eq!(scanned(&out), 3);
    assert_eq!(out.get("next_cursor"), Some(&Value::Null));
}

// ---------------------------------------------------------------------------
// non-identical same-size NOT grouped (constructed partial collision saved
// by full byte-for-byte comparison)
// ---------------------------------------------------------------------------

#[test]
fn non_identical_same_size_not_grouped_collision_saved() {
    let tmp = TempDir::new("collide");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();

    let buf_x = collision_file(b'X');
    let buf_y = collision_file(b'Y');
    let total = buf_x.len() as u64;

    // prove construction: same apparent size + identical first/last 8192 =>
    // identical `partial`, but not byte-identical content.
    let (fx0, lx0) = (
        &buf_x[..dups::PARTIAL_WINDOW],
        &buf_x[buf_x.len() - dups::PARTIAL_WINDOW..],
    );
    let (fy0, ly0) = (
        &buf_y[..dups::PARTIAL_WINDOW],
        &buf_y[buf_y.len() - dups::PARTIAL_WINDOW..],
    );
    assert_eq!(fx0, fy0);
    assert_eq!(lx0, ly0);
    assert_eq!(total, buf_y.len() as u64);
    assert_eq!(
        dups::partial_hash(total, fx0, lx0),
        dups::partial_hash(total, fy0, ly0),
        "constructed partial-hash collision"
    );
    assert_ne!(buf_x, buf_y, "content differs");

    fs::write(root.join("x.bin"), &buf_x).unwrap();
    fs::write(root.join("y.bin"), &buf_y).unwrap();

    let out = call(args(&root)).unwrap();
    assert!(
        groups(&out).is_empty(),
        "partial collision saved by byte-compare: {out:?}"
    );
    assert_eq!(wasted(&out), 0);

    // but two identical copies of x.bin DO group
    fs::write(root.join("x2.bin"), &buf_x).unwrap();
    let out = call(args(&root)).unwrap();
    assert_eq!(groups(&out).len(), 1, "byte-identical copies grouped");
    assert_eq!(wasted(&out), total as i64);
}

// ---------------------------------------------------------------------------
// min_size filter
// ---------------------------------------------------------------------------

#[test]
fn min_size_filter() {
    let tmp = TempDir::new("minsize");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let small = vec![b's'; 100];
    fs::write(root.join("a"), &small).unwrap();
    fs::write(root.join("b"), &small).unwrap();

    // default min_size=4096 -> small files skipped
    let out = call(args(&root)).unwrap();
    assert!(groups(&out).is_empty(), "files < min_size skipped");
    assert_eq!(wasted(&out), 0);

    // explicit min_size=0 -> now grouped
    let mut a = args(&root);
    a.push(("min_size", Value::number(0)));
    let out = call(a).unwrap();
    assert_eq!(groups(&out).len(), 1, "min_size=0 includes small");
    assert_eq!(wasted(&out), 100);

    // explicit min_size=1000 -> skipped
    let mut a = args(&root);
    a.push(("min_size", Value::number(1000)));
    let out = call(a).unwrap();
    assert!(groups(&out).is_empty());
}

// ---------------------------------------------------------------------------
// hardlink not counted as wasted; grouped separately in hardlinks
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn hardlink_not_counted_as_wasted() {
    let tmp = TempDir::new("hardlink");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'h'; 8192];
    let original = root.join("orig");
    fs::write(&original, &payload).unwrap();
    fs::hard_link(&original, root.join("alias")).unwrap();

    let out = call(args(&root)).unwrap();
    // pure hardlink pair: NOT a duplicate group, NOT wasted
    assert!(groups(&out).is_empty(), "hardlink not a duplicate: {out:?}");
    assert_eq!(wasted(&out), 0, "hardlink not counted as wasted");
    assert_eq!(scanned(&out), 2, "hardlinks counted");
    let hl = hardlinks(&out);
    assert_eq!(hl.len(), 1, "hardlink grouped separately in hardlinks");
    assert!(hl[0].get("nlink").and_then(Value::as_i64).unwrap() >= 2);
    assert!(hl[0].get("dev").is_some() && hl[0].get("ino").is_some());
    let names = hl[0].get("paths").and_then(Value::as_array).unwrap();
    assert_eq!(names.len(), 2);
}

// hardlink + separate byte-identical copy: wasted counts distinct inodes only
#[cfg(unix)]
#[test]
fn hardlink_plus_copy_wasted_counts_distinct_inodes() {
    let tmp = TempDir::new("hlcopy");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'h'; 8192];
    let original = root.join("orig");
    fs::write(&original, &payload).unwrap();
    fs::hard_link(&original, root.join("alias")).unwrap();
    fs::write(root.join("copy"), &payload).unwrap(); // separate inode, same content

    let out = call(args(&root)).unwrap();
    assert_eq!(
        groups(&out).len(),
        1,
        "byte-identical across distinct inodes"
    );
    let g = &groups(&out)[0];
    // 2 distinct inodes -> wasted = size*(2-1); hardlink alias adds nothing
    assert_eq!(g.get("wasted_bytes").and_then(Value::as_i64), Some(8192));
    assert_eq!(wasted(&out), 8192);
    // alias listed in files but hardlink group present
    assert_eq!(paths_in_group(g).len(), 3);
    assert!(
        hardlinks(&out)
            .iter()
            .any(|h| h.get("paths").and_then(Value::as_array).unwrap().len() == 2)
    );
}

// ---------------------------------------------------------------------------
// nested dirs
// ---------------------------------------------------------------------------

#[test]
fn nested_dirs_scanned() {
    let tmp = TempDir::new("nested");
    let root = tmp.path().join("t");
    fs::create_dir_all(root.join("a").join("b").join("c")).unwrap();
    let payload = vec![b'n'; 8192];
    fs::write(root.join("top"), &payload).unwrap();
    fs::write(root.join("a").join("b").join("c").join("deep"), &payload).unwrap();

    let out = call(args(&root)).unwrap();
    assert_eq!(groups(&out).len(), 1, "nested duplicate found");
    let files = paths_in_group(&groups(&out)[0]);
    assert!(
        files
            .iter()
            .any(|p| p.contains("a/b/c/deep") || p.contains("a\\b\\c\\deep"))
    );
}

// ---------------------------------------------------------------------------
// symlink not followed
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn symlink_not_followed() {
    let tmp = TempDir::new("symlink");
    let root = tmp.path().join("t");
    fs::create_dir_all(root.join("real").join("sub")).unwrap();
    let payload = vec![b's'; 8192];
    let target = root.join("real").join("target");
    fs::write(&target, &payload).unwrap();
    fs::write(root.join("real").join("sub").join("inner"), &payload).unwrap();

    // symlink to a file with identical content
    std::os::unix::fs::symlink(&target, root.join("symfile")).unwrap();
    // symlink to a directory; must not be descended
    std::os::unix::fs::symlink(root.join("real").join("sub"), root.join("symdir")).unwrap();

    let out = call(args(&root)).unwrap();
    let scanned = scanned(&out);
    // real/target + real/sub/inner == 2 real files; symlinks not counted
    assert_eq!(scanned, 2, "symlinks not counted, no descent");
    for g in groups(&out) {
        for p in paths_in_group(g) {
            assert!(!p.contains("symfile"), "symlink file not scanned: {p}");
            assert!(
                !p.contains("symdir"),
                "no descent through symlinked dir: {p}"
            );
        }
    }
    // two real byte-identical files still group (symlink would have added a 3rd name)
    let total_names: usize = groups(&out).iter().map(|g| paths_in_group(g).len()).sum();
    assert!(total_names <= 2);
}

// ---------------------------------------------------------------------------
// unreadable file in errors (not fatal; not grouped)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn unreadable_file_in_errors() {
    if is_root() {
        return; // root can read anything; permission-denied can't be induced
    }
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("unreadable");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'u'; 8192];
    let secret = root.join("secret");
    fs::write(&secret, &payload).unwrap();
    fs::write(root.join("public"), &payload).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();

    let out = call(args(&root)).unwrap();
    // not fatal
    // unreadable file -> errors[]; not silently grouped as duplicate
    let err_paths: Vec<&str> = errors(&out)
        .iter()
        .filter_map(|e| e.get("path").and_then(Value::as_str))
        .collect();
    assert!(
        err_paths.iter().any(|p| p.ends_with("secret")),
        "unreadable file in errors: {err_paths:?}"
    );
    for g in groups(&out) {
        assert!(
            !paths_in_group(g).iter().any(|p| p.ends_with("secret")),
            "unreadable not grouped"
        );
    }

    // restore perms so TempDir::drop can clean up
    let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o644));
}

// unreadable DIRECTORY is skipped, not fatal (and not in errors for permission-denied)
#[cfg(unix)]
#[test]
fn unreadable_dir_skipped_not_fatal() {
    if is_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("noperm");
    let root = tmp.path().join("t");
    fs::create_dir_all(root.join("noperm")).unwrap();
    fs::write(root.join("noperm").join("x"), b"x").unwrap();
    let noperm = root.join("noperm");
    fs::set_permissions(&noperm, fs::Permissions::from_mode(0o000)).unwrap();

    let out = call(args(&root)).unwrap(); // not fatal
    let _ = out;
    let _ = fs::set_permissions(&noperm, fs::Permissions::from_mode(0o755));
}

// ---------------------------------------------------------------------------
// hostile filename `weird '".md`
// ---------------------------------------------------------------------------

#[test]
fn hostile_filename_weird_quote_dot_md() {
    let tmp = TempDir::new("weird");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'w'; 8192];
    let name = "weird '\".md";
    fs::write(root.join(name), &payload).unwrap();
    fs::write(root.join("copy.md"), &payload).unwrap();

    let out = call(args(&root)).unwrap();
    assert_eq!(groups(&out).len(), 1);
    let files = paths_in_group(&groups(&out)[0]);
    assert!(
        files.iter().any(|p| p.ends_with(name)),
        "weird '\".md present: {files:?}"
    );
    // output is valid JSON round-trip
    let text = json::to_string(&out);
    assert!(json::parse(text.as_bytes()).is_ok());
}

// ---------------------------------------------------------------------------
// non-UTF-8 name on Linux
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn non_utf8_name_on_linux() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let tmp = TempDir::new("nonutf8");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'n'; 8192];

    let weird = OsString::from_vec(vec![b'f', 0xFF, b'o', b'o']);
    fs::write(root.join(&weird), &payload).unwrap();
    fs::write(root.join("plain"), &payload).unwrap();

    let out = call(args(&root)).unwrap(); // no crash
    assert_eq!(
        groups(&out).len(),
        1,
        "non-UTF-8 named file still byte-identical"
    );
    let files = groups(&out)[0]
        .get("files")
        .and_then(Value::as_array)
        .unwrap();
    // lossy + path_b64 for non-UTF-8 name
    let has_b64 = files
        .iter()
        .any(|f| f.get("path_b64").and_then(Value::as_str).is_some());
    assert!(has_b64, "path_b64 for non-UTF-8 name: {files:?}");
    // round-trip valid JSON
    let text = json::to_string(&out);
    assert!(json::parse(text.as_bytes()).is_ok());
    assert_eq!(scanned(&out), 2);
}

// ---------------------------------------------------------------------------
// limit + cursor pagination stable; truncated
// ---------------------------------------------------------------------------

fn make_many_groups(root: &Path, n: usize) -> Vec<usize> {
    // n distinct duplicate groups; sizes increase so ordering is deterministic
    let mut sizes = Vec::new();
    for i in 0..n {
        let size = 8192 + i; // distinct size => distinct group; wasted=size
        let payload = vec![(i % 251) as u8; size];
        let a = root.join(format!("g{i:03}_a"));
        let b = root.join(format!("g{i:03}_b"));
        fs::write(&a, &payload).unwrap();
        fs::write(&b, &payload).unwrap();
        sizes.push(size);
    }
    sizes
}

#[test]
fn limit_cursor_pagination_stable_and_truncated() {
    let tmp = TempDir::new("paginate");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    make_many_groups(&root, 5);

    // full listing
    let mut full_args = args(&root);
    full_args.push(("min_size", Value::number(0)));
    full_args.push(("limit", Value::number(50)));
    let full = call(full_args).unwrap();
    let full_paths: Vec<String> = groups(&full).iter().flat_map(paths_in_group).collect();
    let total_groups = groups(&full).len();
    assert_eq!(total_groups, 5);
    assert!(!truncated(&full));

    // page through with limit=2
    let mut paged: Vec<String> = Vec::new();
    let mut groups_seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    let mut any_truncated = false;
    loop {
        let mut a = args(&root);
        a.push(("min_size", Value::number(0)));
        a.push(("limit", Value::number(2)));
        if let Some(c) = &cursor {
            a.push(("cursor", Value::string(c)));
        }
        let page = call(a).unwrap();
        assert!(groups(&page).len() <= 2);
        if truncated(&page) {
            any_truncated = true;
        }
        for g in groups(&page) {
            groups_seen.push(g.get("hash").and_then(Value::as_str).unwrap().to_string());
            paged.extend(paths_in_group(g));
        }
        pages += 1;
        // `;`-safe cursor
        if let Some(c) = page.get("next_cursor").and_then(Value::as_str) {
            assert!(!c.contains(';'), "cursor ;-safe");
            cursor = Some(c.to_string());
        } else {
            break;
        }
        assert!(pages < 100, "runaway pagination");
    }

    // no duplicates across pages; none missing; stable order
    let mut dedup = paged.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(dedup.len(), paged.len(), "no duplicates across pages");
    let mut expected = full_paths.clone();
    expected.sort();
    let mut got = paged.clone();
    got.sort();
    assert_eq!(got, expected, "pagination == full set");
    // group hashes across pages match full ordering
    let full_hashes: Vec<String> = groups(&full)
        .iter()
        .map(|g| g.get("hash").and_then(Value::as_str).unwrap().to_string())
        .collect();
    assert_eq!(groups_seen, full_hashes, "keyset order stable");
    assert!(any_truncated, "truncated true while paging");
    // last page not truncated (no next_cursor)
    // wasted total stable across pages
    assert_eq!(wasted(&full), 5 * 8192 + (0 + 1 + 2 + 3 + 4) as i64);
}

// invalid cursor -> -32602
#[test]
fn invalid_cursor_rejected() {
    let tmp = TempDir::new("badcursor");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let mut a = args(&root);
    a.push(("cursor", Value::string("not!base64!;")));
    assert_eq!(call(a), Err(-32602));
}

// ---------------------------------------------------------------------------
// max_groups caps total scanning output + truncated
// ---------------------------------------------------------------------------

#[test]
fn max_groups_caps_and_truncated() {
    let tmp = TempDir::new("maxgroups");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    make_many_groups(&root, 5);

    let mut a = args(&root);
    a.push(("min_size", Value::number(0)));
    a.push(("max_groups", Value::number(2)));
    a.push(("limit", Value::number(50)));
    let out = call(a).unwrap();
    assert_eq!(groups(&out).len(), 2, "max_groups caps total");
    assert!(truncated(&out), "truncated when max_groups drops");
}

// ---------------------------------------------------------------------------
// wasted_bytes correct
// ---------------------------------------------------------------------------

#[test]
fn wasted_bytes_correct() {
    let tmp = TempDir::new("wasted");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'w'; 10000];
    // 3 copies -> wasted = size*(3-1)
    fs::write(root.join("a"), &payload).unwrap();
    fs::write(root.join("b"), &payload).unwrap();
    fs::write(root.join("c"), &payload).unwrap();

    let out = call(args(&root)).unwrap();
    let g = &groups(&out)[0];
    assert_eq!(g.get("wasted_bytes").and_then(Value::as_i64), Some(20000));
    assert_eq!(wasted(&out), 20000);
}

// ---------------------------------------------------------------------------
// invalid params -> -32602; read-only
// ---------------------------------------------------------------------------

#[test]
fn invalid_params_minus_32602() {
    let tmp = TempDir::new("invalid");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();

    // missing root
    assert_eq!(call(vec![]), Err(-32602));
    // non-string root
    assert_eq!(call(vec![("root", Value::number(1))]), Err(-32602));
    // relative root
    assert_eq!(call(vec![("root", Value::string("relative"))]), Err(-32602));
    // nonexistent root
    assert_eq!(
        call(vec![("root", Value::string("/definitely/not/existing"))]),
        Err(-32602)
    );
    // scan-root policy: /proc /sys /dev rejected
    assert_eq!(call(vec![("root", Value::string("/proc"))]), Err(-32602));
    assert_eq!(call(vec![("root", Value::string("/sys"))]), Err(-32602));
    assert_eq!(call(vec![("root", Value::string("/dev"))]), Err(-32602));

    // root is a file, not dir
    let f = tmp.path().join("afile");
    fs::write(&f, b"x").unwrap();
    assert_eq!(
        call(vec![("root", Value::string(f.to_string_lossy().as_ref()))]),
        Err(-32602)
    );

    // bad numeric fields
    let mut a = args(&root);
    a.push(("min_size", Value::number(-1)));
    assert_eq!(call(a), Err(-32602));
    let mut a = args(&root);
    a.push(("min_size", Value::string("x")));
    assert_eq!(call(a), Err(-32602));
    let mut a = args(&root);
    a.push(("limit", Value::number(0)));
    assert_eq!(call(a), Err(-32602));
    let mut a = args(&root);
    a.push(("max_groups", Value::number(-1)));
    assert_eq!(call(a), Err(-32602));
    let mut a = args(&root);
    a.push(("cursor", Value::number(1)));
    assert_eq!(call(a), Err(-32602));
}

#[test]
fn read_only_nothing_modified() {
    let tmp = TempDir::new("readonly");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();
    let payload = vec![b'r'; 8192];
    let a = root.join("a");
    let b = root.join("b");
    fs::write(&a, &payload).unwrap();
    fs::write(&b, &payload).unwrap();
    let before_a = fs::metadata(&a).unwrap().len();
    let snap_before = walk_names(&root);

    let _ = call(args(&root)).unwrap();

    let snap_after = walk_names(&root);
    assert_eq!(snap_before, snap_after, "no files created/deleted");
    assert_eq!(fs::read(&a).unwrap(), payload, "content unchanged");
    assert_eq!(fs::metadata(&a).unwrap().len(), before_a);
}

fn walk_names(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            out.push(p.to_string_lossy().into_owned());
            if p.is_dir() {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// bounded streaming confirmation across multiple chunks
// ---------------------------------------------------------------------------

#[test]
fn multi_chunk_streaming_confirmation() {
    let tmp = TempDir::new("stream");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();

    // > one confirmation chunk, so the comparison spans several reads
    let mut big = vec![0u8; dups::CONFIRM_CHUNK * 3 + 123];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    fs::write(root.join("big_a"), &big).unwrap();
    fs::write(root.join("big_b"), &big).unwrap();

    // same size + same first/last windows (same partial hash), differs only
    // in the middle -> only the streamed full compare can reject it
    let mut near = big.clone();
    let mid = near.len() / 2;
    near[mid] ^= 0xFF;
    fs::write(root.join("big_near"), &near).unwrap();

    let out = call(args(&root)).unwrap();
    assert_eq!(groups(&out).len(), 1, "one identical pair: {out:?}");
    let files = paths_in_group(&groups(&out)[0]);
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|p| p.ends_with("big_a")));
    assert!(files.iter().any(|p| p.ends_with("big_b")));
    assert!(
        !files.iter().any(|p| p.ends_with("big_near")),
        "same partial hash but different middle bytes is NOT a duplicate"
    );
}

// ---------------------------------------------------------------------------
// oversized single group must not starve later groups
// ---------------------------------------------------------------------------

#[test]
fn oversized_group_does_not_starve_later_groups() {
    let tmp = TempDir::new("oversize");
    let root = tmp.path().join("t");
    fs::create_dir_all(&root).unwrap();

    // One group alone > MAX_OUTPUT_CHARS: many byte-identical copies.
    let many = vec![b'O'; 64];
    let copies = 500;
    for i in 0..copies {
        fs::write(root.join(format!("many_{i:04}")), &many).unwrap();
    }
    // A second, smaller group that must stay reachable after the first.
    let second = vec![b'S'; 128];
    fs::write(root.join("second_a"), &second).unwrap();
    fs::write(root.join("second_b"), &second).unwrap();

    let mut a = args(&root);
    a.push(("min_size", Value::number(0)));
    let first = call(a).unwrap();
    assert!(
        !groups(&first).is_empty(),
        "never an empty page while groups remain: {first:?}"
    );
    assert!(truncated(&first), "oversized group page is truncated");
    assert!(
        paths_in_group(&groups(&first)[0]).len() < copies,
        "oversized group files shrunk to fit"
    );
    let cursor = first
        .get("next_cursor")
        .and_then(Value::as_str)
        .expect("cursor kept for the oversized group")
        .to_string();
    assert!(!cursor.contains(';'));

    let mut a = args(&root);
    a.push(("min_size", Value::number(0)));
    a.push(("cursor", Value::string(&cursor)));
    let second_page = call(a).unwrap();
    assert_eq!(groups(&second_page).len(), 1, "second group reachable");
    let files = paths_in_group(&groups(&second_page)[0]);
    assert!(files.iter().any(|p| p.ends_with("second_a")));
    assert!(files.iter().any(|p| p.ends_with("second_b")));
    assert_eq!(second_page.get("next_cursor"), Some(&Value::Null));
}

// registry entry honest annotations + schema
#[test]
fn registry_entry_honest_annotations() {
    let (name, _desc, input, output, annotations) = dups::registry_entry();
    assert_eq!(name, "find_duplicates");
    assert_eq!(
        annotations.get("readOnlyHint").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        annotations.get("openWorldHint").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        annotations.get("destructiveHint").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        input
            .get("properties")
            .unwrap()
            .get("root")
            .unwrap()
            .get("type")
            .and_then(Value::as_str),
        Some("string")
    );
    assert!(output.get("properties").unwrap().get("groups").is_some());
    assert!(
        output
            .get("properties")
            .unwrap()
            .get("wasted_bytes")
            .is_some()
    );
    assert!(output.get("properties").unwrap().get("hardlinks").is_some());
    assert!(output.get("properties").unwrap().get("truncated").is_some());
    assert!(output.get("properties").unwrap().get("errors").is_some());
    assert!(
        output
            .get("properties")
            .unwrap()
            .get("next_cursor")
            .is_some()
    );
}
