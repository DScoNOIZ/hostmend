//! Filesystem utilities: path policy (deletion deny list), glob matching, and
//! non-UTF-8 path handling.
//!
//! ## Non-UTF-8 path decision (tested)
//!
//! Paths are canonicalized and inspected as raw OS bytes on Unix. Every emitted
//! `path` is **lossy UTF-8** (`String::from_utf8_lossy`, U+FFFD replacement).
//! When a path's raw bytes are not valid UTF-8, the entry additionally carries
//! `path_b64`: standard base64 of the raw path bytes (including the canonical
//! root prefix). `path_b64` is absent for valid-UTF-8 paths. The SQLite index
//! stores only the lossy form (the snapshot schema has no raw-bytes column); two
//! byte-distinct non-UTF-8 names can therefore collide in the DB
//! (`INSERT OR REPLACE`, last wins). Lossy strings and `path_b64` are never
//! passed back into SQL; SQL receives only validated strings via the
//! injection-safe [`crate::db::sql_text`] escaping.
//!
//! ## Path policy (component-wise after realpath)
//!
//! Denied (component-wise, never prefix-string): `/boot /etc /usr /opt
//! /var/lib /var/log /var/cache /root /proc /sys /dev /run /mnt /media /srv`,
//! any `.git`, `*.db`, `*.sqlite*`, `*-wal`, `*-shm`, `id_*`, `*.pem`, `*.key`,
//! `*.kdbx`, home dotfiles (any component starting with `.`, plus anything
//! under a `.`-named directory) unless `allow_hidden`. `/bootevil` is NOT
//! denied: components are compared whole.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::base64;

pub const MAX_OUTPUT_CHARS: usize = 20000;
pub const DEFAULT_LIMIT: usize = 10;
pub const MAX_LIMIT: usize = 50;

/// Denied directories, component-wise after canonicalization. Entries containing
/// `/` match as full prefixes; entries without `/` match a single component.
const DENY_DIRS: &[&str] = &[
    "/boot",
    "/etc",
    "/usr",
    "/opt",
    "/var/lib",
    "/var/log",
    "/var/cache",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/mnt",
    "/media",
    "/srv",
];

/// Single-component deny globs (checked against each path component name).
const DENY_NAME_GLOBS: &[&str] = &[
    ".git", "*.db", "*-wal", "*-shm", "id_*", "*.pem", "*.key", "*.kdbx",
];
// `*.sqlite*` is checked separately in `component_denied`.

/// Virtual/pseudo filesystem types (from /proc/self/mounts). tmpfs is NOT
/// listed: it holds real data (e.g. /tmp). proc/sysfs/dev* are listed.
const VIRTUAL_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "securityfs",
    "pstore",
    "bpf",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "ramfs",
    "autofs",
    "binfmt_misc",
    "rpc_pipefs",
    "nsfs",
    "selinuxfs",
    "efivarfs",
    "sysctl",
    "sysfs",
];

/// A flag checked between work units for cooperative cancellation.
/// (No external cancel source is wired yet; callers pass a fresh flag.)
pub type CancelFlag = Arc<AtomicBool>;

/// Create a fresh, unset cancellation flag.
pub fn cancel_flag() -> CancelFlag {
    Arc::new(AtomicBool::new(false))
}

/// Check the cancellation flag.
pub fn cancelled(flag: &AtomicBool) -> bool {
    flag.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Non-UTF-8 paths
// ---------------------------------------------------------------------------

/// Raw bytes of a path on Unix; lossy UTF-8 bytes elsewhere.
#[cfg(unix)]
pub fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
pub fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// Lossy UTF-8 rendering of a path.
pub fn lossy(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// `Some(base64)` iff the raw path bytes are not valid UTF-8.
pub fn path_b64_if_non_utf8(path: &Path) -> Option<String> {
    let raw = path_bytes(path);
    if std::str::from_utf8(&raw).is_ok() {
        None
    } else {
        Some(base64::encode(&raw))
    }
}

/// `true` if raw path bytes are valid UTF-8.
#[cfg_attr(not(test), allow(dead_code))]
pub fn is_valid_utf8_path(path: &Path) -> bool {
    std::str::from_utf8(&path_bytes(path)).is_ok()
}

// ---------------------------------------------------------------------------
// Glob matching: `*` no `/`, `**` any, `?` one non-`/`. Case-sensitive.
// ---------------------------------------------------------------------------

/// Match a full-path glob. Applied to `/`-separated full path strings.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_bytes(pat: &[u8], s: &[u8]) -> bool {
    if pat.is_empty() {
        return s.is_empty();
    }
    match pat[0] {
        b'*' => {
            if pat.get(1) == Some(&b'*') {
                // `**`: any sequence including `/`. Collapse consecutive `*`.
                let mut rest_start = 2;
                while pat.get(rest_start) == Some(&b'*') {
                    rest_start += 1;
                }
                let rest = &pat[rest_start..];
                // `**/` also matches zero directories.
                let rest_skip_slash = if rest.first() == Some(&b'/') {
                    Some(&rest[1..])
                } else {
                    None
                };
                for k in 0..=s.len() {
                    if glob_match_bytes(rest, &s[k..]) {
                        return true;
                    }
                    if let Some(rest2) = rest_skip_slash
                        && glob_match_bytes(rest2, &s[k..])
                    {
                        return true;
                    }
                }
                false
            } else {
                // `*`: any sequence not containing `/`.
                let rest = &pat[1..];
                let mut k = 0;
                loop {
                    if glob_match_bytes(rest, &s[k..]) {
                        return true;
                    }
                    if k >= s.len() || s[k] == b'/' {
                        return false;
                    }
                    k += 1;
                }
            }
        }
        b'?' => {
            // `?`: exactly one non-`/` byte. (UTF-8 continuation bytes inside a
            // multi-byte char would match byte-wise; full-path globs in this
            // server operate on lossy UTF-8 strings, see docs.)
            !s.is_empty() && s[0] != b'/' && glob_match_bytes(&pat[1..], &s[1..])
        }
        c => !s.is_empty() && s[0] == c && glob_match_bytes(&pat[1..], &s[1..]),
    }
}

/// Literal prefix of a glob: bytes before the first `*` or `?` metacharacter.
/// Used for SQL prefiltering (`path >= prefix` + `substr` check) when no
/// metacharacter occurs before the first `*`.
pub fn glob_literal_prefix(pattern: &str) -> &str {
    let bytes = pattern.as_bytes();
    let mut end = 0;
    while end < bytes.len() && bytes[end] != b'*' && bytes[end] != b'?' {
        end += 1;
    }
    // Cut on a UTF-8 boundary (patterns are &str; metachar bytes are ASCII).
    &pattern[..end]
}

/// Number of Unicode scalar values in a string (SQLite `substr` char count).
pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

// ---------------------------------------------------------------------------
// Path policy
// ---------------------------------------------------------------------------

fn component_denied(name: &str, allow_hidden: bool) -> bool {
    if name == ".git" {
        return true;
    }
    if DENY_NAME_GLOBS.iter().any(|pat| glob_match(pat, name)) {
        return true;
    }
    // Deny-list pattern `*.sqlite*`.
    if name.contains(".sqlite") {
        return true;
    }
    if !allow_hidden && name.starts_with('.') {
        return true;
    }
    false
}

fn normalized_string(path: &Path) -> String {
    // Lexical normalization for comparison; canonicalization happens in caller.
    // `..` pops the previous component, is clamped at `/`, and survives only
    // in relative paths (a leading `..`). The caller (`is_denied`) decides
    // policy on the result.
    let mut parts: Vec<String> = Vec::new();
    let mut rooted = false;
    for component in path.components() {
        match component {
            Component::RootDir => {
                rooted = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(last) if last != ".." => {
                    parts.pop();
                }
                _ => {
                    if !rooted {
                        parts.push("..".to_string());
                    }
                    // Absolute path: clamp at `/`, never escape it.
                }
            },
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::Prefix(prefix) => {
                parts.push(prefix.as_os_str().to_string_lossy().into_owned());
            }
        }
    }
    let joined = parts.join("/");
    if rooted { format!("/{joined}") } else { joined }
}

/// Component-wise deny check on a canonicalized path.
pub fn is_denied(path: &Path, allow_hidden: bool) -> bool {
    let normalized = normalized_string(path);
    let lower_deny = normalized.clone();
    // Deny dirs: exact match or child.
    for deny in DENY_DIRS {
        if lower_deny == *deny || lower_deny.starts_with(&format!("{deny}/")) {
            return true;
        }
    }
    // Any component denied by name.
    for component in path.components() {
        if let Component::Normal(name) = component
            && component_denied(&name.to_string_lossy(), allow_hidden)
        {
            return true;
        }
    }
    // Home dotfiles: any `.`-named component (covered above by name check) or
    // anything under a home root dotfile directory. Under `~`, a component
    // starting with `.` is a dotfile.
    if !allow_hidden
        && let Some(home) = home_dir()
        && let Ok(rel) = path.strip_prefix(&home)
    {
        for component in rel.components() {
            if let Component::Normal(name) = component
                && name.to_string_lossy().starts_with('.')
            {
                return true;
            }
        }
    }
    false
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// `true` if `name` matches any single-component deny glob (for `out` names).
pub fn name_denied(name: &str, allow_hidden: bool) -> bool {
    component_denied(name, allow_hidden)
}

/// Validate a **scan root**: must be an existing absolute directory; canonicalize;
/// reject `/proc`, `/sys`, `/dev` (component-wise) and virtual mounts.
pub fn check_scan_root(root: &Path) -> Result<PathBuf, String> {
    if root.as_os_str().is_empty() {
        return Err("root must not be empty".to_string());
    }
    if !root.is_absolute() {
        return Err(format!(
            "root must be an absolute path, got {:?}",
            lossy(root)
        ));
    }
    let canonical = fs::canonicalize(root)
        .map_err(|e| format!("cannot canonicalize root {}: {e}", lossy(root)))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|e| format!("cannot stat root {}: {e}", lossy(&canonical)))?;
    if !metadata.is_dir() {
        return Err(format!("root is not a directory: {}", lossy(&canonical)));
    }
    // Reject /proc, /sys, /dev component-wise (root itself or anything under).
    for deny in ["/proc", "/sys", "/dev"] {
        let deny_path = Path::new(deny);
        if canonical == deny_path || canonical.starts_with(deny_path) {
            return Err(format!(
                "root on virtual filesystem is rejected: {}",
                lossy(&canonical)
            ));
        }
    }
    // Reject root that IS a virtual mount point.
    if let Some(fstype) = mount_fstype_at(&canonical)
        && VIRTUAL_FS_TYPES.contains(&fstype.as_str())
    {
        return Err(format!(
            "root is a virtual mount ({fstype}): {}",
            lossy(&canonical)
        ));
    }
    Ok(canonical)
}

/// Find fs type of the (longest-target) mount at exactly `path`.
fn mount_fstype_at(path: &Path) -> Option<String> {
    let mounts = fs::read_to_string("/proc/self/mounts")
        .or_else(|_| fs::read_to_string("/proc/mounts"))
        .ok()?;
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let mut parts = line.split(' ');
        let _dev = parts.next()?;
        let target_raw = parts.next()?;
        let fstype = parts.next()?;
        let target = unescape_mount(target_raw);
        if path == Path::new(&target) {
            let len = target.len();
            if best.as_ref().map(|(l, _)| len >= *l).unwrap_or(true) {
                best = Some((len, fstype.to_string()));
            }
        }
    }
    best.map(|(_, t)| t)
}

fn unescape_mount(s: &str) -> String {
    // /proc/self/mounts escapes space, tab, newline and backslash as `\ooo`
    // (exactly three octal digits). Accumulate raw bytes, then decode once as
    // UTF-8 (lossy): decoding byte-by-byte would mangle multi-byte path names.
    let input = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'\\' && index + 3 < input.len() {
            let digits = &input[index + 1..index + 4];
            if digits.iter().all(|digit| matches!(digit, b'0'..=b'7')) {
                let value = (digits[0] - b'0') as u16 * 64
                    + (digits[1] - b'0') as u16 * 8
                    + (digits[2] - b'0') as u16;
                if let Ok(byte) = u8::try_from(value) {
                    out.push(byte);
                    index += 4;
                    continue;
                }
            }
        }
        out.push(input[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Path policy for outputs (`out`, snapshot input, DB parent): canonicalize,
/// require the **parent directory to exist** for not-yet-existing targets, and
/// reject anything in the deletion deny list.
pub fn check_out_path(path: &Path, allow_hidden: bool) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("path must not be empty".to_string());
    }
    let (parent, name) = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => (parent.to_path_buf(), name.to_string_lossy().into_owned()),
        _ => return Err(format!("invalid output path: {}", lossy(path))),
    };
    // Parent must exist (canonicalize it).
    let parent_canonical = fs::canonicalize(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        &parent
    })
    .map_err(|e| format!("parent directory does not exist for {}: {e}", lossy(path)))?;
    if !parent_canonical.is_dir() {
        return Err(format!("parent is not a directory for {}", lossy(path)));
    }
    let full = parent_canonical.join(&name);
    if is_denied(&full, allow_hidden) || name_denied(&name, allow_hidden) {
        return Err(format!("path is in the deny list: {}", lossy(&full)));
    }
    Ok(full)
}

/// Canonicalize an existing file and apply deny-list policy.
pub fn check_existing_path(path: &Path, allow_hidden: bool) -> Result<PathBuf, String> {
    let canonical =
        fs::canonicalize(path).map_err(|e| format!("cannot canonicalize {}: {e}", lossy(path)))?;
    if is_denied(&canonical, allow_hidden) {
        return Err(format!("path is in the deny list: {}", lossy(&canonical)));
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- glob ----
    #[test]
    fn glob_star_no_slash() {
        assert!(glob_match("*.txt", "a.txt"));
        assert!(!glob_match("*.txt", "a/b.txt"));
        assert!(glob_match("a/*.txt", "a/b.txt"));
        assert!(!glob_match("a/*.txt", "a/b/c.txt"));
        assert!(glob_match("a*", "abc"));
        assert!(!glob_match("a*", "a/b"));
    }

    #[test]
    fn glob_doublestar_any() {
        assert!(glob_match("**/*.txt", "a/b/c.txt"));
        assert!(glob_match("**/*.txt", "a.txt")); // zero dirs
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(glob_match("**", "a/b/c"));
        assert!(glob_match("a/**", "a/b/c"));
        assert!(!glob_match("a/**", "b/c"));
    }

    #[test]
    fn glob_question_one_nonslash() {
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "a/c"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("a?c", "abbc"));
    }

    #[test]
    fn glob_case_sensitive() {
        assert!(!glob_match("*.TXT", "a.txt"));
        assert!(glob_match("*.txt", "a.txt"));
    }

    #[test]
    fn glob_literal_prefix_extraction() {
        assert_eq!(glob_literal_prefix("/a/b*"), "/a/b");
        assert_eq!(glob_literal_prefix("/a/b?c"), "/a/b");
        assert_eq!(glob_literal_prefix("/a/b**"), "/a/b");
        assert_eq!(glob_literal_prefix("noglob"), "noglob");
        assert_eq!(glob_literal_prefix(""), "");
    }

    // ---- path policy ----
    #[test]
    fn deny_component_wise() {
        assert!(is_denied(Path::new("/boot/x"), false));
        assert!(is_denied(Path::new("/boot"), false));
        assert!(!is_denied(Path::new("/bootevil"), false)); // exact /boot only
        assert!(!is_denied(Path::new("/bootevil/x"), false));
        assert!(is_denied(Path::new("/etc/passwd"), false));
        assert!(is_denied(Path::new("/var/lib/foo"), false));
        assert!(!is_denied(Path::new("/var/logx"), false));
        assert!(!is_denied(Path::new("/var"), false));
        assert!(is_denied(Path::new("/home/u/repo/.git/config"), false));
        assert!(is_denied(Path::new("/x/y.db"), false));
        assert!(is_denied(Path::new("/x/y.sqlite3"), false));
        assert!(is_denied(Path::new("/x/y.sqlite-wal"), false));
        assert!(is_denied(Path::new("/x/y-wal"), false));
        assert!(is_denied(Path::new("/x/y-shm"), false));
        assert!(is_denied(Path::new("/x/id_rsa"), false));
        assert!(is_denied(Path::new("/x/a.pem"), false));
        assert!(is_denied(Path::new("/x/a.key"), false));
        assert!(is_denied(Path::new("/x/a.kdbx"), false));
    }

    #[test]
    fn home_dotfiles_denied_unless_allow_hidden() {
        let home = home_dir().unwrap_or_else(|| PathBuf::from("/nonexistent"));
        let dot = home.join(".config").join("x");
        assert!(is_denied(&dot, false));
        assert!(!is_denied(&dot, true));
    }

    #[test]
    #[cfg(unix)]
    fn non_utf8_path_lossy_plus_b64() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', b'f', 0xFF, b'o']);
        let path = PathBuf::from(raw);
        assert!(!is_valid_utf8_path(&path));
        assert!(lossy(&path).contains('\u{FFFD}'));
        let b64 = path_b64_if_non_utf8(&path).expect("b64 for non-UTF8");
        let decoded = crate::base64::decode(&b64).unwrap();
        assert_eq!(decoded, path_bytes(&path), "path_b64 carries raw bytes");
        // valid UTF-8 -> no b64
        let plain = PathBuf::from("/tmp/foo");
        assert!(path_b64_if_non_utf8(&plain).is_none());
    }

    #[test]
    fn scan_root_rejects_virtual() {
        assert!(check_scan_root(Path::new("/proc")).is_err());
        assert!(check_scan_root(Path::new("/proc/self")).is_err());
        assert!(check_scan_root(Path::new("/sys")).is_err());
        assert!(check_scan_root(Path::new("/dev")).is_err());
        assert!(check_scan_root(Path::new("relative/path")).is_err());
        assert!(check_scan_root(Path::new("/definitely/not/existing")).is_err());
    }

    // ---- lexical normalization ----
    #[test]
    fn normalized_parent_dir_pops_and_clamps() {
        assert_eq!(normalized_string(Path::new("a/b/../c")), "a/c");
        assert_eq!(normalized_string(Path::new("/a/b/../c")), "/a/c");
        assert_eq!(normalized_string(Path::new("/")), "/");
        // Absolute: `..` clamps at the root, never escapes it.
        assert_eq!(normalized_string(Path::new("/../etc")), "/etc");
        assert_eq!(normalized_string(Path::new("/a/../../etc")), "/etc");
        // Relative: a leading `..` is kept.
        assert_eq!(normalized_string(Path::new("../../a")), "../../a");
        assert_eq!(normalized_string(Path::new("../a/b/../c")), "../a/c");
        // is_denied is the caller: normalization feeds the deny check.
        assert!(is_denied(Path::new("/home/u/../../etc/passwd"), false));
    }

    // ---- mount unescaping ----
    #[test]
    fn unescape_mount_octal_exact_and_lossy() {
        assert_eq!(unescape_mount("/tmp/a\\040b"), "/tmp/a b");
        assert_eq!(unescape_mount("/tmp/x\\134y"), "/tmp/x\\y");
        assert_eq!(unescape_mount("/tmp/x\\011y"), "/tmp/x\ty");
        // Not exactly three octal digits -> literal backslash.
        assert_eq!(unescape_mount("/tmp/\\8"), "/tmp/\\8");
        assert_eq!(unescape_mount("/tmp/\\04"), "/tmp/\\04");
        assert_eq!(unescape_mount("/tmp/\\"), "/tmp/\\");
        // Exactly three digits are consumed; the next byte is literal.
        assert_eq!(unescape_mount("/tmp/\\0404"), "/tmp/ 4");
        // Out of u8 range -> literal.
        assert_eq!(unescape_mount("/tmp/\\777"), "/tmp/\\777");
        // Multibyte UTF-8: escaped bytes (\303\251 = U+00E9) and raw UTF-8.
        assert_eq!(unescape_mount("/mnt/\\303\\251"), "/mnt/é");
        assert_eq!(unescape_mount("/mnt/café"), "/mnt/café");
    }
}
