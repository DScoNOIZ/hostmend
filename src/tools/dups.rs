//! `find_duplicates`: read-only duplicate-file finder.
//!
//! Walks like `scan_disk` (no symlink following; skip unreadable; hardlinks
//! counted; `kind=file` only; deterministic raw-byte ordering). Std-only,
//! zero crates. NOTHING on disk is ever modified.
//!
//! ## Algorithm (documented; FNV-1a-64 is vendored ~10 LOC, no hash crate)
//! 1. Walk `root` (scan-root policy = `fsutil::check_scan_root`; canonicalize;
//!    no symlink follow).
//! 2. Group candidate files (kind=file, apparent `st_size >= min_size`,
//!    readable) by apparent size; drop size groups with a single name.
//! 3. `partial` = FNV-1a-64(first 8192 bytes + last 8192 bytes + size LE-u64).
//!    Group by `partial`; drop partial groups with a single name. (If size <
//!    8192 the whole file is used for both windows; +size is still appended.)
//! 4. CONFIRM every emitted group by full byte-for-byte comparison against the
//!    first member of the group (no hash-only verdict). Duplicate =
//!    byte-identical content, length equal. Both files are streamed in fixed
//!    64 KiB chunks, so memory stays bounded regardless of file size.
//! 5. Hardlink detection on `(dev, ino)`: names sharing one inode are NOT
//!    duplicates for `wasted_bytes` (same storage); `wasted_bytes =
//!    size * (distinct_inodes_in_group - 1)`. Sets sharing one inode with no
//!    second distinct inode are NOT in `groups`; they are listed in
//!    `hardlinks`. Hardlinked names inside a real duplicate group are still
//!    listed in `files` but do not inflate `wasted_bytes`.
//! 6. Sort `groups` by `wasted_bytes` desc, then `hash` asc, then first-member
//!    raw path bytes asc (total order => stable keyset pagination).
//! 7. Bound output: `limit` (default 10, max 50), `max_groups` (cap on total
//!    groups), `maxOutputChars` = `fsutil::MAX_OUTPUT_CHARS` (shrink pages,
//!    never partial JSON), `truncated`, opaque `;`-safe base64 `next_cursor`
//!    (key = last group sort key). `cursor` keyset rescan is stable while the
//!    tree is unchanged. Per-file read errors are collected in `errors[]`,
//!    never fatal; permission-denied walk entries are skipped.
//!
//! ## Hash output
//! `hash` = `"fnv1a64:0x"` + 16 lowercase hex of `partial` (`fnv1a64` of
//! first-8192 + last-8192 + size). Group membership is proven by full byte
//! comparison, not by hash alone.
//!
//! ## Non-UTF-8 paths (mirrors fsutil convention)
//! `path` is lossy UTF-8; `path_b64` (standard base64 raw bytes) is added when
//! the raw path is not valid UTF-8. Raw bytes are used internally for reading
//! and ordering.
//!
//! ## Standalone testability
//! Only `crate::json`, `crate::rpc::RpcError`, `crate::fsutil`, `crate::base64`
//! are used; no `crate::tools::*`. Pure helpers are `pub`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::base64;
use crate::fsutil;
use crate::json::{self, Value};
use crate::rpc::RpcError;

pub const TOOL_NAME: &str = "find_duplicates";
/// Default minimum apparent size in bytes; smaller files are skipped.
pub const DEFAULT_MIN_SIZE: u64 = 4096;
/// `limit` default (shared with `scan_disk`/`index_query`).
pub const DEFAULT_LIMIT: usize = fsutil::DEFAULT_LIMIT; // 10
/// `limit` hard maximum.
pub const MAX_LIMIT: usize = fsutil::MAX_LIMIT; // 50
/// Output bound: max serialized chars.
pub const MAX_OUTPUT_CHARS: usize = fsutil::MAX_OUTPUT_CHARS; // 20000
/// `hash` prefix.
pub const HASH_PREFIX: &str = "fnv1a64:0x";
/// Partial-hash window per edge.
pub const PARTIAL_WINDOW: usize = 8192;
/// Full-byte confirmation chunk (bounded memory: two chunks at a time).
pub const CONFIRM_CHUNK: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// FNV-1a-64 (vendored ~10 LOC; no crate)
// ---------------------------------------------------------------------------

pub const FNV1A64_OFFSET: u64 = 0xcbf29ce484222325;
pub const FNV1A64_PRIME: u64 = 0x100000001b3;

/// FNV-1a-64 update over `data`, continuing from `hash`.
pub fn fnv1a64_update(mut hash: u64, data: &[u8]) -> u64 {
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    hash
}

/// FNV-1a-64 of `data`.
pub fn fnv1a64(data: &[u8]) -> u64 {
    fnv1a64_update(FNV1A64_OFFSET, data)
}

/// `partial` = FNV-1a-64(first-8192 + last-8192 + size LE-u64).
pub fn partial_hash(size: u64, first: &[u8], last: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET;
    hash = fnv1a64_update(hash, first);
    hash = fnv1a64_update(hash, last);
    hash = fnv1a64_update(hash, &size.to_le_bytes());
    hash
}

/// `"fnv1a64:0x"` + 16 lowercase hex.
pub fn hash_string(partial: u64) -> String {
    format!("{HASH_PREFIX}{partial:016x}")
}

// ---------------------------------------------------------------------------
// Pure byte-identity + keyset helpers
// ---------------------------------------------------------------------------

/// Byte-for-byte equality AND length equality.
pub fn bytes_identical(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a == b
}

/// Group sort key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCursor {
    pub wasted: u64,
    pub hash: String,
    /// Raw (non-lossy) bytes of first member, ordering key.
    pub key: Vec<u8>,
}

/// Sort order: wasted DESC, hash ASC, key ASC.
pub fn cmp_groups(
    a_wasted: u64,
    a_hash: &str,
    a_key: &[u8],
    b_wasted: u64,
    b_hash: &str,
    b_key: &[u8],
) -> Ordering {
    b_wasted
        .cmp(&a_wasted)
        .then_with(|| a_hash.cmp(b_hash))
        .then_with(|| a_key.cmp(b_key))
}

/// Keyset predicate: group strictly after `cursor` in [`cmp_groups`] order.
pub fn keyset_after(wasted: u64, hash: &str, key: &[u8], cursor: &GroupCursor) -> bool {
    match cmp_groups(wasted, hash, key, cursor.wasted, &cursor.hash, &cursor.key) {
        Ordering::Greater => true,
        _ => false,
    }
}

/// Opaque `;`-safe base64 JSON cursor.
pub fn encode_cursor(cursor: &GroupCursor) -> String {
    let payload = Value::obj(vec![
        ("w", Value::number(u64_to_i64(cursor.wasted))),
        ("h", Value::string(&cursor.hash)),
        ("k", Value::string(&base64::encode(&cursor.key))),
    ]);
    base64::encode(json::to_string(&payload).as_bytes())
}

/// Strict decode; invalid -> `-32602`.
pub fn decode_cursor(encoded: &str) -> Result<GroupCursor, RpcError> {
    let raw = base64::decode(encoded)
        .map_err(|e| RpcError::invalid_params(format!("invalid cursor (base64): {e}")))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| RpcError::invalid_params("invalid cursor (utf8)".to_string()))?;
    let value = json::parse(text.as_bytes())
        .map_err(|e| RpcError::invalid_params(format!("invalid cursor (json): {e}")))?;
    let wasted = value.get("w").and_then(Value::as_i64).ok_or_else(|| {
        RpcError::invalid_params("invalid cursor: missing integer 'w'".to_string())
    })?;
    if wasted < 0 {
        return Err(RpcError::invalid_params(
            "invalid cursor: 'w' must be >= 0".to_string(),
        ));
    }
    let hash = value
        .get("h")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("invalid cursor: missing 'h'".to_string()))?
        .to_string();
    let key_b64 = value
        .get("k")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("invalid cursor: missing 'k'".to_string()))?;
    let key = base64::decode(key_b64)
        .map_err(|e| RpcError::invalid_params(format!("invalid cursor 'k': {e}")))?;
    Ok(GroupCursor {
        wasted: wasted as u64,
        hash,
        key,
    })
}

/// `wasted_bytes` = `size * (distinct_inodes - 1)`.
pub fn wasted_bytes(size: u64, distinct_inodes: usize) -> u64 {
    size.saturating_mul((distinct_inodes.saturating_sub(1)) as u64)
}

fn u64_to_i64(n: u64) -> i64 {
    n.min(i64::MAX as u64) as i64
}

fn serialized_len(value: &Value) -> usize {
    json::to_string(value).chars().count()
}

// ---------------------------------------------------------------------------
// Walked file
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct WalkFile {
    /// Real OS path for reading (never the lossy string).
    full: PathBuf,
    /// Raw path bytes for stable ordering + non-UTF-8 round trip.
    raw: Vec<u8>,
    /// Lossy UTF-8 output path.
    path: String,
    /// base64 raw bytes when path is not valid UTF-8.
    path_b64: Option<String>,
    /// Apparent size `st_size`.
    size: u64,
    dev: u64,
    ino: u64,
    nlink: u64,
}

impl WalkFile {
    fn inode(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    fn member_json(&self) -> Value {
        let mut pairs = vec![("path", Value::string(&self.path))];
        if let Some(b64) = &self.path_b64 {
            pairs.push(("path_b64", Value::string(b64)));
        }
        Value::obj(pairs)
    }
}

/// Non-fatal per-path error.
#[derive(Clone, Debug)]
struct ScanError {
    path: String,
    error: String,
}

// ---------------------------------------------------------------------------
// Emitted group
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Group {
    size: u64,
    hash: String,
    /// Sorted by raw path bytes; member[0] == key.
    members: Vec<WalkFile>,
    key: Vec<u8>,
    wasted: u64,
    max_nlink: u64,
    any_hardlinked: bool,
}

impl Group {
    fn cursor(&self) -> GroupCursor {
        GroupCursor {
            wasted: self.wasted,
            hash: self.hash.clone(),
            key: self.key.clone(),
        }
    }

    fn json(&self) -> Value {
        let mut pairs = vec![
            ("size", Value::number(u64_to_i64(self.size))),
            ("hash", Value::string(&self.hash)),
            (
                "files",
                Value::arr(self.members.iter().map(WalkFile::member_json).collect()),
            ),
        ];
        if self.any_hardlinked {
            pairs.push(("hardlink", Value::boolean(true)));
            pairs.push(("nlink", Value::number(u64_to_i64(self.max_nlink))));
        }
        pairs.push(("wasted_bytes", Value::number(u64_to_i64(self.wasted))));
        Value::obj(pairs)
    }
}

// ---------------------------------------------------------------------------
// Walk (mirrors scan_disk::scan, simplified; no symlink follow; no excludes)
// ---------------------------------------------------------------------------

fn walk(root: &Path) -> (Vec<WalkFile>, Vec<ScanError>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                // Permission denied -> skipped; other walk errors -> errors[].
                if e.kind() != io::ErrorKind::PermissionDenied {
                    errors.push(ScanError {
                        path: fsutil::lossy(&dir),
                        error: e.to_string(),
                    });
                }
                continue;
            }
        };

        let mut children: Vec<std::ffi::OsString> = Vec::new();
        for child in read_dir {
            match child {
                Ok(entry) => children.push(entry.file_name()),
                Err(e) => {
                    if e.kind() != io::ErrorKind::PermissionDenied {
                        errors.push(ScanError {
                            path: fsutil::lossy(&dir),
                            error: e.to_string(),
                        });
                    }
                }
            }
        }
        children.sort_by(|a, b| {
            fsutil::path_bytes(Path::new(a)).cmp(&fsutil::path_bytes(Path::new(b)))
        });

        for name in children {
            let full = dir.join(&name);
            // NEVER follow symlinks: symlink_metadata, no descent.
            let metadata = match fs::symlink_metadata(&full) {
                Ok(md) => md,
                Err(e) => {
                    if e.kind() != io::ErrorKind::PermissionDenied {
                        errors.push(ScanError {
                            path: fsutil::lossy(&full),
                            error: e.to_string(),
                        });
                    }
                    continue; // permission denied -> skipped
                }
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                continue; // symlink not followed, not counted
            }
            if file_type.is_dir() {
                stack.push(full);
                continue;
            }
            if !file_type.is_file() {
                continue; // kind=file only
            }
            // kind == file
            let (dev, ino) = inode_of(&metadata);
            files.push(WalkFile {
                raw: fsutil::path_bytes(&full),
                path: fsutil::lossy(&full),
                path_b64: fsutil::path_b64_if_non_utf8(&full),
                size: metadata.len(),
                dev,
                ino,
                nlink: nlink_of(&metadata),
                full,
            });
        }
    }

    files.sort_by(|a, b| a.raw.cmp(&b.raw));
    (files, errors)
}

#[cfg(unix)]
fn inode_of(md: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (md.dev(), md.ino())
}

#[cfg(not(unix))]
fn inode_of(_md: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(unix)]
fn nlink_of(md: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.nlink()
}

#[cfg(not(unix))]
fn nlink_of(_md: &fs::Metadata) -> u64 {
    1
}

// ---------------------------------------------------------------------------
// Reading file content (read-only)
// ---------------------------------------------------------------------------

/// Read first + last `PARTIAL_WINDOW` bytes. Read error propagated.
fn read_edges(path: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let window = len.min(PARTIAL_WINDOW as u64);
    let mut first = Vec::with_capacity(window as usize);
    (&mut file).take(window).read_to_end(&mut first)?;
    let mut last = Vec::new();
    if window > 0 {
        file.seek(SeekFrom::End(-(window as i64)))?;
        (&mut file).take(window).read_to_end(&mut last)?;
    }
    Ok((first, last))
}

/// Which side of a streamed comparison failed.
#[derive(Clone, Copy)]
enum CompareSide {
    Candidate,
    Representative,
}

/// Fill `buf` up to capacity unless EOF; tolerates short reads and `EINTR`.
fn fill_chunk(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Streamed byte-for-byte AND length equality against a representative.
/// Memory is bounded by the two caller-provided buffers (2 * `CONFIRM_CHUNK`).
fn confirm_identical(
    candidate: &WalkFile,
    representative: &WalkFile,
    buf_a: &mut [u8],
    buf_b: &mut [u8],
) -> Result<bool, (CompareSide, io::Error)> {
    let mut a = fs::File::open(&candidate.full).map_err(|e| (CompareSide::Candidate, e))?;
    let mut b =
        fs::File::open(&representative.full).map_err(|e| (CompareSide::Representative, e))?;
    loop {
        let na = fill_chunk(&mut a, buf_a).map_err(|e| (CompareSide::Candidate, e))?;
        let nb = fill_chunk(&mut b, buf_b).map_err(|e| (CompareSide::Representative, e))?;
        if na != nb {
            return Ok(false); // different length
        }
        if na == 0 {
            return Ok(true); // both EOF after the same byte count
        }
        if !bytes_identical(&buf_a[..na], &buf_b[..nb]) {
            return Ok(false); // same length, different content
        }
    }
}

// ---------------------------------------------------------------------------
// Duplicate scan
// ---------------------------------------------------------------------------

struct DupScan {
    groups: Vec<Group>,
    hardlinks: Vec<Value>,
    errors: Vec<ScanError>,
    scanned_files: u64,
}

fn scan_duplicates(root: &Path, min_size: u64) -> DupScan {
    let (walked, mut errors) = walk(root);
    let scanned_files = walked.len() as u64;

    // --- hardlink grouping on (dev,ino); kind=file, size >= min_size -------
    let mut by_inode: BTreeMap<(u64, u64), Vec<WalkFile>> = BTreeMap::new();
    for f in walked.iter().filter(|f| f.size >= min_size) {
        by_inode.entry(f.inode()).or_default().push(f.clone());
    }
    let mut hardlinks: Vec<Value> = Vec::new();
    for ((dev, ino), mut names) in by_inode {
        if names.len() < 2 {
            continue;
        }
        names.sort_by(|a, b| a.raw.cmp(&b.raw));
        let nlink = names
            .iter()
            .map(|n| n.nlink)
            .max()
            .unwrap_or(names.len() as u64)
            .max(names.len() as u64);
        let size = names.first().map(|n| n.size).unwrap_or(0);
        hardlinks.push(Value::obj(vec![
            ("dev", Value::number(u64_to_i64(dev))),
            ("ino", Value::number(u64_to_i64(ino))),
            ("nlink", Value::number(u64_to_i64(nlink))),
            ("size", Value::number(u64_to_i64(size))),
            (
                "paths",
                Value::arr(names.iter().map(WalkFile::member_json).collect()),
            ),
        ]));
    }

    // --- candidate selection: kind=file, size >= min_size ------------------
    let candidates: Vec<WalkFile> = walked.into_iter().filter(|f| f.size >= min_size).collect();

    // --- group by apparent size; drop singletons ---------------------------
    let mut by_size: BTreeMap<u64, Vec<WalkFile>> = BTreeMap::new();
    for f in candidates {
        by_size.entry(f.size).or_default().push(f);
    }

    let mut groups: Vec<Group> = Vec::new();
    // Reused confirmation buffers: two chunks total for the whole scan.
    let mut buf_a = vec![0u8; CONFIRM_CHUNK];
    let mut buf_b = vec![0u8; CONFIRM_CHUNK];

    for (size, mut members) in by_size {
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| a.raw.cmp(&b.raw));

        // --- phase A: partial hash; drop unreadable; drop singletons ------
        struct PartialMember {
            file: WalkFile,
            partial: u64,
        }
        let mut partials: Vec<PartialMember> = Vec::new();
        for f in members {
            match read_edges(&f.full) {
                Ok((first, last)) => {
                    let partial = partial_hash(size, &first, &last);
                    partials.push(PartialMember { file: f, partial });
                }
                Err(e) => {
                    // Per-file read error -> errors[]; not fatal; not grouped.
                    errors.push(ScanError {
                        path: f.path.clone(),
                        error: e.to_string(),
                    });
                }
            }
        }
        partials.sort_by(|a, b| {
            a.partial
                .cmp(&b.partial)
                .then_with(|| a.file.raw.cmp(&b.file.raw))
        });

        // --- phase B: full byte-for-byte confirmation vs cluster[0] -------
        // Streamed in `CONFIRM_CHUNK` chunks: memory stays bounded regardless
        // of file size; equality still means same length AND same bytes.
        let mut i = 0;
        while i < partials.len() {
            let mut j = i + 1;
            // same partial run
            while j < partials.len() && partials[j].partial == partials[i].partial {
                j += 1;
            }
            if j - i < 2 {
                i = j;
                continue;
            }
            let partial = partials[i].partial;

            // First member of each byte-identical cluster; read failures go to
            // errors[] and never join a cluster (same non-fatal contract).
            struct Cluster {
                /// `None` after the representative itself became unreadable.
                rep: Option<WalkFile>,
                members: Vec<WalkFile>,
            }
            let mut clusters: Vec<Cluster> = Vec::new();
            'member: for pm in &partials[i..j] {
                for cluster in clusters.iter_mut() {
                    let Some(rep) = cluster.rep.clone() else {
                        continue;
                    };
                    match confirm_identical(&pm.file, &rep, &mut buf_a, &mut buf_b) {
                        Ok(true) => {
                            cluster.members.push(pm.file.clone());
                            continue 'member;
                        }
                        Ok(false) => {}
                        Err((side, e)) => {
                            let failed = match side {
                                CompareSide::Candidate => &pm.file,
                                CompareSide::Representative => &rep,
                            };
                            errors.push(ScanError {
                                path: failed.path.clone(),
                                error: e.to_string(),
                            });
                            match side {
                                CompareSide::Candidate => continue 'member,
                                CompareSide::Representative => cluster.rep = None,
                            }
                        }
                    }
                }
                clusters.push(Cluster {
                    rep: Some(pm.file.clone()),
                    members: vec![pm.file.clone()],
                });
            }

            for cluster in clusters {
                let mut member_files = cluster.members;
                // require >=2 names
                if member_files.len() < 2 {
                    continue;
                }
                member_files.sort_by(|a, b| a.raw.cmp(&b.raw));

                // distinct inodes for wasted; pure-hardlink set is NOT a dup
                let mut inodes: Vec<(u64, u64)> =
                    member_files.iter().map(WalkFile::inode).collect();
                inodes.sort_unstable();
                inodes.dedup();
                let distinct_inodes = inodes.len();
                if distinct_inodes < 2 {
                    continue; // pure hardlink set; already in `hardlinks`
                }

                let max_nlink = member_files.iter().map(|m| m.nlink).max().unwrap_or(1);
                let any_hardlinked = max_nlink > 1 || member_files.len() > distinct_inodes;
                let key = member_files[0].raw.clone();
                let wasted = wasted_bytes(size, distinct_inodes);

                groups.push(Group {
                    size,
                    hash: hash_string(partial),
                    members: member_files,
                    key,
                    wasted,
                    max_nlink,
                    any_hardlinked,
                });
            }

            i = j;
        }
    }

    // --- total order -------------------------------------------------------
    groups.sort_by(|a, b| cmp_groups(a.wasted, &a.hash, &a.key, b.wasted, &b.hash, &b.key));
    errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.error.cmp(&b.error)));

    DupScan {
        groups,
        hardlinks,
        errors,
        scanned_files,
    }
}

// ---------------------------------------------------------------------------
// Param parsing
// ---------------------------------------------------------------------------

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

fn get_u64(input: &Value, field: &str, default: u64) -> Result<u64, RpcError> {
    match input.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => parse_u64(value, field),
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn error_json(e: &ScanError) -> Value {
    Value::obj(vec![
        ("path", Value::string(&e.path)),
        ("error", Value::string(&e.error)),
    ])
}

#[allow(clippy::too_many_arguments)]
fn build_output(
    page: &[&Group],
    next_cursor: Option<&GroupCursor>,
    truncated: bool,
    total_wasted: u64,
    hardlinks: &[Value],
    errors: &[ScanError],
    elapsed_ms: u64,
    scanned_files: u64,
) -> Value {
    Value::obj(vec![
        (
            "groups",
            Value::arr(page.iter().map(|g| g.json()).collect()),
        ),
        ("wasted_bytes", Value::number(u64_to_i64(total_wasted))),
        ("hardlinks", Value::arr(hardlinks.to_vec())),
        ("truncated", Value::boolean(truncated)),
        (
            "errors",
            Value::arr(errors.iter().map(error_json).collect()),
        ),
        ("elapsed_ms", Value::number(u64_to_i64(elapsed_ms))),
        ("scanned_files", Value::number(u64_to_i64(scanned_files))),
        (
            "next_cursor",
            next_cursor
                .map(|c| Value::string(&encode_cursor(c)))
                .unwrap_or(Value::Null),
        ),
    ])
}

/// Final safety net for `maxOutputChars`: shrink `hardlinks` then `errors`
/// (groups already shrunk by caller). Never emit partial JSON.
fn bound_output(mut out: Value, max_chars: usize) -> Value {
    for name in ["hardlinks", "errors"] {
        while serialized_len(&out) > max_chars {
            if !shrink_named_array(&mut out, name) {
                break;
            }
            set_truncated(&mut out);
        }
        if serialized_len(&out) <= max_chars {
            break;
        }
    }
    out
}

fn set_truncated(out: &mut Value) {
    if let Value::Object(pairs) = out {
        if let Some(entry) = pairs.iter_mut().find(|(k, _)| k == "truncated") {
            entry.1 = Value::boolean(true);
        } else {
            pairs.push(("truncated".to_string(), Value::boolean(true)));
        }
    }
}

fn shrink_named_array(out: &mut Value, name: &str) -> bool {
    if let Value::Object(pairs) = out
        && let Some((_, Value::Array(items))) = pairs.iter_mut().find(|(k, _)| k == name)
        && !items.is_empty()
    {
        let keep = items.len() / 2;
        items.truncate(keep);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// JSON-RPC handler. `-32602` invalid params; `-32603` internal. READ-ONLY.
pub fn handle(params: &Value) -> Result<Value, RpcError> {
    let started = Instant::now();

    // --- root: required, scan-root policy (same as scan_disk) --------------
    let root_raw = params.get("root").and_then(Value::as_str).ok_or_else(|| {
        RpcError::invalid_params("missing required string field 'root'".to_string())
    })?;
    let root = fsutil::check_scan_root(Path::new(root_raw)).map_err(RpcError::invalid_params)?;

    // --- min_size: integer default 4096; files smaller are skipped --------
    let min_size = get_u64(params, "min_size", DEFAULT_MIN_SIZE)?;

    // --- limit: integer default 10, max 50, >=1 ---------------------------
    let limit = match params.get("limit") {
        None | Some(Value::Null) => DEFAULT_LIMIT,
        Some(value) => {
            let parsed = parse_u64(value, "limit")?;
            if parsed < 1 {
                return Err(RpcError::invalid_params("limit must be >= 1".to_string()));
            }
            (parsed as usize).min(MAX_LIMIT)
        }
    };

    // --- max_groups: optional cap on total scanning output ----------------
    let max_groups = match params.get("max_groups") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_u64(value, "max_groups")? as usize),
    };

    // --- cursor: optional opaque keyset -----------------------------------
    let cursor = match params.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(encoded)) => Some(decode_cursor(encoded)?),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "cursor must be a string".to_string(),
            ));
        }
    };

    // --- scan -------------------------------------------------------------
    let scan = scan_duplicates(&root, min_size);

    let mut groups = scan.groups;
    let mut truncated = false;
    if let Some(max_groups) = max_groups
        && groups.len() > max_groups
    {
        groups.truncate(max_groups);
        truncated = true;
    }

    let total_wasted: u64 = groups.iter().map(|g| g.wasted).sum();

    // keyset filter
    let after: Vec<&Group> = match &cursor {
        None => groups.iter().collect(),
        Some(cur) => groups
            .iter()
            .filter(|g| keyset_after(g.wasted, &g.hash, &g.key, cur))
            .collect(),
    };

    let total_after = after.len();
    let mut page_len = total_after.min(limit);

    let elapsed_ms = started.elapsed().as_millis() as u64;

    // shrink page until serialized output fits maxOutputChars
    loop {
        // Progress guarantee: a single group larger than maxOutputChars must
        // never produce an empty page while groups remain (later groups would
        // become unreachable). Emit that group with its `files` truncated and a
        // cursor on the group itself, so the next page continues after it.
        if page_len == 0 && total_after > 0 {
            return Ok(oversized_group_page(
                after[0],
                total_wasted,
                &scan.hardlinks,
                &scan.errors,
                elapsed_ms,
                scan.scanned_files,
            ));
        }
        let page: Vec<&Group> = after[..page_len].to_vec();
        let has_more = page_len < total_after;
        let next_cursor = if has_more {
            page.last().map(|g| g.cursor())
        } else {
            None
        };
        let out_truncated = truncated || has_more;
        let out = build_output(
            &page,
            next_cursor.as_ref(),
            out_truncated,
            total_wasted,
            &scan.hardlinks,
            &scan.errors,
            elapsed_ms,
            scan.scanned_files,
        );
        if serialized_len(&out) <= MAX_OUTPUT_CHARS || page_len == 0 {
            return Ok(bound_output(out, MAX_OUTPUT_CHARS));
        }
        page_len -= 1;
        // page shrunk -> output truncated
    }
}

/// One group that alone exceeds `maxOutputChars`: keep the largest `files`
/// prefix that fits, flag `truncated`, and keep a cursor on the group so the
/// next page continues after it. Progress is guaranteed (never an empty page
/// with remaining groups).
fn oversized_group_page(
    group: &Group,
    total_wasted: u64,
    hardlinks: &[Value],
    errors: &[ScanError],
    elapsed_ms: u64,
    scanned_files: u64,
) -> Value {
    let members = group.members.clone();
    let mut g = group.clone();
    let mut lo = 0usize;
    let mut hi = members.len();
    let mut best: Option<Value> = None;
    while lo <= hi {
        let keep = lo + (hi - lo) / 2;
        g.members = members[..keep].to_vec();
        let out = build_output(
            &[&g],
            Some(&g.cursor()),
            true,
            total_wasted,
            hardlinks,
            errors,
            elapsed_ms,
            scanned_files,
        );
        let out = bound_output(out, MAX_OUTPUT_CHARS);
        if serialized_len(&out) <= MAX_OUTPUT_CHARS {
            best = Some(out);
            lo = keep + 1;
        } else if keep == 0 {
            break;
        } else {
            hi = keep - 1;
        }
    }
    // `keep = 0` (empty `files`) always fits after `bound_output`; the fallback
    // keeps the cursor and the truncation flag instead of looping forever.
    best.unwrap_or_else(|| {
        g.members.clear();
        bound_output(
            build_output(
                &[&g],
                Some(&g.cursor()),
                true,
                total_wasted,
                hardlinks,
                errors,
                elapsed_ms,
                scanned_files,
            ),
            MAX_OUTPUT_CHARS,
        )
    })
}

// ---------------------------------------------------------------------------
// Registry entry (integrator registers later; NOT wiring crate::tools)
// ---------------------------------------------------------------------------

/// `(name, description, input_schema, output_schema, annotations)`.
pub fn registry_entry() -> (&'static str, &'static str, Value, Value, Value) {
    let input_schema = Value::obj(vec![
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
                                "Required existing ABSOLUTE directory; canonicalized; no symlink follow; scan-root policy same as scan_disk (/proc /sys /dev + virtual mounts rejected)",
                            ),
                        ),
                    ]),
                ),
                (
                    "min_size",
                    Value::obj(vec![
                        ("type", Value::string("integer")),
                        ("minimum", Value::number(0)),
                        ("default", Value::number(DEFAULT_MIN_SIZE as i64)),
                        (
                            "description",
                            Value::string(
                                "Minimum apparent size in bytes; files smaller are skipped",
                            ),
                        ),
                    ]),
                ),
                (
                    "max_groups",
                    Value::obj(vec![
                        ("type", Value::string("integer")),
                        ("minimum", Value::number(0)),
                        (
                            "description",
                            Value::string("Cap on total scanning output (number of groups)"),
                        ),
                    ]),
                ),
                (
                    "limit",
                    Value::obj(vec![
                        ("type", Value::string("integer")),
                        ("minimum", Value::number(1)),
                        ("maximum", Value::number(MAX_LIMIT as i64)),
                        ("default", Value::number(DEFAULT_LIMIT as i64)),
                        (
                            "description",
                            Value::string("Page size: max groups returned this call"),
                        ),
                    ]),
                ),
                (
                    "cursor",
                    Value::obj(vec![
                        ("type", Value::string("string")),
                        (
                            "description",
                            Value::string(
                                "Opaque `;`-safe base64 keyset cursor from next_cursor; invalid -> -32602",
                            ),
                        ),
                    ]),
                ),
            ]),
        ),
        ("required", Value::arr(vec![Value::string("root")])),
        ("additionalProperties", Value::boolean(false)),
    ]);

    let output_schema = Value::obj(vec![
        ("type", Value::string("object")),
        (
            "properties",
            Value::obj(vec![
                ("groups", Value::obj(vec![("type", Value::string("array"))])),
                (
                    "wasted_bytes",
                    Value::obj(vec![("type", Value::string("integer"))]),
                ),
                (
                    "hardlinks",
                    Value::obj(vec![("type", Value::string("array"))]),
                ),
                (
                    "truncated",
                    Value::obj(vec![("type", Value::string("boolean"))]),
                ),
                ("errors", Value::obj(vec![("type", Value::string("array"))])),
                (
                    "elapsed_ms",
                    Value::obj(vec![("type", Value::string("integer"))]),
                ),
                (
                    "scanned_files",
                    Value::obj(vec![("type", Value::string("integer"))]),
                ),
                (
                    "next_cursor",
                    Value::obj(vec![(
                        "type",
                        Value::arr(vec![Value::string("string"), Value::string("null")]),
                    )]),
                ),
            ]),
        ),
    ]);

    let annotations = Value::obj(vec![
        ("readOnlyHint", Value::boolean(true)),
        ("destructiveHint", Value::boolean(false)),
        ("idempotentHint", Value::boolean(true)),
        ("openWorldHint", Value::boolean(false)),
    ]);

    (
        TOOL_NAME,
        "Find duplicate files under root (read-only): group by size, FNV-1a-64 partial hash, confirm by full byte compare; hardlinks by (dev,ino); wasted_bytes; limit 10/50, opaque cursor, truncated.",
        input_schema,
        output_schema,
        annotations,
    )
}

// ---------------------------------------------------------------------------
// Unit tests (pure helpers + read-only fs fixtures in temp dirs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- FNV-1a-64 known vectors ----
    #[test]
    fn fnv1a64_known_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf29ce484222325);
        assert_eq!(fnv1a64(b"a"), 0xaf63dc4c8601ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x85944171f73967e8);
    }

    #[test]
    fn fnv1a64_update_streams() {
        let whole = fnv1a64(b"hello world");
        let mut h = FNV1A64_OFFSET;
        h = fnv1a64_update(h, b"hello ");
        h = fnv1a64_update(h, b"world");
        assert_eq!(h, whole);
    }

    #[test]
    fn partial_hash_documented_shape() {
        // size < window: whole file in both windows + size
        let p = partial_hash(3, b"abc", b"abc");
        let mut h = FNV1A64_OFFSET;
        h = fnv1a64_update(h, b"abc");
        h = fnv1a64_update(h, b"abc");
        h = fnv1a64_update(h, &3u64.to_le_bytes());
        assert_eq!(p, h);
        assert_eq!(hash_string(p), format!("fnv1a64:0x{p:016x}"));
        assert!(hash_string(p).starts_with(HASH_PREFIX));
    }

    #[test]
    fn bytes_identical_len_and_content() {
        assert!(bytes_identical(b"abc", b"abc"));
        assert!(!bytes_identical(b"abc", b"abd"));
        assert!(!bytes_identical(b"abc", b"abcd"));
        assert!(bytes_identical(b"", b""));
    }

    // ---- ordering + keyset ----
    #[test]
    fn sort_order_wasted_desc_then_hash_then_key() {
        // wasted desc
        assert_eq!(cmp_groups(100, "h", b"a", 50, "h", b"a"), Ordering::Less);
        // hash asc on tie
        assert_eq!(cmp_groups(100, "a", b"a", 100, "b", b"a"), Ordering::Less);
        // key asc on tie
        assert_eq!(cmp_groups(100, "h", b"a", 100, "h", b"b"), Ordering::Less);
    }

    #[test]
    fn keyset_after_strictly_after() {
        let cur = GroupCursor {
            wasted: 100,
            hash: "fnv1a64:0x1".into(),
            key: b"m".to_vec(),
        };
        assert!(!keyset_after(100, "fnv1a64:0x1", b"m", &cur)); // self not included
        assert!(keyset_after(99, "fnv1a64:0x1", b"m", &cur)); // smaller wasted after
        assert!(!keyset_after(101, "fnv1a64:0x1", b"m", &cur)); // bigger wasted before
        assert!(keyset_after(100, "fnv1a64:0x2", b"m", &cur)); // hash asc after
        assert!(keyset_after(100, "fnv1a64:0x1", b"n", &cur)); // key asc after
        assert!(!keyset_after(100, "fnv1a64:0x1", b"a", &cur)); // key before
    }

    // ---- cursor roundtrip + ;-safe ----
    #[test]
    fn cursor_roundtrip_semicolon_safe() {
        let cur = GroupCursor {
            wasted: 12345,
            hash: "fnv1a64:0xdeadbeefcafef00d".into(),
            key: b"weird ';.parameter\n\xff%_;".to_vec(),
        };
        let encoded = encode_cursor(&cur);
        assert!(!encoded.contains(';'), "cursor ;-safe: {encoded}");
        let decoded = decode_cursor(&encoded).unwrap();
        assert_eq!(decoded, cur);
    }

    #[test]
    fn invalid_cursor_rejected() {
        assert_eq!(decode_cursor("not!base64!;").unwrap_err().code, -32602);
        assert!(decode_cursor(&base64::encode(b"{}")).is_err());
        assert!(decode_cursor(&base64::encode(b"not json")).is_err());
        assert!(decode_cursor(&base64::encode(br#"{"w":1,"h":"x"}"#)).is_err()); // missing k
        assert!(decode_cursor(&base64::encode(br#"{"w":-1,"h":"x","k":"eA=="}"#)).is_err());
    }

    // ---- wasted_bytes ----
    #[test]
    fn wasted_bytes_distinct_inodes() {
        assert_eq!(wasted_bytes(100, 1), 0); // single inode -> nothing wasted
        assert_eq!(wasted_bytes(100, 2), 100);
        assert_eq!(wasted_bytes(100, 3), 200);
        assert_eq!(wasted_bytes(0, 3), 0);
    }

    // ---- registry_entry honest annotations ----
    #[test]
    fn registry_entry_shape() {
        let (name, desc, input, output, annotations) = registry_entry();
        assert_eq!(name, "find_duplicates");
        assert!(!desc.is_empty());
        assert_eq!(
            input.get("additionalProperties").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            input
                .get("required")
                .and_then(Value::as_array)
                .unwrap()
                .len(),
            1
        );
        let props = input.get("properties").unwrap();
        assert!(props.get("root").is_some());
        assert!(props.get("min_size").is_some());
        assert!(props.get("max_groups").is_some());
        assert!(props.get("limit").is_some());
        assert!(props.get("cursor").is_some());
        assert_eq!(
            props
                .get("min_size")
                .and_then(|m| m.get("default"))
                .and_then(Value::as_i64),
            Some(DEFAULT_MIN_SIZE as i64)
        );
        assert!(output.get("properties").unwrap().get("groups").is_some());
        assert_eq!(
            annotations.get("readOnlyHint").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            annotations.get("destructiveHint").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            annotations.get("openWorldHint").and_then(Value::as_bool),
            Some(false)
        );
    }

    // ---- handler: invalid params ----
    #[test]
    fn invalid_params_codes() {
        let no_root = handle(&Value::obj(vec![])).unwrap_err();
        assert_eq!(no_root.code, -32602);

        let root_missing = handle(&Value::obj(vec![(
            "root",
            Value::string("/definitely/not/existing"),
        )]))
        .unwrap_err();
        assert_eq!(root_missing.code, -32602);

        let rel = handle(&Value::obj(vec![("root", Value::string("relative"))])).unwrap_err();
        assert_eq!(rel.code, -32602);
    }

    // ---- handler against real temp trees ----

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> TestDir {
            let base = std::env::temp_dir().join(format!(
                "maintenance-mcp-dups-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&base).expect("create temp dir");
            TestDir(base)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn root(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, byte: u8, len: usize) {
        fs::write(path, vec![byte; len]).unwrap();
    }

    fn call(root: &str, extra: Vec<(&str, Value)>) -> Result<Value, RpcError> {
        let mut pairs = vec![("root", Value::string(root))];
        pairs.extend(extra);
        handle(&Value::obj(pairs))
    }

    fn groups(v: &Value) -> &[Value] {
        v.get("groups").and_then(Value::as_array).unwrap()
    }

    fn next_cursor(v: &Value) -> Option<String> {
        v.get("next_cursor")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn member_paths(group: &Value) -> Vec<String> {
        group
            .get("files")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|f| f.get("path").and_then(Value::as_str).unwrap().to_string())
            .collect()
    }

    #[test]
    fn handle_empty_dir_and_singleton_size() {
        let dir = TestDir::new("empty");
        let out = call(&dir.root(), vec![]).unwrap();
        assert!(groups(&out).is_empty());
        assert_eq!(out.get("wasted_bytes").and_then(Value::as_i64), Some(0));
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(false));
        assert_eq!(out.get("next_cursor"), Some(&Value::Null));
        assert_eq!(out.get("scanned_files").and_then(Value::as_i64), Some(0));

        // A size group with a single name is dropped before hashing.
        write_file(&dir.path().join("only.bin"), b'S', 5000);
        let out = call(&dir.root(), vec![]).unwrap();
        assert!(groups(&out).is_empty());
        assert_eq!(out.get("scanned_files").and_then(Value::as_i64), Some(1));
    }

    #[test]
    fn handle_confirms_duplicates_by_content() {
        let dir = TestDir::new("dups");
        fs::create_dir(dir.path().join("sub")).unwrap();
        let payload = vec![b'A'; 5000];
        fs::write(dir.path().join("a.bin"), &payload).unwrap();
        fs::write(dir.path().join("sub/b.bin"), &payload).unwrap();
        // Same size, different content: partial hash may differ, but the
        // full byte comparison must reject it either way.
        fs::write(dir.path().join("c.bin"), vec![b'B'; 5000]).unwrap();
        // Below default min_size.
        write_file(&dir.path().join("small.bin"), b'C', 100);

        let out = call(&dir.root(), vec![]).unwrap();
        assert_eq!(groups(&out).len(), 1, "{out:?}");
        let group = &groups(&out)[0];
        assert_eq!(group.get("size").and_then(Value::as_i64), Some(5000));
        assert_eq!(member_paths(group).len(), 2);
        assert!(
            group
                .get("hash")
                .and_then(Value::as_str)
                .unwrap()
                .starts_with(HASH_PREFIX)
        );
        assert_eq!(
            group.get("wasted_bytes").and_then(Value::as_i64),
            Some(5000)
        );
        assert_eq!(out.get("wasted_bytes").and_then(Value::as_i64), Some(5000));
        assert_eq!(out.get("scanned_files").and_then(Value::as_i64), Some(4));
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(false));
    }

    #[test]
    fn handle_same_size_middle_difference_is_not_a_duplicate() {
        let dir = TestDir::new("middle");
        let mut a = vec![b'x'; 20_000];
        let mut b = a.clone();
        // Outside both 8192-byte edge windows: partial hash collides.
        a[10_000] = b'a';
        b[10_000] = b'b';
        fs::write(dir.path().join("a.bin"), &a).unwrap();
        fs::write(dir.path().join("b.bin"), &b).unwrap();
        let out = call(&dir.root(), vec![]).unwrap();
        assert!(
            groups(&out).is_empty(),
            "hash-only verdict forbidden: {out:?}"
        );

        // And two byte-identical big files do group.
        fs::write(dir.path().join("c.bin"), &a).unwrap();
        let out = call(&dir.root(), vec![]).unwrap();
        assert_eq!(groups(&out).len(), 1);
        assert_eq!(member_paths(&groups(&out)[0]).len(), 2);
    }

    #[test]
    fn handle_hardlinks_not_counted_as_wasted() {
        let dir = TestDir::new("hardlink");
        write_file(&dir.path().join("one.bin"), b'H', 5000);
        fs::hard_link(dir.path().join("one.bin"), dir.path().join("two.bin")).unwrap();

        let out = call(&dir.root(), vec![]).unwrap();
        assert!(
            groups(&out).is_empty(),
            "pure hardlink set is not a dup group"
        );
        assert_eq!(out.get("wasted_bytes").and_then(Value::as_i64), Some(0));
        let hl = out.get("hardlinks").and_then(Value::as_array).unwrap();
        assert_eq!(hl.len(), 1);
        assert_eq!(
            hl[0].get("paths").and_then(Value::as_array).unwrap().len(),
            2
        );
        assert_eq!(hl[0].get("nlink").and_then(Value::as_i64), Some(2));
    }

    #[test]
    fn handle_hardlinked_member_inside_group() {
        let dir = TestDir::new("group-hardlink");
        let payload = vec![b'G'; 5000];
        fs::write(dir.path().join("a.bin"), &payload).unwrap();
        fs::hard_link(dir.path().join("a.bin"), dir.path().join("a-link.bin")).unwrap();
        fs::write(dir.path().join("copy.bin"), &payload).unwrap();

        let out = call(&dir.root(), vec![]).unwrap();
        assert_eq!(groups(&out).len(), 1, "{out:?}");
        let group = &groups(&out)[0];
        assert_eq!(member_paths(group).len(), 3);
        // 2 distinct inodes among 3 names -> one copy wasted, alias adds none.
        assert_eq!(
            group.get("wasted_bytes").and_then(Value::as_i64),
            Some(5000)
        );
        assert_eq!(group.get("hardlink").and_then(Value::as_bool), Some(true));
        assert_eq!(group.get("nlink").and_then(Value::as_i64), Some(2));
    }

    #[test]
    fn handle_min_size_boundary() {
        let dir = TestDir::new("min-size");
        write_file(&dir.path().join("a.bin"), b'M', 4096);
        write_file(&dir.path().join("b.bin"), b'M', 4096);
        write_file(&dir.path().join("under.bin"), b'M', 4095);
        let out = call(&dir.root(), vec![]).unwrap();
        assert_eq!(groups(&out).len(), 1);
        assert_eq!(member_paths(&groups(&out)[0]).len(), 2);

        let out = call(&dir.root(), vec![("min_size", Value::number(4097))]).unwrap();
        assert!(groups(&out).is_empty());
    }

    #[test]
    fn handle_paginates_with_cursor() {
        let dir = TestDir::new("pages");
        fs::create_dir(dir.path().join("g1")).unwrap();
        fs::create_dir(dir.path().join("g2")).unwrap();
        fs::create_dir(dir.path().join("g3")).unwrap();
        write_file(&dir.path().join("g1/a1.bin"), b'1', 9000);
        write_file(&dir.path().join("g1/a2.bin"), b'1', 9000);
        write_file(&dir.path().join("g2/b1.bin"), b'2', 8000);
        write_file(&dir.path().join("g2/b2.bin"), b'2', 8000);
        write_file(&dir.path().join("g3/c1.bin"), b'3', 7000);
        write_file(&dir.path().join("g3/c2.bin"), b'3', 7000);

        let page1 = call(&dir.root(), vec![("limit", Value::number(2))]).unwrap();
        assert_eq!(groups(&page1).len(), 2);
        assert_eq!(
            groups(&page1)[0].get("size").and_then(Value::as_i64),
            Some(9000)
        );
        assert_eq!(
            groups(&page1)[1].get("size").and_then(Value::as_i64),
            Some(8000)
        );
        assert_eq!(page1.get("truncated").and_then(Value::as_bool), Some(true));
        // wasted_bytes reports the whole scan, not just the page.
        assert_eq!(
            page1.get("wasted_bytes").and_then(Value::as_i64),
            Some(24_000)
        );
        let cur = next_cursor(&page1).expect("cursor");

        let page2 = call(
            &dir.root(),
            vec![("limit", Value::number(2)), ("cursor", Value::string(&cur))],
        )
        .unwrap();
        assert_eq!(groups(&page2).len(), 1);
        assert_eq!(
            groups(&page2)[0].get("size").and_then(Value::as_i64),
            Some(7000)
        );
        assert_eq!(page2.get("next_cursor"), Some(&Value::Null));
        // Every group appeared exactly once across the two pages.
        let mut sizes: Vec<i64> = groups(&page1)
            .iter()
            .chain(groups(&page2))
            .map(|g| g.get("size").and_then(Value::as_i64).unwrap())
            .collect();
        sizes.sort();
        assert_eq!(sizes, vec![7000, 8000, 9000]);
    }

    #[test]
    fn handle_max_groups_caps_scan() {
        let dir = TestDir::new("max-groups");
        fs::create_dir(dir.path().join("g1")).unwrap();
        fs::create_dir(dir.path().join("g2")).unwrap();
        write_file(&dir.path().join("g1/a1.bin"), b'1', 6000);
        write_file(&dir.path().join("g1/a2.bin"), b'1', 6000);
        write_file(&dir.path().join("g2/b1.bin"), b'2', 5000);
        write_file(&dir.path().join("g2/b2.bin"), b'2', 5000);

        let out = call(&dir.root(), vec![("max_groups", Value::number(1))]).unwrap();
        assert_eq!(groups(&out).len(), 1);
        assert_eq!(
            groups(&out)[0].get("size").and_then(Value::as_i64),
            Some(6000)
        );
        assert_eq!(out.get("wasted_bytes").and_then(Value::as_i64), Some(6000));
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn oversized_group_still_makes_progress() {
        let dir = TestDir::new("oversized");
        let payload = vec![b'O'; 4096];
        for i in 0..250 {
            let name = format!("duplicate-file-with-a-rather-long-name-{i:03}.bin");
            fs::write(dir.path().join(name), &payload).unwrap();
        }
        let out = call(&dir.root(), vec![("limit", Value::number(10))]).unwrap();
        assert_eq!(groups(&out).len(), 1, "the oversized group is emitted");
        let files = groups(&out)[0]
            .get("files")
            .and_then(Value::as_array)
            .unwrap();
        assert!(!files.is_empty(), "never an empty page while groups remain");
        assert!(
            files.len() < 250,
            "files are shrunk to fit: {}",
            files.len()
        );
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
        let cur = next_cursor(&out).expect("cursor on the oversized group");

        // The cursor continues strictly after the group: no infinite loop.
        let out = call(&dir.root(), vec![("cursor", Value::string(&cur))]).unwrap();
        assert!(groups(&out).is_empty());
        assert_eq!(out.get("next_cursor"), Some(&Value::Null));
    }

    #[test]
    fn handle_unreadable_file_is_nonfatal() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = TestDir::new("unreadable");
            let a = dir.path().join("a.bin");
            fs::write(&a, vec![b'U'; 5000]).unwrap();
            fs::write(dir.path().join("b.bin"), vec![b'U'; 5000]).unwrap();
            fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
            let denied = fs::File::open(&a).is_err();
            let out = call(&dir.root(), vec![]);
            fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
            let out = out.unwrap();
            if denied {
                assert_eq!(
                    out.get("errors").and_then(Value::as_array).unwrap().len(),
                    1,
                    "{out:?}"
                );
                assert!(groups(&out).is_empty());
            } else {
                // Running as root: the file stayed readable.
                assert_eq!(groups(&out).len(), 1);
            }
        }
    }

    #[test]
    fn handle_empty_files_and_unreadable_subdir() {
        let dir = TestDir::new("edges");
        fs::write(dir.path().join("e1"), b"").unwrap();
        fs::write(dir.path().join("e2"), b"").unwrap();
        // min_size 0 admits empty files; window = 0 takes the no-seek branch.
        let out = call(&dir.root(), vec![("min_size", Value::number(0))]).unwrap();
        assert_eq!(groups(&out).len(), 1, "{out:?}");
        let group = &groups(&out)[0];
        assert_eq!(group.get("size").and_then(Value::as_i64), Some(0));
        assert_eq!(group.get("wasted_bytes").and_then(Value::as_i64), Some(0));
        assert_eq!(member_paths(group).len(), 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let denied = fs::read_dir(&locked).is_err();
            let out = call(&dir.root(), vec![("min_size", Value::number(0))]);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            if denied {
                // Unreadable subtree is skipped; the rest of the walk continues.
                let out = out.unwrap();
                assert_eq!(out.get("scanned_files").and_then(Value::as_i64), Some(2));
                assert_eq!(groups(&out).len(), 1);
            }
        }
    }

    #[test]
    fn handle_non_utf8_member_paths() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let dir = TestDir::new("nonutf");
            let payload = vec![b'N'; 5000];
            for (i, suffix) in [b"a".as_slice(), b"b".as_slice()].iter().enumerate() {
                let mut bytes = format!("file{i}-").into_bytes();
                bytes.extend_from_slice(suffix);
                bytes.push(0xff);
                let name = std::ffi::OsString::from_vec(bytes);
                fs::write(dir.path().join(&name), &payload).unwrap();
            }
            let out = call(&dir.root(), vec![]).unwrap();
            assert_eq!(groups(&out).len(), 1);
            for member in groups(&out)[0]
                .get("files")
                .and_then(Value::as_array)
                .unwrap()
            {
                assert!(member.get("path_b64").and_then(Value::as_str).is_some());
            }
        }
    }

    // ---- output bounding helpers ----

    #[test]
    fn shrink_and_bound_output_never_partial() {
        assert_eq!(u64_to_i64(u64::MAX), i64::MAX);

        let mut out = Value::obj(vec![("truncated", Value::boolean(false))]);
        set_truncated(&mut out);
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
        // Missing key is appended rather than lost.
        let mut out = Value::obj(vec![("x", Value::number(1))]);
        set_truncated(&mut out);
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));

        let mut out = Value::obj(vec![(
            "hardlinks",
            Value::arr(vec![Value::number(1), Value::number(2), Value::number(3)]),
        )]);
        assert!(shrink_named_array(&mut out, "hardlinks"));
        assert_eq!(
            out.get("hardlinks")
                .and_then(Value::as_array)
                .unwrap()
                .len(),
            1
        );
        // 1 / 2 == 0: it still truncates (to empty) once, then gives up.
        assert!(shrink_named_array(&mut out, "hardlinks"));
        assert!(
            out.get("hardlinks")
                .and_then(Value::as_array)
                .unwrap()
                .is_empty()
        );
        assert!(!shrink_named_array(&mut out, "hardlinks"));
        assert!(!shrink_named_array(&mut out, "missing"));
        assert!(!shrink_named_array(&mut Value::Null, "hardlinks"));

        // bound_output shrinks arrays and flags truncation.
        let out = Value::obj(vec![
            ("groups", Value::arr(vec![])),
            (
                "hardlinks",
                Value::arr(vec![Value::string("aaaa"), Value::string("bbbb")]),
            ),
            (
                "errors",
                Value::arr(vec![Value::string("cccc"), Value::string("dddd")]),
            ),
            ("truncated", Value::boolean(false)),
        ]);
        let bounded = bound_output(out, 1);
        assert_eq!(
            bounded.get("truncated").and_then(Value::as_bool),
            Some(true)
        );
        assert!(
            bounded
                .get("hardlinks")
                .and_then(Value::as_array)
                .unwrap()
                .is_empty()
        );
        assert!(
            bounded
                .get("errors")
                .and_then(Value::as_array)
                .unwrap()
                .is_empty()
        );
        let json = json::to_string(&bounded);
        assert!(json::parse(json.as_bytes()).is_ok(), "never partial JSON");
    }

    #[test]
    fn handle_rejects_more_invalid_params() {
        let dir = TestDir::new("bad-params");
        let root = dir.root();
        for extra in [
            vec![("min_size", Value::number(-1))],
            vec![("min_size", Value::string("x"))],
            vec![("min_size", Value::Number("x".into()))],
            vec![("limit", Value::number(0))],
            vec![("limit", Value::string("x"))],
            vec![("max_groups", Value::number(-1))],
            vec![("cursor", Value::number(1))],
            vec![("cursor", Value::string("!!!"))],
        ] {
            assert_eq!(call(&root, extra).unwrap_err().code, -32602);
        }
        assert_eq!(
            call("/proc", vec![]).unwrap_err().code,
            -32602,
            "virtual fs root rejected"
        );
    }

    #[test]
    fn build_output_serializes_errors() {
        let errors = vec![ScanError {
            path: "/tmp/x".into(),
            error: "boom".into(),
        }];
        let out = build_output(&[], None, false, 0, &[], &errors, 0, 0);
        let arr = out.get("errors").and_then(Value::as_array).unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].get("path").and_then(Value::as_str), Some("/tmp/x"));
        assert_eq!(arr[0].get("error").and_then(Value::as_str), Some("boom"));
        assert!(
            out.get("groups")
                .and_then(Value::as_array)
                .unwrap()
                .is_empty()
        );
        assert_eq!(out.get("next_cursor"), Some(&Value::Null));
    }

    #[test]
    fn decode_cursor_rejects_bad_fields() {
        let enc = |s: &[u8]| base64::encode(s);
        assert!(decode_cursor(&enc(br#"{"w":1,"k":"eA=="}"#)).is_err()); // missing h
        assert!(decode_cursor(&enc(br#"{"w":1,"h":"x"}"#)).is_err()); // missing k
        assert!(decode_cursor(&enc(br#"{"w":1,"h":"x","k":"!!!"}"#)).is_err()); // bad k
        assert!(decode_cursor(&enc(br#"{"w":1,"h":2,"k":"eA=="}"#)).is_err()); // h not string
        assert!(decode_cursor(&enc(&[0xff, 0xfe])).is_err()); // not utf8
    }
}
