# Cleanup pipeline (`src/tools/cleanup.rs`, `src/plan.rs`)

Cleanup pipeline for maintenance-mcp. Std-only Rust, **zero crates**, no `unsafe`.
**No `rm` anywhere**: never `Command::new("rm")`, no `rm -rf`, no `remove_dir_all`, no `remove_dir`,
no user-data deletion. `std::fs::remove_file` removes only trash bookkeeping (`.trashinfo` after a
successful restore) and files this module created (own temp/lock). User data is removed only
reversibly via system `gio trash`, or irreversibly by `paccache -r` / `journalctl --vacuum-size`
when `apply=true` (never in tests). A dcg block is final operator input; never bypassed.

## Tools (`registry_entries() -> Vec<crate::tools::Tool>`, handlers `handle_*`)

| Tool | Input | Output | Annotation |
|------|-------|--------|------------|
| `cleanup_plan` | `paths[]`, `reason`, `allow_hidden=false` | `{plan_id, items[{path,size,kind,risk,allowed,reason}], total_bytes, blocked[{path,why}]}` | write (plan store) |
| `cleanup_apply` | `plan_id`, `confirm` | `{trashed[], failed[], bytes_moved, bytes_moved_note, warnings, log_path}` | **destructive** |
| `trash_list` | `limit?` (default/max 20) | `{items[{original,trashed_at,size,name}]}` | read-only |
| `trash_restore` | `paths[]`, `allow_hidden=false` | `{restored[], failed[]}` | write |
| `pkg_cache_prune` | `keep=3`, `apply=false` | `{dry_run, apply, keep, candidates, bytes, paccache_dry_run_listing, note}` | write+destructive when `apply` |
| `journal_vacuum` | `max_size="100M"`, `apply=false` | `{dry_run, apply, max_size, before, after, note}` | write+destructive when `apply` |

`openWorldHint:false` everywhere. These entries are **wired into `tools::registry`** via `cleanup::registry_entries()`;
also exposed standalone via `registry_entries()`.

## Cleanup safety model (`cleanup_apply`, exact)

1. **`confirm == "YES"` is a format check only.** Approval authenticity is a separate operator
   artifact `<state>/approvals/<plan_id>.approved`; **the server never creates it during apply**.
2. **Recompute at apply time** from canonical path: re-run the deletion deny list; re-read `(dev,ino)`,
   `nlink`, `size`, `mtime`; abort item if changed; **never trust stored `allowed`**.
3. `<state>/plans/<id>.lock` via `O_CREAT|O_EXCL`. On contention, lock older than `STALE_LOCK_SECS`
   (300s) → **`stale lock`, not auto-deleted, manual clear required**; fresh lock → hard error.
4. **Atomic transition** `rename(plan -> plan.applied)` **before** work; concurrent second apply
   fails (source gone). Combined with lock.
5. **TOCTOU**: open `O_NOFOLLOW` (`OpenOptionsExt::custom_flags`, Linux `0o400000`, no `libc`);
   re-stat opened fd; re-check `(dev,ino)`; re-check deny on resolved path; then **trash-by-path
   after re-check**. **Residual window remains** (no `renameat2`/`openat2` in std; `gio trash`
   takes a path). `nlink > 1` warned. `gio trash` output ignored; **`!path.exists()` verified
   afterwards**; no `rm`.
6. **Audit**: append JSON line per item + summary to `<state>/audit.jsonl`, `sync_all` after each;
   **no secrets**; log is agent-writable noted; append-only. `bytes_moved` = bytes moved to Trash,
   **not** `freed_bytes` (space is reclaimed only when Trash is emptied).

### Deletion deny list (component-wise after `realpath`, reused `fsutil`, re-verified)
`/boot /etc /usr /opt /var/lib /var/log /var/cache /root /proc /sys /dev /run /mnt /media /srv`,
any `.git`, `*.db`, `*.sqlite*`, `*-wal`, `*-shm`, `id_*`, `*.pem`, `*.key`, `*.kdbx`, home
dotfiles (unless `allow_hidden`; cleanup `allow_hidden` comes from `cleanup_plan` input, default
`false`, strict boolean, stored in `Plan`, re-applied at apply; `allow_hidden=true` lifts ONLY the
dot-directory rule, explicit denies always block). Nonexistent rejected; `fs::canonicalize`
resolves symlinks → **symlink escape rejected**. Component-wise: `/bootevil` **not** blocked.
Non-UTF-8 paths lossy. (Plan items store canonical path + `(dev,ino)`,`nlink`,`size`,`mtime`.)

### Risk (`low/medium/high`)
caches=`low`; `large` (≥50 MiB)=`medium`; `config` (`.toml/.yaml/.yml/.json/.conf/.cfg/.ini/...`,
`Makefile`,`Dockerfile`)=`high`; directories=`high`; else `low`.

## Approval CLIs
Plan approval (operator-side helpers):
- `plan::create_approval(state_dir, plan_id) -> Result<PathBuf,String>` creates `<id>.approved`.
- `plan::approve_cli(plan_id, state_dir, interactive_tty_check: bool) -> Result<PathBuf,String>`
  = `maintenance-mcp approve <plan_id>` equivalent. **Refuses unless `interactive_tty_check==true`.**
  Real wiring passes `std::io::IsTerminal::is_terminal(&std::io::stdin())`. **Agent shells are
  pipes → cannot self-approve.** Not invoked by `cleanup_apply`.

Irreversible-operation approval (`pkg_cache_prune`/`journal_vacuum`, `apply=true`):
- Artifact `<state>/approvals/op-<operation>.approved`; operation is a fixed string
  (`pkg_cache_prune`, `journal_vacuum`), never user input.
- Content JSON `{operation, params, approved_at, pid}`. `params` comes from ONE helper
  (`IrreversibleOp::params`), shared by creator and verifier: pkg
  `{cache_dir:<UTF-8 path>, keep:<decimal string>}`, journal `{max_size:<string>}`.
- `maintenance-mcp approve-op <operation> [key=value ...]` from a TTY (exact `YES`) is the
  provided operator-facing creator; defaults `PACMAN_CACHE_DIR`, `DEFAULT_KEEP`,
  `DEFAULT_MAX_SIZE`. Non-TTY exit 2. The server never creates the artifact or its content.
- **Trust boundary (honest):** the artifact is ordinary same-uid JSON. Any process running
  as the same user (including an agent shell) can create or edit it; the TTY gate binds the
  `approve-op` CLI, not the file. It is a human-process gate against accidental or
  agent-driven applies, **not a cryptographic boundary**. A hard boundary needs a separate
  uid (for example a root-owned directory) or an operator-held signature.
- Apply verifies operation AND params equality (key order canonicalized; `-32603` on
  missing/malformed/mismatch; the message names the exact path and `approve-op`). It requires
  the artifact to be a regular file (symlink/FIFO/device refused; a residual TOCTOU window
  remains), then `fs::rename`s it to
  `op-<operation>.approved.claimed.<unix_nanos>.<pid>` and appends an
  `irreversible_apply` audit line. Rename or audit failure refuses. `paccache`/
  `journalctl` is resolved BEFORE the claim, so a missing binary does not burn approval.

Apply uses `cleanup_apply_in_with_gio(..., gio)` in tests (fake `gio`); runtime `cleanup_apply_in`
resolves `gio`. Irreversible tests inject fake `paccache`/`journalctl` via
`pkg_cache_prune_in_with` / `journal_vacuum_in_with`.

## Trash backend
Runtime-detected system **`gio trash <path>`** (`GIO` env → `PATH` → `/usr/bin/gio`); missing `gio`
→ **`-32603`**; **no fallback `rm`**. `trash_list` reads `~/.local/share/Trash/info/*.trashinfo`
(`[Trash Info]`, `Path=` percent-decoded, `DeletionDate=`); `original`/`trashed_at`/`size`;
payload `~/.local/share/Trash/files/<name>`; `limit` is a strict integer `0..=20`
(default 20, out of range/non-integer/non-number → `-32602`).
`trash_restore` = manual (gio has no stable restore). Containment: identifier must be
**one normal component** (no absolute path, `.`, `..`, separator); candidates are considered
**only under `<trash>/info`**, with the info dir and chosen file canonicalized and the
candidate's parent realpath required to equal the info realpath. The decoded payload name must
be one normal component, `files/<name>` realpath must stay under `files`, and `Path=` must be
absolute and free of `..`. Move `files/<name>` to **canonical parent + file name** only after
re-checking target deny list (`allow_hidden` from input, default false) + no-clobber + target
parent exists; **re-check + no-clobber re-assert before rename**; `.trashinfo` removed only
after success and only when its validated realpath is still under `info`. Nothing in a
trashinfo is trusted; per-item failures land in `failed[]` with no new RPC codes.

## pkg_cache_prune (`keep=3`, `apply=false`)
Default **dry-run**. Candidates `/var/cache/pacman/pkg` `*.pkg.tar.*` older versions beyond `keep`
per package; **name/version parsed from filename** (`name-version-pkgrel-arch`, split right);
`.sig` excluded. **Prefers shelling `paccache -k keep -d`** dry-run listing when `pacman-contrib`
present (raw output in `paccache_dry_run_listing`); pure-stdlib `candidates` ordering uses an
**alpm/rpm-style `vercmp`** (epoch, numeric/alpha segments, pkgrel; numeric newer than alpha,
alpha suffix = pre-release), not lexicographic. `apply=true` runs **`paccache -k keep -r`**
(+ `--cachedir`) only after the `op-pkg_cache_prune.approved` gate (see Approval CLIs),
**irreversible, NOT via trash**, **not executed against the real cache in tests** (fake
`paccache` injected). No `reflector`. (`/var/cache` itself is deny-listed for trash
cleanup; this uses pacman's own tool.)

## journal_vacuum (`max_size="100M"`, `apply=false`)
Default **dry-run**: reports `journalctl --disk-usage` **before** (`before`), `after=null`.
`apply=true` runs **`journalctl --vacuum-size=<max_size>`** (root, **destructive**) only
after the `op-journal_vacuum.approved` gate; `after` re-read; **not executed against the
real journal in tests** (fake `journalctl` injected). `max_size` validated
`^[0-9]+[KMGTkmgt]?$`. `journalctl` runtime-detected → `-32603` if missing.

## Plan store
`<project>/state/` (`MAINTENANCE_MCP_STATE_DIR` override; project = nearest ancestor `Cargo.toml`).
`plans/<id>.json`, `plans/<id>.json.applied`, `plans/<id>.lock`, `approvals/<id>.approved`,
`approvals/op-<operation>.approved[.claimed.<unix_nanos>.<pid>]`, `audit.jsonl`. Plan written **atomically**: unique `O_EXCL` temp + `rename`, `fsync`.
`plan_id` = time + pid + counter (no external crate); **validated `[A-Za-z0-9._-]`, no `..`, no
separators** (no traversal). Approval/plan/lock names derived only after validation.
Lock (`plans/<id>.lock`, `O_CREAT|O_EXCL`): the opened file handle is retained while held, so an
unlinked lock's inode stays allocated and cannot be reused by a reacquired lock. On Unix, `Drop`
removes the path only when `symlink_metadata(path)` still matches the `(dev, ino)` recorded at
acquisition; a manually cleared + reacquired lock therefore survives the old holder's drop.
Non-unix keeps unconditional path removal.

## Tests
Unit tests inside `src/plan.rs` + `src/tools/cleanup.rs`. `tests/e2e_p6.rs` uses `#[path] mod`
(real `json/rpc/fsutil/base64/db/tools/plan`, no shared edits). tempdir; **no network**;
**no real trash**: a **fake `gio`** shell script (`mv` into temp trash, never `rm`) is injected;
`apply=true` (pkg/journal) is exercised only with injected fake
`paccache`/`journalctl` (real-system apply UNVERIFIED). Coverage: deny `/boot /etc /usr /var/lib .git id_*
*.pem *.key *.db` home dotfile; `/bootevil` ok; symlink escape; nonexistent; recorded identity;
`confirm` wrong; apply refuses without approval; TTY enforcement; TOCTOU skip; double-apply;
stale lock; atomic rename; audit jsonl + no secrets; trash_list parse; trash_restore no-clobber +
deny + parent + trashinfo removal; pkg parse + dry-run; journal dry-run; registry + no-`rm`.
Added: strict `trash_list` limit (`-1`, `21`, `"1.5"`, non-number → `-32602`) and 20-entry cap;
trash_restore containment (external trashinfo, `..`/absolute/symlink identifiers, payload
traversal, payload symlink escape) + `allow_hidden` dot-directory restore; alpm `vercmp`
ordering (`1.10-1 > 1.9-1`, `1.0a < 1.0`, `1.0 < 1.0.1`, pkgrel, epoch) and keep=1 pruning;
`PlanLock` `(dev,ino)` identity on drop; `-32602` validation for empty/non-string paths and
null/object `string_array`.
Added (irreversible-op approval): missing/malformed/wrong-operation/wrong-params artifacts
refused with the exact path and `approve-op` hint; one-time consumption (second call refused);
per-operation isolation; concurrent claim has exactly one winner; canonical params helper
(argument order irrelevant); artifact shape; non-UTF-8 `cache_dir` → `-32602`; `apply=true`
without approval runs no fake command; `apply=true` with approval runs the injected fake
`paccache`/`journalctl` with the expected argv, consumes the artifact and audits; stdio
`tools/call` without approval → `-32603` with no approval/claim/audit side effects.
