# Tool reference — maintenance-mcp

Stdio MCP server, protocol `2026-07-28` (floor `2025-11-25`). std-only Rust,
zero crates. Line-delimited JSON-RPC 2.0 on stdin/stdout; stderr = logs only.
No JSON-RPC batches. Errors `-32700 -32600 -32601 -32602 -32603`.
Success: `content[0].text` (JSON string) + `structuredContent`; `outputSchema`
per tool. Bounds: `limit` default 10 max 50 (`trash_list` default/max 20); `maxOutputChars` 20000 — arrays
truncated with `"truncated": true`, never partial JSON. Handler failure =
JSON-RPC error, never partial output.

Annotations (MCP hints, honest, `openWorldHint:false` everywhere):
`readOnlyHint`, `destructiveHint`, `idempotentHint`. Legend:
R=readOnlyHint, D=destructiveHint, I=idempotentHint.

13 registered tools (name-sorted by `tools/list`).

## `cleanup_apply` — **destructive**
R=0 D=1 I=0. Apply a `cleanup_plan`: `confirm=="YES"` (format check only) +
operator approval artifact `<state>/approvals/<plan_id>.approved` +
`O_CREAT|O_EXCL` lock + atomic `rename(plan->applied)` + TOCTOU `(dev,ino)`
re-check + `gio trash` + `state/audit.jsonl` append. No `rm`. `freed_bytes`
not claimed; `bytes_moved` = bytes moved to Trash. Never self-approves.
Deny list re-run at apply time with the plan's stored `allow_hidden`; nothing
stored is trusted. `allow_hidden=true` lifts ONLY the dot-directory rule;
explicit denies (`id_*`, `*.pem`, `*.key`, `*.kdbx`, `.git`, `*.db`,
`/etc`, `/usr`, `/boot`, `/var/lib`, ...) stay blocked. Old plans without
`allow_hidden` parse as `false`.
- In: `{plan_id:string, confirm:string}` both required.
- Out: `{trashed[], failed[], bytes_moved, log_path}`.

## `cleanup_plan` — write (plan store), not destructive
R=0 D=0 I=0. Canonicalize each path; reject nonexistent; component-wise deletion
deny list; classify risk; store atomic plan. Nothing trashed.
- In: `{paths:string[], reason:string}` both required;
  `allow_hidden?:bool=false` — allow paths under dot-directories
  (strict boolean; invalid value -> `-32602`). Lifts ONLY the
  dot-directory rule; explicit denies still block. Stored in the plan
  and re-applied at `cleanup_apply`.
- Out: `{plan_id, items[], total_bytes, blocked[]}`.

## `collect_diagnostics` — read-only
R=1 D=0 I=1. READ-ONLY host diagnostics; no writes; no network; `LC_ALL=C`.
One section never fails the call; missing tool/root -> `ok:false`. Runtime
tool detection; bounded outputs. Sections (default all): `disk`, `smart`,
`failed_services`, `orphan_packages`, `pacnew`, `audit`, `journal_errors`,
`trim`, `zram`, `load`. Unknown section -> `-32602`.
- In: `{sections?: string[]}`.
- Out: `{ <section>: { ok, error?, exit?, data } }`.

## `echo` — read-only
R=1 D=0 I=1. Demo pipeline proof. In `{text}` required. Out `{text}`.

## `find_duplicates` — read-only
R=1 D=0 I=1. Find duplicate files (same apparent size -> FNV-1a-64 partial
hash -> full byte compare); no symlink follow; read-only.
- In: `{root}` required; `min_size` (default 4096); `max_groups?`; `limit`
  (10/50); `cursor?` (opaque keyset).
- Out: `{groups:[{size,hash,files[]}], wasted_bytes, truncated,
  next_cursor?}`.

## `index_build` — write, not destructive
R=0 D=0 I=0. Load a snapshot JSON into SQLite (system `sqlite3` CLI; WAL;
`busy_timeout=5000`; `foreign_keys=ON`; one `BEGIN IMMEDIATE`; injection-safe
`CAST(X'..' AS TEXT)` escaping). Keep newest `retain` snapshots per root
(default 5; retention prunes only our index rows, not user data).
`scan_complete=false` refused unless `allow_incomplete=true`. `sqlite3`
missing -> `-32603` with hint.
- In: `{snapshot_path}` required; `db?` (default `<snapshot_dir>/maintenance-index.db`);
  `retain` (1); `allow_incomplete` (false).
- Out: `{db_path, rows, total_bytes}`.

## `index_query` — read-only
R=1 D=0 I=1. Keyset-paginated query over an `index_build` DB. Cursor opaque;
invalid cursor -> `-32602`.
- In: `{db}` required; `min_size?`; `older_than_days?`; `path_glob?` (`*` no
  `/`, `**` any, `?` one non-`/`); `kind?`; `sort?`; `limit` (10/50); `cursor?`.
- Out: `{items[], next_cursor?}`.

## `journal_vacuum` — destructive when `apply`
R=0 D=1 I=0. Report `journalctl --disk-usage`; dry-run default. `apply=true`
runs `journalctl --vacuum-size=<max_size>` (root; irreversible) only after a
one-time operator approval artifact
`<state>/approvals/op-journal_vacuum.approved` (JSON
`{operation, params:{max_size}, approved_at, pid}`) created from a TTY by
`maintenance-mcp approve-op journal_vacuum max_size=100M`. The server verifies
operation+params equality, renames the artifact to
`...approved.claimed.<unix_nanos>.<pid>`, appends `irreversible_apply` to
`state/audit.jsonl`, and only then runs the command. Missing/malformed/mismatched
artifact -> `-32603`. Dry-run needs no approval.
- In: `{max_size?:string="100M", apply?:bool=false}`.
- Out: `{dry_run, before, after}`.

## `pkg_cache_prune` — destructive when `apply`
R=0 D=1 I=0. Prune pacman cache keeping `keep` versions/package. dry-run
default. `apply=true` runs `paccache -k keep -r` (irreversible; NOT trash) only
after the one-time operator approval artifact
`<state>/approvals/op-pkg_cache_prune.approved` (JSON
`{operation, params:{cache_dir, keep}, approved_at, pid}`) created from a TTY by
`maintenance-mcp approve-op pkg_cache_prune keep=3` (optional
`cache_dir=/var/cache/pacman/pkg`). Same verify -> claim rename ->
`irreversible_apply` audit -> run sequence; `cache_dir` must be UTF-8 for
`apply=true` (`-32602` otherwise). `reflector` not used.
- In: `{keep?:integer=3, apply?:bool=false}`.
- Out: `{dry_run, candidates, bytes}`.

## `report_export` — write, **not destructive**
R=0 D=0 I=0. Write a bounded maintenance report. Format `json` (default) |
`markdown`. Output `{path, bytes}`. Atomic temp+rename; no user-data deletion.
- In: `{format?:"json"|"markdown", out:string (required), overwrite?:bool=false,
  include?: ("snapshots"|"audit_tail"|"diagnostics")[]}`.
- Data: `{snapshots[], audit_tail[], diagnostics_note, audit_log_path,
  generated_at}`. `snapshots` = recent `scan_disk` snapshot JSONs +
  SQLite index DBs found shallowly in bounded areas; `audit_tail` = last 10
  parsed `<state>/audit.jsonl` lines; `diagnostics_note` = cheap std-only
  `collect_diagnostics`-style `/proc` note. `include` default all; unknown ->
  `-32602`.
- `out` policy (NOT the deletion deny list): parent must exist; parent
  canonicalized; filename sanitized `[A-Za-z0-9._-]`; no `..`/`.`/empty;
  no NUL; no `.git` component; not inside `/etc /usr /boot /var /root /proc
  /sys /dev` (component-wise, `/bootevil` OK); allowed area = project dir,
  `~/.local/share`, `/tmp/opencode`, or operator-given existing dir; `out`
  must not exist unless `overwrite=true`; existing target must be regular
  file (not symlink/dir); re-check before rename; residual TOCTOU (no
  `renameat2` in std). Unknown `format` -> `-32602`. `.db`/`id_*`/`*.pem`
  names allowed (not the delete list).
- Annotation: `write`, NOT `destructive`, `openWorldHint:false`.

## `scan_disk` — write when `out`, not destructive
R=0 D=0 I=0. Recursive walk, no symlink follow; allocated `st_blocks*512` +
apparent `st_size`, mtime, kind, nlink; bounded sample; optional full
snapshot JSON `out`. `/proc /sys /dev` + virtual mounts rejected; root must
be existing ABSOLUTE dir; `out` uses output path policy + atomic write;
`truncated` = output truncation only; `scan_complete`; `skipped`/`errors`.
- In: `{root}` required; `max_depth?`; `exclude?:string[]` globs; `out?`;
  `limit` (10/50).
- Out: `{snapshot_path, entries, total_bytes, elapsed_ms, truncated,
  scan_complete, skipped, errors}`.

## `trash_list` — read-only
R=1 D=0 I=0. List freedesktop Trash `~/.local/share/Trash/info/*.trashinfo`.
- In: `{limit?:integer=20}` (absent/null -> 20; max 20; must be an integer
  `0..=20`; non-number, non-integer or out of range -> `-32602`). Out:
  `{items:[{original,trashed_at,size,name}]}`.

## `trash_restore` — write, not destructive
R=0 D=0 I=0. Restore trashed items; identifiers must be one normal component
(no absolute path, `.`, `..`, separator) and trashinfos must really live under
`<trash>/info`; re-check target deletion deny list + no-clobber + parent exists;
remove `.trashinfo` after success. No user-data deletion of unrelated files.
- In: `{paths:string[]}` required; `allow_hidden?:bool=false` (strict boolean;
  lifts ONLY the dot-directory rule, explicit denies still block; invalid
  value -> `-32602`). Out: `{restored[], failed[]}`.

---

Snapshot schema: `root`, `created_at`, `entries[]` (`path`, `size`,
`mtime`, `kind`, `nlink`, `path_b64?`), `total_bytes`, `scan_complete`.
Deletion deny list (deletion/scan tools; **not** `report_export`'s `out`):
`/boot /etc /usr /opt /var/lib /var/log /var/cache /root /proc /sys /dev
/run /mnt /media /srv`, any `.git`, `*.db`, `*.sqlite*`, `*-wal`, `*-shm`,
`id_*`, `*.pem`, `*.key`, `*.kdbx`, home dotfiles unless `allow_hidden`.
`allow_hidden` lifts ONLY the dot-directory rule; explicit deny entries
always block, even with `allow_hidden=true`.
State dir `<project>/state`, override `MAINTENANCE_MCP_STATE_DIR`;
`state/audit.jsonl`, `state/plans`, `state/approvals`.
