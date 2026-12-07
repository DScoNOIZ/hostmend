# Operator runbook

`maintenance-mcp` is a stdio MCP server. Run `maintenance-mcp` with no
arguments; JSON-RPC goes over stdin/stdout and logs go to stderr. There is no
daemon and no network listener.

State lives in `<project>/state`, or in `MAINTENANCE_MCP_STATE_DIR` when set.
Tool reference: `docs/tools.md`. Cleanup pipeline details: `docs/cleanup.md`.

## 1. Approve and apply a cleanup plan

1. `cleanup_plan {paths, reason, allow_hidden?}` creates a plan and does not
   move anything. `allow_hidden` is a strict boolean (default `false`); it
   lifts only the dot-directory rule. Explicit denies (`id_*`, `*.pem`,
   `*.key`, `*.kdbx`, `.git`, `*.db`, `/etc`, `/usr`, `/boot`, `/var/lib`,
   ...) always stay blocked.
2. Review the plan, then create the approval artifact
   `state/approvals/<plan_id>.approved` from a real interactive TTY:
   `maintenance-mcp approve <plan_id>` and type exact `YES`. The server never
   creates this file, and agent shells are pipes, so an agent cannot approve.
   `confirm: "YES"` on the next step is only a format check.
3. `cleanup_apply {plan_id, confirm: "YES"}` re-checks the canonical path,
   deny list, `(dev, ino)`, `nlink`, size and mtime; takes an exclusive lock;
   atomically renames the plan; opens with `O_NOFOLLOW`; re-checks TOCTOU
   state; moves files to Trash with `gio trash`; appends
   `state/audit.jsonl` with `fsync`. It never trusts stored verdicts and never
   runs `rm`.
   `bytes_moved` counts bytes moved to Trash, not freed space.
4. Remove `.approved` and `.lock` yourself when done. The server does not
   delete them.

A stale lock older than 300 s is reported, never auto-removed.

## 2. Approve and apply an irreversible cache/journal operation

`pkg_cache_prune` and `journal_vacuum` are dry-run by default. `apply=true`
is irreversible and needs a one-time operator approval artifact in addition
to the explicit operator order:

1. Inspect first (dry-run): `pkg_cache_prune {keep: 3}` or
   `journal_vacuum {max_size: "100M"}`. No approval is needed and nothing
   changes.
2. From a real interactive TTY, create the approval:
   `maintenance-mcp approve-op pkg_cache_prune keep=3` or
   `maintenance-mcp approve-op journal_vacuum max_size=100M`.
   Optional for pkg: `cache_dir=/var/cache/pacman/pkg` (the default).
   The CLI prints the effective operation, canonical params and target path,
   and accepts only exact `YES`. Non-TTY exits 2; agent shells are pipes.
   It writes `<state>/approvals/op-<operation>.approved` as JSON
   `{operation, params, approved_at, pid}`. The server never creates it.
3. Call the tool with `apply=true` and the same params. The server verifies
   operation and params, renames the artifact to
   `op-<operation>.approved.claimed.<unix_nanos>.<pid>`, appends an
   `irreversible_apply` line to `state/audit.jsonl`, and only then runs the
   command. A missing, malformed or mismatched artifact returns `-32603` and
   the command does not run. The artifact is one-time: the next apply needs a
   new approval.
4. `paccache`/`journalctl` is resolved before the artifact is consumed, so a
   missing binary does not burn the approval. `journal_vacuum` with
   `apply=true` also needs root.

**Trust boundary:** the approval file is ordinary same-uid JSON; any process
running as you can write it. The TTY binding applies to the `approve-op` CLI,
not the artifact. It stops accidental or agent-driven applies, not a same-uid
attacker. A hard boundary needs a separate uid or an operator-held signature.

## 3. Destructive-command guard

- A dcg block is final operator input. Never bypass it, never obfuscate the
  command, never disable the guard to remove a symptom. Hand the exact
  blocked command to the operator.
- Production code contains no `rm`, no `remove_dir_all`, and no user-data
  deletion. User data moves only reversibly through Trash, except
  `pkg_cache_prune`/`journal_vacuum` with `apply=true`, which are
  irreversible, dry-run by default, and require an explicit operator order
  plus the one-time `approve-op` artifact.
- `pkg_cache_prune`/`journal_vacuum` apply paths are tested only with
  injected fake binaries; real-system apply remains UNVERIFIED.
- Missing `gio` or `sqlite3` returns `-32603` with a clear error.

## 4. Runtime dependencies

See `docs/install.md` for the full table. In short: `sqlite3` for the index
tools, `gio` for Trash, `paccache` for the package cache, and
`journalctl`/`systemctl`/`lsblk`/`df`/`findmnt` plus a few optional helpers for
diagnostics. A missing helper degrades only the tools that need it.

## 5. `report_export` notes

- `out` parent must exist; the filename is sanitized; `..` is rejected; the
  target must not be inside `/etc /usr /boot /var /root /proc /sys /dev` or
  any `.git`. Allowed areas: the project directory, `~/.local/share`,
  `/tmp/opencode`, or an operator-given existing directory. This is a write
  policy, not the cleanup deny list.
- `out` must not exist unless `overwrite=true`; replacement is an atomic
  rename. It must be a regular file, not a symlink or directory.
- `format` is `json` or `markdown`; `include` is
  `snapshots|audit_tail|diagnostics`; output is `{path, bytes}`. Unknown
  values return `-32602`.
