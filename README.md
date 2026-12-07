# Hostmend

**A safe, auditable MCP server for everyday Linux host maintenance.**
Package and binary: `maintenance-mcp`.

A stdio [Model Context Protocol](https://modelcontextprotocol.io) server that
gives an AI agent a safe, auditable set of hands for everyday Linux host
maintenance: disk scanning, a local file index, duplicate detection, read-only
diagnostics, and a guarded cleanup pipeline.

> **AI-generated code under human control.** This project was developed by
> artificial intelligence under human direction and review. It is provided
> "AS IS", without warranty of any kind. Read [DISCLAIMER.md](DISCLAIMER.md)
> before use.

**Languages:** [English](README.md) | [Русский](README.ru.md) |
[Español](docs/i18n/abstracts.md#espanol) |
[Deutsch](docs/i18n/abstracts.md#deutsch) |
[中文](docs/i18n/abstracts.md#chinese)

Written in Rust using only the standard library: **zero external crates**. The
agent does the analysis; a human approves every irreversible step.

The MCP server is the hands; an operator policy (skill or runbook) is the
brains. There is no daemon, no GUI, and no network listener: line-delimited
JSON-RPC 2.0 over stdin/stdout, logs on stderr.

MCP protocol target: `2026-07-28` (compatibility floor `2025-11-25`).

## Why

Maintenance work is repetitive, easy to get wrong, and often asks an agent to
touch things that should never be touched by accident. This server separates
the two halves of that problem:

- **Analysis is open to the agent** -- scan, index, compare, diagnose, plan.
- **Mutation is gated** -- a stored plan, an operator approval artifact, a
  deny list, and an append-only audit log stand between an idea and a change.

## Tools (13)

All tools return JSON with an `outputSchema`; arrays are truncated with
`"truncated": true` rather than cut mid-JSON. `openWorldHint` is `false`
everywhere.

| Tool | Purpose | Side effects |
|---|---|---|
| `scan_disk` | Recursive walk (no symlink follow): allocated and apparent size, mtime, kind, nlink; optional snapshot JSON | Writes only when `out` is given |
| `index_build` | Load a snapshot into SQLite through the system `sqlite3` CLI (WAL, injection-safe loading, retention) | Writes index DB |
| `index_query` | Keyset-paginated query over the index (size, age, glob, kind, sort) | Read-only |
| `find_duplicates` | Same size -> FNV-1a partial hash -> full byte compare | Read-only |
| `collect_diagnostics` | disk, SMART, failed services, orphan packages, pacnew, journal errors, TRIM, zram, load | Read-only |
| `cleanup_plan` | Canonicalize paths, apply the deny list, classify risk, store an atomic plan | Writes plan store only |
| `cleanup_apply` | Apply an operator-approved plan | **Destructive**: moves to Trash, writes audit log |
| `trash_list` | List the freedesktop Trash | Read-only |
| `trash_restore` | Restore Trash entries with deny-list and no-clobber re-checks | Writes |
| `pkg_cache_prune` | Prune the pacman cache keeping N versions per package | Dry-run by default; `apply=true` irreversible, needs `approve-op` artifact |
| `journal_vacuum` | Report systemd journal disk usage; optionally vacuum | Dry-run by default; `apply=true` irreversible, needs `approve-op` artifact |
| `report_export` | Bounded JSON or Markdown maintenance report | Writes one file (atomic temp + rename) |
| `echo` | Pipeline probe | Read-only |

## Safety model

- **Plan -> operator approval -> apply.** `cleanup_apply` needs
  `confirm: "YES"` (a format check only) *and* an approval artifact under
  `state/approvals/` that the server never creates. The approval helper
  refuses to run without an interactive TTY; agent shells are pipes, so an
  agent cannot self-approve.
- **`gio trash`, never `rm`.** Production code contains no `rm`, no
  `remove_dir_all`, and no user-data deletion. Irreversible cache/journal
  pruning is dry-run by default and requires an explicit operator order.
- **One-time approval for irreversible applies.** `pkg_cache_prune` and
  `journal_vacuum` with `apply=true` additionally require
  `state/approvals/op-<operation>.approved`, created by the operator-facing
  `maintenance-mcp approve-op <operation> [key=value ...]` from an
  interactive TTY. The server verifies operation + params, atomically claims
  the artifact by rename, writes an `irreversible_apply` audit line, and only
  then runs the command. Dry-run needs no approval.
- **Deny list**, applied component-wise after canonicalization: system
  directories, any `.git`, databases, keys, home dotfiles, and more.
- **TOCTOU re-checks.** At apply time the canonical path, deny verdict,
  `(dev, ino)`, `nlink`, size and mtime are recomputed; stored verdicts are
  never trusted. Files are opened with `O_NOFOLLOW`; an `O_CREAT|O_EXCL` lock
  plus an atomic `rename` prevents double-apply. A small residual window is
  documented honestly: std has no `renameat2`/`openat2`.
- **Audit log.** Append-only JSONL with `fsync` after each item; no secrets.
- **Bounded output.** `limit` default 10 / max 50 (`trash_list` max 20);
  `maxOutputChars` 20000;
  handler failure returns a JSON-RPC error, never partial output.
- **No shell, no network, `#![forbid(unsafe_code)]`.**

## Build and install

Requires stable Rust with edition 2024 support (tested with Rust 1.100.x).

```bash
cargo build --release
install -m 755 target/release/maintenance-mcp ~/.local/bin/maintenance-mcp
```

`target/` is a gitignored build artifact. Install the binary to any directory
on `PATH`; it is not tracked in the repository.

Runtime helpers are ordinary system executables, not library dependencies:
`sqlite3` (index tools), `gio` (Trash), `paccache` (pacman cache),
`journalctl`, `systemctl`, `lsblk`, `df`, `findmnt` (diagnostics), and a few
optional diagnostics helpers. A missing helper degrades only the tools that
need it, with a clear error.

See [`docs/install.md`](docs/install.md) for the full dependency table and
separate installation instructions for humans and agents.

## Usage (MCP stdio)

Run the installed `maintenance-mcp` (or `target/release/maintenance-mcp`)
with no arguments. Speak line-delimited JSON-RPC on
stdin; protocol responses come back on stdout; logs go to stderr.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"my-client","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

Point your MCP client at the binary over stdio (`command` = the binary path,
no arguments). The exact client configuration shape is client-specific.

## Docs

- [`docs/README.md`](docs/README.md) -- documentation index
- [`docs/install.md`](docs/install.md) -- dependencies and installation (humans + agents)
- [`docs/tools.md`](docs/tools.md) -- full tool reference
- [`docs/runbook.md`](docs/runbook.md) -- operator runbook (approval, dcg notes)
- [`docs/cleanup.md`](docs/cleanup.md) -- cleanup pipeline details
- [`README.ru.md`](README.ru.md) -- Russian translation of this README
- [`docs/ru/README.md`](docs/ru/README.md) -- Russian documentation index
- [`docs/i18n/abstracts.md`](docs/i18n/abstracts.md) -- short summaries in Spanish, German, and Chinese
- [`AGENTS.md`](AGENTS.md) -- instructions for AI agents working in this repository

## Status

**Early public pre-release.** Version `0.1.0`. Honest snapshot
(2026-12-07, Rust 1.100.x):

- 624 tests pass across 7 suites; `cargo clippy --all-targets -- -D warnings`
  and `cargo fmt --check` are clean.
- MCP stdio transport verified locally: `initialize`, `tools/list` (13
  tools), `tools/call`; safe tools exercised end-to-end on a disposable test
  tree.
- Mutation testing and code coverage have **no measured numbers yet**.
- `scaffold_check` reports one manifest-format issue: `trash_list` caps
  `limit` at 20 in the raw MCP schema, while the checker assumes
  `limitMax` 50 when that field is absent.
- Operator MCP hub registration is deployment-specific and not part of this
  repository.
- `cleanup_apply` and `trash_restore` are covered by tests with a fake `gio`
  and a disposable tree. Real TTY approval and real-system destructive apply
  remain **UNVERIFIED**; `pkg_cache_prune`/`journal_vacuum` apply paths are
  exercised only with injected fake `paccache`/`journalctl`, never the real
  cache or journal. Do not treat this as production-ready.

## License

MIT-0 (MIT No Attribution), copyright 2026 AliveDedSec in collaboration with
AGI. See [`LICENSE`](LICENSE). Attribution is appreciated but not required; see
[`NOTICE`](NOTICE). The owner may change the license in the future.
