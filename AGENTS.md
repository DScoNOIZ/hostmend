# AGENTS.md

Instructions for AI agents working in this repository.

## Project

`maintenance-mcp` is a stdio MCP server for Linux host maintenance, written in
Rust with the standard library only (no external crates). Protocol target
`2026-07-28`; compatibility floor `2025-11-25`. No daemon, no network listener.

## Language rules

- All code comments, identifiers, commit messages, and repository
  documentation are written in English. This is mandatory and permanent.
- User-facing help and documentation are English-only for now. Do not add
  another language until the operator explicitly requests localization.
- Never translate code comments into another language.

## Development

Requires stable Rust with edition 2024 support (verified with Rust 1.100.x).

```bash
cargo build --release
cargo test
cargo fmt --check
/usr/bin/cargo-clippy --all-targets -- -D warnings
```

On hosts where `cargo clippy` resolves to a broken shim, use
`/usr/bin/cargo-clippy`. CI uses `cargo clippy`.

Install the binary to a directory on `PATH`, for example `~/.local/bin`.
`target/`, `state/`, `*.db`, and `bin/` are gitignored. Do not commit build
artifacts.

## Dependencies

No external Rust crates. `[dependencies]` stays empty. Runtime helpers are
system executables (`sqlite3`, `gio`, `paccache`, `journalctl`, ...); see
`docs/install.md` for the full table. Do not add a crate or package without an
explicit operator order and a GOVNOCOD justification.

## Safety

- Do not run `cleanup_apply`, `trash_restore`, `pkg_cache_prune` with
  `apply=true`, or `journal_vacuum` with `apply=true` without explicit
  operator approval. Never create `state/approvals/<plan_id>.approved`.
- Tests must use disposable directories and `MAINTENANCE_MCP_STATE_DIR`;
  never real user data or real Trash.
- Never bypass dcg or another guard; hand a blocked command to the operator.
- No destructive system change without an explicit order for each instance.

## Conventions

- Conventional commit messages in English.
- Update tests and docs with behavior changes; never weaken a test.
- Performance claims require measurements (baseline, command, environment).
- Report exact commands and exit codes; mark unrun checks `UNVERIFIED`.
