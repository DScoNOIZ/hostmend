# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

First release planned as `0.1.0`. Not published yet.

### Added

- Stdio MCP server (`maintenance-mcp`) for agent-operated Linux host
  maintenance: std-only Rust, zero external crates, MCP protocol target
  `2026-07-28` (floor `2025-11-25`).
- 13 MCP tools: `scan_disk`, `index_build`, `index_query`, `find_duplicates`,
  `collect_diagnostics`, `cleanup_plan`, `cleanup_apply`, `trash_list`,
  `trash_restore`, `pkg_cache_prune`, `journal_vacuum`, `report_export`,
  `echo`.
- Cleanup safety pipeline: plan store, operator approval artifact (TTY-only
  helper), component-wise deny list, `O_NOFOLLOW`, TOCTOU identity re-checks,
  `O_CREAT|O_EXCL` lock, atomic plan-to-applied transition, `gio trash`
  (never `rm`), append-only audit log.
- Bounded outputs (`limit` 10/50, `maxOutputChars` 20000), per-tool
  `outputSchema`, honest MCP annotations.
- One-time operator approval for irreversible `pkg_cache_prune`/`journal_vacuum`
  applies: JSON artifact `<state>/approvals/op-<operation>.approved`
  (operation + canonical params from one shared builder), verified before an
  atomic claim rename and an `irreversible_apply` audit line;
  `maintenance-mcp approve-op <operation> [key=value ...]` is the TTY-gated
  operator-facing creator (the artifact itself is same-uid JSON, not a
  cryptographic boundary). Dry-run is unchanged and needs no approval.
- Public documentation (`docs/tools.md`, `docs/runbook.md`,
  `docs/cleanup.md`).
- Unit, JSON-RPC conformance, hostile-path and end-to-end test suites
  (624 tests across 7 suites).
- Installation and dependency documentation for humans and agents
  (`docs/install.md`), and repository-level agent instructions (`AGENTS.md`).

### Known limitations

- MCP hub registration and live hub proof are deployment-specific and outside
  this repository.
- Mutation testing and code coverage measurements are not done yet.
- `scaffold_check` reports one manifest-format issue for `trash_list`: the raw
  MCP schema caps `limit` at 20, while the checker assumes `limitMax` 50 when
  that field is absent.
- `cleanup_apply` and `trash_restore` are covered by tests with a fake `gio`
  and a disposable tree; real TTY approval and real-system destructive apply
  remain unverified. `pkg_cache_prune`/`journal_vacuum` apply paths are
  exercised only with injected fake `paccache`/`journalctl`, never the real
  cache or journal.
