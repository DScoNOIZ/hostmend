# Installation and dependencies

`maintenance-mcp` is a stdio MCP process. It has no daemon, no network
listener, and no external Rust crates. A few tools call ordinary system
executables.

## Dependencies

### Build

- Stable Rust with edition 2024 support (`rustc`, `cargo`).
  Verified with Rust 1.100.x on the development host (system `1.100.0`,
  rustup `1.100.1`).
- No external Rust crates: `[dependencies]` in `Cargo.toml` is empty and
  `Cargo.lock` contains only the root package.
- The platform linker normally required by the Rust toolchain.

### Runtime helpers

The server starts without these helpers. Only the tools that need a helper
fail when it is missing; a diagnostics section returns `ok: false` instead of
failing the whole call.

| Helper | Used by | Required for | Development-host package |
|---|---|---|---|
| `sqlite3` | `index_build`, `index_query` | index tools | `sqlite` 3.54.1-1 |
| `gio` | `cleanup_apply` (Trash backend) | moving approved files to Trash | `glib2` 2.90.1-1 |
| `paccache` | `pkg_cache_prune` | package-cache pruning | `pacman-contrib` 1.13.1-2 |
| `journalctl` | `journal_vacuum`, diagnostics `journal_errors` | journal tools | `systemd` 262.2-1 |
| `systemctl` | diagnostics `failed_services`, `trim` | diagnostics | `systemd` 262.2-1 |
| `df` | diagnostics `disk` | diagnostics | `coreutils` 9.12-3 |
| `findmnt` | diagnostics `disk`, `trim` | diagnostics | `util-linux` 2.42.4-1 |
| `lsblk` | diagnostics `smart`, `trim` | diagnostics | `util-linux` 2.42.4-1 |
| `smartctl` | diagnostics `smart` | diagnostics | `smartmontools` 7.5-2 |
| `pacman` | diagnostics `orphan_packages` | diagnostics | `pacman` 7.1.0.r9.g54d9411-4 |
| `pacdiff` | diagnostics `pacnew` | diagnostics | `pacman-contrib` 1.13.1-2 |
| `nproc` | diagnostics `load` | diagnostics | `coreutils` 9.12-3 |
| `swapon` | diagnostics `zram` | diagnostics | `util-linux` 2.42.4-1 |
| `uptime` | diagnostics `load` | diagnostics | `procps-ng` 4.0.7-1 |
| `zramctl` | diagnostics `zram` | diagnostics | `util-linux` 2.42.4-1 |
| `nvme` | diagnostics `smart` | optional | not present on the development host |
| `arch-audit` | diagnostics `audit` | optional | not present on the development host |

Package names and versions above are what the development host reports for
Arch/Manjaro. They are a reference, not a minimum-version guarantee; other
distributions use different names.

## Install for humans

1. Install the Rust toolchain (stable, edition 2024 support) using your
   normal method, for example `rustup` or your distribution packages.
2. Install the runtime helpers you need. On Arch/Manjaro:

   ```bash
   sudo pacman -S --needed sqlite glib2 pacman-contrib systemd \
     util-linux coreutils smartmontools procps-ng
   ```

   `nvme-cli` and `arch-audit` are optional; install them only if you want
   those diagnostics sections.
3. Build from the repository root:

   ```bash
   cargo build --release
   ```
4. Install the binary into a directory on `PATH`, for example:

   ```bash
   install -m 755 target/release/maintenance-mcp ~/.local/bin/maintenance-mcp
   ```

   Ensure that directory is on `PATH`.
5. Configure your MCP client to launch the binary over stdio: `command` is
   the installed path and there are no arguments. Consult your client's
   documentation for its actual configuration schema.
6. Verify:

   ```bash
   maintenance-mcp --version
   printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}' | maintenance-mcp
   ```

   The response reports `protocolVersion`, `capabilities.tools`, and
   `serverInfo`.

## Install for agents

An agent may inspect and build the server, but must not change the host's
packages, configuration, or services without an explicit operator order for
that specific action.

1. Discover before acting:

   ```bash
   rustc --version; cargo --version
   for c in sqlite3 gio paccache journalctl systemctl df findmnt lsblk \
     smartctl pacman pacdiff nproc swapon uptime zramctl nvme arch-audit; do
     command -v "$c" >/dev/null 2>&1 && echo "$c: $(command -v "$c")" || echo "$c: Missing"
   done
   ```
2. Do not install packages, edit shell profiles, enable services, or
   elevate privileges unless the operator explicitly ordered it in the
   current task. When missing, report which tool degrades instead of
   silently adding a helper.
3. If the operator orders installation, use the host's approved elevation
   path and never ask for a password in chat. On hosts with polkit that is
   typically `pkexec`; the details are host-specific.
4. Build and install only in a writable workspace. Keep the compiled binary
   out of git (`bin/` and `target/` are ignored).
5. Do not run `cleanup_apply`, `trash_restore`, `pkg_cache_prune` with
   `apply=true`, or `journal_vacuum` with `apply=true` without a separate,
   explicit operator approval. Never create
   `state/approvals/<plan_id>.approved` yourself.
6. For tests, set `MAINTENANCE_MCP_STATE_DIR` to a disposable directory and
   use a disposable scan root. Do not touch real Trash, real user data, or
   system directories.
7. When configuring an MCP client, follow the client's real schema. Do not
   invent fields such as `mcpServers`, `enabled`, or `env`.
8. Verify by execution and report exact commands, exit codes, and any
   `UNVERIFIED` item. Do not claim success without observed output.
