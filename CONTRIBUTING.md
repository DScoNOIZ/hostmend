# Contributing

Short version: keep it std-only, keep it tested, keep it safe.

## Build and test

Requires stable Rust (edition 2024; developed with Rust 1.100.x).

```bash
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

On the development host the `cargo clippy` shim is not reliable; use
`/usr/bin/cargo-clippy --all-targets -- -D warnings` there. CI uses the
standard `cargo clippy`.

## No-crates policy (GOVNOCOD)

- **Zero external crates**: no Rust or Zig library dependencies. `std` only.
- Borrowed code is vendored as own source with license credit, not pulled in
  as a dependency.
- System executables (`sqlite3`, `gio`, `paccache`, `journalctl`, ...) are
  declared runtime tools, not hidden dependencies.
- Do not add entries to `[dependencies]`. Prototype code does not ship.
- Performance claims need measurements, not guesses.

## Pull requests

- One focused change per PR; conventional commit message in English.
- Code comments, commit messages, and documentation are English-only.
  User-facing documentation is English-only for now; do not add another
  language without an explicit operator request.
- Add or update tests for behavior changes. Never weaken an existing test.
- Safety-sensitive changes (deny list, approval gate, TOCTOU re-checks,
  audit log, Trash handling) need tests that prove the guard still holds.
- Tests must not touch real user data, real Trash, the network, or run
  destructive `apply=true` paths.
- Update docs (`docs/tools.md` for tool surface changes) and `CHANGELOG.md`.
- Keep `cargo fmt`, clippy with `-D warnings`, and the full test suite green.
