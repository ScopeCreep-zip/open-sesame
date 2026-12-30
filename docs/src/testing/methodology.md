# Testing Methodology

Open Sesame uses a layered testing strategy: unit tests beside the code they cover, integration
tests per crate, and literal vectors for every encoded type.

## Test Categories

### Unit Tests

Unit tests are embedded in source files using `#[cfg(test)]` modules. They cover pure logic such as
hint assignment, the overlay controller state machine, configuration validation, cryptographic
derivation, rate limiting, ACL enforcement, audit logging, IPC routing, and type conversions. About
1,180 test functions exist in `src/` modules across 127 source files in the workspace.

### Integration Tests

Integration tests live in `<crate>/tests/` directories and test cross-module behavior:

| File | Test Count | Scope |
| --- | --- | --- |
| `sesame-bus/tests/v1/sessions.rs` | 34 | A hub and its diallers over a real socket: carrying requests and events, who may ask and publish, levels, refusals, cipher suites, key rotation |
| `sesame-cli/tests/v1/cli_integration.rs` | 18 | CLI argument parsing, help output, exit codes (no running daemon required) |
| `sesame-memory/tests/v1/guard_page_sigsegv.rs` | 4 | Guard page SIGSEGV verification via subprocess harness |

The bus's key files have unit tests of their own in `sesame-bus/src/v1/keys.rs`.

### Wire Vectors

A type that is sent or stored is compared with bytes written by hand, in both directions. A round
trip alone would accept any mistake the encoder and decoder share. The helpers in
`sesame-types/src/v1/exact/test_seams.rs` also refuse every shortened form of a vector and any bytes
after it, and each type's own cases add the forms it must refuse: an unknown number, an unknown or
missing field, and a value outside its rule.

## Test Isolation

### Filesystem Locations

Every location a daemon or the CLI uses comes from a `core_layout::Layout`. Tests build one with
`Layout::under(root)` over a temporary directory, so they never read or mutate the process
environment and run in parallel without races:

```rust
let root = tempfile::tempdir().unwrap();
let layout = core_layout::Layout::under(root.path());
```

The Nix packages additionally set `HOME=$(mktemp -d)` in `preCheck` (`nix/package.nix`,
`nix/package-desktop.nix`). The desktop package also points `XKB_CONFIG_ROOT` at `xkeyboard-config`
and `FONTCONFIG_FILE` at a DejaVu font configuration: daemon-input's tests compile the default XKB
keymap and daemon-wm's text tests shape with real fonts.

### RLIMIT_MEMLOCK Requirement

The `ProtectedAlloc` allocator uses `mlock` to pin secret-holding pages in physical memory,
preventing swap exposure. This requires a sufficient `RLIMIT_MEMLOCK` limit.

In CI, `prlimit` raises the limit before test execution:

```bash
sudo prlimit --pid $$ --memlock=268435456:268435456
```

This sets both soft and hard limits to 256 MiB.

Tests that allocate `ProtectedAlloc` instances fail with `ENOMEM` if the memlock limit is
insufficient. The systemd service units set `LimitMEMLOCK=64M` for production use.

## Test Execution

### CI Pipeline

Tests run via `mise run ci:test` in the `test.yml` workflow on both `ubuntu-24.04` (amd64) and
`ubuntu-24.04-arm` (arm64): format check, clippy with warnings denied, tests, and a debug build. The
`qa` job runs `mise run ci:qa` in the Nix devshell (TOML, Markdown, links, shell, workflows, and
`cargo deny`).

### Nix Builds

The Nix packages run cargo tests during the build phase:

- **Headless**: tests the five headless crates with `--no-default-features`
- **Desktop**: tests the entire workspace with `--workspace`

### Local Execution

Developers can run the full test suite with:

```bash
sudo prlimit --pid $$ --memlock=268435456:268435456
cargo test --workspace
```

The `prlimit` invocation is required for `core-memory` and any crate that transitively uses
`ProtectedAlloc`.
