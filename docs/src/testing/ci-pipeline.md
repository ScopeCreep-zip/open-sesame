# CI Pipeline

Open Sesame uses four GitHub Actions workflows for testing, documentation, release, and Nix builds.

## Workflow Overview

| Workflow | File | Triggers | Purpose |
| --- | --- | --- | --- |
| Test | `test.yml` | Push to main/master, PRs | Format check, clippy, tests, and debug build on dual architectures; QA checks; package install in systemd containers; lifecycle under the shipped units; PKGBUILD lint |
| Docs | `docs.yml` | Push to main/master, PRs | Build rustdoc and mdBook |
| Release | `release.yml` | Push to main, manual dispatch | Semantic-release, build, attest, publish |
| Nix | `nix.yml` | Called by release.yml, PRs | Build Nix packages and push to Cachix |

## test.yml

The test workflow runs on every push to `main`/`master` and on pull requests targeting those
branches.

### Dual-Architecture Matrix

```yaml
matrix:
  include:
    - arch: amd64
      runner: ubuntu-24.04
    - arch: arm64
      runner: ubuntu-24.04-arm
```

Both runners use Ubuntu 24.04. ARM builds use GitHub's native `ubuntu-24.04-arm` runner (not
emulation).

### Execution

1. Checks out the repository.
2. Installs the Rust toolchain via `jdx/mise-action@v4` with caching enabled.
3. Raises `RLIMIT_MEMLOCK` to 256 MiB with
   `sudo prlimit --pid $$ --memlock=268435456:268435456`. This is required because `ProtectedAlloc`
   uses `mlock` to pin secret-holding memory pages.
4. Runs `mise run ci:test`: `cargo:fmt:check`, `cargo:clippy`
   (`--all-targets --all-features -D warnings`), `cargo:test`, and `cargo:build:debug`.

The `MISE_AUTO_INSTALL` environment variable is set to `"false"` to prevent automatic tool
installation outside the explicit `mise-action` step.

### QA Job

The `qa` job runs on `ubuntu-24.04`. It installs Nix via `cachix/install-nix-action@v31`, reads
the `scopecreep-zip` Cachix cache, and runs `nix develop --accept-flake-config -c mise run ci:qa`.
`ci:qa` depends on `qa:toml`, `qa:markdown`, `qa:links` (offline), `qa:shell`, and `qa:actions`.
Their tools (taplo, markdownlint-cli2, lychee, shellcheck, shfmt, actionlint) and mise itself come
from the flake devshell, so mise installs nothing.

`MISE_TRUSTED_CONFIG_PATHS` is set to the checkout: mise refuses an untrusted `.mise.toml`, and a
fresh runner has trusted nothing.

### PKGBUILD Lint Job

The `lint-pkgbuild` job runs `scripts/arch/lint-pkgbuild.sh` (namcap) in an
`archlinux:base-devel` container.

### Install Job

The `install` job builds each amd64 package as the release builds it: `ci:build` (the executables
on the runner's toolchain, then `cargo xtask package-inputs`), then `ci:package:deb` or
`ci:package:rpm` in the flake devshell or `ci:package:arch` with the runner's `makepkg`. Each
package task sets `SOURCE_DATE_EPOCH` to the commit's time
(`scripts/common/source-date-epoch.sh`). It runs `scripts/docker/verify-install.sh` on it: the
distribution's compose service (`ubuntu-local`, `fedora-local`, `arch-local`; systemd as PID 1, a
lingering user) installs the headless package, and `scripts/docker/post-install.sh` starts
`open-sesame-headless.target` and `sesame-init.service`. The job fails unless every headless daemon
is active under its installed unit, the default vault is unlocked, and no doctor check fails
(`sesame status --doctor --exit-code` exit 1; warnings, exit 2, are reported and accepted). On
failure the container's system and user journals are printed. The release workflow runs only after
this workflow succeeds, so no version is tagged whose packages do not start.

### Nix Job

The `nix` job runs `mise run test:nix` (`nix flake check`, one derivation at a time) in the flake
devshell, on `ubuntu-24.04` (x86_64) alone: the flake is evaluated, both packages are built,
`checks.x86_64-linux.home-manager-module` checks the Home Manager module against the units the
packages ship, `checks.x86_64-linux.nixos-module` checks the NixOS module against the storage helper
the headless package ships, and `checks.x86_64-linux.nixos-module-vm` boots NixOS machines under
that module (see [Nix Packaging](../packaging/nix.md)).

The machines run on KVM. `cachix/install-nix-action` is given `enable_kvm: true`, which installs a
udev rule opening `/dev/kvm` to the Nix build users. The action only reports a runner without KVM,
so the next step fails the job unless the build user `nixbld1` can open `/dev/kvm` for reading and
writing: an emulated run is a failure, never a slow pass.

### Lifecycle Job

The `lifecycle` job runs `tests/protocol_validation.sh` (`mise run test:lifecycle`, in the flake
devshell) on `ubuntu-24.04`: every daemon runs as a transient service of the runner user's service
manager (started by `loginctl enable-linger`) under the `[Service]` sandboxing of its shipped unit,
against a headless sway (`WLR_BACKENDS=headless`), on the runner's own kernel. A daemon that fails
to start under its unit fails the job. The lefthook pre-push hook runs the same task; it needs a
Wayland session and the user's service manager, and exits 2 without them.

## docs.yml

The docs workflow runs on pushes and PRs to `main`/`master`. It runs on `ubuntu-latest` (single
architecture).

1. Checks out the repository.
2. Installs Nix and the `scopecreep-zip` Cachix cache.
3. Runs `mise run ci:docs` in the flake devshell, which provides the toolchain, the system
   libraries, and mdbook.

This workflow validates that documentation builds succeed but does not deploy. Deployment occurs in
the release workflow's `build-docs` and `publish` jobs.

## release.yml

The release workflow is the primary CI/CD pipeline. It triggers on pushes to `main` and supports
manual dispatch with a `dry-run` option.

### Permissions

The workflow declares the following permissions:

- `contents: write` -- GitHub release creation, version commits
- `pages: write` -- GitHub Pages deployment
- `id-token: write` -- OIDC tokens for Pages and attestations
- `attestations: write` -- SLSA build provenance
- `issues: write`, `pull-requests: write` -- semantic-release comments

### Job Dependency Graph

```text
semantic-release ──┬──► build / build-rpm / build-arch ──┬──► attest
                   │                                    ├──► verify-packages ──┐
                   │                                    └──────────────────────┴──► upload-assets ──► aur-publish
                   ├──► build-docs
                   │
                   └──► [builds + verify-packages + upload-assets + build-docs] ──► publish ──┬──► nix-cache
                                                                                              └──► cleanup
```

All jobs after `semantic-release` are gated on `new_release == 'true'`. `verify-packages` installs
the release's own amd64 `.deb`, `.rpm`, and `.pkg.tar.zst` artifacts with
`scripts/docker/verify-install.sh`, as the Test workflow's `install` job does; `upload-assets` and
`publish` depend on it, so no asset or repository is published for a package that does not start.

### Build Job

The build job uses the same dual-architecture matrix as the test workflow, each entry naming its
target triple (`TARGET`). It installs only `rust` via mise, sets `SOURCE_DATE_EPOCH` to the tagged
commit's time for the build record, raises the memlock limit, and runs:

| Step | Task | Toolchain |
| --- | --- | --- |
| Build | `ci:build` | the runner's (rustup): the executables link the distribution's glibc |
| Package | `ci:package:deb` | the flake devshell (`nix develop`): `cargo-deb` as `flake.lock` pins it |
| Rename | `ci:release:rename-deb` / `ci:release:rename-deb:arm64` | |
| Record | `cargo xtask build-info` | |

The rename task adds architecture suffixes to the `.deb` filenames. The record,
`open-sesame_<version>_<arch>_deb.buildinfo`, states the packages' SHA-256 and size, the epoch
they carry, the build's wall-clock time, and the versions of `rustc`, `cargo` and the devshell's
`cargo deb`. `build-rpm` and `build-arch` follow the same steps with `ci:package:rpm` (devshell,
signed) and `ci:package:arch` (`makepkg` from the runner). Artifacts, records included, are
uploaded with 1-day retention, attested, and published with the release.

### Nix Cache Job

Calls the reusable `nix.yml` workflow after `publish`, passing the release tag and the
`SCOPE_CREEP_CACHIX_PRIVATE_KEY` secret.

### Build Docs Job

Checks out the release tag and, in the flake devshell, runs `mise run ci:docs:all` and `mise run ci:docs:combine` to produce
a combined rustdoc and mdBook site. The result is uploaded as a `documentation` artifact.

### Publish Job

The publish job:

1. Downloads the `.deb`, `.rpm`, and Arch artifacts and the documentation.
2. Imports the GPG signing key via `crazy-max/ghaction-import-gpg@v7`.
3. Runs `mise run ci:release:apt-repo`, `ci:release:rpm-repo`, and `ci:release:arch-repo` to
   generate the signed APT, DNF, and pacman repositories.
4. Deploys the combined repositories and documentation to GitHub Pages via
   `actions/deploy-pages@v5`.

This job runs in the `github-pages` environment.

## nix.yml

The Nix workflow serves dual purposes:

- **Reusable workflow**: called by `release.yml` with a tag input to build and push release
  artifacts to Cachix.
- **Standalone PR workflow**: runs on PRs to `main` for cache warming (builds packages but the
  Cachix action only pushes when the auth token is available).

### Matrix

```yaml
matrix:
  include:
    - system: x86_64-linux
      runner: ubuntu-24.04
    - system: aarch64-linux
      runner: ubuntu-24.04-arm
```

### Execution

1. Checks out at the specified tag (or current ref for PRs).
2. Installs Nix via `cachix/install-nix-action@v31`.
3. Configures Cachix via `cachix/cachix-action@v17` with the `scopecreep-zip` cache name.
4. Raises the memlock limit.
5. Builds both `open-sesame` and `open-sesame-desktop` for the matrix system with
   `--accept-flake-config -L`.

## Mise Task Runner

All workflows run tasks through mise. Mise installs:

- the Rust toolchain (from `rust-toolchain.toml`), with which the release executables are built;
- Node.js, for semantic-release in the release workflow.

Every other tool comes from the Nix devshell, pinned by `flake.lock` and served from the
`scopecreep-zip` Cachix cache: the `qa` job's linters, and the packaging tools (`cargo-deb`,
`cargo-generate-rpm`) that the package steps run under `nix develop`. No packaging tool is
installed from a registry in CI.

Task names follow the convention `ci:<category>:<action>` (e.g., `ci:test`, `ci:build`,
`ci:package:deb`, `ci:docs:all`, `ci:release:apt-repo`).

## Environment Variables

| Variable | Value | Purpose |
| --- | --- | --- |
| `CARGO_TERM_COLOR` | `always` | Colored cargo output in CI logs |
| `MISE_AUTO_INSTALL` | `false` | Prevent implicit tool installation |
| `MISE_TRUSTED_CONFIG_PATHS` | `${{ github.workspace }}` (every job that runs a mise task from the checkout) | Trust the repository's `.mise.toml` |
| `TARGET` | the matrix entry's triple (package jobs) | The target `ci:build` and `ci:package:*` build and package |
| `SOURCE_DATE_EPOCH` | The commit's time, from `scripts/common/source-date-epoch.sh`: each `ci:package:*` task sets it; the release's package jobs export it for the build record | The time every packaged file carries |
