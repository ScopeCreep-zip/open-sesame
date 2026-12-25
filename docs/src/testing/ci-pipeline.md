# CI Pipeline

Open Sesame uses five GitHub Actions workflows for testing, documentation, release, and Nix builds.

## Workflow Overview

| Workflow | File | Triggers | Purpose |
| --- | --- | --- | --- |
| Test | `test.yml` | Push to main/master, PRs | The portable gate and a debug build on dual architectures; QA checks; package install in systemd containers; lifecycle under the shipped units; PKGBUILD lint |
| macOS (advisory) | `macos.yml` | Push to main/master, PRs | Native process, XPC and storage tests |
| Docs | `docs.yml` | Push to main/master, PRs | Build rustdoc and mdBook |
| Release | `release.yml` | Test completion on main, manual dispatch | Semantic-release, build, attest, publish |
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
2. Runs the repository's `setup-devshell` action, which installs Nix and puts the flake's CI
   toolchain on `PATH`.
3. Raises `RLIMIT_MEMLOCK` to 256 MiB with
   `sudo prlimit --pid $$ --memlock=268435456:268435456`. This is required because `ProtectedAlloc`
   uses `mlock` to pin secret-holding memory pages.
4. Runs `mise run ci:test`: the `test` gate, then `cargo:build:debug`.

The gate runs with the toolchain and tools a developer runs it with. `test` runs its steps in
order and stops at the first that fails:

| Step | What it checks |
| --- | --- |
| `cargo:fmt:check` | Formatting |
| `cargo:clippy` | Lints over every target and feature, warnings denied, and the fuzzy matcher without its default features |
| `cargo:check:each` | Each workspace crate built alone. Cargo unifies features across a workspace build, so a crate that uses a dependency feature its own manifest does not enable builds there and fails here |
| `cargo:doc` | rustdoc for every crate, warnings denied |
| `cargo:test` | The default tests |

A gate lists its steps in the task's `run`, not in `depends`: mise runs the entries of `depends` in
parallel, and steps that share cargo's target directory would wait on one lock and interleave
their output in one log.

The `MISE_AUTO_INSTALL` environment variable is set to `"false"`, so mise installs no tool by
itself.

### QA Job

The `qa` job runs on `ubuntu-24.04`. It runs the `setup-devshell` action and then
`mise run ci:qa`.
`ci:qa` runs `qa:toml`, `qa:markdown`, `qa:links` offline, `qa:shell`, `qa:actions` and `qa:deps`
in that order. Their tools and mise itself come from the flake's CI toolchain: taplo,
markdownlint-cli2, lychee, shellcheck, shfmt, actionlint and cargo-deny.

`qa:deps` runs `cargo deny check` against `deny.toml`. A crate present in two versions fails the
check unless `deny.toml` lists the older version with the dependency that still requires it.
cargo-deny warns about an entry that matches nothing, so an entry is removed by the update that
makes it unnecessary. `mise run qa:deps:duplicates` prints every such crate with what depends on
each version, and `mise run qa:deps:outdated` lists locked crates that have a newer release.

`MISE_TRUSTED_CONFIG_PATHS` is set to the checkout: mise refuses an untrusted `.mise.toml`, and a
fresh runner has trusted nothing.

### PKGBUILD Lint Job

The `lint-pkgbuild` job runs `scripts/arch/lint-pkgbuild.sh` (namcap) in an
`archlinux:base-devel` container.

### Install Job

The `install` job builds each amd64 package as the release builds it: `ci:build`, then
`ci:package:deb`, `ci:package:rpm` or `ci:package:arch`. `ci:build` runs four steps:

| Step | What it does |
| --- | --- |
| `cargo:build:packaged` | Builds the executables with the flake's Rust toolchain through `cargo zigbuild --target $TARGET.2.39`. zig links them against the symbol versions of glibc 2.39. The toolchain itself runs on a newer glibc |
| `cargo:package-inputs` | Renders the storage helper's units, the man pages, the completions and the maintainer scripts |
| `cargo:patchelf` | Gives each executable the distribution's dynamic loader and removes its Nix library path |
| `cargo:glibc-floor` | Fails unless each executable names no Nix store path, requires no glibc symbol newer than 2.39, and links only the libraries `packaged_libraries` lists in `.mise.toml`. 2.39 is the glibc of Ubuntu 24.04, the oldest distribution a package is published for. Each listed library is provided by a dependency the packages declare |

`mise run build:deb`, `build:rpm` and `build:arch` run the same steps on a developer's machine. Each
package task sets `SOURCE_DATE_EPOCH` to the commit's time
(`scripts/common/source-date-epoch.sh`). It runs `scripts/docker/verify-install.sh` on it: the
distribution's compose service (`ubuntu-local`, `fedora-local`, `arch-local`; systemd as PID 1, a
lingering user) installs the headless package, and `scripts/docker/post-install.sh` starts
`open-sesame-headless.target` and `sesame-init.service`. The job fails unless every headless daemon
is active under its installed unit, the default vault is unlocked, and no doctor check fails
(`sesame status --doctor --exit-code` exit 1; warnings, exit 2, are reported and accepted). On
failure the container's system and user journals are printed. The release workflow runs only after
this workflow succeeds, so no version is tagged whose packages do not start.

#### Status in the Job Summary

Every run that installs Open Sesame prints what the installation runs under between two marker
lines, `=== Status: <label> ===` and `=== End status ===`: the kernel, the service manager,
`sesame status`, and the whole `sesame status --doctor` report in text, every check with its fields
and its description. The `status-summary` action appends each block of the step's log to the job
summary (`scripts/common/status-summary.sh`), whether the step succeeded or not.

| Job | Block printed by | Blocks |
| --- | --- | --- |
| `install` (Test) and `verify-packages` (Release), for `.deb`, `.rpm` and `.pkg.tar.zst` alike | `scripts/docker/post-install.sh` | One, labelled with the container's distribution |
| `nix` (Test) | `nix/nixos-module-test.nix`, and `tests/protocol_validation.sh` in the flake's `lifecycle` check | One per machine of the NixOS module's test and one per mode of the lifecycle. A check the binary cache substitutes builds nothing and prints none, which the summary states |
| `lifecycle` and `lifecycle-packaged` (Test) | `tests/protocol_validation.sh` | One, labelled with the lifecycle's mode |

### Nix Job

The `nix` job runs `mise run test:nix` (`nix flake check`, one derivation at a time) on
`ubuntu-24.04` (x86_64) alone: the flake is evaluated, both packages are built,
`checks.x86_64-linux.home-manager-module` checks the Home Manager module against the units the
packages ship, `checks.x86_64-linux.nixos-module` checks the NixOS module against the storage helper
the headless package ships, and `checks.x86_64-linux.nixos-module-vm` boots NixOS machines under
that module (see [Nix Packaging](../packaging/nix.md)).

The machines run on KVM. The `setup-nix` action's `enable-kvm` input is on by default, which
installs a udev rule opening `/dev/kvm` to the Nix build users. The action only reports a runner
without KVM,
so the next step fails the job unless the build user `nixbld1` can open `/dev/kvm` for reading and
writing: an emulated run is a failure, never a slow pass.

### Lifecycle Job

The `lifecycle` job runs `mise run test:session` on `ubuntu-24.04`, once in headless mode and once
in desktop mode: the tests that need a user service manager, then `tests/protocol_validation.sh`.
Every daemon runs as a transient service of the runner user's service manager, which the
`setup-user-session` action starts, under the `[Service]` sandboxing of its shipped unit, on the
runner's own kernel. The desktop mode runs against sway on its headless backend, which the
`setup-wayland-compositor` action installs from the runner's distribution and starts: the daemons
connect to it as they connect to a user's compositor. A daemon that fails to start under its unit
fails the job.

`test:session` requires no compositor. Where the session has one, as the desktop job's does, it
also runs `mise run test:wm`: the window manager's overlay thread and compositor backend against
that compositor. A developer working in `sesame-daemon-wm` runs `test:wm` or `test:desktop`, which
require one.

The lefthook pre-push hook runs `mise run test:lifecycle`, the last step of `test:session`. It
needs the user's service manager and a readable kernel journal, and exits 2 without them. With no
compositor socket it runs the headless daemons alone.

`test:lifecycle` builds its binaries with the test-only cargo feature `test-seams`, so a run on a
developer's machine reads the storage helper's socket, the system policy and the system journal
from a private directory and reaches no installed Open Sesame. `mise run test:lifecycle:vm` runs
the same lifecycle against the packages' own executables in NixOS virtual machines, and the `nix`
job runs it as the flake's `lifecycle` check. `tests/README.md` states what each may reach.

### Packaged Lifecycle Job

The `lifecycle-packaged` job runs `mise run ci:lifecycle:packaged` on both architectures. It builds
the release executables, runs `cargo:patchelf` and `cargo:glibc-floor` on them as `ci:build` does,
and runs the desktop lifecycle with clipboard capture against them. The job installs the library
and font packages the two `.deb` packages depend on. The executables load those, and the lifecycle
runs without the build environment's library path.

## macos.yml

The advisory workflow runs the native child process, XPC, storage, journal and helper
startup tests on `macos-26`. It runs Cargo directly with the repository toolchain pin.
Test failures fail this workflow. A runner acquisition timeout leaves native execution
unverified. Neither outcome delays or blocks automatic releases.

Make native macOS checks part of `Test` when Open Sesame supports full macOS deployments,
including installation and service startup.

## docs.yml

The docs workflow runs on pushes and PRs to `main`/`master`. It runs on `ubuntu-24.04` (single
architecture).

1. Checks out the repository.
2. Runs the `setup-devshell` action.
3. Runs `mise run ci:docs`. The CI toolchain provides the Rust toolchain, the system libraries,
   and mdbook.

This workflow validates that documentation builds succeed but does not deploy. Deployment occurs in
the release workflow's `build-docs` and `publish` jobs.

## release.yml

Automatic release requires a successful `Test` run for a push to `main`.
Manual dispatch supports a `dry-run` option.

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
target triple (`TARGET`). It runs the `setup-devshell` action, sets `SOURCE_DATE_EPOCH` to
the tagged commit's time for the build record, raises the memlock limit, and runs:

| Step | Task | What it does |
| --- | --- | --- |
| Build | `ci:build` | Builds the executables with the flake's Rust toolchain, gives them the distribution's dynamic loader, and checks the glibc floor, as in the [Install Job](#install-job) |
| Package | `ci:package:deb` | Runs `cargo-deb` at the version `flake.lock` pins |
| Rename | `ci:release:rename-deb` / `ci:release:rename-deb:arm64` | Adds architecture suffixes to the `.deb` filenames |
| Record | `ci:release:build-info` | Writes the build record with `cargo xtask build-info` |

The record, `open-sesame_<version>_<arch>_deb.buildinfo`, states the packages' SHA-256 and size,
the epoch they carry, the build's wall-clock time, and the versions of `rustc`, `cargo` and
`cargo deb`. `build-rpm` and `build-arch` follow the same steps with `ci:package:rpm`, which signs
the packages, and `ci:package:arch`, which runs the flake's `makepkg`. Artifacts, records included,
are uploaded with 1-day retention, attested, and published with the release.

### Nix Cache Job

Calls the reusable `nix.yml` workflow after `publish`, passing the release tag and the
`SCOPE_CREEP_CACHIX_PRIVATE_KEY` secret.

### Build Docs Job

Checks out the release tag and runs `mise run ci:docs:all` and `mise run ci:docs:combine` to
produce a combined rustdoc and mdBook site. The result is uploaded as a `documentation` artifact.

### Publish Job

The publish job:

1. Downloads the `.deb`, `.rpm`, and Arch artifacts and the documentation.
2. Imports the GPG signing key into the runner's GnuPG via `crazy-max/ghaction-import-gpg`.
3. Runs `mise run ci:release:apt-repo`, `ci:release:rpm-repo`, and `ci:release:arch-repo` to
   generate the signed APT, DNF, and pacman repositories. `dpkg-deb`, `apt-ftparchive`,
   `createrepo_c` and `repo-add` come from the flake's CI toolchain.
4. Deploys the combined repositories and documentation to GitHub Pages via
   `actions/deploy-pages`.

This job runs in the `github-pages` environment.

## nix.yml

The Nix workflow serves dual purposes:

- **Reusable workflow**: called by `release.yml` with a tag input to build and push release
  artifacts to Cachix.
- **Standalone PR workflow**: runs on PRs to `main` for cache warming. It builds the packages, and
  the `setup-nix` action configures Cachix for push only when the auth token is available.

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
2. Runs the `setup-nix` action with the Cachix token, so what the job builds is pushed to the
   `scopecreep-zip` cache.
3. Prints the flake's outputs with `nix flake show`.
4. Raises the memlock limit.
5. Builds both `open-sesame` and `open-sesame-desktop` for the matrix system with
   `--accept-flake-config -L`.
6. Builds the CI toolchain, `packages.<system>.ci`, and the devshell, so the cache serves the
   toolchain every other job installs.

## Toolchain and Task Runner

Linux build, test, lint and packaging tasks use `mise run <task>`, the command a
developer runs. mise runs tasks and installs nothing: `.mise.toml` has no `[tools]` table, and no
workflow uses a tool installer. Every tool a task calls comes from the Nix flake, pinned by
`flake.lock` and served from the `scopecreep-zip` Cachix cache.

`flake.nix` states the toolchain once and gives it two ways:

| Output | Who uses it | What it is |
| --- | --- | --- |
| `packages.<system>.ci` | A CI job | The Rust toolchain `rust-toolchain.toml` pins, the C compiler, the packaging, repository and QA tools, Node.js, and mise. Its mise carries the tools on `PATH` and the build environment: the library, header and pkg-config paths |
| `devShells.<system>.default` | A developer, through `direnv allow` or `nix develop` | The same tools, libraries and build environment, with `rust-src`, `rust-analyzer`, `cross`, `tokei` and `lefthook` added |

The actions in `.github/actions` set a job up. Each wraps its upstream actions at a pinned commit.

| Action | What it does |
| --- | --- |
| `setup-nix` | Installs Nix with flakes enabled and the GitHub Actions Nix cache. With `cachix-auth-token` it also configures Cachix for push, under the repository owner's name in lowercase, so a fork pushes to its own cache. Every input of the upstream actions is passed through |
| `setup-devshell` | Runs `setup-nix`, then `nix profile install .#ci` into a profile under `$RUNNER_TEMP` and puts that profile's `bin` on `PATH`. It fails if `mise`, `cargo` or `node` is missing from it. The profile holds no shell and no core utilities: a step outside mise runs the runner's own |
| `setup-user-session` | Starts the runner user's systemd service manager and session bus with `loginctl enable-linger`, and exports `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` |
| `setup-wayland-compositor` | Installs sway and any extra packages through `setup-apt-cache`, starts sway on its headless backend with Xwayland off, waits for its socket, and exports `WAYLAND_DISPLAY` |
| `setup-apt-cache` | Installs packages of the runner's distribution with a cached archive directory |
| `upload-artifact`, `download-artifact` | The upstream artifact actions at one pinned commit each |

A job reads the project's binary cache through the flake's own substituters, which
`--accept-flake-config` accepts, with or without a Cachix token. Only the Nix workflow passes the
token, to push what it builds.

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
