# Distribution

Open Sesame's release pipeline uses:

- semantic-release for automated versioning;
- GitHub Actions for building;
- SLSA attestations and per-build records for supply-chain security;
- GitHub Pages to host the APT, DNF and pacman repositories alongside the documentation.

## Semantic Release

Version management is configured in `release.config.mjs`. Semantic-release runs on pushes to `main`
and reads the conventional commits to decide the version bump.

### Release Rules

| Commit type | Release |
| --- | --- |
| `feat` | minor |
| `fix` | patch |
| `perf` | patch |
| `revert` | patch |
| `docs` (scope: README) | patch |
| `refactor`, `style`, `chore`, `test`, `build`, `ci` | no release |
| Any scope `no-release` | no release |

### Plugin Pipeline

The semantic-release plugin chain runs in this order:

1. **`@semantic-release/commit-analyzer`**: reads the commits with the `conventionalcommits` preset
   to decide the bump type.
2. **`@semantic-release/exec`**: generates a release header from
   `.github/templates/RELEASE_HEADER.md`.
3. **`@semantic-release/release-notes-generator`**: generates release notes from the commits,
   grouped by type.
4. **`@semantic-release/changelog`**: updates `CHANGELOG.md`.
5. **`@semantic-release/exec`**: updates the `[workspace.package]` version in `Cargo.toml` with
   `sed`, then runs `cargo generate-lockfile` to update `Cargo.lock`.
6. **`@semantic-release/git`**: commits `CHANGELOG.md`, `Cargo.toml` and `Cargo.lock` with the
   message `chore(release): <version> [skip ci]`.
7. **`@semantic-release/github`**: creates the GitHub release.

## Release Pipeline DAG

The release workflow (`release.yml`) runs on pushes to `main`. Its jobs depend on each other like
this:

```text
semantic-release
├── build (amd64, arm64)        ─┐
├── build-rpm (amd64, arm64)    ─┼──► attest
├── build-arch (amd64, arm64)   ─┤
│                                ├──► verify-packages (amd64 deb, rpm, pkg.tar.zst)
│                                └──► upload-assets (after verify-packages) ──► aur-publish
├── build-docs
│
└── [builds, verify-packages, upload-assets, build-docs] ──► publish ──┬──► nix-cache
                                                                        └──► cleanup
```

Every downstream job is gated on `needs.semantic-release.outputs.new_release == 'true'`. When
semantic-release finds no version bump, the pipeline stops after the first job.

### Build, Then Package

Each package job runs in two stages. Every tool in both comes from the flake's CI toolchain
(`packages.ci`), at the versions `flake.lock` pins, served from the `scopecreep-zip` Cachix cache.
No tool is installed from a registry or from the runner's distribution at release time.
`mise run build:deb`, `build:rpm` and `build:arch` run the same stages on a developer's machine.

1. **Build** (`mise run ci:build`). Before building, `RLIMIT_MEMLOCK` is raised to 256 MiB with
   `prlimit`, which `ProtectedAlloc` needs. The task runs four steps:
   - `cargo:build:packaged` builds the executables with the flake's Rust toolchain through
     `cargo zigbuild --release --locked --target $TARGET.2.39`. zig links them against the symbol
     versions of glibc 2.39, the floor. The toolchain itself runs on a newer glibc, and an
     executable linked against that one requires symbol versions Ubuntu 24.04 lacks: glibc 2.43
     gives `atan2f` and `acosf` a new version, which the window manager daemon calls.
   - `cargo:package-inputs` makes a host build of the storage helper and runs
     `cargo xtask package-inputs`. That renders the helper's system artifacts, the man pages, the
     completions, and the maintainer scripts and scriptlets.
   - `cargo:patchelf` gives each executable the distribution's dynamic loader
     (`/lib64/ld-linux-x86-64.so.2` or `/lib/ld-linux-aarch64.so.1`) and removes its Nix library
     path.
   - `cargo:glibc-floor` fails the build unless each executable names no Nix store path and
     requires no glibc symbol newer than 2.39. That is the glibc of Ubuntu 24.04, the oldest
     distribution a package is published for. It also fails where an executable links a shared
     library that `packaged_libraries` in `.mise.toml` does not list. The package manifests set
     automatic dependency detection off, so each listed library stands for a dependency the deb,
     rpm and Arch packages declare by hand: glibc, libseccomp, OpenSSL 3 and libxkbcommon.
2. **Package**: `ci:package:deb` runs `cargo-deb`, `ci:package:rpm` runs `cargo-generate-rpm`, and
   `ci:package:arch` runs `makepkg`.

Each package task sets `SOURCE_DATE_EPOCH` to the tagged commit's time, which
`scripts/common/source-date-epoch.sh` prints. The job exports the same value for the build record.
Every file in every package and tarball carries that time: rebuilding the same tag produces the
same bytes.

After packaging, `mise run ci:release:build-info` runs `cargo xtask build-info`, which writes the
job's build record,
`open-sesame_<version>_<arch>_<format>.buildinfo`. Its fields follow `deb-buildinfo(5)`:

| Field | Content |
| --- | --- |
| `Binary`, `Architecture`, `Version` | what was built |
| `Checksums-Sha256` | the SHA-256 and size of each package file |
| `Build-Architecture` | the runner's architecture |
| `Build-Date` | the time the build ran (RFC 2822, UTC) |
| `Build-Tools` | the `--version` line of `rustc`, `cargo`, and the packaging tool |
| `Environment` | `SOURCE_DATE_EPOCH` |

The record ties each reproducible package, which carries only the source's time, to the run that
produced it and to that run's wall-clock time. It fails rather than omitting a field: it refuses to
run without `SOURCE_DATE_EPOCH`, with no files, or when a tool's version cannot be read.

### Job Details

**semantic-release**: checks out with `fetch-depth: 0`, installs the semantic-release plugins with
the CI toolchain's Node.js (`mise run setup:npm`) and runs `npx semantic-release`. It outputs
`new_release`, `version` and `tag`.

**build**: runs on a two-architecture matrix: `ubuntu-24.04` for amd64 (`x86_64-unknown-linux-gnu`)
and `ubuntu-24.04-arm` for arm64 (`aarch64-unknown-linux-gnu`). Its steps:

1. `ci:build`, then `ci:package:deb`.
2. Rename the `.deb` files with architecture suffixes.
3. Write the build record.
4. Upload the `.deb` files and the `.buildinfo` as artifacts.

**build-rpm**: the same matrix and stages as **build**. Before packaging it imports the GPG key and
exports it for `cargo-generate-rpm --signing-key`. It packages with `ci:package:rpm`.

**build-arch**: the same matrix. Its steps:

1. Run `ci:build`.
2. Run `ci:package:arch`. This assembles the release tarballs with `scripts/arch/build-tarball.sh`,
   then builds `.pkg.tar.zst` packages with `scripts/arch/build-pkg.sh`. The script runs the
   flake's `makepkg` with `CARCH` and `PKGEXT` set. The flake sets `MAKEPKG_CONF` to the
   `makepkg.conf` its pacman package ships, since only Arch has `/etc/makepkg.conf`.
3. Write the build record.

**verify-packages**: a matrix over the amd64 artifacts `deb-amd64`, `rpm-amd64` and `arch-amd64`.
Each artifact is downloaded into `packages/` and installed by `scripts/docker/verify-install.sh` in
its distribution's systemd container (`ubuntu-local`, `fedora-local` or `arch-local`). Each
container runs systemd as PID 1 and has a lingering user.

The script picks the headless package by its metadata and starts its units
(`scripts/docker/post-install.sh`). It fails unless all of the following hold:

- every headless daemon is active;
- the default vault is unlocked;
- no doctor check fails.

`upload-assets` and `publish` depend on this job. The Test workflow's `install` job runs the same
check on every push, through the same `ci:build` and `ci:package:*` tasks, before semantic-release
can tag.

**attest**: downloads the deb, rpm and Arch artifacts and generates SLSA build provenance with
`actions/attest@v4`. The attestation covers every `.deb`, `.rpm`, `.tar.gz`, `.pkg.tar.zst` and
`.buildinfo`.

**upload-assets**: downloads the same artifacts and the source tarball (`git archive`). It
generates `SHA256SUMS.txt` over every asset, build records included, renders the install
instructions from a template with each architecture's checksums, and uploads everything to the
GitHub release.

**build-docs**: builds the rustdoc and mdBook documentation and uploads them as an artifact.

**publish**: downloads every artifact and the documentation, then imports the GPG signing key. It
generates three repositories:

- APT: `mise run ci:release:apt-repo`;
- DNF: `mise run ci:release:rpm-repo`;
- pacman: `mise run ci:release:arch-repo`.

It merges those repositories and the documentation into one `gh-pages/` directory and deploys it to
GitHub Pages. After deploying, it polls the APT `Release` and RPM `repomd.xml` endpoints to confirm
they are served.

The job has a 30-minute timeout. It runs in a `pages-deploy` concurrency group with
`cancel-in-progress: false`, so a deploy is never interrupted partway.

**nix-cache**: calls the reusable `nix.yml` workflow with the release tag. It builds
`open-sesame` and `open-sesame-desktop` for each architecture and pushes them to Cachix.

**cleanup**: deletes old releases and keeps the 10 most recent, using
`dev-drprasad/delete-older-releases@v0.3.4`. Tags are kept.

## APT Repository

The APT repository is hosted on GitHub Pages. The `ci:release:apt-repo` mise task generates it
during the publish job. See [Debian Packaging](deb.md) for details.

## DNF Repository

The DNF repository is hosted on GitHub Pages alongside the APT repository. The
`ci:release:rpm-repo` mise task generates it during the publish job:

1. Copies the `.rpm` packages, which the build job signed, into `rpm-site/repo/`.
2. Runs `createrepo_c`, from the flake's CI toolchain, to generate the `repodata/` metadata.
3. Generates `manifest.txt` and an HTML index with `scripts/rpm/generate-repo-index.sh`.
4. Signs `repomd.xml` with the imported GPG key.
5. Merges `rpm-site/` into the `gh-pages/` tree alongside APT and the documentation.

See [RPM Packaging](rpm.md) for client configuration, scriptlet semantics and verification.

## Repository Hosting

The APT, DNF and pacman repositories share one GitHub Pages site:

1. Download every package artifact.
2. Import the GPG private key (the `GPG_PRIVATE_KEY` secret) with
   `crazy-max/ghaction-import-gpg@v7`.
3. Generate each repository's index and sign it with that key.
4. Combine the repositories and the documentation site into one `gh-pages/` directory.
5. Deploy to GitHub Pages with `actions/deploy-pages@v5`.

The publish job runs in the `github-pages` environment and needs the `pages: write` and
`id-token: write` permissions.

## SLSA Build Provenance

Every release asset gets a SLSA build provenance attestation from `actions/attest@v4`: each
`.deb`, `.rpm`, `.tar.gz`, `.pkg.tar.zst` and build record. The attestations are made in the
`attest` job once all the package builds finish. The workflow declares the `attestations: write`
permission at the top level.

An attestation links a file cryptographically to the GitHub Actions run that built it. The build
record links the same file to:

- the run's time;
- the toolchain and packaging tool versions;
- the `SOURCE_DATE_EPOCH` its contents carry.

Together, a consumer can check:

- that CI produced the artifact;
- when it was built;
- with what;
- that a rebuild of the tag at that epoch reproduces it.

```bash
gh attestation verify open-sesame-linux-x86_64.deb --owner ScopeCreep-zip
gh attestation verify open-sesame_<version>_amd64_deb.buildinfo --owner ScopeCreep-zip
```

## Checksum Verification

The `upload-assets` job runs `scripts/release/generate-checksums.sh`, which writes
`SHA256SUMS.txt` over every asset:

```bash
sha256sum ./*.deb ./*.rpm ./*.tar.gz ./*.pkg.tar.zst ./*.buildinfo >SHA256SUMS.txt
```

The checksums file is uploaded to the GitHub release beside the packages. Each architecture's
checksums for each format are also written into the release body template, so the install
instructions include them for inline verification.

## Workflow Permissions

The release workflow requests these permissions:

| Permission | Purpose |
| --- | --- |
| `contents: write` | Create GitHub releases, push version commits |
| `pages: write` | Deploy the APT, DNF and pacman repositories and the docs to GitHub Pages |
| `id-token: write` | OIDC token for Pages deployment and attestations |
| `attestations: write` | SLSA build provenance |
| `issues: write` | Semantic-release issue comments |
| `pull-requests: write` | Semantic-release PR comments |
