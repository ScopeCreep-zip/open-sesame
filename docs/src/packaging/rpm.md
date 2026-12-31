# RPM Packaging

Open Sesame ships as two `.rpm` packages built with `cargo-generate-rpm`. The two-package model
mirrors the Nix and Debian splits: a headless package for servers and containers, and a desktop
package that adds the GUI daemons for COSMIC/Wayland.

The RPM packages take the same inputs as the [Debian packages](deb.md):

- the executables, built by `mise run ci:build`;
- what `cargo xtask package-inputs --helper <built helper>` renders under `target/` (the storage
  helper's artifacts, the man pages, the completions and the scriptlets);
- the units and presets under `contrib/systemd/`.

`cargo-generate-rpm` comes from the flake, at the version `flake.lock` pins.

## Package Overview

### open-sesame (headless)

Defined in `crates/sesame-cli/Cargo.toml` under `[package.metadata.generate-rpm]`.

| Field | Value |
| --- | --- |
| Package name | `open-sesame` |
| Vendor | `scopecreep.zip` |
| Requires | `glibc`, `libgcc`, `libseccomp`, `openssl-libs`, `polkit` |
| Recommends | `openssh-clients`, `git-lfs` |
| Suggests | `open-sesame-desktop` |

**Installed binaries** (to `/usr/bin/`):

- `sesame` (CLI)
- `sesame-daemon-profile`
- `sesame-daemon-secrets`
- `sesame-daemon-launcher`
- `sesame-daemon-snippets`
- `sesame-storage-helper`

**Installed user units** (to `/usr/lib/systemd/user/`):

- `open-sesame-headless.target`
- `open-sesame-profile.service`
- `open-sesame-secrets.service`
- `open-sesame-launcher.service`
- `open-sesame-snippets.service`

These ship with the user preset `/usr/lib/systemd/user-preset/90-open-sesame.preset`.

**Storage helper**: installed to the same paths as in the Debian package:

- the `<domain>.workspace-helper` socket and service go to `/usr/lib/systemd/system/`;
- the tmpfiles configuration goes to `/usr/lib/tmpfiles.d/`;
- the polkit actions go to `/usr/share/polkit-1/actions/`;
- the system preset goes to `/usr/lib/systemd/system-preset/`;
- `product-identity.json` goes to `/usr/share/open-sesame/`.

**Additional assets**:

- Man pages (`/usr/share/man/man1/*.1.gz`), marked as documentation.
- Shell completions: bash, zsh (`/usr/share/zsh/site-functions/_sesame`), fish, elvish and Nushell.
- Example config: `/usr/share/doc/open-sesame/config.example.toml`.

### open-sesame-desktop

Defined in `crates/sesame-daemon-wm/Cargo.toml` under `[package.metadata.generate-rpm]`.

| Field | Value |
| --- | --- |
| Package name | `open-sesame-desktop` |
| Vendor | `scopecreep.zip` |
| Requires | `open-sesame >= <version>`, `glibc`, `libgcc`, `libseccomp`, `openssl-libs`, `libxkbcommon`, `libwayland-client`, `fontconfig`, `freetype` |
| Recommends | `xdg-utils`, `dejavu-sans-fonts` |

`scripts/rpm/build-rpm.sh` replaces the manifest's `open-sesame = "*"` with
`open-sesame >= <version>` (`--metadata-overwrite`), so the desktop package requires a headless
package at least as new as itself.

**Installed binaries** (to `/usr/bin/`):

- `sesame-daemon-wm`
- `sesame-daemon-clipboard`
- `sesame-daemon-input`

**Installed user units** (to `/usr/lib/systemd/user/`):

- `open-sesame-desktop.target`
- `open-sesame-wm.service`
- `open-sesame-clipboard.service`
- `open-sesame-input.service`

These ship with the user preset `/usr/lib/systemd/user-preset/90-open-sesame-desktop.preset`.

## cargo-generate-rpm

Open Sesame builds its RPMs with `cargo-generate-rpm` rather than `rpmbuild` and spec files. The
tool reads `[package.metadata.generate-rpm]` from `Cargo.toml` and writes `.rpm` files directly,
using the `rpm` crate.

Key configuration:

- `auto-req = "no"` turns off automatic shared-library dependency detection. CI builds on Ubuntu
  runners, where that detection yields Debian sonames instead of Fedora package names, so the
  dependencies are declared in `[package.metadata.generate-rpm.requires]`.
- `scripts/rpm/build-rpm.sh` passes `--payload-compress gzip`.
- The scriptlet fields (`post_install_script`, `pre_uninstall_script`, `post_trans_script`) name the
  files `package-inputs` renders under `target/package-scripts/rpm/{headless,desktop}/`.

Build workflow, in CI and on a developer's machine alike:

```bash
export TARGET=x86_64-unknown-linux-gnu
mise run ci:build
mise run ci:package:rpm
```

`ci:build` builds the executables, renders the package inputs, gives the executables the
distribution's dynamic loader, and checks the glibc floor
([Distribution](distribution.md#build-then-package)). `ci:package:rpm` sets `SOURCE_DATE_EPOCH` to
the commit's time and runs `scripts/rpm/build-rpm.sh`.
The script runs `cargo generate-rpm -p crates/<crate>` from the workspace root for each package;
`-p` takes the crate's directory.

Output: `target/x86_64-unknown-linux-gnu/generate-rpm/*.rpm`.

## Scriptlets

### $1 Values

Each script receives one argument, `$1`: the number of installed instances of the package once the
operation on that package completes (`rpm-scriptlets(7)`). An upgrade is an install of the new
version followed by an erase of the old, so:

| Scriptlet | Install | Upgrade | Remove |
| --- | --- | --- | --- |
| `%post` (new) | 1 | 2 | (N/A) |
| `%preun` (old) | (N/A) | 1 | 0 |
| `%posttrans` (new) | 1 | 2 | (N/A) |

systemd's `%systemd_posttrans_with_restart` and `%systemd_user_posttrans_with_restart` macros
treat `%posttrans` with `$1 -ge 2` as an upgrade, and the scriptlets here do the same.

### Upgrade Transaction Ordering

For a single-package upgrade, `rpm-scriptlets(7)` gives this order:

1. `%pretrans` of new
2. `%pre` of new
3. (unpack new files)
4. `%post` of new
5. `%preun` of old
6. (erase old files)
7. `%postun` of old
8. `%posttrans` of new

The new package's `%post` runs before the old package's `%preun`. `%posttrans` runs after every
package in the transaction, which makes it the place to mark services for restart.

### systemd-update-helper

`cargo-generate-rpm` embeds scriptlets verbatim. It has no rpmbuild macro expansion, so a macro
like `%systemd_user_post` would land in the package as literal text.

The rendered scriptlets therefore contain the macros' bodies from systemd's `macros.systemd.in`.
Those bodies call `/usr/lib/systemd/systemd-update-helper`. Each call is guarded by
`[ -x … ]`, so it does nothing on a system without the helper, and each ends in `|| :`, so a
scriptlet never fails.

| Scriptlet | Condition | Action | Macro |
| --- | --- | --- | --- |
| `%post` | `$1 -eq 1` | `install-user-units <user units>`: apply the user presets globally | `%systemd_user_post` |
| `%post` (headless) | always | `systemd-tmpfiles --create /usr/lib/tmpfiles.d/<helper>.conf` | `%tmpfiles_create` |
| `%post` (headless) | `$1 -eq 1` | `install-system-units <helper socket>`: apply the system preset | `%systemd_post` |
| `%preun` | `$1 -eq 0` | `remove-user-units <user units>`: disable globally and in every user manager | `%systemd_user_preun` |
| `%preun` (headless) | `$1 -eq 0` | `remove-system-units <helper socket> <helper service>` | `%systemd_preun` |
| `%posttrans` | `$1 -ge 2` | `mark-restart-user-units <services>` | `%systemd_user_posttrans_with_restart` |
| `%posttrans` (headless) | `$1 -ge 2` | `mark-restart-system-units <helper service>` | `%systemd_posttrans_with_restart` |

The systemd package's file triggers act on the marked units once the transaction ends. Its user
units are restarted in every running user manager.

`cargo xtask package-inputs` takes the unit names from the daemons' definitions (`Daemon::unit`,
`Daemon::target_of`) and from the files the built helper rendered. No scriptlet names a unit by
hand.

## Preset Files

Each package ships its own preset file, so the two packages never claim the same file:

| Preset | Package | Units |
| --- | --- | --- |
| `user-preset/90-open-sesame.preset` | `open-sesame` | profile, secrets, launcher, snippets, headless target |
| `user-preset/90-open-sesame-desktop.preset` | `open-sesame-desktop` | wm, clipboard, input, desktop target |
| `system-preset/90-<domain>.preset` | `open-sesame` | the storage helper's socket |

`systemd-update-helper install-user-units` and `install-system-units` read these presets to decide
what is enabled by default. An administrator overrides them with a higher-priority preset in
`/etc/systemd/user-preset/` or `/etc/systemd/system-preset/`.

## DNF Repository

The DNF repository is hosted on GitHub Pages beside the APT repository and the documentation. The
`ci:release:rpm-repo` mise task generates it during the publish job.

### Repository Structure

```text
gh-pages/
  repo/
    *.rpm
    repodata/
      repomd.xml
      primary.xml.gz
      filelists.xml.gz
      other.xml.gz
    manifest.txt
    RPM-GPG-KEY
    index.html
  RPM-GPG-KEY
```

### Client Configuration

Create `/etc/yum.repos.d/open-sesame.repo`:

```ini
[open-sesame]
name=Open Sesame RPMs (GitHub Pages)
baseurl=https://scopecreep-zip.github.io/open-sesame/repo/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
```

Import the GPG key:

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
```

Install:

```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

On first installation the storage helper's socket is enabled by its system preset. Then each user
runs `sesame init`. After an upgrade each user runs `sesame status`, which names any setup the
release needs; the headless package's `%post` prints both.

### Signing

RPM packages are signed at build time with `cargo-generate-rpm --signing-key`, which writes V4
RSA/SHA256 header and payload signatures through the `rpm` crate's `signature-pgp` feature. The CI
build job exports the GPG key that signs the APT Release file to a temporary file and passes it to
`cargo generate-rpm`.

`scripts/rpm/sign-rpms.sh` signs with `rpmsign` instead, for environments where
`cargo-generate-rpm`'s signing is unavailable, such as re-signing an existing package.

### Metadata Generation

`createrepo_c`, from the flake's CI toolchain, generates the repository metadata.

All RPMs, whatever their architecture, go into a single `repodata/` set. At install time DNF
filters by `$basearch` using each package's architecture tag.

## Verification

### Package Signature

```bash
rpm --checksig -v open-sesame-linux-x86_64.rpm
```

### SLSA Build Provenance

```bash
gh attestation verify open-sesame-linux-x86_64.rpm --owner ScopeCreep-zip
```

### Checksum

```bash
sha256sum -c SHA256SUMS.txt
```

### Build Record

`open-sesame_<version>_<arch>_rpm.buildinfo` is published and attested beside the packages. It
records:

- the build's time (`Build-Date`);
- the `SOURCE_DATE_EPOCH` the packages' files carry (the tagged commit's time);
- each package's SHA-256 and size;
- the `--version` of `rustc`, `cargo` and `cargo generate-rpm`.

`SHA256SUMS.txt` covers the record as well.

## Comparison with Debian Scriptlets

| Concern | Debian (dpkg) | RPM |
| --- | --- | --- |
| Argument type | String (`configure`, `remove`, `upgrade`) | Numeric (`$1`: installed instances) |
| Install detection | `[ "$1" = configure ] && [ -z "$2" ]` | `[ "$1" -eq 1 ]` |
| Remove detection | `[ "$1" = remove ]` | `[ "$1" -eq 0 ]` |
| Upgrade ordering | old prerm → new postinst | new %post → old %preun |
| End-of-transaction | (none) | `%posttrans` |
| User-unit enablement | per unit, kept if the administrator disabled it (`deb-systemd-helper was-enabled`) | the user preset, on first install (`install-user-units`) |
| Restart on upgrade | in postinst (`deb-systemd-invoke --user restart`) | marked in `%posttrans`, acted on by systemd's file triggers |
| Failure behavior | `set -e`; each fragment ends `\|\| true` | each command ends `\|\| :`; a non-zero exit stops that package's processing, with no rollback |
| Fragment source | debhelper autoscripts; `#DEBHELPER#` for system units | systemd's RPM macro bodies, rendered in place |
