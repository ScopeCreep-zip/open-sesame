# Arch Linux Packaging

Open Sesame provides Arch Linux packages through the AUR and through a self-hosted pacman
repository on GitHub Pages. As with the Debian, RPM and Nix distributions, it is split into a
headless package and a desktop package.

## Package Overview

`scripts/arch/build-tarball.sh` assembles two tarballs, one headless and one desktop. They hold the
same files the deb and rpm packages install, taken from two places:

- the build (`target/<triple>/release`);
- `cargo xtask package-inputs` (`target/helper`, `target/man`, `target/completions`).

Both Arch PKGBUILDs package these tarballs, so each file is named only once, in the script.

### open-sesame-bin (AUR, binary)

A split pkgbase that produces two packages from the release tarballs:

| Package | Contents |
| --- | --- |
| `open-sesame-bin` | The `sesame` CLI, the four headless daemons, the storage helper and its system units, tmpfiles configuration, polkit actions and system preset, the headless user units and preset, every man page, and bash, zsh, fish, elvish and Nushell completions |
| `open-sesame-desktop-bin` | The three desktop daemons, their user units and preset. Depends on `open-sesame`, which either `-bin` or the source package satisfies |

Each package unpacks its tarball whole. The two tarballs overlap under `usr/`, so both are listed in
`noextract` and each package extracts its own. The license is moved to
`/usr/share/licenses/$pkgname`.

Declared relationships:

| Package | `provides` | `conflicts` |
| --- | --- | --- |
| `open-sesame-bin` | `open-sesame` | `open-sesame`, `sesame` |
| `open-sesame-desktop-bin` | `open-sesame-desktop` | `open-sesame-desktop` |

The `sesame` conflict exists because the AUR package `sesame`, an xdg-open replacement, also
installs `/usr/bin/sesame`.

### open-sesame (AUR, source)

This PKGBUILD builds from the release's source tarball:

- `cargo build --frozen --release --workspace --target <host>`;
- a host build of `sesame-storage-helper`;
- `cargo xtask package-inputs`;
- `scripts/arch/build-tarball.sh`.

Its packages unpack the tarballs that build produced. makepkg sets `SOURCE_DATE_EPOCH`, and
`build-tarball.sh` requires it.

### Dependencies

| Dependency | Arch package |
| --- | --- |
| C library | `glibc` |
| GCC runtime | `gcc-libs` |
| seccomp | `libseccomp` |
| OpenSSL 3 (the release binaries) | `openssl-3`; the source package uses `openssl` |
| Authorization (the storage helper) | `polkit` |
| Wayland client | `wayland` |
| XKB | `libxkbcommon` |
| fontconfig | `fontconfig` |
| freetype | `freetype2` |
| SSH client | `openssh` (optional) |
| git-lfs content filter | `git-lfs` (optional) |
| DejaVu font | `ttf-dejavu` (optional) |

## Installation

### AUR (recommended)

Using an AUR helper:

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or manually:

```bash
git clone https://aur.archlinux.org/open-sesame-bin.git
cd open-sesame-bin
makepkg -si
```

### Self-hosted pacman repository

Import the GPG key:

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key $(curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | gpg --show-keys --with-colons 2>/dev/null | awk -F: '/^pub/{print $5; exit}')
```

Add to `/etc/pacman.conf`:

```ini
[open-sesame]
SigLevel = Required DatabaseRequired
Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
```

Install:

```bash
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct download

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/ScopeCreep-zip/open-sesame/releases/latest | jq -r .tag_name | sed 's/^v//')
sudo pacman -U "https://github.com/ScopeCreep-zip/open-sesame/releases/download/v${VERSION}/open-sesame-bin-${VERSION}-1-x86_64.pkg.tar.zst"
```

## Systemd Integration

The Arch `systemd` package's pacman hooks act on the installed files after each transaction:

| Hook | Trigger path | Action |
| --- | --- | --- |
| `21-systemd-tmpfiles.hook` | `usr/lib/tmpfiles.d/*.conf` | creates the storage helper's tmpfiles |
| `30-systemd-daemon-reload-system.hook` | `usr/lib/systemd/system/*` | reloads the system manager |
| `30-systemd-daemon-reload-user.hook` | `usr/lib/systemd/user/*` | reloads the user managers |

The `.install` scripts therefore do not reload anything.

Arch enables no unit on the administrator's behalf. The `.install` scripts print the steps instead:

- `post_install` (headless):
  - `systemctl enable --now <domain>.workspace-helper.socket`; the socket's name is read from
    `/usr/lib/systemd/system/`;
  - then `sesame init` as the user.
- `post_install` (desktop): `systemctl --user enable --now open-sesame-desktop.target`.
- `post_upgrade`: `systemctl --user try-restart` of the package's target, which restarts only
  running units. The headless package also names `sesame status`, run as each user, which states any
  setup the release needs.
- `post_remove` (headless): a note that each user's configuration remains in `~/.config/pds/`.

The source and binary packages' `.install` scripts are one text. A test in `xtask`
(`the_arch_packages_install_scripts_are_one_text`) fails if the two differ.

The presets declare the default enablement:

- `user-preset/90-open-sesame*.preset` for the user units, applied by `systemctl --user preset-all`;
- `system-preset/90-<domain>.preset` for the storage helper's socket, applied by
  `systemctl preset-all`.

## Release Tarballs

Each release produces standalone tarballs laid out by the FHS:

```text
open-sesame-v<ver>-<arch>.tar.gz
  usr/bin/{sesame,sesame-daemon-profile,sesame-daemon-secrets,sesame-daemon-launcher,
           sesame-daemon-snippets,sesame-storage-helper}
  usr/lib/systemd/system/<domain>.workspace-helper.{socket,service}
  usr/lib/systemd/system-preset/90-<domain>.preset
  usr/lib/tmpfiles.d/<helper>.conf
  usr/share/polkit-1/actions/<helper>.policy
  usr/share/open-sesame/product-identity.json
  usr/lib/systemd/user/{open-sesame-headless.target,open-sesame-*.service}
  usr/lib/systemd/user-preset/90-open-sesame.preset
  usr/share/man/man1/*.1.gz
  usr/share/bash-completion/completions/sesame
  usr/share/zsh/site-functions/_sesame
  usr/share/fish/vendor_completions.d/sesame.fish
  usr/share/elvish/lib/sesame.elv
  usr/share/nushell/vendor/autoload/sesame.nu
  usr/share/doc/open-sesame/config.example.toml
  usr/share/licenses/open-sesame/LICENSE

open-sesame-desktop-v<ver>-<arch>.tar.gz
  usr/bin/{sesame-daemon-wm,sesame-daemon-clipboard,sesame-daemon-input}
  usr/lib/systemd/user/{open-sesame-desktop.target,open-sesame-{wm,clipboard,input}.service}
  usr/lib/systemd/user-preset/90-open-sesame-desktop.preset
  usr/share/licenses/open-sesame-desktop/LICENSE
```

Each tarball is reproducible:

- entries are sorted by name;
- every entry is owned by root (numeric `0:0`);
- every entry carries `SOURCE_DATE_EPOCH`, which in CI is the tagged commit's time;
- gzip runs with `-n`, so no name or time stamp is stored.

`build-tarball.sh` fails if `target/helper` does not hold exactly one file of each helper artifact
type, or if `target/man` holds no page.

The tarballs feed the AUR `-bin` PKGBUILD. They can also be unpacked by hand onto any Linux
distribution.

## Self-hosted Repository Structure

```text
gh-pages/arch/
  x86_64/
    open-sesame-bin-<ver>-1-x86_64.pkg.tar.zst
    open-sesame-bin-<ver>-1-x86_64.pkg.tar.zst.sig
    open-sesame-desktop-bin-<ver>-1-x86_64.pkg.tar.zst
    open-sesame-desktop-bin-<ver>-1-x86_64.pkg.tar.zst.sig
    open-sesame.db
    open-sesame.db.tar.gz
    open-sesame.files
    open-sesame.files.tar.gz
  aarch64/
    (same structure)
```

`repo-add` generates `open-sesame.db` and `open-sesame.files`. GitHub Pages serves the site from a
tar artifact, where symlinks do not resolve, so the symlinks are replaced with copies before
deployment.

## Verification

### Package signature

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/ScopeCreep-zip/open-sesame/releases/latest | jq -r .tag_name | sed 's/^v//')
pacman-key --verify "open-sesame-bin-${VERSION}-1-x86_64.pkg.tar.zst.sig"
```

### SLSA build provenance

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/ScopeCreep-zip/open-sesame/releases/latest | jq -r .tag_name | sed 's/^v//')
gh attestation verify "open-sesame-v${VERSION}-x86_64.tar.gz" --owner ScopeCreep-zip
```

### Checksum

```bash
sha256sum -c SHA256SUMS.txt
```

### Build record

`open-sesame_<version>_<arch>_arch.buildinfo` is published and attested beside the tarballs and
packages. It records:

- the build's time;
- the `SOURCE_DATE_EPOCH` the files carry;
- the SHA-256 and size of every tarball and package;
- the `--version` of `rustc`, `cargo` and `makepkg`.
