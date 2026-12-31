# Debian Packaging

Open Sesame ships as two `.deb` packages built with `cargo-deb`. The two-package model mirrors the
Nix split: a headless package for servers and containers, and a desktop package that adds the GUI
daemons for COSMIC/Wayland.

The packages take three kinds of input:

- the executables, built by `mise run ci:build`: the flake's Rust toolchain builds them, and the
  task gives them the distribution's dynamic loader and checks that they require no glibc symbol
  newer than Ubuntu 24.04's ([Distribution](distribution.md#build-then-package));
- the files `cargo xtask package-inputs --helper <built helper>` renders under `target/`;
- the units and presets committed under `contrib/systemd/`.

`package-inputs` renders:

- `target/helper/`: the storage helper's system units, tmpfiles configuration, polkit actions,
  system preset and identity manifest. The built helper renders these itself
  (`sesame-storage-helper render-linux-units`), so their names carry the identity it was built
  with.
- `target/man/`: a page for the command and for each subcommand, gzip-compressed.
- `target/completions/`: completions for bash, zsh, fish, elvish, PowerShell and Nushell.
- `target/package-scripts/deb/{headless,desktop}/`: each package's maintainer scripts.

An asset glob that matches nothing fails the package build. `cargo-deb` itself comes from the
flake, at the version `flake.lock` pins.

## Package Overview

### open-sesame (headless)

Defined in `crates/sesame-cli/Cargo.toml` under `[package.metadata.deb]`.

| Field | Value |
| --- | --- |
| Package name | `open-sesame` |
| Section | `utils` |
| Priority | `optional` |
| Depends | `libc6, libgcc-s1, libseccomp2, libssl3t64 \| libssl3, init-system-helpers (>= 1.66~), polkitd` |
| Recommends | `openssh-client, git-lfs` |
| Suggests | `open-sesame-desktop` |

`init-system-helpers` 1.66 provides `deb-systemd-invoke --user`, which the maintainer scripts
call. `polkitd` answers the storage helper's authorization checks. `libssl3t64` provides
`libcrypto.so.3`, which the SQLCipher stores of the secrets and launcher daemons link. The package
is named `libssl3` before Ubuntu 24.04 and Debian 13.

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

**Storage helper** (from `target/helper/`):

| File | Installed to |
| --- | --- |
| `<domain>.workspace-helper.socket` | `/usr/lib/systemd/system/` |
| `<domain>.workspace-helper.service` | `/usr/lib/systemd/system/` |
| tmpfiles configuration (`*.conf`) | `/usr/lib/tmpfiles.d/` |
| polkit actions (`*.policy`) | `/usr/share/polkit-1/actions/` |
| system preset (`90-<domain>.preset`, `enable <socket>`) | `/usr/lib/systemd/system-preset/` |
| `product-identity.json` | `/usr/share/open-sesame/` |

`<domain>` is the build's `OPEN_SESAME_DOMAIN`.

**Additional assets**:

- Man pages: `/usr/share/man/man1/*.1.gz`, one for `sesame` and one for each subcommand.
- Shell completions:
  - bash: `/usr/share/bash-completion/completions/sesame`
  - zsh: `/usr/share/zsh/vendor-completions/_sesame`
  - fish: `/usr/share/fish/vendor_completions.d/sesame.fish`
  - elvish: `/usr/share/elvish/lib/sesame.elv`
  - Nushell: `/usr/share/nushell/vendor/autoload/sesame.nu`
- Example config: `/usr/share/doc/open-sesame/config.example.toml`

### open-sesame-desktop

Defined in `crates/sesame-daemon-wm/Cargo.toml` under `[package.metadata.deb]`.

| Field | Value |
| --- | --- |
| Package name | `open-sesame-desktop` |
| Section | `utils` |
| Priority | `optional` |
| Depends | `open-sesame, libc6, libgcc-s1, libseccomp2, libssl3t64 \| libssl3, libxkbcommon0, libwayland-client0, libfontconfig1, libfreetype6, fonts-dejavu-core, init-system-helpers (>= 1.66~)` |
| Recommends | `xdg-utils, fontconfig` |
| Suggests | `cosmic-desktop` |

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

## Systemd Targets

### open-sesame-headless.target

```ini
[Unit]
Description=Open Sesame Headless Suite
Documentation=https://github.com/scopecreep-zip/open-sesame

[Install]
WantedBy=default.target
```

The headless target is wanted by `default.target`, so it starts at every user login whether or not
a graphical session exists. The four headless services declare `PartOf=open-sesame-headless.target`.

### open-sesame-desktop.target

```ini
[Unit]
Description=Open Sesame Desktop Suite
Documentation=https://github.com/scopecreep-zip/open-sesame
Requires=open-sesame-headless.target
BindsTo=graphical-session.target
After=open-sesame-headless.target graphical-session.target

[Install]
WantedBy=graphical-session.target
```

The desktop target requires the headless target, which provides the IPC bus and the secrets
infrastructure. It also declares `BindsTo=graphical-session.target`, because the desktop daemons
need the Wayland compositor.

`BindsTo=` is stronger than `Requires=`: when the graphical session stops unexpectedly, as in a
compositor crash, the desktop target stops too, and its services stop with it. The target is wanted
by `graphical-session.target`, so it starts only when a graphical session does.

## Service Hardening

The units in `contrib/systemd/` share these settings:

- `Type=notify` (the profile daemon uses `Type=notify-reload`), with `WatchdogSec=3min`.
- `Restart=on-failure` and `RestartSec=5`.
- `NoNewPrivileges=yes`.
- `LimitMEMLOCK=64M`, for `mlock`-backed protected allocations.
- `LimitCORE=0`, so no core dumps are written.
- A `MemoryMax` cap on each daemon.

The profile daemon hosts the IPC bus. Its unit also sets:

- `RestrictAddressFamilies=AF_UNIX` and `SystemCallArchitectures=native`.
- Owner-only (`0700`) configuration, cache and runtime directories
  (`ConfigurationDirectory=`, `CacheDirectory=`, `RuntimeDirectory=`).

No unit states a mount or network namespace setting: a user's service manager applies one in a
user namespace the user owns, where any process of the user attaches to the daemon
([Sandbox Model](../architecture/sandbox-model.md#systemd-unit-hardening)). With the storage
helper installed, the process each unit starts has the system's service manager run the daemon
with its namespaces in the initial user namespace
([Sandbox Model](../architecture/sandbox-model.md#a-daemon-as-a-service-of-the-systems-service-manager)).

## Maintainer Scripts

`cargo xtask package-inputs` renders the scripts from two sources. The user units each package
ships come from `Daemon::unit` and `Daemon::target_of`. The system units are the ones the built
helper rendered. No script names a unit by hand.

The scripts reuse the platform's own fragments. For user units these are debhelper's autoscripts,
composed as `dh_installsystemduser` composes them:

- `postinst-systemd-user-enable`
- `postinst-systemd-user-restart`
- `prerm-systemd-user-stop`
- `postrm-systemd-user`
- `postrm-systemd-user-reload-only`

For the helper's system units, `cargo-deb` inserts its port of `dh_installsystemd` at `#DEBHELPER#`
(`systemd-units = { enable = true, start = true, restart-after-upgrade = true }`).

### postinst

For each user unit, on `configure` and the `abort-*` actions:

- `deb-systemd-helper --user was-enabled` decides whether to enable it. A fresh install enables it.
  A unit the administrator disabled stays disabled, and only its state file is updated
  (`update-state`), so a purge can remove its symlinks.

Then `#DEBHELPER#` enables and starts the helper's socket and service. On an upgrade it restarts
them.

After that, when systemd is running and `DPKG_ROOT` is unset:

- `deb-systemd-invoke --user daemon-reload` reloads every user manager.
- `deb-systemd-invoke --user restart` restarts the package's units. A stopped unit starts only in a
  user manager where it is enabled.

The helper's units come first because a daemon's start asks the helper to run it. A daemon
restarted before the helper reaches the helper of the version being replaced, and its start job
fails. `deb-systemd-invoke` reports that failure as `Could not execute systemctl`.

A daemon that does not start for another reason is reported the same way: one is an installation the
new release needs set up again.

On a first install, the headless package also prints that first-time setup is `sesame init`, run as
the user. On an upgrade it prints that `sesame status`, run as each user, names any setup the release
needs. The script names no release: what an installation lacks is that installation's own state.

### prerm

On `remove` only, never on `upgrade`:

- `deb-systemd-invoke --user stop` stops the package's user units.
- `#DEBHELPER#` stops the helper's units.

### postrm

- On `remove`: `deb-systemd-invoke --user --no-dbus daemon-reload` reloads the user managers
  without waiting for them.
- On `purge`: `deb-systemd-helper --user purge` removes the units' enablement state.
- `#DEBHELPER#` reloads the system manager and, on purge, removes the helper's enablement state.

Each user's configuration in `~/.config/pds/` is never touched.

## Reproducibility

`cargo-deb` stamps every file in the package with `SOURCE_DATE_EPOCH`. In CI that is the tagged
commit's time (`git log -1 --format=%ct`), so rebuilding the same tag produces the same package.

The time the build actually ran goes into the build record (`cargo xtask build-info`). That is an
`open-sesame_<version>_<arch>_deb.buildinfo` file, published and attested beside the packages, with
the fields `deb-buildinfo(5)` defines:

- `Build-Date`: when the build ran.
- `Environment`: `SOURCE_DATE_EPOCH`.
- `Checksums-Sha256`: every package file.
- `Build-Tools`: the `--version` of `rustc`, `cargo` and `cargo deb`.
