# Packaging for New Distributions

This guide covers what a package of Open Sesame must provide on a distribution that is not yet
officially supported. For the existing packages, see [Debian](deb.md), [RPM](rpm.md),
[Arch](arch.md) and [Nix](nix.md).

## Common Requirements

Every package, on any distribution, must satisfy the following.

### Two-Package Split

Open Sesame ships as two logical packages:

- **open-sesame** (headless), with no GUI dependencies. It contains:
  - the `sesame` CLI;
  - the `sesame-daemon-profile`, `sesame-daemon-secrets`, `sesame-daemon-launcher` and
    `sesame-daemon-snippets` daemons, with their systemd user units;
  - the `sesame-storage-helper` and its system artifacts.
- **open-sesame-desktop**, which requires open-sesame. It contains:
  - the `sesame-daemon-wm`, `sesame-daemon-clipboard` and `sesame-daemon-input` daemons, with their
    user units;
  - dependencies on `libwayland-client`, `libxkbcommon`, `fontconfig` and `freetype`.

The tests in `crates/xtask/src/v1/package.rs` hold the deb and rpm manifests to this split. They
check that each daemon's executable, unit, target and preset ship in its own package and in no
other. The split itself is defined by `Daemon::desktop()` in `sesame-types`.

### What the Build Renders

Every file a package needs beyond the executables and `contrib/systemd/` is rendered by one
command:

```bash
cargo build --release --locked --package sesame-storage-helper
cargo xtask package-inputs --helper target/release/sesame-storage-helper
```

| Directory | Contents |
| --- | --- |
| `target/helper/` | The storage helper's socket and service, tmpfiles configuration, polkit actions, system preset and `product-identity.json`. The built helper renders them itself, under names derived from its `OPEN_SESAME_DOMAIN` |
| `target/man/` | `sesame.1.gz` and one page for each subcommand |
| `target/completions/` | bash, zsh, fish, elvish, PowerShell and Nushell |
| `target/package-scripts/` | The deb maintainer scripts and the rpm scriptlets |

The helper's unit names are fixed at build time, so a package must take them from `target/helper/`
and never write them by hand. `scripts/arch/build-tarball.sh` is the reference for a packager that
needs only a file tree: it lays out every file at its installed path.

### systemd User Services

All daemons run as systemd user services (`systemctl --user`). A package installs their unit files
to `/usr/lib/systemd/user/`. The services use:

- `Type=notify` with `sd_notify` readiness. The profile daemon uses `Type=notify-reload`.
- `WatchdogSec=3min`.
- `Restart=on-failure` with `RestartSec=5`.
- `Requires=` and `After=` on `open-sesame-profile.service`, which hosts the IPC bus and starts
  first.
- On the desktop target, `BindsTo=graphical-session.target` rather than `Requires=`, so the desktop
  services stop when the compositor exits unexpectedly.

The user presets go under `/usr/lib/systemd/user-preset/`, one per package, so the headless and
desktop packages never claim the same file.

### The Storage Helper

The storage helper is a system service activated by its socket, and it asks polkit for each right.
A package must:

- install the socket and service to `/usr/lib/systemd/system/`;
- install the tmpfiles configuration to `/usr/lib/tmpfiles.d/`;
- install the polkit actions to `/usr/share/polkit-1/actions/`;
- install the system preset to `/usr/lib/systemd/system-preset/`;
- depend on polkit;
- create the tmpfiles entries on install;
- leave enabling the socket to the distribution's convention. The preset enables it where presets
  apply (Fedora); Debian's packages enable it; Arch leaves it to the administrator.

`sesame init` needs the helper's socket.

### Lifecycle Scripts

Use the distribution's own systemd integration rather than hand-written `systemctl` calls:

- debhelper's user-unit fragments on Debian;
- the bodies of systemd's RPM macros (`systemd-update-helper`) on RPM distributions;
- pacman's systemd hooks on Arch.

A new format that needs install, upgrade or removal handling for the units should get its own
renderer in `crates/xtask/src/v1/package.rs`. That renderer must take the unit names from
`Daemon::unit`, `Daemon::target_of` and the helper's rendered files, and must be held by the same
tests.

### LimitMEMLOCK

The daemons keep secrets in `mlock`ed memory, so every unit sets `LimitMEMLOCK=64M`. Vault
operations fail if a package installs systemd overrides below that threshold, or if the
distribution sets a lower system-wide limit. The corresponding PAM limit is:

```text
# /etc/security/limits.d/open-sesame.conf
*  soft  memlock  65536
*  hard  memlock  65536
```

### Binary Paths

All executables install to `/usr/bin/`, which is the `ExecStart=` path every unit names.
Configuration lives under `~/.config/pds/`, following the XDG Base Directory specification.

### The Dynamic Loader and the glibc Floor

CI and a developer's machine build the executables with the flake's Rust toolchain. An executable
it links names the Nix store's dynamic loader and library directories, so two mise tasks run before
any packaging, in `ci:build` and in `build:deb`, `build:rpm` and `build:arch`:

- `cargo:patchelf` gives each executable the distribution's dynamic loader and removes its Nix
  library path.
- `cargo:glibc-floor` fails unless each executable names no Nix store path and requires no glibc
  symbol newer than the floor, `glibc_floor` in `.mise.toml`. The floor is the glibc of the oldest
  distribution a package is published for.

A new packaging format takes its executables after `ci:build`. A format for a distribution with an
older glibc than the floor lowers `glibc_floor` to that distribution's glibc, and the check then
names each executable that requires a newer symbol.

## Alpine Linux

### Static Linking and musl

Alpine uses musl libc, so Open Sesame compiles for the `x86_64-unknown-linux-musl` target. Points to
consider:

- **SQLCipher**: must be compiled against musl. Alpine's `sqlcipher` package provides this.
- **OpenSSL vs. rustls**: a build that uses OpenSSL for TLS links against Alpine's `openssl-dev`,
  which is musl-compatible. `rustls` avoids the system OpenSSL dependency entirely.
- **Static binary**: for maximum portability, build fully static binaries with
  `RUSTFLAGS='-C target-feature=+crt-static'`. The result runs on any Linux kernel that provides
  `mlock2` and Landlock.
- **No systemd**: Alpine uses OpenRC by default, so provide OpenRC init scripts in place of the
  systemd user services. The scripts must set the `MEMLOCK` ulimit and run the daemons as the
  logged-in user, not root. The storage helper's socket activation needs an OpenRC equivalent.

### APKBUILD

The APKBUILD follows the same two-package split, with `subpackages` for the desktop variant.
Alpine's Rust packaging infrastructure supports `cargo auditable build` for SBOM embedding.

## Flatpak: Not Applicable

Open Sesame integrates with the host system. The Flatpak sandbox model is incompatible with that
design:

1. **Wayland privileged protocols.** `sesame-daemon-wm` needs several privileged Wayland
   protocols:
   - toplevel info and management;
   - layer-shell;
   - keyboard-shortcut-inhibit;
   - `ext_background_effect_v1` (blur).

   Flatpak 1.16 and later route sandboxed clients through a Wayland socket tagged with a security
   context, so compositors can withhold these privileged globals.
2. **No systemd units.** Flatpak exports `.desktop` files and D-Bus services, but never installs
   systemd unit files. Open Sesame's lifecycle has no Flatpak equivalent: its targets, presets,
   `BindsTo=`, per-user restart on upgrade, and the storage helper's system socket.
3. **IPC in `XDG_RUNTIME_DIR`.** The `sesame` CLI talks to the daemons over Unix sockets in
   `XDG_RUNTIME_DIR`, which Flatpak remaps inside the sandbox. Every CLI call would then need
   `flatpak run --command=sesame`. That is unusable for a CLI-first tool unless host-side wrappers
   are added, and those wrappers bring back host packaging.

Open Sesame's relationship to Flatpak is that of a provider, not a tenant. A planned extension is
an implementation of `org.freedesktop.impl.portal.Secret`, backed by the secrets daemon. Sandboxed
Flatpak apps would then get per-app secrets from the vault through the XDG Secret portal. That
service would be a host-installed D-Bus service, shipped by the existing deb, rpm, pacman and nix
packages.

On immutable desktops (Fedora Silverblue/Kinoite), users can layer the RPM package with
`rpm-ostree install` from the DNF repository.

See [issue #34](https://github.com/ScopeCreep-zip/open-sesame/issues/34) for the full evaluation.

## Homebrew (macOS)

### When sesame-platform-macos Is Implemented

Open Sesame currently targets Linux with COSMIC/Wayland. The `sesame-platform-macos` crate exists
in the workspace, but the macOS platform is not yet functional. Once it is:

- **Formula structure**: a single formula covers the headless components. macOS needs no separate
  desktop package, because window management uses the native Accessibility APIs.
- **launchd**: `launchd` plist files installed to `~/Library/LaunchAgents/` replace the systemd
  user services.
- **Keychain integration**: the macOS keychain can serve as an auth backend, similar to the SSH
  agent. Where the Secure Enclave is available, its operations replace `mlock`-based secret
  memory.
- **Dependencies**: Homebrew provides `sqlcipher`. No Wayland dependencies are needed.

This section will be expanded when the macOS platform is functional.
