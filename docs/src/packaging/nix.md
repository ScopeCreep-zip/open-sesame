# Nix Packaging

Open Sesame's Nix flake (`flake.nix`) produces two packages, an overlay, a Home Manager module, a
NixOS module, checks, and a development shell. It targets `x86_64-linux` and `aarch64-linux`.

## Flake Structure

The flake has three inputs:

- `nixpkgs` (`nixos-26.11`);
- `home-manager` (`release-26.11`), whose `nixpkgs` follows this flake's. Home Manager compares its
  release with nixpkgs' on every evaluation and warns where they differ, so both name the same
  release. The module check evaluates the module with it.
- `konductor`, whose `nixpkgs` and `home-manager` follow this flake's. The flake uses its
  `rust-overlay` for the toolchain that `rust-toolchain.toml` pins.

It exposes these outputs:

| Output | Description |
| --- | --- |
| `packages.<system>.open-sesame` | Headless package: CLI, 4 daemons, the storage helper |
| `packages.<system>.open-sesame-desktop` | Desktop package: 3 GUI daemons and the CLI with its desktop commands; propagates the headless package |
| `packages.<system>.default` | Alias for `open-sesame-desktop` |
| `overlays.default` | Nixpkgs overlay adding both packages |
| `homeModules.default` | The user units and configuration (`programs.open-sesame`) |
| `nixosModules.default` | The storage helper, the system policy and every user's headless daemons (`services.open-sesame`) |
| `checks.<system>.{user-config,home-manager-module,nixos-module,nixos-module-vm}` | Module and configuration checks (`nix flake check`) |
| `checks.<system>.lifecycle` | The lifecycle validation of the packages' executables in virtual machines (`nix flake check`, `mise run test:lifecycle:vm`) |
| `devShells.<system>.default` | Rust toolchain, native dependencies, packaging tools (`cargo-deb`, `cargo-generate-rpm`, `shellcheck`) |

## Shared Inputs (`nix/common.nix`)

Both packages share these inputs:

- **Toolchain**: `rust-toolchain.toml`'s `[toolchain]` table, through `rust-bin.fromRustupToolchain`.
  This is the single toolchain pin.
- **Source**: a `lib.fileset` union of:
  - `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `config.example.toml`;
  - `.cargo/`, `contrib/`, `crates/`.

  Every workspace member lives under `crates/`, and Cargo resolves the whole lock from their
  manifests even when a package builds only some of them. Documentation, scripts and CI
  configuration are excluded.
- **`cargoLock.outputHashes`**: one SRI `sha256` per git source in `Cargo.lock`. `importCargoLock`
  fetches each as a fixed-output derivation. Evaluation fails if a hash has no git dependency
  behind it, or if a git dependency has no hash. Changing a pinned revision in `Cargo.toml`
  changes its hash here.

Both packages set `dontCargoUseSystemLibs = true`, so they build the same sources as the deb, rpm
and Arch packages:

- rusqlite's bundled SQLCipher;
- git2's vendored libgit2;
- OpenSSL.

nixpkgs' `cargoUseSystemLibs` hook would link nixpkgs' `sqlcipher` instead, and its system calls
differ: it calls `fdatasync` where the bundled build calls `fsync`.

## Headless Package (`nix/package.nix`)

The headless package builds six binary crates with `--no-default-features`, which disables every
desktop code path. It also builds the repository tool, `xtask`:

| Crate | Binary |
| --- | --- |
| `sesame-cli` | `sesame` |
| `sesame-daemon-profile` | `sesame-daemon-profile` |
| `sesame-daemon-secrets` | `sesame-daemon-secrets` |
| `sesame-daemon-launcher` | `sesame-daemon-launcher` |
| `sesame-daemon-snippets` | `sesame-daemon-snippets` |
| `sesame-storage-helper` | `sesame-storage-helper` |

The install phase writes:

- the six binaries and `config.example.toml`;
- the headless user units: the target and the four services;
- the user preset that enables them, `90-open-sesame.preset`, to `lib/systemd/user-preset`. The
  deb, rpm and Arch packages apply the same preset with `systemctl --global preset`;
- the storage helper's artifacts. The built helper renders them (`render-linux-units`), under
  names derived from the identity it was built with:
  - socket and service → `lib/systemd/system`;
  - tmpfiles configuration → `lib/tmpfiles.d`;
  - polkit actions → `share/polkit-1/actions`;
  - `product-identity.json` → `share/open-sesame`.

  The phase fails unless the helper rendered `<domain>.workspace-helper.socket`.
- each unit's `ExecStart=/usr/bin/…`, rewritten to `$out/bin/…` (`substituteInPlace --replace-fail`,
  so a unit that does not name `/usr/bin/` fails the build);
- every man page and the completions, rendered by `xtask man` and `xtask completions` from this
  build of the command line. They are installed with `installManPage` and `installShellCompletion`
  (bash, fish, Nushell, zsh), and elvish goes to `share/elvish/lib`.

The helper and `xtask` run at build time, under the host's emulator in a cross build. The package
asserts that an emulator is available (`emulatorAvailable`).

### Product identity

`productIdentity ? null` takes `{ teamId, domain }`. When it is given, the build exports:

- `OPEN_SESAME_TEAM_ID`;
- `OPEN_SESAME_DOMAIN`;
- `OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY=1`.

With these set, the build refuses to fall back to the development identity. Without it, the build
is the explicitly marked development identity (`zip.scopecreep.open-sesame`):

```nix
open-sesame.override { productIdentity = { teamId = "…"; domain = "com.example.sesame"; }; }
```

The modules read three `passthru` attributes:

- `helperSocketUnit` names the helper's socket.
- `userUnits` lists the user units.
- `userPreset` names the user preset.

The desktop package installs `90-open-sesame-desktop.preset` the same way.

## Desktop Package (`nix/package-desktop.nix`)

The desktop package builds four binary crates with default features, so desktop is enabled:

| Crate | Binary |
| --- | --- |
| `sesame-cli` | `sesame` (with its desktop commands) |
| `sesame-daemon-wm` | `sesame-daemon-wm` |
| `sesame-daemon-clipboard` | `sesame-daemon-clipboard` |
| `sesame-daemon-input` | `sesame-daemon-input` |

Build inputs beyond the headless set:

- **buildInputs**: adds `fontconfig`, `wayland`, `wayland-protocols`, `libxkbcommon`.
- **propagatedBuildInputs**: `open-sesame`, the headless package, so the headless binaries are on
  `PATH` too.

The install phase writes:

- the binaries;
- the desktop user units (the target plus the wm, clipboard and input services), with `ExecStart`
  rewritten;
- the man pages and completions of the command line with its desktop commands.

The window manager and clipboard daemons load `libwayland-client` by its soname with `dlopen(3)`,
so `postFixup` adds its directory to their `RUNPATH`.

The tests cover every crate except those the build sandbox cannot run, which the workspace gates
run. `nix/common.nix` lists them once (`testsOutsideTheSandbox`), each with why, and both packages
take their test flags from it, the headless package for its own crates:

- `sesame-arch-tests` and `xtask` read repository files (`docs/`, `scripts/`, `aur/`, `.github/`)
  that the package's source excludes.

Custody runs in the sandbox. The sandbox's `/` belongs to the overflow uid of its user namespace,
and its passwd names the build directory, `TMPDIR`, as the build user's home. Custody's user policy
judges owners from that home down, so a directory under `TMPDIR` is accepted.

The tests run with `--no-fail-fast`, so a failed check reports every failure.

## Home Manager Module

The Home Manager module is available at `homeModules.default`, the output name `nix flake check`
recognizes for Home Manager modules. It configures Open Sesame declaratively under
`programs.open-sesame`.

### Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enable` | `bool` | `false` | Enable the Open Sesame desktop suite |
| `headless` | `bool` | `false` | Headless mode: only the profile, secrets, launcher and snippets daemons, with no GUI daemons and no graphical-session dependency |
| `package` | `package` | `if headless then open-sesame else open-sesame-desktop` | The package installed into the profile |
| `settings` | TOML attrset | `{}` | WM key bindings and settings for the default profile |
| `profiles` | `attrsOf (tomlFormat.type)` | `{}` | Additional profile configuration keyed by trust profile name |
| `logLevel` | enum | `"info"` | `RUST_LOG` level for all daemons. One of: `error`, `warn`, `info`, `debug`, `trace` |

### Installed Packages

The module adds `package` and `git-lfs` to `home.packages`. `sesame workspace` runs `git-lfs` as the
content filter of repositories that store files with it, and finds it on `PATH`.

### Generated Configuration

When `settings` or `profiles` is non-empty, the module generates `~/.config/pds/config.toml` (via
`xdg.configFile."pds/config.toml"`) with `config_version = 3`. `settings` populates
`profiles.default.wm`, and `profiles` defines additional trust profiles with launch profiles and
vault configuration.

### Systemd Units

The module installs the packages' own units, taking their names from each package's
`passthru.userUnits`:

- from `open-sesame`: the headless target and the profile, secrets, launcher and snippets services;
- from `open-sesame-desktop`, unless `headless` is set: the desktop target and the wm, clipboard
  and input services.

These are the units in `contrib/systemd`, with `ExecStart` patched to the store path. They are the
same units that:

- the `.deb`, `.rpm` and Arch packages ship;
- `tests/protocol_validation.sh` runs every daemon under;
- CI installs in its systemd containers.

Every directive is the unit's own; the module writes none. That covers `NoNewPrivileges`,
`RestrictAddressFamilies`, `SystemCallArchitectures`, the `*Directory=` settings, the limits and
`Type`.

The unit files are linked into `~/.config/systemd/user`, where Home Manager links the units it
generates. Next to them go the links `systemctl enable` would create from their `[Install]`
sections:

| Link | Unit |
| --- | --- |
| `default.target.wants/` | `open-sesame-headless.target` |
| `open-sesame-headless.target.wants/` | the four headless services |
| `graphical-session.target.wants/` | `open-sesame-desktop.target` (desktop mode) |
| `open-sesame-desktop.target.wants/` | the three desktop services (desktop mode) |

sd-switch starts and restarts them on activation, as it does Home Manager's own units.

`logLevel` is a drop-in, `<unit>.d/50-log-level.conf`, that sets `Environment=RUST_LOG=<level>`
over the unit's own `RUST_LOG=info`.

The flake's `checks.<system>.home-manager-module` (`nix/home-manager-check.nix`) evaluates the module
through `homeManagerConfiguration`, in both desktop and headless mode. It runs under
`nix flake check`, `mise run test:nix`, and the Test workflow's `nix` job. It fails if the module:

- generates an `open-sesame` unit of its own;
- links anything that is not a unit file of the mode's packages;
- leaves a shipped unit unlinked;
- enables a unit for a target other than its `[Install] WantedBy=`;
- omits a service's `logLevel` drop-in;
- does not install `git-lfs`.

### tmpfiles.d Rules

The profile daemon's unit declares `ConfigurationDirectory=pds`, `CacheDirectory=open-sesame` and
`RuntimeDirectory=pds`. The module creates the three directories owner-only, as the daemons keep
them, so they are there before the first daemon starts:

```text
d %t/pds 0700 - - -
d ${config.xdg.configHome}/pds 0700 - - -
d ${config.xdg.cacheHome}/open-sesame 0700 - - -
```

In desktop mode, one more rule creates fontconfig's cache, so the window manager caches fonts:

```text
d ${config.xdg.cacheHome}/fontconfig 0755 - - -
```

### SSH Agent Integration

The module sets `systemd.user.sessionVariables.SSH_AUTH_SOCK = "${HOME}/.ssh/agent.sock"`, which
gives systemd user services a stable socket path. The profile daemon's and window manager's units
also load `EnvironmentFile=-%E/pds/ssh-agent.env`; the leading `-` makes the file optional.

## NixOS Module

The storage helper is a system service, and the system policy is a root-owned file; a user's Home
Manager can install neither. On NixOS, `nixosModules.default` installs the package and its units,
runs the helper, writes the policy and, with `userDaemons.enable`, runs the headless daemons for
every user:

```nix
{
  imports = [ open-sesame.nixosModules.default ];
  services.open-sesame = {
    enable = true;
    userDaemons.enable = true;
    policy.global.audit.custody = "require";
  };
}
```

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `services.open-sesame.enable` | `bool` | `false` | Install the package, its units and the system policy |
| `services.open-sesame.package` | `package` | `open-sesame` | The headless package, which ships the helper and the user units |
| `services.open-sesame.storageHelper.enable` | `bool` | `true` | Run the storage helper. Without it each account keeps its own audit checkpoints |
| `services.open-sesame.policy` | TOML attrset | `{}` | `/etc/pds/policy.toml`, the configuration layer no user file overrides |
| `services.open-sesame.userDaemons.enable` | `bool` | `false` | Enable the headless user units for every user; requires `enable` |

When `enable` is set, the module:

- adds the package and `git-lfs`, the content filter `sesame workspace` runs, to
  `environment.systemPackages`. NixOS links the package's `share/polkit-1/actions` into the system
  profile, where the polkit module reads it.
- adds the package to `systemd.packages`, which installs its socket, its service and its user
  units. This follows nixpkgs' tailscale module.
- writes a non-empty `policy` as `environment.etc."pds/policy.toml"` with `mode = "0644"`. The
  policy is read only as root's regular file in root's directory, and `environment.etc` copies an
  entry that states a mode and links one that does not (`nixos/modules/system/etc/setup-etc.pl`).

When `storageHelper.enable` is also set, the module:

- sets `security.polkit.enable = true`. The helper asks polkit for each right.
- adds the package to `systemd.tmpfiles.packages`, which installs its tmpfiles configuration.
- sets `systemd.sockets.<helper socket>.wantedBy = [ "sockets.target" ]`, so the socket starts at
  boot. NixOS does not read a package's own `.wants` links (`nixos/lib/systemd-lib.nix`).

With the helper installed, `sesame init` enrolls the account's audit history in it and takes no
other custodian. The helper asks polkit for the audit enrollment action,
`<domain>.audit.enroll`, about the process that asked, on every enrollment. The package ships that
action granted (`yes`) for every session class, so an account enrolls its own history from an SSH
login or a lingering user manager with no administrator and no password. An enrollment acts on the
asking uid's own record: the helper takes the owner from the connection's kernel credentials,
stores the history under that uid, and keeps at most 256 for one account. The package's two rights
over the workspace storage require an administrator.

The package ships no polkit rule and the module writes none: polkit reserves rules to the host's
administrator. A host that restricts enrollment states it in a rule of its own, which polkit
consults before the action's default:

```nix
{
  security.polkit.extraConfig = ''
    polkit.addRule(function(action, subject) {
      if (action.id == "zip.scopecreep.open-sesame.audit.enroll" && !subject.isInGroup("operators")) {
        return polkit.Result.AUTH_ADMIN;
      }
    });
  '';
}
```

The action's id is the package's `passthru.auditEnrollmentAction`.

With the helper installed and `userDaemons.enable` set, each headless daemon is a service of the
system's service manager under its user: the process a user's unit starts asks the helper for it
([Sandbox Model](../architecture/sandbox-model.md#a-daemon-as-a-service-of-the-systems-service-manager)).
The helper asks polkit for the service action, `<domain>.service.run`
(`passthru.serviceRunAction`), on every run, and the package ships it granted as it ships the
enrollment action: the service is one of the package's own daemons under the uid that asks. A rule
of the host's that refuses it leaves the daemons with the user's service manager.
`passthru.grantedActions` names the two actions granted without an administrator. The helper runs
the executables beside its own, so the desktop daemons of a Home Manager installation, which are
another store path, run under the user's service manager.

With `storageHelper.enable = false` the helper's socket is never bound, `sesame init` records each
account's own custody of its audit checkpoints, and `sesame status --doctor audit` warns
([Audit Chain](../observability/audit-chain.md)). A policy of `global.audit.custody = "require"`
refuses that.

`systemd.packages` also installs the package's user units into `/etc/systemd/user` for every user.
When `userDaemons.enable` is set, the module enables them there:

- Each unit gets a `systemd.user.units` entry with empty text and the `wantedBy` its `[Install]`
  section names. The entry generates the `.wants` link and an empty `overrides.conf`, so every
  directive is the unit's own. A `systemd.user.services` entry is not used because it writes `PATH`,
  `LOCALE_ARCHIVE` and `TZDIR` into that drop-in.
- `systemd.user.tmpfiles.rules` creates `%t/pds`, `%h/.config/pds` and `%C/open-sesame` at `0700`
  for each user. tmpfiles.d has no
  specifier for the configuration directory, so `%h/.config` stands for the units' `%E`. The two
  are equal while `XDG_CONFIG_HOME` is unset in the user manager.
- `systemd.services."user@".serviceConfig.LimitMEMLOCK = "64M"` raises the locked-memory limit of
  each user's manager. A user unit's `LimitMEMLOCK=` is granted by that manager, which is
  unprivileged and gives a unit no more than its own hard limit. systemd starts it under
  `DefaultLimitMEMLOCK`, 8M, so without this each daemon runs with 8M whatever its unit states.
  64M is the `LimitMEMLOCK=` of the package's user units and the default of `[global.memory]
  locked`. A `policy` whose `global.memory.locked` or `require_locked` is greater needs this
  option raised to match: a daemon below `require_locked` refuses to start.

Home Manager cannot raise that limit: it is a setting of the system's `user@.service`. Under the
Home Manager module alone, each daemon holds the limit of the user's manager, and logs at start
the limit it asked for and the limits it holds.

`switch-to-configuration` restarts changed user units in every running user manager, so an upgrade
restarts the daemons. A user who runs the Home Manager module as well links the same units in
`~/.config/systemd/user`, which take precedence.

`checks.<system>.nixos-module` (`nix/nixos-module-check.nix`) evaluates the module in a minimal
container system with the helper and the user daemons enabled. Evaluation asserts that:

- `sockets.target` wants the package's socket unit;
- the package is both a systemd package and a tmpfiles package of the system;
- polkit is enabled;
- the user tmpfiles rules create the three directories;
- a policy that is set is root's `0644` file and states the configured floor, and an empty policy
  writes no file;
- with the helper disabled, the package's units are still installed, the helper's socket is not
  wanted and its tmpfiles are not applied;
- the module writes no polkit rule for the package.

A build step then checks the package and the generated `/etc/systemd/user`:

- the socket unit is a file of the package;
- the package ships exactly one system service, and its `ExecStart` is the package's
  `bin/sesame-storage-helper` in the store, not `/usr`;
- the tmpfiles configuration and polkit actions exist, the audit enrollment action and the service
  action are granted for every session class, and no other action of the package is granted
  without an administrator;
- each user unit is the package's file, its drop-in from the module is empty, and it is wanted by
  exactly the targets its `[Install]` section names;
- the enabled user units are the units `90-open-sesame.preset` enables.

`checks.<system>.nixos-module-vm` (`nix/nixos-module-test.nix`) boots NixOS virtual machines with a
lingering user: the kernel's defaults, no user namespaces, no `io_uring`, floors on the unit and
process protections that the services of the system's service manager meet, no storage helper, a
Secret Service in the session, a host rule that refuses the package's granted actions, no storage
helper under a policy that requires one, and no storage helper under a unit floor, which no user
unit meets and under which no daemon starts. On each of the others it checks the running system:

- the helper's socket listens where the helper is enabled and is not bound where it is not;
- the user manager starts the target and every service;
- each service's `Environment=` is the one its unit file states;
- each service's process holds the hard locked-memory limit its unit states;
- the three directories belong to the user with mode `0700`;
- every daemon reports the process state the machine sets, and the doctor's verdicts match it;
- `audit.custody` reports the holder, the witness and the floor the machine sets;
- `platform.credential_store` reports `store=none` where the session has no Secret Service and the
  store where gnome-keyring runs in it, as `info` on both;
- the launcher's confinement is `info`, every value is `key=value` fields, and every check has a
  description;
- `memory.lock_limit` passes at the locked memory the configuration asks for by default.

On each machine the whole `sesame status --doctor --output json` report, each check that does not
pass, and the user's journal are printed to the test log.

On the machine with gnome-keyring it runs `sesame init` and `sesame keyring enroll`, and checks
that `sesame keyring status --json` reports the vault's factor ready with its key present. It then
runs `sesame secret set` under `LimitMEMLOCK=0` and checks that the command reports that the
locked-memory limit has no room and exits, where a process the limit killed by signal would not,
and that the same command under the user manager's limit stores the secret.

On the machine without the helper it runs `sesame init` and then checks that:

- the audit trust is recorded from the account's own custody;
- journald filed the witnessed checkpoints from the user's uid, in a journal file root owns;
- `sesame audit verify` reads them back and holds the log to them;
- with the last checkpoint removed from the account's own journal, `sesame audit verify` and
  `sesame audit recover` both report the history rolled back, and the restarted profile daemon
  leaves the log unchanged.

On the machine whose policy requires the helper it checks that the policy is root's regular `0644`
file, that every daemon starts under it, and that `sesame init` refuses at its audit step naming
the policy file, with no trust or key written.

It needs the `kvm` system feature.

`checks.<system>.lifecycle` (`nix/lifecycle-test.nix`) runs the lifecycle validation,
`tests/protocol_validation.sh`, in two NixOS virtual machines against the packages' own
executables. Neither machine has the storage helper, so the account keeps its own audit
checkpoints and the machine's journal records them.

| Machine | Executables | Mode |
| --- | --- | --- |
| `headless` | The headless package's | Headless: the four headless daemons |
| `desktop` | Both packages' | Desktop with clipboard capture, against sway on its headless backend in the user's session |

Each run is the whole lifecycle: first-run `sesame init`, every daemon's request, vault lock and
unlock, profile activation, recovery from a rejected configuration, sandbox containment and
shutdown. The harness's output, every `PASS` and `FAIL` line, is printed to the test log, and a
failed run ends with each daemon's journal. `mise run test:lifecycle:vm` builds this check alone.
It needs the `kvm` system feature.

## Cachix Binary Cache

The flake declares a Cachix binary cache in its `nixConfig`:

```nix
nixConfig = {
  extra-substituters = [ "https://scopecreep-zip.cachix.org" ];
  extra-trusted-public-keys = [
    "scopecreep-zip.cachix.org-1:LPiVDsYXJvgljVfZPN43zBWB7ZCGFr2jZ/lBinnPGvU="
  ];
};
```

Users who pass `--accept-flake-config`, or who already trust the substituter, pull pre-built
binaries for both `x86_64-linux` and `aarch64-linux`.

CI pushes to the Cachix cache on every release, through the `nix.yml` workflow, using
`cachix/cachix-action@v17` with the `SCOPE_CREEP_CACHIX_PRIVATE_KEY` secret. The same workflow
runs on pull requests to warm the cache; without the secret it only builds and pushes nothing.

The release's deb and rpm jobs also use this cache for the devshell's packaging tools.

## preCheck

Both packages set `HOME` to a temporary directory in `preCheck`. Tests that create configuration
or runtime directories then write to that temporary home, not into the build sandbox.

The desktop package's `preCheck` also sets:

- `FONTCONFIG_FILE` to a DejaVu-only fonts configuration, for the window manager's text-shaping
  tests;
- `LD_LIBRARY_PATH` to `wayland`'s library directory, for the platform crate's `dlopen`.
