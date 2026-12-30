# Open Sesame

An Alt+Tab replacement, application launcher, and secret manager for Linux.

<div align="center">

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/ScopeCreep-zip/open-sesame)](https://github.com/ScopeCreep-zip/open-sesame/releases)
[![CI](https://github.com/ScopeCreep-zip/open-sesame/actions/workflows/test.yml/badge.svg)](https://github.com/ScopeCreep-zip/open-sesame/actions/workflows/test.yml)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)

[Quick Start](#quick-start) · [Features](#features) · [How It Works](#how-it-works) ·
[Usage](#usage) · [Configuration](#configuration) · [Architecture](#architecture)

</div>

![Open Sesame Screenshot](docs/src/open-sesame-screenshot.png)

Open Sesame replaces your Alt+Tab with a window switcher that shows letter hints on every window.
Tap `Alt+Tab` to quick-switch to your previous window, or hold it to see all your windows and type a
letter to jump directly. `Alt+Shift+Tab` cycles backward. `Alt+Space` opens the full launcher
overlay where you can also fuzzy-search and launch applications. All key combos are configurable.

Each window can be bound to a letter in your config. If the app is already open, that letter focuses
it. If it's not running, it launches it. Every window of an app shares its letter: typing it narrows
the switcher to that app's windows, most recent first, and Alt+Tab keeps cycling within them. You
configure which apps map to which letters, what command to run if the app isn't open, and optionally
which secrets and environment variables to inject at launch time.

Beyond window switching, Open Sesame manages encrypted secret vaults with per-profile trust
boundaries, per-profile clipboard history, and per-profile text snippets. Secrets can be injected
into any command as environment variables (`sesame env -p work -- aws s3 ls`) or exported in shell,
dotenv, or JSON format. Vault unlock supports passwords, SSH agent keys, or both with configurable
auth policies.

Everything is scoped to trust profiles. A "work" profile has its own vault, its own secrets, its own
clipboard history, its own frecency ranking, and its own launch configurations -- completely
separate from "personal" or "default". Profiles activate based on context (WiFi network, connected
hardware) or manually.

The system runs as seven cooperating daemons under systemd, each in a Noise-encrypted session with
one hub (the profile daemon), and, where it is installed, a privileged storage helper that holds the
audit log's custody and the managed workspace storage, asking polkit for every right. Each daemon is
sandboxed with Landlock filesystem restrictions and seccomp syscall filtering. All key material
lives in page-aligned secure memory with guard pages and canary verification -- on Linux 5.14+,
secret pages use `memfd_secret(2)` and are removed from the kernel direct map entirely. The whole
thing is controlled through one CLI: `sesame`.

## Two packages

**`open-sesame`** -- headless core

> `sesame` CLI, sesame-daemon-profile, sesame-daemon-secrets, sesame-daemon-launcher,
> sesame-daemon-snippets, and the sesame-storage-helper system service (socket-activated, authorized
> through polkit)
>
> Runs anywhere with systemd: desktops, servers, containers, VMs.

**`open-sesame-desktop`** -- GUI layer (depends on `open-sesame`)

> sesame-daemon-wm, sesame-daemon-clipboard, sesame-daemon-input
>
> Requires a COSMIC or Wayland desktop.

Install `open-sesame-desktop` and it pulls in `open-sesame` automatically. On a server or in a
container, install just `open-sesame` for encrypted secrets and application launching without any
GUI dependencies.

---

## Quick Start

### APT (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame open-sesame-desktop
```

### DNF (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
sudo tee /etc/yum.repos.d/open-sesame.repo << 'EOF'
[open-sesame]
name=Open Sesame RPMs (GitHub Pages)
baseurl=https://scopecreep-zip.github.io/open-sesame/repo/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
EOF
sudo dnf install -y open-sesame open-sesame-desktop
```

For headless servers, containers, and VMs, install `open-sesame` without `open-sesame-desktop`.

The packages enable and start the storage helper's socket. Run `sesame init` to create your
configuration, record the installation's identity, enroll the signed audit log in the storage
helper's custody (polkit asks for an administrator), start the daemons, and set a master password
for your first vault:

```bash
sesame init
```

An install without the storage helper (Home Manager, `cargo install`, a development build) runs the
same way: the account keeps its own audit checkpoints, each also sent to the system journal where
the journal keeps persistent storage, and `sesame status --doctor audit` says so.
`[global.audit] custody` states what is accepted (`prefer`, `witnessed`, `require`); see
[Audit Chain](docs/src/observability/audit-chain.md).

```bash
sesame status
```

Press `Alt+Tab` to switch windows. Press `Alt+Space` to open the launcher overlay. Configure your
key bindings in `~/.config/pds/config.toml` (see [Configuration](#configuration) below).

---

## Features

<table>
<tr>
<td width="50%" valign="top">

### Window Switching

- Full Alt+Tab replacement with MRU forward and backward
- Letter hints on every window (Vimium-style)
- Quick-switch on fast tap, full overlay on hold
- Focus-or-launch: type a letter to focus or start an app
- Arrow key navigation as an alternative to letters
- App families: a letter narrows to that app's windows, Alt+Tab cycles within them
- `/` searches open windows and installed apps by name in one ranking, an open app reached as its
  window, the top match completed in the input line; Enter commits, Ctrl+Enter launches the app
  again (a new window where the app opens one), and an app chosen for a query ranks first for it
  next time
- `?` shows every assigned key, open or not; `??` the help, each command with its CLI twin
- Configurable key combos, delays, colors, and theming
- Native Wayland layer-shell overlay with COSMIC theming
- Sub-200ms activation with staged commit model

### Encrypted Vaults

- Per-profile SQLCipher-encrypted databases (AES-256-CBC + HMAC-SHA512)
- Multi-factor unlock: password (Argon2id), SSH agent (Ed25519/RSA), or both
- Auth policies: `any` (either factor), `all` (every factor required), or threshold
- Secrets injected as environment variables at launch time
- Export as shell eval, dotenv, or JSON
- Page-aligned secure memory with guard pages, canary, and `memfd_secret(2)` -- keys invisible to
  `/proc/pid/mem` and ptrace
- Rate-limited unlock attempts to prevent brute-force
- Signed, hash-chained audit log (BLAKE3 or SHA-256) whose checkpoints a custodian apart from its
  writer holds

</td>
<td width="50%" valign="top">

### Application Launcher

- Search by name, program, keywords, and generic name: exact, prefix, substring, fuzzy, and
  typo-tolerant matches, accent- and case-insensitive, ranked by frecency and past choices
- Automatic desktop entry discovery from XDG directories
- Secret and environment variable injection at launch time
- Nix devshell wrapping via composable launch profiles
- systemd-scoped child processes survive launcher restarts
- Cross-profile composable launch tags (`work:corp`)

### Also Included

- **Clipboard** -- Per-profile history with sensitivity labels, served over the bus (desktop)
- **Input** -- The owner of input layers, hotkeys, macros, and remapping; none is configurable yet,
  so it opens no input device and reads no keystroke (desktop)
- **Snippets** -- Text expansion triggers scoped to trust profiles
- **Workspaces** -- Canonical lowercase paths (`/workspace/<user>/<server>/<org>/<repo>`), git-aware
  cloning, profile linking, shell injection
- **Audit** -- Signed hash chain whose checkpoints the storage helper keeps under its own key, or
  the account keeps with the system journal as witness where no helper is installed;
  `sesame audit verify` detects modifications, deletions, reorderings, and truncation, and states
  what the custody in use does not detect
- **Profiles** -- Trust boundaries that scope everything above -- secrets, clipboard, frecency,
  snippets, audit, launch configs

### Platform

- Two-package split with automatic systemd user service lifecycle
- COSMIC keybinding integration via `sesame setup-keybinding`
- Nix flake with overlay, home-manager module (`headless` option), and
  [Cachix binary cache](https://app.cachix.org/cache/scopecreep-zip)
- GPG-signed APT, DNF, and pacman repositories with SLSA build provenance attestations
- Landlock + seccomp sandbox per daemon, systemd hardening directives
- macOS and Windows platform crates scaffolded for future support

</td>
</tr>
</table>

---

## How It Works

<table>
<tr>
<td width="50%" valign="top">

### Alt+Tab (Switcher Mode)

Works like traditional Alt+Tab but with letter hints visible for instant selection.

**Tap** -- instantly switch to your previous window. If you release Alt within 250ms (configurable),
the overlay never appears and the switch is committed.

**Hold** -- the overlay fades in after 150ms (configurable) showing all windows with hints. Type a
letter to narrow to that app's windows, then keep pressing Tab (or the letter, or the arrows) to
cycle within them. Release Alt to commit the selection.

**Alt+Shift+Tab** -- cycle backward through the MRU stack.

</td>
<td width="50%" valign="top">

### Alt+Space (Launcher Mode)

Alt+Tab with an input line naming its commands: the same dwell, quick-switch, and release. Held,
type a letter to narrow to that app's windows; Space, Tab, or the letter again cycles within them;
release commits. `/` (search) or `?` (every assigned key, `??` the help) pressed while held disarm
the release commit: let go, and the card persists, a letter then going straight to its app: focused
when open, launched when not, with your configured secrets, env vars, and optionally inside a Nix
devshell.

Each desktop role has a key following your default application (`t` terminal, `w` web browser, `n`
files, `x` text editor, ...), other apps take the first free letter of their name in the order they
open, and `config.toml` can rebind any key. Every window's badge shows every key that selects it
(see [Hint Assignment](docs/src/desktop/hints.md)). If the app isn't running, the key launches it.
Tags compose environment from multiple launch profiles, even across trust profile boundaries.

</td>
</tr>
</table>

### Overlay Keyboard Shortcuts

| Key | Action |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Letter key | Narrow to that app's windows at the most recent one, or stage its launch when none is open; with the launcher released, go straight to the app |
| Ctrl+letter | Go straight to that app, from a search too |
| Same letter, Tab, Space, Down | Next window (within the narrowed app) |
| Shift+Tab, Up | Previous window (within the narrowed app); Up on an empty search recalls an earlier one |
| `/` | Search windows and apps by name |
| `?`, then `?` again | Every assigned key, then the help |
| Backspace | Widen back to every window; step back out of `?`, help, or an empty search |
| Enter | Commit the selection or the staged launch |
| Ctrl+Enter | Launch the selected app again: browsers and terminals open a new window, single-instance apps come forward |
| Shift+Delete | Forget a search's learned choice |
| Escape | Clear the search, else cancel and return to origin window |
| Alt release | Commit the selection or the staged launch (the launcher: only when a key or move chose it) |

Both timing parameters (overlay delay, quick-switch threshold) are configurable per profile. See the
[WM configuration](#configuration) section below.

---

## Installation

<details>
<summary><b>🔹 APT Repository (recommended for Pop!_OS / Ubuntu)</b></summary>

Add the GPG key:

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
```

Add the repository:

```bash
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" | sudo tee /etc/apt/sources.list.d/open-sesame.list
```

Install desktop (full suite):

```bash
sudo apt update && sudo apt install -y open-sesame open-sesame-desktop
```

Or install headless only (servers, containers, VMs):

```bash
sudo apt update && sudo apt install -y open-sesame
```

Initialize:

```bash
sesame init
```

The `open-sesame` package installs 5 binaries and systemd user services under
`open-sesame-headless.target`. The `open-sesame-desktop` package adds 3 GUI daemons under
`open-sesame-desktop.target` with `BindsTo=graphical-session.target`. Package postinst scripts
handle `systemctl --global enable` and per-user service activation automatically.

</details>

<details>
<summary><b>🔹 DNF Repository (Fedora / RHEL)</b></summary>

Import the GPG key:

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
```

Add the repository:

```bash
sudo tee /etc/yum.repos.d/open-sesame.repo << 'EOF'
[open-sesame]
name=Open Sesame RPMs (GitHub Pages)
baseurl=https://scopecreep-zip.github.io/open-sesame/repo/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
EOF
```

Install desktop (full suite):

```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

Or install headless only (servers, containers, VMs):

```bash
sudo dnf install -y open-sesame
```

Initialize:

```bash
sesame init
```

The `open-sesame` package installs 5 binaries and systemd user services under
`open-sesame-headless.target`. The `open-sesame-desktop` package adds 3 GUI daemons under
`open-sesame-desktop.target` (BindsTo `graphical-session.target`). Scriptlets call
`systemd-update-helper` for preset-based enablement and per-user service activation automatically.

</details>

<details>
<summary><b>🔹 AUR (Arch Linux)</b></summary>

Install from the AUR with any AUR helper:

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repository:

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

Initialize:

```bash
sesame init
```

The `-bin` packages install pre-built binaries from release tarballs. Systemd user presets declare
default enablement. Run `systemctl --user enable --now open-sesame-headless.target` to start
services.

</details>

<details>
<summary><b>🔹 GitHub Releases (direct download)</b></summary>

Each release includes `.deb`, `.rpm`, `.tar.gz`, and `.pkg.tar.zst` packages for x86_64 and aarch64.

Download `.deb` packages:

```bash
ARCH=$(uname -m)
curl -fsSL "https://github.com/ScopeCreep-zip/open-sesame/releases/latest/download/open-sesame-linux-${ARCH}.deb" -o /tmp/open-sesame.deb
curl -fsSL "https://github.com/ScopeCreep-zip/open-sesame/releases/latest/download/open-sesame-desktop-linux-${ARCH}.deb" -o /tmp/open-sesame-desktop.deb
```

Verify build provenance ([SLSA](https://slsa.dev/)):

```bash
gh attestation verify /tmp/open-sesame.deb --owner ScopeCreep-zip
```

Install (headless first, then desktop):

```bash
sudo dpkg -i /tmp/open-sesame.deb /tmp/open-sesame-desktop.deb
```

Initialize:

```bash
sesame init
```

</details>

<details>
<summary><b>🔹 Nix Flake (NixOS / home-manager)</b></summary>

Pre-built binaries for `x86_64-linux` and `aarch64-linux` are served from
[scopecreep-zip.cachix.org](https://app.cachix.org/cache/scopecreep-zip). The flake includes
`nixConfig` that configures the substituter automatically -- pass `--accept-flake-config` on first
use (or add the cache to your `nix.conf`):

```nix
# Add to your nix.conf or configuration.nix if you prefer not to use --accept-flake-config
nix.settings = {
  substituters = [ "https://scopecreep-zip.cachix.org" ];
  trusted-public-keys = [ "scopecreep-zip.cachix.org-1:LPiVDsYXJvgljVfZPN43zBWB7ZCGFr2jZ/lBinnPGvU=" ];
};
```

Add the flake input:

```nix
# flake.nix
{
  inputs.open-sesame = {
    url = "github:ScopeCreep-zip/open-sesame";
    inputs.nixpkgs.follows = "nixpkgs";
  };
}
```

Enable the home-manager module:

```nix
# home configuration
{ open-sesame, ... }:
{
  imports = [ open-sesame.homeModules.default ];

  programs.open-sesame = {
    enable = true;
    # headless = true;  # servers/containers: omit desktop daemons
    settings = {
      key_bindings.g = {
        apps = [ "ghostty" "com.mitchellh.ghostty" ];
        launch = "ghostty";
        tags = [ "dev" "work:corp" ];
      };
      key_bindings.f = {
        apps = [ "firefox" "org.mozilla.firefox" ];
        launch = "firefox";
      };
      key_bindings.z = {
        apps = [ "zed" "dev.zed.Zed" ];
        launch = "zed-editor";
      };
    };
    profiles = {
      default = {
        launch_profiles.dev = {
          env = { RUST_LOG = "debug"; };
          secrets = [ "github-token" ];
        };
      };
      work = {
        launch_profiles.corp = {
          env = { CORP_ENV = "production"; };
          secrets = [ "corp-api-key" ];
        };
      };
    };
  };
}
```

The module generates `~/.config/pds/config.toml`, installs and enables the packages' own systemd
user units (`open-sesame-headless.target` always, `open-sesame-desktop.target` when
`headless = false`), the same units the distribution packages ship, configures `SSH_AUTH_SOCK` for
SSH agent forwarding, and sets up tmpfiles.d rules for the directories the units grant.

Available Nix packages:

| Package | Description |
| ------------------------------ | --------------------------------------------------------------------------- |
| `packages.open-sesame` | Headless: 5 binaries, no GUI deps (`openssl` + `libseccomp` only) |
| `packages.open-sesame-desktop` | Desktop: 3 GUI daemons + CLI with keybinding commands (propagates headless) |
| `packages.default` | Desktop (alias) |

</details>

<details>
<summary><b>🔹 Building from Source</b></summary>

### Nix (recommended)

The flake provides a complete dev environment with all native dependencies:

```bash
nix develop
```

```bash
cargo check --workspace
```

### Debian/Ubuntu/Pop!_OS

Install system library headers:

```bash
sudo apt-get install -y build-essential pkg-config libssl-dev libseccomp-dev libwayland-dev libxkbcommon-dev libfontconfig1-dev
```

```bash
cargo check --workspace
```

Development, CI and Nix packages use the Rust channel pinned in
[`rust-toolchain.toml`](rust-toolchain.toml).

### What each system package provides

| apt package | Crate(s) | Purpose |
| -------------------- | ------------------------------------------ | ------------------------------------------ |
| `libssl-dev` | `rusqlite` (bundled-sqlcipher) | OpenSSL for SQLCipher encryption |
| `libseccomp-dev` | `libseccomp` | seccomp-bpf syscall filtering |
| `libwayland-dev` | `wayland-client`, `smithay-client-toolkit` | Wayland protocol for overlay and clipboard |
| `libxkbcommon-dev` | `xkbcommon` | Keyboard keymap handling |
| `libfontconfig1-dev` | `fontconfig` | Font discovery for overlay rendering |

</details>

---

## Usage

<table>
<tr>
<td width="50%" valign="top">

### Getting Started

```bash
# First-time setup
sesame init

# With organization namespace
sesame init --org braincraft.io

# SSH-only vault
sesame init --ssh-key

# Dual-factor vault (password + SSH)
sesame init --ssh-key --password

# Dual-factor, all factors required
sesame init --ssh-key --password --auth-policy all

# Specific SSH key
sesame init --ssh-key ~/.ssh/id_ed25519.pub

# Factory reset
sesame init --wipe-reset-destroy-all-data

# Check status
sesame status
```

### Vault Operations

```bash
# Unlock (auto-tries SSH agent, then password)
sesame unlock
sesame unlock -p work
sesame unlock -p "default,work"

# Lock (zeroizes cached key material)
sesame lock
sesame lock -p work
```

### SSH Agent Unlock

```bash
# Enroll (interactive selection from agent)
sesame ssh enroll -p default

# Enroll specific key
sesame ssh enroll -p work -k SHA256:abc123...
sesame ssh enroll -p work -k ~/.ssh/id_ed25519.pub

# List and revoke
sesame ssh list
sesame ssh revoke -p work
```

After enrollment, unlock and the window switcher overlay attempt SSH agent unlock automatically
before falling back to password.

### Secret Management

```bash
# Store (prompts for value)
sesame secret set -p default github-token

# Retrieve
sesame secret get -p default github-token

# List keys (never shows values)
sesame secret list -p work

# Delete
sesame secret delete -p work old-key
sesame secret delete -p work old-key --yes
```

</td>
<td width="50%" valign="top">

### Environment Injection

```bash
# Run with secrets as env vars
sesame env -p work -- aws s3 ls

# With prefix (api-key -> MYAPP_API_KEY)
sesame env -p work --prefix MYAPP -- ./start.sh

# Multi-profile
sesame env -p "default,work" -- make deploy
```

A runtime denylist blocks injection of `LD_PRELOAD`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONSTARTUP`,
`JAVA_TOOL_OPTIONS`, and 30+ other vectors.

### Secret Export

```bash
# Shell eval (bash/zsh/direnv)
eval "$(sesame export -p work)"

# Dotenv (Docker/node/python-dotenv)
sesame export -p work -f dotenv > .env.secrets

# JSON (jq/CI/CD)
sesame export -p work -f json | jq .

# With prefix
sesame export -p work --prefix MYAPP -f shell
```

### Window Manager

```bash
sesame wm overlay
sesame wm overlay --launcher
sesame wm overlay --backward
sesame wm switch
sesame wm switch --backward
sesame wm focus firefox
sesame wm list
sesame wm hints     # every assigned key, as the picker's ? shows them
```

### Application Launcher

```bash
sesame launch search firefox
sesame launch search "visual studio" -n 5
sesame launch run org.mozilla.firefox
sesame launch run org.mozilla.firefox -p work
sesame launch search fire --window firefox   # the standing that ranks firefox's windows
sesame launch usage                          # the usage a profile ranks by
sesame launch usage --query fi               # each application's choices for a query
sesame launch forget org.mozilla.firefox --query fi
sesame launch forget --all -p work
```

### Profiles

```bash
sesame profile list
sesame profile show work
sesame profile activate work
sesame profile deactivate work
sesame profile default work
```

### Workspaces

```bash
sesame workspace init
sesame workspace clone https://github.com/org/repo
sesame workspace clone git@github.com:org/repo --depth 1
sesame workspace link -p work
sesame workspace list
sesame workspace status
sesame workspace shell
sesame workspace shell -p work -- make build
sesame workspace config show
sesame workspace unlink
sesame workspace list --format json  # {"workspaces", "issues", "skipped"}
sesame workspace list --format json -o remotes     # only these fields; fast in a large workspace
sesame workspace list --stale 30d    # units: m h d w mo y
sesame workspace list --multi-remote # repositories with several remotes, and every remote
sesame workspace list --remote github.com/alice/   # by any remote's name or URL
sesame workspace worktree add --fetch alice/fix    # <repo>.worktrees/alice-fix, path on stdout
sesame workspace worktree add main -R org/repo     # for any cloned repository
sesame workspace worktree list
sesame workspace worktree remove alice-fix         # keeps the branch; refuses changes
sesame workspace normalize           # dry run: list lowercase renames
sesame workspace normalize --apply   # rename, then rewrite stored paths
```

Workspace directories are lowercase by construction: `NixOS/NixPkgs` and `nixos/nixpkgs` clone to
the same `github.com/nixos/nixpkgs` directory, while clone URLs keep the spelling given. An existing
repository is adopted only when its `origin` is exactly the requested remote; a different remote at
the same directory is a placement conflict. `list` shows repositories in directories with other
casing too, reports those directories, and exits 1.
`normalize` renames directories created with other casing, rewrites profile links, launch-profile
paths, and linked-worktree links through the renames, and reports collisions for manual resolution.
A repository's worktrees are placed beside it in `<repo>.worktrees/<name>` and have its profile
unless linked to another. Repositories that store files with `git-lfs` need it installed: without
it, `list` marks their status `!`, names them, and lists everything else.
See [Workspace Conventions](docs/src/architecture/workspace-conventions.md).

### Clipboard, Input, Snippets, Audit

```bash
sesame clipboard history -p default -n 50
sesame clipboard clear -p work
sesame clipboard get <entry-id>

sesame input layers
sesame input status

sesame snippet list -p default
sesame snippet add -p default "@@sig" "Best,\nJohn"
sesame snippet expand -p default "@@sig"

sesame audit verify
sesame audit tail -n 50 -f
sesame audit recover        # account custody: recover a log past its checkpoint
sesame audit adopt-helper   # hand the account's checkpoints to the storage helper
```

### COSMIC Keybindings

```bash
sesame setup-keybinding
sesame setup-keybinding super+space
sesame keybinding-status
sesame remove-keybinding
```

</td>
</tr>
</table>

---

## Configuration

Every setting has a compiled default. Configuration layers stack over them, each later layer
overriding the earlier ones key by key at every depth:

```text
~/.config/pds/config.toml                  # User config
~/.config/pds/config.d/*.toml              # Drop-in fragments (alphabetical)
~/.config/pds/profiles/<name>/config.toml  # One trust profile's overrides
/etc/pds/policy.toml                       # System policy: root's 0644 file, which no user layer overrides
```

The floors (`[global.sandbox] require`, `require_unit` and `require_process`,
`[global.audit] custody`, `[global.memory] require_locked`) only tighten: each holds the strictest
value any layer sets.

Alongside them:

```text
~/.config/pds/workspaces.toml     # Workspace-to-profile links
~/.config/pds/installation.toml   # Installation identity (generated by sesame init)
```

Start from [`config.example.toml`](config.example.toml) (the .deb, .rpm, and Arch packages install
it as `/usr/share/doc/open-sesame/config.example.toml`, the Nix package under its
`share/doc/open-sesame`): every section, with the window manager settings and key bindings written
out at their compiled defaults, ready to edit:

```bash
cp /usr/share/doc/open-sesame/config.example.toml ~/.config/pds/config.toml
```

How key bindings stack over the defaults: [Hint Assignment](docs/src/desktop/hints.md#stacking).

Data locations:

```text
~/.config/pds/vaults/             # Encrypted SQLCipher vault databases
~/.config/pds/enrollments/        # SSH key enrollment blobs
~/.config/pds/audit.log           # Signed, hash-chained audit log, binary (checkpoints in the recorded custodian's keeping)
$XDG_RUNTIME_DIR/pds/             # Runtime: the bus socket and the hub's endpoint (bus.endpoint)
$XDG_RUNTIME_DIR/pds/keys/        # One directory per principal (each daemon, the user): its bus keypair
```

<details>
<summary><b>🔗 Advanced: launch profiles with cross-profile tags</b></summary>

Launch profiles let you compose environment variables, secrets, and Nix devshells from multiple
trust boundaries at launch time:

```toml
# Tag a key binding with launch profiles from multiple trust boundaries
[profiles.default.wm.key_bindings.g]
apps = ["ghostty"]
launch = "ghostty"
tags = ["dev-rust", "work:corp"]
launch_args = ["--working-directory=/workspace/user/github.com/org/repo"]

[profiles.default.launch_profiles.dev-rust]
env = { RUST_LOG = "debug", CARGO_HOME = "/workspace/.cargo" }
secrets = ["github-token", "crates-io-token"]
devshell = "/workspace/myproject#rust"
cwd = "/workspace/user/github.com/org/repo"

# "work:corp" references the "corp" launch profile in the "work" trust profile.
# When multiple tags are applied:
#   - env vars merge (later tag wins on conflict)
#   - secrets accumulate (union of all tags)
#   - last devshell/cwd wins
```

</details>

<details>
<summary><b>📁 Per-directory configuration (.sesame.toml)</b></summary>

Place a `.sesame.toml` in any workspace or repo root for directory-scoped defaults:

```toml
# Default profile when working in this directory
profile = "work"

# Environment variables (non-secret)
[env]
RUST_LOG = "debug"
PROJECT_NAME = "my-project"

# Launch profile tags applied automatically
tags = ["dev-rust"]

# Prefix for secret injection
secret_prefix = "MYAPP"
```

</details>

<details>
<summary><b>🗂️ Workspace configuration (~/.config/pds/workspaces.toml)</b></summary>

```toml
[settings]
root = "/workspace"           # clones land in <root>/<account>/<server>/<org>/<repo> (`id -un`)
transport = "https"           # or "ssh", for shorthand clone input
default_server = "github.com" # server for `org/repo` shorthand
workspace_repo = "workspace"  # repository placed at the namespace directory
workspace_auto = "auto"       # or "always", "never"

[links]
"/workspace/alice/github.com/corp" = "work"
"/workspace/alice/github.com/personal" = "default"
```

</details>

---

## Troubleshooting

Run the built-in system health check:

```bash
sesame status --doctor
```

This checks all 7 daemons (running, memory, restarts, uptime), memory protection (memfd_secret, core
dumps, swap), sandbox (each daemon's announced confinement against the one it declares, seccomp,
NoNewPrivs), and platform (kernel version and Landlock coverage, architecture, ptrace scope, Wayland
session). Run specific categories with `sesame status --doctor=daemon` or
`sesame status --doctor=memory,sandbox`. `sesame status` lists each daemon's confinement (Landlock
enforcement, unenforced protections, seccomp allowlist size, capabilities), and
`sesame status --output json` gives every field, the complete allowlist included.

**When filing a bug report**, include the full doctor output:

```bash
sesame status --doctor --output json
```

<details>
<summary><b>Daemons not running</b></summary>

```bash
sesame status
```

```bash
systemctl --user list-units "open-sesame-*"
```

```bash
journalctl --user -u open-sesame-profile -f
```

```bash
journalctl --user -u open-sesame-wm -f
```

```bash
journalctl --user -u open-sesame-secrets -f
```

</details>

<details>
<summary><b>No windows in overlay</b></summary>

```bash
sesame wm list
```

Requires COSMIC or a Wayland compositor with `ext-foreign-toplevel` protocol support. X11 is not
supported.

</details>

<details>
<summary><b>Wrong app IDs in config</b></summary>

```bash
sesame wm list
```

Copy the exact `app_id` shown and use it in your `key_bindings` configuration.

</details>

<details>
<summary><b>Keybinding not working</b></summary>

```bash
sesame keybinding-status
```

```bash
sesame remove-keybinding && sesame setup-keybinding
```

Check for conflicts with other COSMIC shortcuts.

</details>

<details>
<summary><b>SSH agent unlock not working</b></summary>

```bash
ssh-add -l
```

```bash
sesame ssh list -p default
```

If no enrollment exists, unlock with password first then enroll:

```bash
sesame unlock -p default
```

```bash
sesame ssh enroll -p default
```

For SSH agent forwarding on remote VMs, ensure `SSH_AUTH_SOCK` is available to systemd user
services. The home-manager module handles this via `~/.ssh/agent.sock` stable symlink.

</details>

<details>
<summary><b>Debug logging</b></summary>

```bash
systemctl --user set-environment RUST_LOG=debug
```

```bash
systemctl --user restart open-sesame-headless.target
```

```bash
systemctl --user restart open-sesame-desktop.target
```

```bash
journalctl --user -u open-sesame-profile -f
```

Or run a single daemon manually:

```bash
systemctl --user stop open-sesame-wm
```

```bash
RUST_LOG=debug sesame-daemon-wm
```

</details>

<details>
<summary><b>The locked-memory limit has no room</b></summary>

Key material is held in `memfd_secret` pages, which the kernel holds to `RLIMIT_MEMLOCK`: a key
holds one page. An allocation the limit has no room for is an error the request reports, naming what
was needed, what is held and the limit:

```text
the locked-memory limit has no room for a secure allocation of 4096 bytes: secure allocations hold 0 bytes and
RLIMIT_MEMLOCK is 0 bytes
```

Each daemon's limit, against what the configuration asks for:

```bash
sesame status --doctor memory
```

The daemon units set `LimitMEMLOCK=64M`, which `[global.memory] locked` states and `require_locked`
makes a floor. A user unit holds no more than its user manager's own hard limit, which systemd sets
from `DefaultLimitMEMLOCK` (8M): the `LimitMEMLOCK=` of the system's `user@.service` raises it (the
NixOS module sets it). A daemon run by hand holds its shell's limit:

```bash
ulimit -l 65536 && sesame-daemon-secrets
```

See [Memory Protection](docs/src/architecture/memory-protection.md).

</details>

<details>
<summary><b>memfd_secret not available (ERROR in daemon logs)</b></summary>

If daemon startup logs show `memfd_secret unavailable`, the fallback to `mmap(MAP_ANONYMOUS)` is
active. Secrets are functional but remain on the kernel direct map.

```bash
# Check kernel support
grep SECRETMEM /boot/config-$(uname -r)
```

Expected: `CONFIG_SECRETMEM=y`. If `CONFIG_SECRETMEM` is not set or equals `n`, your kernel was
built without it. This is common on older distributions and some cloud provider kernels. Upgrade to
a kernel with `CONFIG_SECRETMEM=y` for full security posture.

</details>

<details>
<summary><b>Overlay feels slow</b></summary>

Shorten the dwell in your config:

```toml
[profiles.default.wm]
dwell_ms = 150  # Alt+Tab and Alt+Space draw the card sooner; a faster release still switches
```

</details>

---

## Architecture

Open Sesame is a workspace of Rust crates under `crates/`: seven daemons, the command line, the
privileged storage helper and its engine, the bus, and the libraries, platform layers and tooling
beneath them.

```mermaid
graph TB
    subgraph CLI
        S["sesame"]
    end

    subgraph "Headless Daemons"
        P["sesame-daemon-profile<br>Bus Hub"]
        SEC["sesame-daemon-secrets<br>Encrypted Vaults"]
        L["sesame-daemon-launcher<br>App Launcher"]
        SN["sesame-daemon-snippets<br>Text Expansion"]
    end

    subgraph "Desktop Daemons"
        WM["sesame-daemon-wm<br>Window Overlay"]
        CB["sesame-daemon-clipboard<br>Clipboard"]
        IN["sesame-daemon-input<br>Input"]
    end

    subgraph "System Service"
        H["sesame-storage-helper<br>Audit Custody, Workspace Storage"]
    end

    subgraph "Libraries"
        BUS["sesame-bus<br>Sessions on rekindle-transport-ipc"]
        CRYPTO["sesame-crypto<br>Argon2id, BLAKE3, AES-GCM"]
        MEM["sesame-memory<br>memfd_secret, Guard Pages"]
        AUTH["sesame-auth<br>Password, SSH Agent, Keyring"]
        TYPES["sesame-types<br>Message Schema"]
    end

    S -->|"session with the hub"| P
    SEC --> P
    L --> P
    SN --> P
    WM --> P
    CB --> P
    IN --> P
    S -->|"seqpacket, polkit"| H
    P -->|"audit checkpoints"| H

    P --- BUS
    SEC --- CRYPTO
    CRYPTO --- MEM
    TYPES --- MEM
    SEC --- AUTH
    P --- TYPES

    style P fill:#4a9eff
    style SEC fill:#ff6b6b
    style WM fill:#50c878
    style S fill:#ffa500
    style MEM fill:#9b59b6
    style H fill:#e67e22
```

### The Bus

Every daemon and the `sesame` CLI has one session, with the hub that `sesame-daemon-profile` holds,
on `$XDG_RUNTIME_DIR/pds/bus.sock` (`sesame-bus`, over `rekindle-transport-ipc`). Each end has an
X25519 static keypair the hub issued it, one directory per principal; the hub admits each daemon and
the user under its own key and no other. Sessions are Noise-encrypted under the configured suite
(`[crypto]`). A request is held to who may ask it and carried to the one daemon that serves it, with
the asker stated as the hub admitted it; an event is held to who may publish it and given to every
session subscribed to its topic. Each session carries a clearance, and nothing above it: a request
sent above it is refused unsent, and an event above it is withheld.

### Application startup

The launcher starts a transient systemd user service. Its helper receives the command and
environment over a separate Unix socket. The launcher checks the connecting user's identity and
verifies that the first helper belongs to the new unit. The helper borrows arguments and variables
from a wipe-guarded frame and passes them to Linux in buffers that are wiped if execution fails. The
application inherits the signal mask and reads standard input from `/dev/null`. An execution error
names the resolved executable and omits arguments and values.

The bus and launcher each require exactly one value per payload. The launcher accepts a spec of up
to 16 MiB including its version byte and a failure report of up to 64 KiB. An empty report socket
can mean the helper executed the program or died first, so the launcher also checks the process
state. A malformed report leaves startup unconfirmed and the launcher requests that systemd stop the
unit.

### The Storage Helper

`sesame-storage-helper` is a root system service, socket-activated on an `AF_UNIX` `SOCK_SEQPACKET`
socket. Each connection is authenticated by kernel credentials captured at `connect()`
(`SO_PEERCRED`, `SO_PEERPIDFD`), and every record must carry the same process's pidfd. Every right
it acts under is polkit's decision about that process. It holds the audit log's checkpoints under a
custody key the writer never sees, and it plans, applies and recovers the managed workspace storage
(`sesame workspace init`, `sesame workspace storage`). Where it is not installed, the account keeps
the checkpoints itself and `sesame audit adopt-helper` hands them over once it is.

The Linux helper reserves its receive buffer before admitting a connection. The client reserves
space for a reply before sending. If a reply times out, the client closes the connection. The
operation may have taken effect, so a timeout does not authorize a retry.

Before applying a plan, the helper checks the caller and authorization, then inspects storage again.
The storage engine compares both the native observations and their digests with the prepared plan. A
conflict or changed observation cancels the plan before the helper writes an intent or changes
storage. A plan that both configures and destroys storage lists both permissions. Recovery follows
the journaled action order. The journal accepts an authorization pause only for the next unfinished
action and only if its recovery policy requires fresh authorization. If the helper restarts before
that action finishes, it asks for authorization again.

On Linux, the helper records consumption of the attach token before starting a workload scope. If it
cannot confirm membership, the lease stays suspended even after the original holder exits. Only an
empty scope matching the recorded boot and cgroup handle can end that membership. The keeper retries
failed observations seven times, doubling the delay from half a second to 32 seconds. If observation
still fails, the helper records the suspension reason and retains the mount. Listing shows the
suspension across restarts once recorded. If the write fails before publication, custody remembers
the failed observation in memory and retries persistence when it reads the lease again. A missing
record does not block other leases. Unknown write durability stops custody decisions until reopen.
If recording an established scope fails, the helper logs its boot and handle locally and retries an
unpublished file write once. If both replacements fail, custody writes a separate, create-only scope
record beside the lease before returning the failure. Recovery checks the issuance, session and
boot, then records the suspension before removing that evidence. If neither file can be published,
only the running helper retains the scope. A crash before either publication leaves membership
unresolved and the token consumed. The helper never repeats native establishment. A stopped keeper
refuses issuance and attachment with `RecoveryRequired`. Listing and recovery remain available.
Startup reopens watches and finishes interrupted hold removal.

### Systemd Targets

The two targets compose cleanly:

| Target | WantedBy | Daemons |
| ----------------------------- | -------------------------- | ------------------------------------ |
| `open-sesame-headless.target` | `default.target` | profile, secrets, launcher, snippets |
| `open-sesame-desktop.target` | `graphical-session.target` | wm, clipboard, input |

The desktop target `Requires` the headless target and `BindsTo` the graphical session. Starting
desktop starts headless first. Stopping desktop leaves headless running. If the compositor exits
unexpectedly, `BindsTo` tears down the desktop services. Every daemon notifies systemd of its
readiness (`Type=notify`; the profile daemon `Type=notify-reload`, ready once its audit log is
opened) and pings its watchdog (`WatchdogSec=3min`).

### Key Hierarchy

```text
Password --> Argon2id(password, per-profile-salt) --> Master Key (32 bytes, ProtectedAlloc)
  |
  +--> BLAKE3 derive_key("pds v2 vault-key {profile}")          --> SQLCipher page key
  +--> BLAKE3 derive_key("pds v2 clipboard-key {profile}")       --> Clipboard encryption key
  +--> BLAKE3 derive_key("pds v2 ipc-auth-token {profile}")      --> IPC auth token
  +--> BLAKE3 derive_key("pds v2 ipc-encryption-key {profile}")  --> IPC field encryption key

SSH Agent (alternative/additional factor):
  SSH sign(challenge) --> BLAKE3 derive_key("pds v2 ssh-vault-kek {profile}") --> KEK
    KEK wraps Master Key via AES-256-GCM --> EnrollmentBlob on disk

All-mode (both factors required):
  BLAKE3 derive_key("pds v2 combined-master-key {profile}", sorted_factor_pieces)
    --> Combined Key
```

<details>
<summary><b>📚 Core libraries and platform crates</b></summary>

| Crate | Purpose |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `sesame-memory` | Page-aligned secure allocator backed by `memfd_secret(2)`: `ProtectedAlloc` with guard pages, canary and volatile zeroization |
| `sesame-bus` | The bus's sessions on `rekindle-transport-ipc`: clearance levels, topics, payloads, the dialler and the hub, key issue and rotation |
| `sesame-types` | Shared types, error types, and the message schema of the bus |
| `sesame-crypto` | AES-256-GCM, Argon2id and PBKDF2, BLAKE3 and HKDF key derivation, `SecureBytes` and `SecureVec` |
| `sesame-config` | Configuration schema, validation, hot-reload, the system policy layer, and floors |
| `sesame-layout` | The single owner of every location the system reads or writes |
| `sesame-auth` | Pluggable vault unlock backends: password, SSH agent, platform keyring |
| `sesame-secrets` | SQLCipher vaults keyed per profile, JIT delivery, and the durable record of profile-transition execution |
| `sesame-profile` | Profile state, context-driven activation, profile transitions, and the signed, custody-acknowledged audit log |
| `sesame-fuzzy` | Tiered search (frizbee fuzzy matching) ranked with per-profile SQLite frecency |
| `sesame-daemon` | Lifecycle every daemon shares: startup, logging, signals, config watch, bus session, sandbox capabilities |
| `sesame-platform-linux` | Wayland toplevel protocols, D-Bus, Secret Service, Landlock, seccomp, systemd notify, polkit, kernel-attested seqpacket peers |
| `sesame-platform-unix` | Shared POSIX filesystem custody, atomic publication, process identity, hidden terminal entry |
| `sesame-platform-macos` | Authorization Services, the helper's XPC transport, Accessibility, Keychain, LaunchAgent |
| `sesame-platform-windows` | Windows API wrappers (declarations) |
| `sesame-storage-helper` | The privileged storage helper: audit custody, leases, and workspace storage over the engine |
| `sesame-storage-engine` | Host-local storage coordination, journaling, execution, and recovery |
| `sesame-storage-protocol` | The versioned wire protocol between the CLI and the helper |
| `sesame-storage-types` | Storage intent, observations, plans, operations, and outcomes |
| `sesame-storage-linux`, `sesame-storage-macos` | Native storage adapters (Linux, APFS) |
| `sesame-workspace` | Workspace directory convention, git operations, and discovery |
| `sesame-extension-host`, `sesame-extension-sdk` | WASM extension runtime (wasmtime, capability sandbox) and its SDK |
| `xtask` | Repository tool: man pages, shell completions, rustdoc, mdBook, sandbox tables, package inputs, build records |

</details>

<details>
<summary><b>🛡️ Security model</b></summary>

- **Noise-encrypted bus** -- Every session with the hub is authenticated under a static key the hub
  issued its principal, and encrypted with forward secrecy; the hub carries each request to the one
  daemon that serves it
- **SQLCipher encrypted vaults** -- AES-256-CBC with HMAC-SHA512 per page, Argon2id key derivation
  (19 MiB memory, 2 iterations)
- **SSH agent unlock** -- Master key wrapped under KEK derived from deterministic SSH signatures
  (Ed25519/RSA PKCS#1 v1.5)
- **Page-aligned secure memory (`sesame-memory`)** -- Vault and bus secret types (`SecureBytes`,
  `SecureVec`, `SensitiveBytes`) backed by `ProtectedAlloc`: guard pages (PROT_NONE) on both sides
  of every allocation, 16-byte random canary with constant-time verification on drop, user data
  right-aligned so overflows hit the trailing guard page (SIGSEGV), volatile zeroize before munmap.
  On Linux 5.14+ with `CONFIG_SECRETMEM=y`, allocations use `memfd_secret(2)` -- pages are removed
  from the kernel direct map and are not read through `/proc/pid/mem`, `process_vm_readv` or a
  ptrace peek, by root either. Older kernels fall back to `mmap(MAP_ANONYMOUS)` with `mlock(2)` +
  `MADV_DONTDUMP`, logged at ERROR with compliance impact statement
- **Secret transfer** -- Derived keys go directly from stack arrays into ProtectedAlloc via
  `from_slice()`. SecureBytes transfers to SensitiveBytes via `into_protected_alloc()` with zero
  heap intermediaries. Messages are deterministic CBOR; the codec copies a received secret straight
  from its frame into ProtectedAlloc and keeps no other copy of the message. The bus uses the same
  variant declarations for redaction and buffer custody. Secret values, unlock factors and clipboard
  contents use wipe-on-drop buffers, including when the hub forwards a request. Public messages use
  ordinary buffers. Launcher specifications use wipe-on-drop buffers. After execution, the
  application controls the lifetime of its environment
- **Landlock filesystem sandboxing** -- Per-daemon path-based access control. Daemons can only
  access their specific runtime directories. A daemon runs under every protection its kernel
  enforces; one the kernel does not enforce is a warning the daemon logs and
  `sesame status --doctor` reports, and a protection named in `[global.sandbox] require` is a floor:
  on a kernel that does not enforce it the daemon refuses to start
- **seccomp-bpf syscall filtering** -- Per-daemon allowlists, loaded on every thread. A call outside
  the allowlist ends the process (`SECCOMP_RET_KILL_PROCESS`)
- **Hash-chained audit log** -- A signed BLAKE3 or SHA-256 hash chain held to a checkpoint its
  custodian retains. `sesame audit verify` detects modifications, deletions, reorderings, and
  truncation, and holds the history to the system journal's witness where the account keeps its own
  checkpoints
- **Unlock attempts** -- Five failed key checks by one requester on one profile within two minutes
  block that pair for five minutes. The secrets daemon persists the counts across restarts. If it
  cannot publish the complete table within 1 MiB or clear previous failures, it refuses all further
  factors until the table is reopened. A local database access failure does not consume an attempt.
- **No attach by the user's other processes** -- Each daemon is not dumpable and runs in the initial
  user namespace, where the kernel refuses a ptrace attach by another process of the user. The
  shipped units state no mount or network namespace setting: a user's service manager applies one in
  a user namespace the user owns, where the attach is allowed. Each daemon reads which protections
  it runs with, and `sesame status` prints the ones that are off.
  `[global.sandbox] require_process`, `require_unit` and `require_helper` make them floors: a daemon
  with a listed protection off fails its start
- **Namespaces from the system's service manager** -- Where the storage helper is installed, it has
  the system's service manager run each daemon under its user with a read-only root and home, no
  session bus socket and, for the secrets daemon, no network, in the initial user namespace. A
  request names a daemon and nothing else, and polkit is asked on every run
- **systemd settings** -- `NoNewPrivileges`, `RestrictAddressFamilies=AF_UNIX`,
  `SystemCallArchitectures=native`, `LimitCORE=0`, memory limits
- **Environment injection denylist** -- Blocks `LD_PRELOAD`, `BASH_ENV`, `NODE_OPTIONS`,
  `PYTHONSTARTUP`, `JAVA_TOOL_OPTIONS`, and 30+ other injection vectors across all major runtimes
- **Explicit security posture** -- A control that fails to apply is fatal. What the host does not
  offer is stated, never silent: a kernel without `memfd_secret` falls back to `mmap` with an
  ERROR-level audit log naming the compliance frameworks not met (IL5/IL6, STIG, PCI-DSS) and the
  exact remediation command. Every protection that is off is reported in one form by the daemon's
  journal and `sesame status --doctor`: the fact measured on the host, what the protection requires,
  what it does when on, and the change that turns it on. It is a warning, or a failed start where
  the configuration makes it a floor

</details>

<details>
<summary><b>🧭 Design principles</b></summary>

- **Multi-daemon isolation** -- Each concern in its own process with minimal privileges and tailored
  sandbox
- **Profile-scoped everything** -- Secrets, clipboard, frecency, snippets, audit all scoped to trust
  profiles
- **Fast activation** -- Sub-200ms window switching with staged commit model
- **Headless-first** -- Every CLI command works from explicit primitives without interactive prompts
- **Composable configuration** -- User config → drop-ins → profile overrides → system policy, floors
  only tightening
- **Deterministic security** -- No race conditions in lock/unlock. No "should never happen" code
  paths

</details>

---

## Requirements

<table>
<tr>
<td width="50%" valign="top">

### Headless (`open-sesame`)

- Linux with systemd (255+)
- libc6, libseccomp2
- Linux 5.14+ with `CONFIG_SECRETMEM=y` for full security posture (`memfd_secret`). Older kernels
  fall back to `mmap` with `mlock` -- functional but secrets remain on the kernel direct map. Check:
  `grep SECRETMEM /boot/config-$(uname -r)`

</td>
<td width="50%" valign="top">

### Desktop (`open-sesame-desktop`)

- COSMIC Desktop or Wayland compositor with `ext-foreign-toplevel`
- libwayland-client0, libxkbcommon0, libfontconfig1

</td>
</tr>
</table>

**For development:** `nix develop` (recommended) or system packages listed in
[Building from Source](#installation). Task runner: `mise` with 100+ tasks in `.mise.toml`.

---

## Contributing

Contributions are welcome. The test suite allocates `memfd_secret` pages which count against
`RLIMIT_MEMLOCK`. Raise the limit before running tests:

```bash
sudo prlimit --pid $$ --memlock=268435456:268435456
```

Or use the Nix devshell which handles this automatically:

```bash
nix develop
```

Run the quality gates before submitting. These are the commands lefthook runs on pre-commit and
pre-push (`lefthook.yml`):

```bash
cargo fmt --check
```

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

```bash
cargo test
```

```bash
cargo check --all-targets --all-features
```

```bash
markdownlint-cli2 --config .markdownlint-cli2.yaml '**/*.md' && lychee --offline '**/*.md'
```

Verify system health after changes:

```bash
sesame status --doctor
```

For larger contributions, open an issue first to discuss the approach.

---

## License

Open Sesame is licensed under the [GNU General Public License v3.0](LICENSE).

```text
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
```

---

## Acknowledgments

Built with [Rust](https://www.rust-lang.org/),
[smithay-client-toolkit](https://github.com/Smithay/client-toolkit),
[COSMIC Protocols](https://github.com/pop-os/cosmic-protocols),
[snow](https://github.com/mcginty/snow), [SQLCipher](https://www.zetetic.net/sqlcipher/),
[tiny-skia](https://github.com/linebender/tiny-skia),
[cosmic-text](https://github.com/pop-os/cosmic-text), [frizbee](https://github.com/saghen/frizbee),
[argon2](https://crates.io/crates/argon2), [blake3](https://github.com/BLAKE3-team/BLAKE3), and
[aes-gcm](https://crates.io/crates/aes-gcm).

Inspired by [Vimium](https://github.com/philc/vimium) -- the browser extension that proves keyboard
navigation is superior.

DNF/RPM packaging uses patterns from [@sirredbeard](https://github.com/sirredbeard)'s
[github-pages-rpm-repo](https://github.com/sirredbeard/github-pages-rpm-repo) template for hosting
RPM repositories on GitHub Pages.
