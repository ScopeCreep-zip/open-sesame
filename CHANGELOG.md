## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.32.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.32.0...v1.32.1) (2026-12-31)

### 🐛 Bug Fixes

* **init:** retry an unfinished vault and name what an upgrade needs ([fc9bb64](https://github.com/ScopeCreep-zip/open-sesame/commit/fc9bb6435ea8d89fde26e872a46b50dfb1b0c69a)), closes [#83](https://github.com/ScopeCreep-zip/open-sesame/issues/83) [#84](https://github.com/ScopeCreep-zip/open-sesame/issues/84)

### ⚡ Performance Improvements

* **bus:** hold memory only for packets that arrive out of order ([274c824](https://github.com/ScopeCreep-zip/open-sesame/commit/274c8246ba095b65b95a03be9117df5dead0e370))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.32.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.31.0...v1.32.0) (2026-12-31)

### ⚠ BREAKING CHANGES

* no record written by an earlier release is read. Vaults:
the metadata is version 4, and a version 3 vault does not open; export its
secrets with the release that wrote it before upgrading. Audit history,
storage journal, custody, leases, APFS enrollment, transition database and
unlock regulation are kept under new file names, and the earlier files are
left as they are. The helper and its clients must be of the same release.

### ✨ Features

* encode every internal contract and record with governed deterministic cbor ([4757547](https://github.com/ScopeCreep-zip/open-sesame/commit/4757547e32373a6bf38e3547e2f53e63720843f9))

### 🐛 Bug Fixes

* **bus:** keep a request until it is decoded when its wait is dropped ([dceae42](https://github.com/ScopeCreep-zip/open-sesame/commit/dceae42602eb203b6072f9b4deb1ed0807260a2c))
* **secrets:** apply the installation on disk before a transition ([493e916](https://github.com/ScopeCreep-zip/open-sesame/commit/493e9163741e5767b1ab4465429aec0d6b399cd2))

### 📦 Build System

* **nix:** take konductor from sesameos and update every flake input ([9d3e77a](https://github.com/ScopeCreep-zip/open-sesame/commit/9d3e77a2e0c8f4c494a6d7cedc20db512e335af8))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.31.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.30.0...v1.31.0) (2026-12-29)

### ✨ Features

* **workspace:** list every remote, manage worktrees, survive a missing git-lfs ([e9f067d](https://github.com/ScopeCreep-zip/open-sesame/commit/e9f067de00938720bb5ccc8540f8311e4e004250))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.30.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.29.3...v1.30.0) (2026-12-25)

### ⚠ BREAKING CHANGES

* govern every serialization boundary through declared payload contracts

### ✨ Features

* govern every serialization boundary through declared payload contracts ([cfa060b](https://github.com/ScopeCreep-zip/open-sesame/commit/cfa060b4f49cd9775d8903cdb5e9cea38e8f49f4))

### 🐛 Bug Fixes

* confine transport selection and align ci build environments ([d50d0df](https://github.com/ScopeCreep-zip/open-sesame/commit/d50d0df062251cb1e707283e506cadf47e920673))
* run xpc tests on macos 26 and preserve mode refusal causes ([fdcee7c](https://github.com/ScopeCreep-zip/open-sesame/commit/fdcee7c810231a8c1f7b8176467f4db6e4958cb5))
* **unix:** traverse search-only directories and drain darwin terminal tests ([4991950](https://github.com/ScopeCreep-zip/open-sesame/commit/499195078127f168916b8b96f3e0f0f7ea111170))
* validate unix permissions and check darwin targets before push ([6f98e3f](https://github.com/ScopeCreep-zip/open-sesame/commit/6f98e3f4e8d40231adfc7aa4f3c504ced0ed7c8f))

### 👷 CI/CD

* isolate advisory macos tests from automatic releases ([2dfc884](https://github.com/ScopeCreep-zip/open-sesame/commit/2dfc8841df778802c62b48ca8034c541d636b258))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.29.3](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.29.2...v1.29.3) (2026-12-21)

### 🐛 Bug Fixes

* **bus:** keep idle transport connections out of iowait accounting ([bbc2326](https://github.com/ScopeCreep-zip/open-sesame/commit/bbc2326b2e7a0b0f0a451079eb75db08f5581c71))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.29.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.29.1...v1.29.2) (2026-12-17)

### 🐛 Bug Fixes

* commit audit records after the helper's idle close, add connection doctor category ([0c46244](https://github.com/ScopeCreep-zip/open-sesame/commit/0c4624439907ea780244a66f4050200b09fbd255))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.29.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.29.0...v1.29.1) (2026-12-16)

### 🐛 Bug Fixes

* release failed-start unit reference, unify report vocabulary and logging ([8cfaca2](https://github.com/ScopeCreep-zip/open-sesame/commit/8cfaca231aa0306684a764a4b3c66dbf8e7006ff))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.29.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.28.0...v1.29.0) (2026-12-15)

### ✨ Features

* **helper:** hold socket options in the helper, add helper floor, build ci from the flake ([db7bbd2](https://github.com/ScopeCreep-zip/open-sesame/commit/db7bbd26609a3dae3d00312e9cbde4ed2d0afa8d))

### 🐛 Bug Fixes

* **layout:** place the storage helper by the layout and hold the test root's policy to root ([93f26f0](https://github.com/ScopeCreep-zip/open-sesame/commit/93f26f02ea184db728a1be578162cd4abac07ae2))
* **packaging:** keep the runner's shell, declare libcrypto, start the helper first ([6902793](https://github.com/ScopeCreep-zip/open-sesame/commit/6902793e8b03d9fe4002af612af1b053a91ac9bd))
* **packaging:** link packaged executables against glibc 2.39 and report an unstarted helper ([9cd33af](https://github.com/ScopeCreep-zip/open-sesame/commit/9cd33afb2733077a37d9f96cfd27c2dce1c02fe7))
* **workspace:** report a failed git transfer in each cause's message ([11495c6](https://github.com/ScopeCreep-zip/open-sesame/commit/11495c66bcc416cd9ac684d243641a15662eb306))

### 📦 Build System

* move to rusqlite 0.44, dua-core 7.1 and syn 3, and isolate the lifecycle from the host ([0783615](https://github.com/ScopeCreep-zip/open-sesame/commit/07836153a399af8009fdcb43fb11db6c1c5d4a2c))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.28.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.27.1...v1.28.0) (2026-12-14)

### ⚠ BREAKING CHANGES

* the bus protocol, executable names (sesame-daemon-*),
crate names and paths, key layout, Reply::Status fields and package
contents change; no compatibility with core-ipc.

### ✨ Features

* replace core-ipc with rekindle-transport-ipc v4 and integrate multi-platform storage ([296f89d](https://github.com/ScopeCreep-zip/open-sesame/commit/296f89d886eea527f18f2a34362d9ea5ef303ca8))
* **sandbox:** run daemons as services of the system manager and report unit and process posture ([1e5517f](https://github.com/ScopeCreep-zip/open-sesame/commit/1e5517f48024d546a011002d4c95227337ceff37))
* **storage-helper:** keep audit histories per owner and grant enrollment by default ([6430d09](https://github.com/ScopeCreep-zip/open-sesame/commit/6430d0972b8cf17a642f7c081652d5fe0a257bc2))
* update to rekindle d752673 with account audit custody and locked-memory accounting ([62f65fe](https://github.com/ScopeCreep-zip/open-sesame/commit/62f65fe5f78976f962ce6fb10f073ab8d10fe384))

### 🐛 Bug Fixes

* **aur:** name polkit in the source package's makedepends ([a1d507c](https://github.com/ScopeCreep-zip/open-sesame/commit/a1d507c3482a51e69236e6deb7a913d1324e97a9))
* **ci:** read the package version and source date in the package tasks ([6025ffd](https://github.com/ScopeCreep-zip/open-sesame/commit/6025ffdfe43bb0cb6879fc874ec3bbe62172a842))
* **daemon-secrets:** log a policy lost after admission as a warning ([80d8778](https://github.com/ScopeCreep-zip/open-sesame/commit/80d8778d5d757ecaf3c3fbeaee02b07be7ff9dc3))
* **daemon:** report a refused user namespace link, not fail on it ([bea7b05](https://github.com/ScopeCreep-zip/open-sesame/commit/bea7b05c22274c6e258e060d98dd93addfb4ae1a))
* fix probe posture panic, private doc links, and vulnerable transport dependencies ([02eb973](https://github.com/ScopeCreep-zip/open-sesame/commit/02eb9730d041c5bfb2e82ba6f52a22fde003daea))

### 📚 Documentation

* **platform-linux:** drop the private intra-doc link from apply_resource_limits ([672a2df](https://github.com/ScopeCreep-zip/open-sesame/commit/672a2dfe941a615c49a5cfe4f8af41ade7e40b54))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.27.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.27.0...v1.27.1) (2026-12-03)

### 🐛 Bug Fixes

* start daemons on configs with retired wm keys and on cosmic themes ([5a56e96](https://github.com/ScopeCreep-zip/open-sesame/commit/5a56e9664c0d0c5405b1ca40c0fc6ef342e47b00))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.27.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.26.1...v1.27.0) (2026-12-03)

### ⚠ BREAKING CHANGES

* wm.quick_switch_threshold_ms is renamed wm.dwell_ms and
wm.overlay_delay_ms is removed; a configuration file setting either is
refused at load, naming the key and wm.dwell_ms.

### ✨ Features

* one release and dwell for alt+tab and alt+space; probes name each refused call ([fe09f33](https://github.com/ScopeCreep-zip/open-sesame/commit/fe09f33d41f259c461648bf56ccd740fb6545fce))
* **sandbox:** declare per-architecture capabilities and report each daemon's confinement ([5bf64b4](https://github.com/ScopeCreep-zip/open-sesame/commit/5bf64b4eb62181ce8b93b6e6fa21a6e18b783a19))

### 🐛 Bug Fixes

* **profile:** answer requests sent before installation is detected ([6155175](https://github.com/ScopeCreep-zip/open-sesame/commit/6155175bae1e77407e837c511ed6995eec64871a))
* **sandbox:** admit sqlite page writes in daemon-clipboard ([1bc46c2](https://github.com/ScopeCreep-zip/open-sesame/commit/1bc46c292a097787a1c8196f8c5b29c870ce74d7))
* **sandbox:** gate probe work on a refused call, bound each run, mark status lines ([3d3ff9f](https://github.com/ScopeCreep-zip/open-sesame/commit/3d3ff9f5284bb01db267a0d51921a5f915b1c9ca))
* **sandbox:** grow a chunk glibc always maps in the runtime probe ([5c90ae1](https://github.com/ScopeCreep-zip/open-sesame/commit/5c90ae17f56d8d41f471f16d0a748be57eec42e8))
* **sandbox:** symbolize only shown probe runs and end probe children with their parent ([958294c](https://github.com/ScopeCreep-zip/open-sesame/commit/958294c7cac5d529c851e8b31fa556333429175c))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.26.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.26.0...v1.26.1) (2026-12-02)

### 🐛 Bug Fixes

* **sandbox:** grant the system library dirs to wayland clients ([b414711](https://github.com/ScopeCreep-zip/open-sesame/commit/b414711b26d3eca92c76b23aaa0cb346444fef60))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.26.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.25.0...v1.26.0) (2026-12-01)

### ✨ Features

* **wm:** one card for switching, launching and search ([040dc93](https://github.com/ScopeCreep-zip/open-sesame/commit/040dc935fbfc4ef32d5e42b708ddc088ab739092))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.25.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.24.0...v1.25.0) (2026-12-01)

### ✨ Features

* **launcher:** inspect and forget usage, restrict window choices to daemon-wm ([92f5948](https://github.com/ScopeCreep-zip/open-sesame/commit/92f5948d829b1c15df057ca512e9e3b586e66d2e))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.24.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.23.1...v1.24.0) (2026-12-01)

### ⚠ BREAKING CHANGES

* **launcher:** WIRE_VERSION is 6. LaunchExecute carries a
LaunchExecuteRequest, LaunchOutcome variants are replaced by
Launched, PartiallyLaunched, Activated and NotLaunched,
LaunchDefaultApps carries launch_names and its response carries
ResolvedApps. The daemon-launcher gtk feature is removed.
Applications require a systemd user manager of version 250 or
later, except D-Bus activation.

### ✨ Features

* **launcher:** start applications as transient systemd user services ([a6be992](https://github.com/ScopeCreep-zip/open-sesame/commit/a6be99202b8db028d52c46cbe5862b18b190dec8))
* **search:** rank windows by app usage and learn from window choices ([11b7c5d](https://github.com/ScopeCreep-zip/open-sesame/commit/11b7c5d0221da2472ed3a456a24dc7e14db9c38a))
* **search:** tiered search core and picker search mode ([5d2eff0](https://github.com/ScopeCreep-zip/open-sesame/commit/5d2eff095fca561211874e44df89782655f0e39d))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.23.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.23.0...v1.23.1) (2026-11-30)

### 🐛 Bug Fixes

* **release:** deploy pages only once its artifact is listed, remove it on failure ([#61](https://github.com/ScopeCreep-zip/open-sesame/issues/61)) ([fa12aff](https://github.com/ScopeCreep-zip/open-sesame/commit/fa12affc1ed5c29ae33e7ef71d6886ef6e986b1c))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.23.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.22.1...v1.23.0) (2026-11-30)

### ✨ Features

* **wm:** ? reveals the launches the picker's keys imply ([c4b927b](https://github.com/ScopeCreep-zip/open-sesame/commit/c4b927b38b53061759d6c9aa3e25b08db5160b9b)), closes [#56](https://github.com/ScopeCreep-zip/open-sesame/issues/56)

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.22.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.22.0...v1.22.1) (2026-11-30)

### 🐛 Bug Fixes

* **wm:** badges show every key that selects a window ([96a8e80](https://github.com/ScopeCreep-zip/open-sesame/commit/96a8e8055014310ed3d5cb7b891569085c92cd0f))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.22.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.21.2...v1.22.0) (2026-11-30)

### ✨ Features

* **layout:** derive the xdg mime apps search path ([f56ec21](https://github.com/ScopeCreep-zip/open-sesame/commit/f56ec213ae9b48cccd2f39862305f8176bed4563))
* **wm:** narrow the picker to an app family and cycle within it ([0964c51](https://github.com/ScopeCreep-zip/open-sesame/commit/0964c51bacd79705e3d334cf6009f417395bcf57))
* **wm:** role-following key bindings resolved from the desktop's defaults ([3dfbeb7](https://github.com/ScopeCreep-zip/open-sesame/commit/3dfbeb7e5ed3a147fefc3c5644b3acf5517dfda3))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.21.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.21.1...v1.21.2) (2026-11-29)

### 🐛 Bug Fixes

* **wm:** drive alt-tab from compositor activations and modifier state ([88e5919](https://github.com/ScopeCreep-zip/open-sesame/commit/88e59193310a03c99c4a95a0a922f5f4202cc926))

### 📦 Build System

* **deny:** ignore rustsec-2026-0620 until snow moves to curve25519-dalek 5 ([0341d42](https://github.com/ScopeCreep-zip/open-sesame/commit/0341d4281d47651001a8d584af2c8bd058689bb3)), closes [ScopeCreep-zip/open-sesame#52](https://github.com/ScopeCreep-zip/open-sesame/issues/52) [#52](https://github.com/ScopeCreep-zip/open-sesame/issues/52)

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.21.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.21.0...v1.21.1) (2026-11-29)

### 🐛 Bug Fixes

* **sandbox:** admit mremap in every daemon's seccomp allowlist ([ae6c967](https://github.com/ScopeCreep-zip/open-sesame/commit/ae6c96723445db561a7f28619b9982cf78996c65))
* **secrets:** initialize sqlcipher once before the first vault opens ([af39cb8](https://github.com/ScopeCreep-zip/open-sesame/commit/af39cb80db96fb998b2a513c327e90ff7246d4dc))
* **workspace:** place workspaces under the login user, never a literal "user" ([27f9caa](https://github.com/ScopeCreep-zip/open-sesame/commit/27f9caab4ba1ca3469644afef2a5d7a7246d78ff))
* **workspace:** take the workspace user from the process account ([c1c3e44](https://github.com/ScopeCreep-zip/open-sesame/commit/c1c3e447755b8ffa3fc9b01fc8301edd62ee8860))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.21.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.20.1...v1.21.0) (2026-11-29)

### ✨ Features

* **workspace:** add opt-in private project discovery ([fe1d4a0](https://github.com/ScopeCreep-zip/open-sesame/commit/fe1d4a0288f45cddf325d2715622f7e47594f368))

### 🐛 Bug Fixes

* **input:** grant device ioctls on /dev/input so keyboards are found ([dab4331](https://github.com/ScopeCreep-zip/open-sesame/commit/dab433198a24c429ee5e5ed0045fe9776aca46ea))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.20.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.20.0...v1.20.1) (2026-11-28)

### 🐛 Bug Fixes

* **ci:** align package clone verification with container user ([8ede2cc](https://github.com/ScopeCreep-zip/open-sesame/commit/8ede2cc3a345916d20137737323f3567837b0c38))
* **ci:** verify the checkout path returned by clone ([1230c6d](https://github.com/ScopeCreep-zip/open-sesame/commit/1230c6d2310e6d0e4ee4d327619e39a098e80511))
* **workspace:** enable tls in packaged https git transport ([10c8399](https://github.com/ScopeCreep-zip/open-sesame/commit/10c83998be4df59484e8dc207f0a8800c52fd3d4))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.20.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.19.0...v1.20.0) (2026-11-28)

### ⚠ BREAKING CHANGES

* **config:** wire version 5; ConfigWatcher::new/with_callback no
longer take paths and return ConfigState; system_policy_file,
resolve_config_real_dirs and announce_config_reloaded removed;
file::write returns WriteError; register_confirmation and
take_pending_request signatures changed; lock_state is a Result.

### ✨ Features

* **config:** journaled config transactions and acknowledged reloads ([8dd67a1](https://github.com/ScopeCreep-zip/open-sesame/commit/8dd67a1597bbe04b609624f1c1a4954ebf4ab0cc))

### 🐛 Bug Fixes

* **runtime:** verify portal availability and packaged startup ([2710e17](https://github.com/ScopeCreep-zip/open-sesame/commit/2710e17d231267ba15903a0b5807084c4a920631))
* start every daemon under its shipped unit and gate releases on it ([39f9795](https://github.com/ScopeCreep-zip/open-sesame/commit/39f97951e5d59247ddcb44b595045e31725aec87))
* **units:** start daemon-launcher where user namespaces lack capabilities ([204fced](https://github.com/ScopeCreep-zip/open-sesame/commit/204fceda68bde6b0da7e78ff3ac584b84d0eaa93))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.19.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.18.0...v1.19.0) (2026-11-27)

### ✨ Features

* overhaul daemons, sandbox, ipc, desktop integration and workspace tooling ([eeb2b21](https://github.com/ScopeCreep-zip/open-sesame/commit/eeb2b21814363a745df8322afc0f418c9949dc06))
* **sandbox:** enforce the kernel's landlock coverage with a configurable floor ([ee814e3](https://github.com/ScopeCreep-zip/open-sesame/commit/ee814e3fe3a3238cfa4b945cabe5285289ab4153))

### 👷 CI/CD

* **docs:** build the documentation in the nix devshell ([7e39687](https://github.com/ScopeCreep-zip/open-sesame/commit/7e39687d88233be8eeb43f0c690366c8a17cd250))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.18.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.17.0...v1.18.0) (2026-09-14)

### ✨ Features

* **workspace:** disk usage columns via dua-core parallel filesystem traversal ([#39](https://github.com/ScopeCreep-zip/open-sesame/issues/39)) ([3edcb0a](https://github.com/ScopeCreep-zip/open-sesame/commit/3edcb0a922e1c194909d663543d7031b597e855d))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.17.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.6...v1.17.0) (2026-09-13)

### ✨ Features

* **docker:** multi-profile compose harness with systemd userspace, Type=notify-reload, and specifier-based user units ([#37](https://github.com/ScopeCreep-zip/open-sesame/issues/37)) ([3b28ded](https://github.com/ScopeCreep-zip/open-sesame/commit/3b28ded3ee1197dbb222600aafa3252b8f0277d0))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.6](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.5...v1.16.6) (2026-09-02)

### 🐛 Bug Fixes

* **nix:** pin libcosmic rev in Cargo.toml, update to 6347ba2 ([2255d6e](https://github.com/ScopeCreep-zip/open-sesame/commit/2255d6e042cbde7c8c8536cf89888dcde38dc648))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.5](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.4...v1.16.5) (2026-09-02)

### 🐛 Bug Fixes

* **docs:** replace non-functional AUR install with self-hosted pacman repo on landing page ([e269e96](https://github.com/ScopeCreep-zip/open-sesame/commit/e269e96475fc89b587fe7e4a884a1f35e7e47361))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.4](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.3...v1.16.4) (2026-09-02)

### 🐛 Bug Fixes

* **nix:** update cosmic-theme outputHash after upstream libcosmic commit c3ced760 ([7d7daa5](https://github.com/ScopeCreep-zip/open-sesame/commit/7d7daa5ba30282c28c4b2e499634f56f14731f23))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.3](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.2...v1.16.3) (2026-09-02)

### 🐛 Bug Fixes

* **ci:** checkout release tag in upload-assets, publish, and aur-publish jobs ([5c3e78e](https://github.com/ScopeCreep-zip/open-sesame/commit/5c3e78e7e0372cfad704b0c926a51dee44f1814a))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.1...v1.16.2) (2026-09-02)

### 🐛 Bug Fixes

* **docs:** new-distributions.md contained duplicated Arch/RPM sections and stale Flatpak guidance ([95b1fff](https://github.com/ScopeCreep-zip/open-sesame/commit/95b1fff60514967392f5f3f0849a3b597d26a941)), closes [#34](https://github.com/ScopeCreep-zip/open-sesame/issues/34)

### 📚 Documentation

* **packaging:** rewrite new-distributions.md, remove duplicated Arch/RPM sections ([165d82c](https://github.com/ScopeCreep-zip/open-sesame/commit/165d82c83fc99b4fa181036b92a8fc076c64bdfd)), closes [#34](https://github.com/ScopeCreep-zip/open-sesame/issues/34)

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.16.0...v1.16.1) (2026-09-02)

### 🐛 Bug Fixes

* **ci:** add libarchive-tools to arch-repo setup for bsdtar ([82e1475](https://github.com/ScopeCreep-zip/open-sesame/commit/82e1475a593fcc573d932ed134f1b7714906ee70))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### AUR (Arch Linux)

```bash
yay -S open-sesame-bin open-sesame-desktop-bin
```

Or from the self-hosted pacman repo:
```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key | sudo pacman-key --add -
sudo pacman-key --lsign-key 2B8C6081C58479B3FB7DA66F8581D8C7DCEF93E3
# Add to /etc/pacman.conf:
# [open-sesame]
# SigLevel = Required DatabaseRequired
# Server = https://scopecreep-zip.github.io/open-sesame/arch/$arch
sudo pacman -Syu open-sesame-bin open-sesame-desktop-bin
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All release artifacts include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-v${TAG#v}-$(uname -m).tar.gz" --owner ScopeCreep-zip
```

---

## [1.16.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.15.3...v1.16.0) (2026-09-02)

### ✨ Features

* **arch:** add Arch Linux packaging, AUR PKGBUILDs, pacman repo, and release pipeline ([#33](https://github.com/ScopeCreep-zip/open-sesame/issues/33)) ([d04057e](https://github.com/ScopeCreep-zip/open-sesame/commit/d04057e793ab044581622d0a7cc58d4880d5d63a))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` and `.rpm` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
```

---

## [1.15.3](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.15.2...v1.15.3) (2026-09-02)

### 🐛 Bug Fixes

* **ci:** extract rename-rpm.sh to avoid mise 2026.9.0 Tera template parser conflict ([cf1eba5](https://github.com/ScopeCreep-zip/open-sesame/commit/cf1eba545d4b59fb898497d2d182fd9f72a44391))
* **nix:** update cosmic-theme outputHash after upstream libcosmic force-push ([#31](https://github.com/ScopeCreep-zip/open-sesame/issues/31)) ([88282e9](https://github.com/ScopeCreep-zip/open-sesame/commit/88282e937a87902a3f18815d7d6ac39d641a30bd))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` and `.rpm` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
```

---

## [1.15.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.15.1...v1.15.2) (2026-09-02)

### 🐛 Bug Fixes

* **nix,docs:** update cosmic-protocols outputHash, add DNF to Quick Start ([#30](https://github.com/ScopeCreep-zip/open-sesame/issues/30)) ([a5ddade](https://github.com/ScopeCreep-zip/open-sesame/commit/a5ddadedfc2e277274852f1dcea262c8ad3dcc35))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` and `.rpm` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
```

---

## [1.15.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.15.0...v1.15.1) (2026-09-02)

### 🐛 Bug Fixes

* **ci:** extract build-rpm.sh, add jq/nix-cache, gate release on test workflow ([#29](https://github.com/ScopeCreep-zip/open-sesame/issues/29)) ([4fa8f74](https://github.com/ScopeCreep-zip/open-sesame/commit/4fa8f743447fa1acafb076be156df31addc5f69a))

## Quick Install

### APT Repository (Pop!_OS / Ubuntu / Debian)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### DNF Repository (Fedora / RHEL)

```bash
sudo curl -fsSL https://scopecreep-zip.github.io/open-sesame/RPM-GPG-KEY \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-open-sesame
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

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo dnf install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo dnf install -y open-sesame
```

### Direct Download

See release assets below for `.deb` and `.rpm` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` and `.rpm` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-linux-$(uname -m).rpm" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).rpm" --owner ScopeCreep-zip
```

---

## [1.15.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.14.2...v1.15.0) (2026-09-02)

### ✨ Features

* **rpm:** add DNF/RPM packaging with cargo-generate-rpm, systemd presets, and GitHub Pages repo ([#28](https://github.com/ScopeCreep-zip/open-sesame/issues/28)) ([a2fb3cf](https://github.com/ScopeCreep-zip/open-sesame/commit/a2fb3cf794a3c24236aa9aff66918aff6a85ecd2))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.14.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.14.1...v1.14.2) (2026-07-19)

### 🐛 Bug Fixes

* **nix:** update cosmic-theme outputHash for libcosmic rev ef162b8 ([cccf183](https://github.com/ScopeCreep-zip/open-sesame/commit/cccf1839fa86045aba4f39978e59d2ece15d2bb0))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.14.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.14.0...v1.14.1) (2026-07-19)

### 🐛 Bug Fixes

* **nix:** add outputHashes for libcosmic git deps, gate cosmic_theme on feature ([3c29362](https://github.com/ScopeCreep-zip/open-sesame/commit/3c293628212af495530fd491d793a1df53c3403e))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.14.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.13.0...v1.14.0) (2026-07-18)

### ✨ Features

* **wm:** COSMIC-native overlay with blur, system theme, and modular surface ([28e2e8f](https://github.com/ScopeCreep-zip/open-sesame/commit/28e2e8f9ce4341bc4c9c6b59b5aafa8c900dfcf6))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.13.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.12.1...v1.13.0) (2026-07-18)

### ✨ Features

* **nix:** consume konductor as SSOT for rust toolchain ([9a0514c](https://github.com/ScopeCreep-zip/open-sesame/commit/9a0514cef2ad5d5292d5e24d211fa599524fa8d1))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.12.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.12.0...v1.12.1) (2026-07-18)

### 🐛 Bug Fixes

* **deps:** pin kstring to 2.0.2 for nix build compatibility ([1cccb3b](https://github.com/ScopeCreep-zip/open-sesame/commit/1cccb3b7a01a7ccf30d69d1bcb53805870c7c404))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.12.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.11.0...v1.12.0) (2026-07-18)

### ✨ Features

* **wm:** reload COSMIC theme on every activation cycle ([8e9b651](https://github.com/ScopeCreep-zip/open-sesame/commit/8e9b651bd74b3b3d4ac5038eed877792abe51820))

### 🐛 Bug Fixes

* **nix:** update cosmic-protocols outputHash after upstream force-push ([5428284](https://github.com/ScopeCreep-zip/open-sesame/commit/542828480c130f3c9c0bc51dbe1ffcac3189f6a5))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.11.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.10.2...v1.11.0) (2026-07-18)

### ✨ Features

* **wm:** native COSMIC theme integration for overlay background and selection ([6d5f368](https://github.com/ScopeCreep-zip/open-sesame/commit/6d5f3680e56388161372f91d20477dd95ba9ba59))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.10.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.10.1...v1.10.2) (2026-07-18)

### 🐛 Bug Fixes

* **clippy:** resolve map_unwrap_or, manual_is_variant_and, and redundant_closure lints ([91f5452](https://github.com/ScopeCreep-zip/open-sesame/commit/91f545224fbacd29661fdd4d5bd903d8a3c55265))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.10.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.10.0...v1.10.1) (2026-07-18)

### 🐛 Bug Fixes

* **clippy:** use sort_by_key with Reverse for rustc 1.97 unnecessary_sort_by lint ([9dd1d7c](https://github.com/ScopeCreep-zip/open-sesame/commit/9dd1d7ca8fab4a7ad044ace51adb9462e4f339b9))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.10.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.5...v1.10.0) (2026-07-18)

### ✨ Features

* **theme,launcher:** COSMIC v2 theme support, frosted glass, reliable app launching ([7a0ed48](https://github.com/ScopeCreep-zip/open-sesame/commit/7a0ed48a6c72d86e1e8f6ced04a528680b789817))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.5](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.4...v1.9.5) (2026-04-14)

### 🐛 Bug Fixes

* **docs:** quote mermaid node labels and remove emoji to fix GitHub rendering ([3e5d390](https://github.com/ScopeCreep-zip/open-sesame/commit/3e5d39074e2dff2b1c2ca8b69db870795888e835))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.4](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.3...v1.9.4) (2026-04-14)

### 🐛 Bug Fixes

* **docs:** quote mermaid node labels and remove emoji to fix GitHub rendering ([74324f0](https://github.com/ScopeCreep-zip/open-sesame/commit/74324f0acbe33450ce847fd387fa11adecd20587))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.3](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.2...v1.9.3) (2026-04-14)

### 🐛 Bug Fixes

* **ipc:** rewrite key rotation protocol to eliminate registry timing inversion ([2f9c75c](https://github.com/ScopeCreep-zip/open-sesame/commit/2f9c75cd50d01d251140f5e19eaaace7209cba93))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.1...v1.9.2) (2026-04-12)

### 🐛 Bug Fixes

* **ci:** build nix cache from post-release main, not tag ([c9906f8](https://github.com/ScopeCreep-zip/open-sesame/commit/c9906f812db023198a93579645edad14621255b8))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.9.0...v1.9.1) (2026-04-12)

### 🐛 Bug Fixes

* **ci:** escape angle-bracket proc paths in rustdoc comments ([84037e0](https://github.com/ScopeCreep-zip/open-sesame/commit/84037e01feac98526d11437cc7168d66af88a064))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.9.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.8.1...v1.9.0) (2026-04-12)

### ✨ Features

* **cli:** sesame status --doctor — system health and security posture ([bbf5c30](https://github.com/ScopeCreep-zip/open-sesame/commit/bbf5c309c8fd7498cd3cb455f89321e98c1c8876)), closes [#20](https://github.com/ScopeCreep-zip/open-sesame/issues/20)

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.8.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.8.0...v1.8.1) (2026-04-12)

### 🐛 Bug Fixes

* **build,wm:** restore vendored-openssl, rewrite COSMIC dispatch to eliminate memory leak ([49fd470](https://github.com/ScopeCreep-zip/open-sesame/commit/49fd4700f8c95bfb618a248ad256c23b96d499a1)), closes [#25](https://github.com/ScopeCreep-zip/open-sesame/issues/25)

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.8.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.7.2...v1.8.0) (2026-04-12)

### ✨ Features

* **workspace:** --project flag clones all repos in an org via forge API ([1e53695](https://github.com/ScopeCreep-zip/open-sesame/commit/1e53695f132bcca53f8ec429be73f050babd56aa))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.7.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.7.1...v1.7.2) (2026-04-12)

### 🐛 Bug Fixes

* **build:** drop vendored-openssl, link system OpenSSL for git2 HTTPS ([54bf049](https://github.com/ScopeCreep-zip/open-sesame/commit/54bf0499c44b5e73f831385e319864e260144877))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.7.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.7.0...v1.7.1) (2026-04-12)

### 🐛 Bug Fixes

* **wm:** HiDPI multi-monitor scale handling, deferred pool creation ([d03a5ad](https://github.com/ScopeCreep-zip/open-sesame/commit/d03a5ad6220577a3ee5f551aef35677a905b2253)), closes [#24](https://github.com/ScopeCreep-zip/open-sesame/issues/24)

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.7.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.19...v1.7.0) (2026-04-12)

### ✨ Features

* **workspace:** gix/git2 git backend, workspace auto-discovery, sesame clone ([02256db](https://github.com/ScopeCreep-zip/open-sesame/commit/02256dbf5ac5f0461834b134d31ea78016569f60))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.19](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.18...v1.6.19) (2026-04-11)

### 🐛 Bug Fixes

* **wm:** fresh window enumeration on overlay activation, MRU pruning ([8b372ba](https://github.com/ScopeCreep-zip/open-sesame/commit/8b372ba532fb07cf484737f43d7a4521ab0196ee))
* **wm:** recreate layer surface on compositor close instead of exiting ([65f11dd](https://github.com/ScopeCreep-zip/open-sesame/commit/65f11dd61a8656adcbc0700d6d12ed4b8211fb6c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.18](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.17...v1.6.18) (2026-04-02)

### 🐛 Bug Fixes

* **cosmic:** use lowercase XKB keysym names in shortcut config ([51344d5](https://github.com/ScopeCreep-zip/open-sesame/commit/51344d56880dd3c71730eee040d0732119f6505c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.17](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.16...v1.6.17) (2026-04-02)

### 🐛 Bug Fixes

* **wm:** exit on dead compositor connection for systemd restart ([26760e7](https://github.com/ScopeCreep-zip/open-sesame/commit/26760e7cab52695fd1d7b5f413ffcb72ea1b5f6f))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.16](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.15...v1.6.16) (2026-04-01)

### 🐛 Bug Fixes

* **wm:** launcher overlay works in zero-window and cross-workspace states ([a3035bd](https://github.com/ScopeCreep-zip/open-sesame/commit/a3035bdd105c56ce7b93bdcd575efd483799fb6d))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.15](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.14...v1.6.15) (2026-03-30)

### 🐛 Bug Fixes

* **ci:** restore node, cargo-deb, cross in mise [tools] for CI runners ([7e1ff3b](https://github.com/ScopeCreep-zip/open-sesame/commit/7e1ff3b97d8648c7fa885be8b54c9144e20a201e))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.14](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.13...v1.6.14) (2026-03-30)

### 🐛 Bug Fixes

* **mise:** restore npm package comments removed in flake migration ([843bc76](https://github.com/ScopeCreep-zip/open-sesame/commit/843bc76604b661f6099739288ba897674af74af9))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.13](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.12...v1.6.13) (2026-03-30)

### 🐛 Bug Fixes

* **nix:** add patchelf to devshell nativeBuildInputs for deb builds ([bc0678c](https://github.com/ScopeCreep-zip/open-sesame/commit/bc0678cb447b7e4b61806abc1ed71d293e11a2b7))
* **nix:** move all dev tools from mise to flake devshell ([a4374a7](https://github.com/ScopeCreep-zip/open-sesame/commit/a4374a77035b72b782437e7d391e20cafda5aeff))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.12](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.11...v1.6.12) (2026-03-30)

### 🐛 Bug Fixes

* **daemon-profile:** 500ms init poll, ConfigurationDirectory for deb installs ([dce48e9](https://github.com/ScopeCreep-zip/open-sesame/commit/dce48e949a5a6b2caf84b074b9fb633125bbf30f))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.11](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.10...v1.6.11) (2026-03-29)

### 🐛 Bug Fixes

* **daemon-profile:** reload config on pre-init transition, collapse collapsible if ([76b2172](https://github.com/ScopeCreep-zip/open-sesame/commit/76b2172365bce81fe4f8baab612b78591304247a))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.10](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.9...v1.6.10) (2026-03-29)

### 🐛 Bug Fixes

* **daemon-profile:** respond to StatusRequest during pre-init waiting state ([323d759](https://github.com/ScopeCreep-zip/open-sesame/commit/323d759b1e81dc7e2814f548305ba818da87980c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.9](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.8...v1.6.9) (2026-03-29)

### 🐛 Bug Fixes

* **headless:** graceful pre-init state, desktop unit gating, systemd start limits ([b8da39e](https://github.com/ScopeCreep-zip/open-sesame/commit/b8da39e5a2f1f82bda5ed807889edd67031f24b0))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.8](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.7...v1.6.8) (2026-03-29)

### 🐛 Bug Fixes

* **headless:** graceful pre-init state, desktop unit gating, systemd start limits ([f4842c9](https://github.com/ScopeCreep-zip/open-sesame/commit/f4842c9edef8ed33462c99566b2c43f9b2f3137f))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.7](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.6...v1.6.7) (2026-03-24)

### 🐛 Bug Fixes

* **nix:** patch systemd unit ExecStart from /usr/bin/ to nix store path ([e148b7e](https://github.com/ScopeCreep-zip/open-sesame/commit/e148b7e6faffa56c22d784653b3c8618fb99c611))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.6](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.5...v1.6.6) (2026-03-24)

### 🐛 Bug Fixes

* **docs:** correct API docs link from open_sesame to sesame ([6b53245](https://github.com/ScopeCreep-zip/open-sesame/commit/6b532459e04c2f92f2dd94661e6473f23ffb415e))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.5](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.4...v1.6.5) (2026-03-24)

### 🐛 Bug Fixes

* **ci:** downgrade deploy-pages to v4, v5 does not exist ([ccae70b](https://github.com/ScopeCreep-zip/open-sesame/commit/ccae70bf0a7a7b1fa4b09696fc500823bfd8e070))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.4](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.3...v1.6.4) (2026-03-24)

### 🐛 Bug Fixes

* **docs:** publish 63-page mdBook technical reference to GitHub Pages ([074026b](https://github.com/ScopeCreep-zip/open-sesame/commit/074026b1f964826d663b30954526c7cad7b53578))

### 📚 Documentation

* replace v1 docs with 63-page mdBook technical reference ([c879a57](https://github.com/ScopeCreep-zip/open-sesame/commit/c879a575779d0009c41ccf09bec113ab25b3e0aa))
* update README and SECURITY for memfd_secret, Cachix, core-memory ([3667487](https://github.com/ScopeCreep-zip/open-sesame/commit/366748747366c0561da8ace2d918ab9a0c6b503d)), closes [#7-11](https://github.com/ScopeCreep-zip/open-sesame/issues/7-11) [#14](https://github.com/ScopeCreep-zip/open-sesame/issues/14)

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.3](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.2...v1.6.3) (2026-03-24)

### 🐛 Bug Fixes

* **ci:** integrate Nix cache into release DAG, make workflow reusable ([84678e0](https://github.com/ScopeCreep-zip/open-sesame/commit/84678e0946b84c4bec5a59c6c2920b0a10090cc9))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.1...v1.6.2) (2026-03-24)

### 🐛 Bug Fixes

* **ci:** use correct Cachix secret name, accept flake config ([3d6bd51](https://github.com/ScopeCreep-zip/open-sesame/commit/3d6bd51925dedada40cecde413096946f4f3689f))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.6.0...v1.6.1) (2026-03-24)

### 🐛 Bug Fixes

* **nix:** system openssl, ExecStart paths, Cachix binary cache ([bbab414](https://github.com/ScopeCreep-zip/open-sesame/commit/bbab4143605af4d3434b4b70aea5187471d0bb58))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.6.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.5.2...v1.6.0) (2026-03-24)

### ✨ Features

* **core-memory:** page-aligned secure memory allocator with guard pages ([ffad7e0](https://github.com/ScopeCreep-zip/open-sesame/commit/ffad7e00252b7c391c4c92b98f7edd7894182a76))
* **security:** memfd_secret backend, zero-copy deserialization, structured audit logging ([901d236](https://github.com/ScopeCreep-zip/open-sesame/commit/901d236d348eafff2223c34a6358723330666dbe))

### 🐛 Bug Fixes

* **ci:** raise RLIMIT_MEMLOCK for ProtectedAlloc tests and builds ([1668a79](https://github.com/ScopeCreep-zip/open-sesame/commit/1668a7950b959133240b7854ae0a77bca0f9650d))
* **docs:** update GitHub Pages landing page for two-package model ([c43229c](https://github.com/ScopeCreep-zip/open-sesame/commit/c43229c9369b1c7c6e088b80a1f0a4687bc07278))
* remove unused zeroize import from daemon-secrets crud ([0a17f35](https://github.com/ScopeCreep-zip/open-sesame/commit/0a17f351de83668aca61835692ac869fa96ae71e))
* **security:** eliminate all heap exposure paths for secret-carrying types ([bb19ea6](https://github.com/ScopeCreep-zip/open-sesame/commit/bb19ea65fbbdafc7e8d5b74e2dc438eebcea0464))
* **security:** eliminate heap exposure in SecureBytes-to-SensitiveBytes transfer ([4786eb1](https://github.com/ScopeCreep-zip/open-sesame/commit/4786eb137d2a3a5557d5a722deb652e05e485974))
* **security:** eliminate remaining heap copies in daemon-secrets unlock and CRUD ([7d04627](https://github.com/ScopeCreep-zip/open-sesame/commit/7d0462725e91be2ea73668112cd569f9ac556a80))
* **security:** require memfd_secret, remove soft-mlock, zero-copy serde visitor ([889d1c6](https://github.com/ScopeCreep-zip/open-sesame/commit/889d1c6db4aaa79b02a0aeff517cd66195d90221))
* **systemd:** add LimitMEMLOCK=64M to all daemon units, improve postinst output ([4692f28](https://github.com/ScopeCreep-zip/open-sesame/commit/4692f2823590ca48c84255106f09ccfd32dc38a9))

### 📚 Documentation

* comprehensive README with visual composition and progressive disclosure ([118fca3](https://github.com/ScopeCreep-zip/open-sesame/commit/118fca35b103a3178b10fe910c9ba9b805457753))
* replace packages table with blockquotes for GitHub rendering ([fadd531](https://github.com/ScopeCreep-zip/open-sesame/commit/fadd5317938f7b56904aea313863cb36bf0b769d))
* rewrite README intro for progressive disclosure ([ca8c65c](https://github.com/ScopeCreep-zip/open-sesame/commit/ca8c65c6bca1294adc2be0fe627a8ac1d7985fb1))
* split Quick Start into one-command-per-codeblock for copy/paste ([865e68e](https://github.com/ScopeCreep-zip/open-sesame/commit/865e68e40f330109d512b0c6c39790f794641012))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.5.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.5.1...v1.5.2) (2026-03-22)

### 🐛 Bug Fixes

* **license:** correct Cargo.toml to GPL-3.0-only, overhaul README ([fb593de](https://github.com/ScopeCreep-zip/open-sesame/commit/fb593de7fc63c4e9b9a6841caae87a9d8de399ad))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.5.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.5.0...v1.5.1) (2026-03-22)

### 🐛 Bug Fixes

* **ci:** strip dpkg-deb trailing blank lines from APT Packages index ([eefcf27](https://github.com/ScopeCreep-zip/open-sesame/commit/eefcf27638a949c3239c76ad24d04cc433f99f91))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update
```

**Desktop** (window switcher + clipboard + input + headless):
```bash
sudo apt install -y open-sesame open-sesame-desktop
```

**Headless** (secrets, profiles, launcher, snippets — no GUI):
```bash
sudo apt install -y open-sesame
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

### open-sesame (headless)
- **Encrypted secret vaults** with multi-factor auth (password + SSH agent)
- **Trust profiles** with context-driven activation
- **Application launcher** with fuzzy search and secret injection
- **Snippet expansion** with variable substitution

### open-sesame-desktop (requires open-sesame)
- **Alt+Space** — Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** — Quick-switch to previous window
- **Clipboard manager** with security classification
- **Keyboard input capture** for compositor-independent shortcuts

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** — Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** — Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
gh attestation verify "open-sesame-desktop-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.5.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.4.2...v1.5.0) (2026-03-22)

### ✨ Features

* **packaging:** split into open-sesame (headless) and open-sesame-desktop packages ([627f7a8](https://github.com/ScopeCreep-zip/open-sesame/commit/627f7a8e2292924091b200e8846e9dc1eccc4d4f))

### 🐛 Bug Fixes

* **security:** harden memory protection, IPC clearance, and sandbox resilience ([1601fb4](https://github.com/ScopeCreep-zip/open-sesame/commit/1601fb4e857e31c554142979cd60255c8d80af56))
* **wm,launcher:** audit remediations, launch pipeline, overlay rewrite ([0108d77](https://github.com/ScopeCreep-zip/open-sesame/commit/0108d779abc1016b2237ff3bd405879b059cf257))

### ♻️ Code Refactoring

* **core-config:** decompose schema and loader into domain modules ([b828345](https://github.com/ScopeCreep-zip/open-sesame/commit/b8283452f1a62cb275569ad2aa90b1de476181f7))
* **core-ipc:** split noise.rs into protocol transport and key management ([284f947](https://github.com/ScopeCreep-zip/open-sesame/commit/284f947b07c53378904b0e70c4ceb43c0604e375))
* **core-types:** decompose monolithic lib.rs into flat module structure ([ccbe8d2](https://github.com/ScopeCreep-zip/open-sesame/commit/ccbe8d2c46d84719a784f36646d00d2e3a49e685))
* **daemon-launcher,daemon-wm:** final decomposition wave ([b96b231](https://github.com/ScopeCreep-zip/open-sesame/commit/b96b2317980e152a8baf630409cb9b47c5975b8e))
* **daemon-profile:** decompose monolithic main.rs into flat module structure ([5eb22c3](https://github.com/ScopeCreep-zip/open-sesame/commit/5eb22c3000de3a10193b16f5d146e78331d47ea0))
* **daemon-secrets:** decompose monolithic main.rs into flat module structure ([3fc9000](https://github.com/ScopeCreep-zip/open-sesame/commit/3fc9000c195bdf62262b09ab6b2b9637e2084a04))
* **daemon-wm:** extract commands, sandbox, and ipc_keys from main.rs ([dca7522](https://github.com/ScopeCreep-zip/open-sesame/commit/dca75229c4d1d9d2c6cc20768db7695738f935d1))
* **open-sesame:** decompose monolithic main.rs into flat module structure ([b504ed8](https://github.com/ScopeCreep-zip/open-sesame/commit/b504ed81df079c7b6b351c706de9fc7f7ee0cece))
* **platform-linux:** decompose compositor.rs for multi-backend support ([346630d](https://github.com/ScopeCreep-zip/open-sesame/commit/346630d88743ec2e6befc4ebec3c667091afab12))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.4.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.4.1...v1.4.2) (2026-03-20)

### 🐛 Bug Fixes

* **ci:** remove trailing blank line from apt Packages file ([86187cb](https://github.com/ScopeCreep-zip/open-sesame/commit/86187cb55c262b35710c562b7356cf85488632f2))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.4.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.4.0...v1.4.1) (2026-03-17)

### 🐛 Bug Fixes

* **auth:** match All-mode vault key derivation between init and daemon-secrets ([71d63b5](https://github.com/ScopeCreep-zip/open-sesame/commit/71d63b5d13d6adc0f03a2a47019e2bcc76565b73))
* **auth:** unwrap real master key from PasswordWrapBlob during SSH enrollment ([dd63caa](https://github.com/ScopeCreep-zip/open-sesame/commit/dd63caac8e916c496a45ed458e0d0cf5e806821e))
* **security:** audit remediations, centralize UUID and profile constants ([eec1a04](https://github.com/ScopeCreep-zip/open-sesame/commit/eec1a04ea859b88ed7a167ddb4bb7f40bbe1f772))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.4.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.3.2...v1.4.0) (2026-03-17)

### ✨ Features

* **auth:** multi-factor vault auth policy engine ([957d113](https://github.com/ScopeCreep-zip/open-sesame/commit/957d1135ecd97731fdddb95c804940a9d6ea17e5))
* **auth:** multi-factor vault auth policy engine ([b908f80](https://github.com/ScopeCreep-zip/open-sesame/commit/b908f80e23328dfdb4bb785997827ab8e9e5abdf))
* **cli,auth:** require explicit SSH key selection for enrollment ([4ad176c](https://github.com/ScopeCreep-zip/open-sesame/commit/4ad176c58de7120a39f6f14263a3a49b8ed48bf4))
* **sandbox:** resolve nix store symlinks for Landlock config access ([aed1a9d](https://github.com/ScopeCreep-zip/open-sesame/commit/aed1a9d265a465354a539456d4d31fd742dbb8f9))

### 🐛 Bug Fixes

* **init:** bootstrap runtime dir before starting systemd services ([17df9c4](https://github.com/ScopeCreep-zip/open-sesame/commit/17df9c4f54a24fd2406857f7fbeea04a4676fa4c))
* **ipc:** evict stale connection on key rotation reconnect ([b89cfa8](https://github.com/ScopeCreep-zip/open-sesame/commit/b89cfa888cba533ef161eaf4a18ddf833428d50d))
* **nix:** update outputHashes keys for cosmic-protocols 0.2.0 ([37767f5](https://github.com/ScopeCreep-zip/open-sesame/commit/37767f5e578338c017a5a244209dbe6141d30728))
* **sandbox:** add NOTIFY_SOCKET Landlock rule to daemon-wm, add sd_notify diagnostics ([f147dc4](https://github.com/ScopeCreep-zip/open-sesame/commit/f147dc40204b733e7ada7153e0f45b7a629f360c))
* **sandbox:** add SIGSYS handler for seccomp violation visibility ([2a4e84f](https://github.com/ScopeCreep-zip/open-sesame/commit/2a4e84fc6a5b4255ba0f30e1df5bf9bf23775d4d))
* **sandbox:** complete seccomp allowlists for daemon-wm and daemon-secrets ([3eaf332](https://github.com/ScopeCreep-zip/open-sesame/commit/3eaf33227cc1b8a8bd5cda44b68cd9cfd14005f1))
* **seccomp:** add fsync to daemon-secrets, launcher, clipboard allowlists ([02803bd](https://github.com/ScopeCreep-zip/open-sesame/commit/02803bd98e1777333695063f1de513e38ebe02db))
* **seccomp:** add inotify syscalls for config hot-reload, add watchdog visibility ([302d347](https://github.com/ScopeCreep-zip/open-sesame/commit/302d3477de1134348501b0781bc95bf972ff7835))
* **seccomp:** add readlink to 4 daemon allowlists (strace-verified) ([2a6167a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a6167a98a84e59cd143e66cfb87547db3b7f720))
* **secrets:** add missing SQLite WAL syscalls, application-owned bootstrap ([6bad5ca](https://github.com/ScopeCreep-zip/open-sesame/commit/6bad5ca02aaeb5a3c76c352f2a6e28cc70f046a5))
* **systemd:** add missing ReadWritePaths for clipboard cache and fontconfig ([43baa4a](https://github.com/ScopeCreep-zip/open-sesame/commit/43baa4aae2f19eff8033caeb400c7e97adc22004))
* **systemd:** add RuntimeDirectory=pds to all units for mount namespace bootstrap ([7ba4869](https://github.com/ScopeCreep-zip/open-sesame/commit/7ba4869d7c94769c2db2c35901786f3ebcafe854))
* **systemd:** align all units — Type=notify, watchdog, hardening, correct paths ([a3d9d10](https://github.com/ScopeCreep-zip/open-sesame/commit/a3d9d104bc45f53db50d92ede547705855d34314))
* **systemd:** use tmpfiles.d for runtime dir, drop broken RuntimeDirectory ([080ff4d](https://github.com/ScopeCreep-zip/open-sesame/commit/080ff4d6bc0c878b41321ed0ffa94ba5a96a40dd))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.3.2](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.3.1...v1.3.2) (2026-03-16)

### 🐛 Bug Fixes

* **sandbox:** add D-Bus and Wayland syscalls to daemon-profile seccomp allowlist ([f63e7a6](https://github.com/ScopeCreep-zip/open-sesame/commit/f63e7a6ffd97c01e6f73fe91bec07be8ac25bda6))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.3.1](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.3.0...v1.3.1) (2026-03-16)

### 🐛 Bug Fixes

* **sandbox,packaging:** enforce seccomp KillProcess, update v2 paths and metadata ([eae00c0](https://github.com/ScopeCreep-zip/open-sesame/commit/eae00c0ca354be227f10d001e406b651d22d04f0))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.3.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.2.0...v1.3.0) (2026-03-16)

### ✨ Features

* **auth,sandbox:** SSH agent forwarding support for multi-user VMs ([c6ebf0f](https://github.com/ScopeCreep-zip/open-sesame/commit/c6ebf0ff39fae1296cd91c6dd71873e991f04b36))
* **auth,wm,secrets:** add core-auth crate, inline vault unlock UX, and SSH unlock handler ([b6546fb](https://github.com/ScopeCreep-zip/open-sesame/commit/b6546fbc19a613f12d0b2fa8582dbc094af10719))
* **cli:** add `sesame export` command with env var security denylist ([10546d9](https://github.com/ScopeCreep-zip/open-sesame/commit/10546d94643e6ff50fc2018105a8a01543a0a9f7))
* **cli:** multi-profile CSV support with SESAME_PROFILES env var ([dcdfc7a](https://github.com/ScopeCreep-zip/open-sesame/commit/dcdfc7a08c1aef885d1c2d61e038fe61b81c0c3c))
* **cli:** resident fast-path for overlay activation (~2ms vs ~160ms) ([b432357](https://github.com/ScopeCreep-zip/open-sesame/commit/b432357dcbaff6ef1a110b9376744bf6838b4249))
* **compositor:** implement CosmicBackend with ext_foreign_toplevel + zcosmic_toplevel protocols ([caa15d9](https://github.com/ScopeCreep-zip/open-sesame/commit/caa15d93cf4049bd2fd951638984c49a5092a3e0))
* **core:** implement Phase 1 foundation — types, config, ipc, crypto, profile schema ([536f0ea](https://github.com/ScopeCreep-zip/open-sesame/commit/536f0ea309693bb5ba7dd05a94fb43a7030815a1))
* **core:** pre-work for vault unlock UX and auth backend ([e3d0b91](https://github.com/ScopeCreep-zip/open-sesame/commit/e3d0b918a8b3d8305ed48908e8d5d13712c40874))
* **crypto,profile:** add dual-algorithm KDF/HKDF and audit action variants ([bbb7e24](https://github.com/ScopeCreep-zip/open-sesame/commit/bbb7e24a7748b274267873a784e3e84456bf4c59))
* **deps:** add ssh-key and ssh-agent-client-rs for SSH agent vault unlock ([1cd2818](https://github.com/ScopeCreep-zip/open-sesame/commit/1cd2818f38241666a5d083545bf928ff25166fe9))
* **init,crypto,ipc:** installation ceremony, SHA-256 audit, trust vectors ([64c25cf](https://github.com/ScopeCreep-zip/open-sesame/commit/64c25cf7a32959950eab240488b9c90c4b6fcbb4))
* **init:** add `sesame init` OOBE command, fix daemon-wm sandbox for GTK4 ([3ffa5cc](https://github.com/ScopeCreep-zip/open-sesame/commit/3ffa5cce458983c62bba9d654014727390c5b8be))
* **input,wm:** route keyboard events via daemon-input IPC for compositor-independent overlay input ([8f26e53](https://github.com/ScopeCreep-zip/open-sesame/commit/8f26e5317609b26ae4d6f3d122dd0374dcb53cd2))
* **launcher:** composable launch profiles with secret injection and devshell wrapping ([d346510](https://github.com/ScopeCreep-zip/open-sesame/commit/d346510663d441181c0e73aa3424cd91a10951c6))
* **nix:** add flake with rustPlatform.buildRustPackage derivation and home-manager module ([63001f3](https://github.com/ScopeCreep-zip/open-sesame/commit/63001f3da7d6012c23e96f1c39f6bd23f147ba93))
* **nix:** add multi-profile and launch profiles support to home-manager module ([a7af80e](https://github.com/ScopeCreep-zip/open-sesame/commit/a7af80e74a4f439d2c9643d97dc58c14462cd647))
* **packaging:** v2 multi-daemon apt/deb packaging and CI pipeline ([66d6ede](https://github.com/ScopeCreep-zip/open-sesame/commit/66d6edee49ff0ca40d1e1bdf61c3ad8becfd73a1))
* **platform:** feature-gate GUI deps behind `desktop` for headless builds ([bcfc62e](https://github.com/ScopeCreep-zip/open-sesame/commit/bcfc62e0645adb46b072d5df353888ef55aaef8f))
* **platform:** implement Phase 1 platform layer skeletons — Linux traits, macOS/Windows module declarations ([d180c3c](https://github.com/ScopeCreep-zip/open-sesame/commit/d180c3c6de4ecaad177dac181bf23d94511f723e))
* **profile,audit,init:** namespace scoping, audit agent threading, installation event ([f806762](https://github.com/ScopeCreep-zip/open-sesame/commit/f806762521ac1ee28a2fce53bad35d69197cbb4c))
* **secrets:** per-vault independent password unlock ([04afea3](https://github.com/ScopeCreep-zip/open-sesame/commit/04afea32a49f0f46cf9a88c957d37df89b9eda8e))
* **security:** harden secret operations and clean up spec references ([d854e55](https://github.com/ScopeCreep-zip/open-sesame/commit/d854e555d7b0a75a8c7b102f84757336e377b31b))
* **security:** implement full protocol hardening omnibus D-001 through D-008 ([c3b21ac](https://github.com/ScopeCreep-zip/open-sesame/commit/c3b21ac9faf01044702c539f9ee40481c77faa8b))
* **types:** add v2.1 type system substrate ([8df9b85](https://github.com/ScopeCreep-zip/open-sesame/commit/8df9b850b03c54e3038b9899cc2a6d0041f0729a))
* v2 programmable desktop suite — IPC hardening, daemon lifecycle, window management, security architecture ([9649507](https://github.com/ScopeCreep-zip/open-sesame/commit/96495070ec6f5ba27c4e075cdfae84303e1fbe4c))
* **wire:** upgrade to wire protocol v3 and expand event schema ([9bb3d12](https://github.com/ScopeCreep-zip/open-sesame/commit/9bb3d12af461586981aa24200858e911d1660bd9))
* **wm:** dynamic KeyboardMode, re-activation cycling, MRU seeding, space key ([f56e160](https://github.com/ScopeCreep-zip/open-sesame/commit/f56e1608362114268665aea677d055452fd82c25))
* **wm:** structured launch error feedback with overlay toast ([a72d4e5](https://github.com/ScopeCreep-zip/open-sesame/commit/a72d4e5c31177ac9c72946392153f5eb76c59080))
* **wm:** wire COSMIC keybindings to daemon-wm overlay activation ([1f14f2f](https://github.com/ScopeCreep-zip/open-sesame/commit/1f14f2fbd23944d54408853226c0348f04671991))
* **wm:** wire inline vault unlock UX with SecureVec password buffer ([a0e5282](https://github.com/ScopeCreep-zip/open-sesame/commit/a0e5282fd189ec7d76cd0e0ae9c0566668e53fbd))
* **workspace:** add --adopt flag to clone for pre-existing directories ([8dc96f9](https://github.com/ScopeCreep-zip/open-sesame/commit/8dc96f92ce5c73da0a1f95d9ffec59bf9838db93))
* **workspace:** add sesame-workspace crate with full CLI integration ([62565ec](https://github.com/ScopeCreep-zip/open-sesame/commit/62565ec8416e9ff522f37380349b94e729c827ca))
* **workspace:** prepare all crates for sesame-workspace integration ([61f75d9](https://github.com/ScopeCreep-zip/open-sesame/commit/61f75d98d108dab5254d887089872af4042a0d39))
* **workspace:** scaffold v2 21-crate workspace with nix devShell ([e28d2a5](https://github.com/ScopeCreep-zip/open-sesame/commit/e28d2a5e2268d1ad2dd13d1020ac366d64002335))

### 🐛 Bug Fixes

* **auth:** resolve all SSH-agent vault unlock post-implementation risks ([b3c5c24](https://github.com/ScopeCreep-zip/open-sesame/commit/b3c5c241cb109dd993d86e2cf316c6556b0e5cea))
* **ci:** correct apt deps, build gtk4-layer-shell from source ([2a1093f](https://github.com/ScopeCreep-zip/open-sesame/commit/2a1093f9ea2d83ceecd0b5ed9851be11c1a31812))
* **ci:** correct xtask cargo alias, downgrade ci:test to debug build ([7f9a290](https://github.com/ScopeCreep-zip/open-sesame/commit/7f9a290ee5b11d11e9acfc2f7916d8136eb97395))
* **ci:** disable vapi in gtk4-layer-shell build ([a402d27](https://github.com/ScopeCreep-zip/open-sesame/commit/a402d273bd98019d0a8c269d8c32e3b67ebc8fbb))
* **ci:** downgrade gtk4 feature from v4_16 to v4_14 ([5b3f606](https://github.com/ScopeCreep-zip/open-sesame/commit/5b3f606851bbdb1f4895a45180df291c08fed034))
* **cli:** accept piped stdin for unlock and secret-set commands ([18a5749](https://github.com/ScopeCreep-zip/open-sesame/commit/18a5749b5db15250809a5f87fd24af310036fdee))
* **compositor:** remove activate() protocol cleanup that crashes cosmic-comp ([be4e3c3](https://github.com/ScopeCreep-zip/open-sesame/commit/be4e3c3443515f317d5409a675e79f4133411939))
* **compositor:** serialize Wayland protocol operations, reduce poll rate ([d513030](https://github.com/ScopeCreep-zip/open-sesame/commit/d513030c20de3f5a2f9bd0a691c75b56252c2286))
* **compositor:** use proper Wayland roundtrip, clean up dead code ([291e7c8](https://github.com/ScopeCreep-zip/open-sesame/commit/291e7c8d872f86383d991fa3b84c856ab809b668))
* **config:** filter watcher events to config files only, prevent CPU spin feedback loop ([110eb8f](https://github.com/ScopeCreep-zip/open-sesame/commit/110eb8f93c44a0096e0e7af1fcb9744f03859d1c))
* **daemon-wm:** add GTK4/GLib/Wayland syscalls to seccomp allowlist ([722a59c](https://github.com/ScopeCreep-zip/open-sesame/commit/722a59c778d3a090a029732960db02d8cfd6ce47))
* **docs:** resolve all rustdoc broken and private intra-doc links ([8cd0ebc](https://github.com/ScopeCreep-zip/open-sesame/commit/8cd0ebcb6ff8ca0b0927221952321c7b7cb24801))
* **init:** recover from systemd failed state after wipe-reset cycle ([39dfc28](https://github.com/ScopeCreep-zip/open-sesame/commit/39dfc28d94a2ca215fc7c3ea1d74bbeb1ab8aa02))
* **init:** support non-TTY stdin for wipe confirmation prompt ([f838c5a](https://github.com/ScopeCreep-zip/open-sesame/commit/f838c5af8bbfbd487e708b0567701c40fcfba795))
* **input:** drain evdev buffer before synthetic Alt-release on grab activation ([90f4a7a](https://github.com/ScopeCreep-zip/open-sesame/commit/90f4a7a9cc69ecacc2bf524339b54fea4988da25))
* **input:** forward Alt/Meta releases unconditionally, remove synthetic ([1f43e1f](https://github.com/ScopeCreep-zip/open-sesame/commit/1f43e1fe1875981c87b4d03a21a2886de6e2c9c0))
* **input:** remove synthetic Alt-release on grab activation ([f938807](https://github.com/ScopeCreep-zip/open-sesame/commit/f938807dc9933ad62415abea8b8bf9fcdf5e0ae7))
* **ipc,compositor:** eliminate silent RPC timeouts, fix Wayland protocol object lifecycle ([f3f8d0b](https://github.com/ScopeCreep-zip/open-sesame/commit/f3f8d0b5d8f65e6064b0955628933c937e7ca30b))
* **ipc:** add BusClient::shutdown() to flush outbound frames before disconnect ([ad6e29c](https://github.com/ScopeCreep-zip/open-sesame/commit/ad6e29cb2eed11a4029107cb3ae6f9145d56cb16))
* **ipc:** eliminate status/profile response race between daemon-profile and daemon-secrets ([a0883c1](https://github.com/ScopeCreep-zip/open-sesame/commit/a0883c1fd862c0faa20ca43f95a000e53a77bcde))
* **ipc:** handle outbound channel close in I/O task select loop ([44be47b](https://github.com/ScopeCreep-zip/open-sesame/commit/44be47b09555ef098f2cd071555bd2978526ce9c))
* **ipc:** prevent message feedback loops with self-sender guards ([4560ca5](https://github.com/ScopeCreep-zip/open-sesame/commit/4560ca5213acb5d2e33660b4d00ff62bb31b3733))
* **ipc:** remove skip_serializing_if from postcard-encoded LaunchExecuteResponse ([b11d375](https://github.com/ScopeCreep-zip/open-sesame/commit/b11d375c7440bc60e55a21b8a1abe7d72b736d5d))
* **ipc:** resolve daemon-secrets bus race after home-manager rebuild ([bcf395f](https://github.com/ScopeCreep-zip/open-sesame/commit/bcf395fc5d4aa66538a50de8a7e1cf63206f6d61))
* **keybindings:** write to correct COSMIC shortcuts path ([52d05bb](https://github.com/ScopeCreep-zip/open-sesame/commit/52d05bb26f4f8f7eb39d6851b66a859463f3a01d))
* **launcher,secrets,nix:** omnibus bug/UX remediation from manual test sweep ([65fe720](https://github.com/ScopeCreep-zip/open-sesame/commit/65fe7200211abe1248d6eb10eb1f2e45f211a5bc))
* **launcher:** resolve desktop entry IDs with fallback matching ([bad595c](https://github.com/ScopeCreep-zip/open-sesame/commit/bad595cd64e29b279b39ca8b69a438c86944c31d))
* **launcher:** skip Landlock entirely so spawned apps inherit clean sandbox ([1ef7a18](https://github.com/ScopeCreep-zip/open-sesame/commit/1ef7a18349bcd9533ff9636e066facec8cf11658))
* **nix:** add GTK4/Cairo/Pango/glib build inputs to package.nix ([a363132](https://github.com/ScopeCreep-zip/open-sesame/commit/a3631326087f50fc8e3b84b7ce451a2d938e1af4))
* **nix:** HM module places settings directly under profiles.default.wm ([e00ceca](https://github.com/ScopeCreep-zip/open-sesame/commit/e00cecadac74e7c01b2e245365f654be86972123))
* **nix:** include sesame-workspace crate in nix source filter ([ce46f7f](https://github.com/ScopeCreep-zip/open-sesame/commit/ce46f7f9e54d8afd2ee84211ec839333ee46d6c6))
* **platform:** override COSMIC system_actions for Alt+Tab instead of competing Spawn bindings ([2c2ef5d](https://github.com/ScopeCreep-zip/open-sesame/commit/2c2ef5d9c57afa3359c5a566fedfd7b539db5cc7))
* **profile,nix:** validate profile names and fix HM config path ([444568c](https://github.com/ScopeCreep-zip/open-sesame/commit/444568ce39ba548a9e68830edf258362ea6f3105))
* resolve all clippy warnings across workspace ([18a4e43](https://github.com/ScopeCreep-zip/open-sesame/commit/18a4e439dd50eda8b7bd362bf7f5b7578955bd00))
* **sandbox:** add getdents64 syscall, use WAYLAND_DISPLAY for wm ([e7c6bde](https://github.com/ScopeCreep-zip/open-sesame/commit/e7c6bde80b9c8b854c8cfe102eb08f75eb3a42d3))
* **sandbox:** add getuid syscall, revert seccomp to KillProcess ([faad0b3](https://github.com/ScopeCreep-zip/open-sesame/commit/faad0b3332dae3dc11ea4ae36f8947b3ae737cca))
* **sandbox:** add missing tokio-essential syscalls to seccomp profiles ([d1d62cb](https://github.com/ScopeCreep-zip/open-sesame/commit/d1d62cb8166fb7f3e183515fdb3033b9cca4b61a))
* **sandbox:** complete seccomp allowlists for all sandboxed daemons ([25ae51d](https://github.com/ScopeCreep-zip/open-sesame/commit/25ae51d24c7e000530e7f3dc7af70ea74bfd1e31))
* **sandbox:** ensure runtime dir exists before Landlock PathFd ([b94f11f](https://github.com/ScopeCreep-zip/open-sesame/commit/b94f11fbf71d0db681b808155ca58f4ea4d143c0))
* **sandbox:** force Nix rebuild — Landlock V6 with AccessNet + Scope ([2ea1e24](https://github.com/ScopeCreep-zip/open-sesame/commit/2ea1e244dfb79a09d866807d49788bb8396cd6eb))
* **sandbox:** fstat PathFd to strip directory-only flags on non-directory inodes ([23ed397](https://github.com/ScopeCreep-zip/open-sesame/commit/23ed3978f631603f752a74e0379d3690acc19970))
* **sandbox:** revert seccomp to Log mode until allowlists are complete ([64314a9](https://github.com/ScopeCreep-zip/open-sesame/commit/64314a9bb24d0af74c639b2d9279c5547dfb420e))
* **sandbox:** upgrade Landlock ABI V3 to V6 for kernel 6.12+ compatibility ([b1232ae](https://github.com/ScopeCreep-zip/open-sesame/commit/b1232aea463be2d02edff4f61c8a7d228e8cdb79))
* **sandbox:** use directory-level Landlock rules for key rotation, gate activation log on success ([20ba9ed](https://github.com/ScopeCreep-zip/open-sesame/commit/20ba9edeb1671529b0825bff7f618d7ad711669d))
* **sandbox:** use file-only landlock access rights for non-directory paths ([9fc502a](https://github.com/ScopeCreep-zip/open-sesame/commit/9fc502acf1c9f1c40ad03bd8e29ad7a6828ebd90))
* **sandbox:** use ReadWriteFile for D-Bus socket in daemon-secrets ([26faaa2](https://github.com/ScopeCreep-zip/open-sesame/commit/26faaa207baa0e537dafd218d1f324d9abdafb02))
* **secrets:** broadcast lock state changes so daemon-profile can track them ([2bd9604](https://github.com/ScopeCreep-zip/open-sesame/commit/2bd960453d5e26d84604b999d7d6552125d15f0a))
* **secrets:** return Ok(true) to continue event loop when ignoring non-profile senders ([c13ca1f](https://github.com/ScopeCreep-zip/open-sesame/commit/c13ca1f1a797f95dda33681aae95e141202793f8))
* **systemd:** preserve NOTIFY_SOCKET for watchdog keepalives ([d3b130b](https://github.com/ScopeCreep-zip/open-sesame/commit/d3b130b23a78af2082bc747ef629f6e716edcfe8))
* **wm:** activate profiles after vault unlock before retry launch ([a20156f](https://github.com/ScopeCreep-zip/open-sesame/commit/a20156fabde1d704c5629a28e7bcf2658e68be31))
* **wm:** add landlock rules for vaults dir and SSH agent socket ([68bbed3](https://github.com/ScopeCreep-zip/open-sesame/commit/68bbed391aebb079ebeefacff20f4f99d7090a9a))
* **wm:** add modifier poll grace period and launcher mode ignores Alt release ([f500133](https://github.com/ScopeCreep-zip/open-sesame/commit/f500133d5b857a80fe532b0463e078ffdccbc740))
* **wm:** Alt release commits selection in all modes including launcher ([d59fe22](https://github.com/ScopeCreep-zip/open-sesame/commit/d59fe229371a197f3833069d1b0461ec48533bff))
* **wm:** commit only on Alt release, never on keypress ([2b2e278](https://github.com/ScopeCreep-zip/open-sesame/commit/2b2e278295700b989b1c58a0e6300f9dc113a186))
* **wm:** defer overlay display for invisible quick-switch on fast alt+tab ([516953a](https://github.com/ScopeCreep-zip/open-sesame/commit/516953a6eee8216c0139561f9a0ffb0164d64ece))
* **wm:** derive hint keys from app name first letter, not home row ([a759c55](https://github.com/ScopeCreep-zip/open-sesame/commit/a759c55d4a44509b511f7a60fd0c33737b3f46f9))
* **wm:** dispatch unlock flow commands from launch result, re-acquire keyboard grab ([a17414d](https://github.com/ScopeCreep-zip/open-sesame/commit/a17414d68d69091b6d2b510adc1e9473fd42d191))
* **wm:** empty input region on hidden overlay, fix MRU origin and stale frame ([4a07e51](https://github.com/ScopeCreep-zip/open-sesame/commit/4a07e51eedd9c207fec10bcf792ef6084ba3ca2a))
* **wm:** isolate activation connection and allow GPU access in sandbox ([1a21f48](https://github.com/ScopeCreep-zip/open-sesame/commit/1a21f4839bf16dc91bb8f691e46f07d48368130b))
* **wm:** keep layer surface permanently mapped to prevent cosmic-comp disconnect ([f1348df](https://github.com/ScopeCreep-zip/open-sesame/commit/f1348df3c547a92362ea8987e1bcc70230d21bb3))
* **wm:** launcher activates with zero windows ([e4148e5](https://github.com/ScopeCreep-zip/open-sesame/commit/e4148e525c51ba9dff54c569282ac50ece4d6ee6))
* **wm:** move window list polling to dedicated OS thread ([a1ca7a8](https://github.com/ScopeCreep-zip/open-sesame/commit/a1ca7a80f7b347659159661184d0c393fc2f5dbc))
* **wm:** MRU stack ordering and clippy lint on reorder signature ([a3d0942](https://github.com/ScopeCreep-zip/open-sesame/commit/a3d094249486bbf58faff02dbd842019c577138a))
* **wm:** poll modifier state to detect Alt release missed during compositor race ([2e16314](https://github.com/ScopeCreep-zip/open-sesame/commit/2e16314501c23bd823afbe099f4e99a8151d5294))
* **wm:** prevent modifier poll premature commit on IPC re-activation ([053f287](https://github.com/ScopeCreep-zip/open-sesame/commit/053f287bd89b7be80a2d744e6963b1f3047bd189))
* **wm:** prevent overlay freeze during launch IPC and stale activations ([16c08b0](https://github.com/ScopeCreep-zip/open-sesame/commit/16c08b067b4da9f3426ab71ca888dfa837b9eb16))
* **wm:** promote auto-unlock failure logs from debug to info/warn ([2e8b7fb](https://github.com/ScopeCreep-zip/open-sesame/commit/2e8b7fb5600b3e8738ad726ad8c9cf41b224e413))
* **wm:** publish overlay events at Internal level, add backward overlay variant ([e08262f](https://github.com/ScopeCreep-zip/open-sesame/commit/e08262f651c7cde33f2c67d02d6a4e341a1b6b8b))
* **wm:** quick-switch on fast alt release, non-blocking border hint ([336eea0](https://github.com/ScopeCreep-zip/open-sesame/commit/336eea0b682988267c15c9a2f1b008bba519770a))
* **wm:** reliable keyboard focus acquisition for launcher without focused window ([410e1bf](https://github.com/ScopeCreep-zip/open-sesame/commit/410e1bfca87db95bcaade9f4ec4456f92404b523))
* **wm:** resolve unlock UX rendering, feedback, and AlreadyUnlocked loop ([9d2fbd0](https://github.com/ScopeCreep-zip/open-sesame/commit/9d2fbd0d8216abcc23d6e5c408b0684609fcdc8f))
* **wm:** rotate origin window to bottom of picker display order ([b510a72](https://github.com/ScopeCreep-zip/open-sesame/commit/b510a7207778934eba8b3cd91bf8453811ae270a))
* **wm:** send ShowBorder immediately on activation, defer only picker ([5a9d199](https://github.com/ScopeCreep-zip/open-sesame/commit/5a9d19959ef3cd9399928066c466e4282bc07f38))
* **wm:** show "Launch <app>" instead of "No matches" for staged launches ([bfb2c42](https://github.com/ScopeCreep-zip/open-sesame/commit/bfb2c42b4bbb4a1a3bb7bcb03846d3a00c176ce4))
* **wm:** skip border-only phase, go directly to FullOverlay on activate ([2b79a26](https://github.com/ScopeCreep-zip/open-sesame/commit/2b79a266e726c391a1df73be5a66ea3e0dd5122b))
* **wm:** skip modifier poll when keyboard focus is confirmed ([c2070e1](https://github.com/ScopeCreep-zip/open-sesame/commit/c2070e1a504cefdd7c718af5c98338dc94a0f5a2))
* **wm:** support in-flight direction change during Alt+Tab cycling ([3d2b5be](https://github.com/ScopeCreep-zip/open-sesame/commit/3d2b5be604a1db02ef2e914955e896ecf2b8c1cf))
* **wm:** suppress GTK4 modifier poll when IPC keyboard active, keep launch toast visible ([44c8620](https://github.com/ScopeCreep-zip/open-sesame/commit/44c86209599a104a332e987e96c65ee8a4a2a14d))
* **wm:** sync layer-shell unmap before activation and add sysfs Landlock rules ([44a52b0](https://github.com/ScopeCreep-zip/open-sesame/commit/44a52b0cc0484bf8a20d5009329b3ea672dd9884))
* **wm:** use brief Armed dwell in launcher mode for keyboard focus acquisition ([fcbe789](https://github.com/ScopeCreep-zip/open-sesame/commit/fcbe789f477518e21a1ec503f5ef8e78b0e6e50d))
* **wm:** use imported UnlockRejectedReason instead of fully qualified path ([203e222](https://github.com/ScopeCreep-zip/open-sesame/commit/203e222f5639ed4ebd3d8fc5bbdbcabbe390beea))
* **wm:** use Internal security level for SshUnlockRequest IPC ([217cb64](https://github.com/ScopeCreep-zip/open-sesame/commit/217cb6498678ece70050b0fc4081b0ef999ee12a))

### 📚 Documentation

* rewrite README for v2 multi-daemon architecture ([e93917a](https://github.com/ScopeCreep-zip/open-sesame/commit/e93917ab4f4e8d2ba0831f62c30892bd68aa5704))

### ♻️ Code Refactoring

* **wm:** origin-aware snapshot with tested forward/backward/launcher modes ([f466c5a](https://github.com/ScopeCreep-zip/open-sesame/commit/f466c5a0d9f5212685222537da5de19fefd27c83))
* **wm:** replace imperative state machine with deterministic controller ([83a6225](https://github.com/ScopeCreep-zip/open-sesame/commit/83a622599d919a10b06f12a9458b4502adbf1c75))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.2.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.1.0...v1.2.0) (2025-11-28)

### ✨ Features

* add screenshot to readme and docs ([1ec2b2f](https://github.com/ScopeCreep-zip/open-sesame/commit/1ec2b2f9894ad9040148c6d8a3433c7b2c3863d9))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## [1.1.0](https://github.com/ScopeCreep-zip/open-sesame/compare/v1.0.0...v1.1.0) (2025-11-28)

### ✨ Features

* add slsa level 3 badge to readme and docs ([f85b938](https://github.com/ScopeCreep-zip/open-sesame/commit/f85b93800e336a10fb0167460ff4e6e1a7c699b1))

### 📚 Documentation

* add apt repo setup to quick example in introduction.md ([eb6c60c](https://github.com/ScopeCreep-zip/open-sesame/commit/eb6c60c280de397f0fcdfa5323e9476716569d7e))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## 1.0.0 (2025-11-28)

### ✨ Features

* add CLI binary with argument parsing ([a336281](https://github.com/ScopeCreep-zip/open-sesame/commit/a336281e058674aa8a9362020f3084dc1e36d13f))
* add example configuration file ([594e1ec](https://github.com/ScopeCreep-zip/open-sesame/commit/594e1ec602139a9bffc3761c2d4d169cb0e752a6))
* add library crate with public API ([3a88754](https://github.com/ScopeCreep-zip/open-sesame/commit/3a887548f47b160f3612814435de93d467655b78))
* **app:** add application module exports ([511ece4](https://github.com/ScopeCreep-zip/open-sesame/commit/511ece4ca2d6ac7a7e899ea95ff5838bf4b79477))
* **app:** add application state machine ([3ea528d](https://github.com/ScopeCreep-zip/open-sesame/commit/3ea528dacd6f2889aa147ab167a9b39bb3b733b6))
* **app:** add frame renderer ([20cf2ec](https://github.com/ScopeCreep-zip/open-sesame/commit/20cf2eca903d8a32fabae3eb81610172a27e5ef2))
* **ci:** implement semantic-release for automated versioning ([b8777cc](https://github.com/ScopeCreep-zip/open-sesame/commit/b8777ccf7c8efc57aa1fc45e025f696ede6cd27a))
* **ci:** prepend install instructions to semantic-release notes ([ffa85db](https://github.com/ScopeCreep-zip/open-sesame/commit/ffa85dbc583e88f79fc1e7362939f7d4b2f60daf))
* **config:** add configuration loading and validation ([aa847a6](https://github.com/ScopeCreep-zip/open-sesame/commit/aa847a65d892d7a99cca8f84f6d5e5c7529260b3))
* **config:** add configuration schema and types ([55ad2c8](https://github.com/ScopeCreep-zip/open-sesame/commit/55ad2c8f87d4990527e1c3db5d68cd0d63e53b30)), closes [#b4a0ffb4](https://github.com/ScopeCreep-zip/open-sesame/issues/b4a0ffb4)
* **core:** add hint matching and filtering ([13a8bb5](https://github.com/ScopeCreep-zip/open-sesame/commit/13a8bb5ee41a1eb42aa9a75fce84676c1f9ec9e7))
* **core:** add hint sequence and assignment logic ([18d9060](https://github.com/ScopeCreep-zip/open-sesame/commit/18d90605ad6139cc604213547923b6e2d77dfaa5))
* **core:** add launch command abstraction ([992f80d](https://github.com/ScopeCreep-zip/open-sesame/commit/992f80d221ff37ee2ac38c551b90df9f307d8a01))
* **core:** add window and app identifier types ([15b0305](https://github.com/ScopeCreep-zip/open-sesame/commit/15b0305db1d4cea45644e6ba6e6f8b2fba24245f))
* **input:** add input buffer for typed characters ([e007486](https://github.com/ScopeCreep-zip/open-sesame/commit/e007486bfdc36a64c346af65b61048a0d8af76c6))
* **input:** add keyboard input processor ([f0b555b](https://github.com/ScopeCreep-zip/open-sesame/commit/f0b555becdc581631c1fad7075ebb41edac86459))
* **platform:** add COSMIC keybinding management ([a0ffd66](https://github.com/ScopeCreep-zip/open-sesame/commit/a0ffd665cd0e038dcc7c76390f33e2089d6d0dc7))
* **platform:** add COSMIC theme integration and font resolution ([fa18bbf](https://github.com/ScopeCreep-zip/open-sesame/commit/fa18bbfd30116e1bc3007cbc8e3c5608275ee8ad))
* **platform:** add Wayland protocol integration ([7b00982](https://github.com/ScopeCreep-zip/open-sesame/commit/7b0098210464330f3e726df7ac2c2676eabe98cf))
* **release:** add comprehensive release body with install instructions ([9235505](https://github.com/ScopeCreep-zip/open-sesame/commit/9235505502bf096c6799fab6627af438b76e7490))
* **render:** add render context and pipeline ([d7ead27](https://github.com/ScopeCreep-zip/open-sesame/commit/d7ead27211018634161c18266827cb2d93d11227))
* **render:** add rendering primitives and color types ([690bb48](https://github.com/ScopeCreep-zip/open-sesame/commit/690bb48c434fc6940afa3c3f57d81be41fdfdca2))
* **render:** add text rendering with fontconfig ([5ae04bd](https://github.com/ScopeCreep-zip/open-sesame/commit/5ae04bdd1dbc07ff7b6c3627e081f149a04e405f))
* **ui:** add overlay window component ([b3d5f0d](https://github.com/ScopeCreep-zip/open-sesame/commit/b3d5f0db0de6cb8cbf9b8a4aa1987fcc74ce3929))
* **ui:** add theme configuration ([15cf44e](https://github.com/ScopeCreep-zip/open-sesame/commit/15cf44e4dbc99af1567a931e78130f6d6e6d6c13))
* **util:** add centralized logging handler ([6ca9619](https://github.com/ScopeCreep-zip/open-sesame/commit/6ca961989f9362642bb0a1f9aeb4605da4edbf43))
* **util:** add environment variable loading ([084ff82](https://github.com/ScopeCreep-zip/open-sesame/commit/084ff8286f88d488cc57082a5b61e5688d685bf1))
* **util:** add error types and result helpers ([efabbd3](https://github.com/ScopeCreep-zip/open-sesame/commit/efabbd300277074d88a023b896f6edbbbaaceac9))
* **util:** add instance lock for single-instance enforcement ([1ca174c](https://github.com/ScopeCreep-zip/open-sesame/commit/1ca174c5c88445582bad4c5dcacd783aa9d83c71))
* **util:** add IPC server and client ([c2f9c81](https://github.com/ScopeCreep-zip/open-sesame/commit/c2f9c818eabdbeb199996720704935e7e0f4ba2a))
* **util:** add MRU state persistence ([4c39ddd](https://github.com/ScopeCreep-zip/open-sesame/commit/4c39ddd3ea996b0f3f4c8f64d290eedd28c9c07b))
* **util:** add path utilities for XDG directories ([b3ce5c8](https://github.com/ScopeCreep-zip/open-sesame/commit/b3ce5c80264ee15b555c6e753133c262dad4339e))
* **util:** add timeout utilities ([9dc5f29](https://github.com/ScopeCreep-zip/open-sesame/commit/9dc5f2948775e1f0b656375a9df94e6dca24ce0a))

### 🐛 Bug Fixes

* **build:** consolidate npm packages into setup:npm task for dependency resolution ([0715b7b](https://github.com/ScopeCreep-zip/open-sesame/commit/0715b7b1f14b582d07054f9c990ccfddf2eb005c))
* **ci:** add bash -x tracing and fix SIGPIPE in apt-repo task ([4b2e5d9](https://github.com/ScopeCreep-zip/open-sesame/commit/4b2e5d9104f85f29044bea8be098045912703f21))
* **ci:** add rustfmt/clippy components and disable auto-install ([fbf4c10](https://github.com/ScopeCreep-zip/open-sesame/commit/fbf4c103e04f2b6ec65149f419098cd254dce5f7))
* **ci:** use install_args to install only required tools ([2a9b22a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a9b22aea7edaf9fac8ba96217392a5e65538d07))
* **ci:** use npm install for semantic-release plugins ([774c79b](https://github.com/ScopeCreep-zip/open-sesame/commit/774c79bf4b43b97b35d3f95611fda589121d3a68))
* **ci:** use relative paths for apt repository filename field ([7d6a181](https://github.com/ScopeCreep-zip/open-sesame/commit/7d6a181121bedbced9f4851ff46b443feb401fec))
* **release:** use uname -m compatible package naming and fix badges ([b2d21d0](https://github.com/ScopeCreep-zip/open-sesame/commit/b2d21d03153df4075d8a9678593b51512408bcaa))

### 📚 Documentation

* add mdBook developer guide ([15bd764](https://github.com/ScopeCreep-zip/open-sesame/commit/15bd764f993657079499a67281cf97e8bd1f0308))
* add mdBook user guide ([b842be7](https://github.com/ScopeCreep-zip/open-sesame/commit/b842be7fa2e49e2f16942985ef581cbe33b71901))
* add project README ([839d5b1](https://github.com/ScopeCreep-zip/open-sesame/commit/839d5b148063dfa83e34910d4bea0755a09ff845))
* add security policy ([c9f9324](https://github.com/ScopeCreep-zip/open-sesame/commit/c9f9324b4c93ed9fdc5ae1544c6acb6bb0c00ac7))
* add source code architecture README ([176f535](https://github.com/ScopeCreep-zip/open-sesame/commit/176f53514eb7ffc57e0dbe6788e39669b53e4a9e))
* add versioning strategy documentation ([782a985](https://github.com/ScopeCreep-zip/open-sesame/commit/782a9856c4b885e616df3a7ae412a0ade34e05ef))

### ♻️ Code Refactoring

* **ci:** unify release workflow with semantic-release ([df140c7](https://github.com/ScopeCreep-zip/open-sesame/commit/df140c77cf78f5b47783741553cd11d153f0efbc))

### 📦 Build System

* add Cargo.lock for reproducible builds ([d8de7bc](https://github.com/ScopeCreep-zip/open-sesame/commit/d8de7bc57ff0043ae3a3ca61e3a3e16ce9b1c600))
* add Debian postinst script ([a883f81](https://github.com/ScopeCreep-zip/open-sesame/commit/a883f81f919f14bf2b5b95c3791fc3cfcb0e39c8))
* add mise task runner configuration ([c048c11](https://github.com/ScopeCreep-zip/open-sesame/commit/c048c11f1d39d269632ea7e291b628a64a67b439))
* add xtask for documentation generation ([39c70cd](https://github.com/ScopeCreep-zip/open-sesame/commit/39c70cd3f9b6a7114c33e7c7d1e726a1a09656fd))

### 👷 CI/CD

* add continuous integration workflow ([b8c1200](https://github.com/ScopeCreep-zip/open-sesame/commit/b8c1200f3dce430cc5eacc4c753b65761cc0ed31))
* add GitHub Pages template ([015a0e4](https://github.com/ScopeCreep-zip/open-sesame/commit/015a0e4c38460d51a10ff34d3b486d12d8acd0ce)), closes [#f4f4f4](https://github.com/ScopeCreep-zip/open-sesame/issues/f4f4f4) [#0066cc](https://github.com/ScopeCreep-zip/open-sesame/issues/0066cc) [#0055aa](https://github.com/ScopeCreep-zip/open-sesame/issues/0055aa)
* add release workflow with APT repository ([a2c8570](https://github.com/ScopeCreep-zip/open-sesame/commit/a2c857044d6815bdf6d20810991cae001bd7b0e2))
* migrate workflows to jdx/mise-action@v3 ([1d4b4b1](https://github.com/ScopeCreep-zip/open-sesame/commit/1d4b4b18ddf71eb72187b8615c56f8de3e118a0c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify "open-sesame-linux-$(uname -m).deb" --owner ScopeCreep-zip
```

---

## 1.0.0 (2025-11-28)

### ✨ Features

* add CLI binary with argument parsing ([a336281](https://github.com/ScopeCreep-zip/open-sesame/commit/a336281e058674aa8a9362020f3084dc1e36d13f))
* add example configuration file ([594e1ec](https://github.com/ScopeCreep-zip/open-sesame/commit/594e1ec602139a9bffc3761c2d4d169cb0e752a6))
* add library crate with public API ([3a88754](https://github.com/ScopeCreep-zip/open-sesame/commit/3a887548f47b160f3612814435de93d467655b78))
* **app:** add application module exports ([511ece4](https://github.com/ScopeCreep-zip/open-sesame/commit/511ece4ca2d6ac7a7e899ea95ff5838bf4b79477))
* **app:** add application state machine ([3ea528d](https://github.com/ScopeCreep-zip/open-sesame/commit/3ea528dacd6f2889aa147ab167a9b39bb3b733b6))
* **app:** add frame renderer ([20cf2ec](https://github.com/ScopeCreep-zip/open-sesame/commit/20cf2eca903d8a32fabae3eb81610172a27e5ef2))
* **ci:** implement semantic-release for automated versioning ([b8777cc](https://github.com/ScopeCreep-zip/open-sesame/commit/b8777ccf7c8efc57aa1fc45e025f696ede6cd27a))
* **ci:** prepend install instructions to semantic-release notes ([ffa85db](https://github.com/ScopeCreep-zip/open-sesame/commit/ffa85dbc583e88f79fc1e7362939f7d4b2f60daf))
* **config:** add configuration loading and validation ([aa847a6](https://github.com/ScopeCreep-zip/open-sesame/commit/aa847a65d892d7a99cca8f84f6d5e5c7529260b3))
* **config:** add configuration schema and types ([55ad2c8](https://github.com/ScopeCreep-zip/open-sesame/commit/55ad2c8f87d4990527e1c3db5d68cd0d63e53b30)), closes [#b4a0ffb4](https://github.com/ScopeCreep-zip/open-sesame/issues/b4a0ffb4)
* **core:** add hint matching and filtering ([13a8bb5](https://github.com/ScopeCreep-zip/open-sesame/commit/13a8bb5ee41a1eb42aa9a75fce84676c1f9ec9e7))
* **core:** add hint sequence and assignment logic ([18d9060](https://github.com/ScopeCreep-zip/open-sesame/commit/18d90605ad6139cc604213547923b6e2d77dfaa5))
* **core:** add launch command abstraction ([992f80d](https://github.com/ScopeCreep-zip/open-sesame/commit/992f80d221ff37ee2ac38c551b90df9f307d8a01))
* **core:** add window and app identifier types ([15b0305](https://github.com/ScopeCreep-zip/open-sesame/commit/15b0305db1d4cea45644e6ba6e6f8b2fba24245f))
* **input:** add input buffer for typed characters ([e007486](https://github.com/ScopeCreep-zip/open-sesame/commit/e007486bfdc36a64c346af65b61048a0d8af76c6))
* **input:** add keyboard input processor ([f0b555b](https://github.com/ScopeCreep-zip/open-sesame/commit/f0b555becdc581631c1fad7075ebb41edac86459))
* **platform:** add COSMIC keybinding management ([a0ffd66](https://github.com/ScopeCreep-zip/open-sesame/commit/a0ffd665cd0e038dcc7c76390f33e2089d6d0dc7))
* **platform:** add COSMIC theme integration and font resolution ([fa18bbf](https://github.com/ScopeCreep-zip/open-sesame/commit/fa18bbfd30116e1bc3007cbc8e3c5608275ee8ad))
* **platform:** add Wayland protocol integration ([7b00982](https://github.com/ScopeCreep-zip/open-sesame/commit/7b0098210464330f3e726df7ac2c2676eabe98cf))
* **release:** add comprehensive release body with install instructions ([9235505](https://github.com/ScopeCreep-zip/open-sesame/commit/9235505502bf096c6799fab6627af438b76e7490))
* **render:** add render context and pipeline ([d7ead27](https://github.com/ScopeCreep-zip/open-sesame/commit/d7ead27211018634161c18266827cb2d93d11227))
* **render:** add rendering primitives and color types ([690bb48](https://github.com/ScopeCreep-zip/open-sesame/commit/690bb48c434fc6940afa3c3f57d81be41fdfdca2))
* **render:** add text rendering with fontconfig ([5ae04bd](https://github.com/ScopeCreep-zip/open-sesame/commit/5ae04bdd1dbc07ff7b6c3627e081f149a04e405f))
* **ui:** add overlay window component ([b3d5f0d](https://github.com/ScopeCreep-zip/open-sesame/commit/b3d5f0db0de6cb8cbf9b8a4aa1987fcc74ce3929))
* **ui:** add theme configuration ([15cf44e](https://github.com/ScopeCreep-zip/open-sesame/commit/15cf44e4dbc99af1567a931e78130f6d6e6d6c13))
* **util:** add centralized logging handler ([6ca9619](https://github.com/ScopeCreep-zip/open-sesame/commit/6ca961989f9362642bb0a1f9aeb4605da4edbf43))
* **util:** add environment variable loading ([084ff82](https://github.com/ScopeCreep-zip/open-sesame/commit/084ff8286f88d488cc57082a5b61e5688d685bf1))
* **util:** add error types and result helpers ([efabbd3](https://github.com/ScopeCreep-zip/open-sesame/commit/efabbd300277074d88a023b896f6edbbbaaceac9))
* **util:** add instance lock for single-instance enforcement ([1ca174c](https://github.com/ScopeCreep-zip/open-sesame/commit/1ca174c5c88445582bad4c5dcacd783aa9d83c71))
* **util:** add IPC server and client ([c2f9c81](https://github.com/ScopeCreep-zip/open-sesame/commit/c2f9c818eabdbeb199996720704935e7e0f4ba2a))
* **util:** add MRU state persistence ([4c39ddd](https://github.com/ScopeCreep-zip/open-sesame/commit/4c39ddd3ea996b0f3f4c8f64d290eedd28c9c07b))
* **util:** add path utilities for XDG directories ([b3ce5c8](https://github.com/ScopeCreep-zip/open-sesame/commit/b3ce5c80264ee15b555c6e753133c262dad4339e))
* **util:** add timeout utilities ([9dc5f29](https://github.com/ScopeCreep-zip/open-sesame/commit/9dc5f2948775e1f0b656375a9df94e6dca24ce0a))

### 🐛 Bug Fixes

* **ci:** add bash -x tracing and fix SIGPIPE in apt-repo task ([4b2e5d9](https://github.com/ScopeCreep-zip/open-sesame/commit/4b2e5d9104f85f29044bea8be098045912703f21))
* **ci:** add rustfmt/clippy components and disable auto-install ([fbf4c10](https://github.com/ScopeCreep-zip/open-sesame/commit/fbf4c103e04f2b6ec65149f419098cd254dce5f7))
* **ci:** use install_args to install only required tools ([2a9b22a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a9b22aea7edaf9fac8ba96217392a5e65538d07))
* **ci:** use npm install for semantic-release plugins ([774c79b](https://github.com/ScopeCreep-zip/open-sesame/commit/774c79bf4b43b97b35d3f95611fda589121d3a68))
* **ci:** use relative paths for apt repository filename field ([7d6a181](https://github.com/ScopeCreep-zip/open-sesame/commit/7d6a181121bedbced9f4851ff46b443feb401fec))
* **release:** use uname -m compatible package naming and fix badges ([b2d21d0](https://github.com/ScopeCreep-zip/open-sesame/commit/b2d21d03153df4075d8a9678593b51512408bcaa))

### 📚 Documentation

* add mdBook developer guide ([15bd764](https://github.com/ScopeCreep-zip/open-sesame/commit/15bd764f993657079499a67281cf97e8bd1f0308))
* add mdBook user guide ([b842be7](https://github.com/ScopeCreep-zip/open-sesame/commit/b842be7fa2e49e2f16942985ef581cbe33b71901))
* add project README ([839d5b1](https://github.com/ScopeCreep-zip/open-sesame/commit/839d5b148063dfa83e34910d4bea0755a09ff845))
* add security policy ([c9f9324](https://github.com/ScopeCreep-zip/open-sesame/commit/c9f9324b4c93ed9fdc5ae1544c6acb6bb0c00ac7))
* add source code architecture README ([176f535](https://github.com/ScopeCreep-zip/open-sesame/commit/176f53514eb7ffc57e0dbe6788e39669b53e4a9e))
* add versioning strategy documentation ([782a985](https://github.com/ScopeCreep-zip/open-sesame/commit/782a9856c4b885e616df3a7ae412a0ade34e05ef))

### ♻️ Code Refactoring

* **ci:** unify release workflow with semantic-release ([df140c7](https://github.com/ScopeCreep-zip/open-sesame/commit/df140c77cf78f5b47783741553cd11d153f0efbc))

### 📦 Build System

* add Cargo.lock for reproducible builds ([d8de7bc](https://github.com/ScopeCreep-zip/open-sesame/commit/d8de7bc57ff0043ae3a3ca61e3a3e16ce9b1c600))
* add Debian postinst script ([a883f81](https://github.com/ScopeCreep-zip/open-sesame/commit/a883f81f919f14bf2b5b95c3791fc3cfcb0e39c8))
* add mise task runner configuration ([c048c11](https://github.com/ScopeCreep-zip/open-sesame/commit/c048c11f1d39d269632ea7e291b628a64a67b439))
* add xtask for documentation generation ([39c70cd](https://github.com/ScopeCreep-zip/open-sesame/commit/39c70cd3f9b6a7114c33e7c7d1e726a1a09656fd))

### 👷 CI/CD

* add continuous integration workflow ([b8c1200](https://github.com/ScopeCreep-zip/open-sesame/commit/b8c1200f3dce430cc5eacc4c753b65761cc0ed31))
* add GitHub Pages template ([015a0e4](https://github.com/ScopeCreep-zip/open-sesame/commit/015a0e4c38460d51a10ff34d3b486d12d8acd0ce)), closes [#f4f4f4](https://github.com/ScopeCreep-zip/open-sesame/issues/f4f4f4) [#0066cc](https://github.com/ScopeCreep-zip/open-sesame/issues/0066cc) [#0055aa](https://github.com/ScopeCreep-zip/open-sesame/issues/0055aa)
* add release workflow with APT repository ([a2c8570](https://github.com/ScopeCreep-zip/open-sesame/commit/a2c857044d6815bdf6d20810991cae001bd7b0e2))
* migrate workflows to jdx/mise-action@v3 ([1d4b4b1](https://github.com/ScopeCreep-zip/open-sesame/commit/1d4b4b18ddf71eb72187b8615c56f8de3e118a0c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify open-sesame_*.deb --owner ScopeCreep-zip
```

---

## 1.0.0 (2025-11-28)

### ✨ Features

* add CLI binary with argument parsing ([a336281](https://github.com/ScopeCreep-zip/open-sesame/commit/a336281e058674aa8a9362020f3084dc1e36d13f))
* add example configuration file ([594e1ec](https://github.com/ScopeCreep-zip/open-sesame/commit/594e1ec602139a9bffc3761c2d4d169cb0e752a6))
* add library crate with public API ([3a88754](https://github.com/ScopeCreep-zip/open-sesame/commit/3a887548f47b160f3612814435de93d467655b78))
* **app:** add application module exports ([511ece4](https://github.com/ScopeCreep-zip/open-sesame/commit/511ece4ca2d6ac7a7e899ea95ff5838bf4b79477))
* **app:** add application state machine ([3ea528d](https://github.com/ScopeCreep-zip/open-sesame/commit/3ea528dacd6f2889aa147ab167a9b39bb3b733b6))
* **app:** add frame renderer ([20cf2ec](https://github.com/ScopeCreep-zip/open-sesame/commit/20cf2eca903d8a32fabae3eb81610172a27e5ef2))
* **ci:** implement semantic-release for automated versioning ([b8777cc](https://github.com/ScopeCreep-zip/open-sesame/commit/b8777ccf7c8efc57aa1fc45e025f696ede6cd27a))
* **ci:** prepend install instructions to semantic-release notes ([ffa85db](https://github.com/ScopeCreep-zip/open-sesame/commit/ffa85dbc583e88f79fc1e7362939f7d4b2f60daf))
* **config:** add configuration loading and validation ([aa847a6](https://github.com/ScopeCreep-zip/open-sesame/commit/aa847a65d892d7a99cca8f84f6d5e5c7529260b3))
* **config:** add configuration schema and types ([55ad2c8](https://github.com/ScopeCreep-zip/open-sesame/commit/55ad2c8f87d4990527e1c3db5d68cd0d63e53b30)), closes [#b4a0ffb4](https://github.com/ScopeCreep-zip/open-sesame/issues/b4a0ffb4)
* **core:** add hint matching and filtering ([13a8bb5](https://github.com/ScopeCreep-zip/open-sesame/commit/13a8bb5ee41a1eb42aa9a75fce84676c1f9ec9e7))
* **core:** add hint sequence and assignment logic ([18d9060](https://github.com/ScopeCreep-zip/open-sesame/commit/18d90605ad6139cc604213547923b6e2d77dfaa5))
* **core:** add launch command abstraction ([992f80d](https://github.com/ScopeCreep-zip/open-sesame/commit/992f80d221ff37ee2ac38c551b90df9f307d8a01))
* **core:** add window and app identifier types ([15b0305](https://github.com/ScopeCreep-zip/open-sesame/commit/15b0305db1d4cea45644e6ba6e6f8b2fba24245f))
* **input:** add input buffer for typed characters ([e007486](https://github.com/ScopeCreep-zip/open-sesame/commit/e007486bfdc36a64c346af65b61048a0d8af76c6))
* **input:** add keyboard input processor ([f0b555b](https://github.com/ScopeCreep-zip/open-sesame/commit/f0b555becdc581631c1fad7075ebb41edac86459))
* **platform:** add COSMIC keybinding management ([a0ffd66](https://github.com/ScopeCreep-zip/open-sesame/commit/a0ffd665cd0e038dcc7c76390f33e2089d6d0dc7))
* **platform:** add COSMIC theme integration and font resolution ([fa18bbf](https://github.com/ScopeCreep-zip/open-sesame/commit/fa18bbfd30116e1bc3007cbc8e3c5608275ee8ad))
* **platform:** add Wayland protocol integration ([7b00982](https://github.com/ScopeCreep-zip/open-sesame/commit/7b0098210464330f3e726df7ac2c2676eabe98cf))
* **release:** add comprehensive release body with install instructions ([9235505](https://github.com/ScopeCreep-zip/open-sesame/commit/9235505502bf096c6799fab6627af438b76e7490))
* **render:** add render context and pipeline ([d7ead27](https://github.com/ScopeCreep-zip/open-sesame/commit/d7ead27211018634161c18266827cb2d93d11227))
* **render:** add rendering primitives and color types ([690bb48](https://github.com/ScopeCreep-zip/open-sesame/commit/690bb48c434fc6940afa3c3f57d81be41fdfdca2))
* **render:** add text rendering with fontconfig ([5ae04bd](https://github.com/ScopeCreep-zip/open-sesame/commit/5ae04bdd1dbc07ff7b6c3627e081f149a04e405f))
* **ui:** add overlay window component ([b3d5f0d](https://github.com/ScopeCreep-zip/open-sesame/commit/b3d5f0db0de6cb8cbf9b8a4aa1987fcc74ce3929))
* **ui:** add theme configuration ([15cf44e](https://github.com/ScopeCreep-zip/open-sesame/commit/15cf44e4dbc99af1567a931e78130f6d6e6d6c13))
* **util:** add centralized logging handler ([6ca9619](https://github.com/ScopeCreep-zip/open-sesame/commit/6ca961989f9362642bb0a1f9aeb4605da4edbf43))
* **util:** add environment variable loading ([084ff82](https://github.com/ScopeCreep-zip/open-sesame/commit/084ff8286f88d488cc57082a5b61e5688d685bf1))
* **util:** add error types and result helpers ([efabbd3](https://github.com/ScopeCreep-zip/open-sesame/commit/efabbd300277074d88a023b896f6edbbbaaceac9))
* **util:** add instance lock for single-instance enforcement ([1ca174c](https://github.com/ScopeCreep-zip/open-sesame/commit/1ca174c5c88445582bad4c5dcacd783aa9d83c71))
* **util:** add IPC server and client ([c2f9c81](https://github.com/ScopeCreep-zip/open-sesame/commit/c2f9c818eabdbeb199996720704935e7e0f4ba2a))
* **util:** add MRU state persistence ([4c39ddd](https://github.com/ScopeCreep-zip/open-sesame/commit/4c39ddd3ea996b0f3f4c8f64d290eedd28c9c07b))
* **util:** add path utilities for XDG directories ([b3ce5c8](https://github.com/ScopeCreep-zip/open-sesame/commit/b3ce5c80264ee15b555c6e753133c262dad4339e))
* **util:** add timeout utilities ([9dc5f29](https://github.com/ScopeCreep-zip/open-sesame/commit/9dc5f2948775e1f0b656375a9df94e6dca24ce0a))

### 🐛 Bug Fixes

* **ci:** add bash -x tracing and fix SIGPIPE in apt-repo task ([4b2e5d9](https://github.com/ScopeCreep-zip/open-sesame/commit/4b2e5d9104f85f29044bea8be098045912703f21))
* **ci:** add rustfmt/clippy components and disable auto-install ([fbf4c10](https://github.com/ScopeCreep-zip/open-sesame/commit/fbf4c103e04f2b6ec65149f419098cd254dce5f7))
* **ci:** use install_args to install only required tools ([2a9b22a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a9b22aea7edaf9fac8ba96217392a5e65538d07))
* **ci:** use npm install for semantic-release plugins ([774c79b](https://github.com/ScopeCreep-zip/open-sesame/commit/774c79bf4b43b97b35d3f95611fda589121d3a68))
* **ci:** use relative paths for apt repository filename field ([7d6a181](https://github.com/ScopeCreep-zip/open-sesame/commit/7d6a181121bedbced9f4851ff46b443feb401fec))

### 📚 Documentation

* add mdBook developer guide ([15bd764](https://github.com/ScopeCreep-zip/open-sesame/commit/15bd764f993657079499a67281cf97e8bd1f0308))
* add mdBook user guide ([b842be7](https://github.com/ScopeCreep-zip/open-sesame/commit/b842be7fa2e49e2f16942985ef581cbe33b71901))
* add project README ([839d5b1](https://github.com/ScopeCreep-zip/open-sesame/commit/839d5b148063dfa83e34910d4bea0755a09ff845))
* add security policy ([c9f9324](https://github.com/ScopeCreep-zip/open-sesame/commit/c9f9324b4c93ed9fdc5ae1544c6acb6bb0c00ac7))
* add source code architecture README ([176f535](https://github.com/ScopeCreep-zip/open-sesame/commit/176f53514eb7ffc57e0dbe6788e39669b53e4a9e))
* add versioning strategy documentation ([782a985](https://github.com/ScopeCreep-zip/open-sesame/commit/782a9856c4b885e616df3a7ae412a0ade34e05ef))

### ♻️ Code Refactoring

* **ci:** unify release workflow with semantic-release ([df140c7](https://github.com/ScopeCreep-zip/open-sesame/commit/df140c77cf78f5b47783741553cd11d153f0efbc))

### 📦 Build System

* add Cargo.lock for reproducible builds ([d8de7bc](https://github.com/ScopeCreep-zip/open-sesame/commit/d8de7bc57ff0043ae3a3ca61e3a3e16ce9b1c600))
* add Debian postinst script ([a883f81](https://github.com/ScopeCreep-zip/open-sesame/commit/a883f81f919f14bf2b5b95c3791fc3cfcb0e39c8))
* add mise task runner configuration ([c048c11](https://github.com/ScopeCreep-zip/open-sesame/commit/c048c11f1d39d269632ea7e291b628a64a67b439))
* add xtask for documentation generation ([39c70cd](https://github.com/ScopeCreep-zip/open-sesame/commit/39c70cd3f9b6a7114c33e7c7d1e726a1a09656fd))

### 👷 CI/CD

* add continuous integration workflow ([b8c1200](https://github.com/ScopeCreep-zip/open-sesame/commit/b8c1200f3dce430cc5eacc4c753b65761cc0ed31))
* add GitHub Pages template ([015a0e4](https://github.com/ScopeCreep-zip/open-sesame/commit/015a0e4c38460d51a10ff34d3b486d12d8acd0ce)), closes [#f4f4f4](https://github.com/ScopeCreep-zip/open-sesame/issues/f4f4f4) [#0066cc](https://github.com/ScopeCreep-zip/open-sesame/issues/0066cc) [#0055aa](https://github.com/ScopeCreep-zip/open-sesame/issues/0055aa)
* add release workflow with APT repository ([a2c8570](https://github.com/ScopeCreep-zip/open-sesame/commit/a2c857044d6815bdf6d20810991cae001bd7b0e2))
* migrate workflows to jdx/mise-action@v3 ([1d4b4b1](https://github.com/ScopeCreep-zip/open-sesame/commit/1d4b4b18ddf71eb72187b8615c56f8de3e118a0c))

## Quick Install

### APT Repository (recommended)

```bash
curl -fsSL https://scopecreep-zip.github.io/open-sesame/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/open-sesame.gpg
echo "deb [signed-by=/usr/share/keyrings/open-sesame.gpg] https://scopecreep-zip.github.io/open-sesame noble main" \
  | sudo tee /etc/apt/sources.list.d/open-sesame.list
sudo apt update && sudo apt install -y open-sesame
sesame --setup-keybinding
```

### Direct Download

See release assets below for `.deb` packages (amd64/arm64) with SHA256 checksums.

## What You Get

- **Alt+Space** - Window switcher overlay with Vimium-style letter hints
- **Alt+Tab** - Quick-switch to previous window

## Documentation

- **[User Guide](https://scopecreep-zip.github.io/open-sesame/book/)** - Configuration, keybindings, theming
- **[API Docs](https://scopecreep-zip.github.io/open-sesame/doc/open_sesame/)** - Library reference

## Supply Chain Security

All `.deb` packages include [SLSA Build Provenance](https://slsa.dev/) attestations. Verify with:
```bash
gh attestation verify open-sesame_*.deb --owner ScopeCreep-zip
```

---

## 1.0.0 (2025-11-28)

### ✨ Features

* add CLI binary with argument parsing ([a336281](https://github.com/ScopeCreep-zip/open-sesame/commit/a336281e058674aa8a9362020f3084dc1e36d13f))
* add example configuration file ([594e1ec](https://github.com/ScopeCreep-zip/open-sesame/commit/594e1ec602139a9bffc3761c2d4d169cb0e752a6))
* add library crate with public API ([3a88754](https://github.com/ScopeCreep-zip/open-sesame/commit/3a887548f47b160f3612814435de93d467655b78))
* **app:** add application module exports ([511ece4](https://github.com/ScopeCreep-zip/open-sesame/commit/511ece4ca2d6ac7a7e899ea95ff5838bf4b79477))
* **app:** add application state machine ([3ea528d](https://github.com/ScopeCreep-zip/open-sesame/commit/3ea528dacd6f2889aa147ab167a9b39bb3b733b6))
* **app:** add frame renderer ([20cf2ec](https://github.com/ScopeCreep-zip/open-sesame/commit/20cf2eca903d8a32fabae3eb81610172a27e5ef2))
* **ci:** implement semantic-release for automated versioning ([b8777cc](https://github.com/ScopeCreep-zip/open-sesame/commit/b8777ccf7c8efc57aa1fc45e025f696ede6cd27a))
* **ci:** prepend install instructions to semantic-release notes ([ffa85db](https://github.com/ScopeCreep-zip/open-sesame/commit/ffa85dbc583e88f79fc1e7362939f7d4b2f60daf))
* **config:** add configuration loading and validation ([aa847a6](https://github.com/ScopeCreep-zip/open-sesame/commit/aa847a65d892d7a99cca8f84f6d5e5c7529260b3))
* **config:** add configuration schema and types ([55ad2c8](https://github.com/ScopeCreep-zip/open-sesame/commit/55ad2c8f87d4990527e1c3db5d68cd0d63e53b30)), closes [#b4a0ffb4](https://github.com/ScopeCreep-zip/open-sesame/issues/b4a0ffb4)
* **core:** add hint matching and filtering ([13a8bb5](https://github.com/ScopeCreep-zip/open-sesame/commit/13a8bb5ee41a1eb42aa9a75fce84676c1f9ec9e7))
* **core:** add hint sequence and assignment logic ([18d9060](https://github.com/ScopeCreep-zip/open-sesame/commit/18d90605ad6139cc604213547923b6e2d77dfaa5))
* **core:** add launch command abstraction ([992f80d](https://github.com/ScopeCreep-zip/open-sesame/commit/992f80d221ff37ee2ac38c551b90df9f307d8a01))
* **core:** add window and app identifier types ([15b0305](https://github.com/ScopeCreep-zip/open-sesame/commit/15b0305db1d4cea45644e6ba6e6f8b2fba24245f))
* **input:** add input buffer for typed characters ([e007486](https://github.com/ScopeCreep-zip/open-sesame/commit/e007486bfdc36a64c346af65b61048a0d8af76c6))
* **input:** add keyboard input processor ([f0b555b](https://github.com/ScopeCreep-zip/open-sesame/commit/f0b555becdc581631c1fad7075ebb41edac86459))
* **platform:** add COSMIC keybinding management ([a0ffd66](https://github.com/ScopeCreep-zip/open-sesame/commit/a0ffd665cd0e038dcc7c76390f33e2089d6d0dc7))
* **platform:** add COSMIC theme integration and font resolution ([fa18bbf](https://github.com/ScopeCreep-zip/open-sesame/commit/fa18bbfd30116e1bc3007cbc8e3c5608275ee8ad))
* **platform:** add Wayland protocol integration ([7b00982](https://github.com/ScopeCreep-zip/open-sesame/commit/7b0098210464330f3e726df7ac2c2676eabe98cf))
* **release:** add comprehensive release body with install instructions ([9235505](https://github.com/ScopeCreep-zip/open-sesame/commit/9235505502bf096c6799fab6627af438b76e7490))
* **render:** add render context and pipeline ([d7ead27](https://github.com/ScopeCreep-zip/open-sesame/commit/d7ead27211018634161c18266827cb2d93d11227))
* **render:** add rendering primitives and color types ([690bb48](https://github.com/ScopeCreep-zip/open-sesame/commit/690bb48c434fc6940afa3c3f57d81be41fdfdca2))
* **render:** add text rendering with fontconfig ([5ae04bd](https://github.com/ScopeCreep-zip/open-sesame/commit/5ae04bdd1dbc07ff7b6c3627e081f149a04e405f))
* **ui:** add overlay window component ([b3d5f0d](https://github.com/ScopeCreep-zip/open-sesame/commit/b3d5f0db0de6cb8cbf9b8a4aa1987fcc74ce3929))
* **ui:** add theme configuration ([15cf44e](https://github.com/ScopeCreep-zip/open-sesame/commit/15cf44e4dbc99af1567a931e78130f6d6e6d6c13))
* **util:** add centralized logging handler ([6ca9619](https://github.com/ScopeCreep-zip/open-sesame/commit/6ca961989f9362642bb0a1f9aeb4605da4edbf43))
* **util:** add environment variable loading ([084ff82](https://github.com/ScopeCreep-zip/open-sesame/commit/084ff8286f88d488cc57082a5b61e5688d685bf1))
* **util:** add error types and result helpers ([efabbd3](https://github.com/ScopeCreep-zip/open-sesame/commit/efabbd300277074d88a023b896f6edbbbaaceac9))
* **util:** add instance lock for single-instance enforcement ([1ca174c](https://github.com/ScopeCreep-zip/open-sesame/commit/1ca174c5c88445582bad4c5dcacd783aa9d83c71))
* **util:** add IPC server and client ([c2f9c81](https://github.com/ScopeCreep-zip/open-sesame/commit/c2f9c818eabdbeb199996720704935e7e0f4ba2a))
* **util:** add MRU state persistence ([4c39ddd](https://github.com/ScopeCreep-zip/open-sesame/commit/4c39ddd3ea996b0f3f4c8f64d290eedd28c9c07b))
* **util:** add path utilities for XDG directories ([b3ce5c8](https://github.com/ScopeCreep-zip/open-sesame/commit/b3ce5c80264ee15b555c6e753133c262dad4339e))
* **util:** add timeout utilities ([9dc5f29](https://github.com/ScopeCreep-zip/open-sesame/commit/9dc5f2948775e1f0b656375a9df94e6dca24ce0a))

### 🐛 Bug Fixes

* **ci:** add bash -x tracing and fix SIGPIPE in apt-repo task ([4b2e5d9](https://github.com/ScopeCreep-zip/open-sesame/commit/4b2e5d9104f85f29044bea8be098045912703f21))
* **ci:** add rustfmt/clippy components and disable auto-install ([fbf4c10](https://github.com/ScopeCreep-zip/open-sesame/commit/fbf4c103e04f2b6ec65149f419098cd254dce5f7))
* **ci:** use install_args to install only required tools ([2a9b22a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a9b22aea7edaf9fac8ba96217392a5e65538d07))
* **ci:** use npm install for semantic-release plugins ([774c79b](https://github.com/ScopeCreep-zip/open-sesame/commit/774c79bf4b43b97b35d3f95611fda589121d3a68))
* **ci:** use relative paths for apt repository filename field ([7d6a181](https://github.com/ScopeCreep-zip/open-sesame/commit/7d6a181121bedbced9f4851ff46b443feb401fec))

### 📚 Documentation

* add mdBook developer guide ([15bd764](https://github.com/ScopeCreep-zip/open-sesame/commit/15bd764f993657079499a67281cf97e8bd1f0308))
* add mdBook user guide ([b842be7](https://github.com/ScopeCreep-zip/open-sesame/commit/b842be7fa2e49e2f16942985ef581cbe33b71901))
* add project README ([839d5b1](https://github.com/ScopeCreep-zip/open-sesame/commit/839d5b148063dfa83e34910d4bea0755a09ff845))
* add security policy ([c9f9324](https://github.com/ScopeCreep-zip/open-sesame/commit/c9f9324b4c93ed9fdc5ae1544c6acb6bb0c00ac7))
* add source code architecture README ([176f535](https://github.com/ScopeCreep-zip/open-sesame/commit/176f53514eb7ffc57e0dbe6788e39669b53e4a9e))
* add versioning strategy documentation ([782a985](https://github.com/ScopeCreep-zip/open-sesame/commit/782a9856c4b885e616df3a7ae412a0ade34e05ef))

### 📦 Build System

* add Cargo.lock for reproducible builds ([d8de7bc](https://github.com/ScopeCreep-zip/open-sesame/commit/d8de7bc57ff0043ae3a3ca61e3a3e16ce9b1c600))
* add Debian postinst script ([a883f81](https://github.com/ScopeCreep-zip/open-sesame/commit/a883f81f919f14bf2b5b95c3791fc3cfcb0e39c8))
* add mise task runner configuration ([c048c11](https://github.com/ScopeCreep-zip/open-sesame/commit/c048c11f1d39d269632ea7e291b628a64a67b439))
* add xtask for documentation generation ([39c70cd](https://github.com/ScopeCreep-zip/open-sesame/commit/39c70cd3f9b6a7114c33e7c7d1e726a1a09656fd))

### 👷 CI/CD

* add continuous integration workflow ([b8c1200](https://github.com/ScopeCreep-zip/open-sesame/commit/b8c1200f3dce430cc5eacc4c753b65761cc0ed31))
* add GitHub Pages template ([015a0e4](https://github.com/ScopeCreep-zip/open-sesame/commit/015a0e4c38460d51a10ff34d3b486d12d8acd0ce)), closes [#f4f4f4](https://github.com/ScopeCreep-zip/open-sesame/issues/f4f4f4) [#0066cc](https://github.com/ScopeCreep-zip/open-sesame/issues/0066cc) [#0055aa](https://github.com/ScopeCreep-zip/open-sesame/issues/0055aa)
* add release workflow with APT repository ([a2c8570](https://github.com/ScopeCreep-zip/open-sesame/commit/a2c857044d6815bdf6d20810991cae001bd7b0e2))
* migrate workflows to jdx/mise-action@v3 ([1d4b4b1](https://github.com/ScopeCreep-zip/open-sesame/commit/1d4b4b18ddf71eb72187b8615c56f8de3e118a0c))

## 1.0.0 (2025-11-28)

### ✨ Features

* add CLI binary with argument parsing ([a336281](https://github.com/ScopeCreep-zip/open-sesame/commit/a336281e058674aa8a9362020f3084dc1e36d13f))
* add example configuration file ([594e1ec](https://github.com/ScopeCreep-zip/open-sesame/commit/594e1ec602139a9bffc3761c2d4d169cb0e752a6))
* add library crate with public API ([3a88754](https://github.com/ScopeCreep-zip/open-sesame/commit/3a887548f47b160f3612814435de93d467655b78))
* **app:** add application module exports ([511ece4](https://github.com/ScopeCreep-zip/open-sesame/commit/511ece4ca2d6ac7a7e899ea95ff5838bf4b79477))
* **app:** add application state machine ([3ea528d](https://github.com/ScopeCreep-zip/open-sesame/commit/3ea528dacd6f2889aa147ab167a9b39bb3b733b6))
* **app:** add frame renderer ([20cf2ec](https://github.com/ScopeCreep-zip/open-sesame/commit/20cf2eca903d8a32fabae3eb81610172a27e5ef2))
* **ci:** implement semantic-release for automated versioning ([b8777cc](https://github.com/ScopeCreep-zip/open-sesame/commit/b8777ccf7c8efc57aa1fc45e025f696ede6cd27a))
* **config:** add configuration loading and validation ([aa847a6](https://github.com/ScopeCreep-zip/open-sesame/commit/aa847a65d892d7a99cca8f84f6d5e5c7529260b3))
* **config:** add configuration schema and types ([55ad2c8](https://github.com/ScopeCreep-zip/open-sesame/commit/55ad2c8f87d4990527e1c3db5d68cd0d63e53b30)), closes [#b4a0ffb4](https://github.com/ScopeCreep-zip/open-sesame/issues/b4a0ffb4)
* **core:** add hint matching and filtering ([13a8bb5](https://github.com/ScopeCreep-zip/open-sesame/commit/13a8bb5ee41a1eb42aa9a75fce84676c1f9ec9e7))
* **core:** add hint sequence and assignment logic ([18d9060](https://github.com/ScopeCreep-zip/open-sesame/commit/18d90605ad6139cc604213547923b6e2d77dfaa5))
* **core:** add launch command abstraction ([992f80d](https://github.com/ScopeCreep-zip/open-sesame/commit/992f80d221ff37ee2ac38c551b90df9f307d8a01))
* **core:** add window and app identifier types ([15b0305](https://github.com/ScopeCreep-zip/open-sesame/commit/15b0305db1d4cea45644e6ba6e6f8b2fba24245f))
* **input:** add input buffer for typed characters ([e007486](https://github.com/ScopeCreep-zip/open-sesame/commit/e007486bfdc36a64c346af65b61048a0d8af76c6))
* **input:** add keyboard input processor ([f0b555b](https://github.com/ScopeCreep-zip/open-sesame/commit/f0b555becdc581631c1fad7075ebb41edac86459))
* **platform:** add COSMIC keybinding management ([a0ffd66](https://github.com/ScopeCreep-zip/open-sesame/commit/a0ffd665cd0e038dcc7c76390f33e2089d6d0dc7))
* **platform:** add COSMIC theme integration and font resolution ([fa18bbf](https://github.com/ScopeCreep-zip/open-sesame/commit/fa18bbfd30116e1bc3007cbc8e3c5608275ee8ad))
* **platform:** add Wayland protocol integration ([7b00982](https://github.com/ScopeCreep-zip/open-sesame/commit/7b0098210464330f3e726df7ac2c2676eabe98cf))
* **release:** add comprehensive release body with install instructions ([9235505](https://github.com/ScopeCreep-zip/open-sesame/commit/9235505502bf096c6799fab6627af438b76e7490))
* **render:** add render context and pipeline ([d7ead27](https://github.com/ScopeCreep-zip/open-sesame/commit/d7ead27211018634161c18266827cb2d93d11227))
* **render:** add rendering primitives and color types ([690bb48](https://github.com/ScopeCreep-zip/open-sesame/commit/690bb48c434fc6940afa3c3f57d81be41fdfdca2))
* **render:** add text rendering with fontconfig ([5ae04bd](https://github.com/ScopeCreep-zip/open-sesame/commit/5ae04bdd1dbc07ff7b6c3627e081f149a04e405f))
* **ui:** add overlay window component ([b3d5f0d](https://github.com/ScopeCreep-zip/open-sesame/commit/b3d5f0db0de6cb8cbf9b8a4aa1987fcc74ce3929))
* **ui:** add theme configuration ([15cf44e](https://github.com/ScopeCreep-zip/open-sesame/commit/15cf44e4dbc99af1567a931e78130f6d6e6d6c13))
* **util:** add centralized logging handler ([6ca9619](https://github.com/ScopeCreep-zip/open-sesame/commit/6ca961989f9362642bb0a1f9aeb4605da4edbf43))
* **util:** add environment variable loading ([084ff82](https://github.com/ScopeCreep-zip/open-sesame/commit/084ff8286f88d488cc57082a5b61e5688d685bf1))
* **util:** add error types and result helpers ([efabbd3](https://github.com/ScopeCreep-zip/open-sesame/commit/efabbd300277074d88a023b896f6edbbbaaceac9))
* **util:** add instance lock for single-instance enforcement ([1ca174c](https://github.com/ScopeCreep-zip/open-sesame/commit/1ca174c5c88445582bad4c5dcacd783aa9d83c71))
* **util:** add IPC server and client ([c2f9c81](https://github.com/ScopeCreep-zip/open-sesame/commit/c2f9c818eabdbeb199996720704935e7e0f4ba2a))
* **util:** add MRU state persistence ([4c39ddd](https://github.com/ScopeCreep-zip/open-sesame/commit/4c39ddd3ea996b0f3f4c8f64d290eedd28c9c07b))
* **util:** add path utilities for XDG directories ([b3ce5c8](https://github.com/ScopeCreep-zip/open-sesame/commit/b3ce5c80264ee15b555c6e753133c262dad4339e))
* **util:** add timeout utilities ([9dc5f29](https://github.com/ScopeCreep-zip/open-sesame/commit/9dc5f2948775e1f0b656375a9df94e6dca24ce0a))

### 🐛 Bug Fixes

* **ci:** add bash -x tracing and fix SIGPIPE in apt-repo task ([4b2e5d9](https://github.com/ScopeCreep-zip/open-sesame/commit/4b2e5d9104f85f29044bea8be098045912703f21))
* **ci:** add rustfmt/clippy components and disable auto-install ([fbf4c10](https://github.com/ScopeCreep-zip/open-sesame/commit/fbf4c103e04f2b6ec65149f419098cd254dce5f7))
* **ci:** use install_args to install only required tools ([2a9b22a](https://github.com/ScopeCreep-zip/open-sesame/commit/2a9b22aea7edaf9fac8ba96217392a5e65538d07))
* **ci:** use npm install for semantic-release plugins ([774c79b](https://github.com/ScopeCreep-zip/open-sesame/commit/774c79bf4b43b97b35d3f95611fda589121d3a68))
* **ci:** use relative paths for apt repository filename field ([7d6a181](https://github.com/ScopeCreep-zip/open-sesame/commit/7d6a181121bedbced9f4851ff46b443feb401fec))

### 📚 Documentation

* add mdBook developer guide ([15bd764](https://github.com/ScopeCreep-zip/open-sesame/commit/15bd764f993657079499a67281cf97e8bd1f0308))
* add mdBook user guide ([b842be7](https://github.com/ScopeCreep-zip/open-sesame/commit/b842be7fa2e49e2f16942985ef581cbe33b71901))
* add project README ([839d5b1](https://github.com/ScopeCreep-zip/open-sesame/commit/839d5b148063dfa83e34910d4bea0755a09ff845))
* add security policy ([c9f9324](https://github.com/ScopeCreep-zip/open-sesame/commit/c9f9324b4c93ed9fdc5ae1544c6acb6bb0c00ac7))
* add source code architecture README ([176f535](https://github.com/ScopeCreep-zip/open-sesame/commit/176f53514eb7ffc57e0dbe6788e39669b53e4a9e))
* add versioning strategy documentation ([782a985](https://github.com/ScopeCreep-zip/open-sesame/commit/782a9856c4b885e616df3a7ae412a0ade34e05ef))

### 📦 Build System

* add Cargo.lock for reproducible builds ([d8de7bc](https://github.com/ScopeCreep-zip/open-sesame/commit/d8de7bc57ff0043ae3a3ca61e3a3e16ce9b1c600))
* add Debian postinst script ([a883f81](https://github.com/ScopeCreep-zip/open-sesame/commit/a883f81f919f14bf2b5b95c3791fc3cfcb0e39c8))
* add mise task runner configuration ([c048c11](https://github.com/ScopeCreep-zip/open-sesame/commit/c048c11f1d39d269632ea7e291b628a64a67b439))
* add xtask for documentation generation ([39c70cd](https://github.com/ScopeCreep-zip/open-sesame/commit/39c70cd3f9b6a7114c33e7c7d1e726a1a09656fd))

### 👷 CI/CD

* add continuous integration workflow ([b8c1200](https://github.com/ScopeCreep-zip/open-sesame/commit/b8c1200f3dce430cc5eacc4c753b65761cc0ed31))
* add GitHub Pages template ([015a0e4](https://github.com/ScopeCreep-zip/open-sesame/commit/015a0e4c38460d51a10ff34d3b486d12d8acd0ce)), closes [#f4f4f4](https://github.com/ScopeCreep-zip/open-sesame/issues/f4f4f4) [#0066cc](https://github.com/ScopeCreep-zip/open-sesame/issues/0066cc) [#0055aa](https://github.com/ScopeCreep-zip/open-sesame/issues/0055aa)
* add release workflow with APT repository ([a2c8570](https://github.com/ScopeCreep-zip/open-sesame/commit/a2c857044d6815bdf6d20810991cae001bd7b0e2))
* migrate workflows to jdx/mise-action@v3 ([1d4b4b1](https://github.com/ScopeCreep-zip/open-sesame/commit/1d4b4b18ddf71eb72187b8615c56f8de3e118a0c))
