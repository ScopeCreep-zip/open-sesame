#!/usr/bin/env bash
# build-pkg.sh — build the .pkg.tar.zst packages with the flake's makepkg, on
# any distribution. Called by the ci:package:arch mise task after
# build-tarball.sh.
#
# Environment, each required except where stated:
#   ARCH         — x86_64 or aarch64
#   VERSION      — package version without v prefix
#   MAKEPKG_CONF — makepkg's configuration file. Optional on Arch, which
#                  has /etc/makepkg.conf. The flake's build environment
#                  names the file its pacman package ships.
set -euo pipefail

: "${ARCH:?ARCH must be set}"
: "${VERSION:?VERSION must be set}"
if [ ! -r "${MAKEPKG_CONF:-/etc/makepkg.conf}" ]; then
    echo "ERROR: makepkg has no configuration file at ${MAKEPKG_CONF:-/etc/makepkg.conf}. Run mise run ci:package:arch from the flake's devshell or CI toolchain, whose environment sets MAKEPKG_CONF." >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT_DIR="$(pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

# Copy PKGBUILD and .install files
cp "${ROOT}/aur/open-sesame-bin/PKGBUILD" "${WORKDIR}/"
cp "${ROOT}/aur/open-sesame-bin/open-sesame-bin.install" "${WORKDIR}/"
cp "${ROOT}/aur/open-sesame-bin/open-sesame-desktop-bin.install" "${WORKDIR}/"

# Copy tarballs into workdir so makepkg finds them as local sources
cp "open-sesame-v${VERSION}-${ARCH}.tar.gz" "${WORKDIR}/"
cp "open-sesame-desktop-v${VERSION}-${ARCH}.tar.gz" "${WORKDIR}/"

cd "${WORKDIR}"

# Substitute version and checksums
HEADLESS_SHA=$(sha256sum "open-sesame-v${VERSION}-${ARCH}.tar.gz" | cut -d' ' -f1)
DESKTOP_SHA=$(sha256sum "open-sesame-desktop-v${VERSION}-${ARCH}.tar.gz" | cut -d' ' -f1)

# Substitute version, current arch checksums, and SKIP the other arch
sed -i -e "s/^pkgver=VERSION$/pkgver=${VERSION}/" PKGBUILD
if [[ "${ARCH}" == "x86_64" ]]; then
    sed -i \
        -e "s/HEADLESS_X86_64_SHA/${HEADLESS_SHA}/" \
        -e "s/DESKTOP_X86_64_SHA/${DESKTOP_SHA}/" \
        -e "s/HEADLESS_AARCH64_SHA/SKIP/" \
        -e "s/DESKTOP_AARCH64_SHA/SKIP/" \
        PKGBUILD
else
    sed -i \
        -e "s/HEADLESS_AARCH64_SHA/${HEADLESS_SHA}/" \
        -e "s/DESKTOP_AARCH64_SHA/${DESKTOP_SHA}/" \
        -e "s/HEADLESS_X86_64_SHA/SKIP/" \
        -e "s/DESKTOP_X86_64_SHA/SKIP/" \
        PKGBUILD
fi

# makepkg keeps these four from its environment over its configuration file.
export CARCH="${ARCH}"
export PKGEXT='.pkg.tar.zst'
export PACKAGER="user <user@example.invalid>"
export PKGDEST="${OUTPUT_DIR}"
# makepkg lists the installed packages in .BUILDINFO by running pacman -Qi.
# A host with no pacman database has none to list, and pacman fails there
# with "failed to initialize alpm library".
if [ ! -d /var/lib/pacman/local ]; then
    export PACMAN=true
fi
makepkg --nodeps --force

echo "Built packages:"
ls -la "${PKGDEST}"/*.pkg.tar.zst
