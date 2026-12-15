#!/usr/bin/env bash
# install-arch-local.sh -- install open-sesame from locally built .pkg.tar.zst.
# Packages mounted at /packages/ via compose volume (SESAME_PACKAGES).
# Runs as root inside the arch container via docker exec.
#
# The headless package is chosen by its metadata (pkgname open-sesame-bin)
# and this machine's architecture; anything other than exactly one match is
# an error.
set -euo pipefail

ARCH=$(uname -m)
shopt -s nullglob
matches=()
for pkg in /packages/*-"${ARCH}".pkg.tar.zst; do
    read -r name _ < <(pacman -Qp "$pkg")
    if [[ "$name" == open-sesame-bin ]]; then
        matches+=("$pkg")
    fi
done
if ((${#matches[@]} != 1)); then
    echo "ERROR: expected one open-sesame-bin ${ARCH} package in /packages, found ${#matches[@]}: ${matches[*]}" >&2
    ls -la /packages/*.pkg.tar.zst >&2 || true
    exit 1
fi
# The package's dependencies come from the sync databases, which are the
# image's own from when it was built: refreshed and the system upgraded to
# them first, as Arch supports no partial upgrade. A failed download is
# retried from the next Server of the mirrorlist; past the last one pacman
# fails.
pacman -Syu --noconfirm
pacman -U --noconfirm "${matches[0]}"
