#!/usr/bin/env bash
# build-tarball.sh — assemble the headless and desktop tarballs the Arch
# packages (aur/open-sesame-bin) unpack: the same files the deb and rpm
# packages install, taken from the build (target/<triple>/release) and from
# `cargo xtask package-inputs` (target/helper, target/man, target/completions).
# Called by the ci:package:arch mise task after ci:build.
#
# Environment:
#   TARGET            — cargo target triple (required)
#   ARCH              — release architecture label: x86_64 or aarch64 (required)
#   VERSION           — package version without v prefix (required)
#   SOURCE_DATE_EPOCH — the time every file carries (required): a rebuild of
#                       the same source makes the same tarballs
set -euo pipefail

: "${TARGET:?TARGET must be set}"
: "${ARCH:?ARCH must be set (x86_64 or aarch64)}"
: "${VERSION:?VERSION must be set}"
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH must be set: the time the files carry}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RELEASE_DIR="${ROOT}/target/${TARGET}/release"
HELPER_DIR="${ROOT}/target/helper"
MAN_DIR="${ROOT}/target/man"
COMPLETIONS_DIR="${ROOT}/target/completions"
UNITS_DIR="${ROOT}/contrib/systemd"

HEADLESS_STAGING="$(mktemp -d)"
DESKTOP_STAGING="$(mktemp -d)"
trap 'rm -rf "$HEADLESS_STAGING" "$DESKTOP_STAGING"' EXIT

# The one file matching a glob, or a failure naming the glob.
one() {
    local matches=("$@")
    if [ "${#matches[@]}" -ne 1 ] || [ ! -f "${matches[0]}" ]; then
        echo "expected exactly one file, found: ${matches[*]}" >&2
        exit 1
    fi
    printf '%s\n' "${matches[0]}"
}

# A tarball of a staging directory, every entry owned by root and carrying
# SOURCE_DATE_EPOCH, in name order, gzip without a name or time stamp.
pack() {
    local staging="$1" tarball="$2"
    tar --sort=name --owner=0 --group=0 --numeric-owner \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        -cf - -C "${staging}" . | gzip -n >"${tarball}"
    echo "Created ${tarball}"
}

# ── Headless: the command line, the headless daemons, the storage helper ────
H="${HEADLESS_STAGING}"
for bin in sesame sesame-daemon-profile sesame-daemon-secrets sesame-daemon-launcher sesame-daemon-snippets sesame-storage-helper; do
    install -Dm755 "${RELEASE_DIR}/${bin}" "${H}/usr/bin/${bin}"
done

install -Dm644 -t "${H}/usr/lib/systemd/system" \
    "$(one "${HELPER_DIR}"/*.socket)" "$(one "${HELPER_DIR}"/*.service)"
install -Dm644 -t "${H}/usr/lib/tmpfiles.d" "$(one "${HELPER_DIR}"/*.conf)"
install -Dm644 -t "${H}/usr/share/polkit-1/actions" "$(one "${HELPER_DIR}"/*.policy)"
install -Dm644 -t "${H}/usr/lib/systemd/system-preset" "$(one "${HELPER_DIR}"/*.preset)"
install -Dm644 "${HELPER_DIR}/product-identity.json" "${H}/usr/share/open-sesame/product-identity.json"

for unit in open-sesame-headless.target open-sesame-profile.service open-sesame-secrets.service open-sesame-launcher.service open-sesame-snippets.service; do
    install -Dm644 "${UNITS_DIR}/${unit}" "${H}/usr/lib/systemd/user/${unit}"
done
install -Dm644 "${UNITS_DIR}/user-preset/90-open-sesame.preset" "${H}/usr/lib/systemd/user-preset/90-open-sesame.preset"

pages=("${MAN_DIR}"/*.1.gz)
[ -f "${pages[0]}" ] || {
    echo "no man pages in ${MAN_DIR}: run cargo xtask package-inputs" >&2
    exit 1
}
install -Dm644 -t "${H}/usr/share/man/man1" "${pages[@]}"

install -Dm644 "${COMPLETIONS_DIR}/sesame.bash" "${H}/usr/share/bash-completion/completions/sesame"
install -Dm644 "${COMPLETIONS_DIR}/_sesame" "${H}/usr/share/zsh/site-functions/_sesame"
install -Dm644 "${COMPLETIONS_DIR}/sesame.fish" "${H}/usr/share/fish/vendor_completions.d/sesame.fish"
install -Dm644 "${COMPLETIONS_DIR}/sesame.elv" "${H}/usr/share/elvish/lib/sesame.elv"
install -Dm644 "${COMPLETIONS_DIR}/sesame.nu" "${H}/usr/share/nushell/vendor/autoload/sesame.nu"

install -Dm644 "${ROOT}/config.example.toml" "${H}/usr/share/doc/open-sesame/config.example.toml"
install -Dm644 "${ROOT}/LICENSE" "${H}/usr/share/licenses/open-sesame/LICENSE"

pack "${H}" "open-sesame-v${VERSION}-${ARCH}.tar.gz"

# ── Desktop: the desktop daemons ─────────────────────────────────────────────
D="${DESKTOP_STAGING}"
for bin in sesame-daemon-wm sesame-daemon-clipboard sesame-daemon-input; do
    install -Dm755 "${RELEASE_DIR}/${bin}" "${D}/usr/bin/${bin}"
done
for unit in open-sesame-desktop.target open-sesame-wm.service open-sesame-clipboard.service open-sesame-input.service; do
    install -Dm644 "${UNITS_DIR}/${unit}" "${D}/usr/lib/systemd/user/${unit}"
done
install -Dm644 "${UNITS_DIR}/user-preset/90-open-sesame-desktop.preset" "${D}/usr/lib/systemd/user-preset/90-open-sesame-desktop.preset"
install -Dm644 "${ROOT}/LICENSE" "${D}/usr/share/licenses/open-sesame-desktop/LICENSE"

pack "${D}" "open-sesame-desktop-v${VERSION}-${ARCH}.tar.gz"
