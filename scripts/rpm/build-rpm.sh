#!/usr/bin/env bash
# build-rpm.sh — build both open-sesame RPMs with version-locked desktop requires and optional signing.
# Called by the build:rpm and ci:package:rpm mise tasks, after the executables
# and the assets and scripts `cargo xtask package-inputs` renders under target/.
#
# Environment:
#   TARGET                 — cargo target triple (optional; the host's when unset)
#   GPG_SIGNING_KEY_FILE   — path to PGP private key for --signing-key (optional)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION=$("${ROOT}/scripts/common/cargo-version.sh")

# cargo-generate-rpm reads `<package>/Cargo.toml` and the workspace manifest
# relative to the working directory.
cd "${ROOT}"

TARGET_ARGS=()
if [ -n "${TARGET:-}" ]; then
    TARGET_ARGS=(--target "${TARGET}")
fi

# Build signing arguments if key file is provided
SIGN_ARGS=()
if [ -n "${GPG_SIGNING_KEY_FILE:-}" ]; then
    SIGN_ARGS=(--signing-key "$GPG_SIGNING_KEY_FILE")
fi

# Write version-locked requires override to a temp file (avoids shell escaping)
OVERRIDES="$(mktemp)"
trap 'rm -f "$OVERRIDES"' EXIT
cat >"$OVERRIDES" <<EOF
[requires]
open-sesame = ">= ${VERSION}"
EOF

echo "==> Building headless .rpm (open-sesame) v${VERSION}..."
cargo generate-rpm -p crates/sesame-cli \
    --payload-compress gzip \
    "${TARGET_ARGS[@]}" \
    "${SIGN_ARGS[@]}"

echo "==> Building desktop .rpm (open-sesame-desktop) v${VERSION} requires open-sesame >= ${VERSION}..."
cargo generate-rpm -p crates/sesame-daemon-wm \
    --payload-compress gzip \
    "${TARGET_ARGS[@]}" \
    --metadata-overwrite "$OVERRIDES" \
    "${SIGN_ARGS[@]}"
