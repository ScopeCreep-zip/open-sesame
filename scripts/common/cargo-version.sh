#!/usr/bin/env bash
# cargo-version.sh — print the version the packages carry: sesame-cli's, the
# crate whose manifest holds the headless package's metadata.
# Usage: VERSION=$(./scripts/common/cargo-version.sh)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cargo metadata --manifest-path "${ROOT}/Cargo.toml" --format-version=1 --no-deps -q \
    | jq -er '.packages | map(select(.name == "sesame-cli")) | first | .version
        // error("the workspace has no package sesame-cli with a version")'
