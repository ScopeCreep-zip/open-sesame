#!/usr/bin/env bash
# source-date-epoch.sh — print the checked-out commit's time: the
# SOURCE_DATE_EPOCH every packaged file carries.
# Usage: SOURCE_DATE_EPOCH=$(./scripts/common/source-date-epoch.sh)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
git -C "${ROOT}" log -1 --format=%ct
