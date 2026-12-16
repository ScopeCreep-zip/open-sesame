#!/usr/bin/env bash
# status-summary.sh -- the status blocks of a log, as Markdown.
#
# Usage: scripts/common/status-summary.sh <title> <log>
#
# A run that installs Open Sesame prints what the installation runs under
# between two marker lines:
#
#   === Status: <label> ===
#   kernel, service manager, `sesame status`, `sesame status --doctor`
#   === End status ===
#
# scripts/docker/post-install.sh prints one block for the package it
# verified, and nix/nixos-module-test.nix one for each machine. This script
# prints every block of <log> under a heading of <title> and the block's
# label, each as a fenced text block: a workflow appends its output to the
# job summary.
#
# A log line may carry a prefix before the marker, as `nix build -L` puts
# the derivation's name before every line of a build's output. The prefix of
# a block's opening marker is removed from each line of that block.
#
# A log with no block is reported as such, and is no error: the run ended
# before it printed one, or a cached build printed nothing.
set -euo pipefail

(($# == 2)) || {
    sed -n '2,/^[^#]/{/^#/p;}' "${BASH_SOURCE[0]}" >&2
    exit 2
}
TITLE=$1
LOG=$2

if [[ ! -r "$LOG" ]]; then
    printf '### Status: %s\n\nNo log at %s: the step that writes it did not run.\n' "$TITLE" "$LOG"
    exit 0
fi

awk -v title="$TITLE" '
    BEGIN { open_marker = "=== Status: "; close_marker = "=== End status ==="; blocks = 0 }
    !inside {
        at = index($0, open_marker)
        if (at == 0) next
        prefix = substr($0, 1, at - 1)
        bare = prefix
        sub(/[[:space:]]+$/, "", bare)
        label = substr($0, at + length(open_marker))
        sub(/ ===[[:space:]]*$/, "", label)
        printf "### Status: %s, %s\n\n```text\n", title, label
        inside = 1
        blocks++
        next
    }
    {
        line = $0
        # An empty line of the block may carry the prefix without the
        # space that ends it.
        if (prefix != "" && index(line, prefix) == 1) line = substr(line, length(prefix) + 1)
        else if (prefix != "" && line == bare) line = ""
        if (index(line, close_marker) == 1) {
            print "```\n"
            inside = 0
            next
        }
        print line
    }
    END {
        if (inside) print "```\n\nThe log ends inside this block: the run stopped before the block was complete.\n"
        if (blocks == 0) printf "### Status: %s\n\nNo status block in the log: the run ended before it printed one, or a cached build printed nothing.\n", title
    }
' "$LOG"
