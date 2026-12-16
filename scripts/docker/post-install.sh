#!/usr/bin/env bash
# post-install.sh -- activate open-sesame services after package installation
# in a running systemd container. Called via docker exec after packages are
# installed by the profile-specific install step.
#
# Usage: docker exec --user <username> <container> /usr/local/bin/post-install.sh
#
# This script must run as the container's unprivileged user (not root) so
# systemctl --user operates on the correct user manager instance.
#
# Does NOT run sesame init directly. sesame-init.service handles initialization
# via systemd, including the profile daemon Type=notify-reload transition from
# pre-install to full mode.
set -euo pipefail

echo "=== Activating open-sesame services ==="

# Reload unit file definitions (packages installed after user manager started)
systemctl --user daemon-reload

# Reset any rate-limited services (sesame-init may have hit StartLimitBurst
# if it ran before packages were installed in local/source profiles).
systemctl --user reset-failed 2>/dev/null || true

# Apply preset policy (enables services declared in 90-open-sesame*.preset)
systemctl --user preset-all 2>/dev/null || true

# Start the headless target (pulls in profile, secrets, launcher, snippets)
systemctl --user start open-sesame-headless.target

# Explicitly start sesame-init in case it was rate-limited before reset-failed
systemctl --user start sesame-init.service 2>/dev/null || true

# Wait for the profile daemon to complete its mode transition.
# With Type=notify-reload, the profile daemon sends RELOADING=1 when it detects
# installation.toml, then READY=1 after full mode initialization completes.
# SubState transitions: running -> reload-notify -> running.
echo "Waiting for the profile daemon mode transition..."
for i in $(seq 1 60); do
    sub=$(systemctl --user show open-sesame-profile.service --property=SubState --value 2>/dev/null || echo "unknown")

    # running means either: never transitioned (no installation.toml yet) or
    # transition completed (READY=1 received). Check for installation.toml
    # to distinguish.
    if [ "$sub" = "running" ] && [ -f "${HOME}/.config/pds/installation.toml" ]; then
        echo "  the profile daemon in full mode (attempt ${i}/60)"
        break
    fi

    # reload-notify means RELOADING=1 sent, transition in progress -- keep waiting.
    if [ "$sub" = "reload-notify" ]; then
        if [ "$((i % 5))" -eq 0 ]; then
            echo "  the profile daemon transitioning (SubState=reload-notify, attempt ${i}/60)..."
        fi
    fi

    if [ "${i}" -eq 60 ]; then
        echo "ERROR: the profile daemon did not complete mode transition after 60s" >&2
        systemctl --user status open-sesame-profile.service --no-pager 2>&1 || true
        exit 1
    fi

    sleep 1
done

# Wait for sesame-init.service to complete initialization.
# The service creates installation.toml, enrolls SSH key, unlocks vault.
# With the Type=notify-reload fix, the profile daemon's mode transition is
# synchronized -- sesame-init should succeed on its first attempt.
echo "Waiting for sesame-init.service..."
for i in $(seq 1 60); do
    state=$(systemctl --user show sesame-init.service --property=ActiveState --value 2>/dev/null || echo "unknown")
    sub=$(systemctl --user show sesame-init.service --property=SubState --value 2>/dev/null || echo "unknown")

    if [ "$state" = "active" ] && [ "$sub" = "exited" ]; then
        echo "  sesame-init.service completed (attempt ${i}/60)"
        break
    fi

    # ConditionPathExists=!installation.toml means the service won't restart
    # after installation.toml exists. If the service is inactive and the file
    # exists, init completed on a prior attempt.
    if [ "$state" = "inactive" ] && [ -f "${HOME}/.config/pds/installation.toml" ]; then
        echo "  sesame-init.service inactive, installation.toml exists (attempt ${i}/60)"
        break
    fi

    if [ "${i}" -eq 60 ]; then
        echo "ERROR: sesame-init.service did not complete after 60s" >&2
        systemctl --user status sesame-init.service --no-pager 2>&1 || true
        journalctl --user -u sesame-init.service --no-pager --since "2 min ago" 2>&1 || true
        exit 1
    fi

    sleep 1
done

# Final reachability check
echo "Verifying the profile daemon reachable..."
for i in $(seq 1 15); do
    if sesame status 2>/dev/null; then
        echo "  the profile daemon reachable (attempt ${i}/15)"
        break
    fi
    if [ "${i}" -eq 15 ]; then
        echo "ERROR: the profile daemon not reachable after 15s" >&2
        systemctl --user status open-sesame-profile.service --no-pager 2>&1 || true
        exit 1
    fi
    sleep 1
done

# Every daemon of the headless target running under its installed unit: a
# daemon that fails at startup (its unit's sandbox included) fails here,
# whatever the profile daemon alone reports.
echo "Verifying the headless daemons..."
failed=0
for unit in open-sesame-profile open-sesame-secrets open-sesame-launcher open-sesame-snippets; do
    state=$(systemctl --user is-active "${unit}.service" 2>/dev/null || true)
    echo "  ${unit}: ${state}"
    if [ "$state" != "active" ]; then
        failed=1
        journalctl --user -u "${unit}.service" --no-pager -n 30 2>&1 || true
    fi
done
if [ "$failed" -ne 0 ]; then
    echo "ERROR: a headless daemon is not running" >&2
    exit 1
fi

# Where the package bound the storage helper's socket, the helper serves:
# its service has not failed, and each headless daemon is a service of the
# system's service manager under this user. No socket is bound on a kernel
# the helper's units are conditioned against: there the daemons run under
# the user's service manager, which the lines above verified.
echo "Verifying the storage helper..."
socket=$(systemctl list-units --type=socket --state=listening --no-legend --plain \
    '*.workspace-helper.socket' | cut -d' ' -f1)
if [ -n "$socket" ]; then
    domain=${socket%.workspace-helper.socket}
    helper=$domain.workspace-helper.service
    if systemctl is-failed --quiet "$helper"; then
        echo "ERROR: ${socket} is bound and ${helper} failed" >&2
        journalctl -u "$helper" --no-pager -n 30 2>&1 || true
        exit 1
    fi
    for daemon in profile secrets launcher snippets; do
        unit=$domain.sesame-daemon-$daemon.$(id -u).service
        state=$(systemctl is-active "$unit" 2>/dev/null || true)
        echo "  ${unit}: ${state}"
        if [ "$state" != "active" ]; then
            echo "ERROR: ${socket} is bound and ${unit} is not a running service of the system's service manager" >&2
            journalctl -u "$helper" --no-pager -n 30 2>&1 || true
            journalctl --user -u "open-sesame-${daemon}.service" --no-pager -n 30 2>&1 || true
            exit 1
        fi
    done
else
    echo "  no storage helper socket is bound: the daemons run under the user's service manager"
fi

# sesame-init's outcome: the default vault created and unlocked.
echo "Verifying the default vault is unlocked..."
status_out=$(sesame status 2>&1) || true
echo "$status_out"
# Captured output carries no terminal styling: the vault's line is plain.
if ! grep -Eq '^ *default +unlocked' <<<"$status_out"; then
    echo "ERROR: the default vault is not unlocked after sesame-init" >&2
    journalctl --user -u sesame-init.service --no-pager -n 50 2>&1 || true
    exit 1
fi

# What the installed package runs under, between two markers:
# scripts/common/status-summary.sh copies the block into a workflow's job
# summary. The block is the kernel, the service manager, `sesame status`,
# and the whole doctor report in text, every check with its fields and its
# description. A doctor check that fails does not end the block: the
# verdict is the step after it.
distribution=$(
    # shellcheck source=/dev/null
    . /etc/os-release
    echo "${ID} ${VERSION_ID:-rolling}"
)
echo "=== Status: ${distribution} ==="
echo "kernel: $(uname -r)"
echo "service manager: $(systemctl --version | sed -n 1p)"
echo
sesame status
echo
sesame status --doctor
echo "=== End status ==="

# The doctor's verdict. A failed check fails the install. A warning is
# reported and accepted: a container's kernel may lack a Landlock protection
# the sandbox asks for. An `info` check, such as a session without a
# compositor, a host without the storage helper, or the launcher's
# confinement, is printed and is neither.
echo "=== Verification ==="
doctor=0
sesame status --doctor --output=json --exit-code || doctor=$?
case "$doctor" in
0) ;;
2) echo "doctor: warnings reported (accepted)" ;;
*)
    echo "ERROR: a doctor check failed (exit ${doctor})" >&2
    exit 1
    ;;
esac

# Exercise the installed Git transport: a system libcurl can hide missing
# TLS features that leave the release's bundled libcurl unable to use HTTPS.
echo "Verifying HTTPS repository cloning..."
(
    clone_root=$(mktemp -d)
    trap 'rm -rf "$clone_root"' EXIT
    export SESAME_WORKSPACE_ROOT=$clone_root
    # Clone prints the checkout path resolved from the workspace configuration.
    checkout=$(sesame workspace clone --no-workspace https://github.com/octocat/Hello-World)
    printf '%s\n' "$checkout"
    test -d "$checkout/.git"
    test -s "$checkout/README"
)
