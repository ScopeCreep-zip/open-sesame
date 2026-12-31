#!/usr/bin/env bash
# tests/protocol_validation.sh — lifecycle validation of an Open Sesame build.
#
# Runs this tree's daemons and CLI through their whole lifecycle under an
# isolated root: first-run `sesame init`, every daemon's request, vault lock
# and unlock, profile activation, recovery from a rejected configuration,
# sandbox containment, and shutdown. Each check prints one PASS or FAIL line
# that states what it proves; a FAIL is followed by what was expected and
# what was observed. The installation of the user running it is not touched: no
# config, vault, unit, running daemon, or keyring item of theirs is read or
# changed, and neither is an installed storage helper, system policy or
# system journal. See "Isolation from an installed Open Sesame" below.
#
# Usage:
#   mise run test:lifecycle        builds isolated binaries and runs this
#   mise run test:lifecycle:vm     runs this in virtual machines
#   bash tests/protocol_validation.sh [--bin DIR] [--keep] [--clipboard]
#
#   --bin DIR    the binaries to validate (default: target/debug of this tree)
#   --keep       keep the isolated root (logs, config, vault) for inspection
#   --check-session  check session prerequisites without building or starting daemons
#   --print-compositor  print the compositor socket desktop mode uses, or
#                nothing where the mode is headless, and exit
#   --mode MODE  auto (default), headless, or desktop; SESAME_TEST_MODE also sets it
#   --clipboard  also check clipboard capture: copies a token with wl-copy,
#                replacing the session clipboard, and restores the text
#                selection it replaced afterwards (a non-text selection is
#                not restored)
#
# Requirements:
#   - Any Linux kernel. The daemons run under the Landlock protections the
#     kernel has, and no `[global.sandbox]` floor is configured. The run
#     reads the enforcement from the doctor's `platform.kernel` check and
#     expects every sandboxed daemon to report the same in `sesame status
#     --output json`, and the launcher to report `unit-only`.
#   - Any user service manager, whatever user namespaces the host grants.
#     The units ask it for no namespace. The run expects the kernel to
#     block this session from attaching a debugger to a daemon, which it
#     tests by reading the daemon's `/proc/<pid>/ns/mnt` link, and expects
#     each daemon to report the same in `process.process_unenforced` and
#     the unit protections it runs without in `process.unit_unenforced`.
#   - For desktop mode, a Wayland session of the same user: the socket
#     `$WAYLAND_DISPLAY` names, or, where it names none, the one the user
#     service manager's environment names, or the one `wayland-*` socket in
#     `/run/user/$UID`. A symbolic link is resolved to the socket it names.
#     The window manager and the clipboard daemon connect to the compositor. In auto mode a compositor that is
#     found selects desktop mode, and none selects headless.
#   - `journalctl -k` readable by the user (the `systemd-journal` or `adm`
#     group): a seccomp kill is read from the kernel's audit record.
#   - `jq`: the doctor's report is JSON.
#   - The user's systemd service manager (`systemd-run --user`): each
#     daemon runs as a transient service under its shipped unit's
#     sandboxing.
#
# How it isolates:
#   - Every location the layout derives (`sesame_layout::v1::Environment`) is set
#     beneath a temporary root inside the account's home directory (the
#     passwd entry's, not `$HOME`): custody judges owners from that home
#     down, and in a unit's user namespace a root-owned directory above it,
#     such as `/tmp`, is unmapped and refused. The runtime directory is
#     `/run/user/$UID/pds-lifecycle-<pid>`, short enough for a socket path
#     (108 bytes) and apart from the user's `pds/`.
#   - `sesame init` starts the daemons with `systemctl --user`: a stand-in
#     `systemctl` first on `PATH` answers exactly those calls, and fails on
#     any other. It starts each daemon as a transient user service
#     (`systemd-run --user`) under the `[Service]` settings of its unit in
#     `contrib/systemd`, the units the packages ship: the address
#     families, limits, `Type=notify` readiness, and the rest, with `%t`,
#     `%E`, `%C`, and `%h` as the isolated runtime, configuration, cache,
#     and home directories (any other specifier fails). Left out are
#     `ExecStart` (this tree's binary runs) and `Restart`/`RestartSec` (a
#     crash fails the check rather than restarting). The `*Directory=`
#     settings would resolve to the user's own XDG directories; the
#     stand-in creates their isolated equivalents as systemd would (with
#     the unit's `*DirectoryMode=`, 0755 without one) and passes no
#     setting for them. systemd returns from a start once the daemon has sent
#     `READY=1`; a daemon that exits first fails the start. Its output
#     goes to the journal.
#   - Passwords are piped: every `sesame` prompt reads piped stdin.
#   - The clipboard daemon connects to the session's compositor and records
#     the selection current at its start into the isolated history, which
#     is removed with the root.
#
# Isolation from an installed Open Sesame:
#   - Open Sesame reads the storage helper's socket and executable, the
#     system policy and the system journal from fixed system paths, which
#     no environment variable moves. Binaries built with the cargo feature
#     `test-seams` read them from a private directory under the temporary
#     root instead. `mise run test:lifecycle` builds those binaries.
#   - The run checks that `sesame status --doctor` reports no storage
#     helper installed.
#   - Binaries without that feature, such as the packaged ones `--bin`
#     names, are refused on a machine where the storage helper is
#     installed. They run on a CI runner and in the virtual machines of
#     `mise run test:lifecycle:vm`, where none is.
#
# Exit status: 0 when every check passes, 1 when one fails, 2 when a
# requirement is missing.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BIN="$SCRIPT_DIR/../target/debug"
KEEP=0
CLIPBOARD=0
CHECK_SESSION=0
PRINT_COMPOSITOR=0
MODE=${SESAME_TEST_MODE:-auto}
while (($#)); do
    case "$1" in
    --bin)
        (($# >= 2)) || {
            echo "--bin requires a directory" >&2
            exit 2
        }
        BIN=$2
        shift 2
        ;;
    --keep)
        KEEP=1
        shift
        ;;
    --check-session)
        CHECK_SESSION=1
        shift
        ;;
    --print-compositor)
        PRINT_COMPOSITOR=1
        shift
        ;;
    --mode)
        (($# >= 2)) || {
            echo "--mode requires auto, headless, or desktop" >&2
            exit 2
        }
        MODE=$2
        shift 2
        ;;
    --clipboard)
        CLIPBOARD=1
        shift
        ;;
    -h | --help)
        sed -n '2,/^[^#]/{/^#/p;}' "${BASH_SOURCE[0]}"
        exit 0
        ;;
    *)
        echo "unknown argument: $1 (see --help)" >&2
        exit 2
        ;;
    esac
done
BIN=$(realpath -m -- "$BIN")

DAEMONS_HEADLESS=()
DAEMONS_DESKTOP=()
SANDBOXED=()
PASSWORD="lifecycle-$RANDOM-$RANDOM"
PROFILE=default

PASS=0
FAIL=0

# -- Requirements -------------------------------------------------------------

require() {
    echo "requirement: $*" >&2
    exit 2
}

case "$MODE" in
auto | headless | desktop) ;;
*) require "invalid mode '$MODE': expected auto, headless, or desktop" ;;
esac

UNITS=$(realpath -- "$SCRIPT_DIR/../contrib/systemd")
# Each daemon's name (its executable, and its name in `sesame status`) is
# `sesame-daemon-<x>`, its unit `open-sesame-<x>.service` (sesame_types
# Daemon::name, Daemon::unit).
LAUNCHER=sesame-daemon-launcher
PROFILE_DAEMON=sesame-daemon-profile
SECRETS_DAEMON=sesame-daemon-secrets
INPUT_DAEMON=sesame-daemon-input
# Target membership comes from the units exercised by this harness.
# Reject ambiguous membership rather than silently skipping a shipped daemon.
for unit in "$UNITS"/open-sesame-*.service; do
    daemon=$(basename "$unit" .service)
    daemon=sesame-daemon-${daemon#open-sesame-}
    target=$(sed -n 's/^WantedBy=//p' "$unit")
    case "$target" in
    open-sesame-headless.target) DAEMONS_HEADLESS+=("$daemon") ;;
    open-sesame-desktop.target) DAEMONS_DESKTOP+=("$daemon") ;;
    *) require "unsupported target membership in $unit: $target" ;;
    esac
done
((${#DAEMONS_HEADLESS[@]} && ${#DAEMONS_DESKTOP[@]})) \
    || require "shipped daemon target membership is empty"
command -v jq >/dev/null || require "jq is not on PATH"

HOST_RUNTIME=/run/user/$(id -u)
[[ -d "$HOST_RUNTIME" ]] || require "no session runtime directory $HOST_RUNTIME"
# Run a tool of the machine itself: systemctl, systemd-run, journalctl,
# wl-copy. It runs without a development shell's library path, and with the
# session's real runtime directory. This script later points
# XDG_RUNTIME_DIR at a private directory for the programs under test.
# systemd 262 reaches the user service manager only through
# $XDG_RUNTIME_DIR/systemd/private, which that private directory lacks, and
# fails with "Failed to connect to user scope bus via local transport".
# systemd 255 falls back to DBUS_SESSION_BUS_ADDRESS and so worked either
# way.
host() { env -u LD_LIBRARY_PATH XDG_RUNTIME_DIR="$HOST_RUNTIME" "$@"; }
# The host's own systemctl, before the stand-in shadows it on PATH.
HOST_SYSTEMCTL=$(command -v systemctl) || require "systemctl is not on PATH"

# The path a WAYLAND_DISPLAY value names: itself where it is absolute, else
# a name in the session's runtime directory. Nothing for an empty value.
display_path() {
    case "$1" in
    "") ;;
    /*) echo "$1" ;;
    *) echo "$HOST_RUNTIME/$1" ;;
    esac
}

# The compositor's socket, the first of these that is a socket:
#   1. the one `$WAYLAND_DISPLAY` names;
#   2. the one the user service manager's environment names, which a
#      desktop session imports and a unit of the installed package gets;
#   3. the one `wayland-*` socket of the session's runtime directory.
# The daemons are given the socket's resolved path. A shell can carry a
# `$WAYLAND_DISPLAY` that is a symbolic link to the session's socket, as a
# terminal multiplexer sets it, and a daemon's sandbox grants the path it
# is given and not the link's target. A shell can also carry the
# `$WAYLAND_DISPLAY` of a nested compositor that has since ended: the
# session's own socket is then found by 2 or 3, and a line on standard
# error says so. Several sockets and none named are ambiguous, and no one
# of them is picked.
WAYLAND_SOCKET=""
if [[ $MODE != headless ]]; then
    named=$(display_path "${WAYLAND_DISPLAY:-}")
    managed=$(host "$HOST_SYSTEMCTL" --user show-environment 2>/dev/null | sed -n 's/^WAYLAND_DISPLAY=//p' || true)
    managed=$(display_path "$managed")
    if [[ -n $named && -S $named ]]; then
        WAYLAND_SOCKET=$named
    elif [[ -n $managed && -S $managed ]]; then
        WAYLAND_SOCKET=$managed
    else
        sockets=()
        for socket in "$HOST_RUNTIME"/wayland-*; do
            [[ -S $socket ]] && sockets+=("$socket")
        done
        ((${#sockets[@]} <= 1)) \
            || require "several compositor sockets and neither \$WAYLAND_DISPLAY nor the user service manager names one of them (${sockets[*]}); set WAYLAND_DISPLAY to one"
        WAYLAND_SOCKET=${sockets[0]:-}
    fi
    if [[ -n $named && ! -S $named ]]; then
        echo "Wayland: \$WAYLAND_DISPLAY names no socket ($named); found: ${WAYLAND_SOCKET:-none}" >&2
    fi
    if [[ -n $WAYLAND_SOCKET ]]; then
        resolved=$(realpath -- "$WAYLAND_SOCKET")
        if [[ $resolved != "$WAYLAND_SOCKET" ]]; then
            echo "Wayland: $WAYLAND_SOCKET is a link to $resolved, which the daemons are given" >&2
            WAYLAND_SOCKET=$resolved
        fi
        MODE=desktop
    elif [[ $MODE == desktop ]]; then
        require "desktop mode requires a Wayland compositor: \$WAYLAND_DISPLAY names no socket (${named:-unset}) and $HOST_RUNTIME holds no wayland-* socket"
    else
        MODE=headless
    fi
fi
if [[ $MODE == headless ]]; then
    DAEMONS_DESKTOP=()
    ((CLIPBOARD == 0)) || require "--clipboard requires desktop mode"
fi
# The compositor socket alone, for a task that runs the window manager's
# compositor tests where the session has one: the socket the daemons of a
# desktop run are given as WAYLAND_DISPLAY.
if ((PRINT_COMPOSITOR)); then
    [[ $MODE == desktop ]] && echo "$WAYLAND_SOCKET"
    exit 0
fi
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    # The launcher uses the session bus; other selected daemons install
    # an in-process sandbox.
    [[ $daemon == "$LAUNCHER" ]] || SANDBOXED+=("$daemon")
done
if ((! CHECK_SESSION)); then
    for binary in sesame "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
        [[ -x "$BIN/$binary" ]] || require "$BIN/$binary is missing (mise run test:lifecycle builds it)"
    done
fi
# Open Sesame reads these from fixed system paths, wherever HOME and the
# XDG directories point: the storage helper's socket under /run and its
# executable /usr/bin/sesame-storage-helper, the system policy
# /etc/pds/policy.toml, and the system journal. A run of ordinary binaries
# on a machine that has Open Sesame installed would therefore reach that
# installation: `sesame init` registers the run's audit history with the
# installed helper, which keeps the record as root.
#
# Binaries built with the cargo feature `test-seams` take those paths from
# the directory $SESAME_TEST_SYSTEM_ROOT names instead.
# `mise run test:lifecycle` builds them, and `sesame --version` ends in
# "test-seams" for such a build. ISOLATED says whether these binaries are
# one. Ordinary binaries are refused on a machine with the helper
# installed. They run where no helper is installed: a CI runner, or the
# virtual machines of `mise run test:lifecycle:vm`.
ISOLATED=0
if ((! CHECK_SESSION)); then
    case "$("$BIN/sesame" --version)" in
    *" test-seams") ISOLATED=1 ;;
    esac
    if ((! ISOLATED)); then
        for installed in /run/*/workspace-helper.sock /usr/bin/sesame-storage-helper; do
            [[ -e $installed ]] || continue
            require "Open Sesame is installed on this machine: $installed is its storage helper's. The binaries in $BIN read the system's own paths, so this run would register a test installation with the installed helper, which keeps the record as root. Run 'mise run test:lifecycle', which builds binaries that read a private directory instead, or 'mise run test:lifecycle:vm', which runs in a virtual machine"
        done
    fi
fi
echo "Lifecycle mode: $MODE (headless daemons: ${#DAEMONS_HEADLESS[@]}, desktop daemons: ${#DAEMONS_DESKTOP[@]})"

host journalctl -k -n 1 --no-pager >/dev/null 2>&1 || require "journalctl -k is not readable"
# The host's own systemd-run, beside the systemctl found above.
HOST_SYSTEMD_RUN=$(command -v systemd-run) || require "systemd-run is not on PATH"
# Keep the real bus address when the harness replaces XDG_RUNTIME_DIR.
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$HOST_RUNTIME/bus}
host "$HOST_SYSTEMCTL" --user show-environment >/dev/null 2>&1 \
    || require "no user service manager (systemctl --user)"
if ((CLIPBOARD)); then
    for tool in wl-copy wl-paste; do
        host sh -c "command -v $tool" >/dev/null || require "--clipboard needs $tool (wl-clipboard)"
    done
fi

if ((CHECK_SESSION)); then
    echo "Session prerequisites satisfied."
    exit 0
fi

# -- Recorded environment -----------------------------------------------------

# Namespace $2 (user, mnt, net) of process $1, as the kernel names it; `?`
# where the link is not readable.
namespace_of() { readlink "/proc/$1/ns/$2" 2>/dev/null || echo '?'; }
export -f namespace_of

# The namespaces and capabilities process $1 runs with: a unit's
# sandboxing in a user manager sets up a user namespace (implied
# PrivateUsers=), and what the unit may apply (a CapabilityBoundingSet=, a
# mount namespace) depends on the capabilities it holds in it.
caps_of() {
    local pid=$1
    printf 'userns=%s mntns=%s netns=%s uid_map=[%s] CapBnd=%s CapEff=%s NoNewPrivs=%s' \
        "$(namespace_of "$pid" user)" "$(namespace_of "$pid" mnt)" "$(namespace_of "$pid" net)" \
        "$(tr -s ' ' <"/proc/$pid/uid_map" 2>/dev/null | sed 's/^ //' | paste -sd';' -)" \
        "$(awk '/^CapBnd:/ {print $2}' "/proc/$pid/status" 2>/dev/null)" \
        "$(awk '/^CapEff:/ {print $2}' "/proc/$pid/status" 2>/dev/null)" \
        "$(awk '/^NoNewPrivs:/ {print $2}' "/proc/$pid/status" 2>/dev/null)"
}
export -f caps_of

# The host's policy for unprivileged user namespaces, each sysctl or
# "absent" where the kernel has none.
userns_policy() {
    local sysctl
    for sysctl in kernel/apparmor_restrict_unprivileged_userns kernel/unprivileged_userns_clone \
        user/max_user_namespaces; do
        printf '%s=%s ' "${sysctl##*/}" "$(cat "/proc/sys/$sysctl" 2>/dev/null || echo absent)"
    done
}
MANAGER_PID=$(host "$HOST_SYSTEMCTL" show "user@$(id -u).service" --property=MainPID --value)

# -- Isolated root ------------------------------------------------------------

# Everything the harness creates is the user's alone, whatever umask it
# was started under: custody refuses a directory group or others can write
# in. A path created with an explicit mode keeps that mode.
umask 077
ACCOUNT_HOME=$(host getent passwd "$(id -u)" | cut -d: -f6)
[[ -d "$ACCOUNT_HOME" ]] || require "the account's home directory '$ACCOUNT_HOME' does not exist"
ROOT=$(mktemp -d "$ACCOUNT_HOME/.sesame-lifecycle.XXXXXX")
RUNTIME=$HOST_RUNTIME/pds-lifecycle-$$
mkdir -p "$ROOT"/{home,config,cache,data,log,pids,units,caps,bin} "$RUNTIME"
STARTED=$(date '+%Y-%m-%d %H:%M:%S')

# Stop the daemons in systemd's order: the bus clients (After=
# open-sesame-profile.service) first, then the profile daemon once they have
# exited, so no client loses the bus while stopping.
stop_daemons() {
    local pidfile pid clients=()
    for pidfile in "$ROOT"/pids/*; do
        [[ -e "$pidfile" && "$(basename "$pidfile")" != "$PROFILE_DAEMON" ]] || continue
        pid=$(<"$pidfile")
        kill -TERM "$pid" 2>/dev/null && clients+=("$pid")
    done
    local alive
    for _ in $(seq 20); do
        alive=0
        for pid in "${clients[@]}"; do
            kill -0 "$pid" 2>/dev/null && alive=1
        done
        ((alive)) || break
        sleep 0.5
    done
    [[ -e "$ROOT/pids/$PROFILE_DAEMON" ]] && kill -TERM "$(<"$ROOT/pids/$PROFILE_DAEMON")" 2>/dev/null || true
}

cleanup() {
    stop_daemons
    # Every transient service of this run, stopped and its journal kept
    # with the root.
    local units daemon unit
    for units in "$ROOT"/units/*; do
        [[ -e "$units" ]] || continue
        daemon=$(basename "$units")
        log_of "$daemon" >"$ROOT/log/$daemon.log" || true
        while IFS= read -r unit; do
            host "$HOST_SYSTEMCTL" --user stop "$unit" 2>/dev/null || true
        done <"$units"
    done
    rm -rf "$RUNTIME"
    if ((KEEP)); then
        echo "kept: $ROOT"
    else
        rm -rf "$ROOT"
    fi
}
trap cleanup EXIT

# The private directory isolated binaries read in place of the system
# paths. It is empty: no policy, no helper socket and no journal. The run
# therefore finds none of them, as on a machine with no Open Sesame
# installed and no /etc/pds, and the account keeps its own audit
# checkpoints.
if ((ISOLATED)); then
    mkdir -p "$ROOT/system"
    export SESAME_TEST_SYSTEM_ROOT=$ROOT/system
else
    unset SESAME_TEST_SYSTEM_ROOT
fi
export HOME=$ROOT/home
export XDG_CONFIG_HOME=$ROOT/config
export XDG_CACHE_HOME=$ROOT/cache
export XDG_DATA_HOME=$ROOT/data
export XDG_RUNTIME_DIR=$RUNTIME
export WAYLAND_DISPLAY=$WAYLAND_SOCKET
if [[ $MODE == desktop ]]; then
    export XDG_SESSION_TYPE=wayland
else
    export XDG_SESSION_TYPE=tty
    unset DISPLAY
fi
export PDS_LOG_FORMAT=pretty
unset NOTIFY_SOCKET DBUS_SYSTEM_BUS_ADDRESS
export LIFECYCLE_ROOT=$ROOT LIFECYCLE_BIN=$BIN LIFECYCLE_UNITS=$UNITS LIFECYCLE_ID=$$
export LIFECYCLE_HOST_RUNTIME=$HOST_RUNTIME
printf '%s\n' "${DAEMONS_HEADLESS[@]}" >"$ROOT/headless"
: >"$ROOT/desktop"
for daemon in "${DAEMONS_DESKTOP[@]}"; do
    printf '%s\n' "$daemon" >>"$ROOT/desktop"
done
export LIFECYCLE_LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
export HOST_SYSTEMCTL HOST_SYSTEMD_RUN
export PATH="$ROOT/bin:$BIN:$PATH"

# The systemctl stand-in: the calls `sesame init` makes, answered by
# starting and stopping this tree's daemons as transient user services
# under their shipped units' sandboxing. A target is active from its start
# to its stop, whatever its daemons do; starting it starts those that do
# not run.
cat >"$ROOT/bin/systemctl" <<'STANDIN'
#!/usr/bin/env bash
set -euo pipefail
mapfile -t HEADLESS < "$LIFECYCLE_ROOT/headless"
mapfile -t DESKTOP < "$LIFECYCLE_ROOT/desktop"
# A tool of the machine itself, with the session's real runtime directory:
# the user service manager is reached through it, not through the private
# one the daemons are given.
host() { env -u LD_LIBRARY_PATH XDG_RUNTIME_DIR="$LIFECYCLE_HOST_RUNTIME" "$@"; }
fail() { echo "systemctl stand-in: $*" >&2; exit 1; }
running() {
  local pidfile=$LIFECYCLE_ROOT/pids/$1
  [[ -e "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null
}
# The [Service] settings of daemon $1's shipped unit as systemd-run
# --property arguments, one per line, with the specifiers %t, %E, %C, and
# %h as the isolated runtime, configuration, cache, and home directories.
# The *Directory= settings are created here instead, under the isolated
# XDG directories, with the unit's *DirectoryMode= (systemd's default 0755
# without one), and granted writable inside the service's namespace, as
# systemd grants them.
properties() {
  local unit=$LIFECYCLE_UNITS/open-sesame-${1#sesame-daemon-}.service line key value mode section=""
  [[ -f "$unit" ]] || fail "no unit $unit"
  while IFS= read -r line || [[ -n "$line" ]]; do
    case $line in
    "" | "#"*) continue ;;
    "["*) section=$line; continue ;;
    esac
    [[ $section == "[Service]" ]] || continue
    key=${line%%=*}
    value=${line#*=}
    value=${value//%t/$XDG_RUNTIME_DIR}
    value=${value//%E/$XDG_CONFIG_HOME}
    value=${value//%C/$XDG_CACHE_HOME}
    value=${value//%h/$HOME}
    [[ $value != *%* ]] || fail "unknown specifier in $unit: $line"
    case $key in
    ExecStart | Restart | RestartSec) continue ;;
    ConfigurationDirectoryMode | CacheDirectoryMode | RuntimeDirectoryMode) continue ;;
    ConfigurationDirectory) value=$XDG_CONFIG_HOME/$value ;;
    CacheDirectory) value=$XDG_CACHE_HOME/$value ;;
    RuntimeDirectory) value=$XDG_RUNTIME_DIR/$value ;;
    *Directory | *DirectoryMode) fail "unhandled $key in $unit" ;;
    esac
    case $key in
    ConfigurationDirectory | CacheDirectory | RuntimeDirectory)
      mode=$(sed -n "s/^${key}Mode=//p" "$unit" | tail -n 1)
      install -d -m "${mode:-0755}" "$value"
      continue
      ;;
    esac
    printf -- '--property=%s=%s\n' "$key" "$value"
  done <"$unit"
}
# Start daemon $1 as a transient user service and record its pid. systemd
# returns once the service is ready (Type=notify) or has failed.
spawn() {
  local daemon=$1 unit="sesame-lifecycle-$LIFECYCLE_ID-$1-$RANDOM" settings pid
  local props=()
  settings=$(properties "$daemon") || exit 1
  mapfile -t props <<<"$settings"
  # A development shell's build loads its libraries (libwayland-client)
  # through the shell's library path; a packaged binary finds the system's.
  if [[ -n "$LIFECYCLE_LD_LIBRARY_PATH" ]]; then
    props+=("--setenv=LD_LIBRARY_PATH=$LIFECYCLE_LD_LIBRARY_PATH")
  fi
  # Each daemon reads the same private directory as the command line does,
  # where this run has one.
  if [[ -n "${SESAME_TEST_SYSTEM_ROOT:-}" ]]; then
    props+=("--setenv=SESAME_TEST_SYSTEM_ROOT=$SESAME_TEST_SYSTEM_ROOT")
  fi
  echo "$unit" >>"$LIFECYCLE_ROOT/units/$daemon"
  host "$HOST_SYSTEMD_RUN" --user --quiet --collect --unit="$unit" "${props[@]}" \
    --setenv=HOME="$HOME" --setenv=XDG_CONFIG_HOME="$XDG_CONFIG_HOME" \
    --setenv=XDG_CACHE_HOME="$XDG_CACHE_HOME" --setenv=XDG_DATA_HOME="$XDG_DATA_HOME" \
    --setenv=XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" --setenv=WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
    --setenv=DBUS_SESSION_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" \
    --setenv=XDG_SESSION_TYPE="$XDG_SESSION_TYPE" --setenv=PDS_LOG_FORMAT="$PDS_LOG_FORMAT" \
    "$LIFECYCLE_BIN/$daemon" || {
      host journalctl --user --unit="$unit" --output=cat --no-pager >&2 || true
      fail "$daemon did not start (journalctl --user -u $unit)"
    }
  pid=$(host "$HOST_SYSTEMCTL" --user show --property=MainPID --value "$unit")
  if [[ "$pid" == 0 ]]; then
    host journalctl --user --unit="$unit" --output=cat --no-pager >&2 || true
    fail "$daemon is not running (journalctl --user -u $unit)"
  fi
  echo "$pid" >"$LIFECYCLE_ROOT/pids/$daemon"
  caps_of "$pid" >"$LIFECYCLE_ROOT/caps/$daemon"
}
start() {
  local daemon
  for daemon in "$@"; do
    running "$daemon" || spawn "$daemon"
  done
}
# Stop daemon $1's service, if it ran.
halt() {
  [[ -f "$LIFECYCLE_ROOT/units/$1" ]] || return 0
  host "$HOST_SYSTEMCTL" --user stop "$(tail -n 1 "$LIFECYCLE_ROOT/units/$1")" 2>/dev/null || true
}
case "$*" in
  "--user list-units --all --output=json open-sesame-*")
    {
      if [[ -e "$LIFECYCLE_ROOT/open-sesame-desktop.started" ]]; then
        echo '{"unit":"open-sesame-desktop.target","active":"active"}'
      fi
      for daemon in "${HEADLESS[@]}" "${DESKTOP[@]}"; do
        [[ -f "$LIFECYCLE_ROOT/units/$daemon" ]] || continue
        unit=$(tail -n 1 "$LIFECYCLE_ROOT/units/$daemon")
        state=$(host "$HOST_SYSTEMCTL" --user show "$unit" -pActiveState --value)
        jq -cn --arg unit "open-sesame-${daemon#sesame-daemon-}.service" --arg active "$state" \
          '{unit:$unit,active:$active}'
      done
    } | jq -s . ;;
  "--user show open-sesame-"*)
    daemon=sesame-daemon-${3#open-sesame-}
    daemon=${daemon%.service}
    [[ -f "$LIFECYCLE_ROOT/units/$daemon" ]] || fail "no transient unit for $daemon"
    unit=$(tail -n 1 "$LIFECYCLE_ROOT/units/$daemon")
    host "$HOST_SYSTEMCTL" --user show "$unit" "${@:4}" ;;
  "--user is-active --quiet open-sesame-"*.target)
    # A target stays active while a daemon of its own has ended.
    [[ -e "$LIFECYCLE_ROOT/${4%.target}.started" ]] ;;
  "--user is-active --quiet open-sesame-"*.service)
    daemon=sesame-daemon-${4#open-sesame-}
    running "${daemon%.service}" ;;
  "--user daemon-reload") exit 0 ;;
  "--user list-unit-files open-sesame-desktop.target --no-pager --no-legend")
    if ((${#DESKTOP[@]})); then echo "open-sesame-desktop.target static"; fi ;;
  "--user reset-failed "*) exit 0 ;;
  "--user start open-sesame-headless.target open-sesame-profile.service open-sesame-secrets.service")
    # The start `sesame init` asks for: the target, and by name the units
    # it waits for, the profile daemon's, whose start job is the wait for
    # the bus, and the secrets daemon's. The other daemons are
    # After=open-sesame-profile.service: they start once the profile
    # daemon, which issues their keys, is ready.
    start sesame-daemon-profile
    start "${HEADLESS[@]}"
    touch "$LIFECYCLE_ROOT/open-sesame-headless.started" ;;
  "--user start open-sesame-desktop.target")
    ((${#DESKTOP[@]})) || fail "desktop target is not installed in headless mode"
    start "${DESKTOP[@]}"
    touch "$LIFECYCLE_ROOT/open-sesame-desktop.started" ;;
  "--user stop open-sesame-headless.target "*)
    # Every unit named; the bus clients before the profile daemon, as their
    # After= orders a stop.
    for daemon in "${DESKTOP[@]}" "${HEADLESS[@]}"; do
      [[ $daemon != sesame-daemon-profile ]] || continue
      halt "$daemon"
    done
    halt sesame-daemon-profile
    rm -f "$LIFECYCLE_ROOT"/open-sesame-*.started ;;
  *) echo "systemctl stand-in: unexpected call: $*" >&2; exit 1 ;;
esac
STANDIN
chmod 755 "$ROOT/bin/systemctl"

# `sesame audit verify` and `sesame audit recover` read the journal's
# witness with the host's journalctl, which loads the host's libraries:
# first on PATH, it runs without a development shell's library path, as
# every host tool of this harness does.
HOST_JOURNALCTL=$(command -v journalctl) || require "journalctl is not on PATH"
export HOST_JOURNALCTL
cat >"$ROOT/bin/journalctl" <<'STANDIN'
#!/usr/bin/env bash
exec env -u LD_LIBRARY_PATH "$HOST_JOURNALCTL" "$@"
STANDIN
chmod 755 "$ROOT/bin/journalctl"

# Short-lived fixtures write only below this run's root. Absolute executable
# paths keep the user manager's PATH independent of the harness's stand-in.
mkdir -p "$XDG_DATA_HOME/applications" "$ROOT/launch"
FIXTURE_ID=sesame-lifecycle-$$
cat >"$ROOT/launch/record" <<'FIXTURE'
set -eu
destination=$1
shift
{
    printf 'pid=%s\n' "$$"
    printf 'gio_pid=%s\n' "${GIO_LAUNCHED_DESKTOP_FILE_PID:-}"
    printf 'cwd=%s\n' "$PWD"
    printf 'arg=%s\n' "$@"
    while IFS= read -r line; do
        case "$line" in NoNewPrivs:*) printf '%s\n' "$line" ;; esac
    done <"/proc/$$/status"
    while IFS= read -r line; do
        printf 'cgroup=%s\n' "$line"
    done <"/proc/$$/cgroup"
    printf 'complete\n'
} >"$destination"
FIXTURE
cat >"$XDG_DATA_HOME/applications/$FIXTURE_ID.desktop" <<FIXTURE
[Desktop Entry]
Type=Application
Name=$FIXTURE_ID
Exec="$(command -v bash)" "$ROOT/launch/record" "$ROOT/launch/main" %U
Path=$ROOT/launch
Actions=record;

[Desktop Action record]
Name=Record action
Exec="$(command -v bash)" "$ROOT/launch/record" "$ROOT/launch/action" %U
FIXTURE

# -- Checks -------------------------------------------------------------------

pass() {
    echo "PASS: $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "FAIL: $1"
    shift
    local line
    for line in "$@"; do echo "  $line"; done
    FAIL=$((FAIL + 1))
}

# A daemon's log, from the journal of every service it ran as. A daemon
# writes terminal styling to a terminal alone, so the journal holds none.
# Callers search it as a here-string: under pipefail a `grep -q` that stops
# at its first match fails the pipeline it reads (SIGPIPE).
log_of() {
    local unit
    [[ -e "$ROOT/units/$1" ]] || return 0
    while read -r unit; do
        host journalctl --user --unit="$unit" --output=cat --no-pager
    done <"$ROOT/units/$1"
}

# The last 20 lines of a daemon's log.
log_tail() { log_of "$1" | tail -n 20; }

# Run `sesame "$@"`, with `$INPUT` (when set) as one piped line: its output
# in $OUT and its exit status in $STATUS. Called directly, not in a command
# substitution, so both reach the caller. The output is captured, so the
# command writes it without terminal styling, which a check below holds.
OUT=""
STATUS=0
INPUT=""
sesame_run() {
    STATUS=0
    if [[ -n "$INPUT" ]]; then
        OUT=$(printf '%s\n' "$INPUT" | sesame "$@" 2>&1) || STATUS=$?
    else
        OUT=$(sesame "$@" 2>&1 </dev/null) || STATUS=$?
    fi
    INPUT=""
}

# The same with `$1` piped.
sesame_with() {
    INPUT=$1
    shift
    sesame_run "$@"
}

# Pass when $OUT matches the extended regular expression `$2` and $STATUS
# is `$3` (default 0).
expect_match() {
    local name=$1 pattern=$2 status=${3:-0}
    if [[ "$STATUS" -eq "$status" ]] && grep -Eq -- "$pattern" <<<"$OUT"; then
        pass "$name"
    else
        fail "$name" "expected exit $status and /$pattern/" "exit $STATUS: $OUT"
    fi
}

expect_no_match() {
    local name=$1 pattern=$2
    if ! grep -Eq -- "$pattern" <<<"$OUT"; then
        pass "$name"
    else
        fail "$name" "unexpected /$pattern/" "$OUT"
    fi
}

alive() { [[ -e "$ROOT/pids/$1" ]] && kill -0 "$(<"$ROOT/pids/$1")" 2>/dev/null; }

# Run `sesame "${@:3}"` until $OUT matches `$1`, for up to `$2` seconds.
wait_for() {
    local pattern=$1 seconds=$2
    shift 2
    for _ in $(seq $((seconds * 2))); do
        sesame_run "$@"
        grep -Eq -- "$pattern" <<<"$OUT" && return 0
        sleep 0.5
    done
}

# Convergence must include every daemon started by this harness, not merely
# a successful subset of responders.
expect_convergence() {
    local name=$1
    for _ in $(seq 20); do
        sesame_run status --doctor config --output json --exit-code
        [[ "$STATUS" -eq 0 ]] && break
        sleep 0.5
    done
    if [[ "$STATUS" -eq 0 ]] && jq -e \
        --argjson expected "$((${#DAEMONS_HEADLESS[@]} + ${#DAEMONS_DESKTOP[@]}))" \
        '[.checks[] | select(.category == "config")] | length == $expected' \
        <<<"$OUT" >/dev/null; then
        pass "$name"
    else
        fail "$name" "$OUT"
    fi
}

# -- Lifecycle ----------------------------------------------------------------

echo "========================================"
echo " Open Sesame lifecycle validation"
echo " binaries: $BIN"
echo " root:     $ROOT"
echo " kernel:   $(uname -r)"
echo " systemd:  $(host "$HOST_SYSTEMCTL" --version | head -n 1)"
echo " userns:   $(userns_policy)"
echo " manager:  pid $MANAGER_PID $(caps_of "$MANAGER_PID")"
echo " session:  pid $$ $(caps_of "$$")"
echo "========================================"

sesame_run status --doctor platform --output json
PLATFORM_JSON=$OUT
kernel=$(jq -r '.checks[] | select(.id == "platform.kernel") | "\(.status) \(.value)"' <<<"$OUT" 2>&1 || true)
OUT=$kernel
expect_match "sesame status --doctor platform reports the kernel release and its Landlock enforcement" '^(pass|warn) release=[^ ]+ landlock=(fully|partially|not)-enforced$'
ENFORCEMENT=${kernel##* landlock=}
# No run has a storage helper: isolated binaries read a private directory
# that holds none, and ordinary binaries are refused above on a machine
# where one is installed. The doctor therefore reports none installed. Any
# other state means a program of this run read an installed helper's
# executable or socket.
OUT=$(jq -r '.checks[] | select(.id == "platform.storage_helper") | "\(.status) \(.value)"' <<<"$PLATFORM_JSON" 2>&1 || true)
expect_match "sesame status --doctor platform finds no storage helper installed: the run reads none of an installed Open Sesame" '^info state=not-installed$'

systemctl --user start open-sesame-headless.target open-sesame-profile.service open-sesame-secrets.service
if [[ $MODE == desktop ]]; then
    systemctl --user start open-sesame-desktop.target
fi
sesame_run status
expect_match "before sesame init, sesame status answers that the installation is not initialized" "installation is not initialized"
sesame_with "$PASSWORD" init --no-keybinding
expect_match "sesame init completes: configuration, audit log, daemons and vault" 'Setup complete'

expect_convergence "after sesame init, every daemon has applied the configuration"

for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    if alive "$daemon"; then
        pass "$daemon is running after sesame init"
    else
        fail "$daemon is running after sesame init" "$(log_tail "$daemon")"
    fi
done
# Each started daemon's user namespace and capabilities, as recorded when
# it became ready (beside the manager's, in the header).
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    if [[ -e "$ROOT/caps/$daemon" ]]; then
        echo "INFO: $daemon $(<"$ROOT/caps/$daemon")"
    fi
done

sesame_run status --output json
STATUS_JSON=$OUT

# The kernel blocks other processes of the user from attaching a debugger
# to a daemon, and each daemon reports so. This harness is such a process.
# The kernel gates `/proc/<pid>/ns/*` by the check it gates a ptrace attach
# by, so a namespace link this session reads is a daemon this session may
# attach to: one that is dumpable, or one in a user namespace this user
# owns. Under kernel.yama.ptrace_scope=3 every attach is blocked whatever
# the link returns, and the daemon's report alone decides.
#
# Each daemon also reports the unit protections that are off. Its unit asks
# the user's service manager for none, so the list is system, home and
# network on every host. The isolated runtime directory has no session bus
# socket, so session-bus is on.
PTRACE_SCOPE=$(cat /proc/sys/kernel/yama/ptrace_scope 2>&1 || true)
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    alive "$daemon" || continue
    pid=$(<"$ROOT/pids/$daemon")
    link=$(namespace_of "$pid" mnt)
    if [[ $link == '?' || $PTRACE_SCOPE == 3 ]]; then
        observed=""
    else
        observed=untraceable
    fi
    process=$(jq -r --arg daemon "$daemon" \
        '.daemons[] | select(.daemon == $daemon) | .process.process_unenforced | join(",")' \
        <<<"$STATUS_JSON" 2>&1 || true)
    unit=$(jq -r --arg daemon "$daemon" \
        '.daemons[] | select(.daemon == $daemon) | .process.unit_unenforced | join(",")' \
        <<<"$STATUS_JSON" 2>&1 || true)
    if [[ -z $observed && -z $process ]]; then
        pass "the kernel blocks this user from attaching a debugger to $daemon, and $daemon reports untraceable on"
    else
        fail "the kernel blocks this user from attaching a debugger to $daemon, and $daemon reports untraceable on" \
            "expected: /proc/$pid/ns/mnt unreadable or ptrace_scope=3, and process_unenforced empty" \
            "observed: /proc/$pid/ns/mnt=${link} ptrace_scope=${PTRACE_SCOPE} process_unenforced=${process:-none}" \
            "$(cat "$ROOT/caps/$daemon" 2>&1 || true)"
    fi
    if [[ $unit == system,home,network ]]; then
        pass "$daemon reports unit protections system, home and network off under the user service manager"
    else
        fail "$daemon reports unit protections system, home and network off under the user service manager" \
            "expected: unit_unenforced=system,home,network" \
            "observed: unit_unenforced=${unit:-none}"
    fi
done
for daemon in "${SANDBOXED[@]}"; do
    if jq -e --arg daemon "$daemon" --arg enforcement "$ENFORCEMENT" \
        '.daemons[] | select(.daemon == $daemon)
         | .confinement == "sandboxed"
           and .sandbox.kernel.landlock == $enforcement
           and .sandbox.architecture != null
           and (.sandbox.allowed_calls | length) > 0' \
        <<<"$STATUS_JSON" >/dev/null; then
        pass "$daemon reports confinement=sandboxed with landlock=$ENFORCEMENT, as the doctor reports for the kernel"
    else
        fail "$daemon reports confinement=sandboxed with landlock=$ENFORCEMENT, as the doctor reports for the kernel" \
            "$(jq -c --arg daemon "$daemon" '.daemons[] | select(.daemon == $daemon)' <<<"$STATUS_JSON" 2>&1) $(log_tail "$daemon")"
    fi
done
if [[ " ${DAEMONS_HEADLESS[*]} " == *" $LAUNCHER "* ]]; then
    OUT=$(jq -r --arg daemon "$LAUNCHER" '.daemons[] | select(.daemon == $daemon) | .confinement' <<<"$STATUS_JSON" 2>&1 || true)
    expect_match "$LAUNCHER reports confinement=unit-only" '^unit-only$'
    # The launcher applies no in-process sandbox by design: the doctor
    # reports it and gives no warning for it, so a host on which every
    # daemon runs as designed has none.
    sesame_run status --doctor sandbox --output json
    OUT=$(jq -r '.checks[] | select(.id == "sandbox.launcher.confinement") | "\(.status) \(.value)"' <<<"$OUT" 2>&1 || true)
    expect_match "sesame status --doctor sandbox reports the launcher's confinement as info, not a warning" '^info confinement=unit-only$'
fi
# What every daemon of this run runs under, as `sesame status` shows it,
# and the whole doctor report in text, every check with its fields and its
# description. A captured report carries no terminal escape sequence.
sesame_run status
STATUS_TEXT=$OUT
expect_no_match "sesame status writes no terminal escape sequence to a pipe" $'\x1b'
sesame_run status --doctor
expect_no_match "sesame status --doctor writes no terminal escape sequence to a pipe" $'\x1b'
expect_match "sesame status --doctor counts each status under the name its JSON gives it" '^[0-9]+ pass, [0-9]+ info, [0-9]+ warn, [0-9]+ fail$'
# Both between the two markers scripts/common/status-summary.sh reads from
# a log, as scripts/docker/post-install.sh prints them for a package: a
# workflow copies the block into its job summary.
echo "=== Status: lifecycle, $MODE mode ==="
echo "kernel: $(uname -r)"
echo "service manager: $(host "$HOST_SYSTEMCTL" --version | head -n 1)"
echo
printf '%s\n\n' "$STATUS_TEXT"
printf '%s\n' "$OUT"
echo "=== End status ==="

# The input daemon opens no input device while no configuration claims one,
# and none does (sesame_daemon_input::v1): no descriptor of it names
# /dev/input. Its descriptors are read through /proc, which the user's
# own service lets the user read unless its namespace forbids it.
if [[ $MODE == desktop ]] && alive "$INPUT_DAEMON"; then
    input_pid=$(<"$ROOT/pids/$INPUT_DAEMON")
    if descriptors=$(find "/proc/$input_pid/fd" -mindepth 1 -maxdepth 1 -printf '%l\n' 2>/dev/null); then
        devices=$(grep '^/dev/input/' <<<"$descriptors" || true)
        if [[ -z "$devices" ]]; then
            pass "$INPUT_DAEMON has no /dev/input device open while no configuration claims one"
        else
            fail "$INPUT_DAEMON has no /dev/input device open while no configuration claims one" "$devices"
        fi
    else
        echo "INFO: input device check skipped: /proc/$input_pid/fd is not readable by $(id -un)"
    fi
fi

sesame_run status
expect_match "sesame status shows the vault unlocked after sesame init" "$PROFILE +unlocked"

sesame_with "lifecycle-value" secret set -p "$PROFILE" lifecycle-key
expect_match "sesame secret set stores a secret" "stored"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get returns the stored value" "^lifecycle-value$"

# Who holds the audit log's checkpoints. A run never has a storage helper
# to hold them, so the account keeps them itself. The system journal also
# records each one where the run can reach a journal that keeps persistent
# storage: a virtual machine or a CI runner has one, and a run of isolated
# binaries reads a private directory with none. The doctor reports both
# facts, the log is verified against the retained checkpoint, and where
# the journal recorded the checkpoints they are read back from it.
sesame_run status --doctor audit --output json
CUSTODY=$(jq -r '.checks[] | select(.id == "audit.custody") | "\(.status) \(.value)"' <<<"$OUT" 2>&1 || true)
OUT=$CUSTODY
expect_match "sesame status --doctor audit reports the account as checkpoint holder, the witness and the floor" \
    '^warn holder=account witness=(journal|none) floor=prefer$'
sesame_run audit verify
expect_match "sesame audit verify verifies the log against the retained checkpoint" \
    'OK: [1-9][0-9]* entries verified against the retained checkpoint'
if [[ $CUSTODY == *witness=journal* ]]; then
    # The journal files an entry after the commit it witnesses returns.
    wait_for 'witnessed [1-9][0-9]* checkpoints up to sequence [0-9]+' 10 audit verify
    expect_match "sesame audit verify reads the witnessed checkpoints back from the system journal" \
        'witnessed [1-9][0-9]* checkpoints up to sequence [0-9]+'
fi
# The connections each end counts. The account's own custody takes no
# connection, and a run has no storage helper to measure a listener. Where
# the journal witnesses, the profile daemon counts each checkpoint it sent.
sesame_run status --doctor connection --output json
OUT=$(jq -r '.checks[] | "\(.id) \(.status) \(.value)"' <<<"$OUT" 2>&1 || true)
expect_match "sesame status --doctor connection reports that the account's custody takes no connection" \
    '^connection\.custody info holder=account state=none$'
expect_match "sesame status --doctor connection reports no storage helper to measure a listener" \
    '^connection\.helper info state=not-installed$'
if [[ $CUSTODY == *witness=journal* ]]; then
    expect_match "sesame status --doctor connection reports every checkpoint sent to the system journal" \
        '^connection\.witness pass state=connected opened=1 reopened=0 exchanges=[1-9][0-9]* failed=0 '
else
    expect_match "sesame status --doctor connection reports no journal that witnesses" \
        '^connection\.witness info state=none$'
fi
# A floor above what holds the checkpoints fails the doctor with the policy
# key and level, the file that set it, and the change that meets it. Any
# layer raises a floor.
FLOOR=$XDG_CONFIG_HOME/pds/config.d/lifecycle-floor.toml
mkdir -p "$(dirname "$FLOOR")"
printf '[global.audit]\ncustody = "require"\n' >"$FLOOR"
sesame_run status --doctor audit --output json
OUT=$(jq -r '.checks[] | select(.id == "audit.custody") | "\(.status) \(.value) \(.description)"' <<<"$OUT" 2>&1 || true)
expect_match "with [global.audit] custody = require and the account as holder, the doctor fails with the policy key, its file and the adopt-helper command" \
    "^fail holder=account .*floor=require Policy: \\[global\\.audit\\] custody=require\\. Source: $FLOOR\\. Cause: .*Remediation: .*sesame audit adopt-helper"
rm "$FLOOR"
expect_convergence "after the custody floor file is removed, every daemon has applied the configuration"
# The profile daemon holds the account's custody while it runs: the recovery
# command changes nothing beside it.
sesame_run audit recover
expect_match "sesame audit recover exits 1 while the profile daemon holds the custody lock" \
    'checkpoint custody lock' 1

if [[ $MODE == desktop ]]; then
    sesame_run wm list
    # A headless compositor can legitimately have no application windows.
    expect_match "sesame wm list answers with the compositor's windows" 'ID|^No windows tracked\.$'
    # The compiled bindings assign keys that launch (f, g, e, ...): the
    # picker's `?` rows are never empty.
    sesame_run wm hints
    expect_match "sesame wm hints answers with every assigned hint key" 'Keys .*App .*Title'
fi
sesame_run launch search a
expect_match "sesame launch search answers from the desktop entries" "Name|No "
wait_for "$FIXTURE_ID" 10 launch search "$FIXTURE_ID"
expect_match "sesame launch search finds the test desktop entry" "$FIXTURE_ID"
for mode in main action; do
    action_args=()
    [[ $mode == action ]] && action_args=(--action record)
    sesame_run launch run "$FIXTURE_ID" "${action_args[@]}" \
        "https://example.invalid/one" "https://example.invalid/two"
    expect_match "sesame launch run starts the test entry's $mode command as a systemd unit" "^Launched $FIXTURE_ID .*unit .*\\.service"
    launch_unit=$(sed -n 's/^Launched .*unit \([^,]*\.service\), .*/\1/p' <<<"$OUT")
    if [[ $launch_unit == app-*.service && $launch_unit != *$'\n'* ]]; then
        printf '%s\n' "$launch_unit" >>"$ROOT/units/launch-fixtures"
    else
        fail "sesame launch run names one app-*.service unit for the $mode command" "$OUT"
    fi
    for _ in $(seq 20); do
        if [[ -f "$ROOT/launch/$mode" ]] \
            && grep -Fxq complete "$ROOT/launch/$mode"; then
            break
        fi
        sleep 0.1
    done
    if [[ -s "$ROOT/launch/$mode" ]]; then
        record=$(<"$ROOT/launch/$mode")
        pid=$(sed -n 's/^pid=//p' <<<"$record")
        if [[ "$pid" =~ ^[0-9]+$ ]] \
            && grep -Fxq complete <<<"$record" \
            && grep -Fq "(PID $pid, unit " <<<"$OUT" \
            && grep -Fq "/$launch_unit" <<<"$record" \
            && grep -Fxq "gio_pid=$pid" <<<"$record" \
            && grep -Fxq "cwd=$ROOT/launch" <<<"$record" \
            && grep -Fxq 'arg=https://example.invalid/one' <<<"$record" \
            && grep -Fxq 'arg=https://example.invalid/two' <<<"$record" \
            && grep -Eq '^NoNewPrivs:[[:space:]]+0$' <<<"$record"; then
            pass "the launched $mode command runs with the reported PID and unit, its working directory, both URIs, and NoNewPrivs=0"
        else
            fail "the launched $mode command runs with the reported PID and unit, its working directory, both URIs, and NoNewPrivs=0" \
                "expected: pid=<the PID sesame printed> gio_pid=<same> cwd=$ROOT/launch arg=https://example.invalid/one arg=https://example.invalid/two NoNewPrivs: 0 cgroup=.../$launch_unit" \
                "observed:" "$record"
        fi
    else
        fail "the launched $mode command ran and wrote its record to $ROOT/launch/$mode" "$OUT"
    fi
done
# The fixture's two launches are its usage: inspected, ranked for a window
# app id that resolves to it (and none for one that resolves to no
# application), then forgotten.
UNKNOWN_APP=sesame-lifecycle-none-$$
sesame_run launch usage
expect_match "sesame launch usage lists the two launches of the test entry" "$FIXTURE_ID .*1\\.00"
sesame_run launch search "$FIXTURE_ID" --window "$FIXTURE_ID" --window "$UNKNOWN_APP"
expect_match "sesame launch search --window ranks the test entry by its window app id" "$FIXTURE_ID .*0\\.00 .*1\\.00"
expect_match "sesame launch search --window reports an app id that matches no application" "$UNKNOWN_APP .*no one application"
sesame_run launch usage --query "$FIXTURE_ID"
expect_match "sesame launch usage --query lists what was chosen for the query" "Chosen"
sesame_run launch forget "$UNKNOWN_APP"
expect_match "sesame launch forget exits 1 for a name that matches no application" "nothing forgotten" 1
sesame_run launch forget "$FIXTURE_ID"
expect_match "sesame launch forget deletes the two launches of the test entry" "^Forgot 2 records in $PROFILE$"
sesame_run launch usage
expect_match "sesame launch usage is empty after the forget" "No usage recorded in $PROFILE"
if [[ $MODE == desktop ]]; then
    sesame_run clipboard history -p "$PROFILE"
    expect_match "sesame clipboard history answers" "."
    sesame_run input status
    expect_match "sesame input status answers with the active layer" "Active layer"
fi
sesame_run snippet list -p "$PROFILE"
expect_match "sesame snippet list answers" "."

if ((CLIPBOARD)); then
    # The text selection replaced, restored below; empty when there is none.
    saved=$(host wl-paste --no-newline --type text 2>/dev/null || true)
    token="lifecycle-clipboard-$RANDOM$RANDOM"
    host wl-copy -- "$token"
    wait_for "$token" 10 clipboard history -p "$PROFILE"
    expect_match "sesame clipboard history lists text copied with wl-copy" "$token"
    entry=""
    [[ $(grep -F -- "$token" <<<"$OUT" || true) =~ (clip-[0-9a-f-]{36}) ]] && entry=${BASH_REMATCH[1]}
    if [[ -n "$entry" ]]; then
        sesame_run clipboard get "$entry"
        expect_match "sesame clipboard get returns the copied text" "^$token$"
    else
        fail "sesame clipboard get returns the copied text" "sesame clipboard history lists no entry ID for the copied text"
    fi
    if [[ -n "$saved" ]]; then
        host wl-copy -- "$saved"
    else
        host wl-copy --clear
    fi
fi

# -- Lock and activation protocol ---------------------------------------------

sesame_run lock -p "$PROFILE"
expect_match "sesame lock locks the vault" "locked"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get exits 1 with 'vault locked' while the vault is locked" "vault locked" 1
sesame_run status
expect_match "sesame status shows the vault locked after sesame lock" "$PROFILE +locked"

sesame_with "$PASSWORD" unlock -p "$PROFILE"
expect_match "sesame unlock unlocks the vault with the password" "unlocked via password"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get exits 1 with 'is not active' while the vault is unlocked and the profile inactive" "is not active" 1

sesame_with "$PASSWORD" unlock -p "$PROFILE"
expect_match "sesame unlock on an unlocked vault answers 'already unlocked'" "already unlocked"

sesame_run profile activate "$PROFILE"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get returns the value after lock, unlock and profile activate" "^lifecycle-value$"

sesame_run profile deactivate "$PROFILE"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get exits 1 with 'is not active' after profile deactivate" "is not active" 1
sesame_run status
expect_no_match "sesame status lists no active profile after profile deactivate" "- $PROFILE"

sesame_run profile activate "$PROFILE"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get returns the value after profile deactivate and activate" "^lifecycle-value$"

sesame_with "$PASSWORD" init --no-keybinding
expect_match "sesame init on an initialized installation completes and keeps the vault" "Setup complete"

# -- Configuration rejection and recovery -------------------------------------

mkdir -p "$XDG_CONFIG_HOME/pds/config.d"
printf '[invalid\n' >"$XDG_CONFIG_HOME/pds/config.d/lifecycle-invalid.toml"
wait_for "failed to activate profile" 10 profile activate "$PROFILE"
expect_match "with a malformed file in config.d, sesame profile activate exits 1" "failed to activate profile" 1
sesame_run status
expect_match "with a malformed file in config.d, sesame status still shows the vault unlocked" "$PROFILE +unlocked"
cp "$XDG_CONFIG_HOME/pds/installation.toml" "$ROOT/installation.saved"
printf 'namespace = 7\n' >"$XDG_CONFIG_HOME/pds/installation.toml"
sesame_run profile deactivate "$PROFILE"
expect_match "with a malformed config.d file and installation.toml, sesame profile deactivate still works" "deactivated"
sesame_run lock -p "$PROFILE"
expect_match "with a malformed config.d file and installation.toml, sesame lock still works" "locked"
mv "$ROOT/installation.saved" "$XDG_CONFIG_HOME/pds/installation.toml"
rm "$XDG_CONFIG_HOME/pds/config.d/lifecycle-invalid.toml"
expect_convergence "after the malformed files are removed, every daemon has applied the configuration"
sesame_with "$PASSWORD" unlock -p "$PROFILE"
expect_match "after the malformed files are removed, sesame unlock works" "unlocked via password"
sesame_run profile activate "$PROFILE"
expect_match "after the malformed files are removed, sesame profile activate works" "activated"
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "after the malformed files are removed, sesame secret get returns the value stored before" "^lifecycle-value$"

# The secrets daemon is stopped, and has exited, before the status is
# asked. It leaves its session with the hub as it ends. A status asked
# during shutdown can reach a session that ends before the daemon answers.
# The transport then logs the unfinished request as an ERROR in the profile
# daemon. This check requires the session to have ended before the request.
if alive "$SECRETS_DAEMON"; then
    secrets_pid=$(<"$ROOT/pids/$SECRETS_DAEMON")
    kill -TERM "$secrets_pid"
    for _ in $(seq 20); do
        kill -0 "$secrets_pid" 2>/dev/null || break
        sleep 0.5
    done
fi
if alive "$SECRETS_DAEMON"; then
    fail "$SECRETS_DAEMON exits within 10 s of SIGTERM, alone" "$(log_tail "$SECRETS_DAEMON")"
else
    pass "$SECRETS_DAEMON exits within 10 s of SIGTERM, alone"
fi
# The hub keeps the secrets daemon's last account while it stands (90 s)
# and says that it is not renewed: neither locked nor as it last was is
# guessed, and the status is answered at once, not after a wait for a
# daemon that holds no session.
disconnected="^ +not renewed: $SECRETS_DAEMON holds no session with the hub$"
wait_for "$disconnected" 10 status
expect_match "with the secrets daemon stopped, sesame status shows the last vault state" "^ +$PROFILE +unlocked$"
expect_match "sesame status reports the disconnected session as the reason for 'not renewed'" "$disconnected"

# Its target is active and the profile daemon runs: sesame init starts the
# daemon that does not, and keeps the vault and its factors.
sesame_with "$PASSWORD" init --no-keybinding --password
expect_match "sesame init starts a stopped daemon whose target is active" "Headless daemons started"
expect_match "sesame init says that a vault that exists keeps its factors" "The vault keeps its factors: --password"
if alive "$SECRETS_DAEMON"; then
    pass "$SECRETS_DAEMON runs again after sesame init"
else
    fail "$SECRETS_DAEMON runs again after sesame init" "$OUT"
fi
sesame_run secret get -p "$PROFILE" lifecycle-key
expect_match "sesame secret get returns the value stored before the daemon was started again" "^lifecycle-value$"

# -- Containment and shutdown -------------------------------------------------

stop_daemons
running=0
for _ in $(seq 20); do
    running=0
    for pidfile in "$ROOT"/pids/*; do
        kill -0 "$(cat "$pidfile")" 2>/dev/null && running=1
    done
    ((running)) || break
    sleep 0.5
done
if ((running)); then
    fail "every daemon exits within 10 s of SIGTERM" "still running: $(for p in "$ROOT"/pids/*; do kill -0 "$(cat "$p")" 2>/dev/null && basename "$p"; done)"
else
    pass "every daemon exits within 10 s of SIGTERM"
fi

# Each daemon logs, as it ends, the secure memory it holds and the most it
# held over the run: the locked memory this lifecycle needed of it, printed
# as measured.
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    usage=$(grep -E 'secure-memory-usage.* peak_locked_bytes=[0-9]+' <<<"$(log_of "$daemon")" || true)
    if [[ -n "$usage" ]]; then
        pass "$daemon logs its peak locked memory as it exits"
        echo "INFO: $daemon $(grep -Eo '(allocations|locked_bytes|peak_locked_bytes|key_locked_bytes|lock_accounting)=[^ ]+' <<<"$usage" | paste -sd' ' -)"
    else
        fail "$daemon logs its peak locked memory as it exits" \
            "expected: a journal line with secure-memory-usage and peak_locked_bytes=<n>" \
            "observed, last 20 lines:" "$(log_tail "$daemon")"
    fi
done

# With the profile daemon stopped, the recovery command holds the history
# to its witness, opens the account's custody, and leaves a log that ends
# at its checkpoint as it is.
before=$(sha256sum "$XDG_CONFIG_HOME/pds/audit.log")
sesame_run audit recover
expect_match "sesame audit recover runs once the profile daemon has stopped, and finds the log at its checkpoint" \
    'the audit log ends at its retained checkpoint, sequence [1-9][0-9]*'
after=$(sha256sum "$XDG_CONFIG_HOME/pds/audit.log")
if [[ $after == "$before" ]]; then
    pass "sesame audit recover leaves a log that ends at its checkpoint unchanged"
else
    fail "sesame audit recover leaves a log that ends at its checkpoint unchanged" \
        "sha256 before: $before" "sha256 after:  $after"
fi

# An installation without its audit trust, as an upgrade to a release that
# keeps the trust in another form leaves one: the profile daemon does not
# start, and the command that finds no hub says why and what to run.
mv "$XDG_CONFIG_HOME/pds/audit.installation" "$ROOT/audit.installation.saved"
sesame_run status
expect_match "without the audit trust, sesame status names the cause and sesame init" \
    'the profile daemon does not start: the audit installation trust is not provisioned: run .sesame init.' 1
mv "$ROOT/audit.installation.saved" "$XDG_CONFIG_HOME/pds/audit.installation"

# The wipe, with the daemons running: another answer destroys nothing and
# fails, and the confirmation stops every daemon before the directories go.
systemctl --user start open-sesame-headless.target open-sesame-profile.service open-sesame-secrets.service
sesame_with "yes" init --wipe-reset-destroy-all-data
expect_match "sesame init --wipe-reset-destroy-all-data exits 1 without the confirmation" "Nothing is destroyed" 1
if [[ -f "$XDG_CONFIG_HOME/pds/vaults/$PROFILE.vault-meta" ]] && alive "$PROFILE_DAEMON"; then
    pass "without the confirmation the vault is kept and the daemons run"
else
    fail "without the confirmation the vault is kept and the daemons run" "$OUT"
fi
sesame_with "destroy all data" init --wipe-reset-destroy-all-data
expect_match "sesame init --wipe-reset-destroy-all-data destroys the installation" "All data destroyed"
left=""
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    ! alive "$daemon" || left+=" $daemon"
done
for directory in "$XDG_CONFIG_HOME/pds" "$XDG_CACHE_HOME/open-sesame" "$XDG_RUNTIME_DIR/pds"; do
    [[ ! -e $directory ]] || left+=" $directory"
done
if [[ -z $left ]]; then
    pass "the wipe leaves no daemon running and no configuration, cache or runtime directory"
else
    fail "the wipe leaves no daemon running and no configuration, cache or runtime directory" "left:$left" "$OUT"
fi

# The audit record names the executable the kernel ran: the binaries'
# resolved directories (a --bin of symlinks into the Nix store, and a
# wrapper's wrapped binary beside it).
exe_dirs=()
for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    exe_dirs+=(-e "exe=\"$(dirname -- "$(readlink -f -- "$BIN/$daemon")")/")
done
kills=$(host journalctl -k --no-pager --since "$STARTED" | grep 'type=1326' | grep -F "${exe_dirs[@]}" || true)
if [[ -z "$kills" ]]; then
    pass "the kernel journal holds no seccomp kill of a daemon during the run"
else
    fail "the kernel journal holds no seccomp kill of a daemon during the run" \
        "journalctl -k records, type=1326, syscall=<number of the call the filter refused>:" "$kills"
fi

for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
    errors=$(grep -E ' ERROR |^Error:' <<<"$(log_of "$daemon")" || true)
    if [[ -z "$errors" ]]; then
        pass "$daemon logged no ERROR line during the run"
    else
        fail "$daemon logged no ERROR line during the run" "$errors"
    fi
done

echo "========================================"
echo " Results: PASS=$PASS  FAIL=$FAIL"
echo "========================================"
# A failed run prints every daemon's whole journal: the evidence of each
# failure, at every level, before the run's root is removed.
if ((FAIL > 0)); then
    for daemon in "${DAEMONS_HEADLESS[@]}" "${DAEMONS_DESKTOP[@]}"; do
        echo "======== journal: $daemon ========"
        log_of "$daemon"
    done
    exit 1
fi
