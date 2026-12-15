# Session validation

`mise run test` runs, in order, the format check, Clippy, a check of each crate built alone,
rustdoc and the default Cargo tests, and stops at the first that fails. It requires neither a user
service manager nor a compositor, so development shells, build servers and package build tasks can
use it. The per-crate check catches a crate that uses a dependency feature its own manifest does
not enable: Cargo unifies features across a workspace build, which hides it.

`mise run fmt` formats Rust, TOML and shell sources. `mise run qa:all` adds the TOML, Markdown,
link, shell, workflow and dependency checks. `mise run help` lists every task.

`mise run test:all` adds `test:session` after those gates. The session task runs the ignored
`service_start` integration tests, the ignored application activation tests against the session bus,
`test:wm` where the session has a compositor, and `test:lifecycle`. It requires a user service
manager and no compositor. The lifecycle selects desktop coverage
when a Wayland socket exists and headless coverage otherwise, and prints the selected mode and
daemon counts. The compositor's socket is the one `$WAYLAND_DISPLAY` names. Where that names no
socket, as in a shell that outlived a nested compositor, the harness uses the one the user service
manager's environment names, then the one `wayland-*` socket of the session's runtime directory,
and says so. Several sockets with none named is an error. A `$WAYLAND_DISPLAY` that is a symbolic
link, as a terminal multiplexer sets it, is resolved to the socket it names: a daemon's sandbox
grants the path it is given and not a link's target.

## Where the lifecycle runs, and what it may reach

Open Sesame reads these from fixed system paths that no environment variable moves: the storage
helper's socket under `/run` and its executable `/usr/bin/sesame-storage-helper`, the system policy
`/etc/pds/policy.toml`, and the system journal. On a machine with Open Sesame installed, a
lifecycle run of ordinary binaries would therefore reach that installation: `sesame init` would
register the run's audit history with the installed helper, which keeps the record as root. Three
things prevent that, and one check of every run proves it: `sesame status --doctor` must report
`state=not-installed` for the storage helper.

| What | How |
| --- | --- |
| `mise run test:lifecycle` | Builds the binaries with the test-only cargo feature `test-seams`. With it every program reads those paths from a private directory under the run's temporary root. The run finds no helper, no policy and no journal, and the account keeps its own audit checkpoints |
| The harness's refusal | `tests/protocol_validation.sh` exits 2 before it starts anything when the storage helper's socket or executable is on the machine and the binaries it was given were built without the feature. `sesame --version` ends in `test-seams` for a build that has it |
| `mise run test:lifecycle:vm` | Runs the lifecycle against the packages' own executables in NixOS virtual machines, headless and desktop. Nothing runs in the developer's session. `mise run test:nix` runs it with the flake's other checks |

No package is built with `test-seams`: with it, an environment variable would point an installed
program away from the administrator's policy. `cargo:glibc-floor`, a step of every packaged
build, fails an executable whose version reports the feature.

A CI runner has no Open Sesame installed, so the session jobs run ordinary binaries there.

`mise run test:headless` forces server coverage even on a desktop workstation.
`mise run test:desktop` requires desktop coverage and fails without Wayland.
`mise run test:wm` runs the window manager's own compositor tests, the ignored
`compositor_session` tests of `sesame-daemon-wm`: the overlay thread serving the daemon's commands
and the compositor backend listing windows. It requires Wayland, and it is the task for work in
that crate. No commit or push requires a compositor.
`SESAME_TEST_MODE=auto|headless|desktop` selects the same modes for `test:all`, `test:session` and
`test:lifecycle`. The script also accepts `--mode`.

The CI portable jobs run `ci:test`. The session matrix runs both headless and desktop modes with a
user systemd manager; only the desktop job provisions Sway. Both run `test:session`, including
actual application execution. Headless mode starts only the shipped headless target, checks those
daemons' configuration convergence, and exercises secrets, launch, snippets, lock/unlock, recovery
and shutdown. Desktop mode additionally exercises the WM, clipboard and input daemons.

Session prerequisites are checked before compilation with
`bash tests/protocol_validation.sh --check-session`. Missing prerequisites exit with status 2: they
do not produce a passing skipped run. Required resources are a user service manager, readable kernel
journal and `jq`; desktop mode additionally requires a Wayland compositor. Clipboard mutation cannot
be requested in headless mode.

The lifecycle task builds the workspace binaries before exercising them. Its isolated desktop entry
exercises both ordinary execution and a desktop action through CLI → IPC → launcher → systemd →
execution helper. Application records verify the reported PID, GIO PID, cgroup, working directory,
both URI arguments and `NoNewPrivs=0`. A completion marker prevents partial records from satisfying
the assertions. Fixture units join the harness cleanup list. The two launches are then the
fixture's recorded usage: `sesame launch usage` reports it,
`sesame launch search --window` shows the standing of the fixture's window app ID and none for an
app ID no application answers to, and `sesame launch forget` deletes exactly the two launches,
after which no usage is reported.

## Reading the lifecycle output

The lifecycle prints one `PASS` or `FAIL` line per check. Each line states what the check proves:
the command or daemon, and the result it must give. A `FAIL` is followed by `expected:` and
`observed:` lines. Search `tests/protocol_validation.sh` for the sentence to find the check. A
failed run ends with every daemon's whole journal.

### Debugger attach

Two lines per daemon:

```text
PASS: the kernel blocks this user from attaching a debugger to sesame-daemon-secrets, and sesame-daemon-secrets reports untraceable on
PASS: sesame-daemon-secrets reports unit protections system, home and network off under the user service manager
```

The first proves that another process of the same user cannot attach a debugger to the daemon. The
harness runs as that user, so it tries the equivalent read itself: `readlink /proc/<pid>/ns/mnt`,
which the kernel allows only to a process that may attach. The check passes when that read is
refused and the daemon's own report agrees. The report is the `process.process_unenforced` list of
`sesame status --output json`, which is empty when the protection is on and holds `untraceable`
when it is off. On a host with `kernel.yama.ptrace_scope = 3` every attach is blocked whatever the
read returns, so the daemon's report alone decides.

A failure prints what the harness read, the host's `ptrace_scope`, and the daemon's report. A
daemon that runs in a user namespace its user owns fails this check. So does one that is dumpable.

The second proves that each daemon reports the unit protections it runs without, in
`process.unit_unenforced`. The harness starts the daemons under the user's service manager, which
gives a unit no read-only mounts and no private network, so the expected list is `system`, `home`
and `network` on every host. `session-bus` is absent from the list because the harness's isolated
runtime directory has no session bus socket.

### Secure memory

After shutdown the harness reads each daemon's journal for its `secure-memory-usage` record and
prints the daemon's live allocations, locked bytes and peak. The peak is the locked memory the
daemon needed over the run, the number `[global.memory] locked` is sized against.

For retained diagnostics, build the binaries and run `bash tests/protocol_validation.sh --keep`. The
harness prints the isolated root containing application records and daemon journals. Clipboard
mutation is opt-in with `--clipboard`.
