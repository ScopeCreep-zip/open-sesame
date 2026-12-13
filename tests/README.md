# Session validation

`mise run test` runs portable formatting, Clippy, rustdoc and default Cargo tests. It requires
neither a user service manager nor a compositor, so development shells, build servers and package
build tasks can use it.

`mise run test:all` adds `test:session` after those gates. The session task runs the ignored
`service_start` integration tests, the ignored application activation tests against the session bus,
and `test:lifecycle`. It requires a user service manager. The lifecycle selects desktop coverage
when a Wayland socket exists and headless coverage otherwise, and prints the selected mode and
daemon counts. An explicitly configured but unavailable Wayland socket is an error.

`mise run test:headless` forces server coverage even on a desktop workstation.
`mise run test:desktop` requires desktop coverage and fails without Wayland.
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
fixture's usage (L-11): `sesame launch usage` reports it, `sesame launch search --window` shows the
standing of the fixture's window app ID and none for an app ID no application answers to, and
`sesame launch forget` deletes exactly the two launches, after which no usage is reported.

Each daemon runs in the namespaces its shipped unit asks for (L-12): a mount namespace of its own
where the unit states `ProtectSystem`, `ProtectHome`, `ReadWritePaths` or `InaccessiblePaths`, and a
network namespace of its own where it states `PrivateNetwork=yes`, each compared with the harness's
own. A user service manager starts a service without a namespace it cannot build.

After shutdown every daemon's journal holds the secure memory it held at most over the run (M-01,
`event_type = "secure-memory-usage"`). The harness prints each daemon's allocations, locked bytes
and peak: the measure `[global.memory]` is sized against.

For retained diagnostics, build the binaries and run `bash tests/protocol_validation.sh --keep`. The
harness prints the isolated root containing application records and daemon journals. Clipboard
mutation is opt-in with `--clipboard`.
