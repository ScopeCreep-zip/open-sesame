# Structured Logging

Every Open Sesame process logs through the `tracing` crate, and every one installs the same
subscriber: `sesame_logging::v1::install` (`crates/sesame-logging`). The crate holds the one
statement of each process's stream, format and default level, and of the filter.

## The Subscriber

| Process | Stream | Format | Level when `RUST_LOG` is unset |
| --- | --- | --- | --- |
| A daemon | standard output | `--log-format`, `json` by default | `info` |
| The `sesame` command line | standard error | `pretty` | `off` |
| The storage helper | standard error | `json` | `warn` |
| The storage mounter | standard error | `json` | `info` |

The two formats:

- **`json`**: one JSON object per event, for a journal or a log shipper.
- **`pretty`**: one line per event. Terminal color is written to a terminal alone, so a journal or a
  file holds no escape sequence.

A daemon's format is `--log-format` or the `PDS_LOG_FORMAT` environment variable
(`sesame_logging::v1::DaemonArguments`, which every daemon's command line flattens). The daemons
and the storage helper log `json` under their units, so one journal query reads both the same way.

## RUST_LOG and Log Levels

`RUST_LOG` states the filter, in `tracing_subscriber::EnvFilter`'s syntax. A directive the filter
does not read is an error at startup that names it.

The bus transport, `rekindle_transport_ipc`, logs each connection's state changes at `info`. It is
held to `warn` under any general level, and logs at the level `RUST_LOG` states for it by name:

```sh
RUST_LOG=debug                                  # every target at debug, the transport at warn
RUST_LOG=debug,rekindle_transport_ipc=debug     # the transport's own lines too
```

Standard tracing levels are used throughout:

| Level | Usage |
| --- | --- |
| `error` | IPC failures, secret fetch denials, audit chain verification failures, sandbox application failures. |
| `warn` | Non-fatal issues: a D-Bus activation falling back to `Exec`, a catalog rescan held back, corrupt audit tail entry, HTTP git URL detected. |
| `info` | Daemon lifecycle (starting, ready, shutting down), launch execution, watchdog ticks, config reloads, key rotation, audit chain verification on startup. |
| `debug` | Context engine debounce suppression, activation token requests. |

## Journals

A unit's output is its journal. A daemon the user's service manager runs is in the user's journal
under its unit:

```bash
journalctl --user -u open-sesame-launcher.service
journalctl --user -u open-sesame-profile.service
```

Where the storage helper has the system's service manager run the daemons, the daemon's own lines
are in the system journal under its account unit, `<domain>.<daemon>.<uid>.service`, and the
helper's under its service unit. The user's unit then holds the lines of the process that stands
for the service. `sesame init` names all of them when a start fails.

```bash
journalctl -u zip.scopecreep.open-sesame.sesame-daemon-profile.1000.service
journalctl -u zip.scopecreep.open-sesame.workspace-helper.service
```

The helper logs a refused service request once, and a refusal that repeats for the same account
and daemon once every ten minutes with the count it stands for (`repeats`): a unit that restarts
every few seconds while its start fails writes one line, not one per attempt.

## Structured Fields

Tracing spans and events use structured key-value fields throughout the codebase. Notable patterns:

- **Launch execution**: `entry`, `source`, `pid`, `unit`, `state`, `program`, `wrapped`, `files`,
  `tag_count`, `secret_count`, and `gpu` are attached to the `launched` log line in
  `daemon-launcher/src/launch.rs`. No environment value is logged.
- **Secret fetching**: `secret_count` and per-secret `reason` fields on denial.
- **Watchdog**: `watchdog_tick_count` tracks event loop health in `daemon-profile/src/main.rs`.
- **IPC messages**: `sender` and `msg_id` identify message origin.
- **Audit**: `path`, `sequence`, `entries` track audit log state at startup.
- **Security posture**: sandbox `status` is logged after Landlock and seccomp application.
- **Key rotation**: `daemon_name`, `generation`, `clearance` fields on rotation events.
- **Desktop entry resolution**: `entry_id`, `resolved_id` logged with the resolution strategy used.

## Daemon Startup Logging Sequence

Daemon-profile follows this startup sequence (other daemons follow a similar pattern):

1. `"starting"` with the `daemon` field -- logged once, by the process that runs the daemon. Where
   the storage helper runs it as a system service, the process that stands for the service in the
   user's manager logs `"Started as a system service"` instead.
2. `harden_process()`, then, with the configuration loaded, `prepare_resources()` -- the platform
   layer hardens the process and sets `RLIMIT_NOFILE` and the `RLIMIT_MEMLOCK` of
   `[global.memory]`.
3. `init_secure_memory()`, called by `prepare_resources()` -- probes `memfd_secret(2)`
   availability and logs the backend, the locked-memory limit, how the kernel counts secret memory
   against it (`lock_accounting`), and the keys the limit has room for (`key_room`). A secure
   allocation the limit refuses is logged at `error` with `event_type = "lock-limit-refused"`. As
   a daemon ends it logs `event_type = "secure-memory-usage"`: the secure memory it holds and the
   most it held (`peak_locked_bytes`).
4. Sandbox application -- logs the Landlock and seccomp result via `?status` structured field.
5. IPC bus server bind -- logs `path` and confirms Noise IK encryption.
6. Per-daemon keypair generation -- logs `daemon`, `clearance` for each of the six known daemons.
7. Audit logger initialization -- logs `path` and `sequence` (chain head position).
8. Audit chain verification -- logs `entries` count if the chain is intact, or an error if
   verification fails.
9. Context engine initialization -- logs `profile` (the default ProfileId).
10. `platform_linux::systemd::notify_ready()` -- sends `READY=1` to systemd.
11. `"daemon-profile ready"` -- logged after readiness notification.
