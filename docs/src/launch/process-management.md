# Process Management

Daemon-launcher starts each application as a transient service of the user's systemd manager, or
activates it over D-Bus. It has no child processes of its own. A launch is decided within 15 seconds
of its request (`core_types::LAUNCH_DEADLINE`); requesters wait 22 seconds (`LAUNCH_REPLY_TIMEOUT`),
which covers stopping what could not be confirmed.

## Outcomes

`LaunchExecuteResponse` carries one `LaunchOutcome`:

| Outcome | Meaning |
| --- | --- |
| `Launched { processes }` | Every invocation of the command line started a process. |
| `PartiallyLaunched { processes, failure }` | Some invocations started before one did not; the ones after it were not attempted. Launching again starts the started ones a second time. |
| `Activated { bus_name }` | The application accepted a D-Bus activation. |
| `NotLaunched(LaunchFailure)` | No invocation was confirmed to start and nothing was activated; the failure says why. |

A `LaunchFailure`, here and as a partial launch's `failure`, is one of:

| Failure | Meaning |
| --- | --- |
| `Denied(LaunchDenial)` | Refused for a reason the requester can act on; the application's program did not execute. |
| `Failed(reason)` | A step failed before the program executed, or its execution did. |
| `Unconfirmed(reason)` | Whether the program executed is not known; the reason says what is. Launching again may start it a second time. |

Each started process is a `LaunchedProcess`: its `pid` as the launcher sees it, read from the kernel
(absent for a process in a PID namespace the launcher does not see), the `unit` the launch started,
the files it was given, and `state`: `Running`, `Ended`, or `Unobserved`. `Ended` includes
single-instance handoff and a helper killed before execution; `Unobserved` means the PID was
unavailable or its process state could not be read.

A launch that started or activated anything is recorded for frecency; a denied, failed or
unconfirmed one is not.

## D-Bus Activation

A `DBusActivatable=true` entry is activated on its well-known name through
`org.freedesktop.Application` (`Activate`, `Open` with the launch's files or URIs, `ActivateAction`
for a declared desktop action), its activation token in the platform data as `activation-token` and
`desktop-startup-id` (`platform-linux/src/application.rs`). Activation applies when the launch adds
nothing the application's own process cannot receive over the bus: no launch profile tags and no
launch arguments.

An activation carries no environment: `SESAME_PROFILE`, `SESAME_APP_ID` and `SESAME_SOCKET` do not
reach an activated application, which may have been running already.

What a failed activation establishes depends on who answered:

- Nothing owned the bus name before the call, and the bus answered that it has no service for the
  name or could not start one: no process of the application ran. An entry with an `Exec` runs its
  command line instead.
- Any other failure (an error returned by a running application, a service that started and exited,
  no reply by the launch's deadline, a lost connection): what the application did is not known. The
  outcome is `Unconfirmed`, and the launch is not repeated another way.

## Transient Services

Every other launch starts one process per invocation of the entry's command line (an entry taking
one file at a time, `%f` or `%u`, runs once per file), in order. Each is started through
`org.freedesktop.systemd1.Manager.StartTransientUnit`, following systemd's desktop-environment
conventions (`platform-linux/src/systemd.rs`):

| Property | Value |
| --- | --- |
| Unit name | `app-sesame-<entry ID, systemd-escaped>@<128-bit random hex>.service`, the escaped ID cut short where the name would pass 255 bytes |
| `Slice` | `app.slice` |
| `Type` | `exec`: the start job completes once the unit's program is executed |
| `ExitType` | `cgroup`: the service lives while any of its processes does (systemd 250) |
| `CollectMode` | `inactive-or-failed` |
| `AddRef` | Retain exited service results until the launch is decided; release with `UnrefUnit` |
| `Description` | the entry's localized `Name` |
| `SourcePath` | the desktop entry file |
| `ExecStart` | `daemon-launcher exec <report socket>` |
| `StandardOutput`, `StandardError` | `journal`, under `SyslogIdentifier=<entry ID>` |

The manager forks the service from its own environment, resource limits and namespaces: nothing of
the launcher's unit reaches the application.

A session without a session bus, or whose user manager predates systemd 250, starts no application
processes: a launch that needs one is `Denied(ServiceManagerUnavailable)` with the reason. D-Bus
activation needs only the session bus, so a `DBusActivatable=true` entry still launches under an
older user manager.

### The `exec` Helper

The unit runs the launcher's own binary as a helper (`daemon-launcher/src/spawn.rs`). The helper
connects to the launch's report socket, receives the launch spec (a length, a format byte, then the
command line, variables to set and working directory in deterministic CBOR), applies it to its own
environment, sets `GIO_LAUNCHED_DESKTOP_FILE_PID` to its own PID, points standard input at
`/dev/null`, resolves the program in the `PATH` it now has, and executes it: the program keeps the
PID. A program that is not installed ends the helper with status 127, any other failure with 126.

The report socket is in the abstract namespace under a random name. The name is not a secret: the
kernel lists it and it is in the helper's command line. The launcher reads the connecting process's
user from the kernel (`SO_PEERCRED`) and refuses another user's connection before sending anything.
The first helper must also belong to the exact transient service cgroup. Later helpers may belong to
another same-user service for terminal handoff. The spec is in no command line and no unit property.
Failure reports are limited to 64 KiB.

What the launcher learns from the connection:

- **A failure written to it**: the program did not execute. A program that is not installed, or not
  this user's to execute, is a `LaunchDenial`; a missing working directory or interpreter is a
  failure with the reason.
- **Its end with nothing written**: the helper executed the program, or was killed before it could.
  The launcher looks the process up (the PID the kernel named for the connection): one that still
  runs is `Running`; a missing or dead process is `Ended`; an unreadable state is `Unobserved`.
- **Nothing by the launch's deadline**: the start is `Unconfirmed`. The launcher stops the unit,
  waits for the stop job to finish, and says in the reason whether the stop was confirmed. What ran
  before the stop ran.

### Wrappers

A launch profile's devshell (`nix develop <devshell> -c`) and, for `Terminal=true`, a terminal are
wrappers the application runs inside. The unit's helper becomes the wrapper, and the wrapper's
command is the helper again, which becomes the application. So:

- the launch's environment is applied by the process that becomes the application, whatever
  environment the wrapper ran it with (a single-instance terminal runs the command in its running
  instance, with that instance's environment);
- the process confirmed is the application's, not the wrapper's;
- the activation token is set for a terminal, which creates the window, and not for the application
  inside it.

A wrapper that runs its command where the report socket cannot be reached (another network
namespace) leaves the start `Unconfirmed`.

A wrapper whose unit fails before the application's helper connects ends the wait at once: the start
is `Unconfirmed` with the unit's systemd result, and the unit is stopped. A wrapper that ends
successfully does not end the wait: a single-instance terminal hands the command to another service
and exits. When the application's helper reports a failure inside a wrapper, the launcher stops the
wrapper's unit and the start's failure is the one reported (a program that is not installed is the
same `LaunchDenial` as without a wrapper); only when the stop is not confirmed is it a failure
naming both.

### Stopping

When the launcher stops, requests in progress have 3 seconds to finish. The rest are abandoned, and
the units whose start no launch confirmed are stopped. Confirmed applications are not the launcher's
to stop: they run in their own units. Abandoned units are stopped concurrently. Retained service
references are released on completed launches and cleanup; unsuccessful releases are retried at
shutdown.

Daemon-wm owns the launch reply future separately from its event processing, so keyboard,
configuration, compositor, and bus events remain serviceable while a launch waits. Dismissal or
overlay loss discards the reply waiter, without cancelling an already submitted launch.

## Environment

`daemon-launcher/src/environment.rs` decides each launch's changes to the environment the service
manager starts the unit with:

- Removed: `XDG_ACTIVATION_TOKEN`, `DESKTOP_STARTUP_ID` and `GIO_LAUNCHED_DESKTOP_FILE*` of another
  launch, which the session may have imported.
- Set, later entries overriding earlier ones: the selected GPU's variables
  (`PrefersNonDefaultGPU=true`, from switcheroo-control), the launch profiles' variables and
  secrets, `XDG_ACTIVATION_TOKEN` and `DESKTOP_STARTUP_ID` (the token daemon-wm minted),
  `GIO_LAUNCHED_DESKTOP_FILE`, and last `SESAME_PROFILE`, `SESAME_APP_ID`, `SESAME_SOCKET`.

The working directory is the launch profile's `cwd` (an existing absolute directory), else the
entry's `Path` when it is an existing directory.

## The Launcher's Own Containment

Daemon-launcher applies no seccomp or Landlock filter to itself: its work is on the session D-Bus
bus, where the user's service manager starts any command it is asked to, so a filter on the
launcher's process would confine nothing. Its security boundary is the Noise IK authenticated IPC
bus. Its unit applies the same mount-namespace hardening as the other daemons' (see
[Sandbox Model](../architecture/sandbox-model.md#systemd-unit-hardening)); none of it reaches the
applications, which the manager starts.

## Secret Zeroization

The composed environment holds every value in `Zeroizing<String>`. The encoded launch spec is
allocated once at its final size and zeroized when dropped, as are the helper's read buffer and the
decoded spec's values. A secret value that is not UTF-8 is refused. Once the program is executed,
its secrets are in its environment, readable by processes of the same user.
