# Sandbox Model

Every daemon but sesame-daemon-launcher confines itself in-process on Linux: Landlock (filesystem,
sockets, scopes), the `io_uring` restriction, and seccomp-bpf (system calls and socket families);
sesame-daemon-launcher applies none ([sesame-daemon-launcher](#sesame-daemon-launcher)). Each daemon
is granted what its work needs and nothing else. Every daemon runs under the strongest sandbox the
running kernel enforces: Landlock's rights and scopes are requested best-effort, so a newer kernel
tightens the sandbox and an older one runs with its own subset, reported at startup and by `sesame
status --doctor`. seccomp applies on every kernel, and a sandbox that cannot be built or applied (a
rule that cannot be opened, a failed system call) is fatal.

Which controls a deployment has depends on its kernel and on which service manager starts the
daemons. Each daemon reads every one by its effect and reports it, the doctor judges each by the
risk its absence leaves open, and `[global.sandbox]` makes any of them a floor below which a daemon
refuses to start ([Threat Model and Controls](#threat-model-and-controls)).

## Threat Model and Controls

Adversaries: another process of the same user (A1); a daemon compromised through its inputs (A2);
another unprivileged user (A3). Root and the kernel are outside it.

A1 holds the user's own bus key, as the `sesame` command does, and reads the secrets of an unlocked
profile through the hub, under the profile's access policy and the audit log. What a control still
keeps from A1 is a daemon's memory (the master key, the factors as they are entered) and the audit
log's account of every read.

| Risk | Closed by | Where that is absent |
| --- | --- | --- |
| A1 attaches to a daemon (ptrace(2)) | the kernel, for a process that is not dumpable in the initial user namespace; `kernel.yama.ptrace_scope = 3` on any | nothing else closes it: reported `process-not-enforced=untraceable` |
| A2 reaches the session D-Bus bus and has the user's service manager run a command | Landlock `PathnameSockets` (Linux 7.1) | a mount namespace hiding the socket (`session-bus`) |
| A2 creates a network socket through an `io_uring` ring | the `io_uring` restriction (Linux 7.0); a process on blocking I/O has no ring | a network namespace (`network`) |
| A2 creates a network socket by `socket(2)` | seccomp, every kernel | — |
| A2 reads or writes files outside its own | Landlock `Filesystem` (Linux 5.13) | read-only mounts (`system`, `home`) |
| A2 signals, traces or gains privilege | seccomp, `no_new_privs`, Landlock `Scopes` (Linux 6.12) | — |
| A3 reads state or connects | owner-only modes, custody | — |

A mount or network namespace is built by a service manager. The system's builds it for a unit that
states the setting. A user's builds it only in a user namespace that user owns (systemd
`exec_needs_cap_sys_admin`), and the owner of a user namespace holds every capability over the
processes in it: any process of the user then attaches to the daemon, whatever its dumpable flag and
under Yama's scopes 0 to 2. The first risk is open to A1 at once and the others only after A2, so
the units shipped for a user's service manager state no namespace setting
([systemd Units](#systemd-unit-hardening)). Where the storage helper is installed, the system's
service manager runs each daemon instead, with its namespaces and in the initial user namespace:
every row of the table closed at once
([A Daemon as a Service of the System's Service Manager](#a-daemon-as-a-service-of-the-systems-service-manager)).

## Process Hardening

Before the sandbox, every daemon calls `sesame_platform_linux::v1::security::harden_process()`
(`PR_SET_DUMPABLE(0)`: no core dump content, and no `ptrace` attach by a process that holds no
`CAP_SYS_PTRACE` over the daemon's user namespace; `RLIMIT_CORE` 0), which logs a failure and
continues; Landlock and seccomp are the boundary. `confine` then reads whether the attach is
refused (`security::untraceable`) and reports it. Once
its configuration is loaded it calls `sesame_daemon::v1::prepare_resources` (`RLIMIT_NOFILE`, and
`RLIMIT_MEMLOCK` as `[global.memory]` states it, then secure memory initialized under that limit):
a daemon whose locked-memory limit is below the floor `require_locked` refuses to start
([Memory Protection](memory-protection.md#the-locked-memory-limit)).

## Applying the Sandbox

`sesame_daemon::v1::sandbox::apply(layout, config, daemon, build)` applies the capabilities the daemon
declares (`sesame_daemon::v1::sandbox::declared`): Landlock with their rules, then the
[io_uring restriction](#io_uring-restriction) of their operations, then seccomp with their system
calls. It runs in `main` while the process has exactly one thread, before the async runtime,
the configuration watcher, or any other thread starts, so every thread of the daemon is inside the
sandbox: a second thread is an error, not a partial sandbox. Everything a daemon opens afterwards
(the bus, Wayland, its keys, the vaults) is reached through a capability's rule.
`memfd_secret` is probed before the sandbox, by `prepare_resources`.

## Capabilities

A daemon lists no path and no system call. It declares the capabilities its work uses, and each
capability (`sesame_daemon::v1::sandbox::Capability`) owns its Landlock rules, derived from
`sesame_layout::v1::Layout` so the granted paths and the paths the daemon opens are one derivation, and
its system calls, written per architecture (`crates/sesame-daemon/src/v1/sandbox/x86_64.rs`, `aarch64.rs`).
The tables are never translated from one architecture to the other: glibc makes a different
system call where the generic table (aarch64) lacks the legacy one, `faccessat` for access(3),
`readlinkat` for readlink(3), `mkdirat` for mkdir(3), `unlinkat` for unlink(3), `fchmodat` for
chmod(3), and `epoll_pwait` for epoll_wait(3) (glibc 2.39, `sysdeps/unix/sysv/linux`), and each
table lists what its architecture makes. Every entry names why it is listed: the capability's probe,
whose run without it is refused exactly that call, or the code path that makes it. A Linux
architecture without a table does not build.

The tables below are generated from those sources (`cargo xtask sandbox-docs`; `mise run
qa:sandbox-docs` fails when they differ).

{{#include sandbox-tables.md}}

## Landlock

`crates/sesame-platform-linux/src/v1/sandbox.rs` holds the one Landlock ruleset definition; each daemon's rules are
its capabilities' rules.

### Coverage: Every Right the Kernel Enforces

The ruleset requests every access right and scope of Landlock ABI 10 (Linux 7.2) under
`CompatLevel::BestEffort`, the compatibility model of the kernel's Landlock documentation ("Backward
and forward compatibility") and of the landlock crate: the kernel enforces the rights of its own ABI
and the rest are dropped. The daemons therefore run on every kernel, and inherit each protection a
newer kernel adds without a change to the code. `restrict_self` reports the result
(`sesame_types::v1::LandlockEnforcement`): `fully-enforced`, `partially-enforced`, or `not-enforced` (no
Landlock).

What a kernel does not enforce is a `sesame_types::v1::SandboxProtection`, found for a Landlock
protection by building a `HardRequirement` ruleset of that protection's rights alone, and for
`IoUringOperations` by asking the kernel to register a task restriction with no argument
(`EFAULT`, `EPERM` or `EACCES` from a kernel that takes one; `EINVAL` or `EBADF` from one that does
not). Nothing is created in the kernel and nothing is restricted:

| Protection | Rights | Linux |
| --- | --- | --- |
| `Filesystem` | `AccessFs` of ABI 1 | 5.13 |
| `Reparenting` | `Refer` | 5.19 |
| `Truncation` | `Truncate` | 6.2 |
| `Tcp` | `BindTcp`, `ConnectTcp` | 6.7 |
| `DeviceIoctl` | `IoctlDev` | 6.10 |
| `Scopes` | abstract Unix sockets, signals | 6.12 |
| `IoUringOperations` | the task's `io_uring` restriction (not Landlock's) | 7.0 |
| `PathnameSockets` | `ResolveUnix` | 7.1 |
| `Udp` | `BindUdp`, `ConnectSendUdp` | 7.2 |

A daemon on a kernel where a protection is off logs `landlock: partially enforced` at warning level
with the running kernel and the names of the protections that are off, and continues. Without
Landlock it logs `landlock: not enforced` and continues under seccomp and its unit.
`sesame status --doctor platform` reports the kernel's coverage. `platform.kernel` carries the
release and the enforcement as fields, `release=7.2.15 landlock=fully-enforced`. It passes with
every protection enforced. Otherwise it warns with the running kernel as the cause and, for each
protection not enforced, its control, its remediation, and its mitigation: the unit protection
that covers the same access, where one does. `system` and `home` cover `Filesystem`, `session-bus`
covers `PathnameSockets`, and `network` covers `IoUringOperations`. `platform.architecture` names
the system call table.

### Reported Enforcement

Each daemon's `DaemonAnnouncement` (in `DaemonStarted`, sent again after each key rotation) carries:

| Field | Content |
| --- | --- |
| `confinement` | `Sandboxed(SandboxEnforcement)`: architecture, declared capabilities, Landlock enforcement, unenforced protections, floor, seccomp allowlist. `UnitOnly`: sesame-daemon-launcher. `Unsupported`: no in-process sandbox on the platform |
| `process` | `ProcessEnforcement`, read before the sandbox applies: `transport_io` (`Ring`, `Blocking { cause }`), `user_namespace` (`Initial`, `Private { mapped }`, `Unread`, `Unsupported`), `custody_home`, `unit_unenforced` (the `UnitProtection`s not enforced, whatever its unit states), `process_unenforced` (the `ProcessProtection`s not enforced), `helper_unenforced` (the `HelperProtection`s not enforced for the daemon) |

sesame-daemon-profile keeps each under the name the hub admitted the daemon by and reports a
`DaemonEnforcement` per daemon in session (`sesame status`, `--output json`).

| Doctor check | Fail | Warn | Info |
| --- | --- | --- | --- |
| `sandbox.<daemon>.confinement` | Not connected. Confinement kind differs from the kind the daemon applies | A kernel protection not enforced, each stated by `platform.kernel` | `UnitOnly`: the launcher applies no in-process sandbox by design |
| `sandbox.<daemon>.process` | A floor `require_process`, `require_unit` or `require_helper` names a protection that is not enforced | `untraceable` not enforced. A unit protection of the daemon's service not enforced where the kernel protection it covers is not enforced either. Custody unbounded on Unix | A helper protection not enforced, with no floor that names it |
| `platform.user_namespaces`, `platform.ptrace_scope` | — | — | Always |

A unit protection that is not enforced is no finding where the kernel protection it covers is
enforced. The process check counts the unit protections the daemon's service states
(`Daemon::unit_protections`), so a protection the service does not state is no part of it. On
Linux 7.1 or later a sandboxed daemon under a user's service manager has no warning with
`unit-enforced=0/3 unit-not-enforced=system,home,session-bus`.

The lifecycle harness, `tests/protocol_validation.sh`, checks both on a running system. It requires
every daemon's announced confinement to be the one it declares, under the enforcement the kernel
reports. It also requires that the harness, a process of the daemons' user, is refused each
daemon's namespace link, which the kernel gates as it gates a debugger attach, and that each daemon
reports `untraceable` on.

### Floor: `[global.sandbox] require`

A protection named in `require` (the table's names in kebab case: `filesystem`, `reparenting`,
`truncation`, `tcp`, `device-ioctl`, `scopes`, `io-uring-operations`, `pathname-sockets`, `udp`) is
a floor:

```toml
[global.sandbox]
require = ["filesystem", "scopes", "pathname-sockets"]
```

On a kernel where one is off, every sandboxed daemon fails its start before anything is restricted,
and `platform.kernel` fails with the same line: the policy key and its source, the running kernel,
and for each protection its control, its remediation and its mitigation.

On a kernel that meets it, the floor's rights are requested as `CompatLevel::HardRequirement` and
every other right best-effort, the landlock crate's pattern for a minimum with opportunistic
additions. An unknown name fails the configuration load, listing the accepted ones. The floor is
read when a daemon starts. A reload does not re-sandbox a running daemon.

The floor is the strictest set any configuration layer names, so a user layer adds to what
`/etc/pds/policy.toml` requires and removes nothing from it. A floor in a user's own layer binds the
daemons that user starts and is that user's to remove; one in the system policy is root's.

`PathnameSockets` is the one whose absence opens a path out of the sandbox. Below ABI 9, Landlock
does not mediate `connect(2)` or addressed `sendmsg(2)` to a pathname Unix socket, so a sandboxed
process reaches every socket it can name: the session D-Bus bus among them, where
`org.freedesktop.systemd1` (`StartTransientUnit`) runs any command outside the sandbox. A mount
namespace that hides the socket closes it on every kernel, and only the system's service manager
builds one without making the daemon traceable (see
[systemd Unit Hardening](#systemd-unit-hardening)); under a user's service manager a daemon has
Landlock alone, reports `session-bus` off, and the doctor warns of it below Linux 7.1. With
`ResolveUnix` handled, a socket is reachable only under a
rule granting it (`FsAccess::ReadWriteFile` on the socket, `FsAccess::ReadWrite` on its directory).

### Scopes

On a kernel that enforces them (Linux 6.12), every daemon runs with both scopes: it cannot connect
to an abstract-namespace Unix socket created outside its domain (Xwayland and some session buses
listen on abstract addresses), and it cannot signal a process outside it. Abstract sockets cannot be
granted by a rule; every socket a daemon uses is a pathname socket (the user service manager's
`NOTIFY_SOCKET` is `$XDG_RUNTIME_DIR/systemd/notify`).

### Rules

wayland-client runs on the libwayland backend: sesame-platform-linux declares `wayland-backend`'s
`client_system` and `dlopen` (smithay-clipboard's default features enable `dlopen` as well), and
every connection to the compositor goes through `sesame_platform_linux::v1::wayland::connect`. The backend
loads `libwayland-client.so.0` by its soname with dlopen(3); `sesame_platform_linux::v1::sandbox::apply_sandbox`
loads it (wayland-sys keeps the handle for the process) before Landlock and seccomp apply, through
the dynamic loader's own search (`RUNPATH`, `LD_LIBRARY_PATH`, the loader cache, the default
directories). No library is resolved inside the sandbox, so the `Wayland` capability grants the
compositor socket alone, the same on every distribution and under Nix. A desktop build logs whether
the library was found; an installation without it fails each connection (`NoLibrary`). A
connection the sandbox refuses (`EACCES`, `EPERM`) and a missing library are the daemon's own
defects, logged as errors; a session without a compositor or without the protocols a daemon needs
is logged as a warning, and the daemon runs without it.

No capability grants the session D-Bus bus, and no sandboxed daemon is granted it. The platform
keyring factor of the overlay's inline unlock is read by sesame-daemon-launcher (`KeyringUnlockRequest`),
which holds the session bus.

Configuration grants do not follow startup symlink targets to infer authority. A deployment that
rotates symlinks outside the built-in roots declares its stable parent directories in
`SESAME_CONFIG_READ_ROOTS` before startup (platform path-list syntax; colon-separated on Linux).
Entries must be absolute and contain no parent traversal. Each entry grants its whole tree. Roots
must exist when the sandbox is installed; adding a root requires restart. Replacing a configuration
symlink neither expands authority nor pins access to its previous generation.

A rule for a path that does not exist yet (the vaults before `sesame init`) is skipped: Landlock
denies every path outside the ruleset, so a skipped rule grants less. A path whose existence cannot
be determined is an error. On a non-directory inode (a socket, a file), directory-only rights are
masked off before the rule is added.

`FsAccess::ReadOnly` grants `Execute`, `ReadFile`, and `ReadDir` (the landlock crate's
`AccessFs::from_read`). It does not grant `IoctlDev`: Landlock records the ioctl right of a
character or block device when the device is opened and refuses every driver ioctl without it
(`EACCES`), except the few the kernel always permits (`FIOCLEX`, `FIONBIO`, and the file-system
queries). A daemon that opens devices inside its sandbox and identifies them by ioctl is granted
them with `FsAccess::ReadDevice`, `ReadOnly` plus `IoctlDev` (the `Evdev` capability).

### sesame-daemon-launcher

sesame-daemon-launcher applies neither Landlock nor seccomp. Its work is on the session D-Bus bus: it asks
the user's service manager to start applications as transient services
(`StartTransientUnit`), activates D-Bus-activatable ones, and reads the platform keyring. The
service manager starts any command it is asked to, outside every sandbox, so a filter on the
launcher's own process would confine nothing. Its boundary is bus authentication (Noise IK), under
its unit's hardening.

It has no child processes: the applications it starts are the service manager's, forked from the
manager's environment, limits and namespaces, and nothing of the launcher's unit reaches them (see
[Process Management](../launch/process-management.md)).

It is also the broker of the platform keyring factor for sesame-daemon-wm, serving `KeyringUnlockRequest`
only from the bus-verified sender `sesame-daemon-wm`: the request unlocks a vault without the user. The
bus clears every client to send any request (an unregistered key, the CLI's, at the highest
clearance), so a request that acts for the user without them is the responder's to authorize, by
the bus-verified sender name (`wm_only_refusal`). A window choice (`LaunchChoice`) raises an
application's ranking and is recorded for `sesame-daemon-wm` alone; any other sender is answered
`recorded: false`. Reading usage (`LaunchUsage`, `LaunchQuery` standings) shows the user's own
records, and forgetting it (`LaunchForget`) only reduces what ranks: any client of the user may
ask. No launcher log records a query's text, only its word count.

## io_uring Restriction

A seccomp filter sees `io_uring_enter`, never the operations a ring runs, and an operation creates a
socket of any family through the kernel's own path (`IORING_OP_SOCKET`, `io_uring/net.c`
`io_socket`), around the filter's `AF_UNIX` rule. Every sandboxed daemon holds a session with the
bus, whose transport (rekindle-transport-ipc) drives each connection's socket through two
`io_uring` rings, so the calls are admitted and the rings are restricted instead.

After Landlock and before seccomp, `restrict_io_uring` sets `no_new_privs` and registers a
restriction for the daemon's task (`io_uring_register(-1, IORING_REGISTER_RESTRICTIONS, ...)`,
Linux 7.0). The kernel copies it onto every thread the task starts and onto every ring created
afterwards, and refuses to replace it (`EPERM`). The allowance is the transport's own statement
(`rekindle_transport_ipc::v4::syscalls::io_uring`, through `sesame_bus::v1::confinement`) for a
daemon with `BusClient` or `BusServer`, and nothing for any other:

| Kind | Allowed |
| --- | --- |
| Operations | `IORING_OP_RECV`, `IORING_OP_SEND`, `IORING_OP_POLL_ADD` |
| Submission flags | `IOSQE_FIXED_FILE` |
| Registrations | `REGISTER_FILES`, `REGISTER_IOWQ_MAX_WORKERS`, `REGISTER_RING_FDS`, `REGISTER_RESTRICTIONS`, `REGISTER_ENABLE_RINGS` |

Any other operation completes with `-EACCES`, and any other registration is refused with
`EACCES`. A ring that inherits a task restriction is held to it before the ring is enabled too
(`IO_RING_F_RESTRICT_INHERITED`), so the registrations are every one the transport makes while
setting a ring up: its socket as fixed file 0, its worker bounds, its own descriptor, its own
restriction (refused `EBUSY` under the task's, which the transport accepts), and the enable. The
transport also restricts each ring it creates to the same statement, so its rings are restricted on
any kernel with `IORING_SETUP_R_DISABLED` (5.10). The transport's test suite runs a whole session
under the task restriction.

On a kernel before 7.0 the protection `IoUringOperations` is off. Each daemon logs
`io_uring: operations unrestricted` at warning level with the running kernel and continues,
`sesame status --doctor` warns with the same line, and `require = ["io-uring-operations"]` makes it
a floor.

## seccomp-bpf

`apply_seccomp` loads a libseccomp filter whose default action, for every daemon, kills the process
(`SECCOMP_RET_KILL_PROCESS`): killing a thread would leave the daemon running without it, and an
error return would let a compromised process probe the allowlist. A system call through another
architecture's ABI also kills the process (`set_act_badarch`), which closes `socketcall(2)`
multiplexing and 32-bit entry points. The filter is synchronized onto every thread (`TSYNC`). The
kernel records each kill (`type=SECCOMP`) when `kill_process` is listed in
`/proc/sys/kernel/seccomp/actions_logged`.

`socket` and `socketpair` are admitted only with `AF_UNIX` as their family (argument 0): every
socket a daemon opens is Unix-domain, so no daemon creates a network, netlink, packet, or vsock
socket through `socket(2)`. The `io_uring` system calls are admitted for the bus's transport, whose
rings the filter cannot see into; the [io_uring restriction](#io_uring-restriction) closes that
path.

Every allowlist is the runtime's calls (every sandboxed daemon's file and memory primitives,
threads, the tokio event loop, the configuration watch, Unix sockets, signals, and secure memory)
and the calls of the daemon's capabilities, from the running architecture's table
([Capabilities](#capabilities)). `apply_seccomp` refuses a name that is not a system call of the
running architecture (`sesame_platform_linux::v1::sandbox::native_syscall`): libseccomp resolves such a name to
a negative pseudo-number, for which a rule matches nothing, so an allowlist written for another
architecture fails to load instead of silently admitting less. A name listed twice is refused as
well. Work that needs more than its capabilities only once, before the sandbox, is done before it:
sesame-daemon-input compiles its XKB keymap before the sandbox, so neither the XKB data nor
libxkbcommon's real-versus-effective ID check is granted afterwards.

Each capability with a probe (`crates/sesame-daemon/tests/v1/sandbox_probes.rs`, and sesame-daemon-wm's MRU stack in
`crates/sesame-daemon-wm/tests/v1/sandbox_probes.rs`) runs its real work in a child process of its probe binary,
confined as a daemon confines itself (one thread, Landlock, then seccomp) under the runtime's calls
and its own. The work runs on the child's main thread, as a daemon's `block_on` future does: the
probe binaries are `harness = false` targets (`sesame_daemon::v1::sandbox::probe::main`), since libtest
runs every test on a thread it spawns, whose allocations are a glibc arena of its own, never the
main arena that grows with `brk`. The runtime probe connects to a bus server as a daemon does, with
the configuration watch over existing drop-in and profile directories, the signal handlers, the
systemd notification, a timer, the blocking pool, allocation growth, and a secure allocation; the
`SQLite` probe commits through the rollback journal; the Wayland probe connects through
`sesame_platform_linux::v1::wayland::connect` and exchanges a request with a stand-in compositor. Every call a
table marks as proven is then removed in turn, and the child must be refused exactly that call
during its work: a call the work does not need fails the build, on x86_64 and aarch64 alike. A call
every process makes when it ends (`exit_group`) is listed by its code path: a removal run would be
refused it at the harness's own exit, which proves nothing of the work.

A probe child's filter is the daemon's allowlist with one difference: a refused call notifies the
parent (`Violation::Notify`, `SECCOMP_RET_USER_NOTIF`) instead of killing the child
(`Violation::KillProcess`, every daemon). The filter's first call is the start gate
(`sesame_platform_linux::v1::sandbox::START_GATE`, `getppid`, in no table on either architecture), so the
child waits there while the parent finds the filter's listener among the child's descriptors
(`/proc/<pid>/fd`, `anon_inode:seccomp notify`) and takes it (`pidfd_getfd(2)`); the parent lets the
gate continue (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`), and the work starts. For each other refused call
it records the call, the thread and its name, whether the work had started, and a trace read while
the thread waits: the calling instruction, then the return-address candidates on the thread's stack
(`/proc/<tid>/syscall`, `/proc/<tid>/mem`, `/proc/<tid>/maps`), each as `file+offset`. It then kills
the child. A call refused before the gate is the harness's own and fails the probe; it never counts
as proof. A run that completes, or one stopped by a refused call, is reported by that evidence on
every kernel, without the audit log; `--trace` prints every run. A run that is printed, a failure or
a traced run, has its frames named by function and source line where binutils' `addr2line` is
installed. Each run is bounded by one minute from its start to its reaping: a run past it is killed
and fails its probe, naming the call it left out. The child is killed with the thread that started
it (`PR_SET_PDEATHSIG`), so none outlives its parent.

`crates/sesame-platform-linux/src/v1/sandbox.rs` tests each property in a child process, since both layers last for
the process's life, and expects of each kernel what it enforces: an ungranted pathname socket is
refused where `PathnameSockets` is enforced and reachable where it is not, a granted one is
reachable, an abstract socket outside the domain is refused where `Scopes` is enforced, the status
`apply_landlock` returns is the one the kernel's gaps predict, and `socket(AF_INET)` kills the
process while `AF_UNIX` is admitted. A table test checks that the protections name every requested
right exactly once. `tests/protocol_validation.sh` runs every daemon of a build through its
lifecycle under an isolated root, each as a transient user service under the `[Service]` settings
of its shipped unit, checks that each reports the enforcement the
doctor predicts, and fails on any seccomp kill the kernel records for them. CI installs the built
`.deb`, `.rpm`, and `.pkg.tar.zst` in their distributions' systemd containers
(`scripts/docker/verify-install.sh`) and fails unless every headless daemon runs under its installed
unit; no release is tagged or published otherwise.

## systemd Unit Hardening

Each daemon is a systemd user service (`contrib/systemd/`), `Type=notify` (sesame-daemon-profile
`Type=notify-reload`) with `WatchdogSec=3min`, `NoNewPrivileges=yes`, `LimitCORE=0`, and
`LimitMEMLOCK=64M`.

Every daemon's unit also sets:

| Directive | Effect |
| --- | --- |
| `RestrictAddressFamilies=AF_UNIX` | systemd's socket family filter, the same as the sandboxed daemons' in-process rule |
| `SystemCallArchitectures=native` | Only the native system call ABI |
| `ConfigurationDirectory=`, `CacheDirectory=`, `RuntimeDirectory=` with mode 0700 | The service manager creates the daemon's directories, owner-only |

No unit states a mount or network namespace setting (`ProtectSystem=`, `ProtectHome=`,
`ReadWritePaths=`, `InaccessiblePaths=`, `PrivateNetwork=`, `PrivateTmp=`, `ProtectKernelTunables=`,
`ProtectControlGroups=` and the rest of systemd's `exec_needs_cap_sys_admin`,
`src/core/exec-invoke.c`). A user's service manager runs a unit that states one in a user namespace
that user owns, where any process of the user attaches to the daemon; and where it cannot make the
namespace (`user.max_user_namespaces=0`; `kernel.apparmor_restrict_unprivileged_userns=1`, Ubuntu
24.04's default) it starts the unit without the setting and tells it nothing. A test holds every
shipped unit to the settings that function does not read
(`the_shipped_service_units_are_the_daemons`).

### Namespace and Process Protections and Their Floors

Each daemon reads, before its sandbox, what it has of each, whatever its unit states, as systemd's
own test of a user manager's units reads them:

| Protection | Given by | In effect when |
| --- | --- | --- |
| `untraceable` | the kernel | the process is not dumpable and runs in the initial user namespace, or `kernel.yama.ptrace_scope` is 3 |
| `system` | `ProtectSystem=strict` | the mount of `/` is read-only (`ST_RDONLY`) |
| `home` | `ProtectHome=read-only` | the mount of the account's home directory is read-only |
| `session-bus` | `InaccessiblePaths=` on the session bus socket | `%t/bus` has mode 0, or is not there |
| `network` | `PrivateNetwork=yes` | the process's interfaces are the loopback and the kernel's fallback tunnels alone |

An effect that cannot be read is reported not enforced. `sesame status` prints, for each kind, the
count enforced over the count the daemon's service states, and the names of the rest. Under a
user's service manager sesame-daemon-secrets prints `unit-enforced=0/4
unit-not-enforced=system,home,session-bus,network process-enforced=1/1 helper-enforced=0/3
helper-not-enforced=serving,listener-options,descriptor-refusal`. As a service of the system's it
prints `unit-enforced=4/4`. A daemon with `untraceable` not enforced logs `process protections not
enforced` at warning level with its user namespace, and `sandbox.<daemon>.process` warns. A unit
protection that is not enforced warns only where the kernel protection it covers is not enforced
either ([Threat Model and Controls](#threat-model-and-controls)).

Each is a floor where a configuration layer names it:

```toml
[global.sandbox]
require_process = ["untraceable"]
require_unit = ["system", "home", "session-bus", "network"]
```

A daemon with a protection of a floor off fails its start before its sandbox, and
`sandbox.<daemon>.process` fails with the same line:

```text
Failed to start sesame-daemon-profile. Policy: [global.sandbox] require_unit includes system.
Source: /etc/pds/policy.toml. Cause: The user service manager runs the daemon. system: not
enforced. Control: The root file system is read-only for the daemon. Remediation: Run the daemon
as a system service with ProtectSystem=strict.
```

Each floor is every protection any configuration layer names, as `require` is, and is read when a
daemon starts. `require_unit` is met only where the storage helper has the system's service manager
run the daemons.

### A Daemon as a Service of the System's Service Manager

Where the storage helper is installed, the process a user's unit starts does not run the daemon. It
asks the helper to have the system's service manager run it (`HelperCapability::Service`,
`sesame_daemon::v1::service`), and stands for that service in the user's manager, as `systemd-run`
stands for a unit it started: ready when the service is, ended with the service's result, and a
reload relayed. `systemctl --user`, `sesame init` and every package's scripts act on the user's
units alone.

The request names the daemon and nothing else. The helper builds the unit from its own state:

| Of the unit | From |
| --- | --- |
| Name | `Daemon::account_unit`: `<domain>.<daemon>.<uid>.service`, one per daemon and account; a run stops the unit of that name first |
| Account | the uid and gid the kernel recorded for the connection; `Slice=user-<uid>.slice`; bound to `user-runtime-dir@<uid>.service` |
| Executable | `<the helper's own directory>/<daemon>`: the helper runs the daemons of its own installation alone |
| Locations | the account database's home and the default directories beneath it (`Layout::of_account`) |
| Namespace protections | `Daemon::unit_protections`: `system` and `home` for every daemon, `session-bus` for every daemon but the launcher, `network` for sesame-daemon-secrets |
| Writable directories | `Daemon::writable`, of the daemon's runtime, configuration and cache directories |
| Other settings | `Daemon::service`, the values the shipped user unit states, held to it by a test |

The helper asks polkit for the service right (`<domain>.service.run`) about the asking process on
every run. The package grants it by default: the service is one of the product's own daemons under
the uid that asks. A rule of the host's restricts or refuses it, and a refused daemon runs under the
user's service manager.

The reply carries a descriptor, the hold. The service runs for as long as the asking process holds
it: a stopped or killed user unit closes it and the helper stops the service. A service that ends
first is told on the hold with its result, and the user's unit ends with it, so `Restart=` of the
user's unit restarts the daemon.

The session's variables (`sesame_layout::v1::Environment::SESSION_VARIABLES`: the compositor, the
SSH agent, the search path, the locale and the rest) are no part of the request. The asking process
writes them to `$XDG_RUNTIME_DIR/pds/<daemon>.session`, and the service's process takes them into
its environment by executing itself once.

The daemon runs under the user's service manager, and reports so, where no helper is installed, the
helper is of another installation than the daemon (a Home Manager package beside a system one), the
session's directories are not the account's defaults (`$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`,
`$XDG_RUNTIME_DIR`), or the host's polkit rule refuses the right. A helper that serves the daemon
and does not start it fails the user's unit.

The helper holds its own socket options: each record carries its sender's pidfd, and no descriptor,
credential or security label is passed. The helper protections are three:

| Protection | Control | Requires |
| --- | --- | --- |
| `serving` | The storage helper holds the audit checkpoints and runs the daemons as system services | an installed helper on a kernel with `peer-pidfd` from Linux 6.5, `pidfs` from Linux 6.9 and `pidfd-information` from Linux 6.13 |
| `listener-options` | The service manager sets the peer identity options on the helper's socket | systemd 258, for `PassPIDFD=` and `AcceptFileDescriptors=` |
| `descriptor-refusal` | The kernel blocks file descriptors sent to the helper's socket | Linux 6.16 |

The helper reads the service manager's version: on one before systemd 258 the socket unit's
`PassPIDFD=` and `AcceptFileDescriptors=` are ignored, and the helper states `listener-options` as
not enforced. With `listener-options` not enforced the helper sets the options on the listener and
on every connection itself. With `descriptor-refusal` off the helper closes a received descriptor and refuses its
record. On a kernel that lacks an interface `serving` requires, the helper's units do not start,
and the daemons run under the user's service manager. The helper states what is off in its hello,
which `sesame status` prints ([Health Checks](../observability/health-checks.md)). A floor makes
any of the three a requirement:

```toml
[global.sandbox]
require_helper = ["serving", "descriptor-refusal"]
```

A daemon the user's service manager runs has all three off, and a service the helper started is
told by the helper which are off. A daemon with a protection of the floor off fails its start with
the floor's line.

sesame-daemon-launcher keeps the session bus, and also sets `LockPersonality` and
`RestrictSUIDSGID`. Its `TimeoutStopSec` is 10 seconds: stopping lets requests in progress finish,
then stops the application units whose start was not confirmed.

## Daemon Matrix

| Daemon | Landlock | seccomp | Session D-Bus | Network sockets |
| --- | :---: | :---: | :---: | :---: |
| sesame-daemon-profile | Y | Y | - | - |
| sesame-daemon-secrets | Y | Y | - | - |
| sesame-daemon-wm | Y | Y | - | - |
| sesame-daemon-clipboard | Y | Y | - | - |
| sesame-daemon-input | Y | Y | - | - |
| sesame-daemon-snippets | Y | Y | - | - |
| sesame-daemon-launcher | - | - | Y (service manager, D-Bus activation, keyring broker) | - |

The Session D-Bus column of a sandboxed daemon holds from Linux 7.1, where `PathnameSockets` is on.
Below it a daemon under the user's service manager reports `session-bus` off and the doctor warns.
