# Sandbox Model

Every daemon but sesame-daemon-launcher runs inside three layers of containment on Linux: Landlock
(filesystem, sockets, scopes), seccomp-bpf (system calls and socket families), and systemd unit
hardening; sesame-daemon-launcher runs under the unit hardening alone
([sesame-daemon-launcher](#sesame-daemon-launcher)). Each daemon is granted what its work needs and nothing else.
Every daemon runs under the strongest sandbox the running kernel enforces: Landlock's rights and
scopes are requested best-effort, so a newer kernel tightens the sandbox and an older one runs with
its own subset, reported at startup and by `sesame status --doctor`. seccomp and the unit hardening
apply on every kernel, and a sandbox that cannot be built or applied (a rule that cannot be opened,
a failed system call) is fatal.

## Process Hardening

Before the sandbox, every daemon calls `sesame_platform_linux::v1::security::harden_process()`
(`PR_SET_DUMPABLE(0)`: no `ptrace` attach by other processes of the user, no core dump content;
`RLIMIT_CORE` 0), which logs a failure and continues; Landlock and seccomp are the boundary. Once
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

A daemon on a kernel that lacks some logs `landlock: partially enforced` at warning level with each
missing protection and its consequence, and continues; without Landlock it logs
`landlock: not enforced` and continues under seccomp and its unit. `sesame status --doctor platform`
reports the kernel's coverage: `platform.kernel` carries the release and the enforcement
(`7.2.15, Landlock fully-enforced`), and passes with no protection missing or warns naming each
missing one with the Linux release that enforces it; `platform.architecture` names the system call
table.

### Reported Posture

Each daemon's `DaemonAnnouncement` (in `DaemonStarted`, sent again after each key rotation) carries:

| Field | Content |
| --- | --- |
| `confinement` | `Sandboxed(SandboxPosture)`: architecture, declared capabilities, Landlock enforcement, unenforced protections, floor, seccomp allowlist. `UnitOnly`: sesame-daemon-launcher. `Unsupported`: no in-process sandbox on the platform |
| `process` | `ProcessPosture`, read before the sandbox applies: `transport_io` (`Ring`, `Blocking { cause }`), `user_namespace` (`Initial`, `Private { mapped }`, `Unread`, `Unsupported`), `custody_home` |

sesame-daemon-profile keeps each under the name the hub admitted the daemon by and reports a
`DaemonPosture` per daemon in session (`sesame status`, `--output json`).

| Doctor check | Fail | Warn |
| --- | --- | --- |
| `sandbox.<daemon>.confinement` | Not connected; confinement kind differs from the declared kind | Protections unenforced, named by `platform.kernel`; `UnitOnly` (session bus held, `StartTransientUnit` reachable) |
| `sandbox.<daemon>.process` | — | `Initial` or `Unread` user namespace; no custody home on Unix |
| `platform.user_namespaces` | — | Kernel without user namespaces; `user.max_user_namespaces=0` |

`tests/protocol_validation.sh` (L-04) requires every daemon's announced confinement to be the one it
declares, under the enforcement the kernel reports.

### Floor: `[global.sandbox] require`

A protection named in `require` (the table's names in kebab case: `filesystem`, `reparenting`,
`truncation`, `tcp`, `device-ioctl`, `scopes`, `io-uring-operations`, `pathname-sockets`, `udp`) is
a floor:

```toml
[global.sandbox]
require = ["filesystem", "scopes", "pathname-sockets"]
```

On a kernel that does not enforce one, every sandboxed daemon refuses to start with an error naming
each unmet protection, before anything is restricted, and `platform.kernel` fails, naming the floor
and what the kernel lacks of it. On a kernel that meets it, the floor's rights are requested as
`CompatLevel::HardRequirement` and every other right best-effort (the landlock crate's pattern for a
minimum with opportunistic additions). An unknown name fails the configuration load, listing the
accepted ones. The floor is read when a daemon starts; a reload does not re-sandbox a running
daemon.

The floor is the strictest set any configuration layer names, so a user layer adds to what
`/etc/pds/policy.toml` requires and removes nothing from it. A floor in a user's own layer binds the
daemons that user starts and is that user's to remove; one in the system policy is root's.

`PathnameSockets` is the one whose absence opens a path out of the sandbox. Below ABI 9, Landlock
does not mediate `connect(2)` or addressed `sendmsg(2)` to a pathname Unix socket, so a sandboxed
process reaches every socket it can name: the session D-Bus bus among them, where
`org.freedesktop.systemd1` (`StartTransientUnit`) runs any command outside the sandbox. Under
systemd, `InaccessiblePaths=-%t/bus` removes the session bus socket from each sandboxed unit's mount
namespace on every kernel (see [systemd Unit Hardening](#systemd-unit-hardening)); a daemon started
outside its unit has only Landlock. With `ResolveUnix` handled, a socket is reachable only under a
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

On a kernel before 7.0 the protection `IoUringOperations` is unenforced: each daemon logs
`io_uring: this kernel restricts no task's rings` at warning level and continues, `sesame status
--doctor` warns naming it, and `require = ["io-uring-operations"]` makes it a floor.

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
lifecycle under an isolated root, each as a transient user service under the `[Service]` sandboxing
of its shipped unit (the read-only mounts included), checks that each reports the enforcement the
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
| `ProtectSystem=strict`, `ProtectHome=read-only` | The file system is read-only except the unit's `ReadWritePaths` |
| `RestrictAddressFamilies=AF_UNIX` | systemd's socket family filter, the same as the sandboxed daemons' in-process rule |
| `SystemCallArchitectures=native` | Only the native system call ABI |

For a user service, the mount namespace options imply `PrivateUsers=` and require unprivileged user
namespaces.

The six sandboxed daemons set `InaccessiblePaths=-%t/bus`: the session D-Bus socket is absent from
their mount namespace. sesame-daemon-secrets also sets `PrivateNetwork=yes`.

sesame-daemon-launcher keeps the session bus, and also sets `ProtectKernelTunables`,
`ProtectControlGroups`, `LockPersonality`, and `RestrictSUIDSGID`. Its `ReadWritePaths` are the
runtime directory and the configuration directory, where its frecency databases are. Its
`TimeoutStopSec` is 10 seconds: stopping lets requests in progress finish, then stops the
application units whose start was not confirmed. It sets nothing that drops the capability bounding
set (`CapabilityBoundingSet`, `ProtectClock`, `ProtectKernelModules`, `ProtectKernelLogs`): a user
manager drops it only with `CAP_SETPCAP` in the service's user namespace, which
`kernel.apparmor_restrict_unprivileged_userns=1` (Ubuntu 24.04's default) denies, failing the start
with `218/CAPABILITIES`, and an unprivileged user holds none of those capabilities in the initial
user namespace.

## Daemon Matrix

| Daemon | Landlock | seccomp | Session D-Bus | Network sockets | Unit mount namespace |
| --- | :---: | :---: | :---: | :---: | :---: |
| sesame-daemon-profile | Y | Y | - | - | Y |
| sesame-daemon-secrets | Y | Y | - | - (and `PrivateNetwork`) | Y |
| sesame-daemon-wm | Y | Y | - | - | Y |
| sesame-daemon-clipboard | Y | Y | - | - | Y |
| sesame-daemon-input | Y | Y | - | - | Y |
| sesame-daemon-snippets | Y | Y | - | - | Y |
| sesame-daemon-launcher | - | - | Y (service manager, D-Bus activation, keyring broker) | - | Y |
