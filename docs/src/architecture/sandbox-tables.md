<!-- Rendered by `cargo xtask sandbox-docs` from crates/sesame-daemon/src/v1/sandbox. -->
<!-- Edit the tables there, then render again. -->
<!-- An include fragment of sandbox-model.md, which holds its title. -->
<!-- markdownlint-disable-file MD041 -->

### Capabilities

| Capability | Grants |
| --- | --- |
| `BusClient` | `<runtime>/pds/keys/<daemon>` (read: the daemon's own key and no other principal's), `<runtime>/pds/bus.endpoint` (read), `<runtime>/pds/bus.sock` (connect); `/sys/devices/system/cpu`, `/proc/self/task` (read: the transport's worker placement and heartbeat reports); where the kernel admits io_uring rings, rings that receive, send and poll and nothing else |
| `BusServer` | `<runtime>/pds` (read-write: the bus socket, the keys, the endpoint); `/sys/devices/system/cpu`, `/proc/self/task` (read: the transport's worker placement and heartbeat reports); where the kernel admits io_uring rings, rings that receive, send and poll and nothing else |
| `ConfigRead` | `~/.config/pds` (read); the deployment root `/nix/store`, `/etc/pds`, and `SESAME_CONFIG_READ_ROOTS` (read) |
| `ConfigWrite` | `~/.config/pds` (read-write); the deployment root `/nix/store`, `/etc/pds`, and `SESAME_CONFIG_READ_ROOTS` (read) |
| `Notify` | the systemd notification socket (`$NOTIFY_SOCKET`), when it is a filesystem socket that exists |
| `SshAgent` | every SSH agent socket candidate (`$SSH_AUTH_SOCK`, `~/.ssh/agent.sock`) and its directory; for a symlink, its target and the target's directory |
| `SystemBus` | the system D-Bus socket (`$DBUS_SYSTEM_BUS_ADDRESS`, or `/var/run/dbus/system_bus_socket`) |
| `Wayland` | the compositor socket (`$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`, connect); libwayland-client is loaded before the sandbox |
| `SelectionReceive` | no path: a pipe the compositor's source client writes |
| `Overlay` | `~/.config/cosmic`, user data, `/etc/fonts`, `/proc`, `/usr/share` (read: theme, fonts, XKB rules) |
| `Cache` | `~/.cache/open-sesame` (read-write) |
| `MruStack` | no path beyond the cache directory |
| `Sqlite` | no path beyond the database's directory |
| `PrivateDirs` | no path beyond the writable directory it works in |
| `AtomicFiles` | no path beyond the writable directory it works in |
| `AuditLog` | the storage helper's socket (connect), when it exists; the system journal's socket (`/run/systemd/journal/socket`, connect: the witness of each checkpoint), when it exists; the audit log's files are in the configuration directory, which the configuration capability grants |
| `Custody` | no path beyond the directory it keeps |

### Daemons

| Daemon | Capabilities |
| --- | --- |
| sesame-daemon-profile | `BusServer`, `ConfigWrite`, `Notify`, `PrivateDirs`, `AtomicFiles`, `Custody`, `AuditLog`; desktop build: `SystemBus`; in a Wayland session: `Wayland` |
| sesame-daemon-secrets | `BusClient`, `ConfigWrite`, `Notify`, `PrivateDirs`, `Sqlite`, `Custody` |
| sesame-daemon-wm | `BusClient`, `Wayland`, `ConfigRead`, `SshAgent`, `Notify`, `Overlay`, `Cache`, `MruStack` |
| sesame-daemon-launcher | none: no in-process sandbox |
| sesame-daemon-clipboard | `BusClient`, `ConfigRead`, `Notify`, `Wayland`, `SelectionReceive`, `Cache`, `Sqlite` |
| sesame-daemon-input | `BusClient`, `ConfigRead`, `Notify` |
| sesame-daemon-snippets | `BusClient`, `ConfigRead`, `Notify` |

### System calls: x86_64

Every sandboxed daemon's allowlist is the runtime's calls and its capabilities'
calls. A call listed as proven is made by its capability probe's work, which
is refused that call during the work without it on every CI architecture.

| Table | Calls proven by the probe |
| --- | --- |
| runtime | `read`, `write`, `close`, `openat`, `fcntl`, `fstat`, `statx`, `getdents64`, `brk`, `mmap`, `mprotect`, `munmap`, `madvise`, `mremap`, `futex`, `clone3`, `set_robust_list`, `rseq`, `sched_getaffinity`, `sched_yield`, `prctl`, `getpid`, `gettid`, `getuid`, `exit`, `getrandom`, `epoll_wait`, `epoll_ctl`, `epoll_create1`, `eventfd2`, `clock_nanosleep`, `socket`, `connect`, `sendto`, `recvfrom`, `getsockopt`, `socketpair`, `shutdown`, `sigaltstack`, `rt_sigaction`, `rt_sigprocmask`, `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` |
| `BusClient` | none |
| `BusServer` | `bind`, `listen`, `accept4` |
| `SystemBus` | `sendmsg`, `recvmsg`, `geteuid` |
| `Wayland` | `sendmsg`, `recvmsg`, `ppoll` |
| `SelectionReceive` | none |
| `Overlay` | none |
| `MruStack` | `flock`, `lseek` |
| `Sqlite` | `pwrite64`, `pread64`, `fsync`, `unlink`, `geteuid`, `newfstatat` |
| `PrivateDirs` | `mkdir`, `fchmod`, `fsync`, `geteuid` |
| `AtomicFiles` | `fchmod`, `renameat`, `fsync`, `unlink`, `mkdir` |
| `AuditLog` | none |
| `Custody` | none |

| Table | Call | The code path that makes it |
| --- | --- | --- |
| runtime | `exit_group` | every process exit: the end of main, std::process::exit, the abort of a panic |
| runtime | `rt_sigreturn` | returning from a signal handler: SIGTERM and SIGINT (shutdown), SIGHUP (the profile daemon's reload) |
| runtime | `restart_syscall` | a sleep or wait interrupted by a stop (SIGSTOP and SIGCONT, the cgroup freezer) resumes through restart_syscall |
| runtime | `memfd_secret` | sesame-memory maps each secure allocation (key material, SensitiveBytes) from memfd_secret(2) where the kernel offers it (alloc.rs) |
| runtime | `ftruncate` | sesame-memory sizes the secret memory file before mapping it (alloc.rs) |
| runtime | `mlock` | sesame-memory locks secure pages without memfd_secret; SQLCipher locks its private heap at the first database use |
| runtime | `munlock` | sesame-memory unlocks secure pages it locked; SQLCipher unlocks its private heap at exit |
| runtime | `clock_gettime` | the vDSO makes clock_gettime(2) when the clocksource has no vDSO mode (hpet, acpi_pm); a session of the bus's transport reads the process's processor time at the start and the end of each connection's setup, a clock the vDSO does not answer (rekindle_transport_ipc::v4::syscalls::SESSION; clock::process_cpu_now) |
| runtime | `getcwd` | backtrace capture of an error report (RUST_BACKTRACE) reads the working directory |
| `BusClient` | `memfd_create` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `sched_setaffinity` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_setup` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_register` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_enter` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `writev` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `poll` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `pipe2` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `sendmsg` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `recvmsg` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `setsockopt` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusClient` | `newfstatat` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `chmod` | the transport's listener restricts its socket to its owner as it binds (rekindle_transport_ipc::v4::syscalls::LISTENER; server/mod.rs IpcServer::bind) |
| `BusServer` | `unlink` | the transport's listener removes a stale socket before it binds and its own when it ends (rekindle_transport_ipc::v4::syscalls::LISTENER; server/mod.rs prepare_socket_path, Drop) |
| `BusServer` | `mkdir` | the transport's listener creates the directory its socket is bound in when it is absent (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs prepare_socket_path) |
| `BusServer` | `memfd_create` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `sched_setaffinity` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_setup` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_register` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_enter` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `writev` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `poll` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `pipe2` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `sendmsg` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `recvmsg` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `setsockopt` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `BusServer` | `newfstatat` | a session of the bus's transport: counted in its own session, which also runs confined to exactly its statement (rekindle_transport_ipc::v4::syscalls::SESSION; sesame_bus::v1::confinement) |
| `SelectionReceive` | `pipe2` | wl-clipboard-rs receives each selection offer through a pipe (watch.rs Offer::receive, os_pipe::pipe) |
| `Overlay` | `memfd_create` | client-toolkit's SlotPool backs the overlay's wl_shm buffers with memfd_create(ALLOW_SEALING\|CLOEXEC) (shm/raw.rs) |
| `Overlay` | `readlink` | fontdb canonicalizes each system font file (std::fs::canonicalize, realpath(3)) |
| `Overlay` | `access` | glibc's euidaccess(3) calls access(2) when the real and effective IDs match |
| `Overlay` | `geteuid` | glibc's euidaccess(3) compares the real and effective user IDs |
| `Overlay` | `getgid` | glibc's euidaccess(3) compares the real and effective group IDs |
| `Overlay` | `getegid` | glibc's euidaccess(3) compares the real and effective group IDs |
| `Overlay` | `newfstatat` | stat(3) during overlay setup (font discovery, the keymap context) |
| `Overlay` | `mkdir` | cosmic-config's Config::new runs create_dir_all on each COSMIC theme config it opens (cosmic-config lib.rs), which makes mkdir on the existing directory first (EEXIST); Landlock grants ~/.config/cosmic read-only, so nothing is created |
| `AuditLog` | `setsockopt` | the connection to the storage helper bounds each send and receive and sizes its send buffer (sesame_platform_linux::v1::seqpacket::connect) |
| `AuditLog` | `dup` | the recovery archive is made durable through a second descriptor of the directory in custody (sesame_profile::v1::audit::installed::InstalledCustody::writer, rustix::io::dup) |
| `AuditLog` | `copy_file_range` | recovery copies the log's bytes beyond the retained checkpoint to its archive, file to file (std::io::copy) |
| `AuditLog` | `sendfile` | std::io::copy falls back to sendfile where copy_file_range is refused for the pair of files |
| `Custody` | `newfstatat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `lseek` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `fsync` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `fchmod` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `flock` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `mkdirat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `renameat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `renameat2` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |
| `Custody` | `unlinkat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted in its own tests) |

### System calls: aarch64

Every sandboxed daemon's allowlist is the runtime's calls and its capabilities'
calls. A call listed as proven is made by its capability probe's work, which
is refused that call during the work without it on every CI architecture.

| Table | Calls proven by the probe |
| --- | --- |
| runtime | `read`, `write`, `close`, `openat`, `fcntl`, `fstat`, `statx`, `getdents64`, `brk`, `mmap`, `mprotect`, `munmap`, `madvise`, `mremap`, `futex`, `clone3`, `set_robust_list`, `rseq`, `sched_getaffinity`, `sched_yield`, `prctl`, `getpid`, `gettid`, `getuid`, `exit`, `getrandom`, `epoll_pwait`, `epoll_ctl`, `epoll_create1`, `eventfd2`, `clock_nanosleep`, `socket`, `connect`, `sendto`, `recvfrom`, `getsockopt`, `socketpair`, `shutdown`, `sigaltstack`, `rt_sigaction`, `rt_sigprocmask`, `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` |
| `BusClient` | none |
| `BusServer` | `bind`, `listen`, `accept4` |
| `SystemBus` | `sendmsg`, `recvmsg`, `geteuid` |
| `Wayland` | `sendmsg`, `recvmsg`, `ppoll` |
| `SelectionReceive` | none |
| `Overlay` | none |
| `MruStack` | `flock`, `lseek` |
| `Sqlite` | `pwrite64`, `pread64`, `fsync`, `unlinkat`, `geteuid`, `newfstatat` |
| `PrivateDirs` | `mkdirat`, `fchmod`, `fsync`, `geteuid` |
| `AtomicFiles` | `fchmod`, `renameat`, `fsync`, `unlinkat`, `mkdirat` |
| `AuditLog` | none |
| `Custody` | none |

| Table | Call | The code path that makes it |
| --- | --- | --- |
| runtime | `exit_group` | every process exit: the end of main, std::process::exit, the abort of a panic |
| runtime | `rt_sigreturn` | returning from a signal handler: SIGTERM and SIGINT (shutdown), SIGHUP (the profile daemon's reload) |
| runtime | `restart_syscall` | a sleep or wait interrupted by a stop (SIGSTOP and SIGCONT, the cgroup freezer) resumes through restart_syscall |
| runtime | `memfd_secret` | sesame-memory maps each secure allocation (key material, SensitiveBytes) from memfd_secret(2) where the kernel offers it (alloc.rs) |
| runtime | `ftruncate` | sesame-memory sizes the secret memory file before mapping it (alloc.rs) |
| runtime | `mlock` | sesame-memory locks secure pages without memfd_secret; SQLCipher locks its private heap at the first database use |
| runtime | `munlock` | sesame-memory unlocks secure pages it locked; SQLCipher unlocks its private heap at exit |
| runtime | `clock_gettime` | the vDSO makes clock_gettime(2) when the clocksource has no vDSO mode; a session of the bus's transport reads the process's processor time at the start and the end of each connection's setup, a clock the vDSO does not answer (rekindle_transport_ipc::v4::syscalls::SESSION; clock::process_cpu_now) |
| runtime | `getcwd` | backtrace capture of an error report (RUST_BACKTRACE) reads the working directory |
| `BusClient` | `memfd_create` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `sched_setaffinity` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_setup` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_register` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `io_uring_enter` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `writev` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `ppoll` | a session of the bus's transport: the poll it states (rekindle_transport_ipc::v4::syscalls::SESSION) is ppoll here (UNCOUNTED) |
| `BusClient` | `pipe2` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `sendmsg` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `recvmsg` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `setsockopt` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusClient` | `newfstatat` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `fchmodat` | the transport's listener restricts its socket to its owner as it binds: chmod(3) is fchmodat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs IpcServer::bind) |
| `BusServer` | `unlinkat` | the transport's listener removes a stale socket before it binds and its own when it ends: unlink(3) is unlinkat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs prepare_socket_path, Drop) |
| `BusServer` | `mkdirat` | the transport's listener creates the directory its socket is bound in when it is absent: mkdir(3) is mkdirat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs prepare_socket_path) |
| `BusServer` | `memfd_create` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `sched_setaffinity` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_setup` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_register` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `io_uring_enter` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `writev` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `ppoll` | a session of the bus's transport: the poll it states (rekindle_transport_ipc::v4::syscalls::SESSION) is ppoll here (UNCOUNTED) |
| `BusServer` | `pipe2` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `sendmsg` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `recvmsg` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `setsockopt` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `BusServer` | `newfstatat` | a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement) |
| `SelectionReceive` | `pipe2` | wl-clipboard-rs receives each selection offer through a pipe (watch.rs Offer::receive, os_pipe::pipe) |
| `Overlay` | `memfd_create` | client-toolkit's SlotPool backs the overlay's wl_shm buffers with memfd_create(ALLOW_SEALING\|CLOEXEC) (shm/raw.rs) |
| `Overlay` | `readlinkat` | fontdb canonicalizes each system font file (std::fs::canonicalize, realpath(3); readlink(3) is readlinkat) |
| `Overlay` | `faccessat` | glibc's euidaccess(3) calls access(3) when the real and effective IDs match (access(3) is faccessat) |
| `Overlay` | `geteuid` | glibc's euidaccess(3) compares the real and effective user IDs |
| `Overlay` | `getgid` | glibc's euidaccess(3) compares the real and effective group IDs |
| `Overlay` | `getegid` | glibc's euidaccess(3) compares the real and effective group IDs |
| `Overlay` | `newfstatat` | stat(3) during overlay setup (font discovery, the keymap context) |
| `Overlay` | `mkdirat` | cosmic-config's Config::new runs create_dir_all on each COSMIC theme config it opens (cosmic-config lib.rs), which makes mkdir (mkdirat) on the existing directory first (EEXIST); Landlock grants ~/.config/cosmic read-only, so nothing is created |
| `AuditLog` | `setsockopt` | the connection to the storage helper bounds each send and receive and sizes its send buffer (sesame_platform_linux::v1::seqpacket::connect) |
| `AuditLog` | `dup` | the recovery archive is made durable through a second descriptor of the directory in custody (sesame_profile::v1::audit::installed::InstalledCustody::writer, rustix::io::dup) |
| `AuditLog` | `copy_file_range` | recovery copies the log's bytes beyond the retained checkpoint to its archive, file to file (std::io::copy) |
| `AuditLog` | `sendfile` | std::io::copy falls back to sendfile where copy_file_range is refused for the pair of files |
| `Custody` | `newfstatat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `lseek` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `fsync` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `fchmod` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `flock` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `mkdirat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `renameat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `renameat2` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
| `Custody` | `unlinkat` | custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's) |
