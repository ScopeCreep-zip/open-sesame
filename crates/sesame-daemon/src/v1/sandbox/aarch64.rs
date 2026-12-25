//! The aarch64 system call table. This architecture has the generic table,
//! without the legacy calls: glibc 2.39 makes `faccessat` for access(3)
//! (sysdeps/unix/sysv/linux/access.c), `readlinkat` for readlink(3),
//! `mkdirat` for mkdir(3), `unlinkat` for unlink(3), `fchmodat` for
//! chmod(3), and `epoll_pwait` for `epoll_wait(3)`. rustix makes `renameat`
//! and `ppoll` on both architectures.

use super::{Call, path, probe};
use sesame_types::v1::DaemonCapability;

/// The calls every sandboxed daemon makes.
pub const RUNTIME: &[Call] = &[
    // Files and memory.
    probe("read"),
    probe("write"),
    probe("close"),
    probe("openat"),
    probe("fcntl"),
    probe("fstat"),
    probe("statx"),
    probe("getdents64"),
    probe("brk"),
    probe("mmap"),
    probe("mprotect"),
    probe("munmap"),
    probe("madvise"),
    probe("mremap"),
    // Threads and processes.
    probe("futex"),
    probe("clone3"),
    probe("set_robust_list"),
    probe("rseq"),
    probe("sched_getaffinity"),
    // A contended lock of tokio's (parking_lot) yields before it parks.
    probe("sched_yield"),
    probe("prctl"),
    probe("getpid"),
    probe("gettid"),
    probe("getuid"),
    probe("exit"),
    path(
        "exit_group",
        "every process exit: the end of main, std::process::exit, the abort of a panic",
    ),
    probe("getrandom"),
    // The tokio event loop and timers (epoll_wait(3) is epoll_pwait).
    probe("epoll_pwait"),
    probe("epoll_ctl"),
    probe("epoll_create1"),
    probe("eventfd2"),
    probe("clock_nanosleep"),
    // Unix sockets: the bus client, the systemd notification.
    probe("socket"),
    probe("connect"),
    probe("sendto"),
    probe("recvfrom"),
    probe("getsockopt"),
    probe("socketpair"),
    probe("shutdown"),
    // Signals.
    probe("sigaltstack"),
    probe("rt_sigaction"),
    probe("rt_sigprocmask"),
    path(
        "rt_sigreturn",
        "returning from a signal handler: SIGTERM and SIGINT (shutdown), SIGHUP (the profile daemon's reload)",
    ),
    path(
        "restart_syscall",
        "a sleep or wait interrupted by a stop (SIGSTOP and SIGCONT, the cgroup freezer) resumes through restart_syscall",
    ),
    // The configuration watch.
    probe("inotify_init1"),
    probe("inotify_add_watch"),
    probe("inotify_rm_watch"),
    // Secure memory.
    path(
        "memfd_secret",
        "sesame-memory maps each secure allocation (key material, SensitiveBytes) from memfd_secret(2) where the kernel offers it (alloc.rs)",
    ),
    path(
        "ftruncate",
        "sesame-memory sizes the secret memory file before mapping it (alloc.rs)",
    ),
    path(
        "mlock",
        "sesame-memory locks secure pages without memfd_secret; SQLCipher locks its private heap at the first database use",
    ),
    path(
        "munlock",
        "sesame-memory unlocks secure pages it locked; SQLCipher unlocks its private heap at exit",
    ),
    // Kernel and error-report paths.
    path(
        "clock_gettime",
        "the vDSO makes clock_gettime(2) when the clocksource has no vDSO mode; a session of the bus's transport reads the process's processor time at the start and the end of each connection's setup, a clock the vDSO does not answer (rekindle_transport_ipc::v4::syscalls::SESSION; clock::process_cpu_now)",
    ),
    path(
        "getcwd",
        "backtrace capture of an error report (RUST_BACKTRACE) reads the working directory",
    ),
];

/// A call of a session of the bus's transport beyond the runtime's, which
/// the transport states it makes.
const fn session(name: &'static str) -> Call {
    path(
        name,
        "a session of the bus's transport (rekindle_transport_ipc::v4::syscalls::SESSION, counted on x86_64; sesame_bus::v1::confinement)",
    )
}

/// A table of the calls given, then what a session with the hub calls
/// beyond the runtime's: the shared arena (`memfd_create`), the I/O
/// threads' placement (`sched_setaffinity`), `io_uring` for the session's
/// socket with the `ppoll` (poll(3) here) and `pipe2` the transport states
/// beside it, the blocking I/O's vectored write where the kernel refuses a
/// ring (`writev`), descriptors passed over the sidechannel, the socket's
/// buffers, and the processor topology read for the workers. The
/// session's calls are stated here once, for the client and the hub.
macro_rules! with_session {
    ($($before:expr,)*) => {
        &[
            $($before,)*
            session("memfd_create"),
            session("sched_setaffinity"),
            session("io_uring_setup"),
            session("io_uring_register"),
            session("io_uring_enter"),
            session("writev"),
            path(
                "ppoll",
                "a session of the bus's transport: the poll it states (rekindle_transport_ipc::v4::syscalls::SESSION) is ppoll here (UNCOUNTED)",
            ),
            session("pipe2"),
            session("sendmsg"),
            session("recvmsg"),
            session("setsockopt"),
            session("newfstatat"),
        ]
    };
}

/// The bus client: a session with the hub.
const BUS_CLIENT: &[Call] = with_session![];

/// The hub: its listener, and each session as [`BUS_CLIENT`] has it.
const BUS_SERVER: &[Call] = with_session![
    probe("bind"),
    probe("listen"),
    probe("accept4"),
    path(
        "fchmodat",
        "the transport's listener restricts its socket to its owner as it binds: chmod(3) is fchmodat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs IpcServer::bind)",
    ),
    path(
        "unlinkat",
        "the transport's listener removes a stale socket before it binds and its own when it ends: unlink(3) is unlinkat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs prepare_socket_path, Drop)",
    ),
    path(
        "mkdirat",
        "the transport's listener creates the directory its socket is bound in when it is absent: mkdir(3) is mkdirat here (rekindle_transport_ipc::v4::syscalls::UNCOUNTED; server/mod.rs prepare_socket_path)",
    ),
];

/// A system bus connection (zbus over zocket). It sends each message
/// with send(3), the runtime's `sendto`: zocket makes `sendmsg` for a
/// message that carries file descriptors or a write of several messages
/// (`Connection::send_all`), and no daemon sends either.
const SYSTEM_BUS: &[Call] = &[probe("recvmsg"), probe("geteuid")];

const WAYLAND: &[Call] = &[probe("sendmsg"), probe("recvmsg"), probe("ppoll")];

const SELECTION_RECEIVE: &[Call] = &[path(
    "pipe2",
    "wl-clipboard-rs receives each selection offer through a pipe (watch.rs Offer::receive, os_pipe::pipe)",
)];

const OVERLAY: &[Call] = &[
    path(
        "memfd_create",
        "client-toolkit's SlotPool backs the overlay's wl_shm buffers with memfd_create(ALLOW_SEALING|CLOEXEC) (shm/raw.rs)",
    ),
    path(
        "readlinkat",
        "fontdb canonicalizes each system font file (std::fs::canonicalize, realpath(3); readlink(3) is readlinkat)",
    ),
    path(
        "faccessat",
        "glibc's euidaccess(3) calls access(3) when the real and effective IDs match (access(3) is faccessat)",
    ),
    path(
        "geteuid",
        "glibc's euidaccess(3) compares the real and effective user IDs",
    ),
    path(
        "getgid",
        "glibc's euidaccess(3) compares the real and effective group IDs",
    ),
    path(
        "getegid",
        "glibc's euidaccess(3) compares the real and effective group IDs",
    ),
    path(
        "newfstatat",
        "stat(3) during overlay setup (font discovery, the keymap context)",
    ),
    path(
        "mkdirat",
        "cosmic-config's Config::new runs create_dir_all on each COSMIC theme config it opens (cosmic-config lib.rs), which makes mkdir (mkdirat) on the existing directory first (EEXIST); Landlock grants ~/.config/cosmic read-only, so nothing is created",
    ),
];

const MRU_STACK: &[Call] = &[probe("flock"), probe("lseek")];

const SQLITE: &[Call] = &[
    probe("pwrite64"),
    probe("pread64"),
    probe("fsync"),
    probe("unlinkat"),
    probe("geteuid"),
    probe("newfstatat"),
];

const PRIVATE_DIRS: &[Call] = &[
    probe("mkdirat"),
    probe("fchmod"),
    probe("fsync"),
    probe("geteuid"),
];

const ATOMIC_FILES: &[Call] = &[
    probe("fchmod"),
    probe("renameat"),
    probe("fsync"),
    probe("unlinkat"),
    probe("mkdirat"),
];

/// A call custody states it makes, beyond the runtime's.
const fn custody(name: &'static str) -> Call {
    path(
        name,
        "custody of a directory the daemon keeps and its files: the audit log's, the vaults', the operations' (sesame_platform_unix::v1::custody::SYSCALLS, counted on x86_64; each is a call of this architecture's)",
    )
}

/// What custody states it calls beyond the runtime's.
const CUSTODY: &[Call] = &[
    custody("newfstatat"),
    custody("lseek"),
    custody("fsync"),
    custody("fchmod"),
    custody("flock"),
    custody("mkdirat"),
    custody("renameat"),
    custody("renameat2"),
    custody("unlinkat"),
];

/// The authenticated audit log beyond custody: the connection to the
/// storage helper where it retains the checkpoints, and the copy of a log's
/// uncommitted tail to its recovery archive. The witness's connection to
/// the system journal and each entry sent on it are the runtime's `socket`,
/// `connect` and `write`.
const AUDIT_LOG: &[Call] = &[
    // HistoricalReader reads through a cloned descriptor without moving the append offset.
    probe("pread64"),
    path(
        "setsockopt",
        "the connection to the storage helper bounds each send and receive and sizes its send buffer (sesame_platform_linux::v1::seqpacket::connect)",
    ),
    path(
        "dup",
        "the recovery archive is made durable through a second descriptor of the directory in custody (sesame_profile::v1::audit::installed::InstalledCustody::writer, rustix::io::dup)",
    ),
    path(
        "copy_file_range",
        "recovery copies the log's bytes beyond the retained checkpoint to its archive, file to file (std::io::copy)",
    ),
    path(
        "sendfile",
        "std::io::copy falls back to sendfile where copy_file_range is refused for the pair of files",
    ),
];

/// The calls of `capability` beyond [`RUNTIME`].
#[must_use]
pub fn calls(capability: DaemonCapability) -> &'static [Call] {
    match capability {
        DaemonCapability::AuditLog => AUDIT_LOG,
        DaemonCapability::Custody => CUSTODY,
        DaemonCapability::BusClient => BUS_CLIENT,
        DaemonCapability::BusServer => BUS_SERVER,
        DaemonCapability::SystemBus => SYSTEM_BUS,
        DaemonCapability::Wayland => WAYLAND,
        DaemonCapability::SelectionReceive => SELECTION_RECEIVE,
        DaemonCapability::Overlay => OVERLAY,
        DaemonCapability::MruStack => MRU_STACK,
        DaemonCapability::Sqlite => SQLITE,
        DaemonCapability::PrivateDirs => PRIVATE_DIRS,
        DaemonCapability::AtomicFiles => ATOMIC_FILES,
        DaemonCapability::ConfigRead
        | DaemonCapability::ConfigWrite
        | DaemonCapability::Notify
        | DaemonCapability::SshAgent
        | DaemonCapability::Cache => &[],
    }
}
