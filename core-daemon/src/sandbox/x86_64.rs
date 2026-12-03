//! The `x86_64` system call table. glibc 2.39 makes the legacy calls this
//! architecture has (`access`, `readlink`, `mkdir`, `unlink`, `chmod`,
//! `epoll_wait`); the aarch64 table lists the `*at` and `p*` forms it makes
//! there instead.

use super::{Call, Capability, path, probe};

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
    // The tokio event loop and timers.
    probe("epoll_wait"),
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
        "returning from a signal handler: SIGTERM and SIGINT (shutdown), SIGHUP (daemon-profile's reload)",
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
        "core-memory maps each secure allocation (key material, SensitiveBytes) from memfd_secret(2) where the kernel offers it (alloc.rs)",
    ),
    path(
        "ftruncate",
        "core-memory sizes the secret memory file before mapping it (alloc.rs)",
    ),
    path(
        "mlock",
        "core-memory locks secure pages without memfd_secret; SQLCipher locks its private heap at the first database use",
    ),
    path(
        "munlock",
        "core-memory unlocks secure pages it locked; SQLCipher unlocks its private heap at exit",
    ),
    // Kernel and error-report paths.
    path(
        "clock_gettime",
        "the vDSO makes clock_gettime(2) when the clocksource has no vDSO mode (hpet, acpi_pm)",
    ),
    path(
        "getcwd",
        "backtrace capture of an error report (RUST_BACKTRACE) reads the working directory",
    ),
];

const BUS_SERVER: &[Call] = &[probe("bind"), probe("listen"), probe("accept4")];

const SYSTEM_BUS: &[Call] = &[probe("sendmsg"), probe("recvmsg"), probe("geteuid")];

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
        "readlink",
        "fontdb canonicalizes each system font file (std::fs::canonicalize, realpath(3))",
    ),
    path(
        "access",
        "glibc's euidaccess(3) calls access(2) when the real and effective IDs match",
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
        "mkdir",
        "cosmic-config's Config::new runs create_dir_all on each COSMIC theme config it opens (cosmic-config lib.rs), which makes mkdir on the existing directory first (EEXIST); Landlock grants ~/.config/cosmic read-only, so nothing is created",
    ),
];

const MRU_STACK: &[Call] = &[probe("flock"), probe("lseek")];

const SQLITE: &[Call] = &[
    probe("pwrite64"),
    probe("pread64"),
    probe("fsync"),
    probe("unlink"),
    probe("geteuid"),
    probe("newfstatat"),
];

const PRIVATE_DIRS: &[Call] = &[probe("mkdir"), probe("chmod"), probe("fsync")];

const ATOMIC_FILES: &[Call] = &[
    probe("fchmod"),
    probe("renameat"),
    probe("fsync"),
    probe("unlink"),
    probe("mkdir"),
];

const EVDEV: &[Call] = &[path(
    "ioctl",
    "evdev identifies each input device by ioctl (EVIOCGNAME, EVIOCGBIT, EVIOCGID)",
)];

/// The calls of `capability` beyond [`RUNTIME`].
#[must_use]
pub fn calls(capability: Capability) -> &'static [Call] {
    match capability {
        Capability::BusServer => BUS_SERVER,
        Capability::SystemBus => SYSTEM_BUS,
        Capability::Wayland => WAYLAND,
        Capability::SelectionReceive => SELECTION_RECEIVE,
        Capability::Overlay => OVERLAY,
        Capability::MruStack => MRU_STACK,
        Capability::Sqlite => SQLITE,
        Capability::PrivateDirs => PRIVATE_DIRS,
        Capability::AtomicFiles => ATOMIC_FILES,
        Capability::Evdev => EVDEV,
        Capability::BusClient
        | Capability::ConfigRead
        | Capability::ConfigWrite
        | Capability::Notify
        | Capability::SshAgent
        | Capability::Cache => &[],
    }
}
