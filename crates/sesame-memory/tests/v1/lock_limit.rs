//! Integration test: the locked-memory limit as secure allocations meet it.
//!
//! A resource limit is the process's, so the allocations that meet one run
//! in a process of their own: this test binary run again for the harness
//! below, as `guard_page_sigsegv.rs` does. The child sets its soft
//! `RLIMIT_MEMLOCK` to leave room for a few key-sized allocations and
//! allocates until one is refused.
//!
//! A kernel refuses a `memfd_secret` mapping beyond the limit as it is
//! mapped, with `EAGAIN`, or counts each page as it is first touched,
//! shows none of it in `/proc/<pid>/status`, and answers a write from user
//! mode to a page beyond the limit with `SIGBUS` (`mm/secretmem.c`).
//! Under either the child ends in one of two ways: it reports the refusal
//! and exits, or a signal kills it.

#[cfg(target_os = "linux")]
mod lock_limit_tests {
    use std::process::Command;

    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    use sesame_memory::v1::{
        LockAccounting, ProtectedAlloc, ProtectedAllocError, lock_accounting, locked_cost, usage,
    };

    /// The variable that makes a process the child that runs the harness.
    const HARNESS: &str = "__LOCK_LIMIT_HARNESS";

    /// The exit status of a child whose kernel has no `memfd_secret`.
    const NO_SECRET_MEMORY: i32 = 77;

    /// The key-sized allocations whose pages the child's limit is.
    const ROOM: usize = 8;

    /// The size of a key, the allocation the daemons make most.
    const KEY: usize = 32;

    #[expect(
        clippy::disallowed_methods,
        reason = "the test harness selector is a test-process input, not a location"
    )]
    fn is_harness() -> bool {
        std::env::var_os(HARNESS).is_some()
    }

    /// The allocation the limit has no room for is refused with an error
    /// that names what it needs, what is held and the limit, and the
    /// process lives: no signal ends it. What was held is room again once
    /// it is dropped.
    #[test]
    fn an_allocation_beyond_the_limit_is_refused_and_the_process_lives() {
        let exe = std::env::current_exe().expect("this test binary");
        let output = Command::new(exe)
            .args([
                "--exact",
                "v1::lock_limit_tests::harness",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(HARNESS, "1")
            .output()
            .expect("the test binary runs again");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.code() == Some(NO_SECRET_MEMORY) {
            eprintln!("this kernel has no memfd_secret: nothing is shown");
            return;
        }
        assert!(output.status.success(), "{}:\n{said}", output.status);
        assert!(
            said.contains("refused: the locked-memory limit has no room"),
            "{said}"
        );
    }

    /// The child: runs only when [`HARNESS`] is set.
    #[test]
    fn harness() {
        if !is_harness() {
            return;
        }
        let each = locked_cost(KEY);
        let hard = getrlimit(Resource::Memlock).maximum;
        // A process that has not initialized secure memory, as the command
        // line is: a refusal names the limit the process has then.
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(0),
                maximum: hard,
            },
        )
        .expect("a process sets its soft limit within its hard limit");
        match ProtectedAlloc::new(KEY) {
            Err(ProtectedAllocError::LockLimit {
                needed,
                held: 0,
                limit: Some(0),
            }) if needed == each => {}
            Ok(fallback) if !fallback.is_secret_mem() => std::process::exit(NO_SECRET_MEMORY),
            other => panic!("under a limit of zero, uninitialized: {other:?}"),
        }
        // Linux 7.2 counts the secret pages of every process of the user
        // against the limit of the process that touches one, so the limit
        // that leaves this process room is above what the others hold. It
        // is found in steps of ROOM pages: the first that one allocation
        // fits under leaves room for one to ROOM of them.
        let mut steps = 1;
        let limit = loop {
            let limit = u64::try_from(steps * ROOM * each).expect("a limit fits in u64");
            setrlimit(
                Resource::Memlock,
                Rlimit {
                    current: Some(limit),
                    maximum: hard,
                },
            )
            .expect("a process sets its soft limit within its hard limit");
            match ProtectedAlloc::new(1) {
                Ok(probe) if probe.is_secret_mem() => break limit,
                Ok(_) => std::process::exit(NO_SECRET_MEMORY),
                Err(ProtectedAllocError::LockLimit { .. }) => steps += 1,
                Err(other) => panic!("the probe allocation failed: {other}"),
            }
        };
        eprintln!("limit: {limit} bytes, found in {steps} steps of {ROOM} pages");

        // The limit is read as secure memory is initialized.
        sesame_memory::v1::init();
        assert_eq!(
            each,
            rustix::param::page_size(),
            "a key holds its one page of data"
        );
        let accounting = lock_accounting();
        assert_ne!(
            accounting,
            LockAccounting::Fallback,
            "memfd_secret backs the probe"
        );
        eprintln!("accounting: {accounting:?}");
        assert_eq!(usage().allocations, 0);

        let mut kept = Vec::new();
        let refused = loop {
            match ProtectedAlloc::new(KEY) {
                Ok(allocation) => kept.push(allocation),
                Err(refused) => break refused,
            }
            assert!(kept.len() <= ROOM, "the limit has room for {ROOM}");
        };
        let counted = usage();
        eprintln!(
            "allocations: {}; each: {each} bytes; counted: {counted:?}; limit: {limit} bytes; \
             refused: {refused}",
            kept.len()
        );

        assert!(!kept.is_empty(), "the limit has room for some");
        assert_eq!(counted.allocations, kept.len());
        assert_eq!(counted.locked_bytes, kept.len() * each);
        assert!(
            matches!(
                refused,
                ProtectedAllocError::LockLimit { needed, held, limit: Some(read) }
                    if needed == each && held == kept.len() * each && read == limit
            ),
            "{refused:?}"
        );
        // Every allocation made is whole: written and read back.
        for (index, allocation) in kept.iter_mut().enumerate() {
            let fill = u8::try_from(index).expect("a few allocations");
            allocation.as_bytes_mut().fill(fill);
            assert_eq!(allocation.as_bytes(), [fill; KEY]);
        }

        let most = kept.len();
        drop(kept);
        let after = usage();
        assert_eq!((after.allocations, after.locked_bytes), (0, 0));
        assert_eq!(after.peak_locked_bytes, most * each);
        // What was held is room again.
        let again: Vec<ProtectedAlloc> = (0..most)
            .map(|_| ProtectedAlloc::new(KEY).expect("room that was let go is room again"))
            .collect();
        assert_eq!(usage().allocations, again.len());
    }
}
