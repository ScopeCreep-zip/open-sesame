//! Guarded argument and environment tables for Unix process execution.

use std::collections::TryReserveError;
use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::process::Command;
use zeroize::Zeroizing;

type Pair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Keep reservation failures inline: allocating a boxed I/O payload can
/// abort while reporting the original refusal.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("execution table allocation failed")]
    Allocation(#[from] TryReserveError),
    #[error("invalid execution table")]
    Invalid,
    #[error("process setup or execution failed")]
    System(#[from] io::Error),
}

impl ExecutionError {
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Allocation(_) => io::ErrorKind::OutOfMemory,
            Self::Invalid => io::ErrorKind::InvalidInput,
            Self::System(error) => error.kind(),
        }
    }
}

/// The snapshot lives only until the final environment has been assembled.
struct Inherited(Vec<Pair>);

impl Inherited {
    /// # Errors
    /// A reservation failed. Drain the snapshot even on failure so that every
    /// copy passes through a wipe guard.
    #[expect(
        clippy::disallowed_methods,
        reason = "inherit the live environment for exec"
    )]
    fn capture() -> Result<Self, TryReserveError> {
        Self::collect(std::env::vars_os(), Vec::try_reserve)
    }

    fn collect(
        snapshot: impl Iterator<Item = (OsString, OsString)>,
        mut reserve: impl FnMut(&mut Vec<Pair>, usize) -> Result<(), std::collections::TryReserveError>,
    ) -> Result<Self, std::collections::TryReserveError> {
        let mut entries = Vec::new();
        let mut capacity = Ok(());
        for (name, value) in snapshot {
            let pair = (
                Zeroizing::new(name.into_vec()),
                Zeroizing::new(value.into_vec()),
            );
            if capacity.is_ok() {
                capacity = reserve(&mut entries, 1);
                if capacity.is_ok() {
                    entries.push(pair);
                }
            }
        }
        capacity.map(|()| Self(entries))
    }

    fn entries(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.0
            .iter()
            .map(|(name, value)| (OsStr::from_bytes(name), OsStr::from_bytes(value)))
    }
}

/// The pointers reference only the immutable allocation in this owner.
/// Moving the owner never moves the allocation.
pub struct Strings {
    bytes: Vec<u8>,
    pointers: Vec<*const libc::c_char>,
}

// SAFETY: The table owns all pointees when transferred. Only the child
// temporarily substitutes a live script path under exclusive access.
#[expect(
    unsafe_code,
    reason = "move an owned immutable exec table into Command"
)]
unsafe impl Send for Strings {}
// SAFETY: All access is read-only, including through the pointers passed
// to exec. The final borrow ends before the owner wipes its storage.
#[expect(unsafe_code, reason = "Command requires a Sync pre-exec closure")]
unsafe impl Sync for Strings {}

impl Strings {
    fn new<'a, const N: usize>(
        fields: impl Iterator<Item = [&'a [u8]; N]> + Clone,
    ) -> Result<Self, ExecutionError> {
        fn width(parts: &[&[u8]]) -> Result<usize, ExecutionError> {
            parts.iter().try_fold(1_usize, |size, part| {
                size.checked_add(part.len()).ok_or(ExecutionError::Invalid)
            })
        }
        let mut count = 1_usize;
        let mut size = 0_usize;
        for field in fields.clone() {
            count = count.checked_add(1).ok_or(ExecutionError::Invalid)?;
            size = size
                .checked_add(width(&field)?)
                .ok_or(ExecutionError::Invalid)?;
        }
        let mut table = Self {
            bytes: Vec::new(),
            pointers: Vec::new(),
        };
        table.bytes.try_reserve_exact(size)?;
        table.pointers.try_reserve_exact(count)?;
        table.bytes.resize(size, 0);
        let mut remaining = table.bytes.as_mut_slice();
        for field in fields {
            if table.pointers.len() == count - 1 {
                return Err(ExecutionError::Invalid);
            }
            let (output, rest) = remaining
                .split_at_mut_checked(width(&field)?)
                .ok_or(ExecutionError::Invalid)?;
            remaining = rest;
            let mut destination = &mut *output;
            for part in field {
                let (prefix, tail) = destination.split_at_mut(part.len());
                prefix.copy_from_slice(part);
                destination = tail;
            }
            // Validate each emitted field independently. A second-pass NUL
            // cannot supply the delimiter of a missing subsequent field.
            let string = CStr::from_bytes_with_nul(output).map_err(|_| ExecutionError::Invalid)?;
            table.pointers.push(string.as_ptr());
        }
        if !remaining.is_empty() || table.pointers.len() != count - 1 {
            return Err(ExecutionError::Invalid);
        }
        table.pointers.push(std::ptr::null());
        Ok(table)
    }

    /// # Errors
    /// Empty argument list, embedded NUL or allocation failure.
    pub fn arguments<T: AsRef<OsStr>>(args: &[T]) -> Result<Self, ExecutionError> {
        if args.is_empty() {
            return Err(ExecutionError::Invalid);
        }
        Self::new(args.iter().map(|arg| [arg.as_ref().as_bytes()]))
    }

    /// Null-terminated table, valid only while this owner lives.
    #[must_use]
    pub fn as_ptr(&self) -> *const *const libc::c_char {
        self.pointers.as_ptr()
    }
}

impl Drop for Strings {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        {
            assert!(self.bytes.iter().all(|byte| *byte == 0));
            WIPED.with(|count| count.set(count.get() + 1));
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A complete guarded environment. Lookup and execution use the same bytes.
pub struct Environment(Strings);

type Variable<'a> = (&'a OsStr, Option<&'a OsStr>);
type Field<'a> = (u8, usize, Variable<'a>);

impl Environment {
    /// Keep the first inherited occurrence, then apply changes and overrides.
    /// Each explicit layer must name a variable at most once.
    ///
    /// # Errors
    /// Invalid fields, repeated names or a failed reservation.
    pub fn prepare<'a, 'b>(
        remove: impl Fn(&OsStr) -> bool,
        changes: impl Iterator<Item = (&'a OsStr, Option<&'a OsStr>)>,
        overrides: impl Iterator<Item = (&'b OsStr, &'b OsStr)>,
    ) -> Result<Self, ExecutionError> {
        let inherited = Inherited::capture()?;
        let base = inherited
            .entries()
            .filter(|(name, _)| !remove(name))
            .map(|(name, value)| (name, Some(value)));
        Self::merge(base, changes, overrides, Vec::try_reserve)
    }

    fn merge<'a, 'b: 'a, 'c: 'a>(
        base: impl Iterator<Item = Variable<'a>>,
        changes: impl Iterator<Item = Variable<'b>>,
        overrides: impl Iterator<Item = (&'c OsStr, &'c OsStr)>,
        mut reserve: impl FnMut(&mut Vec<Field<'a>>, usize) -> Result<(), TryReserveError>,
    ) -> Result<Self, ExecutionError> {
        let mut fields = Vec::new();
        for (layer, (name, value)) in base
            .map(|pair| (0, pair))
            .chain(changes.map(|pair| -> (u8, Variable<'a>) { (1, pair) }))
            .chain(overrides.map(|(k, v)| -> (u8, Variable<'a>) { (2, (k, Some(v))) }))
        {
            if name.is_empty()
                || name.as_bytes().iter().any(|b| matches!(*b, 0 | b'='))
                || value.is_some_and(|v| v.as_bytes().contains(&0))
            {
                return Err(ExecutionError::Invalid);
            }
            reserve(&mut fields, 1)?;
            fields.push((layer, fields.len(), (name, value)));
        }
        // Preserve getenv's first match without allocating stable-sort scratch.
        fields.sort_unstable_by_key(|&(layer, index, (name, _))| {
            (name, std::cmp::Reverse(layer), index)
        });
        for [(a, _, (left, _)), (b, _, (right, _))] in fields.array_windows() {
            if *a != 0 && a == b && left == right {
                return Err(ExecutionError::Invalid);
            }
        }
        fields.dedup_by_key(|(_, _, (name, _))| *name);
        Strings::new(fields.iter().filter_map(|&(_, _, (name, value))| {
            value.map(|value| [name.as_bytes(), b"=", value.as_bytes()])
        }))
        .map(Self)
    }

    /// PATH after removal and overrides, including an explicitly empty value.
    #[must_use]
    pub fn path(&self) -> Option<&OsStr> {
        self.0
            .bytes
            .split(|&b| b == 0)
            .find_map(|field| field.strip_prefix(b"PATH=").map(OsStr::from_bytes))
    }

    /// Null-terminated environment for a native replacement.
    #[must_use]
    pub fn as_ptr(&self) -> *const *const libc::c_char {
        self.0.as_ptr()
    }
}

// Linux and Darwin both limit a single filename to 255 bytes. Explicit
// paths go directly to execve and are not subject to the basename check.
const NAME_MAX: usize = 255;

fn candidate(
    directory: &[u8],
    program: &[u8],
    reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), TryReserveError>,
) -> Result<Zeroizing<Vec<u8>>, ExecutionError> {
    let size = directory
        .len()
        .checked_add(program.len())
        .and_then(|n| n.checked_add(2))
        .ok_or(ExecutionError::Invalid)?;
    let mut bytes = Zeroizing::new(Vec::new());
    reserve(&mut bytes, size)?;
    bytes.extend_from_slice(directory);
    if !directory.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(program);
    bytes.push(0);
    CStr::from_bytes_with_nul(&bytes).map_err(|_| ExecutionError::Invalid)?;
    Ok(bytes)
}

struct Invocation {
    candidates: Vec<Zeroizing<Vec<u8>>>,
    arguments: Strings,
    environment: Environment,
}

impl Invocation {
    #[expect(
        unsafe_code,
        reason = "execve borrows both guarded tables without allocation"
    )]
    fn execute(&mut self) -> io::Result<()> {
        let mut failure = libc::ENOENT;
        for candidate in &self.candidates {
            // SAFETY: argv starts after the reserved shell slot. The path
            // and both terminated tables remain live until exec or failure.
            unsafe {
                libc::execve(
                    candidate.as_ptr().cast(),
                    self.arguments.as_ptr().add(1),
                    self.environment.as_ptr(),
                );
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ENOEXEC) => {
                    // An executable text file without an interpreter runs
                    // as /bin/sh FILE ARGS, retaining the caller's arguments.
                    let [_, program, ..] = self.arguments.pointers.as_mut_slice() else {
                        return Err(error);
                    };
                    let original = std::mem::replace(program, candidate.as_ptr().cast());
                    // SAFETY: candidate is live and this table now starts
                    // with the shell, the script name, then the original tail.
                    unsafe {
                        libc::execve(
                            c"/bin/sh".as_ptr(),
                            self.arguments.as_ptr(),
                            self.environment.as_ptr(),
                        );
                    }
                    let error = io::Error::last_os_error();
                    if let [_, program, ..] = self.arguments.pointers.as_mut_slice() {
                        *program = original;
                    }
                    return Err(error);
                }
                Some(libc::EACCES) => failure = libc::EACCES,
                Some(
                    libc::ENOENT | libc::ENOTDIR | libc::ESTALE | libc::ENODEV | libc::ETIMEDOUT,
                ) => {}
                _ => return Err(error),
            }
        }
        Err(io::Error::from_raw_os_error(failure))
    }
}

/// A single spawn attempt. Dropping the command releases its guarded tables
/// before the child is returned or waited on.
///
/// ```compile_fail,E0382
/// use sesame_platform_unix::v1::execution::Prepared;
/// fn twice(command: Prepared) {
///     let _ = command.spawn();
///     let _ = command.spawn();
/// }
/// ```
pub struct Prepared(Command);

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared").finish_non_exhaustive()
    }
}

impl Prepared {
    /// # Errors
    /// Returns the child setup or execution failure.
    pub fn spawn(mut self) -> io::Result<std::process::Child> {
        self.0.spawn()
    }

    /// # Errors
    /// Returns the spawn or wait failure.
    pub fn status(self) -> io::Result<std::process::ExitStatus> {
        self.spawn()?.wait()
    }
}

/// Exit notification and the unique right to reap the child it describes.
/// Dropping this owner never signals the child.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct ChildExit {
    descriptor: std::os::fd::OwnedFd,
    child: std::process::Child,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::fmt::Debug for ChildExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildExit")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::os::fd::AsRawFd for ChildExit {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.descriptor.as_raw_fd()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::os::fd::AsFd for ChildExit {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ChildExit {
    /// Register while the unreaped child still owns its PID. Close any piped
    /// stdin first so a child waiting for EOF can finish. Take `child.stdin`
    /// before calling if the caller still needs to write to it.
    ///
    /// ```
    /// use sesame_platform_unix::v1::execution::ChildExit;
    /// use std::ops::ControlFlow;
    /// use std::process::{Command, Stdio};
    /// use rustix::event::{PollFd, PollFlags, Timespec, poll};
    /// let child = Command::new("sh").args(["-c", "! read line"])
    ///     .stdin(Stdio::piped()).spawn()?;
    /// let status = match ChildExit::watch(child)? {
    ///     ControlFlow::Break(status) => status,
    ///     ControlFlow::Continue(mut exit) => {
    ///         let timeout = Timespec { tv_sec: 5, tv_nsec: 0 };
    ///         assert_eq!(poll(&mut [PollFd::new(&exit, PollFlags::IN)], Some(&timeout))?, 1);
    ///         exit.try_reap()?.expect("stdin closed")
    ///     }
    /// };
    /// assert!(status.success());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// # Errors
    /// Returns registration failure if the child has no available status.
    pub fn watch(
        mut child: std::process::Child,
    ) -> io::Result<std::ops::ControlFlow<std::process::ExitStatus, Self>> {
        use std::ops::ControlFlow;
        drop(child.stdin.take());
        let registration = Self::register(rustix::process::Pid::from_child(&child));
        // NOTE_EXIT reports only exits after attachment. Probe *after* the
        // change, including when the process disappeared during registration.
        if (cfg!(target_os = "macos") || registration.is_err())
            && let Some(status) = child.try_wait()?
        {
            return Ok(ControlFlow::Break(status));
        }
        Ok(ControlFlow::Continue(Self {
            descriptor: registration?,
            child,
        }))
    }

    #[cfg(target_os = "linux")]
    fn register(pid: rustix::process::Pid) -> io::Result<std::os::fd::OwnedFd> {
        use rustix::process::{PidfdFlags, pidfd_open};
        Ok(pidfd_open(pid, PidfdFlags::NONBLOCK)?)
    }

    #[cfg(target_os = "macos")]
    #[expect(
        unsafe_code,
        reason = "register a process filter on the private exit queue"
    )]
    fn register(pid: rustix::process::Pid) -> io::Result<std::os::fd::OwnedFd> {
        use rustix::event::kqueue::{
            Event, EventFilter, EventFlags, ProcessEvents, kevent, kqueue,
        };
        let queue = kqueue()?;
        rustix::io::fcntl_setfd(&queue, rustix::io::FdFlags::CLOEXEC)?;
        let exit = Event::new(
            EventFilter::Proc {
                pid,
                flags: ProcessEvents::EXIT,
            },
            EventFlags::ADD | EventFlags::ONESHOT,
            std::ptr::null_mut(),
        );
        // SAFETY: the change references only the unreaped child's PID, no
        // borrowed descriptor or user pointer. No event is consumed here.
        unsafe {
            kevent(&queue, &[exit], &mut [exit; 0][..], None)?;
        }
        Ok(queue)
    }

    /// Try to collect status without blocking. On `None`, clear the readiness
    /// hint and wait again. Stop using the handle after the first status.
    ///
    /// # Errors
    /// Returns the operating system's wait error.
    pub fn try_reap(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        #[cfg(target_os = "macos")]
        {
            self.child.try_wait()
        }

        #[cfg(target_os = "linux")]
        {
            use rustix::process::{WaitId, WaitIdOptions, waitid};
            use std::os::fd::AsFd;
            use std::os::unix::process::ExitStatusExt;
            let status = rustix::io::retry_on_intr(|| {
                waitid(
                    WaitId::PidFd(self.as_fd()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
                )
            });
            let info = match status {
                Ok(Some(info)) => info,
                Ok(None) | Err(rustix::io::Errno::AGAIN) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            // waitid separates the code and signal; ExitStatus expects the
            // waitpid layout, including bit 7 for a core dump.
            let raw = if let Some(code) = info.exit_status() {
                i32::from(u8::try_from(code).map_err(|_| io::ErrorKind::InvalidData)?) << 8
            } else {
                let signal = info
                    .terminating_signal()
                    .ok_or(io::ErrorKind::InvalidData)?;
                signal | if info.dumped() { 0x80 } else { 0 }
            };
            Ok(Some(std::process::ExitStatus::from_raw(raw)))
        }
    }
}

/// Prepare a command with inherited variables, explicit changes and final
/// private overrides. Check the original program and arguments before
/// `Command` can substitute a placeholder for a string containing NUL.
/// Search the composed child's `PATH`,
/// skipping directories that cannot fit a terminating NUL within `PATH_MAX`.
///
/// # Errors
/// Invalid names or strings, an overlong basename, or insufficient storage
/// for the execution tables.
#[expect(
    unsafe_code,
    reason = "install the allocation-free child execve callback"
)]
pub fn prepare<'a, 'b>(
    program: &OsStr,
    arguments: &[impl AsRef<OsStr>],
    directory: Option<&std::path::Path>,
    changes: impl Iterator<Item = (&'b OsStr, Option<&'b OsStr>)>,
    overrides: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Prepared, ExecutionError> {
    if program.as_bytes().contains(&0)
        || arguments
            .iter()
            .any(|arg| arg.as_ref().as_bytes().contains(&0))
        || directory.is_some_and(|path| path.as_os_str().as_bytes().contains(&0))
    {
        return Err(ExecutionError::Invalid);
    }
    let search = !program.is_empty() && !program.as_bytes().contains(&b'/');
    if search && program.len() > NAME_MAX {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG).into());
    }
    let environment = Environment::prepare(
        |_| false,
        changes,
        overrides.map(|(name, value)| (OsStr::new(name), OsStr::from_bytes(value))),
    )?;
    let mut candidates = Vec::new();
    let mut add = |directory: &[u8]| -> Result<(), ExecutionError> {
        candidates.try_reserve(1)?;
        candidates.push(candidate(
            directory,
            program.as_bytes(),
            Vec::try_reserve_exact,
        )?);
        Ok(())
    };
    if search {
        let limit = usize::try_from(libc::PATH_MAX).map_err(|_| ExecutionError::Invalid)?;
        let path = environment.path().unwrap_or(OsStr::new("/bin:/usr/bin"));
        for directory in path.as_bytes().split(|&b| b == b':') {
            if directory.len() < limit {
                add(directory)?;
            }
        }
    } else {
        add(b"")?;
    }
    let args = [OsStr::new("/bin/sh"), program]
        .into_iter()
        .chain(arguments.iter().map(AsRef::as_ref));
    let mut invocation = Invocation {
        candidates,
        arguments: Strings::new(args.map(|arg| [arg.as_bytes()]))?,
        environment,
    };
    // Never ask std to build a second environment from the live snapshot.
    let mut command = Command::new(program);
    command.env_clear();
    if let Some(path) = directory {
        command.current_dir(path);
    }
    // SAFETY: all allocation, environment access and validation precede
    // fork. The callback only uses prepared storage, calls execve and
    // reports errno. It cannot fall through to an unprotected invocation.
    unsafe { command.pre_exec(move || invocation.execute()) };
    Ok(Prepared(command))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandonment_and_spawn_failure_wipe_before_returning_to_the_caller() {
        let prepare_missing = || {
            prepare(
                OsStr::new("/nonexistent/sesame-guard-test"),
                &[] as &[&str],
                None,
                std::iter::empty(),
                std::iter::once(("V", &b"private"[..])),
            )
            .unwrap()
        };
        let count = || WIPED.with(std::cell::Cell::get);
        let before = count();
        let abandoned = prepare_missing();
        assert_eq!(count(), before);
        drop(abandoned);
        assert_eq!(count(), before + 2);
        let error = prepare_missing().spawn().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(count(), before + 4);
    }

    #[test]
    fn nul_is_refused_before_tables_or_private_overrides_are_acquired() {
        let before = WIPED.with(std::cell::Cell::get);
        for (program, argument, directory) in [
            ("sh\0suffix", "valid", "."),
            ("/bin/sh", "invalid\0argument", "."),
            ("sh", "valid", "dir\0suffix"),
        ] {
            let error = prepare(
                OsStr::new(program),
                &["-c", "exit 0", argument],
                Some(std::path::Path::new(directory)),
                std::iter::empty(),
                std::iter::from_fn(|| panic!("read private overrides before validation")),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(WIPED.with(std::cell::Cell::get), before);
        }
    }

    #[test]
    fn a_changed_second_pass_wipes_the_partial_table() {
        let pass = std::cell::Cell::new(0);
        let fields = ["first", "second"].into_iter().map(|s| {
            pass.set(pass.get() + 1);
            if pass.get() == 4 {
                [b"longer than measured".as_slice()]
            } else {
                [s.as_bytes()]
            }
        });
        let before = WIPED.with(std::cell::Cell::get);
        assert!(matches!(Strings::new(fields), Err(ExecutionError::Invalid)));
        assert_eq!(pass.get(), 4);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
    }

    #[test]
    fn a_shorter_second_pass_with_the_same_byte_length_is_refused() {
        for replacement in [b"abc", b"a\0b"] {
            let index = std::cell::Cell::new(0);
            let fields = (0..2).filter_map(|_| {
                index.set(index.get() + 1);
                match index.get() {
                    1 | 2 => Some([b"a".as_slice()]),
                    3 => Some([replacement.as_slice()]),
                    _ => None,
                }
            });
            let before = WIPED.with(std::cell::Cell::get);
            assert!(matches!(Strings::new(fields), Err(ExecutionError::Invalid)));
            assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
        }
    }

    #[test]
    fn inheritance_moves_non_utf8_storage_and_drains_a_refused_snapshot() {
        let name = OsString::from_vec(vec![0xfe]);
        let value = OsString::from_vec(vec![0xff, b'=']);
        let addresses = (name.as_bytes().as_ptr(), value.as_bytes().as_ptr());
        let inherited = Inherited::collect([(name, value)].into_iter(), Vec::try_reserve).unwrap();
        let (name, value) = inherited.entries().next().unwrap();
        assert_eq!(
            (name.as_bytes().as_ptr(), value.as_bytes().as_ptr()),
            addresses
        );
        let mut drained = 0;
        let snapshot = (0..3).map(|_| {
            drained += 1;
            ("K".into(), "private".into())
        });
        let mut attempts = 0;
        let result = Inherited::collect(snapshot.filter(|_| true), |storage, additional| {
            attempts += 1;
            storage.try_reserve(if attempts == 1 {
                additional
            } else {
                usize::MAX
            })
        });
        assert_eq!(attempts, 2);
        assert_eq!(drained, 3);
        assert!(result.is_err());
    }

    #[test]
    fn execution_strings_keep_empty_fields_and_reject_embedded_terminators() {
        let strings = Strings::arguments(&["", "abc", ""]).unwrap();
        assert_eq!(&strings.bytes[..], b"\0abc\0\0");
        assert_eq!(strings.pointers.len(), 4);
        assert!(strings.pointers[3].is_null());
        assert!(Strings::arguments::<&str>(&[]).is_err());
        assert!(Strings::arguments(&["secret\0suffix"]).is_err());
        for key in ["", "BAD=NAME"] {
            assert!(
                prepare(
                    OsStr::new("sh"),
                    &["-c", "exit 0"],
                    None,
                    std::iter::empty(),
                    std::iter::once((key, &b"private"[..])),
                )
                .is_err()
            );
        }
    }

    fn script_failure(script: &std::path::Path, error: &io::Error) -> String {
        use std::os::unix::fs::MetadataExt;
        let report = format!(
            "execute script {script:?} (test pid={}): {error:?}",
            std::process::id()
        );
        let metadata = match script.metadata() {
            Ok(metadata) => metadata,
            Err(e) => return format!("{report}; stat failed: {e}"),
        };
        let identity = (metadata.dev(), metadata.ino());
        let mut report = format!(
            "{report}; dev={} ino={} mode={:#o}",
            identity.0,
            identity.1,
            metadata.mode()
        );
        if error.raw_os_error() == Some(libc::ETXTBSY) {
            report.push_str("; ETXTBSY: check for a writer inherited across fork before exec");
            #[cfg(target_os = "linux")]
            report.push_str(&writer_snapshot(identity));
        }
        report
    }

    // Only inspect access flags for this inode. Never print argv, the
    // environment, or the targets of unrelated descriptors.
    #[cfg(target_os = "linux")]
    fn writer_snapshot(identity: (u64, u64)) -> String {
        use std::fs;
        use std::os::unix::fs::MetadataExt;
        let processes = match fs::read_dir("/proc") {
            Ok(entries) => entries,
            Err(e) => return format!("; cannot inspect writers: /proc: {e}"),
        };
        let mut writers = Vec::new();
        let mut missed = std::collections::BTreeMap::new();
        let mut record = |error: io::Error| {
            *missed.entry(error.kind()).or_insert(0_usize) += 1;
        };
        for entry in processes {
            let process = match entry {
                Ok(process) => process,
                Err(e) => {
                    record(e);
                    continue;
                }
            };
            let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let root = process.path();
            let descriptors = match fs::read_dir(root.join("fd")) {
                Ok(entries) => entries,
                Err(e) => {
                    record(e);
                    continue;
                }
            };
            for entry in descriptors {
                let inspect = || -> io::Result<Option<String>> {
                    let descriptor = entry?;
                    let matches = || -> io::Result<bool> {
                        let stat = fs::metadata(descriptor.path())?;
                        Ok((stat.dev(), stat.ino()) == identity)
                    };
                    if !matches()? {
                        return Ok(None);
                    }
                    let fd = descriptor.file_name();
                    let info = fs::read_to_string(root.join("fdinfo").join(&fd))?;
                    let flags = info
                        .lines()
                        .find_map(|line| line.strip_prefix("flags:"))
                        .and_then(|s| i32::from_str_radix(s.trim(), 8).ok())
                        .ok_or(io::ErrorKind::InvalidData)?;
                    let access = match flags & libc::O_ACCMODE {
                        libc::O_WRONLY => "write-only",
                        libc::O_RDWR => "read-write",
                        _ => return Ok(None),
                    };
                    let comm = fs::read_to_string(root.join("comm"));
                    if !matches()? {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                    Ok(Some(format!(
                        "pid={pid} fd={} access={access} flags={flags:#o} comm={:?}",
                        fd.display(),
                        comm.as_deref().map(str::trim_end)
                    )))
                };
                match inspect() {
                    Ok(Some(writer)) => writers.push(writer),
                    Ok(None) => {}
                    Err(e) => record(e),
                }
            }
        }
        if writers.is_empty() {
            writers.push(
                "no visible writer at inspection time; it may have closed or be inaccessible"
                    .into(),
            );
        }
        format!(
            "; /proc snapshot: {}; inspection errors by kind: {missed:?}",
            writers.join("; ")
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_script_reports_the_writer_and_excludes_readers() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("busy-script");
        let writer = std::fs::File::create(&script).unwrap();
        writer
            .set_permissions(std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let reader = std::fs::File::open(&script).unwrap();
        let command = prepare(
            OsStr::new("busy-script"),
            &[] as &[&str],
            Some(root.path()),
            std::iter::once((OsStr::new("PATH"), Some(OsStr::new("missing:.")))),
            std::iter::empty(),
        )
        .unwrap();
        let error = command.status().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ETXTBSY));
        let report = script_failure(&script, &error);
        let pid = std::process::id();
        assert!(
            report.contains(&format!(
                "pid={pid} fd={} access=write-only",
                writer.as_raw_fd()
            )),
            "{report}"
        );
        assert!(
            !report.contains(&format!("pid={pid} fd={} ", reader.as_raw_fd())),
            "{report}"
        );
    }

    #[test]
    fn guarded_environment_survives_path_search_and_script_execution() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("test-script");
        // Open the script for writing only in a separate process. A parallel
        // fork in the test harness could otherwise inherit the writer and
        // cause ETXTBSY even after the writing thread closes its descriptor.
        let writer = Command::new("/bin/sh")
            .args(["-c", r#"printf '%s\n' "$1" > "$2""#, "write-script"])
            .arg(r#"test "$V:$1:${REMOVED-unset}" = 'a=b:two words:unset'"#)
            .arg(&script)
            .status()
            .unwrap_or_else(|e| panic!("start /bin/sh to write {script:?}: {e}"));
        assert!(writer.success(), "write {script:?}: {writer}");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod 0755 {script:?}: {e}"));
        let command = prepare(
            OsStr::new("test-script"),
            &["two words"],
            Some(root.path()),
            [
                (OsStr::new("PATH"), Some(OsStr::new("missing:."))),
                (OsStr::new("V"), Some(OsStr::new("public"))),
                (OsStr::new("REMOVED"), None),
            ]
            .into_iter(),
            std::iter::once(("V", &b"a=b"[..])),
        )
        .unwrap();
        assert!(!format!("{command:?}").contains("a=b"));
        let status = command
            .status()
            .unwrap_or_else(|e| panic!("{}", script_failure(&script, &e)));
        assert!(
            status.success(),
            "guarded script {script:?} exited with {status}; check argument and environment overrides"
        );
    }

    #[test]
    fn overlong_path_entries_are_skipped_before_a_valid_program() {
        let limit = usize::try_from(libc::PATH_MAX).unwrap();
        for length in [limit, limit + 1] {
            let path = format!("{}:/bin", "x".repeat(length));
            let status = prepare(
                OsStr::new("sh"),
                &["-c", "exit 7"],
                None,
                std::iter::once((OsStr::new("PATH"), Some(OsStr::new(&path)))),
                std::iter::empty(),
            )
            .unwrap()
            .status()
            .unwrap();
            assert_eq!(status.code(), Some(7));
        }
    }

    #[test]
    fn an_overlong_basename_is_refused_before_search() {
        let check = |program: &str| {
            prepare(
                OsStr::new(program),
                &[] as &[&str],
                None,
                std::iter::once((OsStr::new("PATH"), Some(OsStr::new("/bin")))),
                std::iter::empty(),
            )
        };
        let Err(ExecutionError::System(error)) = check(&"x".repeat(256)) else {
            panic!("expected a native name length refusal before spawn")
        };
        assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG));
        for program in ["x".repeat(255), format!("./{}", "x".repeat(255))] {
            assert!(check(&program).is_ok());
        }
    }

    #[test]
    fn environment_and_candidate_refusals_keep_the_reservation_cause() {
        let pair = (OsStr::new("V"), Some(OsStr::new("private")));
        let rejected = Environment::merge(
            std::iter::once(pair),
            std::iter::empty(),
            std::iter::empty(),
            |entries, _| entries.try_reserve(usize::MAX),
        );
        let path = candidate(b"dir", b"sh", |bytes, _| bytes.try_reserve(usize::MAX));
        for error in [rejected.err().unwrap(), path.unwrap_err()] {
            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            assert!(
                std::error::Error::source(&error)
                    .unwrap()
                    .is::<TryReserveError>()
            );
            assert_eq!(error.to_string(), "execution table allocation failed");
            assert!(!error.to_string().contains("private"));
        }
    }

    fn prepared_child() -> Prepared {
        prepare(
            OsStr::new("/bin/sh"),
            &["-c", "exit 0"],
            None,
            std::iter::empty(),
            std::iter::once(("V", &b"private"[..])),
        )
        .unwrap()
    }

    #[test]
    fn successful_spawns_release_tables_before_wait() {
        let before = WIPED.with(std::cell::Cell::get);
        let mut child = prepared_child().spawn().unwrap();
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 2);
        assert!(child.wait().unwrap().success());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn readable(exit: &ChildExit, seconds: i64) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let mut descriptors = [PollFd::new(exit, PollFlags::IN)];
        let limit = Timespec {
            tv_sec: seconds,
            tv_nsec: 0,
        };
        if poll(&mut descriptors, Some(&limit)).unwrap() == 0 {
            return false;
        }
        assert!(descriptors[0].revents().contains(PollFlags::IN));
        true
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exit_readiness_belongs_to_the_unreaped_child() {
        use std::ops::ControlFlow;
        use std::process::Stdio;
        let mut process = Command::new("sh")
            .args(["-c", "read line; exit 7"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let input = process.stdin.take().unwrap();
        let ControlFlow::Continue(mut exit) = ChildExit::watch(process).unwrap() else {
            panic!("child exited before input closed")
        };
        assert!(!readable(&exit, 0));
        // Bound a regression to a blocking wait even when stdin stays open.
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let status = exit.try_reap();
            send.send((exit, status)).unwrap();
        });
        let (mut exit, status) = receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        worker.join().unwrap();
        assert_eq!(status.unwrap(), None);
        drop(input);
        assert!(readable(&exit, 5));
        assert_eq!(exit.try_reap().unwrap().unwrap().code(), Some(7));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn exit_before_registration_preserves_the_status() {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let process = Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        let observed = rustix::io::retry_on_intr(|| {
            waitid(
                WaitId::Pid(Pid::from_child(&process)),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            )
        })
        .unwrap()
        .unwrap();
        assert!(observed.exited());
        let status = match ChildExit::watch(process).unwrap() {
            std::ops::ControlFlow::Break(status) => status,
            std::ops::ControlFlow::Continue(mut exit) => {
                assert!(readable(&exit, 0));
                exit.try_reap().unwrap().unwrap()
            }
        };
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn inherited_duplicates_keep_the_first_value_but_explicit_duplicates_fail() {
        let path = OsStr::new("PATH");
        let first = OsStr::new("/first");
        let last = OsStr::new("/last");
        let base = [
            (path, Some(first)),
            (OsStr::new("A"), Some(last)),
            (path, Some(last)),
        ];
        let merge = |changes: &[Variable<'static>],
                     overrides: &[(&'static OsStr, &'static OsStr)]| {
            Environment::merge(
                base.into_iter(),
                changes.iter().copied(),
                overrides.iter().copied(),
                Vec::try_reserve,
            )
        };
        assert_eq!(merge(&[], &[]).unwrap().0.bytes, b"A=/last\0PATH=/first\0");
        assert_eq!(merge(&[(path, None)], &[]).unwrap().path(), None);
        assert_eq!(
            merge(&[(path, None)], &[(path, last)]).unwrap().path(),
            Some(last)
        );
        assert!(matches!(
            merge(&[(path, None), (path, Some(first))], &[(path, last)]),
            Err(ExecutionError::Invalid)
        ));
        assert!(matches!(
            merge(&[], &[(path, first), (path, last)]),
            Err(ExecutionError::Invalid)
        ));
    }

    #[test]
    fn replacement_filters_inherited_values_and_applies_final_override() {
        let before = WIPED.with(std::cell::Cell::get);
        let key = OsStr::new("PID");
        let env = Environment::prepare(
            |_| true,
            std::iter::once((key, Some(OsStr::new("private")))),
            std::iter::once((key, OsStr::new("42"))),
        )
        .unwrap();
        assert_eq!(env.0.bytes, b"PID=42\0");
        assert_eq!(env.path(), None);
        drop(env);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
    }
}
