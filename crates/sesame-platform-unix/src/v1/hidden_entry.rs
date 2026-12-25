//! A line read from the controlling terminal with echo off: a password.
//!
//! The terminal is put in cbreak mode (no echo, no line buffering) with
//! unread input flushed, so each byte is read as it is typed and handed to
//! the caller one character at a time; this module keeps no copy of what
//! was typed beyond the bytes of the character being decoded, which are
//! zeroed. The line's erase and kill characters erase a character and the
//! whole entry; its end-of-file character, or the end of input, ends the
//! entry without a line.
//!
//! While echo is off, the signals that would otherwise end or stop the
//! process with the terminal left that way (`SIGINT`, `SIGHUP`, `SIGQUIT`,
//! `SIGTERM`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`) are caught without
//! restarting the read. On every way the read ends, the handlers are put
//! back, then the terminal's attributes; a signal caught is then raised
//! again with its own disposition, and after a stop signal the entry
//! starts again from nothing.

use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::{Errno, read, write};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use zeroize::Zeroize;

/// The controlling terminal of the calling process.
const CONTROLLING_TERMINAL: &str = "/dev/tty";

/// What the caller is handed as the entry is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keystroke {
    /// One character of the entry.
    Char(char),
    /// The line's erase character: the last character goes.
    EraseChar,
    /// The line's kill character, or the start of an entry again after a
    /// stop: everything typed goes.
    EraseLine,
}

/// How an entry ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// A line was ended by the user.
    Line,
    /// The end of input, or the end-of-file character: no line.
    EndOfInput,
}

/// Why no entry was read.
#[derive(Debug, thiserror::Error)]
pub enum EntryError {
    #[error("there is no controlling terminal to read a password from")]
    NoTerminal,
    #[error("the controlling terminal cannot be used")]
    Terminal(#[source] Errno),
    #[error("the signal handlers of a hidden entry cannot be set")]
    Signals(#[source] io::Error),
    #[error("reading the controlling terminal failed")]
    Read(#[source] Errno),
    #[error("what was typed is not UTF-8")]
    NotUtf8,
    #[error("the entry was interrupted by signal {signal}")]
    Interrupted { signal: i32 },
}

/// Write `prompt` to the controlling terminal and read an entry from it,
/// echo off, handing each [`Keystroke`] to `keystroke`, which answers
/// whether it took a character (a character not taken rings the
/// terminal's bell).
///
/// # Errors
///
/// [`EntryError`]: no controlling terminal, the terminal or the signal
/// handlers cannot be set, the read fails, or what was typed is not UTF-8.
/// The terminal is restored on each.
pub fn read_hidden(
    prompt: &str,
    keystroke: &mut dyn FnMut(Keystroke) -> bool,
) -> Result<Ended, EntryError> {
    let terminal = match openat(
        CWD,
        CONTROLLING_TERMINAL,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(terminal) => terminal,
        Err(Errno::NXIO) => return Err(EntryError::NoTerminal),
        Err(errno) => return Err(EntryError::Terminal(errno)),
    };
    read_hidden_on(&terminal, prompt, keystroke)
}

/// [`read_hidden`] on `terminal`.
fn read_hidden_on(
    terminal: &OwnedFd,
    prompt: &str,
    keystroke: &mut dyn FnMut(Keystroke) -> bool,
) -> Result<Ended, EntryError> {
    loop {
        let exclusive = one_entry();
        let found = retried(|| tcgetattr(terminal)).map_err(EntryError::Terminal)?;
        retried(|| tcsetattr(terminal, OptionalActions::Flush, &cbreak(&found)))
            .map_err(EntryError::Terminal)?;
        let handlers = match Handlers::install() {
            Ok(handlers) => handlers,
            Err(error) => {
                restore(terminal, &found);
                return Err(EntryError::Signals(error));
            }
        };
        let entry = prompted(terminal, prompt, &found, keystroke);
        handlers.restore();
        restore(terminal, &found);
        // The newline echo off did not show.
        if let Err(errno) = write(terminal, b"\n") {
            tracing::debug!(%errno, "the newline after a hidden entry is not written");
        }
        let caught = Caught::take();
        drop(exclusive);
        match caught {
            Caught::None => return entry,
            Caught::Stop(signal) => {
                raise(signal);
                // Continued: the entry starts again from nothing.
                keystroke(Keystroke::EraseLine);
            }
            Caught::End(signal) => {
                raise(signal);
                // Its disposition did not end the process: no entry.
                return Err(EntryError::Interrupted { signal });
            }
        }
    }
}

/// `found` with echo and line buffering off, one byte a read.
fn cbreak(found: &Termios) -> Termios {
    let mut cbreak = found.clone();
    cbreak.local_modes &= !(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON);
    cbreak.special_codes[SpecialCodeIndex::VMIN] = 1;
    cbreak.special_codes[SpecialCodeIndex::VTIME] = 0;
    cbreak
}

/// The attributes `found` put back, unread input flushed; a failure is
/// logged, the entry's outcome being what is reported.
fn restore(terminal: &OwnedFd, found: &Termios) {
    if let Err(errno) = retried(|| tcsetattr(terminal, OptionalActions::Flush, found)) {
        tracing::error!(%errno, "the terminal's attributes are not restored after a hidden entry");
    }
}

/// `call` again while it is interrupted.
fn retried<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

/// The prompt and the entry read under it, until a line, the end of
/// input, or a signal caught (the read interrupted).
fn prompted(
    terminal: &OwnedFd,
    prompt: &str,
    found: &Termios,
    keystroke: &mut dyn FnMut(Keystroke) -> bool,
) -> Result<Ended, EntryError> {
    write(terminal, prompt.as_bytes()).map_err(EntryError::Terminal)?;
    let erase = found.special_codes[SpecialCodeIndex::VERASE];
    let kill = found.special_codes[SpecialCodeIndex::VKILL];
    let end = found.special_codes[SpecialCodeIndex::VEOF];
    let mut pending = Utf8::default();
    loop {
        let mut byte = [0_u8; 1];
        let read = read(terminal, &mut byte);
        let outcome = match read {
            Ok(0) => Some(Ok(Ended::EndOfInput)),
            Ok(_) => match byte[0] {
                b'\n' | b'\r' => Some(Ok(Ended::Line)),
                b if b == end => Some(Ok(Ended::EndOfInput)),
                b if b == erase => {
                    pending.clear();
                    keystroke(Keystroke::EraseChar);
                    None
                }
                b if b == kill => {
                    pending.clear();
                    keystroke(Keystroke::EraseLine);
                    None
                }
                b => match pending.push(b) {
                    Ok(Some(ch)) => {
                        if !keystroke(Keystroke::Char(ch)) {
                            let _ = write(terminal, b"\x07");
                        }
                        None
                    }
                    Ok(None) => None,
                    Err(error) => Some(Err(error)),
                },
            },
            Err(errno) => Some(Err(EntryError::Read(errno))),
        };
        byte.zeroize();
        if let Some(outcome) = outcome {
            pending.clear();
            return outcome;
        }
    }
}

/// The bytes of one character being decoded; zeroed when it is handed on
/// or dropped.
#[derive(Default)]
struct Utf8 {
    bytes: [u8; 4],
    len: usize,
}

impl Utf8 {
    /// `byte` added: the character once its last byte is in.
    fn push(&mut self, byte: u8) -> Result<Option<char>, EntryError> {
        let expected = match self
            .bytes
            .first()
            .copied()
            .filter(|_| self.len > 0)
            .unwrap_or(byte)
        {
            b if b & 0x80 == 0 => 1,
            b if b & 0xE0 == 0xC0 => 2,
            b if b & 0xF0 == 0xE0 => 3,
            b if b & 0xF8 == 0xF0 => 4,
            _ => {
                self.clear();
                return Err(EntryError::NotUtf8);
            }
        };
        let Some(slot) = self.bytes.get_mut(self.len) else {
            self.clear();
            return Err(EntryError::NotUtf8);
        };
        *slot = byte;
        self.len += 1;
        if self.len < expected {
            return Ok(None);
        }
        let decoded = self
            .bytes
            .get(..self.len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.chars().next());
        self.clear();
        decoded.map(Some).ok_or(EntryError::NotUtf8)
    }

    fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

impl Drop for Utf8 {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The signals caught while echo is off.
const CAUGHT_SIGNALS: [libc::c_int; 7] = [
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// One bit per signal number caught by [`record`].
static CAUGHT: AtomicU64 = AtomicU64::new(0);

/// Held by the one hidden entry a process reads at a time. The signal
/// dispositions and [`CAUGHT`] are the process's: an entry begun inside
/// another finds the other's handlers as the dispositions to put back, and
/// clears what the other caught.
static ENTRY: Mutex<()> = Mutex::new(());

/// [`ENTRY`] held, from before the handlers are set until what was caught
/// is taken. The mutex guards no data, so one a panicking holder poisoned
/// is taken as it is.
fn one_entry() -> MutexGuard<'static, ()> {
    ENTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The handler: the signal recorded, nothing else (an atomic store is
/// async-signal-safe).
extern "C" fn record(signal: libc::c_int) {
    if let Some(bit) = u32::try_from(signal)
        .ok()
        .and_then(|bit| 1_u64.checked_shl(bit))
    {
        CAUGHT.fetch_or(bit, Ordering::SeqCst);
    }
}

/// What was caught during the entry, the first in [`CAUGHT_SIGNALS`]'s
/// order.
enum Caught {
    None,
    Stop(libc::c_int),
    End(libc::c_int),
}

impl Caught {
    /// The signal caught, cleared.
    fn take() -> Self {
        let caught = CAUGHT.swap(0, Ordering::SeqCst);
        let is = |signal: libc::c_int| {
            u32::try_from(signal)
                .ok()
                .and_then(|bit| 1_u64.checked_shl(bit))
                .is_some_and(|bit| caught & bit != 0)
        };
        match CAUGHT_SIGNALS.into_iter().find(|signal| is(*signal)) {
            None => Self::None,
            Some(signal @ (libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU)) => Self::Stop(signal),
            Some(signal) => Self::End(signal),
        }
    }
}

/// The dispositions found for [`CAUGHT_SIGNALS`], replaced by [`record`]
/// for the entry.
struct Handlers {
    found: Vec<(libc::c_int, libc::sigaction)>,
}

impl Handlers {
    /// [`record`] for each of [`CAUGHT_SIGNALS`], without `SA_RESTART`, so
    /// a read the signal interrupts returns.
    #[expect(
        unsafe_code,
        reason = "sigaction(2) has no safe binding; the SAFETY comments state why each call is sound"
    )]
    fn install() -> io::Result<Self> {
        CAUGHT.store(0, Ordering::SeqCst);
        let mut handlers = Self {
            found: Vec::with_capacity(CAUGHT_SIGNALS.len()),
        };
        for signal in CAUGHT_SIGNALS {
            // SAFETY: an all-zero sigaction is a valid value of the C
            // structure (no handler, empty mask, no flags).
            let mut caught: libc::sigaction = unsafe { std::mem::zeroed() };
            caught.sa_sigaction = record as extern "C" fn(libc::c_int) as libc::sighandler_t;
            caught.sa_flags = 0;
            // SAFETY: `caught.sa_mask` is a valid sigset_t to initialize.
            unsafe { libc::sigemptyset(&raw mut caught.sa_mask) };
            // SAFETY: as above, a zeroed structure the call fills in.
            let mut found: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: both pointers are to live sigaction values; `record`
            // only stores to an atomic, which is async-signal-safe.
            if unsafe { libc::sigaction(signal, &raw const caught, &raw mut found) } != 0 {
                let error = io::Error::last_os_error();
                handlers.restore();
                return Err(error);
            }
            handlers.found.push((signal, found));
        }
        Ok(handlers)
    }

    /// The dispositions found put back.
    #[expect(
        unsafe_code,
        reason = "sigaction(2) has no safe binding; the SAFETY comment states why the call is sound"
    )]
    fn restore(self) {
        for (signal, found) in self.found {
            // SAFETY: `found` is the disposition sigaction returned for
            // `signal`; a null pointer asks for no previous one.
            if unsafe { libc::sigaction(signal, &raw const found, std::ptr::null_mut()) } != 0 {
                tracing::error!(signal, error = %io::Error::last_os_error(), "a signal's disposition is not restored after a hidden entry");
            }
        }
    }
}

/// `signal` to this process, under the disposition it had before the
/// entry.
fn raise(signal: libc::c_int) {
    if let Some(signal) = rustix::process::Signal::from_named_raw(signal)
        && let Err(errno) = rustix::process::kill_process(rustix::process::getpid(), signal)
    {
        tracing::error!(%errno, "a signal caught during a hidden entry is not raised again");
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    use super::*;

    /// A pseudo-terminal: its controller, the subordinate end the entry
    /// reads, and a second descriptor of it to look at its attributes.
    fn pseudo_terminal() -> (OwnedFd, OwnedFd, OwnedFd) {
        let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&controller).unwrap();
        unlockpt(&controller).unwrap();
        let name = ptsname(&controller, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let entry = openat(CWD, name.as_c_str(), flags, Mode::empty()).unwrap();
        let observer = openat(CWD, name.as_c_str(), flags, Mode::empty()).unwrap();
        (controller, entry, observer)
    }

    fn echo(terminal: &impl AsFd) -> bool {
        tcgetattr(terminal)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    }

    /// The prompt every entry here is read under.
    const PROMPT: &str = "entry: ";

    fn read_until(controller: &OwnedFd, suffix: &[u8], phase: &str) -> Vec<u8> {
        let mut shown = Vec::new();
        let limit = Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        while !shown.ends_with(suffix) {
            assert!(shown.len() < 64, "excess PTY output during {phase}");
            let mut fds = [PollFd::new(controller, PollFlags::IN)];
            assert_ne!(
                retried(|| poll(&mut fds, Some(&limit))).unwrap(),
                0,
                "timed out waiting for PTY {phase} after {} bytes",
                shown.len()
            );
            let mut chunk = [0_u8; 64];
            let count = retried(|| read(controller, &mut chunk[..])).unwrap();
            assert!(count > 0, "PTY closed during {phase}");
            shown.extend_from_slice(&chunk[..count]);
        }
        shown
    }

    /// `entry` run on a thread of its own, `typed` written at `controller`
    /// once the entry has shown [`PROMPT`]. The entry shows it after its
    /// `TCSETSF` has returned: that request discards the input the line
    /// discipline holds and applies the entry's mode, so input written
    /// before it is lost or taken in canonical mode, and input written
    /// after it is read as the entry reads a keystroke.
    fn typed_after_prompt<T: Send>(
        controller: OwnedFd,
        observer: &OwnedFd,
        typed: &[u8],
        entry: impl FnOnce() -> T + Send,
    ) -> (T, Vec<u8>) {
        std::thread::scope(move |scope| {
            let reading = scope.spawn(entry);
            // Keep the controller inside the scope so a failed wait closes
            // it before the scope joins a reader still waiting for input.
            read_until(&controller, PROMPT.as_bytes(), "prompt");
            assert_eq!(write(&controller, typed).unwrap(), typed.len());
            // Darwin's TCSAFLUSH waits for output to drain. Read the bell
            // while the entry restores the terminal, then its final newline.
            let output = read_until(&controller, b"\n", "entry completion");
            let result = reading.join().unwrap();
            assert!(echo(observer), "echo is restored");
            (result, output)
        })
    }

    /// Each character is handed on as typed, with echo off while it is,
    /// and the line ends with echo as it was found.
    #[test]
    fn an_entry_is_handed_on_a_character_at_a_time_with_echo_off_and_restored() {
        let (controller, entry, observer) = pseudo_terminal();
        assert!(echo(&observer));
        let mut typed = String::new();
        let mut echo_while_typed = Vec::new();
        let (ended, _) = typed_after_prompt(controller, &observer, "sé\n".as_bytes(), || {
            read_hidden_on(&entry, PROMPT, &mut |keystroke| {
                echo_while_typed.push(echo(&observer));
                if let Keystroke::Char(ch) = keystroke {
                    typed.push(ch);
                }
                true
            })
        });
        assert_eq!(ended.unwrap(), Ended::Line);
        assert_eq!(typed, "sé");
        assert!(echo_while_typed.iter().all(|echo| !echo));
    }

    /// The erase and kill characters erase a character and the entry.
    #[test]
    fn the_erase_and_kill_characters_erase() {
        let (controller, entry, observer) = pseudo_terminal();
        let found = tcgetattr(&entry).unwrap();
        let erase = found.special_codes[SpecialCodeIndex::VERASE];
        let kill = found.special_codes[SpecialCodeIndex::VKILL];
        let mut keystrokes = Vec::new();
        typed_after_prompt(
            controller,
            &observer,
            &[b'a', kill, b'b', b'c', erase, b'\n'],
            || {
                read_hidden_on(&entry, PROMPT, &mut |keystroke| {
                    keystrokes.push(keystroke);
                    true
                })
            },
        )
        .0
        .unwrap();
        assert_eq!(
            keystrokes,
            [
                Keystroke::Char('a'),
                Keystroke::EraseLine,
                Keystroke::Char('b'),
                Keystroke::Char('c'),
                Keystroke::EraseChar,
            ]
        );
    }

    /// The end-of-file character ends the entry without a line, and
    /// restores the terminal: it never loops waiting for more.
    #[test]
    fn the_end_of_file_character_ends_the_entry_without_a_line() {
        let (controller, entry, observer) = pseudo_terminal();
        let end = tcgetattr(&entry).unwrap().special_codes[SpecialCodeIndex::VEOF];
        let (ended, _) = typed_after_prompt(controller, &observer, &[end], || {
            read_hidden_on(&entry, PROMPT, &mut |_| true)
        });
        assert_eq!(ended.unwrap(), Ended::EndOfInput);
    }

    /// Bytes that are not UTF-8 are refused, and the terminal restored.
    #[test]
    fn bytes_that_are_not_utf8_are_refused_and_the_terminal_restored() {
        let (controller, entry, observer) = pseudo_terminal();
        let (refused, _) = typed_after_prompt(controller, &observer, &[0xFF, b'\n'], || {
            read_hidden_on(&entry, PROMPT, &mut |_| true)
        });
        assert!(matches!(refused, Err(EntryError::NotUtf8)), "{refused:?}");
    }

    /// The handlers are those found once the entry is over. The
    /// dispositions are read under the entry's own exclusion: the other
    /// tests of this module read entries on other threads of this process.
    #[test]
    fn the_signal_dispositions_found_are_put_back() {
        let _exclusive = one_entry();
        let disposition = |signal| {
            // SAFETY: a zeroed sigaction for the call to fill in.
            #[expect(unsafe_code, reason = "reading a disposition with sigaction(2)")]
            let found = unsafe {
                let mut found: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(signal, std::ptr::null(), &raw mut found), 0);
                found
            };
            found.sa_sigaction
        };
        let before = CAUGHT_SIGNALS.map(disposition);
        Handlers::install().unwrap().restore();
        assert_eq!(CAUGHT_SIGNALS.map(disposition), before);
    }

    #[test]
    fn a_character_not_taken_rings_the_bell_and_the_entry_goes_on() {
        let (controller, entry, observer) = pseudo_terminal();
        let mut taken = String::new();
        let (result, shown) = typed_after_prompt(controller, &observer, b"ab\n", || {
            read_hidden_on(&entry, PROMPT, &mut |keystroke| match keystroke {
                Keystroke::Char('a') => false,
                Keystroke::Char(ch) => {
                    taken.push(ch);
                    true
                }
                _ => true,
            })
        });
        assert_eq!(result.unwrap(), Ended::Line);
        assert_eq!(taken, "b");
        // After the prompt: the bell for `a`, then the line the entry ends
        // with.
        assert!(
            matches!(shown.as_slice(), b"\x07\n" | b"\x07\r\n"),
            "{shown:?}"
        );
    }
}
