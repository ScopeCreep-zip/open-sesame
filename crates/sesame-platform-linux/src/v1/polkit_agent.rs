//! polkit's text authentication agent (`pkttyagent`), run by a command
//! line for a request polkit answered by asking for the user.
//!
//! The agent is the installed program, not an agent served in this
//! process: polkit's own agent library authenticates through a setuid
//! helper whose line protocol and install path are private and unstable,
//! and the user's login password then stays in the agent's process and
//! never passes through this one.
//!
//! The agent is started only by a caller that is not root, on the main
//! thread, with a controlling terminal; it registers with `--fallback`
//! (an agent already registered for the session keeps answering) and
//! closes its notify descriptor once registered. Its parent-death signal
//! is `SIGTERM`, on which it restores the terminal it turned echo off on.
//! It is closed by `SIGTERM` and reaped, before anything else is given the
//! terminal.
//!
//! The agent restores the terminal only on a signal it catches (its
//! listener blocks none while echo is off). This process saves the
//! terminal's attributes before the agent starts and puts them back once
//! the agent has ended, however it ended, so an agent killed by a signal
//! it cannot catch does not leave the user typing unseen; unread input,
//! a password's keystrokes among it, is discarded with them.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{Pid, PidfdFlags, Signal, geteuid, getpid, pidfd_open, pidfd_send_signal};
use rustix::termios::{OptionalActions, Termios, isatty, tcgetattr, tcsetattr};
use rustix::thread::gettid;
use sesame_types::v1::AUTHENTICATION_AGENT_REGISTRATION_TIMEOUT;

use super::process::end_with_parent;

/// polkit's text agent, found on `PATH`.
pub const PROGRAM: &str = "pkttyagent";

/// The controlling terminal of the calling process.
const CONTROLLING_TERMINAL: &str = "/dev/tty";

/// A task's flag while it exits (`PF_EXITING`, `include/linux/sched.h`).
/// `do_exit` sets it before it closes the task's descriptors, which it does
/// before the pidfd reads ready (`kernel/exit.c`: `exit_signals`, then
/// `exit_files`, then `exit_notify`).
const PF_EXITING: u64 = 0x4;

/// Why no agent was registered, or why one did not end as asked.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("the controlling terminal cannot be opened: {0}")]
    Terminal(#[source] Errno),
    #[error(
        "an authentication agent is started from the main thread only: its parent-death signal \
         follows the thread that starts it"
    )]
    NotMainThread,
    #[error("the agent's notify pipe cannot be made: {0}")]
    Pipe(#[source] Errno),
    #[error("{program} does not start: {source}")]
    Spawn {
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("the agent's process cannot be watched or signalled: {0}")]
    Process(#[source] Errno),
    #[error("the agent's process state cannot be read: {0}")]
    State(#[source] io::Error),
    #[error("waiting for the agent to register failed: {0}")]
    Wait(#[source] Errno),
    #[error("{program} did not register within {} s and is ended", .within.as_secs())]
    Unregistered { program: String, within: Duration },
    #[error(
        "{program} ended without registering ({status}); exit status 127 is no polkit authority \
         or no controlling terminal"
    )]
    EndedUnregistered { program: String, status: ExitStatus },
    #[error("{program} ended before it was closed ({status})")]
    EndedEarly { program: String, status: ExitStatus },
    #[error("the agent cannot be reaped: {0}")]
    Reap(#[source] io::Error),
    #[error("the controlling terminal's attributes are not restored after the agent: {0}")]
    Restore(#[source] Errno),
}

/// The controlling terminal the agent prompts on, with its attributes as
/// found before the agent started.
#[derive(Debug)]
struct Terminal {
    descriptor: OwnedFd,
    found: Termios,
}

impl Terminal {
    /// `descriptor`'s attributes saved now.
    fn saved(descriptor: OwnedFd) -> Result<Self, AgentError> {
        let found = tcgetattr(&descriptor).map_err(AgentError::Terminal)?;
        Ok(Self { descriptor, found })
    }

    /// The attributes as found put back, unread input discarded.
    fn restore(&self) -> Result<(), Errno> {
        tcsetattr(&self.descriptor, OptionalActions::Flush, &self.found)
    }
}

/// A registered agent. [`Agent::close`] ends it and reports how it
/// ended; dropping it sends `SIGTERM` and does not wait. Either way the
/// terminal's attributes are put back as they were found.
#[derive(Debug)]
pub struct Agent {
    program: String,
    child: Option<Child>,
    process: OwnedFd,
    terminal: Option<Terminal>,
}

/// Run polkit's text agent for this process and wait for it to register.
///
/// `None` when no agent is run: the caller is root (polkit asks root
/// nothing), there is no controlling terminal, or the agent is not
/// installed.
///
/// # Errors
///
/// [`AgentError`]: not the main thread, the terminal or a descriptor
/// cannot be opened, the agent does not start, or it ends or does not
/// register within [`AUTHENTICATION_AGENT_REGISTRATION_TIMEOUT`].
pub fn open() -> Result<Option<Agent>, AgentError> {
    if geteuid().is_root() {
        return Ok(None);
    }
    if gettid() != getpid() {
        return Err(AgentError::NotMainThread);
    }
    let terminal = match openat(
        CWD,
        CONTROLLING_TERMINAL,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(terminal) => terminal,
        Err(Errno::NXIO) => return Ok(None),
        Err(errno) => return Err(AgentError::Terminal(errno)),
    };
    spawn(
        Command::new(PROGRAM),
        Some(terminal),
        AUTHENTICATION_AGENT_REGISTRATION_TIMEOUT,
    )
}

/// Start `command` as the agent, with `--notify-fd <n> --fallback`
/// appended, each standard stream that is not a terminal replaced by
/// `terminal` when there is one, and wait `within` for it to register.
fn spawn(
    mut command: Command,
    terminal: Option<OwnedFd>,
    within: Duration,
) -> Result<Option<Agent>, AgentError> {
    let program = command.get_program().to_string_lossy().into_owned();
    let terminal = terminal.map(Terminal::saved).transpose()?;
    let (registered, notify) = pipe_with(PipeFlags::CLOEXEC).map_err(AgentError::Pipe)?;
    let notify = Arc::new(notify);
    command
        .arg("--notify-fd")
        .arg(notify.as_raw_fd().to_string())
        .arg("--fallback");
    if let Some(terminal) = &terminal {
        let stream = |is_terminal: bool| -> Result<Stdio, AgentError> {
            if is_terminal {
                Ok(Stdio::inherit())
            } else {
                terminal
                    .descriptor
                    .try_clone()
                    .map(Stdio::from)
                    .map_err(|source| AgentError::Spawn {
                        program: program.clone(),
                        source,
                    })
            }
        };
        command
            .stdin(stream(isatty(io::stdin()))?)
            .stdout(stream(isatty(io::stdout()))?)
            .stderr(stream(isatty(io::stderr()))?);
    }
    tie_to_parent(&mut command, getpid(), Arc::clone(&notify));
    let spawned = command.spawn();
    // The closure's copy of the notify end goes with the command, and
    // this process holds none: the read end hangs up when the agent
    // closes its copy.
    drop(command);
    drop(notify);
    let mut child = match spawned {
        Ok(child) => child,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(AgentError::Spawn { program, source }),
    };
    let process = match pidfd_open(Pid::from_child(&child), PidfdFlags::empty()) {
        Ok(process) => process,
        Err(errno) => {
            if let Err(error) = end(&mut child, None) {
                tracing::warn!(%error, "the authentication agent was not reaped");
            }
            if let Some(terminal) = &terminal
                && let Err(errno) = terminal.restore()
            {
                tracing::warn!(%errno, "the terminal's attributes are not restored after the agent");
            }
            return Err(AgentError::Process(errno));
        }
    };
    let mut agent = Agent {
        program,
        child: Some(child),
        process,
        terminal,
    };
    agent.registration(&registered, within)?;
    Ok(Some(agent))
}

/// In the child between `fork` and `exec`: end with this process
/// (`SIGTERM`), and keep the notify end open across `exec`.
#[expect(
    unsafe_code,
    reason = "CommandExt::pre_exec has no safe form; the SAFETY comment states why the closure is sound"
)]
fn tie_to_parent(command: &mut Command, parent: Pid, notify: Arc<OwnedFd>) {
    // SAFETY: the closure runs in the child between fork and exec. It
    // makes three system calls (prctl, getppid, fcntl), allocates nothing
    // (its errors are raw OS errors) and takes no lock, so it does nothing
    // that is unsound in a child of a multithreaded process.
    unsafe {
        command.pre_exec(move || {
            end_with_parent(parent, Signal::TERM)?;
            fcntl_setfd(&*notify, FdFlags::empty())?;
            Ok(())
        });
    }
}

/// `SIGTERM` to the agent through `process` when there is one (by PID
/// otherwise: it is this process's child and not yet reaped), and its
/// status once reaped.
fn end(child: &mut Child, process: Option<&OwnedFd>) -> io::Result<ExitStatus> {
    let signalled = match process {
        Some(process) => pidfd_send_signal(process, Signal::TERM),
        None => rustix::process::kill_process(Pid::from_child(child), Signal::TERM),
    };
    if let Err(errno) = signalled {
        tracing::debug!(%errno, "the agent was not signalled; it has ended already");
    }
    child.wait()
}

impl Agent {
    /// Wait for the notify end to hang up (registered) or the agent's
    /// process to end (not registered), whichever comes first, within
    /// `within`. An agent that is not registered by then is ended.
    ///
    /// The notify end also hangs up when the agent exits, its descriptors
    /// closed before its pidfd reads ready, so a hangup alone does not tell
    /// the two apart: a hangup from a process marked exiting
    /// ([`PF_EXITING`]) is its end.
    fn registration(&mut self, registered: &OwnedFd, within: Duration) -> Result<(), AgentError> {
        let deadline = Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.end_now();
                return Err(AgentError::Unregistered {
                    program: self.program.clone(),
                    within,
                });
            }
            let timeout =
                Timespec::try_from(remaining).map_err(|_| AgentError::Wait(Errno::INVAL))?;
            let mut ready = [
                PollFd::new(registered, PollFlags::IN),
                PollFd::new(&self.process, PollFlags::IN),
            ];
            match poll(&mut ready, Some(&timeout)) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(errno) => {
                    self.end_now();
                    return Err(AgentError::Wait(errno));
                }
            }
            if !ready[1].revents().is_empty() {
                let status = self.reap()?;
                return Err(AgentError::EndedUnregistered {
                    program: self.program.clone(),
                    status,
                });
            }
            if !ready[0].revents().is_empty() {
                if self.exiting()? {
                    return Err(self.exited(deadline, within));
                }
                return Ok(());
            }
        }
    }

    /// Whether the agent's process is exiting: [`PF_EXITING`] in the flags
    /// of its `/proc/<pid>/stat`, the sixth field after the command name's
    /// closing parenthesis (`fs/proc/array.c` `do_task_stat`). The agent is
    /// this process's child and is not reaped, so its pid names no other
    /// process.
    fn exiting(&self) -> Result<bool, AgentError> {
        let Some(child) = &self.child else {
            return Ok(true);
        };
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id()))
            .map_err(AgentError::State)?;
        let flags = stat
            .rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(6))
            .and_then(|flags| flags.parse::<u64>().ok())
            .ok_or_else(|| {
                AgentError::State(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("no task flags in {stat:?}"),
                ))
            })?;
        Ok(flags & PF_EXITING != 0)
    }

    /// The agent, which is exiting, waited for until its pidfd reads ready
    /// (by `deadline`, or it is ended) and reaped: how it ended unregistered.
    fn exited(&mut self, deadline: Instant, within: Duration) -> AgentError {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.end_now();
                return AgentError::Unregistered {
                    program: self.program.clone(),
                    within,
                };
            }
            let Ok(timeout) = Timespec::try_from(remaining) else {
                self.end_now();
                return AgentError::Wait(Errno::INVAL);
            };
            match poll(
                &mut [PollFd::new(&self.process, PollFlags::IN)],
                Some(&timeout),
            ) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => break,
                Err(errno) => {
                    self.end_now();
                    return AgentError::Wait(errno);
                }
            }
        }
        match self.reap() {
            Ok(status) => AgentError::EndedUnregistered {
                program: self.program.clone(),
                status,
            },
            Err(error) => error,
        }
    }

    /// Reap the agent, which has ended.
    fn reap(&mut self) -> Result<ExitStatus, AgentError> {
        match self.child.take() {
            Some(mut child) => child.wait().map_err(AgentError::Reap),
            None => Err(AgentError::Reap(io::Error::from(io::ErrorKind::NotFound))),
        }
    }

    /// End and reap the agent, its status left unread: the failure being
    /// reported is the caller's.
    fn end_now(&mut self) {
        if let Some(mut child) = self.child.take()
            && let Err(error) = end(&mut child, Some(&self.process))
        {
            tracing::warn!(%error, "the authentication agent was not reaped");
        }
    }

    /// End the agent with `SIGTERM`, reap it, and put the terminal's
    /// attributes back.
    ///
    /// # Errors
    ///
    /// [`AgentError::EndedEarly`] when the agent had ended before it was
    /// closed, or ended by anything but the `SIGTERM` sent; a signal or
    /// reaping failure; [`AgentError::Restore`] when the agent ended as
    /// asked and the terminal's attributes were not put back (a failure to
    /// put them back after another failure is logged beside it).
    pub fn close(mut self) -> Result<(), AgentError> {
        let ended = self.ended_as_asked();
        match (ended, self.restore_terminal()) {
            (ended, Ok(())) => ended,
            (Ok(()), Err(errno)) => Err(AgentError::Restore(errno)),
            (Err(error), Err(errno)) => {
                tracing::warn!(%errno, "the terminal's attributes are not restored after the agent");
                Err(error)
            }
        }
    }

    /// `SIGTERM` to the agent and its reaping: whether that is how it
    /// ended.
    fn ended_as_asked(&mut self) -> Result<(), AgentError> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        if let Some(status) = child.try_wait().map_err(AgentError::Reap)? {
            return Err(AgentError::EndedEarly {
                program: self.program.clone(),
                status,
            });
        }
        pidfd_send_signal(&self.process, Signal::TERM).map_err(AgentError::Process)?;
        let status = child.wait().map_err(AgentError::Reap)?;
        if status.signal() == Some(Signal::TERM.as_raw()) {
            Ok(())
        } else {
            Err(AgentError::EndedEarly {
                program: self.program.clone(),
                status,
            })
        }
    }

    /// The terminal's attributes as found put back, once.
    fn restore_terminal(&mut self) -> Result<(), Errno> {
        self.terminal
            .take()
            .map_or(Ok(()), |terminal| terminal.restore())
    }
}

impl Drop for Agent {
    /// `SIGTERM` to an agent not closed, which is not waited for, and the
    /// terminal's attributes put back.
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Err(errno) = pidfd_send_signal(&self.process, Signal::TERM) {
                tracing::debug!(%errno, "the dropped agent was not signalled; it has ended already");
            }
            if let Err(error) = child.try_wait() {
                tracing::warn!(%error, "the dropped agent's status is unread");
            }
        }
        if let Err(errno) = self.restore_terminal() {
            tracing::warn!(%errno, "the terminal's attributes are not restored after the agent");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in agent: `bash -c <script> agent --notify-fd <n> --fallback`,
    /// so the script reads the notify descriptor as `$2`. bash redirects
    /// a descriptor above 9; POSIX `sh` redirects 0 to 9 alone.
    fn agent(script: &str) -> Command {
        let mut command = Command::new("bash");
        command.args(["-c", script, "agent"]);
        command
    }

    #[test]
    fn an_agent_that_registers_is_held_until_closed_and_ends_by_the_signal_sent() {
        let agent = spawn(
            agent(r#"eval "exec $2>&-"; exec sleep 60"#),
            None,
            Duration::from_secs(10),
        )
        .unwrap()
        .expect("the stand-in is installed");
        agent.close().unwrap();
    }

    #[test]
    fn an_agent_that_ends_before_registering_is_reported_with_its_status() {
        match spawn(agent("exit 127"), None, Duration::from_secs(10)) {
            Err(AgentError::EndedUnregistered { status, .. }) => {
                assert_eq!(status.code(), Some(127));
            }
            other => panic!("not reported as ended: {other:?}"),
        }
    }

    #[test]
    fn an_agent_that_does_not_register_within_its_bound_is_ended() {
        match spawn(agent("exec sleep 60"), None, Duration::from_millis(200)) {
            Err(AgentError::Unregistered { within, .. }) => {
                assert_eq!(within, Duration::from_millis(200));
            }
            other => panic!("not reported as unregistered: {other:?}"),
        }
    }

    /// The stand-in registers and stops itself, so it is registered and not
    /// exiting when its hangup is examined; continued, it ends with 3.
    #[test]
    fn an_agent_that_ends_after_registering_is_reported_at_close() {
        let agent = spawn(
            agent(r#"eval "exec $2>&-"; kill -STOP $$; exit 3"#),
            None,
            Duration::from_secs(10),
        )
        .unwrap()
        .expect("the stand-in is installed");
        // Continued only once it has stopped, or the stop would follow.
        rustix::process::waitid(
            rustix::process::WaitId::PidFd(std::os::fd::AsFd::as_fd(&agent.process)),
            rustix::process::WaitIdOptions::STOPPED,
        )
        .unwrap();
        pidfd_send_signal(&agent.process, Signal::CONT).unwrap();
        // The agent's pidfd reads ready once its process has ended.
        poll(&mut [PollFd::new(&agent.process, PollFlags::IN)], None).unwrap();
        match agent.close() {
            Err(AgentError::EndedEarly { status, .. }) => assert_eq!(status.code(), Some(3)),
            other => panic!("not reported as ended early: {other:?}"),
        }
    }

    /// A pseudo-terminal's subordinate end, opened twice: once for the
    /// agent and once to read its attributes after.
    fn pseudo_terminal() -> (OwnedFd, OwnedFd, std::ffi::CString, OwnedFd) {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&controller).unwrap();
        unlockpt(&controller).unwrap();
        let name = ptsname(&controller, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let for_agent = openat(CWD, name.as_c_str(), flags, Mode::empty()).unwrap();
        let for_test = openat(CWD, name.as_c_str(), flags, Mode::empty()).unwrap();
        (controller, for_agent, name, for_test)
    }

    /// An agent killed by a signal it cannot catch, after it turned echo
    /// off, leaves the terminal as it was found: this process puts the
    /// attributes back.
    #[test]
    fn the_terminal_is_restored_after_an_agent_killed_by_a_signal_it_cannot_catch() {
        use rustix::termios::LocalModes;
        let (_controller, for_agent, name, for_test) = pseudo_terminal();
        assert!(
            tcgetattr(&for_test)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
        );
        let mut stand_in = agent(r#"stty -F "$TERMINAL" -echo && kill -KILL $$"#);
        stand_in.env("TERMINAL", name.to_str().unwrap());
        match spawn(stand_in, Some(for_agent), Duration::from_secs(10)) {
            Err(AgentError::EndedUnregistered { status, .. }) => {
                assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
            }
            other => panic!("not reported as killed before registering: {other:?}"),
        }
        assert!(
            tcgetattr(&for_test)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO),
            "echo is restored"
        );
    }

    /// A registered agent closed after it turned echo off leaves the
    /// terminal as it was found, though it does not restore it itself (as
    /// `pkttyagent` does on `SIGTERM`).
    #[test]
    fn the_terminal_is_restored_when_a_registered_agent_is_closed() {
        use rustix::termios::LocalModes;
        let (_controller, for_agent, name, for_test) = pseudo_terminal();
        let mut stand_in =
            agent(r#"stty -F "$TERMINAL" -echo && eval "exec $2>&-" && exec sleep 60"#);
        stand_in.env("TERMINAL", name.to_str().unwrap());
        let agent = spawn(stand_in, Some(for_agent), Duration::from_secs(10))
            .unwrap()
            .expect("the stand-in is installed");
        assert!(
            !tcgetattr(&for_test)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
        );
        agent.close().unwrap();
        assert!(
            tcgetattr(&for_test)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO),
            "echo is restored"
        );
    }

    #[test]
    fn an_agent_that_is_not_installed_is_no_agent() {
        let missing = Command::new("sesame-test-no-such-agent");
        assert!(
            spawn(missing, None, Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
    }
}
