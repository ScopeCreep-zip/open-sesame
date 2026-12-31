//! One subscriber for every process, built from one statement of each
//! process's stream, format and default level.
//!
//! | Process | Stream | Format | Level when `RUST_LOG` is unset |
//! |---|---|---|---|
//! | [`Process::Daemon`] | standard output | the daemon's `--log-format` | `info` |
//! | [`Process::CommandLine`] | standard error | [`Format::Pretty`] | `off` |
//! | [`Process::Helper`] | standard error | [`Format::Json`] | `warn` |
//! | [`Process::Mounter`] | standard error | [`Format::Json`] | `info` |
//!
//! `RUST_LOG` states the filter, as `tracing_subscriber::EnvFilter` reads
//! it. Each of [`QUIET_TARGETS`] logs at `warn` and above under any general
//! level, and at the level `RUST_LOG` states for that target by name:
//! `RUST_LOG=debug,rekindle_transport_ipc=debug`.
//!
//! [`Format::Pretty`] carries terminal color on a terminal alone, so a
//! journal or a file holds no escape sequence.

use std::io::IsTerminal;

use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::writer::BoxMakeWriter;

/// The variable that states the filter.
pub const FILTER_VARIABLE: &str = "RUST_LOG";

/// The targets held to `warn` unless `RUST_LOG` names them: the bus
/// transport, which logs each connection's state changes at `info`.
pub const QUIET_TARGETS: [&str; 1] = ["rekindle_transport_ipc"];

/// How an event is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum Format {
    /// One JSON object per event, for a journal or a log shipper.
    Json,
    /// One line per event, for a reader.
    Pretty,
}

/// The variable that states a daemon's [`Format`] where its command line
/// does not.
pub const FORMAT_VARIABLE: &str = "PDS_LOG_FORMAT";

/// The logging arguments of every daemon's command line: `--log-format`,
/// or [`FORMAT_VARIABLE`], `json` when neither states it. A daemon's
/// command line flattens this, so the seven read one definition.
#[cfg(feature = "clap")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::Args)]
pub struct DaemonArguments {
    /// How the daemon's events are written.
    #[arg(long, value_enum, default_value = "json", env = FORMAT_VARIABLE)]
    pub log_format: Format,
}

#[cfg(feature = "clap")]
impl DaemonArguments {
    /// Install the daemon's global subscriber in the format stated.
    ///
    /// # Errors
    ///
    /// The errors of [`install`].
    pub fn install(self) -> Result<(), Error> {
        install(Process::Daemon(self.log_format))
    }
}

/// A kind of process, which decides where its events go, how they are
/// written, and what is logged when `RUST_LOG` is unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Process {
    /// A daemon, in the format its command line states.
    Daemon(Format),
    /// The `sesame` command line: silent unless `RUST_LOG` is set, on
    /// standard error so events never mix with a command's output.
    CommandLine,
    /// The storage helper.
    Helper,
    /// The storage mounter.
    Mounter,
}

impl Process {
    /// How the process's events are written.
    #[must_use]
    pub const fn format(self) -> Format {
        match self {
            Self::Daemon(format) => format,
            Self::CommandLine => Format::Pretty,
            Self::Helper | Self::Mounter => Format::Json,
        }
    }

    /// The level logged when `RUST_LOG` is unset or empty.
    #[must_use]
    pub const fn default_level(self) -> LevelFilter {
        match self {
            Self::Daemon(_) | Self::Mounter => LevelFilter::INFO,
            Self::CommandLine => LevelFilter::OFF,
            Self::Helper => LevelFilter::WARN,
        }
    }

    /// The stream the events are written to, and whether it is a terminal.
    fn stream(self) -> (BoxMakeWriter, bool) {
        match self {
            Self::Daemon(_) => (
                BoxMakeWriter::new(std::io::stdout),
                std::io::stdout().is_terminal(),
            ),
            Self::CommandLine | Self::Helper | Self::Mounter => (
                BoxMakeWriter::new(std::io::stderr),
                std::io::stderr().is_terminal(),
            ),
        }
    }
}

/// Why no subscriber was installed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `RUST_LOG` is not UTF-8.
    #[error("{FILTER_VARIABLE} is not UTF-8")]
    NotUnicode,
    /// `RUST_LOG` holds a directive the filter does not read.
    #[error("invalid {FILTER_VARIABLE} directive: '{stated}'")]
    Filter {
        stated: String,
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },
    /// A global subscriber is installed already.
    #[error("a tracing subscriber is installed already")]
    Installed(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The filter directives for a process whose default level is `default`
/// under a `RUST_LOG` of `stated`: the default, each quiet target, then
/// what is stated. `tracing_subscriber`'s `DirectiveSet::add` replaces an
/// earlier directive with a later one for the same target, so a stated
/// level replaces the default and a stated quiet target replaces its hold.
/// A quiet target is held to `warn`, or to the general level where that
/// logs less.
#[must_use]
pub fn directives(default: LevelFilter, stated: Option<&str>) -> String {
    // An empty directive is none: `LevelFilter` reads an empty string as
    // `error`, which no reader of `RUST_LOG=` or of a trailing comma means.
    let stated: Vec<&str> = stated
        .unwrap_or_default()
        .split(',')
        .filter(|directive| !directive.is_empty())
        .collect();
    let general = stated
        .iter()
        .filter_map(|directive| directive.parse::<LevelFilter>().ok())
        .next_back()
        .unwrap_or(default);
    let quiet = general.min(LevelFilter::WARN);
    std::iter::once(default.to_string())
        .chain(
            QUIET_TARGETS
                .iter()
                .map(|target| format!("{target}={quiet}")),
        )
        .chain(stated.iter().map(|directive| (*directive).to_owned()))
        .collect::<Vec<_>>()
        .join(",")
}

/// The filter of [`directives`].
///
/// # Errors
///
/// [`Error::Filter`]: `stated` holds a directive the filter does not read.
pub fn filter(default: LevelFilter, stated: Option<&str>) -> Result<EnvFilter, Error> {
    EnvFilter::builder()
        .parse(directives(default, stated))
        .map_err(|source| Error::Filter {
            stated: stated.unwrap_or_default().to_owned(),
            source,
        })
}

/// What `RUST_LOG` states, `None` when it is unset.
#[expect(
    clippy::disallowed_methods,
    reason = "RUST_LOG is the log filter's variable, read once by the one subscriber"
)]
fn stated() -> Result<Option<String>, Error> {
    match std::env::var(FILTER_VARIABLE) {
        Ok(stated) => Ok(Some(stated)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::NotUnicode),
    }
}

/// Install the global subscriber of `process`.
///
/// # Errors
///
/// `RUST_LOG` is not UTF-8 or holds a directive the filter does not read,
/// or a global subscriber is installed already.
pub fn install(process: Process) -> Result<(), Error> {
    let filter = filter(process.default_level(), stated()?.as_deref())?;
    let (writer, terminal) = process.stream();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer);
    match process.format() {
        Format::Json => builder.json().try_init(),
        Format::Pretty => builder.with_ansi(terminal).try_init(),
    }
    .map_err(Error::Installed)
}

/// Capture events on the calling thread without changing the process subscriber.
///
/// # Panics
/// Panics if the test writer is poisoned or receives invalid UTF-8.
#[cfg(any(test, feature = "test-seams"))]
pub fn capture_log<T>(level: tracing::Level, operation: impl FnOnce() -> T) -> (T, String) {
    capture_filtered(EnvFilter::new(level.to_string()), operation)
}

#[cfg(any(test, feature = "test-seams"))]
fn capture_filtered<T>(directives: EnvFilter, operation: impl FnOnce() -> T) -> (T, String) {
    use std::sync::{Arc, LazyLock, Mutex};
    use tracing::{Dispatch, subscriber::NoSubscriber};

    // While one subscriber is registered, `tracing_core::callsite` asks the
    // thread that first reaches an event for its own subscriber, and caches
    // the answer for the process. A thread with none would silence the event
    // for the capture. With a second registered, every one is asked.
    static SECOND: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(NoSubscriber::new()));

    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("the buffer's lock is not poisoned")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    LazyLock::force(&SECOND);
    let buffer = Buffer(Arc::new(Mutex::new(Vec::new())));
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(directives)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_level(false)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, operation);
    let bytes = std::mem::take(&mut *buffer.0.lock().expect("the buffer's lock is not poisoned"));
    (
        result,
        String::from_utf8(bytes).expect("formatted tracing events are UTF-8"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logged(default: LevelFilter, stated: Option<&str>) -> String {
        let ((), log) = capture_filtered(filter(default, stated).unwrap(), || {
            tracing::warn!("own-warn");
            tracing::info!("own-info");
            tracing::debug!("own-debug");
            tracing::warn!(target: "rekindle_transport_ipc::session", "transport-warn");
            tracing::info!(target: "rekindle_transport_ipc::session", "transport-info");
            tracing::debug!(target: "rekindle_transport_ipc::session", "transport-debug");
        });
        log.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The transport logs at `warn` under every general level, never above
    /// a general level that logs less, and at its own level once
    /// `RUST_LOG` names it.
    #[test]
    fn the_transport_is_held_to_warn_until_it_is_named() {
        assert_eq!(
            logged(LevelFilter::INFO, None),
            "own-warn own-info transport-warn"
        );
        assert_eq!(
            logged(LevelFilter::INFO, Some("")),
            "own-warn own-info transport-warn"
        );
        assert_eq!(
            logged(LevelFilter::INFO, Some("debug")),
            "own-warn own-info own-debug transport-warn"
        );
        assert_eq!(
            logged(
                LevelFilter::INFO,
                Some("debug,rekindle_transport_ipc=debug")
            ),
            "own-warn own-info own-debug transport-warn transport-info transport-debug"
        );
        assert_eq!(logged(LevelFilter::OFF, None), "");
        assert_eq!(logged(LevelFilter::INFO, Some("off")), "");
        assert_eq!(logged(LevelFilter::WARN, None), "own-warn transport-warn");
        assert_eq!(
            logged(LevelFilter::OFF, Some("info")),
            "own-warn own-info transport-warn"
        );
    }

    /// An event is captured although a thread with no subscriber reached it
    /// first, as another test of the process does.
    #[test]
    fn an_event_first_reached_on_another_thread_is_captured() {
        fn reported() {
            tracing::warn!("reported");
        }
        let ((), log) = capture_log(tracing::Level::WARN, || {
            std::thread::spawn(reported).join().unwrap();
            reported();
        });
        assert_eq!(log.trim(), "reported");
    }

    #[test]
    fn directives_state_the_default_the_quiet_targets_and_what_is_stated() {
        assert_eq!(
            directives(LevelFilter::INFO, None),
            "info,rekindle_transport_ipc=warn"
        );
        assert_eq!(
            directives(LevelFilter::OFF, None),
            "off,rekindle_transport_ipc=off"
        );
        assert_eq!(
            directives(LevelFilter::INFO, Some("error,sesame_bus=trace")),
            "info,rekindle_transport_ipc=error,error,sesame_bus=trace"
        );
    }

    #[test]
    fn a_directive_the_filter_does_not_read_is_an_error_that_states_it() {
        let error = filter(LevelFilter::INFO, Some("sesame_bus=loud")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid RUST_LOG directive: 'sesame_bus=loud'"
        );
        assert!(
            std::error::Error::source(&error)
                .unwrap()
                .is::<tracing_subscriber::filter::ParseError>()
        );
    }

    /// Each process's stream, format and default level are this table's.
    #[test]
    fn each_process_has_its_format_and_default_level() {
        for (process, format, level) in [
            (
                Process::Daemon(Format::Json),
                Format::Json,
                LevelFilter::INFO,
            ),
            (
                Process::Daemon(Format::Pretty),
                Format::Pretty,
                LevelFilter::INFO,
            ),
            (Process::CommandLine, Format::Pretty, LevelFilter::OFF),
            (Process::Helper, Format::Json, LevelFilter::WARN),
            (Process::Mounter, Format::Json, LevelFilter::INFO),
        ] {
            assert_eq!(
                (process.format(), process.default_level()),
                (format, level),
                "{process:?}"
            );
        }
    }

    /// A daemon's command line states the format by name, and `json`
    /// where it states none. Any other name is refused.
    #[cfg(feature = "clap")]
    #[test]
    fn a_daemons_command_line_states_json_or_pretty() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            logging: DaemonArguments,
        }
        let stated = |arguments: &[&str]| {
            Cli::try_parse_from(std::iter::once(&"daemon").chain(arguments))
                .map(|cli| cli.logging.log_format)
        };
        assert_eq!(stated(&["--log-format", "json"]).ok(), Some(Format::Json));
        assert_eq!(
            stated(&["--log-format", "pretty"]).ok(),
            Some(Format::Pretty)
        );
        assert!(stated(&["--log-format", "jsno"]).is_err());
    }
}
