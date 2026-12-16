//! A daemon as a service of the system's service manager.
//!
//! A user's service manager builds a unit's mount and network namespaces
//! in a user namespace its user owns, where any process of the user
//! attaches to the daemon; the system's builds them in the initial one
//! (`sesame_types::v1::ProcessProtection`). The shipped units are the
//! user's manager's and state none. Where the storage helper is installed,
//! the process that manager starts asks the helper to have the system's
//! manager run the daemon with them, and stands for it in the user's
//! manager, as `systemd-run` stands for the unit it started
//! (systemd `src/run/run.c`, `start_transient_service`):
//!
//! ```text
//! user's manager ── starts ──▶ this process (the unit's main process)
//!   session variables written to Layout::service_session_file
//!   RunService(daemon) ──▶ helper ──▶ system's manager starts the service
//!   reply: the service is ready, and the hold ──▶ READY=1
//!   SIGHUP ──▶ RELOADING=1, ReloadService(daemon), READY=1
//!   the hold reads the service's end ──▶ this process exits with it
//!   this process ends (a stop, a kill) ──▶ the hold closes ──▶ the helper
//!     stops the service
//! ```
//!
//! The service's own process is given [`Daemon::ACCOUNT_UNIT_VARIABLE`]:
//! it takes the session variables it was handed into its environment, by
//! executing itself once, and runs as the daemon.
//!
//! A host without the helper, a helper that does not offer the capability
//! or does not serve this account or this installation, and a session
//! whose directories are not the account's defaults each leave the daemon
//! running under the user's manager, which the daemon's enforcement reports and
//! the floors of `[global.sandbox]` hold. A helper that serves the daemon
//! and does not run it is an error: the daemon does not start.

#[cfg(not(target_os = "linux"))]
use sesame_types::v1::Condition;
use sesame_types::v1::{Daemon, HelperProtection};

/// Run `daemon` as this module states. Returns for the process that is to
/// run the daemon itself, with the helper protections that are not in
/// effect for it, which the floor `[global.sandbox] require_helper` is
/// held to: every one for a process the user's service manager runs, and
/// for the service the helper started, those the helper stated to it. Does
/// not return for the process that stands for a service.
///
/// # Errors
///
/// The helper serves the daemon and did not run it; the session variables
/// could not be handed over or taken; the helper could not be asked, or
/// its statement to the service is not one.
pub fn enter(daemon: Daemon) -> anyhow::Result<Vec<HelperProtection>> {
    #[cfg(target_os = "linux")]
    {
        linux::enter(daemon)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = daemon;
        Ok(HelperProtection::ALL.to_vec())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{OsStr, OsString};
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::Path;

    use anyhow::Context;
    use sesame_layout::v1::{Environment, Layout, file};
    use sesame_platform_linux::v1::seqpacket::{self, ClientError, Connection};
    use sesame_platform_linux::v1::systemd;
    use sesame_storage_protocol::v1::service::{
        MAX_SERVICE_END_SIZE, ReloadServiceRequest, RunServiceRequest, ServiceEnd,
    };
    use sesame_storage_protocol::v1::{
        self as helper, CallError, HelperCall, HelperCapability, HelperErrorCode, MAX_MESSAGE_SIZE,
        NegotiationError,
    };
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_types::v1::{Condition, Daemon, HelperProtection, SERVICE_EXCHANGE_TIMEOUT};

    use crate::v1::{Shutdown, Watchdog};

    pub(super) fn enter(daemon: Daemon) -> anyhow::Result<Vec<HelperProtection>> {
        let layout = Layout::from_process();
        if is_the_service() {
            take_session(&layout, daemon)?;
            return stated_unenforced();
        }
        // The user's service manager runs this process: no helper
        // protection is in effect for it.
        let unserved = || Ok(<HelperProtection as Condition>::ALL.to_vec());
        let Some(mut connection) = offered(&layout, daemon)? else {
            return unserved();
        };
        hand_session(&layout, daemon)?;
        let Some(hold) = run(&mut connection, daemon)? else {
            return unserved();
        };
        drop(connection);
        std::process::exit(stand_for(&layout, daemon, hold)?);
    }

    /// The helper protections the helper stated, to this service, are not
    /// in effect: the names its unit's environment holds, which the
    /// helper alone writes. A unit that states none is not one this
    /// build's helper started, and its service does not run.
    #[expect(
        clippy::disallowed_methods,
        reason = "Daemon::HELPER_UNENFORCED_VARIABLE is the storage helper's statement to the service's process, not a location"
    )]
    fn stated_unenforced() -> anyhow::Result<Vec<HelperProtection>> {
        match std::env::var(Daemon::HELPER_UNENFORCED_VARIABLE) {
            Ok(stated) => sesame_types::v1::named(&stated).map_err(|name| {
                anyhow::anyhow!(
                    "Unknown helper protection in {}: {name}",
                    Daemon::HELPER_UNENFORCED_VARIABLE
                )
            }),
            Err(error) => Err(anyhow::anyhow!(
                "Failed to read {}: {error}",
                Daemon::HELPER_UNENFORCED_VARIABLE
            )),
        }
    }

    /// Whether this process is the service the system's manager runs: the
    /// helper names the unit to it.
    #[expect(
        clippy::disallowed_methods,
        reason = "Daemon::ACCOUNT_UNIT_VARIABLE is the storage helper's statement to the service's process, not a location"
    )]
    fn is_the_service() -> bool {
        std::env::var_os(Daemon::ACCOUNT_UNIT_VARIABLE).is_some()
    }

    /// A connection to a helper that offers the capability, for a session
    /// in the account's default directories; `None` where the daemon runs
    /// under the user's manager, with why logged.
    fn offered(layout: &Layout, daemon: Daemon) -> anyhow::Result<Option<Connection>> {
        let Some(socket) = layout.storage_helper_socket() else {
            return Ok(None);
        };
        if let Some(differs) = overridden(layout)? {
            tracing::info!(
                %daemon,
                differs,
                "Session directory differs from the account default, running under the user \
                 service manager"
            );
            return Ok(None);
        }
        let mut connection = match seqpacket::connect_to_root(
            socket,
            SERVICE_EXCHANGE_TIMEOUT,
            MAX_MESSAGE_SIZE,
        ) {
            Ok(connection) => connection,
            // No socket: no helper is installed.
            Err(ClientError::Unavailable { cause, .. })
                if cause.kind() == std::io::ErrorKind::NotFound =>
            {
                tracing::debug!(%daemon, "Storage helper socket absent, running under the user service manager");
                return Ok(None);
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to reach storage helper at {}", socket.display())
                });
            }
        };
        let negotiated = helper::negotiate(
            |record| connection.exchange(record),
            &uuid::Uuid::now_v7().to_string(),
            env!("CARGO_PKG_VERSION"),
            &[HelperCapability::Service],
        );
        match negotiated {
            Ok(_) => Ok(Some(connection)),
            Err(NegotiationError::Incompatible(incompatible)) => {
                tracing::info!(%daemon, %incompatible, "Storage helper offers no service capability for this build, running under the user service manager");
                Ok(None)
            }
            Err(NegotiationError::Call(error)) => Err(anyhow::anyhow!(
                "Failed to negotiate with storage helper: {error}"
            )),
        }
    }

    /// The first of the daemons' directories that this session places
    /// elsewhere than the account's defaults, which are what the helper
    /// names to the system's manager; `None` when none is.
    fn overridden(layout: &Layout) -> anyhow::Result<Option<&'static str>> {
        let uid = sesame_platform_unix::v1::process::effective_uid();
        let home = sesame_platform_unix::v1::account::home_for_uid(uid)
            .context("Failed to read account database")?;
        let Some(home) = home else {
            return Ok(Some("home directory"));
        };
        Ok(differing(layout, &Layout::of_account(&home, uid)))
    }

    /// The first of the daemons' directories `layout` places elsewhere
    /// than `account` does.
    fn differing(layout: &Layout, account: &Layout) -> Option<&'static str> {
        [
            (
                "configuration directory",
                layout.config_dir().ok(),
                account.config_dir().ok(),
            ),
            (
                "cache directory",
                layout.cache_dir().ok(),
                account.cache_dir().ok(),
            ),
            (
                "runtime directory",
                layout.runtime_dir().ok(),
                account.runtime_dir().ok(),
            ),
        ]
        .into_iter()
        .find_map(|(what, here, default)| (here.is_none() || here != default).then_some(what))
    }

    /// One call of the helper on `connection`.
    fn ask<R: HelperCall>(
        connection: &mut Connection,
        request: R,
    ) -> Result<R::Response, CallError<ClientError>> {
        helper::call(
            |record| connection.exchange(record),
            &uuid::Uuid::now_v7().to_string(),
            request,
        )
    }

    /// Ask the helper to run `daemon`; the hold of the service it started,
    /// or `None` where it does not serve this account, this installation
    /// or this request, with why logged.
    fn run(connection: &mut Connection, daemon: Daemon) -> anyhow::Result<Option<OwnedFd>> {
        let mut hold = None;
        let running = helper::call(
            |record| {
                let (reply, carried) = connection.exchange_holding(record)?;
                hold = carried;
                Ok::<_, ClientError>(reply)
            },
            &uuid::Uuid::now_v7().to_string(),
            RunServiceRequest {
                daemon,
                authorization: AuthorizationEvidence::default(),
            },
        );
        match running {
            Ok(running) => {
                let hold = hold.with_context(|| {
                    format!("Storage helper started {} without a hold", running.unit)
                })?;
                tracing::info!(%daemon, unit = %running.unit, "Started as a system service");
                Ok(Some(hold))
            }
            Err(CallError::Helper(refusal)) if not_served(refusal.code) => {
                tracing::info!(
                    %daemon,
                    code = %refusal.code,
                    reason = %refusal.message,
                    "Storage helper declined the service, running under the user service \
                     manager"
                );
                Ok(None)
            }
            Err(error) => Err(anyhow::anyhow!(
                "Failed to start {daemon} as a system service: {error}"
            )),
        }
    }

    /// Whether `code` is the helper not serving the request, as its
    /// `service_error` states: no capability, a precondition of the host,
    /// or its authority's refusal. Any other code is a service it serves
    /// and did not run.
    const fn not_served(code: HelperErrorCode) -> bool {
        matches!(
            code,
            HelperErrorCode::CapabilityUnavailable
                | HelperErrorCode::PreconditionUnmet
                | HelperErrorCode::AuthorizationRequired
                | HelperErrorCode::AuthorizationDenied
        )
    }

    /// Stand for the service in the user's manager until it ends or this
    /// process is stopped; the exit status to end with.
    fn stand_for(layout: &Layout, daemon: Daemon, hold: OwnedFd) -> anyhow::Result<i32> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("Failed to start async runtime")?;
        let status: anyhow::Result<i32> = runtime.block_on(async {
            let mut shutdown =
                Shutdown::register().context("Failed to register termination signals")?;
            // Registered before READY=1, as a reloading unit requires. A
            // daemon whose unit announces no reload listens for none.
            let mut reload = if daemon.service().reloads {
                Some(crate::v1::reload_signal().context("Failed to register reload signal")?)
            } else {
                None
            };
            let mut watchdog = Watchdog::expected();
            let mut ended = tokio::task::spawn_blocking(move || service_end(hold));
            systemd::notify_ready();
            loop {
                tokio::select! {
                    biased;
                    signal = shutdown.wait() => {
                        let signal = signal.context("Failed to receive termination signal")?;
                        // Ending closes the hold, and the helper stops the
                        // service.
                        tracing::info!(%daemon, ?signal, "Stopping, the system service stops with this process");
                        return Ok(0);
                    }
                    end = &mut ended => {
                        return Ok(exit_status(
                            daemon,
                            end.context("Failed to join service result reader")?,
                        ));
                    }
                    Some(()) = async {
                        match &mut reload {
                            Some(reload) => reload.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        // Off this thread: the helper's exchange waits for
                        // the service's reload job, longer than the
                        // watchdog's limit at its bound, and a stop is
                        // answered meanwhile. The manager asks no second
                        // reload before this one announces its end.
                        let layout = layout.clone();
                        drop(tokio::task::spawn_blocking(move || reloaded(&layout, daemon)));
                    }
                    () = watchdog.kept() => {}
                }
            }
        });
        // The hold's reader is blocked in its read where the service still
        // runs, and a reload may be with the helper: the runtime is left
        // without waiting for either.
        runtime.shutdown_background();
        status
    }

    /// Relay a reload to the service: the manager is told a reload began,
    /// the helper has the service reload, and the manager is told it
    /// ended. A reload the helper does not complete is logged; the
    /// service runs on under what it had applied.
    fn reloaded(layout: &Layout, daemon: Daemon) {
        systemd::notify_reloading();
        let asked = offered(layout, daemon).and_then(|connection| {
            let mut connection =
                connection.context("Storage helper offers no service capability")?;
            ask(&mut connection, ReloadServiceRequest { daemon })
                .map_err(|error| anyhow::anyhow!("{error}"))
        });
        match asked {
            Ok(reloaded) => tracing::info!(%daemon, unit = %reloaded.unit, "Reloaded service"),
            Err(error) => {
                tracing::error!(%daemon, error = %format!("{error:#}"), "Failed to reload service");
            }
        }
        systemd::notify_ready();
    }

    /// Read the hold to its end: the record the helper wrote before it
    /// closed, `None` when it closed with none.
    fn service_end(hold: OwnedFd) -> std::io::Result<Option<ServiceEnd>> {
        let mut record = Vec::new();
        UnixStream::from(hold)
            .take(u64::try_from(MAX_SERVICE_END_SIZE).unwrap_or(u64::MAX))
            .read_to_end(&mut record)?;
        if record.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&record)
            .map(Some)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }

    /// The status this process ends with for how its service ended: the
    /// service's own where it exited with one, success for a success, and
    /// failure for any other end, a helper that ended without telling one
    /// among them.
    fn exit_status(daemon: Daemon, end: std::io::Result<Option<ServiceEnd>>) -> i32 {
        match end {
            Ok(Some(ServiceEnd::Success)) => {
                tracing::info!(%daemon, "Service ended");
                0
            }
            Ok(Some(ServiceEnd::Exited { status })) => {
                tracing::error!(%daemon, status, "Service exited");
                i32::from(status)
            }
            Ok(Some(ServiceEnd::Failed { result })) => {
                tracing::error!(%daemon, %result, "Service failed");
                1
            }
            Ok(None) => {
                tracing::error!(%daemon, "Storage helper closed the hold without a service result");
                1
            }
            Err(error) => {
                tracing::error!(%daemon, %error, "Failed to read service result");
                1
            }
        }
    }

    /// Write this session's variables where the service's process reads
    /// them.
    fn hand_session(layout: &Layout, daemon: Daemon) -> anyhow::Result<()> {
        let path = layout.service_session_file(daemon)?;
        file::write(
            &path,
            &encoded(&Environment::session()),
            file::Mode::OwnerOnly,
        )
        .with_context(|| format!("Failed to write session variables to {}", path.display()))
    }

    /// Take the session variables handed to this service into the
    /// process's environment, by executing this program again with them,
    /// where the environment lacks one or holds another value. Returns
    /// when it holds them all, which it does after that execution.
    fn take_session(layout: &Layout, daemon: Daemon) -> anyhow::Result<()> {
        let path = layout.service_session_file(daemon)?;
        let handed = match std::fs::read(&path) {
            Ok(handed) => handed,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to read {}", path.display()));
            }
        };
        let handed = decoded(&handed)
            .with_context(|| format!("Failed to parse session variables in {}", path.display()))?;
        let held = Environment::session();
        let missing: Vec<&(&'static str, OsString)> = handed
            .iter()
            .filter(|variable| !held.contains(variable))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let program = std::env::current_exe().context("Failed to locate own executable")?;
        let error = std::process::Command::new(&program)
            .args(std::env::args_os().skip(1))
            .envs(missing.iter().map(|(name, value)| (name, value)))
            .exec();
        Err(error).with_context(|| format!("Failed to execute {}", program.display()))
    }

    /// `variables` as the session file holds them: `NAME=value`, each
    /// ended by a NUL, as environ(7) holds a process's.
    fn encoded(variables: &[(&'static str, OsString)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (name, value) in variables {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        bytes
    }

    /// The variables a session file holds. Every name is a session
    /// variable's ([`Environment::SESSION_VARIABLES`]), once, with a value.
    fn decoded(bytes: &[u8]) -> anyhow::Result<Vec<(&'static str, OsString)>> {
        let mut variables: Vec<(&'static str, OsString)> = Vec::new();
        let Some(records) = bytes.strip_suffix(&[0]) else {
            anyhow::ensure!(bytes.is_empty(), "Last record lacks its NUL terminator");
            return Ok(variables);
        };
        for record in records.split(|byte| *byte == 0) {
            let at = record
                .iter()
                .position(|byte| *byte == b'=')
                .context("Record lacks `=`")?;
            let (name, value) = (&record[..at], &record[at + 1..]);
            let name = Environment::SESSION_VARIABLES
                .into_iter()
                .find(|known| known.as_bytes() == name)
                .with_context(|| {
                    format!(
                        "Unknown session variable {}",
                        Path::new(OsStr::from_bytes(name)).display()
                    )
                })?;
            anyhow::ensure!(!value.is_empty(), "{name} is empty");
            anyhow::ensure!(
                variables.iter().all(|(held, _)| *held != name),
                "{name} occurs twice"
            );
            variables.push((name, OsString::from_vec(value.to_vec())));
        }
        Ok(variables)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn variables() -> Vec<(&'static str, OsString)> {
            vec![
                ("WAYLAND_DISPLAY", "wayland-1".into()),
                ("PATH", "/usr/bin:/bin".into()),
                ("LANG", OsString::from_vec(b"C.UTF-8\xff".to_vec())),
            ]
        }

        /// A session file is read back as the variables written to it, a
        /// value that is not UTF-8 among them, and no variables as none.
        #[test]
        fn a_sessions_variables_are_read_back_as_written() {
            assert_eq!(decoded(&encoded(&variables())).unwrap(), variables());
            assert!(encoded(&[]).is_empty());
            assert!(decoded(&[]).unwrap().is_empty());
        }

        /// A file that names a variable no session carries, names one
        /// twice, gives one no value, or is cut short is refused whole.
        #[test]
        fn a_session_file_of_any_other_form_is_refused() {
            for refused in [
                &b"LD_PRELOAD=/tmp/x.so\0"[..],
                b"PATH=/usr/bin\0PATH=/bin\0",
                b"PATH=\0",
                b"PATH\0",
                b"PATH=/usr/bin",
                b"SESAME_ACCOUNT_UNIT=x\0",
                b"\0",
            ] {
                assert!(
                    decoded(refused).is_err(),
                    "{}",
                    String::from_utf8_lossy(refused)
                );
            }
        }

        /// A session in the account's default directories differs in
        /// none; one that places a directory elsewhere, or lacks one,
        /// names the first that differs.
        #[test]
        fn a_session_differs_from_its_account_by_the_first_directory_placed_elsewhere() {
            let home = Path::new("/home/alice");
            let account = Layout::of_account(home, 1000);
            assert_eq!(differing(&account, &account), None);
            let with = |change: fn(&mut Environment)| {
                let mut environment = account.environment().clone();
                change(&mut environment);
                differing(&Layout::new(environment), &account)
            };
            assert_eq!(
                with(|e| e.config_home = Some("/srv/config".into())),
                Some("configuration directory")
            );
            assert_eq!(
                with(|e| e.cache_home = Some("/srv/cache".into())),
                Some("cache directory")
            );
            assert_eq!(
                with(|e| e.runtime_dir = Some("/tmp/runtime".into())),
                Some("runtime directory")
            );
            assert_eq!(with(|e| e.runtime_dir = None), Some("runtime directory"));
            // A session variable is no directory of the daemons'.
            assert_eq!(with(|e| e.wayland_display = Some("wayland-1".into())), None);
        }

        /// The helper not serving a request is told from a service it
        /// serves and did not run.
        #[test]
        fn only_a_request_the_helper_does_not_serve_leaves_the_daemon_with_the_users_manager() {
            for code in HelperErrorCode::ALL {
                assert_eq!(
                    not_served(code),
                    matches!(
                        code,
                        HelperErrorCode::CapabilityUnavailable
                            | HelperErrorCode::PreconditionUnmet
                            | HelperErrorCode::AuthorizationRequired
                            | HelperErrorCode::AuthorizationDenied
                    ),
                    "{code}"
                );
            }
            assert!(!not_served(HelperErrorCode::IoError));
            assert!(!not_served(HelperErrorCode::AuthenticationFailed));
        }

        /// The hold's reader reads the record written before the close,
        /// and a close with none as none.
        #[test]
        fn a_holds_end_is_the_record_written_before_it_closed() {
            use std::io::Write;
            let (mut helper, daemon) = UnixStream::pair().unwrap();
            helper
                .write_all(&serde_json::to_vec(&ServiceEnd::Exited { status: 3 }).unwrap())
                .unwrap();
            drop(helper);
            assert_eq!(
                service_end(daemon.into()).unwrap(),
                Some(ServiceEnd::Exited { status: 3 })
            );
            let (helper, daemon) = UnixStream::pair().unwrap();
            drop(helper);
            assert_eq!(service_end(daemon.into()).unwrap(), None);
            assert_eq!(
                exit_status(Daemon::Secrets, Ok(Some(ServiceEnd::Exited { status: 3 }))),
                3
            );
            assert_eq!(
                exit_status(Daemon::Secrets, Ok(Some(ServiceEnd::Success))),
                0
            );
            assert_eq!(exit_status(Daemon::Secrets, Ok(None)), 1);
        }
    }
}
