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

use sesame_types::v1::{Daemon, HelperProtections};

/// Run `daemon` as this module states. Returns for the process that is to
/// run the daemon itself, with the set of helper protections that are not
/// in effect for it, which the floor `[global.sandbox] require_helper` is
/// held to: every one for a process the user's service manager runs, and
/// for the service the helper started, those the helper stated to it. Does
/// not return for the process that stands for a service.
///
/// # Errors
///
/// The helper serves the daemon and did not run it; the session variables
/// could not be handed over or taken; the helper could not be asked, or
/// its statement to the service is not one.
pub fn enter(
    daemon: Daemon,
    owner: &std::sync::Arc<sesame_types::v1::exact::driver::Governance>,
) -> anyhow::Result<HelperProtections> {
    #[cfg(target_os = "linux")]
    {
        linux::enter(daemon, owner)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (daemon, owner);
        Ok(HelperProtections::ALL)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::sync::Arc;

    use anyhow::Context;
    use sesame_layout::v1::{Environment, Layout, file};
    use sesame_platform_linux::v1::notify;
    use sesame_platform_linux::v1::seqpacket::{self, ClientError, Connection};
    use sesame_storage_protocol::v1::service::{
        ReloadServiceRequest, RunServiceRequest, ServiceEnd,
    };
    use sesame_storage_protocol::v1::{
        self as helper, CallError, HelperErrorCode, MAX_MESSAGE_SIZE, NegotiationError,
    };
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_types::v1::exact::Held;
    use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
    use sesame_types::v1::{
        Daemon, HelperCapability, HelperProtection, HelperProtections, PrivateCause,
        SERVICE_EXCHANGE_TIMEOUT,
    };
    use tokio::io::AsyncReadExt;

    use crate::v1::{Shutdown, Watchdog};

    pub(super) fn enter(
        daemon: Daemon,
        owner: &Arc<Governance>,
    ) -> anyhow::Result<HelperProtections> {
        let layout = Layout::from_process();
        if is_the_service() {
            take_session(&layout, daemon)?;
            return stated_unenforced();
        }
        // The user's service manager runs this process: no helper
        // protection is in effect for it.
        let unserved = || Ok(HelperProtections::ALL);
        let Some(connection) = offered(owner, &layout, daemon)? else {
            return unserved();
        };
        hand_session(&layout, daemon)?;
        let Some(hold) = run(connection, daemon)? else {
            return unserved();
        };
        std::process::exit(stand_for(&layout, daemon, hold, owner)?);
    }

    /// The helper protections the helper stated, to this service, are not
    /// in effect: the names its unit's environment holds, which the
    /// helper alone writes. A unit that states none is not one this
    /// build's helper started, and its service does not run.
    #[expect(
        clippy::disallowed_methods,
        reason = "Daemon::HELPER_UNENFORCED_VARIABLE is the storage helper's statement to the service's process, not a location"
    )]
    fn stated_unenforced() -> anyhow::Result<HelperProtections> {
        match std::env::var(Daemon::HELPER_UNENFORCED_VARIABLE) {
            Ok(stated) => sesame_types::v1::named::<HelperProtection>(&stated).map_err(|name| {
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

    /// The negotiated socket and its outgoing grant stay together until
    /// the single run or reload exchange consumes them.
    struct ServiceConnection<'a> {
        scope: helper::HelperRpc<'a>,
        socket: Connection,
    }

    impl<'a> ServiceConnection<'a> {
        fn negotiate(
            owner: &'a Governance,
            mut socket: Connection,
        ) -> Result<Self, NegotiationError<ClientError>> {
            let scope = helper::HelperRpc::new(owner).with_send_capacity(socket.capacity());
            helper::negotiate(
                &scope,
                |record| socket.exchange(record),
                &uuid::Uuid::now_v7().to_string(),
                env!("CARGO_PKG_VERSION"),
                HelperCapability::Service.into(),
            )?;
            Ok(Self { scope, socket })
        }
    }

    /// Connect only for sessions in the account's default directories.
    fn connect(layout: &Layout, daemon: Daemon) -> anyhow::Result<Option<Connection>> {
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
        let connection = match seqpacket::connect_to_root(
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
        Ok(Some(connection))
    }

    fn offered<'a>(
        owner: &'a Governance,
        layout: &Layout,
        daemon: Daemon,
    ) -> anyhow::Result<Option<ServiceConnection<'a>>> {
        let Some(connection) = connect(layout, daemon)? else {
            return Ok(None);
        };
        match ServiceConnection::negotiate(owner, connection) {
            Ok(negotiated) => Ok(Some(negotiated)),
            Err(NegotiationError::Incompatible(incompatible)) => {
                tracing::info!(%daemon, %incompatible, "Storage helper offers no service capability for this build, running under the user service manager");
                Ok(None)
            }
            Err(NegotiationError::Call(error)) => {
                Err(error).context("Failed to negotiate with storage helper")
            }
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

    /// Ask the helper to run `daemon`; the hold of the service it started,
    /// or `None` where it does not serve this account, this installation
    /// or this request, with why logged.
    fn run(
        mut connection: ServiceConnection<'_>,
        daemon: Daemon,
    ) -> anyhow::Result<Option<OwnedFd>> {
        let running = helper::call_holding(
            &connection.scope,
            |record| connection.socket.exchange_holding(record),
            &uuid::Uuid::now_v7().to_string(),
            RunServiceRequest {
                daemon,
                authorization: AuthorizationEvidence::default(),
            },
        );
        match running {
            Ok((running, hold)) => {
                let unit: &str = running.unit.as_ref();
                tracing::info!(%daemon, unit, "Started as a system service");
                Ok(Some(hold))
            }
            Err(CallError::Helper(refusal)) if not_served(refusal.code) => {
                tracing::info!(
                    %daemon,
                    code = %refusal.code,
                    "Storage helper declined the service, running under the user service \
                     manager"
                );
                Ok(None)
            }
            // The helper states that the service did not start, and the
            // service's own journal why.
            Err(error) => Err(error).with_context(|| {
                format!(
                    "Failed to start {daemon} as a system service. `journalctl -u {}` states the \
                     failure",
                    daemon.account_unit(sesame_platform_unix::v1::process::effective_uid())
                )
            }),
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
    fn stand_for(
        layout: &Layout,
        daemon: Daemon,
        hold: OwnedFd,
        owner: &Arc<Governance>,
    ) -> anyhow::Result<i32> {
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
            let hold = register_hold(hold).context("Failed to register service hold")?;
            // Keep any partial result across reload and watchdog notifications.
            let mut ended = std::pin::pin!(service_end(hold, owner.scope()));
            notify::notify_ready();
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
                    end = &mut ended => return Ok(exit_status(daemon, lent(&end))),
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
                        let owner = Arc::clone(owner);
                        drop(tokio::spawn(async move {
                            reloaded(&owner, layout, daemon).await;
                        }));
                    }
                    () = watchdog.kept() => {}
                }
            }
        });
        // The hold closed with the future. A reload may still be with the helper.
        runtime.shutdown_background();
        status
    }

    #[derive(Debug)]
    enum ReloadError {
        Worker(PrivateCause),
        Connect(PrivateCause),
        Unconfigured,
        Negotiate(helper::AsyncNegotiationError<PrivateCause>),
        Reload(helper::AsyncCallError<PrivateCause>),
    }

    impl ReloadError {
        fn class(&self) -> &'static str {
            match self {
                Self::Worker(_) => "worker",
                Self::Connect(_) => "connect",
                Self::Unconfigured => "unconfigured",
                Self::Negotiate(helper::NegotiationFailure::Incompatible(error)) => error.class(),
                Self::Negotiate(helper::NegotiationFailure::Call(error)) | Self::Reload(error) => {
                    error.class()
                }
            }
        }
    }

    impl std::fmt::Display for ReloadError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.class())
        }
    }

    impl std::error::Error for ReloadError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Worker(cause) | Self::Connect(cause) => Some(cause),
                Self::Unconfigured => None,
                Self::Negotiate(error) => Some(error),
                Self::Reload(error) => Some(error),
            }
        }
    }

    struct ReloadSocket(Connection);

    impl helper::BlockingExchange for ReloadSocket {
        type Error = PrivateCause;

        fn send_capacity(&self) -> usize {
            self.0.capacity()
        }

        fn exchange(
            &mut self,
            bytes: &[u8],
        ) -> Result<sesame_types::v1::GuardedRecord, Self::Error> {
            self.0.exchange(bytes).map_err(PrivateCause::new)
        }
    }

    #[derive(Clone, Copy)]
    struct ReloadErrors;

    impl sesame_storage_tokio::v1::ExchangeErrors<PrivateCause> for ReloadErrors {
        fn retired(self) -> PrivateCause {
            PrivateCause::new(ClientError::RetiredDeliveryUnknown)
        }
        fn worker(self, error: tokio::task::JoinError) -> PrivateCause {
            PrivateCause::new(error)
        }
    }

    impl From<helper::ConnectError<PrivateCause>> for ReloadError {
        fn from(error: helper::ConnectError<PrivateCause>) -> Self {
            match error {
                helper::ConnectError::Stopped(stop) => Self::Connect(PrivateCause::new(stop)),
                helper::ConnectError::Worker(cause) => Self::Worker(cause),
                helper::ConnectError::Open(cause) => Self::Connect(cause),
            }
        }
    }

    async fn request_reload(
        owner: &Governance,
        layout: Layout,
        daemon: Daemon,
    ) -> Result<helper::Reply<ReloadServiceRequest>, ReloadError> {
        let deadline = tokio::time::Instant::now() + SERVICE_EXCHANGE_TIMEOUT;
        let io = sesame_storage_tokio::v1::TokioIo::new(deadline, ReloadErrors);
        let channel = helper::BlockingIo::connect(io, move || {
            connect(&layout, daemon).map_err(PrivateCause::new)
        })
        .await?
        .ok_or(ReloadError::Unconfigured)?;
        let channel = ReloadSocket(channel);
        let rpc = helper::BlockingExchange::rpc(&channel, owner);
        let mut socket = Some(channel);
        rpc.negotiate_blocking(
            io,
            &mut socket,
            &uuid::Uuid::now_v7().to_string(),
            env!("CARGO_PKG_VERSION"),
            HelperCapability::Service.into(),
        )
        .await
        .map_err(ReloadError::Negotiate)?;
        rpc.call_blocking(
            io,
            &mut socket,
            &uuid::Uuid::now_v7().to_string(),
            ReloadServiceRequest { daemon },
        )
        .await
        .map_err(ReloadError::Reload)
    }

    /// Relay a reload to the service: the manager is told a reload began,
    /// the helper has the service reload, and the manager is told it
    /// ended. A reload the helper does not complete is logged; the
    /// service runs on under what it had applied.
    async fn reloaded(owner: &Governance, layout: Layout, daemon: Daemon) {
        notify::notify_reloading();
        match request_reload(owner, layout, daemon).await {
            Ok(reloaded) => {
                let unit: &str = reloaded.unit.as_ref();
                tracing::info!(%daemon, unit, "Reloaded service");
            }
            Err(error) => {
                tracing::error!(%daemon, class = error.class(), errno = ?PrivateCause::errno(&error), "Failed to reload service");
            }
        }
        notify::notify_ready();
    }

    fn register_hold(hold: OwnedFd) -> io::Result<tokio::net::UnixStream> {
        let socket = UnixStream::from(hold);
        socket.set_nonblocking(true)?;
        tokio::net::UnixStream::from_std(socket)
    }

    /// Only EOF commits a complete result. The extra byte distinguishes an
    /// exact fit from a longer record without waiting for an oversized sender.
    async fn service_end(
        hold: tokio::net::UnixStream,
        scope: Scope<'_, ServiceEnd>,
    ) -> anyhow::Result<Option<Held<ServiceEnd>>> {
        read_end(hold, scope, || tokio::time::sleep(SERVICE_EXCHANGE_TIMEOUT)).await
    }

    /// A read end, lent: what [`exit_status`] judges.
    fn lent(
        end: &anyhow::Result<Option<Held<ServiceEnd>>>,
    ) -> Result<Option<&ServiceEnd>, &anyhow::Error> {
        end.as_ref().map(Option::as_deref)
    }

    async fn read_end<D: std::future::Future<Output = ()>>(
        mut hold: tokio::net::UnixStream,
        scope: Scope<'_, ServiceEnd>,
        deadline: impl FnOnce() -> D,
    ) -> anyhow::Result<Option<Held<ServiceEnd>>> {
        let mut record = [0; ServiceEnd::BYTES + 1];
        let mut used = 0;
        loop {
            match hold.read(&mut record[used..]).await {
                Ok(0) if used == 0 => return Ok(None),
                Ok(0) => break,
                Ok(count) => {
                    used += count;
                    if used > scope.bytes() {
                        return Err(sesame_types::v1::OutputError::TooLarge.into());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        // The service may run indefinitely. Only its completed report has
        // an exchange deadline.
        let end = ServiceEnd::decode_async(&scope, &record[..used], deadline())
            .await
            .context("service result decoder stopped")??;
        Ok(Some(end))
    }

    /// The status this process ends with for how its service ended: the
    /// service's own where it exited with one, success for a success, and
    /// failure for any other end, a helper that ended without telling one
    /// among them.
    fn exit_status(daemon: Daemon, end: Result<Option<&ServiceEnd>, &anyhow::Error>) -> i32 {
        match end {
            Ok(Some(ServiceEnd::Success)) => {
                tracing::info!(%daemon, "Service ended");
                0
            }
            Ok(Some(ServiceEnd::Exited { status })) => {
                let status = status.get();
                tracing::error!(%daemon, status, "Service exited");
                i32::from(status)
            }
            Ok(Some(ServiceEnd::Failed { result })) => {
                tracing::error!(%daemon, result = result.as_str(), "Service failed");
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
                .context("Unknown session variable")?;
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
        use std::io::Read;
        use std::path::Path;

        use sesame_storage_protocol::v1::service::FailureStatus;
        use sesame_types::v1::exact::identifier::Text;

        use super::*;

        fn exited(status: u8) -> ServiceEnd {
            ServiceEnd::Exited {
                status: FailureStatus::new(status).unwrap(),
            }
        }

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
            let record = b"WAYLAND_DISPLAY=wayland-1\0PATH=/usr/bin:/bin\0LANG=C.UTF-8\xff\0";
            assert_eq!(encoded(&variables()), record);
            assert_eq!(decoded(record).unwrap(), variables());
            assert_eq!(encoded(&[]), b"");
            assert_eq!(decoded(&[]).unwrap(), Vec::<(&str, OsString)>::new());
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
                assert!(decoded(refused).is_err(), "invalid session record accepted");
            }
            let error = decoded(b"PATH=/bin\0private-name=private-value\0").unwrap_err();
            assert_eq!(error.to_string(), "Unknown session variable");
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

        #[test]
        fn reload_diagnostics_distinguish_failures_without_rendering_private_causes() {
            use helper::{AsyncCallError, Incompatible};
            use sesame_types::v1::exact::driver::Stopped;
            let private = PrivateCause::new(io::Error::other("private-marker"));
            for (error, class) in [
                (
                    ReloadError::Negotiate(helper::NegotiationFailure::Incompatible(
                        Incompatible::Missing(HelperCapability::Service),
                    )),
                    "missing-capability",
                ),
                (
                    ReloadError::Negotiate(helper::NegotiationFailure::Incompatible(
                        Incompatible::Version { helper: 1 },
                    )),
                    "protocol-version",
                ),
                (
                    ReloadError::Reload(AsyncCallError::BeforeSend(Stopped::Deadline)),
                    "request-deadline",
                ),
                (
                    ReloadError::Reload(AsyncCallError::AfterSend(Stopped::Deadline)),
                    "reply-deadline",
                ),
                (
                    ReloadError::Reload(AsyncCallError::Call(CallError::Exchange(private.clone()))),
                    "exchange",
                ),
                (
                    ReloadError::from(helper::ConnectError::Stopped(Stopped::Deadline)),
                    "connect",
                ),
                (ReloadError::Worker(private.clone()), "worker"),
                (ReloadError::Connect(private), "connect"),
                (ReloadError::Unconfigured, "unconfigured"),
            ] {
                assert_eq!(error.class(), class);
                assert_eq!(error.to_string(), class);
                assert!(!format!("{error:?}").contains("private-marker"));
            }
            let denied = ReloadError::Connect(PrivateCause::new(io::Error::from_raw_os_error(13)));
            assert_eq!(PrivateCause::errno(&denied), Some(13));
        }

        #[test]
        fn a_short_socket_grant_refuses_service_negotiation_before_send() {
            let directory = tempfile::tempdir().unwrap();
            let (listener, path) = seqpacket::listening(directory.path());
            let server = std::thread::spawn(move || seqpacket::admitting(&listener));
            let owner = Governance::start();
            let connection = seqpacket::connect(
                &path,
                sesame_platform_unix::v1::process::effective_uid(),
                seqpacket::Bounds {
                    admission: SERVICE_EXCHANGE_TIMEOUT,
                    exchange: SERVICE_EXCHANGE_TIMEOUT,
                },
                1,
            )
            .unwrap();
            let socket = server.join().unwrap();
            let result = ServiceConnection::negotiate(&owner, connection);
            assert!(matches!(
                result,
                Err(NegotiationError::Call(CallError::RequestTooLarge))
            ));
            drop(result);
            assert_eq!(rustix::io::read(&socket, &mut [0; 1]), Ok(0));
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
        #[tokio::test]
        async fn a_complete_service_record_at_the_limit_requires_eof() {
            use std::io::Write;
            // `[2, {0: h'..'}]` around a result of 1,017 bytes: a record of
            // exactly the hold's bound.
            let spelled = "x".repeat(ServiceEnd::BYTES - 7);
            let record = [
                &[0x82, 0x02, 0xa1, 0x00, 0x59, 0x03, 0xf9][..],
                spelled.as_bytes(),
            ]
            .concat();
            assert_eq!(record.len(), ServiceEnd::BYTES);
            let owner = Governance::start();
            for suffix in [&b""[..], &[0x00], &[0xa0, 0xa0]] {
                let (mut helper, daemon) = UnixStream::pair().unwrap();
                helper.write_all(&record).unwrap();
                helper.write_all(suffix).unwrap();
                let mut result = std::pin::pin!(service_end(
                    register_hold(daemon.into()).unwrap(),
                    owner.scope()
                ));
                if suffix.is_empty() {
                    tokio::select! {
                        biased;
                        end = &mut result => panic!("premature result: {end:?}"),
                        () = tokio::task::yield_now() => {}
                    }
                    drop(helper);
                    let end = result.await;
                    let expected = ServiceEnd::Failed {
                        result: Text::from(spelled.as_str()),
                    };
                    assert_eq!(lent(&end).unwrap(), Some(&expected));
                    drop(end);
                    assert_eq!(owner.active(), 0);
                } else {
                    assert!(matches!(
                        tokio::time::timeout(std::time::Duration::from_secs(2), result)
                            .await
                            .unwrap()
                            .unwrap_err()
                            .downcast_ref::<sesame_types::v1::OutputError>(),
                        Some(sesame_types::v1::OutputError::TooLarge)
                    ));
                }
            }
        }

        #[tokio::test]
        async fn only_nonempty_eof_starts_the_decode_deadline() {
            use std::io::Write;
            let owner = Governance::start();
            // No record, and a success: `0`.
            for bytes in [&b""[..], &[0x00]] {
                let (mut helper, daemon) = UnixStream::pair().unwrap();
                let hold = register_hold(daemon.into()).unwrap();
                helper.write_all(bytes).unwrap();
                let started = std::cell::Cell::new(false);
                let mut result = std::pin::pin!(read_end(hold, owner.scope(), || {
                    started.set(true);
                    std::future::ready(())
                }));
                tokio::select! {
                    biased;
                    end = &mut result => panic!("premature result: {end:?}"),
                    () = tokio::task::yield_now() => {}
                }
                assert!(!started.get());
                drop(helper);
                let end = result.await;
                if bytes.is_empty() {
                    assert_eq!(lent(&end).unwrap(), None);
                    assert!(!started.get());
                } else {
                    assert_eq!(
                        end.unwrap_err().to_string(),
                        "service result decoder stopped"
                    );
                    assert!(started.get());
                }
                assert_eq!(owner.active(), 0);
            }
        }

        #[tokio::test]
        async fn invalid_service_reports_never_publish_an_exit_status() {
            use sesame_types::v1::exact::DecodeError;
            use std::io::Write;
            let owner = Governance::start();
            for (bytes, expected) in [
                // `[1, {0: 0}]`: an exit of status zero; the same cut short
                // of its status; and a success followed by a text.
                (&[0x82, 0x01, 0xa1, 0x00, 0x00][..], DecodeError::Malformed),
                (&[0x82, 0x01, 0xa1, 0x00], DecodeError::Malformed),
                (b"\x00\x6eprivate marker", DecodeError::Trailing),
            ] {
                let (mut helper, daemon) = UnixStream::pair().unwrap();
                helper.write_all(bytes).unwrap();
                drop(helper);
                let end = service_end(register_hold(daemon.into()).unwrap(), owner.scope()).await;
                let error = lent(&end).unwrap_err();
                let record = error.downcast_ref::<helper::RecordError>().unwrap();
                assert_eq!(record.codec_class(), expected);
                assert!(!format!("{error:#}").contains("private marker"));
                assert_eq!(exit_status(Daemon::Secrets, lent(&end)), 1);
                assert_eq!(owner.active(), 0);
            }
        }

        #[tokio::test]
        async fn cancelling_an_idle_reader_closes_the_hold_immediately() {
            let owner = Governance::start();
            let (mut helper, daemon) = UnixStream::pair().unwrap();
            helper.set_nonblocking(true).unwrap();
            {
                let hold = register_hold(daemon.into()).unwrap();
                tokio::select! {
                    biased;
                    end = service_end(hold, owner.scope()) => panic!("unexpected result: {end:?}"),
                    () = tokio::task::yield_now() => {}
                }
            }
            assert_eq!(helper.read(&mut [0]).unwrap(), 0);
            assert_eq!(owner.active(), 0);
        }

        #[tokio::test]
        async fn a_holds_end_is_the_record_written_before_it_closed() {
            use std::io::Write;
            let owner = Governance::start();
            let (mut helper, daemon) = UnixStream::pair().unwrap();
            let hold = register_hold(daemon.into()).unwrap();
            // `[1, {0: 3}]`, written in two parts.
            helper.write_all(&[0x82, 0x01]).unwrap();
            hold.readable().await.unwrap();
            let mut end = std::pin::pin!(service_end(hold, owner.scope()));
            tokio::select! {
                biased;
                result = &mut end => panic!("partial result: {result:?}"),
                () = tokio::task::yield_now() => {}
            }
            helper.write_all(&[0xa1, 0x00, 0x03]).unwrap();
            drop(helper);
            let ended = end.await;
            assert_eq!(lent(&ended).unwrap(), Some(&exited(3)));
            assert_eq!(exit_status(Daemon::Secrets, lent(&ended)), 3);
            let (helper, daemon) = UnixStream::pair().unwrap();
            drop(helper);
            let closed = service_end(register_hold(daemon.into()).unwrap(), owner.scope()).await;
            assert_eq!(lent(&closed).unwrap(), None);
            assert_eq!(exit_status(Daemon::Secrets, lent(&closed)), 1);
            assert_eq!(exit_status(Daemon::Secrets, Ok(Some(&exited(255)))), 255);
            assert_eq!(
                exit_status(Daemon::Secrets, Ok(Some(&ServiceEnd::Success))),
                0
            );
        }
    }
}
