//! The daemon's process: startup, confinement, the session with the hub,
//! and the loop that serves requests until it is told to stop.

use super::dispatch::{self, Context};
use super::persistence::{self, OperationCustody};
use super::rate_limit::SecretRateLimiter;
use super::unlock::Regulator;
use super::unlock::regulation;
use super::vault::{PARTIAL_UNLOCK_SWEEP_INTERVAL, VaultState};

use anyhow::Context as _;
use clap::Parser;
use sesame_daemon::v1::{Build, DaemonIdentity, EventLoop, LogFormat, Shutdown, Wake};
use sesame_layout::v1::Layout;
use sesame_types::v1::{Confinement, Daemon, SecretsRequest};
use std::time::Duration;
use tokio::time::Instant;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: Daemon::Secrets,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &["secrets"],
};

/// PDS secrets broker daemon.
#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "PDS secrets broker")]
struct Cli {
    /// JIT cache TTL in seconds.
    #[arg(long, default_value = "300", env = "PDS_SECRET_TTL")]
    ttl: u64,

    #[arg(long, value_enum, default_value = "json", env = "PDS_LOG_FORMAT")]
    log_format: LogFormat,
}

/// Run the daemon to its end.
///
/// # Errors
///
/// When it cannot start (logging, the layout, the configuration, the
/// record of transitions, the sandbox, the runtime, the bus), when the
/// session with the hub ends, when the record of transitions stops
/// taking writes, or when native work joined at the end failed. systemd
/// restarts it.
pub(crate) fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    sesame_daemon::v1::init_logging(cli.log_format)?;
    tracing::info!(daemon = %IDENTITY.daemon, "starting");

    #[cfg(target_os = "linux")]
    {
        use sesame_platform_linux::v1::security;
        security::harden_process();
        security::apply_resource_limits(&security::ResourceLimits {
            nofile: 1024,
            memlock_bytes: 64 * 1024 * 1024,
        });
    }

    let (layout, config) = sesame_daemon::v1::startup()?;

    // One writer holds the record: a second secrets daemon stops here,
    // before it joins the bus.
    let operations =
        persistence::open(&layout).context("the record of profile transitions is not opened")?;
    let regulator = Regulator::open(&layout, regulation::now()?)
        .context("the table of failed unlock attempts is not read")?;

    // The secure allocator probes memfd_secret before the sandbox.
    sesame_types::v1::init_secure_memory();

    // The sandbox is applied on the only thread; the runtime's threads
    // and the configuration watcher start inside it.
    let confinement =
        sesame_daemon::v1::confine(&layout, &config, IDENTITY.daemon, Build::Headless)?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(
            &cli,
            layout,
            config,
            confinement,
            operations,
            regulator,
        ))
}

/// The daemon, from its session with the hub to its end, inside the
/// sandbox.
async fn run(
    cli: &Cli,
    layout: Layout,
    config: sesame_config::v1::Config,
    confinement: Confinement,
    mut operations: OperationCustody,
    mut regulator: Regulator,
) -> anyhow::Result<()> {
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        sesame_daemon::v1::watch_config(&layout, config)?,
    );
    let client = sesame_daemon::v1::connect_bus(&layout, &IDENTITY).await?;
    events.candidate()?.applied(&client).await;
    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::systemd::notify_ready();
    tracing::info!("ready: every vault is locked until its factors are submitted");

    // The application state is shared with the loop's watch: a handler
    // reads the policy applied at the moment it asks.
    let application = events.application().clone();
    let mut vault_state = VaultState::new(layout, Duration::from_secs(cli.ttl));
    let mut rate_limiter = SecretRateLimiter::new();
    let mut sweep = tokio::time::interval(PARTIAL_UNLOCK_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let ended = loop {
        let wake = match events
            .next::<SecretsRequest, _>(&client, sweep.tick())
            .await
        {
            Ok(wake) => wake,
            Err(error) => break Err(error),
        };
        match wake {
            Wake::Own(_) => {
                vault_state.sweep_expired_partials(Instant::now());
                match regulation::now() {
                    Ok(moment) => regulator.sweep(moment),
                    Err(error) => {
                        tracing::warn!(
                            error = format!("{error:#}"),
                            "unlock attempts are not swept"
                        );
                    }
                }
            }
            Wake::Asked {
                asker,
                request,
                owed,
                level: _,
            } => {
                let mut ctx = Context {
                    client: &client,
                    vault_state: &mut vault_state,
                    rate_limiter: &mut rate_limiter,
                    regulator: &mut regulator,
                    config: &application,
                    operations: &mut operations,
                };
                // Served with the watchdog pinged and a stop heard: a
                // request waits on native work this loop does not bound.
                match events
                    .serving(dispatch::serve(asker, request, owed, &mut ctx))
                    .await
                {
                    Ok(Ok(())) => {}
                    // The request is dropped unanswered; its native work
                    // is joined below.
                    Ok(Err(_signal)) => break Ok(()),
                    Err(error) => break Err(error),
                }
                if let Err(error) = operations.check_health() {
                    break Err(anyhow::Error::new(error).context(
                        "the record of profile transitions stopped taking writes; no further \
                         request is served",
                    ));
                }
            }
            // The access policy is read at each request's admission, and a
            // vault's keying is its metadata's: nothing here is rebuilt.
            Wake::ConfigReloaded(reloaded) => reloaded.applied(&client).await,
            Wake::Shutdown(_) => break Ok(()),
        }
    };

    // Every exit, a lost session included: every authorization revoked,
    // the native work joined, every vault closed (its SQLCipher key
    // buffers scrubbed), every master key zeroized. No stop cuts this
    // short.
    let locked = events
        .finishing(vault_state.shutdown())
        .await
        .context("native work joined at the daemon's end failed");
    drop(operations);
    let ended = match (ended, locked) {
        (Ok(()), locked) => locked,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(also)) => Err(error.context(format!("and at the end: {also:#}"))),
    };
    events.leaving(client, &ended).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    ended
}
