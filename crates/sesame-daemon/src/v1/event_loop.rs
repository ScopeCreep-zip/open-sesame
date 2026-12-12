//! The event loop every daemon in session with the hub runs: systemd
//! watchdog pings, the requests it serves, configuration reloads,
//! termination, and the daemon's own event source.

use std::future::Future;
use std::time::Duration;

use anyhow::Context;
use sesame_bus::v1::carried::Asker;
use sesame_bus::v1::dialler::{Dialler, Owed};
use sesame_bus::v1::serve::{Served, Serves};
use sesame_types::v1::{Daemon, DaemonRequest, Reply, SecurityLevel};

use crate::v1::{ConfigWatch, Reload, Shutdown, ShutdownSignal};

/// How often the systemd watchdog is pinged: half of the daemon units'
/// `WatchdogSec=30`. The one statement of it: the profile daemon, which
/// runs its own loop, pings at this interval too.
pub const WATCHDOG_INTERVAL: Duration = Duration::from_secs(15);

/// What a daemon handles next. `R` is the requests the daemon serves that
/// no other does (`sesame_bus::v1::serve::Serves`).
#[derive(Debug)]
pub enum Wake<R, T> {
    /// A request the daemon serves, which it owes one answer.
    Asked {
        /// Who asked, as the hub admitted it and states it.
        asker: Asker,
        request: R,
        /// The level the asker sent it at.
        level: SecurityLevel,
        /// The answer owed: a reply or a refusal, once.
        owed: Owed,
    },
    /// A configuration candidate to apply and acknowledge
    /// (`crate::v1::Reload`). Boxed: a candidate holds a whole
    /// configuration, several times every other wake.
    ConfigReloaded(Box<Reload>),
    /// The daemon's own event source produced a value.
    Own(T),
    /// A termination signal: the daemon stops.
    Shutdown(ShutdownSignal),
}

/// The loop a daemon in session with the hub waits in.
pub struct EventLoop {
    daemon: Daemon,
    shutdown: Shutdown,
    config: ConfigWatch,
    watchdog: tokio::time::Interval,
}

impl EventLoop {
    /// The loop over `shutdown`'s signals and `config`'s reloads.
    #[must_use]
    pub fn new(daemon: Daemon, shutdown: Shutdown, config: ConfigWatch) -> Self {
        Self {
            daemon,
            shutdown,
            config,
            watchdog: tokio::time::interval(WATCHDOG_INTERVAL),
        }
    }

    /// The consumer's committed configuration and application status.
    #[must_use]
    pub fn application(&self) -> &crate::v1::ConfigApplicationState {
        self.config.application()
    }

    /// Run `work`, a request being served, with the loop's duties kept:
    /// watchdog pings are sent while it runs, and a termination signal
    /// ends the wait. `Err` is the signal: `work` is dropped unfinished,
    /// and what it started on another thread is its owner's to join
    /// ([`finishing`](Self::finishing)).
    ///
    /// A daemon whose request waits on work it cannot bound (a database
    /// opened on the blocking pool) serves it here, so that the wait is
    /// neither a missed watchdog nor a stop the daemon does not hear.
    ///
    /// # Errors
    ///
    /// When the termination listener fails.
    pub async fn serving<T>(
        &mut self,
        work: impl Future<Output = T>,
    ) -> anyhow::Result<Result<T, ShutdownSignal>> {
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                biased;
                signal = self.shutdown.wait() => {
                    let signal = signal.context("the termination signal listener failed")?;
                    tracing::info!(?signal, "shutting down while serving a request");
                    return Ok(Err(signal));
                }
                value = &mut work => return Ok(Ok(value)),
                _ = self.watchdog.tick() => {
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::systemd::notify_watchdog();
                }
            }
        }
    }

    /// Run `cleanup` to its end with watchdog pings sent while it runs. No
    /// termination signal cuts it short: what it joins is released before
    /// the daemon exits.
    pub async fn finishing<T>(&mut self, cleanup: impl Future<Output = T>) -> T {
        let mut cleanup = std::pin::pin!(cleanup);
        loop {
            tokio::select! {
                biased;
                value = &mut cleanup => return value,
                _ = self.watchdog.tick() => {
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::systemd::notify_watchdog();
                }
            }
        }
    }

    /// End the daemon's session with the hub: the stop is announced when
    /// the daemon `ended` of its own accord (a daemon that ended in error
    /// announces none: its supervisor restarts it), then the session is
    /// left, which writes what was sent before it ends
    /// (`Dialler::leave`). Watchdog pings are sent meanwhile. The secure
    /// memory the daemon held at most is logged first
    /// (`sesame_types::v1::report_secure_memory`).
    ///
    /// `client` is the daemon's last handle of the session: the tasks it
    /// gave handles to have ended.
    pub async fn leaving<T, E>(&mut self, client: Dialler, ended: &Result<T, E>) {
        sesame_types::v1::report_secure_memory();
        let announced = ended.is_ok();
        self.finishing(async move {
            if announced {
                crate::v1::announce_stopped(&client).await;
            }
            client.leave().await;
        })
        .await;
    }

    /// Acquire the startup candidate before initializing resources.
    ///
    /// # Errors
    ///
    /// The current observation failed.
    pub fn candidate(&mut self) -> anyhow::Result<Reload> {
        self.config.candidate()
    }

    /// Wait for what the daemon handles next: a request it serves, asked
    /// on `client`; a configuration reload; a termination signal; or the
    /// value of `own` (the events it subscribed to, its devices, its
    /// timers). Watchdog pings are sent while waiting.
    ///
    /// What every daemon serves of itself (`DaemonRequest`) is answered
    /// here and is not returned: the configuration status is the watch's.
    /// No other daemon's request and no event of the daemon's own reaches
    /// this loop: the hub carries a request to the one daemon that serves
    /// it, and an event to every session but its publisher's.
    ///
    /// # Errors
    ///
    /// When the session with the hub ended with none taken in its place,
    /// the configuration state lock is poisoned (the watcher panicked), or
    /// the termination listener fails. The daemon stops with the error, so
    /// systemd restarts it.
    pub async fn next<R: Serves, T>(
        &mut self,
        client: &Dialler,
        own: impl Future<Output = T>,
    ) -> anyhow::Result<Wake<R, T>> {
        let mut own = std::pin::pin!(own);
        loop {
            tokio::select! {
                _ = self.watchdog.tick() => {
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::systemd::notify_watchdog();
                }
                question = client.asked::<R>() => {
                    let received = question.context("the session with the bus ended")?;
                    let (asker, request, level, owed) = received.into_parts();
                    match request {
                        Served::Own(request) => return Ok(Wake::Asked { asker, request, level, owed }),
                        Served::OfItself(DaemonRequest::ConfigStatus) => {
                            let reply = Reply::ConfigStatus {
                                daemon: self.daemon,
                                status: self.config.application().status()?,
                            };
                            if let Err(error) = owed.reply(&reply).await {
                                tracing::warn!(%error, asker = %asker.name, "configuration status not answered");
                            }
                        }
                    }
                }
                reload = self.config.reload() => {
                    match reload {
                        Ok(reload) => return Ok(Wake::ConfigReloaded(Box::new(reload))),
                        Err(error) => tracing::warn!(%error, "configuration observation unavailable"),
                    }
                }
                signal = self.shutdown.wait() => {
                    let signal = signal.context("the termination signal listener failed")?;
                    tracing::info!(?signal, "shutting down");
                    return Ok(Wake::Shutdown(signal));
                }
                value = &mut own => return Ok(Wake::Own(value)),
            }
        }
    }
}
