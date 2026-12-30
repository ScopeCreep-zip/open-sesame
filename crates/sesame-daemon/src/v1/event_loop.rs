//! The event loop every daemon in session with the hub runs: systemd
//! watchdog pings, the requests it serves, configuration reloads,
//! termination, and the daemon's own event source.

use std::future::Future;
use std::time::Duration;

use anyhow::Context;
use sesame_bus::v1::dialler::{Asked, Dialler, Served};
use sesame_types::v1::{Daemon, DaemonRequest, Reply, Serves};

use crate::v1::{ConfigWatch, Reload, Shutdown, ShutdownSignal};

/// The keepalives the service manager's watchdog expects of this process.
/// One is sent at every half of the limit the manager states
/// (`sd_watchdog_enabled(3)`), which is the unit's `WatchdogSec=`. Where
/// the manager states none, none is sent. The profile daemon, which runs
/// its own loop, keeps the same.
#[derive(Debug)]
pub struct Watchdog {
    interval: Option<tokio::time::Interval>,
}

impl Watchdog {
    /// The keepalives the manager expects of this process.
    #[must_use]
    pub fn expected() -> Self {
        #[cfg(target_os = "linux")]
        let limit = sesame_platform_linux::v1::notify::watchdog_limit();
        #[cfg(not(target_os = "linux"))]
        let limit: Option<Duration> = None;
        Self::within(limit)
    }

    /// The keepalives of a watchdog whose limit is `limit`.
    fn within(limit: Option<Duration>) -> Self {
        let interval = limit
            .map(|limit| limit / 2)
            .filter(|half| !half.is_zero())
            .map(|half| {
                let mut interval = tokio::time::interval(half);
                // A loop that was held up sends one keepalive, then waits
                // a whole interval again.
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval
            });
        Self { interval }
    }

    /// Completes once the next keepalive is due and sent. Never completes
    /// where the manager expects none.
    pub async fn kept(&mut self) {
        match &mut self.interval {
            Some(interval) => {
                interval.tick().await;
                #[cfg(target_os = "linux")]
                sesame_platform_linux::v1::notify::notify_watchdog();
            }
            None => std::future::pending().await,
        }
    }
}

/// What a daemon handles next. `R` is the requests the daemon serves that
/// no other does (`sesame_types::v1::Serves`).
pub enum Wake<R, T> {
    /// A request the daemon serves, which it owes one answer.
    Asked(Asked<R>),
    /// A configuration candidate to apply and acknowledge
    /// (`crate::v1::Reload`). Boxed: a candidate holds a whole
    /// configuration, several times every other wake.
    ConfigReloaded(Box<Reload>),
    /// The daemon's own event source produced a value.
    Own(T),
    /// A termination signal: the daemon stops.
    Shutdown(ShutdownSignal),
}

/// A request is shown as who asked it and at what level: never its fields.
impl<R, T: std::fmt::Debug> std::fmt::Debug for Wake<R, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Asked(asked) => f.debug_tuple("Asked").field(asked).finish(),
            Self::ConfigReloaded(reload) => f.debug_tuple("ConfigReloaded").field(reload).finish(),
            Self::Own(own) => f.debug_tuple("Own").field(own).finish(),
            Self::Shutdown(signal) => f.debug_tuple("Shutdown").field(signal).finish(),
        }
    }
}

/// The loop a daemon in session with the hub waits in.
pub struct EventLoop {
    daemon: Daemon,
    shutdown: Shutdown,
    config: ConfigWatch,
    watchdog: Watchdog,
}

impl EventLoop {
    /// The loop over `shutdown`'s signals and `config`'s reloads.
    #[must_use]
    pub fn new(daemon: Daemon, shutdown: Shutdown, config: ConfigWatch) -> Self {
        Self {
            daemon,
            shutdown,
            config,
            watchdog: Watchdog::expected(),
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
                () = self.watchdog.kept() => {}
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
                () = self.watchdog.kept() => {}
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
                () = self.watchdog.kept() => {}
                question = client.asked::<R>() => {
                    match question.context("the session with the bus ended")? {
                        Served::Own(asked) => return Ok(Wake::Asked(asked)),
                        Served::OfItself(asked) => {
                            let DaemonRequest::ConfigStatus = asked.request();
                            let requester = asked.asker().daemon_id();
                            let reply = Reply::ConfigStatus {
                                daemon: self.daemon,
                                status: self.config.application().status()?,
                            };
                            if let Err(error) = asked.reply(&reply).await {
                                tracing::warn!(%error, asker = %requester, "configuration status not answered");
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A keepalive is due at every half of the limit, and at no time where
    /// there is no limit or half of it is no time at all.
    #[tokio::test(start_paused = true)]
    async fn a_keepalive_is_due_at_every_half_of_the_limit_and_never_without_one() {
        let mut watchdog = Watchdog::within(Some(Duration::from_mins(3)));
        // The first is due at once.
        watchdog.kept().await;
        let before = tokio::time::Instant::now();
        watchdog.kept().await;
        assert_eq!(before.elapsed(), Duration::from_secs(90));

        for limit in [None, Some(Duration::from_nanos(1))] {
            let mut watchdog = Watchdog::within(limit);
            let kept = tokio::time::timeout(Duration::from_hours(1), watchdog.kept()).await;
            assert!(kept.is_err(), "a keepalive was due under {limit:?}");
        }
    }
}
