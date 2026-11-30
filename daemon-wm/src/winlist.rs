//! The compositor window list and window recency.
//!
//! The list is polled on its own OS thread with on-demand refresh:
//! compositor backends do synchronous Wayland work that would stall the
//! daemon's single-threaded tokio runtime. Recency is not polled: the
//! backend reports each window activation the compositor makes, and
//! [`record_activations`] is the one writer of the MRU stack.

use crate::mru::MruStore;
use core_types::Window;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;
use tokio::sync::{Mutex, watch};

/// The daemon's view of the open windows, shared with the task that
/// refreshes it.
pub type Windows = Arc<Mutex<Vec<Window>>>;

/// The open apps in the order each was first seen open, shared with the
/// task that refreshes the window list.
pub type Opened = Arc<Mutex<OpenOrder>>;

/// The open apps (by app id) in the order each was first seen open: the
/// order dynamic hint keys are given in (`hints::KeyRegistry`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenOrder(Vec<String>);

impl OpenOrder {
    /// Follow the window list `windows`: an app with no window left is
    /// dropped, and the apps seen for the first time are appended, those
    /// first seen in the same list in name order.
    pub fn observe(&mut self, windows: &[Window]) {
        let live: BTreeSet<&str> = windows.iter().map(|w| w.app_id.as_str()).collect();
        self.0.retain(|app| live.contains(app.as_str()));
        let mut new: Vec<&str> = live
            .into_iter()
            .filter(|app| !self.0.iter().any(|known| known == app))
            .collect();
        new.sort_by_key(|app| {
            (
                app.rsplit('.').next().unwrap_or(app).to_ascii_lowercase(),
                *app,
            )
        });
        self.0.extend(new.into_iter().map(str::to_owned));
    }

    /// The open apps, first seen first.
    #[must_use]
    pub fn apps(&self) -> &[String] {
        &self.0
    }
}

/// Publish `list` as the window list in `windows`, following it in
/// `opened`.
pub async fn publish(list: Vec<Window>, windows: &Windows, opened: &Opened) {
    opened.lock().await.observe(&list);
    *windows.lock().await = list;
}

/// How often the poll thread re-enumerates without a request.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Consecutive failed enumerations after which the compositor is dead.
const MAX_FAILURES: u32 = 10;

/// On-demand refresh of a polled window list.
#[derive(Debug)]
pub struct Refresh {
    wake: std::sync::mpsc::Sender<()>,
    published: watch::Receiver<u64>,
    /// Set when the poll thread found the compositor connection dead.
    compositor_lost: watch::Receiver<bool>,
}

impl Refresh {
    /// Resolve once the compositor connection is lost; never when the
    /// poll thread ends for another reason.
    pub async fn lost(&mut self) {
        if self.compositor_lost.wait_for(|lost| *lost).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Ask the poll thread for a fresh enumeration and wait up to `wait`
    /// for it to be published; the cached list stands otherwise.
    pub async fn fresh(&self, wait: Duration) {
        let mut published = self.published.clone();
        published.borrow_and_update();
        if self.wake.send(()).is_err() {
            tracing::warn!("window list poll thread gone, using cached list");
            return;
        }
        if !matches!(
            tokio::time::timeout(wait, published.changed()).await,
            Ok(Ok(()))
        ) {
            tracing::debug!(?wait, "fresh window list not ready, using cached");
        }
    }
}

/// Record every window activation the compositor reports on `activations`
/// in `mru`, in order, for the life of the daemon: the compositor's focus
/// history, however each window was focused (pointer, keyboard shortcut,
/// a new window, a workspace switch, daemon-wm itself).
pub fn record_activations(
    mut activations: tokio::sync::mpsc::UnboundedReceiver<Window>,
    mru: MruStore,
) {
    tokio::spawn(async move {
        while let Some(window) = activations.recv().await {
            mru.save(&window.id.to_string());
        }
        tracing::info!("compositor activation reports ended");
    });
}

/// Track the compositor's windows in `windows`, and the order their apps
/// opened in `opened`, with `list`: a poll thread enumerates every
/// `POLL_INTERVAL` and on request, and a task publishes each list. After
/// `MAX_FAILURES` consecutive failures the compositor connection is dead:
/// the thread reports it through [`Refresh::lost`], and the event loop
/// stops the daemon.
///
/// # Errors
///
/// When the poll thread cannot be spawned.
pub fn poll_compositor(
    list: impl FnMut() -> core_types::Result<Vec<Window>> + Send + 'static,
    windows: &Windows,
    opened: &Opened,
) -> std::io::Result<Refresh> {
    let (list_tx, mut list_rx) = tokio::sync::mpsc::channel(1);
    let (wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
    let (lost_tx, compositor_lost) = watch::channel(false);
    std::thread::Builder::new()
        .name("wm-winlist-poll".into())
        .spawn(move || {
            match poll_windows(list, &list_tx, &wake_rx, POLL_INTERVAL, MAX_FAILURES) {
                PollEnd::CompositorDead => {
                    tracing::error!(failures = MAX_FAILURES, "compositor connection dead");
                    // No receiver: the event loop has already exited.
                    let _ = lost_tx.send(true);
                }
                end => tracing::info!(?end, "window list poll thread stopped"),
            }
        })?;
    let (published_tx, published) = watch::channel(0_u64);
    let windows = Arc::clone(windows);
    let opened = Arc::clone(opened);
    tokio::spawn(async move {
        while let Some(list) = list_rx.recv().await {
            publish(list, &windows, &opened).await;
            published_tx.send_modify(|count| *count += 1);
        }
    });
    Ok(Refresh {
        wake: wake_tx,
        published,
        compositor_lost,
    })
}

/// Why the poll loop returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollEnd {
    /// The receiver of window lists is gone.
    ConsumerGone,
    /// The event loop dropped its wake sender: it has exited.
    EventLoopGone,
    /// `max_failures` consecutive enumerations failed.
    CompositorDead,
}

/// Enumerate windows with `list` and send each list to `windows`, again on
/// every `wake` signal (queued signals are coalesced) and at least every
/// `interval`.
pub fn poll_windows(
    mut list: impl FnMut() -> core_types::Result<Vec<Window>>,
    windows: &tokio::sync::mpsc::Sender<Vec<Window>>,
    wake: &Receiver<()>,
    interval: Duration,
    max_failures: u32,
) -> PollEnd {
    let mut consecutive_failures: u32 = 0;
    loop {
        match list() {
            Ok(found) => {
                consecutive_failures = 0;
                if windows.blocking_send(found).is_err() {
                    return PollEnd::ConsumerGone;
                }
            }
            Err(e) => {
                consecutive_failures += 1;
                tracing::warn!(error = %e, consecutive_failures, "failed to refresh window list");
                if consecutive_failures >= max_failures {
                    return PollEnd::CompositorDead;
                }
            }
        }
        match wake.recv_timeout(interval) {
            Ok(()) => while wake.try_recv().is_ok() {},
            Err(RecvTimeoutError::Timeout) => {}
            // recv_timeout no longer waits: polling on would spin.
            Err(RecvTimeoutError::Disconnected) => return PollEnd::EventLoopGone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `poll_windows` on a thread and return how it ended, or `None`
    /// when it is still running after `deadline`.
    fn run(
        list: impl FnMut() -> core_types::Result<Vec<Window>> + Send + 'static,
        wake: Receiver<()>,
        deadline: Duration,
    ) -> (Option<PollEnd>, tokio::sync::mpsc::Receiver<Vec<Window>>) {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let end = poll_windows(list, &tx, &wake, Duration::from_millis(5), 3);
            let _ = done_tx.send(end);
        });
        (done_rx.recv_timeout(deadline).ok(), rx)
    }

    #[test]
    fn dropped_wake_sender_ends_the_loop() {
        let (wake_tx, wake_rx) = std::sync::mpsc::channel();
        drop(wake_tx);
        let (end, mut windows) = run(|| Ok(Vec::new()), wake_rx, Duration::from_secs(2));
        assert_eq!(end, Some(PollEnd::EventLoopGone));
        assert!(windows.try_recv().is_ok(), "one enumeration before the end");
    }

    #[test]
    fn consecutive_failures_end_the_loop() {
        let (_wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
        let (end, _windows) = run(
            || Err(core_types::Error::Platform("compositor gone".into())),
            wake_rx,
            Duration::from_secs(2),
        );
        assert_eq!(end, Some(PollEnd::CompositorDead));
    }

    #[tokio::test]
    async fn a_refresh_waits_for_the_next_published_list() {
        let windows: Windows = Arc::default();
        let refresh = poll_compositor(|| Ok(vec![]), &windows, &Opened::default()).unwrap();
        let before = *refresh.published.borrow();
        refresh.fresh(Duration::from_secs(5)).await;
        assert!(*refresh.published.borrow() > before, "a list was published");
    }

    /// Every reported activation enters the MRU stack in order, so focus
    /// changes made between two polls are all in the history.
    #[tokio::test]
    async fn every_reported_activation_is_recorded_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = MruStore::new(dir.path().join("mru"));
        let window = |app: &str| {
            Window::new(
                core_types::WindowId::new(),
                core_types::AppId::new(app),
                app.into(),
                true,
            )
        };
        let (a, b, c) = (window("a"), window("b"), window("c"));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        for activated in [&a, &b, &c, &a] {
            tx.send(activated.clone()).unwrap();
        }
        let (a, b, c) = (a.id, b.id, c.id);
        drop(tx);
        record_activations(rx, store.clone());
        tokio::time::timeout(Duration::from_secs(5), async {
            while store.load().stack != [a.to_string(), c.to_string(), b.to_string()] {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the activations are recorded");
    }

    #[tokio::test]
    async fn a_dead_compositor_is_reported_to_the_event_loop() {
        let windows: Windows = Arc::default();
        let mut refresh = poll_compositor(
            || Err(core_types::Error::Platform("compositor gone".into())),
            &windows,
            &Opened::default(),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_mins(1), refresh.lost())
            .await
            .expect("the compositor loss is reported");
    }

    fn windows_of(apps: &[&str]) -> Vec<Window> {
        apps.iter()
            .map(|&app| {
                Window::new(
                    core_types::WindowId::new(),
                    core_types::AppId::new(app),
                    app.into(),
                    false,
                )
            })
            .collect()
    }

    /// Apps keep the order they were first seen open; apps first seen
    /// together are in name order; a closed app is dropped and, reopened,
    /// is newest.
    #[test]
    fn apps_are_ordered_by_when_they_were_first_seen_open() {
        let mut order = OpenOrder::default();
        order.observe(&windows_of(&["org.x.zed", "bar", "foo", "bar"]));
        assert_eq!(order.apps(), ["bar", "foo", "org.x.zed"]);
        order.observe(&windows_of(&["fizz", "foo", "bar", "org.x.zed"]));
        assert_eq!(order.apps(), ["bar", "foo", "org.x.zed", "fizz"]);
        order.observe(&windows_of(&["fizz", "org.x.zed", "bar"]));
        assert_eq!(order.apps(), ["bar", "org.x.zed", "fizz"]);
        order.observe(&windows_of(&["foo", "fizz", "org.x.zed", "bar"]));
        assert_eq!(order.apps(), ["bar", "org.x.zed", "fizz", "foo"]);
    }

    #[test]
    fn closed_consumer_ends_the_loop() {
        let (_wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let end = poll_windows(
            || Ok(Vec::new()),
            &tx,
            &wake_rx,
            Duration::from_millis(5),
            3,
        );
        assert_eq!(end, PollEnd::ConsumerGone);
    }
}
