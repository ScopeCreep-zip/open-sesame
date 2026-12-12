//! The ceiling over an activation's wait for keyboard focus.
//!
//! An activation's surface is mapped on the Overlay layer with exclusive
//! keyboard interactivity, which the seat gives keyboard focus; focus is
//! its `wl_keyboard.enter`. No event states that focus will not come, so
//! the wait for it is bounded: an activation still without focus at
//! [`FOCUS_CEILING`] is the compositor withholding it, which is logged as
//! such, and is dismissed.

use std::time::{Duration, Instant};

use super::OverlayEvent;
use super::app::{OverlayApp, View};

/// How long an activation waits for keyboard focus before it is dismissed
/// as one the compositor gives no keyboard.
const FOCUS_CEILING: Duration = Duration::from_secs(3);

/// One activation of the overlay: when it began, whether keyboard focus
/// came, and whether its dismissal was reported.
#[derive(Debug, Default)]
pub(crate) struct Activation {
    started: Option<Instant>,
    focused: bool,
    dismissed: bool,
}

impl Activation {
    /// A fresh activation starting now.
    pub fn now() -> Self {
        Self {
            started: Some(Instant::now()),
            ..Self::default()
        }
    }

    /// Whether the activation has started.
    pub fn started(&self) -> bool {
        self.started.is_some()
    }

    /// Keyboard focus came (`wl_keyboard.enter`).
    pub fn focused(&mut self) {
        self.focused = true;
    }

    /// What the activation reports `elapsed` after it began: a dismissal,
    /// once, when focus has not come within [`FOCUS_CEILING`].
    fn report(&mut self, elapsed: Duration) -> Option<OverlayEvent> {
        if self.focused || self.dismissed || elapsed < FOCUS_CEILING {
            return None;
        }
        self.dismissed = true;
        Some(OverlayEvent::Dismiss)
    }
}

impl OverlayApp {
    /// Report an activation the compositor gave no keyboard focus within
    /// [`FOCUS_CEILING`].
    pub fn poll_focus(&mut self) {
        if matches!(self.view, View::Hidden) {
            return;
        }
        let elapsed = self
            .activation
            .started
            .map_or(Duration::ZERO, |started| started.elapsed());
        if let Some(event) = self.activation.report(elapsed) {
            tracing::error!(
                ceiling = ?FOCUS_CEILING,
                "the compositor gave the overlay's exclusive Overlay-layer surface no keyboard focus, \
                 which the layer-shell protocol guarantees it; the activation is dismissed"
            );
            self.send_event(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(activation: &mut Activation, ms: u64) -> Option<OverlayEvent> {
        activation.report(Duration::from_millis(ms))
    }

    #[test]
    fn an_activation_without_focus_is_dismissed_once_at_the_ceiling() {
        let mut activation = Activation::now();
        assert!(report(&mut activation, 2_999).is_none());
        assert_eq!(report(&mut activation, 3_000), Some(OverlayEvent::Dismiss));
        assert!(report(&mut activation, 4_000).is_none(), "reported once");
    }

    #[test]
    fn an_activation_with_focus_is_never_dismissed_by_the_ceiling() {
        let mut activation = Activation::now();
        activation.focused();
        assert!(report(&mut activation, 60_000).is_none());
    }
}
