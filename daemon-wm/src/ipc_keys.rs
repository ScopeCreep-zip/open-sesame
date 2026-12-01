//! IPC keyboard event deduplication and keysym mapping.

use crate::controller::Event;
use core_types::keysym;
use std::time::{Duration, Instant};

/// How recent a key event of the other source must be to be the same
/// keystroke.
const DUPLICATE_WINDOW: Duration = Duration::from_millis(50);

/// How many recent key events are remembered.
const RECENT: usize = 8;

/// Where a key event came from: the overlay's own keyboard (the
/// compositor's, with its key repeat), or daemon-input over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Overlay,
    Ipc,
}

/// One processed key event: its source, keysym, direction and time, and
/// whether a copy from the other source has already been matched to it.
#[derive(Debug, Clone, Copy)]
struct Seen {
    source: KeySource,
    keyval: u32,
    pressed: bool,
    at: Instant,
    matched: bool,
}

/// Tracks recently processed key events to deduplicate overlay and IPC sources.
///
/// When compositor keyboard focus is working, both the SCTK keyboard handler
/// and the IPC `InputKeyEvent` fire for the same physical keystroke. An
/// event is that keystroke's second copy when the other source delivered the
/// same keysym and direction within `DUPLICATE_WINDOW` and that event has
/// no copy yet: each copy cancels one event. Events of one source are never
/// copies of each other, so a fast double letter and key repeat are each
/// keystrokes of their own.
#[derive(Debug)]
pub struct KeyDeduplicator {
    recent: [Option<Seen>; RECENT],
    next: usize,
}

impl Default for KeyDeduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyDeduplicator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            recent: [None; RECENT],
            next: 0,
        }
    }

    /// Whether this event of `source` should be processed: it is not the
    /// other source's copy of a keystroke already processed.
    pub fn accept(&mut self, source: KeySource, keyval: u32, pressed: bool) -> bool {
        let now = Instant::now();
        let original = self.recent.iter_mut().flatten().find(|seen| {
            seen.source != source
                && !seen.matched
                && seen.keyval == keyval
                && seen.pressed == pressed
                && now.duration_since(seen.at) < DUPLICATE_WINDOW
        });
        if let Some(original) = original {
            original.matched = true;
            return false;
        }
        self.recent[self.next] = Some(Seen {
            source,
            keyval,
            pressed,
            at: now,
            matched: false,
        });
        self.next = (self.next + 1) % RECENT;
        true
    }
}

/// The deduplicator key of the cycle's end, whichever modifier was
/// released last and whichever source (overlay keyboard, IPC) reported it
/// first: one release, one commit.
pub const CYCLE_END: (u32, bool) = (keysym::ALT_L, false);

/// The keystroke a controller key event is, as both sources report it: a
/// character (typed or an app key) by its code point, any other key by its
/// keysym, Enter alike with or without Control, the cycle's end as
/// [`CYCLE_END`]; `None` for an event no keystroke makes. The one key of
/// the deduplicator ([`KeyDeduplicator::accept`]), so the overlay's copy
/// and IPC's copy of a keystroke match.
#[must_use]
pub fn key_identity(event: &Event) -> Option<(u32, bool)> {
    let keyval = match event {
        Event::Char(ch) | Event::Hint(ch) => u32::from(*ch),
        Event::Backspace => keysym::BACKSPACE,
        Event::SelectionDown => keysym::DOWN,
        Event::SelectionUp => keysym::UP,
        Event::Confirm | Event::ConfirmNewInstance => keysym::RETURN,
        Event::Forget => keysym::DELETE,
        Event::Escape => keysym::ESCAPE,
        Event::ModifierReleased => return Some(CYCLE_END),
        _ => return None,
    };
    Some((keyval, true))
}

/// The app key an IPC key press with Control held names: its character,
/// lowercase, when it is a letter or digit. A Latin-1 keysym is its code
/// point; beyond it, the event's character.
fn hint_char(keyval: u32, unicode: Option<char>) -> Option<char> {
    let ch = if keyval < 0x100 {
        char::from_u32(keyval)
    } else {
        unicode
    }?;
    ch.is_alphanumeric()
        .then(|| ch.to_lowercase().next().unwrap_or(ch))
}

/// The controller event of an IPC key press (X11 keysym, identical to GDK
/// key constants) with `modifiers` held, if the overlay handles it, as the
/// overlay keyboard maps the same press: with Control a letter or digit is
/// its app key and Enter a new instance, with Shift Delete forgets. Tab is
/// not one: Tab cycling is driven by IPC re-activation
/// (`WmActivateOverlay` / `WmActivateOverlayBackward`, sent when the
/// compositor intercepts Alt+Tab), and handling it here would advance
/// twice. Modifiers and function keys carry no character and are not
/// handled; every other character but a control character is text (the
/// controller decides what text means where).
#[must_use]
pub fn map_ipc_key_to_event(keyval: u32, modifiers: u32, unicode: Option<char>) -> Option<Event> {
    let ctrl = modifiers & keysym::CONTROL_MASK != 0;
    let shift = modifiers & keysym::SHIFT_MASK != 0;
    match keyval {
        keysym::ESCAPE => Some(Event::Escape),
        keysym::RETURN | keysym::KP_ENTER if ctrl => Some(Event::ConfirmNewInstance),
        keysym::RETURN | keysym::KP_ENTER => Some(Event::Confirm),
        keysym::TAB => None,
        keysym::DOWN => Some(Event::SelectionDown),
        keysym::UP => Some(Event::SelectionUp),
        keysym::BACKSPACE => Some(Event::Backspace),
        keysym::DELETE if shift => Some(Event::Forget),
        keysym::SPACE => Some(Event::Char(' ')),
        _ if ctrl => hint_char(keyval, unicode).map(Event::Hint),
        _ => unicode.filter(|ch| !ch.is_control()).map(Event::Char),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The event of a press of `keyval` with no modifier held.
    fn plain(keyval: u32, unicode: Option<char>) -> Option<Event> {
        map_ipc_key_to_event(keyval, 0, unicode)
    }

    #[test]
    fn navigation_keys_map_to_their_events() {
        assert!(matches!(plain(keysym::ESCAPE, None), Some(Event::Escape)));
        assert!(matches!(plain(keysym::RETURN, None), Some(Event::Confirm)));
        assert!(matches!(
            plain(keysym::KP_ENTER, None),
            Some(Event::Confirm)
        ));
        assert!(matches!(
            plain(keysym::DOWN, None),
            Some(Event::SelectionDown)
        ));
        assert!(matches!(plain(keysym::UP, None), Some(Event::SelectionUp)));
        assert!(matches!(
            plain(keysym::BACKSPACE, None),
            Some(Event::Backspace)
        ));
    }

    #[test]
    fn tab_is_suppressed() {
        // Cycling is handled by IPC re-activation.
        assert!(plain(keysym::TAB, None).is_none());
    }

    #[test]
    fn printable_characters_map_and_modifiers_do_not() {
        assert!(matches!(
            plain(keysym::SPACE, Some(' ')),
            Some(Event::Char(' '))
        ));
        assert!(matches!(plain(0x0067, Some('g')), Some(Event::Char('g'))));
        assert!(matches!(plain(0x002F, Some('/')), Some(Event::Char('/'))));
        assert!(plain(keysym::ALT_L, None).is_none());
        assert!(matches!(plain(0x00E9, Some('é')), Some(Event::Char('é'))));
        assert!(matches!(plain(0x0434, Some('д')), Some(Event::Char('д'))));
        assert!(
            plain(keysym::DELETE, Some('\u{7f}')).is_none(),
            "a control character is not text"
        );
    }

    /// Control makes a letter or digit its app key and Enter a new
    /// instance; Shift makes Delete forget: as the overlay keyboard maps
    /// the same presses.
    #[test]
    fn modifiers_make_app_keys_new_instances_and_forgets() {
        let ctrl = keysym::CONTROL_MASK;
        assert!(matches!(
            map_ipc_key_to_event(0x66, ctrl, Some('\u{6}')),
            Some(Event::Hint('f'))
        ));
        assert!(matches!(
            map_ipc_key_to_event(0x46, ctrl | keysym::SHIFT_MASK, Some('\u{6}')),
            Some(Event::Hint('f'))
        ));
        assert!(map_ipc_key_to_event(0x2F, ctrl, Some('/')).is_none());
        assert!(matches!(
            map_ipc_key_to_event(keysym::RETURN, ctrl, None),
            Some(Event::ConfirmNewInstance)
        ));
        assert!(matches!(
            map_ipc_key_to_event(keysym::DELETE, keysym::SHIFT_MASK, Some('\u{7f}')),
            Some(Event::Forget)
        ));
    }

    /// A keystroke's identity is the same from either source: a character
    /// by its code point, an app key as its character, Enter with or
    /// without Control alike.
    #[test]
    fn keystrokes_have_one_identity_from_either_source() {
        assert_eq!(
            key_identity(&Event::Char('f')),
            key_identity(&Event::Hint('f'))
        );
        assert_eq!(
            key_identity(&Event::Confirm),
            key_identity(&Event::ConfirmNewInstance)
        );
        assert_eq!(key_identity(&Event::ModifierReleased), Some(CYCLE_END));
        assert_eq!(key_identity(&Event::Dismiss), None);
    }

    use KeySource::{Ipc, Overlay};

    #[test]
    fn dedup_accepts_first() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x67, true));
    }

    #[test]
    fn the_other_sources_copy_of_a_keystroke_is_rejected() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x67, true));
        assert!(!dedup.accept(Ipc, 0x67, true));
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Ipc, 0x67, true));
        assert!(!dedup.accept(Overlay, 0x67, true));
    }

    /// One source's repeats and fast double letters are keystrokes of
    /// their own; each copy from the other source cancels one of them.
    #[test]
    fn a_double_letter_counts_twice_from_either_order_of_sources() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x6C, true));
        assert!(dedup.accept(Overlay, 0x6C, true), "the second l");
        assert!(!dedup.accept(Ipc, 0x6C, true));
        assert!(!dedup.accept(Ipc, 0x6C, true));
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Ipc, 0x6C, true));
        assert!(!dedup.accept(Overlay, 0x6C, true));
        assert!(dedup.accept(Ipc, 0x6C, true), "the second l");
        assert!(!dedup.accept(Overlay, 0x6C, true));
    }

    #[test]
    fn dedup_accepts_different_key() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x67, true));
        assert!(dedup.accept(Ipc, 0x68, true));
    }

    #[test]
    fn dedup_accepts_same_key_different_direction() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x67, true));
        assert!(dedup.accept(Ipc, 0x67, false));
    }

    #[test]
    fn dedup_accepts_after_window_expires() {
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Overlay, 0x67, true));
        std::thread::sleep(DUPLICATE_WINDOW + Duration::from_millis(10));
        assert!(dedup.accept(Ipc, 0x67, true));
    }

    #[test]
    fn a_fresh_deduplicator_accepts_keysym_zero() {
        // The empty slots must not read as a recent keysym-0 release.
        let mut dedup = KeyDeduplicator::new();
        assert!(dedup.accept(Ipc, 0, false));
    }

    #[test]
    fn dedup_ring_buffer_wraps() {
        let mut dedup = KeyDeduplicator::new();
        for keyval in 0..u32::try_from(RECENT).unwrap() {
            assert!(dedup.accept(Overlay, keyval + 1, true));
        }
        // The oldest entry is overwritten; the newest still deduplicates.
        assert!(dedup.accept(Overlay, 100, true));
        assert!(dedup.accept(Ipc, 1, true), "overwritten");
        assert!(!dedup.accept(Ipc, u32::try_from(RECENT).unwrap(), true));
    }
}
