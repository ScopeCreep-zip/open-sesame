//! Keyboard and seat handler implementations for the overlay.
//!
//! Text is what the compositor's keymap types, composed (dead keys and
//! compose sequences): any text without a control character, in any
//! script. A key means what the modifiers held when it is pressed make it
//! (`pressed`): with Control, a letter or digit is the app key it names and
//! Enter asks for a new instance; with Shift, Delete forgets. Held keys
//! repeat at the compositor's rate and delay (`wl_keyboard.repeat_info`),
//! driven from the overlay's own poll loop (`Repeat::due`); a compositor
//! that repeats keys itself (`wl_keyboard` version 10) is followed instead.
//! Only keys that edit or move repeat: text, Backspace and the arrow keys;
//! Enter, Escape and an app key never do.
//!
//! The overlay's keyboard is the one source of its keys: its surface holds
//! exclusive focus while shown, and the end of a cycle is the modifier
//! state reaching no cycle modifier (`cycle_ended`).

use smithay_client_toolkit::seat::{
    Capability, SeatHandler, SeatState,
    keyboard::{KeyEvent, KeyboardHandler, Keysym, Modifiers, RawModifiers, RepeatInfo},
};
use std::time::{Duration, Instant};
use wayland_client::{
    Connection, QueueHandle,
    protocol::{wl_keyboard, wl_seat, wl_surface},
};

use super::OverlayEvent;
use super::app::{OverlayApp, View};

/// The key held down for repeat: its code, the events it repeats (those of
/// its press), and when it next repeats.
#[derive(Debug)]
struct Held {
    raw_code: u32,
    events: Vec<OverlayEvent>,
    next: Instant,
}

/// Key repeat as the compositor configures it.
#[derive(Debug, Default)]
pub(crate) struct Repeat {
    /// The delay before the first repeat and the gap between repeats;
    /// `None` when the compositor disables repeat.
    timing: Option<(Duration, Duration)>,
    held: Option<Held>,
    /// The compositor sends repeats itself: none is made here.
    by_compositor: bool,
}

impl Repeat {
    /// Repeat as `info` says from now on.
    fn configure(&mut self, info: RepeatInfo) {
        self.timing = match info {
            RepeatInfo::Repeat { rate, delay } => Some((
                Duration::from_millis(u64::from(delay)),
                Duration::from_secs(1) / rate.get(),
            )),
            RepeatInfo::Disable => None,
        };
        if self.timing.is_none() {
            self.held = None;
        }
    }

    /// The key of `raw_code` was pressed at `now`, meaning `events`: it is
    /// the held key when they repeat.
    fn press(&mut self, raw_code: u32, events: &[OverlayEvent], now: Instant) {
        self.held = match self.timing {
            Some((delay, _)) if !self.by_compositor && repeats(events) => Some(Held {
                raw_code,
                events: events.to_vec(),
                next: now + delay,
            }),
            _ => None,
        };
    }

    /// The key of `raw_code` was released.
    fn release(&mut self, raw_code: u32) {
        if self
            .held
            .as_ref()
            .is_some_and(|held| held.raw_code == raw_code)
        {
            self.held = None;
        }
    }

    /// The compositor sent a repeat: it repeats keys itself.
    fn compositor_repeats(&mut self) {
        self.by_compositor = true;
        self.held = None;
    }

    /// Focus left: no key is held.
    fn clear(&mut self) {
        self.held = None;
    }

    /// The held key's events when a repeat is due at `now`, the next one
    /// scheduled; nothing otherwise.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<OverlayEvent> {
        let (Some((_, gap)), Some(held)) = (self.timing, self.held.as_mut()) else {
            return Vec::new();
        };
        if now < held.next {
            return Vec::new();
        }
        held.next = now + gap;
        held.events.clone()
    }
}

/// Whether the events of a key are ones a held key repeats: text,
/// Backspace and the arrow keys.
fn repeats(events: &[OverlayEvent]) -> bool {
    !events.is_empty()
        && events.iter().all(|event| {
            matches!(
                event,
                OverlayEvent::KeyChar(_)
                    | OverlayEvent::Backspace
                    | OverlayEvent::SelectionDown
                    | OverlayEvent::SelectionUp
            )
        })
}

impl SeatHandler for OverlayApp {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seat_state
    }

    fn new_seat(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, _seat: wl_seat::WlSeat) {}

    fn new_capability(
        &mut self,
        _conn: &Connection,
        qh: &QueueHandle<Self>,
        seat: wl_seat::WlSeat,
        capability: Capability,
    ) {
        if capability != Capability::Keyboard {
            return;
        }
        match self.seat_state.get_keyboard(qh, &seat, None) {
            Ok(keyboard) => {
                self.forget_seat(&seat);
                self.keyboards.push((keyboard, seat));
            }
            Err(e) => tracing::warn!(error = %e, "seat keyboard unavailable to the overlay"),
        }
    }

    fn remove_capability(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        seat: wl_seat::WlSeat,
        capability: Capability,
    ) {
        if capability == Capability::Keyboard {
            self.forget_seat(&seat);
        }
    }

    fn remove_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, seat: wl_seat::WlSeat) {
        self.forget_seat(&seat);
    }
}

/// The modifier mask (`sesame_types::v1::keysym` bits) of the overlay
/// keyboard's `modifiers`.
const fn mask(modifiers: Modifiers) -> u32 {
    use sesame_types::v1::keysym::{ALT_MASK, CONTROL_MASK, SHIFT_MASK, SUPER_MASK};
    /// `bit` when `set`, else nothing.
    const fn bit(set: bool, bit: u32) -> u32 {
        if set { bit } else { 0 }
    }
    bit(modifiers.shift, SHIFT_MASK)
        | bit(modifiers.ctrl, CONTROL_MASK)
        | bit(modifiers.alt, ALT_MASK)
        | bit(modifiers.logo, SUPER_MASK)
}

/// Whether `modifiers` hold the cycle open
/// (`sesame_types::v1::keysym::CYCLE_MASK`).
const fn cycle_held(modifiers: Modifiers) -> bool {
    mask(modifiers) & sesame_types::v1::keysym::CYCLE_MASK != 0
}

/// Whether the keys pressed when the keyboard entered the overlay
/// (`keysyms`) hold the cycle open.
fn cycle_held_at_enter(keysyms: &[Keysym]) -> bool {
    keysyms
        .iter()
        .any(|keysym| sesame_types::v1::keysym::is_cycle_modifier(keysym.raw()))
}

/// Whether a modifiers update ends the cycle: it leaves no cycle modifier
/// held, and either one was `held` or it is the first update since focus
/// `entered`. The modifier state is the one source of the release: a key
/// release event of one cycle modifier says nothing of the others, and a
/// compositor may report the release only as a modifiers change. The
/// compositor sends a modifiers update after every `wl_keyboard.enter`, so
/// a release made before focus came ends the cycle at that update.
const fn cycle_ended(held: bool, entered: bool, modifiers: Modifiers) -> bool {
    (held || entered) && !cycle_held(modifiers)
}

/// Whether losing keyboard focus while `view` is shown dismisses the
/// overlay: any shown view. Focus taken from an exclusive overlay (another
/// surface, a lock screen) is a cancellation, and the release that would
/// end the cycle can no longer reach it.
const fn dismissed_by_leave(view: &View) -> bool {
    !matches!(view, View::Hidden)
}

/// The overlay events a key press with `modifiers` held means: none, one,
/// or a character for each of the text it types (a compose sequence may
/// type several). With Control, a letter or digit is its app key
/// (`OverlayEvent::Hint`) and Enter a new instance; with Shift, Delete
/// forgets. Tab is none: cycling is driven by re-activation
/// (`WmActivateOverlay`), and handling it here would advance twice.
fn pressed(event: &KeyEvent, modifiers: Modifiers) -> Vec<OverlayEvent> {
    let key = match event.keysym {
        Keysym::Escape => OverlayEvent::Escape,
        Keysym::Return | Keysym::KP_Enter if modifiers.ctrl => OverlayEvent::ConfirmNewInstance,
        Keysym::Return | Keysym::KP_Enter => OverlayEvent::Confirm,
        Keysym::Tab | Keysym::ISO_Left_Tab => return Vec::new(),
        Keysym::Down => OverlayEvent::SelectionDown,
        Keysym::Up => OverlayEvent::SelectionUp,
        Keysym::BackSpace => OverlayEvent::Backspace,
        Keysym::Delete if modifiers.shift => OverlayEvent::Forget,
        Keysym::space => OverlayEvent::KeyChar(' '),
        _ if modifiers.ctrl => return hint(event.keysym),
        _ => return text(event.utf8.as_deref()),
    };
    vec![key]
}

/// The app key `keysym` names with Control held: its character, lowercase,
/// when it is a letter or digit; nothing otherwise.
fn hint(keysym: Keysym) -> Vec<OverlayEvent> {
    keysym
        .key_char()
        .filter(|ch| ch.is_alphanumeric())
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .map(OverlayEvent::Hint)
        .into_iter()
        .collect()
}

/// The characters of `utf8`, typed text: none when it is empty or holds a
/// control character (a key that types no text).
fn text(utf8: Option<&str>) -> Vec<OverlayEvent> {
    match utf8 {
        Some(text) if !text.chars().any(char::is_control) => {
            text.chars().map(OverlayEvent::KeyChar).collect()
        }
        _ => Vec::new(),
    }
}

impl KeyboardHandler for OverlayApp {
    fn enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        _: &wl_surface::WlSurface,
        serial: u32,
        _: &[u32],
        keysyms: &[Keysym],
    ) {
        self.activation.focused();
        self.record_serial(keyboard, serial);
        // The keys held as focus arrives; the modifiers event that follows
        // every enter keeps it current.
        self.cycle_held = cycle_held_at_enter(keysyms);
        self.entered = true;
    }

    fn leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: &wl_surface::WlSurface,
        _: u32,
    ) {
        // Every held key is released on leave.
        self.cycle_held = false;
        self.entered = false;
        self.modifiers = Modifiers::default();
        self.repeat.clear();
        if dismissed_by_leave(&self.view) {
            tracing::info!("overlay lost keyboard focus, dismissing");
            self.send_event(OverlayEvent::Dismiss);
        }
    }

    fn press_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        serial: u32,
        event: KeyEvent,
    ) {
        self.record_serial(keyboard, serial);
        let events = pressed(&event, self.modifiers);
        self.repeat.press(event.raw_code, &events, Instant::now());
        for event in events {
            self.send_event(event);
        }
    }

    fn release_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        serial: u32,
        event: KeyEvent,
    ) {
        // Whether a release ends the cycle is the modifier state's to say
        // (`update_modifiers`).
        self.record_serial(keyboard, serial);
        self.repeat.release(event.raw_code);
    }

    fn update_repeat_info(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        info: RepeatInfo,
    ) {
        self.repeat.configure(info);
    }

    fn update_modifiers(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: u32,
        modifiers: Modifiers,
        _: RawModifiers,
        _: u32,
    ) {
        let ended = cycle_ended(self.cycle_held, self.entered, modifiers);
        self.entered = false;
        self.cycle_held = cycle_held(modifiers);
        self.modifiers = modifiers;
        if ended {
            self.send_event(OverlayEvent::ModifierReleased);
        }
    }

    fn repeat_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        serial: u32,
        event: KeyEvent,
    ) {
        self.repeat.compositor_repeats();
        self.record_serial(keyboard, serial);
        let events = pressed(&event, self.modifiers);
        if repeats(&events) {
            for event in events {
                self.send_event(event);
            }
        }
    }
}

impl OverlayApp {
    /// Send the held key's repeat when one is due: the overlay's poll loop
    /// calls it every iteration.
    pub(crate) fn poll_repeat(&mut self) {
        let events = self.repeat.due(Instant::now());
        for event in events {
            self.send_event(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alt() -> Modifiers {
        Modifiers {
            alt: true,
            ..Modifiers::default()
        }
    }

    fn logo() -> Modifiers {
        Modifiers {
            logo: true,
            ..Modifiers::default()
        }
    }

    fn ctrl() -> Modifiers {
        Modifiers {
            ctrl: true,
            ..Modifiers::default()
        }
    }

    fn shift_and_locks() -> Modifiers {
        Modifiers {
            shift: true,
            caps_lock: true,
            num_lock: true,
            ..Modifiers::default()
        }
    }

    #[test]
    fn alt_super_and_control_hold_the_cycle_and_shift_and_locks_do_not() {
        assert!(cycle_held(alt()));
        assert!(cycle_held(logo()));
        assert!(cycle_held(ctrl()));
        assert!(!cycle_held(shift_and_locks()));
    }

    #[test]
    fn the_cycle_ends_when_the_last_cycle_modifier_is_released() {
        assert!(
            cycle_ended(true, false, shift_and_locks()),
            "Alt held, then none"
        );
        assert!(!cycle_ended(true, false, alt()), "still held");
        assert!(
            !cycle_ended(true, false, logo()),
            "Super still held after Alt"
        );
        assert!(
            !cycle_ended(false, false, shift_and_locks()),
            "nothing was held"
        );
    }

    /// The modifiers update after `enter` states the release made before
    /// focus came: no cycle modifier held there ends the cycle, one held
    /// there does not.
    #[test]
    fn a_release_before_focus_ends_the_cycle_at_the_first_modifiers_update() {
        assert!(cycle_ended(false, true, shift_and_locks()));
        assert!(cycle_ended(false, true, Modifiers::default()));
        assert!(!cycle_ended(false, true, alt()));
        assert!(!cycle_ended(true, true, logo()));
    }

    #[test]
    fn the_keys_pressed_at_enter_say_whether_the_cycle_is_held() {
        assert!(cycle_held_at_enter(&[Keysym::Alt_L, Keysym::Tab]));
        assert!(cycle_held_at_enter(&[Keysym::Super_L, Keysym::space]));
        assert!(cycle_held_at_enter(&[Keysym::Control_R]));
        assert!(!cycle_held_at_enter(&[Keysym::Shift_L, Keysym::Tab]));
        assert!(!cycle_held_at_enter(&[]), "released before focus arrived");
    }

    fn key(keysym: Keysym, raw_code: u32, utf8: &str) -> KeyEvent {
        KeyEvent {
            time: 0,
            raw_code,
            keysym,
            utf8: (!utf8.is_empty()).then(|| utf8.to_owned()),
        }
    }

    fn chars(events: &[OverlayEvent]) -> String {
        events
            .iter()
            .filter_map(|event| match event {
                OverlayEvent::KeyChar(ch) => Some(*ch),
                _ => None,
            })
            .collect()
    }

    /// The events of `event` pressed with no modifier held.
    fn plain(event: &KeyEvent) -> Vec<OverlayEvent> {
        pressed(event, Modifiers::default())
    }

    /// Any text without a control character is typed, in any script and
    /// however many characters a compose sequence makes; keys that type no
    /// text type nothing.
    #[test]
    fn composed_and_non_ascii_text_is_typed() {
        assert_eq!(chars(&plain(&key(Keysym::eacute, 26, "é"))), "é");
        assert_eq!(chars(&plain(&key(Keysym::Cyrillic_de, 38, "д"))), "д");
        assert_eq!(chars(&plain(&key(Keysym::a, 30, "ﬀa"))), "ﬀa");
        for event in [
            key(Keysym::Delete, 111, "\u{7f}"),
            key(Keysym::dead_acute, 40, ""),
            key(Keysym::Tab, 15, "\t"),
        ] {
            assert_eq!(plain(&event), [], "key code {}", event.raw_code);
        }
        assert_eq!(
            plain(&key(Keysym::Return, 28, "\r")),
            [OverlayEvent::Confirm]
        );
    }

    /// With Control a letter or digit is its app key, lowercase, whatever
    /// control character it types; Enter is a new instance; with Shift,
    /// Delete forgets.
    #[test]
    fn modifiers_make_app_keys_new_instances_and_forgets() {
        assert_eq!(
            pressed(&key(Keysym::f, 33, "\u{6}"), ctrl()),
            [OverlayEvent::Hint('f')]
        );
        assert_eq!(
            pressed(&key(Keysym::F, 33, "\u{6}"), ctrl()),
            [OverlayEvent::Hint('f')],
            "Control+Shift+F is f"
        );
        assert_eq!(
            pressed(&key(Keysym::_7, 8, ""), ctrl()),
            [OverlayEvent::Hint('7')]
        );
        assert_eq!(pressed(&key(Keysym::slash, 53, ""), ctrl()), []);
        assert_eq!(
            pressed(&key(Keysym::Return, 28, "\r"), ctrl()),
            [OverlayEvent::ConfirmNewInstance]
        );
        let shift = Modifiers {
            shift: true,
            ..Modifiers::default()
        };
        assert_eq!(
            pressed(&key(Keysym::Delete, 111, "\u{7f}"), shift),
            [OverlayEvent::Forget]
        );
        assert!(
            !repeats(&[OverlayEvent::Hint('f')]),
            "an app key commits once"
        );
    }

    fn timing(delay: u32, rate: u32) -> RepeatInfo {
        RepeatInfo::Repeat {
            rate: std::num::NonZeroU32::new(rate).unwrap(),
            delay,
        }
    }

    /// A held key repeats after the delay at the rate, until released;
    /// Enter does not repeat, and nothing repeats once the compositor does.
    /// Press `event` (no modifier held) into `repeat` at `at`.
    fn press(repeat: &mut Repeat, event: &KeyEvent, at: Instant) {
        repeat.press(event.raw_code, &plain(event), at);
    }

    #[test]
    fn held_keys_repeat_at_the_compositors_rate_until_released() {
        let start = Instant::now();
        let mut repeat = Repeat::default();
        repeat.configure(timing(200, 25));
        press(&mut repeat, &key(Keysym::BackSpace, 14, "\u{8}"), start);
        assert_eq!(repeat.due(start + Duration::from_millis(199)), []);
        let first = repeat.due(start + Duration::from_millis(200));
        assert!(matches!(first[..], [OverlayEvent::Backspace]));
        assert_eq!(repeat.due(start + Duration::from_millis(239)), []);
        assert_eq!(repeat.due(start + Duration::from_millis(240)), first);
        repeat.release(30);
        assert_eq!(
            repeat.due(start + Duration::from_millis(280)),
            first,
            "another key's release"
        );
        repeat.release(14);
        assert_eq!(repeat.due(start + Duration::from_secs(1)), []);
        press(&mut repeat, &key(Keysym::Return, 28, "\r"), start);
        assert_eq!(repeat.due(start + Duration::from_secs(1)), []);
        press(&mut repeat, &key(Keysym::a, 30, "a"), start);
        repeat.compositor_repeats();
        assert_eq!(repeat.due(start + Duration::from_secs(1)), []);
        press(&mut repeat, &key(Keysym::a, 30, "a"), start);
        assert_eq!(
            repeat.due(start + Duration::from_secs(1)),
            [],
            "the compositor repeats it"
        );
    }

    #[test]
    fn disabled_repeat_repeats_nothing() {
        let start = Instant::now();
        let mut repeat = Repeat::default();
        press(&mut repeat, &key(Keysym::a, 30, "a"), start);
        assert_eq!(repeat.due(start + Duration::from_secs(1)), []);
        repeat.configure(timing(200, 25));
        press(&mut repeat, &key(Keysym::a, 30, "a"), start);
        repeat.configure(RepeatInfo::Disable);
        assert_eq!(repeat.due(start + Duration::from_secs(1)), []);
    }

    #[test]
    fn losing_focus_dismisses_every_shown_view() {
        assert!(!dismissed_by_leave(&View::Hidden), "hiding releases focus");
        assert!(dismissed_by_leave(&View::Border));
        assert!(dismissed_by_leave(&View::Launching(
            crate::v1::surface::wayland::PickerView::notice("", "", "", "")
        )));
        assert!(dismissed_by_leave(&View::UnlockProgress(String::new())));
    }
}
