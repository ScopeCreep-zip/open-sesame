//! Keyboard and seat handler implementations for the overlay.

use smithay_client_toolkit::seat::{
    Capability, SeatHandler, SeatState,
    keyboard::{KeyEvent, KeyboardHandler, Keysym, Modifiers, RawModifiers},
};
use wayland_client::{
    Connection, QueueHandle,
    protocol::{wl_keyboard, wl_seat, wl_surface},
};

use super::OverlayEvent;
use super::app::{OverlayApp, View};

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

/// The modifier mask (`core_types::keysym` GDK bits) of the overlay
/// keyboard's `modifiers`, as daemon-input reports it over IPC.
const fn mask(modifiers: Modifiers) -> u32 {
    use core_types::keysym::{ALT_MASK, CONTROL_MASK, SHIFT_MASK, SUPER_MASK};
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
/// (`core_types::keysym::CYCLE_MASK`).
const fn cycle_held(modifiers: Modifiers) -> bool {
    mask(modifiers) & core_types::keysym::CYCLE_MASK != 0
}

/// Whether the keys pressed when the keyboard entered the overlay
/// (`keysyms`) hold the cycle open.
fn cycle_held_at_enter(keysyms: &[Keysym]) -> bool {
    keysyms
        .iter()
        .any(|keysym| core_types::keysym::is_cycle_modifier(keysym.raw()))
}

/// Whether a modifiers update ends the cycle: a cycle modifier was `held`
/// and the update leaves none held. The modifier state is the one source
/// of the release: a key release event of one cycle modifier says nothing
/// of the others, and a compositor may report the release only as a
/// modifiers change.
const fn cycle_ended(held: bool, modifiers: Modifiers) -> bool {
    held && !cycle_held(modifiers)
}

/// Whether losing keyboard focus while `view` is shown dismisses the
/// overlay: any shown view. Focus taken from an exclusive overlay (another
/// surface, a lock screen) is a cancellation, and the release that would
/// end the cycle can no longer reach it.
const fn dismissed_by_leave(view: &View) -> bool {
    !matches!(view, View::Hidden)
}

/// The overlay event a key press means, if any. Tab is not one: cycling
/// is driven by IPC re-activation, and handling it here would advance
/// twice.
fn pressed(event: &KeyEvent) -> Option<OverlayEvent> {
    match event.keysym {
        Keysym::Escape => Some(OverlayEvent::Escape),
        Keysym::Return | Keysym::KP_Enter => Some(OverlayEvent::Confirm),
        Keysym::Tab | Keysym::ISO_Left_Tab => None,
        Keysym::Down => Some(OverlayEvent::SelectionDown),
        Keysym::Up => Some(OverlayEvent::SelectionUp),
        Keysym::BackSpace => Some(OverlayEvent::Backspace),
        Keysym::space => Some(OverlayEvent::KeyChar(' ')),
        _ => {
            let mut chars = event.utf8.as_deref()?.chars();
            let ch = chars.next()?;
            (chars.next().is_none() && ch.is_ascii_graphic()).then_some(OverlayEvent::KeyChar(ch))
        }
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
        self.activation.key_event();
        self.record_serial(keyboard, serial);
        // The keys held as focus arrives; the modifiers event that follows
        // every enter keeps it current.
        self.cycle_held = cycle_held_at_enter(keysyms);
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
        self.activation.key_event();
        self.record_serial(keyboard, serial);
        if let Some(event) = pressed(&event) {
            self.send_event(event);
        }
    }

    fn release_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        serial: u32,
        _: KeyEvent,
    ) {
        // A release is input; whether it ends the cycle is the modifier
        // state's to say (`update_modifiers`).
        self.activation.key_event();
        self.record_serial(keyboard, serial);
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
        let ended = cycle_ended(self.cycle_held, modifiers);
        self.cycle_held = cycle_held(modifiers);
        if ended {
            self.activation.key_event();
            self.send_event(OverlayEvent::ModifierReleased);
        }
    }

    fn repeat_key(
        &mut self,
        conn: &Connection,
        qh: &QueueHandle<Self>,
        keyboard: &wl_keyboard::WlKeyboard,
        serial: u32,
        event: KeyEvent,
    ) {
        self.press_key(conn, qh, keyboard, serial, event);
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
        assert!(cycle_ended(true, shift_and_locks()), "Alt held, then none");
        assert!(!cycle_ended(true, alt()), "still held");
        assert!(!cycle_ended(true, logo()), "Super still held after Alt");
        assert!(!cycle_ended(false, shift_and_locks()), "nothing was held");
    }

    #[test]
    fn the_keys_pressed_at_enter_say_whether_the_cycle_is_held() {
        assert!(cycle_held_at_enter(&[Keysym::Alt_L, Keysym::Tab]));
        assert!(cycle_held_at_enter(&[Keysym::Super_L, Keysym::space]));
        assert!(cycle_held_at_enter(&[Keysym::Control_R]));
        assert!(!cycle_held_at_enter(&[Keysym::Shift_L, Keysym::Tab]));
        assert!(!cycle_held_at_enter(&[]), "released before focus arrived");
    }

    #[test]
    fn losing_focus_dismisses_every_shown_view() {
        assert!(!dismissed_by_leave(&View::Hidden), "hiding releases focus");
        assert!(dismissed_by_leave(&View::Border));
        assert!(dismissed_by_leave(&View::Launching));
        assert!(dismissed_by_leave(&View::UnlockProgress(String::new())));
    }
}
