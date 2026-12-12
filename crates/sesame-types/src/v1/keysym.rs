//! The X11 keysyms the overlay's keyboard reads, the modifier mask bits it
//! states a modifier state in, and the cycle modifiers that hold the window
//! switcher open (`xkbcommon-keysyms.h`, GDK's `GdkModifierType`).

/// `XK_space`.
pub const SPACE: u32 = 0x0020;
/// `XK_BackSpace`.
pub const BACKSPACE: u32 = 0xFF08;
/// `XK_Tab`.
pub const TAB: u32 = 0xFF09;
/// `XK_Return`.
pub const RETURN: u32 = 0xFF0D;
/// `XK_KP_Enter`.
pub const KP_ENTER: u32 = 0xFF8D;
/// `XK_Escape`.
pub const ESCAPE: u32 = 0xFF1B;
/// `XK_Up`.
pub const UP: u32 = 0xFF52;
/// `XK_Down`.
pub const DOWN: u32 = 0xFF54;
/// `XK_Delete`.
pub const DELETE: u32 = 0xFFFF;
/// `XK_Shift_L`.
pub const SHIFT_L: u32 = 0xFFE1;
/// `XK_Control_L`.
pub const CONTROL_L: u32 = 0xFFE3;
/// `XK_Control_R`.
pub const CONTROL_R: u32 = 0xFFE4;
/// `XK_Meta_L`.
pub const META_L: u32 = 0xFFE7;
/// `XK_Meta_R`.
pub const META_R: u32 = 0xFFE8;
/// `XK_Alt_L`.
pub const ALT_L: u32 = 0xFFE9;
/// `XK_Alt_R`.
pub const ALT_R: u32 = 0xFFEA;
/// `XK_Super_L`.
pub const SUPER_L: u32 = 0xFFEB;
/// `XK_Super_R`.
pub const SUPER_R: u32 = 0xFFEC;

/// `GDK_SHIFT_MASK`: Shift in a modifier mask.
pub const SHIFT_MASK: u32 = 1 << 0;
/// `GDK_CONTROL_MASK`: Control in a modifier mask.
pub const CONTROL_MASK: u32 = 1 << 2;
/// `GDK_ALT_MASK` (Mod1): Alt in a modifier mask.
pub const ALT_MASK: u32 = 1 << 3;
/// `GDK_SUPER_MASK` (Mod4): Super in a modifier mask.
pub const SUPER_MASK: u32 = 1 << 26;

/// The modifiers that hold a window-switcher cycle open: Alt, Super, and
/// Control, the modifiers a switcher or launcher shortcut is held with
/// (`[global] launcher_key` takes any of them). Shift only reverses the
/// direction and holds nothing.
pub const CYCLE_MASK: u32 = ALT_MASK | SUPER_MASK | CONTROL_MASK;

/// The modifier mask bit of `keyval` when it is a cycle modifier key: Alt
/// and Meta set Alt (XKB maps both to Mod1), Super sets Super, Control sets
/// Control.
#[must_use]
pub const fn cycle_mask_of(keyval: u32) -> Option<u32> {
    match keyval {
        ALT_L | ALT_R | META_L | META_R => Some(ALT_MASK),
        SUPER_L | SUPER_R => Some(SUPER_MASK),
        CONTROL_L | CONTROL_R => Some(CONTROL_MASK),
        _ => None,
    }
}

/// Whether `keyval` is a cycle modifier key.
#[must_use]
pub const fn is_cycle_modifier(keyval: u32) -> bool {
    cycle_mask_of(keyval).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_meta_super_and_control_are_the_cycle_modifiers() {
        for keyval in [
            ALT_L, ALT_R, META_L, META_R, SUPER_L, SUPER_R, CONTROL_L, CONTROL_R,
        ] {
            assert!(is_cycle_modifier(keyval), "{keyval:#x}");
        }
        for keyval in [SHIFT_L, BACKSPACE, RETURN, ESCAPE, UP, DOWN, TAB, SPACE] {
            assert!(!is_cycle_modifier(keyval), "{keyval:#x}");
        }
    }
}
