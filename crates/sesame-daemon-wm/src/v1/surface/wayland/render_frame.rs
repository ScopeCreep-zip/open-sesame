//! Frame rendering: draw the view, then attach, blur, and commit it.
//!
//! Every view is the one card (`Canvas::picker`): the picker as the
//! controller shows it, a launch as its application's row marked
//! launching, and a failed launch and an unlock as a card whose input line
//! says what is happening (`state_view`).

use smithay_client_toolkit::{compositor::Region, shell::WaylandSurface};
use wayland_client::protocol::wl_shm;
use wayland_protocols::ext::background_effect::v1::client::ext_background_effect_manager_v1::Capability;

use super::PickerView;
use super::app::{OverlayApp, View};
use crate::v1::render::layout::Rect;
use crate::v1::render::{self, Canvas, whole};

/// The password field of `password_len` characters: one dot each, at most
/// 32.
fn password_dots(password_len: usize) -> String {
    vec!["\u{25CF}"; password_len.min(32)].join(" ")
}

/// The card of a view that carries none: a failed launch and its reason,
/// the password prompt (its dots, and the last attempt's error), unlock
/// progress; `None` for the views that carry their card (the picker, a
/// launch) and those that draw nothing.
fn state_view(view: &View) -> Option<PickerView> {
    Some(match view {
        View::Hidden | View::Border | View::Picker(_) | View::Launching(_) => return None,
        View::LaunchError(reason) => PickerView::notice(
            "\u{2715}",
            "Launch failed",
            "\u{23ce} retry \u{b7} \u{238b} dismiss",
            reason,
        ),
        View::UnlockPrompt {
            profile,
            password_len,
            error,
        } => PickerView::notice(
            "Unlock",
            &password_dots(*password_len),
            "\u{23ce} unlock",
            &error
                .clone()
                .unwrap_or_else(|| format!("Password for \u{201c}{profile}\u{201d}")),
        ),
        View::UnlockProgress(message) => PickerView::notice("\u{22ef}", message, "", ""),
    })
}

impl OverlayApp {
    /// Draw the current view and present it: the buffer, and the blur
    /// region behind the card drawn, in one commit.
    pub fn render_frame(&mut self) {
        self.needs_redraw = false;
        let Some((width, height)) = self.physical_size() else {
            return;
        };
        let Some(mut canvas) = Canvas::new(
            width,
            height,
            self.output_scale,
            &mut self.font_system,
            &mut self.swash_cache,
            &self.theme,
        ) else {
            tracing::warn!(width, height, "surface size has no pixmap");
            return;
        };
        let card = match &self.view {
            View::Hidden | View::Border => None,
            View::Picker(view) | View::Launching(view) => Some(canvas.picker(view, self.columns)),
            other => state_view(other).map(|view| canvas.picker(&view, self.columns)),
        };
        let mut pixels = canvas.into_pixels();
        render::convert_rgba_to_argb8888(&mut pixels);
        self.present(&pixels, width, height, card);
    }

    /// Attach `pixels` (ARGB8888, `width` x `height` buffer pixels), set
    /// the blur region behind `card`, and commit. The blur region is
    /// double-buffered state applied by this same commit
    /// (`ext_background_effect_surface_v1.set_blur_region`).
    fn present(&mut self, pixels: &[u8], width: u32, height: u32, card: Option<Rect>) {
        let (Ok(w), Ok(h), Some(Ok(stride))) = (
            i32::try_from(width),
            i32::try_from(height),
            width.checked_mul(4).map(i32::try_from),
        ) else {
            tracing::warn!(width, height, "surface too large for a buffer");
            return;
        };
        let Some(pool) = self.slot_pool.as_mut() else {
            return;
        };
        let buffer = match pool.create_buffer(w, h, stride, wl_shm::Format::Argb8888) {
            Ok((buffer, canvas)) if canvas.len() == pixels.len() => {
                canvas.copy_from_slice(pixels);
                buffer
            }
            Ok((_, canvas)) => {
                tracing::warn!(
                    buffer = canvas.len(),
                    frame = pixels.len(),
                    "buffer and frame sizes differ"
                );
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to create a shm buffer");
                return;
            }
        };
        let Some(surface) = &self.layer_surface else {
            return;
        };
        let wl_surface = surface.wl_surface();
        if let Err(e) = buffer.attach_to(wl_surface) {
            tracing::warn!(error = %e, "failed to attach the frame buffer");
            return;
        }
        wl_surface.set_buffer_scale(i32::from(self.output_scale));
        wl_surface.damage_buffer(0, 0, w, h);
        self.set_blur_region(card);
        wl_surface.commit();
    }

    /// Whether the compositor advertised the blur effect.
    pub(crate) fn blurs(&self) -> bool {
        self.background_effect
            .capabilities()
            .is_some_and(|caps| caps.contains(Capability::Blur))
    }

    /// Blur behind `card` (buffer pixels), or nothing; the region is in
    /// surface-local (logical) coordinates.
    fn set_blur_region(&self, card: Option<Rect>) {
        let Some(blur_surface) = &self.blur_surface else {
            return;
        };
        if !self.blurs() {
            return;
        }
        let Some(card) = card else {
            blur_surface.set_blur_region(None);
            return;
        };
        match Region::new(&self.compositor_state) {
            Ok(region) => {
                let logical = card.unscaled(f32::from(self.output_scale));
                region.add(
                    whole(logical.x),
                    whole(logical.y),
                    whole(logical.width),
                    whole(logical.height),
                );
                blur_surface.set_blur_region(Some(region.wl_region()));
            }
            Err(e) => tracing::warn!(error = %e, "failed to create the blur region"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A launch's failure and an unlock are cards whose input line says
    /// what is happening; the views that carry their card and those that
    /// draw nothing are not state cards.
    #[test]
    fn states_are_cards_with_an_input_line() {
        let failed = state_view(&View::LaunchError("program 'x' not found".into())).unwrap();
        assert_eq!(failed.empty, "program 'x' not found");
        assert!(failed.input.unwrap().status.contains("retry"));
        let prompt = state_view(&View::UnlockPrompt {
            profile: "work".into(),
            password_len: 3,
            error: None,
        })
        .unwrap();
        assert_eq!(
            prompt.input.unwrap().text,
            "\u{25CF} \u{25CF} \u{25CF}",
            "one dot a character"
        );
        assert_eq!(prompt.empty, "Password for \u{201c}work\u{201d}");
        let wrong = state_view(&View::UnlockPrompt {
            profile: "work".into(),
            password_len: 0,
            error: Some("Wrong password".into()),
        })
        .unwrap();
        assert_eq!(wrong.empty, "Wrong password");
        assert_eq!(password_dots(100).matches('\u{25CF}').count(), 32);
        assert!(state_view(&View::Launching(PickerView::notice("", "", "", ""))).is_none());
        assert!(state_view(&View::Hidden).is_none());
        assert!(state_view(&View::Border).is_none());
    }
}
