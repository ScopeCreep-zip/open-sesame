//! `OverlayApp`: all state of the SCTK overlay thread.

use crate::v1::render::{Columns, OverlayTheme};
use cosmic_text::{FontSystem, SwashCache};
use smithay_client_toolkit::{
    background_effect::BackgroundEffectState,
    compositor::CompositorState,
    error::GlobalError,
    output::OutputState,
    registry::RegistryState,
    seat::SeatState,
    shell::{
        WaylandSurface,
        wlr_layer::{Anchor, KeyboardInteractivity, Layer, LayerShell, LayerSurface},
    },
    shm::{Shm, slot::SlotPool},
};
use wayland_client::QueueHandle;
use wayland_client::protocol::{wl_keyboard::WlKeyboard, wl_seat::WlSeat};
use wayland_protocols::ext::background_effect::v1::client::ext_background_effect_surface_v1::ExtBackgroundEffectSurfaceV1;

use super::activation::{Activations, InputSerial};
use super::poll::Activation;
use super::{OverlayEvent, PickerView};

/// What the overlay shows.
#[derive(Debug, Default)]
pub(crate) enum View {
    /// Nothing: no surface is mapped.
    #[default]
    Hidden,
    /// The armed overlay: a surface that draws nothing and holds the
    /// keyboard until the picker shows or the modifier is released.
    Border,
    /// The picker, as the controller last showed it.
    Picker(PickerView),
    /// A launch in progress: its application's row, marked launching.
    Launching(PickerView),
    /// A failed launch and its reason.
    LaunchError(String),
    /// The vault password prompt.
    UnlockPrompt {
        profile: String,
        password_len: usize,
        error: Option<String>,
    },
    /// Unlock progress; the message names the profile.
    UnlockProgress(String),
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts, two of the keyboard (cycle_held, entered) and two of the \
              loop (running, needs_redraw); none is a mode of another"
)]
pub(crate) struct OverlayApp {
    // -- Wayland state --
    pub registry_state: RegistryState,
    pub compositor_state: CompositorState,
    pub output_state: OutputState,
    pub seat_state: SeatState,
    pub shm: Shm,
    pub layer_shell: LayerShell,

    // -- Surface --
    /// The overlay's surface while a view is shown; `None` while hidden.
    pub layer_surface: Option<LayerSurface>,
    pub slot_pool: Option<SlotPool>,
    /// The size the compositor configured the shown surface to, in logical
    /// pixels; `(0, 0)` before its configure.
    pub configured_size: (u32, u32),
    /// The buffer scale of the outputs the surface is on (SCTK reports
    /// the largest through `scale_factor_changed`).
    pub output_scale: u8,

    // -- Blur protocol --
    /// `ext_background_effect_manager_v1`; holds no proxy on compositors
    /// without it.
    pub background_effect: BackgroundEffectState,
    /// The layer surface's effect object; `None` without the manager.
    pub blur_surface: Option<ExtBackgroundEffectSurfaceV1>,

    // -- Rendering --
    pub font_system: FontSystem,
    pub swash_cache: SwashCache,
    pub theme: OverlayTheme,
    pub columns: Columns,

    // -- Overlay state --
    pub view: View,
    pub activation: Activation,
    /// Whether the overlay's keyboard holds a cycle modifier (Alt, Super,
    /// Control): the keys pressed at enter, then the compositor's modifier
    /// state; nothing once focus leaves.
    pub cycle_held: bool,
    /// Focus entered and the `modifiers` event the compositor sends after
    /// every `wl_keyboard.enter` has not arrived: that event states whether
    /// the cycle's modifier was released before focus came.
    pub entered: bool,
    /// The modifiers the compositor reports held: what a key press means
    /// (`keyboard::pressed`).
    pub modifiers: smithay_client_toolkit::seat::keyboard::Modifiers,
    /// The held key's repeat, at the compositor's rate and delay.
    pub repeat: super::keyboard::Repeat,

    // -- Activation tokens --
    pub activations: Activations,
    /// Each seat's keyboard, as the overlay bound it.
    pub keyboards: Vec<(WlKeyboard, WlSeat)>,
    /// The serial of the latest keyboard event, and the seat of the
    /// keyboard that delivered it.
    pub input_serial: Option<InputSerial>,

    // -- Communication --
    pub event_tx: tokio::sync::mpsc::Sender<OverlayEvent>,

    // -- Lifecycle --
    pub running: bool,
    pub needs_redraw: bool,
}

impl OverlayApp {
    /// Send `event` to the daemon's event loop; once that loop is gone the
    /// overlay thread stops.
    pub fn send_event(&mut self, event: OverlayEvent) {
        if self.event_tx.blocking_send(event).is_err() {
            tracing::warn!("event loop gone, overlay thread stopping");
            self.running = false;
        }
    }

    /// Show `view`: redraw it, on the overlay's surface, mapped for this
    /// activation when none is.
    pub fn show(&mut self, view: View, qh: &QueueHandle<Self>) {
        if self.layer_surface.is_none() {
            self.map_surface(qh);
        }
        self.view = view;
        self.needs_redraw = true;
    }

    /// Hide the overlay: clear every view and activation, and destroy the
    /// blur object and then the surface, which unmaps it and gives the
    /// keyboard back to the compositor. The last drop of a `LayerSurface`
    /// destroys its role and its `wl_surface`.
    pub fn hide(&mut self) {
        self.activations.purge();
        self.view = View::Hidden;
        self.activation = Activation::default();
        self.needs_redraw = false;
        if let Some(blur_surface) = self.blur_surface.take() {
            blur_surface.destroy();
        }
        self.layer_surface = None;
        self.configured_size = (0, 0);
    }

    /// Map the full-screen overlay surface on the Overlay layer, with
    /// exclusive keyboard interactivity from its first commit, and its blur
    /// object. The seat gives keyboard focus to the top-most surface with
    /// exclusive interactivity on the top and overlay layers, and a surface
    /// that maps with it takes focus at the map, whatever held focus
    /// before. Its first frame follows the compositor's configure
    /// (`LayerShellHandler::configure`).
    fn map_surface(&mut self, qh: &QueueHandle<Self>) {
        let surface = self.compositor_state.create_surface(qh);
        let layer_surface = self.layer_shell.create_layer_surface(
            qh,
            surface,
            Layer::Overlay,
            Some("sesame"),
            None,
        );
        layer_surface.set_anchor(Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT);
        layer_surface.set_exclusive_zone(-1);
        layer_surface.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        layer_surface.commit();

        self.blur_surface = match self
            .background_effect
            .get_background_effect(layer_surface.wl_surface(), qh)
        {
            Ok(blur_surface) => Some(blur_surface),
            // The compositor offers no background effects: no blur.
            Err(GlobalError::MissingGlobal(global)) => {
                tracing::debug!(
                    global,
                    "background effects not offered, the card is not blurred"
                );
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "background effect global unusable, the card is not blurred");
                None
            }
        };
        self.layer_surface = Some(layer_surface);
    }

    /// Record `serial`, of an event `keyboard` delivered, as the latest
    /// input an activation token cites, with that keyboard's seat. An
    /// event of a keyboard the overlay did not bind is not recorded.
    pub fn record_serial(&mut self, keyboard: &WlKeyboard, serial: u32) {
        if let Some((_, seat)) = self.keyboards.iter().find(|(known, _)| known == keyboard) {
            self.input_serial = Some(InputSerial {
                seat: seat.clone(),
                serial,
            });
        }
    }

    /// Forget `seat`'s keyboard: its serials are cited no more.
    pub fn forget_seat(&mut self, seat: &WlSeat) {
        self.keyboards.retain(|(_, known)| known != seat);
        if self
            .input_serial
            .as_ref()
            .is_some_and(|input| &input.seat == seat)
        {
            self.input_serial = None;
        }
    }
}
