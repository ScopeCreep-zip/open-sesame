//! Activation tokens (`xdg_activation_v1`) for the applications the overlay
//! launches: the launched application presents its first window with the
//! token, so the compositor gives it focus as the continuation of the
//! user's input rather than as focus stealing.
//!
//! A token is requested from the overlay's own surface, mapped and holding
//! the keyboard while a launch is in progress, with the seat and serial of
//! the overlay keyboard's latest event (an enter, press or release: the
//! protocol takes "an input or focus event"). It carries no app id: the
//! overlay knows the binding's launch name, not the desktop-file ID the
//! launcher resolves it to, and the protocol's app id is the application
//! being activated. The token object is destroyed here once the compositor
//! issued the token, which stays valid (the dispatch of
//! smithay-client-toolkit 0.21.1's `activation.rs` leaves the object to its
//! requester), or once the launch stopped waiting
//! for it (`Activations::purge`, at the next request and when the
//! overlay hides). Without the global, a surface or an answer, the launch
//! goes ahead without a token: whether the compositor then focuses the
//! application is its own decision.

use smithay_client_toolkit::{
    activation::{ActivationHandler, ActivationState, RequestData},
    globals::ProvidesBoundGlobal,
    shell::WaylandSurface,
};
use wayland_client::{QueueHandle, protocol::wl_seat::WlSeat};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_token_v1::XdgActivationTokenV1;

use super::app::OverlayApp;

/// Where the token of one request is answered.
pub type TokenReply = tokio::sync::oneshot::Sender<Option<String>>;

/// The overlay's activation tokens: the global, and the requests the
/// compositor has not answered yet.
#[derive(Debug)]
pub(crate) struct Activations {
    /// `xdg_activation_v1`; `None` on compositors without it.
    state: Option<ActivationState>,
    next_request: u64,
    pending: Vec<(u64, XdgActivationTokenV1, TokenReply)>,
}

impl Activations {
    /// Token requests through `state`, the bound global, or none without it.
    pub fn new(state: Option<ActivationState>) -> Self {
        Self {
            state,
            next_request: 0,
            pending: Vec::new(),
        }
    }

    /// Destroy the token object of every request whose launch waits no
    /// more (its reply's receiver is gone: the launch went ahead without a
    /// token, or the daemon's side ended). A compositor that never answers
    /// a request leaves no object behind it.
    pub fn purge(&mut self) {
        self.pending.retain(|(id, proxy, reply)| {
            let waited_for = !reply.is_closed();
            if !waited_for {
                proxy.destroy();
                tracing::debug!(
                    request = id,
                    "unanswered activation token request abandoned"
                );
            }
            waited_for
        });
    }
}

/// The seat and serial of the overlay keyboard's latest event.
#[derive(Debug, Clone)]
pub(crate) struct InputSerial {
    pub seat: WlSeat,
    pub serial: u32,
}

impl OverlayApp {
    /// Request a token for the application being launched, answered on
    /// `reply` when the compositor issues it (see the module
    /// documentation); `None` at once without the global or a surface.
    pub fn request_activation_token(&mut self, qh: &QueueHandle<Self>, reply: TokenReply) {
        self.activations.purge();
        let global = self
            .activations
            .state
            .as_ref()
            .and_then(|state| state.bound_global().ok());
        let (Some(global), Some(surface)) = (global, &self.layer_surface) else {
            tracing::debug!("no xdg_activation_v1 or overlay surface: the launch has no token");
            let _ = reply.send(None);
            return;
        };
        let surface = surface.wl_surface().clone();
        let id = self.activations.next_request;
        self.activations.next_request += 1;
        let input = self.input_serial.clone();
        let token = global.get_activation_token(
            qh,
            RequestData {
                app_id: None,
                seat_and_serial: input.clone().map(|input| (input.seat, input.serial)),
                surface: Some(surface.clone()),
                udata: id,
            },
        );
        if let Some(input) = &input {
            token.set_serial(input.serial, &input.seat);
        }
        token.set_surface(&surface);
        token.commit();
        tracing::debug!(
            request = id,
            serial = input.as_ref().map(|input| input.serial),
            "activation token requested"
        );
        self.activations.pending.push((id, token, reply));
    }
}

impl ActivationHandler for OverlayApp {
    type RequestUdata = u64;

    fn new_token(&mut self, token: String, data: &RequestData<u64>) {
        let pending = &mut self.activations.pending;
        let Some(at) = pending.iter().position(|(id, ..)| *id == data.udata) else {
            return;
        };
        let (id, proxy, reply) = pending.remove(at);
        proxy.destroy();
        tracing::debug!(request = id, "activation token issued");
        // A launch that stopped waiting has gone ahead without it.
        let _ = reply.send(Some(token));
    }
}
