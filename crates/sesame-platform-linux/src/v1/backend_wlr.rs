//! `CompositorBackend` implementation using wlr-foreign-toplevel-management-v1.
//!
//! Compatible with sway, Hyprland, niri, Wayfire, and COSMIC
//! (backwards-compatible wlr advertisement).
//!
//! A dedicated dispatch thread (`wayland::dispatch_forever`) reads the
//! protocol's events and commits each toplevel into the shared
//! `wayland::Toplevels` registry on its `done` event (the atomic commit
//! point), which reports activations. Requests are sent on the handles the
//! registry holds and flushed on the dispatch connection.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use wayland_client::backend::ObjectId;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
use wayland_protocols_wlr::foreign_toplevel::v1::client::{
    zwlr_foreign_toplevel_handle_v1::{self, ZwlrForeignToplevelHandleV1},
    zwlr_foreign_toplevel_manager_v1::{self, ZwlrForeignToplevelManagerV1},
};

use crate::v1::compositor::{Activations, CompositorBackend};
use crate::v1::wayland::{Toplevel, ToplevelState, Toplevels, WLR_STATE, locked, request};
use sesame_types::v1::{Window, WindowId};

/// The shared registry of this backend.
type Registry = Arc<Mutex<Toplevels<ZwlrForeignToplevelHandleV1>>>;

pub(crate) struct WlrBackend {
    toplevels: Registry,
    conn: Connection,
    seat: wl_seat::WlSeat,
}

/// A toplevel's state accumulated since its last `done`. The protocol
/// names no stable identifier, so each handle is a window for this
/// connection's lifetime.
struct Pending {
    window_id: WindowId,
    app_id: String,
    title: String,
    state: ToplevelState,
}

/// Dispatch thread state: the pending state of every handle, and the
/// registry it commits into.
struct Dispatcher {
    pending: HashMap<ObjectId, Pending>,
    toplevels: Registry,
}

impl Dispatcher {
    /// The pending state of `handle`, created by its first event.
    fn pending(&mut self, handle: &ZwlrForeignToplevelHandleV1) -> &mut Pending {
        self.pending.entry(handle.id()).or_insert_with(|| Pending {
            window_id: WindowId::new(),
            app_id: String::new(),
            title: String::new(),
            state: ToplevelState::default(),
        })
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Dispatcher {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Dispatcher {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwlrForeignToplevelManagerV1, ()> for Dispatcher {
    fn event(
        _: &mut Self,
        _: &ZwlrForeignToplevelManagerV1,
        event: zwlr_foreign_toplevel_manager_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        // A new toplevel's events arrive on its handle.
        if let zwlr_foreign_toplevel_manager_v1::Event::Finished = event {
            tracing::info!("wlr foreign toplevel manager finished");
        }
    }

    wayland_client::event_created_child!(Dispatcher, ZwlrForeignToplevelManagerV1, [
        zwlr_foreign_toplevel_manager_v1::EVT_TOPLEVEL_OPCODE => (ZwlrForeignToplevelHandleV1, ())
    ]);
}

impl Dispatch<ZwlrForeignToplevelHandleV1, ()> for Dispatcher {
    fn event(
        dispatcher: &mut Self,
        handle: &ZwlrForeignToplevelHandleV1,
        event: zwlr_foreign_toplevel_handle_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_foreign_toplevel_handle_v1::Event::AppId { app_id } => {
                dispatcher.pending(handle).app_id = app_id;
            }
            zwlr_foreign_toplevel_handle_v1::Event::Title { title } => {
                dispatcher.pending(handle).title = title;
            }
            zwlr_foreign_toplevel_handle_v1::Event::State { state } => {
                dispatcher.pending(handle).state = ToplevelState::decode(&state, WLR_STATE);
            }
            zwlr_foreign_toplevel_handle_v1::Event::Done => {
                let pending = dispatcher.pending(handle);
                let toplevel = Toplevel {
                    id: pending.window_id,
                    app_id: pending.app_id.clone(),
                    title: pending.title.clone(),
                    state: pending.state,
                    handle: handle.clone(),
                };
                match locked(&dispatcher.toplevels) {
                    Ok(mut toplevels) => toplevels.commit(toplevel),
                    Err(e) => tracing::error!(error = %e, "wlr toplevel not committed"),
                }
            }
            zwlr_foreign_toplevel_handle_v1::Event::Closed => {
                if let Some(closed) = dispatcher.pending.remove(&handle.id()) {
                    match locked(&dispatcher.toplevels) {
                        Ok(mut toplevels) => toplevels.close(&closed.window_id),
                        Err(e) => tracing::error!(error = %e, "wlr toplevel close not recorded"),
                    }
                }
                handle.destroy();
            }
            _ => {}
        }
    }
}

impl WlrBackend {
    /// On `conn`, bind the manager and seat, receive the existing
    /// toplevels, and start the dispatch thread; activations are reported
    /// on `activations`.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the protocol is not offered, a
    /// roundtrip fails, or the thread cannot be spawned.
    pub(crate) fn connect(
        conn: Connection,
        activations: Activations,
    ) -> sesame_types::v1::Result<Self> {
        let platform = |what: &str, e: &dyn std::fmt::Display| {
            sesame_types::v1::Error::Platform(format!("{what}: {e}"))
        };
        let (globals, mut event_queue) = registry_queue_init::<Dispatcher>(&conn)
            .map_err(|e| platform("Wayland registry init failed", &e))?;
        let qh = event_queue.handle();
        // The manager announces the toplevels; wayland-client keeps its
        // object, and dispatches its events, without the proxy being held.
        let _: ZwlrForeignToplevelManagerV1 = globals
            .bind(&qh, 1..=3, ())
            .map_err(|e| platform("wlr-foreign-toplevel-management-v1 not available", &e))?;
        let seat: wl_seat::WlSeat = globals
            .bind(&qh, 1..=9, ())
            .map_err(|e| platform("wl_seat not available", &e))?;

        let toplevels = Arc::new(Mutex::new(Toplevels::new(activations)));
        let mut dispatcher = Dispatcher {
            pending: HashMap::new(),
            toplevels: Arc::clone(&toplevels),
        };
        event_queue
            .roundtrip(&mut dispatcher)
            .map_err(|e| platform("Wayland roundtrip failed", &e))?;

        let dispatch_conn = conn.clone();
        std::thread::Builder::new()
            .name("wlr-dispatch".into())
            .spawn(move || {
                crate::v1::wayland::dispatch_forever(&dispatch_conn, event_queue, dispatcher, "wlr")
            })
            .map_err(|e| platform("failed to spawn wlr dispatch thread", &e))?;

        Ok(Self {
            toplevels,
            conn,
            seat,
        })
    }
}

impl CompositorBackend for WlrBackend {
    fn list_windows(&self) -> sesame_types::v1::Result<Vec<Window>> {
        Ok(locked(&self.toplevels)?.windows())
    }

    fn activate_window(&self, id: &WindowId) -> sesame_types::v1::Result<()> {
        request(&self.toplevels, &self.conn, id, |handle| {
            handle.activate(&self.seat);
        })
    }

    fn close_window(&self, id: &WindowId) -> sesame_types::v1::Result<()> {
        request(
            &self.toplevels,
            &self.conn,
            id,
            ZwlrForeignToplevelHandleV1::close,
        )
    }

    fn name(&self) -> &'static str {
        "wlr"
    }
}
