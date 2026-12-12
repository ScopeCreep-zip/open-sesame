//! `CompositorBackend` implementation using COSMIC-native protocols,
//! through `cosmic-client-toolkit`:
//! - `ext_foreign_toplevel_list_v1` with `zcosmic_toplevel_info_v1`
//!   (`ToplevelInfoState`): the toplevels and their state;
//! - `zcosmic_toplevel_manager_v1` (`ToplevelManagerState`): activation
//!   and close requests.
//!
//! One connection, bound once: a dedicated dispatch thread
//! (`wayland::dispatch_forever`) runs the toolkit's handlers, which commit
//! each toplevel into the shared `wayland::Toplevels` registry when the
//! toolkit reports it new or updated, and the registry reports
//! activations. Requests are sent on the cosmic handles the registry holds
//! and flushed on the same connection.

use std::sync::{Arc, Mutex};

use cosmic_client_toolkit::cosmic_protocols::toplevel_info::v1::client::zcosmic_toplevel_handle_v1::{
    State, ZcosmicToplevelHandleV1,
};
use cosmic_client_toolkit::cosmic_protocols::toplevel_management::v1::client::zcosmic_toplevel_manager_v1::{
    ZcosmicToplelevelManagementCapabilitiesV1, ZcosmicToplevelManagerV1,
};
use cosmic_client_toolkit::sctk::registry::RegistryState;
use cosmic_client_toolkit::toplevel_info::{ToplevelInfoHandler, ToplevelInfoState};
use cosmic_client_toolkit::toplevel_management::{ToplevelManagerHandler, ToplevelManagerState};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum};
use wayland_protocols::ext::foreign_toplevel_list::v1::client::ext_foreign_toplevel_handle_v1::ExtForeignToplevelHandleV1;

use crate::v1::compositor::{Activations, CompositorBackend};
use crate::v1::wayland::{Toplevel, ToplevelState, Toplevels, locked, request};
use sesame_types::v1::{Window, WindowId};

/// UUID v5 namespace for deterministic `WindowId` derivation from COSMIC protocol identifiers.
const COSMIC_WINDOW_NAMESPACE: uuid::Uuid = uuid::Uuid::from_bytes([
    0x6f, 0x70, 0x65, 0x6e, 0x2d, 0x73, 0x65, 0x73, 0x61, 0x6d, 0x65, 0x2d, 0x77, 0x69, 0x6e, 0x64,
]); // "open-sesame-wind" as bytes

/// The shared registry of this backend.
type Registry = Arc<Mutex<Toplevels<ZcosmicToplevelHandleV1>>>;

pub(crate) struct CosmicBackend {
    toplevels: Registry,
    conn: Connection,
    manager: ZcosmicToplevelManagerV1,
    seat: wl_seat::WlSeat,
}

/// The deterministic `WindowId` of the COSMIC toplevel with protocol
/// identifier `identifier`: stable for the toplevel's life, across
/// connections and daemon restarts.
fn window_id(identifier: &str) -> WindowId {
    WindowId::from_uuid(uuid::Uuid::new_v5(
        &COSMIC_WINDOW_NAMESPACE,
        identifier.as_bytes(),
    ))
}

/// Dispatch thread state: the toolkit's protocol state, and the registry
/// its handlers commit into.
struct Dispatcher {
    info: ToplevelInfoState,
    manager: ToplevelManagerState,
    toplevels: Registry,
}

impl Dispatcher {
    /// Commit the toolkit's current information of `handle`.
    fn commit(&self, handle: &ExtForeignToplevelHandleV1) {
        let Some(info) = self.info.info(handle) else {
            return;
        };
        let Some(cosmic) = info.cosmic_toplevel.clone() else {
            tracing::warn!(app_id = %info.app_id, "cosmic toplevel without a cosmic handle, not tracked");
            return;
        };
        let toplevel = Toplevel {
            id: window_id(&info.identifier),
            app_id: info.app_id.clone(),
            title: info.title.clone(),
            state: ToplevelState {
                activated: info.state.contains(&State::Activated),
                minimized: info.state.contains(&State::Minimized),
                fullscreen: info.state.contains(&State::Fullscreen),
            },
            handle: cosmic,
        };
        match locked(&self.toplevels) {
            Ok(mut toplevels) => toplevels.commit(toplevel),
            Err(e) => tracing::error!(error = %e, "cosmic toplevel not committed"),
        }
    }
}

impl ToplevelInfoHandler for Dispatcher {
    fn toplevel_info_state(&mut self) -> &mut ToplevelInfoState {
        &mut self.info
    }

    fn new_toplevel(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        toplevel: &ExtForeignToplevelHandleV1,
    ) {
        self.commit(toplevel);
    }

    fn update_toplevel(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        toplevel: &ExtForeignToplevelHandleV1,
    ) {
        self.commit(toplevel);
    }

    fn toplevel_closed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        toplevel: &ExtForeignToplevelHandleV1,
    ) {
        // A toplevel closed before its first commit was never listed.
        let Some(info) = self.info.info(toplevel) else {
            return;
        };
        match locked(&self.toplevels) {
            Ok(mut toplevels) => toplevels.close(&window_id(&info.identifier)),
            Err(e) => tracing::error!(error = %e, "cosmic toplevel close not recorded"),
        }
    }
}

impl ToplevelManagerHandler for Dispatcher {
    fn toplevel_manager_state(&mut self) -> &mut ToplevelManagerState {
        &mut self.manager
    }

    fn capabilities(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        capabilities: Vec<WEnum<ZcosmicToplelevelManagementCapabilitiesV1>>,
    ) {
        tracing::debug!(?capabilities, "cosmic toplevel manager capabilities");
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

cosmic_client_toolkit::delegate_toplevel_info!(Dispatcher);
cosmic_client_toolkit::delegate_toplevel_manager!(Dispatcher);

impl CosmicBackend {
    /// On `conn`, bind the toplevel list, info, and manager and the seat,
    /// receive the existing toplevels with their cosmic state, and start
    /// the dispatch thread; activations are reported on `activations`.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when a protocol is not offered
    /// (`zcosmic_toplevel_info_v1` at version 2 or later included: without
    /// it no toplevel state is known), a roundtrip fails, or the thread
    /// cannot be spawned.
    pub(crate) fn connect(
        conn: Connection,
        activations: Activations,
    ) -> sesame_types::v1::Result<Self> {
        let platform = |what: &str, e: &dyn std::fmt::Display| {
            sesame_types::v1::Error::Platform(format!("{what}: {e}"))
        };
        let missing =
            |protocol: &str| sesame_types::v1::Error::Platform(format!("{protocol} not available"));
        let (globals, mut event_queue) = registry_queue_init::<Dispatcher>(&conn)
            .map_err(|e| platform("Wayland registry init failed", &e))?;
        let qh = event_queue.handle();
        let registry = RegistryState::new(&globals);
        let info = ToplevelInfoState::try_new(&registry, &qh)
            .ok_or_else(|| missing("ext_foreign_toplevel_list_v1"))?;
        if info.cosmic_toplevel_info.is_none() {
            return Err(missing("zcosmic_toplevel_info_v1 (version 2 or later)"));
        }
        let manager = ToplevelManagerState::try_new(&registry, &qh)
            .ok_or_else(|| missing("zcosmic_toplevel_manager_v1"))?;
        let seat: wl_seat::WlSeat = globals
            .bind(&qh, 1..=9, ())
            .map_err(|e| platform("wl_seat not available", &e))?;

        let toplevels = Arc::new(Mutex::new(Toplevels::new(activations)));
        let manager_proxy = manager.manager.clone();
        let mut dispatcher = Dispatcher {
            info,
            manager,
            toplevels: Arc::clone(&toplevels),
        };
        // The first roundtrip announces the toplevels and requests their
        // cosmic handles; the second delivers their state, and with it the
        // first commit of each.
        for _ in 0..2 {
            event_queue
                .roundtrip(&mut dispatcher)
                .map_err(|e| platform("Wayland roundtrip failed", &e))?;
        }

        let dispatch_conn = conn.clone();
        std::thread::Builder::new()
            .name("cosmic-dispatch".into())
            .spawn(move || {
                crate::v1::wayland::dispatch_forever(
                    &dispatch_conn,
                    event_queue,
                    dispatcher,
                    "cosmic",
                )
            })
            .map_err(|e| platform("failed to spawn cosmic dispatch thread", &e))?;

        Ok(Self {
            toplevels,
            conn,
            manager: manager_proxy,
            seat,
        })
    }
}

impl CompositorBackend for CosmicBackend {
    fn list_windows(&self) -> sesame_types::v1::Result<Vec<Window>> {
        Ok(locked(&self.toplevels)?.windows())
    }

    fn activate_window(&self, id: &WindowId) -> sesame_types::v1::Result<()> {
        request(&self.toplevels, &self.conn, id, |handle| {
            self.manager.activate(handle, &self.seat);
        })
    }

    fn close_window(&self, id: &WindowId) -> sesame_types::v1::Result<()> {
        request(&self.toplevels, &self.conn, id, |handle| {
            self.manager.close(handle);
        })
    }

    fn name(&self) -> &'static str {
        "cosmic"
    }
}
