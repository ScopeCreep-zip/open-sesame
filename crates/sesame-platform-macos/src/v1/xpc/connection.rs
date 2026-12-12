//! Connection typestate. Only these transitions exist:
//!
//! ```text
//! Connection<Inactive>
//!   .require_peer(PeerRequirement)  → Connection<PeerConstrained>   exactly once
//!   .set_handler(OwnedHandler)      → Connection<HandlerInstalled>
//!   .activate()                     → Connection<Active>            exactly once
//!   .begin_cancel()                 → Connection<Cancelling>
//!   .finish_invalidation()          → Connection<Invalidated>
//! ```
//!
//! There is no second requirement setter, no send before activation, no
//! reactivation, and no send after cancellation (`connection.h` 128-166,
//! 983-1008: one `set_peer_*_requirement` per connection, set before
//! activation).

#![forbid(unsafe_code)]

use super::peer_requirement::PeerRequirement;
use super::raw::{OwnedHandler, RawConnection, RawCredentials, RawDispatchQueue, RawObject};

pub(crate) struct Inactive;

pub(crate) struct PeerConstrained {
    requirement: PeerRequirement,
}

pub(crate) struct HandlerInstalled {
    requirement: PeerRequirement,
    handler: OwnedHandler,
}

pub(crate) struct Active {
    requirement: PeerRequirement,
    handler: OwnedHandler,
}

pub(crate) struct Cancelling {
    requirement: PeerRequirement,
    handler: OwnedHandler,
}

pub(crate) struct Invalidated;

/// A connection in state `S`.
pub(crate) struct Connection<S> {
    raw: RawConnection,
    state: S,
}

impl Connection<Inactive> {
    pub(crate) const fn new(raw: RawConnection) -> Self {
        Self {
            raw,
            state: Inactive,
        }
    }

    /// Install the exact peer requirement. Consumes the inactive state,
    /// so it cannot happen twice.
    pub(crate) fn require_peer(self, requirement: PeerRequirement) -> Connection<PeerConstrained> {
        self.raw.set_peer_requirement(requirement.raw());
        Connection {
            raw: self.raw,
            state: PeerConstrained { requirement },
        }
    }
}

impl Connection<PeerConstrained> {
    /// Route events to `queue` and install the event handler.
    pub(crate) fn set_handler(
        self,
        queue: &RawDispatchQueue,
        handler: OwnedHandler,
    ) -> Connection<HandlerInstalled> {
        self.raw.set_target_queue(queue);
        self.raw.set_event_handler(&handler);
        Connection {
            raw: self.raw,
            state: HandlerInstalled {
                requirement: self.state.requirement,
                handler,
            },
        }
    }
}

impl Connection<HandlerInstalled> {
    pub(crate) fn activate(self) -> Connection<Active> {
        self.raw.activate();
        Connection {
            raw: self.raw,
            state: Active {
                requirement: self.state.requirement,
                handler: self.state.handler,
            },
        }
    }
}

impl Connection<Active> {
    pub(crate) const fn requirement(&self) -> &PeerRequirement {
        &self.state.requirement
    }

    pub(crate) fn credentials(&self) -> RawCredentials {
        self.raw.credentials()
    }

    pub(crate) fn send(&self, message: &RawObject) {
        self.raw.send(message);
    }

    pub(crate) fn send_with_reply(
        &self,
        message: &RawObject,
        queue: &RawDispatchQueue,
        handler: &OwnedHandler,
    ) {
        self.raw.send_with_reply(message, queue, handler);
    }

    /// Begin asynchronous cancellation. Handler state stays owned until
    /// invalidation is observed.
    pub(crate) fn begin_cancel(self) -> Connection<Cancelling> {
        self.raw.cancel();
        Connection {
            raw: self.raw,
            state: Cancelling {
                requirement: self.state.requirement,
                handler: self.state.handler,
            },
        }
    }
}

impl Connection<Cancelling> {
    /// Call only after the event handler observed
    /// `XPC_ERROR_CONNECTION_INVALID`, the final event libxpc delivers
    /// after cancellation. Releases handler and requirement state; the
    /// raw connection is released when the returned value drops.
    pub(crate) fn finish_invalidation(self) -> (Connection<Invalidated>, Option<String>) {
        let reason = self.raw.invalidation_reason();
        let Cancelling {
            requirement,
            handler,
        } = self.state;
        drop(handler);
        drop(requirement);
        (
            Connection {
                raw: self.raw,
                state: Invalidated,
            },
            reason,
        )
    }
}
