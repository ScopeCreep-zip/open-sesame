//! Native resource barrier independent of Tokio task cancellation.

use std::sync::{Arc, Condvar, Mutex};

#[derive(Default)]
pub(super) struct Lifetime {
    active: Mutex<usize>,
    finished: Condvar,
}

impl Lifetime {
    pub(super) fn admit(self: &Arc<Self>) -> Guard {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active += 1;
        Guard(self.clone())
    }

    pub(super) fn wait(&self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active != 0 {
            active = self
                .finished
                .wait(active)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

pub(super) struct Guard(Arc<Lifetime>);

impl Drop for Guard {
    fn drop(&mut self) {
        let mut active = self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active -= 1;
        self.0.finished.notify_all();
    }
}
