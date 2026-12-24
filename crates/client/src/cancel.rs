//! Cancelling a run from another thread: the flag a writer checks between
//! records and chunks, and the HTTP connections it closes at once, so a
//! request blocked on a slow uplink returns without waiting for a timeout.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{Error, Result};

/// A cancel handle; clones share it.
#[derive(Clone, Default)]
pub struct Cancel(Arc<Inner>);

#[derive(Default)]
struct Inner {
    cancelled: AtomicBool,
    agents: Mutex<Vec<ureq::Agent>>,
}

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the flag and closes every connection of the stores registered
    /// with this handle, idle or in use. Those stores fail every request
    /// from now on.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        let agents = std::mem::take(&mut *self.0.agents.lock().expect("not poisoned"));
        for a in agents {
            a.shutdown();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    /// [`Error::Cancelled`] once cancelled.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Closes `agent`'s connections on cancel, or at once if cancelled.
    pub(crate) fn register(&self, agent: &ureq::Agent) {
        self.0
            .agents
            .lock()
            .expect("not poisoned")
            .push(agent.clone());
        if self.is_cancelled() {
            self.cancel();
        }
    }
}
