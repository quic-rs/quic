//! Thread-safe wakeup handle for immediately interrupting a blocked completion driver
//! (Linux `eventfd` + `IORING_OP_POLL_ADD`, with portable no-op fallback on other backends).

use std::fmt;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Thread-safe, lock-free handle that wakes an idle completion driver (such as Linux `io_uring`)
/// without polling delay.
#[derive(Clone)]
pub struct IoWaker {
    #[cfg(target_os = "linux")]
    eventfd: Option<Arc<OwnedFd>>,
}

impl fmt::Debug for IoWaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoWaker")
            .field("active", &self.is_active())
            .finish()
    }
}

impl IoWaker {
    /// Creates an inactive no-op waker for backends that do not support blocking wakeup.
    #[must_use]
    pub(crate) const fn noop() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            eventfd: None,
        }
    }

    /// Wraps a Linux `eventfd` descriptor as an active [`IoWaker`].
    #[cfg(target_os = "linux")]
    #[must_use]
    pub(crate) fn from_eventfd(eventfd: Arc<OwnedFd>) -> Self {
        Self {
            eventfd: Some(eventfd),
        }
    }

    /// Returns `true` if this waker is backed by an active OS wakeup primitive (Linux `eventfd`).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.eventfd.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Signals the associated completion driver to wake immediately.
    ///
    /// This operation is non-blocking, lock-free, and safe to call from any thread.
    pub fn wake(&self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.eventfd {
            let val: u64 = 1;
            // SAFETY: `fd` is a valid open `eventfd` kept alive by `Arc<OwnedFd>`, and `val` is a
            // stack-allocated 8-byte `u64` counter increment required by `eventfd(2)`.
            let _ = unsafe {
                libc::write(
                    fd.as_raw_fd(),
                    (&raw const val).cast::<libc::c_void>(),
                    size_of::<u64>(),
                )
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_waker_is_inactive_and_safe() {
        let w = IoWaker::noop();
        assert!(!w.is_active());
        w.wake();
        let cloned = w.clone();
        assert!(!cloned.is_active());
    }
}
