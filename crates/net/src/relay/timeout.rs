use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::Context;
use std::time::Duration;

use tokio::time::{Instant, Sleep, sleep_until};

/// Upper bound on a relay with no I/O progress in either direction.
/// Mihomo has no TCP relay idle timeout key; aligned with the 15-minute idle bound.
/// There is no half-close deadline: after one direction reaches EOF the other
/// runs until its own EOF, this idle limit, or the close watch on the EOF side
/// reporting that side gone outright.
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(900);

pub(super) struct RelayDeadline {
    last_activity: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl RelayDeadline {
    pub(super) fn new() -> Self {
        Self {
            last_activity: Instant::now(),
            sleep: None,
        }
    }

    pub(super) fn note_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub(super) fn disarm_sleep(&mut self) {
        self.sleep = None;
    }

    pub(super) fn check_idle_expired(&self) -> Option<io::Error> {
        if Instant::now() >= self.last_activity + IDLE_TIMEOUT {
            Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay idle timeout",
            ))
        } else {
            None
        }
    }

    pub(super) fn poll_timeout(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        loop {
            let target = self.last_activity + IDLE_TIMEOUT;
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(sleep_until(target)));
            if target < sleep.deadline() {
                sleep.as_mut().reset(target);
            }
            if sleep.as_mut().poll(cx).is_pending() {
                return None;
            }
            if Instant::now() >= target {
                return Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay idle timeout",
                ));
            }
            sleep.as_mut().reset(target);
        }
    }
}
