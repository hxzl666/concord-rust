use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::Context;
use std::time::Duration;

use tokio::time::{Instant, Sleep, sleep_until};

/// Upper bound on a relay with no I/O progress in either direction.
/// Mihomo has no TCP relay idle timeout key; aligned with the 15-minute idle bound.
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(900);

/// Hard drain deadline after one direction reaches EOF (half-closed).
/// Mihomo has no half-close timeout key; caps abandoned half-open connections.
pub(super) const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct RelayDeadline {
    last_activity: Instant,
    half_closed_deadline: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl RelayDeadline {
    pub(super) fn new() -> Self {
        Self {
            last_activity: Instant::now(),
            half_closed_deadline: None,
            sleep: None,
        }
    }

    pub(super) fn note_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub(super) fn mark_half_closed(&mut self) {
        if self.half_closed_deadline.is_some() {
            return;
        }
        let target = Instant::now() + HALF_CLOSE_TIMEOUT;
        self.half_closed_deadline = Some(target);
        if let Some(sleep) = self.sleep.as_mut()
            && target < sleep.deadline()
        {
            sleep.as_mut().reset(target);
        }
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

    pub(super) fn check_half_closed_expired(&self) -> Option<io::Error> {
        let deadline = self.half_closed_deadline?;
        if Instant::now() >= deadline {
            Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay half-close timeout",
            ))
        } else {
            None
        }
    }

    fn next_deadline(&self) -> (Instant, bool) {
        let idle = self.last_activity + IDLE_TIMEOUT;
        match self.half_closed_deadline {
            Some(hc) if hc <= idle => (hc, true),
            _ => (idle, false),
        }
    }

    pub(super) fn poll_timeout(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if let Some(err) = self.check_half_closed_expired() {
            return Some(err);
        }
        loop {
            let (target, is_half_close) = self.next_deadline();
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
                let message = if is_half_close {
                    "relay half-close timeout"
                } else {
                    "relay idle timeout"
                };
                return Some(io::Error::new(io::ErrorKind::TimedOut, message));
            }
            sleep.as_mut().reset(target);
        }
    }
}
