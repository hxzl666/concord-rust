use std::future::Future;
use std::pin::Pin;
use std::task::Context;

use concord_common::Stream;
use tokio::io::Interest;

/// Watches the EOF side for a full close, as sing's `NotifyClose` does: a peer
/// that only half-closed stays reachable, but one gone outright answers the
/// next trickled byte with a reset, and the relay ends then rather than at the
/// next trickle or the idle timeout each trickle resets. Bare TCP only; a
/// framed stream's end surfaces through the other direction's writes.
pub(super) struct NotifyClose {
    closed: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl NotifyClose {
    pub(super) fn watch(source: &dyn Stream) -> Option<Self> {
        let socket = source.tcp()?;
        let copy = crate::duplicate_tcp_std(socket).ok()?;
        copy.set_nonblocking(true).ok()?;
        let copy = tokio::net::TcpStream::from_std(copy).ok()?;
        Some(Self {
            closed: Box::pin(async move {
                let _ = copy.ready(Interest::ERROR).await;
            }),
        })
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> bool {
        self.closed.as_mut().poll(cx).is_ready()
    }
}
