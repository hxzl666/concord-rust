use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use concord_common::{Attached, BoxStream, Stream};
use tokio::time::{Instant, Sleep, sleep};

use super::timeout::RelayDeadline;
use super::{ATTACHED_REPORT, Half, Meter, RelayEnd};

pub(super) enum Attach {
    Taken(Box<dyn Attached>, bool),
    NotNow,
    Never,
}

/// Hands the bare socket on one side to the user-space stack on the other; the flag says
/// whether the stack is `a`.
pub(super) fn attach(a: &mut Option<BoxStream>, b: &mut Option<BoxStream>) -> Attach {
    let (stack, original, stack_first) = if b.as_deref().and_then(Stream::tcp).is_some() {
        (a, b, true)
    } else if a.as_deref().and_then(Stream::tcp).is_some() {
        (b, a, false)
    } else {
        return Attach::NotNow;
    };
    let Some(stack) = stack.as_deref_mut() else {
        return Attach::NotNow;
    };
    let Some(direct) = stack.direct() else {
        return Attach::NotNow;
    };
    let Some(stream) = original.take() else {
        return Attach::NotNow;
    };
    let socket = match stream.into_tcp() {
        Ok(socket) => socket,
        Err(stream) => {
            *original = Some(stream);
            return Attach::Never;
        }
    };
    let copy = match duplicate(socket.stream()) {
        Ok(copy) => copy,
        Err(_) => {
            *original = Some(Box::new(socket));
            return Attach::Never;
        }
    };
    let mut copy = Some(socket.share_guard(copy));
    if let Some(handle) = direct.attach_owned(&mut copy) {
        debug_assert!(copy.is_none(), "accepted attachments take the socket");
        return Attach::Taken(handle, stack_first);
    }
    *original = Some(Box::new(socket));
    Attach::Never
}

fn duplicate(socket: &tokio::net::TcpStream) -> io::Result<tokio::net::TcpStream> {
    let copy = crate::duplicate_tcp_std(socket)?;
    copy.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(copy)
}

pub(super) struct Handover {
    pub(super) handle: Box<dyn Attached>,
    pub(super) stack_first: bool,
    /// Upload and download the copy path moved before the stack took the socket.
    pub(super) base: (u64, u64),
}

/// What an attached connection moved since the last report, as upload and download.
pub(super) fn report(
    handover: &Handover,
    up: &mut Half,
    down: &mut Half,
    meter: &dyn Meter,
) -> bool {
    let (to_socket, from_socket) = handover.handle.moved();
    let (moved_up, moved_down) = if handover.stack_first {
        (to_socket, from_socket)
    } else {
        (from_socket, to_socket)
    };
    let (upload, download) = (handover.base.0 + moved_up, handover.base.1 + moved_down);
    let (new_up, new_down) = (
        upload.saturating_sub(up.total),
        download.saturating_sub(down.total),
    );
    if new_up > 0 {
        meter.on_upload(new_up);
    }
    if new_down > 0 {
        meter.on_reported_download(new_down);
    }
    up.total = upload;
    down.total = download;
    new_up > 0 || new_down > 0
}

pub(super) fn poll_attached(
    cx: &mut Context<'_>,
    handover: &mut Handover,
    up: &mut Half,
    down: &mut Half,
    meter: &dyn Meter,
    ticker: &mut Option<Pin<Box<Sleep>>>,
    deadline: &mut RelayDeadline,
) -> Poll<RelayEnd> {
    let done = handover.handle.poll_done(cx);
    if report(handover, up, down, meter) {
        deadline.note_activity();
    }
    match done {
        Poll::Ready(Ok(())) => return Poll::Ready(RelayEnd::Eof),
        Poll::Ready(Err(err)) => return Poll::Ready(RelayEnd::Error(err)),
        Poll::Pending => {}
    }
    if let Some(err) = deadline.check_idle_expired() {
        return Poll::Ready(RelayEnd::Error(err));
    }
    let tick = ticker.get_or_insert_with(|| Box::pin(sleep(ATTACHED_REPORT)));
    while tick.as_mut().poll(cx).is_ready() {
        tick.as_mut().reset(Instant::now() + ATTACHED_REPORT);
    }
    Poll::Pending
}
