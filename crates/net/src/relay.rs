use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice, IoSliceMut};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::{BoxStream, Stream};
use concord_platform::{SEND_TCP_VECTORED, SplicePipe};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::task::coop::poll_proceed;
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;

mod attach;
mod notify_close;
mod timeout;

use attach::{Attach, Handover, attach, poll_attached, report};
use notify_close::NotifyClose;
use timeout::RelayDeadline;

// Matches the kernel's UIO_FASTIOV: a bounded batch keeps imported iovecs on its stack.
const TCP_BATCH_BUFFERS: usize = 8;
const ATTACHED_REPORT: Duration = Duration::from_secs(1);

/// Receives bytes as they are written or when an attached stack reports its totals.
/// Upload is the first stream's bytes going to the second.
pub trait Meter: Send + Sync {
    fn on_upload(&self, bytes: u64);
    fn on_download(&self, bytes: u64);

    /// The increase in the stack's download total. The time of the first byte is unknown.
    fn on_reported_download(&self, bytes: u64) {
        self.on_download(bytes);
    }
}

#[derive(Debug)]
pub enum RelayEnd {
    Eof,
    Cancelled,
    Error(io::Error),
}

#[derive(Debug)]
pub struct RelayOutcome {
    pub upload: u64,
    pub download: u64,
    pub end: RelayEnd,
    /// The direction that finished first; `None` when the relay was cancelled, failed before
    /// either direction finished, or ran attached to a stack that reports only the whole
    /// connection.
    pub first_finished: Option<Direction>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The first stream's bytes going to the second.
    Upload,
    Download,
}

enum Step {
    Progress,
    Finished,
}

enum Bulk {
    Unused,
    Pipe(SplicePipe),
    Off,
}

enum Moved {
    Some,
    Eof,
    Unavailable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Tcp,
    Direct,
    Buffered,
}

enum DirectStep {
    Progress,
    Continue,
    Fallthrough,
}

fn endpoint<S: Stream + ?Sized>(stream: &mut S) -> Endpoint {
    if stream.tcp().is_some() {
        debug_assert!(
            stream.direct().is_none(),
            "a stream must not expose both tcp() and direct()"
        );
        Endpoint::Tcp
    } else if stream.direct().is_some() {
        Endpoint::Direct
    } else {
        Endpoint::Buffered
    }
}

fn splice_unsupported(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    )
}

fn poll_vectored<W: Stream + ?Sized>(
    cx: &mut Context<'_>,
    writer: &mut W,
    buffers: &[IoSlice<'_>],
) -> Poll<io::Result<usize>> {
    if SEND_TCP_VECTORED && let Some(socket) = writer.tcp() {
        loop {
            ready!(socket.poll_write_ready(cx))?;
            match socket.try_io(Interest::WRITABLE, || {
                concord_platform::send_tcp_vectored(socket, buffers)
            }) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
    Pin::new(writer).poll_write_vectored(cx, buffers)
}

/// Where a half is between reading its source and shutting down its destination.
enum Phase {
    Reading,
    /// The source ended: what is accepted goes out, then the destination shuts down.
    ReadDone,
    /// Reading failed with bytes accepted: they go out before the error ends the relay.
    ReadFailed(io::Error),
    Finished,
}

struct Half {
    buffer: Option<StreamBuffer>,
    read_queue: VecDeque<StreamBuffer>,
    read_was_full: bool,
    queued: VecDeque<StreamBuffer>,
    phase: Phase,
    remaining: usize,
    total: u64,
    need_flush: bool,
    progressed: bool,
    bulk: Bulk,
}

impl Half {
    fn new() -> Self {
        Half {
            buffer: None,
            read_queue: VecDeque::new(),
            read_was_full: false,
            queued: VecDeque::new(),
            phase: Phase::Reading,
            remaining: 0,
            total: 0,
            need_flush: false,
            progressed: false,
            bulk: Bulk::Unused,
        }
    }

    fn idle(&self) -> bool {
        self.buffer.is_none()
            && self.read_queue.is_empty()
            && self.queued.is_empty()
            && matches!(self.phase, Phase::Reading)
            && !self.need_flush
    }

    fn read_done(&self) -> bool {
        matches!(self.phase, Phase::ReadDone)
    }

    fn finished(&self) -> bool {
        matches!(self.phase, Phase::Finished)
    }

    fn take_progress(&mut self) -> bool {
        std::mem::replace(&mut self.progressed, false)
    }

    fn poll_read_vectored(
        &mut self,
        cx: &mut Context<'_>,
        socket: &tokio::net::TcpStream,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        loop {
            ready!(socket.poll_read_ready(cx))?;
            // Prefetched reads and buffered writes share the same bounded owner budget.
            let slots = TCP_BATCH_BUFFERS
                .checked_sub(self.queued.len())
                .filter(|n| *n > 0)
                .ok_or(io::ErrorKind::InvalidData)?;
            let mut buffers: [StreamBuffer; TCP_BATCH_BUFFERS] = std::array::from_fn(|index| {
                if index < slots {
                    options.take()
                } else {
                    StreamBuffer::default()
                }
            });
            let result = {
                let mut slices = buffers
                    .each_mut()
                    .map(|buffer| IoSliceMut::new(buffer.spare_mut()));
                socket.try_read_vectored(slices.get_mut(..slots).ok_or(io::ErrorKind::InvalidData)?)
            };
            let mut filled = match result {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Poll::Ready(Err(err)),
                Ok(0) => return Poll::Ready(Ok(StreamBuffer::default())),
                Ok(filled) => filled,
            };
            self.progressed = true;
            for mut buffer in buffers.into_iter().take(slots) {
                let capacity = buffer.spare_mut().len();
                let take = filled.min(capacity);
                if take > 0 {
                    self.read_was_full = take == capacity;
                    buffer.advance(take)?;
                    self.read_queue.push_back(buffer);
                    filled -= take;
                }
            }
            if filled != 0 {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            return Poll::Ready(
                self.read_queue
                    .pop_front()
                    .ok_or(io::ErrorKind::InvalidData.into()),
            );
        }
    }

    fn drain<W: Stream + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
    ) -> Poll<io::Result<()>> {
        while !self.queued.is_empty() {
            let result = {
                let slices: [IoSlice<'_>; TCP_BATCH_BUFFERS] = std::array::from_fn(|index| {
                    IoSlice::new(self.queued.get(index).map_or(&[], StreamBuffer::as_slice))
                });
                poll_vectored(
                    cx,
                    writer,
                    slices
                        .get(..self.queued.len())
                        .ok_or(io::ErrorKind::InvalidData)?,
                )
            };
            let mut written = ready!(result)?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.progressed = true;
            while written > 0 {
                let front = self.queued.front_mut().ok_or(io::ErrorKind::InvalidData)?;
                let consumed = front.len().min(written);
                front.consume(consumed)?;
                written -= consumed;
                if front.is_empty() {
                    self.queued.pop_front();
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_bulk(
        &mut self,
        cx: &mut Context<'_>,
        src: &TcpStream,
        dst: &TcpStream,
        meter: &dyn Fn(u64),
    ) -> Poll<io::Result<Moved>> {
        if matches!(self.bulk, Bulk::Unused) {
            self.bulk = match SplicePipe::new() {
                Ok(pipe) => Bulk::Pipe(pipe),
                Err(_) => Bulk::Off,
            };
        }
        let Bulk::Pipe(pipe) = &mut self.bulk else {
            return Poll::Ready(Ok(Moved::Unavailable));
        };
        loop {
            if pipe.queued() > 0 {
                ready!(dst.poll_write_ready(cx))?;
                match dst.try_io(Interest::WRITABLE, || pipe.drain(dst)) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(moved) => {
                        self.total += moved as u64;
                        self.progressed = true;
                        meter(moved as u64);
                        return Poll::Ready(Ok(Moved::Some));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
            ready!(src.poll_read_ready(cx))?;
            match src.try_io(Interest::READABLE, || pipe.fill(src)) {
                Ok(0) => {
                    self.phase = Phase::ReadDone;
                    self.progressed = true;
                    return Poll::Ready(Ok(Moved::Eof));
                }
                Ok(_) => {
                    self.progressed = true;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) if splice_unsupported(&err) => {
                    self.bulk = Bulk::Off;
                    return Poll::Ready(Ok(Moved::Unavailable));
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_flush_queued<W: Stream + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
    ) -> Poll<io::Result<()>> {
        ready!(self.drain(cx, writer))?;
        ready!(Pin::new(&mut *writer).poll_flush(cx))?;
        self.need_flush = false;
        Poll::Ready(Ok(()))
    }

    /// Sends what was accepted before the read failed, then hands back the error.
    fn poll_read_failed<W: Stream + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
    ) -> Poll<io::Result<Step>> {
        ready!(self.poll_flush_queued(cx, writer))?;
        match std::mem::replace(&mut self.phase, Phase::Reading) {
            Phase::ReadFailed(err) => Poll::Ready(Err(err)),
            _ => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
        }
    }

    fn record_direct_io(&mut self, moved: usize, meter: &dyn Fn(u64)) -> DirectStep {
        self.progressed = true;
        if moved == 0 {
            self.phase = Phase::ReadDone;
            return DirectStep::Continue;
        }
        self.total += moved as u64;
        meter(moved as u64);
        DirectStep::Progress
    }

    fn poll_direct_step<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        meter: &dyn Fn(u64),
    ) -> Poll<io::Result<DirectStep>>
    where
        R: Stream + ?Sized,
        W: Stream + ?Sized,
    {
        debug_assert!(
            reader.tcp().is_none() || reader.direct().is_none(),
            "a stream must not expose both tcp() and direct()"
        );
        debug_assert!(
            writer.tcp().is_none() || writer.direct().is_none(),
            "a stream must not expose both tcp() and direct()"
        );
        if let Some(src) = reader.tcp() {
            if SplicePipe::AVAILABLE
                && !matches!(self.bulk, Bulk::Off)
                && let Some(dst) = writer.tcp()
            {
                return match ready!(self.poll_bulk(cx, src, dst, meter))? {
                    Moved::Some => Poll::Ready(Ok(DirectStep::Progress)),
                    Moved::Eof => Poll::Ready(Ok(DirectStep::Continue)),
                    Moved::Unavailable => Poll::Ready(Ok(DirectStep::Fallthrough)),
                };
            }
            if let Some(direct) = writer.direct() {
                let moved = ready!(direct.poll_recv_from(cx, src))?;
                return Poll::Ready(Ok(self.record_direct_io(moved, meter)));
            }
        } else if let Some(dst) = writer.tcp()
            && let Some(direct) = reader.direct()
        {
            let moved = ready!(direct.poll_send_to(cx, dst))?;
            return Poll::Ready(Ok(self.record_direct_io(moved, meter)));
        }
        Poll::Ready(Ok(DirectStep::Fallthrough))
    }

    fn poll_queue_tcp(
        &mut self,
        cx: &mut Context<'_>,
        meter: &dyn Fn(u64),
    ) -> Poll<io::Result<Step>> {
        // An accepted buffered write does no socket I/O, so it must charge its own budget.
        let budget = ready!(poll_proceed(cx));
        let buffer = self.buffer.as_mut().ok_or(io::ErrorKind::InvalidData)?;
        let written = buffer.len();
        if written != self.remaining {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        self.queued.push_back(buffer.take_owned());
        self.buffer = None;
        self.remaining = 0;
        self.total += written as u64;
        self.need_flush = true;
        self.progressed = true;
        meter(written as u64);
        budget.made_progress();
        Poll::Ready(Ok(Step::Progress))
    }

    fn poll_write_buffered<W: Stream + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
        meter: &dyn Fn(u64),
    ) -> Poll<io::Result<Option<Step>>> {
        if !self.queued.is_empty() {
            ready!(self.drain(cx, writer))?;
        }
        let buffer = self.buffer.as_mut().ok_or(io::ErrorKind::InvalidData)?;
        let written = ready!(writer.poll_write_buffer(cx, buffer))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.remaining = self
            .remaining
            .checked_sub(written)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.total += written as u64;
        self.need_flush = true;
        self.progressed = true;
        meter(written as u64);
        if self.remaining == 0 {
            if !buffer.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            self.buffer = None;
            return Poll::Ready(Ok(Some(Step::Progress)));
        }
        Poll::Ready(Ok(None))
    }

    fn poll_finish<W: Stream + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut W,
    ) -> Poll<io::Result<Step>> {
        ready!(self.poll_flush_queued(cx, writer))?;
        // A peer that is already gone cannot be told, and that is not an error.
        ready!(Pin::new(&mut *writer).poll_shutdown(cx)).ok();
        self.phase = Phase::Finished;
        self.progressed = true;
        Poll::Ready(Ok(Step::Finished))
    }

    fn poll_read_next<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<()>>
    where
        R: Stream + ?Sized,
        W: Stream + ?Sized,
    {
        let requirements = writer.write_requirements();
        let options = ReadBufferOptions::for_copy(reader.read_requirements(), requirements)?;
        // A full preceding read permits scatter reads; short request/response traffic
        // keeps one owner, and the first header/payload write remains scalar.
        let can_read_vectored = self.read_was_full
            && !writer.needs_handshake()
            && endpoint(writer) == Endpoint::Buffered;
        debug_assert!(
            !can_read_vectored || reader.tcp().is_none() || reader.direct().is_none(),
            "a stream must not expose both tcp() and direct()"
        );
        let socket = if can_read_vectored {
            reader.tcp()
        } else {
            None
        };
        let vectored = socket.is_some();
        let result = if let Some(socket) = socket {
            self.poll_read_vectored(cx, socket, options)
        } else {
            reader.poll_read_buffer(cx, options)
        };
        match result {
            Poll::Pending => {
                if self.need_flush {
                    ready!(self.poll_flush_queued(cx, writer))?;
                }
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                if self.queued.is_empty() && !self.need_flush {
                    return Poll::Ready(Err(err));
                }
                self.phase = Phase::ReadFailed(err);
            }
            Poll::Ready(Ok(buffer)) if buffer.is_empty() => {
                self.phase = Phase::ReadDone;
                self.progressed = true;
            }
            Poll::Ready(Ok(buffer)) => {
                if !vectored {
                    self.read_was_full = buffer.tailroom() == requirements.rear;
                }
                self.remaining = buffer.len();
                self.buffer = Some(buffer);
                self.progressed = true;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        meter: &dyn Fn(u64),
    ) -> Poll<io::Result<Step>>
    where
        R: Stream + ?Sized,
        W: Stream + ?Sized,
    {
        loop {
            match self.phase {
                Phase::Finished => return Poll::Ready(Ok(Step::Finished)),
                Phase::ReadFailed(_) => return self.poll_read_failed(cx, writer),
                Phase::Reading | Phase::ReadDone => {}
            }
            if self.queued.len() == TCP_BATCH_BUFFERS {
                ready!(self.drain(cx, writer))?;
            }
            if self.buffer.is_none()
                && let Some(buffer) = self.read_queue.pop_front()
            {
                self.remaining = buffer.len();
                self.buffer = Some(buffer);
            }
            if self.need_flush && self.buffer.is_none() {
                let path = (endpoint(reader), endpoint(writer));
                let defer_tcp_flush =
                    !self.queued.is_empty() && path == (Endpoint::Buffered, Endpoint::Tcp);
                if path.1 != Endpoint::Buffered && !defer_tcp_flush {
                    ready!(self.poll_flush_queued(cx, writer))?;
                }
            }
            if self.buffer.is_none() && !self.read_done() {
                match ready!(self.poll_direct_step(cx, reader, writer, meter))? {
                    DirectStep::Progress => return Poll::Ready(Ok(Step::Progress)),
                    DirectStep::Continue => continue,
                    DirectStep::Fallthrough => {}
                }
            }
            if self.buffer.is_some() {
                if endpoint(reader) == Endpoint::Buffered && endpoint(writer) == Endpoint::Tcp {
                    return self.poll_queue_tcp(cx, meter);
                }
                if let Some(step) = ready!(self.poll_write_buffered(cx, writer, meter))? {
                    return Poll::Ready(Ok(step));
                }
                continue;
            }
            if self.read_done() {
                return self.poll_finish(cx, writer);
            }
            ready!(self.poll_read_next(cx, reader, writer))?;
        }
    }
}

struct CopyState {
    up: Half,
    down: Half,
    deadline: RelayDeadline,
    first_finished: Option<Direction>,
    watch: Option<NotifyClose>,
}

impl CopyState {
    fn new() -> Self {
        Self {
            up: Half::new(),
            down: Half::new(),
            deadline: RelayDeadline::new(),
            first_finished: None,
            watch: None,
        }
    }

    fn arm_watch(&mut self, source: &dyn Stream) {
        match NotifyClose::watch(source) {
            Ok(watch) => self.watch = watch,
            // The relay still runs on the idle timeout and the other
            // direction's write errors; it just cannot reclaim a full close
            // early, and that loss is said rather than silent.
            Err(err) => tracing::warn!("relay close watch could not be set up: {err}"),
        }
    }

    fn poll_streams(
        &mut self,
        cx: &mut Context<'_>,
        a: &mut dyn Stream,
        b: &mut dyn Stream,
        meter: &dyn Meter,
    ) -> Poll<RelayEnd> {
        let on_upload = |bytes| meter.on_upload(bytes);
        let on_download = |bytes| meter.on_download(bytes);
        // A socket on either side takes a unit of the task's budget on every ready poll, so
        // the relay yields where tokio does. Only legs that never touch one charge here, as
        // `tokio::io::copy` would: a deferred wake, unlike `wake_by_ref`, does not wake an
        // idle worker.
        let charges_itself = a.tcp().is_some() || b.tcp().is_some();
        let mut had_activity = false;
        loop {
            let budget = if charges_itself {
                None
            } else if let Poll::Ready(budget) = poll_proceed(cx) {
                Some(budget)
            } else {
                if had_activity {
                    self.deadline.note_activity();
                }
                return Poll::Pending;
            };
            let mut progressed = false;
            if !self.up.finished() {
                match self.up.poll(cx, a, b, &on_upload) {
                    Poll::Ready(Err(err)) => return Poll::Ready(RelayEnd::Error(err)),
                    Poll::Ready(Ok(Step::Progress)) => progressed = true,
                    Poll::Ready(Ok(Step::Finished)) => {
                        // Finishing may have ended the other stream whole;
                        // poll it again before waiting on it.
                        progressed = true;
                        if self.first_finished.is_none() {
                            self.first_finished = Some(Direction::Upload);
                            if !self.down.finished() {
                                self.arm_watch(a);
                            }
                        }
                    }
                    Poll::Pending => {}
                }
            }
            if !self.down.finished() {
                match self.down.poll(cx, b, a, &on_download) {
                    Poll::Ready(Err(err)) => return Poll::Ready(RelayEnd::Error(err)),
                    Poll::Ready(Ok(Step::Progress)) => progressed = true,
                    Poll::Ready(Ok(Step::Finished)) => {
                        // Finishing may have ended the other stream whole;
                        // poll it again before waiting on it.
                        progressed = true;
                        if self.first_finished.is_none() {
                            self.first_finished = Some(Direction::Download);
                            if !self.up.finished() {
                                self.arm_watch(b);
                            }
                        }
                    }
                    Poll::Pending => {}
                }
            }
            if self.up.take_progress() | self.down.take_progress() {
                had_activity = true;
            }
            if let Some(watch) = &mut self.watch
                && watch.poll(cx)
            {
                // The EOF side is gone outright, so what the other direction
                // still holds for it can never be delivered.
                return Poll::Ready(RelayEnd::Eof);
            }
            if self.up.finished() && self.down.finished() {
                return Poll::Ready(RelayEnd::Eof);
            }
            if !progressed {
                break;
            }
            if let Some(budget) = budget {
                budget.made_progress();
            }
        }
        if had_activity {
            self.deadline.note_activity();
        }
        if let Some(err) = self.deadline.poll_timeout(cx) {
            return Poll::Ready(RelayEnd::Error(err));
        }
        Poll::Pending
    }
}

/// Copies both ways until both sides have closed. When one side reaches EOF its
/// write half is shut down on the other stream, and the other direction runs until its own EOF,
/// bounded by the idle timeout. A watch on the EOF side ends the relay sooner if that
/// side turns out to have closed outright rather than half-closed, however slowly the
/// other direction trickles. A stream that cannot half-close ends whole on that
/// shutdown, so its read side ends too and both directions close at once.
pub async fn relay(
    a: BoxStream,
    b: BoxStream,
    meter: &dyn Meter,
    cancel: &CancellationToken,
) -> RelayOutcome {
    let (mut a, mut b) = (Some(a), Some(b));
    let mut state = CopyState::new();
    let mut cancelled = pin!(cancel.cancelled());
    let mut attached: Option<Handover> = None;
    let mut attach_off = false;
    let mut ticker: Option<Pin<Box<Sleep>>> = None;

    let end = poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            if let Some(handover) = attached.as_ref() {
                report(handover, &mut state.up, &mut state.down, meter);
            }
            return Poll::Ready(RelayEnd::Cancelled);
        }
        if attached.is_none() && !attach_off && state.up.idle() && state.down.idle() {
            match attach(&mut a, &mut b) {
                Attach::Taken(handle, stack_first) => {
                    state.deadline.disarm_sleep();
                    attached = Some(Handover {
                        handle,
                        stack_first,
                        base: (state.up.total, state.down.total),
                    });
                }
                Attach::NotNow => {}
                Attach::Never => attach_off = true,
            }
        }
        if let Some(handover) = attached.as_mut() {
            return poll_attached(
                cx,
                handover,
                &mut state.up,
                &mut state.down,
                meter,
                &mut ticker,
                &mut state.deadline,
            );
        }
        let a = a.as_deref_mut().expect("copy retains its first stream");
        let b = b.as_deref_mut().expect("copy retains its second stream");
        state.poll_streams(cx, a, b, meter)
    })
    .await;

    RelayOutcome {
        upload: state.up.total,
        download: state.down.total,
        end,
        first_finished: state.first_finished,
    }
}

#[cfg(test)]
mod tests;
