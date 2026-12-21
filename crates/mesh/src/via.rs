//! The node's own connections that Concord carries: those through its `dialer-proxy`, and
//! those to tailnet addresses, made on the node's stack. Bytes and packets wait in fixed
//! buffers made on the runtime once a connection opened, so the Go threads that read and write
//! them only copy, as `Inbox` does for the tailnet's packets: glibc gives each thread that
//! allocates an arena of its own. No call from Go waits: one that cannot go on returns
//! `Io::Pending`, and the conn's `Waker` tells Go once it can.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, CoreError, DialEnv, PacketBuf, PacketSession, Tasks, recv_packet,
    send_packet,
};
use concord_tsnet::{Conns, Io, Through, Waker};

use crate::tunnel::Tunnel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

mod dial;
mod peerapi;
mod pipe;

use dial::{Carry, Dial};
use pipe::{Pipe, copy};

/// One buffer: a WireGuard packet, a DNS answer within EDNS's usual 4096 bytes, or a read
/// from a stream. A larger packet is dropped, as a smaller socket buffer would.
const SLOT: usize = 4096;
/// Buffers each way for WireGuard's UDP.
const PACKET_SLOTS: usize = concord_tsnet::BATCH;
/// Buffers each way for a UDP session to the tailnet, which carries one DNS exchange.
const TAILNET_PACKET_SLOTS: usize = 4;
/// Buffers each way for a stream (control, DERP), which waits on its reader: Go reads a stream
/// one call at a time, so a second buffer would only queue ahead of it.
const STREAM_SLOTS: usize = 1;
/// mihomo's TCP dial timeout, for a dial whose context sets none.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Base unit of tailscale's `util/backoff` (`min(n² * 10 ms, max)` with 0.5–1.5x jitter).
const RECONNECT_UNIT: Duration = Duration::from_millis(10);
/// Upper bound of tailscale's DERP reconnect backoff (`magicsock/derp.go`).
const RECONNECT_MAX: Duration = Duration::from_secs(5);

/// Conn ids, unique in the process: Go finds a conn's end by its id alone.
static NEXT_CONN: AtomicI64 = AtomicI64::new(1);

struct ViaPipes {
    sealed: bool,
    map: HashMap<i64, Arc<Pipe>>,
}

pub(crate) struct Via {
    node: Arc<str>,
    /// `None` when the node has no dialer-proxy, and the library opens its own sockets.
    proxy: Option<Arc<str>>,
    env: Arc<ArcSwap<DialEnv>>,
    /// The tunnel on the node's addresses, once it has some.
    tunnel: Mutex<Weak<Tunnel>>,
    tasks: Tasks,
    pipes: Mutex<ViaPipes>,
    stop: CancellationToken,
}

enum Carrier {
    Stream(BoxStream),
    Packets(Arc<dyn PacketSession>),
}

/// Ends its pipe however the task holding it ends, a panic included.
struct Finished(Arc<Pipe>);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl Via {
    pub(crate) fn new(
        node: Arc<str>,
        proxy: Option<Arc<str>>,
        env: Arc<ArcSwap<DialEnv>>,
        tasks: Tasks,
    ) -> Via {
        Via {
            node,
            proxy,
            env,
            tunnel: Mutex::new(Weak::new()),
            stop: tasks.child_token(),
            tasks,
            pipes: Mutex::new(ViaPipes {
                sealed: false,
                map: HashMap::new(),
            }),
        }
    }

    /// Gives `pipe` an id and runs `work` on it until it ends; `None` once the table is sealed.
    fn register<F>(&self, pipe: Arc<Pipe>, work: impl FnOnce(Arc<Pipe>) -> F) -> Option<i64>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut pipes = lock(&self.pipes);
        if pipes.sealed {
            drop(pipes);
            pipe.close();
            return None;
        }
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        pipes.map.insert(conn, pipe.clone());
        drop(pipes);
        let stop = self.stop.clone();
        let worked = work(pipe.clone());
        self.tasks.spawn(async move {
            let _finished = Finished(pipe.clone());
            tokio::select! {
                () = stop.cancelled() => pipe.close(),
                () = worked => {}
            }
        });
        Some(conn)
    }

    /// Seals this connection table against new registrations and pumps (Step 2 of teardown).
    /// Idempotent and must be called off current/slot locks.
    pub(crate) fn seal(&self) {
        lock(&self.pipes).sealed = true;
    }

    fn pipe(&self, conn: i64) -> Option<Arc<Pipe>> {
        lock(&self.pipes).map.get(&conn).cloned()
    }
}

impl Conns for Via {
    fn open(
        &self,
        through: Through,
        datagram: bool,
        addr: &str,
        timeout: Option<Duration>,
    ) -> Option<i64> {
        if lock(&self.pipes).sealed {
            return None;
        }
        let carry = match through {
            Through::DialerProxy => Carry::Proxy {
                proxy: self.proxy.clone()?,
                env: self.env.clone(),
            },
            Through::Tailnet => Carry::Tailnet(lock(&self.tunnel).upgrade()?),
        };
        let dial = Dial {
            node: self.node.clone(),
            carry,
            dst: Address::parse(addr)?,
            datagram,
        };
        let pipe = Arc::new(Pipe::new(datagram, dial.slots(), self.stop.child_token()));
        let timeout = timeout.unwrap_or(OPEN_TIMEOUT);
        self.register(pipe, |pipe| async move {
            match dial.open(&pipe.gone, timeout).await {
                Ok(carrier) => {
                    pipe.opened();
                    pump(&pipe, carrier, &dial).await;
                }
                Err(_) if pipe.gone.is_cancelled() => {}
                Err(err)
                    if datagram
                        && through == Through::DialerProxy
                        && matches!(CoreError::of(&err), Some(CoreError::UdpUnsupported(_))) =>
                {
                    pipe.serve_derp_only().await;
                }
                Err(err) => dial.failed(&err),
            }
        })
    }

    fn status(&self, conn: i64, waker: Waker) -> Io {
        match self.pipe(conn) {
            Some(pipe) => pipe.status(waker),
            None => Io::Closed,
        }
    }

    fn read(&self, conn: i64, buf: &mut [u8], from: &mut [u8], waker: Waker) -> (Io, usize) {
        match self.pipe(conn) {
            Some(pipe) => pipe.read(buf, from, waker),
            None => (Io::Closed, 0),
        }
    }

    fn write(&self, conn: i64, data: &[u8], to: &str, waker: Waker) -> Io {
        match self.pipe(conn) {
            Some(pipe) => pipe.write(data, to, waker),
            None => Io::Closed,
        }
    }

    fn close(&self, conn: i64) {
        let pipe = lock(&self.pipes).map.remove(&conn);
        if let Some(pipe) = pipe {
            pipe.close();
        }
    }

    fn close_all(&self) {
        self.stop.cancel();
        let drained: Vec<_> = {
            let mut pipes = lock(&self.pipes);
            pipes.sealed = true;
            pipes.map.drain().collect()
        };
        for (_, pipe) in drained {
            pipe.close();
        }
    }
}

struct ReconnectBackoff {
    attempts: u32,
    unit: Duration,
    max: Duration,
}

impl ReconnectBackoff {
    fn new(unit: Duration, max: Duration) -> Self {
        Self {
            attempts: 0,
            unit,
            max,
        }
    }

    fn reset(&mut self) {
        self.attempts = 0;
    }

    fn next_with_sample(&mut self, sample: f64) -> (Duration, bool) {
        self.attempts = self.attempts.saturating_add(1);
        let sq = u64::from(self.attempts).saturating_mul(u64::from(self.attempts));
        let unclamped = self
            .unit
            .saturating_mul(u32::try_from(sq).unwrap_or(u32::MAX));
        let capped = unclamped >= self.max;
        let base = unclamped.min(self.max);
        let scale = sample.clamp(0.0, 1.0) + 0.5;
        (Duration::from_secs_f64(base.as_secs_f64() * scale), capped)
    }
}

async fn pump(pipe: &Pipe, carrier: Carrier, dial: &Dial) {
    match carrier {
        Carrier::Stream(stream) => pump_stream(pipe, stream).await,
        Carrier::Packets(session) => match dial.carry {
            // It ends with its tunnel, which no reconnect brings back.
            Carry::Tailnet(_) => {
                pump_packets_once(pipe, session).await;
            }
            Carry::Proxy { .. } => {
                pump_packets_with_backoff(
                    &dial.node,
                    pipe,
                    session,
                    ReconnectBackoff::new(RECONNECT_UNIT, RECONNECT_MAX),
                    rand::random::<f64>,
                    || dial.open_packets(pipe.gone.clone(), OPEN_TIMEOUT),
                )
                .await;
            }
        },
    }
}

async fn pump_stream(pipe: &Pipe, stream: BoxStream) {
    let (mut rd, mut wr) = stream.into_split();
    let down = async {
        while let Some(mut bytes) = pipe.empty_inbound().await {
            let read = rd.read(&mut bytes).await;
            match read {
                Ok(len) if len > 0 => pipe.received(bytes, len, None),
                _ => {
                    pipe.unused(bytes);
                    return pipe.ended(read.is_err());
                }
            }
        }
    };
    let up = async {
        while let Some(slot) = pipe.next_outbound().await {
            let sent = wr
                .write_all(slot.bytes.get(..slot.end).unwrap_or_default())
                .await;
            pipe.sent(slot.bytes);
            if sent.is_err() {
                return pipe.ended(true);
            }
        }
        let _ = wr.shutdown().await;
    };
    // Bytes the node wrote before it closed still go out; reading stops at once.
    let down = async {
        tokio::select! {
            () = down => {}
            () = pipe.gone.cancelled() => {}
        }
    };
    tokio::join!(down, up);
}

fn is_session_broken(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

async fn pump_packets_once(pipe: &Pipe, session: Arc<dyn PacketSession>) -> bool {
    let mut received_any = false;
    {
        let down = async {
            while let Ok((packet, from)) = recv_packet(&*session).await {
                let Address::Socket(from) = from else {
                    continue;
                };
                let Some(mut bytes) = pipe.empty_inbound().await else {
                    return;
                };
                let data = packet.as_slice();
                if data.len() > bytes.len() {
                    pipe.unused(bytes);
                    continue;
                }
                let n = copy(&mut bytes, data);
                pipe.received(bytes, n, Some(from));
                received_any = true;
            }
        };
        let up = async {
            while let Some(slot) = pipe.next_outbound().await {
                let mut packet = PacketBuf::take();
                packet.extend_from_slice(slot.bytes.get(..slot.end).unwrap_or_default());
                let peer = slot.peer.map(Address::from);
                pipe.sent(slot.bytes);
                if let Some(peer) = peer
                    && let Err(err) = send_packet(&*session, &mut packet, &peer).await
                    && is_session_broken(&err)
                {
                    return;
                }
            }
        };
        tokio::select! {
            () = pipe.gone.cancelled() => {}
            () = down => {}
            () = up => {}
        }
    }
    session.close();
    received_any
}

async fn pump_packets_with_backoff<S, F, Fut>(
    node: &str,
    pipe: &Pipe,
    initial: Arc<dyn PacketSession>,
    mut backoff: ReconnectBackoff,
    mut sample: S,
    mut reconnect: F,
) where
    S: FnMut() -> f64,
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<Arc<dyn PacketSession>>>,
{
    let mut session = initial;
    loop {
        let received = pump_packets_once(pipe, session).await;
        if pipe.gone.is_cancelled() {
            break;
        }
        if received {
            backoff.reset();
        }
        pipe.set_reconnecting(true);
        tracing::warn!(
            "[Tailscale]({node}) dialer-proxy UDP session ended; rebuilding association"
        );
        let mut warned_first = false;
        let mut warned_cap = false;
        session = loop {
            let (delay, capped) = backoff.next_with_sample(sample());
            if pipe
                .gone
                .run_until_cancelled(tokio::time::sleep(delay))
                .await
                .is_none()
            {
                return;
            }
            match pipe.gone.run_until_cancelled(reconnect()).await {
                None => return,
                Some(Ok(next)) => {
                    pipe.set_reconnecting(false);
                    tracing::info!("[Tailscale]({node}) dialer-proxy UDP association rebuilt");
                    break next;
                }
                Some(Err(err)) => {
                    if pipe.gone.is_cancelled() {
                        return;
                    }
                    if !warned_first || (capped && !warned_cap) {
                        warned_first = true;
                        warned_cap |= capped;
                        tracing::warn!(
                            "[Tailscale]({node}) rebuilding dialer-proxy UDP association failed: {err}"
                        );
                    } else {
                        tracing::debug!(
                            "[Tailscale]({node}) rebuilding dialer-proxy UDP association failed: {err}"
                        );
                    }
                }
            }
        };
    }
}

/// `Conns` calls made the way Go makes them: retried on each wake until they are not pending.
#[cfg(test)]
pub(crate) mod settled {
    use std::time::Duration;

    use concord_tsnet::{Conns, Io, test_waker, wait_wake};

    pub(crate) fn settle<T>(
        conn: i64,
        mut call: impl FnMut() -> T,
        pending: impl Fn(&T) -> bool,
    ) -> T {
        loop {
            let got = call();
            if !pending(&got) {
                return got;
            }
            assert!(wait_wake(conn, Duration::from_secs(5)), "never woken");
        }
    }

    pub(crate) fn status(conns: &dyn Conns, conn: i64) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.status(conn, waker),
            |got| matches!(got, Io::Pending),
        )
    }

    pub(crate) fn read(
        conns: &dyn Conns,
        conn: i64,
        buf: &mut [u8],
        from: &mut [u8],
    ) -> (Io, usize) {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.read(conn, buf, from, waker),
            |got| matches!(got.0, Io::Pending),
        )
    }

    pub(crate) fn write(conns: &dyn Conns, conn: i64, data: &[u8], to: &str) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.write(conn, data, to, waker),
            |got| matches!(got, Io::Pending),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;

    use tokio::sync::Notify;

    use concord_tsnet::test_waker;

    use super::*;

    /// A pipe as `Via` would number it, and the waker the library would give its calls.
    fn numbered(datagram: bool, slots: usize) -> (Arc<Pipe>, i64, Waker) {
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        let pipe = Arc::new(Pipe::new(datagram, slots, CancellationToken::new()));
        (pipe, conn, test_waker(conn))
    }

    use super::settled::settle;

    fn read_now(pipe: &Pipe, conn: i64, buf: &mut [u8], from: &mut [u8]) -> (Io, usize) {
        let waker = test_waker(conn);
        settle(
            conn,
            || pipe.read(buf, from, waker),
            |got| matches!(got.0, Io::Pending),
        )
    }

    fn write_now(pipe: &Pipe, conn: i64, data: &[u8], to: &str) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || pipe.write(data, to, waker),
            |got| matches!(got, Io::Pending),
        )
    }

    fn blocking<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> tokio::task::JoinHandle<T> {
        tokio::task::spawn_blocking(work)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_only_proxy_keeps_the_derp_stream_without_a_udp_carrier() {
        use crate::testing::{Tracked, test_env};
        use concord_common::{DialCx, NodeDialer};
        use concord_tsnet::take_wakes;

        struct TcpOnly(Mutex<Option<tokio::io::DuplexStream>>);

        #[async_trait::async_trait]
        impl NodeDialer for TcpOnly {
            async fn dial_via(
                &self,
                name: &str,
                cx: &DialCx<'_>,
                dst: &Address,
            ) -> io::Result<BoxStream> {
                assert_eq!(cx.barred(), Some("TAILSCALE"));
                assert_eq!(cx.initiator, concord_common::Initiator::Proxy);
                assert_eq!(name, "hop");
                assert_eq!(dst.to_string(), "192.0.2.1:443");
                Ok(Box::new(lock(&self.0).take().unwrap()))
            }

            async fn associate_via(
                &self,
                name: &str,
                cx: &DialCx<'_>,
                _: &Address,
            ) -> io::Result<Arc<dyn PacketSession>> {
                assert_eq!(cx.barred(), Some("TAILSCALE"));
                assert_eq!(cx.initiator, concord_common::Initiator::Proxy);
                Err(concord_common::CoreError::UdpUnsupported(name.to_owned()).into())
            }
        }

        let tracked = Tracked::new();
        let env = Arc::new(ArcSwap::from_pointee(test_env()));
        let via = Via::new("ts".into(), Some("hop".into()), env.clone(), tracked.tasks);
        let open = |udp, addr: &str| via.open(Through::DialerProxy, udp, addr, None).unwrap();
        let failed = open(true, "0.0.0.0:0");
        assert!(matches!(settled::status(&via, failed), Io::Failed));
        via.close(failed);

        let (client, mut peer) = tokio::io::duplex(64);
        env.store(Arc::new(DialEnv {
            nodes: Arc::new(TcpOnly(Mutex::new(Some(client)))),
            ..test_env()
        }));
        let sockets = ["0.0.0.0:0", "[::]:0"].map(|bind| open(true, bind));
        for id in sockets {
            assert!(matches!(settled::status(&via, id), Io::Done(0)));
            let waker = test_waker(id);
            assert!(matches!(
                via.read(id, &mut [0; 8], &mut [], waker),
                (Io::Pending, 0)
            ));
            for _ in 0..=PACKET_SLOTS {
                assert!(matches!(
                    via.write(id, b"ping", "192.0.2.1:1234", waker),
                    Io::Done(4)
                ));
            }
        }

        let stream = open(false, "192.0.2.1:443");
        assert!(matches!(settled::status(&via, stream), Io::Done(0)));
        peer.write_all(b"DERP").await.unwrap();
        let mut buf = [0; 4];
        assert!(matches!(
            settled::read(&via, stream, &mut buf, &mut []),
            (Io::Done(4), 0)
        ));
        assert_eq!(&buf, b"DERP");
        via.close_all();
        for id in sockets {
            let waker = test_waker(id);
            assert!(take_wakes(id).0);
            assert!(matches!(
                via.read(id, &mut [0; 8], &mut [], waker),
                (Io::Closed, 0)
            ));
        }
        tracked.tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracked.tracker.wait())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_stream_carries_both_ways_and_reports_its_end() {
        let (near, mut far) = tokio::io::duplex(1024);
        let (pipe, conn, _) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        let pumped = pipe.clone();
        tokio::spawn(async move {
            pump_stream(&pumped, Box::new(near)).await;
            pumped.finish();
        });

        let writer = pipe.clone();
        assert!(matches!(
            blocking(move || write_now(&writer, conn, b"ping", ""))
                .await
                .unwrap(),
            Io::Done(4)
        ));
        let mut got = [0; 4];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        far.write_all(b"pong").await.unwrap();
        drop(far);
        let reader = pipe.clone();
        let (first, ended) = blocking(move || {
            let mut buf = [0; 16];
            let first = read_now(&reader, conn, &mut buf, &mut []);
            let ended = read_now(&reader, conn, &mut buf, &mut []);
            (
                matches!(first, (Io::Done(4), 0)) && &buf[..4] == b"pong",
                ended,
            )
        })
        .await
        .unwrap();
        assert!(first);
        assert!(matches!(ended, (Io::Done(0), 0)));
    }

    type Datagram = (Vec<u8>, Address);
    type Inbound = io::Result<Datagram>;

    struct MockPackets {
        inbound: Mutex<tokio::sync::mpsc::UnboundedReceiver<Inbound>>,
        outbound: tokio::sync::mpsc::UnboundedSender<Datagram>,
        closed: AtomicBool,
    }

    impl MockPackets {
        fn pair() -> (
            Arc<Self>,
            tokio::sync::mpsc::UnboundedSender<Inbound>,
            tokio::sync::mpsc::UnboundedReceiver<Datagram>,
        ) {
            let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel();
            let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel();
            let session = Arc::new(Self {
                inbound: Mutex::new(in_rx),
                outbound: out_tx,
                closed: AtomicBool::new(false),
            });
            (session, in_tx, out_rx)
        }
    }

    impl PacketSession for MockPackets {
        fn poll_send(
            &self,
            _cx: &mut std::task::Context<'_>,
            pkt: &mut PacketBuf,
            dst: &Address,
        ) -> std::task::Poll<io::Result<()>> {
            if self.closed.load(Ordering::Relaxed) {
                return std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let _ = self.outbound.send((pkt.as_slice().to_vec(), dst.clone()));
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context<'_>,
            out: &mut PacketBuf,
        ) -> std::task::Poll<io::Result<Address>> {
            match lock(&self.inbound).poll_recv(cx) {
                std::task::Poll::Pending => std::task::Poll::Pending,
                std::task::Poll::Ready(Some(Ok((data, from)))) => {
                    out.clear();
                    out.extend_from_slice(&data);
                    std::task::Poll::Ready(Ok(from))
                }
                std::task::Poll::Ready(Some(Err(err))) => {
                    self.closed.store(true, Ordering::Relaxed);
                    std::task::Poll::Ready(Err(err))
                }
                std::task::Poll::Ready(None) => {
                    self.closed.store(true, Ordering::Relaxed);
                    std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                }
            }
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn reconnect_backoff_follows_tailscale_quadratic_curve_and_jitter() {
        let mut b = ReconnectBackoff::new(RECONNECT_UNIT, RECONNECT_MAX);
        assert_eq!(b.next_with_sample(0.5), (Duration::from_millis(10), false));
        assert_eq!(b.next_with_sample(0.5), (Duration::from_millis(40), false));
        assert_eq!(b.next_with_sample(0.5), (Duration::from_millis(90), false));
        assert_eq!(b.next_with_sample(0.0), (Duration::from_millis(80), false));
        assert_eq!(b.next_with_sample(1.0), (Duration::from_millis(375), false));
        for _ in 0..20 {
            let _ = b.next_with_sample(0.5);
        }
        assert_eq!(b.next_with_sample(0.5), (Duration::from_secs(5), true));
        assert_eq!(b.next_with_sample(0.0), (Duration::from_millis(2500), true));
        assert_eq!(b.next_with_sample(1.0), (Duration::from_millis(7500), true));
        b.reset();
        assert_eq!(b.next_with_sample(0.5), (Duration::from_millis(10), false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_udp_carrier_rebuilds_its_session_with_backoff_and_keeps_the_pipe_open() {
        struct CloseOnDrop(Arc<Pipe>);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                self.0.close();
            }
        }

        let (first, first_in, mut first_out) = MockPackets::pair();
        let (second, second_in, mut second_out) = MockPackets::pair();
        let (pipe, conn, waker) = numbered(true, PACKET_SLOTS);
        pipe.opened();
        let _guard = CloseOnDrop(pipe.clone());

        let (attempt_tx, mut attempt_rx) = tokio::sync::mpsc::unbounded_channel();
        let first_gate = Arc::new(Notify::new());
        let first_gate_cb = first_gate.clone();
        let second_slot = Arc::new(Mutex::new(Some(second as Arc<dyn PacketSession>)));
        let attempt_count = Arc::new(AtomicI64::new(0));
        let first_session = first.clone();
        let pumped = pipe.clone();
        let pump_task = tokio::spawn(async move {
            pump_packets_with_backoff(
                "ts",
                &pumped,
                first_session,
                ReconnectBackoff::new(RECONNECT_UNIT, RECONNECT_MAX),
                || 0.5,
                move || {
                    let attempt_tx = attempt_tx.clone();
                    let first_gate = first_gate_cb.clone();
                    let second_slot = second_slot.clone();
                    let attempt_count = attempt_count.clone();
                    async move {
                        let count = attempt_count.fetch_add(1, Ordering::Relaxed) + 1;
                        let _ = attempt_tx.send(tokio::time::Instant::now());
                        if count == 1 {
                            first_gate.notified().await;
                        }
                        if count < 3 {
                            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                        } else {
                            Ok(lock(&second_slot).take().unwrap())
                        }
                    }
                },
            )
            .await;
            pumped.finish();
        });

        let peer: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        assert!(matches!(
            pipe.write(b"before", "192.0.2.1:41641", waker),
            Io::Done(6)
        ));
        assert_eq!(first_out.recv().await.unwrap().0, b"before");
        first_in
            .send(Ok((b"in1".to_vec(), Address::Socket(peer))))
            .unwrap();
        let reader = pipe.clone();
        let first_read = blocking(move || {
            let (mut buf, mut from) = ([0; 16], [0; 64]);
            let (io, fl) = read_now(&reader, conn, &mut buf, &mut from);
            (io, buf, fl)
        })
        .await
        .unwrap();
        assert!(matches!(first_read.0, Io::Done(3)));
        assert_eq!(&first_read.1[..3], b"in1");

        let reader = pipe.clone();
        let blocked_read = std::thread::spawn(move || {
            let (mut buf, mut from) = ([0; 32], [0; 64]);
            let (io, fl) = read_now(&reader, conn, &mut buf, &mut from);
            (io, buf, fl, from)
        });
        let dropped_at = tokio::time::Instant::now();
        first_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        let t0 = attempt_rx.recv().await.unwrap();
        assert!(pipe.reconnecting());
        assert!(first.closed.load(Ordering::Relaxed));

        let writer = pipe.clone();
        std::thread::spawn(move || {
            for _ in 0..PACKET_SLOTS + 8 {
                assert!(matches!(
                    writer.write(b"drop-during-rebuild", "192.0.2.1:41641", waker),
                    Io::Done(19)
                ));
            }
        })
        .join()
        .unwrap();

        first_gate.notify_one();
        let t1 = attempt_rx.recv().await.unwrap();
        let t2 = attempt_rx.recv().await.unwrap();
        assert_eq!(t0.duration_since(dropped_at), Duration::from_millis(10));
        assert_eq!(t1.duration_since(t0), Duration::from_millis(40));
        assert_eq!(t2.duration_since(t1), Duration::from_millis(90));

        second_in
            .send(Ok((b"after-rebuild".to_vec(), Address::Socket(peer))))
            .unwrap();
        let (io, buf, fl, from) = tokio::task::spawn_blocking(move || blocked_read.join().unwrap())
            .await
            .unwrap();
        assert!(matches!(io, Io::Done(13)));
        assert_eq!(&buf[..13], b"after-rebuild");
        assert_eq!(&from[..fl], b"192.0.2.1:41641");

        assert!(matches!(
            pipe.write(b"ping2", "192.0.2.1:41641", waker),
            Io::Done(5)
        ));
        assert_eq!(second_out.recv().await.unwrap().0, b"ping2");

        pipe.close();
        pump_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn closing_a_udp_pipe_during_reconnect_backoff_ends_immediately() {
        let (first, first_in, _first_out) = MockPackets::pair();
        let (pipe, _, waker) = numbered(true, PACKET_SLOTS);
        pipe.opened();
        let pumped = pipe.clone();
        let pump_task = tokio::spawn(async move {
            pump_packets_with_backoff(
                "ts",
                &pumped,
                first,
                ReconnectBackoff::new(Duration::from_secs(5), Duration::from_secs(5)),
                || 0.5,
                || async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) },
            )
            .await;
            pumped.finish();
        });

        first_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        while !pipe.reconnecting() {
            tokio::task::yield_now().await;
        }
        let closed_at = tokio::time::Instant::now();
        pipe.close();
        pump_task.await.unwrap();
        assert_eq!(closed_at.elapsed(), Duration::ZERO);
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [0; 32], waker).0,
            Io::Closed
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn closing_a_udp_pipe_while_reconnecting_ends_immediately() {
        let (first, first_in, _first_out) = MockPackets::pair();
        let (pipe, _, _) = numbered(true, PACKET_SLOTS);
        pipe.opened();
        let started = Arc::new(Notify::new());
        let started_cb = started.clone();
        let pumped = pipe.clone();
        let pump_task = tokio::spawn(async move {
            pump_packets_with_backoff(
                "ts",
                &pumped,
                first,
                ReconnectBackoff::new(RECONNECT_UNIT, RECONNECT_MAX),
                || 0.5,
                move || {
                    let started = started_cb.clone();
                    async move {
                        started.notify_one();
                        std::future::pending::<io::Result<Arc<dyn PacketSession>>>().await
                    }
                },
            )
            .await;
            pumped.finish();
        });

        first_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        started.notified().await;
        let closed_at = tokio::time::Instant::now();
        pipe.close();
        pump_task.await.unwrap();
        assert_eq!(closed_at.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flappy_udp_session_backs_off_until_a_session_delivers_traffic() {
        let (first, first_in, _first_out) = MockPackets::pair();
        let (flappy, flappy_in, _flappy_out) = MockPackets::pair();
        let (healthy, healthy_in, _healthy_out) = MockPackets::pair();
        let (fourth, _fourth_in, _fourth_out) = MockPackets::pair();
        let (pipe, conn, _) = numbered(true, PACKET_SLOTS);
        pipe.opened();

        let (attempt_tx, mut attempt_rx) = tokio::sync::mpsc::unbounded_channel();
        let sessions = Arc::new(Mutex::new(VecDeque::<Arc<dyn PacketSession>>::from([
            flappy as Arc<dyn PacketSession>,
            healthy as Arc<dyn PacketSession>,
            fourth as Arc<dyn PacketSession>,
        ])));
        let pumped = pipe.clone();
        let pump_task = tokio::spawn(async move {
            pump_packets_with_backoff(
                "ts",
                &pumped,
                first,
                ReconnectBackoff::new(RECONNECT_UNIT, RECONNECT_MAX),
                || 0.5,
                move || {
                    let attempt_tx = attempt_tx.clone();
                    let sessions = sessions.clone();
                    async move {
                        let _ = attempt_tx.send(tokio::time::Instant::now());
                        lock(&sessions)
                            .pop_front()
                            .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))
                    }
                },
            )
            .await;
            pumped.finish();
        });

        let start = tokio::time::Instant::now();
        flappy_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        first_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        let t0 = attempt_rx.recv().await.unwrap();
        let t1 = attempt_rx.recv().await.unwrap();
        assert_eq!(t0.duration_since(start), Duration::from_millis(10));
        assert_eq!(t1.duration_since(t0), Duration::from_millis(40));

        let peer: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        healthy_in
            .send(Ok((b"ok".to_vec(), Address::Socket(peer))))
            .unwrap();
        let reader = pipe.clone();
        let (io, _) = blocking(move || read_now(&reader, conn, &mut [0; 16], &mut [0; 64]))
            .await
            .unwrap();
        assert!(matches!(io, Io::Done(2)));

        let dropped_healthy = tokio::time::Instant::now();
        healthy_in
            .send(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            .unwrap();
        let t2 = attempt_rx.recv().await.unwrap();
        assert_eq!(
            t2.duration_since(dropped_healthy),
            Duration::from_millis(10)
        );

        pipe.close();
        pump_task.await.unwrap();
    }
}
