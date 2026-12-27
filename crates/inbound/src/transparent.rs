use std::io;
use std::net::SocketAddr;

use concord_common::{Address, InboundKind};
pub use concord_platform::TproxyDatagram;
use socket2::Socket;
use tokio::net::{TcpStream, UdpSocket};

use crate::ctx::{Client, ListenCtx, Peer};

pub trait Transparent: Send + Sync + 'static {
    /// `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` on Linux, `DIOCNATLOOK` on macOS.
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr>;

    /// `IP_TRANSPARENT`, plus `IPV6_TRANSPARENT` for an IPv6 socket.
    fn make_transparent(&self, socket: &Socket, is_v6: bool) -> io::Result<()>;

    fn prepare_udp(&self, _socket: &Socket, _is_v6: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn recv_udp(&self, _socket: &UdpSocket, _buf: &mut [u8]) -> io::Result<TproxyDatagram> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// A non-blocking socket bound to the foreign `from` and connected to `to`.
    fn reply_socket(&self, _from: SocketAddr, _to: SocketAddr) -> io::Result<std::net::UdpSocket> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Receives a datagram on a connected foreign reply socket, preserving DSCP when supported.
    fn recv_reply_udp(&self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, u8)> {
        concord_platform::recv_with_dscp(socket, buf)
    }
}

pub(crate) async fn handle_redir(
    ctx: &ListenCtx,
    stream: TcpStream,
    peer: Peer,
    transparent: &dyn Transparent,
) {
    let original = match transparent.original_dst(&stream) {
        Ok(original) => original,
        Err(err) => {
            tracing::warn!("redir original_dst failed for {}: {err}", peer.src);
            return;
        }
    };
    let meta = ctx.tcp_meta(
        InboundKind::Redir,
        &peer,
        Address::from(original),
        Client::default(),
    );
    ctx.hand_off(meta, Box::new(stream));
}

pub(crate) fn handle_tproxy(
    ctx: &ListenCtx,
    stream: TcpStream,
    mut peer: Peer,
    listener: SocketAddr,
) {
    let dst = Address::from(peer.local);
    peer.local = listener;
    let meta = ctx.tcp_meta(InboundKind::TProxy, &peer, dst, Client::default());
    ctx.hand_off(meta, Box::new(stream));
}

/// The calls `concord-platform` provides: Linux `SO_ORIGINAL_DST` and
/// `IP_TRANSPARENT`, macOS `DIOCNATLOOK`.
pub struct PlatformTransparent;

impl Transparent for PlatformTransparent {
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr> {
        concord_platform::original_dst(conn)
    }

    fn make_transparent(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::make_transparent(socket, is_v6)
    }

    fn prepare_udp(&self, socket: &Socket, is_v6: bool) -> io::Result<()> {
        concord_platform::prepare_tproxy_udp(socket, is_v6)
    }

    fn recv_udp(&self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
        concord_platform::recv_original_dst(socket, buf)
    }

    fn reply_socket(&self, from: SocketAddr, to: SocketAddr) -> io::Result<std::net::UdpSocket> {
        concord_platform::bind_foreign_udp(from, to)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use concord_common::sync::lock;
    use concord_common::{BoxStream, FlowHandler, FlowMeta, UdpFlow, UdpPayload, UdpReply};
    use tokio::net::TcpListener;
    use tracing::Level;

    use super::*;
    use crate::ctx::{Shared, Snapshot};
    use crate::log_capture::EventCapture;
    use crate::spec::{ListenSpec, Policy};

    struct RecordingHandler {
        flows: Mutex<Vec<FlowMeta>>,
    }

    impl FlowHandler for RecordingHandler {
        fn handle_tcp(&self, meta: FlowMeta, _stream: BoxStream) {
            lock(&self.flows).push(meta);
        }

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    struct FixedTransparent {
        result: Option<SocketAddr>,
    }

    impl Transparent for FixedTransparent {
        fn original_dst(&self, _conn: &TcpStream) -> io::Result<SocketAddr> {
            self.result
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no conntrack entry"))
        }

        fn make_transparent(&self, _socket: &Socket, _is_v6: bool) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_ctx(handler: Arc<dyn FlowHandler>) -> ListenCtx {
        let policy = Arc::new(Policy::from_spec(&ListenSpec::default()));
        let shared = Arc::new(Shared::new(Policy::from_spec(&ListenSpec::default())));
        let snapshot = Arc::new(Snapshot {
            handler,
            policy,
            tls: None,
        });
        ListenCtx {
            shared,
            snapshot,
            name: Arc::from("DEFAULT-REDIR"),
            special: None,
        }
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "the test dials its own loopback listener"
    )]
    async fn loopback_stream() -> (TcpStream, Peer, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(local), listener.accept());
        let client = client.unwrap();
        let (server, src) = accepted.unwrap();
        (server, Peer { src, local }, client)
    }

    #[tokio::test]
    async fn handle_redir_warns_with_peer_and_error_when_original_dst_fails() {
        let handler = Arc::new(RecordingHandler {
            flows: Mutex::new(Vec::new()),
        });
        let ctx = test_ctx(handler.clone());
        let (stream, peer, _client) = loopback_stream().await;
        let transparent = FixedTransparent { result: None };

        let events = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(EventCapture(events.clone()));
        handle_redir(&ctx, stream, peer, &transparent).await;

        assert!(lock(&handler.flows).is_empty());
        let captured = lock(&events);
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0].0, Level::WARN);
        assert!(
            captured[0].1.contains(&peer.src.to_string()),
            "{captured:?}"
        );
        assert!(captured[0].1.contains("no conntrack entry"), "{captured:?}");
    }

    #[tokio::test]
    async fn handle_redir_hands_off_flow_when_original_dst_succeeds() {
        let handler = Arc::new(RecordingHandler {
            flows: Mutex::new(Vec::new()),
        });
        let ctx = test_ctx(handler.clone());
        let (stream, peer, _client) = loopback_stream().await;
        let original: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let transparent = FixedTransparent {
            result: Some(original),
        };

        let events = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(EventCapture(events.clone()));
        handle_redir(&ctx, stream, peer, &transparent).await;

        assert!(lock(&events).is_empty());
        let flows = lock(&handler.flows);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].inbound.kind, InboundKind::Redir);
        assert_eq!(flows[0].inbound.name.as_ref(), "DEFAULT-REDIR");
        assert_eq!(flows[0].inbound.addr, Some(peer.local));
        assert_eq!(flows[0].src, peer.src);
        assert_eq!(flows[0].dst, Address::from(original));
    }
}
