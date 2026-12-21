use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::mesh::TAILSCALE;
use concord_common::{Address, BoxStream, DialCx, DialEnv, Initiator, PacketSession};
use concord_proxy::stack::{Congestion, SessionTunnel, StackSession};
use tokio_util::sync::CancellationToken;

use crate::tunnel::Tunnel;

use super::{Carrier, PACKET_SLOTS, STREAM_SLOTS, TAILNET_PACKET_SLOTS};

/// A connection the node asked for, opened on the runtime.
#[derive(Clone)]
pub(super) struct Dial {
    pub(super) node: Arc<str>,
    pub(super) carry: Carry,
    pub(super) dst: Address,
    pub(super) datagram: bool,
}

impl Dial {
    async fn run_bounded<T>(
        stop: CancellationToken,
        timeout: Duration,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        match stop
            .run_until_cancelled_owned(tokio::time::timeout(timeout, work))
            .await
        {
            Some(Ok(opened)) => opened,
            Some(Err(elapsed)) => Err(elapsed.into()),
            None => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }

    pub(super) async fn open(
        &self,
        gone: &CancellationToken,
        timeout: Duration,
    ) -> io::Result<Carrier> {
        Self::run_bounded(gone.clone(), timeout, self.connect()).await
    }

    pub(super) fn slots(&self) -> usize {
        match (&self.carry, self.datagram) {
            (_, false) => STREAM_SLOTS,
            (Carry::Proxy { .. }, true) => PACKET_SLOTS,
            (Carry::Tailnet(_), true) => TAILNET_PACKET_SLOTS,
        }
    }

    pub(super) fn failed(&self, err: &io::Error) {
        let (node, dst) = (&self.node, &self.dst);
        match self.carry {
            Carry::Proxy { .. } => tracing::warn!(
                "[Tailscale]({node}) dialing {dst} through a dialer-proxy failed: {err}"
            ),
            // The node asks a resolver over UDP and TCP at once: one failing is usual.
            Carry::Tailnet(_) => {
                tracing::debug!("[Tailscale]({node}) dialing {dst} in the tailnet failed: {err}");
            }
        }
    }

    pub(super) async fn open_packets(
        &self,
        stop: CancellationToken,
        timeout: Duration,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Self::run_bounded(stop, timeout, self.connect_packets()).await
    }

    async fn connect_packets(&self) -> io::Result<Arc<dyn PacketSession>> {
        match &self.carry {
            Carry::Proxy { proxy, env } => {
                let env = env.load_full();
                let cx = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
                env.nodes.associate_via(proxy, &cx, &self.dst).await
            }
            Carry::Tailnet(tunnel) => Ok(Arc::new(StackSession::new(
                tunnel.stack.bind_udp()?,
                ByAddress(tunnel.clone()),
            ))),
        }
    }

    async fn connect_stream(&self) -> io::Result<BoxStream> {
        match &self.carry {
            Carry::Proxy { proxy, env } => {
                let env = env.load_full();
                let cx = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
                env.nodes.dial_via(proxy, &cx, &self.dst).await
            }
            Carry::Tailnet(tunnel) => {
                let Address::Socket(dst) = self.dst else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                let mut conn = tunnel.stack.connect_tcp(dst, Congestion::default())?;
                poll_fn(|cx| conn.poll_established(cx)).await?;
                Ok(Box::new(conn))
            }
        }
    }

    async fn connect(&self) -> io::Result<Carrier> {
        Ok(if self.datagram {
            Carrier::Packets(self.connect_packets().await?)
        } else {
            Carrier::Stream(self.connect_stream().await?)
        })
    }
}

#[derive(Clone)]
pub(super) enum Carry {
    Proxy {
        proxy: Arc<str>,
        env: Arc<ArcSwap<DialEnv>>,
    },
    Tailnet(Arc<Tunnel>),
}

/// The node names a tailnet destination by address, so its sessions resolve nothing.
struct ByAddress(Arc<Tunnel>);

impl SessionTunnel for ByAddress {
    fn resolve(&self, _: String) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn usable(&self) -> bool {
        self.0.usable()
    }
}
