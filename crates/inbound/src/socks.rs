use std::net::SocketAddr;

use concord_common::quota::OwnedQuotaGuard;
use concord_common::{InboundKind, PeekedStream};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Live, Peer};
use crate::socks_udp::DedicatedRelay;
use crate::socks4;
use crate::socks5::{self, Command};
use crate::spec::CredentialPolicy;

pub(crate) async fn handle_socks4(
    ctx: &ListenCtx,
    mut stream: TcpStream,
    peer: Peer,
    creds: CredentialPolicy<'_>,
) {
    let Ok(Ok(request)) = timeout(
        HANDSHAKE_TIMEOUT,
        socks4::server_handshake(&mut stream, creds.mode()),
    )
    .await
    else {
        return;
    };
    let client = Client {
        user: request.user,
        host: false,
    };
    let meta = ctx.tcp_meta(InboundKind::Socks4, &peer, request.target, client);
    ctx.hand_off(meta, Box::new(stream));
}

pub(crate) async fn handle_socks5(
    live: &Live,
    stream: TcpStream,
    peer: Peer,
    bind_local: SocketAddr,
    creds: CredentialPolicy<'_>,
    permit: OwnedQuotaGuard,
) {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    // The greeting and request arrive in one or two segments; reading them through a buffer takes one `recv`
    // per segment instead of one per field, as mihomo's bufio reader does.
    let mut buffered = BufReader::with_capacity(512, stream);
    let Ok(Ok(request)) =
        timeout_at(deadline, socks5::server_handshake(&mut buffered, creds)).await
    else {
        return;
    };
    let ahead = buffered.buffer().to_vec();
    let mut stream = buffered.into_inner();
    match request.command {
        Command::Connect(target) => {
            if !matches!(
                timeout_at(deadline, socks5::reply_success(&mut stream, peer.local)).await,
                Ok(Ok(()))
            ) {
                return;
            }
            drop(permit);
            let meta = live.tcp.tcp_meta(
                InboundKind::Socks5,
                &peer,
                target,
                request.auth.into_client(),
            );
            if ahead.is_empty() {
                live.tcp.hand_off(meta, Box::new(stream));
            } else {
                live.tcp
                    .hand_off(meta, Box::new(PeekedStream::new(ahead, stream)));
            }
        }
        Command::UdpAssociate(declared) => {
            let relay = match DedicatedRelay::open(live, &peer, bind_local, &declared, request.auth)
            {
                Ok(relay) => relay,
                Err(err) => {
                    let _ =
                        timeout_at(deadline, socks5::reply_error(&mut stream, err.reply_code()))
                            .await;
                    return;
                }
            };
            if !matches!(
                timeout_at(
                    deadline,
                    socks5::reply_success(&mut stream, relay.relay_local)
                )
                .await,
                Ok(Ok(()))
            ) {
                return;
            }
            drop(permit);
            relay.run(stream).await;
        }
    }
}
