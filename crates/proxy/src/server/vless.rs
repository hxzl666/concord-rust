use std::collections::HashMap;
use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{Address, BoxStream, InboundKind};
use concord_config::listener::VlessUser;
use concord_tls::TlsConn;
use concord_transport::server::AuthHandle;
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};

use super::front::Conn;
use super::mux::{Mux, MuxServe};
use super::{ServerError, bounded, flows, unread, user};
use crate::addr_codec::VMESS;
use crate::lazy::HeadFirst;
use crate::v2ray::user_id;
use crate::vless::{CMD_MUX, CMD_TCP, CMD_UDP, Decryption, FLOW_VISION, Vision};

const VERSION: u8 = 0;
/// The response header: the version and no addons, sent with the first reply bytes.
const RESPONSE: [u8; 2] = [VERSION, 0];

/// mihomo's VLESS service (`listener/sing_vless/service.go`), with the `xtls-rprx-vision`
/// flow.
pub(super) struct Vless {
    users: HashMap<[u8; 16], Account>,
    /// Some user's flow is Vision, so the listener's TLS keeps its own record layer.
    vision: bool,
    decryption: Option<Arc<Decryption>>,
    mux: Arc<MuxServe>,
}

struct Account {
    name: Option<Arc<str>>,
    vision: bool,
}

impl Vless {
    pub(super) fn new(users: &[VlessUser]) -> Self {
        let users: HashMap<_, _> = users
            .iter()
            .map(|entry| {
                let account = Account {
                    name: user(&entry.username),
                    vision: entry.flow == FLOW_VISION,
                };
                (user_id(&entry.uuid), account)
            })
            .collect();
        Vless {
            vision: users.values().any(|account| account.vision),
            users,
            decryption: None,
            mux: Arc::default(),
        }
    }

    pub(super) fn with_decryption(mut self, value: Option<&str>) -> Result<Self, ServerError> {
        self.decryption = match value {
            Some(value) => Decryption::parse(value)?,
            None => None,
        };
        Ok(self)
    }

    /// The listener's `mux-option`; without it, sing-mux sessions neither pad nor run Brutal.
    pub(super) fn with_mux(mut self, mux: Arc<MuxServe>) -> Self {
        self.mux = mux;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Plain,
    Vision,
}

enum Target {
    Tcp(Address),
    Udp(Address),
    Mux,
    Other(u8),
}

struct Request {
    id: [u8; 16],
    user: Option<Arc<str>>,
    flow: Flow,
    target: Target,
}

impl Vless {
    async fn request<R: AsyncRead + Unpin>(&self, io: &mut R) -> Option<Request> {
        if io.read_u8().await.ok()? != VERSION {
            return None;
        }
        let mut id = [0u8; 16];
        io.read_exact(&mut id).await.ok()?;
        let mut addons = vec![0u8; usize::from(io.read_u8().await.ok()?)];
        io.read_exact(&mut addons).await.ok()?;
        let flow = match addon_flow(&addons)? {
            [] => Flow::Plain,
            flow if flow == FLOW_VISION.as_bytes() => Flow::Vision,
            _ => return None,
        };
        let command = io.read_u8().await.ok()?;
        let target = match command {
            CMD_MUX => Target::Mux,
            CMD_TCP => Target::Tcp(VMESS.read(io).await.ok()?),
            CMD_UDP => Target::Udp(VMESS.read(io).await.ok()?),
            other => {
                let _ = VMESS.read(io).await.ok()?;
                Target::Other(other)
            }
        };
        let account = self.users.get(&id)?;
        // `service.go:115-119`: a request without a flow is taken from any user.
        if flow == Flow::Vision && !account.vision {
            return None;
        }
        Some(Request {
            id,
            user: account.name.clone(),
            flow,
            target,
        })
    }
}

fn relay(stream: BoxStream, request: Request, peer: Peer, cx: &Arc<InboundCx>, mux: &Mux) {
    let inbound = cx.inbound(InboundKind::Vless, peer.local, request.user);
    match (request.target, request.flow) {
        (Target::Mux, _) => flows::mux_cool(stream, inbound, peer, cx, mux),
        (Target::Tcp(dst), _) => flows::tcp(stream, dst, inbound, peer, cx, mux),
        (Target::Udp(dst), Flow::Plain) => flows::udp(stream, dst, inbound, peer, cx),
        (Target::Udp(_), Flow::Vision) => {
            tracing::debug!("{}: xtls-rprx-vision flow does not support UDP", cx.name);
        }
        (Target::Other(command), _) => {
            tracing::debug!("{}: VLESS command {command} is not served", cx.name);
        }
    }
}

fn read_uvarint(input: &mut &[u8]) -> Option<usize> {
    let mut val = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        if byte < 0x80 {
            if shift == 63 && byte > 1 {
                return None;
            }
            return usize::try_from(val | (u64::from(byte) << shift)).ok();
        }
        val |= u64::from(byte & 0x7f) << shift;
    }
    None
}

/// The `flow` of the request's addons (`sing-vmess` `vless/protocol.go:85-128`): only field 1
/// (`0x0a`, Flow) and field 2 (`0x12`, Seed) with uvarint lengths are accepted.
fn addon_flow(mut addons: &[u8]) -> Option<&[u8]> {
    let mut flow: &[u8] = &[];
    while let Some((&tag, mut rest)) = addons.split_first() {
        let len = read_uvarint(&mut rest)?;
        let (value, tail) = rest.split_at_checked(len)?;
        match tag {
            0x0a => flow = value,
            0x12 => {}
            _ => return None,
        }
        addons = tail;
    }
    Some(flow)
}

impl Conn for Vless {
    fn mux(&self) -> Mux {
        Mux::sing_mux_uot(self.mux.clone())
    }

    fn handle(
        self: Arc<Self>,
        stream: BoxStream,
        auth: AuthHandle,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        Box::pin(async move {
            let opened: Option<(BoxStream, Request)> = if let Some(decryption) = &self.decryption {
                bounded(async {
                    let mut encrypted = decryption.handshake(stream).await.ok()?;
                    let request = self.request(&mut encrypted).await?;
                    let stream: BoxStream = match request.flow {
                        Flow::Plain => Box::new(HeadFirst::new(encrypted, RESPONSE.to_vec())),
                        Flow::Vision => Box::new(Vision::serve_encrypted(
                            encrypted,
                            RESPONSE.to_vec(),
                            request.id,
                        )),
                    };
                    Some((stream, request))
                })
                .await
            } else {
                let mut buffered = BufReader::with_capacity(512, stream);
                bounded(self.request(&mut buffered))
                    .await
                    .and_then(|request| {
                        if request.flow == Flow::Vision {
                            tracing::debug!(
                                "{}: failed to use vision, maybe \"tls\" is not enable and \"encryption\" is empty",
                                cx.name
                            );
                            return None;
                        }
                        let stream: BoxStream =
                            Box::new(HeadFirst::new(unread(buffered), RESPONSE.to_vec()));
                        Some((stream, request))
                    })
            };
            let Some((stream, request)) = opened else {
                return;
            };
            auth.mark_authenticated();
            relay(stream, request, peer, &cx, &mux);
        })
    }

    fn takes_records(&self) -> bool {
        self.vision && self.decryption.is_none()
    }

    /// The request header is read straight from the records, so that nothing past it is
    /// buffered outside the TLS when Vision takes its halves.
    fn handle_tls(
        self: Arc<Self>,
        mut tls: TlsConn,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        Box::pin(async move {
            let Some(request) = bounded(self.request(&mut tls)).await else {
                return;
            };
            let stream: BoxStream = match request.flow {
                Flow::Plain => Box::new(HeadFirst::new(tls, RESPONSE.to_vec())),
                Flow::Vision => match Vision::serve(tls, RESPONSE.to_vec(), request.id) {
                    Ok(vision) => Box::new(vision),
                    Err(err) => {
                        tracing::debug!("{}: initialize vision: {err}", cx.name);
                        return;
                    }
                },
            };
            relay(stream, request, peer, &cx, &mux);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::quic_testing::{Flows, inbound_cx};

    #[test]
    fn the_flow_is_read_from_the_addons() {
        let addons = [0x0a, 3, b'a', b'b', b'c', 0x12, 1, 9];
        assert_eq!(addon_flow(&addons), Some(&b"abc"[..]));
        assert_eq!(addon_flow(&[0x12, 1, 9, 0x0a, 1, b'x']), Some(&b"x"[..]));
        assert_eq!(addon_flow(&[]), Some(&[][..]));

        // 2-byte varint Seed (130 bytes) followed by Flow::Vision.
        let mut long_seed = vec![0x12, 0x82, 0x01];
        long_seed.extend_from_slice(&[0x5a; 130]);
        long_seed.push(0x0a);
        long_seed.push(u8::try_from(FLOW_VISION.len()).unwrap());
        long_seed.extend_from_slice(FLOW_VISION.as_bytes());
        assert_eq!(addon_flow(&long_seed), Some(FLOW_VISION.as_bytes()));

        // Truncated length, unknown tag, trailing unknown tag, bad varint, 10th-byte overflow,
        // and 10 continuation bytes are all rejected.
        assert_eq!(addon_flow(&[0x0a, 9]), None);
        assert_eq!(addon_flow(&[0x1a, 1, 0]), None);
        assert_eq!(addon_flow(&[0x0a, 1, b'x', 0x1a, 0]), None);
        assert_eq!(addon_flow(&[0x0a, 0x80]), None);
        assert_eq!(
            addon_flow(&[
                0x0a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02
            ]),
            None
        );
        assert_eq!(
            addon_flow(&[
                0x0a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
            ]),
            None
        );
    }

    const PLAIN: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const VISION: &str = "0b2d7c4e-8f1a-4c3b-9d6e-5a4f3e2d1c0b";

    fn server() -> Vless {
        let user = |name: &str, uuid: &str, flow: &str| VlessUser {
            username: name.into(),
            uuid: uuid.into(),
            flow: flow.into(),
        };
        Vless::new(&[user("pat", PLAIN, ""), user("vic", VISION, FLOW_VISION)])
    }

    /// A TCP request to 1.2.3.4:80 from `uuid`, with `flow` in its addons.
    fn header(uuid: &str, flow: &str) -> Vec<u8> {
        let mut header = vec![VERSION];
        header.extend_from_slice(&user_id(uuid));
        let mut addons = Vec::new();
        if !flow.is_empty() {
            addons.extend_from_slice(&[0x0a, u8::try_from(flow.len()).unwrap()]);
            addons.extend_from_slice(flow.as_bytes());
        }
        header.push(u8::try_from(addons.len()).unwrap());
        header.extend_from_slice(&addons);
        header.extend_from_slice(&[CMD_TCP, 0, 80, 1, 1, 2, 3, 4]);
        header
    }

    async fn taken(header: Vec<u8>) -> Option<(Option<Arc<str>>, Flow)> {
        let request = server().request(&mut header.as_slice()).await?;
        Some((request.user, request.flow))
    }

    #[tokio::test]
    async fn a_request_is_taken_by_its_users_flow_as_mihomo_takes_it() {
        assert_eq!(
            taken(header(PLAIN, "")).await,
            Some((Some("pat".into()), Flow::Plain))
        );
        assert_eq!(
            taken(header(VISION, FLOW_VISION)).await,
            Some((Some("vic".into()), Flow::Vision))
        );
        assert_eq!(
            taken(header(VISION, "")).await,
            Some((Some("vic".into()), Flow::Plain))
        );
        assert_eq!(taken(header(PLAIN, FLOW_VISION)).await, None);
        assert_eq!(taken(header(VISION, "xtls-rprx-direct")).await, None);
        assert_eq!(
            taken(header("00000000-0000-0000-0000-000000000000", "")).await,
            None
        );

        // Request with 2-byte-varint Seed + Vision succeeds; corrupt/unknown addons fail even for
        // a plain user.
        let mut with_seed = vec![VERSION];
        with_seed.extend_from_slice(&user_id(VISION));
        let mut addons = vec![0x12, 0x82, 0x01];
        addons.extend_from_slice(&[0xaa; 130]);
        addons.push(0x0a);
        addons.push(u8::try_from(FLOW_VISION.len()).unwrap());
        addons.extend_from_slice(FLOW_VISION.as_bytes());
        with_seed.push(u8::try_from(addons.len()).unwrap());
        with_seed.extend_from_slice(&addons);
        with_seed.extend_from_slice(&[CMD_TCP, 0, 80, 1, 1, 2, 3, 4]);
        assert_eq!(
            taken(with_seed).await,
            Some((Some("vic".into()), Flow::Vision))
        );

        for bad_addons in [&[0x0a, 9][..], &[0x1a, 1, 0][..]] {
            let mut bad = vec![VERSION];
            bad.extend_from_slice(&user_id(PLAIN));
            bad.push(u8::try_from(bad_addons.len()).unwrap());
            bad.extend_from_slice(bad_addons);
            bad.extend_from_slice(&[CMD_TCP, 0, 80, 1, 1, 2, 3, 4]);
            assert_eq!(taken(bad).await, None);
        }
    }

    #[test]
    fn decryption_takes_vision_without_outer_tls_records_and_rejects_invalid_config() {
        let plain = server();
        assert!(plain.takes_records());

        let dec = "mlkem768x25519plus.native.600s.dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
        let encrypted = server().with_decryption(Some(dec)).unwrap();
        assert!(!encrypted.takes_records());
        assert!(encrypted.decryption.is_some());

        assert!(server().with_decryption(Some("invalid")).is_err());
    }

    #[tokio::test]
    async fn a_carried_session_is_settled_only_for_a_known_user() {
        let unknown = "00000000-0000-0000-0000-000000000000";
        for (user, settled) in [(PLAIN, (true, 1)), (unknown, (false, 0))] {
            let got =
                super::super::front::carried_testing::session(server(), header(user, "")).await;
            assert_eq!(got, settled, "{user}");
        }
    }

    #[tokio::test]
    async fn a_carried_encrypted_session_is_settled_only_for_a_known_user() {
        use tokio::io::AsyncWriteExt;

        let dec_priv = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
        let dec = format!("mlkem768x25519plus.native.600s.{dec_priv}");
        let enc = format!("mlkem768x25519plus.native.1rtt.{}", public_key_of(dec_priv));
        let unknown = "00000000-0000-0000-0000-000000000000";
        for (user, settled) in [(PLAIN, (true, 1)), (unknown, (false, 0))] {
            let server = server().with_decryption(Some(&dec)).unwrap();
            let request = header(user, "");
            let enc = &enc;
            let got = super::super::front::carried_testing::session_as(server, |io| async move {
                let mut stream = crate::vless::test_encrypt_handshake(enc, io).await.unwrap();
                stream.write_all(&request).await.unwrap();
                stream.flush().await.unwrap();
                stream
            })
            .await;
            assert_eq!(got, settled, "{user}");
        }
    }

    fn public_key_of(private: &str) -> String {
        use aws_lc_rs::agreement::{PrivateKey, X25519};
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(private).unwrap().try_into().unwrap();
        let public = PrivateKey::from_private_key(&X25519, &raw)
            .unwrap()
            .compute_public_key()
            .unwrap();
        URL_SAFE_NO_PAD.encode(public.as_ref())
    }

    #[tokio::test(start_paused = true)]
    async fn decryption_handshake_times_out_after_15_seconds() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let dec = "mlkem768x25519plus.native.600s.dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
        let vless = Arc::new(server().with_decryption(Some(dec)).unwrap());
        let cx = inbound_cx(Arc::new(Flows::default()));
        let peer = Peer {
            src: "10.0.0.2:4000".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
        };
        let mux = Mux::sing_mux_uot(Arc::default());
        let (mut client, server_io) = tokio::io::duplex(4096);
        let task =
            tokio::spawn(vless.handle(Box::new(server_io), AuthHandle::noop(), peer, cx, mux));
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(14)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "handshake must stay open before HANDSHAKE_TIMEOUT (15 s)"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("handshake must time out at 15 s")
            .unwrap();

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn decryption_handshake_times_out_during_server_hello_pacing() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Server key (RFC 7748 Alice private key) with a 20 s gap between two 35-byte segments.
        let dec_priv = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
        let dec_pub = public_key_of(dec_priv);
        let dec = format!(
            "mlkem768x25519plus.native.600s.100-35-35.100-20000-20000.100-35-35.{dec_priv}"
        );
        let enc = format!("mlkem768x25519plus.native.1rtt.100-35-35.{dec_pub}");

        let vless = Arc::new(server().with_decryption(Some(&dec)).unwrap());
        let cx = inbound_cx(Arc::new(Flows::default()));
        let peer = Peer {
            src: "10.0.0.2:4001".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
        };
        let mux = Mux::sing_mux_uot(Arc::default());
        let (mut client_io, server_io) = tokio::io::duplex(8192);
        let task =
            tokio::spawn(vless.handle(Box::new(server_io), AuthHandle::noop(), peer, cx, mux));

        // Drive a real client 1-RTT handshake prefix so the server enters write_server_hello.
        let (c_left, mut c_tap) = tokio::io::duplex(8192);
        let client_driver = tokio::spawn(async move {
            crate::vless::test_encrypt_handshake(&enc, Box::new(c_left)).await
        });
        let mut client_hello = vec![0u8; 16 + 32 + 18 + 1232 + 35];
        c_tap.read_exact(&mut client_hello).await.unwrap();
        client_driver.abort();

        client_io.write_all(&client_hello).await.unwrap();
        // Server writes & flushes segment 0 (1136 + 32 + 35 = 1203 bytes) before its 20 s gap.
        let mut first_seg = vec![0u8; 1136 + 32 + 35];
        client_io.read_exact(&mut first_seg).await.unwrap();

        tokio::time::advance(Duration::from_secs(14)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "paced server hello must stay open before HANDSHAKE_TIMEOUT (15 s)"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("paced server hello must still time out at 15 s")
            .unwrap();

        // Outer timeout closes the stream before the 20 s gap completes; no trailing segment arrives.
        let mut tail = Vec::new();
        client_io.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
    }
}
