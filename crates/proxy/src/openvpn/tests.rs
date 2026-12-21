#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests assert on fixed shapes"
)]

use std::time::{Duration, Instant};

use concord_config::proxy::OpenVpnOpts;
use gotatun::packet::PacketBufPool;

use super::config::{Config, static_key, tls_crypt_v2};
use super::data::{Cipher, DataKey, Keys};
use super::keys::{Digest, KeyMaterial, options_string, parse_server, peer_info};
use super::push::{Inbox, Message, PushReply};
use super::reliable::Reliable;
use super::tunnel::{Opened, keepalive_timers, lzo_prefix, open_data};
use super::wire::{ACK, CONTROL, ControlPacket, PING, SessionId, next_key_id};
use super::wrap::{Replay, Wrap};

mod vectors;

const CLIENT: SessionId = *b"client01";
const SERVER: SessionId = *b"server01";

fn ca() -> String {
    rcgen::generate_simple_self_signed(vec!["openvpn".to_string()])
        .unwrap()
        .cert
        .pem()
}

fn opts() -> OpenVpnOpts {
    OpenVpnOpts {
        server: "127.0.0.1".into(),
        port: 1194,
        cipher: "AES-128-GCM".into(),
        auth: "SHA256".into(),
        ca: ca(),
        username: "u".into(),
        ..OpenVpnOpts::default()
    }
}

fn config(edit: impl FnOnce(&mut OpenVpnOpts)) -> Config {
    let mut opts = opts();
    edit(&mut opts);
    Config::new(&opts).unwrap()
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn server_packet(op: u8, message_id: u32, acks: Vec<u32>) -> ControlPacket {
    ControlPacket {
        op,
        session: SERVER,
        acks,
        ack_session: CLIENT,
        message_id,
        payload: vec![message_id as u8],
        ..ControlPacket::default()
    }
}

fn reliable() -> Reliable {
    let mut reliable = Reliable::new(CLIENT, true);
    reliable.remote = Some(SERVER);
    reliable
}

#[test]
fn reliable_delivers_in_order_and_holds_early_messages() {
    let mut reliable = reliable();
    assert!(
        reliable
            .receive(server_packet(CONTROL, 1, vec![]))
            .is_empty()
    );
    assert!(
        reliable
            .receive(server_packet(CONTROL, 2, vec![]))
            .is_empty()
    );
    let delivered: Vec<u32> = reliable
        .receive(server_packet(CONTROL, 0, vec![]))
        .iter()
        .map(|p| p.message_id)
        .collect();
    assert_eq!(delivered, [0, 1, 2]);
    let ack = reliable.ack_packet().unwrap();
    assert_eq!(ack.op, ACK);
    assert_eq!(ack.acks, [1, 2, 0]);
    assert_eq!(ack.ack_session, SERVER);
}

#[test]
fn a_duplicate_is_acked_again_but_not_delivered_twice() {
    let mut reliable = reliable();
    assert_eq!(reliable.receive(server_packet(CONTROL, 0, vec![])).len(), 1);
    reliable.ack_packet().unwrap();
    assert!(
        reliable
            .receive(server_packet(CONTROL, 0, vec![]))
            .is_empty()
    );
    assert_eq!(reliable.ack_packet().unwrap().acks, [0]);
}

#[test]
fn a_message_beyond_the_window_is_not_acked() {
    let mut reliable = reliable();
    assert!(
        reliable
            .receive(server_packet(CONTROL, 12, vec![]))
            .is_empty()
    );
    assert!(reliable.ack_packet().is_none());
    assert!(
        reliable
            .receive(server_packet(CONTROL, 11, vec![]))
            .is_empty()
    );
    assert_eq!(reliable.ack_packet().unwrap().acks, [11]);
}

#[test]
fn acks_are_capped_by_the_wrapper() {
    for (wrapped, cap) in [(true, 8), (false, 4)] {
        let mut reliable = Reliable::new(CLIENT, wrapped);
        reliable.remote = Some(SERVER);
        for id in 0..10 {
            reliable.receive(server_packet(CONTROL, id, vec![]));
        }
        assert_eq!(reliable.ack_packet().unwrap().acks.len(), cap);
        let message = reliable.message(CONTROL, vec![1]);
        assert!(message.acks.len() <= 4);
    }
}

#[test]
fn an_acked_message_is_not_retransmitted() {
    let mut reliable = reliable();
    let first = reliable.message(CONTROL, vec![1]);
    let second = reliable.message(CONTROL, vec![2]);
    assert_eq!((first.message_id, second.message_id), (0, 1));
    assert_eq!(reliable.retransmit().len(), 2);
    reliable.receive(server_packet(ACK, 0, vec![0]));
    let again = reliable.retransmit();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].payload, [2]);
}

#[test]
fn a_soft_reset_opens_the_next_epoch_with_its_message_acked() {
    let mut reliable = reliable();
    reliable.receive(server_packet(CONTROL, 0, vec![]));
    reliable.message(CONTROL, vec![1]);
    let key_id = next_key_id(reliable.key_id);
    reliable.begin_epoch(key_id);
    reliable.delivered(0);
    assert_eq!(reliable.unacked(), 0);
    let reset = reliable.message(super::wire::SOFT_RESET, Vec::new());
    assert_eq!(
        (reset.key_id, reset.message_id, reset.acks.clone()),
        (1, 0, vec![0])
    );
    assert_eq!(reliable.receive(server_packet(CONTROL, 1, vec![])).len(), 1);
}

#[test]
fn next_key_id_skips_zero() {
    assert_eq!(next_key_id(0), 1);
    assert_eq!(next_key_id(6), 7);
    assert_eq!(next_key_id(7), 1);
}

#[test]
fn control_replay_rejects_zero_repeats_and_old_gaps() {
    let now = Instant::now();
    let mut replay = Replay::default();
    assert!(!replay.check(0, 100, now));
    assert!(replay.check(1, 100, now));
    assert!(!replay.check(1, 100, now));
    assert!(replay.check(3, 100, now));
    assert!(replay.check(2, 100, now));
    assert!(replay.check(70, 100, now));
    assert!(!replay.check(5, 100, now));
    assert!(replay.check(68, 100, now));
    assert!(!replay.check(69, 100, now + Duration::from_secs(16)));
    assert!(replay.check(71, 100, now));
    assert!(!replay.check(72, 99, now));
    assert!(replay.check(1, 101, now));
}

#[test]
fn push_reply_takes_mihomos_options() {
    let reply = PushReply::parse(
        "PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 8.8.8.8,ifconfig 10.8.0.2 255.255.255.0,peer-id 3,block-ipv6",
    )
    .unwrap();
    assert_eq!(reply.prefixes, ["10.8.0.2/24".parse().unwrap()]);
    assert_eq!(
        (reply.peer_id, reply.redirect, reply.block_ipv6),
        (3, true, true)
    );
    assert_eq!(reply.dns, ["8.8.8.8".parse::<std::net::IpAddr>().unwrap()]);

    let p2p = PushReply::parse(
        "PUSH_REPLY,dhcp-option DNS 10.211.254.254,ifconfig 10.211.1.37 10.211.254.254,peer-id 16777215",
    )
    .unwrap();
    assert_eq!(p2p.prefixes, ["10.211.1.37/32".parse().unwrap()]);

    let ciphers = PushReply::parse(
        "PUSH_REPLY,ncp-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305,cipher AES-256-GCM",
    )
    .unwrap();
    assert_eq!(
        ciphers.data_ciphers,
        strings(&["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"])
    );
    assert_eq!(ciphers.cipher, "AES-256-GCM");

    let rest = PushReply::parse(
        "PUSH_REPLY,route 10.9.0.0 255.255.0.0,route-ipv6 fd00::/64,ifconfig-ipv6 fd00::2/64 fd00::1,ping 10,ping-restart 120,auth-token tok,auth-token-user YWxpY2U=,push-continuation 2",
    )
    .unwrap();
    assert_eq!(
        rest.routes,
        ["10.9.0.0/16".parse().unwrap(), "fd00::/64".parse().unwrap()]
    );
    assert_eq!(rest.prefixes, ["fd00::2/64".parse().unwrap()]);
    assert_eq!(
        (rest.ping, rest.ping_restart, rest.continuation),
        (Some(10), Some(120), 2)
    );
    assert_eq!(
        (rest.auth_token.as_str(), rest.auth_token_user.as_str()),
        ("tok", "alice")
    );

    assert!(PushReply::parse("PUSH_REPLY,peer-id 16777216").is_err());
    assert!(PushReply::parse("PUSH_REPLY,push-continuation 3").is_err());
}

#[test]
fn inbox_splits_control_messages() {
    let mut inbox = Inbox::default();
    inbox
        .extend(
            b"AUTH_PENDING,timeout 9999999\0PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0\0AUTH_FAI",
        )
        .unwrap();
    assert!(
        matches!(inbox.next().unwrap(), Some(Message::AuthPending(d)) if d == Duration::from_secs(1800))
    );
    assert!(
        matches!(inbox.next().unwrap(), Some(Message::Push(reply)) if reply.prefixes.len() == 1)
    );
    assert!(inbox.next().unwrap().is_none());
    inbox.extend(b"LED,bad password\0").unwrap();
    assert!(
        matches!(inbox.next().unwrap(), Some(Message::Failed(reason)) if reason.contains("bad password"))
    );
}

#[test]
fn cipher_negotiation_follows_mihomo() {
    let plain = config(|_| {});
    let negotiate = |config: &Config, pushed: &[&str], cipher: &str| {
        config
            .negotiated_name(&strings(pushed), cipher)
            .map_err(|e| e.to_string())
    };
    let name = |text: &str| Ok(text.to_string());
    assert_eq!(negotiate(&plain, &[], ""), name("AES-128-GCM"));
    assert_eq!(negotiate(&plain, &[], "AES-128-GCM"), name("AES-128-GCM"));
    assert_eq!(negotiate(&plain, &[], "AES-256-GCM"), name("AES-256-GCM"));

    let listed = config(|o| o.data_ciphers = strings(&["AES-256-GCM", "AES-128-GCM"]));
    assert_eq!(
        negotiate(&listed, &["AES-128-GCM", "AES-256-GCM"], ""),
        name("AES-128-GCM")
    );

    let only = config(|o| o.data_ciphers = strings(&["AES-256-GCM"]));
    assert!(negotiate(&only, &["CHACHA20-POLY1305"], "").is_err());
    let fallback = config(|o| {
        o.data_ciphers = strings(&["AES-256-GCM"]);
        o.data_ciphers_fallback = "AES-128-CBC".into();
    });
    assert_eq!(
        negotiate(&fallback, &["CHACHA20-POLY1305"], ""),
        name("AES-128-CBC")
    );
}

#[test]
fn pushed_keepalive_applies_only_where_the_node_sets_none() {
    let push = PushReply {
        ping: Some(10),
        ping_restart: Some(120),
        ..PushReply::default()
    };
    assert_eq!(
        keepalive_timers(&config(|_| {}), &push),
        (
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(120))
        )
    );
    assert_eq!(
        keepalive_timers(&config(|o| o.ping = 5), &push),
        (Some(Duration::from_secs(5)), Some(Duration::from_secs(120)))
    );
    assert_eq!(
        keepalive_timers(&config(|_| {}), &PushReply::default()),
        (None, None)
    );
}

fn material() -> KeyMaterial {
    KeyMaterial {
        send_cipher: [0x11; 64],
        send_hmac: [0x22; 64],
        recv_cipher: [0x33; 64],
        recv_hmac: [0x44; 64],
    }
}

fn mirrored(material: &KeyMaterial) -> KeyMaterial {
    KeyMaterial {
        send_cipher: material.recv_cipher,
        send_hmac: material.recv_hmac,
        recv_cipher: material.send_cipher,
        recv_hmac: material.send_hmac,
    }
}

fn pair(cipher: &str, digest: Digest, peer_id: u32) -> (DataKey, DataKey) {
    let cipher = Cipher::parse(cipher).unwrap();
    let client = DataKey::new(&material(), cipher, digest, peer_id, 1).unwrap();
    let server = DataKey::new(&mirrored(&material()), cipher, digest, peer_id, 1).unwrap();
    (client, server)
}

fn open(key: &DataKey, packet: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; packet.len()];
    let (start, end) = key.open(packet, &mut out).ok()?;
    Some(out[start..end].to_vec())
}

#[test]
fn data_round_trips_every_cipher_and_rejects_replays() {
    for cipher in [
        "AES-128-GCM",
        "AES-256-GCM",
        "CHACHA20-POLY1305",
        "AES-128-CBC",
        "AES-256-CBC",
    ] {
        for peer_id in [3, super::push::PEER_ID_UNSET] {
            let (client, server) = pair(cipher, Digest::Sha256, peer_id);
            let mut sealed = Vec::new();
            client.seal(&[], b"hello", &mut sealed).unwrap();
            assert_eq!(
                open(&server, &sealed).as_deref(),
                Some(&b"hello"[..]),
                "{cipher}"
            );
            assert!(open(&server, &sealed).is_none(), "{cipher} replay");
            let mut later = Vec::new();
            client.seal(&[], b"again", &mut later).unwrap();
            let last = later.len() - 1;
            later[last] ^= 1;
            assert!(open(&server, &later).is_none(), "{cipher} tamper");
        }
    }
}

#[test]
fn pings_carry_the_comp_lzo_header() {
    let (client, server) = pair("AES-128-GCM", Digest::Sha256, 1);
    let keys = Keys::first(std::sync::Arc::new(server));
    let pool = PacketBufPool::new(0);
    let now = Instant::now();
    let mut sealed = Vec::new();
    client.seal(lzo_prefix(true), &PING, &mut sealed).unwrap();
    let mut seen = vec![0; sealed.len()];
    let (start, _) = keys.primary.open(&sealed, &mut seen).unwrap();
    assert_eq!(seen[start], 0xFA);
    client.seal(lzo_prefix(true), &PING, &mut sealed).unwrap();
    assert!(matches!(
        open_data(&sealed, &keys, true, &pool, now),
        Some(Opened::Nothing)
    ));

    client
        .seal(lzo_prefix(true), b"\x45packet", &mut sealed)
        .unwrap();
    let Some(Opened::Packet(packet)) = open_data(&sealed, &keys, true, &pool, now) else {
        panic!("a framed packet opens");
    };
    assert_eq!(&packet[..], b"\x45packet");

    client.seal(&[0x2a], b"bad header", &mut sealed).unwrap();
    assert!(matches!(
        open_data(&sealed, &keys, true, &pool, now),
        Some(Opened::Nothing)
    ));
    sealed[1] ^= 0xff;
    assert!(open_data(&sealed, &keys, true, &pool, now).is_none());
}

#[test]
fn static_keys_parse_as_openvpn_writes_them() {
    let hex: String = (0..=255u8).map(|b| format!("{b:02x}")).collect();
    let lines: Vec<&str> = hex
        .as_bytes()
        .chunks(32)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let text = format!(
        "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
        lines.join("\n")
    );
    let key = static_key(&text, "tls-auth").unwrap();
    assert_eq!(key.as_flattened(), (0..=255u8).collect::<Vec<_>>());
    assert!(static_key(&lines[..10].join("\n"), "tls-auth").is_err());

    use base64::Engine;
    let mut v2 = key.as_flattened().to_vec();
    v2.extend_from_slice(b"wrapped client key");
    let pem = format!(
        "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{}\n-----END OpenVPN tls-crypt-v2 client key-----\n",
        base64::engine::general_purpose::STANDARD.encode(&v2)
    );
    let (material, wrapped) = tls_crypt_v2(&pem).unwrap();
    assert_eq!((material, wrapped), (key, b"wrapped client key".to_vec()));
}

#[test]
fn wrappers_round_trip_between_the_two_ends() {
    let key = super::wrap::static_key(&(0..=255u8).collect::<Vec<_>>()).unwrap();
    let header = [0x38, 1, 2, 3, 4, 5, 6, 7, 8];
    for (client, server) in [
        (
            Wrap::auth(&key, "1", Digest::Sha256),
            Wrap::auth(&key, "0", Digest::Sha256),
        ),
        (
            Wrap::auth(&key, "", Digest::Sha1),
            Wrap::auth(&key, "", Digest::Sha1),
        ),
    ] {
        let sealed = client.seal(&header, 7, 1_714_567_890, b"hello").unwrap();
        let opened = server.open(&sealed).unwrap();
        assert_eq!(
            (opened.header, opened.packet_id, opened.time),
            (header, 7, 1_714_567_890)
        );
        assert_eq!(opened.plain, b"hello");
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(server.open(&tampered).is_err());
    }
}

#[test]
fn options_and_peer_info_match_mihomo() {
    let options = options_string(true, "AES-256-CBC", "SHA1", false);
    for want in [
        "proto TCPv4_CLIENT",
        "cipher AES-256-CBC",
        "auth SHA1",
        "keysize 256",
        "link-mtu 1550",
    ] {
        assert!(options.contains(want), "{options}");
    }
    assert!(
        options_string(false, "AES-128-GCM", "SHA256", true)
            .contains("link-mtu 1544,tun-mtu 1500,proto UDPv4,comp-lzo,")
    );
    let base = peer_info(&strings(&["AES-128-GCM"]), false, &Default::default());
    assert_eq!(
        base,
        "IV_VER=mihomo-openvpn\nIV_PROTO=22\nIV_CIPHERS=AES-128-GCM\n"
    );
    let extra = [
        ("UV_DEVICE_ID", "laptop-001"),
        ("IV_HWADDR", "52:54:00:ff:72:87"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
        peer_info(&strings(&["AES-128-GCM"]), false, &extra),
        format!("{base}IV_HWADDR=52:54:00:ff:72:87\nUV_DEVICE_ID=laptop-001\n")
    );
    let overridden = [
        ("IV_VER", "custom-client/1.0"),
        ("IV_PROTO", "999"),
        ("IV_LZO", "0"),
        ("IV_CIPHERS", "AES-256-CBC"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
        peer_info(&strings(&["AES-128-GCM"]), true, &overridden),
        "IV_VER=custom-client/1.0\nIV_PROTO=22\nIV_LZO=1\nIV_CIPHERS=AES-128-GCM\n"
    );
}

fn server_record(options: &str, tail: &[&str], extra: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 2];
    packet.extend([1; 32]);
    packet.extend([2; 32]);
    for text in std::iter::once(&options).chain(tail) {
        let len = u16::try_from(text.len() + 1).unwrap();
        packet.extend(len.to_be_bytes());
        packet.extend(text.as_bytes());
        packet.push(0);
    }
    packet.extend(extra);
    packet
}

#[test]
fn server_records_parse_whole_or_shortened() {
    let full = server_record("server-options", &["", "", "IV_VER=server\n"], b"");
    assert_eq!(parse_server(&full).unwrap().unwrap().1, full.len());
    assert!(parse_server(&full[..full.len() - 3]).unwrap().is_none());

    let push = b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0\0";
    let short = server_record("server-options", &[], push);
    let (_, used) = parse_server(&short).unwrap().unwrap();
    assert!(short[used..].starts_with(b"PUSH_REPLY"));
}

struct NestedRejecting;

#[async_trait::async_trait]
impl concord_common::HostResolver for NestedRejecting {
    async fn lookup(
        &self,
        _host: &str,
        _version: concord_common::IpVersion,
        _initiator: concord_common::Initiator,
    ) -> std::io::Result<concord_common::LookupIps> {
        let rejected = concord_common::CoreError::Rejected("REJECT".into()).into();
        Err(concord_common::error::context(
            rejected,
            "every upstream failed",
        ))
    }
}

#[tokio::test]
async fn a_server_lookup_concord_rejected_is_not_a_peer_refusing() {
    let mut env = crate::testing::test_env();
    env.resolver = std::sync::Arc::new(NestedRejecting);
    let cx = concord_common::DialCx::new(&env, concord_common::Initiator::Direct, None);
    let shared = super::Shared {
        info: concord_common::OutboundInfo {
            name: "vpn".into(),
            kind: concord_common::OutboundKind::OpenVpn,
            addr: "vpn.test:1194".into(),
            udp: true,
            provider: None,
            ip_version: concord_common::IpVersion::Dual,
        },
        egress: crate::node::Egress::new("vpn", &concord_config::proxy::CommonOpts::default()),
        config: std::sync::Arc::new(config(|opts| opts.server = "vpn.test".into())),
        slot: crate::session_slot::SessionSlot::default(),
        tasks: concord_common::Tasks::current(Default::default(), Default::default()),
    };
    let err = shared.tunnel(&cx).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
    assert!(!concord_common::is_refused(&err), "{err}");
}

// X.509 v1 fixtures, generated with openssl (no extensions, so v1):
//   openssl req -newkey rsa:2048 -nodes -subj "/CN=Concord Test V1 CA" ...
//   openssl x509 -req -signkey ca.key -days 36500        # v1 CA
//   openssl x509 -req -CA ca.pem -CAkey ca.key -days 36500 # v1 server
// server-v3 adds basicConstraints/extendedKeyUsage/subjectAltName extensions.
// Test-only keys; they protect nothing.
const CA_V1: &str = r#"-----BEGIN CERTIFICATE-----
MIICwzCCAasCFCSNrrni7ftHoaqe2z4tjNAtAsiYMA0GCSqGSIb3DQEBCwUAMB0x
GzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQTAgFw0yNjEyMTkxNzIxMjRaGA8y
MTI2MTEyNTE3MjEyNFowHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYxIENBMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAh/uIjQR65imhdPJ2oDpPZQGB
ko9V0eQxUHZAPb7ULlhCwDftfxcWQvW9H/N6IrYPQ7ucdBDtpg572+2iNJZdDswl
fHyF/qOvXVDx3iS2xo5aPNhspdOS0tg/4SGdwu1XYAU1deMeutRUG6DP6g4YHbsN
o3Uc9Dy8X+aoct9ybtWGvZHMRdOwBqmX/OauK9Ig0Fe+DmIUis09sHtODwv6QMMx
z21EjjoUBpZ6YTVzjAI+PDQB/J+bhAfdoGSAv/BrnMIAd8FrxCTDNamfV91GqXz9
ePbL2qRMjc791esrF+3kMFHS9uFMGijoWqF4BWC5v6ZvWr1oJanMATMMJkRDfwID
AQABMA0GCSqGSIb3DQEBCwUAA4IBAQBWa6DjC1kwDd1muI3GGZqj5qlNGAcNyKNt
XDKjC6vRih0vXsM//LDFZeUVWhTQ4M7Crs7smoZ6TJzZ7j8vi0IW4qDTIKaU/TDV
4B/oxXWI5I6hkt5tWI2oFC+5+us/cDCby0jiD702kZfqdGIpvskA5PQnw4VVz9yd
u0u2jEnhqvu50BJlwSeXU2uzDnCmiRlwgYmiKyeYpSFUk7UnDqXj4Ek9mBG+afG+
Bxc6SZm0fJBVQE4zO9VYKE96aJwBladvSKHi3efY5itU5LGnEuN3Kr/vnN9lE7UN
+Zye8mwXqiaJF/Rx4R9bfizwoDiCZTHLmmNt9GXAckImxMQbnhNz
-----END CERTIFICATE-----"#;
const SERVER_V1: &str = r#"-----BEGIN CERTIFICATE-----
MIICtzCCAZ8CFEvTEObaQRsgDpdsY7ySwvfh24jYMA0GCSqGSIb3DQEBCwUAMB0x
GzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQTAgFw0yNjEyMTkxNzIxMjRaGA8y
MTI2MTEyNTE3MjEyNFowETEPMA0GA1UEAwwGc2VydmVyMIIBIjANBgkqhkiG9w0B
AQEFAAOCAQ8AMIIBCgKCAQEAoVRbXrfayFeLA1kazOcj7KY1qaUlElSXffBl6xf6
GGTr+tXmspgdaj6NTGe8xbK9sNvgp04nzBvkt7o1ZwQJgramot0Dc9pP9rFIBFD+
PZd4f5S556WK+/Uc7YOusDb13VQF3jPUeyUysKxcxo47BpIJRltyWcxx1FroQzj4
4fejst8DL3fpWLnx7XQwC56hJG2JVm0M7Gyt7ZLFhdxd4adFH0CEc8zSN4T1Pbeg
/HT8UaisHgABbwkjLK//PHefYc+g814+dtbPx4ywKZezinPBUU23PMDNwIvy5uUs
QE9Wj0I0yGjWfirwKJPFZoNZ/AyQyonqyNp9OHzUxAf8IQIDAQABMA0GCSqGSIb3
DQEBCwUAA4IBAQA9DATTEnhXpMmQBm6bC5RbH/vcWmfgnhBKdsqlozTH/eUM+Xqx
0Ed7vNf+O6MeLUnqE3MQlltvGC+IOI27qaQtXq1YMllUsUhaPl7Rz+3nqyH0CU6E
18Vvuy5eR2qRWvpLo3+546jk7vhYhzmuLPMs/a/e2eDHBHqPjA11K6sE6keNgi9B
bAS6X9kNI7sbYxvNh44idMDq7he8MWU+X6NM0QcG8scdqv2J7ry2rbnBNa68tiZA
6PYE41U/s/s3x43id3Y7FNNwI9foktY1KzeWxeL4+B9KYwFN6X/tW6U7Ae5XkN7F
rtv3NKvUoJrJB2I2tHVpan/VnkHWzObQKtuy
-----END CERTIFICATE-----"#;
const SERVER_V3: &str = r#"-----BEGIN CERTIFICATE-----
MIIDWzCCAkOgAwIBAgIUS9MQ5tpBGyAOl2xjvJLC9+HbiNkwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYxIENBMCAXDTI2MTIxOTE3MjEy
NFoYDzIxMjYxMTI1MTcyMTI0WjARMQ8wDQYDVQQDDAZzZXJ2ZXIwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQChVFtet9rIV4sDWRrM5yPspjWppSUSVJd9
8GXrF/oYZOv61eaymB1qPo1MZ7zFsr2w2+CnTifMG+S3ujVnBAmCtqai3QNz2k/2
sUgEUP49l3h/lLnnpYr79Rztg66wNvXdVAXeM9R7JTKwrFzGjjsGkglGW3JZzHHU
WuhDOPjh96Oy3wMvd+lYufHtdDALnqEkbYlWbQzsbK3tksWF3F3hp0UfQIRzzNI3
hPU9t6D8dPxRqKweAAFvCSMsr/88d59hz6DzXj521s/HjLApl7OKc8FRTbc8wM3A
i/Lm5SxAT1aPQjTIaNZ+KvAok8Vmg1n8DJDKierI2n04fNTEB/whAgMBAAGjgZww
gZkwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATARBgNVHREECjAI
ggZzZXJ2ZXIwHQYDVR0OBBYEFCRjPYynWggy+GmwwHkBuFClIah8MEIGA1UdIwQ7
MDmhIaQfMB0xGzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQYIUJI2uueLt+0eh
qp7bPi2M0C0CyJgwDQYJKoZIhvcNAQELBQADggEBAHMYrpHjogSuXI03YFYBTX4r
8O5j+FraXUhZGvnLc06nE0wJspik/RQFgOP3z/Rq8tBdV9z7vDPMLnD1RD+RFSq8
qLp7aIdCNYEJkgQO5KQ/mO95xq0WvnyZKqo3TTsB0tkUOPZTXTD6r97+bc3sASAs
M2u5+P+lCFempiz2b+fwUvuCfvtfn/TADVy3xs3jVSFn5QfaufT8Ckdlkd6EltVd
HmXvXiNh7Uyv5Zu9nwduV6mTCqiVYAxNVLOjsMRAhJdDSYKlu6UlWd59P0Qf7av4
h8WzD7mABg0+vKzqXnZ8i5e7VuzJSuB6HJ84Oog3fOKeS/MfAo8qUl96zKk3esI=
-----END CERTIFICATE-----"#;
const SERVER_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQChVFtet9rIV4sD
WRrM5yPspjWppSUSVJd98GXrF/oYZOv61eaymB1qPo1MZ7zFsr2w2+CnTifMG+S3
ujVnBAmCtqai3QNz2k/2sUgEUP49l3h/lLnnpYr79Rztg66wNvXdVAXeM9R7JTKw
rFzGjjsGkglGW3JZzHHUWuhDOPjh96Oy3wMvd+lYufHtdDALnqEkbYlWbQzsbK3t
ksWF3F3hp0UfQIRzzNI3hPU9t6D8dPxRqKweAAFvCSMsr/88d59hz6DzXj521s/H
jLApl7OKc8FRTbc8wM3Ai/Lm5SxAT1aPQjTIaNZ+KvAok8Vmg1n8DJDKierI2n04
fNTEB/whAgMBAAECggEABpi1deIjN/OiFMsXC3zh1R5x3YZ0hXiQFgd8krArwFqu
Y6FifK03r6/61P59Y3aKEdIYcEgucaa204ncPuKf/8L3kuYiADcoyPPJrRksNMkY
Stws5/iW03Oma7JJlBLikFAWv4BjnjzrQuTV/s2S7YikCIclnfUcIZRtgI59mQys
zktRDKQMqNpEm3ryx7LKorywzlM7Xsx/J5MSgarM86HT4vfRU5V/JlW8xOYI+tbV
48+fC6eh7k77aqVs3LJsjRhpz7npUOWCUZUAyG6aXXRudEc5G0H6DuOs0HEFT7HR
grPKZYrG+6OMX0uR6neWSsNLymCawg/3HxX6y4YoyQKBgQDh+GgLD4tyhJ12TAwr
3FMd6ZVwwmZR5Mx5NXAAgpSOl718NpOQ6HI/K0jgAGnB5XEhEneIU+PJyRsXB5nQ
l64wxDUEErXboBhwmy3lSxuskBG48pgiJCHoSK2MHOCct8F5viZ/NN8CzYxgwwoU
AdzOIn7Ry1U6Rf+cGYFdt3nGqQKBgQC2xNiga/VWAKPzxmuBm/f3E5jD/o/HD1xZ
qvFLtw1Ew8AjgF6+3AUwhppjRNBy0cmQQ3Q7wwIDZ8Mjwc+0wY3/umP9KEUnxCS1
6pXK3QO+NVmfYBTiJjC5j1DRgxKXf28uUPZIZv3WTyUkEYzXXi2NmoiP80lDjVB8
j1bORiuMuQKBgDmT7RbcaCDO77xj1joa0sbtbNmlfyLg1MURu681lprayTpsQZ+L
ywiTg+cn08rHJtNRfEmtbn5NEu0ET8oZzBW6+PNHvTTwDyoqMECbqbqHnyxsDB2u
7UDdu/LWrNjh7ZeSvwZst2Jkc594Mwo0C0ou+feFAvttOJtS2GbDyHC5AoGAH1tu
fzeGhBbgCjcEwtvrkyx9jULjkBeGlKvLcl4ZnK6pDG490ykUitrNKjLoQIrVtjac
fpRaiBMJW90osa5zmmh0Nz7tfoEce0mgIYoB1mR41+s4KgS7X1rDVu7SBcQLYzro
xktFSbuSd7m7HEhAMIdO3sOy0jAwmu5Myl8noaECgYBAHBr6q13/OJYsfDMc2JAg
1MvdYR8/8YozMyDYGi9KqCf9Ka0VVxEM1BaCjupPZzMnr1apkbRW+eZW9Gx/cljN
NJcv9giaORMkE97Bmn4mHvHztBPOYrnOqKdqvnvfCxDa0Ed53IhpsKW5LohzFq8E
DY8QfMbnRsex0UE5syEhUQ==
-----END PRIVATE KEY-----"#;
const SERVER_WRONG_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIICrTCCAZUCFGapyaQezuDyRWq9Dn66MnkAPme/MA0GCSqGSIb3DQEBCwUAMBMx
ETAPBgNVBAMMCFdyb25nIENBMCAXDTI2MTIxOTE3MjEyNVoYDzIxMjYxMTI1MTcy
MTI1WjARMQ8wDQYDVQQDDAZzZXJ2ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQChVFtet9rIV4sDWRrM5yPspjWppSUSVJd98GXrF/oYZOv61eaymB1q
Po1MZ7zFsr2w2+CnTifMG+S3ujVnBAmCtqai3QNz2k/2sUgEUP49l3h/lLnnpYr7
9Rztg66wNvXdVAXeM9R7JTKwrFzGjjsGkglGW3JZzHHUWuhDOPjh96Oy3wMvd+lY
ufHtdDALnqEkbYlWbQzsbK3tksWF3F3hp0UfQIRzzNI3hPU9t6D8dPxRqKweAAFv
CSMsr/88d59hz6DzXj521s/HjLApl7OKc8FRTbc8wM3Ai/Lm5SxAT1aPQjTIaNZ+
KvAok8Vmg1n8DJDKierI2n04fNTEB/whAgMBAAEwDQYJKoZIhvcNAQELBQADggEB
AIhCF1+uXUtq697v7HfTi1mg0RvnlCp5hqKsD8XktbT1l7VDPnPD/dkZB3ZGDXer
8OJGKkkXUIq8VbVE31sF94XLtnQHFKShdtvhLn79Oyzem1XemHbzl1ssaqrNaT5g
u2xZMcb8pcuBRM41bu1BHi7C0rivF86W5H4F8uocjW1t40tL3jvKEfxC2ULpGC8y
RX0NibFp7dHVAuAp0dP4LrMg8ZApKOFeelQztmGtltv9JQPkTgQ1beA9fVKos4kE
bk2P1uqIsfQOXVSLSMV2J1j3aOJyf6n7ggI5qaGSJYnp0ZF7WYgGKeIf3zcqHAqQ
d53l5QUvQzfTR8ozTzid47k=
-----END CERTIFICATE-----"#;

const SERVER_V3_V3CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIDNjCCAh6gAwIBAgIUOyo+nCOcwGmfeR9PVVkE4YTyqcAwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYzIENBMCAXDTI2MTIxOTE4MzYz
OVoYDzIxMjYxMTI1MTgzNjM5WjARMQ8wDQYDVQQDDAZzZXJ2ZXIwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQChVFtet9rIV4sDWRrM5yPspjWppSUSVJd9
8GXrF/oYZOv61eaymB1qPo1MZ7zFsr2w2+CnTifMG+S3ujVnBAmCtqai3QNz2k/2
sUgEUP49l3h/lLnnpYr79Rztg66wNvXdVAXeM9R7JTKwrFzGjjsGkglGW3JZzHHU
WuhDOPjh96Oy3wMvd+lYufHtdDALnqEkbYlWbQzsbK3tksWF3F3hp0UfQIRzzNI3
hPU9t6D8dPxRqKweAAFvCSMsr/88d59hz6DzXj521s/HjLApl7OKc8FRTbc8wM3A
i/Lm5SxAT1aPQjTIaNZ+KvAok8Vmg1n8DJDKierI2n04fNTEB/whAgMBAAGjeDB2
MAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwEQYDVR0RBAowCIIG
c2VydmVyMB0GA1UdDgQWBBQkYz2Mp1oIMvhpsMB5AbhQpSGofDAfBgNVHSMEGDAW
gBRSujLXByuEa9bfmaIqLzLWhojj6zANBgkqhkiG9w0BAQsFAAOCAQEAhLzOsdE/
AwV4Y9QiFpf4biEQ6kHj8UUS2sG0kz2krOoDL5WI1ab5xqs4JzNRjL2CPCh1dq8X
FaN8Jhfo+G+f0T1qLKzS72+aEHqDPuHbwg7d3sEkI3zei55WcogJTSUTxKyXfE0E
B+WKs9CQu8lV5xOqpFp2PBuEHcYzU0Jbun6TW7oBLZTSF124GXJF20N+KJAB4yec
TUSOecy5sat4lECL6d6AQDaq9/+S9ZqCd6/vgx4URWJ3uF4TVBY6ihS2l/RI3edM
BHZ8xXVUip0AlEwCAPSGAwhN8Dsa5c3uu9J9tQ+Dn5uW1m9gme9s2QWB9GBX7H9N
U/xJCUOVthmO+w==
-----END CERTIFICATE-----"#;
const SERVER_SHA1: &str = r#"-----BEGIN CERTIFICATE-----
MIICtzCCAZ8CFEvTEObaQRsgDpdsY7ySwvfh24jaMA0GCSqGSIb3DQEBBQUAMB0x
GzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQTAgFw0yNjEyMTkxODM2MzlaGA8y
MTI2MTEyNTE4MzYzOVowETEPMA0GA1UEAwwGc2VydmVyMIIBIjANBgkqhkiG9w0B
AQEFAAOCAQ8AMIIBCgKCAQEAoVRbXrfayFeLA1kazOcj7KY1qaUlElSXffBl6xf6
GGTr+tXmspgdaj6NTGe8xbK9sNvgp04nzBvkt7o1ZwQJgramot0Dc9pP9rFIBFD+
PZd4f5S556WK+/Uc7YOusDb13VQF3jPUeyUysKxcxo47BpIJRltyWcxx1FroQzj4
4fejst8DL3fpWLnx7XQwC56hJG2JVm0M7Gyt7ZLFhdxd4adFH0CEc8zSN4T1Pbeg
/HT8UaisHgABbwkjLK//PHefYc+g814+dtbPx4ywKZezinPBUU23PMDNwIvy5uUs
QE9Wj0I0yGjWfirwKJPFZoNZ/AyQyonqyNp9OHzUxAf8IQIDAQABMA0GCSqGSIb3
DQEBBQUAA4IBAQAQAK4mo37t8gdXNpIzKrzFSRxSX8ep2rg4nRyrR6DC4L8UgMs5
QWdJBnqiWGX+S7pR/gw31LIKHX4CGL6efmhZs8Wce5YSdTU7+imwc/BTV/jZ6o+j
KkHVznkN9w5lcZEkdwnXXiD7DI761fxXbNHGAsfYBHQcqnjTVr6MajP7IT3iCST3
AO3HDRlCsBl0S7dUq1U9LkiBTeOT9kIH1/Q1i9FL2pF5io4t+a1ZRxkXaROvHXAv
vCL8ocZtbePByCgj8T7iwmDCYidCawV/tTDMxdUzYlR72tkbfD46RV2tmGyNVbdm
m0zQrDxoflEgSZcaWSz7Mg8RfbIh609XWhlq
-----END CERTIFICATE-----"#;
const SERVER_EKU_CLIENT: &str = r#"-----BEGIN CERTIFICATE-----
MIIDWzCCAkOgAwIBAgIUS9MQ5tpBGyAOl2xjvJLC9+HbiNswDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYxIENBMCAXDTI2MTIxOTE4MzYz
OVoYDzIxMjYxMTI1MTgzNjM5WjARMQ8wDQYDVQQDDAZzZXJ2ZXIwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQChVFtet9rIV4sDWRrM5yPspjWppSUSVJd9
8GXrF/oYZOv61eaymB1qPo1MZ7zFsr2w2+CnTifMG+S3ujVnBAmCtqai3QNz2k/2
sUgEUP49l3h/lLnnpYr79Rztg66wNvXdVAXeM9R7JTKwrFzGjjsGkglGW3JZzHHU
WuhDOPjh96Oy3wMvd+lYufHtdDALnqEkbYlWbQzsbK3tksWF3F3hp0UfQIRzzNI3
hPU9t6D8dPxRqKweAAFvCSMsr/88d59hz6DzXj521s/HjLApl7OKc8FRTbc8wM3A
i/Lm5SxAT1aPQjTIaNZ+KvAok8Vmg1n8DJDKierI2n04fNTEB/whAgMBAAGjgZww
gZkwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDAjARBgNVHREECjAI
ggZzZXJ2ZXIwHQYDVR0OBBYEFCRjPYynWggy+GmwwHkBuFClIah8MEIGA1UdIwQ7
MDmhIaQfMB0xGzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQYIUJI2uueLt+0eh
qp7bPi2M0C0CyJgwDQYJKoZIhvcNAQELBQADggEBAAhHJCLbR6O+iAQCGnUkUhK+
qPQ264XvSovnHhBuLZsslXZqGvUeLmDeey2nRdNwr6wucKB+4/FhjEYei6okvfIj
nyRWuzBoeoN/I+4FKWPdrOLuO7rtvTPyL3OiBMhrGWheDzhu0RL0vBG9u2ObKkGU
eGG8hVrJX/alWfpaYaWRushVa8YdYN+dCYKEPaSKinkDVArdLWYYcHN27P2W8A6j
fvTwPtSNPr+QP5fIawaxBuo7ep+N9FxU6oiuLUQ2XFrbVENIMuWzUtc1vz53IobC
gyJGtXM9GZjwn5/hW21+5JIMKIXoCgw9pcHRedOxobCsRGLojvG3jqFe1vEjgAA=
-----END CERTIFICATE-----"#;
const SERVER_PSS: &str = r#"-----BEGIN CERTIFICATE-----
MIIDHzCCAdMCFEvTEObaQRsgDpdsY7ySwvfh24jcMEEGCSqGSIb3DQEBCjA0oA8w
DQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIB
IDAdMRswGQYDVQQDDBJDb25jb3JkIFRlc3QgVjEgQ0EwIBcNMjYxMjE5MTgzNjM5
WhgPMjEyNjExMjUxODM2MzlaMBExDzANBgNVBAMMBnNlcnZlcjCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBAKFUW1632shXiwNZGsznI+ymNamlJRJUl33w
ZesX+hhk6/rV5rKYHWo+jUxnvMWyvbDb4KdOJ8wb5Le6NWcECYK2pqLdA3PaT/ax
SARQ/j2XeH+Uueelivv1HO2DrrA29d1UBd4z1HslMrCsXMaOOwaSCUZbclnMcdRa
6EM4+OH3o7LfAy936Vi58e10MAueoSRtiVZtDOxsre2SxYXcXeGnRR9AhHPM0jeE
9T23oPx0/FGorB4AAW8JIyyv/zx3n2HPoPNePnbWz8eMsCmXs4pzwVFNtzzAzcCL
8ublLEBPVo9CNMho1n4q8CiTxWaDWfwMkMqJ6sjafTh81MQH/CECAwEAATBBBgkq
hkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCG
SAFlAwQCAQUAogMCASADggEBABYg40QHK4CRIFkgEvhE1MJnZHeZR+d4gqBr9vrL
YKpAffdOiMcR0PHYZsyO/5878/Fs2f2iWjhHnfR4VNQrcr8Rpb2Lg/Z0+nsCrCwK
QkqV8qLoNnrVZsrRhXIKJyu2+TnAjgmsQI+qlBH8CV7ATXRTaFcjHYeD/NgqIgbh
/5OXHx0rCejEatAHrnMcpIk33eKhKb5GInxiMmIu+IomwSr2fu8mhCkjl8rgvvOA
U+AbI8tLMLgqPzqrKkQL8vrfvLgIgpCT53K2hRrcZ6FqkgIdm+s1fDX3eWfZqWop
VzZrWPQayQA9DeE+mQyez2zBIi/86N+WuoCgIsSUKWrxgc0=
-----END CERTIFICATE-----"#;
const INTER_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIDWDCCAkCgAwIBAgIUS9MQ5tpBGyAOl2xjvJLC9+HbiN0wDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYxIENBMCAXDTI2MTIxOTE4MzYz
OVoYDzIxMjYxMTI1MTgzNjM5WjAgMR4wHAYDVQQDDBVDb25jb3JkIFRlc3QgSW50
ZXIgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCdu4LbnjTzegrP
3yRjt8DDNt99J+W99PLJBridPSaQYsL8oJyJPI3rhAhZ92neroU1HiruFrkI+3kt
IUJ9P2DhshjyVVds0Vgu4RAzBHWICmSAtHsnx142GWI1E2oKXrEQ23WGKQHWfqh4
mZWnCLMBYWYXha97s2uZaUcDuiaYCmQKwjEbQzsxmlSfs5Kl+/arYj0AVvIiYC7i
NT8DaPJbhVvKTBvFIAhW2QTKVAyaTgC65gSbU4H0d0qslFS/YYiYiweKVCQRZ1/Y
K1vOYHpx1TBZ1fFti4/9W9ozWThdPsVaV876e5dS/WRJ7gMfOSeoE8F/dEzObD9D
ur4FAB2dAgMBAAGjgYowgYcwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8E
BAMCAQYwHQYDVR0OBBYEFHWcG3EN6NbCWEq2ytszGDXEIEwGMEIGA1UdIwQ7MDmh
IaQfMB0xGzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMSBDQYIUJI2uueLt+0ehqp7b
Pi2M0C0CyJgwDQYJKoZIhvcNAQELBQADggEBABlx5EjO49vQhnYgvKmU2yyiBRIV
De4ZoflwOaxGuWWgSDNzOKpLtmRCVu2+I7cECS3ua2tNwsAU2228qkghv535Aqzq
q5DeFYusb3Mk5Bc/SFgCuerq7Vc6Jy02Y9ADB+nX14Kiu6VTdzTMQyVyHP1Dr6Ae
k/n1Cf4ChZ6gkC2XVVgfpPLivNkPsC9jWTHlIXHp1yYk0AJbhQdYB6ic7lSo/xaR
Ow/A8rXmAwV1rWbLU+aJ4JZu04zdWpjoxKSE5zStH0kiVD2MaEypyJtXe2Cf6NGM
1ehYk2F7sCCj9rpSbephvWv2E9znpNsGPdb1EwAx8XRrsezVpuLZeZUG4OM=
-----END CERTIFICATE-----"#;
const SERVER_V1_INTER: &str = r#"-----BEGIN CERTIFICATE-----
MIICujCCAaICFD5SlUwPmzrMJaeGy2jEdvNfcIJiMA0GCSqGSIb3DQEBCwUAMCAx
HjAcBgNVBAMMFUNvbmNvcmQgVGVzdCBJbnRlciBDQTAgFw0yNjEyMTkxODM2Mzla
GA8yMTI2MTEyNTE4MzYzOVowETEPMA0GA1UEAwwGc2VydmVyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoVRbXrfayFeLA1kazOcj7KY1qaUlElSXffBl
6xf6GGTr+tXmspgdaj6NTGe8xbK9sNvgp04nzBvkt7o1ZwQJgramot0Dc9pP9rFI
BFD+PZd4f5S556WK+/Uc7YOusDb13VQF3jPUeyUysKxcxo47BpIJRltyWcxx1Fro
Qzj44fejst8DL3fpWLnx7XQwC56hJG2JVm0M7Gyt7ZLFhdxd4adFH0CEc8zSN4T1
Pbeg/HT8UaisHgABbwkjLK//PHefYc+g814+dtbPx4ywKZezinPBUU23PMDNwIvy
5uUsQE9Wj0I0yGjWfirwKJPFZoNZ/AyQyonqyNp9OHzUxAf8IQIDAQABMA0GCSqG
SIb3DQEBCwUAA4IBAQCKtMCMd1thMW176NBsQUd5fVaci12amTrtQLJDWhTUqTob
eH0rRSSSe6O3VKVENz5LTDb6JqIB4PBstUDooqv/H5sUztPKa07q/pwAiq//CbXb
RoDI/Mjhf6cMMNYr0I2dwJtRW8WhLrwcan4+NrGTSylf2q5n3TcFagzkIpBHOI91
Ry/9tlQd94Xv3pUJA9gaJQey00R5TwxFtmmlCjGxkgtNe/fe8QExncFls11w+KFN
9ghD5n8+2BEpDBhCYk67bmiX5TYMAv9WcMNFwdT8UyiEY0PUSkLKEi0oobi5wVFa
O7brc0x/zoZ+FaBz2QDjMALPywC+2wAERd8JWxKW
-----END CERTIFICATE-----"#;
const OTHER_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCdu4LbnjTzegrP
3yRjt8DDNt99J+W99PLJBridPSaQYsL8oJyJPI3rhAhZ92neroU1HiruFrkI+3kt
IUJ9P2DhshjyVVds0Vgu4RAzBHWICmSAtHsnx142GWI1E2oKXrEQ23WGKQHWfqh4
mZWnCLMBYWYXha97s2uZaUcDuiaYCmQKwjEbQzsxmlSfs5Kl+/arYj0AVvIiYC7i
NT8DaPJbhVvKTBvFIAhW2QTKVAyaTgC65gSbU4H0d0qslFS/YYiYiweKVCQRZ1/Y
K1vOYHpx1TBZ1fFti4/9W9ozWThdPsVaV876e5dS/WRJ7gMfOSeoE8F/dEzObD9D
ur4FAB2dAgMBAAECggEAIAgdWfY18J//JBm/rRR66+nv1t3MVRgyWcqooR3y/+1e
hakkQOZwN7zXaVXKRTORz6ixtSoeJ4nSIO0ZMJA3X34ofMYB/BJDYznHbWThbWAW
6uA8BmcBZeEfxYGMzlBOiwrWQgl/2wxbsCoYbxRgLc6Wyf4XFfroxf3QMxyRi9x2
bLxqaeU88FX6k5jgU71GiRqcPpWkEsGf4Et58Db9tnM3B0YG8+BFQsXGmrsUZNdA
HQBV1DS1QHVZ7aYldt9t/4ckkRFk35SO8eyTrTPQDuQBbZoWaTTdsMcVpq8LeQXH
MJJUlvInt/nrs3ZBtM5g6+kbPm31Ohu0Qk0BlLiM4QKBgQDa17wlg9N5RVDvGKvu
P8ewLdyXzykFs8EUDJM5VPGQ2XBJAsc5LpvQ6Ko7TWfOtmshKeVvyyz4eho3VKhZ
qgNj3XJbJr8LThh2xguq2LcTBugSoKPYNdjDRIKUMw363r2wemhDmt0325IGfEZM
8RKyYXWhGJVJ6SZMGfRF1sEQ5QKBgQC4g4t57/aUXPycmxBqM4ITeLXhVibGUdoC
gO8Xv8xrsbqj0meze6jz8+x59dc8EHrjo7Cuk+VXJ98xj9FMraxgCJKaV6hLY+TR
mD15kRdYyRSyITp8GX52hGYftWEH07ERrMx+tiSfBEj2BciyVQDlriP2IctDcoSX
bk4Kbi5mWQKBgEYnXHAmR1eb6esL3KnellQbD5k21q62RhH4SgXZ/ipyGfW9x0HE
eDzLKS8jjECO597UwHFLD5qEAf10zRcZUkbkSXGBBUNJgLwqlrjpCh82WpUGHCAG
evt17eo2R6gBWYvGYcAyV/I9GB2uHxcxPM4kQgInkEwGSrmgpFbzFiclAoGBAKSj
E5fpCt8VHX3rSrlIXn9bTQbUpWJ99IYZX72UMSXC/yNgAZH//CA4/T9RogyBM/Xc
wDD13ERpWljR19KQgOdrnsxC/PLQHoL6UZggY3GgcmwDBDlpUhMUTj9qyzp9pFh+
FDXX9lNBMoz7WjntaRCH0qSzQLhc/XxVOyNJbvN5AoGBANQSarcPq1+6fTNEuGt6
3FinUO7flnGWlbxNoxyF17TGBwHd10Yfr1A0UTj4Nn94gah+9kbl/nMLgms1vmyA
nuPqFIxADcFZzY4Vxj7YiAiAFDllCIOKFfq4I3jmwv3zebEq7V3UCc5/flvANaVF
uDaB/21Vgo+YbhLdvJa48OOx
-----END PRIVATE KEY-----"#;

const TLS_BOTH: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS_12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

fn server_config(
    cert_pem: &str,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
) -> rustls::ServerConfig {
    use rustls::pki_types::pem::PemObject;
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes()).unwrap();
    let signing = provider.key_provider.load_private_key(key).unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![der(cert_pem)], signing);
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(std::sync::Arc::new(rustls::sign::SingleCertAndKey::from(
            certified,
        )))
}

fn der(pem_text: &str) -> rustls::pki_types::CertificateDer<'static> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::from_pem_slice(pem_text.as_bytes()).unwrap()
}

#[test]
fn legacy_chain_accepts_v1_and_v3_leaves_under_a_v1_ca() {
    let roots = vec![der(CA_V1)];
    let now = rustls::pki_types::UnixTime::now();
    super::tls::verify_legacy_chain(&der(SERVER_V1), &[], &roots, now).unwrap();
    super::tls::verify_legacy_chain(&der(SERVER_V3), &[], &roots, now).unwrap();
}

#[test]
fn legacy_chain_rejects_wrong_ca_expired_and_tampered() {
    let roots = vec![der(CA_V1)];
    let now = rustls::pki_types::UnixTime::now();
    // Signed by another CA.
    assert!(super::tls::verify_legacy_chain(&der(SERVER_WRONG_CA), &[], &roots, now).is_err());
    // Expired: the same chain judged after the leaf's validity window.
    let later =
        rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(200 * 365 * 24 * 3600));
    assert!(super::tls::verify_legacy_chain(&der(SERVER_V1), &[], &roots, later).is_err());
    // SHA-1 signature, as Go refuses.
    assert!(super::tls::verify_legacy_chain(&der(SERVER_SHA1), &[], &roots, now).is_err());
    // EKU allows clientAuth only.
    assert!(super::tls::verify_legacy_chain(&der(SERVER_EKU_CLIENT), &[], &roots, now).is_err());
    // Not yet valid.
    let before = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(0));
    assert!(super::tls::verify_legacy_chain(&der(SERVER_V1), &[], &roots, before).is_err());
    // RSA-PSS signature under the v1 CA is accepted, as Go accepts it.
    super::tls::verify_legacy_chain(&der(SERVER_PSS), &[], &roots, now).unwrap();
    // A v1 leaf through a v3 intermediate to the v1 root.
    super::tls::verify_legacy_chain(&der(SERVER_V1_INTER), &[der(INTER_CA)], &roots, now).unwrap();
    // The intermediate alone does not anchor on the root's subject.
    assert!(super::tls::verify_legacy_chain(&der(SERVER_V1_INTER), &[], &roots, now).is_err());
    // Tampered signature bytes.
    let mut forged = der(SERVER_V1).as_ref().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    let forged = rustls::pki_types::CertificateDer::from(forged);
    assert!(super::tls::verify_legacy_chain(&forged, &[], &roots, now).is_err());
}

#[tokio::test]
async fn tls_handshake_and_traffic_with_a_v1_server_certificate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server_config = server_config(SERVER_V1, TLS_BOTH);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let (client_io, server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut stream = acceptor.accept(server_io).await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    });
    let client_config = super::tls::config(CA_V1, "", "").unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = rustls::pki_types::ServerName::try_from("server").unwrap();
    let mut stream = connector.connect(name, client_io).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    server.await.unwrap();
}

#[tokio::test]
async fn tls_handshake_rejects_a_v1_certificate_from_another_ca() {
    let server_config = server_config(SERVER_WRONG_CA, TLS_BOTH);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let (client_io, server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move { acceptor.accept(server_io).await });
    let client_config = super::tls::config(CA_V1, "", "").unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = rustls::pki_types::ServerName::try_from("server").unwrap();
    assert!(connector.connect(name, client_io).await.is_err());
    let _ = server.await;
}

const CA_V3: &str = r#"-----BEGIN CERTIFICATE-----
MIIDHTCCAgWgAwIBAgIUXr37Jldfq53L9LLOlzdkBIaX2gkwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSQ29uY29yZCBUZXN0IFYzIENBMCAXDTI2MTIxOTE3MjY0
NloYDzIxMjYxMTI1MTcyNjQ2WjAdMRswGQYDVQQDDBJDb25jb3JkIFRlc3QgVjMg
Q0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCVlVoF8AIO6dz/PV9W
d9ZHihxsjXN8QwLci9t2ixOPB+wT08Y59lx0u7uU1RTE4qVTny5HzjlgUA/lMiXD
Jvo605heM2zy8JMOxmaDIrbbe46JFdDmpoOv9/fl7truWBJImNDFYA9zdfohzP6x
OreJSic9FGTBjulTj+qbb0poMP01NTU1uMh0sa6QXf1giE2Hd+dXrFkB1QvPZyIs
668bbasqddki6rEBsTICRiSu0+U/xKXCkhB7v+sSwoPeNPmXQKW1tDYjWd7/pEFz
PmYR+usAtXZnskZ9dzj11luqnX/Oie7b+FtMxQPyKhsSm8xXqxLy/LUb/Ao/xNtV
VoJhAgMBAAGjUzBRMB0GA1UdDgQWBBRSujLXByuEa9bfmaIqLzLWhojj6zAfBgNV
HSMEGDAWgBRSujLXByuEa9bfmaIqLzLWhojj6zAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4IBAQCJv1Rv5hl1N/ZRa6QgVBJRMv38M+i7l9+KxT5nLmvK
Ot5KH346saMXgomWfOO0iFMH+C8tyA5Plvi+aCYkrCneQETv05xc9SH3/+Rp6LBt
8ThuOMeBXhTU4QUyW5cxHQsMJXvnHtVsVuLmWj57oar2megvCsZ4GaRHHSsZ0chp
yYTCNhohoEG1Nae0XTPJAwj+QDrAW2pXQdRZW+wCB1q2ov5wo6H8hQBzTEfSLbih
+7ITmd7bMg+Hpm7lzD/hAy69PiHf8t4/nOcc5ZxHvYVf42Mu8/fjWtcZNUgyrNKV
27F8q3xFljaLUMPfr9mKnzK75BoXBKMsSswrO3oqCzem
-----END CERTIFICATE-----"#;
const SERVER_V1_V3CA: &str = r#"-----BEGIN CERTIFICATE-----
MIICtzCCAZ8CFDsqPpwjnMBpn3kfT1VZBOGE8qm/MA0GCSqGSIb3DQEBCwUAMB0x
GzAZBgNVBAMMEkNvbmNvcmQgVGVzdCBWMyBDQTAgFw0yNjEyMTkxNzI2NDZaGA8y
MTI2MTEyNTE3MjY0NlowETEPMA0GA1UEAwwGc2VydmVyMIIBIjANBgkqhkiG9w0B
AQEFAAOCAQ8AMIIBCgKCAQEAoVRbXrfayFeLA1kazOcj7KY1qaUlElSXffBl6xf6
GGTr+tXmspgdaj6NTGe8xbK9sNvgp04nzBvkt7o1ZwQJgramot0Dc9pP9rFIBFD+
PZd4f5S556WK+/Uc7YOusDb13VQF3jPUeyUysKxcxo47BpIJRltyWcxx1FroQzj4
4fejst8DL3fpWLnx7XQwC56hJG2JVm0M7Gyt7ZLFhdxd4adFH0CEc8zSN4T1Pbeg
/HT8UaisHgABbwkjLK//PHefYc+g814+dtbPx4ywKZezinPBUU23PMDNwIvy5uUs
QE9Wj0I0yGjWfirwKJPFZoNZ/AyQyonqyNp9OHzUxAf8IQIDAQABMA0GCSqGSIb3
DQEBCwUAA4IBAQCPjwZed3rRdj/7Z6jBklKtRPNHpkVvPdq5Br13wO+ttaMK8JNC
T/5OHE83uV3WoX4Mbv+uaV7HOnYqNPOsQjvhqqNtKMNqMZyLbGiXwVVQjoRnM0qn
kYu+Uti8MPEmX/hytbkTNdDgprM7nwT0jRgXfsynlWE9VG9ZOD4ZWWyvx7fg81wM
jd/jWS6hssuWSKZadqXCcikzUv2gliOOhW2s/RkebUYiJgBX2ZVhlHd2l8Utjs17
SZO4g/D3lY+wmEZArfDUxy9Dze4sqOhpxnfTgAvHsovkcnIECjpb6oOn4GUcC+MQ
YDBZqkEoJGUdNaCDQQ/sxDrWZ9fiPug7toT9
-----END CERTIFICATE-----"#;

#[tokio::test]
async fn tls_handshake_with_a_v1_leaf_under_a_v3_ca() {
    // The webpki store holds the v3 CA, so this also covers the handshake
    // signature check re-parsing the v1 leaf.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server_config = server_config(SERVER_V1_V3CA, TLS_12);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let (client_io, server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut stream = acceptor.accept(server_io).await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    });
    let client_config = super::tls::config(CA_V3, "", "").unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = rustls::pki_types::ServerName::try_from("server").unwrap();
    let mut stream = connector.connect(name, client_io).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    server.await.unwrap();
}

#[test]
fn a_v1_client_certificate_builds_and_a_mismatched_key_is_refused() {
    super::tls::config(CA_V1, SERVER_V1, SERVER_KEY).unwrap();
    // A valid private key that is not the certificate's.
    assert!(super::tls::config(CA_V1, SERVER_V1, OTHER_KEY).is_err());
}

#[tokio::test]
async fn tls_handshake_with_a_v3_leaf_under_a_v3_ca() {
    // The all-v3 chain stays on webpki; this is its regression test.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server_config = server_config(SERVER_V3_V3CA, TLS_BOTH);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let (client_io, server_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut stream = acceptor.accept(server_io).await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    });
    let client_config = super::tls::config(CA_V3, "", "").unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = rustls::pki_types::ServerName::try_from("server").unwrap();
    let mut stream = connector.connect(name, client_io).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    server.await.unwrap();
}
