use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Poll};

use concord_common::Initiator;
use futures_util::poll;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use super::*;
use crate::dialer::{Shared, Via};
use crate::msg::{answer_ips, build_query};
use crate::resolver::DNS_TIMEOUT;
use crate::tests::support::{Sink, answer_with, deps};

struct PauseAfterResponse<R> {
    inner: R,
    remaining: usize,
    saw_idle_read: bool,
    gate: Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
}

impl<R: AsyncRead + Unpin> AsyncRead for PauseAfterResponse<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 {
            // Hyper checks for more input before forwarding the final frame and again
            // before polling the request queue. Pause on the second read.
            if self.saw_idle_read
                && let Some((paused, resume)) = self.gate.take()
            {
                let _ = paused.send(());
                let _ = resume.recv_timeout(DNS_TIMEOUT);
            }
            self.saw_idle_read = true;
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.remaining = self.remaining.saturating_sub(buf.filled().len() - before);
        result
    }
}

fn response(query: &Message, ip: Ipv4Addr) -> Vec<u8> {
    let mut reply = answer_with(ip)(query).unwrap();
    reply.metadata.id = 0;
    let body = encode(&reply).unwrap();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend(body);
    wire
}

async fn answer_request(stream: &mut BufReader<DuplexStream>, response: &[u8]) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if stream.read_until(b'\n', &mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == b"\r\n" {
            return stream.write_all(response).await;
        }
    }
}

fn client_with_pool(h1: Vec<http1::SendRequest<Body>>, h2: Option<H2Sender>) -> DohClient {
    let deps = deps(&Arc::new(Sink::default()));
    DohClient {
        target: DohTarget {
            secure: false,
            host: "localhost".to_string(),
            port: 80,
            path: "/dns-query".to_string(),
        },
        connector: Arc::new(Connector::new(
            Arc::new(Shared::of(&deps)),
            Via::Named("unavailable".to_string()),
            None,
        )),
        tls: None,
        pool: Mutex::new(SenderPool {
            h1,
            h2,
            resets: Resets::new(),
        }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn immediate_http1_reuse_waits_for_the_same_connection() {
    let first = build_query("first.test", RecordType::A).unwrap();
    let second = build_query("second.test", RecordType::A).unwrap();
    let ip = Ipv4Addr::new(10, 0, 2, 1);
    let wire = response(&first, ip);
    let (local, peer) = tokio::io::duplex(1024);
    let (read, write) = tokio::io::split(local);
    let (paused, at_idle_read) = oneshot::channel();
    let (release, resume) = mpsc::channel();
    let read = PauseAfterResponse {
        inner: read,
        remaining: wire.len(),
        saw_idle_read: false,
        gate: Some((paused, resume)),
    };
    let (sender, connection) = http1::handshake(TokioIo::new(tokio::io::join(read, write)))
        .await
        .unwrap();
    let (spare_socket, _spare_peer) = tokio::io::duplex(64);
    let (spare, _spare_connection) = http1::handshake(TokioIo::new(spare_socket)).await.unwrap();
    tokio::spawn(connection);
    let client = client_with_pool(vec![spare, sender], None);

    let cx = Cx::new(Initiator::App);
    let mut peer = BufReader::new(peer);
    let (first, ()) = tokio::try_join!(
        client.exchange(&first, cx),
        answer_request(&mut peer, &wire)
    )
    .unwrap();
    assert_eq!(answer_ips(&first), [IpAddr::V4(ip)]);

    tokio::time::timeout(DNS_TIMEOUT, at_idle_read)
        .await
        .unwrap()
        .unwrap();
    assert!(!lock(&client.pool).h1.last().unwrap().is_ready());
    let next = client.exchange(&second, cx);
    tokio::pin!(next);
    let waiting = poll!(&mut next);
    assert!(
        waiting.is_pending(),
        "reuse attempted a fresh dial: {waiting:?}"
    );
    release.send(()).unwrap();
    let wire = response(&second, ip);
    let (reply, ()) = tokio::try_join!(next, answer_request(&mut peer, &wire)).unwrap();
    assert_eq!(answer_ips(&reply), [IpAddr::V4(ip)]);
    assert_eq!(lock(&client.pool).h1.len(), 2);
}

#[tokio::test]
async fn reset_cannot_publish_with_old_h1_available() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Wake, Waker};

    struct Observer(DohClient, AtomicBool);
    impl Wake for Observer {
        fn wake(self: Arc<Self>) {
            // The reset notification runs synchronously. Simulate a competing checkout
            // without blocking if the reset still owns the pool.
            if let Ok(pool) = self.0.pool.try_lock() {
                assert!(pool.h1.is_empty(), "reset exposed an old H1 sender");
            }
            self.1.store(true, Ordering::Relaxed);
        }
    }
    let (socket, _peer) = tokio::io::duplex(64);
    let (sender, _connection) = http1::handshake(TokioIo::new(socket)).await.unwrap();
    let client = client_with_pool(vec![sender], None);
    let observer = Arc::new(Observer(client, AtomicBool::new(false)));
    let resets = lock(&observer.0.pool).resets.clone();
    let mut dial =
        std::pin::pin!(resets.dial(resets.ticket(), std::future::pending::<io::Result<()>>()));
    let waker = Waker::from(observer.clone());
    let state = dial.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(state.is_pending());
    observer.0.reset();
    assert!(observer.1.load(Ordering::Relaxed));
    assert!(lock(&observer.0.pool).h1.is_empty());
}

#[tokio::test]
async fn reset_drops_the_pooled_h2_connection() {
    let (socket, _peer) = tokio::io::duplex(1024);
    let (h2, _connection) =
        http2::handshake(hyper_util::rt::TokioExecutor::new(), TokioIo::new(socket))
            .await
            .unwrap();
    let client = client_with_pool(Vec::new(), Some(Arc::new(h2)));
    client.reset();
    assert!(lock(&client.pool).h2.is_none());
}

/// A pooled HTTP/1 sender whose server gives every request `wire`.
async fn answering_h1(wire: Vec<u8>) -> http1::SendRequest<Body> {
    let (socket, peer) = tokio::io::duplex(1024);
    let (sender, connection) = http1::handshake(TokioIo::new(socket)).await.unwrap();
    tokio::spawn(connection);
    tokio::spawn(async move {
        let mut peer = BufReader::new(peer);
        while answer_request(&mut peer, &wire).await.is_ok() {}
    });
    sender
}

fn refusal(status: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

#[tokio::test]
async fn a_failing_pooled_connection_is_sent_again_only_once() {
    let client = client_with_pool(
        vec![
            answering_h1(refusal("502 Bad Gateway")).await,
            answering_h1(refusal("500 Internal Server Error")).await,
        ],
        None,
    );
    let query = build_query("refused.test", RecordType::A).unwrap();
    let err = client
        .exchange(&query, Cx::new(Initiator::App))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("got 502"), "{err}");
    assert!(lock(&client.pool).h1.is_empty());
}

#[tokio::test]
async fn a_connection_that_answers_another_query_is_not_pooled() {
    let query = build_query("asked.test", RecordType::A).unwrap();
    let other = build_query("other.test", RecordType::A).unwrap();
    let ip = Ipv4Addr::new(10, 0, 55, 3);
    let client = client_with_pool(
        vec![
            answering_h1(response(&query, ip)).await,
            answering_h1(response(&other, ip)).await,
        ],
        None,
    );
    let reply = client
        .exchange(&query, Cx::new(Initiator::App))
        .await
        .unwrap();
    assert_eq!(answer_ips(&reply), [IpAddr::V4(ip)]);
    assert_eq!(lock(&client.pool).h1.len(), 1);
}

#[tokio::test]
async fn doh_h1_failure_and_late_h2_failure_do_not_evict_unrelated_or_new_senders() {
    let (bad_h1_sock, mut bad_h1_peer) = tokio::io::duplex(1024);
    let (bad_h1, bad_h1_conn) = http1::handshake(TokioIo::new(bad_h1_sock)).await.unwrap();
    tokio::spawn(bad_h1_conn);

    let (spare_h1_sock, spare_h1_peer) = tokio::io::duplex(1024);
    let (spare_h1, spare_h1_conn) = http1::handshake(TokioIo::new(spare_h1_sock)).await.unwrap();
    tokio::spawn(spare_h1_conn);

    let (h2_sock_a, h2_peer_a) = tokio::io::duplex(4096);
    let (h2_sock_b, h2_peer_b) = tokio::io::duplex(4096);

    let (h2_a_seen_tx, h2_a_seen_rx) = tokio::sync::oneshot::channel();
    let (h2_a_fail_tx, h2_a_fail_rx) = tokio::sync::oneshot::channel();
    let h2_a_seen = Arc::new(Mutex::new(Some(h2_a_seen_tx)));
    let h2_a_fail = Arc::new(tokio::sync::Mutex::new(Some(h2_a_fail_rx)));
    tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(
                TokioIo::new(h2_peer_a),
                hyper::service::service_fn(move |_req| {
                    let seen = Arc::clone(&h2_a_seen);
                    let fail = Arc::clone(&h2_a_fail);
                    async move {
                        if let Some(tx) = lock(&seen).take() {
                            let _ = tx.send(());
                        }
                        let rx = fail.lock().await.take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                }),
            )
            .await;
    });

    let req_h2 = build_query("h2-late.test", RecordType::A).unwrap();
    let h2_ok_ip = Ipv4Addr::new(10, 0, 55, 2);
    let mut h2_reply_msg = answer_with(h2_ok_ip)(&req_h2).unwrap();
    h2_reply_msg.metadata.id = 0;
    let h2_wire = Bytes::from(encode(&h2_reply_msg).unwrap());
    tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(
                TokioIo::new(h2_peer_b),
                hyper::service::service_fn(move |_req| {
                    let wire = h2_wire.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(wire))
                                .unwrap(),
                        )
                    }
                }),
            )
            .await;
    });

    let (h2_a, h2_conn_a) = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .handshake::<_, Body>(TokioIo::new(h2_sock_a))
        .await
        .unwrap();
    tokio::spawn(h2_conn_a);
    let (h2_b, h2_conn_b) = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .handshake::<_, Body>(TokioIo::new(h2_sock_b))
        .await
        .unwrap();
    tokio::spawn(h2_conn_b);

    let h2_a = Arc::new(h2_a);
    let h2_b = Arc::new(h2_b);
    let client = Arc::new(client_with_pool(vec![spare_h1, bad_h1], Some(h2_a.clone())));

    // 1. Read the actual HTTP/1 request on bad_h1_peer before dropping it so bad_h1 fails in-flight
    // (not while awaiting readiness); retry must reuse spare_h1 and leave cached H2 #1 untouched.
    let bad_h1_failer = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 256];
        let n = bad_h1_peer.read(&mut buf).await.unwrap();
        assert!(n > 0, "bad_h1 must actually send request before peer fails");
        drop(bad_h1_peer);
    });
    let req = build_query("h1-fail.test", RecordType::A).unwrap();
    let ok_ip = Ipv4Addr::new(10, 0, 55, 1);
    let mut h1_wire_req = req.clone();
    h1_wire_req.metadata.id = 0;
    let wire = response(&h1_wire_req, ok_ip);
    let mut spare_peer = BufReader::new(spare_h1_peer);
    let cx = Cx::new(Initiator::App);
    let (reply, ()) = tokio::try_join!(
        client.exchange(&req, cx),
        answer_request(&mut spare_peer, &wire)
    )
    .expect("H1 failure must not wipe healthy spare H1 sender");
    bad_h1_failer.await.unwrap();
    assert_eq!(answer_ips(&reply), [IpAddr::V4(ok_ip)]);
    assert_eq!(
        lock(&client.pool).h1.len(),
        1,
        "healthy spare H1 sender must return to the pool"
    );
    assert!(
        Arc::ptr_eq(lock(&client.pool).h2.as_ref().unwrap(), &h2_a),
        "cached H2 sender must not be evicted by an H1 failure"
    );

    // 2. Drain idle H1 so the next exchange runs over H2 #1, wait until H2 #1's server receives
    // the request, replace the cached slot with H2 #2, then fail H2 #1 via HTTP 500.
    // The exchange must leave H2 #2 intact and retry on it.
    lock(&client.pool).h1.clear();
    let late_h2_task = tokio::spawn({
        let client = Arc::clone(&client);
        let req_h2 = req_h2.clone();
        async move { client.exchange(&req_h2, cx).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), h2_a_seen_rx)
        .await
        .expect("H2 #1 server must receive request before replacement")
        .unwrap();
    lock(&client.pool).h2 = Some(h2_b.clone());
    let _ = h2_a_fail_tx.send(());
    let h2_reply = tokio::time::timeout(std::time::Duration::from_secs(2), late_h2_task)
        .await
        .expect("late H2 #1 failure must retry on surviving H2 #2")
        .unwrap()
        .expect("retry on replacement H2 #2 must succeed");
    assert_eq!(answer_ips(&h2_reply), [IpAddr::V4(h2_ok_ip)]);
    assert!(
        Arc::ptr_eq(lock(&client.pool).h2.as_ref().unwrap(), &h2_b),
        "late H2 #1 exchange failure must not evict replacement H2 #2"
    );
}
