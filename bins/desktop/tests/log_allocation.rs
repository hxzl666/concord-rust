#![cfg(unix)]
#![allow(
    clippy::disallowed_methods,
    reason = "integration tests spawn concord and connect to its controller and proxy ports"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use concord_test_support::port_to_bind_later;
use serde_json::Value;

const BINARY: &str = env!("CARGO_BIN_EXE_concord");

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn clean_cmd() -> Command {
    let mut cmd = Command::new(BINARY);
    for var in [
        "CLASH_HOME_DIR",
        "CLASH_CONFIG_FILE",
        "CLASH_CONFIG_STRING",
        "CLASH_OVERRIDE_EXTERNAL_UI",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        "CLASH_OVERRIDE_SECRET",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE",
        "CONCORD_FAKE_VERSION",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn send_sig(child: &Child, sig: libc::c_int) {
    // SAFETY: pid belongs to a child spawned and not yet reaped by this test.
    #[allow(unsafe_code, reason = "kill has no safe std wrapper")]
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
    assert_eq!(rc, 0);
}

fn pipe_lines<R: Read + Send + 'static>(reader: R) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

fn collect_remaining(rx: &Receiver<String>, settle: Duration) -> Vec<String> {
    let mut out = Vec::new();
    let deadline = Instant::now() + settle;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(line) => out.push(line),
            Err(_) => break,
        }
    }
    out
}

fn wait_for_line(rx: &Receiver<String>, needle: &str, within: Duration) -> Option<String> {
    let deadline = Instant::now() + within;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(line) => {
                if line.contains(needle) {
                    return Some(line);
                }
            }
            Err(_) => return None,
        }
    }
    None
}

fn wait_tcp(port: u16, within: Duration) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("port {port} did not become ready within {within:?}");
}

struct OriginServer {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl OriginServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req = Vec::new();
                        let mut buf = [0u8; 512];
                        while !req.ends_with(b"\r\n\r\n") {
                            match stream.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => req.extend_from_slice(&buf[..n]),
                            }
                        }
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, stop }
    }
}

impl Drop for OriginServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn proxy_http_get(mixed_port: u16, origin_port: u16, tag: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET http://127.0.0.1:{origin_port}/{tag} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.ends_with("ok"), "proxied reply: {reply}");
}

fn http_req(
    port: u16,
    method: &str,
    path: &str,
    secret: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let auth = secret
        .map(|s| format!("Authorization: Bearer {s}\r\n"))
        .unwrap_or_default();
    let body_bytes = body.unwrap_or("");
    let content_hdr = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        )
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}{content_hdr}Connection: close\r\n\r\n{body_bytes}"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let code: u16 = reply[9..12].parse().unwrap();
    let resp_body = reply
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (code, resp_body)
}

/// Minimal RFC 6455 client for testing controller `/logs` WebSocket upgrades and text frames.
struct WsClient {
    reader: BufReader<TcpStream>,
}

impl WsClient {
    fn connect(
        port: u16,
        path: &str,
        upgrade_header: &str,
        bearer: Option<&str>,
    ) -> Result<Self, u16> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let auth = bearer
            .map(|s| format!("Authorization: Bearer {s}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}\
             Upgrade: {upgrade_header}\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status: u16 = status_line[9..12].parse().unwrap();
        loop {
            let mut hdr = String::new();
            reader.read_line(&mut hdr).unwrap();
            if hdr == "\r\n" || hdr.is_empty() {
                break;
            }
        }
        if status != 101 {
            return Err(status);
        }
        Ok(Self { reader })
    }

    fn read_text(&mut self, timeout: Duration) -> Option<String> {
        self.reader.get_ref().set_read_timeout(Some(timeout)).ok()?;
        let mut head = [0u8; 2];
        self.reader.read_exact(&mut head).ok()?;
        let opcode = head[0] & 0x0f;
        let masked = (head[1] & 0x80) != 0;
        let len_byte = head[1] & 0x7f;
        let len: usize = match len_byte {
            0..=125 => usize::from(len_byte),
            126 => {
                let mut ext = [0u8; 2];
                self.reader.read_exact(&mut ext).ok()?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                self.reader.read_exact(&mut ext).ok()?;
                usize::try_from(u64::from_be_bytes(ext)).ok()?
            }
            _ => unreachable!(),
        };
        let mask = if masked {
            let mut m = [0u8; 4];
            self.reader.read_exact(&mut m).ok()?;
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        self.reader.read_exact(&mut payload).ok()?;
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        if opcode == 0x1 {
            String::from_utf8(payload).ok()
        } else {
            None
        }
    }

    fn wait_json_containing(&mut self, needle: &str, within: Duration) -> Option<Value> {
        let deadline = Instant::now() + within;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Some(frame) = self.read_text(left) else {
                return None;
            };
            if frame.contains(needle) {
                return serde_json::from_str(&frame).ok();
            }
        }
        None
    }
}

fn open_http_log_stream(port: u16, path: &str, secret: &str) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(status_line.starts_with("HTTP/1.1 200"), "{status_line}");
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).unwrap();
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }
    reader
}

fn read_chunked_json_line(reader: &mut BufReader<TcpStream>) -> Value {
    // Chunked transfer encoding: <hex-len>\r\n<json>\n\r\n
    loop {
        let mut size_line = String::new();
        reader.read_line(&mut size_line).unwrap();
        let trimmed = size_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let size = usize::from_str_radix(trimmed.split(';').next().unwrap(), 16).unwrap();
        assert!(size > 0, "unexpected EOF chunk");
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf).unwrap();
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        if let Ok(val) = serde_json::from_str::<Value>(text.trim()) {
            return val;
        }
    }
}

#[test]
fn v7_silent_profile_keeps_stdout_stderr_empty_while_api_streams_logs() {
    let origin = OriginServer::start();
    let mixed = port_to_bind_later();
    let api = port_to_bind_later();
    let secret = "v7-silent-sec";
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = tmp.path().join("silent.yaml");
    std::fs::write(
        &cfg,
        format!(
            "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{api}\nsecret: {secret}\n\
             log-level: silent\nunknown-v7-test: 1\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();

    let mut core = Reaped(
        clean_cmd()
            .args([
                "-d",
                home.to_str().unwrap(),
                "-f",
                cfg.to_str().unwrap(),
                "-m",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let out_rx = pipe_lines(core.0.stdout.take().unwrap());
    let err_rx = pipe_lines(core.0.stderr.take().unwrap());
    wait_tcp(api, Duration::from_secs(20));
    wait_tcp(mixed, Duration::from_secs(20));

    // Attach WS info, WS warning, WS structured, WS mixed-case Upgrade, WS empty level=, and HTTP Bearer.
    let mut ws_info = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level=info"),
        "websocket",
        None,
    )
    .expect("WS info connect");
    let mut ws_warn = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level=warning"),
        "websocket",
        None,
    )
    .expect("WS warning connect");
    let mut ws_struct = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level=info&format=structured"),
        "websocket",
        None,
    )
    .expect("WS structured connect");
    let mut ws_mixed = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level=info"),
        "WebSocket",
        None,
    )
    .expect("WS Upgrade: WebSocket connect");
    let mut ws_empty_lvl = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level="),
        "websocket",
        None,
    )
    .expect("WS empty level= connect");
    let mut http_logs = open_http_log_stream(api, "/logs?level=info", secret);

    // Auth rejections & bad level checks.
    assert_eq!(
        WsClient::connect(api, "/logs?token=wrong&level=info", "websocket", None).err(),
        Some(401)
    );
    assert_eq!(
        http_req(
            api,
            "GET",
            &format!("/logs?token={secret}&level=info"),
            None,
            None
        )
        .0,
        401
    );
    assert_eq!(
        http_req(api, "GET", "/logs?level=bogus", Some(secret), None).0,
        400
    );

    // Give subscriptions a moment to register in EventBus, then proxy TCP connection.
    std::thread::sleep(Duration::from_millis(100));
    proxy_http_get(mixed, origin.port, "silent-a2");

    let j_info = ws_info
        .wait_json_containing("[TCP]", Duration::from_secs(5))
        .expect("WS info should receive [TCP]");
    assert_eq!(j_info["type"], "info");
    assert!(
        j_info["payload"]
            .as_str()
            .unwrap()
            .contains("match Match using DIRECT")
    );

    assert!(
        ws_warn.read_text(Duration::from_millis(300)).is_none(),
        "WS warning must not receive INFO [TCP] frame"
    );

    let j_struct = ws_struct
        .wait_json_containing("[TCP]", Duration::from_secs(5))
        .expect("WS structured should receive [TCP]");
    assert_eq!(j_struct["level"], "info");
    assert!(j_struct["message"].as_str().unwrap().contains("[TCP]"));

    let j_mixed = ws_mixed
        .wait_json_containing("[TCP]", Duration::from_secs(5))
        .expect("WS Upgrade: WebSocket should receive [TCP]");
    assert_eq!(j_mixed["type"], "info");

    let j_empty = ws_empty_lvl
        .wait_json_containing("[TCP]", Duration::from_secs(5))
        .expect("WS empty level= should default to info and receive [TCP]");
    assert_eq!(j_empty["type"], "info");

    let j_http = read_chunked_json_line(&mut http_logs);
    assert_eq!(j_http["type"], "info");
    assert!(j_http["payload"].as_str().unwrap().contains("[TCP]"));

    // SIGHUP valid reload: delivered to WS/HTTP info, still silent on stdout/stderr.
    send_sig(&core.0, libc::SIGHUP);
    let j_reload = ws_info
        .wait_json_containing("reloaded the config", Duration::from_secs(5))
        .expect("WS info should receive reloaded the config");
    assert_eq!(j_reload["type"], "info");
    assert!(ws_warn.read_text(Duration::from_millis(250)).is_none());

    send_sig(&core.0, libc::SIGTERM);
    assert!(core.0.wait().unwrap().success());

    let stdout = collect_remaining(&out_rx, Duration::from_millis(200));
    let stderr = collect_remaining(&err_rx, Duration::from_millis(200));
    assert!(
        stdout.is_empty(),
        "silent stdout must be empty, got: {stdout:?}"
    );
    assert!(
        stderr.is_empty(),
        "silent stderr must be empty, got: {stderr:?}"
    );
}

#[test]
fn v7_info_and_warning_profiles_route_routine_logs_to_stdout_only() {
    let origin = OriginServer::start();

    // Part 1: log-level: info + -m -> stdout gets -m, listening, started, [TCP]; stderr is empty.
    {
        let mixed = port_to_bind_later();
        let api = port_to_bind_later();
        let secret = "v7-info-sec";
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let cfg = tmp.path().join("info.yaml");
        std::fs::write(
            &cfg,
            format!(
                "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{api}\nsecret: {secret}\n\
                 log-level: info\nrules:\n  - MATCH,DIRECT\n"
            ),
        )
        .unwrap();

        let mut core = Reaped(
            clean_cmd()
                .args([
                    "-d",
                    home.to_str().unwrap(),
                    "-f",
                    cfg.to_str().unwrap(),
                    "-m",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let out_rx = pipe_lines(core.0.stdout.take().unwrap());
        let err_rx = pipe_lines(core.0.stderr.take().unwrap());
        assert!(
            wait_for_line(&out_rx, "[INFO] started", Duration::from_secs(20)).is_some(),
            "info profile must print [INFO] started on stdout"
        );
        wait_tcp(api, Duration::from_secs(10));
        wait_tcp(mixed, Duration::from_secs(10));

        let mut ws_info = WsClient::connect(
            api,
            &format!("/logs?token={secret}&level=info"),
            "websocket",
            None,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        proxy_http_get(mixed, origin.port, "info-a6");

        let line = wait_for_line(&out_rx, "[INFO] [TCP]", Duration::from_secs(5))
            .expect("info profile must print [INFO] [TCP] on stdout");
        assert!(line.contains("match Match using DIRECT"), "{line}");
        assert!(
            ws_info
                .wait_json_containing("[TCP]", Duration::from_secs(5))
                .is_some()
        );

        send_sig(&core.0, libc::SIGTERM);
        assert!(core.0.wait().unwrap().success());
        let stderr = collect_remaining(&err_rx, Duration::from_millis(200));
        assert!(
            stderr.is_empty(),
            "info stderr must be empty, got: {stderr:?}"
        );
    }

    // Part 2: log-level: warning + -m -> stdout gets [WARNING] -m and [ERROR] reload, NOT [INFO]; stderr empty.
    {
        let mixed = port_to_bind_later();
        let api = port_to_bind_later();
        let secret = "v7-warn-sec";
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let cfg = tmp.path().join("warn.yaml");
        std::fs::write(
            &cfg,
            format!(
                "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{api}\nsecret: {secret}\n\
                 log-level: warning\nrules:\n  - MATCH,DIRECT\n"
            ),
        )
        .unwrap();

        let mut core = Reaped(
            clean_cmd()
                .args([
                    "-d",
                    home.to_str().unwrap(),
                    "-f",
                    cfg.to_str().unwrap(),
                    "-m",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let out_rx = pipe_lines(core.0.stdout.take().unwrap());
        let err_rx = pipe_lines(core.0.stderr.take().unwrap());
        wait_tcp(api, Duration::from_secs(20));
        wait_tcp(mixed, Duration::from_secs(20));

        let mut ws_info = WsClient::connect(
            api,
            &format!("/logs?token={secret}&level=info"),
            "websocket",
            None,
        )
        .unwrap();
        let mut ws_warn = WsClient::connect(
            api,
            &format!("/logs?token={secret}&level=warning"),
            "websocket",
            None,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        proxy_http_get(mixed, origin.port, "warn-a8");

        assert!(
            ws_info
                .wait_json_containing("[TCP]", Duration::from_secs(5))
                .is_some()
        );

        // Broken YAML + SIGHUP -> [ERROR] reload on stdout AND on WS warning & WS info.
        std::fs::write(&cfg, "mixed-port: [\n").unwrap();
        send_sig(&core.0, libc::SIGHUP);

        let err_ws = ws_warn
            .wait_json_containing("reload:", Duration::from_secs(5))
            .expect("WS warning should receive reload error");
        assert_eq!(err_ws["type"], "error");

        send_sig(&core.0, libc::SIGTERM);
        assert!(core.0.wait().unwrap().success());

        let stdout = collect_remaining(&out_rx, Duration::from_millis(300));
        let stderr = collect_remaining(&err_rx, Duration::from_millis(200));
        assert!(
            stdout.iter().any(|l| l.contains("[WARNING] -m:")),
            "expected [WARNING] -m: on stdout, got: {stdout:?}"
        );
        assert!(
            stdout.iter().any(|l| l.contains("[ERROR] reload:")),
            "expected [ERROR] reload: on stdout, got: {stdout:?}"
        );
        assert!(
            !stdout.iter().any(|l| l.contains("[INFO]")),
            "warning profile must not emit [INFO] on stdout, got: {stdout:?}"
        );
        assert!(
            stderr.is_empty(),
            "warning stderr must be empty, got: {stderr:?}"
        );
    }
}

#[test]
fn v7_live_patch_log_level_toggles_stdout_without_dropping_ws() {
    let origin = OriginServer::start();
    let mixed = port_to_bind_later();
    let api = port_to_bind_later();
    let secret = "v7-patch-sec";
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = tmp.path().join("patch.yaml");
    std::fs::write(
        &cfg,
        format!(
            "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{api}\nsecret: {secret}\n\
             log-level: silent\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();

    let mut core = Reaped(
        clean_cmd()
            .args(["-d", home.to_str().unwrap(), "-f", cfg.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let out_rx = pipe_lines(core.0.stdout.take().unwrap());
    let err_rx = pipe_lines(core.0.stderr.take().unwrap());
    wait_tcp(api, Duration::from_secs(20));
    wait_tcp(mixed, Duration::from_secs(20));

    // One persistent WS open across all 3 phases.
    let mut ws = WsClient::connect(
        api,
        &format!("/logs?token={secret}&level=info"),
        "websocket",
        None,
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(100));

    // Phase B1: initial silent
    let (c, body) = http_req(api, "GET", "/configs", Some(secret), None);
    assert_eq!(c, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["log-level"],
        "silent"
    );
    proxy_http_get(mixed, origin.port, "b1");
    assert!(
        ws.wait_json_containing("[TCP]", Duration::from_secs(5))
            .is_some()
    );
    assert!(
        collect_remaining(&out_rx, Duration::from_millis(250)).is_empty(),
        "B1 stdout must stay empty under silent"
    );

    // Phase B2: PATCH -> info
    let (c, _) = http_req(
        api,
        "PATCH",
        "/configs",
        Some(secret),
        Some(r#"{"log-level":"info"}"#),
    );
    assert_eq!(c, 204);
    let (_, body) = http_req(api, "GET", "/configs", Some(secret), None);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["log-level"],
        "info"
    );
    proxy_http_get(mixed, origin.port, "b2");
    assert!(
        ws.wait_json_containing("[TCP]", Duration::from_secs(5))
            .is_some()
    );
    assert!(
        wait_for_line(&out_rx, "[INFO] [TCP]", Duration::from_secs(5)).is_some(),
        "B2 stdout must emit [INFO] [TCP] after PATCH to info"
    );

    // Phase B3: PATCH -> silent
    let (c, _) = http_req(
        api,
        "PATCH",
        "/configs",
        Some(secret),
        Some(r#"{"log-level":"silent"}"#),
    );
    assert_eq!(c, 204);
    let (_, body) = http_req(api, "GET", "/configs", Some(secret), None);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["log-level"],
        "silent"
    );
    // Drain any buffered lines from B2 before B3 connection.
    let _ = collect_remaining(&out_rx, Duration::from_millis(100));
    proxy_http_get(mixed, origin.port, "b3");
    assert!(
        ws.wait_json_containing("[TCP]", Duration::from_secs(5))
            .is_some(),
        "persistent WS must still receive B3 frame"
    );
    let b3_out = collect_remaining(&out_rx, Duration::from_millis(300));
    assert!(
        b3_out.is_empty(),
        "B3 stdout must stay empty after PATCH to silent, got: {b3_out:?}"
    );

    send_sig(&core.0, libc::SIGTERM);
    assert!(core.0.wait().unwrap().success());
    let stderr = collect_remaining(&err_rx, Duration::from_millis(200));
    assert!(
        stderr.is_empty(),
        "PATCH flow stderr must be empty, got: {stderr:?}"
    );
}
