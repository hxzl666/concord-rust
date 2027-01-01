#![allow(
    clippy::disallowed_methods,
    reason = "integration tests spawn the concord binary and connect to its HTTP controller"
)]

#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::path::Path;
use std::process::Command;
#[cfg(unix)]
use std::process::{Child, Stdio};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::{Duration, Instant};

use base64::Engine as _;
#[cfg(unix)]
use concord_test_support::port_to_bind_later;

const BINARY: &str = env!("CARGO_BIN_EXE_concord");

#[cfg(unix)]
struct Reaped(Child);

#[cfg(unix)]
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

#[cfg(unix)]
fn stdout_lines(child: &mut Child) -> mpsc::Receiver<String> {
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    rx
}

#[cfg(unix)]
fn stderr_of(child: &mut Child) -> String {
    let mut text = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut text);
    }
    text
}

#[cfg(unix)]
fn wait_for_log(lines: &mpsc::Receiver<String>, needle: &str, within: Duration) -> Option<String> {
    let deadline = Instant::now() + within;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match lines.recv_timeout(left) {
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

#[cfg(unix)]
fn wait_tcp(port: u16, within: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[cfg(unix)]
fn http_get(port: u16, path: &str, secret: Option<&str>) -> Option<(u16, String)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let auth = secret
        .map(|s| format!("Authorization: Bearer {s}\r\n"))
        .unwrap_or_default();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).ok()?;
    let code: u16 = reply.get(9..12)?.parse().ok()?;
    Some((code, reply))
}

#[cfg(unix)]
fn send_sig(child: &Child, sig: i32) {
    #[allow(
        unsafe_code,
        reason = "sending a test signal to a child process we spawned"
    )]
    // SAFETY: child is a process this test spawned; kill only signals it.
    unsafe {
        libc::kill(child.id() as libc::pid_t, sig);
    }
}

#[test]
fn v6_check_mode_mihomo_forms_base64_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let good = tmp.path().join("good.yaml");
    let bad = tmp.path().join("bad.yaml");
    let home_cfg = home.join("config.yaml");
    let good_yaml = "mode: rule\nrules:\n  - MATCH,DIRECT\n";
    std::fs::write(&good, good_yaml).unwrap();
    std::fs::write(&home_cfg, good_yaml).unwrap();
    std::fs::write(&bad, "mode: [\n").unwrap();

    let h = home.to_str().unwrap();
    let g = good.to_str().unwrap();
    let b = bad.to_str().unwrap();

    // 1. Standard Mihomo -t -d -f
    let out = clean_cmd().args(["-t", "-d", h, "-f", g]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains(&format!("configuration file {g} test is successful"))
    );

    // 2. Reordered -d -f -t
    let out = clean_cmd().args(["-d", h, "-f", g, "-t"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains(&format!("configuration file {g} test is successful"))
    );

    // 3. Equals & Go bool syntax
    let out = clean_cmd()
        .args([&format!("-d={h}"), &format!("-f={g}"), "-t=true"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    // 4. Default <home>/config.yaml when only -d is given
    let out = clean_cmd().args(["-t", "-d", h]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains(&format!(
        "configuration file {} test is successful",
        home_cfg.display()
    )));

    // 5. -m emits [WARNING] -m: and still exits 0
    let out = clean_cmd()
        .args(["-t", "-d", h, "-f", g, "-m"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[WARNING] -m:"), "stdout={stdout}");
    assert!(stdout.contains("test is successful"), "stdout={stdout}");

    // 6. -ext-ctl, -ext-ui, -secret accepted cleanly and secret never echoed
    let out = clean_cmd()
        .args([
            "-t",
            "-d",
            h,
            "-f",
            g,
            "-ext-ctl",
            "127.0.0.1:9090",
            "-ext-ui",
            h,
            "-secret",
            "super-secret-value-xyz",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("super-secret-value-xyz"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("super-secret-value-xyz"));

    // 7. -ext-ctl-unix is implemented: check mode takes it without a warning;
    // the Windows-only -ext-ctl-pipe still warns there.
    let out = clean_cmd()
        .args(["-t", "-f", g, "-ext-ctl-unix", "/tmp/c.sock"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("[WARNING] -ext-ctl-unix:"));
    let out = clean_cmd()
        .args(["-t", "-f", g, "-ext-ctl-pipe", r"\\.\pipe\clash"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("[WARNING] -ext-ctl-pipe:"));

    // 8. Base64 inline valid and invalid
    let b64 = base64::engine::general_purpose::STANDARD.encode(good_yaml);
    let out = clean_cmd().args(["-t", "-config", &b64]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("configuration file <inline> test is successful")
    );

    let out = clean_cmd()
        .args(["-t", "-config", "!!!not-base64!!!"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("configuration file <inline> test failed:")
    );

    // 9. Bad YAML fails with exit 1
    let out = clean_cmd().args(["-t", "-f", b]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("configuration file {b} test failed:"))
    );

    // 10. Env CLASH_HOME_DIR works with -t
    let out = clean_cmd()
        .env("CLASH_HOME_DIR", h)
        .args(["-t"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    // 11. Go-style error messages; legacy string completely gone
    let out = clean_cmd().args(["-t", "-z"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("flag provided but not defined: -z"),
        "{stderr}"
    );
    assert!(!stderr.contains("an argument -t does not take"), "{stderr}");

    let out = clean_cmd().args(["-t", "-f"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("flag needs an argument: -f"));

    let out = clean_cmd().args(["-t=maybe"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("invalid boolean value \"maybe\" for -t: parse error")
    );
}

#[test]
#[allow(
    deprecated,
    reason = "encrypting test YAML to X25519 uses age's deprecated x25519 API"
)]
fn v6_age_secret_key_check_mode() {
    use age::secrecy::ExposeSecret;
    use age::x25519;

    let tmp = tempfile::tempdir().unwrap();
    let identity = x25519::Identity::generate();
    let secret = identity.to_string();
    let key = secret.expose_secret().to_owned();
    let armored = age::encrypt_and_armor(
        &identity.to_public(),
        b"mode: rule\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let enc_file = tmp.path().join("enc.yaml");
    std::fs::write(&enc_file, armored.as_bytes()).unwrap();
    let enc = enc_file.to_str().unwrap();

    // Valid key decrypts and passes
    let out = clean_cmd()
        .args(["-t", "-f", enc, "-age-secret-key", &key])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("test is successful"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&key));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&key));

    // Wrong key fails without echoing key
    let wrong = x25519::Identity::generate().to_string();
    let wrong_key = wrong.expose_secret().to_owned();
    let out = clean_cmd()
        .args(["-t", "-f", enc, "-age-secret-key", &wrong_key])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&wrong_key));

    // Missing key fails
    let out = clean_cmd().args(["-t", "-f", enc]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn v6_version_help_and_unsupported_transports_in_run_mode() {
    let out = clean_cmd().args(["-v"]).output().unwrap();
    assert!(out.status.success());
    let ver = String::from_utf8_lossy(&out.stdout);
    assert!(
        ver.starts_with("Mihomo Meta v1.19.0-concord-0.2.2 "),
        "{ver}"
    );
    assert_eq!(ver.split_whitespace().nth(2), Some("v1.19.0-concord-0.2.2"));

    let out = clean_cmd()
        .env("CONCORD_FAKE_VERSION", "v1.20.0-test")
        .args(["--version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .nth(2),
        Some("v1.20.0-test")
    );

    let out = clean_cmd().args(["-h"]).output().unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "-d", "-f", "-config", "-ext-ctl", "-ext-ui", "-secret", "-m", "-t", "-v",
    ] {
        assert!(help.contains(flag), "help missing {flag}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let h = tmp.path().to_str().unwrap();
    for (flag, val) in [("-ext-ctl-pipe", r"\\.\pipe\clash")] {
        let out = clean_cmd().args(["-d", h, flag, val]).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("[ERROR]"), "{stderr}");
        assert!(stderr.contains(flag), "{stderr}");
        assert!(stderr.contains("not supported"), "{stderr}");
    }
}

#[cfg(unix)]
#[test]
fn v6_mihomo_run_overrides_inline_base64_and_env_precedence() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let ui_dir = home.join("custom-ui");
    std::fs::create_dir_all(&ui_dir).unwrap();
    std::fs::write(ui_dir.join("index.html"), "<html>v6-cli-ui</html>").unwrap();

    let yaml_port = port_to_bind_later();
    let override_port = port_to_bind_later();
    let mixed_port = port_to_bind_later();
    let cfg = tmp.path().join("profile.yaml");
    std::fs::write(
        &cfg,
        format!(
            "mixed-port: {mixed_port}\nexternal-controller: 127.0.0.1:{yaml_port}\n\
             secret: yaml-old\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();

    // Launch in Mihomo form (no `run` subcommand) with -ext-ctl, -secret, -ext-ui, -m.
    let mut child = Reaped(
        clean_cmd()
            .args([
                "-d",
                home.to_str().unwrap(),
                "-f",
                cfg.to_str().unwrap(),
                "-ext-ctl",
                &format!("127.0.0.1:{override_port}"),
                "-secret",
                "cli-sec-v6",
                "-ext-ui",
                ui_dir.to_str().unwrap(),
                "-m",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let lines = stdout_lines(&mut child.0);
    let started = wait_for_log(&lines, "[INFO] started", Duration::from_secs(20))
        .expect("core did not log [INFO] started");
    assert!(started.contains("[INFO] started"), "{started}");
    assert!(wait_tcp(override_port, Duration::from_secs(10)));

    // Old YAML secret / missing secret rejected (401); overridden secret accepted (200).
    assert_eq!(
        http_get(override_port, "/version", None).map(|r| r.0),
        Some(401)
    );
    assert_eq!(
        http_get(override_port, "/version", Some("yaml-old")).map(|r| r.0),
        Some(401)
    );
    let (code, body) = http_get(override_port, "/version", Some("cli-sec-v6")).unwrap();
    assert_eq!(code, 200);
    assert!(body.contains("\"meta\":true"), "{body}");

    // Overridden external-ui serves custom index.html.
    let (code, ui_body) = http_get(override_port, "/ui/", None).unwrap();
    assert_eq!(code, 200);
    assert!(ui_body.contains("v6-cli-ui"), "{ui_body}");

    // SIGHUP reloads YAML while keeping CLI controller overrides intact.
    send_sig(&child.0, libc::SIGHUP);
    assert!(
        wait_for_log(
            &lines,
            "[INFO] reloaded the config",
            Duration::from_secs(10)
        )
        .is_some()
    );
    assert_eq!(
        http_get(override_port, "/version", Some("cli-sec-v6")).map(|r| r.0),
        Some(200)
    );

    // Clean SIGTERM exit 0 and empty stderr.
    send_sig(&child.0, libc::SIGTERM);
    let status = child.0.wait().unwrap();
    let stderr = stderr_of(&mut child.0);
    assert!(
        status.success(),
        "SIGTERM exit status: {status:?}, stderr: {stderr}"
    );
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");

    // Inline base64 run never creates or overwrites <home>/config.yaml.
    let home2 = tmp.path().join("home-inline");
    std::fs::create_dir_all(&home2).unwrap();
    let sentinel = home2.join("config.yaml");
    std::fs::write(&sentinel, "# untouched\n").unwrap();
    let inline_port = port_to_bind_later();
    let inline_yaml = format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:{inline_port}\nrules:\n  - MATCH,DIRECT\n"
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(inline_yaml);
    let mut inline_child = Reaped(
        clean_cmd()
            .args(["-d", home2.to_str().unwrap(), "-config", &b64])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let lines2 = stdout_lines(&mut inline_child.0);
    assert!(wait_for_log(&lines2, "[INFO] started", Duration::from_secs(20)).is_some());
    assert!(wait_tcp(inline_port, Duration::from_secs(10)));
    assert_eq!(
        http_get(inline_port, "/version", None).map(|r| r.0),
        Some(200)
    );
    send_sig(&inline_child.0, libc::SIGTERM);
    assert!(inline_child.0.wait().unwrap().success());
    let stderr2 = stderr_of(&mut inline_child.0);
    assert!(stderr2.is_empty(), "unexpected stderr2: {stderr2}");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "# untouched\n");

    // Env defaults + CLI flag precedence: CLI -ext-ctl wins over CLASH_OVERRIDE_EXTERNAL_CONTROLLER.
    let env_port = port_to_bind_later();
    let cli_port = port_to_bind_later();
    let cfg_env = tmp.path().join("env.yaml");
    std::fs::write(&cfg_env, "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let mut env_child = Reaped(
        clean_cmd()
            .env("CLASH_HOME_DIR", home2.to_str().unwrap())
            .env("CLASH_CONFIG_FILE", cfg_env.to_str().unwrap())
            .env(
                "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
                format!("127.0.0.1:{env_port}"),
            )
            .args(["-ext-ctl", &format!("127.0.0.1:{cli_port}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let lines3 = stdout_lines(&mut env_child.0);
    assert!(wait_for_log(&lines3, "[INFO] started", Duration::from_secs(20)).is_some());
    assert!(wait_tcp(cli_port, Duration::from_secs(10)));
    assert_eq!(http_get(cli_port, "/version", None).map(|r| r.0), Some(200));
    assert!(
        http_get(env_port, "/version", None).is_none(),
        "env port should not be bound when CLI -ext-ctl overrode it"
    );
    send_sig(&env_child.0, libc::SIGTERM);
    assert!(env_child.0.wait().unwrap().success());
    let stderr3 = stderr_of(&mut env_child.0);
    assert!(stderr3.is_empty(), "unexpected stderr3: {stderr3}");
    let _ = Path::new(&sentinel);
}
