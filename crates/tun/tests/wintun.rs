#![cfg(windows)]

use std::future::poll_fn;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::thread::ThreadId;
use std::time::Duration;

use concord_common::sync::lock;
use concord_tun::{Prefix, TunDevice, TunOptions};
use tokio::time::timeout;

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn the_compiled_in_wintun_creates_a_device_twice() {
    let options = TunOptions {
        device: Some("concord-wintun-probe".to_owned()),
        inet4_address: Prefix::new([198, 18, 255, 1].into(), 30)
            .into_iter()
            .collect(),
        ..TunOptions::default()
    };
    for _ in 0..2 {
        let device = TunDevice::create(&options).unwrap();
        assert_eq!(device.name(), "concord-wintun-probe");
    }
}

/// The adapter's IPv4 addresses as `address/length`, one per line.
fn ipv4_on(alias: &str) -> String {
    let script = format!(
        "Get-NetIPAddress -InterfaceAlias '{alias}' -AddressFamily IPv4 | \
         ForEach-Object {{ \"$($_.IPAddress)/$($_.PrefixLength)\" }}"
    );
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout).into_owned()
}

fn has_every_prefix(name: &str, list: &[([u8; 4], u8)]) {
    let options = TunOptions {
        device: Some(name.to_owned()),
        inet4_address: list
            .iter()
            .filter_map(|(addr, len)| Prefix::new((*addr).into(), *len))
            .collect(),
        ..TunOptions::default()
    };
    let device = TunDevice::create(&options).unwrap();
    let shown = ipv4_on(device.name());
    for (addr, len) in list {
        let [a, b, c, d] = addr;
        let expected = format!("{a}.{b}.{c}.{d}/{len}");
        assert!(
            shown.lines().any(|line| line.trim() == expected),
            "{expected} is not on {name}: {shown}"
        );
    }
}

/// The adapter's MTU in one family, empty when it has no interface of that family.
fn mtu_on(alias: &str, family: &str) -> String {
    let script =
        format!("(Get-NetIPInterface -InterfaceAlias '{alias}' -AddressFamily {family}).NlMtu");
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout).trim().to_owned()
}

fn with_mtu_1400(name: &str, v4: [u8; 4], v6: Option<&str>) -> TunDevice {
    let options = TunOptions {
        device: Some(name.to_owned()),
        mtu: 1400,
        inet4_address: Prefix::new(v4.into(), 30).into_iter().collect(),
        inet6_address: v6.and_then(Prefix::parse).into_iter().collect(),
        ..TunOptions::default()
    };
    TunDevice::create(&options).unwrap()
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_device_without_an_ipv6_address_leaves_the_ipv6_mtu_alone() {
    let device = with_mtu_1400("concord-wintun-mtu4", [198, 18, 251, 1], None);
    assert_eq!(mtu_on(device.name(), "IPv4"), "1400");
    assert_ne!(mtu_on(device.name(), "IPv6"), "1400");
}

#[tokio::test]
#[ignore = "needs administrator rights, IPv6 enabled, and creates a wintun adapter"]
async fn a_device_with_an_ipv6_address_sets_both_mtus() {
    let device = with_mtu_1400(
        "concord-wintun-mtu6",
        [198, 18, 250, 1],
        Some("fdfe:dcba:9877::1/126"),
    );
    assert_eq!(mtu_on(device.name(), "IPv4"), "1400");
    assert_eq!(mtu_on(device.name(), "IPv6"), "1400");
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_single_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix("concord-wintun-one", &[([198, 18, 254, 1], 30)]);
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn every_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix(
        "concord-wintun-two",
        &[([198, 18, 253, 1], 30), ([198, 18, 252, 1], 30)],
    );
}

const LIMIT: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(500);
const PROBE: &[u8] = b"concord-wintun-read-probe";

#[cfg(target_arch = "x86_64")]
const DLL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wintun/amd64/wintun.dll"
);
#[cfg(target_arch = "aarch64")]
const DLL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/wintun/arm64/wintun.dll"
);

/// The tun-rs device itself, which `TunDevice` does not hand out: `198.18.<net>.1/30`.
fn reading_device(name: &str, net: u8) -> tun_rs::AsyncDevice {
    tun_rs::DeviceBuilder::new()
        .name(name)
        .wintun_file(DLL.to_owned())
        .ipv4(Ipv4Addr::new(198, 18, net, 1), 30, None)
        .build_async()
        .unwrap()
}

/// Reads until the probe datagram, skipping what Windows sends on a new adapter.
async fn read_probe(device: &tun_rs::AsyncDevice) {
    let mut buf = vec![0; 65_536];
    loop {
        let len = poll_fn(|cx| device.poll_recv(cx, &mut buf)).await.unwrap();
        if buf[..len].ends_with(PROBE) {
            return;
        }
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "the probe has to enter the TUN, which a protected socket would not"
)]
async fn send_probes(net: u8) {
    loop {
        tokio::time::sleep(SETTLE / 5).await;
        // The address cannot be bound until Windows has finished adding it.
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::new(198, 18, net, 1), 0)) {
            let _ = socket.send_to(PROBE, (Ipv4Addr::new(198, 18, net, 2), 9));
        }
    }
}

async fn probe_arrives(device: &tun_rs::AsyncDevice, net: u8) {
    timeout(LIMIT, async {
        tokio::select! {
            () = read_probe(device) => {}
            () = send_probes(net) => {}
        }
    })
    .await
    .expect("the probe never reached the device");
}

async fn read_error(device: Arc<tun_rs::AsyncDevice>) -> std::io::Error {
    let mut buf = vec![0; 65_536];
    loop {
        if let Err(err) = poll_fn(|cx| device.poll_recv(cx, &mut buf)).await {
            return err;
        }
    }
}

struct Record {
    inner: Waker,
    threads: Arc<Mutex<Vec<ThreadId>>>,
}

impl Wake for Record {
    fn wake(self: Arc<Self>) {
        lock(&self.threads).push(std::thread::current().id());
        self.inner.wake_by_ref();
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_waiting_read_is_woken_by_the_runtime_thread() {
    let device = reading_device("concord-wintun-wake", 249);
    let threads = Arc::new(Mutex::new(Vec::new()));
    let mut buf = vec![0; 65_536];
    let read = poll_fn(|cx| {
        let waker = Waker::from(Arc::new(Record {
            inner: cx.waker().clone(),
            threads: Arc::clone(&threads),
        }));
        let mut cx = Context::from_waker(&waker);
        loop {
            let len = ready!(device.poll_recv(&mut cx, &mut buf)).unwrap();
            if buf[..len].ends_with(PROBE) {
                return Poll::Ready(());
            }
        }
    });
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            () = read => {}
            () = send_probes(249) => {}
        }
    })
    .await
    .expect("the probe never reached the device");
    let threads = lock(&threads);
    assert!(!threads.is_empty(), "the read never had to wait");
    let runtime = std::thread::current().id();
    assert!(
        threads.iter().all(|thread| *thread == runtime),
        "another thread waited for the read: {threads:?}, the runtime is {runtime:?}"
    );
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_cancelled_read_leaves_the_device_readable() {
    let device = reading_device("concord-wintun-cancel", 246);
    let mut buf = vec![0; 65_536];
    for _ in 0..3 {
        let _ = timeout(SETTLE / 5, poll_fn(|cx| device.poll_recv(cx, &mut buf))).await;
    }
    probe_arrives(&device, 246).await;
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn disabling_the_device_ends_a_waiting_read() {
    let device = Arc::new(reading_device("concord-wintun-stop", 248));
    let reader = tokio::spawn(read_error(Arc::clone(&device)));
    tokio::time::sleep(SETTLE * 4).await;
    assert!(!reader.is_finished());
    device.enabled(false).unwrap();
    timeout(LIMIT, reader)
        .await
        .expect("the read outlived the session")
        .unwrap();
    device.enabled(true).unwrap();
    probe_arrives(&device, 248).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs administrator rights and removes a wintun adapter"]
async fn removing_the_adapter_ends_a_waiting_read() {
    let name = "concord-wintun-gone";
    let device = Arc::new(reading_device(name, 247));
    let reader = tokio::spawn(read_error(Arc::clone(&device)));
    tokio::time::sleep(SETTLE * 4).await;
    assert!(!reader.is_finished());
    let script = format!("pnputil /remove-device (Get-NetAdapter -Name '{name}').PnPDeviceID");
    let removed = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stdout)
    );
    let err = timeout(LIMIT, reader)
        .await
        .expect("the read outlived the adapter")
        .unwrap();
    println!("the read ended with: {err}");
}
