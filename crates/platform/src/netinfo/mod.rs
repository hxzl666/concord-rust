mod resolv;
mod select;
mod tables;
mod watch;

#[cfg(unix)]
mod ifaces;
#[cfg(target_os = "macos")]
mod route_macos;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod route_proc;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod sockaddr;
#[cfg(windows)]
mod win;

use std::net::{IpAddr, SocketAddr};

use crate::InterfaceInfo;

pub use resolv::parse_resolv_conf;
pub use tables::{Cache, Tables};

/// Every address on the host's interfaces, as Go's `net.InterfaceAddrs`.
#[cfg(unix)]
pub fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    ifaces::walk(|_, _, addr, _| out.push(addr));
    out
}

#[cfg(windows)]
pub fn interface_addrs() -> Vec<IpAddr> {
    win::local_addrs()
}

#[cfg(unix)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    ifaces::by_name(name)
}

#[cfg(windows)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    win::adapters()
        .into_iter()
        .map(|adapter| adapter.info)
        .find(|info| info.name.as_ref() == name)
}

#[cfg(unix)]
pub fn system_dns() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn system_dns() -> Vec<SocketAddr> {
    win::system_dns()
}

/// A DHCP-learned resolver file for `interface`, or the shared ones netifd, systemd-resolved
/// and NetworkManager write. The `/etc/resolv.conf` stub is deliberately not read.
#[cfg(any(unix, test))]
fn dhcp_resolv_paths(interface: &str) -> Vec<String> {
    let mut paths = Vec::with_capacity(4);
    if safe_interface(interface) {
        paths.push(format!("/tmp/resolv.conf.d/resolv.conf.{interface}"));
    }
    paths.push("/tmp/resolv.conf.d/resolv.conf.auto".to_string());
    paths.push("/run/systemd/resolve/resolv.conf".to_string());
    paths.push("/run/NetworkManager/resolv.conf".to_string());
    paths
}

#[cfg(any(unix, test))]
fn safe_interface(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
        && name != "."
}

#[cfg(any(unix, test))]
fn is_usable_dhcp_ip(ip: IpAddr) -> bool {
    let ip = concord_common::addr::unmap(ip);
    !ip.is_loopback() && !ip.is_unspecified()
}

#[cfg(any(unix, test))]
fn pick_dhcp_dns(paths: &[String], read: impl Fn(&str) -> Option<String>) -> Vec<SocketAddr> {
    for path in paths {
        let Some(text) = read(path) else {
            continue;
        };
        let servers: Vec<SocketAddr> = parse_resolv_conf(&text)
            .into_iter()
            .filter(|addr| is_usable_dhcp_ip(addr.ip()))
            .collect();
        if !servers.is_empty() {
            return servers;
        }
    }
    Vec::new()
}

/// DNS servers the OS learned over DHCP for `interface`, or from the shared DHCP resolver
/// files when the per-interface one names only a loopback stub or is missing.
#[cfg(unix)]
pub fn dhcp_dns(interface: &str) -> Vec<SocketAddr> {
    pick_dhcp_dns(&dhcp_resolv_paths(interface), |path| {
        std::fs::read_to_string(path).ok()
    })
}

#[cfg(windows)]
pub fn dhcp_dns(_interface: &str) -> Vec<SocketAddr> {
    Vec::new()
}

#[cfg(not(any(unix, windows)))]
pub fn dhcp_dns(_interface: &str) -> Vec<SocketAddr> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    let name = route_proc::default_interface_name(excluded)?;
    ifaces::by_name(&name)
}

#[cfg(target_os = "macos")]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    route_macos::default_interface(excluded)
}

#[cfg(windows)]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    win::default_interface(excluded)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn default_interface(_excluded: &[String]) -> Option<InterfaceInfo> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_dns_reads_the_first_file_with_a_non_loopback_server() {
        let paths = dhcp_resolv_paths("wan");
        assert_eq!(
            paths.first().map(String::as_str),
            Some("/tmp/resolv.conf.d/resolv.conf.wan")
        );
        let text = std::collections::HashMap::from([
            (paths[0].clone(), "nameserver 127.0.0.1\n".to_string()),
            (
                paths[1].clone(),
                "nameserver 192.168.1.1\nnameserver 2001:4860:4860::8888\n".to_string(),
            ),
            (paths[2].clone(), "nameserver 9.9.9.9\n".to_string()),
        ]);
        let servers = pick_dhcp_dns(&paths, |path| text.get(path).cloned());
        assert_eq!(
            servers,
            vec![
                "192.168.1.1:53".parse::<SocketAddr>().unwrap(),
                "[2001:4860:4860::8888]:53".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn dhcp_dns_ignores_unsafe_interface_names() {
        let shared = [
            "/tmp/resolv.conf.d/resolv.conf.auto",
            "/run/systemd/resolve/resolv.conf",
            "/run/NetworkManager/resolv.conf",
        ];
        for name in ["../etc/passwd", "eth0/evil", "", ".", "a..b", "wan\\x"] {
            let paths = dhcp_resolv_paths(name);
            let got: Vec<&str> = paths.iter().map(String::as_str).collect();
            assert_eq!(got, shared, "{name}");
        }
        assert_eq!(
            dhcp_resolv_paths("eth0.2").first().map(String::as_str),
            Some("/tmp/resolv.conf.d/resolv.conf.eth0.2")
        );
        assert_eq!(
            dhcp_resolv_paths("br-lan").first().map(String::as_str),
            Some("/tmp/resolv.conf.d/resolv.conf.br-lan")
        );
    }

    #[test]
    fn dhcp_dns_skips_loopback_only_files_and_missing_files() {
        let paths = dhcp_resolv_paths("wan");
        let text = std::collections::HashMap::from([
            (
                paths[0].clone(),
                "nameserver 127.0.0.1\nnameserver ::1\n".to_string(),
            ),
            (paths[3].clone(), "nameserver 8.8.8.8\n".to_string()),
        ]);
        assert_eq!(
            pick_dhcp_dns(&paths, |path| text.get(path).cloned()),
            vec!["8.8.8.8:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn dhcp_dns_is_empty_when_no_file_has_a_server() {
        let paths = dhcp_resolv_paths("wan");
        assert!(pick_dhcp_dns(&paths, |_| None).is_empty());
        assert!(pick_dhcp_dns(&paths, |_| Some("nameserver 127.0.0.1\n".to_string())).is_empty());
    }

    #[test]
    fn dhcp_dns_skips_unspecified_and_mapped_loopback_servers() {
        let paths = dhcp_resolv_paths("wan");
        let text = std::collections::HashMap::from([
            (
                paths[0].clone(),
                "nameserver 0.0.0.0\nnameserver ::\nnameserver ::ffff:127.0.0.1\nnameserver ::ffff:0.0.0.0\n"
                    .to_string(),
            ),
            (
                paths[1].clone(),
                "nameserver 0.0.0.0\nnameserver ::ffff:127.0.0.1\nnameserver 1.1.1.1\n".to_string(),
            ),
        ]);
        assert_eq!(
            pick_dhcp_dns(&paths, |path| text.get(path).cloned()),
            vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );
    }
}
