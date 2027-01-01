use serde_json::Value;

use crate::Map;
use crate::error::Result;
use crate::keys::{self, Tier};
use crate::lenient::Fields;
use crate::net::{IpCidr, parse_cidr};
use crate::raw::{RawConfig, asks_for_something};
use crate::report::{Cause, IGNORED, Kind, LoadReport, Notice};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
    pub inet4_address: Vec<IpCidr>,
    pub inet6_address: Vec<IpCidr>,
    pub route_address: Vec<IpCidr>,
    pub route_exclude_address: Vec<IpCidr>,
    pub strict_route: bool,
    pub mtu: u32,
    pub congestion_controller: String,
    pub udp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    /// `None` when the profile does not say.
    pub gso: Option<bool>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub exclude_uid: Vec<u32>,
    pub exclude_src_port: Vec<u16>,
    pub exclude_dst_port: Vec<u16>,
}

fn cidrs(f: &mut Fields<'_>, key: &str) -> Result<Vec<IpCidr>> {
    f.strings(key)?
        .iter()
        .enumerate()
        .map(|(index, text)| {
            parse_cidr(text).map_err(|err| err.prefixed(&format!("tun.{key}[{index}]: ")))
        })
        .collect()
}

/// mihomo still appends the old per-family keys to the merged lists (`listener/sing_tun/server.go`).
fn routes(f: &mut Fields<'_>, key: &str, inet4: &str, inet6: &str) -> Result<Vec<IpCidr>> {
    let mut out = cidrs(f, key)?;
    out.extend(cidrs(f, inet4)?);
    out.extend(cidrs(f, inet6)?);
    Ok(out)
}

fn addresses(f: &mut Fields<'_>, key: &str, v6: bool) -> Result<Vec<IpCidr>> {
    let out = cidrs(f, key)?;
    if out.iter().any(|cidr| cidr.addr.is_ipv6() != v6) {
        return Err(crate::error::ConfigError::new(format!(
            "tun.{key}: address family does not match the key"
        )));
    }
    Ok(out)
}

fn narrow<T: TryFrom<i128>>(values: Vec<i128>) -> Vec<T> {
    values
        .into_iter()
        .filter_map(|n| T::try_from(n).ok())
        .collect()
}

pub(crate) fn load(raw: &RawConfig, report: &mut LoadReport) -> Result<TunConfig> {
    let tun = TunConfig::from_map(&raw.tun)?;
    for (key, value) in &raw.tun {
        if keys::TUN.of(key) == Some(Tier::T2) && asks_for_something(value) {
            report.add(ignored(key, value, &tun, raw));
        }
    }
    Ok(tun)
}

/// mihomo decodes the lists before it decides whether to apply them.
fn ignored(key: &str, value: &Value, tun: &TunConfig, raw: &RawConfig) -> Notice {
    let info = Kind::Info("unsupported_key");
    let address = (Kind::Warn(Cause::TunAddress), IGNORED);
    let capture = (Kind::Warn(Cause::TunCapture), IGNORED);
    let invalid = (
        Kind::Warn(Cause::TunInvalid),
        "mihomo rejects this value and this core ignores it",
    );
    let redirect = tun.auto_route && raw.tun.get("auto-redirect") == Some(&Value::Bool(true));
    let list = |valid: fn(&Value) -> bool| value.as_array().is_some_and(|v| v.iter().all(valid));
    let (kind, text) = match key {
        // These move what the TUN captures too, but there the host picks the apps.
        "include-package" | "exclude-package" | "include-android-user" => (
            info,
            "key is not supported by this core and is ignored, so the TUN captures other apps than the profile says; an app that embeds the core picks the apps itself",
        ),
        "loopback-address" => address,
        "auto-redirect" if !value.is_boolean() => invalid,
        "auto-redirect" if value == &Value::Bool(true) => (
            Kind::Warn(Cause::TunUnsupported),
            "tun.auto-redirect is not supported by Concord and is ignored; under OpenClash keep tun.auto-route: false and let OpenClash manage firewall rules",
        ),
        "auto-redirect-input-mark"
        | "auto-redirect-output-mark"
        | "auto-redirect-iproute2-fallback-rule-index"
            if redirect =>
        {
            (
                Kind::Warn(Cause::TunCapture),
                "key is not supported by this core and is ignored; custom auto-redirect firewall marks and fallback iproute2 rules are not applied",
            )
        }
        "iproute2-table-index" | "iproute2-rule-index" if tun.auto_route => (
            Kind::Warn(Cause::TunCapture),
            "key is not supported by this core and is ignored; custom iproute2 routing table and policy rule indices are not applied",
        ),
        "endpoint-independent-nat" if !value.is_boolean() => invalid,
        "endpoint-independent-nat" if value == &Value::Bool(true) => (
            Kind::Warn(Cause::TunUnsupported),
            "tun.endpoint-independent-nat is not supported by Concord and is ignored; UDP NAT uses per-flow mapping",
        ),
        "route-address-set"
        | "route-exclude-address-set"
        | "include-mac-address"
        | "exclude-mac-address"
        | "include-uid-range"
        | "exclude-uid-range"
        | "exclude-src-port-range"
        | "exclude-dst-port-range" => {
            if !list(Value::is_string) {
                invalid
            } else if matches!(key, "route-address-set" | "route-exclude-address-set") && !redirect
            {
                // mihomo/sing-tun only wires `route-address-set` and `route-exclude-address-set`
                // into nftables when both `auto-route` and `auto-redirect` are enabled; otherwise
                // mihomo ignores them too, so keep them at Info when `!redirect`.
                (info, IGNORED)
            } else {
                capture
            }
        }
        // mihomo then leaves the system's resolver alone (sing-tun `tun.go` `DNSModeOrDefault`);
        // this core takes it over whenever `auto-route` is on.
        "dns-mode" if tun.auto_route && value.as_str() == Some("disabled") => {
            (Kind::Warn(Cause::TunDnsMode), IGNORED)
        }
        _ => (info, IGNORED),
    };
    Notice::ignored_key(kind, format!("tun.{key}"), text)
}

impl TunConfig {
    pub fn from_map(map: &Map) -> Result<TunConfig> {
        let mut f = Fields::new(map, "tun", false);
        Ok(TunConfig {
            enable: f.boolean("enable")?,
            device: f.string("device")?,
            auto_route: f.boolean("auto-route")?,
            auto_detect_interface: f.boolean("auto-detect-interface")?,
            dns_hijack: f.strings("dns-hijack")?,
            inet4_address: addresses(&mut f, "inet4-address", false)?,
            inet6_address: addresses(&mut f, "inet6-address", true)?,
            route_address: routes(
                &mut f,
                "route-address",
                "inet4-route-address",
                "inet6-route-address",
            )?,
            route_exclude_address: routes(
                &mut f,
                "route-exclude-address",
                "inet4-route-exclude-address",
                "inet6-route-exclude-address",
            )?,
            strict_route: f.boolean("strict-route")?,
            mtu: f.u32("mtu")?,
            congestion_controller: f.string("congestion-controller")?,
            udp_timeout: f.i64("udp-timeout")?,
            disable_icmp_forwarding: f.boolean("disable-icmp-forwarding")?,
            gso: f.opt_bool("gso")?,
            include_interface: f.strings("include-interface")?,
            exclude_interface: f.strings("exclude-interface")?,
            include_uid: narrow(f.ints("include-uid", 0, i128::from(u32::MAX))?),
            exclude_uid: narrow(f.ints("exclude-uid", 0, i128::from(u32::MAX))?),
            exclude_src_port: narrow(f.ints("exclude-src-port", 0, i128::from(u16::MAX))?),
            exclude_dst_port: narrow(f.ints("exclude-dst-port", 0, i128::from(u16::MAX))?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tun_defaults;
    use crate::report::{Level, Platform, Warning};
    use serde_json::json;

    fn tun_warnings(yaml: &str, platform: Platform) -> Vec<Warning> {
        let raw = crate::raw::parse_raw_str(yaml).unwrap();
        let mut report = LoadReport::default();
        load(&raw, &mut report).unwrap();
        report.read(platform)
    }

    #[test]
    fn the_defaults_route_and_hijack_dns() {
        let tun = TunConfig::from_map(&tun_defaults()).unwrap();
        assert!(!tun.enable && tun.auto_route && tun.auto_detect_interface);
        assert_eq!(tun.dns_hijack, ["0.0.0.0:53"]);
    }

    #[test]
    fn route_lists_are_validated() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8", "::/0"]));
        map.insert("exclude-dst-port".into(), json!([53, "853"]));
        map.insert("mtu".into(), json!(1500));
        let tun = TunConfig::from_map(&map).unwrap();
        assert_eq!(tun.route_address.len(), 2);
        assert_eq!(tun.exclude_dst_port, [53, 853]);
        assert_eq!(tun.mtu, 1500);
        map.insert("route-address".into(), json!(["10.0.0.0"]));
        assert!(TunConfig::from_map(&map).is_err());
    }

    #[test]
    fn the_old_per_family_route_keys_add_to_the_merged_lists() {
        let mut map = tun_defaults();
        map.insert("route-address".into(), json!(["10.0.0.0/8"]));
        map.insert("inet4-route-address".into(), json!(["0.0.0.0/1"]));
        map.insert("inet6-route-address".into(), json!(["::/1"]));
        map.insert(
            "inet4-route-exclude-address".into(),
            json!(["192.168.0.0/16"]),
        );
        let tun = TunConfig::from_map(&map).unwrap();
        let text = |list: &[IpCidr]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            text(&tun.route_address),
            ["10.0.0.0/8", "0.0.0.0/1", "::/1"]
        );
        assert_eq!(text(&tun.route_exclude_address), ["192.168.0.0/16"]);
    }

    #[test]
    fn route_address_sets_warn_only_when_auto_route_and_auto_redirect_are_enabled() {
        let active = tun_warnings(
            "tun:\n  enable: true\n  auto-route: true\n  auto-redirect: true\n  route-address-set: [cn]\n  route-exclude-address-set: [private]\n",
            Platform::Linux,
        );
        for path in ["tun.route-address-set", "tun.route-exclude-address-set"] {
            let notice = active
                .iter()
                .find(|w| w.path() == path)
                .unwrap_or_else(|| panic!("missing notice for {path}: {active:?}"));
            assert_eq!(notice.level(), Level::Warning, "{notice:?}");
            assert_eq!(notice.code(), "unsupported_key");
            assert!(
                notice.message().contains("captures other traffic"),
                "{notice:?}"
            );
        }

        for yaml in [
            "tun:\n  enable: true\n  auto-route: true\n  auto-redirect: false\n  route-address-set: [cn]\n  route-exclude-address-set: [private]\n",
            "tun:\n  enable: true\n  auto-route: false\n  auto-redirect: true\n  route-address-set: [cn]\n  route-exclude-address-set: [private]\n",
            "tun:\n  enable: true\n  auto-route: false\n  route-address-set: [cn]\n  route-exclude-address-set: [private]\n",
        ] {
            let reported = tun_warnings(yaml, Platform::Linux);
            for path in ["tun.route-address-set", "tun.route-exclude-address-set"] {
                let notice = reported
                    .iter()
                    .find(|w| w.path() == path)
                    .unwrap_or_else(|| panic!("missing notice for {path}: {reported:?}"));
                assert_eq!(notice.level(), Level::Info, "{yaml}\n{notice:?}");
                assert_eq!(notice.code(), "unsupported_key");
            }
        }
    }

    #[test]
    fn redirect_marks_and_iproute2_indices_warn_when_active() {
        let redirect_keys = [
            "tun.auto-redirect-input-mark",
            "tun.auto-redirect-output-mark",
            "tun.auto-redirect-iproute2-fallback-rule-index",
        ];
        let iproute2_keys = ["tun.iproute2-table-index", "tun.iproute2-rule-index"];

        let all_active = tun_warnings(
            "tun:\n  enable: true\n  auto-route: true\n  auto-redirect: true\n  auto-redirect-input-mark: 8227\n  auto-redirect-output-mark: 8228\n  auto-redirect-iproute2-fallback-rule-index: 9001\n  iproute2-table-index: 2022\n  iproute2-rule-index: 9000\n",
            Platform::Linux,
        );
        for path in redirect_keys.into_iter().chain(iproute2_keys) {
            let notice = all_active
                .iter()
                .find(|w| w.path() == path)
                .unwrap_or_else(|| panic!("missing notice for {path}: {all_active:?}"));
            assert_eq!(notice.level(), Level::Warning, "{notice:?}");
            assert_eq!(notice.code(), "unsupported_key");
            assert!(
                notice.message().contains("captures other traffic"),
                "{notice:?}"
            );
        }

        let auto_route_only = tun_warnings(
            "tun:\n  enable: true\n  auto-route: true\n  auto-redirect: false\n  auto-redirect-input-mark: 8227\n  auto-redirect-output-mark: 8228\n  auto-redirect-iproute2-fallback-rule-index: 9001\n  iproute2-table-index: 2022\n  iproute2-rule-index: 9000\n",
            Platform::Linux,
        );
        for path in iproute2_keys {
            let notice = auto_route_only
                .iter()
                .find(|w| w.path() == path)
                .unwrap_or_else(|| panic!("missing notice for {path}: {auto_route_only:?}"));
            assert_eq!(notice.level(), Level::Warning, "{notice:?}");
            assert_eq!(notice.code(), "unsupported_key");
            assert!(notice.message().contains("iproute2"), "{notice:?}");
        }
        for path in redirect_keys {
            let notice = auto_route_only
                .iter()
                .find(|w| w.path() == path)
                .unwrap_or_else(|| panic!("missing notice for {path}: {auto_route_only:?}"));
            assert_eq!(notice.level(), Level::Info, "{notice:?}");
            assert_eq!(notice.code(), "unsupported_key");
        }

        let inactive = tun_warnings(
            "tun:\n  enable: true\n  auto-route: false\n  auto-redirect: true\n  auto-redirect-input-mark: 8227\n  auto-redirect-output-mark: 8228\n  auto-redirect-iproute2-fallback-rule-index: 9001\n  iproute2-table-index: 2022\n  iproute2-rule-index: 9000\n",
            Platform::Linux,
        );
        for path in redirect_keys.into_iter().chain(iproute2_keys) {
            let notice = inactive
                .iter()
                .find(|w| w.path() == path)
                .unwrap_or_else(|| panic!("missing notice for {path}: {inactive:?}"));
            assert_eq!(notice.level(), Level::Info, "{notice:?}");
            assert_eq!(notice.code(), "unsupported_key");
        }
    }
}
