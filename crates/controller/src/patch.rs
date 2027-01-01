use std::collections::{BTreeMap, BTreeSet};

use concord_api::{ConfigTunUpdate, ConfigUpdate, IpCidr};
use concord_common::{FindProcessMode, LogLevel, TunnelMode};
use serde::de::{Error, IgnoredAny, MapAccess};

use crate::http::{ObjectFields, OptionalObject, fold_field};

/// Fields this patch cannot apply: the panel's bundled listener-definition keys. They are ignored
/// with a warning rather than refusing the rest, so `mode`/`log-level` and the rest still land.
const IGNORED_KEYS: [&str; 5] = [
    "tuic-server",
    "ss-config",
    "vmess-config",
    "tcptun-config",
    "udptun-config",
];

#[derive(Default)]
pub(crate) struct Patch {
    update: ConfigUpdate,
    tun: Option<Tun>,
    refused: BTreeSet<String>,
    ignored: BTreeSet<String>,
}

impl ObjectFields for Patch {
    fn read_field<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        fields: &mut M,
    ) -> Result<(), M::Error> {
        let update = &mut self.update;
        match fold_field(key).as_str() {
            "mode" => update.mode = read_name(fields, TunnelMode::parse)?,
            "find-process-mode" => {
                update.find_process_mode = read_name(fields, FindProcessMode::parse)?
            }
            "log-level" => update.log_level = read_name(fields, LogLevel::parse)?,
            "allow-lan" => update.allow_lan = fields.next_value()?,
            "bind-address" => update.bind_address = fields.next_value()?,
            "lan-allowed-ips" => update.lan_allowed_ips = read_prefixes(fields)?,
            "lan-disallowed-ips" => update.lan_disallowed_ips = read_prefixes(fields)?,
            "ipv6" => update.ipv6 = fields.next_value()?,
            "tcp-concurrent" => update.tcp_concurrent = fields.next_value()?,
            "mixed-port" => update.mixed_port = fields.next_value()?,
            "port" => update.port = fields.next_value()?,
            "socks-port" => update.socks_port = fields.next_value()?,
            "redir-port" => update.redir_port = fields.next_value()?,
            "tproxy-port" => update.tproxy_port = fields.next_value()?,
            "skip-auth-prefixes" => update.skip_auth_prefixes = read_prefixes(fields)?,
            "authentication" => update.authentication = fields.next_value()?,
            "unified-delay" => update.unified_delay = fields.next_value()?,
            "geo-auto-update" => update.geo_auto_update = fields.next_value()?,
            "geo-update-interval" => {
                update.geo_update_interval = read_geo_update_interval(fields)?;
            }
            "geox-url" => {
                if let Some(map) = read_geox_url(fields)? {
                    update.geox_url = map;
                }
            }
            "global-ua" => update.global_ua = fields.next_value()?,
            "routing-mark" => update.routing_mark = fields.next_value()?,
            "keep-alive-idle" => update.keep_alive_idle = fields.next_value()?,
            "keep-alive-interval" => update.keep_alive_interval = fields.next_value()?,
            "disable-keep-alive" => update.disable_keep_alive = fields.next_value()?,
            "interface-name" => update.interface_name = fields.next_value()?,
            "sniffing" => update.sniffing = fields.next_value()?,
            "tun" => self.tun = fields.next_value_seed(OptionalObject(self.tun.take()))?,
            key if IGNORED_KEYS.contains(&key) => {
                let ignored = &mut self.ignored;
                note_refused(ignored, key, fields)?;
            }
            _ => {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl Patch {
    pub(crate) fn into_update(mut self, host_owned: bool) -> Result<ConfigUpdate, Vec<String>> {
        let mut refused: Vec<_> = self.refused.iter().cloned().collect();
        if !self.ignored.is_empty() {
            tracing::warn!(
                "PATCH /configs: ignoring keys Concord cannot apply: {}",
                IGNORED_KEYS
                    .iter()
                    .filter(|key| self.ignored.contains(**key))
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if let Some(tun) = self.tun {
            if host_owned && tun_present(&tun) {
                refused.push("tun".to_string());
            } else {
                if !tun.ignored.is_empty() {
                    tracing::warn!(
                        "PATCH /configs: ignoring tun keys Concord cannot apply: {}",
                        tun.ignored
                            .iter()
                            .map(|key| format!("tun.{key}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if tun_present(&tun) {
                    self.update.tun = Some(ConfigTunUpdate {
                        enable: tun.enable_present.then_some(tun.enable),
                        device: tun.device,
                        auto_route: tun.auto_route,
                        auto_detect_interface: tun.auto_detect_interface,
                        dns_hijack: tun.dns_hijack,
                        inet4_address: tun.inet4_address,
                        inet6_address: tun.inet6_address,
                        route_address: tun.route_address,
                        route_exclude_address: tun.route_exclude_address,
                        mtu: tun.mtu,
                        strict_route: tun.strict_route,
                        congestion_controller: tun.congestion_controller,
                        udp_timeout: tun.udp_timeout,
                        disable_icmp_forwarding: tun.disable_icmp_forwarding,
                        include_interface: tun.include_interface,
                        exclude_interface: tun.exclude_interface,
                        include_uid: tun.include_uid,
                        exclude_uid: tun.exclude_uid,
                        exclude_src_port: tun.exclude_src_port,
                        exclude_dst_port: tun.exclude_dst_port,
                    });
                }
            }
        }
        if refused.is_empty() {
            Ok(self.update)
        } else {
            Err(refused)
        }
    }
}

/// Tun fields mihomo defines that Concord does not implement: accepted and ignored with a warning.
const TUN_IGNORED_KEYS: [&str; 2] = ["auto-redirect", "endpoint-independent-nat"];

fn tun_present(tun: &Tun) -> bool {
    tun.enable_present
        || tun.device.is_some()
        || tun.auto_route.is_some()
        || tun.auto_detect_interface.is_some()
        || tun.dns_hijack.is_some()
        || tun.inet4_address.is_some()
        || tun.inet6_address.is_some()
        || tun.route_address.is_some()
        || tun.route_exclude_address.is_some()
        || tun.mtu.is_some()
        || tun.strict_route.is_some()
        || tun.congestion_controller.is_some()
        || tun.udp_timeout.is_some()
        || tun.disable_icmp_forwarding.is_some()
        || tun.include_interface.is_some()
        || tun.exclude_interface.is_some()
        || tun.include_uid.is_some()
        || tun.exclude_uid.is_some()
        || tun.exclude_src_port.is_some()
        || tun.exclude_dst_port.is_some()
}

#[derive(Default)]
struct Tun {
    enable: bool,
    enable_present: bool,
    device: Option<String>,
    auto_route: Option<bool>,
    auto_detect_interface: Option<bool>,
    dns_hijack: Option<Vec<String>>,
    inet4_address: Option<Vec<IpCidr>>,
    inet6_address: Option<Vec<IpCidr>>,
    route_address: Option<Vec<IpCidr>>,
    route_exclude_address: Option<Vec<IpCidr>>,
    mtu: Option<u32>,
    strict_route: Option<bool>,
    congestion_controller: Option<String>,
    udp_timeout: Option<i64>,
    disable_icmp_forwarding: Option<bool>,
    include_interface: Option<Vec<String>>,
    exclude_interface: Option<Vec<String>>,
    include_uid: Option<Vec<u32>>,
    exclude_uid: Option<Vec<u32>>,
    exclude_src_port: Option<Vec<u16>>,
    exclude_dst_port: Option<Vec<u16>>,
    ignored: BTreeSet<String>,
}

impl ObjectFields for Tun {
    fn read_field<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        fields: &mut M,
    ) -> Result<(), M::Error> {
        match fold_field(key).as_str() {
            "enable" => {
                if let Some(enable) = fields.next_value::<Option<bool>>()? {
                    self.enable = enable;
                    self.enable_present = true;
                }
            }
            "device" => self.device = fields.next_value()?,
            "auto-route" => self.auto_route = fields.next_value()?,
            "auto-detect-interface" => self.auto_detect_interface = fields.next_value()?,
            "dns-hijack" => self.dns_hijack = fields.next_value()?,
            "inet4-address" => self.inet4_address = read_family_prefixes(fields, false)?,
            "inet6-address" => self.inet6_address = read_family_prefixes(fields, true)?,
            "route-address" => self.route_address = read_prefixes(fields)?,
            "route-exclude-address" => self.route_exclude_address = read_prefixes(fields)?,
            "mtu" => self.mtu = fields.next_value()?,
            "strict-route" => self.strict_route = fields.next_value()?,
            "congestion-controller" => self.congestion_controller = fields.next_value()?,
            "udp-timeout" => self.udp_timeout = read_nonneg_i64(fields)?,
            "disable-icmp-forwarding" => self.disable_icmp_forwarding = fields.next_value()?,
            "include-interface" => self.include_interface = fields.next_value()?,
            "exclude-interface" => self.exclude_interface = fields.next_value()?,
            "include-uid" => self.include_uid = fields.next_value()?,
            "exclude-uid" => self.exclude_uid = fields.next_value()?,
            "exclude-src-port" => self.exclude_src_port = fields.next_value()?,
            "exclude-dst-port" => self.exclude_dst_port = fields.next_value()?,
            "stack" => {
                fields.next_value::<IgnoredAny>()?;
            }
            key if TUN_IGNORED_KEYS.contains(&key) => {
                let ignored = &mut self.ignored;
                note_refused(ignored, key, fields)?;
            }
            _ => {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

fn read_nonneg_i64<'de, M: MapAccess<'de>>(fields: &mut M) -> Result<Option<i64>, M::Error> {
    match fields.next_value::<Option<i64>>()? {
        None => Ok(None),
        Some(value) if value >= 0 => Ok(Some(value)),
        Some(value) => Err(M::Error::custom(format!(
            "udp-timeout must be non-negative, got {value}"
        ))),
    }
}

fn read_geo_update_interval<'de, M: MapAccess<'de>>(
    fields: &mut M,
) -> Result<Option<i64>, M::Error> {
    match fields.next_value::<Option<i64>>()? {
        None => Ok(None),
        Some(hours) if hours > 0 && u32::try_from(hours).is_ok() => Ok(Some(hours)),
        Some(hours) => Err(M::Error::custom(format!(
            "geo-update-interval must be between 1 and {} hours, got {hours}",
            u32::MAX
        ))),
    }
}

fn read_name<'de, M: MapAccess<'de>, T>(
    fields: &mut M,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, M::Error> {
    fields
        .next_value::<Option<String>>()?
        .map(|text| parse(&text).ok_or_else(|| M::Error::custom(format!("unknown value {text:?}"))))
        .transpose()
}

fn read_prefixes<'de, M: MapAccess<'de>>(fields: &mut M) -> Result<Option<Vec<IpCidr>>, M::Error> {
    fields
        .next_value::<Option<Vec<String>>>()?
        .map(|texts| {
            texts
                .iter()
                .map(|text| text.parse().map_err(M::Error::custom))
                .collect()
        })
        .transpose()
}

/// `tun.inet4-address` / `inet6-address`: a prefix of the wrong family is
/// refused, as the profile load refuses it.
fn read_family_prefixes<'de, M: MapAccess<'de>>(
    fields: &mut M,
    v6: bool,
) -> Result<Option<Vec<IpCidr>>, M::Error> {
    let prefixes = read_prefixes(fields)?;
    if let Some(prefixes) = &prefixes
        && prefixes.iter().any(|cidr| cidr.addr.is_ipv6() != v6)
    {
        return Err(M::Error::custom(format!(
            "tun.inet{}-address: address family does not match the key",
            if v6 { 6 } else { 4 }
        )));
    }
    Ok(prefixes)
}

/// `geox-url` sub-object: `mmdb`/`asn`/`geosite` string values go to the engine's URL map;
/// `geoip` is ignored with a warning: the URL is never downloaded, though a local
/// `GeoIP.dat` in the home directory is read when no mmdb is loaded.
/// Null clears a key (empty).
fn read_geox_url<'de, M: MapAccess<'de>>(
    fields: &mut M,
) -> Result<Option<BTreeMap<String, String>>, M::Error> {
    fields
        .next_value::<Option<BTreeMap<String, Option<String>>>>()?
        .map(|map| {
            Ok(map
                .into_iter()
                .filter_map(|(key, value)| match fold_field(&key).as_str() {
                    "mmdb" => Some(("mmdb".to_string(), value.unwrap_or_default())),
                    "asn" => Some(("asn".to_string(), value.unwrap_or_default())),
                    "geosite" | "geo-site" => {
                        Some(("geosite".to_string(), value.unwrap_or_default()))
                    }
                    "geoip" | "geo-ip" => {
                        if value.as_deref().is_some_and(|link| !link.is_empty()) {
                            tracing::warn!(
                                "PATCH /configs: ignoring geox-url.{key}; the GeoIP.dat download URL is not fetched; a local GeoIP.dat is read only without an mmdb, use geox-url.mmdb for the mmdb"
                            );
                        }
                        None
                    }
                    _ => Some((key, value.unwrap_or_default())),
                })
                .collect())
        })
        .transpose()
}

fn note_refused<'de, M: MapAccess<'de>>(
    refused: &mut BTreeSet<String>,
    key: &str,
    fields: &mut M,
) -> Result<(), M::Error> {
    if fields.next_value::<Option<IgnoredAny>>()?.is_some() {
        refused.insert(key.to_string());
    } else {
        refused.remove(key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Object;
    use serde_json::{Value, json};

    #[derive(Debug)]
    enum Refusal {
        Invalid,
        Unsupported(Vec<String>),
    }

    fn patch_params(body: Value, host_owned: bool) -> Result<ConfigUpdate, Refusal> {
        let Object(patch) =
            serde_json::from_value::<Object<Patch>>(body).map_err(|_| Refusal::Invalid)?;
        patch.into_update(host_owned).map_err(Refusal::Unsupported)
    }

    #[test]
    fn a_patch_maps_what_concord_changes_live() {
        let body = json!({
            "mode": "Global",
            "log-level": "warning",
            "allow-lan": true,
            "mixed-port": 7891,
            "unknown-key": 1,
        });
        let params = patch_params(body, true).ok().unwrap();
        assert_eq!(params.mode, Some(TunnelMode::Global));
        assert_eq!(params.log_level, Some(LogLevel::Warning));
        assert_eq!(params.allow_lan, Some(true));
        assert_eq!(params.mixed_port, Some(7891));
    }

    #[test]
    fn a_patch_carries_the_lan_keys() {
        let body = json!({
            "bind-address": "192.168.1.2",
            "lan-allowed-ips": ["192.168.0.0/16"],
            "lan-disallowed-ips": [],
        });
        let params = patch_params(body, true).ok().unwrap();
        assert_eq!(params.bind_address.as_deref(), Some("192.168.1.2"));
        assert_eq!(
            params.lan_allowed_ips,
            Some(vec!["192.168.0.0/16".parse().unwrap()])
        );
        assert_eq!(params.lan_disallowed_ips, Some(Vec::new()));
        let body = json!({ "lan-allowed-ips": "192.168.0.0/16" });
        assert!(matches!(patch_params(body, true), Err(Refusal::Invalid)));
    }

    #[test]
    fn a_patch_with_a_field_out_of_reach_still_applies_the_rest() {
        let body = json!({ "mode": "rule", "tuic-server": { "enable": true }, "sniffing": true });
        let params = patch_params(body, false).ok().unwrap();
        assert_eq!(params.mode, Some(TunnelMode::Rule));
        assert_eq!(params.sniffing, Some(true));
    }

    #[test]
    fn a_patch_now_maps_the_panel_fields() {
        let body = json!({
            "port": 7890,
            "socks-port": 7891,
            "redir-port": 7892,
            "tproxy-port": 7893,
            "skip-auth-prefixes": ["192.168.0.0/16"],
            "authentication": ["user:pass"],
            "unified-delay": true,
            "geo-auto-update": true,
            "geo-update-interval": 24,
            "geox-url": { "geoip": "https://x/geoip.dat", "mmdb": "https://x/mmdb", "geosite": "https://x/geosite" },
            "global-ua": "ua/2",
            "routing-mark": 42,
            "keep-alive-idle": 120,
            "keep-alive-interval": 30,
            "disable-keep-alive": true,
            "interface-name": "eth0",
            "sniffing": false,
        });
        let params = patch_params(body, false).ok().unwrap();
        assert_eq!(params.port, Some(7890));
        assert_eq!(params.socks_port, Some(7891));
        assert_eq!(params.redir_port, Some(7892));
        assert_eq!(params.tproxy_port, Some(7893));
        assert_eq!(
            params.skip_auth_prefixes,
            Some(vec!["192.168.0.0/16".parse().unwrap()])
        );
        assert_eq!(params.authentication, Some(vec!["user:pass".to_string()]));
        assert_eq!(params.unified_delay, Some(true));
        assert_eq!(params.geo_auto_update, Some(true));
        assert_eq!(params.geo_update_interval, Some(24));
        assert_eq!(params.geox_url.get("geoip"), None);
        assert_eq!(
            params.geox_url.get("mmdb").map(|s| s.as_str()),
            Some("https://x/mmdb")
        );
        assert_eq!(params.global_ua.as_deref(), Some("ua/2"));
        assert_eq!(params.routing_mark, Some(42));
        assert_eq!(params.keep_alive_idle, Some(120));
        assert_eq!(params.keep_alive_interval, Some(30));
        assert_eq!(params.disable_keep_alive, Some(true));
        assert_eq!(params.interface_name.as_deref(), Some("eth0"));
        assert_eq!(params.sniffing, Some(false));
    }

    #[test]
    fn geox_url_geoip_is_ignored_and_does_not_overwrite_mmdb() {
        let only_geoip = patch_params(
            json!({ "geox-url": { "geoip": "https://x/geoip.dat" } }),
            false,
        )
        .ok()
        .unwrap();
        assert!(only_geoip.geox_url.is_empty());

        let with_mmdb = patch_params(
            json!({
                "geox-url": {
                    "geoip": "https://x/geoip.dat",
                    "mmdb": "https://x/Country.mmdb"
                }
            }),
            false,
        )
        .ok()
        .unwrap();
        assert_eq!(with_mmdb.geox_url.get("geoip"), None);
        assert_eq!(
            with_mmdb.geox_url.get("mmdb").map(|s| s.as_str()),
            Some("https://x/Country.mmdb")
        );

        let round_trip = patch_params(
            json!({
                "geox-url": {
                    "geo-ip": "",
                    "mmdb": "https://x/Country.mmdb",
                    "asn": "https://x/GeoLite2-ASN.mmdb",
                    "geo-site": "https://x/geosite.dat"
                }
            }),
            false,
        )
        .ok()
        .unwrap();
        assert_eq!(round_trip.geox_url.get("geoip"), None);
        assert_eq!(round_trip.geox_url.get("geo-ip"), None);
        assert_eq!(
            round_trip.geox_url.get("mmdb").map(|s| s.as_str()),
            Some("https://x/Country.mmdb")
        );
        assert_eq!(
            round_trip.geox_url.get("asn").map(|s| s.as_str()),
            Some("https://x/GeoLite2-ASN.mmdb")
        );
        assert_eq!(
            round_trip.geox_url.get("geosite").map(|s| s.as_str()),
            Some("https://x/geosite.dat")
        );
    }

    #[test]
    fn tun_is_the_hosts_when_a_host_owns_the_core() {
        let body = json!({ "tun": { "enable": true } });
        assert!(matches!(
            patch_params(body, true),
            Err(Refusal::Unsupported(keys)) if keys == ["tun"]
        ));
        let params = patch_params(json!({ "tun": { "enable": true } }), false)
            .ok()
            .unwrap();
        assert_eq!(params.tun.and_then(|tun| tun.enable), Some(true));
    }

    #[test]
    fn a_tun_stack_patches_nothing() {
        for stack in [
            json!("System"),
            json!("bogus"),
            json!(""),
            json!(1),
            json!({}),
        ] {
            let body = json!({ "tun": { "enable": true, "stack": stack } });
            let tun = patch_params(body, false).unwrap().tun.unwrap();
            assert_eq!(
                (tun.enable, tun.device, tun.auto_route),
                (Some(true), None, None),
                "{stack}"
            );
        }
    }

    #[test]
    fn an_empty_or_stack_only_tun_patches_nothing() {
        for body in [
            json!({ "tun": {} }),
            json!({ "tun": { "stack": "system" } }),
            json!({ "tun": { "auto-redirect": true } }),
        ] {
            let params = patch_params(body.clone(), false).unwrap();
            assert!(params.tun.is_none(), "{body}");
        }
        // A device-only patch must not switch the TUN off.
        let params = patch_params(json!({ "tun": { "device": "utun9" } }), false).unwrap();
        let tun = params.tun.unwrap();
        assert_eq!(tun.enable, None);
        assert_eq!(tun.device.as_deref(), Some("utun9"));

        let params = patch_params(
            json!({ "tun": { "inet4-address": ["172.19.0.1/30"], "inet6-address": ["fd00::1/64"] } }),
            false,
        )
        .unwrap();
        let tun = params.tun.unwrap();
        assert_eq!(
            tun.inet4_address,
            Some(vec!["172.19.0.1/30".parse().unwrap()])
        );
        assert_eq!(tun.inet6_address, Some(vec!["fd00::1/64".parse().unwrap()]));
    }

    #[test]
    fn a_bad_value_is_a_bad_body() {
        for body in [
            json!({ "mode": 1 }),
            json!({ "log-level": "everything" }),
            json!({ "ipv6": "yes" }),
            json!({ "mixed-port": 70000 }),
            json!({ "tun": { "enable": "yes" } }),
            json!({ "tun": { "inet4-address": ["fd00::1/64"] } }),
            json!({ "tun": { "inet6-address": ["172.19.0.1/30"] } }),
            json!({ "tun": { "enable": true, "device": 1 } }),
            json!({ "tun": { "enable": true, "auto-route": "no" } }),
            json!({ "port": "7890" }),
            json!({ "sniffing": "yes" }),
            json!({ "routing-mark": -1 }),
            json!({ "geo-update-interval": 0 }),
            json!({ "geo-update-interval": -1 }),
            json!({ "geo-update-interval": i64::from(u32::MAX) + 1 }),
        ] {
            assert!(matches!(patch_params(body, false), Err(Refusal::Invalid)));
        }
    }

    #[test]
    fn geo_update_interval_accepts_positive_u32_and_null() {
        let ok = patch_params(json!({ "geo-update-interval": 1 }), false)
            .ok()
            .unwrap();
        assert_eq!(ok.geo_update_interval, Some(1));
        let null = patch_params(json!({ "geo-update-interval": null }), false)
            .ok()
            .unwrap();
        assert_eq!(null.geo_update_interval, None);
    }

    #[test]
    fn tun_patch_maps_all_implemented_fields() {
        let body = json!({
            "tun": {
                "route-address": ["10.0.0.0/8", "fc00::/7"],
                "route-exclude-address": ["192.168.0.0/16"],
                "congestion-controller": "bbr",
                "udp-timeout": 60,
                "disable-icmp-forwarding": true,
                "include-interface": ["eth0"],
                "exclude-interface": ["docker0"],
                "include-uid": [1000],
                "exclude-uid": [0],
                "exclude-src-port": [5353],
                "exclude-dst-port": [123],
            }
        });
        let tun = patch_params(body, false).unwrap().tun.unwrap();
        assert_eq!(
            tun.route_address,
            Some(vec![
                "10.0.0.0/8".parse().unwrap(),
                "fc00::/7".parse().unwrap()
            ])
        );
        assert_eq!(
            tun.route_exclude_address,
            Some(vec!["192.168.0.0/16".parse().unwrap()])
        );
        assert_eq!(tun.congestion_controller.as_deref(), Some("bbr"));
        assert_eq!(tun.udp_timeout, Some(60));
        assert_eq!(tun.disable_icmp_forwarding, Some(true));
        assert_eq!(tun.include_interface, Some(vec!["eth0".to_string()]));
        assert_eq!(tun.exclude_interface, Some(vec!["docker0".to_string()]));
        assert_eq!(tun.include_uid, Some(vec![1000]));
        assert_eq!(tun.exclude_uid, Some(vec![0]));
        assert_eq!(tun.exclude_src_port, Some(vec![5353]));
        assert_eq!(tun.exclude_dst_port, Some(vec![123]));

        assert!(matches!(
            patch_params(json!({ "tun": { "udp-timeout": -1 } }), false),
            Err(Refusal::Invalid)
        ));
    }
}
