use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use concord_common::DnsMode;
use concord_config::dns::{
    DnsConfig, EnhancedMode, FakeIpFilterMode, PolicyEntry, PolicyKey, Upstream, UpstreamScheme,
};
use concord_config::hosts::HostsConfig;
use concord_platform::Platform;

use crate::client::{ClientRef, DisableTypes, EcsClient, Params, RcodeClient, host_port};
use crate::dialer::{BoundListener, Connector, Shared, Via};
use crate::doh::{DohClient, DohTarget};
use crate::doh3::{Doh3Client, PreferH3Client};
use crate::doq::DoqClient;
use crate::dot::DotClient;
use crate::engine::{Resolver, ResolverDeps, rcode_of};
use crate::enhance::Enhancer;
use crate::fakeip::{FakeIpPool, STORE_SIZE, STORED_SIZE};
use crate::hosts::Hosts;
use crate::matchers::{CidrSet, FilterRule, GeoFallback, Skipper, domain_matchers};
use crate::plain::{PlainClient, Transport};
use crate::resolver::{Group, GroupParts, PolicyItem};
use crate::system::{DhcpClient, SystemClient, SystemServers};
use crate::trie::{DomainSet, DomainTrie};
use crate::{DnsError, DomainMatch, IpMatch, RuleEnv};

const FALLBACK_SYSTEM_SERVERS: [&str; 2] = ["114.114.114.114:53", "8.8.8.8:53"];

fn wrapper_only(key: &str) -> bool {
    matches!(
        key,
        "ecs" | "ecs-override" | "disable-ipv4" | "disable-ipv6"
    ) || key.starts_with("disable-qtype-")
}

/// A client that could not be built, named by the transport the entry was read as: the entry
/// itself may carry an access token in its path.
fn unbuilt(scheme: &str, up: &Upstream, err: std::io::Error) -> DnsError {
    let at = host_port(&up.host, up.port);
    DnsError::config(format!("{scheme}://{at}: {err}"))
}

struct Builder<'a> {
    shared: Arc<Shared>,
    platform: Arc<dyn Platform>,
    system: Arc<SystemServers>,
    system_client: ClientRef,
    rules: &'a dyn RuleEnv,
    raw: HashMap<String, ClientRef>,
    all: Vec<ClientRef>,
    bootstrap: Option<Arc<Group>>,
    prefer_h3: bool,
}

impl<'a> Builder<'a> {
    fn new(config: &DnsConfig, deps: &'a ResolverDeps, system: Arc<SystemServers>) -> Self {
        let shared = Arc::new(Shared::of(deps));
        let default_ns = if config.enable {
            Vec::new()
        } else {
            FALLBACK_SYSTEM_SERVERS
                .iter()
                .filter_map(|text| text.parse::<SocketAddr>().ok())
                .collect()
        };
        let system_client: ClientRef = Arc::new(SystemClient::new(
            Arc::clone(&system),
            Arc::clone(&shared),
            default_ns,
        ));
        Self {
            shared,
            platform: deps.platform.clone(),
            system,
            system_client: Arc::clone(&system_client),
            rules: deps.rules.as_ref(),
            raw: HashMap::new(),
            all: vec![system_client],
            bootstrap: None,
            prefer_h3: config.prefer_h3,
        }
    }

    fn transport_key(up: &Upstream, via: &Via, bootstrap: bool) -> String {
        let mut params: Vec<(&String, &String)> = up
            .params
            .iter()
            .filter(|(key, _)| !wrapper_only(key))
            .collect();
        params.sort();
        format!(
            "{bootstrap}|{:?}|{}|{}|{}|{via:?}|{params:?}",
            up.scheme, up.host, up.port, up.path
        )
    }

    fn raw_client(&mut self, up: &Upstream, via: Via) -> Result<ClientRef, DnsError> {
        let key = Self::transport_key(up, &via, self.bootstrap.is_some());
        if let Some(client) = self.raw.get(&key) {
            return Ok(Arc::clone(client));
        }
        let connector = Arc::new(Connector::new(
            Arc::clone(&self.shared),
            via,
            self.bootstrap.clone(),
        ));
        let params = Params(up);
        let client: ClientRef = match &up.scheme {
            UpstreamScheme::Udp => Arc::new(PlainClient::new(
                Transport::Udp,
                up.host.clone(),
                up.port,
                connector,
            )),
            UpstreamScheme::Tcp => Arc::new(PlainClient::new(
                Transport::Tcp,
                up.host.clone(),
                up.port,
                connector,
            )),
            UpstreamScheme::Tls => Arc::new(
                DotClient::new(up.host.clone(), up.port, connector, &params)
                    .map_err(|err| unbuilt("tls", up, err))?,
            ),
            UpstreamScheme::Https | UpstreamScheme::Http => {
                let secure = up.scheme == UpstreamScheme::Https;
                let target = DohTarget {
                    secure,
                    host: up.host.clone(),
                    port: up.port,
                    path: up.path.clone(),
                };
                let scheme = target.scheme();
                let failed = |err| unbuilt(scheme, up, err);
                let h3_only = secure && params.is_true("h3");
                let h3_target = || DohTarget {
                    secure,
                    host: target.host.clone(),
                    port: target.port,
                    path: target.path.clone(),
                };
                if h3_only {
                    Arc::new(Doh3Client::new(target, connector, &params).map_err(failed)?)
                } else if secure && self.prefer_h3 {
                    let h3 = Arc::new(
                        Doh3Client::new(h3_target(), Arc::clone(&connector), &params)
                            .map_err(failed)?,
                    );
                    let h2 = Arc::new(DohClient::new(target, connector, &params).map_err(failed)?);
                    Arc::new(PreferH3Client::new(h3, h2))
                } else {
                    Arc::new(DohClient::new(target, connector, &params).map_err(failed)?)
                }
            }
            UpstreamScheme::System => Arc::clone(&self.system_client),
            UpstreamScheme::Dhcp(interface) => Arc::new(DhcpClient::new(
                Arc::clone(&self.platform),
                Arc::clone(&self.system),
                interface.clone(),
                Arc::clone(&self.shared),
            )),
            UpstreamScheme::Rcode(code) => Arc::new(RcodeClient::new(rcode_of(*code), &up.host)),
            UpstreamScheme::Quic => Arc::new(
                DoqClient::new(up.host.clone(), up.port, connector, &params)
                    .map_err(|err| unbuilt("quic", up, err))?,
            ),
        };
        self.raw.insert(key, Arc::clone(&client));
        self.all.push(Arc::clone(&client));
        Ok(client)
    }

    fn client(&mut self, up: &Upstream, respect_rules: bool) -> Result<ClientRef, DnsError> {
        let via = Via::from_fragment(up.proxy.as_deref(), respect_rules);
        let raw = self.raw_client(up, via)?;
        let params = Params(up);
        Ok(EcsClient::wrap(DisableTypes::wrap(raw, &params), &params))
    }

    fn clients(
        &mut self,
        list: &[Upstream],
        respect_rules: bool,
    ) -> Result<Vec<ClientRef>, DnsError> {
        list.iter()
            .map(|up| self.client(up, respect_rules))
            .collect()
    }

    fn policy(
        &mut self,
        entries: &[PolicyEntry],
        respect_rules: bool,
        what: &str,
    ) -> Result<Vec<PolicyItem>, DnsError> {
        let mut items = Vec::new();
        let mut trie: Option<DomainTrie<Vec<ClientRef>>> = None;
        for (index, entry) in entries.iter().enumerate() {
            let clients = self.clients(&entry.servers, respect_rules)?;
            let matcher = match &entry.key {
                PolicyKey::Domain(pattern) => {
                    trie.get_or_insert_with(DomainTrie::new)
                        .insert(pattern, clients)
                        .map_err(|err| DnsError::config(format!("{what}[{index}]: {err}")))?;
                    continue;
                }
                PolicyKey::GeoSite(name) => self.rules.geosite(name),
                PolicyKey::RuleSet(name) => self.rules.domain_rule_set(name),
            }
            .map_err(|err| DnsError::rule(format!("{what}[{index}]: {err}"), err))?;
            items.extend(trie.take().map(PolicyItem::Trie));
            items.push(PolicyItem::Matcher(matcher, clients));
        }
        items.extend(trie.take().map(PolicyItem::Trie));
        Ok(items)
    }
}

/// Keeps a reference to `RuleEnv` when the GeoIP database is not yet loaded at build time, so
/// installing the database later activates `fallback-filter.geoip` without rebuilding the resolver.
struct LazyGeoFallback {
    rules: Arc<dyn RuleEnv>,
    code: String,
    loaded: OnceLock<GeoFallback>,
}

impl LazyGeoFallback {
    fn new(rules: Arc<dyn RuleEnv>, code: &str) -> Self {
        LazyGeoFallback {
            rules,
            code: code.to_string(),
            loaded: OnceLock::new(),
        }
    }
}

impl IpMatch for LazyGeoFallback {
    fn matches(&self, ip: IpAddr) -> bool {
        if let Some(filter) = self.loaded.get() {
            return filter.matches(ip);
        }
        let Ok(lookup) = self.rules.geoip() else {
            return false;
        };
        self.loaded
            .get_or_init(|| GeoFallback::new(lookup, &self.code))
            .matches(ip)
    }
}

struct Filters {
    domain: Vec<Arc<dyn DomainMatch>>,
    ip: Vec<Arc<dyn IpMatch>>,
}

fn fallback_filters(config: &DnsConfig, rules: &Arc<dyn RuleEnv>) -> Result<Filters, DnsError> {
    let mut filters = Filters {
        domain: Vec::new(),
        ip: Vec::new(),
    };
    if config.fallback.is_empty() {
        return Ok(filters);
    }
    let source = &config.fallback_filter;
    if source.geoip && source.geoip_code.is_empty() {
        tracing::warn!(
            "DNS fallback-filter.geoip is on without a geoip-code; the GeoIP filter is skipped"
        );
    } else if source.geoip {
        match rules.geoip() {
            Ok(lookup) => filters
                .ip
                .push(Arc::new(GeoFallback::new(lookup, &source.geoip_code))),
            // The default filter applies to every profile with a fallback server, so a missing
            // or invalid database must not reject the profile; keep a lazy handle so loading the
            // database later activates the filter without a reload.
            Err(err) => {
                tracing::error!(
                    "DNS fallback-filter.geoip is inactive until a GeoIP database is loaded: {err}; \
                     until then, answers from nameserver will not fall back based on GeoIP \
                     (other fallback filters still apply)"
                );
                filters.ip.push(Arc::new(LazyGeoFallback::new(
                    Arc::clone(rules),
                    &source.geoip_code,
                )));
            }
        }
    }
    if !source.ipcidr.is_empty() {
        filters
            .ip
            .push(Arc::new(CidrSet::new(source.ipcidr.clone())));
    }
    if !source.domain.is_empty() {
        let mut set = DomainSet::new();
        for (index, pattern) in source.domain.iter().enumerate() {
            set.insert(pattern).map_err(|err| {
                DnsError::config(format!("DNS FallbackDomain[{index}] format error: {err}"))
            })?;
        }
        filters.domain.push(Arc::new(set));
    }
    for (index, name) in source.geosite.iter().enumerate() {
        filters.domain.push(rules.geosite(name).map_err(|err| {
            DnsError::rule(
                format!("DNS FallbackGeosite[{index}] format error: {err}"),
                err,
            )
        })?);
    }
    Ok(filters)
}

fn skipper(config: &DnsConfig, rules: &dyn RuleEnv) -> Result<Skipper, DnsError> {
    if config.fake_ip_filter_mode == FakeIpFilterMode::Rule {
        let compiled = config
            .fake_ip_filter_rules
            .iter()
            .map(|def| FilterRule::compile(def, rules))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Skipper::Rules(compiled));
    }
    Ok(Skipper::Hosts {
        matchers: domain_matchers(&config.fake_ip_filter, "dns.fake-ip-filter", rules)?,
        whitelist: config.fake_ip_filter_mode == FakeIpFilterMode::Whitelist,
    })
}

fn enhancer(
    config: &DnsConfig,
    ipv6: bool,
    stored: bool,
    rules: &dyn RuleEnv,
    previous: Option<&Resolver>,
) -> Result<Enhancer, DnsError> {
    if !config.enable {
        return Ok(Enhancer::plain(config.use_hosts, ipv6));
    }
    // The previous resolver keeps answering until this one is installed: one pool for both,
    // or its later addresses are handed out again here.
    let pool = |range, old: Option<&Arc<FakeIpPool>>| {
        let new = FakeIpPool::with_size(range, if stored { STORED_SIZE } else { STORE_SIZE })?;
        Ok::<_, DnsError>(match old {
            Some(old) if old.allocates_like(&new) => Arc::clone(old),
            _ => Arc::new(new),
        })
    };
    let mut enhancer = Enhancer::plain(config.use_hosts, ipv6);
    match config.enhanced_mode {
        EnhancedMode::Normal => return Ok(enhancer),
        EnhancedMode::RedirHost => enhancer.mode = DnsMode::RedirHost,
        EnhancedMode::FakeIp => {
            enhancer.mode = DnsMode::FakeIp;
            enhancer.skipper = Some(skipper(config, rules)?);
            enhancer.fake_ttl = config.fake_ip_ttl.max(1);
            let old4 = previous.and_then(|old| old.enhancer.pool4.as_ref());
            let old6 = previous.and_then(|old| old.enhancer.pool6.as_ref());
            let (v4, v6) = config
                .fake_ip_ranges(ipv6)
                .map_err(|err| DnsError::config(err.to_string()))?;
            enhancer.pool4 = v4.map(|r| pool(r, old4)).transpose()?;
            enhancer.pool6 = v6.map(|r| pool(r, old6)).transpose()?;
        }
    }
    Ok(enhancer.with_mapping())
}

impl Resolver {
    /// Builds everything from the configuration; nothing is dialed until the
    /// first question.
    pub fn new(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
    ) -> Result<Arc<Self>, DnsError> {
        Self::replacing(config, hosts, deps, None, None)
    }

    /// As `new`, for the resolver that will take over from `previous`.
    /// `bound` reads the engine's live listener, which can change after the resolver is built.
    pub fn replacing(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
        previous: Option<&Resolver>,
        bound: Option<BoundListener>,
    ) -> Result<Arc<Self>, DnsError> {
        let system = Arc::new(SystemServers::new(deps.platform.clone()));
        let own = match &deps.mesh {
            Some(_) => {
                let own = deps.for_own_lookups();
                let listener = bound.filter(|_| config.enhanced_mode == EnhancedMode::FakeIp);
                let system = system.clone();
                Some(Self::assemble(
                    config, hosts, own, None, system, None, listener,
                )?)
            }
            None => None,
        };
        Self::assemble(config, hosts, deps, own, system, previous, None)
    }

    fn assemble(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
        own: Option<Arc<Self>>,
        system: Arc<SystemServers>,
        previous: Option<&Resolver>,
        listener: Option<BoundListener>,
    ) -> Result<Arc<Self>, DnsError> {
        let mut builder = Builder::new(config, &deps, system.clone());
        let tasks = builder.shared.tasks.clone();
        let timeout = Duration::from_millis(u64::from(config.ipv6_timeout));
        let parts =
            |main, fallback, filters: Filters, lazy, policy, config: &DnsConfig| GroupParts {
                main,
                fallback,
                fallback_domain: filters.domain,
                fallback_ip: filters.ip,
                fallback_lazy: lazy,
                policy: Arc::new(policy),
                cache_algorithm: config.cache_algorithm,
                cache_size: config.cache_max_size,
                ipv6_timeout: timeout,
                tasks: tasks.clone(),
            };
        let no_filters = || Filters {
            domain: Vec::new(),
            ip: Vec::new(),
        };
        let events = &deps.events;
        let plain = |clients| {
            let parts = parts(clients, Vec::new(), no_filters(), false, Vec::new(), config);
            Group::new(parts, Arc::clone(events))
        };

        let ipv6 = config.ipv6 && deps.ipv6;
        let rules = deps.rules.as_ref();
        let enhancer = enhancer(config, ipv6, deps.store_fake_ip, rules, previous)?;
        let hosts = Hosts::from_config(hosts, config.enable && config.use_system_hosts)?;

        if !config.enable {
            let main = plain(vec![Arc::clone(&builder.system_client)]);
            return Ok(Arc::new(Resolver {
                default: Arc::clone(&main),
                main,
                proxy: None,
                direct: None,
                hosts,
                enhancer,
                ipv6: AtomicBool::new(deps.ipv6),
                clients: builder.all,
                system,
                dial: builder.shared,
                scripts: crate::scripted::ScriptAnswers::new(deps.scripts),
                mesh: deps.mesh.clone(),
                own,
            }));
        }

        let default_clients = builder.clients(&config.default_nameserver, false)?;
        let default = plain(default_clients);
        builder.bootstrap = Some(Arc::clone(&default));

        let respect = config.respect_rules;
        let main_clients = builder.clients(&config.nameserver, respect)?;
        let main_policy =
            builder.policy(&config.nameserver_policy, respect, "dns.nameserver-policy")?;
        let fallback = builder.clients(&config.fallback, respect)?;
        let filters = fallback_filters(config, &deps.rules)?;
        let main = Group::new(
            parts(
                main_clients,
                fallback,
                filters,
                config.fallback_lazy_query,
                main_policy,
                config,
            ),
            Arc::clone(&deps.events),
        );

        let proxy = if config.proxy_server_nameserver.is_empty() {
            None
        } else {
            let clients = builder.clients(&config.proxy_server_nameserver, false)?;
            let policy = builder.policy(
                &config.proxy_server_nameserver_policy,
                false,
                "dns.proxy-server-nameserver-policy",
            )?;
            Some(Group::new(
                parts(clients, Vec::new(), no_filters(), false, policy, config),
                Arc::clone(&deps.events),
            ))
        };

        let direct = if config.direct_nameserver.is_empty() {
            None
        } else {
            let clients = builder.clients(&config.direct_nameserver, false)?;
            let mut direct_parts =
                parts(clients, Vec::new(), no_filters(), false, Vec::new(), config);
            if config.direct_nameserver_follow_policy {
                direct_parts.policy = main.policy();
            }
            Some(Group::new(direct_parts, Arc::clone(&deps.events)))
        };

        let resolver = Arc::new(Resolver {
            main,
            proxy,
            direct,
            default,
            hosts,
            enhancer,
            ipv6: AtomicBool::new(deps.ipv6),
            clients: builder.all,
            system,
            dial: builder.shared,
            scripts: crate::scripted::ScriptAnswers::new(deps.scripts),
            mesh: deps.mesh.clone(),
            own,
        });
        if let Some(bound) = listener {
            resolver
                .dial
                .listener
                .get_or_init(|| (bound, Arc::downgrade(&resolver)));
        }
        Ok(resolver)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::{GeoIpLookup, RuleError};

    struct StubGeoIp;

    impl GeoIpLookup for StubGeoIp {
        fn country_codes(&self, ip: IpAddr) -> Vec<String> {
            if ip == "1.2.3.4".parse::<IpAddr>().unwrap() {
                vec!["CN".into()]
            } else {
                vec!["US".into()]
            }
        }
    }

    struct ToggleRules {
        ready: AtomicBool,
    }

    impl RuleEnv for ToggleRules {
        fn geosite(&self, name: &str) -> Result<Arc<dyn DomainMatch>, RuleError> {
            Err(name.into())
        }

        fn domain_rule_set(&self, name: &str) -> Result<Arc<dyn DomainMatch>, RuleError> {
            Err(name.into())
        }

        fn geoip(&self) -> Result<Arc<dyn GeoIpLookup>, RuleError> {
            if self.ready.load(Ordering::Acquire) {
                Ok(Arc::new(StubGeoIp))
            } else {
                Err("mmdb not loaded yet".into())
            }
        }

        fn ip_rule_set(&self, name: &str) -> Result<Arc<dyn IpMatch>, RuleError> {
            Err(name.into())
        }
    }

    #[test]
    fn lazy_geo_fallback_activates_once_geoip_becomes_available() {
        let rules = Arc::new(ToggleRules {
            ready: AtomicBool::new(false),
        });
        let env: Arc<dyn RuleEnv> = rules.clone();
        let filter = LazyGeoFallback::new(env, "CN");
        let cn: IpAddr = "1.2.3.4".parse().unwrap();
        let foreign: IpAddr = "8.8.8.8".parse().unwrap();

        assert!(!filter.matches(cn));
        assert!(!filter.matches(foreign));

        rules.ready.store(true, Ordering::Release);
        assert!(!filter.matches(cn));
        assert!(filter.matches(foreign));
    }
}
