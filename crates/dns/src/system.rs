use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use concord_common::addr::unmap;
use concord_common::sync::lock;
use concord_platform::Platform;
use hickory_proto::op::Message;

use crate::client::{Client, ClientRef};
use crate::dialer::{Connector, Cx, Shared, Via};
use crate::plain::{PlainClient, Transport};
use crate::resolver::batch_exchange;

const REFRESH: Duration = Duration::from_secs(5 * 60);

struct Refreshed {
    at: Instant,
    servers: Vec<SocketAddr>,
    generation: u64,
}

fn is_usable_dhcp_ip(ip: IpAddr) -> bool {
    let ip = unmap(ip);
    !ip.is_loopback() && !ip.is_unspecified()
}

fn is_blocked(blocked: &[IpAddr], ip: IpAddr) -> bool {
    let ip = unmap(ip);
    blocked.iter().any(|entry| unmap(*entry) == ip)
}

/// Where `system://` gets its servers: the ones the embedding app handed over
/// when there are some, otherwise what the platform reports. The platform's
/// answer is kept for five minutes, as the Go core keeps the resolv.conf read.
pub(crate) struct SystemServers {
    platform: Arc<dyn Platform>,
    handed_over: Mutex<Option<Vec<SocketAddr>>>,
    refreshed: Mutex<Option<Refreshed>>,
    blacklist: Mutex<Vec<IpAddr>>,
    generation: AtomicU64,
}

impl SystemServers {
    pub(crate) fn new(platform: Arc<dyn Platform>) -> Self {
        SystemServers {
            platform,
            handed_over: Mutex::new(None),
            refreshed: Mutex::new(None),
            blacklist: Mutex::new(Vec::new()),
            generation: AtomicU64::new(0),
        }
    }

    pub(crate) fn set(&self, servers: Vec<SocketAddr>) {
        {
            let mut slot = lock(&self.handed_over);
            *slot = Some(servers);
        }
        self.flush();
    }

    pub(crate) fn set_blacklist(&self, ips: Vec<IpAddr>) {
        {
            let mut slot = lock(&self.blacklist);
            *slot = ips;
        }
        self.flush();
    }

    pub(crate) fn flush(&self) {
        {
            let mut slot = lock(&self.refreshed);
            *slot = None;
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn filter_blacklisted(&self, servers: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let blocked = lock(&self.blacklist).clone();
        if blocked.is_empty() {
            return servers;
        }
        servers
            .into_iter()
            .filter(|addr| !is_blocked(&blocked, addr.ip()))
            .collect()
    }

    /// Servers the embedding app handed over, when it has: an explicit choice, used as given.
    pub(crate) fn handed_over(&self) -> Option<Vec<SocketAddr>> {
        lock(&self.handed_over).clone()
    }

    pub(crate) fn servers(&self) -> Vec<SocketAddr> {
        if let Some(servers) = lock(&self.handed_over).as_ref() {
            return servers.clone();
        }
        let generation = self.generation();
        let mut cached = lock(&self.refreshed);
        if let Some(fresh) = cached.as_ref()
            && fresh.generation == generation
            && fresh.at.elapsed() < REFRESH
        {
            return fresh.servers.clone();
        }
        let servers = self.filter_blacklisted(self.platform.system_dns());
        if !servers.is_empty() {
            *cached = Some(Refreshed {
                at: Instant::now(),
                servers: servers.clone(),
                generation,
            });
        }
        servers
    }
}

fn plain_client(shared: &Arc<Shared>, addr: SocketAddr) -> ClientRef {
    let connector = Arc::new(Connector::new(Arc::clone(shared), Via::Direct, None));
    Arc::new(PlainClient::new(
        Transport::Udp,
        addr.ip().to_string(),
        addr.port(),
        connector,
    ))
}

pub(crate) struct SystemClient {
    servers: Arc<SystemServers>,
    shared: Arc<Shared>,
    default_ns: Vec<SocketAddr>,
    clients: Mutex<HashMap<SocketAddr, ClientRef>>,
}

impl SystemClient {
    pub(crate) fn new(
        servers: Arc<SystemServers>,
        shared: Arc<Shared>,
        default_ns: Vec<SocketAddr>,
    ) -> Self {
        SystemClient {
            servers,
            shared,
            default_ns,
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn current(&self) -> (Vec<ClientRef>, bool) {
        let mut addrs = self.servers.servers();
        let mut fallback = false;
        if addrs.is_empty() && !self.default_ns.is_empty() {
            addrs = self.default_ns.clone();
            fallback = true;
        }
        let mut cache = lock(&self.clients);
        let clients = addrs
            .iter()
            .map(|addr| {
                cache
                    .entry(*addr)
                    .or_insert_with(|| plain_client(&self.shared, *addr))
                    .clone()
            })
            .collect();
        cache.retain(|addr, _| addrs.contains(addr));
        (clients, fallback)
    }
}

#[async_trait]
impl Client for SystemClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let (clients, _) = self.current();
        if clients.is_empty() {
            return Err(io::Error::other("no system DNS servers"));
        }
        batch_exchange(&clients, req, cx)
            .await
            .map(|batch| batch.msg)
    }

    fn address(&self) -> String {
        let (clients, fallback) = self.current();
        let tag = if fallback { "[defaultNS]" } else { "" };
        let list: Vec<String> = clients.iter().map(|client| client.address()).collect();
        format!("system{tag}({})", list.join(","))
    }
}

struct DhcpServers {
    platform: Arc<dyn Platform>,
    system: Arc<SystemServers>,
    interface: String,
    refreshed: Mutex<Option<Refreshed>>,
}

impl DhcpServers {
    fn new(platform: Arc<dyn Platform>, system: Arc<SystemServers>, interface: String) -> Self {
        DhcpServers {
            platform,
            system,
            interface,
            refreshed: Mutex::new(None),
        }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        let generation = self.system.generation();
        let mut cached = lock(&self.refreshed);
        if let Some(fresh) = cached.as_ref()
            && fresh.generation == generation
            && fresh.at.elapsed() < REFRESH
        {
            return fresh.servers.clone();
        }
        // Host-handed servers are an explicit choice and win over whatever the
        // platform reports for the interface.
        let mut servers: Vec<SocketAddr> = match self.system.handed_over() {
            Some(servers) => servers,
            None => self
                .system
                .filter_blacklisted(self.platform.dhcp_dns(&self.interface))
                .into_iter()
                .filter(|addr| !unmap(addr.ip()).is_unspecified())
                .collect(),
        };
        if servers.is_empty() {
            // The platform's own list may be a loopback or unspecified stub
            // (dnsmasq/systemd-resolved) pointing back at this core.
            servers = self
                .system
                .servers()
                .into_iter()
                .filter(|addr| is_usable_dhcp_ip(addr.ip()))
                .collect();
        }
        if !servers.is_empty() {
            *cached = Some(Refreshed {
                at: Instant::now(),
                servers: servers.clone(),
                generation,
            });
        }
        servers
    }

    fn reset(&self) {
        *lock(&self.refreshed) = None;
    }
}

/// Where `dhcp://<interface>` gets its servers: what the platform reports the interface
/// learned over DHCP, or the system resolvers that are not loopback stubs, refreshed as
/// `system://` is. No DHCP exchange runs and the socket is not bound to the interface.
pub(crate) struct DhcpClient {
    servers: DhcpServers,
    shared: Arc<Shared>,
    clients: Mutex<HashMap<SocketAddr, ClientRef>>,
}

impl DhcpClient {
    pub(crate) fn new(
        platform: Arc<dyn Platform>,
        system: Arc<SystemServers>,
        interface: String,
        shared: Arc<Shared>,
    ) -> Self {
        DhcpClient {
            servers: DhcpServers::new(platform, system, interface),
            shared,
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn current(&self) -> Vec<ClientRef> {
        let addrs = self.servers.servers();
        let mut cache = lock(&self.clients);
        let clients = addrs
            .iter()
            .map(|addr| {
                cache
                    .entry(*addr)
                    .or_insert_with(|| plain_client(&self.shared, *addr))
                    .clone()
            })
            .collect();
        cache.retain(|addr, _| addrs.contains(addr));
        clients
    }
}

#[async_trait]
impl Client for DhcpClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let clients = self.current();
        if clients.is_empty() {
            return Err(io::Error::other(format!(
                "no DHCP DNS servers for interface {}",
                self.servers.interface
            )));
        }
        batch_exchange(&clients, req, cx)
            .await
            .map(|batch| batch.msg)
    }

    fn address(&self) -> String {
        let clients = self.current();
        let list: Vec<String> = clients.iter().map(|client| client.address()).collect();
        format!("dhcp({})({})", self.servers.interface, list.join(","))
    }

    fn reset(&self) {
        self.servers.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubPlatform {
        dhcp: Mutex<Vec<SocketAddr>>,
        system: Mutex<Vec<SocketAddr>>,
    }

    impl StubPlatform {
        fn new(dhcp: Vec<SocketAddr>, system: Vec<SocketAddr>) -> Arc<Self> {
            Arc::new(StubPlatform {
                dhcp: Mutex::new(dhcp),
                system: Mutex::new(system),
            })
        }
    }

    #[async_trait]
    impl Platform for StubPlatform {
        fn protect(&self, _socket: concord_common::RawSocket) -> bool {
            true
        }

        async fn find_owner(
            &self,
            _flow: &concord_common::FlowKey,
        ) -> Option<concord_common::ProcessInfo> {
            None
        }

        fn default_interface(&self) -> Option<concord_platform::InterfaceInfo> {
            None
        }

        fn system_dns(&self) -> Vec<SocketAddr> {
            lock(&self.system).clone()
        }

        fn dhcp_dns(&self, _interface: &str) -> Vec<SocketAddr> {
            lock(&self.dhcp).clone()
        }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn dhcp_fallback_filters_loopback_unspecified_and_mapped_loopback() {
        let platform = StubPlatform::new(
            Vec::new(),
            vec![
                addr("127.0.0.1:53"),
                addr("[::1]:53"),
                addr("0.0.0.0:53"),
                addr("[::]:53"),
                addr("[::ffff:127.0.0.1]:53"),
                addr("[::ffff:0.0.0.0]:53"),
                addr("8.8.8.8:53"),
            ],
        );
        let dyn_platform: Arc<dyn Platform> = platform;
        let system = Arc::new(SystemServers::new(Arc::clone(&dyn_platform)));
        let dhcp = DhcpServers::new(dyn_platform, system, "wan".to_string());
        assert_eq!(dhcp.servers(), vec![addr("8.8.8.8:53")]);
    }

    #[test]
    fn dhcp_servers_apply_system_blacklist_and_clear_on_flush() {
        let platform = StubPlatform::new(vec![addr("1.1.1.1:53"), addr("8.8.8.8:53")], Vec::new());
        let dyn_platform: Arc<dyn Platform> = platform.clone();
        let system = Arc::new(SystemServers::new(Arc::clone(&dyn_platform)));
        let dhcp = DhcpServers::new(dyn_platform, Arc::clone(&system), "wan".to_string());

        assert_eq!(dhcp.servers(), vec![addr("1.1.1.1:53"), addr("8.8.8.8:53")]);

        system.set_blacklist(vec!["1.1.1.1".parse().unwrap()]);
        assert_eq!(dhcp.servers(), vec![addr("8.8.8.8:53")]);

        *lock(&platform.dhcp) = vec![addr("9.9.9.9:53")];
        assert_eq!(dhcp.servers(), vec![addr("8.8.8.8:53")]);

        system.flush();
        assert_eq!(dhcp.servers(), vec![addr("9.9.9.9:53")]);
    }
}
