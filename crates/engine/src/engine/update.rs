use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_common::{Change, CoreOptions, FindProcessMode, LogLevel, Origin, TunnelMode};
use concord_config::general::General;
use concord_config::net::IpCidr;

use super::{Engine, Outcome};
use crate::LifeTicket;
use crate::apply::Applied;
use crate::error::Failure;

#[derive(Default)]
pub struct TunPatch {
    pub enable: Option<bool>,
    pub device: Option<String>,
    pub auto_route: Option<bool>,
    pub auto_detect_interface: Option<bool>,
    pub dns_hijack: Option<Vec<String>>,
    pub inet4_address: Option<Vec<IpCidr>>,
    pub inet6_address: Option<Vec<IpCidr>>,
    pub route_address: Option<Vec<IpCidr>>,
    pub route_exclude_address: Option<Vec<IpCidr>>,
    pub mtu: Option<u32>,
    pub strict_route: Option<bool>,
    pub congestion_controller: Option<String>,
    pub udp_timeout: Option<i64>,
    pub disable_icmp_forwarding: Option<bool>,
    pub include_interface: Option<Vec<String>>,
    pub exclude_interface: Option<Vec<String>>,
    pub include_uid: Option<Vec<u32>>,
    pub exclude_uid: Option<Vec<u32>>,
    pub exclude_src_port: Option<Vec<u16>>,
    pub exclude_dst_port: Option<Vec<u16>>,
}

#[derive(Default)]
pub struct UpdateRequest {
    pub tun: Option<TunPatch>,
    pub allow_lan: Option<bool>,
    pub bind_address: Option<String>,
    pub lan_allowed_ips: Option<Vec<IpCidr>>,
    pub lan_disallowed_ips: Option<Vec<IpCidr>>,
    pub mixed_port: Option<u16>,
    pub port: Option<u16>,
    pub socks_port: Option<u16>,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    pub skip_auth_prefixes: Option<Vec<IpCidr>>,
    pub find_process_mode: Option<FindProcessMode>,
    pub mode: Option<TunnelMode>,
    pub log_level: Option<LogLevel>,
    pub ipv6: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub unified_delay: Option<bool>,
    pub authentication: Option<Vec<String>>,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub geo_auto_update: Option<bool>,
    pub geo_update_interval: Option<i64>,
    pub geox_url: BTreeMap<String, String>,
    pub global_ua: Option<String>,
    pub routing_mark: Option<u32>,
    pub keep_alive_idle: Option<u32>,
    pub keep_alive_interval: Option<u32>,
    pub disable_keep_alive: Option<bool>,
    pub interface_name: Option<String>,
    pub sniffing: Option<bool>,
    pub options: Option<CoreOptions>,
}

impl Engine {
    fn commit_init_home(&self, home: Arc<concord_platform::HomeDir>, sdk: i32) {
        self.sdk_version.store(sdk, Ordering::SeqCst);
        self.shared.geo.set_home(home.clone());
        self.shared.geo.reopen();
        self.shared.geo.store.set_dir(home.root());
        home.reclaim();
        self.initialized.store(true, Ordering::SeqCst);
    }

    async fn start_mitm(
        &self,
        home: Arc<concord_platform::HomeDir>,
    ) -> Result<Arc<concord_platform::HomeDir>, Failure> {
        if let Some(current) = self.home()
            && same_directory(current.root(), home.root())
        {
            if !current.same_access(&home) {
                return Err(Failure::core(
                    "cannot re-initialize same home directory with a different access policy",
                ));
            }
            return Ok(current);
        }
        self.mitm
            .start(
                &home,
                &self.shared.tunnel,
                self.shared.proxy_tasks.tasks(),
                &self.pressure,
            )
            .await?;
        if let Some(hooks) = self.mitm.script_hooks() {
            self.shared.scripts.set(hooks);
        }
        Ok(home)
    }

    /// Holds the config guard so no commit runs across the switch of home.
    pub(super) async fn run_init_switch(
        self: Arc<Self>,
        _state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        mut home: concord_platform::HomeDir,
        sdk: i32,
    ) -> Result<(), Failure> {
        home.validate_root()?;
        let previous = self.home();
        let home = self.start_mitm(Arc::new(home)).await?;
        if previous.is_none_or(|previous| !Arc::ptr_eq(&previous, &home)) {
            self.selected_file.close().await;
        }
        self.commit_init_home(home, sdk);
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn pause_after_setup_read(&self) {
        let hook = lock(&self.pause_after_setup_read_before_prepare).take();
        if let Some((entered_tx, resume_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = resume_rx.await;
        }
    }

    pub fn set_cli_watchdog_options(&self, options: &concord_common::CoreOptions) {
        self.cli_watchdog
            .store(Arc::new(concord_common::CoreOptions {
                memory_watchdog: options.memory_watchdog,
                memory_limit: options.memory_limit,
                memory_safety_margin: options.memory_safety_margin,
                memory_report_only: options.memory_report_only,
                ..Default::default()
            }));
    }

    pub(super) fn merge_options(
        &self,
        options: &concord_common::CoreOptions,
    ) -> concord_common::CoreOptions {
        let mut current = (**self.shared.options.current.load()).clone();
        if options.test_url.is_some() {
            current.test_url.clone_from(&options.test_url);
        }
        if options.delay_test_timeout != 0 {
            current.delay_test_timeout = options.delay_test_timeout;
        }
        current.skip_cert_verify = options.skip_cert_verify;
        current.mitm_capture = options.mitm_capture;
        current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
        if options.memory_watchdog.is_some() {
            current.memory_watchdog = options.memory_watchdog;
        }
        if options.memory_limit.is_some() {
            current.memory_limit = options.memory_limit;
        }
        if options.memory_safety_margin.is_some() {
            current.memory_safety_margin = options.memory_safety_margin;
        }
        if options.memory_report_only.is_some() {
            current.memory_report_only = options.memory_report_only;
        }
        current
    }

    /// Installs what an apply does not publish with its MITM section.
    pub(super) fn install_merged_options(&self, merged: concord_common::CoreOptions) {
        self.mitm.set_capture(merged.mitm_capture);
        self.shared.options.current.store(Arc::new(merged));
    }

    /// Hands the watchdog over around the install, as a reload does: the one in force never
    /// samples once options it was not started from are in.
    fn patch_options(&self, options: &concord_common::CoreOptions, applied: &Applied) {
        let merged = self.merge_options(options);
        let config = self
            .is_running()
            .then(|| self.watchdog_config_for_options(&merged, applied));
        let watchdog = self.watchdog.prepare(config);
        self.watchdog.retire(&watchdog);
        self.mitm.set_trusted_ca(merged.mitm_trusted_ca.clone());
        self.install_merged_options(merged);
        self.watchdog.start(watchdog);
    }

    pub(super) fn watchdog_config_for_options(
        &self,
        options: &concord_common::CoreOptions,
        applied: &Applied,
    ) -> crate::oom::WatchdogConfig {
        crate::oom::WatchdogConfig::from_sources(
            options,
            &self.cli_watchdog.load(),
            &applied.general,
        )
    }

    pub(super) fn watchdog_config_for(&self, applied: &Applied) -> crate::oom::WatchdogConfig {
        self.watchdog_config_for_options(&self.shared.options.current.load(), applied)
    }

    pub(super) fn sync_watchdog(&self, applied: &Applied) {
        let config = self.is_running().then(|| self.watchdog_config_for(applied));
        self.watchdog.apply(config);
    }

    pub async fn update(self: &Arc<Self>, request: UpdateRequest) -> Result<(), Failure> {
        self.update_as(Origin::Host, request).await.map(|_| ())
    }

    pub async fn update_as(
        self: &Arc<Self>,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<u64, Failure> {
        let ticket = self.life_ticket()?;
        self.update_with(ticket, origin, request, None).await
    }

    /// Returns the change it made, or the last change when it made none. Once the request is
    /// read, the update is the commit task's: a caller that goes away leaves it to finish.
    pub async fn update_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let state = self.admitted(ticket).await?;
        if state.is_none() {
            return Err(Failure::core("config is not applied"));
        }
        if let Some(hours) = request.geo_update_interval
            && (hours <= 0 || u32::try_from(hours).is_err())
        {
            return Err(Failure::InvalidArguments(format!(
                "geo-update-interval must be between 1 and {} hours",
                u32::MAX
            )));
        }
        let engine = Arc::clone(self);
        self.hand_over(async move {
            Ok(engine
                .commit_update(state, origin, request, on_committed)
                .await)
        })
        .await
    }

    /// Applies the general fields of `request`; returns whether the mode
    /// moved and whether IPv6 flipped (which resets routes).
    fn patch_general(&self, applied: &mut Applied, request: &mut UpdateRequest) -> (bool, bool) {
        let general = &mut applied.general;
        if let Some(port) = request.mixed_port {
            general.mixed_port = port;
        }
        if let Some(port) = request.port {
            general.port = port;
        }
        if let Some(port) = request.socks_port {
            general.socks_port = port;
        }
        if let Some(port) = request.redir_port {
            general.redir_port = port;
        }
        if let Some(port) = request.tproxy_port {
            general.tproxy_port = port;
        }
        if let Some(prefixes) = request.skip_auth_prefixes.take() {
            general.skip_auth_prefixes = prefixes;
        }
        if let Some(mark) = request.routing_mark {
            general.routing_mark = mark;
        }
        if let Some(idle) = request.keep_alive_idle {
            general.keep_alive_idle = idle;
        }
        if let Some(interval) = request.keep_alive_interval {
            general.keep_alive_interval = interval;
        }
        if let Some(disabled) = request.disable_keep_alive {
            general.disable_keep_alive = disabled;
        }
        if let Some(ua) = request.global_ua.take() {
            general.global_ua = ua;
        }
        if let Some(name) = request.interface_name.take() {
            general.interface_name = name;
        }
        crate::lan::apply(general, request);
        let mut live = self.shared.tunnel.live();
        if let Some(mode) = request.find_process_mode {
            general.find_process_mode = mode;
            live.find_process_mode = mode;
        }
        if let Some(enabled) = request.tcp_concurrent {
            general.tcp_concurrent = enabled;
        }
        if let Some(enabled) = request.unified_delay {
            general.unified_delay = enabled;
            self.shared
                .options
                .unified_delay
                .store(enabled, Ordering::Relaxed);
        }
        let (mut moved, mut reset) = (false, false);
        if let Some(mode) = request.mode {
            moved = general.mode != mode;
            general.mode = mode;
            live.mode = mode;
        }
        if let Some(level) = request.log_level {
            general.log_level = level;
        }
        if let Some(enabled) = request.ipv6 {
            reset = general.ipv6 != enabled;
            general.ipv6 = enabled;
        }
        self.shared.tunnel.set_live(live);
        (moved, reset)
    }

    async fn commit_update(
        &self,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        origin: Origin,
        mut request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> u64 {
        let applied = state.as_mut().expect("checked before the hand-over");
        let before = self.settings(applied);
        let before_global_ua = applied.general.global_ua.clone();
        let (moved, reset) = self.patch_general(applied, &mut request);
        if let Some(runtime) = self.runtime() {
            runtime.dns.set_ipv6(applied.general.ipv6);
            runtime.outbounds.set_dial_flags(
                applied.general.tcp_concurrent,
                applied.general.ipv6,
                crate::apply::sock_opts(&applied.general),
            );
            if let Some(enabled) = request.sniffing {
                runtime.sniffer.set_enabled(enabled);
                applied.sniffing = enabled;
            }
        } else if let Some(enabled) = request.sniffing {
            applied.sniffing = enabled;
        }
        let tun_before = applied.tun.clone();
        let tun_patched = request.tun.is_some();
        if let Some(patch) = request.tun {
            apply_tun_patch(&mut applied.tun, patch);
        }
        self.patch_credentials(
            &mut applied.general,
            request.authentication,
            request.host_credential,
        );
        match &request.options {
            Some(options) => self.patch_options(options, applied),
            None => self.sync_watchdog(applied),
        }
        self.reconcile_listeners(applied).await;
        if applied.tun.enable && self.tun_fault().is_some() {
            if tun_patched {
                applied.tun = tun_before;
            }
            applied.tun.enable = false;
        }
        let general = &mut applied.general;
        let mut urls = (**self.shared.geo.urls.load()).clone();
        apply_geox_url(&mut urls, request.geox_url);
        self.shared.geo.urls.store(Arc::new(urls));
        // `global-ua` is what downloads present; swap it on the fetcher for new fetches.
        if general.global_ua != before_global_ua {
            let mut identity = (*self.shared.fetcher.identity.load_full()).clone();
            identity.user_agent = if general.global_ua.is_empty() {
                "clash.meta".to_string()
            } else {
                general.global_ua.clone()
            };
            self.shared.fetcher.identity.store(Arc::new(identity));
        }
        if let Some(enabled) = request.geo_auto_update {
            general.geo_auto_update = enabled;
        }
        if let Some(hours) = request
            .geo_update_interval
            .and_then(|hours| u32::try_from(hours).ok())
            .filter(|hours| *hours > 0)
        {
            general.geo_update_interval = hours;
        }
        self.shared.geo.sync_auto(
            general.geo_auto_update,
            general.geo_update_interval,
            self.shared.fetcher.clone(),
        );
        if reset {
            self.route.reset(self.is_running());
        } else if moved {
            self.route.moved();
        }
        let changed = before != self.settings(applied);
        let mut seq = self.intent.lock().await;
        if changed {
            // `publish_change` gives the change the next `seq`.
            let general = Box::new(self.general_view(applied, *seq + 1));
            self.publish_change(&mut seq, origin, Change::General(general));
        }
        if let Some(on_committed) = on_committed {
            on_committed(Outcome::Installed {
                general: &applied.general,
            });
        }
        *seq
    }

    fn patch_credentials(
        &self,
        general: &mut General,
        authentication: Option<Vec<String>>,
        host_credential: Option<String>,
    ) {
        if let Some(lines) = authentication {
            general.authentication = lines
                .iter()
                .filter_map(|line| line.split_once(':'))
                .map(|(user, pass)| concord_config::general::Credential {
                    user: user.to_string(),
                    pass: pass.to_string(),
                })
                .collect();
        }
        if let Some(line) = host_credential {
            self.set_host_credential(&line);
        }
    }

    /// Takes effect on the listeners at the next reconcile, which every apply and patch runs.
    pub fn set_host_credential(&self, line: &str) {
        *lock(&self.host_credential) = concord_inbound::parse_credential(line);
    }
}

fn apply_tun_patch(tun: &mut concord_config::tun::TunConfig, patch: TunPatch) {
    if let Some(enable) = patch.enable {
        tun.enable = enable;
    }
    if let Some(device) = patch.device {
        tun.device = device;
    }
    if let Some(auto_route) = patch.auto_route {
        tun.auto_route = auto_route;
    }
    if let Some(auto_detect) = patch.auto_detect_interface {
        tun.auto_detect_interface = auto_detect;
    }
    if let Some(hijack) = patch.dns_hijack {
        tun.dns_hijack = hijack;
    }
    if let Some(addresses) = patch.inet4_address {
        tun.inet4_address = addresses;
    }
    if let Some(addresses) = patch.inet6_address {
        tun.inet6_address = addresses;
    }
    if let Some(routes) = patch.route_address {
        tun.route_address = routes;
    }
    if let Some(excludes) = patch.route_exclude_address {
        tun.route_exclude_address = excludes;
    }
    if let Some(mtu) = patch.mtu {
        tun.mtu = mtu;
    }
    if let Some(strict) = patch.strict_route {
        tun.strict_route = strict;
    }
    if let Some(cc) = patch.congestion_controller {
        tun.congestion_controller = cc;
    }
    if let Some(timeout) = patch.udp_timeout {
        tun.udp_timeout = timeout;
    }
    if let Some(disable) = patch.disable_icmp_forwarding {
        tun.disable_icmp_forwarding = disable;
    }
    if let Some(ifaces) = patch.include_interface {
        tun.include_interface = ifaces;
    }
    if let Some(ifaces) = patch.exclude_interface {
        tun.exclude_interface = ifaces;
    }
    if let Some(uids) = patch.include_uid {
        tun.include_uid = uids;
    }
    if let Some(uids) = patch.exclude_uid {
        tun.exclude_uid = uids;
    }
    if let Some(ports) = patch.exclude_src_port {
        tun.exclude_src_port = ports;
    }
    if let Some(ports) = patch.exclude_dst_port {
        tun.exclude_dst_port = ports;
    }
}

fn apply_geox_url(urls: &mut crate::resources::GeoUrls, entries: BTreeMap<String, String>) {
    for (kind, link) in entries {
        if kind.eq_ignore_ascii_case("geoip") || kind.eq_ignore_ascii_case("geo-ip") {
            if !link.is_empty() {
                tracing::warn!(
                    "geox-url: ignoring {kind}; the GeoIP.dat download URL is not fetched; a local GeoIP.dat is read only without an mmdb, use geox-url.mmdb for the mmdb"
                );
            }
            continue;
        }
        // The controller's display keys round-trip: `geo-site` is `geosite`.
        let kind = if kind.eq_ignore_ascii_case("geo-site") {
            "geosite"
        } else {
            &kind
        };
        if !urls.set(kind, link) {
            tracing::warn!("geox-url: unknown geo resource {kind:?}");
        }
    }
}

/// Whether `a` and `b` are one home: one directory under one access policy, as an init
/// tells them apart.
pub(crate) fn same_home(a: &concord_platform::HomeDir, b: &concord_platform::HomeDir) -> bool {
    same_directory(a.root(), b.root()) && a.same_access(b)
}

/// Whether the two paths lead to one directory, however each is spelled: a second resource
/// store on a directory would sweep the files of the first.
fn same_directory(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    let identity = |dir: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).map(|meta| (meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let identity = |dir: &Path| std::fs::canonicalize(dir);
    a == b || matches!((identity(a), identity(b)), (Ok(a), Ok(b)) if a == b)
}

impl Engine {
    #[expect(
        clippy::too_many_arguments,
        reason = "non-cancellable setup handover owning prepared state, gates, and services"
    )]
    pub(super) async fn commit_prepared_setup(
        self: Arc<Self>,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        home: Arc<concord_platform::HomeDir>,
        origin: Origin,
        merged_options: CoreOptions,
        selections: Arc<concord_group::SelectionStore>,
        built: crate::apply::Built,
        prepared_mitm: super::mitm::PreparedApply,
        save: Option<Vec<u8>>,
        host_credential: Option<String>,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<(), Failure> {
        let crate::apply::Built {
            runtime,
            applied,
            outbounds,
            rule_providers,
            deferred_geo,
            warnings,
            globals,
            restore_selections,
            ..
        } = built;
        let fell_back = applied.fell_back;
        let mut on_committed = on_committed;
        let committed = async {
            let mesh = self
                .plan_mesh_for_setup(applied.mesh.clone())
                .await
                .map_err(|concord_mesh::Stale| Failure::core("mesh candidate is stale"))?;
            let next_watchdog = self
                .is_running()
                .then(|| self.watchdog_config_for_options(&merged_options, &applied));
            let watchdog = self.watchdog.prepare(next_watchdog);
            if let Some(bytes) = save {
                crate::apply::save_profile(&home, bytes).await?;
            }
            let selected = if restore_selections {
                self.selected_file.open(&home).await
            } else {
                None
            };
            let mut seq = self.intent.lock().await;
            Self::apply_mesh(mesh);
            // The old watchdog goes before the install and the new one starts after it, so
            // neither samples or sheds a runtime it was not configured for.
            self.watchdog.retire(&watchdog);
            let post_commit = self
                .mitm
                .commit_apply_locked(prepared_mitm, merged_options.mitm_trusted_ca.clone());
            self.install_merged_options(merged_options);
            let retiring = state.as_ref().map(|old| old.stop.clone());
            globals.put_in_force(&self.shared);
            if let Some(old) = state.as_ref() {
                old.carried.retire_untaken(&applied.carried);
            }
            self.warnings.store(Arc::new(warnings));
            self.selected_file.install(selected, &outbounds);
            self.install_committed_state(&mut state, &runtime, applied);
            self.watchdog.start(watchdog);
            self.publish_change(&mut seq, origin, Change::Applied);
            drop(seq);
            if let Some(line) = &host_credential {
                self.set_host_credential(line);
            }
            let applied_ref = state.as_ref().expect("applied installed in commit");
            // The request settles as soon as its config is in force: the controller settings it
            // takes must not wait for the disk work below.
            if let Some(settle) = on_committed.take() {
                settle(if fell_back {
                    Outcome::InstalledDefault {
                        log_level: applied_ref.general.log_level,
                    }
                } else {
                    Outcome::Installed {
                        general: &applied_ref.general,
                    }
                });
            }
            self.start_applied_services(
                &home,
                applied_ref,
                retiring,
                post_commit,
                &runtime,
                outbounds,
                selections,
                deferred_geo,
                rule_providers,
            )
            .await;
            Ok(())
        }
        .await;
        if let (Err(failure), Some(on_committed)) = (&committed, on_committed) {
            on_committed(Outcome::Failed(failure));
        }
        drop(state);
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        committed
    }

    fn install_committed_state(
        &self,
        state: &mut Option<Applied>,
        runtime: &Arc<concord_tunnel::Runtime>,
        applied: Applied,
    ) {
        self.install_runtime(runtime);
        self.set_applied(state, Some(applied));
    }

    /// Puts `runtime` in force with the host settings that arrived before it did.
    pub(super) fn install_runtime(&self, runtime: &Arc<concord_tunnel::Runtime>) {
        let settings = lock(&self.runtime_settings);
        if let Some(servers) = settings.system_dns.clone() {
            runtime.dns.set_system_servers(servers);
        }
        runtime.program.set_stats_enabled(settings.rule_stats);
        self.shared.tunnel.install(runtime.clone());
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "activates post-commit profile services from destructured apply::Built"
    )]
    pub(super) async fn start_applied_services(
        &self,
        home: &Arc<concord_platform::HomeDir>,
        applied: &super::Applied,
        retiring: Option<tokio_util::sync::CancellationToken>,
        post_commit: super::mitm::PostCommitWork,
        runtime: &Arc<concord_tunnel::Runtime>,
        outbounds: Arc<concord_group::Outbounds>,
        selections: Arc<concord_group::SelectionStore>,
        deferred_geo: Vec<concord_rules::geo::GeoFile>,
        rule_providers: Arc<crate::resources::RuleProviders>,
    ) {
        self.shared
            .tunnel
            .set_status(concord_tunnel::TunnelStatus::Running);
        // The old config's DNS and listeners are handed over before the MITM index is written and
        // before its saver is told to stop: its credentials must not admit anyone during a disk wait,
        // and a query its resolver took after the last snapshot would hand out an address no file holds.
        self.sync_dns_server(applied, runtime).await;
        self.reconcile_listeners(applied).await;
        self.mitm.finish_post_commit(post_commit).await;
        if let Some(old) = retiring {
            old.cancel();
        }
        self.shared.fake_ip_store.retire().await;
        if applied.store_fake_ip {
            crate::fake_ip_store::start(
                self.shared.fake_ip_store.clone(),
                &self.own,
                home.clone(),
                runtime.dns.clone(),
                applied.stop.clone(),
            );
        }
        self.start_ntp(applied, &outbounds);
        let answered = concord_common::sync::lock(&self.answered).clone();
        outbounds.start_background(applied.stop.clone(), answered.clone());
        self.own
            .spawn_to_end(super::proxies::report_selection_changes(
                selections,
                outbounds.clone(),
                self.shared.tunnel.clone(),
                self.intent.clone(),
                self.ordered_events.clone(),
                applied.stop.clone(),
            ));
        self.shared.geo.fetch_deferred(
            &deferred_geo,
            self.shared.fetcher.clone(),
            &applied.stop,
            &answered,
        );
        rule_providers.start(applied.stop.clone(), answered, &self.tasks);
        self.shared.rule_providers.store(Some(rule_providers));
        self.route.reset(self.is_running());
        self.shared.geo.sync_auto(
            applied.general.geo_auto_update,
            applied.general.geo_update_interval,
            self.shared.fetcher.clone(),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::apply_geox_url;

    #[test]
    fn geox_url_geoip_does_not_overwrite_mmdb() {
        let mut urls = crate::resources::GeoUrls {
            mmdb: "https://example.test/Country.mmdb".into(),
            asn: "https://example.test/ASN.mmdb".into(),
            geosite: "https://example.test/GeoSite.dat".into(),
        };
        apply_geox_url(
            &mut urls,
            BTreeMap::from([
                (
                    "geoip".to_string(),
                    "https://example.test/GeoIP.dat".to_string(),
                ),
                (
                    "geosite".to_string(),
                    "https://example.test/new-GeoSite.dat".to_string(),
                ),
            ]),
        );
        assert_eq!(urls.mmdb, "https://example.test/Country.mmdb");
        assert_eq!(urls.geosite, "https://example.test/new-GeoSite.dat");

        apply_geox_url(
            &mut urls,
            BTreeMap::from([
                (
                    "GEOIP".to_string(),
                    "https://example.test/GeoIP.dat".to_string(),
                ),
                ("mmdb".to_string(), String::new()),
            ]),
        );
        assert_eq!(urls.mmdb, "https://example.test/Country.mmdb");

        apply_geox_url(
            &mut urls,
            BTreeMap::from([
                (
                    "geo-ip".to_string(),
                    "https://example.test/GeoIP.dat".to_string(),
                ),
                (
                    "geo-site".to_string(),
                    "https://example.test/display-GeoSite.dat".to_string(),
                ),
            ]),
        );
        assert_eq!(urls.mmdb, "https://example.test/Country.mmdb");
        assert_eq!(urls.geosite, "https://example.test/display-GeoSite.dat");
    }

    /// A firmlink, like a bind mount, keeps its own canonical path.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_directory_is_known_by_its_identity_whatever_its_path() {
        use super::same_directory;
        // Not under `TMPDIR`, which may already be spelled through the firmlink.
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let mut firmlink = std::ffi::OsString::from("/System/Volumes/Data");
        firmlink.push(&canonical);
        let firmlink = std::path::PathBuf::from(firmlink);
        assert_ne!(std::fs::canonicalize(&firmlink).unwrap(), canonical);
        assert!(same_directory(&canonical, &firmlink));
        assert!(!same_directory(&canonical, &canonical.join("new")));
    }
}
