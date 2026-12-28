use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::mesh::{MeshClaims, MeshControl};
use concord_common::sync::lock;
use concord_common::{Change, ClockOffset, CoreOptions, EventSink, Origin, RouteView, Tasks};
use concord_config::Profile;
use concord_config::tun::TunConfig;
use concord_dns::{QueryError, QueryView};
use concord_group::{Outbounds, SelectionStore};
use concord_inbound::Listeners;
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{CallerScope, HomeDir, Platform};
use concord_rules::geo::GeoStore;
use concord_tls::TrustStore;
use concord_tun::Prefix;
use concord_tunnel::{ConnTable, Tunnel, TunnelStatus};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::apply::{self, Applied, Options, Shared};
use crate::dns_server::DnsServer;
use crate::error::Failure;
use crate::faults::Faults;
use crate::oom::{MemoryWatchdog, PressureArbiter};
use crate::ops;
use crate::probe::Prober;
use crate::probe_env::TunnelProbes;
use crate::proxy_tasks::ProxyTasks;
use crate::resources::{BoundedGeoOpener, GeoUpdater, Identity, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;
use crate::views::*;

mod commit;
#[cfg(test)]
pub(crate) mod commit_tests;
mod connections;
#[cfg(test)]
mod dns_reload_tests;
mod events;
#[cfg(test)]
mod fetch_tests;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod mesh_tests;
mod mitm;
mod providers;
mod proxies;
mod reconcile;
mod resource_ops;
mod selected_file;
#[cfg(test)]
pub(crate) mod tests;
mod tun;
#[cfg(all(test, unix))]
mod tun_tests;
use tun::TunSlot;
mod update;
mod views;

pub use commit::LifeTicket;
pub(crate) use commit::{Claim, Lifetime};
pub use mitm::{
    ConnectionExchanges, FailureReason, FetchFailure, MitmService, ModuleStatus, ResourceState,
    ResourceStatus,
};
pub use providers::Providers;
pub(crate) use update::same_home;
pub use update::{TunPatch, UpdateRequest};

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub android: bool,
    pub platform: Arc<dyn Platform>,
}

/// Where an apply reads its profile.
pub enum ProfileSource {
    /// The working profile; one that cannot be read or loaded leaves the built-in default.
    Working,
    /// The working profile as a core running on its own reloads it: one that cannot be read,
    /// is empty or does not load changes nothing, and it is not written back.
    Started,
    /// A host's profile with its overlay merged over it, saved as the working profile once
    /// installed.
    Merged { path: String, overlay: String },
    /// A whole profile that replaces the working one once installed. One that is empty or does
    /// not load changes nothing.
    Text(Vec<u8>),
    /// As `Text`, but held by the host: never written to the working profile.
    Inline(Vec<u8>),
    /// As `Text`, from [`Engine::read_profile_file`] or [`Engine::read_started_file`].
    File(ProfileFile),
    /// A profile file read in place without overwriting `<home>/config.yaml`.
    InPlaceFile(ProfileFile),
}

/// A profile file read before its apply waited for the config, and the home it was read in.
pub struct ProfileFile {
    pub(crate) bytes: Vec<u8>,
    home: Arc<HomeDir>,
}

pub struct SetupRequest {
    pub source: ProfileSource,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

/// What an apply installs: the profile its request asked for, or the built-in default in place
/// of one it rejected.
struct Candidate {
    built: apply::Built,
    limits: concord_mitm::Limits,
    save: Option<Vec<u8>>,
    rejected: Option<Failure>,
}

type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;

/// How a commit a request handed over ended.
pub enum Outcome<'a> {
    /// The request's own profile or patch is in force, as `general`.
    Installed {
        general: &'a concord_config::general::General,
    },
    /// The built-in default is in force in place of the request's rejected profile.
    InstalledDefault { log_level: concord_common::LogLevel },
    /// The commit stopped before it installed anything.
    Failed(&'a Failure),
}

/// Run by the task that commits a config once its outcome is settled: a setup's as soon as the
/// config is in force, while the service handover may still be going on; an update's after its
/// own reconcile. The config guard is still held, so callbacks run in commit order whether or
/// not their request still waits. It may change its caller's own state and make synchronous
/// engine calls; an engine method that waits for the config guard never returns.
pub type OnCommitted = Box<dyn FnOnce(Outcome<'_>) + Send>;

/// What a host sets on whichever runtime is in force. The lock is held while a value is
/// written there and while a committed config's runtime is installed, so that one misses no
/// change.
#[derive(Default)]
struct RuntimeSettings {
    system_dns: Option<Vec<SocketAddr>>,
    /// True while the external controller is configured; gates per-rule stats allocation.
    rule_stats: bool,
}

pub struct Engine {
    initialized: AtomicBool,
    configured: AtomicBool,
    running: AtomicBool,
    lifecycle_observer: StdMutex<Option<LifecycleObserver>>,
    sdk_version: AtomicI32,
    route: Arc<RouteCounters>,
    pub(crate) shared: Shared,
    pub(crate) table: Arc<ConnTable>,
    listeners: Listeners,
    /// `configMu`: one apply or update at a time, with what is in force.
    state: Arc<AsyncMutex<Option<Applied>>>,
    /// Taken after `state`, never the other way round.
    tun: AsyncMutex<TunSlot>,
    tun_config: StdMutex<Option<(TunConfig, Option<Prefix>, bool)>>,
    dns_server: AsyncMutex<Option<DnsServer>>,
    faults: Faults,
    warnings: ArcSwap<ConfigWarnings>,
    runtime_settings: StdMutex<RuntimeSettings>,
    dns_update_seq: AtomicU64,
    pub(crate) mitm: Arc<MitmService>,
    pub(crate) ordered_events: events::OrderedEvents,
    pub(super) lifetime: Arc<Lifetime>,
    pub(crate) pressure: Arc<PressureArbiter>,
    pub(crate) watchdog: MemoryWatchdog,
    pub(super) cli_watchdog: ArcSwap<CoreOptions>,
    pub(super) cli_age_secret_key: ArcSwapOption<String>,
    #[cfg(test)]
    pub(crate) pause_after_setup_read_before_prepare: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    /// The engine's own tasks on its tracker, which only the end of the work they do stops.
    pub(crate) own: Tasks,
    prober: Prober,
    /// Every background task the engine starts; shutdown ends them and waits, so nothing
    /// outlives the engine.
    tasks: TaskTracker,
    /// The last change of state a host keeps. Taken after `state`; held only to
    /// set a value and publish its change, never across a probe or a load.
    pub(crate) intent: Arc<AsyncMutex<u64>>,
    /// Whether the profile's `external-controller` and `secret` count, as they do
    /// when the core runs on its own; a host sets them through `config.patch`.
    profile_controller: AtomicBool,
    selected_file: selected_file::SelectedFile,
    usage: Arc<crate::usage::UsageStore>,
    /// The credential the host's own requests carry through the proxy listeners. A host
    /// sets it through `config.patch` and an apply keeps it, as with the controller.
    host_credential: StdMutex<Option<(String, String)>>,
    /// Released once the apply in progress has answered; until then each
    /// provider's first load keeps its outcome to itself. Released when no
    /// apply holds it.
    answered: StdMutex<CancellationToken>,
}

pub(crate) const NOT_INITIALIZED: &str = "not initialized";

/// Past this, shutdown reports the tasks still running and returns rather than hang on one.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

impl Engine {
    /// Call inside the runtime that should carry the flows.
    pub fn new(config: EngineConfig) -> Arc<Self> {
        let loopback_enabled = !config.android;
        Self::build(config, loopback_enabled, None)
    }

    /// For integration tests only: like [`Engine::new`], with the loopback guard off for
    /// localhost harness setups where unrelated local sockets share a port number with DIRECT.
    #[doc(hidden)]
    pub fn without_loopback_guard(config: EngineConfig) -> Arc<Self> {
        Self::build(config, false, None)
    }

    /// For integration tests only: like [`Engine::new`], joined to a network whose claims the
    /// test writes.
    #[doc(hidden)]
    pub fn with_mesh(config: EngineConfig, mesh: Arc<dyn MeshClaims>) -> Arc<Self> {
        let loopback_enabled = !config.android;
        Self::build(config, loopback_enabled, Some(mesh))
    }

    /// The device's mesh controller for `mesh.*` status, watch, and runtime controls.
    /// Always available: reports `Stopped` when `mesh.tailscale` is not enabled.
    pub fn mesh_control(&self) -> Arc<dyn MeshControl> {
        self.shared.mesh.clone()
    }

    fn build(
        config: EngineConfig,
        loopback_enabled: bool,
        mesh: Option<Arc<dyn MeshClaims>>,
    ) -> Arc<Self> {
        Self::build_with(config, loopback_enabled, mesh, concord_mesh::Mesh::new)
    }

    pub(crate) fn build_with(
        config: EngineConfig,
        loopback_enabled: bool,
        mesh: Option<Arc<dyn MeshClaims>>,
        make_mesh: impl FnOnce(Arc<dyn Platform>, Tasks) -> Arc<concord_mesh::Mesh>,
    ) -> Arc<Self> {
        let events = config.sink;
        let route = Arc::new(RouteCounters::new(events.clone()));
        let loopback_guard = LoopbackGuard::new(loopback_enabled);
        let loopback = loopback_enabled.then(|| loopback_guard.clone());
        let sockets = Arc::new(Sockets::new(config.platform.clone()));
        let tasks = TaskTracker::new();
        let own = Tasks::current(tasks.clone(), CancellationToken::new());
        let table = ConnTable::new(events.clone(), own.clone());
        let tunnel = Tunnel::new(table.clone(), loopback_guard, own.clone());
        let options = Arc::new(ArcSwap::from_pointee(CoreOptions::default()));
        let fetcher = Arc::new(TunnelFetcher {
            tunnel: tunnel.clone(),
            options: options.clone(),
            identity: ArcSwap::from_pointee(Identity {
                user_agent: "clash.meta".to_string(),
                trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            }),
        });
        let geo_store = Arc::new(GeoStore::new(".").with_opener(BoundedGeoOpener::direct()));
        let proxy_tasks = Arc::new(ProxyTasks::new(own.clone()));
        let prober = Prober::new(Arc::new(TunnelProbes {
            tunnel: tunnel.clone(),
            tasks: proxy_tasks.clone(),
            route: route.clone(),
            fetcher: fetcher.clone(),
        }));
        let clock = Arc::new(ClockOffset::default());
        let ordered_events = events::OrderedEvents::new(events.clone(), own.clone());
        let mitm = Arc::new(MitmService::new(
            table.clone(),
            fetcher.clone(),
            ordered_events.clone(),
        ));
        let lifetime = Arc::<Lifetime>::default();
        let pressure = Arc::new(PressureArbiter::new(
            mitm.clone(),
            own.clone(),
            lifetime.clone(),
        ));
        let watchdog = MemoryWatchdog::for_engine(
            table.clone(),
            tunnel.clone(),
            pressure.clone(),
            own.clone(),
        );
        let trust = TrustCache::new(clock.clone());
        let shared = Shared {
            mesh: make_mesh(config.platform.clone(), own.clone()),
            platform: config.platform,
            sockets,
            loopback,
            tunnel,
            route: route.clone(),
            options: Arc::new(Options {
                current: options,
                unified_delay: AtomicBool::new(false),
            }),
            trust,
            clock,
            geo: GeoUpdater::new(geo_store, events.clone(), route.clone(), tasks.clone()),
            events,
            fetcher,
            rule_providers: ArcSwapOption::empty(),
            dns_endpoint: Arc::default(),
            fake_ip_store: Arc::default(),
            android: config.android,
            proxy_tasks,
            scripts: Arc::default(),
            test_mesh: mesh,
        };
        Arc::new(Engine {
            initialized: AtomicBool::new(false),
            configured: AtomicBool::new(false),
            running: AtomicBool::new(false),
            lifecycle_observer: StdMutex::new(None),
            sdk_version: AtomicI32::new(0),
            route,
            shared,
            table: table.clone(),
            listeners: Listeners::native(),
            state: Arc::new(AsyncMutex::new(None)),
            tun: AsyncMutex::default(),
            tun_config: StdMutex::new(None),
            dns_server: AsyncMutex::new(None),
            faults: Faults::default(),
            warnings: ArcSwap::default(),
            runtime_settings: StdMutex::default(),
            dns_update_seq: AtomicU64::new(0),
            mitm,
            ordered_events,
            lifetime,
            pressure,
            watchdog,
            cli_watchdog: ArcSwap::from_pointee(CoreOptions::default()),
            cli_age_secret_key: ArcSwapOption::empty(),
            #[cfg(test)]
            pause_after_setup_read_before_prepare: StdMutex::new(None),
            own,
            prober,
            tasks,
            intent: Arc::new(AsyncMutex::new(0)),
            profile_controller: AtomicBool::new(false),
            selected_file: Default::default(),
            usage: Default::default(),
            host_credential: StdMutex::new(None),
            answered: StdMutex::new(released()),
        })
    }

    /// Reads a regular file inside the home directory for
    /// [`ProfileSource::File`]. The apply waits for no file under the config guard, and refuses
    /// the file if the home has changed since.
    pub async fn read_profile_file(&self, path: String) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |home| home.read(&path).map_err(|source| (path, source)))
            .await?;
        let bytes = bytes.map_err(|(path, source)| Failure::Open { path, source })?;
        Ok(ProfileFile { bytes, home })
    }

    /// As [`Engine::read_profile_file`], for the file a core was started from, opened in its
    /// caller's scope.
    pub async fn read_started_file(
        &self,
        scope: CallerScope,
        path: PathBuf,
    ) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |_| HomeDir::read_scoped(&scope, &path, u64::MAX))
            .await?;
        let bytes = bytes.map_err(|err| Failure::core(err.to_string()))?;
        Ok(ProfileFile { bytes, home })
    }

    /// What `read` returns, and the home that was in force when it was asked.
    async fn read_in_home<T: Send + 'static>(
        &self,
        read: impl FnOnce(&HomeDir) -> T + Send + 'static,
    ) -> Result<(Arc<HomeDir>, T), Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let reader = home.clone();
        let read = self
            .shared
            .proxy_tasks
            .tasks()
            .spawn_blocking_independent(move || read(&reader))
            .await
            .map_err(|err| Failure::core(err.to_string()))?;
        Ok((home, read))
    }

    /// Reads what a request names before its apply is admitted, so no caller's file is waited
    /// for under the config guard. The home returned must still be in force at admission.
    async fn read_source(
        &self,
        ticket: LifeTicket,
        source: ProfileSource,
    ) -> Result<(apply::Source, Option<Arc<HomeDir>>), Failure> {
        Ok(match source {
            ProfileSource::Working => (apply::Source::Working, None),
            ProfileSource::Started => (apply::Source::Started, None),
            ProfileSource::Text(bytes) => (
                apply::Source::Replacement {
                    bytes,
                    persist: true,
                },
                None,
            ),
            ProfileSource::Inline(bytes) => (
                apply::Source::Replacement {
                    bytes,
                    persist: false,
                },
                None,
            ),
            ProfileSource::File(file) => (
                apply::Source::Replacement {
                    bytes: file.bytes,
                    persist: true,
                },
                Some(file.home),
            ),
            ProfileSource::InPlaceFile(file) => (
                apply::Source::Replacement {
                    bytes: file.bytes,
                    persist: false,
                },
                Some(file.home),
            ),
            ProfileSource::Merged { path, overlay } => {
                // A request of an ended lifetime is refused without opening its file.
                self.lifetime.still(ticket)?;
                let name = path.clone();
                let (home, read) = self
                    .read_in_home(move |home| home.read_caller(&name))
                    .await?;
                let source = apply::Source::Merged {
                    path,
                    read,
                    overlay,
                };
                (source, Some(home))
            }
        })
    }

    pub fn home(&self) -> Option<Arc<HomeDir>> {
        self.mitm.current_home()
    }

    pub fn is_android(&self) -> bool {
        self.shared.android
    }

    pub fn set_cli_age_secret_key(&self, key: Option<String>) {
        self.cli_age_secret_key.store(key.map(Arc::new));
    }

    pub(crate) fn cli_age_secret_key(&self) -> Option<String> {
        self.cli_age_secret_key
            .load()
            .as_deref()
            .map(ToOwned::to_owned)
    }

    /// The context a profile this engine applies is loaded in.
    pub fn load_context(&self) -> crate::ops::LoadContext {
        crate::ops::LoadContext {
            home: self.home(),
            android: self.is_android(),
            age_secret_key: self.cli_age_secret_key(),
        }
    }

    fn runtime(&self) -> Option<Arc<concord_tunnel::Runtime>> {
        self.shared.tunnel.runtime()
    }

    pub(crate) fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.runtime().map(|runtime| runtime.outbounds.clone())
    }

    pub fn mitm(&self) -> &MitmService {
        &self.mitm
    }
    #[cfg(test)]
    pub(crate) fn task_count(&self) -> usize {
        self.tasks.len()
    }
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Whether a config, the one applied or the fallback for one rejected, is in force.
    pub fn is_configured(&self) -> bool {
        self.configured.load(Ordering::SeqCst)
    }

    fn set_applied(&self, state: &mut Option<Applied>, applied: Option<Applied>) {
        *state = applied;
        self.configured.store(state.is_some(), Ordering::SeqCst);
    }

    pub fn sdk_version(&self) -> i32 {
        self.sdk_version.load(Ordering::SeqCst)
    }

    /// The first download a config needs goes through the tunnel, so there must be
    /// a route before the first config is in force.
    async fn ensure_bootstrap(&self, home: &Arc<HomeDir>) -> Result<(), Failure> {
        if self.runtime().is_some() {
            return Ok(());
        }
        let built = apply::build(
            &self.shared,
            None,
            home,
            Profile::rejected_empty(),
            &Arc::new(SelectionStore::new()),
            &CoreOptions::default(),
        )
        .await
        .map_err(|err| Failure::core(err.to_string()))?;
        built.globals.put_in_force(&self.shared);
        self.install_runtime(&built.runtime);
        self.shared.tunnel.set_status(TunnelStatus::Inner);
        Ok(())
    }

    pub async fn setup(self: &Arc<Self>, request: SetupRequest) -> Result<(), Failure> {
        self.setup_as(Origin::Host, request).await
    }

    pub async fn setup_as(
        self: &Arc<Self>,
        origin: Origin,
        request: SetupRequest,
    ) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        self.setup_with(ticket, origin, request, None, None)
            .await
            .map(drop)
    }

    /// Returns the warnings of the profile it installed. `host_credential` takes effect with
    /// the request's own profile, before its listeners start.
    pub async fn setup_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        let (source, read_in) = self.read_source(ticket, request.source).await?;
        let state = self.admitted(ticket).await?;
        let mitm_term = self.mitm.snapshot_active()?;
        let home = Arc::clone(mitm_term.home());
        if read_in.is_some_and(|read_in| !Arc::ptr_eq(&read_in, &home)) {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let selections = Arc::new(SelectionStore::new());
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        if !standalone {
            selections.replace_all(request.selected);
        }
        let options = self.merge_options(&request.options);
        let keep_running = standalone && state.is_some();
        let previous = state.as_ref();
        let Candidate {
            mut built,
            limits: mitm_limits,
            save,
            rejected,
        } = self
            .candidate(&home, source, &selections, &options, previous, keep_running)
            .await?;
        built.restore_selections &= standalone;
        let host_credential = host_credential.filter(|_| rejected.is_none());
        built.applied.inbound_tls = reconcile::InboundTls::from_trust(built.trust.clone());
        if !standalone {
            let settled = &mut built.warnings.settled;
            crate::views::host_owns_controller(&mut built.applied.general, settled);
        }
        #[cfg(test)]
        self.pause_after_setup_read().await;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &built.mitm,
                std::mem::take(&mut built.modules),
                mitm_limits,
                built.trust.clone(),
                self.shared.proxy_tasks.tasks(),
            )
            .await?;

        let engine = Arc::clone(self);
        let returned = built.warnings.read();
        self.hand_over(async move {
            let committed = Arc::clone(&engine)
                .commit_prepared_setup(
                    state,
                    home,
                    origin,
                    options,
                    selections,
                    built,
                    prepared_mitm,
                    save,
                    host_credential,
                    on_committed,
                )
                .await;
            engine.lifecycle_changed();
            committed
        })
        .await?;
        rejected.map_or(Ok(returned), Err)
    }

    /// Reads and builds the request's profile in `home`. A core that owns its profile keeps the config it runs over a rejected one, as
    /// mihomo does; a host, or a core running nothing, gets the built-in default.
    async fn candidate(
        &self,
        home: &Arc<HomeDir>,
        source: apply::Source,
        selections: &Arc<SelectionStore>,
        options: &CoreOptions,
        previous: Option<&Applied>,
        keep_running: bool,
    ) -> Result<Candidate, Failure> {
        let loaded =
            match apply::read_profile(&self.shared, home, source, self.cli_age_secret_key()).await?
            {
                Ok((profile, save)) => {
                    Ok((self.mitm.resolve_limits(&profile.mitm)?, profile, save))
                }
                Err(err) => Err(err),
            };
        self.ensure_bootstrap(home).await?;
        let build =
            |profile| apply::build(&self.shared, previous, home, profile, selections, options);
        let err = match loaded {
            Ok((limits, profile, save)) => match build(profile).await {
                Ok(built) => {
                    return Ok(Candidate {
                        built,
                        limits,
                        save,
                        rejected: None,
                    });
                }
                Err(err) => err,
            },
            Err(err) => err,
        };
        if keep_running {
            return Err(Failure::config_kept(err));
        }
        tracing::error!(
            "config apply failed, falling back to the built-in default - no proxies will be available: {err}"
        );
        let Ok(mut built) = build(Profile::rejected_empty()).await else {
            return Err(Failure::config_rejected(err));
        };
        built.applied.fell_back = true;
        built.restore_selections = false;
        Ok(Candidate {
            built,
            limits: concord_mitm::Limits::defaults(),
            save: None,
            rejected: Some(Failure::config_rejected(err)),
        })
    }

    /// Where work the host starts for the engine runs, such as a delay run; shutdown stops it.
    pub fn tasks(&self) -> Tasks {
        self.shared.proxy_tasks.tasks()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// `handleUpdateDns`: the newest value wins however the tasks interleave, and a config
    /// installed meanwhile starts with it.
    pub fn update_system_dns(self: &Arc<Self>, value: String) {
        let seq = self.dns_update_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let engine = self.clone();
        let update = async move {
            let servers: Vec<SocketAddr> = value
                .split(',')
                .filter(|server| !server.is_empty())
                .filter_map(|server| {
                    let parsed = server.parse().ok();
                    if parsed.is_none() {
                        tracing::warn!("[DNS] updateDns: invalid address {server}");
                    }
                    parsed
                })
                .collect();
            let mut held = lock(&engine.runtime_settings);
            if engine.dns_update_seq.load(Ordering::SeqCst) != seq {
                return;
            }
            tracing::info!("[DNS] updateDns {value}");
            held.system_dns = Some(servers.clone());
            if let Some(runtime) = engine.runtime() {
                runtime.dns.set_system_servers(servers);
            }
        };
        self.own.spawn_to_end(update);
    }

    fn publish_change(&self, seq: &mut u64, origin: Origin, change: Change) {
        self.ordered_events.enqueue_state(seq, origin, change);
    }

    /// Holds back the outcome of the first load of every provider the next
    /// apply makes until the guard drops, so a host that answers its own caller
    /// after the apply hears of a provider only once it knows of it.
    pub fn hold_first_loads(&self) -> DropGuard {
        let token = CancellationToken::new();
        {
            let mut answered = lock(&self.answered);
            answered.cancel();
            *answered = token.clone();
        }
        token.drop_guard()
    }

    pub fn set_profile_controller(&self, owned: bool) {
        self.profile_controller.store(owned, Ordering::Relaxed);
    }

    pub async fn dns_query(&self, name: &str, qtype: &str) -> Result<QueryView, Failure> {
        let runtime = self
            .runtime()
            .ok_or_else(|| Failure::core("config is not applied"))?;
        runtime
            .dns
            .query(name, qtype)
            .await
            .map_err(|err| match err {
                QueryError::Exchange(err) => Failure::Io(err),
                other => Failure::InvalidQuery(other),
            })
    }

    pub fn flush_fake_ip(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.flush_fake_ip();
        }
    }

    pub fn clear_effect(&self, profile_id: i64) -> Result<(), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        ops::clear_effect(&home, profile_id)
    }

    pub fn providers(&self) -> Providers<'_> {
        Providers { engine: self }
    }

    pub fn reset_resolver_connections(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.reset_connections();
        }
    }

    pub fn clear_dns_cache(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.clear_cache();
        }
    }

    pub fn flush_smart_cache(&self) {
        if let Some(outbounds) = self.outbounds() {
            outbounds.flush_smart();
        }
    }

    /// A DNS connection opened over the network the device left may stay open and never answer,
    /// so the upstream connections go with the cached answers.
    pub fn network_changed(&self) {
        self.shared.platform.network_changed();
        self.reset_resolver_connections();
        self.clear_dns_cache();
        self.mitm.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.network_changed();
        }
    }

    /// `handleResetNetwork`: connections over a network the device has left would
    /// hang until TCP gives up on them, the probes among them, so the epoch moves.
    pub fn reset_network(&self) {
        self.close_all_connections();
        self.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.reset_sessions();
            outbounds.link_changed();
        }
        self.route.reset(self.is_running());
    }

    pub fn watch_route(&self, watched: bool) -> RouteView {
        self.route.watch(watched)
    }
}

fn released() -> CancellationToken {
    let token = CancellationToken::new();
    token.cancel();
    token
}
