use std::fmt;
use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::Tasks;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::device::{Device, Keeper, TunDevice};
use crate::dns::{DnsHijack, DnsMatcher};
use crate::options::TunOptions;
use crate::route::{
    self, IfaceInfo, Op, Os, Plan, RouteBackend, RouteSession, RuleRange, Step, Swept,
};
use crate::stack::{Congestion, DnsConfig, FlowSink, NetStack, StackOptions, StackStats};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStep {
    DnsRules,
    Device,
    Routes,
}

impl fmt::Display for StartStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StartStep::DnsRules => "dns-hijack rules",
            StartStep::Device => "tun device",
            StartStep::Routes => "routes",
        })
    }
}

/// Which step of `start` failed. By the time this is returned everything done before the
/// failing step has been undone, and what could not be is logged.
#[derive(Debug, thiserror::Error)]
#[error("tun start failed at {step}: {detail}")]
pub struct StartError {
    pub step: StartStep,
    pub kind: io::ErrorKind,
    pub detail: String,
}

pub enum DeviceSource {
    Create,
    /// The descriptor of an Android `VpnService` interface.
    #[cfg(unix)]
    Adopt(std::os::fd::OwnedFd),
}

pub struct TunDeps {
    pub sink: Arc<dyn FlowSink>,
    pub dns: Option<Arc<dyn DnsHijack>>,
    pub congestion: Congestion,
    pub exclusion: Option<Arc<dyn SelfExclusion>>,
    /// Where each generation's task, its stack and its DNS answers run.
    pub tasks: Tasks,
}

/// Keeps the core's own sockets off the device while the device's routes are in place.
pub trait SelfExclusion: Send + Sync {
    /// The device is open and no route leads to it yet.
    fn exclude(&self, device: &str);

    /// The device is closed, or never had routes.
    fn release(&self);
}

pub(crate) type BoxedBackend = Box<dyn RouteBackend>;

#[async_trait]
impl RouteBackend for BoxedBackend {
    async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
        (**self).apply(op, step).await
    }

    async fn sweep_rules(&mut self, range: RuleRange) -> io::Result<Swept> {
        (**self).sweep_rules(range).await
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct NullBackend;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[async_trait]
impl RouteBackend for NullBackend {
    async fn apply(&mut self, _op: Op, _step: &Step) -> io::Result<()> {
        Ok(())
    }
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(unused_variables, reason = "only netlink drives a connection")
)]
fn platform_backend(tasks: &Tasks) -> io::Result<BoxedBackend> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(route::NetlinkBackend::connect(tasks)?))
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        Ok(Box::new(route::ManagerBackend::default()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(Box::new(NullBackend))
    }
}

pub(crate) struct Platform {
    pub device_name: String,
    pub backend: BoxedBackend,
    pub plan: Plan,
}

/// Fires once a generation's task is gone: ended after its teardown, or dropped before it ran.
#[derive(Clone, Debug)]
pub struct Finished(CancellationToken);

impl Finished {
    pub async fn wait(&self) {
        self.0.cancelled().await;
    }
}

pub struct Starting {
    finished: Finished,
    result: oneshot::Receiver<Result<TunRunner, StartError>>,
}

impl Starting {
    pub fn finished(&self) -> Finished {
        self.finished.clone()
    }

    pub async fn wait(self) -> Result<TunRunner, StartError> {
        self.result.await.unwrap_or_else(|_| {
            Err(failed(
                StartStep::Device,
                &io::Error::other("the tun task ended"),
            ))
        })
    }
}

/// The generation belongs to its own task; the runner only asks it to close.
pub struct TunRunner {
    device_name: String,
    stats: Arc<StackStats>,
    notes: Vec<String>,
    stack_ended: CancellationToken,
    /// Resolves once the generation is undone, or its task is gone.
    closing: oneshot::Receiver<()>,
    /// The only sender: dropping it is the request to close.
    close: oneshot::Sender<()>,
}

fn failed(step: StartStep, err: &io::Error) -> StartError {
    StartError {
        step,
        kind: err.kind(),
        detail: err.to_string(),
    }
}

/// Creates the device with every address of `options`; on Linux, IPv4 addresses after the
/// first go on through netlink once it exists.
async fn create_device(options: &TunOptions) -> io::Result<TunDevice> {
    let device = TunDevice::create(options)?;
    #[cfg(target_os = "linux")]
    {
        let index = device
            .index()
            .ok_or_else(|| io::Error::other("the device has no interface index"))?;
        crate::device::add_ipv4_addresses(index, &options.inet4_address).await?;
    }
    Ok(device)
}

/// An adopted descriptor's opener owns its routes, as for a sing-tun `FileDescriptor`
/// (`tun_linux.go:331-339`), so it is planned as a platform without any.
fn routes_on(source: &DeviceSource) -> Os {
    match source {
        DeviceSource::Create => Os::current(),
        #[cfg(unix)]
        DeviceSource::Adopt(_) => Os::Other,
    }
}

async fn open(
    options: &TunOptions,
    source: DeviceSource,
    tasks: &Tasks,
) -> Result<(TunDevice, Keeper, Platform), StartError> {
    let os = routes_on(&source);
    let device = match source {
        DeviceSource::Create => create_device(options).await,
        #[cfg(unix)]
        DeviceSource::Adopt(fd) => TunDevice::adopt(fd),
    }
    .map_err(|err| failed(StartStep::Device, &err))?;
    let keeper = device
        .keeper()
        .map_err(|err| failed(StartStep::Device, &err))?;
    let iface = IfaceInfo {
        name: device.name().to_owned(),
        index: device.index().unwrap_or(0),
    };
    let plan = route::plan(os, options, &iface).map_err(|err| failed(StartStep::Routes, &err))?;
    let backend = platform_backend(tasks).map_err(|err| failed(StartStep::Routes, &err))?;
    let platform = Platform {
        device_name: iface.name,
        backend,
        plan,
    };
    Ok((device, keeper, platform))
}

struct Handoff(oneshot::Sender<Result<TunRunner, StartError>>);

impl Handoff {
    fn fail(self, err: StartError) {
        let _ = self.0.send(Err(err));
    }
}

/// Without a runtime the task is dropped unpolled, which still fires `finished`.
fn launch<F, W>(tasks: &Tasks, work: F) -> Starting
where
    F: FnOnce(Handoff) -> W,
    W: Future<Output = ()> + Send + 'static,
{
    let token = CancellationToken::new();
    let finished = Finished(token.clone());
    let (handoff, result) = oneshot::channel();
    let ended = token.drop_guard();
    let work = work(Handoff(handoff));
    tasks.spawn_to_end(async move {
        let _ended = ended;
        work.await;
    });
    Starting { finished, result }
}

struct Generation {
    stop: CancellationToken,
    stack: Option<JoinHandle<Option<io::Result<()>>>>,
    session: Option<RouteSession<BoxedBackend>>,
    exclusion: Option<Arc<dyn SelfExclusion>>,
    keeper: Keeper,
}

impl Generation {
    /// sing-box's order (`lifecycle.go:128-142`). On Linux and macOS the device closes last; a
    /// Windows adapter goes with the stack. Returns how the stack ended.
    async fn close(&mut self) -> io::Result<()> {
        self.stop.cancel();
        let stack = match self.stack.take() {
            Some(task) => match task.await {
                Ok(outcome) => outcome.unwrap_or(Ok(())),
                Err(err) => Err(io::Error::other(err)),
            },
            None => Ok(()),
        };
        if let Err(err) = &stack {
            tracing::warn!("tun stack stopped: {err}");
        }
        if let Some(session) = self.session.take() {
            for failure in session.teardown().await {
                tracing::error!(%failure, "route teardown failed");
            }
        }
        drop(std::mem::take(&mut self.keeper));
        // A route that could not be deleted leads to the device until it closes.
        if let Some(exclusion) = self.exclusion.take() {
            exclusion.release();
        }
        stack
    }
}

impl Drop for Generation {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// A generation that started, with what its task keeps to close it.
struct Live {
    runner: TunRunner,
    generation: Generation,
    closed: oneshot::Receiver<()>,
    /// Held until the generation is undone.
    undone: oneshot::Sender<()>,
}

/// `starting` owns whatever a start takes, so a failed one has let go of it before the
/// failure is reported.
async fn run(handoff: Handoff, starting: impl Future<Output = Result<Live, StartError>>) {
    let Live {
        runner,
        mut generation,
        closed,
        undone,
    } = match starting.await {
        Ok(live) => live,
        Err(err) => return handoff.fail(err),
    };
    // A runner nobody reads still closes: dropping it drops `close`.
    let _ = handoff.0.send(Ok(runner));
    let _ = closed.await;
    let _ = generation.close().await;
    drop(undone);
}

async fn bring_up<D: Device>(
    options: TunOptions,
    device: D,
    keeper: Keeper,
    platform: Platform,
    deps: TunDeps,
    dns: Option<Arc<DnsConfig>>,
) -> Result<Live, StartError> {
    let TunDeps {
        sink,
        congestion,
        exclusion,
        tasks,
        ..
    } = deps;
    let stats = Arc::new(StackStats::default());
    let stack_options = StackOptions {
        mtu: options.effective_mtu(),
        max_tcp_flows: options.max_tcp_flows,
        broadcast: options.inet4_broadcast(),
        udp_timeout: options.udp_timeout,
        disable_icmp_forwarding: options.disable_icmp_forwarding,
        congestion,
        dns,
        stats: Arc::clone(&stats),
        tasks: tasks.clone(),
    };
    let stop = CancellationToken::new();
    let mut generation = Generation {
        stop: stop.clone(),
        stack: None,
        session: None,
        exclusion: None,
        keeper,
    };
    let (work, ready) = match NetStack::new(stack_options).prepare(device, sink, stop) {
        Ok(prepared) => prepared,
        Err(err) => return Err(failed(StartStep::Device, &err)),
    };
    let stack_ended = CancellationToken::new();
    let ended = stack_ended.clone().drop_guard();
    generation.stack = Some(tasks.spawn_returning(async move {
        let _ended = ended;
        work.await
    }));
    if let Err(error) = ready.await {
        let failure = generation.close().await.err().unwrap_or(error);
        return Err(failed(StartStep::Device, &failure));
    }

    let Platform {
        device_name,
        backend,
        plan,
    } = platform;
    if let Some(exclusion) = exclusion {
        exclusion.exclude(&device_name);
        generation.exclusion = Some(exclusion);
    }
    let session = generation.session.insert(RouteSession::new(backend, plan));
    let notes = match session.install().await {
        Ok(notes) => notes,
        Err(err) => {
            let _ = generation.close().await;
            return Err(StartError {
                step: StartStep::Routes,
                kind: io::ErrorKind::Other,
                detail: err.to_string(),
            });
        }
    };

    let (close, closed) = oneshot::channel::<()>();
    let (undone, closing) = oneshot::channel();
    let runner = TunRunner {
        device_name,
        stats,
        notes,
        stack_ended,
        closing,
        close,
    };
    Ok(Live {
        runner,
        generation,
        closed,
        undone,
    })
}

async fn begin(
    options: TunOptions,
    source: DeviceSource,
    deps: TunDeps,
) -> Result<Live, StartError> {
    let dns = dns_config(&options, &deps)?;
    let (device, keeper, platform) = open(&options, source, &deps.tasks).await?;
    bring_up(options, device, keeper, platform, deps, dns).await
}

impl TunRunner {
    /// Returns at once; the generation is undone whoever stops waiting for it.
    pub fn start(options: &TunOptions, source: DeviceSource, deps: TunDeps) -> Starting {
        let options = options.clone();
        let tasks = deps.tasks.clone();
        launch(&tasks, move |handoff| {
            run(handoff, begin(options, source, deps))
        })
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn start_with<D: Device>(
        options: &TunOptions,
        device: D,
        keeper: Keeper,
        platform: Platform,
        deps: TunDeps,
        dns: Option<Arc<DnsConfig>>,
    ) -> Starting {
        let options = options.clone();
        let tasks = deps.tasks.clone();
        launch(&tasks, move |handoff| {
            run(
                handoff,
                bring_up(options, device, keeper, platform, deps, dns),
            )
        })
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn stats(&self) -> &Arc<StackStats> {
        &self.stats
    }

    /// Non-fatal observations from start: stale rules removed, options the platform ignores.
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The stack stopped on its own; the routes stay until the owner stops the runner.
    pub fn is_finished(&self) -> bool {
        self.stack_ended.is_cancelled()
    }

    pub async fn stop(self) {
        let TunRunner { closing, close, .. } = self;
        drop(close);
        let _ = closing.await;
    }
}

fn dns_config(options: &TunOptions, deps: &TunDeps) -> Result<Option<Arc<DnsConfig>>, StartError> {
    let Some(handler) = deps.dns.clone() else {
        return Ok(None);
    };
    let matcher = DnsMatcher::parse(options.dns_hijack.iter().map(String::as_str))
        .map_err(|err| StartError {
            step: StartStep::DnsRules,
            kind: io::ErrorKind::InvalidInput,
            detail: err.to_string(),
        })?
        .with_interface_addresses(&options.inet4_address)
        .with_interface_addresses(&options.inet6_address);
    Ok((!matcher.is_empty()).then(|| Arc::new(DnsConfig { matcher, handler })))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use concord_common::sync::lock;
    use concord_common::{BoxStream, FlowKey, UdpReply};
    use futures_util::task::AtomicWaker;

    use super::*;

    use crate::options::Prefix;
    use crate::route::fake::{Gate, Recorder};
    use crate::testing::{FakeDevice, fake_device};

    struct Null;

    impl FlowSink for Null {
        fn tcp(&self, _flow: FlowKey, _stream: BoxStream) {}

        fn udp(&self, _flow: FlowKey, _payload: &[u8], _reply: &Arc<dyn UdpReply>) {}
    }

    fn options() -> TunOptions {
        TunOptions {
            auto_route: true,
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            ..TunOptions::default()
        }
    }

    fn deps(exclusion: Option<Arc<dyn SelfExclusion>>) -> TunDeps {
        TunDeps {
            sink: Arc::new(Null),
            dns: None,
            congestion: Congestion::Cubic,
            exclusion,
            tasks: Tasks::current(Default::default(), Default::default()),
        }
    }

    fn platform(os: Os, options: &TunOptions, recorder: Recorder) -> Platform {
        let iface = IfaceInfo {
            name: "tun0".into(),
            index: 3,
        };
        Platform {
            plan: route::plan(os, options, &iface).unwrap(),
            device_name: iface.name,
            backend: Box::new(recorder),
        }
    }

    const WHOLE_PLAN_UNDONE: [&str; 4] = [
        "dns on tun0",
        "rules 9000-9010",
        "route 0.0.0.0/0 via 198.18.0.2",
        "rp_filter on tun0",
    ];

    fn start(options: &TunOptions, recorder: Recorder) -> Starting {
        let (device, _net) = fake_device(8, 2048);
        TunRunner::start_with(
            options,
            device,
            Keeper::default(),
            platform(Os::Linux, options, recorder),
            deps(None),
            None,
        )
    }

    fn count(recorder: &Recorder, op: Op) -> usize {
        lock(&recorder.log).iter().filter(|(o, _)| *o == op).count()
    }

    /// The deletes after the install, the install's own sweep left out.
    fn undone(recorder: &Recorder) -> Vec<String> {
        lock(&recorder.log)
            .iter()
            .skip_while(|(op, what)| *op == Op::Add || what == "rules 9000-9010")
            .map(|(_, what)| what.clone())
            .collect()
    }

    fn done(finished: &Finished) -> bool {
        futures_util::FutureExt::now_or_never(finished.wait()).is_some()
    }

    async fn ended(finished: Finished) {
        tokio::time::timeout(Duration::from_secs(5), finished.wait())
            .await
            .expect("the generation did not end");
    }

    #[tokio::test]
    async fn start_installs_the_plan_and_stop_undoes_the_whole_of_it() {
        let recorder = Recorder::default();
        let starting = start(&options(), recorder.clone());
        let finished = starting.finished();
        let runner = starting.wait().await.unwrap();
        assert!(count(&recorder, Op::Add) > 5);
        assert!(!runner.is_finished());
        runner.stop().await;
        assert!(done(&finished));
        assert_eq!(undone(&recorder), WHOLE_PLAN_UNDONE);
    }

    #[tokio::test]
    async fn a_failing_route_step_reports_routes_and_undoes_the_whole_plan() {
        let recorder = Recorder {
            fail_add_at: Some(3),
            ..Recorder::default()
        };
        let starting = start(&options(), recorder.clone());
        let finished = starting.finished();
        let err = match starting.wait().await {
            Ok(_) => panic!("start should fail"),
            Err(err) => err,
        };
        assert!(done(&finished), "the failure comes after the undo");
        assert_eq!(err.step, StartStep::Routes);
        assert_eq!(count(&recorder, Op::Add), 4);
        let deletes: Vec<_> = lock(&recorder.log)
            .iter()
            .filter(|(o, _)| *o == Op::Delete)
            .map(|(_, d)| d.clone())
            .collect();
        assert_eq!(deletes[0], "rules 9000-9010");
        assert_eq!(
            deletes[1..],
            WHOLE_PLAN_UNDONE[1..],
            "all but the DNS step went in"
        );
    }

    /// A fake device whose stack can be made to fail, and which logs how many route
    /// operations had happened when the stack let go of it.
    struct Watched {
        inner: FakeDevice,
        routes: Recorder,
        dropped: Arc<Mutex<Option<usize>>>,
        fail: Arc<AtomicBool>,
        waker: Arc<AtomicWaker>,
    }

    impl Device for Watched {
        fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            self.waker.register(cx.waker());
            if self.fail.load(Ordering::SeqCst) {
                return Poll::Ready(Err(io::Error::other("device gone")));
            }
            self.inner.poll_recv(cx, buf)
        }

        fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
            self.inner.poll_send(cx, packet)
        }
    }

    impl Drop for Watched {
        fn drop(&mut self) {
            *lock(&self.dropped) = Some(lock(&self.routes.log).len());
        }
    }

    /// The route operations the recorder had seen at each exclude and release.
    struct Excluded {
        routes: Recorder,
        seen: Mutex<Vec<(&'static str, usize)>>,
    }

    impl SelfExclusion for Excluded {
        fn exclude(&self, device: &str) {
            assert_eq!(device, "tun0");
            let done = lock(&self.routes.log).len();
            lock(&self.seen).push(("exclude", done));
        }

        fn release(&self) {
            let done = lock(&self.routes.log).len();
            lock(&self.seen).push(("release", done));
        }
    }

    /// What had happened when the device's last descriptor closed: route operations, and
    /// exclusion calls.
    struct Closed {
        routes: Recorder,
        excluded: Arc<Excluded>,
        seen: Arc<Mutex<Option<(usize, usize)>>>,
    }

    impl Drop for Closed {
        fn drop(&mut self) {
            let routes = lock(&self.routes.log).len();
            let excluded = lock(&self.excluded.seen).len();
            *lock(&self.seen) = Some((routes, excluded));
        }
    }

    struct Probe {
        recorder: Recorder,
        excluded: Arc<Excluded>,
        stack_let_go: Arc<Mutex<Option<usize>>>,
        device_closed: Arc<Mutex<Option<(usize, usize)>>>,
        fail: Arc<AtomicBool>,
        waker: Arc<AtomicWaker>,
    }

    fn probed(recorder: Recorder, os: Os) -> (Starting, Probe) {
        let excluded = Arc::new(Excluded {
            routes: recorder.clone(),
            seen: Mutex::default(),
        });
        let probe = Probe {
            recorder: recorder.clone(),
            excluded: Arc::clone(&excluded),
            stack_let_go: Arc::default(),
            device_closed: Arc::default(),
            fail: Arc::default(),
            waker: Arc::default(),
        };
        let (inner, _net) = fake_device(8, 2048);
        let device = Watched {
            inner,
            routes: recorder.clone(),
            dropped: Arc::clone(&probe.stack_let_go),
            fail: Arc::clone(&probe.fail),
            waker: Arc::clone(&probe.waker),
        };
        let keeper = Keeper {
            _held: Some(Box::new(Closed {
                routes: recorder.clone(),
                excluded: Arc::clone(&excluded),
                seen: Arc::clone(&probe.device_closed),
            })),
        };
        let starting = TunRunner::start_with(
            &options(),
            device,
            keeper,
            platform(os, &options(), recorder),
            deps(Some(excluded)),
            None,
        );
        (starting, probe)
    }

    impl Probe {
        /// The stack let go before the first delete, the device closed after the last, and the
        /// release came only once the device was closed.
        fn closed_in_order(&self, installed: usize) {
            let done = lock(&self.recorder.log).len();
            assert_eq!(*lock(&self.stack_let_go), Some(installed));
            assert_eq!(
                *lock(&self.excluded.seen),
                [("exclude", 0), ("release", done)]
            );
            assert_eq!(*lock(&self.device_closed), Some((done, 1)));
        }
    }

    #[tokio::test]
    async fn stop_and_drop_close_in_one_order() {
        for dropped in [false, true] {
            let recorder = Recorder::default();
            let (starting, probe) = probed(recorder.clone(), Os::Linux);
            let finished = starting.finished();
            let runner = starting.wait().await.unwrap();
            let installed = lock(&recorder.log).len();
            if dropped {
                drop(runner);
            } else {
                runner.stop().await;
            }
            ended(finished).await;
            assert_eq!(undone(&recorder), WHOLE_PLAN_UNDONE);
            probe.closed_in_order(installed);
        }
    }

    #[tokio::test]
    async fn cancelling_start_after_an_add_went_in_still_closes() {
        let gate = Gate::new(Op::Add, 1);
        let recorder = Recorder {
            gate: Some(Arc::clone(&gate)),
            ..Recorder::default()
        };
        let (starting, probe) = probed(recorder.clone(), Os::Linux);
        let finished = starting.finished();
        tokio::select! {
            biased;
            () = gate.reached.notified() => {}
            _ = starting.wait() => panic!("the start finished past the gate"),
        }
        gate.release.notify_one();
        ended(finished).await;
        assert_eq!(undone(&recorder), WHOLE_PLAN_UNDONE);
        probe.closed_in_order(count(&recorder, Op::Add) + 1);
    }

    #[tokio::test]
    async fn a_runner_sent_but_never_read_closes() {
        let recorder = Recorder::default();
        let (starting, probe) = probed(recorder.clone(), Os::Linux);
        let finished = starting.finished();
        while starting.result.is_empty() {
            tokio::task::yield_now().await;
        }
        let installed = lock(&recorder.log).len();
        drop(starting);
        ended(finished).await;
        assert_eq!(undone(&recorder), WHOLE_PLAN_UNDONE);
        probe.closed_in_order(installed);
    }

    #[tokio::test]
    async fn a_stack_that_ends_on_its_own_keeps_its_routes_until_stopped() {
        let recorder = Recorder::default();
        let (starting, probe) = probed(recorder.clone(), Os::Linux);
        let finished = starting.finished();
        let runner = starting.wait().await.unwrap();
        let installed = lock(&recorder.log).len();
        probe.fail.store(true, Ordering::SeqCst);
        probe.waker.wake();
        runner.stack_ended.cancelled().await;
        assert!(runner.is_finished());
        assert!(!done(&finished));
        assert_eq!(lock(&recorder.log).len(), installed, "nothing undone yet");
        assert_eq!(*lock(&probe.device_closed), None);
        runner.stop().await;
        assert_eq!(undone(&recorder), WHOLE_PLAN_UNDONE);
    }

    struct Held(Arc<AtomicUsize>);

    impl Drop for Held {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl RouteBackend for Held {
        async fn apply(&mut self, _op: Op, _step: &Step) -> io::Result<()> {
            Ok(())
        }
    }

    /// What `look` sees as the start's result is sent: the receiver waits first, so its waker
    /// runs inside the send.
    async fn seen_at_send<T: Send + 'static>(
        starting: &mut Starting,
        look: impl Fn() -> T + Send + Sync + 'static,
    ) -> T {
        struct Witness<T, F> {
            look: F,
            seen: Mutex<Option<T>>,
            woke: tokio::sync::Notify,
        }

        impl<T: Send + 'static, F: Fn() -> T + Send + Sync + 'static> std::task::Wake for Witness<T, F> {
            fn wake(self: Arc<Self>) {
                lock(&self.seen).get_or_insert_with(&self.look);
                self.woke.notify_one();
            }
        }

        let witness = Arc::new(Witness {
            look,
            seen: Mutex::new(None),
            woke: tokio::sync::Notify::new(),
        });
        let waker = std::task::Waker::from(Arc::clone(&witness));
        let polled = std::future::Future::poll(
            std::pin::Pin::new(&mut starting.result),
            &mut Context::from_waker(&waker),
        );
        assert!(polled.is_pending(), "the start ended before anyone waited");
        witness.woke.notified().await;
        lock(&witness.seen).take().unwrap()
    }

    #[tokio::test]
    async fn a_failed_start_lets_go_of_the_device_and_the_routes_before_it_reports() {
        struct Unprepared;

        impl Device for Unprepared {
            fn poll_recv(&self, _cx: &mut Context<'_>, _buf: &mut [u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_send(&self, _cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(packet.len()))
            }

            fn prepare(self) -> io::Result<Self> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let released = Arc::new(AtomicUsize::new(0));
        let platform = Platform {
            device_name: "tun0".into(),
            backend: Box::new(Held(Arc::clone(&released))),
            plan: Plan::default(),
        };
        let keeper = Keeper {
            _held: Some(Box::new(Held(Arc::clone(&released)))),
        };
        let mut starting =
            TunRunner::start_with(&options(), Unprepared, keeper, platform, deps(None), None);
        let count = Arc::clone(&released);
        let at_send = seen_at_send(&mut starting, move || count.load(Ordering::SeqCst)).await;
        assert_eq!(at_send, 2);
        assert!(starting.wait().await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_adopted_device_installs_and_sweeps_nothing() {
        let recorder = Recorder::default();
        let (fd, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let os = routes_on(&DeviceSource::Adopt(fd.into()));
        let (starting, probe) = probed(recorder.clone(), os);
        let runner = starting.wait().await.unwrap();
        assert!(lock(&recorder.log).is_empty());
        runner.stop().await;
        assert!(lock(&recorder.log).is_empty());
        probe.closed_in_order(0);
    }

    struct Echo;

    #[async_trait]
    impl DnsHijack for Echo {
        async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
            Some(query.to_vec())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_start_refused_on_its_dns_rules_has_closed_the_descriptor_it_was_given() {
        // A child another test is spawning holds this process's descriptors until it execs,
        // and the peer reads no end of file meanwhile.
        concord_test_support::in_test_process(
            "runner::tests::a_start_refused_on_its_dns_rules_has_closed_the_descriptor_it_was_given",
            exercise_refused_start_descriptor(),
        )
        .await;
    }

    #[cfg(unix)]
    async fn exercise_refused_start_descriptor() {
        use std::io::Read;

        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut o = options();
        o.dns_hijack = vec!["not an address".into()];
        let deps = TunDeps {
            dns: Some(Arc::new(Echo)),
            ..deps(None)
        };
        let mut starting = TunRunner::start(&o, DeviceSource::Adopt(theirs.into()), deps);
        let at_send = seen_at_send(&mut starting, move || {
            matches!((&ours).read(&mut [0; 1]), Ok(0))
        })
        .await;
        assert!(
            at_send,
            "the descriptor was still open when the failure was sent"
        );
        let Err(err) = starting.wait().await else {
            panic!("the rule should be refused");
        };
        assert_eq!(err.step, StartStep::DnsRules);
    }

    #[tokio::test]
    async fn a_bad_dns_hijack_entry_fails_before_anything_is_touched() {
        let mut o = options();
        o.dns_hijack = vec!["not an address".into()];
        let deps = TunDeps {
            dns: Some(Arc::new(Echo)),
            ..deps(None)
        };
        let err = match dns_config(&o, &deps) {
            Ok(_) => panic!("rule should be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.step, StartStep::DnsRules);
        o.dns_hijack = vec!["any:53".into()];
        assert!(dns_config(&o, &deps).unwrap().is_some());
    }

    #[tokio::test]
    async fn restarting_with_changed_options_installs_the_new_plan() {
        let recorder = Recorder::default();
        let first = start(&options(), recorder.clone()).wait().await.unwrap();
        first.stop().await;
        let mut changed = options();
        changed.auto_route = false;
        let before = lock(&recorder.log).len();
        let second = start(&changed, recorder.clone()).wait().await.unwrap();
        let added: Vec<_> = lock(&recorder.log)
            .iter()
            .skip(before)
            .filter(|(op, _)| *op == Op::Add)
            .map(|(_, step)| step.clone())
            .collect();
        assert_eq!(added, ["rp_filter on tun0"]);
        second.stop().await;
    }

    #[tokio::test]
    async fn android_style_platforms_install_no_routes() {
        let recorder = Recorder::default();
        let (device, _net) = fake_device(8, 2048);
        let runner = TunRunner::start_with(
            &options(),
            device,
            Keeper::default(),
            platform(Os::Other, &options(), recorder.clone()),
            deps(None),
            None,
        )
        .wait()
        .await
        .unwrap();
        assert_eq!(count(&recorder, Op::Add), 0);
        runner.stop().await;
    }
}
