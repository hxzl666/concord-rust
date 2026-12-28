mod pick;

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{CoreError, FlowMeta, OutboundKind, is_refused};
use concord_config::filter::Matcher;
use concord_platform::is_local_exhaustion;
use indexmap::IndexMap;
use tokio::time::Instant;

use crate::TestUrl;
use crate::check::Check;
use crate::health::{HealthWatch, NodeHealth, StatusRanges};
pub use crate::members::{Emptiness, Members};
use crate::node::{Item, Leaf, Node};
use crate::priority::{Priority, normalize_factor};
use crate::provider::ProxyProvider;
use crate::shared::Shared;
use crate::smart::Owner;
use crate::strategy::Strategy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    Yes,
    No,
}

pub enum Policy {
    Select { default_selected: Arc<str> },
    UrlTest { tolerance: u16 },
    Smart { tolerance: u16, priority: Priority },
    Fallback,
    LoadBalance(Strategy),
    Relay,
}

#[cfg(test)]
std::thread_local! {
    static URL_TEST_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FASTEST_MID_SCAN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn take_url_test_scans() -> usize {
    URL_TEST_SCANS.with(|scans| scans.replace(0))
}

#[cfg(test)]
pub(crate) fn set_fastest_mid_scan(hook: impl FnOnce() + 'static) {
    FASTEST_MID_SCAN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
pub(super) fn fire_fastest_mid_scan() {
    let hook = FASTEST_MID_SCAN.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// How a pick was made, for the walk's direct-exit guard.
#[derive(Clone, Copy, Default)]
pub struct PickMeta {
    /// The leaf stands in for an empty group via an explicit `empty-fallback`.
    pub via_empty_fallback: bool,
    /// The picking group is health-checked and every member was known dead
    /// in the snapshot the pick used.
    pub all_dead_health_gated: bool,
}

pub enum Pick {
    Node(Node, PickMeta),
    Rejected { reason: Arc<str>, shown: Arc<str> },
}

impl Pick {
    pub fn name(&self) -> &str {
        match self {
            Pick::Node(node, _) => node.name(),
            Pick::Rejected { shown, .. } => shown,
        }
    }
}

pub(crate) struct GroupParts {
    pub name: Arc<str>,
    pub policy: Policy,
    pub url: TestUrl,
    /// The profile wrote `url:`; a select group without one is not health-gated.
    pub explicit_url: bool,
    pub expected_text: String,
    pub expected: StatusRanges,
    pub disable_udp: bool,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: Arc<Leaf>,
    pub explicit_fallback: bool,
    pub refused: bool,
    pub quarantined: Arc<HashSet<String>>,
    pub own: Vec<Item>,
    pub uses: Vec<Arc<ProxyProvider>>,
    pub use_position: IndexMap<String, i32>,
    pub filter: Vec<Matcher>,
    pub exclude_filter: Vec<Matcher>,
    pub exclude_type: Vec<String>,
    pub own_check: Option<Arc<Check>>,
    pub test_timeout: Duration,
    pub max_failed: u32,
    pub interval: Duration,
    pub shared: Arc<Shared>,
}

type Guarded = Option<(u64, u64, Vec<(usize, usize)>)>;

#[derive(Default)]
struct FastState {
    node: Option<Node>,
    cached: Option<Cached>,
    /// `(health epoch, members id, any member alive)`, for the all-dead gate.
    alive: Option<(u64, u64, bool)>,
    /// `(health epoch, members id, picked index -> live index)` for the
    /// smart/load-balance dead-member guard, so a warm pick at the same
    /// epoch takes no health lock.
    guarded: Guarded,
}

struct Cached {
    epoch: u64,
    members_id: u64,
    pin: Option<Arc<str>>,
    node: Node,
}

#[derive(Default)]
struct FailState {
    count: u32,
    first: Option<Instant>,
    checking: bool,
}

pub struct Group {
    parts: GroupParts,
    members: ArcSwap<Members>,
    next_members_id: AtomicU64,
    health_watch: Arc<HealthWatch>,
    // Also guards a saved pick awaiting the first external provider contents.
    rebuild: Mutex<Option<String>>,
    health: NodeHealth,
    fast: Mutex<FastState>,
    fail: Mutex<FailState>,
    smart: Option<Owner>,
}

impl Group {
    pub(crate) fn new(parts: GroupParts) -> Arc<Group> {
        let smart = match &parts.policy {
            Policy::Smart { tolerance, .. } => Some(Owner::new(
                *tolerance,
                parts.max_failed,
                parts.interval,
                parts.test_timeout,
            )),
            _ => None,
        };
        let mut group = Group {
            members: ArcSwap::from_pointee(Members::empty(parts.uses.len())),
            next_members_id: AtomicU64::new(1),
            health_watch: HealthWatch::new(),
            parts,
            rebuild: Mutex::default(),
            health: NodeHealth::default(),
            fast: Mutex::new(FastState::default()),
            fail: Mutex::new(FailState::default()),
            smart,
        };
        group.members.store(Arc::new(group.compute()));
        if group.parts.uses.is_empty() {
            // `is_current` follows provider versions alone; another reason to recompute needs `own`.
            group.parts.own = Vec::new();
        }
        Arc::new(group)
    }

    pub fn name(&self) -> &Arc<str> {
        &self.parts.name
    }

    pub fn policy(&self) -> &Policy {
        &self.parts.policy
    }

    pub fn type_name(&self) -> &'static str {
        match self.parts.policy {
            Policy::Select { .. } => "Selector",
            Policy::UrlTest { .. } => "URLTest",
            Policy::Smart { .. } => "Smart",
            Policy::Fallback => "Fallback",
            Policy::LoadBalance(_) => "LoadBalance",
            Policy::Relay => "Relay",
        }
    }

    pub fn health(&self) -> &NodeHealth {
        &self.health
    }

    pub fn url(&self) -> &TestUrl {
        &self.parts.url
    }

    pub fn expected_text(&self) -> &str {
        &self.parts.expected_text
    }

    pub fn expected(&self) -> &StatusRanges {
        &self.parts.expected
    }

    pub fn hidden(&self) -> bool {
        self.parts.hidden
    }

    pub fn icon(&self) -> &str {
        &self.parts.icon
    }

    pub fn disable_udp(&self) -> bool {
        self.parts.disable_udp
    }

    pub fn is_load_balance(&self) -> bool {
        matches!(self.parts.policy, Policy::LoadBalance(_))
    }

    pub(crate) fn is_smart(&self) -> bool {
        self.smart.is_some()
    }

    pub(crate) fn current_members_id_if_fresh(&self) -> Option<u64> {
        let members = self.members.load();
        self.is_current(&members).then(|| members.id())
    }

    /// Select, url-test, smart and fallback take a manual pick.
    pub fn is_selectable(&self) -> bool {
        matches!(
            self.parts.policy,
            Policy::Select { .. }
                | Policy::UrlTest { .. }
                | Policy::Smart { .. }
                | Policy::Fallback
        )
    }

    pub fn empty_fallback(&self) -> &Arc<Leaf> {
        &self.parts.empty_fallback
    }

    /// The member a `select` pick would take from `members`, for liveness:
    /// a nested select is only as live as its selected member. `None` when
    /// the selection names a quarantined node the pick would refuse.
    pub(crate) fn selected_member(&self, members: &Members) -> Option<Node> {
        let Policy::Select { default_selected } = &self.parts.policy else {
            return None;
        };
        let chosen = self
            .parts
            .shared
            .selections
            .get(&self.parts.name)
            .or_else(|| Some(default_selected.clone()).filter(|name| !name.is_empty()));
        if let Some(chosen) = chosen {
            if let Some(node) = members.find(&chosen) {
                return Some(node.clone());
            }
            if members.ghosts().iter().any(|ghost| ghost.name == chosen)
                || self.parts.quarantined.contains(&*chosen)
            {
                return None;
            }
        }
        members.nodes().first().cloned()
    }

    pub(crate) fn explicit_empty_fallback(&self) -> Option<&Arc<Leaf>> {
        self.parts
            .explicit_fallback
            .then_some(&self.parts.empty_fallback)
    }

    pub(crate) fn smart(&self) -> Option<&Owner> {
        self.smart.as_ref()
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.parts.shared
    }

    pub(crate) fn health_watch(&self) -> &Arc<HealthWatch> {
        &self.health_watch
    }

    fn watches_health(&self) -> bool {
        matches!(
            self.parts.policy,
            Policy::UrlTest { .. } | Policy::Smart { .. } | Policy::Fallback
        )
    }

    pub(crate) fn test_timeout(&self) -> Duration {
        self.parts.test_timeout
    }

    pub(crate) fn own_check(&self) -> Option<&Arc<Check>> {
        self.parts.own_check.as_ref()
    }

    pub(crate) fn checks(&self) -> impl Iterator<Item = &Arc<Check>> {
        self.parts
            .own_check
            .iter()
            .chain(self.parts.uses.iter().map(|provider| provider.check()))
    }

    pub fn touch(&self) {
        for check in self.checks() {
            check.touch();
        }
    }

    pub fn members(&self) -> Arc<Members> {
        let current = self.members.load_full();
        if self.is_current(&current) {
            return current;
        }
        let mut pending = lock(&self.rebuild);
        let current = self.members.load_full();
        if self.is_current(&current) {
            return current;
        }
        let next = Arc::new(self.compute());
        if let Some(pick) = pending.as_deref() {
            if self.lists(&next, pick) {
                self.parts
                    .shared
                    .selections
                    .restore_provider_pick(&self.parts.name, pick);
                *pending = None;
            } else if !self.awaiting_provider(&next) {
                *pending = None;
            }
        }
        self.members.store(next.clone());
        next
    }

    pub(crate) fn lists(&self, members: &Members, proxy: &str) -> bool {
        members.find(proxy).is_some()
            || (members.emptiness() == Emptiness::Fallback
                && self.parts.explicit_fallback
                && self.empty_fallback().name().as_ref() == proxy)
    }

    fn awaiting_provider(&self, members: &Members) -> bool {
        self.parts
            .uses
            .iter()
            .zip(members.versions())
            .any(|(p, version)| p.is_external() && *version == 0)
    }

    pub(crate) fn restore_pick(&self, proxy: &str) -> bool {
        let members = self.members();
        if self.lists(&members, proxy) {
            return true;
        }
        if self.awaiting_provider(&members) {
            *lock(&self.rebuild) = Some(proxy.to_owned());
        }
        false
    }

    pub(crate) fn cancel_pending_pick(&self) {
        *lock(&self.rebuild) = None;
    }

    fn is_current(&self, members: &Members) -> bool {
        let versions = members.versions();
        self.parts.uses.len() == versions.len()
            && self
                .parts
                .uses
                .iter()
                .zip(versions)
                .all(|(provider, version)| provider.version() == *version)
    }

    fn compute(&self) -> Members {
        let parts = &self.parts;
        let snapshots: Vec<_> = parts.uses.iter().map(|provider| provider.nodes()).collect();
        let versions: Vec<u32> = snapshots
            .iter()
            .map(|snapshot| snapshot.version())
            .collect();

        let mut sections: Vec<(Option<Arc<str>>, Vec<Item>)> = Vec::new();
        let has_own = !parts.own.is_empty();
        if has_own {
            sections.push((None, parts.own.clone()));
        }
        for (provider, snapshot) in parts.uses.iter().zip(&snapshots) {
            let items = if parts.filter.is_empty() {
                snapshot.items().to_vec()
            } else {
                let mut seen = HashSet::new();
                let mut kept = Vec::new();
                for filter in &parts.filter {
                    for item in snapshot.items() {
                        if filter.is_match(item.name()) && seen.insert(item.name().clone()) {
                            kept.push(item.clone());
                        }
                    }
                }
                kept
            };
            sections.push((Some(provider.name().clone()), items));
        }
        let providers_total = sections.len();
        let mut items = self.join(sections, has_own);

        if providers_total > 1 && parts.filter.len() > 1 {
            let mut seen = HashSet::new();
            let mut ordered = Vec::with_capacity(items.len());
            for filter in &parts.filter {
                for item in &items {
                    if filter.is_match(item.name()) && seen.insert(item.name().clone()) {
                        ordered.push(item.clone());
                    }
                }
            }
            for item in &items {
                if seen.insert(item.name().clone()) {
                    ordered.push(item.clone());
                }
            }
            items = ordered;
        }
        if !parts.exclude_filter.is_empty() {
            items.retain(|item| {
                !parts
                    .exclude_filter
                    .iter()
                    .any(|filter| filter.is_match(item.name()))
            });
        }
        if !parts.exclude_type.is_empty() {
            items.retain(|item| {
                !parts
                    .exclude_type
                    .iter()
                    .any(|excluded| item.type_name().eq_ignore_ascii_case(excluded))
            });
        }

        let mut nodes = Vec::with_capacity(items.len());
        let mut ghosts = Vec::new();
        for item in items {
            match item {
                Item::Live(node) => nodes.push(node),
                Item::Ghost(ghost) => ghosts.push(ghost),
            }
        }
        let factors: Box<[f64]> = match &parts.policy {
            Policy::Smart { priority, .. } if !priority.is_empty() => nodes
                .iter()
                .map(|node| normalize_factor(priority.factor(node.name())))
                .collect(),
            _ => Box::new([]),
        };
        let emptiness = if !nodes.is_empty() {
            Emptiness::NotEmpty
        } else if (!ghosts.is_empty() || parts.refused) && !parts.explicit_fallback {
            Emptiness::Quarantined
        } else {
            Emptiness::Fallback
        };
        let id = self.next_members_id.fetch_add(1, Ordering::Relaxed);
        let watch = if self.watches_health() {
            for node in &nodes {
                node.health().watch(&self.health_watch);
            }
            Some(Arc::clone(&self.health_watch))
        } else {
            None
        };
        let nodes = self.shared_with_check(nodes);
        Members::new(id, nodes, ghosts, factors, versions, emptiness, watch)
    }

    fn shared_with_check(&self, nodes: Vec<Node>) -> Arc<[Node]> {
        let checked = self.own_check().and_then(|check| check.static_list());
        match checked {
            Some(own)
                if own.len() == nodes.len() && own.iter().zip(&nodes).all(|(a, b)| a.same(b)) =>
            {
                Arc::clone(own)
            }
            _ => nodes.into(),
        }
    }

    fn join(&self, sections: Vec<(Option<Arc<str>>, Vec<Item>)>, has_own: bool) -> Vec<Item> {
        let positions = &self.parts.use_position;
        if positions.is_empty() || !has_own {
            return sections.into_iter().flat_map(|(_, items)| items).collect();
        }
        let mut sections = sections.into_iter();
        let named = sections.next().map(|(_, items)| items).unwrap_or_default();
        let mut before: Vec<Vec<Item>> = vec![Vec::new(); named.len() + 1];
        for (provider, items) in sections {
            let position = provider
                .as_deref()
                .and_then(|name| positions.get(name))
                .map_or(named.len(), |position| {
                    usize::try_from(*position).unwrap_or(0).min(named.len())
                });
            if let Some(slot) = before.get_mut(position) {
                slot.extend(items);
            }
        }
        let mut out = Vec::new();
        for (index, section) in before.into_iter().enumerate() {
            out.extend(section);
            if let Some(item) = named.get(index) {
                out.push(item.clone());
            }
        }
        out
    }

    /// The members the host lists: the members, or the empty fallback standing in
    /// for none, or nothing when the group refuses.
    pub(crate) fn listed<'a>(&self, members: &'a Members) -> Cow<'a, [Node]> {
        match members.emptiness() {
            Emptiness::NotEmpty => members.nodes().into(),
            Emptiness::Fallback if self.parts.explicit_fallback => {
                vec![Node::Leaf(self.parts.empty_fallback.clone())].into()
            }
            Emptiness::Fallback => Vec::new().into(),
            Emptiness::Quarantined => Vec::new().into(),
        }
    }

    pub fn listing(&self, members: &Members) -> Vec<Arc<str>> {
        #[cfg(test)]
        LISTING_CALLS.with(|calls| calls.set(calls.get() + 1));
        let listed = self.listed(members);
        listed.iter().map(|node| node.name().clone()).collect()
    }

    /// The name the host shows as the current pick; empty for load balancing.
    pub fn now(self: &Arc<Self>, flow: &FlowMeta) -> String {
        self.now_with_members_id(flow).0
    }

    pub(crate) fn now_with_members_id(self: &Arc<Self>, flow: &FlowMeta) -> (String, u64) {
        if self.is_load_balance() {
            return (String::new(), 0);
        }
        let members = self.members();
        let id = members.id();
        let pick = self.pick_with_members(&members, flow, None, Touch::No);
        (pick.name().to_string(), id)
    }

    /// What `proxy.list` shows as `fixed`: a manual pick of an url-test or fallback.
    pub fn fixed(&self) -> String {
        match self.parts.policy {
            Policy::UrlTest { .. } | Policy::Smart { .. } | Policy::Fallback => self
                .parts
                .shared
                .selections
                .get(&self.parts.name)
                .map(|name| name.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// A load balancer answers for its members. Other groups defer unless disabled.
    pub(crate) fn udp_decision(&self) -> Option<bool> {
        (self.disable_udp() || self.is_load_balance()).then_some(!self.disable_udp())
    }

    /// Counts a failed dial through this group. True when enough failed within
    /// the test window, or one was refused outright, that the group should test
    /// its members now. Running out of descriptors or memory says nothing about
    /// the members, and a test would only ask for more; nor does a dial that was
    /// kept off a node.
    pub(crate) fn dial_failed(&self, child: Option<OutboundKind>, err: &io::Error) -> bool {
        if child.is_some_and(|kind| {
            matches!(
                kind,
                OutboundKind::Direct
                    | OutboundKind::Compatible
                    | OutboundKind::Reject
                    | OutboundKind::RejectDrop
                    | OutboundKind::Pass
                    | OutboundKind::PassRule
            )
        }) || matches!(
            CoreError::find(err),
            Some(CoreError::UdpUnsupported(_) | CoreError::BarredNode(_))
        ) || is_local_exhaustion(err)
        {
            return false;
        }
        let mut fail = lock(&self.fail);
        let refused = is_refused(err);
        let trigger = if refused {
            true
        } else {
            fail.count += 1;
            if fail.count == 1 {
                fail.first = Some(Instant::now());
                false
            } else if fail
                .first
                .is_some_and(|first| first.elapsed() > self.parts.test_timeout)
            {
                fail.count = 0;
                false
            } else {
                fail.count >= self.parts.max_failed
            }
        };
        if trigger && !fail.checking {
            fail.checking = true;
            return true;
        }
        false
    }

    pub(crate) fn dial_succeeded(&self) {
        let mut fail = lock(&self.fail);
        if !fail.checking {
            fail.count = 0;
        }
    }

    pub(crate) fn finish_checking(&self) {
        let mut fail = lock(&self.fail);
        fail.checking = false;
        fail.count = 0;
    }
}

#[cfg(test)]
thread_local! {
    static LISTING_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_listing_calls() -> usize {
    LISTING_CALLS.with(|calls| calls.replace(0))
}
