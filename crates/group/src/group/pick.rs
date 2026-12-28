use std::sync::Arc;

use concord_common::FlowMeta;
use concord_common::sync::lock;

use super::{Cached, Emptiness, Group, Members, Node, Pick, PickMeta, Policy, Touch};
#[cfg(test)]
use super::{URL_TEST_SCANS, fire_fastest_mid_scan};
use crate::TestUrl;

impl Group {
    pub fn pick(self: &Arc<Self>, flow: &FlowMeta, host: Option<&str>, touch: Touch) -> Pick {
        if touch == Touch::Yes {
            self.touch();
        }
        let members = self.members();
        self.pick_with_members(&members, flow, host, touch)
    }

    /// A health-checked group whose members are all known dead. The walk
    /// refuses a direct exit through such a group; a dead proxy still dials.
    pub(crate) fn all_dead_health_gated_now(&self) -> bool {
        self.all_dead_health_gated(&self.members())
    }

    fn all_dead_health_gated(&self, members: &Arc<Members>) -> bool {
        matches!(
            self.parts.policy,
            Policy::UrlTest { .. }
                | Policy::Smart { .. }
                | Policy::Fallback
                | Policy::LoadBalance(_)
        ) && members.emptiness() == Emptiness::NotEmpty
            && !self.any_alive(members)
    }

    fn empty_pick(&self, members: &Arc<Members>) -> Option<Pick> {
        match members.emptiness() {
            Emptiness::Fallback => {
                // Fail closed: the default empty fallback is COMPATIBLE, a direct
                // outbound. Only an `empty-fallback` the profile wrote may stand
                // in for an empty group; a group emptied by a provider that has
                // not loaded, a filter that matched nothing, or members that
                // were all set aside must refuse rather than leak direct.
                if self.parts.explicit_fallback {
                    return Some(Pick::Node(
                        Node::Leaf(self.parts.empty_fallback.clone()),
                        PickMeta {
                            via_empty_fallback: true,
                            all_dead_health_gated: false,
                        },
                    ));
                }
                Some(Pick::Rejected {
                    reason: Arc::from(format!(
                        "group {} has no available members",
                        self.parts.name
                    )),
                    shown: Arc::from(""),
                })
            }
            Emptiness::Quarantined => {
                let shown = members
                    .ghosts()
                    .first()
                    .map(|ghost| ghost.name.clone())
                    .unwrap_or_default();
                Some(Pick::Rejected {
                    reason: Arc::from(format!(
                        "every node of group {} is not supported by this core",
                        self.parts.name
                    )),
                    shown,
                })
            }
            Emptiness::NotEmpty => None,
        }
    }

    pub(super) fn pick_with_members(
        self: &Arc<Self>,
        members: &Arc<Members>,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Pick {
        // Stamped after the pick, on the same members snapshot, so members
        // dying mid-pick count and a provider landing after it does not.
        // Every return path stamps, early ones included.
        match self.pick_inner(members, flow, host, touch) {
            Pick::Node(node, meta) => Pick::Node(
                node,
                PickMeta {
                    all_dead_health_gated: self.all_dead_health_gated(members),
                    ..meta
                },
            ),
            rejected => rejected,
        }
    }

    fn pick_inner(
        self: &Arc<Self>,
        members: &Arc<Members>,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Pick {
        if let Some(pick) = self.empty_pick(members) {
            return pick;
        }
        let nodes = members.nodes();
        let Some(first) = nodes.first() else {
            return Pick::Rejected {
                reason: Arc::from(format!(
                    "group {} has no available members",
                    self.parts.name
                )),
                shown: Arc::from(""),
            };
        };
        // A member never tested counts as alive, so a cold group still dials.
        // Once every member is known dead at this group's test URL, a pick
        // that would exit direct is refused: that is how an all-dead group
        // used to leak on the host's own address. A dead proxy member is
        // still dialed; it may have recovered, and failing through it is
        // not a leak. A built-in DIRECT or COMPATIBLE member the profile
        // listed is alive here, so it still carries the group; a named
        // `type: direct` member is health-gated and refused when dead.
        let all_dead = |shown: Arc<str>| Pick::Rejected {
            reason: Arc::from(format!(
                "every member of group {} is unavailable",
                self.parts.name
            )),
            shown,
        };
        match &self.parts.policy {
            Policy::Select { default_selected } => {
                self.select_pick(members, first, default_selected, &all_dead)
            }
            Policy::UrlTest { tolerance } => {
                Pick::Node(self.url_test_pick(members, *tolerance), PickMeta::default())
            }
            Policy::Smart { .. } => {
                let epoch = self.health_watch.epoch();
                let index = self
                    .smart
                    .as_ref()
                    .map_or(0, |owner| owner.pick(self, members, flow, host, touch));
                // The scorer's first choice stands even when a test round
                // has marked it dead: the redial takes the next member, and
                // `now` keeps naming the first choice until ejection. A
                // health record landing mid-pick is the exception: the
                // scorer read stale health, so recheck against the live set.
                let picked = if self.health_watch.epoch() != epoch {
                    match self.live_index(members, index) {
                        Some(live) => nodes.get(live).unwrap_or(first),
                        None => nodes.get(index).unwrap_or(first),
                    }
                } else {
                    nodes.get(index).unwrap_or(first)
                };
                Pick::Node(picked.clone(), PickMeta::default())
            }
            Policy::Fallback => {
                let url = &self.parts.url;
                if let Some(pin) = self.parts.shared.selections.get(&self.parts.name)
                    && let Some(node) = members.find(&pin)
                {
                    if node.live_for(url) {
                        return Pick::Node(node.clone(), PickMeta::default());
                    }
                    let selections = &self.parts.shared.selections;
                    if !selections.is_probing(&self.parts.name)
                        && selections.revoke(&self.parts.name)
                    {
                        self.parts.shared.route.moved();
                    }
                }
                match nodes.iter().find(|node| node.live_for(url)) {
                    Some(node) => Pick::Node(node.clone(), PickMeta::default()),
                    None => Pick::Node(first.clone(), PickMeta::default()),
                }
            }
            Policy::LoadBalance(strategy) => {
                let index = strategy.pick(nodes, flow, host, &self.parts.url, touch == Touch::Yes);
                match self.live_index(members, index) {
                    Some(live) => Pick::Node(
                        nodes.get(live).unwrap_or(first).clone(),
                        PickMeta::default(),
                    ),
                    None => Pick::Node(
                        nodes.get(index).unwrap_or(first).clone(),
                        PickMeta::default(),
                    ),
                }
            }
            Policy::Relay => Pick::Rejected {
                reason: Arc::from("relay groups are not supported by this core"),
                shown: Arc::from(""),
            },
        }
    }

    fn select_pick(
        &self,
        members: &Arc<Members>,
        first: &Node,
        default_selected: &Arc<str>,
        all_dead: &dyn Fn(Arc<str>) -> Pick,
    ) -> Pick {
        let chosen = self
            .parts
            .shared
            .selections
            .get(&self.parts.name)
            .or_else(|| Some(default_selected.clone()).filter(|name| !name.is_empty()));
        if let Some(chosen) = chosen {
            if let Some(node) = members.find(&chosen) {
                if !self.any_alive(members) && self.parts.explicit_url {
                    return all_dead(node.name().clone());
                }
                return Pick::Node(node.clone(), PickMeta::default());
            }
            let ghost = members.ghosts().iter().find(|ghost| ghost.name == chosen);
            if ghost.is_some() || self.parts.quarantined.contains(&*chosen) {
                return Pick::Rejected {
                    reason: Arc::from(format!(
                        "the selected node {chosen} is not supported by this core"
                    )),
                    shown: ghost.map_or_else(|| chosen.clone(), |ghost| ghost.name.clone()),
                };
            }
        }
        if !self.any_alive(members) && self.parts.explicit_url {
            return all_dead(first.name().clone());
        }
        Pick::Node(first.clone(), PickMeta::default())
    }

    /// `index` when that member is live, else the first live member's index,
    /// else `None`. Cached by health epoch and members id: a member dying
    /// moves the epoch, so a warm pick reuses the verdict lock-free. A
    /// nested group's members dying moves no epoch here, so groups with a
    /// nested member always recheck.
    fn live_index(&self, members: &Arc<Members>, index: usize) -> Option<usize> {
        let nodes = members.nodes();
        let epoch = self.health_watch.epoch();
        let members_id = members.id();
        // Load-balance and select do not watch health, so their epoch never
        // moves and a cached verdict would go stale.
        let nested =
            !self.watches_health() || nodes.iter().any(|node| matches!(node, Node::Group(_)));
        if !nested {
            let state = lock(&self.fast);
            if let Some((cached_epoch, cached_id, map)) = &state.guarded
                && *cached_epoch == epoch
                && *cached_id == members_id
                && let Some((_, live)) = map.iter().find(|(picked, _)| *picked == index)
            {
                return Some(*live);
            }
        }
        let live = if nodes
            .get(index)
            .is_some_and(|node| node.live_for(&self.parts.url))
        {
            Some(index)
        } else {
            nodes.iter().position(|node| node.live_for(&self.parts.url))
        };
        if !nested
            && let Some(live) = live
            && self.health_watch.epoch() == epoch
        {
            let mut state = lock(&self.fast);
            match &mut state.guarded {
                Some((cached_epoch, cached_id, map))
                    if *cached_epoch == epoch && *cached_id == members_id =>
                {
                    map.retain(|(picked, _)| *picked != index);
                    map.push((index, live));
                }
                _ => state.guarded = Some((epoch, members_id, vec![(index, live)])),
            }
        }
        live
    }

    /// Whether any member can carry traffic. Health-watching groups cache the
    /// verdict by health epoch, so a warm pick takes no health lock; other
    /// groups scan, as their members' health is not watched.
    fn any_alive(&self, members: &Arc<Members>) -> bool {
        let scan = |group: &Self| {
            members
                .nodes()
                .iter()
                .any(|node| node.live_for(&group.parts.url))
        };
        // A nested group's members dying does not move this group's health
        // epoch, so a cached verdict could outlive them.
        if !self.watches_health()
            || members
                .nodes()
                .iter()
                .any(|node| matches!(node, Node::Group(_)))
        {
            return scan(self);
        }
        let epoch = self.health_watch.epoch();
        let members_id = members.id();
        {
            let state = lock(&self.fast);
            if let Some((cached_epoch, cached_id, alive)) = state.alive
                && cached_epoch == epoch
                && cached_id == members_id
            {
                return alive;
            }
        }
        let alive = scan(self);
        let mut state = lock(&self.fast);
        // A scan that raced a health record must not overwrite a newer verdict.
        if self.health_watch.epoch() == epoch {
            state.alive = Some((epoch, members_id, alive));
        }
        alive
    }

    #[cfg(test)]
    pub(crate) fn url_test_pick_with(&self, members: &Arc<Members>, tolerance: u16) -> Node {
        self.url_test_pick(members, tolerance)
    }

    fn url_test_pick(&self, members: &Arc<Members>, tolerance: u16) -> Node {
        let shared = &self.parts.shared;
        let url = &self.parts.url;
        let members_id = members.id();
        let mut state = lock(&self.fast);
        let pin = shared.selections.get(&self.parts.name);
        let epoch = self.health_watch.epoch();
        // A nested group's members' health and selections do not move this
        // group's epoch, so a cached pick (a dead leaf included) can go
        // stale while a nested member turns live: never serve it, as
        // `live_index` and `any_alive` already refuse their caches.
        let nested = members
            .nodes()
            .iter()
            .any(|node| matches!(node, Node::Group(_)));
        if !nested
            && let Some(cached) = &state.cached
            && cached.epoch == epoch
            && cached.members_id == members_id
            && cached.pin == pin
        {
            return cached.node.clone();
        }
        #[cfg(test)]
        URL_TEST_SCANS.with(|scans| scans.set(scans.get() + 1));
        let nodes = members.nodes();
        let stale_members = state
            .cached
            .as_ref()
            .is_some_and(|cached| cached.members_id > members_id);
        let chosen = if stale_members {
            let mut prev = state.node.clone();
            self.fastest(&mut prev, nodes, pin.as_deref(), url, tolerance)
        } else {
            self.fastest(&mut state.node, nodes, pin.as_deref(), url, tolerance)
        };
        let changed = !stale_members
            && state
                .cached
                .as_ref()
                .is_none_or(|cached| !cached.node.same(&chosen));
        if !stale_members {
            state.cached = Some(Cached {
                epoch,
                members_id,
                pin,
                node: chosen.clone(),
            });
        }
        drop(state);
        if changed {
            shared.request_refresh();
        }
        chosen
    }

    fn fastest(
        &self,
        previous: &mut Option<Node>,
        nodes: &[Node],
        pin: Option<&str>,
        url: &TestUrl,
        tolerance: u16,
    ) -> Node {
        if let Some(pin) = pin
            && let Some(node) = nodes
                .iter()
                .find(|node| node.name().as_ref() == pin && node.live_for(url))
        {
            *previous = Some(node.clone());
            return node.clone();
        }
        // Only a live member may win: a dead first member used to keep the
        // pick when every live member (an explicit DIRECT included) had no
        // delay on record and so tied at NOT_ALIVE.
        let mut fast = nodes
            .iter()
            .find(|node| node.live_for(url))
            .or_else(|| nodes.first())
            .cloned()
            .unwrap_or_else(|| Node::Leaf(self.parts.empty_fallback.clone()));
        let score = |node: &Node| f64::from(node.health().last_delay_for(url));
        let mut best = score(&fast);
        #[cfg(test)]
        fire_fastest_mid_scan();
        let mut previous_exists = false;
        for node in nodes {
            if previous.as_ref().is_some_and(|prev| prev.same(node)) {
                previous_exists = true;
            }
            if !node.live_for(url) {
                continue;
            }
            let delay = score(node);
            if delay < best {
                fast = node.clone();
                best = delay;
            }
        }
        let keep = previous.as_ref().filter(|prev| {
            previous_exists
                && prev.live_for(url)
                && score(prev) <= score(&fast) + f64::from(tolerance)
        });
        let chosen = keep.cloned().unwrap_or(fast);
        *previous = Some(chosen.clone());
        chosen
    }
}
