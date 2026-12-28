use std::collections::HashSet;
use std::sync::Arc;

use concord_common::{Outbound, OutboundInfo, OutboundKind};

use crate::group::{Group, Policy};
use crate::health::NodeHealth;

/// A proxy the core builds a connection from, with the results of its tests.
pub struct Leaf {
    outbound: Arc<dyn Outbound>,
    provider: Option<Arc<str>>,
    /// The `dialer-proxy` this leaf dials through, by name.
    dialer: Option<Arc<str>>,
    health: NodeHealth,
}

impl Leaf {
    pub fn new(outbound: Arc<dyn Outbound>, provider: Option<Arc<str>>) -> Arc<Leaf> {
        Self::with_dialer(outbound, provider, None)
    }

    pub fn with_dialer(
        outbound: Arc<dyn Outbound>,
        provider: Option<Arc<str>>,
        dialer: Option<Arc<str>>,
    ) -> Arc<Leaf> {
        Arc::new(Leaf {
            outbound,
            provider,
            dialer,
            health: NodeHealth::default(),
        })
    }

    pub fn dialer(&self) -> Option<&Arc<str>> {
        self.dialer.as_ref()
    }

    pub fn outbound(&self) -> &Arc<dyn Outbound> {
        &self.outbound
    }

    pub fn info(&self) -> &OutboundInfo {
        self.outbound.info()
    }

    pub fn name(&self) -> &Arc<str> {
        &self.outbound.info().name
    }

    pub fn provider(&self) -> Option<&Arc<str>> {
        self.provider.as_ref()
    }

    pub fn health(&self) -> &NodeHealth {
        &self.health
    }
}

/// A node the core dropped as unsupported. It keeps its name so that anything
/// still pointing at it is refused, and so that a group knows it lost a member.
#[derive(Debug)]
pub struct Ghost {
    pub name: Arc<str>,
    pub kind: Arc<str>,
    pub reason: Arc<str>,
    pub provider: Option<Arc<str>>,
}

/// A place in a member list: a node that works or one the core dropped.
#[derive(Clone)]
pub enum Item {
    Live(Node),
    Ghost(Arc<Ghost>),
}

impl Item {
    pub fn name(&self) -> &Arc<str> {
        match self {
            Item::Live(node) => node.name(),
            Item::Ghost(ghost) => &ghost.name,
        }
    }

    pub fn type_name(&self) -> &str {
        match self {
            Item::Live(node) => node.type_name(),
            Item::Ghost(ghost) => &ghost.kind,
        }
    }
}

#[derive(Clone)]
pub enum Node {
    Leaf(Arc<Leaf>),
    Group(Arc<Group>),
}

impl Node {
    pub fn name(&self) -> &Arc<str> {
        match self {
            Node::Leaf(leaf) => leaf.name(),
            Node::Group(group) => group.name(),
        }
    }

    /// The spelling the host compares: `Shadowsocks`, `Selector` and so on.
    pub fn type_name(&self) -> &'static str {
        match self {
            Node::Leaf(leaf) => leaf.info().kind.wire_name(),
            Node::Group(group) => group.type_name(),
        }
    }

    /// The built-in DIRECT/COMPATIBLE a profile listed as a member: it
    /// carries a group even when a health probe through it failed, since
    /// the profile asked for direct explicitly. A named `type: direct`
    /// proxy is health-gated like any other member.
    /// The leaf a probe of this node reaches through nested selects, so
    /// the result lands where `live_for` reads it.
    pub fn probe_leaf(&self) -> Option<Node> {
        let mut node = self.clone();
        let mut seen = HashSet::new();
        loop {
            match node {
                Node::Leaf(_) => return Some(node),
                Node::Group(group) => {
                    if !seen.insert(Arc::as_ptr(&group) as usize) {
                        return None;
                    }
                    node = group.selected_member(&group.members())?;
                }
            }
        }
    }

    pub fn is_direct_like(&self) -> bool {
        matches!(
            self,
            Node::Leaf(leaf)
                if matches!(leaf.info().kind, OutboundKind::Direct | OutboundKind::Compatible)
                    && matches!(leaf.name().as_ref(), "DIRECT" | "COMPATIBLE")
                    && leaf.provider().is_none()
        )
    }

    /// Picking this leaf exits on the host's own address, named `type: direct`
    /// included. An all-dead group refuses such a pick rather than leaking.
    pub fn exits_direct(&self) -> bool {
        matches!(
            self,
            Node::Leaf(leaf)
                if matches!(leaf.info().kind, OutboundKind::Direct | OutboundKind::Compatible)
        )
    }

    pub fn health(&self) -> &NodeHealth {
        match self {
            Node::Leaf(leaf) => leaf.health(),
            Node::Group(group) => group.health(),
        }
    }

    /// Whether this member can carry traffic at `url`: a leaf by its own
    /// health (a listed DIRECT always can), a nested group by whether any of
    /// its members can (a nested `select` by its selected member). A group's
    /// own health record is never tested, so
    /// reading it would call an empty or all-dead nested group alive forever.
    pub fn live_for_lockfree(&self, url: &concord_common::TestUrl) -> bool {
        self.live_with(url, true)
    }

    pub fn live_for(&self, url: &concord_common::TestUrl) -> bool {
        self.live_with(url, false)
    }

    fn live_with(&self, url: &concord_common::TestUrl, lockfree: bool) -> bool {
        // Iterative with a visited set: nesting depth is the profile's, and
        // a depth cap would call a live member dead past it. The stack and
        // visited set start inline; only deep or wide nesting spills.
        const INLINE: usize = 16;
        let mut inline: [Option<Node>; INLINE] = std::array::from_fn(|_| None);
        let mut depth = 0usize;
        let mut spill: Vec<Node> = Vec::new();
        let mut seen_inline = [0usize; INLINE];
        let mut seen_count = 0usize;
        let mut seen_spill: HashSet<usize> = HashSet::new();
        let push = |node: Node,
                    inline: &mut [Option<Node>; INLINE],
                    depth: &mut usize,
                    spill: &mut Vec<Node>| {
            if let Some(slot) = inline.get_mut(*depth) {
                *slot = Some(node);
                *depth += 1;
            } else {
                spill.push(node);
            }
        };
        push(self.clone(), &mut inline, &mut depth, &mut spill);
        loop {
            let node = if let Some(node) = spill.pop() {
                node
            } else if depth > 0 {
                depth -= 1;
                match inline.get_mut(depth).and_then(Option::take) {
                    Some(node) => node,
                    None => return false,
                }
            } else {
                return false;
            };
            match node {
                Node::Leaf(_) => {
                    if node.is_direct_like()
                        || if lockfree {
                            node.health().alive_for_lockfree(url)
                        } else {
                            node.health().alive_for(url)
                        }
                    {
                        return true;
                    }
                }
                Node::Group(group) => {
                    let id = Arc::as_ptr(&group) as usize;
                    let fresh = if seen_inline
                        .get(..seen_count)
                        .unwrap_or_default()
                        .contains(&id)
                    {
                        false
                    } else if let Some(slot) = seen_inline.get_mut(seen_count) {
                        *slot = id;
                        seen_count += 1;
                        true
                    } else {
                        seen_spill.insert(id)
                    };
                    if !fresh {
                        continue;
                    }
                    let members = group.members();
                    match members.emptiness() {
                        crate::group::Emptiness::Fallback => {
                            if group.explicit_empty_fallback().is_some() {
                                return true;
                            }
                        }
                        crate::group::Emptiness::Quarantined => {}
                        crate::group::Emptiness::NotEmpty => {
                            if matches!(group.policy(), Policy::Select { .. }) {
                                // A select carries traffic only through its
                                // selected member; an unselected live member
                                // does not make it live.
                                if let Some(member) = group.selected_member(&members) {
                                    push(member, &mut inline, &mut depth, &mut spill);
                                }
                            } else {
                                for member in members.nodes() {
                                    push(member.clone(), &mut inline, &mut depth, &mut spill);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn same(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Leaf(a), Node::Leaf(b)) => Arc::ptr_eq(a, b),
            (Node::Group(a), Node::Group(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    pub fn provider(&self) -> Option<&Arc<str>> {
        match self {
            Node::Leaf(leaf) => leaf.provider(),
            Node::Group(_) => None,
        }
    }
}
