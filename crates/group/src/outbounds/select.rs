use std::sync::Arc;
use std::time::Duration;

use concord_common::{Address, Network};

use super::{Found, Outbounds, dummy_flow};
use crate::group::{Group, Pick, Policy, Touch};
use crate::health::History;
use crate::node::Node;
use crate::selection::Probing;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a pick was refused; mihomo says `Not found group`, `Group is not selectable` and
/// `proxy not exist`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError {
    NoGroup,
    NotSelectable,
    NoProxy,
}

pub struct Staged {
    target: Arc<Group>,
    proxy: String,
    before: String,
    probing: Option<Probing>,
}

impl Outbounds {
    pub fn selections(&self) -> Vec<(String, String)> {
        self.shared.selections.entries()
    }

    /// The saved pick of `group`, empty when it has none.
    pub fn selection(&self, group: &str) -> String {
        self.shared
            .selections
            .get(group)
            .map(|proxy| proxy.to_string())
            .unwrap_or_default()
    }

    pub fn restore_selections(&self, picks: impl IntoIterator<Item = (String, String)>) {
        self.shared
            .selections
            .replace_all(picks.into_iter().filter(|(name, proxy)| {
                !proxy.is_empty()
                    && self
                        .group(name)
                        .is_some_and(|group| group.is_selectable() && group.restore_pick(proxy))
            }));
        if self.groups().iter().any(|group| group.is_smart()) {
            self.shared.request_refresh();
        }
        self.refresh_picks();
    }

    /// Whether routing moved.
    pub async fn select(&self, group: &str, proxy: &str) -> Result<bool, SelectError> {
        let staged = self.stage_selection(group, proxy)?;
        self.probe_selection(&staged).await;
        Ok(self.settle_selection(staged))
    }

    /// Stores the pick, as mihomo's `Set` does before it tests a fallback
    /// member (`fallback.go:139-145`); `settle_selection` tells whether routing
    /// moved once `probe_selection` has run. A fallback member believed dead is
    /// marked under test before it is stored, so routing in between cannot drop
    /// the pick before the test decides.
    pub fn stage_selection(&self, group: &str, proxy: &str) -> Result<Staged, SelectError> {
        let target = match self.lookup(group) {
            Some(Found::Node(Node::Group(target))) => target,
            Some(_) => return Err(SelectError::NotSelectable),
            None => return Err(SelectError::NoGroup),
        };
        if !target.is_selectable() {
            return Err(SelectError::NotSelectable);
        }
        let before = target.now(&dummy_flow(Address::new("", 0), Network::Tcp));
        let store = &self.shared.selections;
        let mut probing = None;
        if proxy.is_empty() {
            target.cancel_pending_pick();
            if matches!(target.policy(), Policy::Select { .. }) {
                store.set(group, "");
            } else {
                store.remove(group);
            }
        } else {
            let members = target.members();
            if !target.lists(&members, proxy) {
                return Err(SelectError::NoProxy);
            }
            target.cancel_pending_pick();
            if matches!(target.policy(), Policy::Fallback)
                && members
                    .find(proxy)
                    .is_some_and(|node| !node.live_for(target.url()))
            {
                probing = Some(store.probing(target.name()));
            }
            store.set(group, proxy);
        }
        // A pin moves when a smart group next changes by itself. Woken here, the background refresher still
        // looks again when the caller drops the request before `settle_selection`.
        if target.is_smart() {
            self.shared.request_refresh();
        }
        Ok(Staged {
            target,
            proxy: proxy.to_string(),
            before,
            probing,
        })
    }

    /// The leaf a probe of `node` reaches, following each group's pick, so
    /// the result lands where `live_for` reads it. A rejected pick probes
    /// the group itself.
    fn probe_leaf(&self, node: &Node, url: &crate::TestUrl) -> Node {
        let dst = concord_download::http::Target::parse(url)
            .map(|target| target.address())
            .unwrap_or_else(|_| Address::new("", 0));
        let host = dst.domain().map(str::to_string);
        let flow = dummy_flow(dst, Network::Tcp);
        let mut node = node.clone();
        for _ in 0..=self.table.len() {
            match node {
                Node::Leaf(_) => return node,
                Node::Group(group) => {
                    // A select is judged by its selected member, even when
                    // its own all-dead gate would refuse the pick.
                    if matches!(group.policy(), Policy::Select { .. }) {
                        match group.selected_member(&group.members()) {
                            Some(next) => node = next,
                            None => return Node::Group(group),
                        }
                        continue;
                    }
                    match group.pick(&flow, host.as_deref(), Touch::No) {
                        Pick::Node(next, _) => node = next,
                        Pick::Rejected { .. } => return Node::Group(group),
                    }
                }
            }
        }
        node
    }

    /// A fallback member believed dead is tested before traffic is routed to
    /// it. Holds no lock, so a slow probe never delays another change.
    pub async fn probe_selection(&self, staged: &Staged) {
        let target = &staged.target;
        if staged.probing.is_some()
            && let Some(node) = target.members().find(&staged.proxy)
        {
            let (url, expected) = (target.url(), target.expected());
            let node = self.probe_leaf(node, url);
            self.url_test_node(&node, url, expected, PROBE_TIMEOUT, History::Configured)
                .await;
        }
    }

    /// Whether routing moved.
    pub fn settle_selection(&self, staged: Staged) -> bool {
        let Staged {
            target,
            before,
            probing,
            ..
        } = staged;
        drop(probing);
        let changed = target.now(&dummy_flow(Address::new("", 0), Network::Tcp)) != before;
        self.refresh_picks();
        changed
    }
}
