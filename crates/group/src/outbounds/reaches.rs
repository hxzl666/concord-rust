use std::collections::HashSet;
use std::sync::Arc;

use super::Outbounds;
use crate::node::Node;

impl Outbounds {
    /// Whether `name` is `wanted` or can dial through it: a group holding it
    /// (members, quarantined members and an explicit `empty-fallback`), or a
    /// leaf whose `dialer-proxy` leads to it, however deeply nested.
    pub fn reaches(&self, name: &str, wanted: &str) -> bool {
        fn within(
            outbounds: &Outbounds,
            node: &Node,
            wanted: &str,
            seen: &mut HashSet<(bool, usize)>,
        ) -> bool {
            if node.name().as_ref() == wanted {
                return true;
            }
            // By identity, not name: two providers may carry one name, and
            // only one of them may dial through `wanted`.
            let identity = match node {
                Node::Leaf(leaf) => (false, Arc::as_ptr(leaf) as usize),
                Node::Group(group) => (true, Arc::as_ptr(group) as usize),
            };
            if !seen.insert(identity) {
                return false;
            }
            match node {
                Node::Leaf(leaf) => leaf.dialer().is_some_and(|dialer| {
                    dialer.as_ref() == wanted
                        || outbounds
                            .node(dialer)
                            .is_some_and(|next| within(outbounds, &next, wanted, seen))
                }),
                Node::Group(group) => {
                    let members = group.members();
                    members
                        .nodes()
                        .iter()
                        .any(|member| within(outbounds, member, wanted, seen))
                        || members
                            .ghosts()
                            .iter()
                            .any(|ghost| ghost.name.as_ref() == wanted)
                        || group.explicit_empty_fallback().is_some_and(|fallback| {
                            within(outbounds, &Node::Leaf(fallback.clone()), wanted, seen)
                        })
                }
            }
        }
        if name == wanted {
            return true;
        }
        self.node(name)
            .is_some_and(|node| within(self, &node, wanted, &mut HashSet::new()))
    }
}
