use std::collections::HashSet;
use std::sync::Arc;

use super::Outbounds;
use crate::node::Node;

impl Outbounds {
    /// Whether `name` is `wanted` or can dial through it: a group holding it
    /// (members, quarantined members and an explicit `empty-fallback`), or a
    /// leaf whose `dialer-proxy` leads to it, however deeply nested.
    pub fn reaches(&self, name: &str, wanted: &str) -> bool {
        if name == wanted {
            return true;
        }
        let Some(start) = self.node(name) else {
            return false;
        };
        // Iterative: nesting depth is the profile's, and a barred refusal
        // must not overflow the stack on a deeply nested one.
        let mut stack = vec![start];
        let mut seen = HashSet::new();
        while let Some(node) = stack.pop() {
            if node.name().as_ref() == wanted {
                return true;
            }
            // By identity, not name: two providers may carry one name, and
            // only one of them may dial through `wanted`.
            let identity = match &node {
                Node::Leaf(leaf) => (false, Arc::as_ptr(leaf) as usize),
                Node::Group(group) => (true, Arc::as_ptr(group) as usize),
            };
            if !seen.insert(identity) {
                continue;
            }
            match node {
                Node::Leaf(leaf) => {
                    if let Some(dialer) = leaf.dialer() {
                        if dialer.as_ref() == wanted {
                            return true;
                        }
                        if let Some(next) = self.node(dialer) {
                            stack.push(next);
                        }
                    }
                }
                Node::Group(group) => {
                    let members = group.members();
                    if members
                        .ghosts()
                        .iter()
                        .any(|ghost| ghost.name.as_ref() == wanted)
                    {
                        return true;
                    }
                    stack.extend(members.nodes().iter().cloned());
                    if let Some(fallback) = group.explicit_empty_fallback() {
                        stack.push(Node::Leaf(fallback.clone()));
                    }
                }
            }
        }
        false
    }
}
