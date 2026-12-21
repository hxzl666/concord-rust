use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{Change, Origin};
use concord_group::{
    DelayTarget, DelayTest, NodeStateView, NodeView, ProxyViews, SelectError, SelectionStore,
    StatusRanges, TestUrl,
};
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::{Engine, NOT_INITIALIZED, selected_file};
use crate::error::Failure;
use crate::ops;
use crate::views::Selected;

const DEFAULT_DELAY_TIMEOUT: Duration = Duration::from_secs(5);

impl Engine {
    pub fn selections(&self) -> BTreeMap<String, String> {
        self.outbounds()
            .map(|outbounds| outbounds.selections().into_iter().collect())
            .unwrap_or_default()
    }

    pub fn node_states(&self, names: Option<&[String]>) -> Vec<NodeStateView> {
        self.outbounds()
            .map(|outbounds| outbounds.node_states(names))
            .unwrap_or_default()
    }

    pub fn proxy_views(&self) -> ProxyViews {
        self.outbounds()
            .map(|outbounds| outbounds.views())
            .unwrap_or_default()
    }

    pub async fn select(&self, group: &str, proxy: &str) -> Result<Selected, SelectError> {
        self.select_as(Origin::Host, group, proxy).await
    }

    pub async fn select_as(
        &self,
        origin: Origin,
        group: &str,
        proxy: &str,
    ) -> Result<Selected, SelectError> {
        let mut seq = self.intent.lock().await;
        let outbounds = self.outbounds().ok_or(SelectError::NoGroup)?;
        let before = outbounds.selection(group);
        let staged = outbounds.stage_selection(group, proxy)?;
        let after = outbounds.selection(group);
        if after != before {
            let group = group.to_string();
            self.publish_change(
                &mut seq,
                origin,
                Change::Selected {
                    group,
                    proxy: after,
                },
            );
        }
        let file = self.selected_file.record(group, proxy);
        let made = *seq;
        drop(seq);
        tokio::join!(
            outbounds.probe_selection(&staged),
            selected_file::flush(file)
        );
        let changed = outbounds.settle_selection(staged);
        Ok(Selected { changed, seq: made })
    }

    pub async fn proxy_definition(&self, name: String) -> Result<Option<Value>, Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        if let Some(outbounds) = self.outbounds()
            && let Some(definition) = outbounds.definition(&name).await
        {
            return Ok(definition.ok().map(Value::Object));
        }
        let path = home.join("config.yaml");
        ops::on_parse_stack(move || ops::configured_proxy(&home, &path, &name))
            .await?
            .map(|mapping| mapping.map(Value::Object))
    }

    pub fn provider_members(&self, provider: &str) -> Vec<(NodeView, NodeStateView)> {
        self.outbounds()
            .map(|outbounds| outbounds.provider_members(provider))
            .unwrap_or_default()
    }

    pub fn provider_member(&self, provider: &str, name: &str) -> Option<(NodeView, NodeStateView)> {
        self.outbounds()?.provider_member(provider, name)
    }

    pub fn provider_target(&self, provider: &str, name: &str) -> Option<DelayTarget> {
        self.outbounds()?.provider_target(provider, name)
    }

    pub fn group_targets(&self, group: &str) -> Vec<(String, DelayTarget)> {
        self.outbounds()
            .map(|outbounds| outbounds.group_targets(group))
            .unwrap_or_default()
    }

    pub fn prepare_delay(&self, url: &str, expected: StatusRanges, timeout_ms: u64) -> DelayTest {
        let url = TestUrl::new(url)
            .unwrap_or_else(|| self.shared.options.current.load().default_test_url());
        let timeout = match timeout_ms {
            0 => DEFAULT_DELAY_TIMEOUT,
            millis => Duration::from_millis(millis),
        };
        DelayTest::new(self.outbounds(), url, expected, timeout)
    }
}

/// A manual change may already have superseded a core-originated pick while its notification waited.
/// What `outbounds` made after another config was installed is not reported: `stop` is cancelled
/// only once the saver has been handed over, so it no longer says which config is in force.
pub(super) async fn report_selection_changes(
    selections: Arc<SelectionStore>,
    outbounds: Arc<concord_group::Outbounds>,
    tunnel: concord_tunnel::Tunnel,
    intent: Arc<Mutex<u64>>,
    ordered_events: super::events::OrderedEvents,
    stop: CancellationToken,
) {
    loop {
        let changes = tokio::select! {
            () = stop.cancelled() => return,
            changes = selections.take_changes() => changes,
        };
        let mut seq = intent.lock().await;
        if !tunnel
            .runtime()
            .is_some_and(|installed| Arc::ptr_eq(&installed.outbounds, &outbounds))
        {
            return;
        }
        for (group, pick) in changes {
            if selections.get(&group) == pick {
                let change = Change::Selected {
                    group: group.to_string(),
                    proxy: pick.as_deref().unwrap_or_default().to_owned(),
                };
                ordered_events.enqueue_state(&mut seq, Origin::Core, change);
            }
        }
    }
}
