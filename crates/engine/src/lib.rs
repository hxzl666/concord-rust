//! Composition root: lifecycle, apply, and the state that outlives a config.

mod apply;
mod dns_server;
mod engine;
mod error;
mod fake_ip_store;
mod faults;
mod inbounds;
mod lan;
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the engine hands it to the network it starts")
)]
mod mesh_state;
pub mod mitm_types;
mod ntp;
mod oom;
pub mod ops;
pub mod probe;
mod probe_env;
mod proxy_tasks;
mod resources;
mod route;
mod trust;
mod tun;
mod usage;
mod views;

pub use concord_config::general::ControllerCors;
pub use concord_config::net::IpCidr;
pub use concord_config::tls::TlsConfig;
pub use concord_dns::{QueryError, QueryView, QuestionView, RecordView};
pub use concord_group::{
    DelayRecord, DelayTarget, GroupView, HealthSnapshot, NodeStateView, NodeView, ProxyView,
    ProxyViews, SelectError, StatusRanges, UrlHealth,
};
pub use concord_platform::{CallerScope, HomeDir};
pub use engine::{
    Engine, EngineConfig, LifeTicket, MitmService, OnCommitted, Outcome, ProfileFile,
    ProfileSource, Providers, SetupRequest, TunPatch, UpdateRequest,
};
pub use error::Failure;
pub use faults::{Service, ServiceFault};
pub use oom::WatchdogConfig;
pub use probe::{OutboundIpResult, ServiceItem};
pub use route::RouteCounters;
pub use tun::TunStartError;
#[cfg(unix)]
pub use tun::{InheritedTun, InheritedTunError};
pub use usage::{UsageBatch, UsageEntry, UsageMeasure};
pub use views::*;

pub use concord_tunnel::ExplainFlow;
