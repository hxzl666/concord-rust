use concord_config::general::General;
use concord_config::net::IpCidr;
use concord_inbound::Cidr;

use crate::engine::UpdateRequest;

pub(crate) fn apply(general: &mut General, request: &mut UpdateRequest) {
    if let Some(allow) = request.allow_lan {
        general.allow_lan = allow;
    }
    if let Some(bind) = request.bind_address.take() {
        general.bind_address = bind;
    }
    if let Some(allowed) = request.lan_allowed_ips.take() {
        general.lan_allowed_ips = allowed;
    }
    if let Some(disallowed) = request.lan_disallowed_ips.take() {
        general.lan_disallowed_ips = disallowed;
    }
}

pub(crate) fn cidrs(prefixes: &[IpCidr]) -> Vec<Cidr> {
    prefixes
        .iter()
        .filter_map(|prefix| Cidr::new(prefix.addr, prefix.prefix))
        .collect()
}

pub(crate) fn texts(prefixes: &[IpCidr]) -> Vec<String> {
    prefixes.iter().map(ToString::to_string).collect()
}
