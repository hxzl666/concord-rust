use std::io;

use super::ranges::{auto_route_ranges, excluded_uids};
use super::{
    Family, IfaceInfo, Os, Plan, RouteSpec, RuleAction, RuleClearing, RulePriority, RuleRange,
    RuleSpec, Step,
};
use crate::options::{Prefix, TunOptions};

const REDIRECT_RULE_PRIORITY: u32 = 1;

#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux runtime"))]
pub(crate) fn next_rule_priority(priorities: impl IntoIterator<Item = u32>) -> u32 {
    priorities
        .into_iter()
        .filter(|&p| p > REDIRECT_RULE_PRIORITY)
        .min()
        .map_or(REDIRECT_RULE_PRIORITY + 1, |min| {
            (min - 1).max(REDIRECT_RULE_PRIORITY + 1)
        })
}

/// Policy-routing plan of sing-tun on Linux: default routes in a private table, selected by
/// rules that keep loopback, the interface itself, excluded uids, ports and interfaces out.
pub fn plan_linux(options: &TunOptions, iface: &IfaceInfo) -> io::Result<Plan> {
    let (table, range) = options.linux_routing()?;
    let mut plan = Plan::default();
    plan.steps.push(Step::RpFilter {
        ifname: iface.name.clone(),
    });
    let gateway = |addrs: &[Prefix]| addrs.first().and_then(Prefix::next_host);
    for dest in auto_route_ranges(options, Os::Linux) {
        let addrs = if dest.is_ipv4() {
            &options.inet4_address
        } else {
            &options.inet6_address
        };
        plan.steps.push(Step::Route(RouteSpec {
            dest,
            gateway: gateway(addrs),
            if_index: iface.index,
            table: Some(table),
        }));
    }
    let Some(range) = range else {
        if let Some(rule) = oif_rule(options, &iface.name, table) {
            plan.steps.push(Step::Rule(rule));
            plan.rule_clearing = RuleClearing::Each;
        }
        return Ok(plan);
    };
    plan.rule_clearing = RuleClearing::Range(range);
    plan.steps.extend(
        build_rules(options, &iface.name, table, range)
            .into_iter()
            .map(Step::Rule),
    );
    let servers: Vec<_> = [&options.inet4_address, &options.inet6_address]
        .into_iter()
        .filter_map(|addresses| gateway(addresses))
        .collect();
    if !servers.is_empty() {
        plan.steps.push(Step::Dns {
            ifname: iface.name.clone(),
            servers,
        });
    }
    if options.strict_route
        && (options.inet4_address.is_empty() || options.inet6_address.is_empty())
    {
        plan.warnings.push(
            "strict-route blocks the family without a tun address with unreachable rules".into(),
        );
    }
    Ok(plan)
}

/// sing-tun's one rule without `auto_route` (`tun_linux.go:769-779`).
fn oif_rule(options: &TunOptions, name: &str, table: u32) -> Option<RuleSpec> {
    if options.inet6_address.is_empty() {
        return None;
    }
    let mut rule = RuleSpec::new(
        Family::V6,
        RulePriority::FromTable,
        RuleAction::Table(table),
    );
    rule.oif = Some(name.to_owned());
    Some(rule)
}

struct Cursor {
    p4: bool,
    p6: bool,
    v4: u32,
    v6: u32,
    rules: Vec<RuleSpec>,
}

impl Cursor {
    fn push(&mut self, family: Family, action: RuleAction, build: impl FnOnce(&mut RuleSpec)) {
        let priority = if family == Family::V4 {
            self.v4
        } else {
            self.v6
        };
        let mut rule = RuleSpec::new(family, RulePriority::Fixed(priority), action);
        build(&mut rule);
        self.rules.push(rule);
    }

    fn both(&mut self, action: RuleAction, build: impl Fn(&mut RuleSpec)) {
        if self.p4 {
            self.push(Family::V4, action, &build);
        }
        if self.p6 {
            self.push(Family::V6, action, &build);
        }
    }

    fn next(&mut self) {
        if self.p4 {
            self.v4 += 1;
        }
        if self.p6 {
            self.v6 += 1;
        }
    }

    fn push_filters(&mut self, options: &TunOptions, end: u32) {
        let before = self.rules.len();
        for uid in excluded_uids(&options.include_uid, &options.exclude_uid) {
            self.both(RuleAction::Goto(end), |r| {
                r.uid_range = Some((uid.start, uid.end))
            });
        }
        for port in &options.exclude_src_port {
            self.both(RuleAction::Goto(end), |r| {
                r.sport = Some((port.start as u16, port.end as u16))
            });
        }
        for port in &options.exclude_dst_port {
            self.both(RuleAction::Goto(end), |r| {
                r.dport = Some((port.start as u16, port.end as u16))
            });
        }
        if self.rules.len() > before {
            self.next();
        }

        if !options.include_interface.is_empty() {
            let group_start = self.rules.len();
            for iface in &options.include_interface {
                self.both(RuleAction::Goto(0), |rule| rule.iif = Some(iface.clone()));
            }
            let group_end = self.rules.len();
            self.next();
            self.both(RuleAction::Goto(end), |_| {});
            self.next();
            let (land4, land6) = (self.v4, self.v6);
            self.both(RuleAction::Nop, |_| {});
            for rule in self.rules.iter_mut().take(group_end).skip(group_start) {
                rule.action = RuleAction::Goto(if rule.family == Family::V4 {
                    land4
                } else {
                    land6
                });
            }
            self.next();
        } else if !options.exclude_interface.is_empty() {
            for iface in &options.exclude_interface {
                self.both(RuleAction::Goto(end), |rule| rule.iif = Some(iface.clone()));
            }
            self.next();
        }

        if options.strict_route {
            if !self.p4 {
                self.push(Family::V4, RuleAction::Unreachable, |_| {});
            }
            if !self.p6 {
                self.push(Family::V6, RuleAction::Unreachable, |_| {});
            }
        }
    }

    fn finish(mut self, range: RuleRange) -> Vec<RuleSpec> {
        self.v4 = range.end;
        self.v6 = range.end;
        self.both(RuleAction::Nop, |_| {});
        self.rules
    }
}

fn build_rules(opt: &TunOptions, name: &str, table: u32, r: RuleRange) -> Vec<RuleSpec> {
    let (p4, p6) = (!opt.inet4_address.is_empty(), !opt.inet6_address.is_empty());
    if !p4 && !p6 {
        return Vec::new();
    }
    let mut cur = Cursor {
        p4,
        p6,
        v4: r.start,
        v6: r.start,
        rules: Vec::new(),
    };
    cur.push_filters(opt, r.end);

    if p4 {
        for address in &opt.inet4_address {
            cur.push(Family::V4, RuleAction::Table(table), |rule| {
                rule.dst = Some(address.masked());
            });
        }
        cur.v4 += 1;
        cur.push(Family::V4, RuleAction::Table(table), |rule| {
            rule.suppress_prefixlen = Some(0);
        });
        cur.v4 += 1;
    }
    if p6 {
        cur.push(Family::V6, RuleAction::Table(table), |rule| {
            rule.suppress_prefixlen = Some(0);
        });
        cur.v6 += 1;
    }
    cur.both(RuleAction::Table(254), |rule| {
        rule.invert = true;
        rule.dport = Some((53, 53));
        rule.suppress_prefixlen = Some(0);
    });

    let loopback = |rule: &mut RuleSpec| rule.iif = Some("lo".to_owned());
    if p4 {
        cur.push(Family::V4, RuleAction::Goto(r.end), |rule| {
            rule.iif = Some(name.to_owned());
        });
        cur.v4 += 1;
        cur.push(Family::V4, RuleAction::Table(table), |rule| {
            rule.invert = true;
            loopback(rule);
        });
        cur.push(Family::V4, RuleAction::Table(table), |rule| {
            loopback(rule);
            rule.src = Prefix::parse("0.0.0.0/32");
        });
        for address in &opt.inet4_address {
            cur.push(Family::V4, RuleAction::Table(table), |rule| {
                loopback(rule);
                rule.src = Some(address.masked());
            });
        }
    }
    if p6 {
        cur.push(Family::V6, RuleAction::Goto(r.end), |rule| {
            rule.iif = Some(name.to_owned());
        });
        cur.v6 += 1;
        for address in &opt.inet6_address {
            cur.push(Family::V6, RuleAction::Table(table), |rule| {
                loopback(rule);
                rule.src = Some(address.masked());
            });
        }
        cur.v6 += 1;
        for half in ["::/1", "8000::/1"] {
            cur.push(Family::V6, RuleAction::Goto(r.end), |rule| {
                loopback(rule);
                rule.src = Prefix::parse(half);
            });
        }
        cur.v6 += 1;
        cur.push(Family::V6, RuleAction::Table(table), |_| {});
    }
    cur.finish(r)
}

#[cfg(target_os = "linux")]
pub use netlink::NetlinkBackend;

#[cfg(target_os = "linux")]
mod netlink {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use async_trait::async_trait;
    use concord_common::Tasks;
    use futures_util::{Stream, StreamExt};
    use rtnetlink::packet_core::{
        NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    };
    use rtnetlink::packet_route::rule::{
        RuleAction as NlAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange,
    };
    use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};
    use tokio::task::JoinHandle;

    use super::super::{
        Family, Op, RouteBackend, RouteSpec, RuleAction, RulePriority, RuleRange, RuleSpec,
        RuleTable, Step, Swept, sweep,
    };

    pub struct NetlinkBackend {
        handle: Handle,
        connection: JoinHandle<()>,
    }

    impl NetlinkBackend {
        pub fn connect(tasks: &Tasks) -> io::Result<Self> {
            let (mut connection, handle, _) = rtnetlink::new_connection()?;
            connection.set_forward_done(true);
            // Outlives the owner's stop: a dropped runner still tears its routes down through it.
            // Dropping the backend aborts it.
            let to_drop = tasks.with_stop(tokio_util::sync::CancellationToken::new());
            Ok(NetlinkBackend {
                handle,
                connection: to_drop.spawn(connection),
            })
        }
    }

    impl Drop for NetlinkBackend {
        fn drop(&mut self) {
            self.connection.abort();
        }
    }

    fn nl_error(err: rtnetlink::Error) -> io::Error {
        match err {
            rtnetlink::Error::NetlinkError(message) => {
                io::Error::from_raw_os_error(message.raw_code().abs())
            }
            other => io::Error::other(other),
        }
    }

    pub(super) fn rule_selector(rule: &RuleSpec) -> RuleMessage {
        let mut message = RuleMessage::default();
        message.header.family = match rule.family {
            Family::V4 => AddressFamily::Inet,
            Family::V6 => AddressFamily::Inet6,
        };
        message.header.action = match rule.action {
            RuleAction::Table(_) => NlAction::ToTable,
            RuleAction::Goto(_) => NlAction::Goto,
            RuleAction::Nop => NlAction::Nop,
            RuleAction::Unreachable => NlAction::Unreachable,
        };
        if rule.invert {
            message.header.flags |= RuleFlags::Invert;
        }
        if let Some(dst) = rule.dst {
            message.header.dst_len = dst.len();
            message
                .attributes
                .push(RuleAttribute::Destination(dst.addr()));
        }
        if let Some(src) = rule.src {
            message.header.src_len = src.len();
            message.attributes.push(RuleAttribute::Source(src.addr()));
        }
        let attributes = &mut message.attributes;
        match rule.action {
            RuleAction::Table(table) => {
                if table < 256 {
                    message.header.table = table as u8;
                }
                attributes.push(RuleAttribute::Table(table));
                if let Some(length) = rule.suppress_prefixlen {
                    attributes.push(RuleAttribute::SuppressPrefixLen(length));
                }
            }
            RuleAction::Goto(target) => attributes.push(RuleAttribute::Goto(target)),
            RuleAction::Nop | RuleAction::Unreachable => {}
        }
        if let Some(name) = &rule.iif {
            attributes.push(RuleAttribute::Iifname(name.clone()));
        }
        if let Some(name) = &rule.oif {
            attributes.push(RuleAttribute::Oifname(name.clone()));
        }
        if let Some((start, end)) = rule.dport {
            attributes.push(RuleAttribute::DestinationPortRange(RulePortRange {
                start,
                end,
            }));
        }
        if let Some((start, end)) = rule.sport {
            attributes.push(RuleAttribute::SourcePortRange(RulePortRange { start, end }));
        }
        if let Some((start, end)) = rule.uid_range {
            attributes.push(RuleAttribute::UidRange(RuleUidRange { start, end }));
        }
        message
    }

    fn route_message(spec: &RouteSpec) -> rtnetlink::packet_route::route::RouteMessage {
        let prefix = spec.dest;
        match prefix.addr() {
            IpAddr::V4(dest) => {
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(dest, prefix.len())
                    .output_interface(spec.if_index);
                if let Some(IpAddr::V4(gateway)) = spec.gateway {
                    builder = builder.gateway(gateway);
                }
                if let Some(table) = spec.table {
                    builder = builder.table_id(table);
                }
                builder.build()
            }
            IpAddr::V6(dest) => {
                let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(dest, prefix.len())
                    .output_interface(spec.if_index);
                if let Some(IpAddr::V6(gateway)) = spec.gateway {
                    builder = builder.gateway(gateway);
                }
                if let Some(table) = spec.table {
                    builder = builder.table_id(table);
                }
                builder.build()
            }
        }
    }

    async fn run(program: &str, args: &[&str]) -> io::Result<()> {
        let status = concord_platform::run_quiet(program, args).await?;
        status.success().then_some(()).ok_or_else(|| {
            io::Error::other(format!("{program} {} failed: {status}", args.join(" ")))
        })
    }

    fn is_trusted_root_executable(path: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
    }

    fn resolvectl_path() -> Option<&'static str> {
        [
            "/usr/bin/resolvectl",
            "/bin/resolvectl",
            "/run/current-system/sw/bin/resolvectl",
        ]
        .into_iter()
        .find(|path| is_trusted_root_executable(std::path::Path::new(path)))
    }

    async fn dns(op: Op, ifname: &str, servers: &[IpAddr]) -> io::Result<()> {
        let Some(resolvectl) = resolvectl_path() else {
            if matches!(op, Op::Add) {
                tracing::warn!(
                    "resolvectl not found in trusted system paths; skipping systemd-resolved DNS setup for {ifname}"
                );
            }
            return Ok(());
        };
        match op {
            Op::Add => {
                run(resolvectl, &["domain", ifname, "~."]).await?;
                run(resolvectl, &["default-route", ifname, "true"]).await?;
                let mut args = vec!["dns".to_owned(), ifname.to_owned()];
                args.extend(servers.iter().map(ToString::to_string));
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                run(resolvectl, &refs).await
            }
            Op::Delete => run(resolvectl, &["revert", ifname]).await,
        }
    }

    /// A read-only `/proc/sys` leaves it as it is, as sing-tun does (`tun_linux.go:390-392`).
    fn rp_filter(ifname: &str) {
        let read = |path: String| -> Option<i32> {
            std::fs::read_to_string(path).ok()?.trim().parse().ok()
        };
        let effective = read("/proc/sys/net/ipv4/conf/all/rp_filter".into())
            .into_iter()
            .chain(read(format!("/proc/sys/net/ipv4/conf/{ifname}/rp_filter")))
            .max()
            .unwrap_or(0);
        if effective == 1
            && let Err(err) =
                std::fs::write(format!("/proc/sys/net/ipv4/conf/{ifname}/rp_filter"), "2")
        {
            tracing::warn!("rp_filter of {ifname} stays strict: {err}");
        }
    }

    #[async_trait]
    impl RouteBackend for NetlinkBackend {
        async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
            match (op, step) {
                (Op::Add, Step::Route(route)) => self
                    .handle
                    .route()
                    .add(route_message(route))
                    .execute()
                    .await
                    .map_err(nl_error),
                (Op::Delete, Step::Route(route)) => gone_is_done(
                    self.handle
                        .route()
                        .del(route_message(route))
                        .execute()
                        .await,
                    libc::ESRCH,
                )
                .map(drop),
                (Op::Add, Step::Rule(rule)) => {
                    let priority = match rule.priority {
                        RulePriority::Fixed(priority) => Some(priority),
                        RulePriority::FromTable => dump_version(&self.handle, rule.family)
                            .await
                            .ok()
                            .map(|rules| {
                                super::next_rule_priority(rules.iter().filter_map(rule_priority))
                            }),
                    };
                    let mut message = rule_selector(rule);
                    if let Some(priority) = priority {
                        message.attributes.push(RuleAttribute::Priority(priority));
                    }
                    let mut request = self.handle.rule().add();
                    *request.message_mut() = message;
                    request.execute().await.map_err(nl_error)
                }
                (Op::Delete, Step::Rule(rule)) => gone_is_done(
                    self.handle.rule().del(rule_selector(rule)).execute().await,
                    libc::ENOENT,
                )
                .map(drop),
                (op, Step::Dns { ifname, servers }) => dns(op, ifname, servers).await,
                (Op::Add, Step::RpFilter { ifname }) => {
                    rp_filter(ifname);
                    Ok(())
                }
                (Op::Delete, Step::RpFilter { .. })
                | (_, Step::StrictRoute(_) | Step::InterfaceBinding(_)) => Ok(()),
            }
        }

        async fn sweep_rules(&mut self, range: RuleRange) -> io::Result<Swept> {
            sweep(&mut Rules(&self.handle), range).await
        }
    }

    fn gone_is_done(result: Result<(), rtnetlink::Error>, gone: i32) -> io::Result<bool> {
        match result.map_err(nl_error) {
            Ok(()) => Ok(true),
            Err(err) if err.raw_os_error() == Some(gone) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn rule_priority(rule: &RuleMessage) -> Option<u32> {
        rule.attributes.iter().find_map(|a| match a {
            RuleAttribute::Priority(value) => Some(*value),
            _ => None,
        })
    }

    async fn dump_version(handle: &Handle, family: Family) -> io::Result<Vec<RuleMessage>> {
        let mut get = handle.rule().get(if family == Family::V4 {
            IpVersion::V4
        } else {
            IpVersion::V6
        });
        let mut request =
            NetlinkMessage::from(RouteNetlinkMessage::GetRule(get.message_mut().clone()));
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let responses = handle.clone().request(request).map_err(nl_error)?;
        whole_dump(responses).await
    }

    struct Rules<'a>(&'a Handle);

    #[async_trait]
    impl RuleTable for Rules<'_> {
        type Rule = RuleMessage;

        async fn list(&mut self) -> io::Result<Vec<(u32, RuleMessage)>> {
            let mut listed = Vec::new();
            for family in [Family::V4, Family::V6] {
                let dumped = dump_version(self.0, family).await?;
                listed.extend(
                    dumped
                        .into_iter()
                        .filter_map(|r| Some((rule_priority(&r)?, r))),
                );
            }
            Ok(listed)
        }

        async fn delete(&mut self, rule: RuleMessage) -> io::Result<bool> {
            gone_is_done(self.0.rule().del(rule).execute().await, libc::ENOENT)
        }
    }

    /// The rules of a dump that reached its DONE without an error and was never marked
    /// interrupted by a change made while it ran.
    pub(super) async fn whole_dump(
        responses: impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>>,
    ) -> io::Result<Vec<RuleMessage>> {
        let mut responses = std::pin::pin!(responses);
        let mut rules = Vec::new();
        while let Some(message) = responses.next().await {
            if message.header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the rules changed while they were listed",
                ));
            }
            match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)) => {
                    rules.push(rule)
                }
                NetlinkPayload::Done(done) if done.code == 0 => return Ok(rules),
                NetlinkPayload::Done(done) => {
                    return Err(io::Error::from_raw_os_error(done.code.abs()));
                }
                NetlinkPayload::Error(err) => {
                    return Err(nl_error(rtnetlink::Error::NetlinkError(err)));
                }
                other => {
                    return Err(io::Error::other(format!(
                        "unexpected reply listing rules: {other:?}"
                    )));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the rule list ended before the kernel finished it",
        ))
    }

    #[cfg(test)]
    mod tests {
        use rtnetlink::packet_core::{DoneMessage, NLM_F_MULTIPART, NetlinkHeader};

        use super::*;

        fn rule() -> NetlinkMessage<RouteNetlinkMessage> {
            let mut message =
                NetlinkMessage::from(RouteNetlinkMessage::NewRule(RuleMessage::default()));
            message.header.flags = NLM_F_MULTIPART;
            message
        }

        fn done(code: i32) -> NetlinkMessage<RouteNetlinkMessage> {
            let mut done = DoneMessage::default();
            done.code = code;
            NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Done(done))
        }

        fn interrupted(
            mut message: NetlinkMessage<RouteNetlinkMessage>,
        ) -> NetlinkMessage<RouteNetlinkMessage> {
            message.header.flags |= NLM_F_DUMP_INTR;
            message
        }

        async fn listed(messages: Vec<NetlinkMessage<RouteNetlinkMessage>>) -> io::Result<usize> {
            whole_dump(futures_util::stream::iter(messages))
                .await
                .map(|rules| rules.len())
        }

        #[tokio::test]
        async fn only_a_dump_the_kernel_finished_cleanly_is_a_list() {
            assert_eq!(listed(vec![rule(), rule(), done(0)]).await.unwrap(), 2);
            for (what, messages) in [
                ("ended before its DONE", vec![rule()]),
                (
                    "a part interrupted",
                    vec![rule(), interrupted(rule()), done(0)],
                ),
                ("its DONE interrupted", vec![rule(), interrupted(done(0))]),
                ("its DONE an error", vec![rule(), done(-libc::EINTR)]),
            ] {
                assert!(listed(messages).await.is_err(), "{what}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::IdRange;

    fn p(text: &str) -> Prefix {
        Prefix::parse(text).unwrap()
    }

    fn options() -> TunOptions {
        TunOptions {
            auto_route: true,
            inet4_address: vec![p("198.18.0.1/30")],
            inet6_address: vec![p("fdfe:dcba:9876::1/126")],
            ..TunOptions::default()
        }
    }

    fn iface() -> IfaceInfo {
        IfaceInfo {
            name: "tun0".into(),
            index: 7,
        }
    }

    fn rules(options: &TunOptions) -> Vec<RuleSpec> {
        plan_linux(options, &iface())
            .unwrap()
            .steps
            .into_iter()
            .filter_map(|step| match step {
                Step::Rule(rule) => Some(rule),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_last_rule_index_with_room_for_ten_above_it_is_the_last_one_planned() {
        let mut o = options();
        o.iproute2_rule_index = u32::MAX - 10;
        let plan = plan_linux(&o, &iface()).unwrap();
        assert_eq!(
            plan.rule_clearing,
            RuleClearing::Range(RuleRange::new(u32::MAX - 10).unwrap())
        );
        assert!(RuleRange::new(u32::MAX - 9).is_err());
        o.iproute2_rule_index += 1;
        let err = plan_linux(&o, &iface()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    fn of(rules: &[RuleSpec], family: Family) -> Vec<&RuleSpec> {
        rules.iter().filter(|rule| rule.family == family).collect()
    }

    #[test]
    fn default_plan_routes_both_families_through_the_private_table() {
        let plan = plan_linux(&options(), &iface()).unwrap();
        assert_eq!(
            plan.rule_clearing,
            RuleClearing::Range(RuleRange::new(9000).unwrap())
        );
        let routes: Vec<_> = plan
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Route(route) => Some(route),
                _ => None,
            })
            .collect();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].dest, p("0.0.0.0/0"));
        assert_eq!(routes[0].gateway, Some("198.18.0.2".parse().unwrap()));
        assert_eq!(routes[0].table, Some(2022));
        assert_eq!(
            routes[1].gateway,
            Some("fdfe:dcba:9876::2".parse().unwrap())
        );
        assert!(matches!(plan.steps.first(), Some(Step::RpFilter { .. })));
        assert!(matches!(plan.steps.last(), Some(Step::Dns { servers, .. }) if servers.len() == 2));
    }

    #[test]
    fn without_auto_route_only_rp_filter_is_planned_and_nothing_is_swept() {
        let mut o = options();
        o.auto_route = false;
        o.inet6_address.clear();
        let plan = plan_linux(&o, &iface()).unwrap();
        assert_eq!(
            plan.steps,
            [Step::RpFilter {
                ifname: "tun0".into(),
            }]
        );
        assert_eq!(plan.rule_clearing, RuleClearing::None);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn without_auto_route_there_is_no_auto_rule_chain() {
        let mut o = options();
        o.auto_route = false;
        let planned = rules(&o);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].priority, RulePriority::FromTable);
        o.inet6_address.clear();
        assert_eq!(rules(&o), []);
    }

    #[test]
    fn without_auto_route_an_ipv6_tun_gets_its_default_route_and_dynamic_oif_rule() {
        let mut o = options();
        o.auto_route = false;
        let plan = plan_linux(&o, &iface()).unwrap();
        let [
            Step::RpFilter { ifname },
            Step::Route(route),
            Step::Rule(rule),
        ] = plan.steps.as_slice()
        else {
            panic!(
                "expected rp_filter, default v6 route and one rule, got {:?}",
                plan.steps
            );
        };
        assert_eq!(ifname, "tun0");
        assert_eq!(route.dest, p("::/0"));
        assert_eq!(route.gateway, Some("fdfe:dcba:9876::2".parse().unwrap()));
        assert_eq!(route.table, Some(2022));
        assert_eq!(rule.oif.as_deref(), Some("tun0"));
        assert_eq!(
            (rule.family, rule.priority),
            (Family::V6, RulePriority::FromTable)
        );
        assert_eq!(plan.rule_clearing, RuleClearing::Each);
    }

    #[test]
    fn without_auto_route_explicit_routes_are_planned_and_suppress_default_v6() {
        let mut o = options();
        o.auto_route = false;
        o.route_address = vec![p("10.99.0.0/16"), p("2001:db8::/32")];
        o.route_exclude_address = vec![p("10.99.1.0/24")];
        let plan = plan_linux(&o, &iface()).unwrap();
        assert_eq!(
            plan.steps.first(),
            Some(&Step::RpFilter {
                ifname: "tun0".into(),
            })
        );
        let routes: Vec<_> = plan
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Route(route) => Some(route),
                _ => None,
            })
            .collect();
        assert!(!routes.is_empty());
        assert!(routes.iter().all(|route| route.table == Some(2022)));
        assert!(routes.iter().any(|route| route.dest == p("2001:db8::/32")));
        assert!(!routes.iter().any(|route| route.dest == p("::/0")));
        assert!(
            routes
                .iter()
                .any(|route| route.dest.contains("10.99.0.1".parse().unwrap()))
        );
        assert!(
            !routes
                .iter()
                .any(|route| route.dest.contains("10.99.1.1".parse().unwrap()))
        );
        assert!(matches!(
            plan.steps.last(),
            Some(Step::Rule(rule))
                if rule.family == Family::V6 && rule.priority == RulePriority::FromTable
        ));

        let mut v4_only = options();
        v4_only.auto_route = false;
        v4_only.inet6_address.clear();
        v4_only.route_address = vec![p("10.99.0.0/16")];
        let plan = plan_linux(&v4_only, &iface()).unwrap();
        let [Step::RpFilter { ifname }, Step::Route(route)] = plan.steps.as_slice() else {
            panic!("expected rp_filter and one v4 route, got {:?}", plan.steps);
        };
        assert_eq!(ifname, "tun0");
        assert_eq!(route.dest, p("10.99.0.0/16"));
        assert_eq!(route.table, Some(2022));
        assert_eq!(plan.rule_clearing, RuleClearing::None);
    }

    #[test]
    fn zero_table_index_is_rejected_for_auto_and_explicit_routes() {
        let mut non_auto = options();
        non_auto.auto_route = false;
        non_auto.inet6_address.clear();
        non_auto.route_address = vec![p("10.99.0.0/16")];
        non_auto.iproute2_table_index = 0;
        assert_eq!(
            plan_linux(&non_auto, &iface()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut auto = options();
        auto.iproute2_table_index = 0;
        assert_eq!(
            plan_linux(&auto, &iface()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn densest_rule_chain_stays_before_the_terminal_nop() {
        for start in [9000, u32::MAX - 10] {
            let mut o = options();
            o.iproute2_rule_index = start;
            o.exclude_uid = vec![IdRange {
                start: 1000,
                end: 1999,
            }];
            o.exclude_src_port = vec![IdRange::single(5353)];
            o.exclude_dst_port = vec![IdRange::single(22)];
            o.include_interface = vec!["wlan0".into(), "eth0".into()];
            o.strict_route = true;
            let range = RuleRange::new(start).unwrap();
            let rules = rules(&o);
            let (ordinary, terminal) = rules.split_at(rules.len() - 2);
            assert_eq!(
                terminal
                    .iter()
                    .map(|r| (r.family, r.priority, r.action))
                    .collect::<Vec<_>>(),
                [
                    (Family::V4, RulePriority::Fixed(range.end), RuleAction::Nop),
                    (Family::V6, RulePriority::Fixed(range.end), RuleAction::Nop),
                ]
            );
            for rule in ordinary {
                let RulePriority::Fixed(p) = rule.priority else {
                    panic!("expected Fixed priority in auto chain: {rule:?}");
                };
                assert!(p >= range.start && p < range.end, "{rule:?}");
                if let RuleAction::Goto(target) = rule.action {
                    assert!(target > p && target <= range.end, "{rule:?}");
                }
            }
            let max_of = |family| {
                ordinary
                    .iter()
                    .filter(|r| r.family == family)
                    .filter_map(|r| match r.priority {
                        RulePriority::Fixed(p) => Some(p),
                        RulePriority::FromTable => None,
                    })
                    .max()
            };
            assert_eq!(max_of(Family::V4), Some(start + 7));
            assert_eq!(max_of(Family::V6), Some(start + 8));
        }
    }

    #[test]
    fn zero_rule_index_is_rejected_on_linux() {
        assert_eq!(
            RuleRange::new(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(RuleRange::new(1).is_ok());
        let mut auto = options();
        auto.iproute2_rule_index = 0;
        assert_eq!(
            plan_linux(&auto, &iface()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn next_rule_priority_picks_below_the_lowest_rule_above_redirect() {
        assert_eq!(next_rule_priority([]), 2);
        assert_eq!(next_rule_priority([0, 1]), 2);
        assert_eq!(next_rule_priority([0, 2, 32766]), 2);
        assert_eq!(next_rule_priority([0, 500, 32766]), 499);
        assert_eq!(next_rule_priority([0, 32766]), 32765);
    }

    #[test]
    fn ipv4_rule_chain_matches_sing_tun() {
        let rules = rules(&options());
        let v4 = of(&rules, Family::V4);
        let summary: Vec<_> = v4
            .iter()
            .map(|rule| (rule.priority, rule.action, rule.invert))
            .collect();
        assert_eq!(
            summary,
            [
                (RulePriority::Fixed(9000), RuleAction::Table(2022), false),
                (RulePriority::Fixed(9001), RuleAction::Table(2022), false),
                (RulePriority::Fixed(9002), RuleAction::Table(254), true),
                (RulePriority::Fixed(9002), RuleAction::Goto(9010), false),
                (RulePriority::Fixed(9003), RuleAction::Table(2022), true),
                (RulePriority::Fixed(9003), RuleAction::Table(2022), false),
                (RulePriority::Fixed(9003), RuleAction::Table(2022), false),
                (RulePriority::Fixed(9010), RuleAction::Nop, false),
            ]
        );
        assert_eq!(v4[0].dst, Some(p("198.18.0.0/30")));
        assert_eq!(v4[1].suppress_prefixlen, Some(0));
        assert_eq!(v4[2].dport, Some((53, 53)));
        assert_eq!(v4[3].iif.as_deref(), Some("tun0"));
        assert_eq!(v4[4].iif.as_deref(), Some("lo"));
        assert_eq!(v4[5].src, Some(p("0.0.0.0/32")));
        assert_eq!(v4[6].src, Some(p("198.18.0.0/30")));
    }

    #[test]
    fn ipv6_rule_chain_matches_sing_tun() {
        let rules = rules(&options());
        let v6 = of(&rules, Family::V6);
        let summary: Vec<_> = v6.iter().map(|rule| (rule.priority, rule.action)).collect();
        assert_eq!(
            summary,
            [
                (RulePriority::Fixed(9000), RuleAction::Table(2022)),
                (RulePriority::Fixed(9001), RuleAction::Table(254)),
                (RulePriority::Fixed(9001), RuleAction::Goto(9010)),
                (RulePriority::Fixed(9002), RuleAction::Table(2022)),
                (RulePriority::Fixed(9003), RuleAction::Goto(9010)),
                (RulePriority::Fixed(9003), RuleAction::Goto(9010)),
                (RulePriority::Fixed(9004), RuleAction::Table(2022)),
                (RulePriority::Fixed(9010), RuleAction::Nop),
            ]
        );
        assert_eq!(v6[4].src, Some(p("::/1")));
        assert_eq!(v6[5].src, Some(p("8000::/1")));
    }

    #[test]
    fn excluded_uids_ports_and_interfaces_jump_past_the_tunnel() {
        let mut o = options();
        o.inet6_address.clear();
        o.exclude_uid = vec![IdRange {
            start: 1000,
            end: 1999,
        }];
        o.exclude_dst_port = vec![IdRange { start: 22, end: 22 }];
        o.exclude_interface = vec!["docker0".into()];
        let rules = rules(&o);
        assert_eq!(rules[0].uid_range, Some((1000, 1999)));
        assert_eq!(rules[0].action, RuleAction::Goto(9010));
        assert_eq!(rules[0].priority, RulePriority::Fixed(9000));
        assert_eq!(rules[1].dport, Some((22, 22)));
        assert_eq!(rules[1].priority, RulePriority::Fixed(9000));
        assert_eq!(rules[2].iif.as_deref(), Some("docker0"));
        assert_eq!(rules[2].priority, RulePriority::Fixed(9001));
        assert_eq!(rules[3].priority, RulePriority::Fixed(9002));
        assert!(rules.iter().all(|rule| rule.family == Family::V4));
    }

    #[test]
    fn include_interface_sends_only_those_into_the_tunnel() {
        let mut o = options();
        o.inet6_address.clear();
        o.include_interface = vec!["wlan0".into()];
        let rules = rules(&o);
        assert_eq!(rules[0].iif.as_deref(), Some("wlan0"));
        assert_eq!(rules[0].action, RuleAction::Goto(9002));
        assert_eq!(rules[1].action, RuleAction::Goto(9010));
        assert_eq!(rules[1].priority, RulePriority::Fixed(9001));
        assert_eq!(
            (rules[2].priority, rules[2].action),
            (RulePriority::Fixed(9002), RuleAction::Nop)
        );
    }

    #[test]
    fn strict_route_blocks_the_family_the_tunnel_does_not_carry() {
        let mut o = options();
        o.inet6_address.clear();
        o.strict_route = true;
        let rules = rules(&o);
        let unreachable: Vec<_> = rules
            .iter()
            .filter(|rule| rule.action == RuleAction::Unreachable)
            .collect();
        assert_eq!(unreachable.len(), 1);
        assert_eq!(unreachable[0].family, Family::V6);
    }

    #[test]
    fn custom_table_and_rule_indexes_move_the_chain() {
        let mut o = options();
        o.iproute2_table_index = 100;
        o.iproute2_rule_index = 500;
        let rules = rules(&o);
        assert!(
            rules
                .iter()
                .any(|rule| rule.action == RuleAction::Table(100))
        );
        let fixed = |rule: &RuleSpec| match rule.priority {
            RulePriority::Fixed(p) => Some(p),
            RulePriority::FromTable => None,
        };
        assert_eq!(rules.iter().filter_map(fixed).min(), Some(500));
        assert_eq!(rules.iter().filter_map(fixed).max(), Some(510));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rule_selectors_carry_the_selectors_without_the_priority() {
        use rtnetlink::packet_route::rule::RuleAttribute;
        let mut rule = RuleSpec::new(
            Family::V4,
            RulePriority::Fixed(9002),
            RuleAction::Table(2022),
        );
        rule.invert = true;
        rule.iif = Some("lo".into());
        rule.dport = Some((53, 53));
        let message = super::netlink::rule_selector(&rule);
        assert!(
            message
                .header
                .flags
                .contains(rtnetlink::packet_route::rule::RuleFlags::Invert)
        );
        assert!(message.attributes.contains(&RuleAttribute::Table(2022)));
        assert!(
            message
                .attributes
                .contains(&RuleAttribute::Iifname("lo".into()))
        );
        assert!(
            !message
                .attributes
                .iter()
                .any(|attr| matches!(attr, RuleAttribute::Priority(_)))
        );
    }
}
