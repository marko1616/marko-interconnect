//! Per-flow routing decision shared by the TCP and UDP ingress paths.
//!
//! FakeIP restoration changes the target to a domain. A real IP can carry a
//! name only from this flow's HTTP Host, TLS SNI or QUIC SNI. Such a name
//! affects matching and display, never the dial address.
use super::{
    diagnostics::ProcessName,
    dns::DnsRuntime,
    forward::{format_target, Host, Target},
    selection::Selection,
    sniff::{self, Progress, Sniffed},
    Context, Decision, Dial, Policy, Route,
};
use std::{
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

/// How long a flow may wait for the client's first bytes before routing by IP alone.
pub(super) const SNIFF_WAIT: Duration = Duration::from_millis(300);

/// Protocols where the server speaks first; waiting for the client would only add latency.
const SERVER_FIRST_PORTS: [u16; 9] = [21, 22, 23, 25, 110, 143, 587, 3306, 5900];

/// Evidence about a flow beyond its destination address.
#[derive(Clone, Copy, Default)]
pub(super) struct FlowHints<'a> {
    pub process: Option<&'a ProcessName>,
    pub sniffed: Option<&'a Sniffed>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct PlannedRoute {
    pub route: Route,
    pub dial_target: Target,
    pub display_target: Target,
    pub hint: Option<Sniffed>,
}

impl PlannedRoute {
    #[cfg(test)]
    pub(super) fn same(route: Route, target: Target) -> Self {
        Self {
            route,
            dial_target: target.clone(),
            display_target: target,
            hint: None,
        }
    }

    /// Connections label: the name the decision used, plus the real address and where
    /// the name came from, e.g. `api.example.com:443 (203.0.113.9, tls)`.
    pub(super) fn label(&self) -> String {
        match &self.hint {
            Some(hint) => {
                let named = Target {
                    host: Host::Domain(hint.host().to_owned()),
                    port: self.display_target.port,
                };
                let address = match &self.display_target.host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(d) => d.clone(),
                };
                format!(
                    "{} ({address}, {})",
                    format_target(&named),
                    hint.protocol().label()
                )
            }
            None => format_target(&self.display_target),
        }
    }
}

/// A decision must travel with the dialer used to resolve it, not a later one.
pub(super) struct BoundPlan {
    route: PlannedRoute,
    dial: Arc<Dial>,
}

impl BoundPlan {
    pub(super) fn into_parts(self) -> (PlannedRoute, Arc<Dial>) {
        (self.route, self.dial)
    }
}

/// What the ingress handlers need from the routing layer.
pub(super) trait Planner {
    fn udp_epoch(&self) -> io::Result<super::udp::Epoch>;
    /// FakeIP -> domain; refuses stale FakeIPs; real addresses pass through.
    fn restore(&self, dest: Target) -> io::Result<Target>;
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<BoundPlan>;
    /// Answer an application DNS query (hijacked port 53 traffic).
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>>;
}

/// The live planner: current selector state, dial credentials and the DNS runtime.
#[derive(Clone)]
pub(super) struct Router {
    pub selection: Arc<Selection>,
    pub dns: Arc<DnsRuntime>,
}

impl Planner for Router {
    fn udp_epoch(&self) -> io::Result<super::udp::Epoch> {
        self.selection.udp_epoch()
    }
    fn restore(&self, dest: Target) -> io::Result<Target> {
        self.selection
            .inspect(|policy| self.dns.restore(policy, dest))?
    }
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<BoundPlan> {
        let (policy, dial) = self.selection.acquire()?;
        let route = plan_resolved(&policy, &dial, dial.endpoint(), &self.dns, dest, hints)?;
        Ok(BoundPlan { route, dial })
    }
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let (policy, dial) = self.selection.acquire()?;
        self.dns.answer(&policy, &dial, dial.endpoint(), query)
    }
}

/// Only IP destinations benefit from sniffing; restored FakeIPs already carry their name.
pub(super) fn sniffable(dest: &Target) -> bool {
    matches!(dest.host, Host::Ip(_)) && !SERVER_FIRST_PORTS.contains(&dest.port)
}

/// Reads what a TCP client sends first until a sniffer decides, the prelude limit is
/// reached, the client stops sending, or `wait` expires. Every byte read is returned
/// so it can be replayed upstream.
pub(super) fn read_prelude(
    stream: &mut TcpStream,
    wait: Duration,
) -> io::Result<(Vec<u8>, Option<Sniffed>)> {
    read_prelude_from(stream, wait, Vec::new())
}

/// HTTP upgrades may have already read data beyond the header terminator.
/// Sniff only the usual bounded prefix; replay the entire buffer once.
pub(super) fn read_prelude_from(
    stream: &mut TcpStream,
    wait: Duration,
    mut prelude: Vec<u8>,
) -> io::Result<(Vec<u8>, Option<Sniffed>)> {
    let previous = stream.read_timeout()?;
    let deadline = Instant::now() + wait;
    let mut chunk = [0u8; 4096];
    let sniffed = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if !prelude.is_empty() {
            match sniff::stream(&prelude[..prelude.len().min(sniff::STREAM_LIMIT)]) {
                Progress::Found(found) => break Some(found),
                Progress::NotMatched => break None,
                Progress::NeedMore => (),
            }
        }
        let room = sniff::STREAM_LIMIT.saturating_sub(prelude.len());
        if left.is_zero() || room == 0 {
            break None;
        }
        stream.set_read_timeout(Some(left))?;
        let take = room.min(chunk.len());
        match stream.read(&mut chunk[..take]) {
            Ok(0) => break None,
            Ok(n) => {
                prelude.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break None
            }
            Err(e) => return Err(e),
        }
    };
    stream.set_read_timeout(previous)?;
    Ok((prelude, sniffed))
}

pub(super) fn plan_resolved(
    policy: &Policy,
    dial: &Dial,
    core: SocketAddr,
    dns: &DnsRuntime,
    dest: Target,
    hints: FlowHints<'_>,
) -> io::Result<PlannedRoute> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut dest = dns.restore(policy, dest)?;
    let display_target = dest.clone();
    let process_name = hints.process.map(|p| p.as_str());
    let process_path = hints.process.and_then(|p| p.path());
    let (hint, domain, ip) = match &dest.host {
        Host::Ip(ip) => (
            hints.sniffed.cloned(),
            hints.sniffed.map(Sniffed::host),
            Some(*ip),
        ),
        Host::Domain(d) => (
            None,
            Some(d.as_str()),
            policy.hosts(d).and_then(|v| v.first()).copied(),
        ),
    };
    let owned = || {
        dial.wg_check
            .as_ref()
            .is_some_and(|check| (check.owns)(policy))
    };
    let decision = policy.decide(
        Context {
            domain,
            ip,
            process_name,
            process_path,
        },
        ip.is_some_and(|ip| policy.private_address(ip)) && owned(),
    );
    let (route, address) = match decision {
        Decision::Route {
            route,
            dns: mode,
            address,
        } => {
            let address = if address.is_none() && matches!(route, Route::Direct | Route::Node(_)) {
                Some(dns.resolve(
                    policy,
                    dial,
                    core,
                    mode,
                    &route,
                    domain.ok_or_else(invalid)?,
                )?)
            } else {
                address
            };
            (route, address)
        }
        Decision::Resolve { route, dns: mode } => {
            #[cfg(test)]
            super::policy::formal::fallthrough();
            let ip = dns.resolve(
                policy,
                dial,
                core,
                mode,
                &route,
                domain.ok_or_else(invalid)?,
            )?;
            let Decision::Route { route, .. } = policy.decide(
                Context {
                    domain,
                    ip: Some(ip),
                    process_name,
                    process_path,
                },
                policy.private_address(ip) && owned(),
            ) else {
                return Err(invalid());
            };
            (route, Some(ip))
        }
    };
    if let Some(ip) = address {
        if matches!(route, Route::PrivateNetwork(_))
            && policy.private_address(ip)
            && owned()
            && dial.credentials("owned-wg").is_some()
        {
            dest.host = Host::Ip(ip);
            return Ok(PlannedRoute {
                route: Route::Node("owned-wg".into()),
                dial_target: dest,
                display_target,
                hint,
            });
        }
        if policy.private_address(ip)
            || policy
                .fake_pools()
                .iter()
                .any(|pool| super::dns::contains(*pool, ip))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        dest.host = Host::Ip(ip);
    }
    Ok(PlannedRoute {
        route,
        dial_target: dest,
        display_target,
        hint,
    })
}

/// Test adapter: closures stand in for the live router; restoration is the identity.
#[cfg(test)]
pub(super) struct FnPlanner<P, A> {
    dial: Arc<Dial>,
    epoch: Arc<()>,
    plan: Arc<P>,
    answer: Arc<A>,
}

#[cfg(test)]
impl<P, A> FnPlanner<P, A>
where
    P: Fn(Target, FlowHints<'_>) -> io::Result<PlannedRoute>,
    A: Fn(&[u8]) -> io::Result<Vec<u8>>,
{
    pub(super) fn new(dial: Arc<Dial>, plan: P, answer: A) -> Self {
        Self {
            dial,
            epoch: Arc::new(()),
            plan: Arc::new(plan),
            answer: Arc::new(answer),
        }
    }
}

#[cfg(test)]
impl<P, A> Clone for FnPlanner<P, A> {
    fn clone(&self) -> Self {
        Self {
            dial: self.dial.clone(),
            epoch: self.epoch.clone(),
            plan: self.plan.clone(),
            answer: self.answer.clone(),
        }
    }
}

#[cfg(test)]
impl<P, A> Planner for FnPlanner<P, A>
where
    P: Fn(Target, FlowHints<'_>) -> io::Result<PlannedRoute>,
    A: Fn(&[u8]) -> io::Result<Vec<u8>>,
{
    fn udp_epoch(&self) -> io::Result<super::udp::Epoch> {
        Ok(super::udp::Epoch {
            policy: self.epoch.clone(),
            lease: None,
        })
    }
    fn restore(&self, dest: Target) -> io::Result<Target> {
        Ok(dest)
    }
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<BoundPlan> {
        Ok(BoundPlan {
            route: (self.plan)(dest, hints)?,
            dial: self.dial.clone(),
        })
    }
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        (self.answer)(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::Pair;
    use std::{net::IpAddr, num::NonZeroU16};

    const SG: &str = "5555555555555555555555555555555555555555555555555555555555555555";

    fn pair_with_suffix(suffix: &str) -> Pair {
        let policy = serde_json::json!({
            "format_version": 1, "device_id": "test", "profile_key": "blacklist-full",
            "nodes": {SG: {"display_name": "SG-01"}},
            "groups": {},
            "rules": [{
                "match": {"any": [{"domain_suffix": [suffix]}]},
                "action": {"node": SG}, "dns": "follow-route"
            }],
            "final": "direct",
            "dns": {
                "hosts": {},
                "bootstrap": {"type": "https", "server": "192.0.2.1", "path": "/dns-query"},
                "upstream": {"type": "https", "server": "192.0.2.2", "path": "/dns-query"},
                "fake_ip": {"ipv4_pool": "198.18.0.0/15", "ipv6_pool": "fd00:198:18::/48"}
            }
        });
        let dial = serde_json::json!({
            "format_version": 1,
            "dns": {"servers": [{"tag": "bootstrap", "type": "https", "server": "192.0.2.1"}]},
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "socks", "tag": SG, "server": "127.0.0.1", "server_port": 1}
            ]
        });
        Pair::parse(
            &serde_json::to_vec(&policy).unwrap(),
            &serde_json::to_vec(&dial).unwrap(),
            "test",
            "blacklist-full",
        )
        .unwrap()
    }

    fn sniffed(request: &[u8]) -> Sniffed {
        match sniff::stream(request) {
            Progress::Found(s) => s,
            other => panic!("{other:?}"),
        }
    }

    fn target() -> Target {
        Target {
            host: Host::Ip("203.0.113.9".parse().unwrap()),
            port: 443,
        }
    }

    #[test]
    fn only_this_flows_sniffed_name_affects_routing_not_the_dial_target() {
        let pair = pair_with_suffix("sniffed.example");
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let dns = DnsRuntime::new();
        let core: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let plan =
            |hints| plan_resolved(pair.policy(), &dial, core, &dns, target(), hints).unwrap();

        let bare = plan(FlowHints::default());
        assert_eq!((bare.route, bare.hint), (Route::Direct, None));

        let http = sniffed(b"GET / HTTP/1.1\r\nHost: api.sniffed.example\r\n\r\n");
        let named = plan(FlowHints {
            sniffed: Some(&http),
            ..FlowHints::default()
        });
        assert_eq!(named.route, Route::Node(SG.into()));
        assert_eq!(named.dial_target, target());
        assert_eq!(
            named.hint.as_ref().unwrap().protocol(),
            sniff::Protocol::Http
        );
        assert_eq!(named.label(), "api.sniffed.example:443 (203.0.113.9, http)");

        let other = sniffed(b"GET / HTTP/1.1\r\nHost: unrelated.test\r\n\r\n");
        let unrelated = plan(FlowHints {
            sniffed: Some(&other),
            ..FlowHints::default()
        });
        assert_eq!(unrelated.route, Route::Direct);
        assert_eq!(unrelated.hint.unwrap().host(), "unrelated.test");
    }

    #[test]
    fn shared_cdn_answers_never_name_a_real_ip_flow() {
        use crate::v1::dns_wire::{query, validate};
        // Both names originally return real addresses. After a policy change,
        // one would select SG and the other Direct if either leaked into planning.
        let old = pair_with_suffix("elsewhere.example");
        let current = pair_with_suffix("sniffed.example");
        let dial = current.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let core = "127.0.0.1:1".parse().unwrap();
        let a = "cdn.sniffed.example";
        let b = "unrelated.test";
        for names in [[a, b], [b, a]] {
            let dns = DnsRuntime::new();
            for name in names {
                let q = query(name, 1).unwrap();
                dns.cache_direct_answer(old.policy(), &dial, &q, &[203, 0, 113, 9]);
                let reply = dns.answer(old.policy(), &dial, core, &q).unwrap();
                assert_eq!(
                    validate(&q, &reply).unwrap(),
                    [IpAddr::from([203, 0, 113, 9])]
                );
                let plan = plan_resolved(
                    current.policy(),
                    &dial,
                    core,
                    &dns,
                    target(),
                    FlowHints::default(),
                )
                .unwrap();
                assert_eq!(plan.route, Route::Direct);
                assert_eq!(plan.dial_target, target());
                assert_eq!(plan.label(), "203.0.113.9:443");
                assert!(plan.hint.is_none());
            }
        }
    }

    #[test]
    fn only_ip_destinations_on_client_first_ports_are_sniffed() {
        assert!(sniffable(&target()));
        assert!(!sniffable(&Target {
            port: 22,
            ..target()
        }));
        assert!(!sniffable(&Target {
            host: Host::Domain("a.example".into()),
            port: 443
        }));
    }
}
