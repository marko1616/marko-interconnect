//! Per-flow routing decision shared by the TCP and UDP ingress paths.
//!
//! A destination that arrives as a bare IP is named, in order of precedence, by:
//!   1. FakeIP restoration (the target itself becomes the domain);
//!   2. a sniffed HTTP Host, TLS SNI or QUIC SNI from the client's first bytes;
//!   3. the reverse DNS map (the name we last resolved this address for).
//!
//! Names from (2) and (3) are hints: they take part in rule matching and are
//! shown in Connections, but the connection still dials the original address.
use super::{
    diagnostics::ProcessName,
    dns::DnsRuntime,
    forward::{format_target, Host, Target},
    selection::Selection,
    sniff::{self, Progress, Protocol, Sniffed},
    Context, Decision, Dial, Policy, Route,
};
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr, TcpStream},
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HintSource {
    Sniffed(Protocol),
    ReverseDns,
}

impl HintSource {
    fn label(self) -> &'static str {
        match self {
            Self::Sniffed(protocol) => protocol.label(),
            Self::ReverseDns => "dns",
        }
    }
}

/// A name attached to an IP destination for routing and display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DomainHint {
    pub name: String,
    pub source: HintSource,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct PlannedRoute {
    pub route: Route,
    pub dial_target: Target,
    pub display_target: Target,
    pub hint: Option<DomainHint>,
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
                    host: Host::Domain(hint.name.clone()),
                    port: self.display_target.port,
                };
                let address = match &self.display_target.host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(d) => d.clone(),
                };
                format!(
                    "{} ({address}, {})",
                    format_target(&named),
                    hint.source.label()
                )
            }
            None => format_target(&self.display_target),
        }
    }
}

/// What the ingress handlers need from the routing layer.
pub(super) trait Planner {
    /// FakeIP -> domain; refuses stale FakeIPs; real addresses pass through.
    fn restore(&self, dest: Target) -> io::Result<Target>;
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<PlannedRoute>;
    /// Answer an application DNS query (hijacked port 53 traffic).
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>>;
}

/// The live planner: current selector state, dial credentials and the DNS runtime.
pub(super) struct Router<'a> {
    pub selection: &'a Selection,
    pub dial: &'a Dial,
    pub core: SocketAddr,
    pub dns: &'a DnsRuntime,
}

impl Planner for Router<'_> {
    fn restore(&self, dest: Target) -> io::Result<Target> {
        self.selection
            .inspect(|policy| self.dns.restore(policy, dest))?
    }
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<PlannedRoute> {
        let policy = self.selection.inspect(Clone::clone)?;
        plan_resolved(&policy, self.dial, self.core, self.dns, dest, hints)
    }
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let policy = self.selection.inspect(Clone::clone)?;
        self.dns.answer(&policy, self.dial, self.core, query)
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
    let previous = stream.read_timeout()?;
    let deadline = Instant::now() + wait;
    let mut prelude = Vec::new();
    let mut chunk = [0u8; 4096];
    let sniffed = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let room = sniff::STREAM_LIMIT - prelude.len();
        if left.is_zero() || room == 0 {
            break None;
        }
        stream.set_read_timeout(Some(left))?;
        let take = room.min(chunk.len());
        match stream.read(&mut chunk[..take]) {
            Ok(0) => break None,
            Ok(n) => {
                prelude.extend_from_slice(&chunk[..n]);
                match sniff::stream(&prelude) {
                    Progress::Found(found) => break Some(found),
                    Progress::NotMatched => break None,
                    Progress::NeedMore => (),
                }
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

fn domain_hint(dns: &DnsRuntime, ip: IpAddr, sniffed: Option<&Sniffed>) -> Option<DomainHint> {
    match sniffed {
        Some(s) => Some(DomainHint {
            name: s.host().to_owned(),
            source: HintSource::Sniffed(s.protocol()),
        }),
        None => dns.reverse_lookup(ip).map(|name| DomainHint {
            name,
            source: HintSource::ReverseDns,
        }),
    }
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
        Host::Ip(ip) => {
            let hint = domain_hint(dns, *ip, hints.sniffed);
            let domain = hint.as_ref().map(|h| h.name.clone());
            (hint, domain, Some(*ip))
        }
        Host::Domain(d) => (
            None,
            Some(d.clone()),
            policy.hosts(d).and_then(|v| v.first()).copied(),
        ),
    };
    let owned = || dial.wg_check.as_ref().is_some_and(|check| check(policy));
    let decision = policy.decide(
        Context {
            domain: domain.as_deref(),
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
                    domain.as_deref().ok_or_else(invalid)?,
                )?)
            } else {
                address
            };
            (route, address)
        }
        Decision::Resolve { route, dns: mode } => {
            let ip = dns.resolve(
                policy,
                dial,
                core,
                mode,
                &route,
                domain.as_deref().ok_or_else(invalid)?,
            )?;
            let Decision::Route { route, .. } = policy.decide(
                Context {
                    domain: domain.as_deref(),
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
    plan: P,
    answer: A,
}

#[cfg(test)]
impl<P, A> FnPlanner<P, A>
where
    P: Fn(Target, FlowHints<'_>) -> io::Result<PlannedRoute>,
    A: Fn(&[u8]) -> io::Result<Vec<u8>>,
{
    pub(super) fn new(plan: P, answer: A) -> Self {
        Self { plan, answer }
    }
}

#[cfg(test)]
impl<P, A> Planner for FnPlanner<P, A>
where
    P: Fn(Target, FlowHints<'_>) -> io::Result<PlannedRoute>,
    A: Fn(&[u8]) -> io::Result<Vec<u8>>,
{
    fn restore(&self, dest: Target) -> io::Result<Target> {
        Ok(dest)
    }
    fn plan(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<PlannedRoute> {
        (self.plan)(dest, hints)
    }
    fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        (self.answer)(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::Pair;
    use std::num::NonZeroU16;

    const SG: &str = "5555555555555555555555555555555555555555555555555555555555555555";

    fn pair() -> Pair {
        let policy = serde_json::json!({
            "format_version": 1, "device_id": "test", "profile_key": "blacklist-full",
            "nodes": {SG: {"display_name": "SG-01"}},
            "groups": {},
            "rules": [{
                "match": {"any": [{"domain_suffix": ["sniffed.example"]}]},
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
    fn sniffed_and_reverse_names_route_without_changing_the_dial_target() {
        let pair = pair();
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let dns = DnsRuntime::new();
        let core: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let plan =
            |hints| plan_resolved(pair.policy(), &dial, core, &dns, target(), hints).unwrap();

        let bare = plan(FlowHints::default());
        assert_eq!((bare.route, bare.hint), (Route::Direct, None));

        let tls = sniffed(b"GET / HTTP/1.1\r\nHost: api.sniffed.example\r\n\r\n");
        let named = plan(FlowHints {
            sniffed: Some(&tls),
            ..FlowHints::default()
        });
        assert_eq!(named.route, Route::Node(SG.into()));
        assert_eq!(named.dial_target, target());
        assert_eq!(
            named.hint.as_ref().unwrap().source,
            HintSource::Sniffed(Protocol::Http)
        );
        assert_eq!(named.label(), "api.sniffed.example:443 (203.0.113.9, http)");

        dns.seed_reverse("cdn.sniffed.example", "203.0.113.9".parse().unwrap());
        let reversed = plan(FlowHints::default());
        assert_eq!(reversed.route, Route::Node(SG.into()));
        assert_eq!(reversed.hint.unwrap().source, HintSource::ReverseDns);
        assert_eq!(reversed.dial_target, target());

        // A sniffed name is first-hand evidence and outranks the reverse map.
        let other = sniffed(b"GET / HTTP/1.1\r\nHost: unrelated.test\r\n\r\n");
        let overruled = plan(FlowHints {
            sniffed: Some(&other),
            ..FlowHints::default()
        });
        assert_eq!(overruled.route, Route::Direct);
        assert_eq!(overruled.hint.unwrap().name, "unrelated.test");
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
