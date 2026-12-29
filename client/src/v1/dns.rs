//! Forward-runtime DNS. Only numeric, authenticated TLS DoH; no OS resolver API.
//!
//! FakeIP mappings are independent of the cache and the HTTP/1 connection pool.
//! Requests share only within one policy, dial, endpoint and exit. A real
//! address never implies a domain.
mod cache;
mod contract;
mod doh;
mod fake_ip;
mod trace;
mod ttl_map;
pub(super) use trace::set_trace;
use trace::Trace;

use super::{
    dns_wire::{self, Question},
    forward::{Host, Target},
    Context, Decision, Dial, Dns, Policy, Route,
};
use cache::{Answered, Datagram, Delivery, Key, ResponseCache};
pub(in crate::v1) use contract::{DnsRuntime, Epoch};
use contract::{Upstream, Via};
pub(super) use fake_ip::contains;
use fake_ip::{FakeIpTable, Lookup};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

impl Epoch {
    pub(super) fn fresh() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Upstream {
    /// The DoH endpoint and transport a query must use. Reject and private routes cannot resolve.
    fn select(
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
    ) -> io::Result<Self> {
        let (server, path) = policy.doh(dns, route).ok_or_else(denied)?;
        if path.bytes().any(|b| b <= 32 || b >= 127) {
            return Err(invalid());
        }
        let via = match (dns, route) {
            (_, Route::Reject | Route::PrivateNetwork(_)) => return Err(denied()),
            (Dns::Bootstrap, _) | (_, Route::Direct) => Via::Direct,
            (_, Route::Node(id)) => Via::Node(id.clone()),
        };
        Ok(Self {
            policy: policy.dns_epoch(),
            dial: dial.dns_epoch(),
            core,
            server,
            path: path.to_owned(),
            via,
        })
    }
}

impl DnsRuntime {
    pub(super) fn prune_idle(&self) {
        self.pool.prune();
    }
    fn with_trust(tls: Arc<rustls::ClientConfig>, port: u16) -> Self {
        Self {
            fake: Mutex::new(FakeIpTable::default()),
            cache: Mutex::new(ResponseCache::new()),
            pool: doh::Pool::default(),
            tls,
            port,
        }
    }
    #[cfg(test)]
    pub(super) fn for_test(tls: Arc<rustls::ClientConfig>, port: u16) -> Self {
        Self::with_trust(tls, port)
    }
    pub fn new() -> Self {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self::with_trust(Arc::new(tls), 443)
    }

    /// FakeIP -> domain. Unmapped addresses inside a FakeIP pool are refused, never dialed.
    pub fn restore(&self, policy: &Policy, mut target: Target) -> io::Result<Target> {
        let Host::Ip(ip) = &mut target.host else {
            return Ok(target);
        };
        *ip = ip.to_canonical();
        let fake = self.fake.lock().map_err(|_| invalid())?;
        match fake.lookup(*ip, &policy.fake_pools()) {
            Lookup::Real => Ok(target),
            Lookup::Domain(name) => {
                let name = name.to_owned();
                drop(fake);
                trace::mapping("fakeip.restore", &name, *ip);
                Ok(Target {
                    host: Host::Domain(name),
                    port: target.port,
                })
            }
            Lookup::Stale => {
                super::diagnostics::forward_event(super::diagnostics::ForwardEvent::MissingFakeIp);
                Err(denied())
            }
        }
    }

    #[cfg(test)]
    pub(super) fn cache_direct_answer(
        &self,
        policy: &Policy,
        dial: &Dial,
        request: &[u8],
        ip: &[u8; 4],
    ) {
        let upstream = Upstream::select(
            policy,
            dial,
            dial.endpoint(),
            Dns::FollowRoute,
            &Route::Direct,
        )
        .unwrap();
        let key = Key::new(upstream, request);
        self.cached(key, request, || {
            Ok(dns_wire::tests::reply_with(request, &[(1, 300, ip)], None))
        })
        .unwrap();
    }

    /// One uncached exchange; used where freshness is the point (uplink probes).
    pub fn exchange(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let q = Question::request(query)?;
        let mut trace = Trace::begin("probe", &q, query);
        trace.policy(route, dns);
        let result = Upstream::select(policy, dial, core, dns, route).and_then(|upstream| {
            trace.upstream(&upstream);
            doh::exchange(self, &upstream, dial, query, doh::Mode::Fresh, &mut trace)
                .map(dns_wire::Verified::into_wire)
        });
        trace.finish(result.as_deref().map_err(io::Error::kind));
        result
    }

    fn lookup(
        &self,
        upstream: Upstream,
        dial: &Dial,
        query: &[u8],
        question: &Question,
        managed: Option<&Datagram>,
        trace: &mut Trace,
    ) -> io::Result<Delivery> {
        trace.upstream(&upstream);
        let fetch = |trace: &mut Trace| {
            doh::exchange(self, &upstream, dial, query, doh::Mode::Pooled, trace)
        };
        if !question.shareable(query) {
            let answer = fetch(trace)?;
            return Ok(Delivery::Ready(Answered {
                first_ip: answer.first_ip(),
                reply: answer.into_wire(),
            }));
        }
        let key = Key::new(upstream.clone(), query);
        cache::lookup(
            &self.cache,
            key,
            [query[0], query[1]],
            managed,
            trace,
            fetch,
        )
    }

    #[cfg(test)]
    fn cached(
        &self,
        key: Key,
        request: &[u8],
        fetch: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<Answered> {
        match cache::lookup(
            &self.cache,
            key,
            [request[0], request[1]],
            None,
            &mut Trace::default(),
            |_| dns_wire::Verified::new(request, fetch()?),
        )? {
            Delivery::Ready(answer) => Ok(answer),
            Delivery::Delegated => unreachable!(),
        }
    }

    /// Resolve a name for dialing or second-pass routing.
    pub fn resolve(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
        domain: &str,
    ) -> io::Result<IpAddr> {
        if let Some(ip) = policy.hosts(domain).and_then(|v| v.first()) {
            trace::mapping("hosts.resolve", domain, *ip);
            return Ok(*ip);
        }
        for kind in [1, 28] {
            let query = dns_wire::query(domain, kind)?;
            let q = Question::request(&query)?;
            let Delivery::Ready(answered) = Trace::begin("resolve", &q, &query).run(|trace| {
                trace.policy(route, dns);
                let upstream = Upstream::select(policy, dial, core, dns, route)?;
                self.lookup(upstream, dial, &query, &q, None, trace)
            })?
            else {
                return Err(invalid());
            };
            if let Some(ip) = answered.first_ip {
                return Ok(ip);
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    /// Answer an application query: hosts, FakeIP, or (cached) DoH.
    pub fn answer(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let q = Question::request(request)?;
        match Trace::begin("proxy", &q, request)
            .run(|trace| self.dispatch(policy, dial, core, request, &q, None, trace))?
        {
            Delivery::Ready(answer) => Ok(answer.reply),
            Delivery::Delegated => Err(invalid()),
        }
    }

    /// A follower delegates its reply to the leader instead of occupying one
    /// of the eight managed DNS workers for an upstream round trip.
    pub(super) fn managed(
        &self,
        selection: &super::selection::Selection,
        request: &[u8],
        socket: Arc<std::net::UdpSocket>,
        peer: SocketAddr,
    ) {
        let Ok(q) = Question::request(request) else {
            return;
        };
        let to = Datagram {
            socket,
            peer,
            question: q,
            id: [request[0], request[1]],
        };
        match Trace::begin("managed", &to.question, request).run(|trace| {
            let (policy, dial) = selection.acquire()?;
            self.dispatch(
                &policy,
                &dial,
                dial.endpoint(),
                request,
                &to.question,
                Some(&to),
                trace,
            )
        }) {
            Ok(Delivery::Ready(answer)) => to.send(&answer.reply),
            Ok(Delivery::Delegated) => (),
            Err(_) => to.fail(),
        }
    }

    fn dispatch(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        request: &[u8],
        q: &Question,
        managed: Option<&Datagram>,
        trace: &mut Trace,
    ) -> io::Result<Delivery> {
        let local = |reply| {
            Ok(Delivery::Ready(Answered {
                reply,
                first_ip: None,
            }))
        };
        if let Some(ips) = policy.hosts(&q.name) {
            trace.local("hosts");
            return local(q.response(request, ips, 0));
        }
        let (route, dns) = match policy.decide(
            Context {
                domain: Some(&q.name),
                ..Context::default()
            },
            false,
        ) {
            Decision::Route { route, dns, .. } | Decision::Resolve { route, dns } => (route, dns),
        };
        trace.policy(&route, dns);
        if matches!(route, Route::Reject | Route::PrivateNetwork(_)) {
            trace.local("refused");
            return local(q.response(request, &[], 5));
        }
        if matches!(q.kind, 1 | 28) && matches!(route, Route::Node(_)) {
            trace.local("fakeip");
            let pool = policy.fake_pools()[usize::from(q.kind == 28)];
            let ip =
                self.fake
                    .lock()
                    .map_err(|_| invalid())?
                    .allocate(pool, &q.name, q.kind == 28)?;
            return local(q.response(request, &[ip], 0));
        }
        let upstream = Upstream::select(policy, dial, core, dns, &route)?;
        self.lookup(upstream, dial, request, q, managed, trace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::dns_wire::tests::reply_with;
    use std::cell::Cell;

    fn upstream() -> Upstream {
        Upstream {
            policy: Epoch(1),
            dial: Epoch(2),
            core: "127.0.0.1:9999".parse().unwrap(),
            server: "192.0.2.53".parse().unwrap(),
            path: "/dns-query".into(),
            via: Via::Direct,
        }
    }

    #[test]
    fn repeated_queries_reuse_one_upstream_exchange() {
        let dns = DnsRuntime::new();
        let fetches = Cell::new(0);
        let ask = |name: &str| {
            let q = dns_wire::query(name, 1).unwrap();
            let key = Key::new(upstream(), &q);
            let answered = dns
                .cached(key, &q, || {
                    fetches.set(fetches.get() + 1);
                    Ok(reply_with(&q, &[(1, 300, &[198, 51, 100, 7])], None))
                })
                .unwrap();
            (q, answered)
        };
        let (_, first) = ask("cdn.example");
        let (q2, second) = ask("cdn.example");
        assert_eq!(fetches.get(), 1);
        assert_eq!(first.first_ip, second.first_ip);
        assert_eq!(
            second.reply[..2],
            q2[..2],
            "cached reply carries the new transaction ID"
        );
        ask("other.example");
        assert_eq!(fetches.get(), 2);
    }

    #[test]
    fn invalid_or_failed_replies_are_not_cached() {
        let dns = DnsRuntime::new();
        let q = dns_wire::query("bad.example", 1).unwrap();
        let key = || Key::new(upstream(), &q);
        assert!(dns
            .cached(key(), &q, || Err(io::ErrorKind::TimedOut.into()))
            .is_err());
        assert!(dns.cached(key(), &q, || Ok(b"junk".to_vec())).is_err());
        let fresh = Cell::new(false);
        dns.cached(key(), &q, || {
            fresh.set(true);
            Ok(reply_with(&q, &[(1, 30, &[192, 0, 2, 1])], None))
        })
        .unwrap();
        assert!(fresh.get());
    }
}
