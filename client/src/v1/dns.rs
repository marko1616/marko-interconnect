//! Forward-runtime DNS. Only numeric, authenticated TLS DoH; no OS resolver API.
//!
//! Layers: [`fake_ip`] mints and restores FakeIPs, [`doh`] performs one uncached
//! exchange, [`cache`] reuses validated replies within their TTL (partitioned by
//! upstream and exit), and [`reverse`] remembers which name each real address was
//! handed out for, so later IP-only flows can be routed and displayed by name.
mod cache;
mod contract;
mod doh;
mod fake_ip;
mod reverse;
mod ttl_map;

use super::{
    dns_wire::{self, Question},
    forward::{Host, Target},
    Context, Decision, Dial, Dns, Policy, Route,
};
use cache::{Answered, Key, ResponseCache};
pub(in crate::v1) use contract::DnsRuntime;
use contract::{Upstream, Via};
pub(super) use fake_ip::contains;
use fake_ip::{FakeIpTable, Lookup};
use reverse::ReverseMap;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

impl Upstream {
    /// The DoH endpoint and transport a query must use. Reject and private routes cannot resolve.
    fn select(policy: &Policy, dns: Dns, route: &Route) -> io::Result<Self> {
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
            server,
            path: path.to_owned(),
            via,
        })
    }
}

impl DnsRuntime {
    fn with_trust(tls: Arc<rustls::ClientConfig>, port: u16) -> Self {
        Self {
            fake: Mutex::new(FakeIpTable::default()),
            cache: Mutex::new(ResponseCache::new()),
            reverse: Mutex::new(ReverseMap::new()),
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
            Lookup::Domain(name) => Ok(Target {
                host: Host::Domain(name.to_owned()),
                port: target.port,
            }),
            Lookup::Stale => {
                super::diagnostics::forward_event(super::diagnostics::ForwardEvent::MissingFakeIp);
                Err(denied())
            }
        }
    }

    /// Name a real address was most recently resolved for on behalf of an application.
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse.lock().ok()?.lookup(ip, Instant::now())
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
        Question::request(query)?;
        let upstream = Upstream::select(policy, dns, route)?;
        doh::exchange(&self.tls, self.port, &upstream, dial, core, query)
    }

    fn lookup(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
        query: &[u8],
    ) -> io::Result<Answered> {
        let question = Question::request(query)?;
        let upstream = Upstream::select(policy, dns, route)?;
        let key = Key::new(upstream.clone(), &question);
        self.cached(key, query, || {
            doh::exchange(&self.tls, self.port, &upstream, dial, core, query)
        })
    }

    /// Serves `request` from cache or `fetch`, storing validated replies by TTL.
    fn cached(
        &self,
        key: Key,
        request: &[u8],
        fetch: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<Answered> {
        let now = Instant::now();
        if let Some(hit) = self
            .cache
            .lock()
            .map_err(|_| invalid())?
            .get(&key, request, now)
        {
            return Ok(hit);
        }
        let reply = fetch()?;
        let answer = dns_wire::inspect(request, &reply)?;
        self.cache
            .lock()
            .map_err(|_| invalid())?
            .put(key, &reply, &answer, now);
        Ok(Answered {
            reply,
            addresses: answer.addresses,
        })
    }

    /// Resolve a name for dialing or second-pass routing (internal; not remembered).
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
            return Ok(*ip);
        }
        for kind in [1, 28] {
            let query = dns_wire::query(domain, kind)?;
            let answered = self.lookup(policy, dial, core, dns, route, &query)?;
            if let Some((ip, _)) = answered.addresses.first() {
                return Ok(*ip);
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    /// Answer an application query: hosts, FakeIP, or (cached) DoH whose real
    /// addresses are remembered for later IP-only flows.
    pub fn answer(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let q = Question::request(request)?;
        if let Some(ips) = policy.hosts(&q.name) {
            return Ok(q.response(request, ips, 0));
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
        if matches!(route, Route::Reject | Route::PrivateNetwork(_)) {
            return Ok(q.response(request, &[], 5));
        }
        if matches!(q.kind, 1 | 28) && matches!(route, Route::Node(_)) {
            let pool = policy.fake_pools()[usize::from(q.kind == 28)];
            let ip =
                self.fake
                    .lock()
                    .map_err(|_| invalid())?
                    .allocate(pool, &q.name, q.kind == 28)?;
            return Ok(q.response(request, &[ip], 0));
        }
        let answered = self.lookup(policy, dial, core, dns, &route, request)?;
        self.remember(&q.name, &answered.addresses);
        Ok(answered.reply)
    }

    #[cfg(test)]
    pub(super) fn seed_reverse(&self, name: &str, ip: IpAddr) {
        self.remember(name, &[(ip, 300)]);
    }

    fn remember(&self, name: &str, addresses: &[(IpAddr, u32)]) {
        if let Ok(mut reverse) = self.reverse.lock() {
            reverse.remember(name, addresses, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::dns_wire::tests::reply_with;
    use std::cell::Cell;

    fn upstream() -> Upstream {
        Upstream {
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
            let key = Key::new(upstream(), &Question::request(&q).unwrap());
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
        assert_eq!(first.addresses, second.addresses);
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
        let key = || Key::new(upstream(), &Question::request(&q).unwrap());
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

    #[test]
    fn remembered_answers_feed_reverse_lookup_only() {
        let dns = DnsRuntime::new();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(dns.reverse_lookup(ip), None);
        dns.remember("video.example", &[(ip, 120)]);
        assert_eq!(dns.reverse_lookup(ip).as_deref(), Some("video.example"));
    }
}
