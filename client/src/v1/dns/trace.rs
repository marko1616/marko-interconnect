//! Per-query evidence for the portable broker. Never serialize a wire packet,
//! policy identifier, DoH path, peer, or arbitrary upstream error.
use super::{
    contract::{Upstream, Via},
    dns_wire, Delivery, Dns, Question, Route,
};
use crate::v1::diagnostics;
use std::{
    io,
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

// Odd generations collect. Repeated status polls cannot invalidate a query,
// but a request spanning a disable/re-enable boundary must not resume logging.
static GENERATION: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(in crate::v1) fn set_trace(enabled: bool) {
    let _ = GENERATION.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        ((n & 1 != 0) != enabled).then(|| n.wrapping_add(1))
    });
}

fn emit(name: &str, message: String) {
    let value = diagnostics::memory_event("TRACE", "dns", name, message);
    crate::v1::diagnostic_disk::event(value);
}

pub(super) fn mapping(event: &'static str, domain: &str, ip: IpAddr) {
    if GENERATION.load(Ordering::Relaxed) & 1 != 0
        && domain.len() <= 254
        && domain
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
    {
        emit(event, format!("name={domain} ip={ip}"));
    }
}

#[derive(Default)]
pub(super) struct Trace(Option<Box<Query>>);

#[derive(Clone, Copy)]
pub(super) enum Cache {
    Bypass,
    Hit,
    Leader,
    Joined,
    Full,
}
impl Cache {
    fn label(self) -> &'static str {
        match self {
            Self::Bypass => "bypass",
            Self::Hit => "hit",
            Self::Leader => "miss",
            Self::Joined => "joined",
            Self::Full => "full",
        }
    }
}

struct Query {
    generation: u64,
    id: u64,
    txid: [u8; 2],
    question: Question,
    start: Instant,
    source: &'static str,
    route: &'static str,
    mode: &'static str,
    server: Option<IpAddr>,
    via: &'static str,
    cache: Cache,
    pool: &'static str,
    stage: &'static str,
    http: Option<u16>,
}

impl Trace {
    pub(super) fn begin(origin: &'static str, q: &Question, request: &[u8]) -> Self {
        let generation = GENERATION.load(Ordering::Relaxed);
        if generation & 1 == 0 {
            return Self::default();
        }
        let start = Instant::now();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let txid = [request[0], request[1]];
        let kind = match q.kind {
            1 => "A".into(),
            28 => "AAAA".into(),
            n => n.to_string(),
        };
        emit(
            "query.start",
            format!(
                "id={id} txid={} origin={origin} name={} type={kind}",
                u16::from_be_bytes(txid),
                q.name
            ),
        );
        Self(Some(Box::new(Query {
            generation,
            id,
            txid,
            question: q.clone(),
            start,
            source: "-",
            route: "-",
            mode: "-",
            server: None,
            via: "-",
            cache: Cache::Bypass,
            pool: "-",
            stage: "policy",
            http: None,
        })))
    }

    pub(super) fn policy(&mut self, route: &Route, mode: Dns) {
        if let Some(q) = &mut self.0 {
            q.route = match route {
                Route::Direct => "direct",
                Route::Node(_) => "node",
                Route::Reject => "reject",
                Route::PrivateNetwork(_) => "private",
            };
            q.mode = match mode {
                Dns::Bootstrap => "bootstrap",
                Dns::FollowRoute => "follow",
            };
            q.source = "doh";
            q.stage = "select";
        }
    }

    pub(super) fn local(&mut self, name: &'static str) {
        if let Some(q) = &mut self.0 {
            q.source = name;
            q.stage = name;
        }
    }

    pub(super) fn upstream(&mut self, upstream: &Upstream) {
        if let Some(q) = &mut self.0 {
            q.server = Some(upstream.server);
            q.via = match upstream.via {
                Via::Direct => "direct",
                Via::Node(_) => "node",
            };
            q.stage = "cache";
        }
    }

    pub(super) fn cache(&mut self, cache: Cache) {
        if let Some(q) = &mut self.0 {
            q.cache = cache;
        }
    }
    pub(super) fn pool(&mut self, pool: &'static str) {
        if let Some(q) = &mut self.0 {
            q.pool = pool;
        }
    }
    pub(super) fn stage(&mut self, stage: &'static str) {
        if let Some(q) = &mut self.0 {
            q.stage = stage;
        }
    }
    pub(super) fn http(&mut self, status: u16) {
        if let Some(q) = &mut self.0 {
            q.http = Some(status);
        }
    }

    pub(super) fn run(
        mut self,
        f: impl FnOnce(&mut Self) -> io::Result<Delivery>,
    ) -> io::Result<Delivery> {
        let result = f(&mut self);
        match &result {
            Ok(Delivery::Ready(answer)) => self.finish(Ok(&answer.reply)),
            Err(e) => self.finish(Err(e.kind())),
            Ok(Delivery::Delegated) => (), // The managed follower owns the trace now.
        }
        result
    }

    pub(super) fn finish(self, result: Result<&[u8], io::ErrorKind>) {
        let Some(q) = self.0 else { return };
        if GENERATION.load(Ordering::Relaxed) != q.generation {
            return;
        }
        let elapsed = q.start.elapsed().as_micros();
        let id = q.id;
        let mut summary = format!(
            "id={id} source={} route={} mode={} cache={} upstream={} via={} pool={} elapsed_us={elapsed}",
            q.source, q.route, q.mode, q.cache.label(),
            q.server.map_or_else(|| "-".into(), |ip| ip.to_string()), q.via, q.pool,
        );
        if let Some(code) = q.http {
            summary.push_str(&format!(" http={code}"));
        }
        let reply = match result {
            Err(e) => {
                emit(
                    "query.result",
                    format!("{summary} stage={} error={e:?}", q.stage),
                );
                return;
            }
            Ok(reply) => reply,
        };
        // The actual reissued wire TTL (not the original cache entry). REFUSED
        // is a local policy answer, intentionally not an accepted DoH reply.
        let Some(code) = reply.get(3).map(|b| b & 15) else {
            emit("query.result", format!("{summary} error=InvalidData"));
            return;
        };
        let name = &q.question.name;
        let addresses = match code {
            5 => Vec::new(),
            _ => match dns_wire::inspect_question(q.question.clone(), q.txid, reply) {
                Ok(answer) => answer.addresses,
                Err(_) => {
                    emit(
                        "query.result",
                        format!("{summary} rcode={code} addresses=unknown"),
                    );
                    return;
                }
            },
        };
        let count = addresses.len();
        let shown = &addresses[..count.min(64)];
        emit(
            "query.result",
            format!(
                "{summary} rcode={code} addresses={count} omitted={}",
                count - shown.len()
            ),
        );
        // Even a 253-byte name plus three full IPv6 addresses fits the 512-char journal.
        for (i, part) in shown.chunks(3).enumerate() {
            if GENERATION.load(Ordering::Relaxed) != q.generation {
                break;
            }
            let pairs = part
                .iter()
                .map(|(ip, ttl)| format!("{ip}@{ttl}"))
                .collect::<Vec<_>>()
                .join(",");
            emit(
                "query.answers",
                format!(
                    "id={id} name={name} source={} part={} ip_ttl={pairs}",
                    q.source,
                    i + 1
                ),
            );
        }
    }
}
