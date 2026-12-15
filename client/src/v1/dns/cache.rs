//! TTL-bounded cache of validated DoH replies, partitioned by upstream and exit.
use super::{contract::Upstream, ttl_map::TtlMap};
use crate::v1::dns_wire::{self, Answer, Lifetime, Question};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

const CAPACITY: usize = 4096;
const MAX_POSITIVE: u32 = 3600;
const MAX_NEGATIVE: u32 = 300;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    upstream: Upstream,
    name: String,
    kind: u16,
}

impl Key {
    pub(super) fn new(upstream: Upstream, question: &Question) -> Self {
        Self {
            upstream,
            name: question.name.clone(),
            kind: question.kind,
        }
    }
}

struct Stored {
    reply: Vec<u8>,
    first_ip: Option<IpAddr>,
    stored: Instant,
}

/// A reply ready for one specific request, with record TTLs already aged.
pub(super) struct Answered {
    pub(super) reply: Vec<u8>,
    pub(super) first_ip: Option<IpAddr>,
}

pub(super) struct ResponseCache(TtlMap<Key, Stored>);

impl ResponseCache {
    pub(super) fn new() -> Self {
        Self(TtlMap::new(CAPACITY))
    }

    pub(super) fn get(&self, key: &Key, request: &[u8], now: Instant) -> Option<Answered> {
        let stored = self.0.get(key, now)?;
        let elapsed = u32::try_from(now.duration_since(stored.stored).as_secs()).ok()?;
        Some(Answered {
            reply: dns_wire::aged(&stored.reply, request, elapsed).ok()?,
            first_ip: stored.first_ip,
        })
    }

    pub(super) fn put(&mut self, key: Key, reply: &[u8], answer: &Answer, now: Instant) {
        let Some(ttl) = lifetime(answer.lifetime) else {
            return;
        };
        let stored = Stored {
            reply: reply.to_vec(),
            first_ip: answer.addresses.first().map(|a| a.0),
            stored: now,
        };
        self.0.insert(key, stored, ttl, now);
    }
}

/// Upstream TTLs are honoured but capped; replies without any TTL are not cached.
fn lifetime(lifetime: Option<Lifetime>) -> Option<Duration> {
    let seconds = match lifetime? {
        Lifetime::Positive(ttl) => ttl.min(MAX_POSITIVE),
        Lifetime::Negative(ttl) => ttl.min(MAX_NEGATIVE),
    };
    (seconds > 0).then(|| Duration::from_secs(seconds.into()))
}

#[cfg(test)]
mod tests {
    use super::super::contract::Via;
    use super::*;
    use crate::v1::dns_wire::{query, tests::reply_with};

    fn key(q: &[u8], via: Via) -> Key {
        let upstream = Upstream {
            server: "192.0.2.53".parse().unwrap(),
            path: "/dns-query".into(),
            via,
        };
        Key::new(upstream, &Question::request(q).unwrap())
    }

    #[test]
    fn hits_are_partitioned_by_exit_and_aged() {
        let t0 = Instant::now();
        let q = query("cached.invalid", 1).unwrap();
        let reply = reply_with(&q, &[(1, 120, &[192, 0, 2, 9])], None);
        let mut cache = ResponseCache::new();
        cache.put(
            key(&q, Via::Direct),
            &reply,
            &dns_wire::inspect(&q, &reply).unwrap(),
            t0,
        );
        let next = query("cached.invalid", 1).unwrap();
        let hit = cache
            .get(
                &key(&next, Via::Direct),
                &next,
                t0 + Duration::from_secs(20),
            )
            .unwrap();
        assert_eq!(hit.first_ip, Some("192.0.2.9".parse().unwrap()));
        assert_eq!(
            dns_wire::inspect(&next, &hit.reply).unwrap().addresses,
            vec![("192.0.2.9".parse().unwrap(), 100)]
        );
        assert_eq!(dns_wire::validate(&next, &hit.reply).unwrap().len(), 1);
        assert!(cache
            .get(&key(&next, Via::Node("n".into())), &next, t0)
            .is_none());
        assert!(cache
            .get(
                &key(&next, Via::Direct),
                &next,
                t0 + Duration::from_secs(120)
            )
            .is_none());
    }

    #[test]
    fn lifetimes_are_capped_and_zero_is_not_cached() {
        assert_eq!(
            lifetime(Some(Lifetime::Positive(86400))),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            lifetime(Some(Lifetime::Negative(86400))),
            Some(Duration::from_secs(300))
        );
        assert_eq!(lifetime(Some(Lifetime::Positive(0))), None);
        assert_eq!(lifetime(None), None);
    }
}
