//! Real IP -> domain memory built from DoH answers handed to applications.
//! A hint for routing and display only: it never changes where a connection dials.
use super::ttl_map::TtlMap;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

const CAPACITY: usize = 16384;
/// OS and browser resolvers keep answers past tiny TTLs; keep the hint at least this long.
const MIN_TTL: u64 = 60;
const MAX_TTL: u64 = 3600;

pub(super) struct ReverseMap(TtlMap<IpAddr, String>);

impl ReverseMap {
    pub(super) fn new() -> Self {
        Self(TtlMap::new(CAPACITY))
    }

    /// The most recent answer wins when several names share an address (CDNs).
    pub(super) fn remember(&mut self, name: &str, addresses: &[(IpAddr, u32)], now: Instant) {
        for (ip, ttl) in addresses {
            let ttl = Duration::from_secs(u64::from(*ttl).clamp(MIN_TTL, MAX_TTL));
            self.0.insert(ip.to_canonical(), name.to_owned(), ttl, now);
        }
    }

    pub(super) fn lookup(&self, ip: IpAddr, now: Instant) -> Option<String> {
        self.0.get(&ip.to_canonical(), now).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_with_floor_and_canonical_addresses() {
        let t0 = Instant::now();
        let mut map = ReverseMap::new();
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        map.remember("a.example", &[(v4, 1)], t0);
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        assert_eq!(
            map.lookup(mapped, t0 + Duration::from_secs(59)).as_deref(),
            Some("a.example")
        );
        assert_eq!(map.lookup(v4, t0 + Duration::from_secs(60)), None);
        map.remember("b.example", &[(v4, 600)], t0);
        assert_eq!(map.lookup(v4, t0).as_deref(), Some("b.example"));
    }
}
