//! Capacity-bounded map whose entries expire. Time is passed in, never read here.
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub(super) struct TtlMap<K, V> {
    entries: BTreeMap<K, (Instant, V)>,
    capacity: usize,
}

impl<K: Ord + Clone, V> TtlMap<K, V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }

    pub(super) fn get(&self, key: &K, now: Instant) -> Option<&V> {
        self.entries
            .get(key)
            .filter(|(expires, _)| *expires > now)
            .map(|(_, value)| value)
    }

    /// A zero TTL removes the key. When full, expired entries go first, then the
    /// entry closest to expiry.
    pub(super) fn insert(&mut self, key: K, value: V, ttl: Duration, now: Instant) {
        if ttl.is_zero() {
            self.entries.remove(&key);
            return;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            self.entries.retain(|_, (expires, _)| *expires > now);
            if self.entries.len() >= self.capacity {
                let soonest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (expires, _))| *expires)
                    .map(|(k, _)| k.clone());
                if let Some(k) = soonest {
                    self.entries.remove(&k);
                }
            }
        }
        self.entries.insert(key, (now + ttl, value));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_expire_and_capacity_evicts_soonest_first() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut map = TtlMap::new(2);
        map.insert("a", 1, s(10), t0);
        map.insert("b", 2, s(30), t0);
        assert_eq!(map.get(&"a", t0 + s(9)), Some(&1));
        assert_eq!(map.get(&"a", t0 + s(10)), None);
        map.insert("c", 3, s(20), t0);
        assert_eq!((map.len(), map.get(&"a", t0)), (2, None));
        map.insert("d", 4, s(5), t0 + s(25));
        assert_eq!(map.get(&"b", t0 + s(25)), Some(&2));
        assert_eq!(map.get(&"c", t0 + s(25)), None);
        map.insert("b", 5, Duration::ZERO, t0);
        assert_eq!(map.get(&"b", t0), None);
    }
}
