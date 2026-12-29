//! TTL cache and flight admission share exactly one short critical section.
//! No waiting, packet delivery or upstream I/O while holding the state lock.
use super::{
    contract::Upstream,
    trace::{Cache, Trace},
    ttl_map::TtlMap,
};
use crate::v1::dns_wire::{Lifetime, Verified};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

const CAPACITY: usize = 4096;
const MAX_POSITIVE: u32 = 3600;
const MAX_NEGATIVE: u32 = 300;
const MAX_FOLLOWERS: usize = 128;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    upstream: Upstream,
    // Keep flags, case, class and all EDNS bytes. Only the transaction ID varies.
    question: Vec<u8>,
}

impl Key {
    pub(super) fn new(upstream: Upstream, question: &[u8]) -> Self {
        Self {
            upstream,
            question: question[2..].to_vec(),
        }
    }
}

#[derive(Clone)]
struct Stored {
    reply: Arc<Verified>,
    stored: Instant,
}

pub(super) struct Answered {
    pub(super) reply: Vec<u8>,
    pub(super) first_ip: Option<IpAddr>,
}

impl Stored {
    fn issue(&self, id: [u8; 2], now: Instant) -> Answered {
        let elapsed = u32::try_from(now.duration_since(self.stored).as_secs()).unwrap_or(u32::MAX);
        Answered {
            reply: self.reply.aged(id, elapsed),
            first_ip: self.reply.first_ip(),
        }
    }
}

pub(super) struct ResponseCache {
    entries: TtlMap<Key, Stored>,
    pending: BTreeMap<Key, Vec<Follower>>,
}

impl ResponseCache {
    pub(super) fn new() -> Self {
        Self {
            entries: TtlMap::new(CAPACITY),
            pending: BTreeMap::new(),
        }
    }
    #[cfg(test)]
    fn get(&self, key: &Key, id: [u8; 2], now: Instant) -> Option<Answered> {
        Some(self.entries.get(key, now)?.issue(id, now))
    }
    fn put(&mut self, key: Key, reply: Arc<Verified>, now: Instant) {
        if let Some(ttl) = lifetime(reply.lifetime()) {
            self.entries
                .insert(key, Stored { reply, stored: now }, ttl, now);
        }
    }
}

#[derive(Clone)]
pub(super) struct Datagram {
    pub socket: Arc<UdpSocket>,
    pub peer: SocketAddr,
    pub question: crate::v1::dns_wire::Question,
    pub id: [u8; 2],
}
impl Datagram {
    pub(super) fn fail(&self) {
        self.send(&self.question.response(&self.id, &[], 2));
    }
    pub(super) fn send(&self, bytes: &[u8]) {
        if let Err(e) = self.socket.send_to(bytes, self.peer) {
            crate::v1::diagnostics::event("WARN", "dns", "reply.failed", e.to_string());
        }
    }
}

pub(super) enum Delivery {
    Ready(Answered),
    Delegated,
}

type Outcome = Result<Stored, io::ErrorKind>;
enum Follower {
    Waiting(mpsc::SyncSender<Outcome>),
    Managed(Datagram, Trace),
}

impl Follower {
    fn finish(self, result: &Outcome) {
        match self {
            Self::Waiting(tx) => {
                let _ = tx.try_send(result.clone());
            }
            Self::Managed(to, trace) => match result {
                Ok(stored) => {
                    let answer = stored.issue(to.id, Instant::now());
                    to.send(&answer.reply);
                    trace.finish(Ok(&answer.reply));
                }
                Err(kind) => {
                    to.fail();
                    trace.finish(Err(*kind));
                }
            },
        }
    }
}

// A dropped leader must leave no stranded entry (including unwind).
struct Leader<'a> {
    state: &'a Mutex<ResponseCache>,
    key: Option<Key>,
}
impl Leader<'_> {
    fn finish(mut self, result: Outcome) {
        self.publish(result);
    }
    fn publish(&mut self, result: Outcome) {
        let Some(key) = self.key.take() else { return };
        let followers = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let followers = state.pending.remove(&key).unwrap_or_default();
            if let Ok(stored) = &result {
                state.put(key, stored.reply.clone(), stored.stored);
            }
            followers
        };
        for f in followers {
            f.finish(&result);
        }
    }
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        self.publish(Err(io::ErrorKind::Interrupted));
    }
}

pub(super) fn lookup(
    state: &Mutex<ResponseCache>,
    key: Key,
    id: [u8; 2],
    managed: Option<&Datagram>,
    trace: &mut Trace,
    fetch: impl FnOnce(&mut Trace) -> io::Result<Verified>,
) -> io::Result<Delivery> {
    let mut guard = state.lock().map_err(|_| super::invalid())?;
    let now = Instant::now();
    if let Some(hit) = guard.entries.get(&key, now).cloned() {
        drop(guard);
        trace.cache(Cache::Hit);
        return Ok(Delivery::Ready(hit.issue(id, now)));
    }
    if let Some(followers) = guard.pending.get_mut(&key) {
        if followers.len() >= MAX_FOLLOWERS {
            trace.cache(Cache::Full);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        trace.cache(Cache::Joined);
        if let Some(to) = managed {
            followers.push(Follower::Managed(to.clone(), std::mem::take(trace)));
            return Ok(Delivery::Delegated);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        followers.push(Follower::Waiting(tx));
        drop(guard);
        let stored = rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::Interrupted,
            })??;
        return Ok(Delivery::Ready(stored.issue(id, Instant::now())));
    }
    guard.pending.insert(key.clone(), Vec::new());
    drop(guard);
    let leader = Leader {
        state,
        key: Some(key),
    };
    trace.cache(Cache::Leader);
    match fetch(trace) {
        Ok(reply) => {
            let stored = Stored {
                reply: Arc::new(reply),
                stored: Instant::now(),
            };
            leader.finish(Ok(stored.clone()));
            Ok(Delivery::Ready(stored.issue(id, Instant::now())))
        }
        Err(e) => {
            leader.finish(Err(e.kind()));
            Err(e)
        }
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
    use crate::v1::dns_wire;
    use crate::v1::dns_wire::{query, tests::reply_with};

    pub(super) fn key(q: &[u8], via: Via) -> Key {
        let upstream = Upstream {
            policy: super::super::Epoch(1),
            dial: super::super::Epoch(2),
            core: "127.0.0.1:9999".parse().unwrap(),
            server: "192.0.2.53".parse().unwrap(),
            path: "/dns-query".into(),
            via,
        };
        Key::new(upstream, q)
    }

    #[test]
    fn hits_are_partitioned_by_exit_and_aged() {
        let t0 = Instant::now();
        let q = query("cached.invalid", 1).unwrap();
        let reply = reply_with(&q, &[(1, 120, &[192, 0, 2, 9])], None);
        let mut cache = ResponseCache::new();
        cache.put(
            key(&q, Via::Direct),
            Arc::new(Verified::new(&q, reply).unwrap()),
            t0,
        );
        let next = query("cached.invalid", 1).unwrap();
        let hit = cache
            .get(
                &key(&next, Via::Direct),
                [next[0], next[1]],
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
            .get(&key(&next, Via::Node("n".into())), [0, 0], t0)
            .is_none());
        assert!(cache
            .get(
                &key(&next, Via::Direct),
                [next[0], next[1]],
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

#[cfg(test)]
mod flight_tests {
    use super::super::contract::Via;
    use super::{tests::key, *};
    use crate::v1::dns_wire::{self, query, tests::reply_with, Question};
    use std::{panic::AssertUnwindSafe, thread};

    fn lookup(
        state: &Mutex<ResponseCache>,
        key: Key,
        id: [u8; 2],
        managed: Option<&Datagram>,
        fetch: impl FnOnce() -> io::Result<Verified>,
    ) -> io::Result<Delivery> {
        super::lookup(state, key, id, managed, &mut Trace::default(), |_| fetch())
    }

    fn answer(q: &[u8], ttl: u32) -> io::Result<Verified> {
        Verified::new(q, reply_with(q, &[(1, ttl, &[192, 0, 2, 1])], None))
    }

    #[test]
    fn a_single_leader_serves_waiters_and_nonblocking_udp_even_at_zero_ttl() {
        let state = Mutex::new(ResponseCache::new());
        let q = query("one.invalid", 1).unwrap();
        let key = key(&q, Via::Direct);
        let (ready, wait) = mpsc::channel();
        let (resume, done) = mpsc::channel();
        thread::scope(|scope| {
            let state_ref = &state;
            let k = key.clone();
            let req = q.clone();
            let leader = scope.spawn(move || {
                lookup(state_ref, k, [1, 2], None, || {
                    ready.send(()).unwrap();
                    done.recv_timeout(Duration::from_secs(5)).unwrap();
                    answer(&req, 0)
                })
            });
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut other = q.clone();
            other[..2].copy_from_slice(&[7, 8]);
            let to = Datagram {
                socket: Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()),
                peer: udp.local_addr().unwrap(),
                question: Question::request(&other).unwrap(),
                id: [7, 8],
            };
            assert!(matches!(
                lookup(&state, key.clone(), [7, 8], Some(&to), || panic!(
                    "second fetch"
                )),
                Ok(Delivery::Delegated)
            ));
            let k = key.clone();
            let waiter =
                scope.spawn(move || lookup(state_ref, k, [5, 6], None, || panic!("third fetch")));
            let until = Instant::now() + Duration::from_secs(3);
            while state.lock().unwrap().pending[&key].len() != 2 {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
            resume.send(()).unwrap();
            for (job, id) in [(leader, [1, 2]), (waiter, [5, 6])] {
                let Delivery::Ready(a) = job.join().unwrap().unwrap() else {
                    panic!()
                };
                assert_eq!(a.reply[..2], id);
            }
            let mut b = [0; 1024];
            let n = udp.recv(&mut b).unwrap();
            assert_eq!(dns_wire::validate(&other, &b[..n]).unwrap().len(), 1);
        });
        let guard = state.lock().unwrap();
        assert!(guard.pending.is_empty());
        assert_eq!(guard.entries.len(), 0);
    }

    // Production diagnostics are process-wide. Run with the serialized fixtures.
    #[test]
    #[ignore = "requires exclusive access to the broker journal"]
    fn dns_trace_follows_managed_replies_and_stops_at_level_changes() {
        use crate::v1::{diagnostics, dns::set_trace, Dns, Route};
        let name = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let q = query(&name, 28).unwrap();
        let question = Question::request(&q).unwrap();
        let addresses = ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(); 7];
        let wire = question.response(&q, &addresses, 0);
        let reply = Arc::new(Verified::new(&q, wire.clone()).unwrap());
        let state = Mutex::new(ResponseCache::new());
        let key = key(&q, Via::Node("SECRET-NODE".into()));
        state
            .lock()
            .unwrap()
            .pending
            .insert(key.clone(), Vec::new());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let to = Datagram {
            socket: Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()),
            peer: udp.local_addr().unwrap(),
            question,
            id: [q[0], q[1]],
        };

        set_trace(true);
        let delegated = Trace::begin("managed", &to.question, &q).run(|trace| {
            trace.policy(&Route::Node("SECRET-NODE".into()), Dns::FollowRoute);
            trace.upstream(&key.upstream);
            super::lookup(&state, key.clone(), to.id, Some(&to), trace, |_| {
                panic!("joined")
            })
        });
        assert!(matches!(delegated, Ok(Delivery::Delegated)));
        set_trace(true); // normal status poll while the leader is in flight
        Leader {
            state: &state,
            key: Some(key),
        }
        .finish(Ok(Stored {
            reply,
            stored: Instant::now() - Duration::from_secs(5),
        }));
        let mut buf = [0; 2048];
        let n = udp.recv(&mut buf).unwrap();
        let ttl = dns_wire::inspect(&q, &buf[..n]).unwrap().addresses[0].1;
        assert!(ttl <= 25);
        let dns_events = || {
            diagnostics::events()
                .into_iter()
                .filter(|e| e["component"] == "dns" && e["level"] == "TRACE")
                .collect::<Vec<_>>()
        };
        let rows = dns_events();
        assert_eq!(rows.len(), 5);
        assert!(rows[1]["message"]
            .as_str()
            .unwrap()
            .contains("cache=joined"));
        assert!(!format!("{rows:?}").contains("SECRET-"));
        let pair = format!("{}@{ttl}", addresses[0]);
        assert_eq!(
            rows[2..]
                .iter()
                .map(|e| e["message"].as_str().unwrap().matches(&pair).count())
                .sum::<usize>(),
            7
        );

        let old = Trace::begin("managed", &to.question, &q);
        set_trace(false);
        let off = Trace::begin("managed", &to.question, &q);
        set_trace(true);
        old.finish(Ok(&wire));
        off.finish(Ok(&wire));
        set_trace(false);
        assert_eq!(dns_events().len(), rows.len() + 1); // only the old start
    }

    #[test]
    fn failure_and_unwind_fan_out_and_admit_a_fresh_leader() {
        let state = Mutex::new(ResponseCache::new());
        let q = query("recover.invalid", 1).unwrap();
        let k = key(&q, Via::Direct);
        for unwind in [false, true] {
            let (tx, rx) = mpsc::sync_channel(1);
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                lookup(&state, k.clone(), [0, 1], None, || {
                    state
                        .lock()
                        .unwrap()
                        .pending
                        .get_mut(&k)
                        .unwrap()
                        .push(Follower::Waiting(tx));
                    if unwind {
                        panic!("injected");
                    }
                    Err(io::ErrorKind::TimedOut.into())
                })
            }));
            assert_eq!(result.is_err(), unwind);
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(1)).unwrap().err(),
                Some(if unwind {
                    io::ErrorKind::Interrupted
                } else {
                    io::ErrorKind::TimedOut
                })
            );
            assert!(state.lock().unwrap().pending.is_empty());
        }
        assert!(lookup(&state, k, [0, 1], None, || answer(&q, 60)).is_ok());
    }

    #[test]
    fn sharing_requires_matching_scope_and_wire_except_id() {
        let q = query("safe.invalid", 1).unwrap();
        let base = key(&q, Via::Direct);
        let mut other = q.clone();
        other[0] ^= 1;
        assert!(base == key(&other, Via::Direct));
        other[3] ^= 0x10;
        assert!(base != key(&other, Via::Direct));
        let mut a = q.clone();
        a[11] = 1;
        a.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let mut b = a.clone();
        let n = b.len();
        b[n - 4] = 128;
        assert!(Question::request(&a).unwrap().shareable(&a));
        assert!(key(&a, Via::Direct) != key(&b, Via::Direct));
        b[n - 9] = 250;
        assert!(!Question::request(&b).unwrap().shareable(&b));
        assert!(base != key(&query("safe.invalid", 28).unwrap(), Via::Direct));
        let mut switched = base.clone();
        switched.upstream.policy = super::super::Epoch(42);
        assert!(base != switched);
        let mut changed = base.clone();
        changed.upstream.dial = super::super::Epoch(42);
        assert!(base != changed);
    }
}
