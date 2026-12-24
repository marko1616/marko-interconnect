//! Bounded blocking work. No business payload or relay socket is given to the planner.
//! Each association owns its completion channel; a dropped ticket cancels a
//! queued operation and makes late replies (including newly opened FDs) inert.
use super::*;
use std::sync::{mpsc, Mutex, OnceLock, Weak};

type Job = Box<dyn FnOnce() + Send>;
// Keep established numeric flows off the cold DNS / SOCKS handshake queue.
// Both queues still re-plan each datagram and check the publication epoch.
static ACTIVE: OnceLock<mpsc::SyncSender<Job>> = OnceLock::new();
static POOL: OnceLock<mpsc::SyncSender<Job>> = OnceLock::new();
static WAKERS: Mutex<Vec<Weak<mio::Waker>>> = Mutex::new(Vec::new());

pub(super) fn subscribe(w: &Arc<mio::Waker>) {
    let mut list = WAKERS.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|x| x.strong_count() != 0);
    list.push(Arc::downgrade(w));
}
pub(in crate::v1) fn wake_all() {
    let mut list = WAKERS.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|weak| weak.upgrade().is_some_and(|w| w.wake().is_ok()));
}

fn pool(threads: usize) -> mpsc::SyncSender<Job> {
    let (tx, rx) = mpsc::sync_channel::<Job>(256);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..threads {
        let queue = rx.clone();
        if std::thread::Builder::new()
            .name("udp-plan".into())
            .spawn(move || loop {
                let job = queue.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(run) = job else { break };
                run();
            })
            .is_err()
        {
            count(Event::Spawn);
        }
    }
    tx
}

pub(super) type PlannerRef = Arc<dyn Planner + Send + Sync>;

pub(super) enum Outcome {
    Dns(Vec<u8>),
    Reuse(Token),
    Opened(flow::PlannedRoute, Arc<Dial>, Flow),
}
pub(super) struct Completed {
    pub ticket: Weak<()>,
    pub result: io::Result<Outcome>,
}

pub(super) struct Jobs {
    sender: mpsc::Sender<Completed>,
    pub results: mpsc::Receiver<Completed>,
    pub wake: Arc<mio::Waker>,
}

impl Jobs {
    pub fn new(registry: &mio::Registry) -> io::Result<Self> {
        let wake = Arc::new(mio::Waker::new(registry, WAKE)?);
        subscribe(&wake);
        let (sender, results) = mpsc::channel();
        Ok(Self {
            sender,
            results,
            wake,
        })
    }
    pub fn submit(
        &self,
        slot: &Slot,
        epoch: &Epoch,
        planner: &PlannerRef,
        process: Option<&ProcessName>,
    ) -> Option<Stage> {
        let dest = slot.original.clone();
        let query = if dest.port == 53 {
            Some(slot.queued.front()?.bytes.clone())
        } else {
            None
        };
        let old = slot.live.as_ref().map(|f| {
            (
                f.token,
                f.route.clone(),
                f.flow.target.clone(),
                f.dial.clone(),
            )
        });
        let hint = slot.hint.clone();
        let process = process.cloned();
        let planner = planner.clone();
        let epoch = epoch.clone();
        let sender = self.sender.clone();
        let wake = Arc::downgrade(&self.wake);
        let ticket = Arc::new(());
        let id = Arc::downgrade(&ticket);
        let deadline = Instant::now() + Duration::from_secs(15);
        let recheck = slot.queued.is_empty();
        let run = move || {
            let current = || {
                id.strong_count() != 0
                    && Instant::now() < deadline
                    && planner.udp_epoch().is_ok_and(|v| epoch.same(&v))
            };
            if !current() {
                return;
            }
            let result = (|| {
                if let Some(q) = query {
                    return planner.answer(&q).map(Outcome::Dns);
                }
                let hints = FlowHints {
                    process: process.as_ref(),
                    sniffed: hint.as_ref(),
                };
                let (route, dial) = planner.plan(dest, hints)?.into_parts();
                if !current() {
                    return Err(invalid());
                }
                if let Some((token, r, t, d)) = old {
                    if *r == route.route && t == route.dial_target && Arc::ptr_eq(&dial, &d) {
                        return Ok(Outcome::Reuse(token));
                    }
                }
                // A policy publication must not originate traffic by itself.
                if recheck {
                    return Err(invalid());
                }
                let flow = Flow::open(
                    &route.route,
                    route.dial_target.clone(),
                    &dial,
                    dial.endpoint(),
                )?;
                Ok(Outcome::Opened(route, dial, flow))
            })();
            if id.strong_count() == 0 {
                return;
            }
            if sender.send(Completed { ticket: id, result }).is_ok() {
                if let Some(w) = wake.upgrade() {
                    let _ = w.wake();
                }
            }
        };
        let established =
            !recheck && slot.live.is_some() && matches!(slot.original.host, Host::Ip(_));
        let queue = if established {
            ACTIVE.get_or_init(|| pool(4))
        } else {
            POOL.get_or_init(|| pool(8))
        };
        queue.try_send(Box::new(run)).ok()?;
        Some(Stage::Planning {
            ticket,
            deadline,
            recheck,
        })
    }
}
