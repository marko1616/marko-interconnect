//! Bounded in-memory child diagnostics. Credentials are removed before publication.
use std::{
    io::{BufRead, BufReader, Read},
    sync::{Mutex, OnceLock},
    thread,
};
static LAST: OnceLock<Mutex<String>> = OnceLock::new();
fn buffer() -> &'static Mutex<String> {
    LAST.get_or_init(|| Mutex::new(String::new()))
}
pub(super) fn secrets(v: &serde_json::Value) -> Vec<String> {
    fn visit(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    if ["password", "private_key", "pre_shared_key", "token"].contains(&k.as_str())
                    {
                        if let Some(s) = v.as_str() {
                            if !s.is_empty() {
                                out.push(s.to_owned());
                                if let Ok(escaped) = serde_json::to_string(s) {
                                    out.push(escaped[1..escaped.len() - 1].to_owned());
                                }
                            }
                        }
                    }
                    visit(v, out)
                }
            }
            serde_json::Value::Array(a) => {
                for v in a {
                    visit(v, out)
                }
            }
            _ => (),
        }
    }
    let mut out = Vec::new();
    visit(v, &mut out);
    out
}
fn redact(mut text: String, keys: &[String]) -> String {
    for k in keys {
        if !k.is_empty() {
            text = text.replace(k, "[redacted]")
        }
    }
    text
}
pub(super) fn capture(input: impl Read + Send + 'static, keys: Vec<String>, stage: &'static str) {
    thread::spawn(move || {
        let mut reader = BufReader::new(input);
        let mut dropping = false;
        loop {
            let mut b = Vec::new();
            match reader.by_ref().take(8193).read_until(b'\n', &mut b) {
                Ok(0) | Err(_) => break,
                _ => (),
            };
            let complete = b.last() == Some(&b'\n');
            // Never publish part of an overlong line: a secret may cross the boundary.
            if b.len() > 8192 || dropping {
                dropping = !complete;
                continue;
            }
            let s = redact(String::from_utf8_lossy(&b).to_string(), &keys);
            if stage=="capture" && s.starts_with("tun_event ") {
                let name=s.split_ascii_whitespace().find_map(|t|t.strip_prefix("event=")).unwrap_or("unknown");
                let level=match name {"tcp_intercept"|"copy_finished"=>"TRACE","socks_connected"=>"DEBUG",_=>"ERROR"};
                event(level,"capture",name,s.trim().to_owned());
                continue;
            }
            if let Ok(mut log) = buffer().lock() {
                log.push_str(stage);
                log.push_str(": ");
                log.push_str(&s);
                if log.len() > 16384 {
                    let start = log
                        .char_indices()
                        .find(|(i, _)| *i >= log.len() - 8192)
                        .map(|(i, _)| i)
                        .unwrap_or(log.len());
                    *log = log[start..].to_owned();
                }
            }
        }
    });
}
pub(super) fn snapshot() -> String {
    buffer().lock().map(|s| s.clone()).unwrap_or_default()
}
#[cfg(test)]
#[test]
fn secret_redaction_before_publication() {
    let v = serde_json::json!({"nested":[{"password":"synthetic-password","private_key":"synthetic-key"}]});
    let keys = secrets(&v);
    assert_eq!(
        redact("bad synthetic-password synthetic-key".into(), &keys),
        "bad [redacted] [redacted]"
    );
}

fn path_buffer() -> &'static std::sync::Mutex<String> {
    static PATH: std::sync::OnceLock<std::sync::Mutex<String>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| std::sync::Mutex::new(String::new()))
}
pub(super) fn path_note(text: &str) {
    if let Ok(mut b) = path_buffer().lock() {
        *b = text.chars().take(2048).collect();
    }
    if let Ok(mut b) = buffer().lock() {
        b.push_str("\nPath probe: ");
        b.extend(text.chars().take(2048));
        if b.len() > 16384 {
            let at = b
                .char_indices()
                .find(|(i, _)| *i >= b.len() - 8192)
                .map(|(i, _)| i)
                .unwrap_or(0);
            *b = b[at..].to_owned();
        }
    }
}
pub(super) fn path_snapshot() -> String {
    path_buffer().lock().map(|b| b.clone()).unwrap_or_default()
}

// Fixed counters only: no destination, payload, credentials or unbounded event queue.
#[derive(Clone, Copy)]
pub(super) enum ForwardEvent { Capacity, MissingFakeIp, Plan, Rejected, Connect, Handshake, Spawn }
static EVENTS: [std::sync::atomic::AtomicU64; 7] = [const {std::sync::atomic::AtomicU64::new(0)}; 7];
pub(super) fn forward_event(event: ForwardEvent) {
    if matches!(event,ForwardEvent::Capacity){self::event("WARN","forward","tcp.capacity","Connection limit reached; new connections remain queued".into());}
    EVENTS[event as usize].fetch_add(1,std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn forward_summary() -> String {
    let names = ["tcp_capacity_episodes","fakeip_lookup_miss","route_plan_errors","policy_rejections","outbound_connect_errors","handler_errors_total","worker_spawn_errors"];
    names.iter().zip(EVENTS.iter()).map(|(k,n)|format!("{k}={}", n.load(std::sync::atomic::Ordering::Relaxed))).collect::<Vec<_>>().join(" ")
}


// Sanitized portable status transport only. NLog in the unprivileged UI owns disk I/O.
type Journal = (u64,std::collections::VecDeque<serde_json::Value>);
fn journal() -> &'static Mutex<Journal> {
    static J: OnceLock<Mutex<Journal>> = OnceLock::new();
    J.get_or_init(Default::default)
}
pub(super) fn event(level:&str,component:&str,name:&str,message:String){
    if let Ok(mut j)=journal().lock(){
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        j.0+=1;let seq=j.0;
        if j.1.len()==64 {j.1.pop_front();}
        j.1.push_back(serde_json::json!({"seq":seq,"ms":now,"level":level,"component":component,"event":name,"message":message.chars().take(256).collect::<String>()}));
    }
}
pub(super) fn events()->Vec<serde_json::Value>{journal().lock().map(|j|j.1.iter().cloned().collect()).unwrap_or_default()}

// Live traffic counters and bounded recent-connection ring (no credentials or payload).
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Instant;

static TRAFFIC_UP: AtomicU64 = AtomicU64::new(0);
static TRAFFIC_DOWN: AtomicU64 = AtomicU64::new(0);
static TRAFFIC_ACTIVE: AtomicU64 = AtomicU64::new(0);
static TRAFFIC_TOTAL: AtomicU64 = AtomicU64::new(0);
static TRAFFIC_SEQ: AtomicU64 = AtomicU64::new(0);

struct ConnEntry {
    id: u64,
    dest: String,
    route: String,
    inbound: &'static str,
    started_ms: u64,
    started: Instant,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    finished_elapsed_ms: Option<u64>,
    state: &'static str,
}

fn conn_ring() -> &'static Mutex<std::collections::VecDeque<ConnEntry>> {
    static RING: OnceLock<Mutex<std::collections::VecDeque<ConnEntry>>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(std::collections::VecDeque::with_capacity(48)))
}

pub(super) struct TrafficConn {
    id: u64,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    started: Instant,
    failed: bool,
}

impl TrafficConn {
    pub(super) fn start(dest: String, route: String, inbound: &'static str) -> Self {
        let id = TRAFFIC_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        TRAFFIC_ACTIVE.fetch_add(1, Ordering::Relaxed);
        TRAFFIC_TOTAL.fetch_add(1, Ordering::Relaxed);
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let started = Instant::now();
        let started_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if let Ok(mut ring) = conn_ring().lock() {
            if ring.len() >= 48 {
                if let Some(pos) = ring.iter().position(|c| c.finished_elapsed_ms.is_some()) {
                    ring.remove(pos);
                } else {
                    ring.pop_front();
                }
            }
            ring.push_back(ConnEntry {
                id,
                dest: dest.chars().take(128).collect(),
                route: route.chars().take(96).collect(),
                inbound,
                started_ms,
                started,
                up: Arc::clone(&up),
                down: Arc::clone(&down),
                finished_elapsed_ms: None,
                state: "active",
            });
        }
        Self {
            id,
            up,
            down,
            started,
            failed: false,
        }
    }
    pub(super) fn up_counter(&self) -> &AtomicU64 {
        &self.up
    }
    pub(super) fn down_counter(&self) -> &AtomicU64 {
        &self.down
    }
    pub(super) fn mark_error(&mut self) {
        self.failed = true;
    }
}

pub(super) fn record_up(n: u64) {
    TRAFFIC_UP.fetch_add(n, Ordering::Relaxed);
}
pub(super) fn record_down(n: u64) {
    TRAFFIC_DOWN.fetch_add(n, Ordering::Relaxed);
}

impl Drop for TrafficConn {
    fn drop(&mut self) {
        TRAFFIC_ACTIVE.fetch_sub(1, Ordering::Relaxed);
        let elapsed = self.started.elapsed().as_millis() as u64;
        if let Ok(mut ring) = conn_ring().lock() {
            if let Some(entry) = ring.iter_mut().rev().find(|c| c.id == self.id) {
                entry.finished_elapsed_ms = Some(elapsed);
                entry.state = if self.failed { "error" } else { "closed" };
            }
        }
    }
}

#[cfg(any(windows, test))]
pub(super) fn traffic_snapshot() -> serde_json::Value {
    let connections: Vec<serde_json::Value> = conn_ring()
        .lock()
        .map(|ring| {
            ring.iter()
                .rev()
                .take(40)
                .map(|c| {
                    let elapsed = c
                        .finished_elapsed_ms
                        .unwrap_or_else(|| c.started.elapsed().as_millis() as u64);
                    serde_json::json!({
                        "id": c.id,
                        "dest": c.dest,
                        "route": c.route,
                        "inbound": c.inbound,
                        "started_ms": c.started_ms,
                        "elapsed_ms": elapsed,
                        "up": c.up.load(Ordering::Relaxed),
                        "down": c.down.load(Ordering::Relaxed),
                        "state": c.state,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    serde_json::json!({
        "upload_bytes": TRAFFIC_UP.load(Ordering::Relaxed),
        "download_bytes": TRAFFIC_DOWN.load(Ordering::Relaxed),
        "active_connections": TRAFFIC_ACTIVE.load(Ordering::Relaxed),
        "total_connections": TRAFFIC_TOTAL.load(Ordering::Relaxed),
        "connections": connections,
    })
}

#[cfg(test)]
#[test]
fn traffic_conn_tracks_bytes_and_closes_cleanly() {
    let before_total = TRAFFIC_TOTAL.load(Ordering::Relaxed);
    {
        let conn = TrafficConn::start("example.com:443".into(), "node-hk".into(), "socks5");
        conn.up_counter().fetch_add(512, Ordering::Relaxed);
        conn.down_counter().fetch_add(2048, Ordering::Relaxed);
        record_up(512);
        record_down(2048);
        let live = traffic_snapshot();
        assert!(live["active_connections"].as_u64().unwrap() >= 1);
        assert!(live["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["dest"] == "example.com:443" && c["state"] == "active"));
    }
    let after = traffic_snapshot();
    assert!(after["total_connections"].as_u64().unwrap() > before_total);
    assert!(after["connections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["dest"] == "example.com:443"
            && c["state"] == "closed"
            && c["up"] == 512
            && c["down"] == 2048));
}
