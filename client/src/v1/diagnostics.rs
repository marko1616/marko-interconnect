//! Bounded in-memory child diagnostics. Credentials are removed before publication.
use std::{
    io::{BufRead, BufReader, Read},
    sync::{Mutex, OnceLock},
    thread,
};
#[derive(Default)]
struct Lines {
    head: String,
    tail: std::collections::VecDeque<String>,
    tail_len: usize,
    omitted: u64,
    fatal: Option<String>,
    head_full: bool,
}
impl Lines {
    fn append(&mut self, line: &str, head: usize, tail: usize, important: bool) {
        if important {
            let lower = line.to_ascii_lowercase();
            if self.fatal.is_none() && ["fatal error:", "panic:", "exception ", "unexpected fault"].iter().any(|prefix| lower.starts_with(prefix)) {
                self.fatal = Some(line.trim().to_owned());
            }
        }
        if important && !self.head_full {
            if self.head.len() + line.len() <= head {
                self.head.push_str(line);
                return;
            }
            self.head_full = true;
        }
        self.tail_len += line.len();
        self.tail.push_back(line.into());
        while self.tail_len > tail {
            self.tail_len -= self.tail.pop_front().unwrap().len();
            self.omitted += 1;
        }
    }

    fn render(&self) -> String {
        let mut out = self.head.clone();
        if let Some(fatal) = &self.fatal {
            if !out.contains(fatal) {
                out.push_str(&format!("First fatal diagnostic: {fatal}\n"));
            }
        }
        if self.omitted != 0 {
            out.push_str(&format!("[{} older or oversized lines omitted]\n", self.omitted));
        }
        for line in &self.tail { out.push_str(line); }
        out
    }
}
static LAST: OnceLock<Mutex<Lines>> = OnceLock::new();
fn buffer() -> &'static Mutex<Lines> { LAST.get_or_init(Default::default) }
fn capture_buffer() -> &'static Mutex<Lines> {
    static CAPTURE: OnceLock<Mutex<Lines>> = OnceLock::new();
    CAPTURE.get_or_init(Default::default)
}
/// Shared commands return their filtered error on stdout, not stderr.
/// Make the same detail available to the capture retry and stop dialog.
pub(super) fn capture_note(detail: &str) {
    if let Ok(mut log) = capture_buffer().lock() {
        log.append(&format!("{detail}\n"), 8192, 8192, true);
    }
}
#[cfg(windows)]
pub(super) fn capture_snapshot() -> String {
    capture_buffer().lock().map(|s| s.render()).unwrap_or_default()
}

pub(super) fn secrets(v: &serde_json::Value) -> Vec<String> {
    fn visit(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    if [
                        "password",
                        "private_key",
                        "pre_shared_key",
                        "preshared_key",
                        "token",
                    ]
                    .iter()
                    .any(|key| k.eq_ignore_ascii_case(key))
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
    out.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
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
        let _ = read_stderr(input, &Mutex::new(keys), stage, false);
    });
}

fn read_stderr(
    input: impl Read,
    keys: &Mutex<Vec<String>>,
    stage: &'static str,
    archive: bool,
) -> Lines {
    let mut saved = Lines::default();
    let mut reader = BufReader::new(input);
    let mut dropping = false;
    let mut capture_stderr_events = 0usize;
    loop {
        let mut b = Vec::new();
        match reader.by_ref().take(8193).read_until(b'\n', &mut b) {
            Ok(0) => break,
            Err(_) => { saved.omitted += 1; break; }
            _ => (),
        }
        let complete = b.last() == Some(&b'\n');
        // Do not emit a partial oversized line: a credential may straddle the cut.
        if b.len() > 8192 || dropping {
            if !dropping { saved.omitted += 1; }
            dropping = !complete;
            continue;
        }
        let mut s = {
            let Ok(keys) = keys.lock() else { continue };
            redact(String::from_utf8_lossy(&b).into_owned(), &keys)
        };
        if !complete { s.push('\n'); }
        let flow_event = matches!(stage, "capture" | "network") && s.starts_with("tun_event ");
        if archive { saved.append(&s, 256 * 1024, 1024 * 1024, !flow_event); }
        if flow_event {
            let name = s.split_ascii_whitespace().find_map(|t| t.strip_prefix("event=")).unwrap_or("unknown");
            let level = match name { "tcp_intercept" | "copy_finished" => "TRACE", "socks_connected" => "DEBUG", "dns_slots_full" | "udp_slots_full" => "WARN", _ => "ERROR" };
            event(level, "capture", name, s.trim().to_owned());
        } else {
            let target = if matches!(stage, "capture" | "network") { capture_buffer() } else { buffer() };
            if let Ok(mut log) = target.lock() { log.append(&s, 8192, 8192, true); }
            if matches!(stage, "capture" | "network") && capture_stderr_events < 16 {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    capture_stderr_events += 1;
                    event(
                        "ERROR",
                        "capture",
                        "stderr",
                        trimmed.chars().take(256).collect(),
                    );
                }
            }
        }
    }
    saved
}
pub(super) fn snapshot() -> String {
    buffer().lock().map(|s| s.render()).unwrap_or_default()
}

pub(super) struct ChildDiagnostics {
    keys: std::sync::Arc<Mutex<Vec<String>>>,
    stage: &'static str,
    pid: u32,
    started: Instant,
    tx: Option<std::sync::mpsc::Sender<String>>,
    done: std::sync::mpsc::Receiver<()>,
}
impl ChildDiagnostics {
    pub(super) fn start(pid: u32, stderr: std::process::ChildStderr, keys: Vec<String>, stage: &'static str) -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let id = SERIAL.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = std::sync::mpsc::channel();
        let (finished, done) = std::sync::mpsc::channel();
        if matches!(stage, "capture" | "network") {
            if let Ok(mut log) = capture_buffer().lock() { *log = Lines::default(); }
        }
        event("INFO", stage, "child.start", format!("pid={pid} serial={id}"));
        let keys = std::sync::Arc::new(Mutex::new(keys));
        let reader_keys = keys.clone();
        thread::spawn(move || {
            let saved = read_stderr(stderr, &reader_keys, stage, cfg!(windows));
            if let Ok(exit) = rx.recv() {
                #[cfg(any(windows, test))]
                super::diagnostic_disk::child(pid, stage, id, saved.render(), exit);
                #[cfg(not(any(windows, test)))]
                let _ = (saved, exit);
            }
            let _ = finished.send(());
        });
        Self {
            stage,
            pid,
            keys,
            started: Instant::now(),
            tx: Some(tx),
            done,
        }
    }

    // Another role (or a refresh) may introduce credentials long after
    // spawn. Install redaction before writing a single byte to the helper.
    pub(super) fn protect(&self, request: &serde_json::Value) {
        if let Ok(mut keys) = self.keys.lock() {
            keys.extend(secrets(request));
            keys.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            keys.dedup();
        }
    }
    pub(super) fn filtered(&self, line: String) -> String {
        self.keys
            .lock()
            .map(|keys| redact(line, &keys))
            .unwrap_or_default()
    }

    pub(super) fn finish(&mut self, result: &std::io::Result<std::process::ExitStatus>) {
        let Some(tx) = self.tx.take() else { return };
        let detail = match result {
            Ok(status) => exit_detail(*status),
            Err(e) => format!("wait_failed={e}"),
        };
        let exit = format!("elapsed_ms={} {detail}", self.started.elapsed().as_millis());
        event("INFO", self.stage, "child.exit", format!("pid={} {exit}", self.pid));
        let _ = tx.send(exit);
        // Bound shutdown if a grandchild inherited the pipe.
        let _ = self.done.recv_timeout(std::time::Duration::from_millis(250));
    }
}

pub(super) fn exit_detail(status: std::process::ExitStatus) -> String {
    if let Some(code) = status.code() {
        format!("exit_code={code} (0x{:08X})", code as u32)
    } else {
        status.to_string()
    }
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

#[test]
fn bounded_stderr_keeps_complete_head_fatal_and_tail_without_secret() {
    let keys = vec!["test-secret".to_owned()];
    let mut input = b"first test-secret\n".to_vec();
    input.extend_from_slice(&vec![b'x'; 10_000]);
    input.extend_from_slice(b"test-secret\n");
    input.extend_from_slice("ordinary line\n".repeat(30_000).as_bytes());
    input.extend_from_slice(b"fatal error: synthetic\n");
    input.extend_from_slice("new tail line\n".repeat(80_000).as_bytes());
    let archived = read_stderr(&input[..], &Mutex::new(keys), "test", true).render();
    assert!(archived.starts_with("first [redacted]\n"));
    assert!(archived.contains("First fatal diagnostic: fatal error: synthetic"));
    assert!(archived.contains("omitted]\n"));
    assert!(archived.ends_with("new tail line\n"));
    assert!(!archived.contains("test-secret"));
    assert!(archived.len() < 1_320_000);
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
        let line = format!("Path probe: {}\n", text.chars().take(2048).collect::<String>());
        b.append(&line, 8192, 8192, false);
    }
}
pub(super) fn path_snapshot() -> String {
    path_buffer().lock().map(|b| b.clone()).unwrap_or_default()
}

// Fixed counters only: no destination, payload, credentials or unbounded event queue.
#[derive(Clone, Copy)]
pub(super) enum ForwardEvent { Capacity, MissingFakeIp, Plan, Rejected, Connect, Handshake, Spawn, UdpUpFull, UdpDownFull, UdpInvalid, UdpStale, UdpControl }
static EVENTS: [std::sync::atomic::AtomicU64; 12] = [const {std::sync::atomic::AtomicU64::new(0)}; 12];
pub(super) fn forward_event(event: ForwardEvent) {
    if matches!(event,ForwardEvent::Capacity){self::event("WARN","forward","tcp.capacity","Connection limit reached; new connections remain queued".into());}
    EVENTS[event as usize].fetch_add(1,std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn forward_summary() -> String {
    let names = ["tcp_capacity_episodes","fakeip_lookup_miss","route_plan_errors","policy_rejections","outbound_connect_errors","handler_errors_total","worker_spawn_errors","udp_up_full","udp_down_full","udp_invalid","udp_stale","udp_control_closed"];
    names.iter().zip(EVENTS.iter()).map(|(k,n)|format!("{k}={}", n.load(std::sync::atomic::Ordering::Relaxed))).collect::<Vec<_>>().join(" ")
}


// Bounded status mirror. Sequence gaps are reported by the reader.
type Journal = (u64,std::collections::VecDeque<serde_json::Value>);
fn journal() -> &'static Mutex<Journal> {
    static J: OnceLock<Mutex<Journal>> = OnceLock::new();
    J.get_or_init(Default::default)
}
pub(super) fn memory_event(level: &str, component: &str, name: &str, message: String) -> serde_json::Value {
    let Ok(mut j) = journal().lock() else { return serde_json::Value::Null };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default().as_millis() as u64;
    j.0 += 1;
    let value = serde_json::json!({"seq":j.0,"ms":now,"level":level,"component":component,"event":name,"message":message.chars().take(512).collect::<String>()});
    if j.1.len() == 64 { j.1.pop_front(); }
    j.1.push_back(value.clone());
    value
}
pub(super) fn event(level: &str, component: &str, name: &str, message: String) {
    let value = memory_event(level, component, name, message);
    #[cfg(any(windows, test))]
    // Per-flow TRACE remains in the GUI mirror and per-child bounded tail.
    if level != "TRACE" { super::diagnostic_disk::event(value); }
    #[cfg(not(any(windows, test)))]
    let _ = value;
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

/// Validated process basename and optional full executable path attached
/// exclusively on the authenticated loopback TUN ingress. Private constructor
/// prevents unvalidated strings or non-TUN clients from forging process attribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProcessName {
    name: String,
    path: Option<String>,
}

impl ProcessName {
    pub(super) fn parse_tun_tag(raw: &[u8]) -> Option<Self> {
        let (name_raw, path_raw) = match raw.iter().position(|b| *b == 0) {
            Some(pos) => (&raw[..pos], Some(&raw[pos + 1..])),
            None => (raw, None),
        };
        if name_raw.is_empty() || name_raw.len() > 64 {
            return None;
        }
        let name = std::str::from_utf8(name_raw).ok()?.trim();
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_control() || c == '/' || c == '\\' || c == '\0')
        {
            return None;
        }
        let path = path_raw.and_then(|p| {
            if p.is_empty() || p.len() > 240 || p.contains(&0) {
                return None;
            }
            let s = std::str::from_utf8(p).ok()?.trim();
            if s.is_empty()
                || s.chars().any(char::is_control)
                || !(s.contains('/') || s.contains('\\'))
            {
                return None;
            }
            Some(s.to_owned())
        });
        Some(Self {
            name: name.to_owned(),
            path,
        })
    }

    pub(super) fn as_str(&self) -> &str {
        &self.name
    }

    pub(super) fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
}

struct ConnEntry {
    id: u64,
    dest: String,
    route: String,
    inbound: &'static str,
    process: Option<String>,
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
    pub(super) fn start(
        dest: String,
        route: String,
        inbound: &'static str,
        process: Option<&ProcessName>,
    ) -> Self {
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
                process: process.map(|p| p.as_str().to_owned()),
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
                        "process": c.process,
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
        let conn = TrafficConn::start("example.com:443".into(), "node-hk".into(), "socks5", None);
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
            .any(|c| c["dest"] == "example.com:443"
                && c["state"] == "active"
                && c["process"].is_null()));
    }
    let proc_name = ProcessName::parse_tun_tag(b"chrome.exe").expect("valid process tag");
    assert_eq!(proc_name.as_str(), "chrome.exe");
    assert_eq!(proc_name.path(), None);
    let with_path = ProcessName::parse_tun_tag(
        b"ChatGPT.exe\0C:\\Program Files\\OpenAI\\ChatGPT\\ChatGPT.exe",
    )
    .expect("valid name+path tag");
    assert_eq!(with_path.as_str(), "ChatGPT.exe");
    assert_eq!(
        with_path.path(),
        Some(r"C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe")
    );
    let bad_path = ProcessName::parse_tun_tag(b"ChatGPT.exe\0not-a-path")
        .expect("invalid path degrades to name-only");
    assert_eq!(bad_path.as_str(), "ChatGPT.exe");
    assert_eq!(bad_path.path(), None);
    assert!(ProcessName::parse_tun_tag(b"").is_none());
    assert!(ProcessName::parse_tun_tag(b"dir/chrome.exe").is_none());
    assert!(ProcessName::parse_tun_tag(b"dir\\chrome.exe").is_none());
    assert!(ProcessName::parse_tun_tag(b"bad\nname").is_none());
    assert!(ProcessName::parse_tun_tag(&[b'a'; 65]).is_none());
    {
        let _tun = TrafficConn::start(
            "1.1.1.1:443".into(),
            "node-hk".into(),
            "tun/udp",
            Some(&proc_name),
        );
        let live = traffic_snapshot();
        assert!(live["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["dest"] == "1.1.1.1:443"
                && c["inbound"] == "tun/udp"
                && c["process"] == "chrome.exe"));
    }
    let after = traffic_snapshot();
    assert!(after["total_connections"].as_u64().unwrap() > before_total);
    assert!(after["connections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["dest"] == "example.com:443"
            && c["state"] == "closed"
            && c["process"].is_null()
            && c["up"] == 512
            && c["down"] == 2048));
}
