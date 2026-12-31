//! Opt-in ring child. No routes or WFP are installed by this supervisor.
use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) enum Capture {
    Independent(Independent),
    Shared(super::network::Lease<super::network::Capture>),
}
pub(super) struct Independent {
    child: Child,
    input: Option<ChildStdin>,
    adapter_name: Option<String>,
    diag: Option<super::diagnostics::ChildDiagnostics>,
}
impl Capture {
    pub(super) fn shared(
        network: &std::sync::Arc<super::network::Network>,
        exe: &Path,
        port: u16,
        username: &str,
        password: &str,
        private: Vec<String>,
        egress: &str,
    ) -> Result<Self, &'static str> {
        let config = serde_json::json!({
            "Ingress": format!("{}:{port}", Ipv4Addr::LOCALHOST),
            "Username": username, "Password": password, "Private": private, "Egress": egress,
        });
        network
            .capture(exe, config)
            .map(Self::Shared)
            .map_err(|detail| {
                super::diagnostics::capture_note(&detail);
                super::diagnostics::event("ERROR", "capture", "attach.failed", detail);
                "Could not attach capture to the shared adapter. Check the network settings and retry."
            })
    }

    #[cfg(all(test, unix))]
    fn start(
        exe: &Path,
        port: u16,
        password: &str,
        private: Vec<String>,
    ) -> Result<Self, &'static str> {
        // A parallel fork can briefly inherit the writer of a fresh script.
        // Read it as data, rather than exec'ing that inode (ETXTBSY).
        let mut shell = Command::new("/bin/sh");
        shell.arg(exe);
        Self::launch(shell, port, "marko", password, private, "")
    }
    pub(super) fn start_bound(
        exe: &Path,
        port: u16,
        username: &str,
        password: &str,
        private: Vec<String>,
        egress: &str,
    ) -> Result<Self, &'static str> {
        Self::launch(Command::new(exe), port, username, password, private, egress)
    }
    fn launch(
        mut cmd: Command,
        port: u16,
        username: &str,
        password: &str,
        private: Vec<String>,
        egress: &str,
    ) -> Result<Self, &'static str> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = Independent {
            child: cmd.spawn().map_err(|error| {
                eprintln!("could not start capture helper: {error}");
                "capture helper unavailable"
            })?,
            input: None,
            adapter_name: None,
            diag: None,
        };
        if let Some(stderr) = child.child.stderr.take() {
            let secrets = super::diagnostics::secrets(&serde_json::json!({"password":password}));
            child.diag = Some(super::diagnostics::ChildDiagnostics::start(
                child.child.id(),
                stderr,
                secrets,
                "capture",
            ));
        }
        child.input = child.child.stdin.take();
        let input = child.input.as_mut().ok_or("missing capture input")?;
        serde_json::to_writer(
            &mut *input,
            &serde_json::json!({
                "Ingress": format!("{}:{port}", Ipv4Addr::LOCALHOST),
                "Username": username,
                "Password": password,
                "Private": private,
                "Egress": egress,
            }),
        )
        .map_err(|_| "capture config write failed")?;
        input
            .write_all(b"\n")
            .map_err(|_| "capture config write failed")?;
        let stdout = child.child.stdout.take().ok_or("missing capture output")?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut line = Vec::new();
            let mut reader = BufReader::new(stdout);
            // The helper has one fixed, bounded readiness response: "ready\n" or "ready <adapter>\n".
            use std::io::Read;
            let parsed = if reader
                .by_ref()
                .take(96)
                .read_until(b'\n', &mut line)
                .is_ok()
            {
                if let Ok(text) = std::str::from_utf8(&line) {
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    if trimmed == "ready" {
                        Some(None)
                    } else {
                        trimmed
                            .strip_prefix("ready ")
                            .filter(|n| !n.is_empty() && n.len() <= 64)
                            .map(|n| Some(n.to_owned()))
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let _ = tx.send(parsed);
        });
        match rx.recv_timeout(Duration::from_secs(25)) {
            Ok(Some(adapter)) => child.adapter_name = adapter,
            _ => return Err("capture ring did not become ready"),
        }
        let mut child = Self::Independent(child);
        child
            .check()
            .map_err(|_| "capture helper stopped before activation")?;
        Ok(child)
    }
    pub(super) fn pid(&self) -> u32 {
        match self {
            Self::Independent(owner) => owner.child.id(),
            Self::Shared(lease) => lease.pid(),
        }
    }
    pub(super) fn adapter_name(&self) -> Option<&str> {
        match self {
            Self::Independent(owner) => owner.adapter_name.as_deref(),
            Self::Shared(lease) => Some(lease.name()),
        }
    }
    pub(super) fn reap(self, helper: &Path) -> Result<(), String> {
        match self {
            Self::Shared(lease) => lease.reap(helper),
            Self::Independent(owner) => {
                let name = owner.adapter_name.clone().ok_or("missing capture identity")?;
                drop(owner);
                Self::remove_adapter(helper, &name)
            }
        }
    }
    // A profile string or a WireGuard lease cannot select a cleanup target.
    pub(super) fn remove_shared(
        exe: &Path,
        lease: &super::network::Lease<super::network::Capture>,
    ) -> Result<(), String> {
        Self::remove_adapter(exe, lease.name())
    }
    fn remove_adapter(exe: &Path, adapter: &str) -> Result<(), String> {
        if !super::desktop::is_owned_capture_adapter_name(adapter) {
            return Err("Not an Interconn capture identity; no device was touched".into());
        }
        let mut cmd = Command::new(exe);
        cmd.args(["--remove-adapter", adapter])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to run adapter cleanup for {adapter}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(if detail.is_empty() {
                format!("adapter cleanup for {adapter} exited with {}", out.status)
            } else {
                format!("adapter cleanup for {adapter}: {detail}")
            })
        }
    }
    pub(super) fn check(&mut self) -> Result<(), CaptureFailure> {
        let child = match self {
            Self::Shared(lease) if lease.exited() => return Err(CaptureFailure::SharedStopped),
            Self::Shared(_) => return Ok(()),
            Self::Independent(owner) => &mut owner.child,
        };
        match child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(CaptureFailure::Exited(status)),
            Err(error) => Err(CaptureFailure::Status(error)),
        }
    }
}

#[derive(Debug)]
pub(super) enum CaptureFailure {
    SharedStopped,
    Exited(std::process::ExitStatus),
    Status(std::io::Error),
}
impl std::fmt::Display for CaptureFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SharedStopped => write!(
                f,
                "Shared network helper stopped; check WireGuard and retry capture"
            ),
            Self::Exited(status) => write!(
                f,
                "Capture helper exited: {}",
                super::diagnostics::exit_detail(*status)
            ),
            Self::Status(error) => write!(f, "Capture process status query failed: {error}"),
        }
    }
}

impl Drop for Independent {
    fn drop(&mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = self.child.kill();
                    break self.child.wait();
                }
            }
        };
        if let Some(d) = &mut self.diag {
            d.finish(&result);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct RetryLimit(u8);
impl RetryLimit {
    pub(super) const DEFAULT: Self = Self(3);
    pub(super) fn new(n: u8) -> Option<Self> {
        (n <= 10).then_some(Self(n))
    }
}

pub(super) struct CaptureControl(std::sync::Mutex<RetryState>);
type DisableAck = std::sync::mpsc::Sender<()>;
struct RetryState {
    disable: Option<(std::thread::Thread, std::sync::mpsc::Sender<DisableAck>)>,
    limit: RetryLimit,
    manual: bool,
    attempts: std::collections::VecDeque<Instant>,
    phase: &'static str,
    detail: String,
}
const WINDOW: Duration = Duration::from_secs(600);
impl Default for CaptureControl {
    fn default() -> Self {
        Self(std::sync::Mutex::new(RetryState {
            disable: None,
            limit: RetryLimit::DEFAULT,
            manual: false,
            attempts: Default::default(),
            phase: "idle",
            detail: String::new(),
        }))
    }
}
impl CaptureControl {
    // The receiver belongs to one supervisor generation. A late request cannot
    // disable a replacement, and a dying supervisor disconnects pending callers.
    pub(super) fn register_disable(&self) -> std::sync::mpsc::Receiver<DisableAck> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.0.lock().unwrap().disable = Some((std::thread::current(), tx));
        rx
    }

    pub(super) fn disable(&self) -> Result<(), &'static str> {
        let (supervisor, tx) = self
            .0
            .lock()
            .map_err(|_| "Capture state unavailable")?
            .disable
            .take()
            .ok_or("Forward has no active capture controller")?;
        let (done, ack) = std::sync::mpsc::channel();
        tx.send(done)
            .map_err(|_| "Forward exited before disabling TUN")?;
        supervisor.unpark();
        ack.recv().map_err(|_| "Forward exited during TUN shutdown")
    }

    pub(super) fn set_limit(&self, limit: RetryLimit) {
        self.0.lock().unwrap().limit = limit;
    }
    pub(super) fn request_retry(&self) -> Result<(), &'static str> {
        let mut s = self
            .0
            .lock()
            .map_err(|_| "Capture retry state unavailable")?;
        if s.phase != "stopped" && s.phase != "waiting" {
            return Err("TUN is not stopped, or a restart is already in progress");
        }
        s.manual = true;
        Ok(())
    }
    pub(super) fn reset(&self) {
        let mut s = self.0.lock().unwrap();
        s.disable = None;
        s.manual = false;
        s.attempts.clear();
        s.phase = "idle";
        s.detail.clear();
    }
    pub(super) fn phase(&self, phase: &'static str, detail: String) {
        let mut s = self.0.lock().unwrap();
        s.phase = phase;
        s.detail = detail;
    }
    pub(super) fn begin_retry(&self, now: Instant, ready: bool) -> bool {
        let mut s = self.0.lock().unwrap();
        if std::mem::take(&mut s.manual) {
            s.attempts.clear();
            super::diagnostics::event("INFO","capture","retry.manual","Manual restart requested; automatic retry counter reset".into());
            s.phase = "starting";
            return true;
        }
        // Once suspended, do not wake spontaneously as the window ages.
        if s.phase != "waiting" || !ready {
            return false;
        }
        while s
            .attempts
            .front()
            .is_some_and(|t| now.duration_since(*t) >= WINDOW)
        {
            s.attempts.pop_front();
        }
        if s.attempts.len() >= s.limit.0.into() {
            s.phase = "stopped";
            super::diagnostics::event("WARN","capture","retry.exhausted",
                format!("attempts={} limit={} window_s={}; automatic restart suspended; use Restart TUN",s.attempts.len(),s.limit.0,WINDOW.as_secs()));
            return false;
        }
        s.attempts.push_back(now);
        super::diagnostics::event("INFO","capture","retry.begin",
            format!("attempt={} limit={} window_s={}",s.attempts.len(),s.limit.0,WINDOW.as_secs()));
        s.phase = "starting";
        true
    }
    pub(super) fn status(&self) -> serde_json::Value {
        let s = self.0.lock().unwrap();
        serde_json::json!({"phase":s.phase,"detail":s.detail,"retries":s.limit.0,"attempts":s.attempts.len()})
    }
}

#[test]
fn bounded_retry_allows_manual_resume_without_spontaneous_restart() {
    let control = CaptureControl::default();
    control.set_limit(RetryLimit::new(1).unwrap());
    let now = Instant::now();
    control.phase("waiting", "failed".into());
    assert!(control.begin_retry(now, true));
    control.phase("waiting", "failed again".into());
    assert!(!control.begin_retry(now, true));
    assert_eq!(control.status()["phase"], "stopped");
    assert!(!control.begin_retry(now + WINDOW, true));
    control.request_retry().unwrap();
    assert!(control.begin_retry(now + WINDOW, false));
    assert!(!control.begin_retry(now + WINDOW, true));
    assert!(RetryLimit::new(11).is_none());
}

#[cfg(all(test, unix))]
#[test]
fn startup_failure_and_graceful_eof_both_reap_helper() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let prepare = |name: &str, response: &str| {
        let p = dir.path().join(name);
        fs::write(&p, format!("#!/bin/sh\nread config\nprintf '{response}\\n'\nwhile read line; do :; done\nprintf done > \"$0.done\"\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    };
    let good = prepare("good", "ready");
    let mut c = Capture::start(&good, 1234, "synthetic", vec![]).unwrap();
    c.check().unwrap();
    drop(c);
    assert_eq!(fs::read(dir.path().join("good.done")).unwrap(), b"done");
    let foreign = prepare("foreign", "ready wg0");
    let c = Capture::start(&foreign, 1234, "synthetic", vec![]).unwrap();
    let err = c.reap(&dir.path().join("must-not-spawn")).unwrap_err();
    assert!(err.contains("no device was touched"));
    let bad = prepare("bad", "wrong");
    assert!(Capture::start(&bad, 1234, "synthetic", vec![]).is_err());
    assert_eq!(fs::read(dir.path().join("bad.done")).unwrap(), b"done");
}

#[test]
fn disable_ack_is_bound_to_one_forward_generation() {
    let ctl = CaptureControl::default();
    let retired = ctl.register_disable();
    drop(retired);
    assert!(ctl.disable().is_err());
    let rx = ctl.register_disable();
    ctl.phase("waiting", String::new());
    ctl.request_retry().unwrap();
    std::thread::scope(|s| {
        let t = s.spawn(|| ctl.disable());
        let done = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!t.is_finished());
        ctl.reset();
        done.send(()).unwrap();
        t.join().unwrap().unwrap();
    });
    assert!(!ctl.begin_retry(Instant::now(), true));
    assert!(ctl.disable().is_err());
}
