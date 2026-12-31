use crate::model::{now_epoch_ms, DraftSettings};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct BackendReply {
    pub ok: bool,
    pub value: Value,
    pub error: String,
    pub storage: Option<Value>,
}

pub fn app_root(exe: &Path) -> PathBuf {
    exe.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
}

pub fn data_dir(exe: &Path) -> PathBuf {
    let dir = app_root(exe).join("data");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn data_file(exe: &Path, leaf: &str) -> PathBuf {
    data_dir(exe).join(leaf)
}

fn random_hex_32() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::getrandom(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn atomic_write_json(exe: &Path, leaf: &str, value: &Value) -> Result<(), String> {
    let dest = data_file(exe, leaf);
    let tmp = dest.with_extension(format!("{}.tmp", random_hex_32()));
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn preference_base(input: &str) -> String {
    let s = input.trim();
    if s.starts_with("https://")
        && !s.contains('@')
        && !s.contains('?')
        && !s.contains('#')
        && !s.contains(char::is_whitespace)
    {
        s.to_owned()
    } else {
        String::new()
    }
}

pub fn load_draft(exe: &Path) -> DraftSettings {
    let draft_p = data_file(exe, "draft.json");
    let pref_p = data_file(exe, "preferences.json");
    let path = if draft_p.exists() { draft_p } else { pref_p };
    let Ok(raw) = fs::read(path) else {
        return DraftSettings::default();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return DraftSettings::default();
    };
    let mut d = DraftSettings::default();
    if let Some(s) = v["base"].as_str() {
        d.base = s.to_owned();
    }
    if let Some(s) = v["profile"].as_str() {
        if !s.is_empty() {
            d.profile = s.to_owned();
        }
    }
    if let Some(s) = v["mono_font"].as_str() {
        if !s.is_empty() {
            d.mono_font = s.to_owned();
        }
    }
    if let Some(s) = v["renderer"].as_str() {
        if !s.is_empty() {
            d.renderer = s.to_owned();
        }
    }
    // Existing drafts without a route predate Current; preserve the original uplink default.
    d.refresh_route = v["refresh_route"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("uplink")
        .to_owned();
    if let Some(secs) = v["refresh_interval_secs"].as_u64() {
        if secs == 0 || (10..=86_400).contains(&secs) {
            d.refresh_interval_secs = secs;
        }
    }
    d.refresh_retry_secs = v["refresh_retry_secs"]
        .as_u64()
        .filter(|s| (10..=86_400).contains(s))
        .unwrap_or(0);
    d.refresh_after_cached_start = v["refresh_after_cached_start"].as_bool().unwrap_or(false);
    d.tun_capture = v["tun_capture"]
        .as_bool()
        .unwrap_or_else(|| v["mode"].as_str() == Some("capture"));
    d.mode = if d.tun_capture {
        "capture".into()
    } else {
        "proxy".into()
    };
    if let Some(m) = v["mixed"].as_object() {
        if let Some(a) = m.get("listen_addr").and_then(Value::as_str) {
            if !a.is_empty() {
                d.mixed.listen_addr = a.to_owned();
            }
        }
        if let Some(p) = m.get("port").and_then(Value::as_u64) {
            d.mixed.port = p.min(65535) as u16;
        }
        if let Some(lan) = m.get("allow_lan").and_then(Value::as_bool) {
            d.mixed.allow_lan = lan;
        }
        if let Some(auth) = m.get("auth_required").and_then(Value::as_bool) {
            d.mixed.auth_required = auth;
        }
        if let Some(u) = m.get("username").and_then(Value::as_str) {
            if !u.is_empty() {
                d.mixed.username = u.to_owned();
            }
        }
    }
    d
}

pub fn save_draft(exe: &Path, draft: &DraftSettings) -> Result<(), String> {
    let mut safe_base = preference_base(&draft.base);
    if safe_base.is_empty() {
        if let Ok(raw) = fs::read(data_file(exe, "preferences.json")) {
            if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                safe_base = preference_base(v["base"].as_str().unwrap_or(""));
            }
        }
    }
    // Never persist device token or proxy password in draft.json.
    atomic_write_json(
        exe,
        "draft.json",
        &json!({
            "base": safe_base,
            "profile": draft.profile,
            "mode": if draft.tun_capture { "capture" } else { "proxy" },
            "tun_capture": draft.tun_capture,
            "mono_font": draft.mono_font,
            "renderer": draft.renderer,
            "refresh_route": draft.refresh_route,
            "refresh_interval_secs": draft.refresh_interval_secs,
            "refresh_retry_secs": draft.refresh_retry_secs,
            "refresh_after_cached_start": draft.refresh_after_cached_start,
            "mixed": {
                "listen_addr": draft.mixed.listen_addr.trim(),
                "port": draft.mixed.port,
                "allow_lan": draft.mixed.allow_lan,
                "username": draft.mixed.username.trim(),
                "auth_required": draft.mixed.auth_required,
            }
        }),
    )
}

pub fn store_session(exe: &Path, storage: &Value) -> Result<(),String> {
    if let Some(cred) = storage["credential"].as_str() {
        atomic_write_json(exe, "session.json", &json!({ "credential": cred }))?;
    }
    if storage["preferences"].is_object() {
        atomic_write_json(exe, "preferences.json", &storage["preferences"])?;
    }
    Ok(())
}

pub fn clear_session_file(exe: &Path) {
    let _ = fs::remove_file(data_file(exe, "session.json"));
}

pub fn load_view_log_level(exe: &Path) -> String {
    fs::read_to_string(data_file(exe, "view-log-level.txt"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Info".to_owned())
}

pub fn save_view_log_level(exe: &Path, level: &str) {
    let _ = fs::write(data_file(exe, "view-log-level.txt"), level.as_bytes());
}

pub fn append_jsonl_log(exe: &Path, level: &str, component: &str, event: &str, message: &str) {
    let dir = data_dir(exe).join("logs");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("interconn-client.jsonl");
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > 4 * 1024 * 1024 {
            let rotated = dir.join(format!("interconn-client.{}.jsonl", now_epoch_ms()));
            let _ = fs::rename(&path, rotated);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let line = json!({
            "timestamp_ms": now_epoch_ms(),
            "level": level,
            "component": component,
            "event": event,
            "message": message,
        });
        let _ = writeln!(f, "{line}");
    }
}

pub fn export_diagnostics(exe: &Path, payload: &Value) -> Result<PathBuf, String> {
    let dir = data_dir(exe).join("diagnostics");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("interconn-client-{}.json", now_epoch_ms()));
    let bytes = serde_json::to_vec_pretty(payload).map_err(|e| e.to_string())?;
    fs::write(&path, bytes).map_err(|e| e.to_string())?;
    Ok(path)
}

fn describe_broker_exit(code: u32, stderr: &str) -> String {
    let reason = match code {
        21 => "Desktop UI integrity check or file lock failed",
        22 => "Portable component hash verification failed or required file is missing",
        23 => "Elevated broker Windows user SID did not match (no runtime started or credential saved)",
        24 => "Broker could not watch the GUI parent process lifecycle",
        25 => "Portable directory is unavailable (runtime lock)",
        26 => "Portable control pipe creation or ACL setup failed",
        27 => "Portable control pipe poll failed",
        28 => "Portable runtime recovery is required before starting",
        29 => "Cannot supervise portable processes; check Job restrictions and retry",
        _ => "Portable broker process exited unexpectedly",
    };
    let clean: String = stderr
        .chars()
        .take(512)
        .map(|c| if c == '\r' || c == '\n' || c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        format!("{reason} [ExitCode {code}]")
    } else {
        format!("{reason}: {clean} [ExitCode {code}]")
    }
}

pub fn is_runtime_lock_error(message: &str) -> bool {
    message.contains("[ExitCode 25]") || message.starts_with("[portable-stage:runtime-lock]")
}

fn lock_context(exe: &Path, message: String) -> String {
    #[cfg(windows)]
    if is_runtime_lock_error(&message) {
        let path = data_file(exe, "runtime-state.json");
        if let Some(value) = fs::read(path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
            let b = &value["broker"];
            if let Some(pid) = b["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) {
                let found = marko_windows_selector_pipe::inspect_process(pid);
                let same_image = b["image"].as_str().is_some_and(|image|
                    image.eq_ignore_ascii_case(&found.image));
                if found.alive && found.create_time != 0 && b["create_time"].as_u64() == Some(found.create_time) && same_image {
                    let name = Path::new(&found.image).file_name().unwrap_or_default().to_string_lossy();
                    return format!("{message}. Recorded running broker: {name} (PID {pid}); lock ownership not independently verified.");
                }
            }
        }
    }
    let _ = exe;
    message
}

fn parse_reply(bytes: &[u8], context: &str) -> Result<BackendReply, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{context}: reply is not valid UTF-8 (content not logged)"))?;
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| format!("{context}: reply is not valid JSON (content not logged)"))?;
    Ok(BackendReply {
        ok: v["ok"].as_bool().unwrap_or(false),
        value: v["value"].clone(),
        error: v["error"].as_str().unwrap_or("").to_owned(),
        storage: v.get("storage").filter(|x| !x.is_null()).cloned(),
    })
}

pub fn read_current_sid(_exe: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        let sid = marko_windows_selector_pipe::system::current_user_sid()
            .map_err(|e| format!("Failed to read current user SID: {e}"))?;
        if sid.is_empty() {
            return Err("Empty user SID returned by Windows".into());
        }
        Ok(sid)
    }
    #[cfg(not(windows))]
    {
        Err("Windows user SID query is only available on Windows".into())
    }
}

pub fn run_oneshot(
    exe: &Path,
    action: &str,
    payload: &Value,
    service_mode: bool,
) -> Result<BackendReply, String> {
    let flag = if service_mode {
        "--service-ui-task"
    } else {
        "--ui-task"
    };
    let wire = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    if wire.len() > 65536 {
        return Err("Request payload exceeds 64 KB limit".into());
    }
    let mut cmd = Command::new(exe);
    cmd.arg(flag)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch backend task `{action}`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&wire)
            .map_err(|e| format!("Failed writing request to `{action}`: {e}"))?;
    }
    let mut stdout = Vec::new();
    if let Some(out) = child.stdout.take() {
        out.take(1_048_577)
            .read_to_end(&mut stdout)
            .map_err(|e| format!("Failed reading stdout from `{action}`: {e}"))?;
        if stdout.len() > 1_048_576 {
            let _ = child.kill();
            return Err("Backend stdout exceeded 1 MB limit (content not logged)".into());
        }
    }
    let mut stderr = Vec::new();
    if let Some(err) = child.stderr.take() {
        let _ = err.take(8192).read_to_end(&mut stderr);
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if stdout.is_empty() {
        let err_s = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(if err_s.is_empty() {
            format!("Backend `{action}` exited with status {status} without output")
        } else {
            format!("Backend `{action}` failed: {err_s}")
        });
    }
    let reply = parse_reply(&stdout, "worker stdout")?;
    if !service_mode && action == "preflight" && !reply.ok && is_runtime_lock_error(&reply.error) {
        return Err(lock_context(exe, reply.error));
    }
    Ok(reply)
}

#[cfg(windows)]
enum BrokerProc {
    Normal(Child),
    Elevated(marko_windows_selector_pipe::ElevatedChild),
}

#[cfg(not(windows))]
enum BrokerProc {
    Normal(Child),
}

pub struct PortableBroker {
    exe: PathBuf,
    pub nonce: String,
    pub elevated: bool,
    pub pid: u32,
        pub ever_connected: bool,
    pub broken: bool,
    proc: BrokerProc,
}

impl PortableBroker {
    pub fn start(exe: &Path, elevated: bool, probe: bool) -> Result<Self, String> {
        let sid = read_current_sid(exe)?;
        let nonce = random_hex_32();
        let parent_pid = std::process::id();
        let lock_path = data_file(exe, "runtime.lock");
        let _ = OpenOptions::new().create(true).write(true).open(&lock_path);

        let flag = if probe {
            "--portable-probe"
        } else {
            "--portable-broker"
        };
        let params = format!("{flag} {nonce} {sid} {parent_pid}");

        #[cfg(windows)]
        let (proc, pid) = if elevated {
            let child = marko_windows_selector_pipe::spawn_elevated(exe, &params)
                .map_err(|e| format!("UAC elevation failed or was canceled: {e}"))?;
            let pid = child.pid();
            (BrokerProc::Elevated(child), pid)
        } else {
            let mut cmd = Command::new(exe);
            cmd.args([flag, &nonce, &sid, &parent_pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let child = cmd
                .spawn()
                .map_err(|e| format!("Failed to start portable broker: {e}"))?;
            let pid = child.id();
            (BrokerProc::Normal(child), pid)
        };

        #[cfg(not(windows))]
        let (proc, pid) = {
            let _ = (elevated, params);
            let child = Command::new(exe)
                .args([flag, &nonce, &sid, &parent_pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("Failed to start portable broker: {e}"))?;
            let pid = child.id();
            (BrokerProc::Normal(child), pid)
        };


        Ok(Self {
            exe: exe.to_path_buf(),
            nonce,
            elevated,
            pid,
            ever_connected: false,
            broken: false,
            proc,
        })
    }

    pub fn is_alive(&mut self) -> bool {
        match &mut self.proc {
            BrokerProc::Normal(c) => matches!(c.try_wait(), Ok(None)),
            #[cfg(windows)]
            BrokerProc::Elevated(e) => e.alive(),
        }
    }

    pub fn can_reuse(&mut self) -> bool {
        !self.broken && self.is_alive()
    }

    fn exit_summary(&mut self) -> String {
        match &mut self.proc {
            BrokerProc::Normal(c) => {
                let code = c
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|s| s.code())
                    .unwrap_or(1) as u32;
                let mut err = String::new();
                if let Some(mut s) = c.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                describe_broker_exit(code, &err)
            }
            #[cfg(windows)]
            BrokerProc::Elevated(e) => {
                let code = e.exit_code().unwrap_or(1);
                describe_broker_exit(code, "")
            }
        }
    }

    fn request(&mut self, action: &str, payload: &Value, dns_trace: bool) -> Result<BackendReply, String> {
        if !self.is_alive() {
            self.broken = true;
            let summary = self.exit_summary();
            return Err(lock_context(&self.exe, summary));
        }
        let body = portable_frame(action, payload, dns_trace)?;

        #[cfg(windows)]
        {
            let pid = self.pid;
            let io_wait_ms = if action == "preflight" { 90_000 }
                else if payload["op"] == "status" { 8_000 }
                else if matches!(action, "shutdown" | "idle-shutdown") { 45_000 }
                else { 300_000 };
            let reply_bytes = marko_windows_selector_pipe::exchange_portable_wait(
                &self.nonce,
                &body,
                pid,
                30_000,
                io_wait_ms,
                || marko_windows_selector_pipe::inspect_process(pid).alive,
            )
            .map_err(|e| {
                if !self.is_alive() {
                    self.broken = true;
                    let summary = self.exit_summary();
                    return lock_context(&self.exe, summary);
                }
                if matches!(e.raw_os_error(), Some(109 | 233)) {
                    self.broken = true;
                }
                format!("Portable control pipe error: {e}")
            })?;
            self.ever_connected = true;
            let parsed = parse_reply(&reply_bytes, "portable control pipe")?;
            if let Some(ref st) = parsed.storage {
                store_session(&self.exe, st).map_err(|e|format!("Runtime changed but session could not be saved: {e}. Check data folder permissions before restart."))?;
            }
            Ok(parsed)
        }

        #[cfg(not(windows))]
        {
            let _ = body;
            Err("Portable control pipe is only supported on Windows".into())
        }
    }

    pub fn shutdown(&mut self) -> Result<(), String> {
        self.shutdown_for(false)
    }

    fn shutdown_for(&mut self, recover: bool) -> Result<(), String> {
        if !self.is_alive() { return Ok(()); }
        if !self.broken {
            match self.request(if recover { "idle-shutdown" } else { "shutdown" }, &json!({}), false) {
                Ok(reply) if reply.ok => (),
                Ok(reply) => return Err(reply.error),
                Err(e) if !self.is_alive() => {
                    // A probe may have already exited; a normal broker that was
                    // never usable has no runtime to stop.
                    if !self.ever_connected { return Ok(()); }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        } else {
            return Err("The broker is still running but its pipe is unavailable; close this window to release its parent watch".into());
        }
        match &mut self.proc {
            BrokerProc::Normal(c) => {
                for _ in 0..400 {
                    if let Some(exit) = c.try_wait().map_err(|e| e.to_string())? {
                        return if cleanup_allows(recover, exit.code().map(|c| c as u32)) { Ok(()) } else { Err(format!("Broker cleanup exited with {exit}")) };
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            #[cfg(windows)]
            BrokerProc::Elevated(e) => {
                let _ = e.wait_timeout(20000);
                if let Some(code) = e.exit_code() {
                    return if cleanup_allows(recover, Some(code)) { Ok(()) } else { Err(format!("Broker cleanup exited with code {code}")) };
                }
            }
        }
        Err("Portable broker did not exit after shutdown".into())
    }
}

// Keep the strict control payload unchanged. A large user operation must not
// fail just because Trace is selected; the next status poll also sends the bit.
fn portable_frame(action: &str, payload: &Value, dns_trace: bool) -> Result<Vec<u8>, String> {
    let mut frame = json!({ "action": action, "payload": payload });
    if dns_trace {
        frame["dns_trace"] = Value::Bool(true);
        let body = serde_json::to_vec(&frame).map_err(|e| e.to_string())?;
        if body.len() <= 4096 { return Ok(body); }
        frame.as_object_mut().unwrap().remove("dns_trace");
    }
    let body = serde_json::to_vec(&frame).map_err(|e| e.to_string())?;
    if body.len() > 4096 {
        return Err("Portable control request exceeds 4096-byte limit".into());
    }
    Ok(body)
}

#[derive(Default)]
pub struct BrokerSlot {
    dns_trace: std::sync::atomic::AtomicBool,
    suspended: std::sync::atomic::AtomicBool,
    child: Mutex<Option<PortableBroker>>,
}
impl BrokerSlot {
    pub fn set_dns_trace(&self, enabled: bool) {
        self.dns_trace.store(enabled, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn suspend(&self, value: bool) {
        self.suspended.store(value, std::sync::atomic::Ordering::SeqCst);
    }
}
pub type SharedBroker = Arc<BrokerSlot>;

pub fn execute_portable(
    broker_slot: SharedBroker,
    exe: PathBuf,
    action: String,
    payload: Value,
    elevate: bool,
) -> Result<BackendReply, String> {
    let mut guard = broker_slot.child.lock().map_err(|_| "Broker mutex poisoned".to_owned())?;
    if broker_slot.suspended.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("Portable runtime is switching modes or closing".into());
    }
    if let Some(old)=guard.as_mut(){
        if !old.is_alive(){
            let detail=old.exit_summary();
            guard.take();
            return Err(lock_context(&exe,detail));
        }
    }
    let need_restart = match guard.as_mut() {
        None => true,
        Some(b) => !b.can_reuse() || (elevate && !b.elevated),
    };
    if need_restart {
        if let Some(old) = guard.as_mut() { old.shutdown()?; }
        guard.take();
        let fresh = PortableBroker::start(&exe, elevate, false)?;
        *guard = Some(fresh);
    }
    let broker = guard.as_mut().ok_or("Portable broker unavailable")?;
    let trace = broker_slot.dns_trace.load(std::sync::atomic::Ordering::Relaxed);
    let res = broker.request(&action, &payload, trace);
    if res.is_err() && !broker.is_alive() {
        *guard = None;
    }
    res
}

pub fn execute_elevated_probe(exe: PathBuf) -> Result<BackendReply, String> {
    let mut probe = PortableBroker::start(&exe, true, true)?;
    let res = probe.request("preflight", &json!({}), false);
    let _ = probe.shutdown();
    res
}

pub fn active_broker_pid(broker_slot: &SharedBroker) -> Option<u32> {
    broker_slot
        .child
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|b| b.pid))
}

fn cleanup_allows(recover: bool, code: Option<u32>) -> bool {
    code == Some(0) || (recover && code == Some(28))
}

// The Guardian and worker each enforce idle, in the same transaction as
// shutdown. No check-then-stop race or reliance on a stale UI snapshot.
pub fn prepare_recovery(slot: SharedBroker) -> Result<(), String> {
    let mut guard = slot.child.lock().map_err(|_| "Broker mutex poisoned".to_owned())?;
    if let Some(b) = guard.as_mut() { b.shutdown_for(true)?; }
    guard.take();
    Ok(())
}

#[test]
fn recovery_only_accepts_known_cleanup_exit() {
    for code in [None, Some(0), Some(1), Some(28), Some(29)] {
        assert_eq!(cleanup_allows(false,code), code == Some(0));
        assert_eq!(cleanup_allows(true,code), matches!(code,Some(0 | 28)));
    }
}

pub fn shutdown_shared_broker(broker_slot: SharedBroker) -> Result<(), String> {
    let mut guard = broker_slot.child.lock().map_err(|_| "Broker mutex poisoned".to_owned())?;
    if let Some(b) = guard.as_mut() { b.shutdown()?; }
    guard.take();
    Ok(())
}

#[test]
fn dns_trace_is_an_opt_in_envelope_hint_not_a_control_field() {
    let payload = json!({"op": "status"});
    for level in crate::model::LogLevel::ALL {
        let body = portable_frame("control", &payload, level == crate::model::LogLevel::Trace).unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["payload"], payload);
        assert_eq!(v["dns_trace"] == true, level.label() == "Trace");
    }
    let room = 4096 - portable_frame("install", &json!(""), false).unwrap().len();
    assert_eq!(portable_frame("install", &json!("x".repeat(room)), true).unwrap().len(), 4096);
    assert!(portable_frame("install", &json!("x".repeat(room + 1)), true).is_err());
}

#[test]
fn reload_settings_round_trip_without_storing_manual_commands() {
    let dir = std::env::temp_dir().join(format!("interconn-refresh-{}", random_hex_32()));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("test.exe");
    let mut draft = DraftSettings::default();
    draft.refresh_route = "current_then_direct".into();
    draft.refresh_retry_secs = 25;
    draft.refresh_interval_secs = 0;
    draft.refresh_after_cached_start = true;
    save_draft(&exe, &draft).unwrap();
    let read = load_draft(&exe);
    assert_eq!(read.refresh_route, "current_then_direct");
    assert_eq!(read.refresh_retry_secs, 25);
    assert_eq!(read.refresh_interval_secs, 0);
    assert!(read.refresh_after_cached_start);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn new_drafts_use_current_but_legacy_drafts_keep_uplink() {
    let dir = std::env::temp_dir().join(format!("interconn-old-refresh-{}", random_hex_32()));
    let exe = dir.join("test.exe");
    let fresh = load_draft(&exe);
    assert_eq!(fresh.refresh_route, "current");
    assert!(fresh.refresh_after_cached_start);
    let path = data_file(&exe, "draft.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, br#"{"refresh_interval_secs":0}"#).unwrap();
    let legacy = load_draft(&exe);
    assert_eq!(legacy.refresh_route, "uplink");
    assert!(!legacy.refresh_after_cached_start);
    assert_eq!(legacy.refresh_interval_secs, 0);
    assert_eq!(legacy.refresh_retry_secs, 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn startup_and_broker_share_conflict_page() {
    assert!(is_runtime_lock_error(
        "[portable-stage:runtime-lock] access denied"
    ));
    assert!(is_runtime_lock_error("[ExitCode 25] runtime"));
    assert!(!is_runtime_lock_error(
        "[portable-stage:recovery-required] receipt damaged"
    ));
}
