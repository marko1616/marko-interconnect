//! The GUI authenticates this process. Only the worker in the disposable Job
//! sees business requests. Never replay a GUI request on transport failure.
use super::super::super::supervision::{Budget, Change, Intent, ParkedProxy, Phase};
use super::super::super::PortableBrokerStage as Stage;
use super::*;
use marko_windows_selector_pipe::{system::KillOnCloseJob, ProcessWatch};
use std::process::{Child, ChildStdin};

struct Worker {
    nonce: String,
    adapter: String,
    job: Option<KillOnCloseJob>,
    child: Child,
    tx: ChildStdin,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl Worker {
    fn start(sid: &str, parent: u32) -> Result<Self, String> {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(error)?;
        let nonce = format!("{:032x}", u128::from_be_bytes(random));
        let mut child = Command::new(std::env::current_exe().map_err(error)?)
            .args(["--portable-worker", &nonce, sid, &parent.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| Stage::Job.format_error(e))?;
        let job = KillOnCloseJob::attach_worker(&child).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            Stage::Job.format_error(e)
        })?;
        let mut tx = child.stdin.take().ok_or("missing worker stdin")?;
        let mut output = child.stdout.take().ok_or("missing worker stdout")?;
        let (publish, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("guardian-replies".into())
            .spawn(move || {
                while let Ok(data) = receive(&mut output, 4 * 1024 * 1024) {
                    if publish.send(data).is_err() {
                        break;
                    }
                }
            })
            .map_err(error)?;
        send(&mut tx, nonce.as_bytes()).map_err(|e| Stage::Job.format_error(e))?;
        let mut w = Self {
            adapter: String::new(),
            nonce,
            job: Some(job),
            child,
            tx,
            rx,
        };
        if let Ok(name) = w.rx.recv_timeout(Duration::from_secs(30)) {
            w.adapter = String::from_utf8(name).map_err(|_| "Invalid worker identity")?;
            if !super::super::super::is_owned_capture_adapter_name(&w.adapter) {
                return Err("Worker admission failed".into());
            }
        } else {
            for _ in 0..20 {
                if w.child.try_wait().map_err(error)?.is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let code = w
                .child
                .try_wait()
                .map_err(error)?
                .and_then(|s| s.code())
                .unwrap_or(1);
            let detail = format!(
                "Broker startup failed [ExitCode {}]; see data/logs/guardian.jsonl",
                code as u32
            );
            return Err(Stage::from_code(code).map_or(detail.clone(), |s| s.format_error(detail)));
        }
        Ok(w)
    }

    fn request(&mut self, raw: &[u8], watch: &ProcessWatch) -> Result<Value, String> {
        send(&mut self.tx, raw).map_err(error)?;
        let start = Instant::now();
        loop {
            match self.rx.recv_timeout(Duration::from_millis(100)) {
                Ok(bytes) => {
                    return super::super::super::json_boundary::object(&bytes, "worker reply")
                }
                Err(mpsc::RecvTimeoutError::Timeout)
                    if watch.alive() && start.elapsed() < Duration::from_secs(295) =>
                {
                    if self.child.try_wait().map_err(error)?.is_some() {
                        return Err("Broker exited during request".into());
                    }
                    continue;
                }
                Err(e) => return Err(format!("Broker PID {}: {e}", self.child.id())),
            }
        }
    }

    /// Rotate *before* sending the GUI command. Never replay caller input.
    /// The old pinned receipt is reconciled before admitting a fresh adapter.
    fn renew_parked(
        &mut self,
        intent: &mut Intent,
        sid: &str,
        parent: u32,
        watch: &ProcessWatch,
        user: &UserFiles,
        cached_only: bool,
    ) -> Result<(), String> {
        if !intent.roles.proxy_only() {
            return Err("Adapter handoff requires a confirmed proxy-only session".into());
        }
        let mut resume = intent.restore().ok_or("Missing proxy session")?;
        if cached_only {
            resume["cached_proxy"] = json!(true);
        }
        record(user, "adapter.renew", json!({"pid":self.child.id()}));
        let stopped = self.request(br#"{"action":"shutdown"}"#, watch)?;
        if stopped["reply"]["ok"] != true {
            return Err("Could not release the previous adapter owner".into());
        }
        self.wait_exit();
        self.reclaim(user)?;
        if !watch.alive() {
            return Err("GUI closed during adapter handoff".into());
        }
        *self = Self::start(sid, parent)?;
        let restored = self.request(resume.to_string().as_bytes(), watch)?;
        intent.accept_restore(&restored)
    }

    fn wait_exit(&mut self) {
        let start = Instant::now();
        while matches!(self.child.try_wait(), Ok(None)) && start.elapsed() < Duration::from_secs(3)
        {
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn reclaim(&mut self, user: &UserFiles) -> Result<(), String> {
        // A failed handoff can reach the closing path with no Job left.
        let Some(job) = self.job.take() else { return Ok(()) };
        job.reap().map_err(|e| Stage::Job.format_error(e))?;
        let code = self.child.wait().map_err(error)?.code().unwrap_or(1) as u32;
        record(
            user,
            "job.empty",
            json!({"pid":self.child.id(),"exit_code":code}),
        );
        reconcile_dead(&self.nonce, &self.adapter, user)
            .map_err(|e| Stage::RecoveryRequired.format_error(e))
    }
}

pub(super) fn record(user: &UserFiles, event: &str, detail: Value) {
    let Ok(root) = home() else { return };
    let result = user.run(|| {
        let dir = root.join("data/logs");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("guardian.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 2 * 1024 * 1024) {
            std::fs::rename(&path, dir.join("guardian.previous.jsonl"))?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        writeln!(
            f,
            "{}",
            json!({"timestamp_ms":ms,"pid":std::process::id(),"event":event,"detail":detail})
        )
    });
    if let Err(e) = result {
        eprintln!("Guardian log unavailable: {e}");
    }
}

pub(in super::super) fn guardian(
    nonce: &str,
    sid: &str,
    parent: u32,
    manifest: &str,
) -> Result<(), String> {
    let user = UserFiles::from_parent(parent).map_err(|e| Stage::ParentWatch.format_error(e))?;
    record(&user, "guardian.start", json!({"parent":parent}));
    let result = supervise(nonce, sid, parent, manifest, &user);
    if let Err(e) = &result {
        record(&user, "guardian.error", json!(e));
    }
    result
}

fn supervise(
    nonce: &str,
    sid: &str,
    parent: u32,
    manifest: &str,
    user: &UserFiles,
) -> Result<(), String> {
    if marko_windows_selector_pipe::system::current_user_sid().map_err(error)? != sid {
        return Err(Stage::SidMismatch.format_error("Guardian must run as the GUI user"));
    }
    let watch = ProcessWatch::open(parent).map_err(|e| Stage::ParentWatch.format_error(e))?;
    let _payload = verify_payload(manifest).map_err(|e| Stage::PayloadVerify.format_error(e))?;
    let _session = session_lock(user)?;
    let mut pipe = marko_windows_selector_pipe::Pipe::portable_detailed(sid, nonce, false)
        .map_err(|e| Stage::PipeCreate.format_error(e))?;
    let mut worker = Worker::start(sid, parent)?;
    record(user, "broker.ready", json!({"pid":worker.child.id()}));
    let mut intent = Intent::default();
    let mut phase = Phase::Serving;
    let mut budget = Budget::default();
    let mut last_check = Instant::now();
    let mut recovered = None;
    let mut parked: Option<ParkedProxy> = None;
    // Each generation owns a distinct channel. Dropping an interrupted worker
    // drops its receiver, so even an already queued reply cannot commit later.
    loop {
        if !watch.alive() {
            return worker.reclaim(user);
        }
        if phase == Phase::Serving {
            if worker.child.try_wait().map_err(error)?.is_some() {
                phase = Phase::Replacing(Change::TransportLost);
            } else if intent.roles.active() && last_check.elapsed() >= Duration::from_millis(500) {
                // Do not depend on status polls from a visible GUI. Never
                // interleave this request with a restore or a user request.
                last_check = Instant::now();
                phase = worker
                    .request(br#"{"action":"health"}"#, &watch)
                    .and_then(|v| {
                        parked = intent.parked_proxy(&v);
                        intent.observe(&v)
                    })
                    .unwrap_or(Phase::Replacing(Change::TransportLost));
            }
        }
        if let Phase::Restoring(start) = phase {
            let result = match worker.rx.try_recv() {
                Ok(bytes) => Some(
                    super::super::super::json_boundary::object(&bytes, "recovery reply").and_then(
                        |v| {
                            intent.accept_restore(&v)?;
                            Ok(v)
                        },
                    ),
                ),
                Err(mpsc::TryRecvError::Empty)
                    if start.elapsed() < Duration::from_secs(295)
                        && worker.child.try_wait().map_err(error)?.is_none() =>
                {
                    None
                }
                _ => Some(Err("Replacement worker exited or timed out".into())),
            };
            match result {
                Some(Ok(v)) => {
                    recovered = Some(v["reply"]["storage"].clone());
                    phase = Phase::Serving;
                    record(
                        user,
                        "restore.ready",
                        json!({"pid":worker.child.id(),"roles":intent.roles}),
                    );
                }
                Some(Err(reason)) => {
                    record(user, "restore.failed", json!({"pid":worker.child.id()}));
                    worker.reclaim(user)?;
                    return Err(Stage::RecoveryRequired.format_error(format!(
                        "Automatic recovery failed: {reason}. Check the uplink and use Recover."
                    )));
                }
                None => (),
            }
        } else if let Phase::Replacing(reason) = phase {
            parked = None;
            recovered = None;
            record(
                user,
                "broker.retiring",
                json!({"pid":worker.child.id(),"roles":intent.roles,"reason":format!("{reason:?}")}),
            );
            if matches!(reason, Change::Detached | Change::RoleLost) {
                // Drain a responsive generation; a broken pipe or an
                // interrupted restore must never receive another command.
                if worker.request(br#"{"action":"shutdown"}"#, &watch).is_ok() {
                    worker.wait_exit();
                }
            }
            worker.reclaim(user)?;
            if !budget.allow(reason, Instant::now()) {
                return Err(Stage::RecoveryRequired.format_error(
                    "Repeated runtime failure. Automatic recovery paused; check Logs before restarting."));
            }
            if !watch.alive() {
                return Ok(());
            }
            worker = Worker::start(sid, parent)?;
            phase = Phase::Serving;
            if let Some(request) = intent.restore() {
                record(user, "restore.begin", json!(intent.roles));
                if let Err(e) = send(&mut worker.tx, request.to_string().as_bytes()) {
                    worker.reclaim(user)?;
                    return Err(Stage::RecoveryRequired.format_error(e));
                }
                phase = Phase::Restoring(Instant::now());
            }
        }
        let poll = pipe.poll_detailed(|raw| {
            let request = match super::super::super::json_boundary::object(raw, "GUI request") {
                Ok(v) if !matches!(v["action"].as_str(), Some("resume-generation" | "health")) => v,
                _ => return br#"{"ok":false,"error":"Invalid GUI request"}"#.to_vec(),
            };
            let control = if request["action"] == "control" {
                match super::super::super::parse_request(request["payload"].to_string().as_bytes()) {
                    Ok(op) => Some(op),
                    Err(e) => return json!({"ok":false,"error":e}).to_string().into_bytes(),
                }
            } else { None };
            if matches!(phase, Phase::Restoring(_)) {
                return match intent.interrupt(&request) {
                    Ok(next) => {
                        phase = next;
                        br#"{"ok":true,"value":"Stop requested during recovery"}"#.to_vec()
                    }
                    Err(e) => json!({"ok":false,"error":e}).to_string().into_bytes(),
                };
            }
            if phase != Phase::Serving {
                return br#"{"ok":false,"error":"Runtime retiring. Check status."}"#.to_vec();
            }
            if request["action"] == "idle-shutdown" && intent.roles.active() {
                return br#"{"ok":false,"error":"Runtime active. Nothing was stopped. Choose Stop All first."}"#.to_vec();
            }
            if parked.is_some_and(|p| request["action"] == "install"
                || control.as_ref().is_some_and(|op| p.needs_fresh_owner(op))) {
                parked = None;
                let cached_only = matches!(control, Some(Request::StartCached | Request::Configure { start_mode: StartMode::Cached, .. }));
                if let Err(e) = worker.renew_parked(&mut intent, sid, parent, &watch, user, cached_only) {
                    phase = Phase::Closing;
                    return json!({"ok":false,"error":format!("Adapter handoff failed: {e}. The requested change was not sent. Check runtime status.")}).to_string().into_bytes();
                }
            }
            let before = intent.roles;
            intent.roles.before(&request);
            let mut v = match worker.request(raw, &watch) {
                Ok(v) => v,
                Err(e) => {
                    phase = if request["action"] == "shutdown" {Phase::Closing}
                        else {Phase::Replacing(Change::TransportLost)};
                    return json!({"ok":false,"error":format!("Broker interrupted: {e}. Check runtime status; request was not replayed.")}).to_string().into_bytes();
                }
            };
            phase = match intent.finish(before, &request, &v) {
                Ok(next) => next,
                Err(e) => {
                    phase = Phase::Replacing(Change::TransportLost);
                    intent = Intent::default();
                    return json!({"ok":false,"error":e}).to_string().into_bytes();
                }
            };
            let next_parked = intent.parked_proxy(&v);
            if parked.is_none() && next_parked.is_some() {
                record(user, "adapter.parked", json!({"pid":worker.child.id(),"proxy_preserved":true}));
            }
            parked = next_parked;
            if v["status"] == true && matches!(phase, Phase::Replacing(Change::RoleLost)) {
                return br#"{"ok":false,"error":"Network role lost. Restoring the confirmed session; traffic may bypass the proxy."}"#.to_vec();
            }
            if v["reply"]["ok"] == true {
                if matches!(request["action"].as_str(), Some("shutdown" | "idle-shutdown")) {
                    phase = Phase::Closing;
                }
                if phase == Phase::Serving && v["status"] == true {
                    if let Some(storage) = recovered.take() {
                        if v["reply"]["storage"].is_null() {
                            v["reply"]["storage"] = storage;
                        }
                        v["reply"]["value"]["auto_restored"] = json!(true);
                    }
                } else if v["status"] != true {
                    recovered = None;
                }
            }
            super::super::super::json_boundary::portable_reply(v["reply"].take(), v["status"] == true)
        });
        if let Err(e) = poll {
            worker.reclaim(user)?;
            return Err(Stage::PipePoll.format_error(e));
        }
        if phase == Phase::Closing {
            worker.wait_exit();
            return worker.reclaim(user);
        }
        thread::sleep(Duration::from_millis(20));
    }
}
