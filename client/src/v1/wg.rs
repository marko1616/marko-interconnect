//! A portable lease or a dedicated legacy service. Both drive wireguard-go
//! over an inherited JSONL pipe; reconfiguration keeps the current adapter.
use super::{
    forward::Running,
    refresh::{self, CoreLink, Outcome, RefreshControl, RefreshRoute},
    Source, WireGuard,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{ChildStdin, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

/// Neutral interface spec handed to the helper. Holds the private key: never
/// logged, never written to disk, compared only for change detection.
#[derive(PartialEq)]
pub(super) struct WgSpec(Value);

impl std::fmt::Debug for WgSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WgSpec(redacted)")
    }
}

fn key(v: &Value, what: &str) -> Result<String, String> {
    let s = v.as_str().ok_or_else(|| format!("WireGuard {what} missing"))?;
    match STANDARD.decode(s) {
        Ok(bytes) if bytes.len() == 32 => Ok(s.to_owned()),
        _ => Err(format!("WireGuard {what} is not a 32-byte base64 key")),
    }
}

fn prefixes(v: &Value, what: &str) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or_else(|| format!("WireGuard {what} missing"))?
        .iter()
        .map(|p| {
            let s = p.as_str().ok_or_else(|| format!("invalid WireGuard {what}"))?;
            let (ip, bits) = s.split_once('/').ok_or_else(|| format!("WireGuard {what} {s} needs a prefix length"))?;
            let ip: std::net::IpAddr = ip.parse().map_err(|_| format!("invalid WireGuard {what} {s}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            match bits.parse::<u8>() {
                Ok(b) if b <= max => Ok(s.to_owned()),
                _ => Err(format!("invalid WireGuard {what} {s}")),
            }
        })
        .collect()
}

impl WgSpec {
    /// Translates the standalone sing-box WireGuard projection (already shape-
    /// checked by `WireGuard::parse`) into the helper's interface spec.
    pub(super) fn from_projection(config: &Value) -> Result<Self, String> {
        let ep = config["endpoints"]
            .as_array()
            .and_then(|a| a.first())
            .filter(|e| e["type"] == "wireguard")
            .ok_or("WireGuard endpoint missing")?;
        let mut peers = Vec::new();
        for (i, p) in ep["peers"].as_array().ok_or("WireGuard peers missing")?.iter().enumerate() {
            let mut peer = json!({
                "public_key": key(&p["public_key"], &format!("peer {i} public key"))?,
                "host": p["address"].as_str().filter(|h| !h.is_empty()).ok_or(format!("WireGuard peer {i} address missing"))?,
                "port": p["port"].as_u64().filter(|&n| (1..=65535).contains(&n)).ok_or(format!("WireGuard peer {i} port missing"))?,
                "allowed_ips": prefixes(&p["allowed_ips"], "allowed IPs")?,
                "keepalive": p["persistent_keepalive_interval"].as_u64().unwrap_or(0).min(65535),
            });
            if !p["pre_shared_key"].is_null() {
                peer["preshared_key"] = json!(key(&p["pre_shared_key"], &format!("peer {i} pre-shared key"))?);
            }
            peers.push(peer);
        }
        let (server_tag, strategy) = match &ep["domain_resolver"] {
            Value::String(tag) => (Some(tag.as_str()), ""),
            Value::Object(o) => (o.get("server").and_then(Value::as_str), o.get("strategy").and_then(Value::as_str).unwrap_or("")),
            _ => (None, ""),
        };
        let resolver = match server_tag {
            None => json!({"server": "", "path": "", "strategy": strategy}),
            Some(tag) => {
                let server = config["dns"]["servers"]
                    .as_array()
                    .and_then(|s| s.iter().find(|d| d["tag"] == tag))
                    .ok_or_else(|| format!("WireGuard resolver '{tag}' not found"))?;
                if server["type"] != "https" {
                    return Err(format!("WireGuard resolver '{tag}' must be DNS-over-HTTPS"));
                }
                let address = server["server"].as_str().unwrap_or_default();
                address
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("WireGuard resolver '{tag}' must use a numeric server address"))?;
                json!({"server": address, "path": server["path"].as_str().unwrap_or("/dns-query"), "strategy": strategy})
            }
        };
        let name = ep["name"].as_str().ok_or("WireGuard interface name missing")?;
        Ok(Self(json!({
            "interface": {
                "name": name,
                "addresses": prefixes(&ep["address"], "interface address")?,
                "mtu": ep["mtu"].as_u64().unwrap_or(0),
                "private_key": key(&ep["private_key"], "private key")?,
            },
            "peers": peers,
            "resolver": resolver,
        })))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Uplink {
    pub index: u32,
    pub ipv4: bool,
    pub ipv6: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct WgResult {
    pub luid: u64,
    pub if_index: u32,
    pub changed: bool,
    #[serde(default)]
    pub pending_peers: Vec<String>,
}

/// One live helper process and its control pipe.
pub(super) struct Transport {
    failed: bool,
    label: &'static str,
    child: Running,
    stdin: ChildStdin,
    replies: mpsc::Receiver<String>,
}

const CALL_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) enum WgEngine {
    Dedicated(Transport),
    Shared(super::network::Lease<super::network::WireGuard>),
}

impl WgEngine {
    pub(super) fn start(
        helper: &Path,
        spec: &WgSpec,
        uplink: Uplink,
        secrets: Vec<String>,
    ) -> Result<(Self, WgResult), String> {
        let mut cmd = Command::new(helper);
        cmd.arg("--wg");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        Self::start_command(cmd, spec, uplink, secrets)
    }

    pub(super) fn start_command(
        cmd: Command,
        spec: &WgSpec,
        uplink: Uplink,
        secrets: Vec<String>,
    ) -> Result<(Self, WgResult), String> {
        let mut io = Transport::spawn(cmd, secrets, "wg")?;
        let reply = io.call(
            &json!({"op":"init","spec":spec.0,"uplink":uplink}),
            CALL_TIMEOUT,
        )?;
        Ok((Self::Dedicated(io), result(reply)?))
    }

    pub(super) fn reconfigure(
        &mut self,
        spec: &WgSpec,
        uplink: Uplink,
    ) -> Result<WgResult, String> {
        let reply = match self {
            Self::Dedicated(io) => io.call(
                &json!({"op":"reconfigure","spec":spec.0,"uplink":uplink}),
                CALL_TIMEOUT,
            )?,
            Self::Shared(lease) => lease.reconfigure(&spec.0, uplink)?,
        };
        result(reply)
    }
    pub(super) fn pid(&self) -> u32 {
        match self {
            Self::Dedicated(io) => io.pid(),
            Self::Shared(lease) => lease.pid(),
        }
    }
    pub(super) fn exited(&mut self) -> bool {
        match self {
            Self::Dedicated(io) => io.exited(),
            Self::Shared(lease) => lease.exited(),
        }
    }
    #[cfg(all(test, unix))]
    fn status(&mut self) -> Result<Value, String> {
        let Self::Dedicated(io) = self else {
            return Err("not a dedicated helper".into());
        };
        Ok(io.call(&json!({"op":"status"}), Duration::from_secs(10))?["status"].clone())
    }
}

fn result(reply: Value) -> Result<WgResult, String> {
    serde_json::from_value(reply["result"].clone())
        .map_err(|_| "WireGuard engine result missing".to_owned())
}

pub(super) fn launch_shared(
    network: &Arc<super::network::Network>,
    helper: &Path,
    config: &Value,
    uplink: Uplink,
) -> Result<(WgEngine, WgSpec, WgResult), String> {
    let spec = WgSpec::from_projection(config)?;
    let (lease, reply) =
        network.wireguard(helper, &spec.0, uplink, super::diagnostics::secrets(config))?;
    Ok((WgEngine::Shared(lease), spec, result(reply)?))
}

impl Transport {
    pub(super) fn spawn(
        mut cmd: Command,
        secrets: Vec<String>,
        role: &'static str,
    ) -> Result<Self, String> {
        let label = if role == "network" {
            "Shared network helper"
        } else {
            "WireGuard engine"
        };
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{label} unavailable: {e}"))?;
        let stdin = child.stdin.take().ok_or("network helper has no stdin")?;
        let stdout = child.stdout.take().ok_or("network helper has no stdout")?;
        let (tx, replies) = mpsc::channel();
        std::thread::Builder::new()
            .name("network-helper-replies".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { return };
                    if tx.send(line).is_err() {
                        return;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            child: Running::new(child, secrets, role),
            stdin,
            replies,
            failed: false,
            label,
        })
    }

    pub(super) fn call(&mut self, request: &Value, timeout: Duration) -> Result<Value, String> {
        if self.failed {
            return Err("network control channel lost".into());
        }
        // Never consume a late reply as evidence for a different request.
        self.failed = true;
        let label = self.label;
        if let Some(diag) = &self.child.1 {
            diag.protect(request);
        }
        let mut line = serde_json::to_vec(request).map_err(|e| e.to_string())?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .and_then(|_| self.stdin.flush())
            .map_err(|_| format!("{label} stopped accepting commands"))?;
        let reply = self
            .replies
            .recv_timeout(timeout)
            .map_err(|e| format!("{label} did not answer: {e}"))?;
        let reply: Value =
            serde_json::from_str(&reply).map_err(|_| format!("{label} sent an invalid reply"))?;
        let ok = reply["ok"]
            .as_bool()
            .ok_or_else(|| format!("{label} did not confirm the command"))?;
        self.failed = reply["fatal"] == true;
        if !ok || self.failed {
            let msg = format!(
                "{label}: {}",
                reply["error"].as_str().unwrap_or("unknown error")
            );
            return Err(match &self.child.1 {
                Some(d) => d.filtered(msg),
                None => msg,
            });
        }
        Ok(reply)
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.0.id()
    }

    pub(super) fn exited(&mut self) -> bool {
        self.failed || !matches!(self.child.0.try_wait(), Ok(None))
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        // Graceful close removes the adapter; `Running` kills the process if it hangs.
        if self.exited() {
            return;
        }
        if let Err(reason) = self.call(&json!({"op": "close"}), Duration::from_secs(10)) {
            super::diagnostics::event("WARN", "network", "close.failed", reason);
        }
        // Even a negative reply may precede WintunCloseAdapter. Give the
        // helper time to return rather than immediately terminating it.
        let until = Instant::now() + Duration::from_secs(5);
        while matches!(self.child.0.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub(super) type FamiliesCheck = Box<dyn Fn(&Value) -> Result<(), String> + Send>;
pub(super) type ReceiptBuilder = Box<dyn Fn(&Value) -> Result<Vec<u8>, String> + Send>;
pub(super) type ReceiptPublisher = Box<dyn Fn(Vec<u8>) + Send>;

/// Requests from the owner of a running WireGuard supervisor.
pub(super) enum WgCommand {
    /// The uplink moved: verify address families, re-pin outer UDP in place and update the receipt.
    Rebind {
        uplink: Uplink,
        families: FamiliesCheck,
        receipt: ReceiptBuilder,
        monitor: Option<Box<dyn std::any::Any + Send>>,
        reply: mpsc::Sender<Result<(), String>>,
    },
}

/// Keeps one engine aligned with the publisher's WireGuard projection.
pub(super) struct WgSupervisor {
    pub cache: Option<refresh::WgCache>,
    pub engine: WgEngine,
    pub spec: WgSpec,
    pub config: Value,
    pub uplink: Uplink,
    pub source: Source,
    pub control: Arc<RefreshControl>,
    pub link: CoreLink,
    pub families: FamiliesCheck,
    pub receipt: ReceiptBuilder,
    pub publish_receipt: ReceiptPublisher,
    pub monitor: Option<Box<dyn std::any::Any + Send>>,
}

impl WgSupervisor {
    /// Runs until `stop`; `tick` is polled every iteration (e.g. a status pipe).
    pub(super) fn run(
        mut self,
        stop: &AtomicBool,
        commands: &mpsc::Receiver<WgCommand>,
        mut tick: impl FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut last_check = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            if self.engine.exited() {
                return Err("WireGuard engine exited".into());
            }
            tick()?;
            match commands.try_recv() {
                Ok(WgCommand::Rebind {
                    uplink,
                    families,
                    receipt,
                    monitor,
                    reply,
                }) => {
                    let result = self.rebind(uplink, families, receipt, monitor);
                    let _ = reply.send(result);
                }
                Err(mpsc::TryRecvError::Disconnected) | Err(mpsc::TryRecvError::Empty) => (),
            }
            let Some(trigger) = self.control.wait_slice(Duration::from_millis(100), stop) else { break };
            if trigger != refresh::Trigger::Timer
                || self
                    .control
                    .interval()
                    .is_some_and(|period| last_check.elapsed() >= period)
            {
                self.refresh(trigger);
                last_check = Instant::now();
            }
        }
        Ok(())
    }

    fn rebind(
        &mut self,
        uplink: Uplink,
        families: FamiliesCheck,
        receipt: ReceiptBuilder,
        monitor: Option<Box<dyn std::any::Any + Send>>,
    ) -> Result<(), String> {
        families(&self.config)?;
        let bytes = receipt(&self.config)?;
        self.engine.reconfigure(&self.spec, uplink)?;
        self.uplink = uplink;
        self.families = families;
        self.receipt = receipt;
        self.monitor = monitor;
        (self.publish_receipt)(bytes);
        super::diagnostics::event("INFO", "wg", "uplink.rebound", format!("outer UDP re-pinned to ifIndex {} in place", uplink.index));
        Ok(())
    }

    fn refresh(&mut self, trigger: refresh::Trigger) {
        self.control.begin("wg", trigger);
        let route = trigger.route(self.control.route());
        let source = match refresh::source_for(&self.source, route, &self.link) {
            Ok(s) => s,
            // Without a running Forward there is no TUN to bypass; the OS route is the uplink path.
            Err(e) if route == RefreshRoute::Uplink && trigger != refresh::Trigger::Direct && self.link.read().is_ok_and(|l| l.is_none()) => {
                super::diagnostics::event("DEBUG", "wg", "refresh.system_fallback",
                    format!("requested=uplink effective=system reason={e}"));
                self.source.duplicate()
            }
            Err(e) => return self.control.record(Outcome::Failed, None, e),
        };
        let config = match source.wireguard_detail() {
            Ok(WireGuard::Configured(c)) => c.config().clone(),
            Ok(WireGuard::NotConfigured) => {
                if let Some(cache) = &self.cache {
                    cache.save(None);
                }
                return self.control.record(
                    Outcome::RestartRequired,
                    None,
                    "WireGuard is no longer configured for this device; stop WireGuard to release its private routes",
                )
            }
            Err(e) => return self.control.record(Outcome::Failed, None, e),
        };
        let applied = (|| {
            (self.families)(&config)?;
            let spec = WgSpec::from_projection(&config)?;
            if spec == self.spec {
                return Ok(None);
            }
            let bytes = (self.receipt)(&config)?;
            let result = self.engine.reconfigure(&spec, self.uplink)?;
            self.spec = spec;
            self.config = config;
            (self.publish_receipt)(bytes);
            Ok::<_, String>(Some(result))
        })();
        if matches!(applied, Ok(Some(_))) {
            if let Some(cache) = &self.cache {
                cache.save(Some(&self.config));
            }
        }
        match applied {
            Ok(None) => self.control.record(Outcome::Unchanged, None, "WireGuard projection unchanged"),
            Ok(Some(r)) => self.control.record(
                Outcome::Applied,
                Some(&revision(&self.config)),
                format!(
                    "applied in place on ifIndex {} (luid={}, changed={}, pending peers: {})",
                    r.if_index,
                    r.luid,
                    r.changed,
                    r.pending_peers.len()
                ),
            ),
            Err(e) => self.control.record(Outcome::Failed, None, e),
        }
    }
}

/// Non-secret fingerprint of a WireGuard projection.
pub(super) fn revision(config: &Value) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let mut out = String::with_capacity(12);
    for b in &Sha256::digest(serde_json::to_vec(config).unwrap_or_default())[..6] {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Initial engine for the dedicated service.
pub(super) fn launch(helper: &Path, config: &Value, uplink: Uplink) -> Result<(WgEngine, WgSpec, WgResult), String> {
    let spec = WgSpec::from_projection(config)?;
    let (engine, result) = WgEngine::start(helper, &spec, uplink, super::diagnostics::secrets(config))?;
    Ok((engine, spec, result))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn b64(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn projection() -> Value {
        json!({
            "dns": {"servers": [{"type": "https", "tag": "bootstrap", "server": "223.5.5.5", "detour": "direct"}]},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "endpoints": [{
                "type": "wireguard", "tag": "net-overlay", "system": true, "name": "wg0",
                "address": ["10.77.0.3/24"], "private_key": b64(1), "mtu": 1280,
                "domain_resolver": {"server": "bootstrap", "strategy": "ipv6_only"},
                "peers": [{"address": "gw.example", "port": 51820, "public_key": b64(2),
                           "allowed_ips": ["10.77.0.0/24"], "persistent_keepalive_interval": 25}]
            }]
        })
    }

    #[test]
    fn projection_translates_to_helper_spec_without_leaking_keys() {
        let spec = WgSpec::from_projection(&projection()).unwrap();
        assert_eq!(spec.0["interface"]["addresses"][0], "10.77.0.3/24");
        assert_eq!(spec.0["resolver"], json!({"server": "223.5.5.5", "path": "/dns-query", "strategy": "ipv6_only"}));
        assert_eq!(spec.0["peers"][0]["host"], "gw.example");
        assert_eq!(spec.0["peers"][0]["keepalive"], 25);
        assert!(!format!("{spec:?}").contains(&b64(1)));
        for (pointer, bad) in [
            ("/endpoints/0/private_key", json!("c2hvcnQ=")),
            ("/endpoints/0/peers/0/port", json!(0)),
            ("/endpoints/0/address", json!(["10.77.0.3"])),
            ("/dns/servers/0/server", json!("dns.alidns.com")),
            ("/dns/servers/0/type", json!("udp")),
        ] {
            let mut p = projection();
            *p.pointer_mut(pointer).unwrap() = bad;
            assert!(WgSpec::from_projection(&p).is_err(), "{pointer}");
        }
        let mut changed = projection();
        changed["endpoints"][0]["peers"][0]["allowed_ips"] = json!(["10.77.0.0/24", "10.88.0.0/16"]);
        assert!(WgSpec::from_projection(&changed).unwrap() != spec);
        assert!(WgSpec::from_projection(&projection()).unwrap() == spec);
    }

    /// A stand-in helper: answers init/reconfigure/status/close like the Go engine.
    fn fake_helper(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    const ECHO: &str = r#"while IFS= read -r line; do
      case "$line" in
        *'"op":"close"'*) echo '{"ok":true}'; exit 0;;
        *'"op":"status"'*) echo '{"ok":true,"status":{"if_index":42,"peers":[]}}';;
        *'"op":"init"'*|*'"op":"reconfigure"'*) echo '{"ok":true,"result":{"luid":1,"if_index":42,"changed":true}}';;
        *) echo '{"ok":false,"error":"bad op"}';;
      esac
    done"#;

    #[test]
    fn engine_speaks_the_jsonl_protocol_and_closes_gracefully() {
        let spec = WgSpec::from_projection(&projection()).unwrap();
        let up = Uplink { index: 7, ipv4: true, ipv6: true };
        let (mut engine, result) = WgEngine::start_command(fake_helper(ECHO), &spec, up, vec![]).unwrap();
        assert_eq!((result.if_index, result.changed), (42, true));
        assert!(engine.reconfigure(&spec, Uplink { index: 9, ..up }).is_ok());
        assert_eq!(engine.status().unwrap()["if_index"], 42);
        assert!(!engine.exited());
        drop(engine);
    }

    #[test]
    fn engine_errors_surface_with_the_helper_reason() {
        let spec = WgSpec::from_projection(&projection()).unwrap();
        let up = Uplink { index: 7, ipv4: true, ipv6: false };
        let err = WgEngine::start_command(
            fake_helper(r#"read -r line; echo '{"ok":false,"error":"create wg0: access denied"}'"#),
            &spec,
            up,
            vec![],
        )
        .err()
        .unwrap();
        assert!(err.contains("access denied"), "{err}");
        let err = WgEngine::start_command(fake_helper("exit 3"), &spec, up, vec![]).err().unwrap();
        assert!(err.contains("stopped accepting") || err.contains("did not answer"), "{err}");
    }

    struct StaticWgTransport(std::sync::Mutex<Result<Vec<u8>, &'static str>>);
    impl super::super::transport::Transport for StaticWgTransport {
        fn get(
            &self,
            _url: &url::Url,
            _bearer: &str,
            _limit: u64,
        ) -> Result<Vec<u8>, super::super::transport::FetchError> {
            self.0.lock().unwrap().clone().map_err(Into::into)
        }
    }

    #[test]
    fn supervisor_rebinds_and_refreshes_in_place_without_dropping_engine() {
        let initial = projection();
        let spec = WgSpec::from_projection(&initial).unwrap();
        let up = Uplink { index: 7, ipv4: true, ipv6: true };
        let (engine, _) = WgEngine::start_command(fake_helper(ECHO), &spec, up, vec![]).unwrap();
        let transport = Arc::new(StaticWgTransport(std::sync::Mutex::new(Ok(
            serde_json::to_vec(&json!({"configured": true, "sing_box_config": &initial})).unwrap(),
        ))));
        let source = Source::new("https://publisher.invalid", "tok".into())
            .unwrap()
            .via(transport.clone());
        let control = RefreshControl::new(
            RefreshRoute::System,
            refresh::DEFAULT_PERIOD_SECS,
            Some(revision(&initial)),
        );
        let published = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let pub_clone = Arc::clone(&published);
        let mut sup = WgSupervisor {
            cache: None,
            engine,
            spec,
            config: initial.clone(),
            uplink: up,
            source,
            control: Arc::clone(&control),
            link: refresh::core_link(),
            families: Box::new(|_| Ok(())),
            receipt: Box::new(|_| Ok(b"r-initial".to_vec())),
            publish_receipt: Box::new(move |b| pub_clone.lock().unwrap().push(b)),
            monitor: None,
        };

        // 1. Unchanged projection leaves spec and receipts untouched.
        sup.refresh(refresh::Trigger::Manual);
        assert_eq!(control.snapshot().unwrap().outcome, Outcome::Unchanged);
        assert!(published.lock().unwrap().is_empty());

        // 2. Rebind rejects incompatible families before touching engine or receipt.
        let err = sup
            .rebind(
                Uplink { index: 9, ipv4: true, ipv6: false },
                Box::new(|_| Err("ipv6_only incompatible".into())),
                Box::new(|_| Ok(b"r-bad".to_vec())),
                None,
            )
            .unwrap_err();
        assert!(err.contains("ipv6_only"));
        assert_eq!(sup.uplink.index, 7);
        assert!(published.lock().unwrap().is_empty());

        // 3. Valid Rebind updates uplink, families, and receipt in place.
        sup.rebind(
            Uplink { index: 11, ipv4: true, ipv6: true },
            Box::new(|_| Ok(())),
            Box::new(|_| Ok(b"r-rebound".to_vec())),
            None,
        )
        .unwrap();
        assert_eq!(sup.uplink.index, 11);
        assert_eq!(published.lock().unwrap().as_slice(), &[b"r-rebound".to_vec()]);

        // 4. Changed peer projection applies in place without restarting engine.
        let mut updated = initial.clone();
        updated["endpoints"][0]["peers"][0]["allowed_ips"] = json!(["10.77.0.0/24", "10.88.0.0/16"]);
        *transport.0.lock().unwrap() = Ok(
            serde_json::to_vec(&json!({"configured": true, "sing_box_config": &updated})).unwrap(),
        );
        sup.refresh(refresh::Trigger::Manual);
        let snap = control.snapshot().unwrap();
        assert_eq!(snap.outcome, Outcome::Applied);
        assert_eq!(snap.revision, revision(&updated));
        assert_eq!(published.lock().unwrap().len(), 2);

        // 5. Publisher removing WG records RestartRequired while preserving live spec.
        *transport.0.lock().unwrap() = Ok(br#"{"configured":false}"#.to_vec());
        sup.refresh(refresh::Trigger::Manual);
        assert_eq!(control.snapshot().unwrap().outcome, Outcome::RestartRequired);

        // 6. Transient fetch failure records Failed without mutating live spec.
        *transport.0.lock().unwrap() = Err("network down".into());
        sup.refresh(refresh::Trigger::Manual);
        assert_eq!(control.snapshot().unwrap().outcome, Outcome::Failed);
        assert_eq!(sup.config, updated);
    }
}
