#[path = "installer.rs"]
mod installer;
#[path = "portable.rs"]
mod portable;
#[path = "transaction.rs"]
mod transaction;
use super::{contract::Installation, Credentials, Mode, Preferences, Request, VerifiedPreferences};
use crate::v1::{Source, WireGuard};
use super::StartMode;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use installer::{install, uninstall};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::windows::process::CommandExt;
use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
const MANAGER: &str = "MarkoManager";
const FORWARD: &str = "MarkoV1Forward";
const WG: &str = "MarkoV1WireGuard";
const CLIENT: &str = "marko-interconnect-dispatcher-client.exe";
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn root() -> Result<PathBuf, String> {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    if let Some(p) = ROOT.get() {
        return Ok(p.clone());
    }
    let p = marko_windows_selector_pipe::system::program_data_root().map_err(error)?;
    let _ = ROOT.set(p.clone());
    Ok(p)
}
fn crypto(data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    if encrypt {
        marko_windows_selector_pipe::system::dpapi_protect(data, true).map_err(error)
    } else {
        marko_windows_selector_pipe::system::dpapi_unprotect(data, true).map_err(error)
    }
}
fn load() -> Result<Installation, String> {
    marko_windows_selector_pipe::system::verify_protected_root().map_err(error)?;
    let i: Installation =
        serde_json::from_slice(&std::fs::read(root()?.join("private/config.json")).map_err(error)?)
            .map_err(error)?;
    if !marko_windows_selector_pipe::valid_operator_sid(&i.operator_sid) {
        return Err("invalid saved operator".into());
    }
    Source::new(&i.base, "validation-only".into()).map_err(error)?;
    if !crate::v1::transport::PROFILES.contains(&i.preferences.profile.as_str()) {
        return Err("invalid saved profile".into());
    }
    Ok(i)
}
fn save(i: &Installation) -> Result<(), String> {
    let path = root()?.join("private/config.json");
    let temp = path.with_extension("new");
    std::fs::write(&temp, serde_json::to_vec(i).map_err(error)?).map_err(error)?;
    std::fs::rename(temp, path).map_err(error)
}
fn source(i: &Installation) -> Result<Source, String> {
    Source::new(
        &i.base,
        String::from_utf8(crypto(&i.token, false)?).map_err(error)?,
    )
    .map_err(error)
}
fn bin(name: &str) -> Result<PathBuf, String> {
    Ok(root()?.join("bin").join(name))
}
fn topology(helper: &Path) -> Result<Value, String> {
    let child = Command::new(helper)
        .arg("--topology")
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(error)?;
    let o = super::probe::collect(child, Duration::from_secs(40))?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr)
            .chars()
            .take(8192)
            .collect());
    }
    if o.stdout.len() > 1024 * 1024 {
        return Err("topology output too large".into());
    }
    super::json_boundary::object(&o.stdout, "topology helper stdout")
}
fn candidates(t: &Value) -> Vec<String> {
    t["candidates"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["name"].as_str().map(str::to_owned))
        .collect()
}
fn scm() -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(error)
}
fn status(name: &str) -> Result<ServiceState, String> {
    scm()?
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .map_err(error)?
        .query_status()
        .map(|s| s.current_state)
        .map_err(error)
}
fn stop_service(name: &str) -> Result<(), String> {
    let s = scm()?
        .open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        .map_err(error)?;
    if s.query_status().map_err(error)?.current_state != ServiceState::Stopped {
        s.stop().map_err(error)?;
    }
    let until = Instant::now() + Duration::from_secs(45);
    while s.query_status().map_err(error)?.current_state != ServiceState::Stopped {
        if Instant::now() > until {
            return Err(format!(
                "{name}: stop timed out; no further service changed"
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn start_service(name: &str) -> Result<(), String> {
    start_service_mode(name, StartMode::Legacy)
}
fn start_service_mode(name: &str, mode: StartMode) -> Result<(), String> {
    let s = scm()?
        .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(error)?;
    if s.query_status().map_err(error)?.current_state == ServiceState::Running {
        return Ok(());
    }
    if let Ok(r) = root() {
        let _ = std::fs::write(r.join("public").join(format!("{name}.error")), "");
    }
    let args: &[&str] = match mode {
        StartMode::Latest => &["latest"],
        StartMode::Cached => &["cached"],
        StartMode::Legacy => &[],
    };
    s.start(args).map_err(error)?;
    let until = Instant::now() + Duration::from_secs(85);
    loop {
        match s.query_status().map_err(error)?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => return Err(read_failure(name)),
            _ => (),
        };
        if Instant::now() > until {
            return Err(format!("{name}: startup timed out"));
        }
        thread::sleep(Duration::from_millis(150));
    }
}
fn service_pid(name: &str) -> std::io::Result<u32> {
    let s = scm()
        .map_err(std::io::Error::other)?
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .map_err(std::io::Error::other)?
        .query_status()
        .map_err(std::io::Error::other)?;
    if s.current_state != ServiceState::Running {
        return Err(std::io::ErrorKind::NotConnected.into());
    }
    s.process_id.ok_or(std::io::ErrorKind::NotConnected.into())
}
fn selector(bytes: &[u8]) -> Result<Vec<u8>, String> {
    marko_windows_selector_pipe::exchange(bytes, || service_pid(FORWARD)).map_err(error)
}
fn binding(i: &Installation) -> Result<crate::v1::egress::Binding, &'static str> {
    crate::v1::egress::Binding::from_helper(
        bin("marko-capture.exe").map_err(|_| "protected helper unavailable")?,
        &i.preferences.uplink,
    )
}
fn service_store(publisher: &str) -> Result<Arc<crate::v1::refresh::SealedFileStore>, String> {
    Ok(Arc::new(
        crate::v1::refresh::SealedFileStore::new(root()?.join("private/profile-cache"), crypto)
            .scoped(publisher),
    ))
}

pub fn service_run(
    wg: bool,
    mode: StartMode,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let i = load().map_err(|_| "protected installation could not be read")?;
    let source = source(&i).map_err(|_| "device credential unavailable")?;
    let store = service_store(source.publisher()).map_err(|_| "protected cache unavailable")?;
    if wg {
        let cache = crate::v1::refresh::WgCache {
            store,
            device: i.device.clone(),
        };
        match cache.acquire(&source, mode).map_err(|msg| {
            crate::v1::diagnostics::path_note(&msg);
            "WireGuard profile unavailable; try Start with Latest Config"
        })? {
            WireGuard::NotConfigured => Ok(()),
            WireGuard::Configured(c) => {
                let b = Arc::new(binding(&i)?);
                let config = c.config().clone();
                crate::v1::egress::check_wg_families(&config, b.name(), b.families()).map_err(
                    |msg| {
                        crate::v1::diagnostics::path_note(&msg);
                        "Uplink address families are incompatible with WireGuard configuration; WG was not started"
                    },
                )?;
                b.check_local()?;
                let helper = bin("marko-capture.exe").map_err(|_| "protected helper unavailable")?;
                let receipt = Arc::new(std::sync::Mutex::new(b.wg_status(&config)?));
                let (engine, spec, result) = crate::v1::wg::launch(&helper, &config, b.wg_uplink())
                    .map_err(|msg| {
                        crate::v1::diagnostics::path_note(&msg);
                        "WireGuard engine failed to start"
                    })?;
                crate::v1::diagnostics::event(
                    "INFO",
                    "wg",
                    "engine.ready",
                    format!(
                        "wg0 up on ifIndex {} (luid={}, changed={}, pending peers: {})",
                        result.if_index,
                        result.luid,
                        result.changed,
                        result.pending_peers.len()
                    ),
                );
                let mut status_pipe = marko_windows_selector_pipe::Pipe::wg_status()?;
                ready()?;
                let control = crate::v1::refresh::RefreshControl::new(
                    i.preferences.refresh_route,
                    i.preferences.refresh_interval_secs,
                    Some(crate::v1::wg::revision(&config)),
                );
                control.set_retry(i.preferences.refresh_retry_secs);
                if mode != StartMode::Cached {
                    cache.save(Some(&config));
                }
                let control_pipe = Arc::clone(&control);
                let (_tx, inbox) = std::sync::mpsc::channel();
                let fam_b = Arc::clone(&b);
                let rec_b = Arc::clone(&b);
                let pub_receipt = Arc::clone(&receipt);
                let monitor: Box<dyn std::any::Any + Send> = Box::new(Arc::clone(&b).observe_uplink("WG"));
                crate::v1::wg::WgSupervisor {
                    cache: Some(cache),
                    engine,
                    spec,
                    config,
                    uplink: b.wg_uplink(),
                    source,
                    control,
                    link: crate::v1::refresh::core_link(),
                    families: Box::new(move |cfg| {
                        crate::v1::egress::check_wg_families(cfg, fam_b.name(), fam_b.families())
                    }),
                    receipt: Box::new(move |cfg| rec_b.wg_status(cfg).map_err(error)),
                    publish_receipt: Box::new(move |bytes| {
                        if let Ok(mut guard) = pub_receipt.lock() {
                            *guard = bytes;
                        }
                    }),
                    monitor: Some(monitor),
                }
                .run(&stop, &inbox, || {
                    status_pipe
                        .poll(|r| {
                            if r == b"status" {
                                receipt.lock().map(|g| g.clone()).unwrap_or_default()
                            } else if r == b"reload" {
                                control_pipe.request();
                                b"ok".to_vec()
                            } else if r == b"refresh_status" {
                                control_pipe
                                    .snapshot()
                                    .and_then(|s| serde_json::to_vec(&s).ok())
                                    .unwrap_or_else(|| b"null".to_vec())
                            } else {
                                b"rejected".to_vec()
                            }
                        })
                        .map_err(error)
                })
                .map_err(|msg| {
                    crate::v1::diagnostics::path_note(&msg);
                    "WireGuard supervisor exited"
                })
            }
        }
    } else {
        let exe = bin("sing-box.exe").map_err(|_| "protected core unavailable")?;
        let observed = binding(&i)?;
        let (pair, origin) = crate::v1::refresh::start_profile(mode, &source, &i.device, &i.preferences.profile, store.as_ref())
            .map_err(|e| {
                crate::v1::diagnostics::path_note(&e);
                match mode {
                    StartMode::Latest => "latest profile unavailable from publisher",
                    StartMode::Cached => "no valid cached profile; start with latest config first",
                    _ => "profile unavailable from the publisher and no verified offline copy is cached",
                }
            })?;
        let pair = pair.with_egress_families(observed.name(), observed.families())?;
        let b = if i.preferences.tun_enabled() {
            Some(observed)
        } else {
            None
        };
        let helper = b.as_ref().map(|b| b.helper().to_owned());
        let password = crypto(&i.password, false).map_err(|_| "local credential unavailable")?;
        let pipe = marko_windows_selector_pipe::Pipe::new(&i.operator_sid)?;
        let control = crate::v1::refresh::RefreshControl::new(
            i.preferences.refresh_route,
            i.preferences.refresh_interval_secs,
            Some(origin.revision().to_owned()),
        );
        control.set_retry(i.preferences.refresh_retry_secs);
        if mode == StartMode::Cached && i.preferences.refresh_after_cached_start {
            control.after_cached_start();
        }
        if let crate::v1::refresh::Origin::OfflineCache { reason, .. } = &origin {
            control.record(crate::v1::refresh::Outcome::OfflineFallback, None, reason.clone());
        }
        let refresh = crate::v1::forward::Refresh::new(
            source,
            i.device.clone(),
            i.preferences.profile.clone(),
            control,
        )
        .with_store(Some(store.clone()));
        crate::v1::forward::supervise_bound(
            pair,
            &exe,
            std::num::NonZeroU16::new(i.port).ok_or("invalid local port")?,
            Some(crate::v1::forward::IngressAuth::parse(&password)?),
            Some(pipe),
            helper.as_deref(),
            Some(refresh),
            stop,
            || {
                origin.persist_ready(store.as_ref(), &i.device, &i.preferences.profile);
                ready()
            },
            b,
        )
    }
}
pub fn record_failure(name: &str, message: &str) {
    if let Ok(r) = root() {
        let _ = std::fs::write(r.join("public").join(format!("{name}.error")), message);
    }
}
fn last_failure(name: &str) -> String {
    root()
        .ok()
        .and_then(|r| std::fs::read_to_string(r.join("public").join(format!("{name}.error"))).ok())
        .unwrap_or_default()
}
fn read_failure(name: &str) -> String {
    root()
        .ok()
        .and_then(|r| std::fs::read_to_string(r.join("public").join(format!("{name}.error"))).ok())
        .unwrap_or_else(|| format!("{name}: service stopped before becoming ready"))
}
fn request(req: Request) -> Result<Value, String> {
    let mut i = load()?;
    match req {
        Request::Status => {
            let fwd_state = status(FORWARD)?;
            let wg_state = status(WG);
            let refresh: Option<Value> = if fwd_state == ServiceState::Running {
                selector(br#"{"op":"refresh_status"}"#)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
            } else {
                None
            };
            let wg_refresh: Option<Value> = if matches!(wg_state, Ok(ServiceState::Running)) {
                marko_windows_selector_pipe::exchange_wg(b"refresh_status", || service_pid(WG))
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
            } else {
                None
            };
            Ok(json!({
                "forward": format!("{fwd_state:?}"),
                "wg": wg_state.as_ref().map(|s| format!("{s:?}")).unwrap_or_else(|_| "Unavailable".into()),
                "wg_status_error": wg_state.as_ref().err(),
                "wg_configured": i.wg,
                "preferences": i.preferences,
                "device": i.device,
                "port": i.port,
                "cache_saved_ms": Source::canonical_base(&i.base).ok().and_then(|s| {
                    let store = service_store(s.as_str()).ok()?;
                    let t = store.saved_ms(&i.device, &i.preferences.profile)?;
                    if i.wg && !matches!(wg_state, Ok(ServiceState::Running)) {
                        Some(t.min(crate::v1::refresh::WgCache { store, device: i.device.clone() }.saved_ms()?))
                    } else { Some(t) }
                }),
                "refresh": refresh,
                "wg_refresh": wg_refresh,
                "forward_error": last_failure(FORWARD),
                "wg_error": last_failure(WG),
            }))
        }
        Request::Reload | Request::ReloadCurrent | Request::ReloadDirect => {
            let op = match req {
                Request::ReloadCurrent => "reload_current",
                Request::ReloadDirect => "reload_direct",
                _ => "reload",
            };
            let f_running = status(FORWARD)? == ServiceState::Running;
            let w_running = op == "reload" && i.wg && status(WG)? == ServiceState::Running;
            if !f_running && !w_running {
                return Err("Start Forward or WireGuard service before reloading configuration".into());
            }
            if op != "reload" && !f_running {
                return Err("Start Forward before choosing a refresh route".into());
            }
            if f_running && selector(json!({"op": op}).to_string().as_bytes())? != b"ok" {
                return Err("Forward configuration reload was rejected".into());
            }
            // Separate SCM workers cannot share Forward's private selection.
            if op != "reload" {
                return Ok(json!(format!("{op} requested for Forward service only")));
            }
            if w_running
                && marko_windows_selector_pipe::exchange_wg(b"reload", || service_pid(WG))
                    .map_err(error)?
                    != b"ok"
            {
                return Err("WireGuard configuration reload was rejected".into());
            }
            let scope = match (f_running, w_running) {
                (true, true) => "Forward and WireGuard services",
                (true, false) => "Forward service",
                (false, true) => "WireGuard service",
                (false, false) => unreachable!(),
            };
            Ok(json!(format!("Configuration reload requested for {scope}")))
        }
        Request::Topology => topology(&bin("marko-capture.exe")?),
        Request::StopForward => {
            super::lifecycle::stop(
                &mut NativeControl {
                    mode: StartMode::Legacy,
                    installation: &mut i,
                },
                false,
            )?;
            Ok(json!("Forward stopped; WireGuard kept running"))
        }
        Request::RestartCapture | Request::SetCaptureRetries { .. } =>
            Err("Capture debug controls require portable mode".into()),
        Request::StopAll | Request::StopWg => {
            super::lifecycle::stop(
                &mut NativeControl {
                    mode: StartMode::Legacy,
                    installation: &mut i,
                },
                true,
            )?;
            Ok(json!("Forward and WireGuard stopped"))
        }
        Request::StartWg => {
            if !i.wg {
                return Err("WireGuard is not configured for this device".into());
            }
            start_service(WG)?;
            Ok(json!("WireGuard core is ready"))
        }
        Request::Start | Request::StartCached | Request::StartLatest => {
            let mode = match req {
                Request::StartCached => StartMode::Cached,
                Request::StartLatest => StartMode::Latest,
                _ => StartMode::Legacy,
            };
            let wg = i.wg;
            super::lifecycle::start(
                &mut NativeControl {
                    mode,
                    installation: &mut i,
                },
                wg,
            )?;
            Ok(json!("Local Windows services are ready (no kill switch)"))
        }
        Request::Configure {
            preferences,
            start_mode,
            ..
        } => {
            let t = topology(&bin("marko-capture.exe")?)?;
            let v = VerifiedPreferences::validate(preferences, &candidates(&t)).map_err(error)?;
            let families = t["candidates"]
                .as_array()
                .and_then(|a| a.iter().find(|c| c["name"] == v.0.uplink))
                .ok_or("Selected uplink is no longer available")
                .and_then(|c| {
                    crate::v1::egress::UplinkFamilies::new(
                        c["ipv4"].as_bool().unwrap_or(false),
                        c["ipv6"].as_bool().unwrap_or(false),
                    )
                    .map_err(|e| e)
                })?;
            let src = source(&i)?;
            let pair = if start_mode == StartMode::Cached {
                if status(FORWARD)? == ServiceState::Running || status(WG)? == ServiceState::Running
                {
                    return Err(
                        "Stop running services before applying cached startup settings".into(),
                    );
                }
                crate::v1::refresh::start_profile(
                    start_mode,
                    &src,
                    &i.device,
                    &v.0.profile,
                    service_store(src.publisher())?.as_ref(),
                )?
                .0
            } else {
                src.ready_pair(&i.device, &v.0.profile).map_err(error)?
            }
                .with_egress_families(&v.0.uplink, families)
                .map_err(error)?;
            crate::v1::path_probe::before_change(&pair, &bin("sing-box.exe")?)?;
            let f = status(FORWARD)? == ServiceState::Running;
            let w = status(WG)? == ServiceState::Running;
            let old = i.preferences.clone();
            super::lifecycle::configure(
                &mut NativeControl {
                    mode: StartMode::Legacy,
                    installation: &mut i,
                },
                old,
                v,
                f,
                w,
            )?;
            Ok(json!({"preferences":i.preferences,"message":"Settings applied; core restart may interrupt active connections"}))
        }
        Request::ProxyAccess => {
            let password = String::from_utf8(crypto(&i.password, false)?).map_err(error)?;
            Ok(
                json!({"socks":format!("socks5://marko:{password}@127.0.0.1:{}",i.port),"http":format!("http://marko:{password}@127.0.0.1:{}",i.port)}),
            )
        }
        Request::Nodes => serde_json::from_slice(&selector(br#"{"op":"view"}"#)?).map_err(error),
        Request::Select { group, member } => {
            let r = serde_json::to_vec(&json!({"op":"select","group":group,"member":member}))
                .map_err(error)?;
            if selector(&r)? != b"ok" {
                return Err("Node selection was rejected".into());
            }
            let after: Value =
                serde_json::from_slice(&selector(br#"{"op":"view"}"#)?).map_err(error)?;
            if after["groups"][&group]["selected"]
                != serde_json::to_value(&member).map_err(error)?
            {
                return Err("Node selection read-back mismatch; not confirmed".into());
            }
            Ok(after)
        }
    }
}
define_windows_service!(manager_entry, manager_main);
pub fn manager_dispatch() -> Result<(), String> {
    service_dispatcher::start(MANAGER, manager_entry).map_err(error)
}
fn manager_main(_: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let Ok(h) = service_control_handler::register(MANAGER, move |e| match e {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            signal.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let publish = |state, failed| {
        h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(if failed { 1 } else { 0 }),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    let result = (|| {
        let i = load()?;
        let mut pipe =
            marko_windows_selector_pipe::Pipe::manager(&i.operator_sid).map_err(error)?;
        publish(ServiceState::Running, false).map_err(error)?;
        while !stop.load(Ordering::Relaxed) {
            pipe.poll(|raw| {
                let r = super::parse_request(raw).map_err(error).and_then(|r| {
                    if !matches!(r, Request::Status | Request::Topology)
                        && marko_windows_selector_pipe::installation_active().map_err(error)?
                    {
                        return Err("Installation or recovery is in progress; please wait".into());
                    }
                    request(r)
                });
                serde_json::to_vec(&match r {
                    Ok(v) => json!({"ok":true,"value":v}),
                    Err(e) => json!({"ok":false,"error":e}),
                })
                .unwrap_or_default()
            })
            .map_err(error)?;
            thread::sleep(Duration::from_millis(20));
        }
        Ok::<_, String>(())
    })();
    if let Err(e) = &result {
        record_failure(MANAGER, e)
    }
    let _ = publish(ServiceState::Stopped, result.is_err());
}
fn inventory(manifest: &str) -> Result<Value, String> {
    let app = std::env::current_exe()
        .map_err(error)?
        .parent()
        .ok_or("no application directory")?
        .to_owned();
    let files: std::collections::BTreeMap<String, String> =
        serde_json::from_str(manifest).map_err(error)?;
    if files.len() != 6 {
        return Err("Use the complete Windows release ZIP containing all components".into());
    }
    for (n, h) in &files {
        eprintln!("MARKO_STAGE:Verifying component {n}");
        if n.contains(['/', '\\']) {
            return Err("invalid built-in manifest".into());
        }
        let bytes = std::fs::read(app.join("bin").join(n)).map_err(error)?;
        if format!("{:x}", Sha256::digest(bytes)) != *h {
            return Err(format!("Corrupted component: {n}; re-extract the complete ZIP"));
        }
    }
    // After reboot the on-demand broker may be stopped. Starting the installed
    // broker is already granted to the operator and does not start either worker.
    eprintln!("MARKO_STAGE:Querying Windows manager service status");
    if status(MANAGER).ok() == Some(ServiceState::Stopped) {
        start_service(MANAGER)?;
    }
    eprintln!("MARKO_STAGE:Reading adapters, Hyper-V bridges, and dual-stack routes");
    let t = if status(MANAGER).ok() == Some(ServiceState::Running) {
        let b = marko_windows_selector_pipe::exchange_manager(br#"{"op":"topology"}"#, || {
            service_pid(MANAGER)
        })
        .map_err(error)?;
        let r = super::json_boundary::object(&b, "manager service topology reply")?;
        if r["ok"] == true {
            r["value"].clone()
        } else {
            return Err(r["error"].as_str().unwrap_or("topology failed").into());
        }
    } else {
        topology(&app.join("bin/marko-capture.exe"))?
    };
    eprintln!("MARKO_STAGE:Summarizing topology and service installation state");
    inventory_value(t, manifest)
}
fn inventory_value(t: Value, manifest: &str) -> Result<Value, String> {
    Ok(
        json!({"topology":t,"port":super::free_port().map_err(error)?,"installed":status(MANAGER).is_ok(),"active_capture":status(FORWARD).ok()==Some(ServiceState::Running),"update_available": std::fs::read_to_string(root()?.join("public/payload.json")).ok().as_deref()!=Some(manifest)}),
    )
}
fn task(action: &str, p: Value, manifest: &str) -> Result<Value, String> {
    match action {
        "preflight" => inventory(manifest),
        "connect" => {
            let c = Credentials::parse(
                p["base"].as_str().unwrap_or(""),
                p["token"].as_str().unwrap_or(""),
            )?;
            let s = c.source().map_err(error)?;
            super::preview(&s).map_err(error)
        }
        "control" => {
            if status(MANAGER)? == ServiceState::Stopped {
                start_service(MANAGER)?;
            }
            super::parse_request(&serde_json::to_vec(&p).map_err(error)?).map_err(error)?;
            let r = marko_windows_selector_pipe::exchange_manager(
                &serde_json::to_vec(&p).map_err(error)?,
                || service_pid(MANAGER),
            )
            .map_err(error)?;
            let r = super::json_boundary::object(&r, "manager service control reply")?;
            if r["ok"] == true {
                Ok(r["value"].clone())
            } else {
                Err(r["error"].as_str().unwrap_or("control rejected").to_owned())
            }
        }
        "install" | "upgrade" | "remove" | "recover" | "preflight_admin" => {
            let mut p = p;
            p["upgrade"] = json!(action == "upgrade");
            p["remove"] = json!(action == "remove");
            p["recover"] = json!(action == "recover");
            p["preflight_only"] = json!(action == "preflight_admin");
            if action == "install" {
                let c = Credentials::parse(
                    p["base"].as_str().unwrap_or(""),
                    p["token"].as_str().unwrap_or(""),
                )?;
                p["base"] = json!(c.base);
                p["token"] = json!(c.token);
            }
            p["operator_sid"] = json!(
                marko_windows_selector_pipe::system::current_user_sid().map_err(error)?
            );
            let encrypted = crypto(&serde_json::to_vec(&p).map_err(error)?, true)?;
            let mut nonce = [0u8; 16];
            getrandom::getrandom(&mut nonce).map_err(error)?;
            let nonce = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let pending = std::env::temp_dir().join(format!("marko-install-{nonce}"));
            let mut file = marko_windows_selector_pipe::create_private_file(
                &pending,
                p["operator_sid"].as_str().ok_or("missing operator")?,
            )
            .map_err(error)?;
            file.write_all(&encrypted).map_err(error)?;
            file.sync_all().map_err(error)?;
            let exe = std::env::current_exe().map_err(error)?;
            let elevated = marko_windows_selector_pipe::elevate(
                &exe,
                &format!("--install \"{}\" {nonce}", pending.display()),
            );
            drop(file);
            let _ = std::fs::remove_file(&pending);
            let code = elevated.map_err(|e| {
                if e.raw_os_error() == Some(1223) {
                    "Administrator approval was canceled; no changes were applied".into()
                } else {
                    error(e)
                }
            })?;
            if action == "remove" && code == 0 {
                return Ok(json!("Windows services and protected credentials removed"));
            }
            let result=std::fs::read(root()?.join("public").join(format!("install-{nonce}.json"))).map_err(|_|format!("Installer exited with code {code} without a trusted result; protected directory conflict may exist."))?;
            let r = super::json_boundary::object(&result, "elevated task result file")?;
            if r["ok"] == true {
                Ok(r["value"].clone())
            } else {
                Err(r["error"].as_str().unwrap_or("installation failed").to_owned())
            }
        }
        _ => Err("unknown GUI action".into()),
    }
}
pub fn entry(manifest: &str) -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    let is_portable_broker = matches!(
        args.get(1).map(String::as_str),
        Some("--portable-broker" | "--portable-worker" | "--portable-probe")
    );
    if is_portable_broker {
        let nonce = args.get(2).ok_or("missing portable nonce")?;
        let sid = args.get(3).ok_or("missing operator SID")?;
        let parent = args
            .get(4)
            .and_then(|s| s.parse().ok())
            .ok_or("missing owner process")?;
        return if args[1] == "--portable-probe" {
            portable::probe_broker(nonce, sid, parent, manifest)
        } else if args[1] == "--portable-worker" {
            portable::worker(nonce, sid, parent, manifest)
        } else {
            portable::guardian(nonce, sid, parent, manifest)
        };
    }
    if args.get(1).map(String::as_str) == Some("--portable-recover") {
        return portable::recover_elevated(args.get(2).map(String::as_str), manifest);
    }
    if args.get(1).map(String::as_str) == Some("--portable-kill") {
        return Err("PID-only termination is disabled. Use Stop All or Recover for this instance.".into());
    }
    if args.get(1).map(String::as_str) == Some("--install") {
        let _install = marko_windows_selector_pipe::InstallationGuard::acquire().map_err(error)?;
        let path = PathBuf::from(args.get(2).ok_or("missing pending installation")?);
        let data = std::fs::read(&path).map_err(error)?;
        if data.len() > 65536 {
            return Err("oversized install request".into());
        }
        let nonce = args.get(3).ok_or("missing result nonce")?;
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid result nonce".into());
        }
        marko_windows_selector_pipe::system::prepare_protected_root().map_err(error)?;
        let r = crypto(&data, false)
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(error))
            .and_then(|p: Value| {
                if p["preflight_only"] == true {
                    installer::preflight(manifest).and_then(|t| inventory_value(t, manifest))
                } else if p["recover"] == true {
                    transaction::restore().map(|s| json!(s))
                } else if p["remove"] == true {
                    uninstall()
                } else {
                    install(&p, manifest)
                }
            });
        let success = r.is_ok();
        if root()?.exists() {
            let result = match r {
                Ok(v) => json!({"ok":true,"value":v}),
                Err(e) => json!({"ok":false,"error":e}),
            };
            std::fs::write(
                root()?.join("public").join(format!("install-{nonce}.json")),
                serde_json::to_vec(&result).map_err(error)?,
            )
            .map_err(error)?;
        }
        if !success {
            std::process::exit(1)
        }
        return Ok(());
    }
    if matches!(
        args.get(1).map(String::as_str),
        Some("--ui-task" | "--service-ui-task")
    ) {
        let mut raw = Vec::new();
        std::io::stdin()
            .take(65537)
            .read_to_end(&mut raw)
            .map_err(error)?;
        eprintln!("MARKO_STAGE:Parsing GUI request (UTF-8 JSON)");
        let r = if raw.len() > 65536 {
            Err("oversized GUI input".into())
        } else {
            super::json_boundary::object(&raw, "GUI -> worker stdin").and_then(|v| {
                let action = args.get(2).map(String::as_str).unwrap_or("");
                if args[1] == "--ui-task" {
                    match action {
                        "preflight" => portable::inventory(manifest, v["startup"] == true),
                        "connect" => task("connect", v, manifest),
                        "recover" => portable::recover(manifest),
                        "debug-inspect" => portable::debug_inspect(&v, manifest),
                        "debug-force" => portable::debug_force(&v, manifest),
                        _ => Err("Portable control requires the broker process owned by this window".into()),
                    }
                } else {
                    task(action, v, manifest)
                }
            })
        };
        let reply = match r {
            Ok(v) => json!({"ok":true,"value":v}),
            Err(e) => json!({"ok":false,"error":e}),
        };
        serde_json::to_writer(std::io::stdout(), &reply).map_err(error)?;
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("GUI startup / locate executable: {e}"))?;
    let dir = exe.parent().ok_or("GUI startup / missing executable directory")?;
    let path = dir.join("bin/interconn-iced-ui.exe");
    let files: std::collections::BTreeMap<String, String> =
        serde_json::from_str(manifest).map_err(error)?;
    use std::os::windows::fs::OpenOptionsExt;
    let mut guard = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .map_err(|e| format!("GUI startup / open iced desktop UI component: {e}"))?;
    let mut bytes = Vec::new();
    guard.read_to_end(&mut bytes).map_err(error)?;
    if files.get("interconn-iced-ui.exe") != Some(&format!("{:x}", Sha256::digest(bytes))) {
        return Err("GUI startup / iced desktop UI component hash mismatch; refused to run".into());
    }
    let mut child = Command::new(&path)
        .arg("--ui")
        .arg(&exe)
        .creation_flags(0x08000000)
        .spawn()
        .map_err(|e| {
            format!("GUI startup / failed to launch iced desktop UI: {e}. Preflight was not started.")
        })?;
    let status = child
        .wait()
        .map_err(|e| format!("GUI startup / waiting for desktop UI: {e}"))?;
    if !status.success() {
        return Err(format!(
            "Desktop UI exited with code {:?}; do not infer antivirus outcome from exit code alone",
            status.code()
        ));
    }

    Ok(())
}
struct NativeControl<'a> {
    mode: StartMode,
    installation: &'a mut Installation,
}
impl super::contract::ControlBackend for NativeControl<'_> {
    fn start_forward(&mut self) -> Result<(), String> {
        if status(FORWARD)? != ServiceState::Running {
            let port = self.installation.port;
            let available = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
                .and_then(|_tcp| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)))
                .is_ok();
            if !available {
                self.installation.port = super::free_port().map_err(error)?;
                save(self.installation)?;
            }
        }
        start_service_mode(FORWARD, self.mode)
    }
    fn stop_forward(&mut self) -> Result<(), String> {
        stop_service(FORWARD)
    }
    fn start_wg(&mut self) -> Result<(), String> {
        start_service_mode(WG, self.mode)
    }
    fn stop_wg(&mut self) -> Result<(), String> {
        stop_service(WG)
    }
    fn wait_wg(&mut self) -> Result<(), String> {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            if marko_windows_selector_pipe::exchange_wg(b"status", || service_pid(WG)).is_ok() {
                return Ok(());
            }
            if Instant::now() > until {
                return Err("WireGuard status pipe did not become ready; Forward was not started".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    fn save(&mut self, p: &Preferences) -> Result<(), String> {
        self.installation.preferences = p.clone();
        save(self.installation)
    }
}
