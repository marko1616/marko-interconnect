use super::{forward, Pair, WireGuard};
use std::{
    ffi::OsString,
    io::Read,
    path::Path,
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
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

pub const FORWARD_SERVICE_NAME: &str = "MarkoV1Forward";
const WG: &str = "MarkoV1WireGuard";

define_windows_service!(forward_entry, forward_main);
define_windows_service!(wg_entry, wg_main);

pub fn dispatch_service(wg: bool) -> Result<(), &'static str> {
    if wg {
        service_dispatcher::start(WG, wg_entry)
    } else {
        service_dispatcher::start(FORWARD_SERVICE_NAME, forward_entry)
    }
    .map_err(|_| "Windows service dispatcher failed")
}

fn forward_main(args: Vec<OsString>) {
    service_main(false, args);
}
fn wg_main(args: Vec<OsString>) {
    service_main(true, args);
}

fn service_main(wg: bool, scm_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    let Ok(status) = service_control_handler::register(
        if wg { WG } else { FORWARD_SERVICE_NAME },
        move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                signal.store(true, Ordering::Relaxed);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        },
    ) else {
        return;
    };
    let publish = |state, failed| {
        status
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: if failed {
                    ServiceExitCode::ServiceSpecific(1)
                } else {
                    ServiceExitCode::Win32(0)
                },
                checkpoint: if state == ServiceState::StartPending {
                    1
                } else {
                    0
                },
                wait_hint: if state == ServiceState::StartPending {
                    Duration::from_secs(90)
                } else {
                    Duration::ZERO
                },
                process_id: None,
            })
            .map_err(|_| "Windows service status unavailable")
    };
    let run = || {
        publish(ServiceState::StartPending, false)?;
        if std::env::args()
            .nth(1)
            .is_some_and(|m| m.starts_with("v1-desktop-"))
        {
            use super::desktop::StartMode;
            let mode = match scm_args.get(1).map(|a| a.to_str()) {
                None => StartMode::Legacy,
                Some(Some("cached")) => StartMode::Cached,
                Some(Some("latest")) => StartMode::Latest,
                _ => return Err("invalid desktop service start mode"),
            };
            return super::desktop::service_run(wg, mode, stop, || publish(ServiceState::Running, false));
        }
        let args: Vec<_> = std::env::args_os().skip(2).collect();
        let ready = || publish(ServiceState::Running, false);
        if wg {
            let [config, exe, rest @ ..] = args.as_slice() else {
                return Err("invalid WG service arguments");
            };
            let exe = absolute_file(exe)?;
            let binding = match rest {
                [] => None,
                [flag, path] if flag == "--egress" => {
                    Some(super::egress::Binding::load(absolute_file(path)?)?)
                }
                _ => return Err("invalid WG uplink option"),
            };
            if binding.is_none() && marko_windows_selector_pipe::takeover_active()? {
                return Err("stop forward takeover before starting unbound WG");
            }
            // WG owns its binding and never reads or changes forward state.
            match WireGuard::parse(&read(absolute_file(config)?)?)? {
                WireGuard::NotConfigured => Ok(()),
                WireGuard::Configured(config) => {
                    let mut config = config.config().clone();
                    if let Some(b) = &binding {
                        super::egress::bind_config(&mut config, b.name())?;
                    }
                    wg_process(exe, &config, binding, stop, ready)
                }
            }
        } else {
            let [first, profile, third, fourth, exe, port, password_file, rest @ ..] =
                args.as_slice()
            else {
                return Err("invalid forward service arguments");
            };
            let profile = profile.to_str().ok_or("invalid profile")?;
            let (pair, refresh) = if std::env::args_os().nth(1).as_deref()
                == Some(std::ffi::OsStr::new("v1-forward-api-service"))
            {
                // BASE PROFILE EXPECTED_DEVICE TOKEN_FILE. Credentials never travel
                // on the command line or survive as a downloaded disk projection.
                let key = String::from_utf8(read(absolute_file(fourth)?)?)
                    .map_err(|_| "invalid bearer token file")?;
                let source = super::Source::new(
                    first.to_str().ok_or("invalid API base")?,
                    key.trim_end_matches(['\r', '\n']).to_owned(),
                )?;
                let device = third.to_str().ok_or("invalid expected device")?.to_owned();
                let profile = profile.to_owned();
                let pair = source.ready_pair(&device, &profile)?;
                let control = super::refresh::RefreshControl::new(
                    Default::default(),
                    super::refresh::DEFAULT_PERIOD_SECS,
                    None,
                );
                (pair, Some(forward::Refresh::new(source, device, profile, control)))
            } else {
                (
                    Pair::parse(
                        &read(absolute_file(third)?)?,
                        &read(absolute_file(fourth)?)?,
                        first.to_str().ok_or("invalid device")?,
                        profile,
                    )?,
                    None,
                )
            };
            let pipe = match rest {
                [] => None,
                [sid] | [sid, _, _] => Some(marko_windows_selector_pipe::Pipe::new(
                    sid.to_str().ok_or("invalid operator SID")?,
                )?),
                _ => return Err("invalid forward service arguments"),
            };
            let binding = match rest {
                [_, flag, path] if flag == "--takeover" => {
                    Some(super::egress::Binding::load(absolute_file(path)?)?)
                }
                _ => None,
            };
            let helper = binding.as_ref().map(|b| b.helper().to_owned());
            let capture = match rest {
                [_, flag, exe] if flag == "--capture-helper" => Some(absolute_file(exe)?),
                [_, flag, _] if flag == "--takeover" => helper.as_deref(),
                [_, _, _] => return Err("invalid capture option"),
                _ => None,
            };
            let pair = if let Some(b) = &binding {
                pair.with_egress(b.name())?
            } else {
                pair
            };
            forward::supervise_bound(
                pair,
                absolute_file(exe)?,
                port.to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid forward port")?,
                Some(forward::IngressAuth::parse(&read(absolute_file(
                    password_file,
                )?)?)?),
                pipe,
                capture,
                refresh,
                stop,
                ready,
                binding,
            )
        }
    };
    let result = run();
    if let Err(e) = result {
        super::desktop::record_failure(
            if wg { WG } else { FORWARD_SERVICE_NAME },
            &format!("{e}\n{}", super::diagnostics::snapshot()),
        );
        marko_windows_selector_pipe::service_error(if wg { WG } else { FORWARD_SERVICE_NAME }, e);
    }
    let _ = publish(ServiceState::Stopped, result.is_err());
}

fn absolute_file(path: &OsString) -> Result<&Path, &'static str> {
    let path = Path::new(path);
    if path.is_absolute() && path.is_file() {
        Ok(path)
    } else {
        Err("absolute local file required")
    }
}
fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    const LIMIT: u64 = 32 * 1024 * 1024;
    let mut result = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| "cannot open projection")?
        .take(LIMIT + 1)
        .read_to_end(&mut result)
        .map_err(|_| "cannot read projection")?;
    if result.len() as u64 > LIMIT {
        return Err("projection too large");
    }
    Ok(result)
}

pub(super) fn wg_process(
    exe: &Path,
    config: &serde_json::Value,
    binding: Option<super::egress::Binding>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    wg_process_owned(exe, config, binding, stop, ready, true)
}
pub(super) fn wg_process_owned(
    exe: &Path,
    config: &serde_json::Value,
    binding: Option<super::egress::Binding>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
    status_service: bool,
) -> Result<(), &'static str> {
    wg_process_owned_with_pid(exe, config, binding, stop, ready, status_service, |_| {})
}
pub(super) fn wg_process_owned_with_pid(
    exe: &Path,
    config: &serde_json::Value,
    binding: Option<super::egress::Binding>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
    status_service: bool,
    on_pid: impl FnOnce(u32),
) -> Result<(), &'static str> {
    let spawn = |action| -> Result<forward::Running, &'static str> {
        use std::os::windows::process::CommandExt;
        let mut child = forward::Running::new(
            Command::new(exe)
                .args([action, "-c", "stdin"])
                .creation_flags(0x08000000)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| "WG core unavailable")?,
            super::diagnostics::secrets(config),
            if action == "check" { "wg-check" } else { "wg" },
        );
        serde_json::to_writer(child.0.stdin.take().ok_or("WG core has no stdin")?, config)
            .map_err(|_| "WG config input failed")?;
        Ok(child)
    };
    let mut check = spawn("check")?;
    let limit = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(exit) = check.0.try_wait().map_err(|_| "WG core status failed")? {
            if !exit.success() {
                return Err("WG core configuration rejected");
            }
            break;
        }
        if Instant::now() >= limit {
            return Err("WG core check timed out");
        }
        thread::sleep(Duration::from_millis(40));
    }
    let mut child = spawn("run")?;
    on_pid(child.0.id());
    thread::sleep(Duration::from_secs(1));
    if child
        .0
        .try_wait()
        .map_err(|_| "WG core status failed")?
        .is_some()
    {
        return Err("WG core exited during startup");
    }
    // Running here means only that the worker exists, not peer/route/SSH readiness.
    let mut status_pipe = if binding.is_some() && status_service {
        Some(marko_windows_selector_pipe::Pipe::wg_status()?)
    } else {
        None
    };
    let receipt = if let Some(b) = &binding {
        b.check_local()?;
        b.wg_status(config)?
    } else {
        Vec::new()
    };
    ready()?;
    let _monitor = binding.map(|b| Arc::new(b).observe_uplink("WG"));
    while !stop.load(Ordering::Relaxed) {
        if let Some(pipe) = &mut status_pipe {
            pipe.poll(|r| {
                if r == b"status" {
                    receipt.clone()
                } else {
                    b"rejected".to_vec()
                }
            })?;
        }
        if child
            .0
            .try_wait()
            .map_err(|_| "WG core status failed")?
            .is_some()
        {
            return Err("WG core exited");
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
