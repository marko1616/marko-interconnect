//! Default user-owned portable runtime. No Windows service, ProgramData or registry mutation.
use super::super::{
    MixedListenerConfig, ObservedProcess, ProcessReceipt, RecoveryItemKind, RecoveryPlan,
    RuntimeState, VerifiedMixedListener,
};
use super::*;
use super::super::supervision::{matches_device, receive, send, Roles};
#[path = "guardian.rs"]
mod guardian;
pub(super) use guardian::guardian;
#[path = "portable_files.rs"]
mod files;
use files::RuntimeFiles;
use super::super::recovery::Inspection;
use marko_windows_selector_pipe::UserFiles;
use std::sync::{mpsc, Mutex};
use crate::v1::diagnostics;
use crate::v1::desktop::StartMode;
use crate::v1::refresh::{self, SealedFileStore, WgCache};

fn home() -> Result<PathBuf, String> {
    Ok(std::env::current_exe()
        .map_err(error)?
        .parent()
        .ok_or("missing executable directory")?
        .to_owned())
}
fn payload(name: &str) -> Result<PathBuf, String> {
    Ok(home()?.join("bin").join(name))
}
fn user_crypto(bytes: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    if encrypt {
        marko_windows_selector_pipe::system::dpapi_protect(bytes, false).map_err(error)
    } else {
        marko_windows_selector_pipe::system::dpapi_unprotect(bytes, false).map_err(error)
    }
}
fn source(i: &Installation) -> Result<Source, String> {
    Source::new(
        &i.base,
        String::from_utf8(user_crypto(&i.token, false)?).map_err(error)?,
    )
    .map_err(error)
}
fn load_local() -> Result<Option<(Installation, String)>, String> {
    let p = home()?.join("data/session.json");
    if !p.exists() {
        return Ok(None);
    }
    let raw: Value = serde_json::from_slice(&std::fs::read(p).map_err(error)?).map_err(error)?;
    let bytes = B64
        .decode(
            raw["credential"]
                .as_str()
                .ok_or("missing portable credential")?,
        )
        .map_err(error)?;
    let data = user_crypto(&bytes, false).map_err(|_| {
        "Saved credential is bound to another Windows user or computer; preferences were kept. Re-enter your device token.".to_string()
    })?;
    let v: Value = serde_json::from_slice(&data).map_err(error)?;
    let machine_id = marko_windows_selector_pipe::system::machine_guid().map_err(error)?;
    if v["machine_id"].as_str() != Some(machine_id.as_str()) {
        return Err("This folder came from another computer; preferences were kept. Re-enter the device token and choose an uplink.".into());
    }
    let had_mixed = v["installation"]["preferences"].get("mixed").is_some();
    let mut i: Installation = serde_json::from_value(v["installation"].clone()).map_err(error)?;
    if !had_mixed {
        // Legacy data/session.json predates configurable mixed username; preserve "marko" for existing password.
        i.preferences.mixed.username = "marko".into();
        i.preferences.mixed.port = i.port;
    }
    if i.preferences.tun_capture.is_none() {
        i.preferences.tun_capture = Some(i.preferences.mode == Mode::Capture);
    }
    Source::new(&i.base, "validate-only".into()).map_err(error)?;
    if !crate::v1::transport::PROFILES.contains(&i.preferences.profile.as_str()) {
        return Err("invalid saved portable profile".into());
    }
    Ok(Some((
        i,
        v["uplink_guid"].as_str().unwrap_or("").to_owned(),
    )))
}
fn observe_live_process(pid: u32) -> ObservedProcess {
    let id = marko_windows_selector_pipe::inspect_process(pid);
    ObservedProcess {
        alive: id.alive,
        create_time: id.create_time,
        image: id.image,
        access_denied: id.access_denied,
    }
}
fn live_adapter_names(t: &Value) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(arr) = t["adapters"].as_array() {
        for a in arr {
            if let Some(n) = a["name"].as_str() {
                if !super::super::supervision::detached_row(t, a) {
                    names.push(n.to_owned());
                }
            }
        }
    }
    if let Some(arr) = t["stale"].as_array() {
        for a in arr {
            if let Some(n) = a.as_str() {
                if !names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
                    names.push(n.to_owned());
                }
            }
        }
    }
    names
}
fn build_recovery_plan(t: &Value) -> Result<RecoveryPlan, String> {
    let root_dir = home()?.to_string_lossy().into_owned();
    let state = files::read(&home()?.join("data/runtime-state.json")).map_err(error)?;
    let adapters = live_adapter_names(t);
    Ok(RuntimeState::plan_recovery(
        state.as_ref(),
        &root_dir,
        observe_live_process,
        &adapters,
    ))
}
pub(super) fn inventory(manifest: &str, startup: bool) -> Result<Value, String> {
    eprintln!("MARKO_STAGE:Verifying portable folder components (no credentials read)");
    verify_payload(manifest)?;
    // A live instance is not a crash. Probe before startup inventory can suggest recovery.
    // Drop the probe immediately: it never replaces recovery's or the broker's own lock.
    if startup {
        let path = home()?.join("data/runtime.lock");
        let conflict =
            |e: std::io::Error| super::super::PortableBrokerStage::RuntimeLock.format_error(e);
        match std::fs::File::open(path) {
            Ok(file) => fs2::FileExt::try_lock_exclusive(&file).map_err(conflict)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(conflict(e)),
        }
    }
    eprintln!("MARKO_STAGE:Reading native adapter, address, and route snapshot (30s limit)");
    let t = topology(&payload("marko-capture.exe")?)?;
    eprintln!("MARKO_STAGE:Checking saved session state and crash recovery journal");
    let (loaded, warning) = match load_local() {
        Ok(Some(_)) => (true, String::new()),
        Ok(None) => (false, String::new()),
        Err(e) => (false, e),
    };
    let pref = std::fs::read(home()?.join("data/preferences.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or(json!({}));
    let mut recovery = build_recovery_plan(&t)?;
    if startup && recovery.needed && !recovery.foreign_ignored {
        // On first launch only. A rescan must not tear down a live session.
        match recover_inner(manifest, true) {
            Ok(v) if v["ready_to_start"] == true => return inventory(manifest, false),
            Ok(v) => {
                recovery.summary = v["summary"]
                    .as_str()
                    .unwrap_or("Run Recover to inspect leftovers")
                    .into()
            }
            Err(e) => recovery.summary = format!("Automatic cleanup unavailable: {e}"),
        }
    }
    Ok(json!({
        "topology": t,
        "port": super::super::free_port().map_err(error)?,
        "installed": loaded,
        "active_capture": false,
        "update_available": false,
        "portable": true,
        "saved_preferences": pref,
        "credential_warning": warning,
        "recovery": recovery,
    }))
}

fn verify_payload(manifest: &str) -> Result<Vec<std::fs::File>, String> {
    use std::os::windows::fs::OpenOptionsExt;
    let files: std::collections::BTreeMap<String, String> =
        serde_json::from_str(manifest).map_err(error)?;
    let required = [
        CLIENT,
        "marko-capture.exe",
        "interconn-iced-ui.exe",
        "sing-box.exe",
        "libcronet.dll",
        "wintun.dll",
    ];
    if files.len() != required.len() {
        return Err("Complete portable release ZIP payload manifest is required".into());
    }
    let mut guards = Vec::new();
    for n in required {
        let h = files.get(n).ok_or("missing embedded payload")?;
        let path = payload(n)?;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .map_err(error)?;
        let mut b = Vec::new();
        f.read_to_end(&mut b).map_err(error)?;
        if format!("{:x}", Sha256::digest(b)) != *h {
            return Err(format!("Portable component hash mismatch: {n}; refused to run"));
        }
        guards.push(f);
    }
    Ok(guards)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ElevatedRecoverRequest {
    inspect_only: Vec<String>,
    binding: Option<(u32, String)>,
    targets: Vec<super::super::OrphanTarget>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct ElevatedRecoverResponse {
    inspections: Vec<Inspection>,
    ok: bool,
    stage: String,
    error: String,
    outcomes: Vec<super::super::OrphanOutcome>,
}

fn valid_recover_nonce(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn recover_ipc_paths(nonce: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir();
    (
        dir.join(format!("interconn-recover-req-{nonce}.json")),
        dir.join(format!("interconn-recover-res-{nonce}.json")),
    )
}

fn inspect_orphan_via_helper(name: &str, owned_record: &str) -> Result<Inspection, String> {
    let mut cmd = Command::new(payload("marko-capture.exe")?);
    cmd.arg("--inspect-orphan").arg(name);
    if !owned_record.is_empty() {
        cmd.arg(owned_record);
    }
    let child = cmd
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("[inspect_orphan] Failed to run marko-capture.exe: {e}"))?;
    let out = super::super::probe::collect(child, Duration::from_secs(15))?;
    if let Ok(report) = serde_json::from_slice::<Inspection>(&out.stdout) {
        if report.ok != out.status.success() || report.name != name {
            return Err("Inconsistent orphan inspection result; nothing removed".into());
        }
        return Ok(report);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(format!(
        "[inspect_orphan] Helper exited with {}: {}",
        out.status,
        if stderr.is_empty() {
            "no diagnostic output"
        } else {
            &stderr
        }
    ))
}

fn remove_orphan_via_helper(target: &super::super::OrphanTarget) -> super::super::OrphanOutcome {
    let exe = match payload("marko-capture.exe") {
        Ok(p) => p,
        Err(e) => {
            return super::super::OrphanOutcome {
                name: target.name.clone(),
                instance_id: target.instance_id.clone(),
                ok: false,
                stage: "payload".into(),
                code: "payload_missing".into(),
                error: e,
                need_reboot: false,
                still_in_stale: false,
            };
        }
    };
    let mut cmd = Command::new(exe);
    cmd.arg("--remove-orphan")
        .arg(&target.name)
        .arg(&target.instance_id);
    if !target.owned_record.is_empty() {
        cmd.arg(&target.owned_record);
    }
    let out = match cmd
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return super::super::OrphanOutcome {
                name: target.name.clone(),
                instance_id: target.instance_id.clone(),
                ok: false,
                stage: "spawn_remove_orphan".into(),
                code: "spawn_failed".into(),
                error: format!("Failed to execute marko-capture.exe --remove-orphan: {e}"),
                need_reboot: false,
                still_in_stale: false,
            };
        }
    };
    if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
        return super::super::OrphanOutcome {
            name: target.name.clone(),
            instance_id: v["removed_instance_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or_default()
                .to_owned(),
            ok: v["ok"].as_bool().unwrap_or(false) && out.status.success(),
            stage: v["stage"].as_str().unwrap_or("remove_orphan").to_owned(),
            code: v["code"].as_str().unwrap_or("").to_owned(),
            error: v["error"].as_str().unwrap_or("").to_owned(),
            need_reboot: v["need_reboot"].as_bool().unwrap_or(false),
            still_in_stale: v["still_in_stale"].as_bool().unwrap_or(false),
        };
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    super::super::OrphanOutcome {
        name: target.name.clone(),
        instance_id: target.instance_id.clone(),
        ok: false,
        stage: "remove_orphan".into(),
        code: "helper_failed".into(),
        error: if stderr.is_empty() {
            format!("marko-capture.exe --remove-orphan exited with {}", out.status)
        } else {
            stderr
        },
        need_reboot: false,
        still_in_stale: false,
    }
}

pub(super) fn recover_elevated(nonce: Option<&str>, manifest: &str) -> Result<(), String> {
    // Elevated one-shot cleanup: read-only on data/runtime-state.json; never writes user files.
    // Never touches wg0 or other non-InterconnForward Wintun devices.
    let res_path = nonce
        .filter(|n| valid_recover_nonce(n))
        .map(|n| recover_ipc_paths(n));
    let mut response = ElevatedRecoverResponse::default();
    let run_result: Result<(), String> = (|| {
        let _payload = verify_payload(manifest)?;
        let t = topology(&payload("marko-capture.exe")?)?;
        let plan = build_recovery_plan(&t)?;

        // 1. Stop verified owned leftover processes for this folder first.
        if nonce.is_none() && !plan.foreign_ignored && plan.needed {
            for item in &plan.items {
                if item.kind == RecoveryItemKind::TerminateOwnedProcess {
                    if let (Some(pid), Some(ct), Some(img)) =
                        (item.pid, item.create_time, &item.image)
                    {
                        marko_windows_selector_pipe::terminate_verified_process(pid, ct, img)
                            .map_err(|e| {
                                response.stage = "terminate_owned_process".into();
                                format!("Failed to stop owned PID {pid}: {e}")
                            })?;
                    }
                }
            }
        }

        // These are untrusted inspection requests, not permission to uninstall.
        if let Some((ref req_path, _)) = res_path {
            response.stage = "read_request".into();
            let raw = std::fs::read(req_path).map_err(error)?;
            let req: ElevatedRecoverRequest = serde_json::from_slice(&raw).map_err(error)?;
            let targets = req.targets;
            if (targets.is_empty() && req.inspect_only.is_empty()) || plan.foreign_ignored || plan.items.iter()
                .any(|i| i.kind == RecoveryItemKind::TerminateOwnedProcess)
            {
                return Err("Session not ready for device recovery; inspect and retry".into());
            }
            // 3. Re-verify no live marko-capture.exe is holding a capture adapter after UAC.
            let active_caps = active_captures()?;
            if !active_caps.is_empty() {
                let pids = active_caps
                    .iter()
                    .map(|p| format!("PID {p}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                for target in &targets {
                    response.outcomes.push(super::super::OrphanOutcome {
                        name: target.name.clone(),
                        instance_id: target.instance_id.clone(),
                        ok: false,
                        stage: "post_uac_process_check".into(),
                        code: "active_capture".into(),
                        error: format!(
                            "Active marko-capture.exe ({pids}) is still running after elevation; refusing to remove {} ({})",
                            target.name, target.instance_id
                        ),
                        need_reboot: false,
                        still_in_stale: true,
                    });
                }
                response.stage = "post_uac_process_check".into();
                return Err(format!(
                    "Active marko-capture.exe ({pids}) is still running; refusing orphan adapter removal"
                ));
            }

            response.stage = "post_uac_inspect".into();
            let root = home()?;
            let path = root.join("data/runtime-state.json");
            // Missing/legacy receipts cannot pin a previously unseen device.
            // Report visibility under the administrator token, never uninstall it.
            for name in req.inspect_only {
                if !super::super::is_owned_capture_adapter_name(&name) {
                    return Err("Invalid diagnostic target".into());
                }
                response.inspections.push(inspect_orphan_via_helper(&name, "")?);
            }
            for target in &targets {
                if !super::super::is_owned_capture_adapter_name(&target.name) {
                    return Err("Invalid capture adapter name; refusing inspection".into());
                }
                let receipt = files::read(&path).map_err(error)?;
                let owned = receipt.as_ref()
                    .filter(|s| !s.clean_exit && super::super::norm_path(&s.root_dir)
                        == super::super::norm_path(&root.to_string_lossy()))
                    .and_then(|s| s.capture_adapter.as_deref()).unwrap_or_default();
                let report = inspect_orphan_via_helper(&target.name, owned)?;
                let current = files::read(&path).map_err(error)?;
                let decision = report.verify(target, current.as_ref(), &root.to_string_lossy(), req.binding.as_ref());
                response.inspections.push(report);
                match decision {
                    Ok(verified) => response.outcomes.push(remove_orphan_via_helper(verified.target())),
                    Err(reason) => response.outcomes.push(super::super::OrphanOutcome {
                        name: target.name.clone(),
                        instance_id: target.instance_id.clone(),
                        ok: false,
                        stage: "post_uac_inspect".into(),
                        code: "unverified".into(),
                        error: reason,
                        need_reboot: false,
                        still_in_stale: true,
                    }),
                }
            }
        }

        if let Some(failed) = response.outcomes.iter().find(|o| !o.ok || o.need_reboot || o.still_in_stale) {
            response.stage = failed.stage.clone();
            return Err(failed.error.clone());
        }
        response.ok = true;
        response.stage = "completed".into();
        Ok(())
    })();

    if let Err(ref e) = run_result {
        response.ok = false;
        if response.stage.is_empty() {
            response.stage = "recover_elevated".into();
        }
        response.error = e.clone();
    }
    if let Some((_, ref out_path)) = res_path {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(out_path).map_err(|e| format!("Cannot create recovery result: {e}"))?;
        serde_json::to_writer(&mut file, &response).map_err(error)?;
    }
    run_result
}

fn session_lock(user: &UserFiles) -> Result<std::fs::File, String> {
    let data = home()?.join("data");
    user.run(|| {
        std::fs::create_dir_all(&data)?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(data.join("guardian.lock"))?;
        fs2::FileExt::try_lock_exclusive(&f)?;
        Ok(f)
    })
    .map_err(|e| super::super::PortableBrokerStage::RuntimeLock.format_error(e))
}

fn active_captures() -> Result<Vec<u32>, String> {
    Ok(
        marko_windows_selector_pipe::system::list_runtime_processes()
            .map_err(error)?
            .into_iter()
            .filter(|p| p.exe_name.eq_ignore_ascii_case("marko-capture.exe"))
            .map(|p| p.pid)
            .collect(),
    )
}

// Wait for asynchronous Job/PnP teardown. A failed sample never proves absence.
fn settled_inventory(expected: Option<&str>) -> Result<Value, String> {
    let helper = payload("marko-capture.exe")?;
    let start = Instant::now();
    loop {
        let t = topology(&helper)?;
        if !t["adapters"].is_array() || !t["stale"].is_array() {
            return Err("Incomplete topology; cannot confirm cleanup".into());
        }
        if !expected.is_some_and(|name| {
            live_adapter_names(&t)
                .iter()
                .any(|a| a.eq_ignore_ascii_case(name))
        }) || start.elapsed() >= Duration::from_secs(2)
        {
            return Ok(t);
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn reconcile_dead(nonce: &str, adapter: &str, user: &UserFiles) -> Result<(), String> {
    let root = home()?;
    let data = root.join("data");
    let files = RuntimeFiles::acquire(&data, user.clone(), nonce).map_err(error)?;
    let Some(st) = user
        .run(|| files::read(&data.join("runtime-state.json")))
        .map_err(error)?
    else {
        return Ok(());
    };
    if st.run_id != nonce
        || super::super::norm_path(&st.root_dir) != super::super::norm_path(&root.to_string_lossy())
    {
        return Err("Runtime owner changed; refusing to clean another session".into());
    }
    if st.capture_adapter.as_deref() != Some(adapter) {
        return Err("Runtime adapter changed; run Recover to inspect the actual device".into());
    }
    if let Some(name) = st.capture_adapter.as_deref() {
        let t = settled_inventory(Some(name))?;
        if t["adapters"].as_array().is_some_and(|rows| rows.iter().any(|a|
            a["name"] == name && super::super::supervision::detached_row(&t, a))) {
            guardian::record(user, "adapter.detached", json!({"generation":nonce,"adapter":name}));
        }
        if live_adapter_names(&t)
            .iter()
            .any(|a| a.eq_ignore_ascii_case(name))
        {
            if !super::super::is_owned_capture_adapter_name(name) || !active_captures()?.is_empty()
            {
                return Err("Cannot prove the old adapter is unused; run Recover".into());
            }
            let report = inspect_orphan_via_helper(name, name)?;
            let id = report.observed(name)?.to_owned();
            if !matches_device(2, name, &id) {
                return Err(
                    "Shared adapter GUID changed; refusing to uninstall a replacement".into(),
                );
            }
            let target = super::super::OrphanTarget {
                name: name.into(),
                instance_id: id,
                owned_record: name.into(),
            };
            let result = remove_orphan_via_helper(&target);
            guardian::record(user, "orphan.result", json!(&result));
            let after = settled_inventory(Some(name))?;
            let check = super::super::evaluate_orphan_recovery(
                &[target],
                &[result],
                &live_adapter_names(&after),
            );
            if !check.failures.is_empty() {
                return Err(format!("Recover: {}", check.failures.join("; ")));
            }
        }
    }
    files.clear().map_err(error)?;
    guardian::record(user, "recovery.clean", json!({"generation":nonce}));
    Ok(())
}

pub(super) fn recover(manifest: &str) -> Result<Value, String> {
    recover_inner(manifest, false)
}

fn recover_inner(manifest: &str, startup: bool) -> Result<Value, String> {
    let user = UserFiles::from_parent(std::process::id()).map_err(error)?;
    let _session = session_lock(&user)?;
    guardian::record(&user, "recover.begin", Value::Null);
    let result = recover_locked(manifest, startup, &user);
    match &result {
        Ok(v) => guardian::record(&user, "recover.result", v.clone()),
        Err(e) => guardian::record(&user, "recover.error", json!(e)),
    }
    result
}

fn recover_locked(manifest: &str, startup: bool, user: &UserFiles) -> Result<Value, String> {
    let _payload = verify_payload(manifest)?;
    let root = home()?;
    let root_str = root.to_string_lossy().into_owned();
    let directory = root.join("data");
    std::fs::create_dir_all(&directory).map_err(error)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("runtime.lock"))
        .map_err(error)?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .map_err(|e| format!("Cannot recover while the portable directory is in use: {e}"))?;
    eprintln!("MARKO_STAGE:Inspecting this folder's runtime state and startup stale inventory");
    let t = topology(&payload("marko-capture.exe")?)?;
    let plan = build_recovery_plan(&t)?;

    // The folder receipt narrows candidates; it does not authorize deletion on its own.
    let receipt = files::read(&directory.join("runtime-state.json")).map_err(error)?;
    if startup
        && (!plan.needed
            || plan.foreign_ignored
            || plan
                .items
                .iter()
                .any(|x| x.kind == RecoveryItemKind::TerminateOwnedProcess)
            || !receipt
                .as_ref()
                .is_some_and(|r| matches!(r.schema, 1 | 2) && valid_recover_nonce(&r.run_id)))
    {
        return Err("Live or unverified previous session; use manual Recover".into());
    }
    let schema = receipt.as_ref().map_or(1, |r| r.schema);
    let binding = receipt.as_ref().map(|s| (s.schema, s.run_id.clone()));
    let trusted_owned_adapter = receipt
        .filter(|st| {
            super::super::norm_path(&st.root_dir) == super::super::norm_path(&root_str)
                && !st.clean_exit
        })
        .and_then(|st| st.capture_adapter)
        .unwrap_or_default();

    let mut cleaned = Vec::new();
    let mut need_uac = plan
        .items
        .iter()
        .any(|x| x.kind == RecoveryItemKind::TerminateOwnedProcess && x.requires_elevation);
    for item in &plan.items {
        if item.kind == RecoveryItemKind::TerminateOwnedProcess && !item.requires_elevation {
            if let (Some(pid), Some(ct), Some(img)) = (item.pid, item.create_time, &item.image) {
                match marko_windows_selector_pipe::terminate_verified_process(pid, ct, img) {
                    Ok(true) => cleaned.push(format!("Stopped leftover {} (PID {pid})", item.role)),
                    Ok(false) => cleaned.push(format!(
                        "Verified {} (PID {pid}) had already exited",
                        item.role
                    )),
                    Err(e) if e.raw_os_error() == Some(5) => {
                        need_uac = true;
                    }
                    Err(e) => {
                        return Err(format!(
                            "[terminate_owned_process] Failed to stop leftover {} (PID {pid}): {e}",
                            item.role
                        ));
                    }
                }
            }
        }
    }

    // Process-only elevation deliberately precedes candidate selection. No
    // device verdict from a still-live capture is carried into phase two.
    if need_uac {
        let exe = std::env::current_exe().map_err(error)?;
        let code = marko_windows_selector_pipe::elevate(&exe, "--portable-recover")
            .map_err(|e| format!("Cannot stop elevated leftovers: {e}"))?;
        if code != 0 {
            return Err(format!(
                "Stopping elevated leftovers failed (code {code}); retry Recover"
            ));
        }
        cleaned.push("Elevated process cleanup completed".into());
    }
    let t = settled_inventory(
        (!trusted_owned_adapter.is_empty()).then_some(trusted_owned_adapter.as_str()),
    )?;
    let plan = build_recovery_plan(&t)?;
    if plan
        .items
        .iter()
        .any(|x| x.kind == RecoveryItemKind::TerminateOwnedProcess)
    {
        return Err("An owned process is still running; no device removed. Retry Recover.".into());
    }
    let other_active_captures = active_captures()?;
    // Discover stale InterconnForward/MarkoForward orphan candidates directly from
    // `--topology` `stale` (works even without runtime-state.json, and never touches wg0).
    let stale_candidates = super::super::extract_stale_capture_candidates(&t);
    let mut orphan_targets: Vec<super::super::OrphanTarget> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    let mut inspect_only = Vec::new();

    for (name, _) in &stale_candidates {
        if plan.foreign_ignored || (startup && trusted_owned_adapter != *name)
            || !super::super::is_owned_capture_adapter_name(name)
        {
            refusals.push(format!(
                "[verify] Refusing to remove non-owned stale adapter '{name}'"
            ));
            continue;
        }
        if !other_active_captures.is_empty() {
            let pids = other_active_captures
                .iter()
                .map(|p| format!("PID {p}"))
                .collect::<Vec<_>>()
                .join(", ");
            refusals.push(format!(
                "[active_capture] Active marko-capture.exe ({pids}) is still running; refusing to remove '{name}'"
            ));
            continue;
        }
        let candidate = inspect_orphan_via_helper(name, &trusted_owned_adapter).and_then(|report| {
            let result = report.candidate(name, &trusted_owned_adapter, schema, !startup);
            let diagnostic = !startup && report.inconclusive() && result.is_err()
                && (trusted_owned_adapter.is_empty() || trusted_owned_adapter == *name);
            if diagnostic {
                inspect_only.push(name.clone());
            }
            guardian::record(user, "recover.pre_uac", json!({
                "startup": startup, "request_admin": result.is_ok() || diagnostic, "inspect_only": diagnostic, "inspection": report
            }));
            result
        });
        match candidate {
            Ok(target) => orphan_targets.push(target),
            Err(reason) => refusals.push(reason),
        }
    }

    if plan.foreign_ignored && orphan_targets.is_empty() && refusals.is_empty() {
        return Ok(json!({
            "cleaned": [],
            "remaining": [],
            "preserved": plan.preserves,
            "ready_to_start": true,
            "summary": plan.summary,
        }));
    }
    if !plan.needed && orphan_targets.is_empty() && inspect_only.is_empty() {
        if t["detached"].as_array().is_some_and(|rows| rows.len() >= 4) {
            refusals.push("Windows retains four inactive interfaces. Restart Windows before starting TUN.".into());
        }
        if !refusals.is_empty() {
            return Ok(json!({
                "cleaned": [],
                "remaining": refusals,
                "preserved": plan.preserves,
                "ready_to_start": false,
                "summary": format!(
                    "Found stale capture entry that could not be safely removed automatically: {}",
                    refusals.join("; ")
                ),
            }));
        }
        return Ok(json!({
            "cleaned": [],
            "remaining": [],
            "preserved": plan.preserves,
            "ready_to_start": true,
            "detached": t["detached"],
            "summary": if t["detached"].is_array() {
                "Windows still lists an inactive interface without a device or network configuration. Left it in place; a new adapter will be used."
            } else { "Instance is already clean; nothing to recover. Ready to start." },
        }));
    }

    let mut elevated_outcomes: Vec<super::super::OrphanOutcome> = Vec::new();
    let mut elevated_error: Option<String> = None;

    if !orphan_targets.is_empty() || !inspect_only.is_empty() {
        eprintln!("MARKO_STAGE:Requesting UAC to inspect the adapter again and remove it only if independently verified");
        let mut nonce_bytes = [0u8; 16];
        getrandom::getrandom(&mut nonce_bytes).map_err(error)?;
        let nonce: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let (req_path, res_path) = recover_ipc_paths(&nonce);
        let req_body = serde_json::to_vec(&ElevatedRecoverRequest {
            binding,
            inspect_only: inspect_only.clone(),
            targets: orphan_targets.clone(),
        })
        .map_err(error)?;
        std::fs::write(&req_path, req_body)
            .map_err(|e| format!("[prepare_uac] Failed to write recovery target list: {e}"))?;

        let exe = std::env::current_exe().map_err(error)?;
        let arg = format!("--portable-recover {nonce}");
        let code_res = marko_windows_selector_pipe::elevate(&exe, &arg);

        let parsed_res: Option<ElevatedRecoverResponse> = std::fs::read(&res_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let _ = std::fs::remove_file(&req_path);
        let _ = std::fs::remove_file(&res_path);

        let code = code_res.map_err(|e| {
            if e.raw_os_error() == Some(1223) {
                "[uac_canceled] Administrator approval was canceled (ERROR_CANCELLED / 1223); no device was removed. Click Recover to retry.".into()
            } else {
                format!("[uac_launch] Failed to launch elevated recovery helper: {e}")
            }
        })?;

        if let Some(resp) = parsed_res {
            guardian::record(user, "recover.post_uac", json!({
                "exit_code": code, "stage": resp.stage, "inspections": resp.inspections
            }));
            for name in &inspect_only {
                let detail = match resp.inspections.iter().find(|r| r.name == *name) {
                    Some(r) if r.elevated && r.observed(name).is_ok() =>
                        "Visible to administrator, but no prior device pin. Nothing removed.".to_owned(),
                    Some(r) => r.detail(),
                    None => "Administrator did not return inspection evidence".to_owned(),
                };
                refusals.push(format!("[post_uac_diagnostic] {name}: {detail}"));
            }
            elevated_outcomes = resp.outcomes;
            if !resp.ok || code != 0 {
                elevated_error = Some(format!(
                    "[{}] Elevated cleanup exited with {code}: {}",
                    resp.stage, resp.error
                ));
            }
        } else {
            elevated_error = Some(format!(
                "[elevated_recover] Elevated recovery helper exited with code {code} without structured result"
            ));
        }
    }

    // Re-run the exact same TUN startup inventory check before declaring success or clearing state.
    let t_after = settled_inventory(None)?;
    let post_stale: Vec<String> = t_after["stale"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let eval =
        super::super::evaluate_orphan_recovery(&orphan_targets, &elevated_outcomes, &post_stale);
    cleaned.extend(eval.cleaned);

    let after = build_recovery_plan(&t_after)?;
    let mut remaining: Vec<String> = after
        .items
        .iter()
        .filter(|x| {
            matches!(
                x.kind,
                RecoveryItemKind::TerminateOwnedProcess | RecoveryItemKind::RemoveOwnedAdapter
            )
        })
        .map(|x| x.label.clone())
        .collect();
    if t_after["detached"].as_array().is_some_and(|rows| rows.len() >= 4) {
        remaining.push("Windows retains four inactive interfaces. Restart Windows before starting TUN.".into());
    }
    for stale in post_stale {
        remaining.push(format!("Still present in startup inventory: {stale}"));
    }
    for f in eval.failures {
        if !remaining.contains(&f) {
            remaining.push(f);
        }
    }
    for r in refusals {
        if !remaining.contains(&r) {
            remaining.push(r);
        }
    }
    if let Some(err_msg) = elevated_error {
        if !remaining.iter().any(|r| err_msg.contains(r)) {
            remaining.push(err_msg);
        }
    }

    if !remaining.is_empty() || eval.need_reboot {
        let summary = if eval.need_reboot {
            format!(
                "Orphaned TUN device was uninstalled, but Windows requires a reboot before TUN can start (not auto-rebooted). Details: {}",
                remaining.join("; ")
            )
        } else if remaining.iter().any(|line| line.contains("[post_uac_inspect]") || line.contains("[post_uac_diagnostic]")) {
            format!("Administrator recheck could not verify every adapter for removal. See Details. If still blocked, exit and restart Windows.\n{}", remaining.join("; "))
        } else {
            format!(
                "Recovery did not clear all blocking items; crash marker was kept. {}",
                remaining.join("; ")
            )
        };
        return Ok(json!({
            "cleaned": cleaned,
            "remaining": remaining,
            "preserved": plan.preserves,
            "need_reboot": eval.need_reboot,
            "ready_to_start": false,
            "summary": summary,
        }));
    }

    let state_path = home()?.join("data/runtime-state.json");
    if let Some(current) = files::read(&state_path).map_err(error)? {
        if plan.run_id.as_deref() == Some(current.run_id.as_str()) {
            std::fs::remove_file(&state_path).map_err(error)?;
            cleaned.push("Cleared data/runtime-state.json crash marker".into());
        }
    }
    Ok(json!({
        "cleaned": cleaned,
        "remaining": [],
        "preserved": plan.preserves,
        "need_reboot": false,
        "ready_to_start": true,
        "detached": t_after["detached"],
        "summary": if t_after["detached"].is_array() {
            "Recovery ready. Inactive Windows interface records were retained; a new adapter will be used."
        } else { "Recovery succeeded. No blocking capture devices remain. Ready to start." },
    }))
}

pub(super) fn debug_inspect(payload_in: &Value, manifest: &str) -> Result<Value, String> {
    let _guard = verify_payload(manifest)?;
    let root = home()?;
    let root_dir = root.to_string_lossy();
    let self_pid = std::process::id();
    let active_broker_pid = payload_in["broker_pid"].as_u64();
    // Receipts annotate the list; a damaged receipt must not prevent
    // inspecting engines or devices. Never use this fallback in Recover.
    let mut notes = Vec::new();
    let state = files::read(&root.join("data/runtime-state.json"))
        .unwrap_or_else(|e| {
            notes.push(format!("Cannot mark tracked processes: {e}"));
            None
        })
        .filter(|st| super::super::norm_path(&st.root_dir) == super::super::norm_path(&root_dir));

    let raw_procs = marko_windows_selector_pipe::system::list_runtime_processes()
        .unwrap_or_else(|e| {
            notes.push(format!("Runtime annotation unavailable: {e}"));
            Vec::new()
        });
    let mut processes = Vec::new();
    for p in raw_procs {
        if p.pid == self_pid {
            continue;
        }
        // Display only. A matching basename, or even a file under this root,
        // doesn't imply that this instance started the process.
        let local = p.image_path.as_deref()
            .is_some_and(|img| super::super::path_under_root(img, &root_dir));
        let tracked = local && state.as_ref().is_some_and(|st| {
            st.broker.iter().chain(&st.children).any(|rec| {
                rec.pid == p.pid && super::super::matches_receipt(
                    rec, &observe_live_process(p.pid), &root_dir,
                )
            })
        });
        processes.push(json!({
            "pid": p.pid,
            "name": p.exe_name,
            "owned_folder": local,
            "path_unknown": p.image_path.is_none(),
            "tracked": tracked,
            "active_broker": local && Some(u64::from(p.pid)) == active_broker_pid
                && p.exe_name.eq_ignore_ascii_case("interconn-client.exe"),
        }));
    }

    let child = Command::new(payload("marko-capture.exe")?)
        .arg("--debug-inventory")
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Cannot inspect tunnel devices: {e}"))?;
    let out = super::super::probe::collect(child, Duration::from_secs(20))?;
    if !out.status.success() {
        return Err(format!(
            "Debug inventory failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut report = super::super::json_boundary::object(&out.stdout, "Debug inventory")?;
    if let Some(items) = report["notes"].as_array() {
        notes.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    report["notes"] = json!(notes);
    report["processes"] = json!(processes);
    Ok(report)
}

// This is a GUI one-shot only, not a broker command or a recovery step.
// A fingerprint can only select an observation. Even a direct invocation
// requires a final interactive prompt inside the elevated helper.
pub(super) fn debug_force(request: &Value, manifest: &str) -> Result<Value, String> {
    let token = request["token"].as_str().unwrap_or("");
    if request.as_object().map(|o| o.len()) != Some(2)
        || request["confirmed"] != true
        || token.len() != 64
        || !token.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("Inspect again and confirm exactly one target.".into());
    }
    let _guard = verify_payload(manifest)?;
    let child = match marko_windows_selector_pipe::spawn_elevated(
        &payload("marko-capture.exe")?,
        &format!("--debug-force {token}"),
    ) {
        Ok(child) => child,
        Err(e) if e.raw_os_error() == Some(1223) => return Ok(json!({"result":"canceled"})),
        Err(e) => return Err(format!("Cannot launch administrator confirmation: {e}")),
    };
    if !child.wait_timeout(u32::MAX) {
        return Err("Lost contact with Debug. Check Windows and inspect again.".into());
    }
    match child.exit_code() {
        Some(0) => Ok(json!({"result":"done"})),
        Some(10) => Ok(json!({"result":"canceled"})),
        Some(11) => Err("Target changed, disappeared or is ambiguous. Nothing forced. Inspect again.".into()),
        Some(12) => Ok(json!({"result":"reboot"})),
        Some(13) => Ok(json!({"result":"pending"})),
        Some(14) => Err("Windows operation failed or could not be verified. See the administrator dialog and inspect again.".into()),
        Some(15) => Err("Manual Debug requires administrator confirmation. Inspect again.".into()),
        other => Err(format!("Unexpected Debug exit ({other:?}). Inspect again before acting.")),
    }
}

struct Owned {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<(), String>>>,
    failure: Arc<Mutex<Option<String>>>,
}
impl Owned {
    fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
    fn stop(&mut self) -> Result<(), String> {
        let finished = self.thread.as_ref().is_some_and(|t| t.is_finished());
        self.stop.store(true, Ordering::Release);
        crate::v1::udp::wake_all();
        if let Some(t) = self.thread.take() {
            let result = t.join().map_err(|_| "owned runtime panic".to_string())?;
            if let Err(e) = result {
                if !super::super::supervision::prior_failure(finished, &e) {
                    return Err(e);
                }
                diagnostics::event("WARN", "broker", "supervisor.previous_failure",
                    if e == "WireGuard engine exited" { "WireGuard engine had exited".into() }
                    else { "Supervisor failed before stop; checking resource release independently".into() });
            }
        }
        Ok(())
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn spawn(
    role: &'static str,
    run: impl FnOnce(Arc<AtomicBool>, mpsc::Sender<Result<(), String>>) -> Result<(), String>
        + Send
        + 'static,
) -> Result<Owned, String> {
    let started = Instant::now();
    diagnostics::event("DEBUG", role, "supervisor.start", "Waiting for readiness (timeout_s=90)".into());
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let (tx, rx) = mpsc::channel();
    let failure = Arc::new(Mutex::new(None));
    let report = failure.clone();
    let mut owned = Owned {
        stop,
        failure,
        thread: Some(thread::spawn(move || {
            let result = run(signal, tx.clone());
            diagnostics::event(if result.is_ok() { "INFO" } else { "ERROR" }, role,
                if result.is_ok() { "supervisor.stopped" } else { "supervisor.failed" },
                format!("lifetime_ms={}{}", started.elapsed().as_millis(),
                    if result.is_err() { "; inspect the component and child logs" } else { "" }));
            if let Err(e) = &result {
                if let Ok(mut detail) = report.lock() { *detail = Some(e.clone()); }
                let _ = tx.send(Err(e.clone()));
            }
            result
        })),
    };
    match rx.recv_timeout(Duration::from_secs(90)) {
        Ok(Ok(())) => {
            diagnostics::event("INFO", role, "supervisor.ready", format!("elapsed_ms={}",started.elapsed().as_millis()));
            Ok(owned)
        }
        Ok(Err(e)) => {
            let _ = owned.stop();
            Err(format!("{e}\n{}", crate::v1::diagnostics::path_snapshot()))
        }
        Err(e) => {
            let reason = match e {
                mpsc::RecvTimeoutError::Timeout => "readiness timed out after 90s",
                mpsc::RecvTimeoutError::Disconnected => "worker exited before signaling readiness",
            };
            diagnostics::event("ERROR", role, "supervisor.not_ready", format!("{reason}; stopping worker"));
            let _ = owned.stop();
            Err(format!("{role}: {reason}"))
        }
    }
}
#[derive(Default)]
struct LiveReceipts {
    core: Option<ProcessReceipt>,
    capture: Option<ProcessReceipt>,
    wg: Option<ProcessReceipt>,
    capture_adapter: Option<String>,
    wg_adapter: Option<String>,
}
fn receipt_for(role: &str, pid: u32, fallback_image: &Path) -> ProcessReceipt {
    let id = marko_windows_selector_pipe::inspect_process(pid);
    ProcessReceipt {
        role: role.into(),
        pid,
        create_time: id.create_time,
        image: if id.image.is_empty() {
            fallback_image.to_string_lossy().into_owned()
        } else {
            id.image
        },
    }
}
struct RunReceipts {
    files: Arc<RuntimeFiles>,
    root_dir: String,
    nonce: String,
    broker: ProcessReceipt,
    reserved: String,
}
impl RunReceipts {
    fn write(&self, live: &LiveReceipts) -> Result<(), String> {
        let mut children: Vec<_> = [&live.core, &live.capture, &live.wg]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        // The same PID may serve both roles; Recover must not stop it twice.
        children.dedup_by_key(|r| r.pid);
        let state = RuntimeState {
            schema: 2,
            root_dir: self.root_dir.clone(),
            run_id: self.nonce.clone(),
            clean_exit: false,
            broker: Some(self.broker.clone()),
            children,
            capture_adapter: live
                .capture_adapter
                .clone()
                .or_else(|| live.wg_adapter.clone())
                .or_else(|| Some(self.reserved.clone())),
        };
        let result = self.files.write(&state);
        diagnostics::event(if result.is_ok() { "INFO" } else { "ERROR" }, "broker", "runtime_state.write",
            format!("run={} pid={} {}", self.nonce, self.broker.pid, result.as_ref().err().map_or_else(|| "written".into(), error)));
        result.map_err(error)
    }
}
struct Broker {
    installation: Option<Installation>,
    guid: String,
    nonce: String,
    sid: String,
    receipts: Arc<RunReceipts>,
    forward: Option<Owned>,
    wg: Option<Owned>,
    network: Arc<crate::v1::network::Network>,
    wg_receipt: Arc<Mutex<Option<Vec<u8>>>>,
    live: Arc<Mutex<LiveReceipts>>,
    storage: Option<Value>,
    capture_control: Arc<crate::v1::capture::CaptureControl>,
    /// Each runtime owns a fresh queue: late replies cannot mark a successor failed.
    refresh: Arc<crate::v1::refresh::RefreshControl>,
    /// WireGuard projection refresh trigger/status.
    wg_refresh: Arc<crate::v1::refresh::RefreshControl>,
    /// Running Forward core, for uplink-bound refresh requests.
    core_link: crate::v1::refresh::CoreLink,
    wg_commands: Option<mpsc::Sender<crate::v1::wg::WgCommand>>,
}
fn profile_store(publisher: &str) -> Result<Arc<SealedFileStore>, String> {
    Ok(Arc::new(crate::v1::refresh::SealedFileStore::new(
        home()?.join("data/profile-cache"),
        user_crypto,
    ).scoped(publisher)))
}
impl Broker {
    fn stop_forward(&mut self) -> Result<(), String> {
        let res = if let Some(mut x) = self.forward.take() {
            let started = Instant::now();
            let result = x.stop();
            diagnostics::event(if result.is_ok() { "INFO" } else { "ERROR" }, "forward", "supervisor.join",
                format!("ok={} elapsed_ms={}",result.is_ok(),started.elapsed().as_millis()));
            result
        } else {
            Ok(())
        };
        self.capture_control.reset();
        if res.is_ok() {
            let mut live = self.live.lock().map_err(error)?;
            live.core = None;
            live.capture = None;
            live.capture_adapter = None;
            self.receipts.write(&live)?;
        }
        res
    }
    fn stop_wg(&mut self) -> Result<(), String> {
        self.wg_commands = None;
        let res = if let Some(mut x) = self.wg.take() {
            let started = Instant::now();
            let result = x.stop();
            diagnostics::event(if result.is_ok() { "INFO" } else { "ERROR" }, "wg", "supervisor.join",
                format!("ok={} elapsed_ms={}",result.is_ok(),started.elapsed().as_millis()));
            result
        } else {
            Ok(())
        };
        *self.wg_receipt.lock().map_err(error)? = None;
        if res.is_ok() {
            let mut live = self.live.lock().map_err(error)?;
            live.wg = None;
            live.wg_adapter = None;
            self.receipts.write(&live)?;
        }
        res
    }
    fn stop_all(&mut self) -> Result<(), String> {
        let forward = self.stop_forward();
        let wg = self.stop_wg();
        forward.and(wg)
    }
    fn i(&self) -> Result<&Installation, String> {
        self.installation
            .as_ref()
            .ok_or("No usable device credentials saved for this computer yet".into())
    }
    fn bound(&self) -> Result<crate::v1::egress::Binding, String> {
        let i = self.i()?;
        let t = topology(&payload("marko-capture.exe")?)?;
        let c = t["candidates"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["name"] == i.preferences.uplink))
            .ok_or("Selected uplink is no longer available; choose an uplink in this window")?;
        if c["guid"].as_str() != Some(self.guid.as_str()) {
            return Err("Adapter identity changed; preferences were kept. Re-select the uplink and apply.".into());
        }
        crate::v1::egress::Binding::from_helper(
            payload("marko-capture.exe")?,
            &i.preferences.uplink,
        )
        .map_err(error)
    }
    fn require_admin(&self) -> Result<(), String> {
        if !marko_windows_selector_pipe::system::is_administrator().map_err(error)? {
            return Err("This operation requires explicit UAC approval; no Windows service or route was modified".into());
        }
        Ok(())
    }
    fn start_wg(&mut self) -> Result<(), String> {
        self.start_wg_mode(StartMode::Legacy)
    }
    fn start_wg_mode(&mut self, mode: StartMode) -> Result<(), String> {
        if self.wg.as_ref().is_some_and(Owned::running) {
            return Ok(());
        }
        self.stop_wg()?;
        let i = self.i()?;
        if !i.wg {
            diagnostics::event("DEBUG","wg","startup.skipped","Not enabled for this installation".into());
            return Ok(());
        }
        self.require_admin()?;
        diagnostics::event(
            "INFO",
            "wg",
            "startup.begin",
            format!("WireGuard profile source: {mode:?}"),
        );
        let source = source(i)?;
        let cache = WgCache {
            store: profile_store(source.publisher())?,
            device: i.device.clone(),
        };
        let WireGuard::Configured(c) = cache.acquire(&source, mode)? else {
            diagnostics::event("INFO","wg","startup.skipped","Publisher has no WireGuard profile for this device".into());
            return Ok(());
        };
        let config = c.config().clone();
        let b = Arc::new(self.bound().map_err(|e| format!("bind uplink: {e}"))?);
        crate::v1::egress::check_wg_families(&config, b.name(), b.families())?;
        // WireGuard is isolated from Forward profiles; never block WG startup on
        // Forward policy/dial validation or Forward DoH probes.
        crate::v1::wg::WgSpec::from_projection(&config)
            .map_err(|e| format!("validate WG profile: {e}"))?;
        // The profile name selects a logical port, not a Windows device.
        // Only the shared helper checks the actual NIC and overlay resources,
        // including on reattach. Never migrate another application's wgN.
        let receipt = b.wg_status(&config).map_err(error)?;
        let shared = self.wg_receipt.clone();
        let live = self.live.clone();
        let helper = payload("marko-capture.exe")?;
        let receipts = self.receipts.clone();
        let control = refresh::RefreshControl::new(
            i.preferences.refresh_route,
            i.preferences.refresh_interval_secs,
            Some(crate::v1::wg::revision(&config)),
        );
        control.set_retry(i.preferences.refresh_retry_secs);
        self.wg_refresh = control.clone();
        let link = self.core_link.clone();
        let (commands, inbox) = mpsc::channel();
        self.wg_commands = Some(commands);
        let network = self.network.clone();
        self.wg = Some(spawn("wg", move |stop, ready| {
            struct Clear(Arc<Mutex<Option<Vec<u8>>>>, Arc<Mutex<LiveReceipts>>);
            impl Drop for Clear {
                fn drop(&mut self) {
                    if let Ok(mut r) = self.0.lock() {
                        *r = None;
                    }
                    if let Ok(mut l) = self.1.lock() {
                        l.wg = None;
                        l.wg_adapter = None;
                    }
                }
            }
            let _clear = Clear(shared.clone(), live.clone());
            let (engine, spec, result) =
                crate::v1::wg::launch_shared(&network, &helper, &config, b.wg_uplink())?;
            diagnostics::event(
                "INFO",
                "wg",
                "engine.ready",
                format!(
                    "WireGuard up on {} ifIndex {} (luid={}, changed={}, pending peers: {})",
                    network.name(),
                    result.if_index,
                    result.luid,
                    result.changed,
                    result.pending_peers.len()
                ),
            );
            if let Ok(mut l) = live.lock() {
                l.wg = Some(receipt_for("wg", engine.pid(), &helper));
                l.wg_adapter = Some(network.name().to_owned());
                let _ = receipts.write(&l);
            }
            *shared.lock().map_err(|_| "WG receipt unavailable")? = Some(receipt);
            if mode != StartMode::Cached {
                cache.save(Some(&config));
            }
            ready.send(Ok(())).map_err(|_| "UI closed")?;
            let families_binding = Arc::clone(&b);
            let receipt_binding = Arc::clone(&b);
            let monitor = Box::new(Arc::clone(&b).observe_uplink("WG"));
            let publish = shared.clone();
            crate::v1::wg::WgSupervisor {
                cache: Some(cache),
                engine,
                spec,
                uplink: b.wg_uplink(),
                config,
                source,
                control,
                link,
                families: Box::new(move |c| {
                    crate::v1::egress::check_wg_families(c, families_binding.name(), families_binding.families())
                }),
                receipt: Box::new(move |c| receipt_binding.wg_status(c).map_err(error)),
                publish_receipt: Box::new(move |bytes| {
                    if let Ok(mut r) = publish.lock() {
                        *r = Some(bytes);
                    }
                }),
                monitor: Some(monitor),
            }
            .run(&stop, &inbox, || Ok(()))
        })?);
        Ok(())
    }
    /// Re-pins a running WireGuard engine to the newly selected uplink in place.
    fn rebind_wg(&mut self) -> Result<(), String> {
        let commands = self.wg_commands.clone().ok_or("WireGuard is not running")?;
        let b = Arc::new(self.bound()?);
        let (reply, answer) = mpsc::channel();
        let uplink = b.wg_uplink();
        let families_binding = Arc::clone(&b);
        let receipt_binding = Arc::clone(&b);
        let monitor: Box<dyn std::any::Any + Send> = Box::new(Arc::clone(&b).observe_uplink("WG"));
        commands
            .send(crate::v1::wg::WgCommand::Rebind {
                uplink,
                families: Box::new(move |c| {
                    crate::v1::egress::check_wg_families(c, families_binding.name(), families_binding.families())
                }),
                receipt: Box::new(move |c| receipt_binding.wg_status(c).map_err(error)),
                monitor: Some(monitor),
                reply,
            })
            .map_err(|_| "WireGuard supervisor is gone".to_string())?;
        answer
            .recv_timeout(Duration::from_secs(75))
            .map_err(|_| "WireGuard did not confirm the uplink change".to_string())?
    }
    fn start_forward(&mut self) -> Result<(), String> {
        self.start_forward_selected(StartMode::Legacy, Default::default())
    }
    fn start_forward_selected(
        &mut self,
        mode: StartMode,
        choices: std::collections::BTreeMap<String, crate::v1::Member>,
    ) -> Result<(), String> {
        if self.forward.as_ref().is_some_and(Owned::running) {
            return Ok(());
        }
        self.stop_forward()?;
        let mixed = {
            let i = self.i()?;
            VerifiedMixedListener::validate(&i.preferences.mixed, "marko").map_err(error)?
        };
        let requested_port = if mixed.port() != 0 {
            mixed.port()
        } else {
            self.i()?.port
        };
        let bind_ip = mixed.bind_ip();
        let bind_failure = std::net::TcpListener::bind((bind_ip, requested_port))
            .map_err(|e| ("mixed TCP", e))
            .and_then(|_tcp| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, requested_port))
                .map_err(|e| ("loopback UDP", e))).err();
        let bind_reason = bind_failure.map(|(stage,e)| crate::v1::transport::report::io_reason(stage, &e));
        let active_port = if bind_reason.is_none() {
            requested_port
        } else if mixed.port() == 0 {
            let fresh = super::super::free_port().map_err(error)?;
            diagnostics::event("WARN", "forward", "port.reselected",
                format!("requested={requested_port} replacement={fresh} {}", bind_reason.as_deref().unwrap_or_default()));
            self.installation.as_mut().unwrap().port = fresh;
            self.persist()?;
            fresh
        } else {
            return Err(format!(
                "Configured mixed proxy port {bind_ip}:{requested_port} is unavailable: {}. Choose another port or set port 0 for auto-selection.", bind_reason.unwrap_or_default()
            ));
        };
        if self.i()?.port != active_port {
            self.installation.as_mut().unwrap().port = active_port;
            self.persist()?;
        }
        let i = self.i()?;
        let capture = i.preferences.tun_enabled();
        if capture {
            self.require_admin()?;
        }
        let source = source(i)?;
        let b = self.bound()?;
        diagnostics::event("INFO", "forward", "startup.begin",
            format!("mixed_port={active_port} auth={} tun_requested={capture} uplink_ifindex={} refresh_route={:?} interval_s={}",
                mixed.auth_required(), b.wg_uplink().index, i.preferences.refresh_route, i.preferences.refresh_interval_secs));
        let store = profile_store(source.publisher())?;
        let (pair, origin) = refresh::start_profile(
            mode,
            &source,
            &i.device,
            &i.preferences.profile,
            store.as_ref(),
        )?;
        let label = match &origin {
            refresh::Origin::Publisher { .. } => "publisher",
            refresh::Origin::ExplicitCache { .. } => "cached",
            refresh::Origin::OfflineCache { .. } => "offline_cache",
        };
        diagnostics::event(
            "INFO",
            "forward",
            "profile.loaded",
            format!("origin={label} revision={}", origin.revision()),
        );
        let mut pair = pair
            .with_egress_families(b.name(), b.families())
            .map_err(error)?;
        for (group, member) in choices {
            pair.policy_mut().select(&group, member)
                .map_err(|_|"Saved manual selection is no longer valid; review the nodes and restart")?;
        }
        pair.wg_check = Some(b.portable_wg_check(self.network.clone(), self.wg_receipt.clone()));
        let device = i.device.clone();
        let profile = i.preferences.profile.clone();
        let generation = refresh::RefreshControl::new(
            i.preferences.refresh_route,
            i.preferences.refresh_interval_secs,
            Some(origin.revision().to_owned()),
        );
        generation.set_retry(i.preferences.refresh_retry_secs);
        if let crate::v1::refresh::Origin::OfflineCache { reason, .. } = &origin {
            generation.record(
                crate::v1::refresh::Outcome::OfflineFallback,
                None,
                reason.clone(),
            );
        }
        let refresh = crate::v1::forward::Refresh::new(
            source,
            device.clone(),
            profile.clone(),
            generation.clone(),
        )
        .with_store(Some(store.clone()))
        .with_link(self.core_link.clone());
        let port = std::num::NonZeroU16::new(active_port).ok_or("invalid portable port")?;
        let auth = if mixed.auth_required() {
            let pw = user_crypto(&i.password, false)?;
            Some(crate::v1::forward::IngressAuth::custom(mixed.username(), &pw).map_err(error)?)
        } else {
            None
        };
        self.refresh = generation;
        let nonce = self.nonce.clone();
        let sid = self.sid.clone();
        let helper = payload("marko-capture.exe")?;
        let exe = payload("sing-box.exe")?;
        let helper_for_rec = helper.clone();
        let exe_for_rec = exe.clone();
        let live = self.live.clone();
        let receipts = self.receipts.clone();
        let capture_control = self.capture_control.clone();
        capture_control.reset();
        let b = b.for_portable(self.wg_receipt.clone());
        self.forward = Some(spawn("forward", move |stop, ready| {
            struct ClearForward(Arc<Mutex<LiveReceipts>>, Arc<crate::v1::capture::CaptureControl>);
            impl Drop for ClearForward {
                fn drop(&mut self) {
                    self.1.reset();
                    if let Ok(mut l) = self.0.lock() {
                        l.core = None;
                        l.capture = None;
                        l.capture_adapter = None;
                    }
                }
            }
            let _clear = ClearForward(live.clone(), capture_control.clone());
            let pipe =
                marko_windows_selector_pipe::Pipe::portable(&sid, &nonce, true).map_err(error)?;
            crate::v1::forward::supervise_bound_with_options(
                pair,
                &exe,
                bind_ip,
                port,
                auth,
                Some(pipe),
                if capture {
                    Some(helper.as_path())
                } else {
                    None
                },
                Some(refresh),
                stop,
                || {
                    origin.persist_ready(store.as_ref(), &device, &profile);
                    ready.send(Ok(())).map_err(|_| "UI closed")
                },
                if capture { Some(b) } else { None },
                Some(capture_control),
                move |core_pid, cap_pid, adapter| {
                    if let Ok(mut l) = live.lock() {
                        l.core = core_pid.map(|p| receipt_for("sing-box", p, &exe_for_rec));
                        l.capture = cap_pid.map(|p| receipt_for("capture", p, &helper_for_rec));
                        l.capture_adapter = adapter;
                        let _ = receipts.write(&l);
                    }
                },
            )
            .map_err(error)
        })?);
        Ok(())
    }
    fn start_mode(&mut self, mode: StartMode) -> Result<(), String> {
        let existing = self.wg.as_ref().is_some_and(Owned::running);
        self.start_wg_mode(mode)
            .map_err(|e| format!("WireGuard startup: {e}"))?;
        if let Err(e) = self.start_forward_selected(mode, Default::default()) {
            if !existing {
                if self.wg.is_some() {
                    diagnostics::event("WARN", "wg", "startup.rollback", "Forward failed; stopping newly started WireGuard".into());
                }
                self.stop_wg().map_err(|stop| format!("Forward startup: {e}; WG rollback: {stop}"))?;
            }
            return Err(format!("Forward startup: {e}"));
        }
        if mode == StartMode::Cached && self.i()?.preferences.refresh_after_cached_start {
            self.refresh.after_cached_start();
            if self.wg.is_some() {
                self.wg_refresh.after_cached_start();
            }
        }
        Ok(())
    }
    fn persist(&mut self) -> Result<(), String> {
        let i = self.i()?;
        let bytes = user_crypto(
            &serde_json::to_vec(&json!({
                "installation": i,
                "uplink_guid": self.guid,
                "machine_id": marko_windows_selector_pipe::system::machine_guid().map_err(error)?
            }))
            .map_err(error)?,
            true,
        )?;
        // Never persist proxy password or device token in preferences.json.
        self.storage = Some(json!({
            "credential": B64.encode(bytes),
            "preferences": {
                "profile": i.preferences.profile,
                "mode": i.preferences.mode,
                "tun_capture": i.preferences.tun_enabled(),
                "mixed": i.preferences.mixed,
                "refresh_route": i.preferences.refresh_route,
                "refresh_interval_secs": i.preferences.refresh_interval_secs,
                "refresh_retry_secs": i.preferences.refresh_retry_secs,
                "refresh_after_cached_start": i.preferences.refresh_after_cached_start,
                "base": i.base
            }
        }));
        Ok(())
    }
    fn selected_uplink(
        pref: &Preferences,
    ) -> Result<(String, crate::v1::egress::UplinkFamilies), String> {
        let t = topology(&payload("marko-capture.exe")?)?;
        VerifiedPreferences::validate(pref.clone(), &candidates(&t)).map_err(error)?;
        let c = t["candidates"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["name"] == pref.uplink))
            .ok_or("Selected uplink is no longer in the available candidate list; click Rescan or choose another uplink")?;
        let guid = c["guid"]
            .as_str()
            .map(str::to_owned)
            .ok_or("missing selected interface GUID")?;
        let families = crate::v1::egress::UplinkFamilies::new(
            c["ipv4"].as_bool().unwrap_or(false),
            c["ipv6"].as_bool().unwrap_or(false),
        )
        .map_err(error)?;
        Ok((guid, families))
    }
    fn install(&mut self, p: Value) -> Result<Value, String> {
        let c = Credentials::parse(
            p["base"].as_str().unwrap_or(""),
            p["token"].as_str().unwrap_or(""),
        )?;
        let s = c.source().map_err(error)?;
        let dir = s.catalog_detail()?;
        let raw_pref: Preferences =
            serde_json::from_value(p["preferences"].clone()).map_err(error)?;
        let pref = raw_pref.normalized("interconn").map_err(error)?;
        let (guid, families) = Self::selected_uplink(&pref)?;
        dir.require_ready(&dir.device_id, &pref.profile)?;
        let pair = s
            .pair_detail(&dir.device_id, &pref.profile)?
            .with_egress_families(&pref.uplink, families)
            .map_err(error)?;
        crate::v1::path_probe::before_change(&pair, &payload("sing-box.exe")?)?;
        let wg_cfg = s.wireguard_detail()?;
        if let WireGuard::Configured(ref w) = wg_cfg {
            crate::v1::egress::check_wg_families(w.config(), &pref.uplink, families)?;
        }
        let wg = matches!(wg_cfg, WireGuard::Configured(_));
        if wg || pref.tun_enabled() {
            self.require_admin()?
        }
        let custom_pw = p["proxy_password"].as_str().unwrap_or("").trim();
        let password = if !custom_pw.is_empty() {
            super::super::validate_proxy_password(custom_pw).map_err(error)?;
            custom_pw.to_owned()
        } else {
            let mut random = [0u8; 24];
            getrandom::getrandom(&mut random).map_err(error)?;
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let port = if pref.mixed.port != 0 {
            pref.mixed.port
        } else {
            super::super::free_port().map_err(error)?
        };
        let i = Installation {
            base: c.base,
            device: dir.device_id,
            operator_sid: self.sid.clone(),
            token: user_crypto(c.token.as_bytes(), true)?,
            password: user_crypto(password.as_bytes(), true)?,
            wg,
            port,
            preferences: pref,
        };
        let was_f = self.forward.as_ref().is_some_and(Owned::running);
        let was_w = self.wg.as_ref().is_some_and(Owned::running);
        self.stop_all()?;
        let old = self.installation.replace(i);
        let old_guid = std::mem::replace(&mut self.guid, guid);
        let result = self
            .start_mode(StartMode::Latest)
            .and_then(|_| self.persist());
        if let Err(e) = result {
            let cleanup = self.stop_all();
            self.installation = old;
            self.guid = old_guid;
            let restore = (|| {
                cleanup?;
                if was_w {
                    self.start_wg()?;
                }
                if was_f {
                    self.start_forward()?;
                }
                Ok::<_, String>(())
            })();
            diagnostics::event(if restore.is_ok() { "WARN" } else { "ERROR" }, "broker", "install.rollback",
                format!("previous_runtime_restored={}", restore.is_ok()));
            return Err(match restore {
                Ok(()) => format!("Failed to start with new configuration; restored previous state: {e}"),
                Err(r) => format!("Failed to start with new configuration: {e}; kept previous preferences, but restore failed: {r}"),
            });
        }
        self.forward_reply()
    }
    // A live Forward thread proves neither a capture lease nor TUN readiness.
    fn forward_reply(&self) -> Result<Value, String> {
        if !self.forward.as_ref().is_some_and(Owned::running) {
            return Err("Forward stopped during startup. Check Logs.".into());
        }
        let message = if !self.i()?.preferences.tun_enabled() {
            "Local proxy only; TUN disabled in settings"
        } else if self.live.lock().map_err(error)?.capture.as_ref().is_some_and(|r| self.network.capture_alive(r.pid))
            && self.capture_control.status()["phase"] == "running"
        {
            "Forward started with TUN capture and local proxy"
        } else {
            "Local proxy only; TUN not confirmed. Traffic may bypass the proxy. Check Logs."
        };
        Ok(json!(message))
    }

    fn stop_reply(&self, message: &str) -> Result<Value, String> {
        if self.network.release_error().is_some() {
            self.network.recheck_pending(&payload("marko-capture.exe")?)
                .map_err(|e| format!("{message}. {e}"))?;
        }
        if self.network.detached() {
            return Ok(json!(format!("{message}. Windows retains an inactive interface; switching adapter identity.")));
        }
        Ok(json!(message))
    }

    fn control(&mut self, raw: Value) -> Result<Value, String> {
        let req = super::super::parse_request(&serde_json::to_vec(&raw).map_err(error)?)
            .map_err(error)?;
        match req {
            Request::Status => {
                let i = self.i()?;
                let f_running = self.forward.as_ref().is_some_and(Owned::running);
                let w_running = self.wg.as_ref().is_some_and(Owned::running) && self.network.wireguard_ready();
                let tun_enabled = i.preferences.tun_enabled();
                let cache_saved_ms = (|| {
                    let store =
                        profile_store(Source::canonical_base(&i.base).ok()?.as_str()).ok()?;
                    let f = store.saved_ms(&i.device, &i.preferences.profile)?;
                    if i.wg && !w_running {
                        let wg = WgCache {
                            store,
                            device: i.device.clone(),
                        };
                        Some(f.min(wg.saved_ms()?))
                    } else {
                        Some(f)
                    }
                })();
                let mut capture_status = self.capture_control.status();
                let (tun_running, capture_adapter) = self
                    .live
                    .lock()
                    .ok()
                    .map(|l| {
                        (
                            f_running && tun_enabled && l.capture.as_ref().is_some_and(|r| self.network.capture_alive(r.pid)) && capture_status["phase"] == "running",
                            l.capture_adapter.clone().or_else(|| l.wg_adapter.clone()),
                        )
                    })
                    .unwrap_or((false, None));
                if !tun_running && capture_status["phase"] == "running" {
                    capture_status["phase"] = json!(if f_running && tun_enabled { "waiting" } else { "idle" });
                }
                let mixed = VerifiedMixedListener::validate(&i.preferences.mixed, "marko")
                    .unwrap_or_else(|_| {
                        VerifiedMixedListener::validate(&MixedListenerConfig::default(), "interconn")
                            .unwrap()
                    });
                Ok(json!({
                    "forward": if f_running { "Running" } else { "Stopped" },
                    "wg": if w_running { "Running" } else { "Stopped" },
                    "wg_configured": i.wg,
                    "cache_saved_ms": cache_saved_ms,
                    "device": i.device,
                    "preferences": i.preferences,
                    "port": i.port,
                    "mixed_running": f_running,
                    "listen_addr": mixed.bind_ip().to_string(),
                    "allow_lan": mixed.allow_lan(),
                    "username": mixed.username(),
                    "auth_required": mixed.auth_required(),
                    "tun_enabled": tun_enabled,
                    "tun_running": tun_running,
                    "capture_adapter": capture_adapter,
                    "capture_status": capture_status,
                    "adapter_release_error": self.network.release_error(),
                    "refresh": self.refresh.snapshot(),
                    "wg_refresh": self.wg_refresh.snapshot(),
                    "portable": true,
                    "log_pid":std::process::id(),"log_events":crate::v1::diagnostics::events(),
                    "traffic": crate::v1::diagnostics::traffic_snapshot(),
                    "tun_events":format!("Forward counters (broker lifetime): {}",crate::v1::diagnostics::forward_summary()),
                    "path_probe": crate::v1::diagnostics::path_snapshot(),
                    "forward_reason": self.forward.as_ref()
                        .and_then(|worker| worker.failure.lock().ok()?.clone()),
                    "capture_diagnostic": if f_running && tun_enabled && !tun_running { diagnostics::capture_snapshot() } else { String::new() },
                    "forward_error": if self.forward.as_ref().is_some_and(|x| !x.running()) {
                        crate::v1::diagnostics::snapshot()
                    } else {
                        String::new()
                    }
                }))
            }
            Request::RestartCapture => {
                if !self.forward.as_ref().is_some_and(Owned::running) || !self.i()?.preferences.tun_enabled() {
                    return Err("Start Forward with TUN enabled first".into());
                }
                self.capture_control.request_retry().map_err(error)?;
                Ok(json!("TUN restart requested; waiting for confirmation"))
            }
            Request::SetCaptureRetries { retries } => {
                let limit = crate::v1::capture::RetryLimit::new(retries).ok_or("Capture retry limit must be 0-10")?;
                self.capture_control.set_limit(limit);
                Ok(json!("Capture retry limit updated for this portable session"))
            }
            Request::Reload | Request::ReloadCurrent | Request::ReloadDirect => {
                let trigger = match req {
                    Request::ReloadCurrent => refresh::Trigger::Current,
                    Request::ReloadDirect => refresh::Trigger::Direct,
                    _ => refresh::Trigger::Manual,
                };
                let f_running = self.forward.as_ref().is_some_and(Owned::running);
                let w_running = self.wg.as_ref().is_some_and(Owned::running);
                if !f_running && !w_running {
                    return Err("Start Forward or WireGuard before reloading configuration".into());
                }
                if !f_running && trigger != refresh::Trigger::Manual {
                    return Err("Start Forward first to use an explicit refresh path".into());
                }
                if f_running {
                    self.refresh.enqueue(trigger);
                }
                if w_running {
                    self.wg_refresh.enqueue(trigger);
                }
                let scope = match (f_running, w_running) {
                    (true, true) => "Forward and WireGuard",
                    (true, false) => "Forward",
                    (false, true) => "WireGuard",
                    (false, false) => unreachable!(),
                };
                Ok(json!(format!(
                    "Configuration reload requested for {scope} ({trigger:?})"
                )))
            }
            Request::Topology => topology(&payload("marko-capture.exe")?),
            Request::Start | Request::StartLatest | Request::StartCached => {
                self.start_mode(match req {
                    Request::StartCached => StartMode::Cached,
                    Request::StartLatest => StartMode::Latest,
                    _ => StartMode::Legacy,
                })?;
                self.forward_reply()
            }
            Request::StartWg => {
                self.start_wg()?;
                if !self.roles().wg || !self.network.wireguard_ready() {
                    return Err("WireGuard did not become ready. Check the configured profile.".into());
                }
                Ok(json!("Portable WireGuard started"))
            }
            Request::StopForward => {
                self.stop_forward()?;
                self.stop_reply("Forward stopped")
            }
            Request::StopWg => {
                self.stop_wg()?;
                self.stop_reply("WireGuard stopped")
            }
            Request::StopAll => {
                self.stop_all()?;
                self.stop_reply("Portable instance stopped")
            }
            Request::Configure {
                start_mode,
                preferences,
                proxy_password,
            } => {
                let default_user = self
                    .installation
                    .as_ref()
                    .map(|x| x.preferences.mixed.username.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("interconn")
                    .to_owned();
                let preferences = preferences.normalized(&default_user).map_err(error)?;
                let new_pw_enc = if let Some(pw) = proxy_password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    super::super::validate_proxy_password(pw).map_err(error)?;
                    Some(user_crypto(pw.as_bytes(), true)?)
                } else {
                    None
                };
                let (old, old_pw, old_port) = {
                    let i = self.i()?;
                    (i.preferences.clone(), i.password.clone(), i.port)
                };
                let old_guid = self.guid.clone();
                let was_f = self.forward.as_ref().is_some_and(Owned::running);
                let was_w = self.wg.as_ref().is_some_and(Owned::running);
                // No new topology is being acquired. Do not make release depend on
                // an API fetch, re-probing a lost uplink, or stopping the mixed listener.
                if old.withdraws_capture_only(&preferences, new_pw_enc.is_some()) {
                    self.installation.as_mut().unwrap().preferences = preferences.clone();
                    if let Err(e) = self.persist() {
                        self.installation.as_mut().unwrap().preferences = old;
                        return Err(e);
                    }
                    if was_f {
                        if let Err(e) = self.capture_control.disable() {
                            self.installation.as_mut().unwrap().preferences = old;
                            self.storage = None;
                            return Err(e.into());
                        }
                    }
                    for ctl in [&self.refresh, &self.wg_refresh] {
                        ctl.set_route(preferences.refresh_route);
                        ctl.set_interval(preferences.refresh_interval_secs);
                        ctl.set_retry(preferences.refresh_retry_secs);
                    }
                    if let Some(detail) = self.network.release_error() {
                        // The preference and stop have committed. Keep the warning visible
                        // without inviting an automatic rollback to capture.
                        return Ok(json!(format!(
                            "TUN disabled; adapter release unconfirmed. {detail}"
                        )));
                    }
                    return if was_f {
                        self.forward_reply()
                    } else {
                        Ok(json!("TUN disabled in settings"))
                    };
                }
                let (guid, families) = Self::selected_uplink(&preferences)?;
                let restart_needed = self
                    .refresh
                    .snapshot()
                    .is_some_and(|s| s.outcome == crate::v1::refresh::Outcome::RestartRequired);
                let only_refresh_settings = !restart_needed
                    && new_pw_enc.is_none()
                    && old.profile == preferences.profile
                    && old.uplink == preferences.uplink
                    && old_guid == guid
                    && old.mode == preferences.mode
                    && old.tun_enabled() == preferences.tun_enabled()
                    && old.mixed == preferences.mixed;
                if only_refresh_settings {
                    {
                        let inst = self.installation.as_mut().unwrap();
                        inst.preferences.refresh_route = preferences.refresh_route;
                        inst.preferences.refresh_interval_secs = preferences.refresh_interval_secs;
                        inst.preferences.refresh_after_cached_start =
                            preferences.refresh_after_cached_start;
                        inst.preferences.refresh_retry_secs = preferences.refresh_retry_secs;
                    }
                    self.refresh.set_route(preferences.refresh_route);
                    self.refresh.set_interval(preferences.refresh_interval_secs);
                    self.refresh.set_retry(preferences.refresh_retry_secs);
                    self.wg_refresh.set_route(preferences.refresh_route);
                    self.wg_refresh.set_interval(preferences.refresh_interval_secs);
                    self.wg_refresh.set_retry(preferences.refresh_retry_secs);
                    self.persist()?;
                    diagnostics::event("INFO", "refresh", "settings.applied",
                        format!("route={:?} interval_s={} restart=false", preferences.refresh_route, preferences.refresh_interval_secs));
                    return Ok(json!("Updated background refresh settings without restarting Forward or WireGuard"));
                }
                let i = self.i()?;
                let base_source = source(i)?;
                let fetch_source = if was_f && old.uplink == preferences.uplink && old_guid == guid {
                    crate::v1::refresh::source_for(&base_source, preferences.refresh_route, &self.core_link)
                        .map_err(|e| format!("Could not validate settings via selected route: {e}"))?
                } else {
                    base_source.duplicate()
                };
                let pair = if start_mode == StartMode::Cached {
                    if was_f || (was_w && (old.uplink != preferences.uplink || old_guid != guid)) {
                        return Err(
                            "Stop running roles before changing the cached startup configuration"
                                .into(),
                        );
                    }
                    refresh::start_profile(
                        start_mode,
                        &base_source,
                        &i.device,
                        &preferences.profile,
                        profile_store(base_source.publisher())?.as_ref(),
                    )?
                    .0
                } else {
                    fetch_source
                        .ready_pair_detail(&i.device, &preferences.profile)
                        .map_err(error)?
                }
                .with_egress_families(&preferences.uplink, families)
                .map_err(error)?;
                crate::v1::path_probe::before_change(&pair, &payload("sing-box.exe")?)?;
                if preferences.tun_enabled() {
                    self.require_admin()?
                }
                let changed = old.uplink != preferences.uplink || old_guid != guid;
                self.stop_forward()?;
                {
                    let inst = self.installation.as_mut().unwrap();
                    inst.preferences = preferences.clone();
                    if let Some(enc) = new_pw_enc {
                        inst.password = enc;
                    }
                    if preferences.mixed.port != 0 {
                        inst.port = preferences.mixed.port;
                    }
                }
                self.guid = guid;
                let mut wg_rebound = false;
                let result = (|| {
                    if was_w {
                        self.wg_refresh.set_route(preferences.refresh_route);
                        self.wg_refresh.set_interval(preferences.refresh_interval_secs);
                        self.wg_refresh.set_retry(preferences.refresh_retry_secs);
                        if changed {
                            self.rebind_wg()?;
                            wg_rebound = true;
                        }
                    }
                    if was_f {
                        self.start_forward()?
                    }
                    self.persist()?;
                    Ok::<_, String>(())
                })();
                if let Err(e) = result {
                    let _ = self.stop_forward();
                    {
                        let inst = self.installation.as_mut().unwrap();
                        inst.preferences = old.clone();
                        inst.password = old_pw;
                        inst.port = old_port;
                    }
                    self.guid = old_guid;
                    let restored = (|| {
                        if was_w {
                            self.wg_refresh.set_route(old.refresh_route);
                            self.wg_refresh.set_interval(old.refresh_interval_secs);
                            self.wg_refresh.set_retry(old.refresh_retry_secs);
                            if wg_rebound {
                                if self.rebind_wg().is_err() {
                                    self.stop_wg()?;
                                    self.start_wg()?;
                                }
                            } else if !self.wg.as_ref().is_some_and(Owned::running) {
                                self.start_wg()?;
                            }
                        }
                        if was_f {
                            self.start_forward()?;
                        }
                        Ok::<_, String>(())
                    })();
                    diagnostics::event(if restored.is_ok() { "WARN" } else { "ERROR" }, "broker", "configure.rollback",
                        format!("previous_runtime_restored={} wg_rebound={wg_rebound}", restored.is_ok()));
                    return Err(format!(
                        "Candidate configuration failed: {e}; restored previous settings, restart result: {restored:?}"
                    ));
                }
                if was_f {
                    return self.forward_reply();
                }
                let msg = if changed && was_w {
                    "Applied settings; WireGuard outer UDP was re-pinned in place without dropping the shared adapter"
                } else {
                    "Applied profile, uplink, mixed listener, TUN capture, and refresh route settings"
                };
                Ok(json!(msg))
            }
            Request::ProxyAccess => {
                let i = self.i()?;
                let mixed = VerifiedMixedListener::validate(&i.preferences.mixed, "marko")
                    .map_err(error)?;
                let host = if mixed.bind_ip().is_unspecified() {
                    "127.0.0.1".to_owned()
                } else {
                    mixed.bind_ip().to_string()
                };
                let (socks, http) = if mixed.auth_required() {
                    let password =
                        String::from_utf8(user_crypto(&i.password, false)?).map_err(error)?;
                    (
                        format!("socks5://{}:{password}@{host}:{}", mixed.username(), i.port),
                        format!("http://{}:{password}@{host}:{}", mixed.username(), i.port),
                    )
                } else {
                    (
                        format!("socks5://{host}:{}", i.port),
                        format!("http://{host}:{}", i.port),
                    )
                };
                Ok(json!({
                    "socks": socks,
                    "http": http,
                    "listen_addr": mixed.bind_ip().to_string(),
                    "port": i.port,
                    "allow_lan": mixed.allow_lan(),
                    "auth_required": mixed.auth_required(),
                }))
            }
            Request::Nodes | Request::Select { .. } => {
                if !self.forward.as_ref().is_some_and(Owned::running) {
                    return Err("Forward is not running".into());
                }
                let exchange = |b: &[u8]| {
                    marko_windows_selector_pipe::exchange_portable(
                        &self.nonce,
                        true,
                        b,
                        std::process::id(),
                    )
                    .map_err(error)
                };
                if let Request::Select { group, member } = req {
                    if exchange(
                        &serde_json::to_vec(&json!({"op":"select","group":group,"member":member}))
                            .map_err(error)?,
                    )? != b"ok"
                    {
                        return Err("Node selection was rejected".into());
                    }
                    let v: Value =
                        serde_json::from_slice(&exchange(br#"{"op":"view"}"#)?).map_err(error)?;
                    if v["groups"][&group]["selected"]
                        != serde_json::to_value(member).map_err(error)?
                    {
                        return Err("Node selection read-back mismatch; not reported as succeeded".into());
                    }
                    Ok(v)
                } else {
                    serde_json::from_slice(&exchange(br#"{"op":"view"}"#)?).map_err(error)
                }
            }
        }
    }
}
impl Broker {
    fn roles(&self) -> Roles {
        let forward = self.forward.as_ref().is_some_and(Owned::running);
        Roles {
            forward,
            wg: self.wg.as_ref().is_some_and(Owned::running),
            tun: forward
                && self
                    .installation
                    .as_ref()
                    .is_some_and(|i| i.preferences.tun_enabled()),
        }
    }

    fn identity(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(&(&self.installation, &self.guid)).map_err(error)?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }

    fn restore(&mut self, input: &Value) -> Result<Value, String> {
        let wanted: Roles = serde_json::from_value(input["roles"].clone()).map_err(error)?;
        if !wanted.active() || self.roles().active() || input["identity"] != self.identity()? {
            return Err(
                "Saved session changed or unavailable; verify settings and start manually".into(),
            );
        }
        if wanted.wg {
            self.start_wg()?;
        }
        if wanted.forward {
            // Only a Guardian-authored proxy handoff may request a cache-only resume.
            let mode = if wanted.proxy_only() && input["cached_proxy"] == true {
                StartMode::Cached
            } else {
                StartMode::Legacy
            };
            self.start_forward_selected(
                mode,
                serde_json::from_value(input["choices"].clone()).map_err(error)?,
            )?;
        }
        if self.roles() != wanted || (wanted.wg && !self.network.wireguard_ready()) {
            return Err("Recovery could not restore the previous Forward / WireGuard roles".into());
        }
        if wanted.tun && (self.capture_control.status()["phase"] != "running"
            || !self.live.lock().map_err(error)?.capture.as_ref().is_some_and(|r| self.network.capture_alive(r.pid))) {
            return Err("Recovery could not restore TUN; proxy-only fallback refused".into());
        }
        Ok(json!("Previous runtime restored"))
    }
}

pub(super) fn worker(nonce: &str, sid: &str, parent: u32, manifest: &str) -> Result<(), String> {
    let result = run_worker(nonce, sid, parent, manifest);
    if let Err(e) = &result {
        if let Ok(user) = UserFiles::from_parent(parent) {
            guardian::record(&user, "worker.error", json!(e));
        }
    }
    result
}
fn run_worker(nonce: &str, sid: &str, parent: u32, manifest: &str) -> Result<(), String> {
    use super::super::PortableBrokerStage as Stage;
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    // Admission is sent only after AssignProcessToJobObject succeeds.
    if receive(&mut input, 32).map_err(|e| Stage::Job.format_error(e))? != nonce.as_bytes()
        || !valid_recover_nonce(nonce)
    {
        return Err(Stage::Job.format_error("Missing worker admission"));
    }
    let _payload = verify_payload(manifest).map_err(|e| Stage::PayloadVerify.format_error(e))?;
    let current_sid = marko_windows_selector_pipe::system::current_user_sid().map_err(|e| {
        Stage::SidMismatch.format_error(format!("Unable to query current Windows user SID: {e}"))
    })?;
    if current_sid.trim() != sid {
        return Err(Stage::SidMismatch.format_error(
            "Temporary elevation must use the same Windows user account; no network runtime was started or credential saved",
        ));
    }
    let watch = marko_windows_selector_pipe::ProcessWatch::open(parent)
        .map_err(|e| Stage::ParentWatch.format_error(e))?;
    let user = UserFiles::from_parent(parent).map_err(|e| Stage::ParentWatch.format_error(e))?;
    let root = home()?;
    let data = root.join("data");
    let files = RuntimeFiles::acquire(&data, user.clone(), nonce).map_err(|e| {
        Stage::RuntimeLock.format_error(format!("Cannot acquire the portable directory lock: {e}"))
    })?;
    // A new lock owner may replace an empty/stale marker, but never erase
    // evidence for still-live children or an adapter that may need recovery.
    let previous = user
        .run(|| files::read(&data.join("runtime-state.json")))
        .map_err(|e| {
            Stage::RecoveryRequired
                .format_error(format!("Cannot read previous runtime receipt: {e}"))
        })?;
    if let Some(previous) = previous {
        let root_str = root.to_string_lossy();
        let adapter_names = if previous.capture_adapter.is_some()
            && super::super::norm_path(&previous.root_dir) == super::super::norm_path(&root_str)
        {
            live_adapter_names(
                &topology(&payload("marko-capture.exe")?)
                    .map_err(|e| Stage::RecoveryRequired.format_error(e))?,
            )
        } else {
            Vec::new()
        };
        let plan = RuntimeState::plan_recovery(
            Some(&previous),
            &root_str,
            observe_live_process,
            &adapter_names,
        );
        if plan.items.iter().any(|item| {
            matches!(
                item.kind,
                RecoveryItemKind::TerminateOwnedProcess | RecoveryItemKind::RemoveOwnedAdapter
            )
        }) {
            return Err(Stage::RecoveryRequired.format_error("Verified leftovers from a previous run remain. Use Recover before starting another runtime."));
        }
    }
    let files = Arc::new(files); // Keep the lock through disk-writer drain.
    let _logs = crate::v1::diagnostic_disk::start_disk(data.join("logs"), nonce, move |work| {
        user.run(work)
    });
    diagnostics::event(
        "INFO",
        "broker",
        "runtime_lock.acquired",
        format!("run={nonce} pid={}", std::process::id()),
    );
    let initial = load_local().unwrap_or_else(|e| {
        diagnostics::event("WARN", "broker", "session.unavailable", e);
        None
    });
    let (installation, guid) = initial
        .map(|(i, g)| (Some(i), g))
        .unwrap_or((None, String::new()));
    let self_exe = std::env::current_exe().map_err(error)?;
    let broker_receipt = receipt_for("broker", std::process::id(), &self_exe);
    let network = crate::v1::network::Network::new()?;
    let mut b = Broker {
        installation,
        guid,
        nonce: nonce.into(),
        sid: sid.into(),
        receipts: Arc::new(RunReceipts {
            files: files.clone(),
            root_dir: root.to_string_lossy().into_owned(),
            nonce: nonce.into(),
            broker: broker_receipt,
            reserved: network.name().into(),
        }),
        forward: None,
        wg: None,
        network,
        wg_receipt: Arc::new(Mutex::new(None)),
        live: Arc::new(Mutex::new(LiveReceipts::default())),
        storage: None,
        capture_control: Arc::new(crate::v1::capture::CaptureControl::default()),
        refresh: crate::v1::refresh::RefreshControl::new(
            Default::default(),
            crate::v1::refresh::DEFAULT_PERIOD_SECS,
            None,
        ),
        wg_refresh: crate::v1::refresh::RefreshControl::new(
            Default::default(),
            crate::v1::refresh::DEFAULT_PERIOD_SECS,
            None,
        ),
        core_link: crate::v1::refresh::core_link(),
        wg_commands: None,
    };
    b.receipts.write(&LiveReceipts::default())?;
    send(&mut output, b.network.name().as_bytes()).map_err(error)?;
    let mut shutdown = false;
    let mut operation_id = 0u64;
    let mut status_log = crate::v1::status_log::StatusLog::default();
    while watch.alive() && !shutdown {
        let frame =
            receive(&mut input, 1024 * 1024).map_err(|e| Stage::PipePoll.format_error(e))?;
        let raw = frame.as_slice();
        {
            let started = Instant::now();
            let mut is_status = false;
            let mut operation = None;
            let result = (|| {
                let v = super::super::json_boundary::object(raw, "portable IPC")?;
                let action = v["action"].as_str().ok_or("missing portable action")?;
                // This is a portable UI preference, not part of the control protocol.
                // Internal guardian health/resume messages must not reset it.
                if matches!(action, "control" | "install") {
                    crate::v1::dns::set_trace(v["dns_trace"] == true);
                }
                // Never log IPC data or arbitrary labels, including on invalid requests.
                operation = crate::v1::status_log::operation(action, v["payload"]["op"].as_str());
                if let Some(op) = operation {
                    operation_id += 1;
                    diagnostics::event("INFO", "broker", "operation.begin", format!("id={operation_id} op={op}"));
                }
                match action {
                    "resume-generation" => b.restore(&v),
                    "health" => Ok(Value::Null),
                    "idle-shutdown" if b.roles().active() => Err("Runtime is active. Nothing was stopped. Choose Stop All first.".into()),
                    "control" => {
                        is_status = v["payload"]["op"] == "status";
                        b.control(v["payload"].clone())
                    }
                    "install" => b.install(v["payload"].clone()),
                    "forget" => {
                        b.stop_all()?;
                        b.installation = None;
                        b.guid.clear();
                        b.storage = None;
                        Ok(json!("stopped and forgotten; preferences retained"))
                    }
                    "shutdown" | "idle-shutdown" => {
                        b.stop_all()?;
                        shutdown = true;
                        Ok(json!("stopped"))
                    }
                    _ => Err("unsupported portable action".into()),
                }
            })();
            let storage = b.storage.take();
            if is_status {
                if let Some((level, name, message)) =
                    status_log.observe(Instant::now(), started.elapsed(), result.is_ok())
                {
                    diagnostics::event(level, "broker", name, message);
                }
            }
            if let Some(op) = operation {
                let roles = b.roles();
                diagnostics::event(if result.is_ok() { "INFO" } else { "ERROR" }, "broker",
                    if result.is_ok() { "operation.ok" } else { "operation.failed" },
                    format!("id={operation_id} op={op} elapsed_ms={} forward_worker={} wg_worker={} tun_requested={}",
                        started.elapsed().as_millis(), roles.forward, roles.wg, roles.tun));
            }
            let reply = match result {
                Ok(v) => json!({"ok":true,"value":v,"storage":storage}),
                Err(e) => json!({"ok":false,"error":e,"storage":storage}),
            };
            let roles = b.roles();
            let detached = b.network.detached();
            // Only acknowledge a parked adapter after Forward published the
            // capture withdrawal. Never infer release merely from a Down row.
            let parked = if detached
                && roles.proxy_only()
                && b.capture_control.status()["phase"] == "idle"
                && b.live.lock().map_err(error)?.capture.is_none()
            {
                b.installation.as_ref().map(|i| i.wg)
            } else {
                None
            };
            let response = serde_json::to_vec(&json!({
                "reply":reply, "status":is_status, "roles":roles, "identity":b.identity()?,
                "detached":detached, "parked_proxy_wg":parked
            }))
            .map_err(error)?;
            send(&mut output, &response).map_err(|e| Stage::PipePoll.format_error(e))?;
        }
    }
    if !shutdown {
        b.stop_all()?;
    }
    // Keep the receipt until Guardian has verified the Job and adapter are gone.
    let finalized = b.receipts.write(&LiveReceipts::default());
    diagnostics::event(
        if finalized.is_ok() { "INFO" } else { "ERROR" },
        "broker",
        "runtime_state.final",
        format!(
            "run={nonce} {}",
            finalized
                .as_ref()
                .err()
                .map_or("clean shutdown", |e| e.as_str())
        ),
    );
    finalized
}

pub(super) fn probe_broker(
    nonce: &str,
    sid: &str,
    parent: u32,
    manifest: &str,
) -> Result<(), String> {
    use super::super::PortableBrokerStage as Stage;
    let _payload = verify_payload(manifest).map_err(|e| Stage::PayloadVerify.format_error(e))?;
    let watch = marko_windows_selector_pipe::ProcessWatch::open(parent)
        .map_err(|e| Stage::ParentWatch.format_error(e))?;
    let mut pipe = marko_windows_selector_pipe::Pipe::portable_detailed(sid, nonce, false)
        .map_err(|e| Stage::PipeCreate.format_error(e))?;
    let mut done = false;
    while watch.alive() && !done {
        pipe.poll_detailed(|raw| {
            let r =
                super::super::json_boundary::object(raw, "portable probe").and_then(|v| {
                    match v["action"].as_str() {
                        Some("preflight") => {
                            done = true;
                            inventory(manifest,false)
                        }
                        Some("shutdown") => {
                            done = true;
                            Ok(json!("stopped"))
                        }
                        _ => Err("read-only probe operation required".into()),
                    }
                });
            serde_json::to_vec(&match r {
                Ok(v) => json!({"ok":true,"value":v}),
                Err(e) => json!({"ok":false,"error":e}),
            })
            .unwrap_or_default()
        })
        .map_err(|e| Stage::PipePoll.format_error(e))?;
        // One-shot read-only elevated query: even cancellation cannot leave an idle broker.
        thread::sleep(if done {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(20)
        });
    }
    Ok(())
}
