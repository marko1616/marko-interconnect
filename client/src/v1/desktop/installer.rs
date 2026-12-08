//! Elevated payload staging, reversible SCM update, and scoped removal.
use super::*;
fn register(name: &str, mode: &str, adopt: bool) -> Result<(), String> {
    let m = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(error)?;
    let exe = bin(CLIENT)?;
    let info = ServiceInfo {
        name: name.into(),
        display_name: match name {
            MANAGER => "Marko 控制服務",
            WG => "Marko WireGuard 內網",
            _ => "Marko 正向代理",
        }
        .into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![mode.into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    match m.open_service(
        name,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(s) => {
            let old = s.query_config().map_err(error)?;
            let text = old.executable_path.to_string_lossy();
            if !super::super::owned_command(&text, &exe.to_string_lossy(), mode) && !adopt {
                return Err(format!("LEGACY_SERVICE: {name} 仍指向舊解壓目錄。請在本視窗選擇『接管舊版服務』；沒有修改原註冊。"));
            }
            if s.query_status().map_err(error)?.current_state != ServiceState::Stopped {
                return Err(format!("{name} must be stopped before upgrade"));
            }
            s.change_config(&info).map_err(error)?;
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            m.create_service(&info, ServiceAccess::QUERY_STATUS)
                .map_err(error)?;
        }
        Err(e) => return Err(error(e)),
    };
    Ok(())
}
// Read-only elevated bridge recovery: no credentials, SCM mutation or route changes.
// Execute a private copy of verified bytes, never the writable unpacked helper.
fn stage_probe(
    files: &std::collections::BTreeMap<String, String>,
) -> Result<tempfile::TempDir, String> {
    let app = std::env::current_exe()
        .map_err(error)?
        .parent()
        .ok_or("application root missing")?
        .to_owned();
    let stage = tempfile::Builder::new()
        .prefix("probe-")
        .tempdir_in(root()?.join("private"))
        .map_err(error)?;
    for n in [
        "marko-capture.exe",
        "Marko.Native.exe",
        "sing-box.exe",
        "libcronet.dll",
    ] {
        let bytes = std::fs::read(app.join("bin").join(n)).map_err(error)?;
        if files.get(n) != Some(&format!("{:x}", Sha256::digest(&bytes))) {
            return Err(format!("預檢元件雜湊不符：{n}"));
        }
        std::fs::write(stage.path().join(n), bytes).map_err(error)?;
    }
    Ok(stage)
}
pub(super) fn preflight(manifest: &str) -> Result<Value, String> {
    let files = serde_json::from_str(manifest).map_err(error)?;
    let stage = stage_probe(&files)?;
    topology(&stage.path().join("marko-capture.exe"))
}
pub(super) fn install(p: &Value, manifest: &str) -> Result<Value, String> {
    let previous = if p["upgrade"].as_bool() == Some(true) {
        Some(load()?)
    } else {
        None
    };
    let creds = if let Some(i) = &previous {
        Credentials::parse(
            &i.base,
            &String::from_utf8(crypto(&i.token, false)?).map_err(error)?,
        )?
    } else {
        Credentials::parse(
            p["base"].as_str().ok_or("missing base")?,
            p["token"].as_str().ok_or("missing token")?,
        )?
    };
    let source = creds.source().map_err(error)?;
    let catalog = source.catalog().map_err(error)?;
    let wg = matches!(source.wireguard().map_err(error)?, WireGuard::Configured(_));
    let app = std::env::current_exe()
        .map_err(error)?
        .parent()
        .ok_or("no application root")?
        .to_owned();
    let files: std::collections::BTreeMap<String, String> =
        serde_json::from_str(manifest).map_err(error)?;
    let required = [
        CLIENT,
        "marko-capture.exe",
        "Marko.Native.exe",
        "sing-box.exe",
        "libcronet.dll",
        "wintun.dll",
    ];
    if files.len() != required.len() || required.iter().any(|n| !files.contains_key(*n)) {
        return Err("此建置沒有完整的內嵌元件清單；請使用完整 ZIP".into());
    }
    let mut verified = Vec::new();
    for name in required {
        let bytes = std::fs::read(app.join("bin").join(name)).map_err(error)?;
        if format!("{:x}", Sha256::digest(&bytes)) != files[name] {
            return Err(format!("元件雜湊不符：{name}；沒有安裝"));
        }
        verified.push((name, bytes));
    }
    // Never execute a writable unpacked payload elevated, even after hashing it.
    // Stage the already-read verified bytes into the protected private directory.
    ps(json!({"op":"prepare"}))?;
    let _probe_guard = stage_probe(&files)?;
    let probe_path = _probe_guard.path().join("marko-capture.exe");
    let t = topology(&probe_path)?;

    let pref: Preferences = if let Some(i) = &previous {
        i.preferences.clone()
    } else {
        serde_json::from_value(p["preferences"].clone()).map_err(error)?
    };
    let pref = VerifiedPreferences::validate(pref, &candidates(&t)).map_err(error)?;
    if pref.0.mode == Mode::Capture
        && status(FORWARD).ok() != Some(ServiceState::Running)
        && (!t["stale"].as_array().is_some_and(Vec::is_empty)
            || !t["collision"].as_array().is_some_and(Vec::is_empty))
    {
        return Err("偵測到既有 Marko 介面或位址衝突；沒有安裝路由，請改用僅代理或先恢復".into());
    }
    let families = t["candidates"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"] == pref.0.uplink))
        .ok_or("所選出口已不可用")
        .and_then(|c| {
            crate::v1::egress::UplinkFamilies::new(
                c["ipv4"].as_bool().unwrap_or(false),
                c["ipv6"].as_bool().unwrap_or(false),
            )
            .map_err(|e| e)
        })?;
    let pair = source
        .ready_pair(&catalog.device_id, &pref.0.profile)
        .map_err(error)?
        .with_egress_families(&pref.0.uplink, families)
        .map_err(error)?;
    crate::v1::path_probe::before_change(&pair, &_probe_guard.path().join("sing-box.exe"))?;
    let sid = if let Some(i) = &previous {
        i.operator_sid.as_str()
    } else {
        p["operator_sid"].as_str().ok_or("operator missing")?
    };
    if !marko_windows_selector_pipe::valid_operator_sid(sid) {
        return Err("invalid operator".into());
    }
    // All preflight above is read-only. Create the secure directory atomically before writing bytes.
    ps(json!({"op":"prepare"}))?;
    // Detect conflicts before stopping any existing worker.
    for (name, mode) in [
        (FORWARD, "v1-desktop-forward-service"),
        (WG, "v1-desktop-wg-service"),
        (MANAGER, "v1-manager-service"),
    ] {
        if let Ok(service) = scm()?.open_service(name, ServiceAccess::QUERY_CONFIG) {
            let cmd = service.query_config().map_err(error)?.executable_path;
            if !super::super::owned_command(
                &cmd.to_string_lossy(),
                &bin(CLIENT)?.to_string_lossy(),
                mode,
            ) && (name == MANAGER || p["adopt_legacy"] != true)
            {
                return Err(format!("LEGACY_SERVICE: {name} 不屬於此受保護安裝；沒有停止或改寫。請確認『接管先前註冊的 Marko 服務』後再啟用。"));
            }
        }
    }
    ps_script(
        json!({"op":"snapshot"}),
        include_str!("install-transaction.ps1"),
    )?;
    let applied = (|| {
        for name in [FORWARD, WG, MANAGER] {
            if status(name).is_ok() {
                stop_service(name)?;
            }
        }
        if pref.0.mode == Mode::Capture {
            let after = topology(&probe_path)?;
            if !after["stale"].as_array().is_some_and(Vec::is_empty)
                || !after["collision"].as_array().is_some_and(Vec::is_empty)
            {
                return Err("仍有未知 Marko 介面／位址衝突；未開始接管".into());
            }
        }
        for (name, bytes) in verified {
            let path = bin(name)?;
            if path.exists() {
                let meta = std::fs::symlink_metadata(&path).map_err(error)?;
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err("reparse payload rejected".into());
                }
            }
            let tmp = path.with_extension("new");
            std::fs::write(&tmp, bytes).map_err(error)?;
            std::fs::rename(tmp, path).map_err(error)?;
        }
        let mut password = [0u8; 24];
        getrandom::getrandom(&mut password).map_err(error)?;
        let password = password
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let i = Installation {
            base: creds.base,
            device: catalog.device_id,
            operator_sid: sid.to_owned(),
            token: crypto(creds.token.as_bytes(), true)?,
            password: if let Some(i) = &previous {
                i.password.clone()
            } else {
                crypto(password.as_bytes(), true)?
            },
            wg,
            port: super::super::free_port().map_err(error)?,
            preferences: pref.0,
        };
        save(&i)?;
        std::fs::write(root()?.join("public/payload.json"), manifest).map_err(error)?;
        register(
            FORWARD,
            "v1-desktop-forward-service",
            p["adopt_legacy"] == true,
        )?;
        register(WG, "v1-desktop-wg-service", p["adopt_legacy"] == true)?;
        register(MANAGER, "v1-manager-service", false)?;
        ps(json!({"op":"acl","sid":sid}))?;
        start_service(MANAGER)?;
        request(Request::Start)
    })();
    match applied {
        Ok(v) => {
            ps_script(
                json!({"op":"commit"}),
                include_str!("install-transaction.ps1"),
            )?;
            Ok(v)
        }
        Err(e) => {
            let recovery = ps_script(
                json!({"op":"restore"}),
                include_str!("install-transaction.ps1"),
            );
            Err(format!("安裝失敗：{e}；還原結果：{recovery:?}"))
        }
    }
}
pub(super) fn uninstall() -> Result<Value, String> {
    let _ = load()?; // Do not adopt unknown directories or registrations for deletion.
    let m = scm()?;
    let own = bin(CLIENT)?;
    for (name, mode) in [
        (FORWARD, "v1-desktop-forward-service"),
        (WG, "v1-desktop-wg-service"),
        (MANAGER, "v1-manager-service"),
    ] {
        let s = m
            .open_service(name, ServiceAccess::QUERY_CONFIG)
            .map_err(error)?;
        if !super::super::owned_command(
            &s.query_config()
                .map_err(error)?
                .executable_path
                .to_string_lossy(),
            &own.to_string_lossy(),
            mode,
        ) {
            return Err(format!(
                "{name}: registration ownership not confirmed; nothing deleted"
            ));
        }
    }
    for name in [FORWARD, WG, MANAGER] {
        stop_service(name)?;
        m.open_service(name, ServiceAccess::DELETE)
            .map_err(error)?
            .delete()
            .map_err(error)?;
    }
    // Removal never touches any adapter or historical route.
    let r = root()?;
    std::fs::remove_dir_all(&r).map_err(error)?;
    Ok(json!("服務與受保護憑證已移除；沒有刪除任何既有網卡或路由"))
}
