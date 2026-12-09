//! Native Windows installer transaction journal (replaces `install-transaction.ps1`).
//! Fixed application-owned journal under `ProgramData\MarkoDesktop\private\install-journal`.

use super::*;
use serde::{Deserialize, Serialize};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;

const TRACKED_SERVICES: [(&str, &str); 3] = [
    (FORWARD, "v1-desktop-forward-service"),
    (WG, "v1-desktop-wg-service"),
    (MANAGER, "v1-manager-service"),
];

const TRACKED_FILES: [&str; 8] = [
    r"bin\marko-interconnect-dispatcher-client.exe",
    r"bin\marko-capture.exe",
    r"bin\interconn-iced-ui.exe",
    r"bin\sing-box.exe",
    r"bin\libcronet.dll",
    r"bin\wintun.dll",
    r"private\config.json",
    r"public\payload.json",
];

#[derive(Serialize, Deserialize)]
struct ServiceSnapshot {
    name: String,
    path: String,
    display: String,
    start: String,
    running: bool,
    sddl: String,
}

#[derive(Serialize, Deserialize)]
struct JournalReceipt {
    services: Vec<ServiceSnapshot>,
    files: Vec<String>,
}

fn journal_dir() -> Result<PathBuf, String> {
    Ok(root()?.join("private").join("install-journal"))
}

fn sc_exe() -> Result<PathBuf, String> {
    Ok(marko_windows_selector_pipe::system_directory()
        .map_err(error)?
        .join("sc.exe"))
}

fn sc_sdshow(name: &str) -> Result<String, String> {
    let out = Command::new(sc_exe()?)
        .args(["sdshow", name])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(error)?;
    if !out.status.success() {
        return Err("Cannot save existing service ACL".into());
    }
    let sddl: String = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("D:"))
        .collect();
    if sddl.is_empty() {
        return Err("Cannot save existing service ACL".into());
    }
    Ok(sddl)
}

fn sc_sdset(name: &str, sddl: &str) -> Result<(), String> {
    let out = Command::new(sc_exe()?)
        .args(["sdset", name, sddl])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(error)?;
    if !out.status.success() {
        return Err("SCM ACL recovery failed".into());
    }
    Ok(())
}

fn start_type_label(start: ServiceStartType) -> &'static str {
    match start {
        ServiceStartType::AutoStart => "Auto",
        ServiceStartType::OnDemand => "Manual",
        ServiceStartType::Disabled => "Disabled",
        ServiceStartType::BootStart => "Boot",
        ServiceStartType::SystemStart => "System",
    }
}

fn parse_start_type(label: &str) -> ServiceStartType {
    match label {
        "Auto" | "Automatic" => ServiceStartType::AutoStart,
        "Disabled" => ServiceStartType::Disabled,
        "Boot" => ServiceStartType::BootStart,
        "System" => ServiceStartType::SystemStart,
        _ => ServiceStartType::OnDemand,
    }
}

fn open_existing_service(
    m: &ServiceManager,
    name: &str,
    access: ServiceAccess,
) -> Result<Option<windows_service::service::Service>, String> {
    match m.open_service(name, access) {
        Ok(s) => Ok(Some(s)),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => Ok(None),
        Err(e) => Err(error(e)),
    }
}

pub(super) fn snapshot() -> Result<String, String> {
    let root_dir = root()?;
    let journal = journal_dir()?;
    if journal.exists() {
        return Err("Previous interrupted installation needs Restore before retry".into());
    }
    std::fs::create_dir_all(&journal).map_err(error)?;
    let result = (|| -> Result<String, String> {
        let m = scm()?;
        let mut states = Vec::new();
        for (name, _) in TRACKED_SERVICES {
            let Some(svc) = open_existing_service(
                &m,
                name,
                ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
            )?
            else {
                continue;
            };
            let cfg = svc.query_config().map_err(error)?;
            let account = cfg
                .account_name
                .as_ref()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !account.is_empty()
                && !account.eq_ignore_ascii_case("LocalSystem")
                && !account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
            {
                return Err("Cannot migrate a custom service account automatically".into());
            }
            let st = svc.query_status().map_err(error)?;
            let sddl = sc_sdshow(name)?;
            states.push(ServiceSnapshot {
                name: name.to_owned(),
                path: cfg.executable_path.to_string_lossy().into_owned(),
                display: cfg.display_name.to_string_lossy().into_owned(),
                start: start_type_label(cfg.start_type).to_owned(),
                running: st.current_state == ServiceState::Running,
                sddl,
            });
        }

        let mut present = Vec::new();
        for rel in TRACKED_FILES {
            let src = root_dir.join(rel);
            if !src.exists() {
                continue;
            }
            let meta = std::fs::symlink_metadata(&src).map_err(error)?;
            if meta.file_attributes() & 0x400 != 0 {
                return Err("Reparse file rejected".into());
            }
            let dst = journal.join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(error)?;
            }
            std::fs::copy(&src, &dst).map_err(error)?;
            present.push(rel.to_owned());
        }

        let receipt = JournalReceipt {
            services: states,
            files: present,
        };
        std::fs::write(
            journal.join("receipt.json"),
            serde_json::to_vec_pretty(&receipt).map_err(error)?,
        )
        .map_err(error)?;
        Ok("saved".into())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&journal);
    }
    result
}

pub(super) fn restore() -> Result<String, String> {
    let root_dir = root()?;
    let journal = journal_dir()?;
    let receipt_path = journal.join("receipt.json");
    if !receipt_path.is_file() {
        return Err("No complete installer recovery receipt; no service changed".into());
    }
    let receipt: JournalReceipt =
        serde_json::from_slice(&std::fs::read(&receipt_path).map_err(error)?).map_err(error)?;
    let valid_names: [&str; 3] = [FORWARD, WG, MANAGER];
    if receipt
        .services
        .iter()
        .any(|s| !valid_names.contains(&s.name.as_str()))
        || receipt
            .files
            .iter()
            .any(|f| !TRACKED_FILES.contains(&f.as_str()))
    {
        return Err("Invalid recovery receipt".into());
    }

    let m = scm()?;
    let image = bin(CLIENT)?;
    let image_str = image.to_string_lossy();
    // Recheck exact registrations before stopping anything, not after cleanup.
    for (name, mode) in TRACKED_SERVICES {
        if let Some(svc) = open_existing_service(&m, name, ServiceAccess::QUERY_CONFIG)? {
            let current_path = svc
                .query_config()
                .map_err(error)?
                .executable_path
                .to_string_lossy()
                .into_owned();
            let own = super::super::owned_command(&current_path, &image_str, mode);
            let old: Vec<_> = receipt
                .services
                .iter()
                .filter(|s| s.name == name)
                .collect();
            let unchanged = old.len() == 1 && current_path == old[0].path;
            if !(own || unchanged) {
                return Err("SCM registration changed outside this installation; no service stopped".into());
            }
        }
    }

    for (name, _) in TRACKED_SERVICES {
        if open_existing_service(&m, name, ServiceAccess::QUERY_STATUS)?.is_some() {
            stop_service(name)?;
        }
    }

    for rel in TRACKED_FILES {
        let dst = root_dir.join(rel);
        if receipt.files.iter().any(|f| f == rel) {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(error)?;
            }
            std::fs::copy(journal.join(rel), &dst).map_err(error)?;
        } else if dst.exists() {
            std::fs::remove_file(&dst).map_err(error)?;
        }
    }

    for (name, mode) in TRACKED_SERVICES {
        let old = receipt.services.iter().find(|s| s.name == name);
        let current = open_existing_service(
            &m,
            name,
            ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE,
        )?;
        match (old, current) {
            (Some(o), Some(svc)) => {
                let info = ServiceInfo {
                    name: name.into(),
                    display_name: o.display.clone().into(),
                    service_type: ServiceType::OWN_PROCESS,
                    start_type: parse_start_type(&o.start),
                    error_control: ServiceErrorControl::Normal,
                    executable_path: PathBuf::from(&o.path),
                    launch_arguments: vec![],
                    dependencies: vec![],
                    account_name: None,
                    account_password: None,
                };
                svc.change_config(&info)
                    .map_err(|_| "SCM configuration recovery failed".to_owned())?;
                sc_sdset(name, &o.sddl)?;
            }
            (Some(_), None) => {
                return Err("Existing service disappeared during recovery; retained journal".into());
            }
            (None, Some(svc)) => {
                let current_path = svc
                    .query_config()
                    .map_err(error)?
                    .executable_path
                    .to_string_lossy()
                    .into_owned();
                if !super::super::owned_command(&current_path, &image_str, mode) {
                    return Err("Refusing to delete a foreign service registration".into());
                }
                svc.delete()
                    .map_err(|_| "Cannot remove incomplete own registration".to_owned())?;
            }
            (None, None) => {}
        }
    }

    for name in [WG, FORWARD, MANAGER] {
        if receipt
            .services
            .iter()
            .any(|s| s.name == name && s.running)
        {
            start_service(name)?;
        }
    }
    std::fs::remove_dir_all(&journal).map_err(error)?;
    Ok("restored".into())
}

pub(super) fn commit() -> Result<String, String> {
    let journal = journal_dir()?;
    if journal.exists() {
        std::fs::remove_dir_all(&journal).map_err(error)?;
    }
    Ok("committed".into())
}
