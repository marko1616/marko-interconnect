//! Interactive operator entry. Never runs during build or ordinary service startup.
mod choices;
use choices::*;
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
};
use windows_service::{
    service::{ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
fn input(label: &str) -> Result<String, String> {
    print!("{label}: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut s = String::new();
    if io::stdin().read_line(&mut s).map_err(|e| e.to_string())? == 0 {
        return Err("Input closed; cancelled".into());
    }
    Ok(s.trim().to_owned())
}
fn choose<T: Copy>(prompt: &str, allowed: &[(&str, T)]) -> Result<T, String> {
    loop {
        let raw = input(prompt)?;
        if raw.eq_ignore_ascii_case("q") {
            return Err("Cancelled".into());
        }
        if let Some(value) = parse(&raw, allowed) {
            return Ok(value);
        }
        println!("Unknown choice. Select a listed option or q to cancel.");
    }
}
fn file(label: &str) -> Result<OsString, String> {
    let s = input(label)?;
    let s = s
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(&s);
    let p = PathBuf::from(s);
    if !p.is_absolute() || !p.is_file() {
        return Err("An existing absolute file path is required".into());
    };
    Ok(s.into())
}
pub fn setup() -> Result<(), String> {
    println!("Marko Windows services — run elevated. No firewall/kill switch is installed.\n1 Create forward service (Wintun TUN or explicit proxy)\n3 Create independent WG\n4 Start existing service\n5 Stop existing service\n6 Inspect existing service\n7 Remove stopped service\nEnter anything else to cancel.");
    let mode = input("Choice")?;
    let target = match mode.as_str() {
        "1" => Target::Forward,
        "3" => Target::WireGuard,
        "4" | "5" | "6" | "7" => choose("Target service: forward or wg (q cancels)", TARGET)?,
        _ => return Ok(()),
    };
    let name = match target {
        Target::WireGuard => "MarkoV1WireGuard",
        Target::Forward => "MarkoV1Forward",
    };
    if ["4", "5", "6", "7"].contains(&mode.as_str()) {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| e.to_string())?;
        let service = manager
            .open_service(
                name,
                ServiceAccess::QUERY_STATUS
                    | ServiceAccess::START
                    | ServiceAccess::STOP
                    | ServiceAccess::DELETE,
            )
            .map_err(|e| e.to_string())?;
        println!(
            "{name}: {:?}",
            service
                .query_status()
                .map_err(|e| e.to_string())?
                .current_state
        );
        if mode == "7" {
            if service
                .query_status()
                .map_err(|e| e.to_string())?
                .current_state
                != windows_service::service::ServiceState::Stopped
            {
                return Err("Stop this service before removing its registration".into());
            }
            if input("Type DELETE to remove only this stopped service registration")? == "DELETE" {
                service.delete().map_err(|e| e.to_string())?;
                println!(
                    "Registration removal requested. No files, adapter or routes were deleted."
                )
            }
        }
        if mode == "4" && input("Type START to start this service")? == "START" {
            service.start::<&str>(&[]).map_err(|e| e.to_string())?;
            println!(
                "Start requested; inspect status again. This does not prove traffic readiness."
            )
        }
        if mode == "5" && input("Type STOP to stop this service")? == "STOP" {
            println!(
                "{:?}",
                service.stop().map_err(|e| e.to_string())?.current_state
            );
            println!("Stop requested. Stopping forward never stops WG.")
        }
        return Ok(());
    }
    let mut args: Vec<OsString> = vec![];
    if target == Target::WireGuard {
        args.push("v1-wireguard-service".into());
        args.push(file("WG projection JSON")?);
        args.push(file("sing-box.exe")?);
        args.push("--egress".into());
        args.push(file("Physical uplink settings JSON")?);
    } else {
        let traffic = choose(
            "Traffic mode: 1 Wintun TUN route capture / 2 Explicit proxy only (q cancels)",
            TRAFFIC,
        )?;
        let source = choose(
            "Configuration source: 1 HTTPS API / 2 Local JSON files (q cancels)",
            SOURCE,
        )?;
        args.push(
            if source == Source::Https {
                "v1-forward-api-service"
            } else {
                "v1-forward-service"
            }
            .into(),
        );
        args.push(
            input(if source == Source::Https {
                "HTTPS base URL"
            } else {
                "Device ID"
            })?
            .into(),
        );
        args.push(input("Profile ID")?.into());
        if source == Source::Https {
            args.push(input("Expected device ID")?.into());
            args.push(file("API token file (not the token)")?)
        } else {
            args.push(file("Policy JSON")?);
            args.push(file("Dial JSON")?)
        }
        args.push(file("sing-box.exe")?);
        let port = input("Local mixed/DNS port (e.g. 17890)")?
            .parse::<std::num::NonZeroU16>()
            .map_err(|_| "Invalid port (1-65535)")?;
        args.push(port.to_string().into());
        args.push(file("Ingress password file")?);
        args.push(input("Operator user SID (for GUI access)")?.into());
        if traffic == Traffic::Wintun {
            args.push("--takeover".into());
            args.push(file("Physical uplink settings JSON")?);
        }
        let source_label = match source {
            Source::Https => "HTTPS API",
            Source::Files => "local JSON files",
        };
        let traffic_label = match traffic {
            Traffic::Wintun => "Wintun TUN route capture",
            Traffic::Explicit => "explicit proxy only",
        };
        println!(
            "Summary: {name} | {traffic_label} | configuration from {source_label} | port {port}"
        );
        if traffic == Traffic::Wintun && source == Source::Https {
            println!("HTTPS configuration is fetched before capture; hot refresh is disabled during capture.");
        }
    }
    println!("Creates {name} as LocalSystem, manual start, using this executable. Existing services are never replaced. No service is started by this action. WG must be started independently before capture when private networks exist.");
    if input("Type CREATE to register this service")? != "CREATE" {
        return Ok(());
    }
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CREATE_SERVICE)
            .map_err(|e| e.to_string())?;
    let info = ServiceInfo {
        name: name.into(),
        display_name: name.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe().map_err(|e| e.to_string())?,
        launch_arguments: args,
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    manager
        .create_service(&info, ServiceAccess::QUERY_STATUS)
        .map_err(|e| e.to_string())?;
    println!("Registered without starting. Use this menu or Windows Services to start/stop and inspect status.");
    Ok(())
}
