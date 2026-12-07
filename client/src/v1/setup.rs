//! Interactive operator entry. Never runs during build or ordinary service startup.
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
    io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim().to_owned())
}
fn file(label: &str) -> Result<OsString, String> {
    let s = input(label)?;
    let p = PathBuf::from(&s);
    if !p.is_absolute() || !p.is_file() {
        return Err("An existing absolute file path is required".into());
    };
    Ok(s.into())
}
pub fn setup() -> Result<(), String> {
    println!("Marko Windows services — run elevated. No firewall/kill switch is installed.\n1 Create forward (files)\n2 Create forward (HTTPS)\n3 Create independent WG\n4 Start existing service\n5 Stop existing service\n6 Inspect existing service\n7 Remove stopped service\nEnter anything else to cancel.");
    let mode = input("Choice")?;
    let wg = mode == "3"
        || (["4", "5", "6", "7"].contains(&mode.as_str())
            && input("Service: forward or wg")? == "wg");
    let name = if wg {
        "MarkoV1WireGuard"
    } else {
        "MarkoV1Forward"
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
    if !["1", "2", "3"].contains(&mode.as_str()) {
        return Ok(());
    }
    let mut args: Vec<OsString> = vec![];
    if wg {
        args.push("v1-wireguard-service".into());
        args.push(file("WG projection JSON")?);
        args.push(file("sing-box.exe")?);
        args.push("--egress".into());
        args.push(file("Physical uplink settings JSON")?);
    } else {
        args.push(
            if mode == "2" {
                "v1-forward-api-service"
            } else {
                "v1-forward-service"
            }
            .into(),
        );
        args.push(
            input(if mode == "2" {
                "HTTPS base URL"
            } else {
                "Device ID"
            })?
            .into(),
        );
        args.push(input("Profile ID")?.into());
        if mode == "2" {
            args.push(input("Expected device ID")?.into());
            args.push(file("API token file (not the token)")?)
        } else {
            args.push(file("Policy JSON")?);
            args.push(file("Dial JSON")?)
        }
        args.push(file("sing-box.exe")?);
        args.push(input("Local mixed/DNS port (e.g. 17890)")?.into());
        args.push(file("Ingress password file")?);
        args.push(input("Operator user SID (for GUI access)")?.into());
        if input("Enable route capture? Type TAKEOVER; otherwise explicit proxy only")?
            == "TAKEOVER"
        {
            args.push("--takeover".into());
            args.push(file("Physical uplink settings JSON")?);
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
