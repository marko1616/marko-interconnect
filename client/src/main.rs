fn main() {
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("v1-manager-service") {
        let _ = marko_interconnect_dispatcher_client::v1::desktop::manager_dispatch();
        return;
    }

    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("v1-setup")) {
        if let Err(e) = marko_interconnect_dispatcher_client::v1::setup() {
            eprintln!("{e}");
            std::process::exit(1)
        }
        return;
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("v1-validate")) {
        let result = v1(false);
        match result {
            Ok(count) => println!("v1 profile validated; {count} nodes"),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("v1-serve")) {
        if let Err(error) = v1(true) {
            eprintln!("{error}");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(windows)]
    if let Some(mode) = std::env::args().nth(1) {
        let wg = match mode.as_str() {
            "v1-forward-service" | "v1-forward-api-service" | "v1-desktop-forward-service" => {
                Some(false)
            }
            "v1-wireguard-service" | "v1-desktop-wg-service" => Some(true),
            _ => None,
        };
        if let Some(wg) = wg {
            if let Err(error) = marko_interconnect_dispatcher_client::v1::dispatch_service(wg) {
                eprintln!("{error}");
                std::process::exit(2);
            }
            return;
        }
    }
    std::process::exit(marko_interconnect_dispatcher_client::cli::main());
}

#[cfg(windows)]
fn v1(serve: bool) -> Result<usize, &'static str> {
    let mut args = std::env::args_os().skip(2);
    let mut next = || {
        args.next()
            .ok_or("usage: v1-validate DEVICE PROFILE POLICY_JSON DIAL_JSON")
    };
    let device = next()?.into_string().map_err(|_| "invalid device")?;
    let profile = next()?.into_string().map_err(|_| "invalid profile")?;
    fn read(path: std::ffi::OsString) -> Result<Vec<u8>, &'static str> {
        use std::io::Read;
        const LIMIT: u64 = 32 * 1024 * 1024;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| "projection file unavailable")?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "projection read failed")?;
        if bytes.len() as u64 > LIMIT {
            return Err("projection too large");
        }
        Ok(bytes)
    }
    let pair = marko_interconnect_dispatcher_client::v1::Pair::parse(
        &read(next()?)?,
        &read(next()?)?,
        &device,
        &profile,
    )?;
    if serve {
        let exe = std::path::PathBuf::from(next()?);
        if !exe.is_absolute() || !exe.is_file() {
            return Err("absolute sing-box executable path required");
        }
        let port = next()?
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or("invalid SOCKS listen port")?;
        if args.next().is_some() {
            return Err("unexpected argument");
        }
        marko_interconnect_dispatcher_client::v1::serve(pair, &exe, port)?;
        return Ok(0);
    }
    if args.next().is_some() {
        return Err("unexpected argument");
    }
    Ok(pair.policy().names().count())
}
