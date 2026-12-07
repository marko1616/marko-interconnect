//! Only an explicit one-shot diagnostic; never arms capture or modifies WFP.
use std::{
    ffi::OsString,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) fn inspect(exe: &Path, [addr, bits, luid]: [&OsString; 3]) -> Result<(), &'static str> {
    let addr: Ipv4Addr = addr
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or("invalid WFP prefix address")?;
    let bits: u8 = bits
        .to_str()
        .and_then(|s| s.parse().ok())
        .filter(|n| (1..=32).contains(n))
        .ok_or("invalid WFP prefix length")?;
    let luid: u64 = luid
        .to_str()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n != 0)
        .ok_or("invalid WFP interface LUID")?;
    if u32::from(addr) & (u32::MAX << (32 - bits)) != u32::from(addr) {
        return Err("noncanonical WFP prefix");
    }
    let mut helper = Command::new(exe)
        .args([
            "inspect",
            &addr.to_string(),
            &bits.to_string(),
            &luid.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "WFP inspection helper unavailable")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match helper.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(_)) => return Err("WFP guard does not match or inspection failed"),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err("WFP inspection did not finish");
            }
        }
    }
}

#[cfg(all(unix, test))]
#[test]
fn diagnostic_is_read_only_on_restart_and_reports_failures() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let helper = temp.path().join("helper");
    let prepare = |code: &str| {
        fs::write(
            &helper,
            format!("#!/bin/sh\n[ \"$*\" = 'inspect 192.0.2.0 24 17' ] || exit 99\n{code}\n"),
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    };
    let args = [
        OsString::from("192.0.2.0"),
        OsString::from("24"),
        OsString::from("17"),
    ];
    let call = || inspect(&helper, [&args[0], &args[1], &args[2]]);
    prepare("exit 0");
    assert!(call().is_ok());
    assert!(call().is_ok());
    prepare("exit 1");
    assert!(call().is_err());
    prepare("kill -KILL $$");
    assert!(call().is_err());
    assert!(inspect(&helper, [&OsString::from("192.0.2.1"), &args[1], &args[2]]).is_err());
}
