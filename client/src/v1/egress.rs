//! Physical topology binding, not process authorization. No firewall objects.
use serde_json::Value;

// Bind every actual outer socket producer, including DNS. Detoured DNS inherits
// the bound outbound, not a conflicting second dialer. Never replace server IPs.
pub(super) fn bind_config(config: &mut Value, name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err("invalid uplink name");
    }
    for key in ["outbounds", "endpoints"] {
        if let Some(entries) = config.get_mut(key).and_then(Value::as_array_mut) {
            for item in entries {
                bind_dialer(item, name)?;
            }
        }
    }
    if let Some(entries) = config
        .pointer_mut("/dns/servers")
        .and_then(Value::as_array_mut)
    {
        for item in entries {
            if item.get("detour").is_none() {
                bind_dialer(item, name)?;
            }
        }
    }
    Ok(())
}
fn bind_dialer(item: &mut Value, name: &str) -> Result<(), &'static str> {
    if [
        "inet4_bind_address",
        "inet6_bind_address",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "netns",
        "protect_path",
    ]
    .iter()
    .any(|k| item.get(*k).is_some())
    {
        return Err("conflicting outer binding");
    }
    if item
        .get("bind_interface")
        .is_some_and(|v| v.as_str() != Some(name))
    {
        return Err("conflicting outer interface");
    }
    if item.get("detour").is_none() {
        item["bind_interface"] = Value::String(name.to_owned());
    }
    Ok(())
}
mod contract;
#[cfg(windows)]
use contract::Settings;
pub(super) use contract::{Binding, UplinkFamilies};
use contract::{Observation, WgStatus};

impl UplinkFamilies {
    pub(super) fn new(ipv4: bool, ipv6: bool) -> Result<Self, &'static str> {
        if !ipv4 && !ipv6 {
            return Err("uplink has no confirmed IPv4 or IPv6 family");
        }
        Ok(Self { ipv4, ipv6 })
    }
    pub(super) fn ipv4(self) -> bool {
        self.ipv4
    }
    pub(super) fn ipv6(self) -> bool {
        self.ipv6
    }
    pub(super) fn supports(self, ip: std::net::IpAddr) -> bool {
        match ip.to_canonical() {
            std::net::IpAddr::V4(_) => self.ipv4,
            std::net::IpAddr::V6(_) => self.ipv6,
        }
    }
    pub(super) fn label(self) -> &'static str {
        match (self.ipv4, self.ipv6) {
            (true, true) => "IPv4 + IPv6",
            (true, false) => "IPv4 only",
            (false, true) => "IPv6 only",
            (false, false) => "none",
        }
    }
}

pub(super) fn check_wg_families(
    config: &Value,
    name: &str,
    families: UplinkFamilies,
) -> Result<(), String> {
    let Some(endpoints) = config.get("endpoints").and_then(Value::as_array) else {
        return Ok(());
    };
    for ep in endpoints {
        if ep.get("type").and_then(Value::as_str) != Some("wireguard") {
            continue;
        }
        match ep
            .pointer("/domain_resolver/strategy")
            .and_then(Value::as_str)
        {
            Some("ipv6_only") if !families.ipv6() => {
                return Err(format!(
                    "WireGuard endpoint requires IPv6 only (ipv6_only), but uplink '{name}' currently confirms only {} usable. Impact: WG was not started. Next step: restore IPv6 routing/binding on this uplink or select an uplink with IPv6.",
                    families.label()
                ));
            }
            Some("ipv4_only") if !families.ipv4() => {
                return Err(format!(
                    "WireGuard endpoint requires IPv4 only (ipv4_only), but uplink '{name}' currently confirms only {} usable. Impact: WG was not started. Next step: restore IPv4 routing/binding on this uplink or select an uplink with IPv4.",
                    families.label()
                ));
            }
            _ => (),
        }
        if let Some(peers) = ep.get("peers").and_then(Value::as_array) {
            for peer in peers {
                if let Some(addr) = peer
                    .get("address")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                {
                    if !families.supports(addr) {
                        let need = if addr.is_ipv4() { "IPv4" } else { "IPv6" };
                        return Err(format!(
                            "WireGuard peer address {addr} requires {need}, but uplink '{name}' currently confirms only {} usable. Impact: WG was not started. Next step: verify {need} connectivity on this uplink or choose another uplink.",
                            families.label()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

impl Binding {
    pub(super) fn name(&self) -> &str {
        &self.observed.name
    }
    pub(super) fn families(&self) -> UplinkFamilies {
        UplinkFamilies {
            ipv4: self.observed.ipv4,
            ipv6: self.observed.ipv6,
        }
    }
    /// Interface index and confirmed families for pinning outer WireGuard UDP.
    #[cfg(any(windows, test))]
    pub(super) fn wg_uplink(&self) -> super::wg::Uplink {
        super::wg::Uplink {
            index: self.observed.index,
            ipv4: self.observed.ipv4,
            ipv6: self.observed.ipv6,
        }
    }
    #[cfg(windows)]
    pub(super) fn helper(&self) -> &std::path::Path {
        &self.helper
    }
    #[cfg(windows)]
    pub(super) fn from_helper(
        helper: std::path::PathBuf,
        name: &str,
    ) -> Result<Self, &'static str> {
        let observed = Self::probe(&helper, name)?;
        Ok(Self {
            helper,
            observed,
            portable_wg: None,
        })
    }
    #[cfg(windows)]
    pub(super) fn load(path: &std::path::Path) -> Result<Self, &'static str> {
        let bytes = std::fs::read(path).map_err(|_| "cannot read uplink settings")?;
        if bytes.len() > 4096 {
            return Err("oversized uplink settings");
        }
        let s: Settings = serde_json::from_slice(&bytes).map_err(|_| "invalid uplink settings")?;
        if !s.helper.is_absolute() || !s.helper.is_file() {
            return Err("absolute capture helper required");
        }
        let observed = Self::probe(&s.helper, &s.interface)?;
        Ok(Self {
            helper: s.helper,
            observed,
            portable_wg: None,
        })
    }
    fn probe(helper: &std::path::Path, name: &str) -> Result<Observation, &'static str> {
        let mut cmd = std::process::Command::new(helper);
        cmd.args(["--probe", name]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let out = cmd.output().map_err(|_| "uplink probe failed")?;
        #[cfg(any(windows, test))]
        if !out.status.success() {
            super::diagnostics::capture(std::io::Cursor::new(out.stderr.clone()), vec![], "uplink");
        }
        if !out.status.success() || out.stdout.len() > 4096 {
            return Err("physical uplink unavailable");
        }
        let o: Observation =
            serde_json::from_slice(&out.stdout).map_err(|_| "invalid uplink observation")?;
        if o.name != name || o.index == 0 || o.guid.is_empty() || !(o.ipv4 || o.ipv6) {
            return Err("incomplete uplink observation");
        }
        Ok(o)
    }
    // Dropping the sender ends this diagnostic timer. Never wait for a helper on a traffic thread.
    #[cfg(any(windows,test))]
    pub(super) fn observe_uplink(self: std::sync::Arc<Self>, role: &'static str) -> std::sync::mpsc::Sender<()> {
        use std::{sync::mpsc, time::{Duration,Instant}};
        let (tx,rx) = mpsc::channel();
        let _ = std::thread::Builder::new().name("uplink-diagnostic".into()).spawn(move || {
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(300)) {
                let start = Instant::now();
                let result=self.check_local();
                if matches!(rx.try_recv(),Err(mpsc::TryRecvError::Disconnected)){return;}
                super::diagnostics::event(if result.is_ok() {"DEBUG"} else {"ERROR"},role,"uplink.check",format!("{}; elapsed_ms={}",result.err().unwrap_or("unchanged"),start.elapsed().as_millis()));
            }
        });
        tx
    }
    pub(super) fn check_local(&self) -> Result<(), &'static str> {
        if Self::probe(&self.helper, self.name())? != self.observed {
            return Err("physical uplink changed; restart explicitly");
        }
        Ok(())
    }
    #[cfg(windows)]
    pub(super) fn portable_wg_check(
        &self,
        network: std::sync::Arc<super::network::Network>,
        receipt: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    ) -> super::projection::WgCheck {
        let observed = self.observed.clone();
        super::projection::WgCheck {
            network: network.clone(),
            owns: std::sync::Arc::new(move |policy| {
                network.wireguard_ready()
                    && receipt
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            let wg: WgStatus = serde_json::from_slice(guard.as_ref()?).ok()?;
                            validate_wg(&observed, &policy.private_prefixes(), &wg).ok()
                        })
                        .is_some()
            }),
        }
    }
    #[cfg(windows)]
    pub(super) fn for_portable(
        mut self,
        receipt: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    ) -> Self {
        self.portable_wg = Some(receipt);
        self
    }
    pub(super) fn check(&self, private: &[String]) -> Result<(), &'static str> {
        self.check_local()?;
        if let Some(receipt) = &self.portable_wg {
            let guard = receipt
                .lock()
                .map_err(|_| "portable WG state unavailable")?;
            return match guard.as_ref() {
                Some(bytes) => validate_wg(
                    &self.observed,
                    private,
                    &serde_json::from_slice(bytes).map_err(|_| "invalid owned WG receipt")?,
                ),
                // Shared capture reserves its private routes while WG is off.
                // The planner still requires a live receipt before any dial.
                None => Ok(()),
            };
        }
        #[cfg(windows)]
        {
            use windows_service::{
                service::{ServiceAccess, ServiceState},
                service_manager::{ServiceManager, ServiceManagerAccess},
            };
            let manager =
                ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                    .map_err(|_| "SCM unavailable")?;
            match manager.open_service("MarkoV1WireGuard", ServiceAccess::QUERY_STATUS) {
                Ok(service) => {
                    let status = service.query_status().map_err(|_| "WG state unavailable")?;
                    if status.current_state == ServiceState::Stopped && private.is_empty() {
                        return Ok(());
                    }
                    if status.current_state != ServiceState::Running {
                        return Err("WG is not ready");
                    }
                }
                Err(windows_service::Error::Winapi(e))
                    if e.raw_os_error() == Some(1060) && private.is_empty() =>
                {
                    return Ok(())
                }
                Err(_) => return Err("WG service state unavailable"),
            }
            let bytes = marko_windows_selector_pipe::exchange_wg(b"status", || {
                let bad = |_| std::io::Error::from(std::io::ErrorKind::NotConnected);
                let manager =
                    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                        .map_err(bad)?;
                let service = manager
                    .open_service("MarkoV1WireGuard", ServiceAccess::QUERY_STATUS)
                    .map_err(bad)?;
                let status = service.query_status().map_err(bad)?;
                if status.current_state != ServiceState::Running {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotConnected));
                }
                status
                    .process_id
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
            })
            .map_err(|_| "independent bound WG unavailable")?;
            let receipt: WgStatus =
                serde_json::from_slice(&bytes).map_err(|_| "invalid WG topology")?;
            validate_wg(&self.observed, private, &receipt)?;
        }
        #[cfg(not(windows))]
        if !private.is_empty() {
            return Err("native WG status requires Windows");
        }
        Ok(())
    }
    #[cfg(windows)]
    pub(super) fn wg_status(&self, config: &Value) -> Result<Vec<u8>, &'static str> {
        let prefixes = config["endpoints"]
            .as_array()
            .ok_or("WG endpoints missing")?
            .iter()
            .flat_map(|e| e["peers"].as_array().into_iter().flatten())
            .flat_map(|p| p["allowed_ips"].as_array().into_iter().flatten())
            .map(|p| p.as_str().map(str::to_owned).ok_or("invalid WG prefix"))
            .collect::<Result<Vec<_>, _>>()?;
        serde_json::to_vec(&WgStatus {
            egress: self.observed.clone(),
            prefixes,
        })
        .map_err(|_| "WG status encoding failed")
    }
}
fn validate_wg(
    egress: &Observation,
    private: &[String],
    wg: &WgStatus,
) -> Result<(), &'static str> {
    if egress != &wg.egress
        || private.iter().any(|p| !wg.prefixes.contains(p))
        || wg.prefixes.iter().any(|p| !private.contains(p))
    {
        return Err("WG and forward topology mismatch");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn all_outer_producers_bound_without_changing_ddns() {
        let mut c = json!({"dns":{"servers":[{"tag":"bootstrap","type":"https","server":"223.5.5.5"}]},"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[{"type":"wireguard","domain_resolver":{"server":"bootstrap","strategy":"ipv6_only"},"peers":[{"address":"wg.example.invalid"}]}]});
        bind_config(&mut c, "Ethernet").unwrap();
        assert_eq!(c["dns"]["servers"][0]["bind_interface"], "Ethernet");
        assert_eq!(c["endpoints"][0]["bind_interface"], "Ethernet");
        assert_eq!(
            c["endpoints"][0]["peers"][0]["address"],
            "wg.example.invalid"
        );
        assert_eq!(
            c["endpoints"][0]["domain_resolver"]["strategy"],
            "ipv6_only"
        );
        assert!(bind_config(&mut c, "Other").is_err());
    }
    #[test]
    fn stale_or_unrelated_wg_is_not_a_bypass() {
        let a = Observation {
            name: "Ethernet".into(),
            index: 7,
            guid: "adapter-A".into(),
            ipv4: true,
            ipv6: true,
        };
        let mut w = WgStatus {
            egress: a.clone(),
            prefixes: vec!["10.77.0.0/24".into()],
        };
        assert!(validate_wg(&a, &w.prefixes, &w).is_ok());
        w.egress.guid = "replacement".into();
        assert!(validate_wg(&a, &w.prefixes, &w).is_err());
        w.egress = a.clone();
        assert!(validate_wg(&a, &["10.88.0.0/24".into()], &w).is_err());
    }
    #[test]
    fn uplink_families_and_wg_compatibility() {
        assert!(UplinkFamilies::new(false, false).is_err());
        let v4_only = UplinkFamilies::new(true, false).unwrap();
        let v6_only = UplinkFamilies::new(false, true).unwrap();
        let dual = UplinkFamilies::new(true, true).unwrap();
        assert!(v4_only.supports("1.1.1.1".parse().unwrap()));
        assert!(!v4_only.supports("2606:4700:4700::1111".parse().unwrap()));
        assert!(v6_only.supports("2606:4700:4700::1111".parse().unwrap()));
        assert!(!v6_only.supports("1.1.1.1".parse().unwrap()));
        let wg_v6_only = json!({"endpoints":[{"type":"wireguard","domain_resolver":{"server":"bootstrap","strategy":"ipv6_only"},"peers":[{"address":"wg.example.invalid"}]}]});
        assert!(check_wg_families(&wg_v6_only, "vEthernet (Bridge)", v4_only).is_err());
        assert!(check_wg_families(&wg_v6_only, "vEthernet (Bridge)", v6_only).is_ok());
        assert!(check_wg_families(&wg_v6_only, "vEthernet (Bridge)", dual).is_ok());
        let wg_prefer_v6 = json!({"endpoints":[{"type":"wireguard","domain_resolver":{"server":"bootstrap","strategy":"prefer_ipv6"},"peers":[{"address":"wg.example.invalid"}]}]});
        assert!(check_wg_families(&wg_prefer_v6, "vEthernet (Bridge)", v4_only).is_ok());
        let wg_lit_v6 =
            json!({"endpoints":[{"type":"wireguard","peers":[{"address":"2001:db8::1"}]}]});
        assert!(check_wg_families(&wg_lit_v6, "vEthernet (Bridge)", v4_only).is_err());
        assert!(check_wg_families(&wg_lit_v6, "vEthernet (Bridge)", v6_only).is_ok());
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires actual sing-box, TLS fixture and publisher WG"]
fn real_wg_bound_resolver_address_change() {
    use std::io::Write;
    let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let bytes = std::fs::read(root.join("wireguard.json")).unwrap();
    let super::WireGuard::Configured(wg) = super::WireGuard::parse(&bytes).unwrap() else {
        panic!()
    };
    let mut config = wg.config().clone();
    bind_config(&mut config, "lo").unwrap();
    let mut child = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/wg_binding_loopback.py"
        ))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[cfg(all(test, unix))]
#[test]
fn physical_observation_failure_change_and_recovery() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("probe");
    fs::write(&helper, "#!/bin/sh\ncat \"$0.json\"\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let original = Observation {
        name: "Ethernet".into(),
        index: 7,
        guid: "one".into(),
        ipv4: true,
        ipv6: true,
    };
    let path = dir.path().join("probe.json");
    fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
    let b = Binding {
        helper,
        observed: original.clone(),
        portable_wg: None,
    };
    assert!(b.check_local().is_ok());
    let mut changed = original.clone();
    changed.ipv6 = false;
    fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(b.check_local().is_err());
    fs::write(&path, b"invalid").unwrap();
    assert!(b.check_local().is_err());
    fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
    assert!(b.check_local().is_ok());
}

#[cfg(test)]
#[test]
#[ignore = "requires original fixtures and actual sing-box"]
fn bound_direct_transport_does_not_retry_unbound() {
    use super::forward::{self, Host, Target};
    use super::{Pair, Route};
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        path::PathBuf,
    };
    let root = PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let exe = PathBuf::from(std::env::var_os("V1_SING_BOX").unwrap());
    let make = |name| {
        Pair::parse(
            &std::fs::read(root.join("policy.json")).unwrap(),
            &std::fs::read(root.join("dial.json")).unwrap(),
            "device-1",
            "blacklist-full",
        )
        .unwrap()
        .with_egress(name)
        .unwrap()
    };
    let local_ip: std::net::IpAddr = std::env::var("V1_TEST_LOCAL_IP")
        .expect("local assigned test IP")
        .parse()
        .unwrap();
    let trap = TcpListener::bind((local_ip, 0)).unwrap();
    trap.set_nonblocking(true).unwrap();
    let target = Target {
        host: Host::Ip(trap.local_addr().unwrap().ip()),
        port: trap.local_addr().unwrap().port(),
    };
    if let Ok((bad, addr, dial)) = forward::start_core(&make("Marko-Missing-Interface"), &exe) {
        assert!(forward::connect((Route::Direct, target.clone()), &dial, addr).is_err());
        drop(bad)
    }
    assert!(matches!(trap.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    let (_good, addr, dial) = forward::start_core(
        &make(&std::env::var("V1_TEST_LOCAL_INTERFACE").unwrap()),
        &exe,
    )
    .unwrap();
    let mut flow = forward::connect((Route::Direct, target), &dial, addr).unwrap();
    trap.set_nonblocking(false).unwrap();
    let (mut peer, _) = trap.accept().unwrap();
    flow.write_all(b"ping").unwrap();
    let mut b = [0; 4];
    peer.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
    peer.write_all(b"pong").unwrap();
    flow.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"pong");
    // Numeric IPv6 application traffic over the same bound direct core, not a fake map.
    let v6 = TcpListener::bind("[::1]:0").unwrap();
    let SocketAddr::V6(a) = v6.local_addr().unwrap() else {
        panic!()
    };
    let mut flow = forward::connect(
        (
            Route::Direct,
            Target {
                host: Host::Ip((*a.ip()).into()),
                port: a.port(),
            },
        ),
        &dial,
        addr,
    )
    .unwrap();
    let (mut peer, _) = v6.accept().unwrap();
    flow.write_all(b"ipv6").unwrap();
    peer.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ipv6");
}
