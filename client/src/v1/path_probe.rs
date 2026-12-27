//! Actual, bounded TLS/DoH payload through the selected bound core. No route mutation.
//! A successful exchange is evidence for this target/family/time, not a physical-stack proof.
use super::{dns::DnsRuntime, dns_wire, forward, Dial, Dns, Pair, Route};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};

pub(super) fn permitted_target(pair: &Pair, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || pair.policy().private_address(ip)
        || pair
            .policy()
            .fake_pools()
            .iter()
            .any(|p| super::dns::contains(*p, ip))
    {
        return false;
    }
    match ip {
        IpAddr::V4(a) => {
            let b = a.octets();
            !(b[0] == 169 && b[1] == 254
                || b[0] == 198 && (b[1] == 18 || b[1] == 19)
                || b[0] == 172 && b[1] == 31 && b[2] == 255)
        }
        IpAddr::V6(a) => {
            !a.is_unicast_link_local() && a.segments()[..4] != [0xfd7a, 0x6d61, 0x726b, 0xffff]
        }
    }
}
fn exchange(
    pair: &Pair,
    dial: &Dial,
    addr: SocketAddr,
    dns: &DnsRuntime,
) -> Result<String, String> {
    let name = pair
        .egress_name()
        .ok_or("Path probe requires an explicit interface binding; no routes were modified")?;
    if dial.credentials("direct").is_none() {
        return Err("Path probe is missing a bound direct outbound; refusing system direct fallback".into());
    }
    let direct = dial.config()["outbounds"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["tag"] == "direct"));
    if !direct.is_some_and(|d| {
        d["type"] == "direct"
            && d["bind_interface"].as_str() == Some(name)
            && d.get("detour").is_none()
    }) {
        return Err(
            "Path probe direct outbound is not strictly bound to the selected interface or has a detour; refusing proxy/other-uplink proof".into(),
        );
    }

    let (ip, _) = pair
        .policy()
        .doh(Dns::Bootstrap, &Route::Direct)
        .ok_or("Missing bootstrap DoH probe target")?;
    let target_family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
    if let Some(families) = pair.egress_families() {
        if !families.supports(ip) {
            return Err(format!(
                "Uplink '{name}' currently confirms only {} usable, but bootstrap DoH target {ip} is {target_family}. Impact: connectivity cannot be verified on this uplink; no routes were modified. Next step: restore {target_family} connectivity on this uplink or select an uplink with {target_family}.",
                families.label()
            ));
        }
    }
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "Failed to generate probe nonce")?;
    let q =
        nonce.iter().map(|b| format!("{b:02x}")).collect::<String>() + ".interconn-preflight.invalid";
    let request = dns_wire::query(&q, 1).map_err(|_| "Failed to build path probe query")?;
    // The configured numeric bootstrap endpoint is reached through the actual sing-box
    // direct outbound with bind_interface; no proxy selection or OS DNS fallback.
    dns.exchange(pair.policy(),dial,addr,Dns::Bootstrap,&Route::Direct,&request)
        .map_err(|e|format!("Bootstrap {target_family} DoH probe ({ip}) over uplink '{name}' failed ({}). Impact: routes were not applied or were rolled back. Next step: verify connectivity to {ip}:443 on this uplink or choose another uplink.",super::transport::report::io_reason("DoH", &e)))?;
    let note = match pair.egress_families() {
        Some(f) if f.ipv4() && f.ipv6() => {
            let other = if ip.is_ipv4() { "IPv6" } else { "IPv4" };
            format!("Bootstrap {target_family} DoH probe ({ip}) over uplink '{name}' succeeded; {other} passed local socket-bind check (remote {other} probe not run).")
        }
        Some(f) => format!(
            "Bootstrap {target_family} DoH probe ({ip}) over uplink '{name}' succeeded (active families: {}).",
            f.label()
        ),
        None => format!("Bootstrap {target_family} DoH probe ({ip}) over uplink '{name}' succeeded."),
    };
    Ok(note)
}
pub(super) fn verify(
    pair: &Pair,
    dial: &Dial,
    addr: SocketAddr,
    phase: &str,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let (ip, _) = pair
        .policy()
        .doh(Dns::Bootstrap, &Route::Direct)
        .ok_or("Missing bootstrap DoH target")?;
    let result = if permitted_target(pair, ip) {
        exchange(pair, dial, addr, &DnsRuntime::new())
    } else {
        Err(format!(
            "Bootstrap DoH target {ip} is in a local, private, or capture range and cannot be used for external uplink probing."
        ))
    };
    let note = match &result {
        Ok(s) => format!("{phase}: {s}"),
        Err(e) => format!("{phase}: {e}"),
    };
    super::diagnostics::event(if result.is_ok() { "DEBUG" } else { "WARN" }, "uplink",
        if result.is_ok() { "probe.ok" } else { "probe.failed" },
        format!("elapsed_ms={} {note}", started.elapsed().as_millis()));
    super::diagnostics::path_note(&note);
    result.map(|_| ())
}
pub(super) fn before_change(pair: &Pair, exe: &Path) -> Result<(), String> {
    if let Some((ip, _)) = pair.policy().doh(Dns::Bootstrap, &Route::Direct) {
        if let (Some(name), Some(families)) = (pair.egress_name(), pair.egress_families()) {
            if !families.supports(ip) {
                let target_family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
                let msg = format!(
                    "Pre-apply probe: uplink '{name}' currently confirms only {} usable, but bootstrap DoH target {ip} is {target_family}. Impact: core was not started and routes were not modified. Next step: verify {target_family} connectivity on this uplink or choose another uplink.",
                    families.label()
                );
                super::diagnostics::path_note(&msg);
                return Err(msg);
            }
        }
    }
    let (_core, addr, dial) = forward::start_core(pair, exe)
        .map_err(|e| format!("Failed to start probe sing-box core: {e}. Impact: existing routes were not modified."))?;
    verify(pair, &dial, addr, "Pre-apply probe")
}

// Owning T is essential: a failed post-route probe drops ONLY this activation's resources.
pub(super) fn checked_capture<T>(
    mut probe: impl FnMut(bool) -> Result<(), String>,
    start: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    probe(false).map_err(|_| "Pre-apply uplink probe failed; capture routes were not installed")?;
    let owned = start()?;
    probe(true).map_err(|_| "Post-capture uplink probe failed; capture was detached and its routes released")?;
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn family_mismatch_rejected_before_core_launch() {
        let policy = serde_json::json!({
            "format_version": 1,
            "device_id": "d1",
            "profile_key": "blacklist-full",
            "nodes": {"0000000000000000000000000000000000000000000000000000000000000001": {"display_name": "N1"}},
            "groups": {"g": {"members": [{"node": "0000000000000000000000000000000000000000000000000000000000000001"}], "default": {"node": "0000000000000000000000000000000000000000000000000000000000000001"}}},
            "rules": [],
            "final": "direct",
            "dns": {
                "hosts": {},
                "bootstrap": {"type": "https", "server": "223.5.5.5", "path": "/dns-query"},
                "upstream": {"type": "https", "server": "1.1.1.1", "path": "/dns-query"},
                "fake_ip": {"ipv4_pool": "198.18.0.0/15", "ipv6_pool": "fc00::/18"}
            }
        });
        let dial = serde_json::json!({
            "format_version": 1,
            "dns": {"servers": [{"tag": "bootstrap", "type": "https", "server": "223.5.5.5"}]},
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "socks", "tag": "0000000000000000000000000000000000000000000000000000000000000001", "server": "127.0.0.1", "server_port": 1080}
            ]
        });
        let v6_only = super::super::egress::UplinkFamilies::new(false, true).unwrap();
        let pair = Pair::parse(
            &serde_json::to_vec(&policy).unwrap(),
            &serde_json::to_vec(&dial).unwrap(),
            "d1",
            "blacklist-full",
        )
        .unwrap()
        .with_egress_families("vEthernet (Bridge)", v6_only)
        .unwrap();
        let err = before_change(&pair, Path::new("/nonexistent-sing-box")).unwrap_err();
        assert!(
            err.contains("IPv6 only") && err.contains("223.5.5.5"),
            "{err}"
        );
    }
    #[test]
    fn preflight_failure_never_starts_and_post_failure_cleans_only_owned() {
        use std::{cell::RefCell, rc::Rc};
        struct Owned(Rc<RefCell<Vec<&'static str>>>);
        impl Drop for Owned {
            fn drop(&mut self) {
                self.0.borrow_mut().push("restore-owned");
            }
        }
        for fail in [Some(false), Some(true), None] {
            let events = Rc::new(RefCell::new(vec![]));
            let p = events.clone();
            let c = events.clone();
            let result = checked_capture(
                |post| {
                    p.borrow_mut().push(if post { "post" } else { "pre" });
                    if fail == Some(post) {
                        Err("synthetic failure".into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    c.borrow_mut().push("start-owned");
                    Ok(Owned(c))
                },
            );
            match fail {
                Some(false) => assert_eq!(*events.borrow(), vec!["pre"]),
                Some(true) => assert_eq!(
                    *events.borrow(),
                    vec!["pre", "start-owned", "post", "restore-owned"]
                ),
                None => {
                    assert!(result.is_ok());
                    assert_eq!(*events.borrow(), vec!["pre", "start-owned", "post"]);
                    drop(result);
                    assert_eq!(events.borrow().last(), Some(&"restore-owned"));
                }
            }
        }
    }
    #[test]
    #[ignore = "requires original publisher fixtures and real core/TLS fixture"]
    fn real_bound_probe_success_failure_and_target_guards() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::{
            fs,
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            sync::Arc,
            thread,
        };
        let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
        let tls = std::path::PathBuf::from(std::env::var_os("V1_TEST_TLS").unwrap());
        let exe = std::path::PathBuf::from(std::env::var_os("V1_SING_BOX").unwrap());
        let mut policy: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("policy.json")).unwrap()).unwrap();
        policy["dns"]["bootstrap"]["server"] = "127.0.0.1".into();
        let pair = Pair::parse(
            &serde_json::to_vec(&policy).unwrap(),
            &fs::read(root.join("dial.json")).unwrap(),
            "device-1",
            "blacklist-full",
        )
        .unwrap()
        .with_egress("lo")
        .unwrap();
        for ip in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "172.31.255.2",
            "198.18.0.1",
            "fd7a:6d61:726b:ffff::2",
            "10.77.0.1",
        ] {
            assert!(!permitted_target(&pair, ip.parse().unwrap()), "{ip}");
        }
        assert!(permitted_target(&pair, "1.1.1.1".parse().unwrap()));
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(fs::read(tls.join("ca.der")).unwrap()))
            .unwrap();
        let trust = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(
                        fs::read(tls.join("server.der")).unwrap(),
                    )],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        fs::read(tls.join("server-key.der")).unwrap(),
                    )),
                )
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut tls =
                rustls::StreamOwned::new(rustls::ServerConnection::new(server).unwrap(), s);
            let mut body;
            {
                let mut r = BufReader::new(&mut tls);
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        len = line.split(':').nth(1).unwrap().trim().parse().unwrap();
                    }
                }
                body = vec![0; len];
                r.read_exact(&mut body).unwrap();
            }
            let q = dns_wire::Question::request(&body).unwrap();
            assert!(q.name.ends_with(".interconn-preflight.invalid"));
            let response = q.response(&body, &[], 3);
            write!(tls,"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).unwrap();
            tls.write_all(&response).unwrap();
            tls.flush().unwrap();
        });
        let (core, addr, dial) = forward::start_core(&pair, &exe).unwrap();
        // Test-only local trust/port: production verify above rejects this local target.
        let dns = DnsRuntime::for_test(trust, port);
        assert!(exchange(&pair, &dial, addr, &dns).unwrap().contains("IPv4"));
        peer.join().unwrap();
        assert!(exchange(&pair, &dial, addr, &dns).is_err()); // destination closed, no unbound retry
        drop(core);
        assert!(exchange(&pair, &dial, addr, &dns).is_err());
    }
}
