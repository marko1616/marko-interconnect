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
        .ok_or("出口探測缺少明確介面綁定；未修改路由")?;
    if dial.credentials("direct").is_none() {
        return Err("出口探測缺少綁定 direct 拨號；不回退系統直連".into());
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
            "出口探測 direct 沒有精確綁定所選介面或仍有 detour；未採用代理／其他出口作證明".into(),
        );
    }

    let (ip, _) = pair
        .policy()
        .doh(Dns::Bootstrap, &Route::Direct)
        .ok_or("缺少 bootstrap DoH 探測目的")?;
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "無法產生探測 nonce")?;
    let q =
        nonce.iter().map(|b| format!("{b:02x}")).collect::<String>() + ".marko-preflight.invalid";
    let request = dns_wire::query(&q, 1).map_err(|_| "無法建立出口探測")?;
    // The configured numeric bootstrap endpoint is reached through the actual sing-box
    // direct outbound with bind_interface; no proxy selection or OS DNS fallback.
    dns.exchange(pair.policy(),dial,addr,Dns::Bootstrap,&Route::Direct,&request)
        .map_err(|e|format!("出口「{name}」→ bootstrap {ip}：綁定 TCP/TLS/DoH 往返失敗（{}）；檢查此出口可達性／TLS／遞迴，未回退其他出口",e.kind()))?;
    Ok(format!(
        "出口「{name}」：實際綁定 {} TCP/TLS/DoH 往返通過，目的 {ip}；不是實體堆疊自動確認",
        if ip.is_ipv4() { "IPv4" } else { "IPv6" }
    ))
}
pub(super) fn verify(
    pair: &Pair,
    dial: &Dial,
    addr: SocketAddr,
    phase: &str,
) -> Result<(), String> {
    let (ip, _) = pair
        .policy()
        .doh(Dns::Bootstrap, &Route::Direct)
        .ok_or("缺少 bootstrap DoH")?;
    let result = if permitted_target(pair, ip) {
        exchange(pair, dial, addr, &DnsRuntime::new())
    } else {
        Err(format!(
            "拒絕以迴環／本程式捕獲位址／FakeIP／WG 私網 {ip} 作出口證明"
        ))
    };
    let note = match &result {
        Ok(s) => format!("{phase}：{s}"),
        Err(e) => format!("{phase}：{e}"),
    };
    super::diagnostics::path_note(&note);
    result.map(|_| ())
}
pub(super) fn before_change(pair: &Pair, exe: &Path) -> Result<(), String> {
    let (_core, addr, dial) = forward::start_core(pair, exe)
        .map_err(|e| format!("出口探測核心無法就緒：{e}；未修改既有路由"))?;
    verify(pair, &dial, addr, "套用前（沒有路由變更）")
}

// Owning T is essential: a failed post-route probe drops ONLY this activation's resources.
pub(super) fn checked_capture<T>(
    mut probe: impl FnMut(bool) -> Result<(), String>,
    start: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    probe(false).map_err(|_| "套用前出口探測失敗；沒有安裝捕獲路由")?;
    let owned = start()?;
    probe(true).map_err(|_| "捕獲後出口探測失敗；已要求回收本次捕獲，不認領既有路由")?;
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert!(q.name.ends_with(".marko-preflight.invalid"));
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
