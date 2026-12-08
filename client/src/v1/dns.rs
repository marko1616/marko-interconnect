//! Forward-runtime DNS. Only numeric, authenticated TLS DoH; no OS resolver API.
mod contract;
use super::{
    dns_wire::{self, Question},
    forward::{self, Host, Target},
    Context, Decision, Dial, Dns, Policy, Route,
};
pub(super) use contract::DnsRuntime;
use contract::Maps;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
};
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
impl DnsRuntime {
    #[cfg(test)]
    pub(super) fn for_test(tls: Arc<rustls::ClientConfig>, port: u16) -> Self {
        Self {
            maps: Mutex::new(Maps::default()),
            tls,
            port,
        }
    }
    pub fn new() -> Self {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self {
            maps: Mutex::new(Maps::default()),
            tls: Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
            port: 443,
        }
    }
    pub fn restore(&self, policy: &Policy, mut target: Target) -> io::Result<Target> {
        if let Host::Ip(ip) = &mut target.host {
            *ip = ip.to_canonical();
        }
        if let Host::Ip(ip) = &target.host {
            let maps = self.maps.lock().map_err(|_| invalid())?;
            if let Some(name) = maps.reverse.get(ip) {
                return Ok(Target {
                    host: Host::Domain(name.clone()),
                    port: target.port,
                });
            }
            if maps
                .pools
                .iter()
                .chain(policy.fake_pools().iter())
                .any(|pool| contains(*pool, *ip))
            {
                super::diagnostics::forward_event(super::diagnostics::ForwardEvent::MissingFakeIp);
                return Err(denied());
            }
        }
        Ok(target)
    }
    fn fake(&self, policy: &Policy, name: &str, v6: bool) -> io::Result<IpAddr> {
        let mut maps = self.maps.lock().map_err(|_| invalid())?;
        let key = (name.to_owned(), v6);
        if let Some(ip) = maps.forward.get(&key) {
            return Ok(*ip);
        }
        if maps.forward.len() >= 65536 {
            return Err(denied());
        }
        let pool = policy.fake_pools()[usize::from(v6)];
        if !maps.pools.contains(&pool) {
            maps.pools.push(pool);
        }
        for n in 1..=65536 {
            let ip = match pool.0 {
                IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(
                    (u32::from(a) & (!0u32 << (32 - pool.1)))
                        .checked_add(n)
                        .ok_or_else(invalid)?,
                )),
                IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(
                    (u128::from(a) & (!0u128 << (128 - pool.1)))
                        .checked_add(n as u128)
                        .ok_or_else(invalid)?,
                )),
            };
            if !contains(pool, ip) {
                break;
            }
            if !maps.reverse.contains_key(&ip) {
                maps.reverse.insert(ip, name.into());
                maps.forward.insert(key, ip);
                return Ok(ip);
            }
        }
        Err(denied())
    }
    pub fn exchange(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        Question::request(query)?;
        let (ip, path) = policy.doh(dns, route).ok_or_else(denied)?;
        if path.bytes().any(|b| b <= 32 || b >= 127) {
            return Err(invalid());
        }
        // Bootstrap is explicitly physical direct, not a proxy fallback. Private/reject cannot dial.
        let transport = match (dns, route) {
            (_, Route::Reject | Route::PrivateNetwork(_)) => return Err(denied()),
            (Dns::Bootstrap, _) | (_, Route::Direct) => Route::Direct,
            (_, Route::Node(id)) => Route::Node(id.clone()),
        };
        let stream = forward::connect(
            (
                transport,
                Target {
                    host: Host::Ip(ip),
                    port: self.port,
                },
            ),
            dial,
            core,
        )?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
        let conn = rustls::ClientConnection::new(
            Arc::clone(&self.tls),
            rustls::pki_types::ServerName::IpAddress(ip.into()),
        )
        .map_err(|_| invalid())?;
        // A peer that drips TLS or HTTP bytes cannot keep a worker alive indefinitely.
        let watchdog_socket = stream.try_clone()?;
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if matches!(
                wait.recv_timeout(std::time::Duration::from_secs(10)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = watchdog_socket.shutdown(std::net::Shutdown::Both);
            }
        });
        struct Deadline(
            Option<std::sync::mpsc::Sender<()>>,
            Option<std::thread::JoinHandle<()>>,
        );
        impl Drop for Deadline {
            fn drop(&mut self) {
                drop(self.0.take());
                if let Some(thread) = self.1.take() {
                    let _ = thread.join();
                }
            }
        }
        let _deadline = Deadline(Some(finish), Some(watchdog));
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let host = match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        };
        write!(tls,"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",query.len())?;
        tls.write_all(query)?;
        tls.flush()?;
        let response = http_body(&mut tls)?;
        dns_wire::validate(query, &response)?;
        Ok(response)
    }
    pub fn resolve(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        dns: Dns,
        route: &Route,
        domain: &str,
    ) -> io::Result<IpAddr> {
        if let Some(ip) = policy.hosts(domain).and_then(|v| v.first()) {
            return Ok(*ip);
        }
        for kind in [1, 28] {
            let query = dns_wire::query(domain, kind)?;
            let response = self.exchange(policy, dial, core, dns, route, &query)?;
            if let Some(ip) = dns_wire::validate(&query, &response)?.into_iter().next() {
                return Ok(ip);
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }
    pub fn answer(
        &self,
        policy: &Policy,
        dial: &Dial,
        core: SocketAddr,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let q = Question::request(request)?;
        if let Some(ips) = policy.hosts(&q.name) {
            return Ok(q.response(request, ips, 0));
        }
        let (route, dns) = match policy.decide(
            Context {
                domain: Some(&q.name),
                ..Context::default()
            },
            false,
        ) {
            Decision::Route { route, dns, .. } | Decision::Resolve { route, dns } => (route, dns),
        };
        if matches!(route, Route::Reject | Route::PrivateNetwork(_)) {
            return Ok(q.response(request, &[], 5));
        }
        if matches!(q.kind, 1 | 28) && matches!(route, Route::Node(_)) {
            return Ok(q.response(request, &[self.fake(policy, &q.name, q.kind == 28)?], 0));
        }
        self.exchange(policy, dial, core, dns, &route, request)
    }
}
pub(super) fn contains(pool: (IpAddr, u32), ip: IpAddr) -> bool {
    match (pool.0, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= pool.1,
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros() >= pool.1,
        _ => false,
    }
}
fn http_body(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut header = Vec::new();
    while header.len() < 8192 && !header.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        reader.read_exact(&mut b)?;
        header.push(b[0]);
    }
    let header = std::str::from_utf8(&header).map_err(|_| invalid())?;
    if !header.ends_with("\r\n\r\n") {
        return Err(invalid());
    }
    let mut lines = header.split("\r\n");
    if !lines
        .next()
        .is_some_and(|s| s.starts_with("HTTP/1.1 200 ") || s.starts_with("HTTP/1.0 200 "))
    {
        return Err(invalid());
    }
    let mut length = None;
    let mut chunked = false;
    let mut content = false;
    for line in lines.filter(|l| !l.is_empty()) {
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        let value = value.trim();
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(invalid());
            }
            length = Some(value.parse::<usize>().map_err(|_| invalid())?);
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(invalid());
            }
            chunked = true;
        }
        if key.eq_ignore_ascii_case("content-type") {
            content = value.split(';').next() == Some("application/dns-message");
        }
    }
    if !content || (chunked && length.is_some()) {
        return Err(invalid());
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut line = String::new();
            reader.by_ref().take(128).read_line(&mut line)?;
            if !line.ends_with("\r\n") {
                return Err(invalid());
            }
            let n = usize::from_str_radix(line.trim(), 16).map_err(|_| invalid())?;
            if n == 0 {
                let mut end = [0; 2];
                reader.read_exact(&mut end)?;
                if end != *b"\r\n" {
                    return Err(invalid());
                }
                break;
            }
            if n > 65535 - body.len() {
                return Err(invalid());
            }
            let old = body.len();
            body.resize(old + n, 0);
            reader.read_exact(&mut body[old..])?;
            let mut end = [0; 2];
            reader.read_exact(&mut end)?;
            if end != *b"\r\n" {
                return Err(invalid());
            }
        }
    } else {
        let n = length.ok_or_else(invalid)?;
        if n > 65535 {
            return Err(invalid());
        }
        body.resize(n, 0);
        reader.read_exact(&mut body)?;
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn http_framing_rejects_redirects_ambiguity_and_overflow() {
        let cases=["HTTP/1.1 302 Found\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 65536\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"];
        for case in cases {
            assert!(http_body(&mut case.as_bytes()).is_err());
        }
        let good=b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n";
        assert_eq!(http_body(&mut &good[..]).unwrap(), b"ping");
        let _ = DnsRuntime::new();
    }
}
