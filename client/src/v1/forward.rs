use super::{Context, Decision, Dial, Pair, Policy, Route};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream},
    time::Duration,
};
#[cfg(any(windows, test))]
use std::{
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    time::Instant,
};

#[cfg(windows)]
use std::{
    num::NonZeroU16,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const WAIT: Duration = Duration::from_secs(5);
const FAILURE: [u8; 10] = [5, 2, 0, 1, 0, 0, 0, 0, 0, 0];

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

enum Host {
    Ip(IpAddr),
    Domain(String),
}
struct Target {
    host: Host,
    port: u16,
}
fn read_n<const N: usize>(io: &mut TcpStream) -> io::Result<[u8; N]> {
    let mut data = [0; N];
    io.read_exact(&mut data)?;
    Ok(data)
}
fn target(io: &mut TcpStream, kind: u8) -> io::Result<Target> {
    let host = match kind {
        1 => Host::Ip(Ipv4Addr::from(read_n::<4>(io)?).into()),
        4 => Host::Ip(Ipv6Addr::from(read_n::<16>(io)?).into()),
        3 => {
            let [n] = read_n(io)?;
            let mut bytes = vec![0; n as usize];
            io.read_exact(&mut bytes)?;
            let s = String::from_utf8(bytes).map_err(|_| invalid())?;
            if s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return Err(invalid());
            }
            match s.parse() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(s),
            }
        }
        _ => return Err(invalid()),
    };
    Ok(Target {
        host,
        port: u16::from_be_bytes(read_n(io)?),
    })
}
fn outbound_auth(address: SocketAddr, user: &str, password: &str) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&address, WAIT)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    stream.write_all(&[5, 1, 2])?;
    if read_n::<2>(&mut stream)? != [5, 2] {
        return Err(invalid());
    }
    let mut buf = vec![1, user.len() as u8];
    buf.extend(user.bytes());
    buf.push(password.len() as u8);
    buf.extend(password.bytes());
    stream.write_all(&buf)?;
    if read_n::<2>(&mut stream)? != [1, 0] {
        return Err(invalid());
    }
    Ok(stream)
}
fn outbound_connect(stream: &mut TcpStream, target: &Target) -> io::Result<()> {
    let mut buf = vec![5, 1, 0];
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
        Host::Domain(name) => {
            buf.extend([3, name.len() as u8]);
            buf.extend(name.bytes());
        }
    }
    buf.extend(target.port.to_be_bytes());
    stream.write_all(&buf)?;
    let [5, 0, 0, kind] = read_n(stream)? else {
        return Err(invalid());
    };
    // BND.ADDR is informational and never reused as a destination.
    match kind {
        1 => {
            read_n::<4>(stream)?;
        }
        4 => {
            read_n::<16>(stream)?;
        }
        3 => {
            let [n] = read_n(stream)?;
            stream.read_exact(&mut vec![0; n as usize])?;
        }
        _ => return Err(invalid()),
    }
    read_n::<2>(stream)?;
    Ok(())
}
fn plan(policy: &Policy, mut dest: Target) -> io::Result<(Route, Target)> {
    let (domain, ip) = match &dest.host {
        Host::Ip(ip) => (None, Some(*ip)),
        Host::Domain(domain) => (
            Some(domain.as_str()),
            policy.hosts(domain).and_then(|v| v.first()).copied(),
        ),
    };
    let Decision::Route { route, address, .. } = policy.decide(
        Context {
            domain,
            ip,
            ..Context::default()
        },
        false,
    ) else {
        // No system resolver fallback if policy requires its DoH second pass.
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    if let Some(ip) = address {
        dest.host = Host::Ip(ip);
    }
    Ok((route, dest))
}
fn connect((route, dest): (Route, Target), dial: &Dial, core: SocketAddr) -> io::Result<TcpStream> {
    match route {
        Route::Node(id) => {
            let (u, p) = dial.credentials(&id).ok_or_else(invalid)?;
            let mut flow = outbound_auth(core, u, p)?;
            outbound_connect(&mut flow, &dest)?;
            Ok(flow)
        }
        Route::Direct => match dest.host {
            Host::Ip(ip) => TcpStream::connect_timeout(&SocketAddr::new(ip, dest.port), WAIT),
            Host::Domain(_) => Err(io::ErrorKind::PermissionDenied.into()),
        },
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}
fn relay(mut ingress: TcpStream, mut egress: TcpStream) -> io::Result<()> {
    for s in [&ingress, &egress] {
        s.set_read_timeout(Some(Duration::from_secs(300)))?;
        s.set_write_timeout(Some(WAIT))?;
    }
    let mut a = ingress.try_clone()?;
    let mut b = egress.try_clone()?;
    std::thread::scope(|scope| {
        let up = scope.spawn(|| {
            let result = io::copy(&mut a, &mut b);
            let _ = b.shutdown(if result.is_ok() {
                Shutdown::Write
            } else {
                Shutdown::Both
            });
            result
        });
        let down = io::copy(&mut egress, &mut ingress);
        let _ = ingress.shutdown(if down.is_ok() {
            Shutdown::Write
        } else {
            Shutdown::Both
        });
        let _ = up.join().map_err(|_| invalid())??;
        down.map(|_| ())
    })
}
pub(super) struct IngressAuth([u8; 48]);
impl IngressAuth {
    #[cfg(windows)]
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let token = bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"))
            .unwrap_or(bytes);
        if !token
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err("expected a private 48-hex-character ingress password file");
        }
        Ok(Self(
            token
                .try_into()
                .map_err(|_| "invalid ingress password length")?,
        ))
    }
    fn verify(&self, input: &[u8]) -> bool {
        input.len() == self.0.len()
            && self
                .0
                .iter()
                .zip(input)
                .fold(0, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

fn http_connect(
    mut stream: TcpStream,
    auth: Option<&IngressAuth>,
    open: impl FnOnce(Target) -> io::Result<TcpStream>,
) -> io::Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut header = Vec::with_capacity(1024);
    while header.len() < 8192 && !header.ends_with(b"\r\n\r\n") {
        header.push(read_n::<1>(&mut stream)?[0]);
    }
    if !header.ends_with(b"\r\n\r\n") {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&header).map_err(|_| invalid())?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().ok_or_else(invalid)?.split(' ');
    let Some(("CONNECT", authority, "HTTP/1.0" | "HTTP/1.1")) = parts
        .next()
        .zip(parts.next())
        .zip(parts.next())
        .map(|((a, b), c)| (a, b, c))
    else {
        return Err(invalid());
    };
    if parts.next().is_some() {
        return Err(invalid());
    }
    let mut credentials = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        if key.eq_ignore_ascii_case("proxy-authorization") {
            if credentials.is_some() {
                return Err(invalid());
            }
            credentials = Some(value.trim());
        }
    }
    if let Some(auth) = auth {
        let accepted = credentials
            .and_then(|v| v.split_once(' '))
            .filter(|(s, _)| s.eq_ignore_ascii_case("basic"))
            .and_then(|(_, v)| STANDARD.decode(v).ok())
            .is_some_and(|bytes| {
                bytes
                    .strip_prefix(b"marko:")
                    .is_some_and(|p| auth.verify(p))
            });
        if !accepted {
            stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Marko\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")?;
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(invalid)?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        Host::Ip(ip.parse::<Ipv6Addr>().map_err(|_| invalid())?.into())
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        Host::Ip(ip.into())
    } else if !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        Host::Domain(host.into())
    } else {
        return Err(invalid());
    };
    let egress = match open(Target { host, port }) {
        Ok(stream) => stream,
        Err(err) => {
            stream.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )?;
            return Err(err);
        }
    };
    stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    relay(stream, egress)
}

fn handle(
    mut stream: TcpStream,
    dial: &Dial,
    core: SocketAddr,
    auth: Option<&IngressAuth>,
    choose: impl FnOnce(Target) -> io::Result<(Route, Target)>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut first = [0];
    if stream.peek(&mut first)? != 1 {
        return Err(invalid());
    }
    if first[0] == b'C' {
        return http_connect(stream, auth, |dest| connect(choose(dest)?, dial, core));
    }
    let [5, n] = read_n(&mut stream)? else {
        return Err(invalid());
    };
    let mut methods = vec![0; n as usize];
    stream.read_exact(&mut methods)?;
    let method = if auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        stream.write_all(&[5, 255])?;
        return Err(invalid());
    }
    stream.write_all(&[5, method])?;
    if let Some(auth) = auth {
        let [version, n] = read_n(&mut stream)?;
        let mut user = vec![0; n as usize];
        stream.read_exact(&mut user)?;
        let [n] = read_n(&mut stream)?;
        let mut password = vec![0; n as usize];
        stream.read_exact(&mut password)?;
        let accepted = version == 1 && user == b"marko" && auth.verify(&password);
        stream.write_all(&[1, u8::from(!accepted)])?;
        if !accepted {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let [5, 1, 0, kind] = read_n(&mut stream)? else {
        stream.write_all(&FAILURE)?;
        return Err(invalid());
    };
    let dest = target(&mut stream, kind)?;
    if dest.port == 0 {
        return Err(invalid());
    }
    let egress = match choose(dest).and_then(|planned| connect(planned, dial, core)) {
        Ok(egress) => egress,
        Err(e) => {
            stream.write_all(&FAILURE)?;
            return Err(e);
        }
    };
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    relay(stream, egress)
}

#[cfg(any(windows, test))]
pub(super) struct Running(pub(super) Child);
#[cfg(any(windows, test))]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(windows)]
pub fn serve(pair: Pair, exe: &Path, listen: NonZeroU16) -> Result<(), &'static str> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_signal = Arc::clone(&stop);
    ctrlc::set_handler(move || stop_signal.store(true, Ordering::Relaxed))
        .map_err(|_| "cannot register stop handler")?;
    supervise(pair, exe, listen, None, None, None, None, stop, || Ok(()))
}

#[cfg(any(windows, test))]
fn start_core(pair: &Pair, exe: &Path) -> Result<(Running, SocketAddr, Dial), &'static str> {
    let error = |_| "forward runtime failed";
    let candidate = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(error)?;
    let addr = candidate.local_addr().map_err(error)?;
    let dial = pair.prepare_dial(addr.port().try_into().map_err(|_| "invalid core port")?)?;
    // Config is passed over stdin, never written to a shared temporary pathname.
    let run = |action| -> Result<Running, &'static str> {
        let mut core = Running(
            Command::new(exe)
                .args([action, "-c", "stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(error)?,
        );
        serde_json::to_writer(
            core.0.stdin.take().ok_or("core stdin unavailable")?,
            dial.config(),
        )
        .map_err(|_| "core configuration write failed")?;
        Ok(core)
    };
    let mut check = run("check")?;
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = check.0.try_wait().map_err(error)? {
            if !status.success() {
                return Err("core rejected config");
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err("core check timeout");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    drop(candidate);
    let mut core = run("run")?;
    let (u, p) = pair
        .policy()
        .names()
        .next()
        .and_then(|(id, _)| dial.credentials(id))
        .ok_or("no core credentials")?;
    let deadline = Instant::now() + WAIT;
    while outbound_auth(addr, u, p).is_err() {
        if core.0.try_wait().map_err(error)?.is_some() || Instant::now() >= deadline {
            return Err("core readiness failed");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Ok((core, addr, dial))
}

#[cfg(windows)]
pub(super) fn supervise(
    pair: Pair,
    exe: &Path,
    listen: NonZeroU16,
    auth: Option<IngressAuth>,
    mut pipe: Option<marko_windows_selector_pipe::Pipe>,
    capture_exe: Option<&Path>,
    refresh: Option<(super::Source, String, String)>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let error = |_| "forward runtime failed";
    let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, listen.get())).map_err(error)?;
    ingress.set_nonblocking(true).map_err(error)?;
    let (mut core, mut addr, dial) = start_core(&pair, exe)?;
    let mut capture = if let Some(exe) = capture_exe {
        let password = auth
            .as_ref()
            .ok_or("capture requires authenticated ingress")?;
        Some(super::capture::Capture::start(
            exe,
            listen.get(),
            std::str::from_utf8(&password.0).map_err(|_| "invalid capture password")?,
            pair.policy().private_prefixes(),
        )?)
    } else {
        None
    };
    ready()?;
    eprintln!("v1 explicit TCP SOCKS listener ready on loopback");
    let mut identity = pair.dial_identity();
    let policy = super::selection::Selection::new(pair.into_policy());
    let auth = Arc::new(auth);
    let mut state = Arc::new((policy, dial));
    let shared_identity = Arc::new(std::sync::Mutex::new(identity));
    let (publish, changes) = std::sync::mpsc::sync_channel(1);
    if let Some((source, device, profile)) = refresh.filter(|_| capture_exe.is_none()) {
        let stop = Arc::clone(&stop);
        let exe = exe.to_owned();
        let live_identity = Arc::clone(&shared_identity);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..60 {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                let Ok(pair) = source.ready_pair(&device, &profile) else {
                    continue;
                };
                let next = pair.dial_identity();
                let Ok(current) = live_identity.lock().map(|x| *x) else {
                    return;
                };
                let staged = if next == current {
                    None
                } else {
                    let Ok(staged) = start_core(&pair, &exe) else {
                        continue;
                    };
                    Some(staged)
                };
                if stop.load(Ordering::Relaxed) || publish.send((pair, staged)).is_err() {
                    return;
                }
            }
        });
    }
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        if core.0.try_wait().map_err(error)?.is_some() {
            return Err("forward core exited");
        }
        if let Ok((candidate, staged)) = changes.try_recv() {
            if let Some((mut candidate_core, candidate_addr, candidate_dial)) = staged {
                if matches!(candidate_core.0.try_wait(), Ok(None)) {
                    let candidate_identity = candidate.dial_identity();
                    if let Ok(policy) = state.0.replacement(candidate) {
                        state = Arc::new((policy, candidate_dial));
                        addr = candidate_addr;
                        identity = candidate_identity;
                        *shared_identity.lock().map_err(|_| "identity unavailable")? = identity;
                        core = candidate_core;
                    }
                }
            } else {
                let _ = state.0.refresh(identity, candidate);
            }
        }
        if let Some(capture) = &mut capture {
            capture.check()?;
        }
        if let Some(pipe) = &mut pipe {
            pipe.poll(|request| {
                state
                    .0
                    .dispatch(request)
                    .unwrap_or_else(|_| b"rejected".to_vec())
            })?;
        }
        match ingress.accept() {
            Ok((stream, _)) if count.load(Ordering::Relaxed) < 64 => {
                let state = Arc::clone(&state);
                let counter = Arc::clone(&count);
                let auth = Arc::clone(&auth);
                count.fetch_add(1, Ordering::Relaxed);
                if std::thread::Builder::new()
                    .spawn(move || {
                        let _ = handle(stream, &state.1, addr, auth.as_ref().as_ref(), |dest| {
                            state.0.inspect(|policy| plan(policy, dest))?
                        });
                        counter.fetch_sub(1, Ordering::Relaxed);
                    })
                    .is_err()
                {
                    count.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(30))
            }
            Err(_) => return Err("forward accept failed"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    #[ignore = "requires actual fixture responses and V1_SING_BOX"]
    fn changed_core_candidate_failure_preserves_live_core() {
        let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
        let exe = std::path::PathBuf::from(std::env::var_os("V1_SING_BOX").unwrap());
        let policy = std::fs::read(root.join("policy.json")).unwrap();
        let dial = std::fs::read(root.join("dial.json")).unwrap();
        let active = Pair::parse(&policy, &dial, "device-1", "blacklist-full").unwrap();
        let (_core, addr, active_dial) = start_core(&active, &exe).unwrap();
        let id = active.policy().names().next().unwrap().0;
        let user = active_dial.credentials(id).unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(&dial).unwrap();
        changed["dns"]["servers"][0]["type"] = serde_json::json!("invalid-dns-kind");
        let bad = Pair::parse(
            &policy,
            &serde_json::to_vec(&changed).unwrap(),
            "device-1",
            "blacklist-full",
        )
        .unwrap();
        assert!(start_core(&bad, &exe).is_err());
        assert!(outbound_auth(addr, user.0, user.1).is_ok());
        changed["dns"] = serde_json::from_slice::<serde_json::Value>(&dial).unwrap()["dns"].clone();
        let outbound = changed["outbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|out| out["type"] == "socks")
            .unwrap();
        outbound["server_port"] = serde_json::json!(19999);
        let next = Pair::parse(
            &policy,
            &serde_json::to_vec(&changed).unwrap(),
            "device-1",
            "blacklist-full",
        )
        .unwrap();
        assert_ne!(next.dial_identity(), active.dial_identity());
        let (_new, next_addr, next_dial) = start_core(&next, &exe).unwrap();
        assert_ne!(next_addr, addr);
        let next_user = next_dial.credentials(id).unwrap();
        assert!(outbound_auth(next_addr, next_user.0, next_user.1).is_ok());
        assert!(outbound_auth(addr, user.0, user.1).is_ok());
    }

    #[test]
    fn mixed_http_connect_relay_and_wrong_credentials() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = ingress.local_addr().unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        let auth = IngressAuth([b'a'; 48]);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                assert!(
                    http_connect(stream, Some(&auth), |_| panic!("unauthenticated dial")).is_err()
                );
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                http_connect(stream, Some(&auth), |target| {
                    assert!(matches!(target.host, Host::Ip(a) if a == destination.ip()));
                    assert_eq!(target.port, destination.port());
                    TcpStream::connect(destination)
                })
                .unwrap();
            });
            scope.spawn(|| {
                let (mut s, _) = upstream.accept().unwrap();
                s.set_read_timeout(Some(WAIT)).unwrap();
                assert_eq!(&read_n::<4>(&mut s).unwrap(), b"ping");
                s.write_all(b"pong").unwrap();
            });
            let mut s = TcpStream::connect(address).unwrap();
            s.set_read_timeout(Some(WAIT)).unwrap();
            write!(
                s,
                "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic eA==\r\n\r\n"
            )
            .unwrap();
            assert_eq!(&read_n::<12>(&mut s).unwrap(), b"HTTP/1.1 407");
            drop(s);
            let mut s = TcpStream::connect(address).unwrap();
            s.set_read_timeout(Some(WAIT)).unwrap();
            let token = STANDARD.encode(format!("marko:{}", "a".repeat(48)));
            write!(
                s,
                "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\nping"
            )
            .unwrap();
            assert_eq!(
                &read_n::<39>(&mut s).unwrap(),
                b"HTTP/1.1 200 Connection Established\r\n\r\n"
            );
            assert_eq!(&read_n::<4>(&mut s).unwrap(), b"pong");
        });
    }

    fn fixture(socks_port: Option<u16>) -> (Pair, String) {
        use serde_json::json;
        let id = "a".repeat(64);
        let alternate = "b".repeat(64);
        let policy = json!({
            "format_version":1,"device_id":"test","profile_key":"global-full",
            "nodes":{(&id):{"display_name":"test-node"},(&alternate):{"display_name":"alternate"}},
            "groups":{
                "proxy":{"members":[{"node":id},{"group":"nested"}],"default":{"node":id}},
                "nested":{"members":[{"node":alternate}],"default":{"node":alternate}}
            },
            "rules":[],"final":{"group":"proxy"},
            "dns":{"hosts":{},"bootstrap":{"type":"https","server":"192.0.2.1","path":"/dns-query"},
            "upstream":{"type":"https","server":"192.0.2.2","path":"/dns-query"},
            "fake_ip":{"ipv4_pool":"198.18.0.0/15","ipv6_pool":"fd00:198:18::/48"}}
        });
        let mut projection = json!({"format_version":1,"dns":{"servers":[{"type":"https","tag":"bootstrap","server":"127.0.0.1"}]},"outbounds":[{"tag":"direct","type":"direct"},
            {"tag":id,"type":"socks"},{"tag":alternate,"type":"socks","server":"127.0.0.1","server_port":1}]});
        if let Some(port) = socks_port {
            projection["outbounds"][1]["server"] = json!("127.0.0.1");
            projection["outbounds"][1]["server_port"] = json!(port);
        }
        let pair = Pair::parse(
            &serde_json::to_vec(&policy).unwrap(),
            &serde_json::to_vec(&projection).unwrap(),
            "test",
            "global-full",
        )
        .unwrap();
        (pair, id)
    }

    #[test]
    fn selector_switches_new_plans_and_rejects_invalid_operations() {
        let (pair, id) = fixture(None);
        let state = super::super::selection::Selection::new(pair.into_policy());
        let pick = || {
            state
                .inspect(|policy| {
                    plan(
                        policy,
                        Target {
                            host: Host::Ip("192.0.2.12".parse().unwrap()),
                            port: 80,
                        },
                    )
                    .unwrap()
                    .0
                })
                .unwrap()
        };
        let old = pick();
        assert!(state
            .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"nested"}}"#)
            .is_ok());
        assert!(state
            .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"wg"}}"#)
            .is_err());
        assert!(state.dispatch(br#"{"op":"start_wireguard"}"#).is_err());
        assert!(state.dispatch(&[0; 4097]).is_err());
        assert_eq!(old, Route::Node(id));
        assert_eq!(pick(), Route::Node("b".repeat(64)));
    }

    #[test]
    #[ignore = "requires V1_SING_BOX"]
    fn real_core_relay() {
        use std::process::{Command, Stdio};
        use std::time::Instant;
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let (pair, id) = fixture(Some(upstream.local_addr().unwrap().port()));
        let temp = TcpListener::bind("127.0.0.1:0").unwrap();
        let core_addr = temp.local_addr().unwrap();
        let dial = pair
            .prepare_dial(core_addr.port().try_into().unwrap())
            .unwrap();
        let exe = std::env::var_os("V1_SING_BOX").unwrap();
        drop(temp);
        struct Kill(std::process::Child);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut core = Kill(
            Command::new(exe)
                .args(["run", "-c", "stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        serde_json::to_writer(core.0.stdin.take().unwrap(), dial.config()).unwrap();
        let (u, p) = dial.credentials(&id).unwrap();
        let deadline = Instant::now() + WAIT;
        let mut stream = loop {
            if let Ok(s) = outbound_auth(core_addr, u, p) {
                break s;
            }
            assert!(Instant::now() < deadline && core.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(30));
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let deadline = Instant::now() + WAIT;
                let mut peer = loop {
                    if let Ok((s, _)) = upstream.accept() {
                        break s;
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(15));
                };
                peer.set_read_timeout(Some(WAIT)).unwrap();
                let [5, n] = read_n(&mut peer).unwrap() else {
                    panic!()
                };
                let mut methods = vec![0; n as usize];
                peer.read_exact(&mut methods).unwrap();
                assert!(methods.contains(&0));
                peer.write_all(&[5, 0]).unwrap();
                let [5, 1, 0, t] = read_n(&mut peer).unwrap() else {
                    panic!()
                };
                let dest = target(&mut peer, t).unwrap();
                assert_eq!(dest.port, 9876);
                assert!(matches!(dest.host, Host::Ip(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)));
                peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                assert_eq!(read_n::<4>(&mut peer).unwrap(), *b"ping");
                peer.write_all(b"pong").unwrap();
            });
            outbound_connect(
                &mut stream,
                &Target {
                    host: Host::Ip(Ipv4Addr::LOCALHOST.into()),
                    port: 9876,
                },
            )
            .unwrap();
            stream.write_all(b"ping").unwrap();
            assert_eq!(read_n::<4>(&mut stream).unwrap(), *b"pong");
        });
        assert!(outbound_auth(core_addr, u, "incorrect_password").is_err());
    }

    #[test]
    fn loopback_tcp_relay_through_authenticated_node_and_no_direct_fallback() {
        let (pair, id) = fixture(None);
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = upstream.local_addr().unwrap();
        let dial = pair
            .prepare_dial(address.port().try_into().unwrap())
            .unwrap();
        let client_side = TcpListener::bind("127.0.0.1:0").unwrap();
        let inbound = client_side.local_addr().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = upstream.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                assert_eq!(read_n::<3>(&mut stream).unwrap(), [5, 1, 2]);
                stream.write_all(&[5, 2]).unwrap();
                let (u, p) = dial.credentials(&id).unwrap();
                let mut expected = vec![1, u.len() as u8];
                expected.extend(u.bytes());
                expected.push(p.len() as u8);
                expected.extend(p.bytes());
                let mut actual = vec![0; expected.len()];
                stream.read_exact(&mut actual).unwrap();
                assert_eq!(actual, expected);
                stream.write_all(&[1, 0]).unwrap();
                assert_eq!(
                    read_n::<10>(&mut stream).unwrap(),
                    [5, 1, 0, 1, 192, 0, 2, 12, 0, 80]
                );
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                assert_eq!(read_n::<4>(&mut stream).unwrap(), *b"ping");
                stream.write_all(b"pong").unwrap();
            });
            scope.spawn(|| {
                let (stream, _) = client_side.accept().unwrap();
                handle(stream, &dial, address, None, |dest| {
                    plan(pair.policy(), dest)
                })
                .unwrap();
            });
            let mut client = TcpStream::connect(inbound).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            client.write_all(&[5, 1, 0]).unwrap();
            assert_eq!(read_n::<2>(&mut client).unwrap(), [5, 0]);
            client
                .write_all(&[5, 1, 0, 1, 192, 0, 2, 12, 0, 80])
                .unwrap();
            assert_eq!(read_n::<10>(&mut client).unwrap()[1], 0);
            client.write_all(b"ping").unwrap();
            assert_eq!(read_n::<4>(&mut client).unwrap(), *b"pong");
        });
        drop(upstream);
        // Even when a direct echo endpoint exists, a failed proxy must return an error.
        let local = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct = local.local_addr().unwrap();
        assert!(connect(
            plan(
                pair.policy(),
                Target {
                    host: Host::Ip(direct.ip()),
                    port: direct.port()
                }
            )
            .unwrap(),
            &dial,
            address,
        )
        .is_err());
    }
}
