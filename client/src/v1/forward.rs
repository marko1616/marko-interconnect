use super::{
    flow::{FlowHints, Planner},
    Dial, Pair, Route,
};
#[cfg(test)]
use super::{flow::PlannedRoute, Context, Decision, Policy};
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

#[cfg(any(windows, test))]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Host {
    Ip(IpAddr),
    Domain(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub host: Host,
    pub port: u16,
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
// Both directions are independent TCP senders. Never tune a LAN client or
// an external Direct connection as a side effect of tuning local IPC.
fn tune_local(stream: &TcpStream) -> io::Result<()> {
    if stream.peer_addr()?.ip().is_loopback() {
        stream.set_nodelay(true)?;
    }
    Ok(())
}
pub(super) fn outbound_auth(
    address: SocketAddr,
    user: &str,
    password: &str,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&address, WAIT)?;
    tune_local(&stream)?;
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
#[cfg(test)]
fn plan(policy: &Policy, dest: Target) -> io::Result<(Route, Target)> {
    let Decision::Route { route, .. } = policy.decide(
        Context {
            domain: match &dest.host {
                Host::Domain(d) => Some(d),
                _ => None,
            },
            ip: match &dest.host {
                Host::Ip(ip) => Some(*ip),
                _ => None,
            },
            ..Context::default()
        },
        false,
    ) else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    Ok((route, dest))
}
pub(super) fn connect(
    (route, dest): (Route, Target),
    dial: &Dial,
    core: SocketAddr,
) -> io::Result<TcpStream> {
    #[cfg(test)]
    if super::policy::formal::dial(&route, &dest) {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    match route {
        Route::Direct if dial.credentials("direct").is_some() => {
            connect((Route::Node("direct".to_owned()), dest), dial, core)
        }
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
#[cfg(test)]
pub(super) fn relay(ingress: TcpStream, egress: TcpStream) -> io::Result<()> {
    relay_cancellable(
        ingress,
        egress,
        &std::sync::atomic::AtomicBool::new(false),
        None,
    )
}
fn copy_cancellable(
    input: &mut TcpStream,
    output: &mut TcpStream,
    stop: &std::sync::atomic::AtomicBool,
    counter: Option<(&std::sync::atomic::AtomicU64, bool)>,
) -> io::Result<()> {
    let mut buffer = [0; 16384];
    let mut last = Instant::now();
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                output.write_all(&buffer[..n])?;
                if let Some((c, is_up)) = counter {
                    c.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    if is_up {
                        super::diagnostics::record_up(n as u64);
                    } else {
                        super::diagnostics::record_down(n as u64);
                    }
                }
                last = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) && last.elapsed() < Duration::from_secs(300) =>
            {
                ()
            }
            Err(e) => return Err(e),
        }
    }
}
fn relay_cancellable(
    mut ingress: TcpStream,
    mut egress: TcpStream,
    stop: &std::sync::atomic::AtomicBool,
    mut traffic: Option<super::diagnostics::TrafficConn>,
) -> io::Result<()> {
    for s in [&ingress, &egress] {
        s.set_read_timeout(Some(Duration::from_millis(200)))?;
        s.set_write_timeout(Some(WAIT))?;
    }
    let mut a = ingress.try_clone()?;
    let mut b = egress.try_clone()?;
    let result = std::thread::scope(|scope| {
        let up_counter = traffic.as_ref().map(|t| (t.up_counter(), true));
        let down_counter = traffic.as_ref().map(|t| (t.down_counter(), false));
        let up = scope.spawn(move || {
            let result = copy_cancellable(&mut a, &mut b, stop, up_counter);
            let _ = b.shutdown(if result.is_ok() {
                Shutdown::Write
            } else {
                Shutdown::Both
            });
            result
        });
        let down = copy_cancellable(&mut egress, &mut ingress, stop, down_counter);
        let _ = ingress.shutdown(if down.is_ok() {
            Shutdown::Write
        } else {
            Shutdown::Both
        });
        let _ = up.join().map_err(|_| invalid())??;
        down.map(|_| ())
    });
    if result.is_err() {
        if let Some(t) = traffic.as_mut() {
            t.mark_error();
        }
    }
    result
}
pub(super) fn format_target(t: &Target) -> String {
    match &t.host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", t.port),
        Host::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", t.port),
        Host::Domain(d) => format!("{d}:{}", t.port),
    }
}
pub(super) fn format_route(r: &Route) -> String {
    match r {
        Route::Direct => "direct".into(),
        Route::Reject => "reject".into(),
        Route::Node(id) => id.clone(),
        Route::PrivateNetwork(net) => format!("private:{net}"),
    }
}
pub(super) struct IngressAuth {
    username: Vec<u8>,
    password: Vec<u8>,
}
impl IngressAuth {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0
    }
    #[cfg(any(windows, test))]
    pub(super) fn ephemeral() -> Result<Self, &'static str> {
        let mut raw = [0u8; 24];
        getrandom::getrandom(&mut raw).map_err(|_| "ingress randomness unavailable")?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = Vec::with_capacity(48);
        for b in raw {
            hex.push(HEX[(b >> 4) as usize]);
            hex.push(HEX[(b & 0x0f) as usize]);
        }
        Self::parse(&hex)
    }
    #[cfg(any(windows, test))]
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let token = bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"))
            .unwrap_or(bytes);
        if token.len() != 48
            || !token
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err("expected a private 48-hex-character ingress password file");
        }
        Ok(Self {
            username: b"marko".to_vec(),
            password: token.to_vec(),
        })
    }
    #[cfg(any(windows, test))]
    pub(super) fn custom(username: &str, password: &[u8]) -> Result<Self, &'static str> {
        let pass = password
            .strip_suffix(b"\r\n")
            .or_else(|| password.strip_suffix(b"\n"))
            .unwrap_or(password);
        if username.is_empty()
            || username.len() > 64
            || !username
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b':')
        {
            return Err("invalid ingress username");
        }
        if pass.len() < 8
            || pass.len() > 128
            || !pass
                .iter()
                .all(|b| b.is_ascii_graphic() && *b != b'\r' && *b != b'\n')
        {
            return Err("invalid ingress password");
        }
        Ok(Self {
            username: username.as_bytes().to_vec(),
            password: pass.to_vec(),
        })
    }
    pub(super) fn username_str(&self) -> Result<&str, &'static str> {
        std::str::from_utf8(&self.username).map_err(|_| "invalid ingress username")
    }
    pub(super) fn password_str(&self) -> Result<&str, &'static str> {
        std::str::from_utf8(&self.password).map_err(|_| "invalid ingress password")
    }
    fn verify_pair(&self, user: &[u8], pass: &[u8]) -> bool {
        Self::ct_eq(&self.username, user) && Self::ct_eq(&self.password, pass)
    }
    /// Private loopback TUN ingress auth: accepts `"<user>"` or `"<user>\0<process>"`.
    /// Never called on the general mixed proxy listener so clients cannot spoof process names.
    fn verify_tun_pair(
        &self,
        user: &[u8],
        pass: &[u8],
    ) -> Option<Option<super::diagnostics::ProcessName>> {
        let (base_user, tag) = match user.iter().position(|b| *b == 0) {
            Some(pos) => (&user[..pos], Some(&user[pos + 1..])),
            None => (user, None),
        };
        if !self.verify_pair(base_user, pass) {
            return None;
        }
        Some(tag.and_then(super::diagnostics::ProcessName::parse_tun_tag))
    }
    fn verify_basic(&self, bytes: &[u8]) -> bool {
        let Some(pos) = bytes.iter().position(|b| *b == b':') else {
            return false;
        };
        self.verify_pair(&bytes[..pos], &bytes[pos + 1..])
    }
}

mod http;

mod ingress;

#[cfg(test)]
fn handle(
    stream: TcpStream,
    dial: Arc<Dial>,
    auth: Option<&IngressAuth>,
    choose: impl Fn(Target) -> io::Result<(Route, Target)> + Send + Sync + 'static,
) -> io::Result<()> {
    handle_with_dns(stream, dial, auth, choose, |_| {
        Err(io::ErrorKind::PermissionDenied.into())
    })
}
#[derive(Clone, Copy)]
pub(super) enum IngressSource {
    Mixed,
    Tun,
}

impl IngressSource {
    fn socks5_label(self) -> &'static str {
        match self {
            Self::Mixed => "socks5",
            Self::Tun => "tun",
        }
    }
    pub(super) fn socks5_udp_label(self) -> &'static str {
        match self {
            Self::Mixed => "socks/u",
            Self::Tun => "tun/udp",
        }
    }
}

#[cfg(test)]
pub(super) fn handle_with_dns(
    stream: TcpStream,
    dial: Arc<Dial>,
    auth: Option<&IngressAuth>,
    choose: impl Fn(Target) -> io::Result<(Route, Target)> + Send + Sync + 'static,
    answer: impl Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync + 'static,
) -> io::Result<()> {
    let planner = super::flow::FnPlanner::new(
        dial,
        move |dest, _| {
            let (route, target) = choose(dest)?;
            Ok(PlannedRoute::same(route, target))
        },
        answer,
    );
    handle_with_dns_cancel(
        stream,
        IngressSource::Mixed,
        auth,
        &planner,
        || Ok(()),
        &std::sync::atomic::AtomicBool::new(false),
    )
}
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_with_dns_cancel<G>(
    mut stream: TcpStream,
    source: IngressSource,
    auth: Option<&IngressAuth>,
    planner: &(impl Planner + Clone + Send + Sync + 'static),
    promote: impl FnOnce() -> io::Result<G>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    stream.set_nonblocking(false)?; // Handshake uses blocking read_exact across protocol rounds.
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    tune_local(&stream)?;
    let mut first = [0];
    if stream.peek(&mut first)? != 1 {
        return Err(invalid());
    }
    let session = TcpSession { planner, stop };
    if matches!(source, IngressSource::Mixed) && first[0].is_ascii_alphabetic() {
        return session.http(stream, auth, promote);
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
    let mut tun_process: Option<super::diagnostics::ProcessName> = None;
    if let Some(auth) = auth {
        let [version, n] = read_n(&mut stream)?;
        let mut user = vec![0; n as usize];
        stream.read_exact(&mut user)?;
        let [n] = read_n(&mut stream)?;
        let mut password = vec![0; n as usize];
        stream.read_exact(&mut password)?;
        let accepted = if version != 1 {
            false
        } else {
            match source {
                IngressSource::Tun => match auth.verify_tun_pair(&user, &password) {
                    Some(proc_name) => {
                        tun_process = proc_name;
                        true
                    }
                    None => false,
                },
                IngressSource::Mixed => auth.verify_pair(&user, &password),
            }
        };
        stream.write_all(&[1, u8::from(!accepted)])?;
        if !accepted {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let [5, command, 0, kind] = read_n(&mut stream)? else {
        return super::udp::reject(&mut stream, 1, invalid());
    };
    if !matches!(command, 1 | 3) {
        return super::udp::reject(&mut stream, 7, invalid());
    }
    if !matches!(kind, 1 | 3 | 4) {
        return super::udp::reject(&mut stream, 8, invalid());
    }
    let dest = match target(&mut stream, kind) {
        Ok(dest) => dest,
        Err(e) => return super::udp::reject(&mut stream, 1, e),
    };
    if command == 3 {
        let _session = match promote() {
            Ok(permit) => permit,
            Err(e) => return super::udp::reject(&mut stream, 1, e),
        };
        return super::udp::associate(stream, dest, source, tun_process, planner.clone(), stop);
    }
    if dest.port == 0 {
        return Err(invalid());
    }
    if dest.port == 53 {
        let _session = promote()?;
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        loop {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }
            let size = u16::from_be_bytes(read_n(&mut stream)?) as usize;
            if size > 4096 {
                return Err(invalid());
            }
            let mut query = vec![0; size];
            stream.read_exact(&mut query)?;
            let reply = planner.answer(&query).or_else(|_| {
                super::dns_wire::Question::request(&query).map(|q| q.response(&query, &[], 2))
            })?;
            stream.write_all(&(reply.len() as u16).to_be_bytes())?;
            stream.write_all(&reply)?;
        }
    }
    session.serve_socks(stream, source.socks5_label(), dest, tun_process, promote)
}

/// One proxied TCP stream after its ingress handshake.
struct TcpSession<'a, P> {
    planner: &'a P,
    stop: &'a std::sync::atomic::AtomicBool,
}

impl<P: Planner> TcpSession<'_, P> {
    fn open(&self, dest: Target, hints: FlowHints<'_>) -> io::Result<(TcpStream, (String, String))> {
        use super::diagnostics::{forward_event, ForwardEvent};
        self
            .planner
            .plan(dest, hints)
            .inspect_err(|_| forward_event(ForwardEvent::Plan))
            .and_then(|bound| {
                let (planned, dial) = bound.into_parts();
                let rejected = matches!(planned.route, Route::Reject);
                let labels = (format_route(&planned.route), planned.label());
                connect((planned.route, planned.dial_target), &dial, dial.endpoint())
                    .inspect_err(|_| {
                        forward_event(if rejected {
                            ForwardEvent::Rejected
                        } else {
                            ForwardEvent::Connect
                        })
                    })
                    .map(|egress| (egress, labels))
            })
    }

    /// Restore, optionally sniff, plan, dial and relay. An IP destination is answered
    /// optimistically so the client sends its first bytes; those bytes name the host
    /// for routing and are then replayed upstream unchanged.
    fn serve_socks<G>(
        &self,
        mut stream: TcpStream,
        inbound: &'static str,
        dest: Target,
        process: Option<super::diagnostics::ProcessName>,
        promote: impl FnOnce() -> io::Result<G>,
    ) -> io::Result<()> {
        use super::diagnostics::{forward_event, record_up, ForwardEvent, TrafficConn};
        let dest = match self.planner.restore(dest) {
            Ok(dest) => dest,
            Err(e) => {
                forward_event(ForwardEvent::Plan);
                stream.write_all(&FAILURE)?;
                return Err(e);
            }
        };
        let sniffing = super::flow::sniffable(&dest);
        let (prelude, sniffed) = if sniffing {
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
            super::flow::read_prelude(&mut stream, super::flow::SNIFF_WAIT)?
        } else {
            (Vec::new(), None)
        };
        let hints = FlowHints {
            process: process.as_ref(),
            sniffed: sniffed.as_ref(),
        };
        let opened = self.open(dest, hints);
        let (mut egress, (route_label, dest_label)) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                if !sniffing {
                    stream.write_all(&FAILURE)?;
                }
                return Err(e);
            }
        };
        let _session = promote()?;
        if !sniffing {
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        }
        let traffic = TrafficConn::start(dest_label, route_label, inbound, process.as_ref());
        if !prelude.is_empty() {
            egress.write_all(&prelude)?;
            let n = prelude.len() as u64;
            traffic
                .up_counter()
                .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            record_up(n);
        }
        relay_cancellable(stream, egress, self.stop, Some(traffic))
    }
}

#[cfg(any(windows, test))]
pub(super) struct Running(
    pub(super) Child,
    pub(super) Option<super::diagnostics::ChildDiagnostics>,
);
#[cfg(any(windows, test))]
impl Running {
    pub(super) fn new(mut child: Child, keys: Vec<String>, role: &'static str) -> Self {
        let diag = child.stderr.take().map(|stderr| super::diagnostics::ChildDiagnostics::start(child.id(), stderr, keys, role));
        Self(child, diag)
    }
}
#[cfg(any(windows, test))]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let result = self.0.wait();
        if let Some(d) = &mut self.1 { d.finish(&result); }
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
fn runtime_error(stage: &'static str) -> impl FnOnce(std::io::Error) -> &'static str {
    move |e| {
        super::diagnostics::event("ERROR", "forward", "runtime.io_failed",
            super::transport::report::io_reason(stage, &e));
        "Forward I/O failed; see runtime.io_failed in Logs"
    }
}

#[cfg(any(windows, test))]
pub(super) fn start_core(
    pair: &Pair,
    exe: &Path,
) -> Result<(Running, SocketAddr, Dial), &'static str> {
    let started = Instant::now();
    let candidate = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(runtime_error("reserve local TCP port"))?;
    let addr = candidate.local_addr().map_err(runtime_error("read local address"))?;
    let dial = pair.prepare_dial(addr.port().try_into().map_err(|_| "invalid core port")?)?;
    // Config is passed over stdin, never written to a shared temporary pathname.
    let run = |action| -> Result<Running, &'static str> {
        let mut cmd = Command::new(exe);
        cmd.args([action, "-c", "stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let role = if action == "check" { "forward-check" } else { "forward" };
        let mut core = Running::new(cmd.spawn().map_err(runtime_error("spawn sing-box"))?, super::diagnostics::secrets(dial.config()), role);
        super::diagnostics::event("DEBUG", "forward", "core.spawned",
            format!("action={action} pid={} elapsed_ms={}", core.0.id(), started.elapsed().as_millis()));
        serde_json::to_writer(
            core.0.stdin.take().ok_or("core stdin unavailable")?,
            dial.config(),
        )
        .map_err(|e| {
            super::diagnostics::event("ERROR", "forward", "core.stdin_failed",
                format!("action={action} pid={} kind={:?}", core.0.id(), e.io_error_kind()));
            "core configuration write failed"
        })?;
        Ok(core)
    };
    let mut check = run("check")?;
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = check.0.try_wait().map_err(runtime_error("wait for sing-box check"))? {
            if !status.success() {
                super::diagnostics::event("ERROR", "forward", "core.check_failed",
                    format!("pid={} {status}; inspect forward-check stderr in data/logs/proc", check.0.id()));
                return Err("core rejected config");
            }
            break;
        }
        if Instant::now() >= deadline {
            super::diagnostics::event("ERROR", "forward", "core.check_timeout",
                format!("pid={} elapsed_ms={}",check.0.id(),started.elapsed().as_millis()));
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
    while let Err(e) = outbound_auth(addr, u, p) {
        let exit = core.0.try_wait().map_err(runtime_error("check sing-box readiness"))?;
        if exit.is_some() || Instant::now() >= deadline {
            let reason = exit.map_or_else(|| "timeout".to_string(), |status| status.to_string());
            super::diagnostics::event("ERROR", "forward", "core.not_ready",
                format!("pid={} {reason} elapsed_ms={} last_probe={}", core.0.id(),
                    started.elapsed().as_millis(), super::transport::report::io_reason("local SOCKS5", &e)));
            return Err("core readiness failed");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    super::diagnostics::event("INFO", "forward", "core.ready",
        format!("pid={} local SOCKS5 authenticated elapsed_ms={}", core.0.id(), started.elapsed().as_millis()));
    Ok((core, addr, dial))
}

#[cfg(windows)]
type SelectorPipe = marko_windows_selector_pipe::Pipe;
#[cfg(all(test, not(windows)))]
type SelectorPipe = std::convert::Infallible;
#[cfg(any(windows, test))]
pub(super) fn supervise(
    pair: Pair,
    exe: &Path,
    listen: NonZeroU16,
    auth: Option<IngressAuth>,
    pipe: Option<SelectorPipe>,
    capture_exe: Option<&Path>,
    refresh: Option<Refresh>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    supervise_bound(
        pair,
        exe,
        listen,
        auth,
        pipe,
        capture_exe,
        refresh,
        stop,
        ready,
        None,
    )
}

#[cfg(any(windows, test))]
pub(super) fn supervise_bound(
    pair: Pair,
    exe: &Path,
    listen: NonZeroU16,
    auth: Option<IngressAuth>,
    pipe: Option<SelectorPipe>,
    capture_exe: Option<&Path>,
    refresh: Option<Refresh>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
    binding: Option<super::egress::Binding>,
) -> Result<(), &'static str> {
    supervise_bound_with_options(
        pair,
        exe,
        Ipv4Addr::LOCALHOST,
        listen,
        auth,
        pipe,
        capture_exe,
        refresh,
        stop,
        ready,
        binding,
        None,
        |_, _, _| {},
    )
}

#[cfg(any(windows, test))]
struct CaptureJob(Option<std::thread::JoinHandle<Result<super::capture::Capture, &'static str>>>);
#[cfg(any(windows, test))]
impl CaptureJob {
    fn drain(&mut self) {
        // Joining drops any late successful lease before the caller can
        // release the topology guard or clear the final owner receipt.
        drop(self.0.take().map(|job| job.join()));
    }
}
#[cfg(any(windows, test))]
impl Drop for CaptureJob {
    fn drop(&mut self) {
        self.drain();
    }
}

#[test]
fn disabling_waits_for_an_in_flight_retry_before_clearing_receipts() {
    let (released, completed) = std::sync::mpsc::channel();
    let mut pending = CaptureJob(Some(std::thread::spawn(move || {
        released.send(()).unwrap();
        Err("simulated retry")
    })));
    pending.drain();
    assert!(pending.0.is_none());
    completed.try_recv().unwrap();
    pending.drain();
}

#[cfg(any(windows, test))]
fn publish_capture<F: Fn(Option<u32>, Option<u32>, Option<String>)>(
    callback: &Arc<F>, core: u32, capture: Option<&super::capture::Capture>,
) {
    callback(Some(core), capture.map(super::capture::Capture::pid),
        capture.and_then(|c| c.adapter_name().map(str::to_owned)));
}

#[cfg(any(windows, test))]
fn capture_failed(control: &super::capture::CaptureControl, detail: String) {
    super::diagnostics::event("ERROR", "capture", "capture.stopped", detail.clone());
    control.phase("waiting", detail);
}

#[cfg(any(windows, test))]
fn launch_capture(exe: &Path, pair: &Pair, dial: &Dial, addr: SocketAddr,
    auth: Option<&IngressAuth>, port: u16, egress: &str,
) -> Result<super::capture::Capture, &'static str> {
    let (user, pass) = match auth {
        Some(a) => (a.username_str()?, a.password_str()?),
        None => ("", ""),
    };
    let start = || match &pair.wg_check {
        Some(check) => super::capture::Capture::shared(
            &check.network,
            exe,
            port,
            user,
            pass,
            pair.policy().private_prefixes(),
            egress,
        ),
        None => super::capture::Capture::start_bound(
            exe,
            port,
            user,
            pass,
            pair.policy().private_prefixes(),
            egress,
        ),
    };
    let started = Instant::now();
    super::diagnostics::event("DEBUG", "capture", "launch.begin",
        format!("shared={} path_probe={}", pair.wg_check.is_some(), pair.egress_name().is_some()));
    let result = if pair.egress_name().is_some() {
        super::path_probe::checked_capture(|post| super::path_probe::verify(pair, dial, addr,
            if post { "Post-capture probe" } else { "Pre-capture probe" }), start)
    } else { start() };
    let elapsed = started.elapsed().as_millis();
    match &result {
        Ok(c) => super::diagnostics::event("INFO", "capture", "launch.ready",
            format!("pid={} elapsed_ms={elapsed}", c.pid())),
        Err(reason) => super::diagnostics::event("WARN", "capture", "launch.failed",
            format!("elapsed_ms={elapsed} {reason}")),
    }
    result
}

#[cfg(any(windows, test))]
#[allow(clippy::too_many_arguments)]
pub(super) fn supervise_bound_with_options(
    pair: Pair,
    exe: &Path,
    bind_ip: Ipv4Addr,
    listen: NonZeroU16,
    auth: Option<IngressAuth>,
    mut pipe: Option<SelectorPipe>,
    capture_exe: Option<&Path>,
    refresh: Option<Refresh>,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), &'static str>,
    binding: Option<super::egress::Binding>,
    capture_control: Option<Arc<super::capture::CaptureControl>>,
    on_runtime: impl Fn(Option<u32>, Option<u32>, Option<String>) + Send + Sync + 'static,
) -> Result<(), &'static str> {
    #[cfg(not(windows))]
    let _ = &mut pipe;
    struct StopOnExit(Arc<AtomicBool>);
    impl Drop for StopOnExit {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
            super::udp::wake_all();
        }
    }
    let _shutdown = StopOnExit(Arc::clone(&stop));
    let started = Instant::now();
    let ingress = TcpListener::bind((bind_ip, listen.get())).map_err(runtime_error("bind mixed TCP listener"))?;
    // Always give TUN capture a dedicated loopback TCP+UDP ingress pair so
    // TUN-captured flows are unambiguously attributed as `tun` (not `socks5`),
    // even when the mixed port has no auth or binds a LAN IP.
    let (capture_bridge, capture_port, managed) = if capture_exe.is_some() {
        let mut pair_bound = None;
        for _ in 0..8 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(runtime_error("bind capture TCP listener"))?;
            let port = tcp.local_addr().map_err(runtime_error("read capture address"))?.port();
            if let Ok(udp) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                pair_bound = Some((tcp, port, udp));
                break;
            }
        }
        let (tcp, port, udp) = pair_bound.ok_or("capture ingress could not reserve matching loopback TCP/UDP ports after 8 attempts")?;
        (Some(tcp), port, udp)
    } else {
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, listen.get())).map_err(runtime_error("bind local UDP listener"))?;
        (None, listen.get(), udp)
    };
    #[cfg(windows)]
    let mut _topology_guard = if binding.is_some() {
        Some(marko_windows_selector_pipe::TakeoverGuard::acquire()?)
    } else {
        None
    };
    if let Some(b) = &binding {
        b.check(&pair.policy().private_prefixes())?;
    }
    let (mut core, addr, dial) = start_core(&pair, exe)?;
    on_runtime(Some(core.0.id()), None, None);
    let on_runtime = Arc::new(on_runtime);
    let binding = binding.map(Arc::new);
    let mut retry_pair = (capture_exe.is_some() && capture_control.is_some()).then(|| pair.clone());
    let retry_binding = binding.clone();
    let capture_auth: Option<Arc<IngressAuth>> = if capture_exe.is_some() {
        Some(Arc::new(IngressAuth::ephemeral()?))
    } else {
        None
    };
    let start_capture = |exe: &Path, pair: &Pair, dial: &Dial, addr, auth: Option<&IngressAuth>| {
        launch_capture(exe, pair, dial, addr, auth, capture_port,
            binding.as_ref().map(|b| b.name()).unwrap_or(""))
    };
    let mut capture_error = None;
    let mut capture = if let Some(exe) = capture_exe {
        match start_capture(exe, &pair, &dial, addr, capture_auth.as_deref()) {
            Ok(c) => {
                if let Some(control) = &capture_control { control.phase("running", String::new()); }
                Some(c)
            }
            Err(e) if capture_control.is_some() => {
                capture_error = Some(e.to_owned());
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        if pair.egress_name().is_some() {
            super::path_probe::verify(&pair, &dial, addr, "Mixed proxy startup probe")
                .map_err(|_| "Selected uplink data-path probe failed")?;
        }
        None
    };
    if let Some(control) = &capture_control {
        if let Some(e) = capture_error.take() { capture_failed(control, e); }
    }
    publish_capture(&on_runtime, core.0.id(), capture.as_ref());
    let refresh_wg = pair.wg_check.clone();
    let refresh_egress = pair.egress_name().map(str::to_owned);
    let refresh_families = pair.egress_families();
    // TUN routes are built from these prefixes; a refresh may not move them silently.
    let pinned_prefixes = capture_exe.is_some().then(|| pair.policy().private_prefixes());
    let state = Arc::new(super::selection::Selection::new(pair, Arc::new(dial))?);
    let dns = Arc::new(super::dns::DnsRuntime::new());
    let mut reap_at = Instant::now() + Duration::from_secs(5);
    let auth_enabled = auth.is_some();
    let mut network = ingress::Service {
        router: super::flow::Router {
            selection: Arc::clone(&state),
            dns: dns.clone(),
        },
        auth: auth.map(Arc::new),
        capture_auth: capture_auth.clone(),
        stop: Arc::clone(&stop),
    }.start(ingress, capture_bridge, managed).map_err(|e| {
        super::diagnostics::event("ERROR", "forward", "ingress.start_failed", e.to_string());
        "forward ingress startup failed"
    })?;
    super::diagnostics::event("INFO", "forward", "ingress.ready",
        format!("mixed_port={} auth={} capture={} elapsed_ms={}", listen.get(), auth_enabled,
            if capture.is_some() { "running" } else if capture_exe.is_some() { "unavailable" } else { "disabled" },
            started.elapsed().as_millis()));
    let (publish, changes) = std::sync::mpsc::sync_channel::<Candidate>(1);
    let _link_guard = if let Some(r) = &refresh {
        *r.link.write().map_err(|_| "Forward core state unavailable")? = Some(state.clone());
        Some(LinkGuard(Arc::clone(&r.link)))
    } else {
        None
    };
    let disable = capture_control
        .as_ref()
        .filter(|_| capture_exe.is_some())
        .map(|control| control.register_disable());
    ready()?;
    eprintln!(
        "v1 mixed HTTP/SOCKS5 listener ready on {bind_ip}:{}",
        listen.get()
    );
    let refresh = refresh.map(|r| {
        let supervisor = std::thread::current();
        let worker = RefreshWorker {
            source: r.source,
            device: r.device.clone(),
            profile: r.profile.clone(),
            control: Arc::clone(&r.control),
            link: Arc::clone(&r.link),
            exe: exe.to_owned(),
            state: Arc::clone(&state),
            egress: (refresh_egress, refresh_families),
            wg_check: refresh_wg,
            pinned_prefixes,
        };
        let stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("profile-refresh".into())
            .spawn(move || worker.run(&stop, &publish, supervisor))
            .map(|_| ())
            .unwrap_or_else(|e| super::diagnostics::event("ERROR", "refresh", "worker.spawn_failed", super::transport::report::io_reason("start Forward refresh worker", &e)));
        Applied {
            device: r.device,
            profile: r.profile,
            control: r.control,
            store: r.store,
        }
    });
    let mut _monitor = binding.map(|b| b.observe_uplink("Forward"));
    let mut pending = CaptureJob(None);
    let mut retry_at = Instant::now() + Duration::from_secs(2);
    let mut status_error_logged = false;
    while !stop.load(Ordering::Relaxed) {
        network.check()?;
        if Instant::now() >= reap_at {
            dns.prune_idle();
            reap_at = Instant::now() + Duration::from_secs(5);
        }
        if let Some(exit) = core.0.try_wait().map_err(runtime_error("query core process"))? {
            super::diagnostics::event("ERROR", "forward", "core.exited",
                format!("pid={} {exit}; inspect forward stderr in data/logs/proc", core.0.id()));
            return Err("forward core exited");
        }
        if let Ok(candidate) = changes.try_recv() {
            let Candidate {
                pair,
                staged,
                documents,
                revision,
                completion: _completion,
            } = candidate;
            let next_retry = retry_pair.is_some().then(|| pair.clone());
            let applied = match staged {
                Some((mut candidate_core, _, candidate_dial)) => {
                    if !matches!(candidate_core.0.try_wait(), Ok(None)) {
                        Err("candidate core exited before the switch")
                    } else {
                        state.replace(pair, Arc::new(candidate_dial)).map(|()| {
                            core = candidate_core;
                            on_runtime(
                                Some(core.0.id()),
                                capture.as_ref().map(super::capture::Capture::pid),
                                capture
                                    .as_ref()
                                    .and_then(|c| c.adapter_name().map(str::to_owned)),
                            );
                            "dial changed: switched to the verified candidate core; TUN and listeners untouched"
                        })
                    }
                }
                None => state
                    .refresh(pair)
                    .map(|_| "policy updated in place; no core restart"),
            };
            if applied.is_ok() {
                if let Some(p) = next_retry {
                    retry_pair = Some(p);
                }
            }
            if let Some(r) = &refresh {
                r.finish(applied, &revision, &documents);
            }
        }
        if let Some(done) = disable.as_ref().and_then(|rx| rx.try_recv().ok()) {
            // Quiesce retries first: a late successful launch must relinquish its
            // lease before we clear receipts and acknowledge the disable.
            retry_pair = None;
            pending.drain();
            drop(capture.take());
            network.disable_capture()?;
            if let Some(r) = &refresh {
                r.control.capture_disabled.store(true, Ordering::Release);
            }
            if let Some(control) = &capture_control {
                control.reset();
            }
            publish_capture(&on_runtime, core.0.id(), None);
            drop(_monitor.take());
            #[cfg(windows)]
            drop(_topology_guard.take());
            super::diagnostics::event(
                "INFO",
                "capture",
                "capture.disabled",
                format!(
                    "core_pid={} mixed_port={} forward_preserved=true",
                    core.0.id(),
                    listen.get()
                ),
            );
            let _ = done.send(());
        }
        if let Some(check) = capture.as_mut().map(|capture| capture.check()) {
            match check {
                Ok(()) => status_error_logged = false,
                Err(super::capture::CaptureFailure::Status(e)) => {
                    // An OS query error does not prove the adapter is gone. Never
                    // install a second capture alongside a possibly live one.
                    if !status_error_logged {
                        super::diagnostics::event("ERROR", "capture", "child.status_failed", e.to_string());
                        status_error_logged = true;
                    }
                }
                Err(e) => {
                    let Some(control) = &capture_control else { return Err("capture helper exited"); };
                    let stale_adapter = capture
                        .as_ref()
                        .and_then(|c| c.adapter_name().map(str::to_owned));
                    capture_failed(control, e.to_string());
                    // Reap the old helper before clearing its receipt.
                    if let (Some(helper), Some(adapter), Some(old)) =
                        (capture_exe, stale_adapter, capture.take())
                    {
                        match old.reap(helper) {
                            Ok(()) => super::diagnostics::event(
                                "INFO",
                                "capture",
                                "adapter.cleaned",
                                format!("Retired previous capture owner for {adapter} before retry"),
                            ),
                            Err(cleanup_err) => super::diagnostics::event(
                                "WARN",
                                "capture",
                                "adapter.cleanup_failed",
                                cleanup_err,
                            ),
                        }
                    }
                    publish_capture(&on_runtime, core.0.id(), None);
                    retry_at = Instant::now() + Duration::from_secs(2);
                }
            }
        }
        if let (Some(control), Some(helper), Some(pair)) = (&capture_control, capture_exe, &retry_pair) {
            if pending.0.as_ref().is_some_and(|t| t.is_finished()) {
                match pending.0.take().unwrap().join() {
                    Ok(Ok(c)) => {
                        publish_capture(&on_runtime, core.0.id(), Some(&c));
                        capture = Some(c);
                        control.phase("running", String::new());
                    }
                    result => {
                        let error = result.map_or("Capture restart worker panicked", |r| r.err().unwrap_or("Capture restart failed"));
                        capture_failed(control, error.into());
                        retry_at = Instant::now() + Duration::from_secs(2);
                    }
                }
            }
            let now = Instant::now();
            if capture.is_none() && pending.0.is_none() && control.begin_retry(now, now >= retry_at) {
                let helper = helper.to_owned();
                let pair = pair.clone();
                let binding = retry_binding.clone();
                let dial = state.dial()?;
                let capture_auth = capture_auth.clone();
                let on_runtime = on_runtime.clone();
                let core_pid = core.0.id();
                let job = std::thread::Builder::new().name("capture-restart".into()).spawn(move || {
                    if let Some(b) = &binding { b.check(&pair.policy().private_prefixes())?; }
                    let c = launch_capture(&helper, &pair, &dial, dial.endpoint(), capture_auth.as_deref(),
                        capture_port, binding.as_ref().map(|b| b.name()).unwrap_or(""))?;
                    publish_capture(&on_runtime, core_pid, Some(&c));
                    Ok(c)
                });
                match job {
                    Ok(t) => pending.0 = Some(t),
                    Err(e) => {
                        capture_failed(control, format!("Cannot start capture restart worker: {e}"));
                        retry_at = now + Duration::from_secs(2);
                    }
                }
            }
        }
        #[cfg(windows)]
        if let Some(pipe) = &mut pipe {
            pipe.poll(|request| {
                refresh
                    .as_ref()
                    .and_then(|r| r.control.dispatch(request))
                    .unwrap_or_else(|| {
                        state
                            .dispatch(request)
                            .unwrap_or_else(|_| b"rejected".to_vec())
                    })
            })?;
        }
        // Child handles, stop flag and selector pipe still need maintenance;
        // the independent ingress owner never waits on this timer.
        std::thread::park_timeout(Duration::from_millis(30));
    }
    Ok(())
}

/// Background profile refresh wiring for [`supervise_bound_with_options`].
#[cfg(any(windows, test))]
pub(super) struct Refresh {
    pub source: super::Source,
    pub device: String,
    pub profile: String,
    pub control: Arc<super::refresh::RefreshControl>,
    pub store: Option<Arc<dyn super::refresh::ProfileStore>>,
    pub link: super::refresh::CoreLink,
}

#[cfg(any(windows, test))]
impl Refresh {
    pub(super) fn new(source: super::Source, device: String, profile: String, control: Arc<super::refresh::RefreshControl>) -> Self {
        Self { source, device, profile, control, store: None, link: super::refresh::core_link() }
    }
    pub(super) fn with_store(mut self, store: Option<Arc<dyn super::refresh::ProfileStore>>) -> Self {
        self.store = store;
        self
    }
    pub(super) fn with_link(mut self, link: super::refresh::CoreLink) -> Self {
        self.link = link;
        self
    }
}

/// A verified refresh result waiting for the supervisor to switch to it.
#[cfg(any(windows, test))]
struct Candidate {
    // Dropped only after the supervisor has committed or rejected the candidate.
    completion: Option<std::sync::mpsc::Sender<()>>,
    pair: Pair,
    staged: Option<(Running, SocketAddr, Dial)>,
    documents: super::Documents,
    revision: String,
}

/// Fetches, validates and stages candidates off the traffic path. It never
/// touches the live core, the TUN helper or routes; the supervisor swaps.
#[cfg(any(windows, test))]
struct RefreshWorker {
    source: super::Source,
    device: String,
    profile: String,
    control: Arc<super::refresh::RefreshControl>,
    link: super::refresh::CoreLink,
    exe: std::path::PathBuf,
    state: Arc<super::selection::Selection>,
    egress: (Option<String>, Option<super::egress::UplinkFamilies>),
    wg_check: Option<super::projection::WgCheck>,
    pinned_prefixes: Option<Vec<String>>,
}

#[cfg(any(windows, test))]
impl RefreshWorker {
    fn run(self, stop: &AtomicBool, publish: &std::sync::mpsc::SyncSender<Candidate>, supervisor: std::thread::Thread) {
        use super::refresh::Outcome;
        while let Some(trigger) = self.control.wait_next(stop) {
            self.control.begin("forward", trigger);
            match self.candidate_via(trigger.route(self.control.route())) {
                Ok(None) => self.control.record(
                    Outcome::Unchanged,
                    None,
                    format!("{trigger:?} check: publisher revision unchanged"),
                ),
                Ok(Some(mut candidate)) => {
                    let (done, finished) = std::sync::mpsc::channel();
                    candidate.completion = Some(done);
                    if stop.load(Ordering::Relaxed) || publish.send(candidate).is_err() {
                        return;
                    }
                    supervisor.unpark();
                    // Do not fetch again using a snapshot whose replacement is pending.
                    let _ = finished.recv();
                }
                Err((outcome, detail)) => self.control.record(outcome, None, detail),
            }
        }
    }

    #[cfg(test)]
    fn candidate(&self) -> Result<Option<Candidate>, (super::refresh::Outcome, String)> {
        self.candidate_via(self.control.route())
    }

    fn candidate_via(
        &self,
        route: super::refresh::RefreshRoute,
    ) -> Result<Option<Candidate>, (super::refresh::Outcome, String)> {
        use super::refresh::Outcome;
        let failed = |e: String| (Outcome::Failed, e);
        let source = super::refresh::source_for(&self.source, route, &self.link).map_err(failed)?;
        let (pair, documents) = source.ready_documents(&self.device, &self.profile).map_err(failed)?;
        let revision = documents.revision();
        if revision == self.control.revision() {
            return Ok(None);
        }
        let mut pair = match &self.egress {
            (Some(name), Some(families)) => pair.with_egress_families(name, *families),
            (Some(name), None) => pair.with_egress(name),
            (None, _) => Ok(pair),
        }
        .map_err(|e| failed(e.to_owned()))?;
        pair.wg_check = self.wg_check.clone();
        if let Some(pinned) = self
            .pinned_prefixes
            .as_ref()
            .filter(|_| !self.control.capture_disabled.load(Ordering::Acquire))
        {
            let next = pair.policy().private_prefixes();
            if &next != pinned {
                return Err((
                    Outcome::RestartRequired,
                    format!(
                        "Private network prefixes changed ({} -> {}); TUN routes were left as they are. Apply settings or restart Forward to rebuild them.",
                        pinned.join(","),
                        next.join(",")
                    ),
                ));
            }
        }
        let current = self.state.dial().map_err(|e| failed(e.into()))?;
        let staged = if current.matches(&pair) {
            if pair.egress_name().is_some() {
                super::path_probe::verify(&pair, &current, current.endpoint(), "Refresh policy check")
                    .map_err(failed)?;
            }
            None
        } else {
            let staged = start_core(&pair, &self.exe).map_err(|e| failed(format!("candidate core: {e}")))?;
            if pair.egress_name().is_some() {
                super::path_probe::verify(&pair, &staged.2, staged.1, "Refresh candidate (not switched)").map_err(failed)?;
            }
            Some(staged)
        };
        Ok(Some(Candidate {
            pair,
            staged,
            documents,
            revision,
            completion: None,
        }))
    }
}

/// Supervisor-side refresh state: record results and persist verified profiles.
#[cfg(any(windows, test))]
struct Applied {
    device: String,
    profile: String,
    control: Arc<super::refresh::RefreshControl>,
    store: Option<Arc<dyn super::refresh::ProfileStore>>,
}

#[cfg(any(windows, test))]
impl Applied {
    fn finish(
        &self,
        applied: Result<&'static str, &'static str>,
        revision: &str,
        documents: &super::Documents,
    ) {
        use super::refresh::Outcome;
        match applied {
            Ok(how) => {
                self.control.record(Outcome::Applied, Some(revision), how);
                if let Some(store) = &self.store {
                    if let Err(e) = store.save(&self.device, &self.profile, documents) {
                        super::diagnostics::event("WARN", "refresh", "cache.save_failed", e);
                    }
                }
            }
            Err(e) => self.control.record(Outcome::Failed, None, e),
        }
    }
}

/// Clears the published core when the supervisor exits.
#[cfg(any(windows, test))]
struct LinkGuard(super::refresh::CoreLink);
#[cfg(any(windows, test))]
impl Drop for LinkGuard {
    fn drop(&mut self) {
        if let Ok(mut link) = self.0.write() {
            *link = None;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::flow::plan_resolved;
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
    fn udp_bad_frontend_credentials_never_open_association() {
        let (pair, _) = fixture(None);
        let dial = pair.prepare_dial(12345.try_into().unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (stream, _) = listener.accept().unwrap();
                assert!(handle(
                    stream,
                    Arc::new(dial),
                    Some(&IngressAuth::parse(&[b'a'; 48]).unwrap()),
                    |_| panic!("unauthorized policy request")
                )
                .is_err());
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            client.write_all(&[5, 1, 2]).unwrap();
            assert_eq!(read_n::<2>(&mut client).unwrap(), [5, 2]);
            client
                .write_all(&[1, 5, b'm', b'a', b'r', b'k', b'o', 1, b'x'])
                .unwrap();
            assert_eq!(read_n::<2>(&mut client).unwrap(), [1, 1]);
        });
    }
    fn http_connect(
        stream: TcpStream, auth: Option<&IngressAuth>, check: impl Fn(Target) + Send + Sync + 'static,
    ) -> io::Result<()> {
        let dial = fixture(None).0.prepare_dial(12345.try_into().unwrap()).unwrap();
        handle(stream, Arc::new(dial), auth, move |dest| {
            check(dest.clone());
            Ok((Route::Direct, dest))
        })
    }
    #[test]
    fn custom_mixed_credentials_work_for_http_connect_and_socks5() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let auth = IngressAuth::custom("alice", b"MySecretPass123!").unwrap();
        assert!(IngressAuth::custom("bad:user", b"MySecretPass123!").is_err());
        assert!(IngressAuth::custom("alice", b"short").is_err());

        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = ingress.local_addr().unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Wrong username over HTTP CONNECT -> 407 with interconn-client realm
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                http_connect(stream, Some(&auth), |_| panic!("wrong user")).unwrap();
                // Correct custom username + password over HTTP CONNECT -> 200 relay
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                http_connect(stream, Some(&auth), |_| ()).unwrap();
                // Wrong username over SOCKS5 -> auth fail [1, 1]
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                let (pair, _) = fixture(None);
                let dial = pair.prepare_dial(12345.try_into().unwrap()).unwrap();
                assert!(handle(stream, Arc::new(dial), Some(&auth), |_| panic!("wrong user")).is_err());
            });
            scope.spawn(|| {
                let (mut s, _) = upstream.accept().unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping");
                s.write_all(b"pong").unwrap();
            });
            // 1. HTTP CONNECT with wrong user
            let mut c1 = TcpStream::connect(address).unwrap();
            c1.set_read_timeout(Some(WAIT)).unwrap();
            let bad = STANDARD.encode("marko:MySecretPass123!");
            write!(c1, "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic {bad}\r\n\r\n").unwrap();
            let mut resp = Vec::new();
            c1.read_to_end(&mut resp).unwrap();
            let resp_text = String::from_utf8_lossy(&resp);
            assert!(resp_text.contains("407 Proxy Authentication Required") && resp_text.contains("interconn-client"));
            // 2. HTTP CONNECT with custom user+pass
            let mut c2 = TcpStream::connect(address).unwrap();
            c2.set_read_timeout(Some(WAIT)).unwrap();
            let good = STANDARD.encode("alice:MySecretPass123!");
            write!(c2, "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic {good}\r\n\r\n").unwrap();
            let mut head = [0u8; 39];
            c2.read_exact(&mut head).unwrap();
            assert!(head.starts_with(b"HTTP/1.1 200"));
            c2.write_all(b"ping").unwrap();
            let mut pong = [0u8; 4];
            c2.read_exact(&mut pong).unwrap();
            assert_eq!(&pong, b"pong");
            drop(c2);
            // 3. SOCKS5 with wrong user
            let mut c3 = TcpStream::connect(address).unwrap();
            c3.set_read_timeout(Some(WAIT)).unwrap();
            c3.write_all(&[5, 1, 2]).unwrap();
            assert_eq!(read_n::<2>(&mut c3).unwrap(), [5, 2]);
            let mut req = vec![1, 5];
            req.extend_from_slice(b"marko");
            req.push(16);
            req.extend_from_slice(b"MySecretPass123!");
            c3.write_all(&req).unwrap();
            assert_eq!(read_n::<2>(&mut c3).unwrap(), [1, 1]);
        });
    }
    #[test]
    fn stop_cancels_live_bidirectional_relay() {
        let client_side = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(client_side.local_addr().unwrap()).unwrap();
        let (incoming, _) = client_side.accept().unwrap();
        let outgoing = TcpStream::connect(remote.local_addr().unwrap()).unwrap();
        let (mut peer, _) = remote.accept().unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let relay = scope.spawn(|| relay_cancellable(incoming, outgoing, &stop, None));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(relay.join().unwrap().is_err());
            peer.set_read_timeout(Some(WAIT)).unwrap();
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            drop(client);
        });
    }
    #[test]
    fn mixed_http_connect_relay_and_wrong_credentials() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = ingress.local_addr().unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        let auth = IngressAuth::parse(&[b'a'; 48]).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                http_connect(stream, Some(&auth), |_| panic!("unauthenticated dial")).unwrap();
                let (stream, _) = ingress.accept().unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                http_connect(stream, Some(&auth), move |target| {
                    assert!(matches!(target.host, Host::Ip(a) if a == destination.ip()));
                    assert_eq!(target.port, destination.port());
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
        fixture_private(socks_port,false)
    }
    #[test]
    fn owned_wg_route_requires_live_receipt_and_matching_prefix() {
        let (mut pair, _) = fixture_private(None,true);
        let live = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let check = live.clone();
        let network = crate::v1::network::Network::new().unwrap();
        pair.wg_check = Some(crate::v1::projection::WgCheck {
            network: network.clone(),
            owns: Arc::new(move |_| check.load(Ordering::Relaxed)),
        });
        let dial = pair.prepare_dial(12345.try_into().unwrap()).unwrap();
        let cfg=dial.config();
        let wg=cfg["outbounds"].as_array().unwrap().iter().find(|v| v["tag"]=="owned-wg").unwrap();
        assert_eq!(wg["bind_interface"], network.name());
        assert!(network.name().starts_with("Interconn-"));
        let mut other = pair.clone();
        other.wg_check.as_mut().unwrap().network = crate::v1::network::Network::new().unwrap();
        assert!(dial.matches(&pair));
        assert!(!dial.matches(&other));
        let planning = |addr: &str| plan_resolved(pair.policy(), &dial, "127.0.0.1:1".parse().unwrap(), &super::super::dns::DnsRuntime::new(), Target{host:Host::Ip(addr.parse().unwrap()),port:443}, FlowHints::default()).map(|r| r.route);
        assert_eq!(planning("10.77.0.1").unwrap(),Route::Node("owned-wg".into()));
        assert_ne!(planning("192.0.2.1").unwrap(),Route::Node("owned-wg".into()));
        live.store(false,std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(planning("10.77.0.1"),Err(_) | Ok(Route::Reject)));
    }
    pub(super) fn fixture_private(socks_port: Option<u16>, private: bool) -> (Pair, String) {
        use serde_json::json;
        let id = "a".repeat(64);
        let alternate = "b".repeat(64);
        let mut policy = json!({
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
        if private {
            policy["private_networks"]=json!({"overlay":{"prefixes":["10.77.0.0/24"],"on_unavailable":"reject"}});
            policy["rules"]=json!([{"match":{"any":[{"ip_cidr":["10.77.0.0/24"]}]},"action":{"private_network":"overlay"},"dns":"follow-route"}]);
        }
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
        let dial = Arc::new(pair.prepare_dial(1.try_into().unwrap()).unwrap());
        let state = super::super::selection::Selection::new(pair, dial).unwrap();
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
        let dial = Arc::new(pair.prepare_dial(address.port().try_into().unwrap()).unwrap());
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
                stream.set_nonblocking(true).unwrap();
                let pair = pair.clone();
                handle(stream, dial.clone(), None, move |dest| {
                    plan(pair.policy(), dest)
                })
                .unwrap();
            });
            let mut client = TcpStream::connect(inbound).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            client.write_all(&[5, 1, 0]).unwrap();
            assert_eq!(read_n::<2>(&mut client).unwrap(), [5, 0]);
            std::thread::sleep(Duration::from_millis(50));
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

    #[test]
    fn ingress_source_distinguishes_tun_from_mixed_socks5() {
        assert_eq!(IngressSource::Tun.socks5_label(), "tun");
        assert_eq!(IngressSource::Mixed.socks5_label(), "socks5");
        assert_eq!(IngressSource::Tun.socks5_udp_label(), "tun/udp");
        assert_eq!(IngressSource::Mixed.socks5_udp_label(), "socks/u");
    }

    #[test]
    fn tun_auth_parses_process_tag_while_mixed_rejects_spoofing() {
        let auth = IngressAuth::parse(b"0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        let pass = b"0123456789abcdef0123456789abcdef0123456789abcdef";

        // TUN ingress accepts plain user, user\0process, or user\0process\0path.
        assert_eq!(auth.verify_tun_pair(b"marko", pass), Some(None));
        let proc_name = auth
            .verify_tun_pair(b"marko\0chrome.exe", pass)
            .expect("auth ok")
            .expect("process parsed");
        assert_eq!(proc_name.as_str(), "chrome.exe");
        assert_eq!(proc_name.path(), None);

        let proc_with_path = auth
            .verify_tun_pair(
                b"marko\0ChatGPT.exe\0C:\\Program Files\\OpenAI\\ChatGPT\\ChatGPT.exe",
                pass,
            )
            .expect("auth ok")
            .expect("process+path parsed");
        assert_eq!(proc_with_path.as_str(), "ChatGPT.exe");
        assert_eq!(
            proc_with_path.path(),
            Some(r"C:\Program Files\OpenAI\ChatGPT\ChatGPT.exe")
        );

        // Invalid process tag degrades to None rather than failing valid TUN auth.
        assert_eq!(auth.verify_tun_pair(b"marko\0bad/path", pass), Some(None));

        // Wrong password or wrong base user must always fail.
        assert!(auth.verify_tun_pair(b"marko\0chrome.exe", b"wrong").is_none());
        assert!(auth.verify_tun_pair(b"other\0chrome.exe", pass).is_none());

        // General mixed proxy auth never splits on NUL, preventing spoofing.
        assert!(!auth.verify_pair(b"marko\0chrome.exe", pass));

        // Ephemeral TUN bridge auth always works even when mixed proxy has auth=None.
        let eph = IngressAuth::ephemeral().unwrap();
        assert_eq!(eph.username_str().unwrap(), "marko");
        let eph_pass = eph.password_str().unwrap().as_bytes();
        assert_eq!(eph_pass.len(), 48);
        let p = eph
            .verify_tun_pair(b"marko\0msedge.exe", eph_pass)
            .expect("ephemeral tun auth ok")
            .expect("process parsed");
        assert_eq!(p.as_str(), "msedge.exe");
        assert!(eph.verify_tun_pair(b"marko\0msedge.exe", pass).is_none());
    }

    #[test]
    fn tun_udp_flow_records_process_and_bytes_in_traffic_snapshot() {
        let auth = IngressAuth::parse(b"0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        echo.set_read_timeout(Some(WAIT)).unwrap();
        let echo_addr = echo.local_addr().unwrap();

        let (pair, _) = fixture(None);
        let dial = pair
            .prepare_dial(NonZeroU16::new(1).unwrap())
            .unwrap();
        let client_side = TcpListener::bind("127.0.0.1:0").unwrap();
        let inbound = client_side.local_addr().unwrap();
        let stop = AtomicBool::new(false);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut buf = [0u8; 64];
                let (n, from) = echo.recv_from(&mut buf).unwrap();
                echo.send_to(&buf[..n], from).unwrap();
            });
            scope.spawn(|| {
                let (stream, _) = client_side.accept().unwrap();
                let _ = handle_with_dns_cancel(
                    stream,
                    IngressSource::Tun,
                    Some(&auth),
                    &super::super::flow::FnPlanner::new(
                        Arc::new(dial),
                        |dest, _| Ok(PlannedRoute::same(Route::Direct, dest)),
                        |_| Err(io::ErrorKind::PermissionDenied.into()),
                    ),
                    || Ok(()),
                    &stop,
                );
            });

            let mut ctl = TcpStream::connect(inbound).unwrap();
            ctl.set_read_timeout(Some(WAIT)).unwrap();
            ctl.write_all(&[5, 1, 2]).unwrap();
            assert_eq!(read_n::<2>(&mut ctl).unwrap(), [5, 2]);
            let user = b"marko\0WeChat.exe";
            let pass = b"0123456789abcdef0123456789abcdef0123456789abcdef";
            let mut creds = vec![1, user.len() as u8];
            creds.extend_from_slice(user);
            creds.push(pass.len() as u8);
            creds.extend_from_slice(pass);
            ctl.write_all(&creds).unwrap();
            assert_eq!(read_n::<2>(&mut ctl).unwrap(), [1, 0]);

            // UDP ASSOCIATE 0.0.0.0:0
            ctl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let rep = read_n::<10>(&mut ctl).unwrap();
            assert_eq!(rep[1], 0);
            let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
            let relay = SocketAddr::from(([127, 0, 0, 1], relay_port));

            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(WAIT)).unwrap();
            let pkt = super::super::udp::packet(
                &Target {
                    host: Host::Ip(echo_addr.ip()),
                    port: echo_addr.port(),
                },
                b"hello-udp",
            )
            .unwrap();
            udp.send_to(&pkt, relay).unwrap();
            let mut recv = [0u8; 256];
            let (n, _) = udp.recv_from(&mut recv).unwrap();
            let (_, payload) = super::super::udp::unpack(&recv[..n]).unwrap();
            assert_eq!(payload, b"hello-udp");

            let live = super::super::diagnostics::traffic_snapshot();
            let expected_dest = echo_addr.to_string();
            assert!(
                live["connections"].as_array().unwrap().iter().any(|c| {
                    c["dest"] == expected_dest
                        && c["inbound"] == "tun/udp"
                        && c["process"] == "WeChat.exe"
                        && c["up"] == 9
                        && c["down"] == 9
                }),
                "expected tun/udp flow with WeChat.exe in snapshot: {live}"
            );
            drop(ctl);
        });
    }

    #[test]
    fn process_name_and_path_rules_route_tun_flows_and_restore_fake_ip_display() {
        use serde_json::json;
        let id_sg = "1".repeat(64);
        let id_us = "2".repeat(64);
        let id_hk = "3".repeat(64);
        let policy_json = json!({
            "format_version": 1,
            "device_id": "test",
            "profile_key": "blacklist-full",
            "nodes": {
                (&id_sg): {"display_name": "SG-01"},
                (&id_us): {"display_name": "US-01"},
                (&id_hk): {"display_name": "HK-01"}
            },
            "groups": {
                "proxy": {
                    "members": [{"node": &id_hk}, {"node": &id_sg}, {"node": &id_us}],
                    "default": {"node": &id_hk}
                }
            },
            "rules": [
                {
                    "id": "chatgpt-path",
                    "match": {"any": [{"process_path": ["C:\\Program Files\\OpenAI\\ChatGPT\\ChatGPT.exe"]}]},
                    "action": {"node": &id_sg},
                    "dns": "follow-route"
                },
                {
                    "id": "chatgpt-name",
                    "match": {"any": [{"process_name": ["ChatGPT.exe"]}]},
                    "action": {"node": &id_us},
                    "dns": "follow-route"
                }
            ],
            "final": {"group": "proxy"},
            "private_networks": {},
            "dns": {
                "hosts": {"chatgpt.com": ["198.51.100.42"]},
                "bootstrap": {"type": "https", "server": "192.0.2.1", "path": "/dns-query"},
                "upstream": {"type": "https", "server": "192.0.2.2", "path": "/dns-query"},
                "fake_ip": {"ipv4_pool": "198.18.0.0/15", "ipv6_pool": "fd00:198:18::/48"}
            }
        });
        let dial_json = json!({
            "format_version": 1,
            "dns": {"servers": [{"tag": "bootstrap", "type": "https", "server": "127.0.0.1", "path": "/dns-query"}]},
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "socks", "tag": &id_sg, "server": "127.0.0.1", "server_port": 1},
                {"type": "socks", "tag": &id_us, "server": "127.0.0.1", "server_port": 1},
                {"type": "socks", "tag": &id_hk, "server": "127.0.0.1", "server_port": 1}
            ]
        });
        let pair = Pair::parse(
            &serde_json::to_vec(&policy_json).unwrap(),
            &serde_json::to_vec(&dial_json).unwrap(),
            "test",
            "blacklist-full",
        )
        .unwrap();
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let dns = super::super::dns::DnsRuntime::new();

        // Mint a Fake-IP for an unhosted domain? Here hosts bypasses fake-ip; mint fake-ip for api.openai.com
        // using a second policy without hosts entry so dns.answer allocates 198.18.0.1, then resolve via hosts/IP.
        let mut fake_policy_json = policy_json.clone();
        fake_policy_json["dns"]["hosts"] = json!({"api.openai.com": ["198.51.100.42"]});
        // Allocate 198.18.0.1 for chatgpt.com via dns.answer on policy without chatgpt.com in hosts.
        let mut mint_policy_json = policy_json.clone();
        mint_policy_json["dns"]["hosts"] = json!({});
        let mint_pair = Pair::parse(
            &serde_json::to_vec(&mint_policy_json).unwrap(),
            &serde_json::to_vec(&dial_json).unwrap(),
            "test",
            "blacklist-full",
        )
        .unwrap();
        let q = super::super::dns_wire::query("chatgpt.com", 1).unwrap();
        let a = dns
            .answer(mint_pair.policy(), &dial, "127.0.0.1:1".parse().unwrap(), &q)
            .unwrap();
        let fake_ip = super::super::dns_wire::validate(&q, &a).unwrap()[0];
        let fake_target = Target {
            host: Host::Ip(fake_ip),
            port: 443,
        };

        let with_path = super::super::diagnostics::ProcessName::parse_tun_tag(
            b"ChatGPT.exe\0C:\\Program Files\\OpenAI\\ChatGPT\\ChatGPT.exe",
        )
        .unwrap();
        let name_only =
            super::super::diagnostics::ProcessName::parse_tun_tag(b"ChatGPT.exe").unwrap();
        let other = super::super::diagnostics::ProcessName::parse_tun_tag(b"chrome.exe").unwrap();

        // 1. process_path match -> SG-01, display_target restored to chatgpt.com:443
        let p1 = plan_resolved(
            pair.policy(),
            &dial,
            "127.0.0.1:1".parse().unwrap(),
            &dns,
            fake_target.clone(),
            FlowHints { process: Some(&with_path), sniffed: None },
        )
        .unwrap();
        assert_eq!(p1.route, Route::Node(id_sg));
        assert_eq!(format_target(&p1.display_target), "chatgpt.com:443");

        // 2. process_name match (case-insensitive) -> US-01, display_target restored to chatgpt.com:443
        let p2 = plan_resolved(
            pair.policy(),
            &dial,
            "127.0.0.1:1".parse().unwrap(),
            &dns,
            fake_target.clone(),
            FlowHints { process: Some(&name_only), sniffed: None },
        )
        .unwrap();
        assert_eq!(p2.route, Route::Node(id_us));
        assert_eq!(format_target(&p2.display_target), "chatgpt.com:443");

        // 3. Other process / None -> falls back to proxy (HK-01), display_target still chatgpt.com:443
        let p3 = plan_resolved(
            pair.policy(),
            &dial,
            "127.0.0.1:1".parse().unwrap(),
            &dns,
            fake_target.clone(),
            FlowHints { process: Some(&other), sniffed: None },
        )
        .unwrap();
        assert_eq!(p3.route, Route::Node(id_hk.clone()));
        assert_eq!(format_target(&p3.display_target), "chatgpt.com:443");

        let p4 = plan_resolved(
            pair.policy(),
            &dial,
            "127.0.0.1:1".parse().unwrap(),
            &dns,
            fake_target,
            FlowHints::default(),
        )
        .unwrap();
        assert_eq!(p4.route, Route::Node(id_hk));
        assert_eq!(format_target(&p4.display_target), "chatgpt.com:443");
    }

    /// Planner that records the sniffed name and routes everything direct.
    fn recording_planner(
        dial: Dial,
        seen: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    ) -> impl Planner + Clone + Send + Sync + 'static {
        super::super::flow::FnPlanner::new(
            Arc::new(dial),
            move |dest, hints: FlowHints<'_>| {
                seen.lock()
                    .unwrap()
                    .push(hints.sniffed.map(|s| format!("{}:{}", s.protocol().label(), s.host())));
                Ok(PlannedRoute::same(Route::Direct, dest))
            },
            |_| Err(io::ErrorKind::PermissionDenied.into()),
        )
    }

    fn socks_connect(proxy: SocketAddr, dest: SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(proxy).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        assert_eq!(read_n::<2>(&mut client).unwrap(), [5, 0]);
        let IpAddr::V4(ip) = dest.ip() else { panic!() };
        let mut request = vec![5, 1, 0, 1];
        request.extend(ip.octets());
        request.extend(dest.port().to_be_bytes());
        client.write_all(&request).unwrap();
        assert_eq!(read_n::<10>(&mut client).unwrap()[1], 0);
        client
    }

    #[test]
    fn tcp_ip_flow_is_sniffed_and_prelude_replayed_unchanged() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (pair, _) = fixture(None);
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let planner = recording_planner(dial, seen.clone());
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = ingress.local_addr().unwrap();
        let hello = super::super::sniff::tests::tls_records(
            &super::super::sniff::tests::client_hello(Some("tls.sniffed.example"), &[]),
            700,
        );
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut peer, _) = upstream.accept().unwrap();
                peer.set_read_timeout(Some(WAIT)).unwrap();
                let mut got = vec![0; hello.len()];
                peer.read_exact(&mut got).unwrap();
                assert_eq!(got, hello);
                peer.write_all(b"pong").unwrap();
            });
            scope.spawn(|| {
                let (stream, _) = ingress.accept().unwrap();
                handle_with_dns_cancel(
                    stream,
                    IngressSource::Mixed,
                    None,
                    &planner,
                    || Ok(()),
                    &AtomicBool::new(false),
                )
                .unwrap();
            });
            let mut client = socks_connect(proxy, destination);
            client.write_all(&hello).unwrap();
            assert_eq!(read_n::<4>(&mut client).unwrap(), *b"pong");
        });
        assert_eq!(*seen.lock().unwrap(), vec![Some("tls:tls.sniffed.example".to_owned())]);
    }

    #[test]
    fn silent_client_falls_back_to_ip_routing_after_the_sniff_wait() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (pair, _) = fixture(None);
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let planner = recording_planner(dial, seen.clone());
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = ingress.local_addr().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Server-first protocol: greet without waiting for the client.
                let (mut peer, _) = upstream.accept().unwrap();
                peer.write_all(b"SSH-2.0-test\r\n").unwrap();
            });
            scope.spawn(|| {
                let (stream, _) = ingress.accept().unwrap();
                let _ = handle_with_dns_cancel(
                    stream,
                    IngressSource::Tun,
                    None,
                    &planner,
                    || Ok(()),
                    &AtomicBool::new(false),
                );
            });
            let started = Instant::now();
            let mut client = socks_connect(proxy, destination);
            assert_eq!(&read_n::<14>(&mut client).unwrap(), b"SSH-2.0-test\r\n");
            assert!(started.elapsed() < Duration::from_secs(3));
        });
        assert_eq!(*seen.lock().unwrap(), vec![None]);
    }

    #[test]
    fn quic_hello_split_across_datagrams_is_held_then_delivered_in_order() {
        use super::super::sniff::quic_tests::{crypto, protect_v1};
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (pair, _) = fixture(None);
        let dial = pair.prepare_dial(NonZeroU16::new(1).unwrap()).unwrap();
        let planner = recording_planner(dial, seen.clone());
        let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        echo.set_read_timeout(Some(WAIT)).unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = ingress.local_addr().unwrap();
        let hello = super::super::sniff::tests::client_hello(
            Some("quic.sniffed.example"),
            &[(0x0033, &[0u8; 1400][..])],
        );
        let (a, b) = hello.split_at(1000);
        let first = protect_v1(&[7; 8], 0, &crypto(0, a));
        let second = protect_v1(&[7; 8], 1, &crypto(1000, b));
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut buf = [0u8; 2048];
                for expected in [&first, &second] {
                    let (n, from) = echo.recv_from(&mut buf).unwrap();
                    assert_eq!(&buf[..n], expected.as_slice());
                    echo.send_to(&buf[..n], from).unwrap();
                }
            });
            scope.spawn(|| {
                let (stream, _) = ingress.accept().unwrap();
                let _ = handle_with_dns_cancel(
                    stream,
                    IngressSource::Tun,
                    None,
                    &planner,
                    || Ok(()),
                    &stop,
                );
            });
            let mut control = TcpStream::connect(proxy).unwrap();
            control.set_read_timeout(Some(WAIT)).unwrap();
            control.write_all(&[5, 1, 0]).unwrap();
            assert_eq!(read_n::<2>(&mut control).unwrap(), [5, 0]);
            control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let rep = read_n::<10>(&mut control).unwrap();
            let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([rep[8], rep[9]])));
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.set_read_timeout(Some(WAIT)).unwrap();
            let to = Target { host: Host::Ip(echo_addr.ip()), port: echo_addr.port() };
            for datagram in [&first, &second] {
                udp.send_to(&super::super::udp::packet(&to, datagram).unwrap(), relay).unwrap();
            }
            let mut recv = [0u8; 2048];
            for expected in [&first, &second] {
                let n = udp.recv(&mut recv).unwrap();
                assert_eq!(super::super::udp::unpack(&recv[..n]).unwrap().1, expected.as_slice());
            }
            stop.store(true, Ordering::Relaxed);
            drop(control);
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].as_deref(), Some("quic:quic.sniffed.example"));
        assert!(seen.iter().all(|s| s == &seen[0]), "{seen:?}");
    }

    struct MapTransport(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);
    impl super::super::transport::Transport for MapTransport {
        fn get(
            &self,
            url: &url::Url,
            _bearer: &str,
            _limit: u64,
        ) -> Result<Vec<u8>, super::super::transport::FetchError> {
            self.0
                .lock()
                .unwrap()
                .get(url.path())
                .cloned()
                .ok_or_else(|| "not found".into())
        }
    }

    fn doc_fixture(private_prefixes: &[&str], extra_domain: Option<&str>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use serde_json::json;
        let id = "a".repeat(64);
        let alternate = "b".repeat(64);
        let mut rules = Vec::new();
        if !private_prefixes.is_empty() {
            rules.push(json!({
                "match": {"any": [{"ip_cidr": private_prefixes}]},
                "action": {"private_network": "overlay"},
                "dns": "follow-route"
            }));
        }
        if let Some(dom) = extra_domain {
            rules.push(json!({
                "match": {"any": [{"domain_suffix": [dom]}]},
                "action": "direct",
                "dns": "follow-route"
            }));
        }
        let mut policy = json!({
            "format_version": 1, "device_id": "test", "profile_key": "global-full",
            "nodes": {(&id): {"display_name": "test-node"}, (&alternate): {"display_name": "alternate"}},
            "groups": {
                "proxy": {"members": [{"node": id}, {"group": "nested"}], "default": {"node": id}},
                "nested": {"members": [{"node": alternate}], "default": {"node": alternate}}
            },
            "rules": rules, "final": {"group": "proxy"},
            "dns": {
                "hosts": {},
                "bootstrap": {"type": "https", "server": "192.0.2.1", "path": "/dns-query"},
                "upstream": {"type": "https", "server": "192.0.2.2", "path": "/dns-query"},
                "fake_ip": {"ipv4_pool": "198.18.0.0/15", "ipv6_pool": "fd00:198:18::/48"}
            }
        });
        if !private_prefixes.is_empty() {
            policy["private_networks"] = json!({"overlay": {"prefixes": private_prefixes, "on_unavailable": "reject"}});
        }
        let dial = json!({
            "format_version": 1,
            "dns": {"servers": [{"type": "https", "tag": "bootstrap", "server": "127.0.0.1"}]},
            "outbounds": [
                {"tag": "direct", "type": "direct"},
                {"tag": id, "type": "socks"},
                {"tag": alternate, "type": "socks", "server": "127.0.0.1", "server_port": 1}
            ]
        });
        let catalog = json!({
            "device_id": "test",
            "profiles": super::super::transport::PROFILES
                .iter()
                .map(|k| json!({"key": k, "status": "ready"}))
                .collect::<Vec<_>>()
        });
        (
            serde_json::to_vec(&catalog).unwrap(),
            serde_json::to_vec(&policy).unwrap(),
            serde_json::to_vec(&dial).unwrap(),
        )
    }

    #[test]
    fn cache_start_never_uses_api_and_latest_never_falls_back() {
        use super::super::{
            desktop::StartMode,
            refresh::{start_profile, Origin, ProfileStore, SealedFileStore},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Count(AtomicUsize);
        impl super::super::transport::Transport for Count {
            fn get(
                &self,
                _: &url::Url,
                _: &str,
                _: u64,
            ) -> Result<Vec<u8>, super::super::transport::FetchError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Err("test offline".into())
            }
        }
        let (_, policy, dial) = doc_fixture(&[], None);
        let docs = super::super::Documents { policy, dial };
        let spy = Arc::new(Count(AtomicUsize::new(0)));
        let src = super::super::Source::new("https://publisher.invalid", "test".into())
            .unwrap()
            .via(spy.clone());
        let dir = tempfile::tempdir().unwrap();
        let store = SealedFileStore::new(dir.path().to_owned(), |b, _| Ok(b.to_owned()))
            .scoped(src.publisher());
        let start = |m| start_profile(m, &src, "test", "global-full", &store);
        assert!(start(StartMode::Cached).is_err());
        store.save("test", "global-full", &docs).unwrap();
        assert!(matches!(
            start(StartMode::Cached),
            Ok((_, Origin::ExplicitCache { .. }))
        ));
        assert_eq!(spy.0.load(Ordering::Relaxed), 0);
        assert!(start(StartMode::Latest).is_err());
        assert_eq!(spy.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            start(StartMode::Legacy),
            Ok((_, Origin::OfflineCache { .. }))
        ));
        let bad = super::super::Documents {
            policy: b"{}".to_vec(),
            dial: docs.dial,
        };
        store.save("test", "global-full", &bad).unwrap();
        assert!(start(StartMode::Cached).is_err());
        assert_eq!(spy.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn reload_uses_the_selected_core_user_and_reject_never_falls_through() {
        use super::super::{
            refresh::{core_link, source_for, RefreshRoute},
            selection::Selection,
            Source,
        };
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().try_into().unwrap();
        let (_, policy, dial) = doc_fixture(&[], None);
        let mut p: serde_json::Value = serde_json::from_slice(&policy).unwrap();
        let parse = |p: &serde_json::Value| Pair::parse(&p.to_string().into_bytes(), &dial, "test", "global-full")
            .unwrap().with_egress("test-uplink").unwrap();
        let initial = parse(&p);
        let dialer = Arc::new(initial.prepare_dial(port).unwrap());
        let state = Arc::new(Selection::new(initial, dialer.clone()).unwrap());
        let link = core_link();
        *link.write().unwrap() = Some(state.clone());
        let source = Source::new("https://192.0.2.9", "test".into()).unwrap();
        let check = |route, expected: Vec<&str>| {
            let request = source_for(&source, route, &link).unwrap();
            listener.set_nonblocking(true).unwrap();
            std::thread::scope(|threads| {
                let client = threads.spawn(move || request.catalog_detail());
                for node in expected {
                    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
                    let mut socket = loop {
                        match listener.accept() {
                            Ok((stream,_)) => break stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < end =>
                                std::thread::sleep(std::time::Duration::from_millis(2)),
                            Err(e) => panic!("missing expected core connection: {e}"),
                        }
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    assert_eq!(read_n::<3>(&mut socket).unwrap(), [5, 1, 2]);
                    socket.write_all(&[5, 2]).unwrap();
                    let [1, n] = read_n::<2>(&mut socket).unwrap() else {
                        panic!("bad SOCKS auth")
                    };
                    let mut name = vec![0; n as usize];
                    socket.read_exact(&mut name).unwrap();
                    assert!(name == dialer.credentials(node).unwrap().0.as_bytes());
                    let [n] = read_n::<1>(&mut socket).unwrap();
                    socket.read_exact(&mut vec![0; n as usize]).unwrap();
                    socket.write_all(&[1, 0]).unwrap();
                    let _ = read_n::<10>(&mut socket).unwrap();
                    // Simulated node unavailable; no publisher or TLS credentials used.
                    socket.write_all(&[5, 1, 0, 1]).unwrap();
                }
                assert!(client.join().unwrap().is_err());
            });
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        };
        let node = "a".repeat(64);
        check(RefreshRoute::Current, vec![&node]);
        check(RefreshRoute::Uplink, vec!["direct"]);
        check(RefreshRoute::CurrentThenDirect, vec![&node, "direct"]);
        p["final"] = serde_json::json!("reject");
        state.refresh(parse(&p)).unwrap();
        check(RefreshRoute::Current, vec![]);
        check(RefreshRoute::CurrentThenDirect, vec![]);
        check(RefreshRoute::Uplink, vec!["direct"]);
    }

    // A new read through a retained worker handle is not reuse of an old snapshot.
    #[test]
    fn irm1_retired_core_must_not_return_old_policy_on_fresh_read() {
        use super::super::{selection::Selection, Context, Decision};
        let (_, old, dial) = doc_fixture(&[], Some("old.example"));
        let (_, new, _) = doc_fixture(&[], None);
        let mut changed: serde_json::Value = serde_json::from_slice(&dial).unwrap();
        changed["outbounds"][2]["server_port"] = serde_json::json!(2);
        let a = Pair::parse(&old, &dial, "test", "global-full").unwrap();
        let b = Pair::parse(
            &new,
            &serde_json::to_vec(&changed).unwrap(),
            "test",
            "global-full",
        )
        .unwrap();
        assert_ne!(a.dial_identity(), b.dial_identity());
        let old_dial = Arc::new(a.prepare_dial(1111.try_into().unwrap()).unwrap());
        let new_dial = Arc::new(b.prepare_dial(2222.try_into().unwrap()).unwrap());
        let state = Arc::new(Selection::new(a, old_dial.clone()).unwrap());
        let worker = state.clone();
        let decide = |policy: &super::super::Policy| {
            policy.decide(
                Context {
                    domain: Some("old.example"),
                    ..Context::default()
                },
                false,
            )
        };
        let previous = worker.inspect(decide).unwrap();
        assert!(matches!(
            previous,
            Decision::Route {
                route: Route::Direct,
                ..
            }
        ));
        let before = worker.acquire().unwrap();
        assert!(state.refresh(b.clone()).is_err());
        assert!(state.replace(b.clone(), old_dial.clone()).is_err());
        assert_eq!(worker.inspect(decide).unwrap(), previous);
        state.replace(b, new_dial.clone()).unwrap();
        let current = state.inspect(decide).unwrap();
        assert!(matches!(
            current,
            Decision::Route {
                route: Route::Node(_),
                ..
            }
        ));
        // The old handle must still serve new requests, with the new dialer.
        assert_eq!(worker.inspect(decide).unwrap(), current);
        let after = worker.acquire().unwrap();
        assert_eq!(decide(&after.0), current);
        assert!(Arc::ptr_eq(&after.1, &new_dial));
        assert_eq!(decide(&before.0), previous);
        assert!(Arc::ptr_eq(&before.1, &old_dial));
    }

    #[test]
    fn tun_refresh_worker_swaps_policy_in_place_and_blocks_private_prefix_drift() {
        use super::super::refresh::{core_link, Outcome, RefreshControl, RefreshRoute};
        let (cat, pol1, dial) = doc_fixture(&["10.77.0.0/24"], None);
        let docs1 = super::super::Documents { policy: pol1.clone(), dial: dial.clone() };
        let pair1 = docs1.pair("test", "global-full").unwrap();
        let mut map = std::collections::BTreeMap::new();
        map.insert("/v1/profiles".to_owned(), cat);
        map.insert("/v1/profiles/policy/global-full".to_owned(), pol1);
        map.insert("/v1/profiles/sing-box/global-full".to_owned(), dial);
        let transport = Arc::new(MapTransport(std::sync::Mutex::new(map)));
        let source = super::super::Source::new("https://publisher.invalid", "tok".into())
            .unwrap()
            .via(transport.clone());
        let control = RefreshControl::new(
            RefreshRoute::System,
            super::super::refresh::DEFAULT_PERIOD_SECS,
            Some(docs1.revision()),
        );
        let worker = RefreshWorker {
            source,
            device: "test".into(),
            profile: "global-full".into(),
            control: Arc::clone(&control),
            link: core_link(),
            exe: std::path::PathBuf::from("/nonexistent/sing-box"),
            state: Arc::new(super::super::selection::Selection::new(
                pair1.clone(),
                Arc::new(pair1.prepare_dial(1111.try_into().unwrap()).unwrap()),
            ).unwrap()),
            egress: (None, None),
            wg_check: None,
            pinned_prefixes: Some(pair1.policy().private_prefixes()),
        };

        // 1. Same revision -> Unchanged (Ok(None)).
        assert!(worker.candidate().unwrap().is_none());

        // 2. Policy rule changed, same private_prefixes & dial_identity -> in-place swap (staged == None).
        let (_, pol2, _) = doc_fixture(&["10.77.0.0/24"], Some("direct.example"));
        transport
            .0
            .lock()
            .unwrap()
            .insert("/v1/profiles/policy/global-full".to_owned(), pol2);
        let cand = worker.candidate().unwrap().expect("expected in-place policy candidate");
        assert!(cand.staged.is_none());
        assert_ne!(cand.revision, docs1.revision());

        // 3. Private prefixes changed while TUN active -> RestartRequired (refuses silent route drift).
        let (_, pol3, _) = doc_fixture(&["10.77.0.0/24", "10.88.0.0/16"], None);
        transport
            .0
            .lock()
            .unwrap()
            .insert("/v1/profiles/policy/global-full".to_owned(), pol3);
        let (outcome, detail) = worker.candidate().err().expect("expected RestartRequired");
        assert_eq!(outcome, Outcome::RestartRequired);
        assert!(detail.contains("10.88.0.0/16"), "{detail}");

        // 4. Switching refresh route on the control is observed immediately.
        control.set_route(RefreshRoute::Uplink);
        assert_eq!(control.route(), RefreshRoute::Uplink);
        let (outcome, detail) = worker.candidate().err().expect("uplink route needs running core");
        assert_eq!(outcome, Outcome::Failed);
        assert!(detail.contains("uplink-bound refresh unavailable"), "{detail}");
    }
}

#[cfg(test)]
mod udp_tests;
