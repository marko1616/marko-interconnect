//! SOCKS UDP ownership: TCP control lifetime; associations never cross node or destination.
mod contract;
use super::{
    diagnostics::{ProcessName, TrafficConn},
    forward::{format_route, format_target, outbound_auth, Host, IngressSource, PlannedRoute, Target},
    Dial, Route,
};
use contract::{Entry, Flow, Transport};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};
#[cfg(test)]
const WAIT: Duration = Duration::from_secs(5);
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn address(b: &[u8]) -> io::Result<(Target, usize)> {
    let (host, n) = match b.first() {
        Some(1) => (
            Host::Ip(
                Ipv4Addr::from(<[u8; 4]>::try_from(b.get(1..5).ok_or_else(invalid)?).unwrap())
                    .into(),
            ),
            5,
        ),
        Some(4) => (
            Host::Ip(
                Ipv6Addr::from(<[u8; 16]>::try_from(b.get(1..17).ok_or_else(invalid)?).unwrap())
                    .into(),
            ),
            17,
        ),
        Some(3) => {
            let n = *b.get(1).ok_or_else(invalid)? as usize;
            let d =
                std::str::from_utf8(b.get(2..n + 2).ok_or_else(invalid)?).map_err(|_| invalid())?;
            if d.is_empty()
                || !d
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b".-".contains(&v))
            {
                return Err(invalid());
            }
            (Host::Domain(d.to_owned()), n + 2)
        }
        _ => return Err(invalid()),
    };
    let port = u16::from_be_bytes(b.get(n..n + 2).ok_or_else(invalid)?.try_into().unwrap());
    Ok((Target { host, port }, n + 2))
}
pub(super) fn packet(dest: &Target, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut b = vec![0, 0, 0];
    match &dest.host {
        Host::Ip(IpAddr::V4(a)) => {
            b.push(1);
            b.extend(a.octets());
        }
        Host::Ip(IpAddr::V6(a)) => {
            b.push(4);
            b.extend(a.octets());
        }
        Host::Domain(d) => {
            if d.len() > 253 {
                return Err(invalid());
            }
            b.extend([3, d.len() as u8]);
            b.extend(d.bytes());
        }
    }
    b.extend(dest.port.to_be_bytes());
    b.extend(data);
    if b.len() > 65507 {
        return Err(invalid());
    }
    Ok(b)
}
pub(super) fn unpack(b: &[u8]) -> io::Result<(Target, &[u8])> {
    if b.get(..3) != Some(&[0, 0, 0]) {
        return Err(invalid());
    } // No fragmentation support; never forward partial messages.
    let (dest, n) = address(&b[3..])?;
    if dest.port == 0 {
        return Err(invalid());
    }
    Ok((dest, &b[n + 3..]))
}
impl Flow {
    fn open(route: &Route, dest: Target, dial: &Dial, core: SocketAddr) -> io::Result<Self> {
        if *route == Route::Direct && dial.credentials("direct").is_some() {
            return Self::open(&Route::Node("direct".to_owned()), dest, dial, core);
        }
        let transport = match route {
            Route::Direct => {
                let Host::Ip(ip) = dest.host else {
                    return Err(invalid());
                };
                let socket = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
                socket.connect(SocketAddr::new(ip, dest.port))?;
                Transport::Direct(socket)
            }
            Route::Node(id) => {
                let (u, p) = dial.credentials(id).ok_or_else(invalid)?;
                let mut control = outbound_auth(core, u, p)?;
                control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
                let mut head = [0; 4];
                control.read_exact(&mut head)?;
                if head[..3] != [5, 0, 0] {
                    return Err(invalid());
                }
                let n = match head[3] {
                    1 => 6,
                    4 => 18,
                    _ => return Err(invalid()),
                };
                let mut reply = vec![head[3]];
                reply.resize(n + 1, 0);
                control.read_exact(&mut reply[1..])?;
                let (relay, _) = address(&reply)?;
                let Host::Ip(ip) = relay.host else {
                    return Err(invalid());
                };
                if !ip.is_loopback() || relay.port == 0 {
                    return Err(invalid());
                }
                let socket = UdpSocket::bind(if ip.is_ipv4() {
                    "127.0.0.1:0"
                } else {
                    "[::1]:0"
                })?;
                socket.connect(SocketAddr::new(ip, relay.port))?;
                control.set_nonblocking(true)?;
                Transport::Core { socket, control }
            }
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        };
        let flow = Self {
            transport,
            target: dest,
        };
        flow.socket().set_nonblocking(true)?;
        Ok(flow)
    }
    fn socket(&self) -> &UdpSocket {
        match &self.transport {
            Transport::Direct(s) => s,
            Transport::Core { socket, .. } => socket,
        }
    }
    fn send(&self, data: &[u8]) -> io::Result<()> {
        let n = match &self.transport {
            Transport::Direct(s) => s.send(data)?,
            Transport::Core { socket, .. } => socket.send(&packet(&self.target, data)?)?,
        };
        if n == 0 && !data.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }
    fn recv(&self) -> io::Result<Option<Vec<u8>>> {
        let mut b = vec![0; 65535];
        match self.socket().recv(&mut b) {
            Ok(n) => {
                b.truncate(n);
                if matches!(self.transport, Transport::Core { .. }) {
                    let (from, data) = unpack(&b)?;
                    if from != self.target {
                        return Err(invalid());
                    }
                    Ok(Some(data.to_vec()))
                } else {
                    Ok(Some(b))
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Transport::Core { control, .. } = &self.transport {
                    match control.peek(&mut [0]) {
                        Ok(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                        Err(e) => return Err(e),
                    }
                }
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}
#[cfg(test)]
pub(super) fn exchange(
    planned: (Route, Target),
    dial: &Dial,
    core: SocketAddr,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let flow = Flow::open(&planned.0, planned.1, dial, core)?;
    flow.send(data)?;
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(data) = flow.recv()? {
            return Ok(data);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub(super) fn associate(
    mut control: TcpStream,
    requested: Target,
    source: IngressSource,
    process: Option<ProcessName>,
    dial: &Dial,
    core: SocketAddr,
    choose: impl Fn(Target, Option<&ProcessName>) -> io::Result<PlannedRoute>,
    answer: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let peer = control.peer_addr()?.ip();
    if !peer.is_loopback()
        || !matches!(requested.host,Host::Ip(ip) if ip.is_unspecified()||ip==peer)
    {
        return Err(invalid());
    }
    let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0))?;
    let bound = socket.local_addr()?;
    let mut reply = packet(
        &Target {
            host: Host::Ip(bound.ip()),
            port: bound.port(),
        },
        &[],
    )?;
    reply[0] = 5;
    control.write_all(&reply)?;
    control.set_nonblocking(true)?;
    socket.set_read_timeout(Some(Duration::from_millis(10)))?;
    let mut flows: Vec<Entry> = Vec::new();
    let mut endpoint = None;
    let mut last = Instant::now();
    let mut buffer = vec![0; 65535];
    while last.elapsed() < Duration::from_secs(300)
        && !stop.load(std::sync::atomic::Ordering::Relaxed)
    {
        let mut byte = [0];
        match control.read(&mut byte) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        };
        match socket.recv_from(&mut buffer) {
            Ok((n, from)) => {
                if from.ip() != peer
                    || (requested.port != 0 && requested.port != from.port())
                    || endpoint.is_some_and(|e| e != from)
                {
                    continue;
                }
                let Ok((dest, data)) = unpack(&buffer[..n]) else {
                    continue;
                };
                endpoint = Some(from);
                last = Instant::now();
                if dest.port == 53 {
                    if let Ok(response) = answer(data) {
                        socket.send_to(&packet(&dest, &response)?, from)?;
                    }
                } else if let Ok(planned) = choose(dest.clone(), process.as_ref()) {
                    let route = planned.route;
                    let target = planned.dial_target;
                    let display_label = format_target(&planned.display_target);
                    let entry = flows.iter_mut().find(|f| {
                        f.route == route && f.flow.target == target && f.original == dest
                    });
                    if let Some(entry) = entry {
                        entry.used = Instant::now();
                        if entry.flow.send(data).is_ok() {
                            let len = data.len() as u64;
                            entry
                                .traffic
                                .up_counter()
                                .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                            super::diagnostics::record_up(len);
                        } else {
                            entry.traffic.mark_error();
                            entry.used = Instant::now() - Duration::from_secs(61);
                        }
                    } else if flows.len() < 32 {
                        if let Ok(flow) = Flow::open(&route, target, dial, core) {
                            if flow.send(data).is_ok() {
                                let len = data.len() as u64;
                                let traffic = TrafficConn::start(
                                    display_label,
                                    format_route(&route),
                                    source.socks5_udp_label(),
                                    process.as_ref(),
                                );
                                traffic
                                    .up_counter()
                                    .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                                super::diagnostics::record_up(len);
                                flows.push(Entry {
                                    route,
                                    original: dest,
                                    flow,
                                    used: Instant::now(),
                                    traffic,
                                });
                            }
                        }
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                ()
            }
            Err(e) => return Err(e),
        }
        flows.retain_mut(|entry| {
            if entry.used.elapsed() > Duration::from_secs(60) {
                return false;
            }
            match entry.flow.recv() {
                Ok(Some(data)) => {
                    entry.used = Instant::now();
                    last = Instant::now();
                    if let (Some(peer), Ok(packet)) = (endpoint, packet(&entry.original, &data)) {
                        if socket.send_to(&packet, peer).is_ok() {
                            let len = data.len() as u64;
                            entry
                                .traffic
                                .down_counter()
                                .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                            super::diagnostics::record_down(len);
                            true
                        } else {
                            entry.traffic.mark_error();
                            false
                        }
                    } else {
                        false
                    }
                }
                Ok(None) => true,
                Err(_) => {
                    entry.traffic.mark_error();
                    false
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_fragments_truncation_and_large_payloads() {
        let target = Target {
            host: Host::Ip("::1".parse().unwrap()),
            port: 53,
        };
        let b = packet(&target, b"payload").unwrap();
        assert_eq!(unpack(&b).unwrap().0, target);
        for n in 0..22 {
            assert!(unpack(&b[..n]).is_err());
        }
        let mut fragment = b;
        fragment[2] = 1;
        assert!(unpack(&fragment).is_err());
        assert!(packet(&target, &vec![0; 65507]).is_err());
    }
}
