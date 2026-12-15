//! SOCKS UDP ownership: TCP control lifetime; associations never cross node or destination.
mod contract;
use super::{
    diagnostics::{ProcessName, TrafficConn},
    flow::{self, FlowHints, Planner},
    forward::{format_route, outbound_auth, Host, IngressSource, Target},
    sniff::{Progress, QuicSniffer, Sniffed},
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
/// Datagrams held back while the first packets of a new flow are sniffed.
struct Pending {
    original: Target,
    sniffer: QuicSniffer,
    queued: Vec<Vec<u8>>,
    deadline: Instant,
}

const MAX_FLOWS: usize = 32;
const MAX_PENDING: usize = 8;
const IDLE_FLOW: Duration = Duration::from_secs(60);

/// One SOCKS UDP association. Flows are keyed by (core generation, route, dial target, requested
/// destination) and never shared across nodes or destinations.
struct Association<'a, P> {
    socket: UdpSocket,
    peer: IpAddr,
    endpoint: Option<SocketAddr>,
    flows: Vec<Entry>,
    pending: Vec<Pending>,
    source: IngressSource,
    process: Option<ProcessName>,
    planner: &'a P,
    generation: std::sync::Weak<Dial>,
}

enum Admission {
    Ready(Option<Sniffed>),
    Held,
}

impl<P: Planner> Association<'_, P> {
    fn on_datagram(&mut self, dest: Target, data: &[u8]) -> io::Result<()> {
        if dest.port == 53 {
            if let (Ok(response), Some(peer)) = (self.planner.answer(data), self.endpoint) {
                self.socket.send_to(&packet(&dest, &response)?, peer)?;
            }
            return Ok(());
        }
        if let Some(i) = self.pending.iter().position(|p| p.original == dest) {
            let pending = &mut self.pending[i];
            pending.queued.push(data.to_vec());
            match pending.sniffer.push(data) {
                Progress::NeedMore => (),
                decided => {
                    let pending = self.pending.swap_remove(i);
                    self.release(pending, found(decided));
                }
            }
            return Ok(());
        }
        // Later datagrams of a known destination reuse the hint its flow was opened with.
        let known = self.flows.iter().find(|f| f.original == dest).map(|f| f.sniffed.clone());
        let sniffed = match known {
            Some(hint) => hint,
            None => match self.admit(&dest, data) {
                Admission::Ready(hint) => hint,
                Admission::Held => return Ok(()),
            },
        };
        self.deliver(dest, sniffed, &[data]);
        Ok(())
    }

    /// First datagram towards a destination: decide whether to hold it for QUIC sniffing.
    fn admit(&mut self, dest: &Target, data: &[u8]) -> Admission {
        let sniffable = self
            .planner
            .restore(dest.clone())
            .is_ok_and(|restored| flow::sniffable(&restored));
        if !sniffable || self.pending.len() >= MAX_PENDING {
            return Admission::Ready(None);
        }
        let mut sniffer = QuicSniffer::default();
        match sniffer.push(data) {
            Progress::NeedMore => {
                self.pending.push(Pending {
                    original: dest.clone(),
                    sniffer,
                    queued: vec![data.to_vec()],
                    deadline: Instant::now() + flow::SNIFF_WAIT,
                });
                Admission::Held
            }
            decided => Admission::Ready(found(decided)),
        }
    }

    fn release(&mut self, pending: Pending, sniffed: Option<Sniffed>) {
        let queued: Vec<&[u8]> = pending.queued.iter().map(Vec::as_slice).collect();
        self.deliver(pending.original.clone(), sniffed, &queued);
    }

    /// Sniffing that runs out of time routes with whatever is known.
    fn expire_pending(&mut self, now: Instant) {
        while let Some(i) = self.pending.iter().position(|p| p.deadline <= now) {
            let pending = self.pending.swap_remove(i);
            self.release(pending, None);
        }
    }

    fn deliver(&mut self, dest: Target, sniffed: Option<Sniffed>, datagrams: &[&[u8]]) {
        let hints = FlowHints {
            process: self.process.as_ref(),
            sniffed: sniffed.as_ref(),
        };
        let Ok(planned) = self.planner.plan(dest.clone(), hints) else {
            return;
        };
        let (planned, dial) = planned.into_parts();
        // Equal route IDs, addresses and even listener ports can survive a core swap.
        // Weak identity cannot be recycled while this association remembers it.
        let generation = std::sync::Arc::downgrade(&dial);
        if !self.generation.ptr_eq(&generation) {
            self.flows.clear();
            self.generation = generation;
        }
        let existing = self.flows.iter().position(|f| {
            f.route == planned.route && f.flow.target == planned.dial_target && f.original == dest
        });
        let index = match existing {
            Some(i) => i,
            None => {
                if self.flows.len() >= MAX_FLOWS {
                    return;
                }
                let Ok(flow) = Flow::open(&planned.route, planned.dial_target.clone(), &dial, dial.endpoint())
                else {
                    return;
                };
                let traffic = TrafficConn::start(
                    planned.label(),
                    format_route(&planned.route),
                    self.source.socks5_udp_label(),
                    self.process.as_ref(),
                );
                self.flows.push(Entry {
                    route: planned.route,
                    original: dest,
                    sniffed,
                    flow,
                    used: Instant::now(),
                    traffic,
                });
                self.flows.len() - 1
            }
        };
        let entry = &mut self.flows[index];
        for data in datagrams {
            entry.used = Instant::now();
            if entry.flow.send(data).is_err() {
                entry.traffic.mark_error();
                entry.used = Instant::now() - IDLE_FLOW - Duration::from_secs(1);
                return;
            }
            let len = data.len() as u64;
            entry
                .traffic
                .up_counter()
                .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
            super::diagnostics::record_up(len);
        }
    }

    /// Relays upstream replies back to the client; returns whether anything arrived.
    fn pump_replies(&mut self) -> bool {
        let (socket, endpoint) = (&self.socket, self.endpoint);
        let mut active = false;
        self.flows.retain_mut(|entry| {
            if entry.used.elapsed() > IDLE_FLOW {
                return false;
            }
            match entry.flow.recv() {
                Ok(Some(data)) => {
                    entry.used = Instant::now();
                    active = true;
                    let sent = endpoint.zip(packet(&entry.original, &data).ok()).map(
                        |(peer, packet)| socket.send_to(&packet, peer).is_ok(),
                    );
                    match sent {
                        Some(true) => {
                            let len = data.len() as u64;
                            entry
                                .traffic
                                .down_counter()
                                .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                            super::diagnostics::record_down(len);
                            true
                        }
                        Some(false) => {
                            entry.traffic.mark_error();
                            false
                        }
                        None => false,
                    }
                }
                Ok(None) => true,
                Err(_) => {
                    entry.traffic.mark_error();
                    false
                }
            }
        });
        active
    }
}

fn found(progress: Progress) -> Option<Sniffed> {
    match progress {
        Progress::Found(sniffed) => Some(sniffed),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn associate(
    mut control: TcpStream,
    requested: Target,
    source: IngressSource,
    process: Option<ProcessName>,
    planner: &impl Planner,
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
    let mut association = Association {
        socket,
        peer,
        endpoint: None,
        flows: Vec::new(),
        pending: Vec::new(),
        source,
        process,
        planner,
        generation: std::sync::Weak::new(),
    };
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
        match association.socket.recv_from(&mut buffer) {
            Ok((n, from)) => {
                if from.ip() != association.peer
                    || (requested.port != 0 && requested.port != from.port())
                    || association.endpoint.is_some_and(|e| e != from)
                {
                    continue;
                }
                let Ok((dest, data)) = unpack(&buffer[..n]) else {
                    continue;
                };
                association.endpoint = Some(from);
                last = Instant::now();
                association.on_datagram(dest, data)?;
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => (),
            Err(e) => return Err(e),
        }
        association.expire_pending(Instant::now());
        if association.pump_replies() {
            last = Instant::now();
        }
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
