//! One control lifetime, many independent destinations. Only the event loop sends business data.
mod contract;
pub(super) use contract::Epoch;
mod jobs;
mod relay;
use super::diagnostics::{forward_event as count, ForwardEvent as Event};
use super::{
    diagnostics::{ProcessName, TrafficConn},
    flow::{self, FlowHints, Planner},
    forward::{format_route, outbound_auth, Host, IngressSource, Target},
    sniff::{Progress, QuicSniffer, Sniffed},
    Dial, Route,
};
use contract::{Datagram, Slot, Stage};
use contract::{Entry, Flow, Transport};
pub(super) use jobs::wake_all;
use jobs::{Jobs, Outcome, PlannerRef};
use mio::{Interest, Token};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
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
    let mut b = Vec::new();
    encode(&mut b, dest, data)?;
    Ok(b)
}
fn encode(b: &mut Vec<u8>, dest: &Target, data: &[u8]) -> io::Result<()> {
    b.clear();
    b.extend([0, 0, 0]);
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
    Ok(())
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
                socket.set_nonblocking(true)?;
                Transport::Direct(mio::net::UdpSocket::from_std(socket))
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
                socket.set_nonblocking(true)?;
                Transport::Core {
                    socket: mio::net::UdpSocket::from_std(socket),
                    control: mio::net::TcpStream::from_std(control),
                }
            }
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        };
        let flow = Self {
            transport,
            target: dest,
        };

        Ok(flow)
    }
    fn socket(&self) -> &mio::net::UdpSocket {
        match &self.transport {
            Transport::Direct(s) | Transport::Core { socket: s, .. } => s,
        }
    }
    fn wire(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let bytes = match self.transport {
            Transport::Direct(_) => data.to_vec(),
            Transport::Core { .. } => packet(&self.target, data)?,
        };
        Ok(bytes)
    }
    fn decode<'a>(&self, b: &'a [u8]) -> io::Result<&'a [u8]> {
        if let Transport::Core { .. } = self.transport {
            let (from, data) = unpack(b)?;
            if from != self.target {
                return Err(invalid());
            }
            Ok(data)
        } else {
            Ok(b)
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
    flow.socket().send(&flow.wire(data)?)?;
    let mut b = vec![0; 65535];
    let deadline = Instant::now() + WAIT;
    loop {
        match flow.socket().recv(&mut b) {
            Ok(n) => return Ok(flow.decode(&b[..n])?.to_vec()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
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

const CONTROL: Token = Token(0);
const INGRESS: Token = Token(1);
const WAKE: Token = Token(2);
const MAX_FLOWS: usize = 32;
const MAX_PENDING: usize = 8;
const IDLE_FLOW: Duration = Duration::from_secs(60);
const IDLE_ASSOC: Duration = Duration::from_secs(300);
const BURST: usize = 32;

pub(super) fn reject(control: &mut TcpStream, code: u8, err: io::Error) -> io::Result<()> {
    control.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Err(err)
}

struct Association {
    control: mio::net::TcpStream,
    socket: mio::net::UdpSocket,
    jobs: Jobs,
    peer: IpAddr,
    port: u16,
    endpoint: Option<SocketAddr>,
    slots: Vec<Slot>,
    dns: VecDeque<Datagram>,
    source: IngressSource,
    process: Option<ProcessName>,
    planner: PlannerRef,
    epoch: Epoch,
    next: usize,
    last: Instant,
    writable: bool,
    ready: VecDeque<Token>,
}

pub(super) fn associate(
    mut control: TcpStream,
    requested: Target,
    source: IngressSource,
    process: Option<ProcessName>,
    planner: impl Planner + Send + Sync + 'static,
    stop: &AtomicBool,
) -> io::Result<()> {
    let peer = control.peer_addr()?.ip();
    if !peer.is_loopback()
        || !matches!(requested.host,Host::Ip(ip) if ip.is_unspecified()||ip==peer)
    {
        return reject(&mut control, 2, invalid());
    }
    let prepare = || {
        let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0))?;
        let bound = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        let mut socket = mio::net::UdpSocket::from_std(socket);
        let poll = mio::Poll::new()?;
        let jobs = Jobs::new(poll.registry())?;
        poll.registry()
            .register(&mut socket, INGRESS, Interest::READABLE)?;
        let epoch = planner.udp_epoch()?;
        let mut reply = packet(
            &Target {
                host: Host::Ip(bound.ip()),
                port: bound.port(),
            },
            &[],
        )?;
        reply[0] = 5;
        Ok((poll, jobs, socket, epoch, reply))
    };
    let (mut poll, jobs, socket, epoch, reply) = match prepare() {
        Ok(ready) => ready,
        Err(e) => return reject(&mut control, 1, e),
    };
    control.write_all(&reply)?;
    control.set_nonblocking(true)?;
    let mut control = mio::net::TcpStream::from_std(control);
    poll.registry()
        .register(&mut control, CONTROL, Interest::READABLE)?;
    let mut session = Association {
        control,
        socket,
        jobs,
        peer,
        port: requested.port,
        endpoint: None,
        slots: Vec::new(),
        dns: VecDeque::new(),
        source,
        process,
        planner: Arc::new(planner),
        epoch,
        next: 4,
        last: Instant::now(),
        writable: false,
        ready: VecDeque::new(),
    };
    session.run(&mut poll, stop)
}

impl Epoch {
    fn same_lease(&self, other: &Self) -> bool {
        match (&self.lease, &other.lease) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.policy, &other.policy) && self.same_lease(other)
    }
}

fn found(progress: Progress) -> Option<Sniffed> {
    match progress {
        Progress::Found(h) => Some(h),
        _ => None,
    }
}

impl Association {
    fn ingest(&mut self, from: SocketAddr, b: &[u8]) {
        if from.ip() != self.peer
            || (self.port != 0 && from.port() != self.port)
            || self.endpoint.is_some_and(|e| e != from)
        {
            count(Event::UdpInvalid);
            return;
        }
        let Ok((original, data)) = unpack(b) else {
            count(Event::UdpInvalid);
            return;
        };
        self.endpoint = Some(from);
        let now = Instant::now();
        let i = match self.slots.iter().position(|s| s.original == original) {
            Some(i) => i,
            None => {
                if self.slots.len() >= MAX_FLOWS {
                    count(Event::UdpUpFull);
                    return;
                }
                let sniff = original.port != 53
                    && self
                        .slots
                        .iter()
                        .filter(|s| matches!(s.stage, Stage::Sniffing { .. }))
                        .count()
                        < MAX_PENDING
                    && self
                        .planner
                        .restore(original.clone())
                        .is_ok_and(|t| flow::sniffable(&t));
                let stage = if sniff {
                    Stage::Sniffing {
                        sniffer: Box::default(),
                        deadline: now + flow::SNIFF_WAIT,
                    }
                } else {
                    Stage::Ready
                };
                self.slots.push(Slot {
                    original,
                    hint: None,
                    stage,
                    queued: VecDeque::new(),
                    live: None,
                });
                self.slots.len() - 1
            }
        };
        let slot = &mut self.slots[i];
        if !enqueue(&mut slot.queued, data, data.len(), Event::UdpUpFull) {
            return;
        }
        self.last = now;
        if let Stage::Sniffing { sniffer, .. } = &mut slot.stage {
            let progress = sniffer.push(data);
            if !matches!(progress, Progress::NeedMore) || slot.queued.len() >= 4 {
                slot.hint = found(progress);
                slot.stage = Stage::Ready;
            }
        }
    }

    fn current(&self) -> bool {
        self.planner.udp_epoch().is_ok_and(|p| p.same(&self.epoch))
    }

    fn maintain(&mut self, registry: &mio::Registry) -> io::Result<Instant> {
        let now = Instant::now();
        let mut deadline = self.last + IDLE_ASSOC;
        let epoch = self.planner.udp_epoch()?;
        let changed = !self.epoch.same(&epoch);
        if changed {
            self.epoch = epoch;
            self.dns.clear();
        }
        for s in &mut self.slots {
            if changed {
                s.stage = Stage::Ready;
                s.queued.clear();
                if let Some(f) = &mut s.live {
                    f.up.clear();
                    f.down.clear();
                }
            }
            match &s.stage {
                Stage::Sniffing { deadline: at, .. } if *at <= now => s.stage = Stage::Ready,
                Stage::Planning { deadline: at, .. } if *at <= now => {
                    count(Event::Plan);
                    s.stage = Stage::Ready;
                    s.queued.clear();
                    s.retire(registry);
                }
                _ => (),
            }
            if let Some(f) = &s.live {
                if now >= f.used + IDLE_FLOW
                    || !f.lease_valid()
                    || (f.uses_wg() && !f.epoch.same_lease(&self.epoch))
                {
                    s.retire(registry);
                } else {
                    deadline = deadline.min(f.used + IDLE_FLOW);
                }
            }
            if matches!(s.stage, Stage::Ready)
                && (!s.queued.is_empty()
                    || s.live.as_ref().is_some_and(|f| !f.epoch.same(&self.epoch)))
            {
                match self
                    .jobs
                    .submit(s, &self.epoch, &self.planner, self.process.as_ref())
                {
                    Some(stage) => s.stage = stage,
                    None => {
                        count(Event::UdpUpFull);
                        s.queued.clear();
                        if changed {
                            s.retire(registry)
                        }
                    }
                }
            }
            if let Stage::Sniffing { deadline: at, .. } | Stage::Planning { deadline: at, .. } =
                s.stage
            {
                deadline = deadline.min(at)
            }
        }
        self.slots.retain(|s| {
            s.live.is_some() || !matches!(s.stage, Stage::Ready) || !s.queued.is_empty()
        });
        Ok(deadline)
    }

    fn complete(&mut self, job: jobs::Completed, reg: &mio::Registry) -> io::Result<()> {
        let Some(s) = self.slots.iter_mut().find(|s| {
            matches!(&s.stage, Stage::Planning{ticket, ..} if job.ticket.ptr_eq(&Arc::downgrade(ticket)))
        }) else {
            count(Event::UdpStale);
            return Ok(());
        };
        let recheck = matches!(s.stage, Stage::Planning { recheck: true, .. });
        s.stage = Stage::Ready;

        let data = if recheck { None } else { s.queued.pop_front() };
        match job.result {
            Ok(Outcome::Dns(answer)) => {
                if let Ok(reply) = packet(&s.original, &answer) {
                    enqueue(&mut self.dns, &reply, answer.len(), Event::UdpDownFull);
                }
                return Ok(());
            }
            Ok(Outcome::Reuse(token)) => {
                let Some(f) = s.live.as_mut().filter(|f| f.token == token) else {
                    count(Event::UdpStale);
                    return Ok(());
                };
                f.epoch = self.epoch.clone();
                if recheck {
                    self.ready.push_back(token);
                }
            }
            Ok(Outcome::Opened(plan, dial, mut flow)) => {
                s.retire(reg);
                let token = Token(self.next);
                self.next = self.next.checked_add(2).ok_or_else(invalid)?;
                if flow.register(reg, token).is_err() {
                    count(Event::Connect);
                    return Ok(());
                }
                let traffic = TrafficConn::start(
                    plan.label(),
                    format_route(&plan.route),
                    self.source.socks5_udp_label(),
                    self.process.as_ref(),
                );
                s.live = Some(Entry {
                    token,
                    writable: false,
                    flow,
                    route: Arc::new(plan.route),
                    dial,
                    traffic,
                    used: Instant::now(),
                    epoch: self.epoch.clone(),
                    up: VecDeque::new(),
                    down: VecDeque::new(),
                });
            }
            Err(_) => {
                count(Event::Plan);
                if s.live.as_ref().is_some_and(|f| !self.epoch.same(&f.epoch)) {
                    s.retire(reg)
                }
                return Ok(());
            }
        }
        if let (Some(f), Some(data)) = (&mut s.live, data) {
            if !f.lease_valid() {
                s.retire(reg);
                return Ok(());
            }
            if let Ok(frame) = f.flow.wire(&data.bytes) {
                if enqueue(&mut f.up, &frame, data.payload, Event::UdpUpFull)
                    && f.flush_up(reg).is_err()
                {
                    f.traffic.mark_error();
                    s.retire(reg);
                }
            } else {
                count(Event::UdpInvalid)
            }
        }
        Ok(())
    }
}

// Bound both data directions locally and globally. Accounting follows
// ownership even when a queue is dropped during a generation change.
impl Drop for Datagram {
    fn drop(&mut self) {
        contract::QUEUED.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}
fn enqueue(q: &mut VecDeque<Datagram>, bytes: &[u8], payload: usize, event: Event) -> bool {
    if q.len() >= 64
        || q.iter().map(|d| d.bytes.len()).sum::<usize>() + bytes.len() > 256 * 1024
        || contract::QUEUED
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n + bytes.len() <= 64 * 1024 * 1024).then_some(n + bytes.len())
            })
            .is_err()
    {
        count(event);
        return false;
    }
    q.push_back(Datagram {
        bytes: bytes.to_vec(),
        payload,
    });
    true
}
