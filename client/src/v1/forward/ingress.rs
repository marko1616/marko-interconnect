//! One readiness owner for both TCP listeners and managed DNS. Never perform
//! handshakes, policy evaluation, TLS or lifecycle maintenance on this thread.
use super::{handle_with_dns_cancel, IngressAuth, IngressSource};
use crate::v1::{
    diagnostics::{forward_event, ForwardEvent},
    flow::Router,
};
use mio::{net, Events, Interest, Poll, Token, Waker};
use std::{
    io,
    net::{TcpListener, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

const MIXED: usize = 0;
const TUN: usize = 1;
const DNS: usize = 2;
const WAKE: Token = Token(3);
const ROUNDS: usize = 16;

struct Slots {
    used: AtomicUsize,
    max: usize,
    wake: Option<Arc<Waker>>,
}

impl Slots {
    fn new(max: usize, wake: Option<Arc<Waker>>) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            max,
            wake,
        })
    }
    fn full(&self) -> bool {
        self.used.load(Ordering::SeqCst) >= self.max
    }
    fn take(self: &Arc<Self>) -> io::Result<Permit> {
        self.used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.max).then_some(n + 1)
            })
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "connection pool exhausted"))?;
        Ok(Permit(self.clone()))
    }
}

struct Permit(Arc<Slots>);
impl Drop for Permit {
    fn drop(&mut self) {
        if self.0.used.fetch_sub(1, Ordering::SeqCst) == self.0.max {
            if let Some(wake) = &self.0.wake {
                let _ = wake.wake();
            }
        }
    }
}

pub(super) struct Running {
    disable: std::sync::mpsc::Sender<std::sync::mpsc::Sender<()>>,
    stop: Arc<AtomicBool>,
    wake: Arc<Waker>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Running {
    pub(super) fn disable_capture(&self) -> Result<(), &'static str> {
        let (done, ack) = std::sync::mpsc::channel();
        self.disable
            .send(done)
            .map_err(|_| "Forward ingress stopped")?;
        self.wake
            .wake()
            .map_err(|_| "Forward ingress wake failed")?;
        ack.recv()
            .map_err(|_| "Forward ingress stopped before disabling capture")
    }

    pub(super) fn check(&mut self) -> Result<(), &'static str> {
        if self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            match self.worker.take().unwrap().join() {
                Ok(Ok(())) if self.stop.load(Ordering::Acquire) => (),
                Ok(Err(e)) => {
                    crate::v1::diagnostics::event(
                        "ERROR",
                        "forward",
                        "ingress.failed",
                        e.to_string(),
                    );
                    return Err("forward ingress failed");
                }
                _ => return Err("forward ingress stopped unexpectedly"),
            }
        }
        Ok(())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) struct Service {
    pub(super) router: Router,
    pub(super) auth: Option<Arc<IngressAuth>>,
    pub(super) capture_auth: Option<Arc<IngressAuth>>,
    pub(super) stop: Arc<AtomicBool>,
}

struct Reactor {
    poll: Poll,
    tcp: [Option<net::TcpListener>; 2],
    managed: Option<(net::UdpSocket, Arc<UdpSocket>)>,
    disable: std::sync::mpsc::Receiver<std::sync::mpsc::Sender<()>>,
    ready: [bool; 3],
    handshake: Arc<Slots>,
    established: Arc<Slots>,
    queries: Arc<Slots>,
    service: Service,
}

impl Service {
    pub(super) fn start(
        self,
        mixed: TcpListener,
        tun: Option<TcpListener>,
        managed: UdpSocket,
    ) -> io::Result<Running> {
        mixed.set_nonblocking(true)?;
        if let Some(listener) = &tun {
            listener.set_nonblocking(true)?;
        }
        managed.set_nonblocking(true)?;
        let poll = Poll::new()?;
        let wake = Arc::new(Waker::new(poll.registry(), WAKE)?);
        let mut tcp = [Some(mixed), tun].map(|s| s.map(net::TcpListener::from_std));
        for (i, listener) in tcp.iter_mut().enumerate() {
            if let Some(listener) = listener {
                poll.registry()
                    .register(listener, Token(i), Interest::READABLE)?;
            }
        }
        let replies = Arc::new(managed.try_clone()?);
        let mut dns = net::UdpSocket::from_std(managed);
        poll.registry()
            .register(&mut dns, Token(DNS), Interest::READABLE)?;
        let stop = self.stop.clone();
        let (disable, requests) = std::sync::mpsc::channel();
        let mut reactor = Reactor {
            poll,
            tcp,
            managed: Some((dns, replies)),
            disable: requests,
            ready: [false; 3],
            handshake: Slots::new(64, Some(wake.clone())),
            established: Slots::new(512, None),
            queries: Slots::new(8, Some(wake.clone())),
            service: self,
        };
        let supervisor = thread::current();
        let worker = thread::Builder::new()
            .name("forward-ingress".into())
            .spawn(move || {
                let result = reactor.run();
                supervisor.unpark();
                result
            })?;
        Ok(Running {
            disable,
            stop,
            wake,
            worker: Some(worker),
        })
    }
}

impl Reactor {
    fn run(&mut self) -> io::Result<()> {
        let mut events = Events::with_capacity(16);
        let mut first = MIXED;
        let mut saturated = false;
        while !self.service.stop.load(Ordering::Acquire) {
            // Edge readiness survives fairness yields and capacity stalls.
            // Only WouldBlock clears it. Full -> available wakes the poll.
            let waiting = self.ready[MIXED] || self.ready[TUN];
            let full = self.handshake.full();
            if waiting && full && !saturated {
                forward_event(ForwardEvent::Capacity);
            }
            saturated = waiting && full;
            let runnable = (waiting && !full) || (self.ready[DNS] && !self.queries.full());
            let timeout = runnable.then_some(Duration::ZERO);
            match self.poll.poll(&mut events, timeout) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            }
            for event in &events {
                if event.token() != WAKE {
                    self.ready[event.token().0] = true;
                }
            }
            // Only the reactor mutates registrations. Discard stale events
            // from this poll and later completions for the retired sockets.
            while let Ok(done) = self.disable.try_recv() {
                if let Some(mut tcp) = self.tcp[TUN].take() {
                    let _ = self.poll.registry().deregister(&mut tcp);
                    drop(tcp);
                    if let Some((mut dns, replies)) = self.managed.take() {
                        let _ = self.poll.registry().deregister(&mut dns);
                        drop((dns, replies));
                    }
                    self.service.capture_auth = None;
                }
                let _ = done.send(());
            }
            self.ready[TUN] &= self.tcp[TUN].is_some();
            self.ready[DNS] &= self.managed.is_some();
            for _ in 0..ROUNDS {
                if self.service.stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                let mut progress = false;
                for i in [first, 1 - first, DNS] {
                    if !self.ready[i] {
                        continue;
                    }
                    let result = if i == DNS {
                        if self.queries.full() {
                            continue;
                        }
                        self.receive()
                    } else {
                        if self.handshake.full() {
                            continue;
                        }
                        self.accept(i)
                    };
                    match result {
                        Ok(()) => {
                            progress = true;
                            if i != DNS {
                                first = 1 - i;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.ready[i] = false,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Interrupted
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            ()
                        }
                        Err(e) => return Err(e),
                    }
                }
                if !progress {
                    break;
                }
            }
        }
        Ok(())
    }

    fn receive(&self) -> io::Result<()> {
        let mut query = [0u8; 4097];
        let Some((dns, replies)) = &self.managed else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let (n, peer) = match dns.recv_from(&mut query) {
            // Winsock discards a datagram larger than our buffer. A single
            // oversized request must not take down all TCP and DNS ingress.
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(10040) => return Ok(()),
            result => result?,
        };
        if n > 4096 || !peer.ip().is_loopback() {
            return Ok(());
        }
        let slot = self.queries.take()?;
        let socket = replies.clone();
        let router = self.service.router.clone();
        if thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                router
                    .dns
                    .managed(&router.selection, &query[..n], socket, peer);
            })
            .is_err()
        {
            forward_event(ForwardEvent::Spawn);
        }
        Ok(())
    }

    fn accept(&self, i: usize) -> io::Result<()> {
        let (stream, _) = self.tcp[i]
            .as_ref()
            .expect("registered listener")
            .accept()?;
        let handshake = self.handshake.take()?;
        let established = self.established.clone();
        let (source, auth) = match i {
            MIXED => (IngressSource::Mixed, self.service.auth.clone()),
            _ => (IngressSource::Tun, self.service.capture_auth.clone()),
        };
        let router = self.service.router.clone();
        let stop = self.service.stop.clone();
        if thread::Builder::new()
            .spawn(move || {
                let result = handle_with_dns_cancel(
                    stream.into(),
                    source,
                    auth.as_deref(),
                    &router,
                    move || {
                        let relay = established.take()?;
                        drop(handshake);
                        Ok(relay)
                    },
                    &stop,
                );
                if result.is_err() {
                    forward_event(ForwardEvent::Handshake);
                }
            })
            .is_err()
        {
            forward_event(ForwardEvent::Spawn);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{dns::DnsRuntime, dns_wire, selection::Selection};
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::Instant,
    };

    fn local() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }

    #[test]
    fn both_loopback_senders_are_tuned_before_payload() {
        let server = local();
        let address = server.local_addr().unwrap();
        let client = thread::spawn(move || {
            let s = super::super::outbound_auth(address, "u", "p").unwrap();
            assert!(s.nodelay().unwrap());
        });
        let (mut s, _) = server.accept().unwrap();
        super::super::tune_local(&s).unwrap();
        assert!(s.nodelay().unwrap());
        assert_eq!(super::super::read_n::<3>(&mut s).unwrap(), [5, 1, 2]);
        s.write_all(&[5, 2]).unwrap();
        assert_eq!(
            super::super::read_n::<5>(&mut s).unwrap(),
            [1, 1, b'u', 1, b'p']
        );
        s.write_all(&[1, 0]).unwrap();
        client.join().unwrap();
    }

    fn greet(addr: std::net::SocketAddr) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        s
    }
    fn accepted(mut s: &TcpStream) {
        let mut b = [0; 2];
        s.read_exact(&mut b).unwrap();
        assert_eq!(b, [5, 0]);
    }

    #[test]
    fn disabling_tun_keeps_mixed_handshakes_and_releases_private_sockets() {
        let (pair, _) = super::super::tests::fixture_private(None, false);
        let dial = Arc::new(pair.prepare_dial(1.try_into().unwrap()).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let service = Service {
            router: Router {
                selection: Arc::new(Selection::new(pair, dial).unwrap()),
                dns: Arc::new(DnsRuntime::new()),
            },
            auth: None,
            capture_auth: None,
            stop: stop.clone(),
        };
        let (mixed, tun) = (local(), local());
        let managed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (m, t, d) = (
            mixed.local_addr().unwrap(),
            tun.local_addr().unwrap(),
            managed.local_addr().unwrap(),
        );
        let mut running = service.start(mixed, Some(tun), managed).unwrap();
        let mut prior = TcpStream::connect(m).unwrap();
        prior
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        prior.write_all(&[5, 1]).unwrap();
        running.disable_capture().unwrap();
        assert!(!stop.load(Ordering::Acquire));
        prior.write_all(&[0]).unwrap();
        accepted(&prior);
        accepted(&greet(m));
        assert!(TcpStream::connect(t).is_err());
        UdpSocket::bind(d).unwrap();
        running.check().unwrap();
    }

    #[test]
    fn full_pool_leaves_connection_queued_until_a_slot_opens() {
        let (pair, _) = super::super::tests::fixture_private(None, false);
        let dial = Arc::new(pair.prepare_dial(1.try_into().unwrap()).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let service = Service {
            router: Router {
                selection: Arc::new(Selection::new(pair, dial).unwrap()),
                dns: Arc::new(DnsRuntime::new()),
            },
            auth: None,
            capture_auth: None,
            stop: stop.clone(),
        };
        let (mixed, tun) = (local(), local());
        let managed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (m, t, d) = (
            mixed.local_addr().unwrap(),
            tun.local_addr().unwrap(),
            managed.local_addr().unwrap(),
        );
        let mut running = service.start(mixed, Some(tun), managed).unwrap();
        let mut clients = (0..64)
            .map(|i| greet(if i % 2 == 0 { m } else { t }))
            .collect::<Vec<_>>();
        for s in &clients {
            accepted(s);
        }
        let mut queued = greet(m);
        queued.set_nonblocking(true).unwrap();
        assert_eq!(
            queued.read(&mut [0; 2]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        queued.set_nonblocking(false).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        udp.send_to(&[0; 5000], d).unwrap();
        let mut q = dns_wire::query("batch.invalid", 1).unwrap();
        let start = Instant::now();
        for i in 0u8..40 {
            q[1] = i;
            udp.send_to(&q, d).unwrap();
        }
        let mut seen = [false; 40];
        for _ in 0..40 {
            let mut b = [0; 4096];
            let (n, peer) = udp.recv_from(&mut b).unwrap();
            assert_eq!(peer, d);
            seen[b[1] as usize] = true;
            q[1] = b[1];
            assert_eq!(dns_wire::validate(&q, &b[..n]).unwrap().len(), 1);
        }
        eprintln!(
            "40 managed replies under handshake saturation: {:?}",
            start.elapsed()
        );
        assert!(seen.into_iter().all(|v| v));
        drop(clients.pop());
        accepted(&queued);
        running.check().unwrap();
        drop(running);
        assert!(stop.load(Ordering::Acquire));
    }
}
