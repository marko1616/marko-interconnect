use super::*;
use mio::{
    net::{TcpStream, UdpSocket},
    Registry,
};

impl Flow {
    fn socket_mut(&mut self) -> &mut UdpSocket {
        match &mut self.transport {
            Transport::Direct(s) | Transport::Core { socket: s, .. } => s,
        }
    }
    pub(super) fn register(&mut self, reg: &Registry, token: Token) -> io::Result<()> {
        if let Transport::Core { control, .. } = &mut self.transport {
            reg.register(control, Token(token.0 + 1), Interest::READABLE)?;
        }
        reg.register(self.socket_mut(), token, Interest::READABLE)
    }
}

impl Slot {
    pub(super) fn retire(&mut self, reg: &Registry) {
        if let Some(mut f) = self.live.take() {
            let _ = reg.deregister(f.flow.socket_mut());
            if let Transport::Core { control, .. } = &mut f.flow.transport {
                let _ = reg.deregister(control);
            }
        }
    }
}

fn control_alive(stream: &mut TcpStream) -> bool {
    loop {
        match stream.read(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            _ => return false,
        }
    }
}

fn interest(
    reg: &Registry,
    socket: &mut UdpSocket,
    t: Token,
    flag: &mut bool,
    write: bool,
) -> io::Result<()> {
    if *flag != write {
        let mut interest = Interest::READABLE;
        if write {
            interest |= Interest::WRITABLE;
        }
        reg.reregister(socket, t, interest)?;
        *flag = write;
    }
    Ok(())
}

impl Entry {
    pub(super) fn uses_wg(&self) -> bool {
        matches!(self.route.as_ref(), Route::Node(node) if node == "owned-wg")
    }
    pub(super) fn lease_valid(&self) -> bool {
        !self.uses_wg()
            || self
                .dial
                .wg_check
                .as_ref()
                .is_some_and(|wg| wg.network.wireguard_ready())
    }
    fn connected(&mut self) -> bool {
        match &mut self.flow.transport {
            Transport::Direct(_) => true,
            Transport::Core { control, .. } => control_alive(control),
        }
    }
    pub(super) fn flush_up(&mut self, reg: &Registry) -> io::Result<()> {
        if !self.connected() {
            count(Event::UdpControl);
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        while let Some(d) = self.up.front() {
            match self.flow.socket().send(&d.bytes) {
                Ok(n) if n == d.bytes.len() => {
                    self.used = Instant::now();
                    let n = d.payload as u64;
                    self.traffic.up_counter().fetch_add(n, Ordering::Relaxed);
                    super::super::diagnostics::record_up(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                _ => return Err(invalid()),
            }
            self.up.pop_front();
        }
        interest(
            reg,
            self.flow.socket_mut(),
            self.token,
            &mut self.writable,
            !self.up.is_empty(),
        )
    }

    fn receive(
        &mut self,
        target: &Target,
        buf: &mut [u8],
        encoded: &mut Vec<u8>,
    ) -> io::Result<bool> {
        for _ in 0..BURST {
            let n = match self.flow.socket().recv(buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let Ok(data) = self.flow.decode(&buf[..n]) else {
                count(Event::UdpInvalid);
                continue;
            };
            if encode(encoded, target, data).is_err() {
                count(Event::UdpInvalid);
                continue;
            }
            if enqueue(&mut self.down, encoded, data.len(), Event::UdpDownFull) {
                self.used = Instant::now()
            }
        }
        Ok(true)
    }
}

fn send_down(
    socket: &UdpSocket,
    peer: SocketAddr,
    queue: &mut VecDeque<Datagram>,
    mut traffic: Option<&mut TrafficConn>,
) -> bool {
    while let Some(d) = queue.front() {
        match socket.send_to(&d.bytes, peer) {
            Ok(n) if n == d.bytes.len() => {
                if let Some(t) = &mut traffic {
                    t.down_counter()
                        .fetch_add(d.payload as u64, Ordering::Relaxed);
                    super::super::diagnostics::record_down(d.payload as u64);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            _ => count(Event::UdpDownFull),
        }
        queue.pop_front();
    }
    true
}

impl Association {
    fn schedule(&mut self, token: Token) {
        if !self.ready.contains(&token) {
            self.ready.push_back(token)
        }
    }

    fn read_ready(
        &mut self,
        reg: &Registry,
        buf: &mut [u8],
        encoded: &mut Vec<u8>,
    ) -> io::Result<()> {
        // At most one bounded turn per ready source. A full burst stays
        // runnable: an edge-triggered backend owes us no second notification.
        for _ in 0..self.ready.len() {
            let Some(token) = self.ready.pop_front() else {
                break;
            };
            if !self.current() {
                self.schedule(token);
                break;
            }
            if token == INGRESS {
                for i in 1..=BURST {
                    match self.socket.recv_from(buf) {
                        Ok((n, from)) => self.ingest(from, &buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                        Err(e) => return Err(e),
                    }
                    if i == BURST {
                        self.schedule(token)
                    }
                }
                continue;
            }
            let Some(s) = self
                .slots
                .iter_mut()
                .find(|s| s.live.as_ref().is_some_and(|f| f.token == token))
            else {
                continue;
            };
            let Some(f) = &mut s.live else { continue };
            if !f.epoch.same(&self.epoch) {
                continue;
            }
            if !f.lease_valid() || f.flush_up(reg).is_err() {
                s.retire(reg);
                continue;
            }
            let result = f.receive(&s.original, buf, encoded);
            self.last = self.last.max(f.used);
            match result {
                Ok(true) => self.schedule(token),
                Ok(false) => (),
                Err(_) => {
                    f.traffic.mark_error();
                    s.retire(reg);
                }
            }
        }
        Ok(())
    }

    fn flush_down(&mut self, reg: &Registry) -> io::Result<()> {
        let Some(peer) = self.endpoint else {
            return Ok(());
        };
        let mut full = !send_down(&self.socket, peer, &mut self.dns, None);
        // Backpressure is on one shared socket. Rotate which target gets
        // first use of it so a hot downlink cannot starve the others.
        if self.slots.len() > 1 {
            self.slots.rotate_left(1)
        }
        for s in &mut self.slots {
            let Some(f) = &mut s.live else { continue };
            if !f.epoch.same(&self.epoch) || f.down.is_empty() {
                continue;
            }
            if !f.connected() || !f.lease_valid() {
                s.retire(reg);
                continue;
            }
            if !send_down(&self.socket, peer, &mut f.down, Some(&mut f.traffic)) {
                full = true;
                break;
            }
        }
        interest(reg, &mut self.socket, INGRESS, &mut self.writable, full)
    }

    pub(super) fn run(&mut self, poll: &mut mio::Poll, stop: &AtomicBool) -> io::Result<()> {
        let mut events = mio::Events::with_capacity(128);
        let mut buf = vec![0; 65535];
        let mut encoded = Vec::with_capacity(65535);
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let deadline = self.maintain(poll.registry())?;
            if self.last.elapsed() >= IDLE_ASSOC {
                break;
            }
            let wait = if self.ready.is_empty() {
                deadline.saturating_duration_since(Instant::now())
            } else {
                Duration::ZERO
            };
            match poll.poll(&mut events, Some(wait)) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => r?,
            }
            if stop.load(Ordering::Acquire) {
                break;
            }
            if !control_alive(&mut self.control) {
                count(Event::UdpControl);
                break;
            }
            let reg = poll.registry();
            for e in &events {
                let token = e.token();
                match token {
                    CONTROL | WAKE => (),
                    INGRESS => self.schedule(token),
                    Token(n) if n % 2 == 1 => {
                        for s in &mut self.slots {
                            if s.live
                                .as_mut()
                                .is_some_and(|f| f.token.0 + 1 == n && !f.connected())
                            {
                                count(Event::UdpControl);
                                s.retire(reg);
                            }
                        }
                    }
                    _ => self.schedule(token),
                }
            }
            self.maintain(reg)?;
            while let Ok(job) = self.jobs.results.try_recv() {
                if stop.load(Ordering::Acquire) || !control_alive(&mut self.control) {
                    return Ok(());
                }
                if self.current() {
                    self.complete(job, reg)?;
                }
            }
            self.read_ready(reg, &mut buf, &mut encoded)?;
            if stop.load(Ordering::Acquire) || !control_alive(&mut self.control) {
                break;
            }
            if self.current() {
                self.flush_down(reg)?
            }
        }
        Ok(())
    }
}
