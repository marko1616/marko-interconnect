//! DNS-over-HTTPS transport: numeric, authenticated TLS endpoint; bounded HTTP/1.1 framing.
use super::contract::{DnsRuntime, Upstream, Via};
use super::trace::Trace;
use crate::v1::{
    dns_wire,
    forward::{self, Host, Target},
    http1, Dial, Route,
};
use std::{
    io,
    net::{IpAddr, TcpStream},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

type Channel = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;
const IDLE: Duration = Duration::from_secs(15);
const TOTAL: usize = 16;
const PER_EXIT: usize = 2;

#[derive(Default)]
pub(super) struct Pool(Mutex<Vec<Idle>>);

struct Idle {
    upstream: Upstream,
    since: Instant,
    channel: Channel,
}

pub(super) enum Mode {
    Fresh,
    Pooled,
}

impl Pool {
    pub(super) fn prune(&self) {
        if let Ok(mut idle) = self.0.lock() {
            idle.retain(|entry| entry.since.elapsed() < IDLE);
        }
    }
    // Move out, never share a live HTTP/1 exchange or hold the pool during I/O.
    fn take(&self, upstream: &Upstream) -> Option<Channel> {
        let mut idle = self.0.lock().ok()?;
        let i = idle
            .iter()
            .rposition(|e| e.upstream == *upstream && e.since.elapsed() < IDLE)?;
        Some(idle.swap_remove(i).channel)
    }
    fn put(&self, upstream: &Upstream, channel: Channel) {
        let Ok(mut idle) = self.0.lock() else { return };
        idle.retain(|entry| entry.since.elapsed() < IDLE);
        if idle.iter().filter(|e| e.upstream == *upstream).count() >= PER_EXIT {
            return;
        }
        if idle.len() == TOTAL {
            let oldest = idle
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.since)
                .unwrap()
                .0;
            idle.swap_remove(oldest);
        }
        idle.push(Idle {
            upstream: upstream.clone(),
            since: Instant::now(),
            channel,
        });
    }
}

pub(super) fn exchange(
    runtime: &DnsRuntime,
    upstream: &Upstream,
    dial: &Dial,
    query: &[u8],
    mode: Mode,
    trace: &mut Trace,
) -> io::Result<dns_wire::Verified> {
    let route = match &upstream.via {
        Via::Direct => Route::Direct,
        Via::Node(id) => Route::Node(id.clone()),
    };
    let target = Target {
        host: Host::Ip(upstream.server),
        port: runtime.port,
    };
    #[cfg(test)]
    if let Some(reply) = crate::v1::policy::formal::dns(&route, &target, &upstream.path, query) {
        return dns_wire::Verified::new(query, reply?);
    }
    let pool = match mode {
        Mode::Fresh => None,
        Mode::Pooled => Some(&runtime.pool),
    };
    if let Some(channel) = pool.and_then(|p| p.take(upstream)) {
        trace.pool("reused");
        match send(channel, upstream, query, pool, trace) {
            // Only replay a DNS query on a stale *reused* transport. No
            // retry on protocol, validation, timeout or new-dial failures.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::NotConnected
                ) =>
            {
                trace.pool("reconnected");
            }
            other => return other,
        }
    } else {
        trace.pool(if pool.is_some() { "new" } else { "fresh" });
    }
    trace.stage("connect");
    let stream = forward::connect((route, target), dial, upstream.core)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    trace.stage("tls_setup");
    let conn = rustls::ClientConnection::new(
        Arc::clone(&runtime.tls),
        rustls::pki_types::ServerName::IpAddress(upstream.server.into()),
    )
    .map_err(|_| invalid())?;
    send(
        rustls::StreamOwned::new(conn, stream),
        upstream,
        query,
        pool,
        trace,
    )
}

fn send(
    mut tls: Channel,
    upstream: &Upstream,
    query: &[u8],
    pool: Option<&Pool>,
    trace: &mut Trace,
) -> io::Result<dns_wire::Verified> {
    // A peer that drips TLS or HTTP bytes cannot keep a worker alive indefinitely.
    trace.stage("deadline");
    let deadline = Deadline::arm(tls.sock.try_clone()?, Duration::from_secs(10))?;
    let host = match upstream.server {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    trace.stage("tls_http_write");
    http1::write_doh(&mut tls, &host, &upstream.path, query, pool.is_some())?;
    trace.stage("http_read");
    let response = http1::read_response(&mut tls, 65535, Some("application/dns-message"))?;
    trace.http(response.status);
    if response.status != 200 {
        return Err(invalid());
    }
    trace.stage("validate");
    let answer = dns_wire::Verified::new(query, response.body)?;
    // Join the watchdog before the next borrower can see this socket.
    drop(deadline);
    if let Some(pool) = pool.filter(|_| response.reusable && !tls.conn.wants_write()) {
        pool.put(upstream, tls);
    }
    Ok(answer)
}

/// Shuts the socket down if the exchange outlives its budget.
struct Deadline(Option<mpsc::Sender<()>>, Option<thread::JoinHandle<()>>);

impl Deadline {
    fn arm(socket: std::net::TcpStream, budget: Duration) -> io::Result<Self> {
        let (finish, wait) = mpsc::channel::<()>();
        let watchdog = thread::Builder::new()
            .name("doh-timeout".into())
            .spawn(move || {
                if matches!(
                    wait.recv_timeout(budget),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    let _ = socket.shutdown(std::net::Shutdown::Both);
                }
            })?;
        Ok(Self(Some(finish), Some(watchdog)))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        drop(self.0.take());
        if let Some(thread) = self.1.take() {
            let _ = thread.join();
        }
    }
}
