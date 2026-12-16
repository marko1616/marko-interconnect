//! DNS-over-HTTPS transport: numeric, authenticated TLS endpoint; bounded HTTP/1.1 framing.
use super::contract::{Upstream, Via};
use crate::v1::{
    dns_wire,
    forward::{self, Host, Target},
    http1, Dial, Route,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(super) fn exchange(
    tls: &Arc<rustls::ClientConfig>,
    port: u16,
    upstream: &Upstream,
    dial: &Dial,
    core: SocketAddr,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let route = match &upstream.via {
        Via::Direct => Route::Direct,
        Via::Node(id) => Route::Node(id.clone()),
    };
    let target = Target {
        host: Host::Ip(upstream.server),
        port,
    };
    #[cfg(test)]
    if let Some(reply) = crate::v1::policy::formal::dns(&route, &target, &upstream.path, query) {
        return reply;
    }
    let stream = forward::connect((route, target), dial, core)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let conn = rustls::ClientConnection::new(
        Arc::clone(tls),
        rustls::pki_types::ServerName::IpAddress(upstream.server.into()),
    )
    .map_err(|_| invalid())?;
    // A peer that drips TLS or HTTP bytes cannot keep a worker alive indefinitely.
    let _deadline = Deadline::arm(stream.try_clone()?, Duration::from_secs(10));
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let host = match upstream.server {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let headers = [
        ("Content-Type", "application/dns-message"),
        ("Accept", "application/dns-message"),
    ];
    http1::write_request(&mut tls, "POST", &host, &upstream.path, &headers, query)?;
    let response = http1::read_response(&mut tls, 65535, Some("application/dns-message"))?;
    if response.status != 200 {
        return Err(invalid());
    }
    let response = response.body;
    dns_wire::validate(query, &response)?;
    Ok(response)
}

/// Shuts the socket down if the exchange outlives its budget.
struct Deadline(Option<mpsc::Sender<()>>, Option<thread::JoinHandle<()>>);

impl Deadline {
    fn arm(socket: std::net::TcpStream, budget: Duration) -> Self {
        let (finish, wait) = mpsc::channel::<()>();
        let watchdog = thread::spawn(move || {
            if matches!(
                wait.recv_timeout(budget),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        });
        Self(Some(finish), Some(watchdog))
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
