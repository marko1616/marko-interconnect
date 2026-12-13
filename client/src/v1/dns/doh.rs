//! DNS-over-HTTPS transport: numeric, authenticated TLS endpoint; bounded HTTP/1.1 framing.
use super::contract::{Upstream, Via};
use crate::v1::{
    dns_wire,
    forward::{self, Host, Target},
    Dial, Route,
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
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
    write!(
        tls,
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        upstream.path,
        query.len()
    )?;
    tls.write_all(query)?;
    tls.flush()?;
    let response = http_body(&mut tls)?;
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
    }
}
