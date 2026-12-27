//! Minimal HTTP/1.1 client framing over an already-connected stream.
//! Shared by DoH and the uplink-bound API transport; no redirects, no proxies.
use std::io::{self, BufRead, BufReader, Read, Write};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Writes one request with `Connection: close`.
pub(super) fn write_request(
    stream: &mut impl Write,
    method: &str,
    host: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    write(stream, method, host, target, headers, body, "close")
}

pub(super) fn write_doh(
    stream: &mut impl Write,
    host: &str,
    target: &str,
    body: &[u8],
    persistent: bool,
) -> io::Result<()> {
    let headers = [
        ("Content-Type", "application/dns-message"),
        ("Accept", "application/dns-message"),
    ];
    write(
        stream,
        "POST",
        host,
        target,
        &headers,
        body,
        if persistent { "keep-alive" } else { "close" },
    )
}

fn write(
    stream: &mut impl Write,
    method: &str,
    host: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    connection: &str,
) -> io::Result<()> {
    if target.bytes().any(|b| b <= 32 || b >= 127) || host.bytes().any(|b| b <= 32 || b >= 127) {
        return Err(invalid());
    }
    let mut head =
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: {connection}\r\n");
    for (k, v) in headers {
        if v.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(invalid());
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    // Avoid splitting small DoH posts into separate TLS header/body writes.
    let mut message = head.into_bytes();
    message.extend_from_slice(body);
    stream.write_all(&message)?;
    stream.flush()
}

pub(super) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub reusable: bool,
}

/// Reads a full response. `limit` caps the body; `content_type`, when given,
/// must match the media type exactly. A body without length or chunking is read
/// to EOF and cannot be reused.
pub(super) fn read_response(
    stream: &mut impl Read,
    limit: usize,
    content_type: Option<&str>,
) -> io::Result<Response> {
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
    let status_line = lines.next().ok_or_else(invalid)?;
    let status = match status_line.split(' ').collect::<Vec<_>>()[..] {
        ["HTTP/1.1" | "HTTP/1.0", code, ..] => code.parse::<u16>().map_err(|_| invalid())?,
        _ => return Err(invalid()),
    };
    let mut persistent = status_line.starts_with("HTTP/1.1 ");
    let mut length = None;
    let mut chunked = false;
    let mut media = None;
    for line in lines.filter(|l| !l.is_empty()) {
        let (key, value) = line.split_once(':').ok_or_else(invalid)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid());
        }
        let value = value.trim();
        if key.eq_ignore_ascii_case("connection") && !value.eq_ignore_ascii_case("keep-alive") {
            persistent = false;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(invalid());
            }
            length = Some(value.parse::<usize>().map_err(|_| invalid())?);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(invalid());
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case("content-type") {
            media = value.split(';').next().map(str::trim).map(str::to_owned);
        }
    }
    if chunked && length.is_some() {
        return Err(invalid());
    }
    if status == 200 {
        if let Some(expected) = content_type {
            if media.as_deref() != Some(expected) {
                return Err(invalid());
            }
        }
    }
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, "response too large");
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
            if n > limit - body.len() {
                return Err(too_large());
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
    } else if let Some(n) = length {
        if n > limit {
            return Err(too_large());
        }
        body.resize(n, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(&mut body)?;
        if body.len() > limit {
            return Err(too_large());
        }
    }
    // No pipelining: unsolicited read-ahead cannot be the next answer.
    let reusable = persistent && (length.is_some() || chunked) && reader.buffer().is_empty();
    Ok(Response {
        status,
        body,
        reusable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_rejects_ambiguity_overflow_and_wrong_media() {
        let dns = Some("application/dns-message");
        let cases = [
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 65536\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n",
            "SPDY 200 OK\r\n\r\n",
        ];
        for case in cases {
            assert!(
                read_response(&mut case.as_bytes(), 65535, dns).is_err(),
                "{case}"
            );
        }
        let good = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n";
        assert_eq!(
            read_response(&mut &good[..], 65535, dns).unwrap().body,
            b"ping"
        );
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: x\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            read_response(&mut &redirect[..], 10, None).unwrap().status,
            302
        );
        let eof = b"HTTP/1.0 200 OK\r\n\r\n{\"a\":1}";
        assert_eq!(
            read_response(&mut &eof[..], 64, None).unwrap().body,
            b"{\"a\":1}"
        );
        assert!(read_response(&mut &eof[..], 3, None).is_err());
    }

    #[test]
    fn request_head_refuses_header_injection() {
        let mut out = Vec::new();
        write_request(
            &mut out,
            "GET",
            "api.example",
            "/v1/profiles",
            &[("Authorization", "Bearer t")],
            b"",
        )
        .unwrap();
        assert!(out.starts_with(b"GET /v1/profiles HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer t\r\n\r\n"));
        assert!(write_request(
            &mut Vec::new(),
            "GET",
            "a",
            "/x",
            &[("X", "a\r\nInjected: 1")],
            b""
        )
        .is_err());
        assert!(write_request(&mut Vec::new(), "GET", "a", "/x y", &[], b"").is_err());
    }
}

#[cfg(test)]
#[test]
fn persistence_requires_an_unambiguous_complete_http11_response() {
    let reusable = |wire: &str| {
        read_response(&mut wire.as_bytes(), 128, None)
            .unwrap()
            .reusable
    };
    assert!(reusable("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na"));
    assert!(reusable(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"
    ));
    for wire in [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: Close\r\n\r\na",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: keep-alive, close\r\n\r\na",
        "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\na",
        "HTTP/1.1 200 OK\r\n\r\na",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab",
    ] {
        assert!(!reusable(wire));
    }
}
