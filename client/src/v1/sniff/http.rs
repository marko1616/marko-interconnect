//! HTTP/1.x request Host header extraction (RFC 9112 §3.2).
use super::{Hostname, Progress, Protocol, Sniffed};

const METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
];
const LIMIT: usize = 8 * 1024;

pub(super) fn request(data: &[u8]) -> Progress {
    match data.iter().position(|b| *b == b' ') {
        Some(n) if METHODS.contains(&&data[..n]) => (),
        Some(_) => return Progress::NotMatched,
        None if METHODS.iter().any(|m| m.starts_with(data)) => return Progress::NeedMore,
        None => return Progress::NotMatched,
    }
    let complete = data.windows(4).position(|w| w == b"\r\n\r\n");
    // Only fully received lines are inspected.
    let head = match complete {
        Some(end) => &data[..end],
        None => match data.windows(2).rposition(|w| w == b"\r\n") {
            Some(end) => &data[..end],
            None => return incomplete(data),
        },
    };
    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let request_line = lines.next().unwrap_or_default();
    if !(request_line.ends_with(b" HTTP/1.1") || request_line.ends_with(b" HTTP/1.0")) {
        return Progress::NotMatched;
    }
    for line in lines {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Progress::NotMatched;
        };
        if line[..colon].eq_ignore_ascii_case(b"host") {
            return match authority_host(line[colon + 1..].trim_ascii()) {
                Some(host) => Progress::Found(Sniffed::new(Protocol::Http, host)),
                None => Progress::NotMatched,
            };
        }
    }
    match complete {
        Some(_) => Progress::NotMatched,
        None => incomplete(data),
    }
}

fn incomplete(data: &[u8]) -> Progress {
    if data.len() >= LIMIT {
        Progress::NotMatched
    } else {
        Progress::NeedMore
    }
}

/// `host[:port]`; bracketed IPv6 literals carry no name.
fn authority_host(value: &[u8]) -> Option<Hostname> {
    if value.first() == Some(&b'[') {
        return None;
    }
    let host = match value.iter().rposition(|b| *b == b':') {
        Some(i) if value[i + 1..].iter().all(u8::is_ascii_digit) => &value[..i],
        Some(_) => return None,
        None => value,
    };
    Hostname::parse(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_is_found_case_insensitively_with_port() {
        let Progress::Found(s) =
            request(b"POST /api HTTP/1.1\r\nUser-Agent: x\r\nhOsT:  Api.Example.org:8443 \r\n")
        else {
            panic!()
        };
        assert_eq!(s.host(), "api.example.org");
    }

    #[test]
    fn waits_for_lines_and_gives_up_cleanly() {
        assert_eq!(request(b"GE"), Progress::NeedMore);
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nUser-Agent: partial"),
            Progress::NeedMore
        );
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"),
            Progress::NotMatched
        );
        assert_eq!(request(b"BREW / HTTP/1.1\r\n"), Progress::NotMatched);
        assert_eq!(request(b"ping"), Progress::NotMatched);
        assert_eq!(
            request(b"GET / SPDY/3\r\nHost: a.example\r\n"),
            Progress::NotMatched
        );
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n"),
            Progress::NotMatched
        );
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n"),
            Progress::NotMatched
        );
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.resize(LIMIT, b'a');
        assert_eq!(request(&long), Progress::NotMatched);
    }
}
