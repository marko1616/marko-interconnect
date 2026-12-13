//! Passive protocol sniffing for flows that reach us as a bare IP address.
//!
//! Parsers are pure and bounded: they only look at the first bytes a client sends
//! (TCP prelude or the first QUIC datagrams) and either name the requested host,
//! ask for more bytes, or give up. A sniffed name is a routing *hint* only; the
//! dial target is never rewritten. TLS ClientHellos carrying Encrypted Client
//! Hello are deliberately left alone: the outer SNI is a public front name, not
//! the destination, so such flows yield no hint.
mod http;
mod quic;
mod tls;

#[cfg(test)]
pub(super) use quic::tests as quic_tests;
pub(super) use quic::QuicSniffer;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    Http,
    Tls,
    Quic,
}

impl Protocol {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Quic => "quic",
        }
    }
}

/// Validated DNS host name (lowercase, no trailing dot, never an IP literal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Hostname(String);

impl Hostname {
    pub(super) fn parse(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?;
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() || s.len() > 253 || s.parse::<IpAddr>().is_ok() {
            return None;
        }
        let labels_ok = s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        labels_ok.then(|| Self(s.to_ascii_lowercase()))
    }
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Sniffed {
    protocol: Protocol,
    host: Hostname,
}

impl Sniffed {
    fn new(protocol: Protocol, host: Hostname) -> Self {
        Self { protocol, host }
    }
    pub(super) fn protocol(&self) -> Protocol {
        self.protocol
    }
    pub(super) fn host(&self) -> &str {
        self.host.as_str()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Progress {
    Found(Sniffed),
    NeedMore,
    NotMatched,
}

impl Progress {
    fn tagged(self, protocol: Protocol) -> Self {
        match self {
            Self::Found(s) => Self::Found(Sniffed::new(protocol, s.host)),
            other => other,
        }
    }
}

/// Largest TCP prelude worth buffering: one maximal TLS record plus its header.
pub(super) const STREAM_LIMIT: usize = 16 * 1024 + 5;

/// Inspect the bytes a client sent first on a TCP stream.
pub(super) fn stream(prefix: &[u8]) -> Progress {
    match tls::records(prefix) {
        Progress::NotMatched => http::request(prefix),
        other => other,
    }
}

/// Bounded big-endian reader shared by the TLS and QUIC parsers.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn position(&self) -> usize {
        self.pos
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    /// QUIC variable-length integer (RFC 9000 §16).
    fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let extra = (1usize << (first >> 6)) - 1;
        let mut value = u64::from(first & 0x3f);
        for b in self.take(extra)? {
            value = (value << 8) | u64::from(*b);
        }
        Some(value)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Builds a TLS 1.3-style ClientHello handshake message (no record header).
    pub(in crate::v1) fn client_hello(sni: Option<&str>, extra: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        let mut push = |ty: u16, data: &[u8]| {
            ext.extend(ty.to_be_bytes());
            ext.extend((data.len() as u16).to_be_bytes());
            ext.extend(data);
        };
        // Unrelated extensions before SNI exercise the scan.
        push(0x000a, &[0, 2, 0, 0x1d]);
        for (ty, data) in extra {
            push(*ty, data);
        }
        if let Some(name) = sni {
            let mut list = vec![0];
            list.extend((name.len() as u16).to_be_bytes());
            list.extend(name.as_bytes());
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend(list);
            push(0x0000, &data);
        }
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([32]);
        body.extend([9u8; 32]);
        body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
        body.extend([1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut msg = vec![1];
        msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        msg
    }

    pub(in crate::v1) fn tls_records(hello: &[u8], fragment: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hello.chunks(fragment) {
            out.extend([22, 3, 1]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
        }
        out
    }

    #[test]
    fn hostname_rejects_literals_and_junk() {
        assert_eq!(
            Hostname::parse(b"Example.COM.").unwrap().as_str(),
            "example.com"
        );
        for bad in [
            &b""[..],
            b"1.2.3.4",
            b"::1",
            b"a..b",
            b"a b",
            b"\xff",
            b"-.-.\x00",
        ] {
            assert!(Hostname::parse(bad).is_none(), "{bad:?}");
        }
        assert!(Hostname::parse("a".repeat(64).as_bytes()).is_none());
    }

    #[test]
    fn stream_dispatches_tls_then_http() {
        let hello = tls_records(&client_hello(Some("tls.example"), &[]), 4096);
        let Progress::Found(s) = stream(&hello) else {
            panic!()
        };
        assert_eq!((s.protocol(), s.host()), (Protocol::Tls, "tls.example"));
        let Progress::Found(s) = stream(b"GET / HTTP/1.1\r\nHost: web.example:8080\r\n\r\n") else {
            panic!()
        };
        assert_eq!((s.protocol(), s.host()), (Protocol::Http, "web.example"));
        assert_eq!(stream(b"SSH-2.0-OpenSSH_9.6\r\n"), Progress::NotMatched);
        assert_eq!(stream(b""), Progress::NeedMore);
        assert_eq!(stream(&hello[..3]), Progress::NeedMore);
    }

    #[test]
    fn varints_decode_all_widths() {
        for (bytes, value) in [
            (&[0x25][..], 37u64),
            (&[0x7b, 0xbd], 15293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494878333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151288809941952652,
            ),
        ] {
            assert_eq!(Cursor::new(bytes).varint(), Some(value));
        }
        assert_eq!(Cursor::new(&[0x40]).varint(), None);
    }
}
