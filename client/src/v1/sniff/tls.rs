//! TLS ClientHello server_name extraction (RFC 8446 §4.1.2, RFC 6066 §3).
use super::{Cursor, Hostname, Progress, Protocol, Sniffed};

const RECORD_HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
/// Post-quantum key shares push real ClientHellos past 1.5 KiB; 16 KiB is a hard cap.
const MAX_HELLO: usize = 16 * 1024;

/// TCP: one or more TLS plaintext records that carry the (possibly fragmented) ClientHello.
pub(super) fn records(data: &[u8]) -> Progress {
    let mut handshake = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest[0] != RECORD_HANDSHAKE || rest.get(1).is_some_and(|major| *major != 3) {
            // A non-handshake record after the first fragment ends the hello.
            return if handshake.is_empty() {
                Progress::NotMatched
            } else {
                settle(client_hello(&handshake))
            };
        }
        let Some(header) = rest.get(..5) else {
            break;
        };
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        if length == 0 || length > MAX_HELLO {
            return Progress::NotMatched;
        }
        let body = &rest[5..];
        let available = body.len().min(length);
        handshake.extend_from_slice(&body[..available]);
        if handshake.len() > MAX_HELLO {
            return Progress::NotMatched;
        }
        if available < length {
            break;
        }
        rest = &body[length..];
        if let decided @ (Progress::Found(_) | Progress::NotMatched) = client_hello(&handshake) {
            return decided;
        }
    }
    client_hello(&handshake)
}

/// A handshake stream that ended (or was interrupted) cannot ask for more.
fn settle(progress: Progress) -> Progress {
    match progress {
        Progress::NeedMore => Progress::NotMatched,
        decided => decided,
    }
}

/// Handshake-layer bytes starting at the ClientHello message header.
/// Shared by TCP records and the QUIC CRYPTO stream.
pub(super) fn client_hello(msg: &[u8]) -> Progress {
    let mut header = Cursor::new(msg);
    match header.u8() {
        None => return Progress::NeedMore,
        Some(CLIENT_HELLO) => (),
        Some(_) => return Progress::NotMatched,
    }
    let Some(length) = header.u24() else {
        return Progress::NeedMore;
    };
    if length > MAX_HELLO {
        return Progress::NotMatched;
    }
    let Some(body) = header.take(length) else {
        return Progress::NeedMore;
    };
    match server_name(body) {
        Some(host) => Progress::Found(Sniffed::new(Protocol::Tls, host)),
        None => Progress::NotMatched,
    }
}

fn server_name(body: &[u8]) -> Option<Hostname> {
    let mut hello = Cursor::new(body);
    hello.take(2 + 32)?; // legacy_version, random
    hello.vec8()?; // legacy_session_id
    hello.vec16()?; // cipher_suites
    hello.vec8()?; // legacy_compression_methods
    let mut extensions = Cursor::new(hello.vec16()?);
    let mut name = None;
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        match kind {
            // ECH: the visible SNI names the client-facing front, not the target.
            EXT_ENCRYPTED_CLIENT_HELLO => return None,
            EXT_SERVER_NAME => name = host_name(data),
            _ => (),
        }
    }
    name
}

fn host_name(data: &[u8]) -> Option<Hostname> {
    let mut list = Cursor::new(Cursor::new(data).vec16()?);
    while !list.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == 0 {
            return Hostname::parse(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::tests::{client_hello as hello, tls_records};
    use super::*;

    fn host(p: Progress) -> String {
        match p {
            Progress::Found(s) => s.host().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn extracts_sni_from_whole_and_fragmented_records() {
        let msg = hello(Some("Video.Example.com"), &[]);
        assert_eq!(host(records(&tls_records(&msg, 4096))), "video.example.com");
        let fragmented = tls_records(&msg, 17);
        assert_eq!(host(records(&fragmented)), "video.example.com");
        for cut in [1, 5, 9, fragmented.len() - 1] {
            assert_eq!(records(&fragmented[..cut]), Progress::NeedMore, "cut {cut}");
        }
    }

    #[test]
    fn real_rustls_client_hello_is_recognised() {
        let config = std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let name = rustls::pki_types::ServerName::try_from("api.example.net").unwrap();
        let mut conn = rustls::ClientConnection::new(config, name).unwrap();
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).unwrap();
        assert_eq!(host(records(&wire)), "api.example.net");
    }

    #[test]
    fn ech_missing_sni_and_ip_literals_yield_no_hint() {
        let ech = hello(
            Some("public.front.example"),
            &[(EXT_ENCRYPTED_CLIENT_HELLO, &[0, 1, 2])],
        );
        assert_eq!(records(&tls_records(&ech, 4096)), Progress::NotMatched);
        assert_eq!(client_hello(&hello(None, &[])), Progress::NotMatched);
        assert_eq!(
            client_hello(&hello(Some("192.0.2.1"), &[])),
            Progress::NotMatched
        );
    }

    #[test]
    fn rejects_other_records_and_oversized_lengths() {
        assert_eq!(
            records(&[23, 3, 3, 0, 5, 1, 2, 3, 4, 5]),
            Progress::NotMatched
        );
        assert_eq!(records(&[22, 2, 0]), Progress::NotMatched);
        assert_eq!(records(&[22, 3, 1, 0xff, 0xff]), Progress::NotMatched);
        assert_eq!(client_hello(&[2, 0, 0, 0]), Progress::NotMatched);
        assert_eq!(client_hello(&[1, 0xff, 0xff, 0xff]), Progress::NotMatched);
        // Truncated hello followed by application data cannot wait for more bytes.
        let msg = hello(Some("a.example"), &[]);
        let mut wire = tls_records(&msg[..20], 4096);
        wire.extend([23, 3, 3, 0, 1, 0]);
        assert_eq!(records(&wire), Progress::NotMatched);
    }
}
