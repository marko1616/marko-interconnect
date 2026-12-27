//! The only accepted error evidence is a typed library error, OS code or HTTP
//! status. Never format a request, arbitrary source chain, response or raw URL.
use super::FetchError;
use std::{error::Error, io};

pub(in crate::v1) fn tls(e: &rustls::Error) -> &'static str {
    use rustls::{CertificateError as Cert, Error as Tls};
    match e {
        Tls::InvalidCertificate(c) => match c {
            Cert::Expired => "TLS certificate expired; check the clock and renew/reload the server certificate chain",
            Cert::NotValidYet => "TLS certificate not yet valid; check the clock and server certificate dates",
            Cert::NotValidForName => "TLS certificate hostname mismatch; check the configured host and reverse proxy",
            Cert::UnknownIssuer => "TLS certificate issuer not trusted; check the served chain and trusted roots",
            Cert::Revoked => "TLS certificate revoked; replace the certificate",
            Cert::BadSignature => "TLS certificate signature invalid",
            Cert::InvalidPurpose => "TLS certificate not valid for this purpose",
            _ => "TLS certificate validation failed; inspect the server chain",
        },
        Tls::NoCertificatesPresented => "TLS peer did not present a certificate",
        Tls::AlertReceived(_) => "TLS alert from peer; check the server TLS configuration",
        Tls::PeerIncompatible(_) => "TLS version or cipher mismatch",
        Tls::InvalidMessage(_) => "Invalid TLS message; check the HTTPS port",
        _ => "TLS protocol error",
    }
}

pub(in crate::v1) fn io_reason(stage: &'static str, e: &io::Error) -> String {
    if let Some(t) = e.get_ref().and_then(|s| s.downcast_ref::<rustls::Error>()) {
        return tls(t).into();
    }
    let hint = match e.kind() {
        io::ErrorKind::TimedOut => "timeout; check reachability and server latency",
        io::ErrorKind::ConnectionRefused => "connection refused; check the listener and port",
        io::ErrorKind::ConnectionReset => "connection reset by peer or intermediary",
        io::ErrorKind::ConnectionAborted => "connection aborted",
        io::ErrorKind::UnexpectedEof => "unexpected EOF; peer closed early",
        io::ErrorKind::PermissionDenied => "permission denied; check local policy",
        io::ErrorKind::AddrInUse => "address in use; check conflicting listeners",
        io::ErrorKind::AddrNotAvailable => "address unavailable; check the selected adapter",
        io::ErrorKind::NetworkUnreachable => "network unreachable; check routing",
        io::ErrorKind::HostUnreachable => "host unreachable; check routing",
        io::ErrorKind::InvalidData => "invalid data",
        io::ErrorKind::NotFound => "not found; check the portable files",
        io::ErrorKind::BrokenPipe => "broken pipe; the peer closed the stream",
        _ => "I/O failed",
    };
    let code = e
        .raw_os_error()
        .map(|n| format!(" os_code={n}"))
        .unwrap_or_default();
    format!("{stage}: {hint} (kind={:?}{code})", e.kind())
}

pub(in crate::v1) fn http(status: u16) -> FetchError {
    let brief = if matches!(status, 401 | 403) {
        "API access denied"
    } else {
        "unexpected API status"
    };
    let reason = match status {
        300..=399 => "redirect refused; check the HTTPS base URL",
        401 => "authentication rejected; check the device credential",
        403 => "access forbidden; check device permissions and proxy policy",
        404 => "endpoint not found; check the API base path and reverse proxy",
        429 => "rate limited; retry later",
        502 | 504 => "gateway failure; check the reverse proxy and upstream",
        503 => "service unavailable; check publisher readiness",
        500..=599 => "server failure; check publisher logs",
        _ => "expected HTTP 200",
    };
    FetchError::Request(brief, format!("HTTP {status}: {reason}"))
}

pub(super) fn system(error: ureq::Error) -> FetchError {
    use ureq::ErrorKind as Kind;
    let e = match error {
        ureq::Error::Status(code, _) => return http(code),
        ureq::Error::Transport(e) => e,
    };
    let stage = match e.kind() {
        Kind::Dns => "DNS resolution failed; check the system resolver",
        Kind::ConnectionFailed if e.message() == Some("tls connection init failed") => {
            "TLS handshake"
        }
        Kind::ConnectionFailed => "TCP connect",
        Kind::BadStatus | Kind::BadHeader => "invalid HTTP response",
        Kind::TooManyRedirects => "HTTP redirect refused",
        Kind::ProxyConnect | Kind::ProxyUnauthorized | Kind::InvalidProxyUrl => "proxy connection",
        Kind::Io => "HTTPS request",
        _ => "API transport",
    };
    let detail = if let Some(io) = e.source().and_then(|s| s.downcast_ref::<io::Error>()) {
        io_reason(stage, io)
    } else if let Some(t) = e.source().and_then(|s| s.downcast_ref::<rustls::Error>()) {
        tls(t).into()
    } else {
        format!("{stage} (kind={:?})", e.kind())
    };
    FetchError::Request("API request failed", detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_tls_and_system_causes_never_dump_arbitrary_errors() {
        use rustls::CertificateError::*;
        for (cert, reason) in [
            (Expired, "expired"),
            (NotValidYet, "not yet valid"),
            (UnknownIssuer, "not trusted"),
            (NotValidForName, "mismatch"),
            (Revoked, "revoked"),
        ] {
            let error = io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(cert),
            );
            assert!(io_reason("request", &error).contains(reason));
        }
        let e = io::Error::new(io::ErrorKind::TimedOut, "Bearer SECRET\nforged entry");
        let msg = io_reason("read", &e);
        assert!(msg.contains("timeout") && !msg.contains("SECRET") && !msg.contains('\n'));
        assert!(
            io_reason("connect", &io::Error::from_raw_os_error(10061)).contains("os_code=10061")
        );
        for code in [301, 401, 403, 404, 429, 500, 502, 503, 504] {
            assert!(
                matches!(http(code), FetchError::Request(_,s) if s.contains(&format!("HTTP {code}")))
            );
        }
    }
}
