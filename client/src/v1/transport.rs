pub(super) mod report;
use super::{Pair, WireGuard};
use std::{io::Read, time::Duration};
use url::Url;

pub const PROFILES: [&str; 6] = [
    "global-full",
    "global-proxyonly",
    "blacklist-full",
    "blacklist-proxyonly",
    "whitelist-full",
    "whitelist-proxyonly",
];

#[derive(Debug)]
pub(super) enum FetchError {
    Static(&'static str),
    Request(&'static str, String),
    Body(&'static str, String),
    Validation(super::projection::ProjectionError),
}
impl From<&'static str> for FetchError {
    fn from(s: &'static str) -> Self {
        Self::Static(s)
    }
}
impl FetchError {
    pub(super) fn brief(self) -> &'static str {
        match self {
            Self::Validation(e) => e.brief(),
            Self::Static(s) | Self::Request(s, _) | Self::Body(s, _) => s,
        }
    }
    pub(super) fn detail(self) -> String {
        match self {
            Self::Static(s) => s.into(),
            Self::Validation(e) => e.detail(),
            Self::Request(_, s) | Self::Body(_, s) => s,
        }
    }
}

fn retry_body_read<T>(
    mut fetch: impl FnMut() -> Result<T, FetchError>,
    mut wait: impl FnMut(Duration),
) -> Result<T, FetchError> {
    for attempt in 1..=3 {
        match fetch() {
            Err(FetchError::Body(_, _)) if attempt < 3 => wait(Duration::from_secs(attempt)),
            Err(FetchError::Body(reason, detail)) => {
                return Err(FetchError::Body(
                    reason,
                    format!("{detail}; all 3 download attempts failed"),
                ))
            }
            other => return other,
        }
    }
    unreachable!()
}

#[test]
fn retry_only_interrupted_downloads() {
    let mut calls = 0;
    let result = retry_body_read(
        || {
            calls += 1;
            if calls == 1 {
                Err(FetchError::Body("EOF", "partial".into()))
            } else {
                Ok("complete")
            }
        },
        |_| {},
    );
    assert_eq!(result.unwrap(), "complete");
    assert_eq!(calls, 2);
    let mut waits = Vec::new();
    let result = retry_body_read::<()>(
        || Err(FetchError::Body("timeout", "GET profiles".into())),
        |d| waits.push(d.as_secs()),
    );
    assert_eq!(waits, [1, 2]);
    assert!(result.unwrap_err().detail().contains("all 3"));
    assert!(retry_body_read::<()>(
        || Err("API access denied".into()),
        |_| panic!("retried permanent failure")
    )
    .is_err());
}

/// How one authenticated GET reaches the publisher. The default rides the OS
/// network stack; the refresh worker may swap in an uplink-bound transport.
pub(super) trait Transport: Send + Sync {
    fn route(&self) -> &'static str { "system" }
    fn get(&self, url: &Url, bearer: &str, limit: u64) -> Result<Vec<u8>, FetchError>;
}

/// System-routed HTTPS via ureq (rustls + webpki roots, no redirects).
struct SystemTransport(ureq::Agent);

impl SystemTransport {
    fn new(timeout: Duration) -> Self {
        Self(ureq::AgentBuilder::new().redirects(0).timeout(timeout).build())
    }
}

impl Transport for SystemTransport {
    fn get(&self, url: &Url, bearer: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
        let response = self
            .0
            .get(url.as_str())
            .set("Authorization", &format!("Bearer {bearer}"))
            .call()
            .map_err(report::system)?;
        if response.status() != 200 {
            return Err(report::http(response.status()));
        }
        let mut body = Vec::new();
        response
            .into_reader()
            .take(limit + 1)
            .read_to_end(&mut body)
            .map_err(|e| {
                let reason = match e.kind() {
                    std::io::ErrorKind::TimedOut => "API response read timed out",
                    std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe => {
                        "API response connection interrupted before EOF"
                    }
                    _ => "API response read failed",
                };
                FetchError::Body(
                    reason,
                    format!("HTTP 200, {} bytes received: {}", body.len(), report::io_reason(reason, &e)),
                )
            })?;
        if body.len() as u64 > limit {
            return Err("response too large".into());
        }
        Ok(body)
    }
}

pub struct Source {
    base: Url,
    key: String,
    transport: std::sync::Arc<dyn Transport>,
}
fn is_policy_dial_skew(err: &FetchError) -> bool {
    matches!(
        err,
        FetchError::Static("policy/dial node mismatch")
            | FetchError::Validation(super::projection::ProjectionError::Outbound {
                reason: "outbound tag absent from policy node list",
                ..
            })
    )
}

/// Raw policy + dial documents exactly as published, kept for the offline cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Documents {
    pub(super) policy: Vec<u8>,
    pub(super) dial: Vec<u8>,
}

impl Documents {
    /// Short content fingerprint used as the profile revision.
    pub fn revision(&self) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut h = Sha256::new();
        for part in [&self.policy, &self.dial] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        let mut out = String::with_capacity(12);
        for b in &h.finalize()[..6] {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
    pub fn pair(&self, device: &str, profile: &str) -> Result<Pair, String> {
        Pair::parse_detail(&self.policy, &self.dial, device, profile).map_err(|e| e.detail())
    }
}

impl Source {
    #[cfg(test)]
    pub(super) fn test_trust(&mut self, tls: std::sync::Arc<rustls::ClientConfig>) {
        self.transport = std::sync::Arc::new(SystemTransport(
            ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(Duration::from_secs(5))
                .tls_config(tls)
                .build(),
        ));
    }
    pub(super) fn canonical_base(base: &str) -> Result<Url, &'static str> {
        let mut base = Url::parse(base).map_err(|_| "invalid API URL")?;
        if base.scheme() != "https"
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err("HTTPS API base required");
        }
        let path = base.path().trim_end_matches('/');
        let path = if path.ends_with("/v1") {
            format!("{path}/")
        } else {
            format!("{path}/v1/")
        };
        base.set_path(&path);
        Ok(base)
    }
    pub fn new(base: &str, key: String) -> Result<Self, &'static str> {
        let base = Self::canonical_base(base)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid bearer token");
        }
        Ok(Self {
            base,
            key,
            transport: std::sync::Arc::new(SystemTransport::new(Duration::from_secs(60))),
        })
    }
    pub(super) fn publisher(&self) -> &str {
        self.base.as_str()
    }
    /// The same publisher and credential reached through another transport.
    pub(super) fn via(&self, transport: std::sync::Arc<dyn Transport>) -> Self {
        Self {
            base: self.base.clone(),
            key: self.key.clone(),
            transport,
        }
    }
    /// The same publisher over the same (system) transport.
    pub(super) fn duplicate(&self) -> Self {
        self.via(std::sync::Arc::clone(&self.transport))
    }
    fn get(&self, suffix: &str) -> Result<Vec<u8>, FetchError> {
        // All suffixes are constants or include a profile from PROFILES.
        // Do not include the deployment-specific base, header values or bodies.
        let url = self.base.join(suffix).map_err(|_| "invalid endpoint")?;
        let label = format!("GET /v1/{suffix} route={}", self.transport.route());
        let mut attempt = 0;
        retry_body_read(|| {
            attempt += 1;
            self.get_once(&url, &label, attempt)
        }, std::thread::sleep)
    }

    fn get_once(&self, url: &Url, label: &str, attempt: u8) -> Result<Vec<u8>, FetchError> {
        const LIMIT: u64 = 32 * 1024 * 1024;
        #[cfg(any(windows, test))]
        let started = std::time::Instant::now();
        #[cfg(any(windows, test))]
        super::diagnostics::event("DEBUG", "api", "request.begin", format!("{label} attempt={attempt}"));
        let result = self.transport.get(url, &self.key, LIMIT).map_err(|e| match e {
            FetchError::Request(s, detail) => FetchError::Request(s, format!("{label}: {detail}")),
            FetchError::Body(s, detail) => FetchError::Body(s, format!("{label}: {detail}")),
            FetchError::Static(s) => FetchError::Request(s, format!("{label}: {s}")),
            other => other,
        });
        #[cfg(any(windows, test))]
        {
            let timing = format!("attempt={attempt} elapsed_ms={}", started.elapsed().as_millis());
            let (level,event,detail) = match &result {
                Ok(bytes) => ("DEBUG","request.ok",format!("{label} HTTP 200 bytes={}",bytes.len())),
                Err(FetchError::Body(_,s)) if attempt < 3 =>
                    ("WARN","request.retry",format!("{s}; retry_in_s={attempt}")),
                Err(FetchError::Request(_,s) | FetchError::Body(_,s)) =>
                    ("WARN","request.failed",s.clone()),
                Err(_) => ("WARN","request.failed",label.to_owned()),
            };
            super::diagnostics::event(level,"api",event,format!("{timing} {detail}"));
        }
        #[cfg(not(any(windows, test)))]
        let _ = attempt;
        result
    }
    pub fn catalog(&self) -> Result<Catalog, &'static str> {
        Catalog::parse(&self.get("profiles").map_err(FetchError::brief)?)
    }
    pub fn catalog_detail(&self) -> Result<Catalog, String> {
        Ok(Catalog::parse(
            &self.get("profiles").map_err(FetchError::detail)?,
        )?)
    }
}
impl Catalog {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let catalog: Catalog =
            serde_json::from_slice(bytes).map_err(|_| "invalid profile directory")?;
        let unique: std::collections::BTreeSet<_> =
            catalog.profiles.iter().map(|p| p.key.as_str()).collect();
        if catalog.device_id.is_empty()
            || catalog.profiles.len() != PROFILES.len()
            || unique.iter().copied().ne(PROFILES
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>())
        {
            return Err("invalid profile directory");
        }
        Ok(catalog)
    }
}
impl Source {
    pub fn ready_pair_detail(&self, device: &str, profile: &str) -> Result<Pair, String> {
        self.catalog_detail()?.require_ready(device, profile)?;
        self.pair_detail(device, profile)
    }
    pub fn ready_pair(&self, device: &str, profile: &str) -> Result<Pair, &'static str> {
        self.catalog()?.require_ready(device, profile)?;
        self.pair(device, profile)
    }
    pub fn pair(&self, device: &str, profile: &str) -> Result<Pair, &'static str> {
        self.fetch_pair(device, profile).map_err(FetchError::brief)
    }
    pub fn pair_detail(&self, device: &str, profile: &str) -> Result<Pair, String> {
        self.fetch_pair(device, profile).map_err(FetchError::detail)
    }
    fn fetch_pair(&self, device: &str, profile: &str) -> Result<Pair, FetchError> {
        self.fetch_documents(device, profile).map(|(pair, _)| pair)
    }
    /// Fetches and validates one profile, returning the pair and its raw documents.
    fn fetch_documents(&self, device: &str, profile: &str) -> Result<(Pair, Documents), FetchError> {
        if !PROFILES.contains(&profile) {
            return Err("unknown profile".into());
        }
        let fetch = || {
            let docs = Documents {
                policy: self.get(&format!("profiles/policy/{profile}"))?,
                dial: self.get(&format!("profiles/sing-box/{profile}"))?,
            };
            let pair = Pair::parse_detail(&docs.policy, &docs.dial, device, profile).map_err(|e| match e {
                super::projection::ProjectionError::Other(s) => FetchError::Static(s),
                other => FetchError::Validation(other),
            })?;
            Ok((pair, docs))
        };
        match fetch() {
            Err(e) if is_policy_dial_skew(&e) => {
                #[cfg(any(windows, test))]
                super::diagnostics::event("WARN", "api", "profile.skew", "Policy and dial disagree; retrying both in 350 ms".into());
                std::thread::sleep(Duration::from_millis(350));
                fetch()
            }
            result => result,
        }
    }
    /// Ready check plus documents, with a human-readable error.
    pub fn ready_documents(&self, device: &str, profile: &str) -> Result<(Pair, Documents), String> {
        self.catalog_detail()?.require_ready(device, profile)?;
        self.fetch_documents(device, profile).map_err(FetchError::detail)
    }
    pub fn wireguard(&self) -> Result<WireGuard, &'static str> {
        WireGuard::parse(
            &self
                .get("profiles/sing-box/wireguard")
                .map_err(FetchError::brief)?,
        )
    }
    pub fn wireguard_detail(&self) -> Result<WireGuard, String> {
        Ok(WireGuard::parse(
            &self
                .get("profiles/sing-box/wireguard")
                .map_err(FetchError::detail)?,
        )?)
    }
}
#[derive(serde::Deserialize)]
pub struct Catalog {
    pub device_id: String,
    pub profiles: Vec<Entry>,
}
#[derive(serde::Deserialize)]
pub struct Entry {
    pub key: String,
    pub status: Status,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ready,
    Pending,
    NotConfigured,
}

impl Catalog {
    pub fn require_ready(&self, device: &str, profile: &str) -> Result<(), &'static str> {
        if self.device_id != device {
            return Err("API device mismatch");
        }
        if !self
            .profiles
            .iter()
            .any(|p| p.key == profile && matches!(p.status, Status::Ready))
        {
            return Err("API profile not ready");
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires actual fixture files and a loopback TLS fixture"]
fn publisher_https_ready_pair() {
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    };
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::Arc,
    };
    let fixtures = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let tls = std::path::PathBuf::from(std::env::var_os("V1_TEST_TLS").unwrap());
    let der = |file| std::fs::read(tls.join(file)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der("ca.der"))).unwrap();
    let client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(der("server.der"))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der("server-key.der"))),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let routes = [
        ("/v1/profiles", "directory"),
        ("/v1/profiles/sing-box/wireguard", "wireguard"),
        ("/v1/profiles", "directory"),
        ("/v1/profiles/policy/blacklist-full", "policy"),
        ("/v1/profiles/sing-box/blacklist-full", "dial"),
        ("/v1/profiles", "directory"),
    ];
    let server_thread = std::thread::spawn(move || {
        for (endpoint, name) in routes {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut tls =
                StreamOwned::new(ServerConnection::new(Arc::clone(&server)).unwrap(), tcp);
            let mut lines = Vec::new();
            {
                let mut input = BufReader::new(&mut tls);
                loop {
                    let mut line = String::new();
                    assert_ne!(input.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    lines.push(line.to_ascii_lowercase());
                }
            }
            assert_eq!(lines[0], format!("get {endpoint} http/1.1\r\n"));
            assert!(lines
                .iter()
                .any(|s| s == "authorization: bearer local-fixture\r\n"));
            let body = std::fs::read(fixtures.join(format!("{name}.json"))).unwrap();
            write!(
                tls,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            tls.write_all(&body).unwrap();
            tls.flush().unwrap();
        }
    });
    let mut source = Source::new(
        &format!("https://localhost:{}", address.port()),
        "local-fixture".into(),
    )
    .unwrap();
    source.test_trust(Arc::new(client));
    let preview = super::desktop::preview(&source).unwrap();
    assert_eq!(preview["device"], "device-1");
    assert_eq!(preview["wg"], true);
    assert!(preview.get("token").is_none());
    assert!(source.ready_pair("device-1", "blacklist-full").is_ok());
    assert_eq!(
        source.ready_pair("wrong", "blacklist-full").err(),
        Some("API device mismatch")
    );
    server_thread.join().unwrap();
}

#[cfg(test)]
#[test]
fn policy_dial_skew_retries_both_missing_and_extra_node_tags() {
    assert!(is_policy_dial_skew(&FetchError::Static("policy/dial node mismatch")));
    assert!(is_policy_dial_skew(&FetchError::Validation(
        super::projection::ProjectionError::Outbound {
            index: 4,
            kind: "shadowsocks",
            reason: "outbound tag absent from policy node list",
        }
    )));
    assert!(!is_policy_dial_skew(&FetchError::Validation(
        super::projection::ProjectionError::Outbound {
            index: 4,
            kind: "unrecognized",
            reason: "unsupported dial outbound type",
        }
    )));
}
