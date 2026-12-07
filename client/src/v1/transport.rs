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

pub struct Source {
    base: Url,
    key: String,
    http: ureq::Agent,
}
impl Source {
    pub fn new(base: &str, key: String) -> Result<Self, &'static str> {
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
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid bearer token");
        }
        let path = base.path().trim_end_matches('/');
        let path = if path.ends_with("/v1") {
            format!("{path}/")
        } else {
            format!("{path}/v1/")
        };
        base.set_path(&path);
        Ok(Self {
            base,
            key,
            http: ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(Duration::from_secs(30))
                .build(),
        })
    }
    fn get(&self, suffix: &str) -> Result<Vec<u8>, &'static str> {
        const LIMIT: u64 = 32 * 1024 * 1024;
        let url = self.base.join(suffix).map_err(|_| "invalid endpoint")?;
        let response = self
            .http
            .get(url.as_str())
            .set("Authorization", &format!("Bearer {}", self.key))
            .call()
            .map_err(|e| match e {
                ureq::Error::Status(401 | 403, _) => "API access denied",
                _ => "API request failed",
            })?;
        if response.status() != 200 {
            return Err("unexpected API status");
        }
        let mut body = Vec::new();
        response
            .into_reader()
            .take(LIMIT + 1)
            .read_to_end(&mut body)
            .map_err(|_| "response read failed")?;
        if body.len() as u64 > LIMIT {
            return Err("response too large");
        }
        Ok(body)
    }
    pub fn catalog(&self) -> Result<Catalog, &'static str> {
        Catalog::parse(&self.get("profiles")?)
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
    pub fn ready_pair(&self, device: &str, profile: &str) -> Result<Pair, &'static str> {
        self.catalog()?.require_ready(device, profile)?;
        self.pair(device, profile)
    }
    pub fn pair(&self, device: &str, profile: &str) -> Result<Pair, &'static str> {
        if !PROFILES.contains(&profile) {
            return Err("unknown profile");
        }
        let fetch = || {
            Pair::parse(
                &self.get(&format!("profiles/policy/{profile}"))?,
                &self.get(&format!("profiles/sing-box/{profile}"))?,
                device,
                profile,
            )
        };
        match fetch() {
            Err("policy/dial node mismatch") => {
                std::thread::sleep(Duration::from_millis(350));
                fetch()
            }
            result => result,
        }
    }
    pub fn wireguard(&self) -> Result<WireGuard, &'static str> {
        WireGuard::parse(&self.get("profiles/sing-box/wireguard")?)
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
