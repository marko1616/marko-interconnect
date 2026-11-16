use super::super::types::LIMIT;
use super::super::*;
use serde_json::Value;
use std::{io::Read, time::Duration};

impl sealed::Source for HttpSource<'_> {}
impl<'a> HttpSource<'a> {
    pub fn new(settings: &'a Settings) -> Result<Self> {
        Ok(Self {
            settings,
            credential: Credential::load(settings)?,
        })
    }
    pub fn endpoint(&self, route: &str) -> String {
        format!(
            "{}/api/{}",
            self.settings.server().trim_end_matches('/'),
            route
        )
    }
    fn get_json(&self, url: &str) -> Result<Value> {
        // No redirects, no environment proxy inheritance and no URL-embedded token.
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(30))
            .build();
        let response = agent
            .get(url)
            .set(
                "Authorization",
                &format!("Bearer {}", self.credential.token),
            )
            .call()
            .map_err(|e| match e {
                ureq::Error::Status(401 | 403, _) => ClientError::AuthenticationRevoked,
                ureq::Error::Status(code, _) => ClientError::HttpStatus(code),
                _ => "transport_failed".into(),
            })?;
        if response.status() != 200 {
            return Err("unexpected_http_status".into());
        }
        let mut data = Vec::new();
        response
            .into_reader()
            .take(LIMIT + 1)
            .read_to_end(&mut data)
            .map_err(|_| "response_read_failed")?;
        if data.len() as u64 > LIMIT {
            return Err("response_too_large".into());
        }
        serde_json::from_slice(&data).map_err(|_| "invalid_response_json".into())
    }

    pub fn explain(&self, identity: &[(String, String)]) -> Result<Value> {
        if identity.is_empty() {
            return Err("application_identity_required".into());
        }
        let mut url =
            url::Url::parse(&self.endpoint("policy/resolve")).map_err(|_| "invalid_server")?;
        for (name, value) in identity {
            if !["package_name", "process_name", "process_path"].contains(&name.as_str()) {
                return Err("invalid_application_identity".into());
            }
            url.query_pairs_mut().append_pair(name, value);
        }
        self.get_json(url.as_str())
    }
}
impl BundleSource for HttpSource<'_> {
    fn fetch(&self) -> Result<Bundle<Received>> {
        let value = self.get_json(&self.endpoint("client-bundle"))?;
        let document = serde_json::from_value(value).map_err(|_| "invalid_bundle")?;
        Ok(Bundle::from_document(document))
    }
}
