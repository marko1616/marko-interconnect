use super::super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::marker::PhantomData;

impl sealed::Algorithm for CanonicalJsonSha256 {}
impl BundleVerification for CanonicalJsonSha256 {
    type Canonical = CanonicalBundle;
    fn check_contract(
        input: Bundle<Received>,
        settings: &Settings,
    ) -> Result<Bundle<ContractChecked>> {
        let b = &input.document;
        let platform = if cfg!(windows) { "windows" } else { "linux" };
        if b.version != 1
            || b.device_id != settings.device_id()
            || b.policy["version"] != 1
            || b.policy["platform"] != platform
            || b.policy["enforcement_scope"] != "sing-box-routing"
            || b.policy["host_kill_switch"] != false
            || !b.profile.is_object()
            || !b.policy["application_rules"].is_array()
        {
            return Err("bundle_contract_mismatch".into());
        }
        Ok(Bundle {
            document: input.document,
            state: PhantomData,
        })
    }
    fn canonicalize(input: Bundle<ContractChecked>) -> Result<CanonicalBundle> {
        let bytes = serde_json::to_vec(
            &json!({"profile": input.document.profile, "policy": input.document.policy}),
        )
        .map_err(|_| "bundle_encoding_failed")?;
        Ok(CanonicalBundle {
            bundle: input,
            bytes,
        })
    }
    fn verify_digest(input: CanonicalBundle) -> Result<Bundle<Verified>> {
        if input.bundle.document.revision != format!("{:x}", Sha256::digest(&input.bytes)) {
            return Err("bundle_revision_mismatch".into());
        }
        Ok(Bundle {
            document: input.bundle.document,
            state: PhantomData,
        })
    }
}
impl Bundle<Received> {
    pub fn from_document(document: BundleDocument) -> Self {
        Self {
            document,
            state: PhantomData,
        }
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self::from_document(
            serde_json::from_slice(bytes).map_err(|_| "invalid_bundle")?,
        ))
    }
    pub fn verify(self, settings: &Settings) -> Result<Bundle<Verified>> {
        let checked = CanonicalJsonSha256::check_contract(self, settings)?;
        let canonical = CanonicalJsonSha256::canonicalize(checked)?;
        CanonicalJsonSha256::verify_digest(canonical)
    }
}
impl<S> Bundle<S> {
    pub fn revision(&self) -> &str {
        &self.document.revision
    }
    pub fn device_id(&self) -> &str {
        &self.document.device_id
    }
}
