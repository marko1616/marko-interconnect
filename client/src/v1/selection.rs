//! In-process selector boundary. No credentials, service actions, or WG access.
use super::{Member, Policy};
use serde::Deserialize;
use std::{io, sync::RwLock};

pub(super) struct Selection(RwLock<Policy>);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Select { group: String, member: Member },
}

impl Selection {
    pub(super) fn new(policy: Policy) -> Self {
        Self(RwLock::new(policy))
    }

    pub(super) fn inspect<T>(&self, decide: impl FnOnce(&Policy) -> T) -> io::Result<T> {
        let policy = self.0.read().map_err(|_| io::ErrorKind::Other)?;
        Ok(decide(&policy))
    }

    // Transport must authenticate the peer before dispatching. This is not an IPC endpoint.
    #[allow(dead_code)]
    pub(super) fn dispatch(&self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() > 4096 {
            return Err("selector request too large");
        }
        match serde_json::from_slice(bytes).map_err(|_| "invalid selector request")? {
            Request::Select { group, member } => self
                .0
                .write()
                .map_err(|_| "selector unavailable")?
                .select(&group, member),
        }
    }
}
