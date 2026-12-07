//! In-process selector boundary. No credentials, service actions, or WG access.
use super::{Member, Policy};
use serde::Deserialize;
use std::{io, sync::RwLock};

pub(super) struct Selection(RwLock<Policy>);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    View {},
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

    #[cfg(any(windows, test))]
    pub(super) fn replacement(&self, candidate: super::Pair) -> Result<Self, &'static str> {
        let active = self.0.read().map_err(|_| "selector unavailable")?;
        let mut policy = candidate.into_policy();
        policy.retain_selection(&active);
        Ok(Self::new(policy))
    }
    pub(super) fn refresh(
        &self,
        expected: [u8; 32],
        candidate: super::Pair,
    ) -> Result<(), &'static str> {
        if candidate.dial_identity() != expected {
            return Err("dial changed; restart required");
        }
        let mut active = self.0.write().map_err(|_| "selector unavailable")?;
        let mut policy = candidate.into_policy();
        policy.retain_selection(&active);
        *active = policy;
        Ok(())
    }

    // Transport must authenticate the peer before dispatching. This is not an IPC endpoint.
    pub(super) fn dispatch(&self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        if bytes.len() > 4096 {
            return Err("selector request too large");
        }
        match serde_json::from_slice(bytes).map_err(|_| "invalid selector request")? {
            Request::View {} => {
                let view = self
                    .inspect(Policy::selector_view)
                    .map_err(|_| "selector unavailable")?;
                let bytes = serde_json::to_vec(&view).map_err(|_| "selector view unavailable")?;
                if bytes.len() > 65536 {
                    return Err("selector view too large");
                }
                Ok(bytes)
            }
            Request::Select { group, member } => self
                .0
                .write()
                .map_err(|_| "selector unavailable")?
                .select(&group, member)
                .map(|_| b"ok".to_vec()),
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires V1_PUBLISHER_FIXTURES"]
fn publisher_gui_protocol_round_trip() {
    use super::{Catalog, Pair};
    let root = std::path::PathBuf::from(std::env::var_os("V1_PUBLISHER_FIXTURES").unwrap());
    let read = |name: &str| std::fs::read(root.join(format!("{name}.json"))).unwrap();
    let catalog = Catalog::parse(&read("directory")).unwrap();
    let pair = Pair::parse(
        &read("policy"),
        &read("dial"),
        &catalog.device_id,
        "blacklist-full",
    )
    .unwrap();
    let selector = Selection::new(pair.into_policy());
    let view = || {
        let bytes = selector.dispatch(br#"{"op":"view"}"#).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 2);
        v
    };
    let before = view();
    assert_eq!(
        before["groups"]["proxy"]["selected"]["group"],
        "hk-residential"
    );
    assert!(before["names"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| v == "香港-家宽"));
    assert_eq!(
        selector
            .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"country-SGP"}}"#)
            .unwrap(),
        b"ok"
    );
    assert!(selector
        .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"wireguard"}}"#)
        .is_err());
    assert!(selector.dispatch(br#"{"op":"stop_wireguard"}"#).is_err());
    let after = view();
    assert_eq!(after["groups"]["proxy"]["selected"]["group"], "country-SGP");
    assert!(after["names"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| v == "新加坡-住宅"));
    let active = Pair::parse(
        &read("policy"),
        &read("dial"),
        &catalog.device_id,
        "blacklist-full",
    )
    .unwrap();
    let expected = active.dial_identity();
    selector.refresh(expected, active).unwrap();
    assert_eq!(
        view()["groups"]["proxy"]["selected"]["group"],
        "country-SGP"
    );
    let candidate = Pair::parse(
        &read("policy"),
        &read("dial"),
        &catalog.device_id,
        "blacklist-full",
    )
    .unwrap();
    assert!(selector.refresh([0; 32], candidate).is_err());
    assert_eq!(
        view()["groups"]["proxy"]["selected"]["group"],
        "country-SGP"
    );
}
