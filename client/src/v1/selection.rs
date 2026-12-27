//! A single publication point per Forward run, including across core replacements.
//! The selector IPC exposes only the view and selection commands, never the dialer.
use super::{Dial, Member, Pair, Policy};
use serde::Deserialize;
use std::{
    io,
    sync::{Arc, RwLock},
};

struct Active {
    udp_epoch: Arc<()>,
    policy: Policy,
    dial: Arc<Dial>,
}

pub(super) struct Selection(RwLock<Active>);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    View {},
    Select { group: String, member: Member },
}

impl Active {
    fn checked(pair: Pair, dial: Arc<Dial>) -> Result<Self, &'static str> {
        if !dial.matches(&pair) {
            return Err("dial changed; restart required");
        }
        let mut policy = pair.into_policy();
        policy.rotate_dns_epoch();
        Ok(Self {
            udp_epoch: Arc::new(()),
            policy,
            dial,
        })
    }
}

impl Selection {
    pub(super) fn new(pair: Pair, dial: Arc<Dial>) -> Result<Self, &'static str> {
        Ok(Self(RwLock::new(Active::checked(pair, dial)?)))
    }

    pub(super) fn udp_epoch(&self) -> io::Result<super::udp::Epoch> {
        let active = self.0.read().map_err(|_| io::ErrorKind::Other)?;
        Ok(super::udp::Epoch {
            policy: active.udp_epoch.clone(),
            lease: active
                .dial
                .wg_check
                .as_ref()
                .map(|wg| wg.network.wg_epoch()),
        })
    }

    pub(super) fn inspect<T>(&self, decide: impl FnOnce(&Policy) -> T) -> io::Result<T> {
        let active = self.0.read().map_err(|_| io::ErrorKind::Other)?;
        Ok(decide(&active.policy))
    }

    // Snapshot both resources under one read guard. Release before DNS or socket I/O.
    pub(super) fn acquire(&self) -> io::Result<(Policy, Arc<Dial>)> {
        let active = self.0.read().map_err(|_| io::ErrorKind::Other)?;
        Ok((active.policy.clone(), Arc::clone(&active.dial)))
    }

    // Administrative requests need only the live dialer, not a policy copy.
    pub(super) fn dial(&self) -> Result<Arc<Dial>, &'static str> {
        let active = self.0.read().map_err(|_| "selector unavailable")?;
        Ok(Arc::clone(&active.dial))
    }

    pub(super) fn replace(&self, pair: Pair, dial: Arc<Dial>) -> Result<(), &'static str> {
        let mut next = Active::checked(pair, dial)?;
        let mut active = self.0.write().map_err(|_| "selector unavailable")?;
        next.policy.retain_selection(&active.policy);
        *active = next;
        drop(active);
        super::udp::wake_all();
        Ok(())
    }

    pub(super) fn refresh(&self, pair: Pair) -> Result<(), &'static str> {
        let mut active = self.0.write().map_err(|_| "selector unavailable")?;
        let mut next = Active::checked(pair, Arc::clone(&active.dial))?;
        next.policy.retain_selection(&active.policy);
        *active = next;
        drop(active);
        super::udp::wake_all();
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
                // Reserve room for the portable broker envelope in the 1 MiB pipe.
                if bytes.len() > 1024 * 1024 - 4096 {
                    return Err("selector view too large");
                }
                Ok(bytes)
            }
            Request::Select { group, member } => {
                let mut active = self.0.write().map_err(|_| "selector unavailable")?;
                active.policy.select(&group, member)?;
                active.udp_epoch = Arc::new(());
                drop(active);
                super::udp::wake_all();
                Ok(b"ok".to_vec())
            }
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
    let dial = Arc::new(pair.prepare_dial(1.try_into().unwrap()).unwrap());
    let selector = Selection::new(pair, dial).unwrap();
    let view = || {
        let bytes = selector.dispatch(br#"{"op":"view"}"#).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 2);
        v
    };
    let before = view();
    assert_eq!(before["groups"]["proxy"]["referenced"], true);
    assert_eq!(before["groups"]["country-SGP"]["referenced"], true);
    assert_eq!(before["groups"]["flat"]["referenced"], false);
    assert_eq!(before["groups"]["nested"]["referenced"], false);
    assert_eq!(before["groups"]["spare"]["referenced"], false);
    let member = &before["groups"]["spare"]["members"][1];
    let id = member["node"].as_str().unwrap();
    assert!(before["names"][id].is_string());
    let decide = || {
        selector
            .inspect(|p| p.decide(Default::default(), false))
            .unwrap()
    };
    let original = decide();
    let request = serde_json::json!({"op":"select","group":"spare","member":member});
    selector
        .dispatch(&serde_json::to_vec(&request).unwrap())
        .unwrap();
    assert_eq!(view()["groups"]["spare"]["selected"], *member);
    assert_eq!(decide(), original);
    assert!(selector
        .dispatch(br#"{"op":"select","group":"proxy","member":{"group":"spare"}}"#)
        .is_err());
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
    selector.refresh(active).unwrap();
    assert_eq!(view()["groups"]["spare"]["selected"], *member);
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
    let mut changed: serde_json::Value = serde_json::from_slice(&read("dial")).unwrap();
    changed["outbounds"][1]["server_port"] = serde_json::json!(12346);
    let other = Pair::parse(
        &read("policy"),
        &serde_json::to_vec(&changed).unwrap(),
        &catalog.device_id,
        "blacklist-full",
    )
    .unwrap();
    let current = selector.dial().unwrap();
    assert!(current.matches(&candidate));
    assert!(!current.matches(&other));
    assert!(selector.refresh(other).is_err());
    assert_eq!(
        view()["groups"]["proxy"]["selected"]["group"],
        "country-SGP"
    );

    // A preview-only reference cannot authorize any dial, even indirectly.
    use serde_json::{json, Value};
    let policy: Value = serde_json::from_slice(&read("policy")).unwrap();
    let parse = |p: &Value, d: &[u8]| {
        Pair::parse(
            &serde_json::to_vec(p).unwrap(),
            d,
            &catalog.device_id,
            "blacklist-full",
        )
    };
    for action in [member.clone(), json!({"group":"spare"})] {
        let mut bad = policy.clone();
        bad["final"] = action.clone();
        assert!(parse(&bad, &read("dial")).is_err());
        let mut bad = policy.clone();
        bad["groups"]["proxy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(action);
        assert!(parse(&bad, &read("dial")).is_err());
    }
    let mut bad = policy.clone();
    bad["preselection"]["groups"]["proxy"] = policy["groups"]["proxy"].clone();
    assert!(parse(&bad, &read("dial")).is_err());
    let mut bad = policy.clone();
    bad["preselection"]["groups"]["spare"]["members"]
        .as_array_mut()
        .unwrap()
        .push(json!({"group":"nested"}));
    assert!(parse(&bad, &read("dial")).is_err());

    // A subsequent publication promotes the group with matching dial authority.
    let mut next = policy.clone();
    next["groups"]["spare"] = next["preselection"]["groups"]
        .as_object_mut()
        .unwrap()
        .remove("spare")
        .unwrap();
    next["final"] = json!({"group":"spare"});
    let mut dial: Value = serde_json::from_slice(&read("dial")).unwrap();
    for (n, metadata) in next["preselection"]["nodes"].take().as_object().unwrap() {
        next["nodes"][n] = metadata.clone();
        dial["outbounds"].as_array_mut().unwrap().push(
            json!({"type":"socks","tag":n,"server":"127.0.0.1","server_port":10009,"version":"5","domain_resolver":"bootstrap"}));
    }
    next["preselection"]["nodes"] = json!({});
    assert!(parse(&next, &read("dial")).is_err());
    let promoted = parse(&next, &serde_json::to_vec(&dial).unwrap()).unwrap();
    let dial = Arc::new(promoted.prepare_dial(2.try_into().unwrap()).unwrap());
    selector.replace(promoted, dial).unwrap();
    assert_eq!(view()["groups"]["spare"]["referenced"], true);
    assert_eq!(view()["groups"]["spare"]["selected"], *member);
    assert!(matches!(decide(), super::Decision::Route {route:super::Route::Node(n),..} if n == id));
}
