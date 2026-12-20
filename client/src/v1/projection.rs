use super::Policy;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    num::NonZeroU16,
};

const NODE_TYPES: &[&str] = &[
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "socks",
    "http",
    "anytls",
    "ssh",
    "naive",
];

#[derive(Clone)]
pub(super) struct WgCheck {
    pub(super) owns: std::sync::Arc<dyn Fn(&Policy) -> bool + Send + Sync>,
    #[cfg(any(windows, test))]
    pub(super) network: std::sync::Arc<super::network::Network>,
}
#[derive(Clone)]
pub struct Pair {
    pub(super) wg_check: Option<WgCheck>,
    policy: Policy,
    projection: Value,
    egress: Option<String>,
    egress_families: Option<super::egress::UplinkFamilies>,
}
pub struct Dial {
    // Bound at preparation, never reconstructed from the latest supervisor state.
    #[cfg(any(windows, test))]
    endpoint: std::net::SocketAddr,
    #[cfg(any(windows, test))]
    identity: [u8; 32],
    pub(super) wg_check: Option<WgCheck>,
    config: Value,
    users: BTreeMap<String, (String, String)>,
}

#[derive(Debug)]
pub(super) enum ProjectionError {
    Other(&'static str),
    Outbound { index: usize, kind: &'static str, reason: &'static str },
}
impl From<&'static str> for ProjectionError {
    fn from(reason: &'static str) -> Self { Self::Other(reason) }
}
impl ProjectionError {
    pub(super) fn brief(&self) -> &'static str {
        match self { Self::Other(s) => s, Self::Outbound { reason, .. } => reason }
    }
    pub(super) fn detail(&self) -> String {
        match self {
            Self::Other(s) => s.to_string(),
            Self::Outbound { index, kind, reason } => format!("outbound #{index} (type: {kind}): {reason}"),
        }
    }
}

fn check_outbound<'a>(index: usize, value: &'a Value, expected: &BTreeSet<&str>, tags: &mut BTreeSet<&'a str>) -> Result<(), ProjectionError> {
    let raw = value["type"].as_str();
    // Report only recognized protocol names, never arbitrary JSON strings or tags.
    let kind = raw.and_then(|k| NODE_TYPES.iter().copied().chain(["direct","selector","urltest","block","dns"]).find(|n| *n == k)).unwrap_or("unrecognized");
    let err = |reason| ProjectionError::Outbound { index, kind, reason };
    let tag = value["tag"].as_str().ok_or_else(|| err("missing or non-string outbound tag"))?;
    let ty = raw.ok_or_else(|| err("missing or non-string outbound type"))?;
    if !(ty == "direct" && tag == "direct") {
        if !NODE_TYPES.contains(&ty) { return Err(err("unsupported dial outbound type")); }
        if !expected.contains(tag) { return Err(err("outbound tag absent from policy node list")); }
    }
    if !tags.insert(tag) { return Err(err("duplicate dial outbound tag")); }
    Ok(())
}

#[test]
fn outbound_failures_are_distinct_and_redacted() {
    let expected = BTreeSet::from(["private-tag"]);
    let mut tags = BTreeSet::new();
    let node = json!({"tag":"private-tag","type":"http"});
    check_outbound(1,&node,&expected,&mut tags).unwrap();
    for (v, expected_reason) in [
        (node.clone(),"duplicate dial outbound tag"),
        (json!({"tag":"private-other","type":"http"}),"outbound tag absent from policy node list"),
        (json!({"tag":"private-tag","type":"private-value"}),"unsupported dial outbound type"),
    ] {
        let mut prior = tags.clone();
        let e=check_outbound(2,&v,&expected,&mut prior).unwrap_err();
        assert_eq!(e.brief(),expected_reason);
        assert!(e.detail().contains("outbound #2"));
        assert!(!e.detail().contains("private"));
    }
}
impl Pair {
    pub fn parse(
        policy: &[u8],
        dial: &[u8],
        device: &str,
        profile: &str,
    ) -> Result<Self, &'static str> {
        Self::parse_detail(policy,dial,device,profile).map_err(|e| e.brief())
    }
    pub(super) fn parse_detail(policy: &[u8], dial: &[u8], device: &str, profile: &str) -> Result<Self, ProjectionError> {
        let policy = Policy::parse(policy, device, profile)?;
        let projection: Value =
            serde_json::from_slice(dial).map_err(|_| "invalid dial projection")?;
        whitelist(
            &projection,
            &["format_version", "dns", "outbounds", "endpoints"],
        )?;
        if projection["format_version"].as_u64() != Some(1) {
            return Err("invalid dial version".into());
        }
        let mut tags = BTreeSet::new();
        let expected: BTreeSet<_> = policy.names().map(|(id, _)| id).collect();
        for (index,outbound) in array(&projection["outbounds"])?.iter().enumerate() {
            check_outbound(index+1,outbound,&expected,&mut tags)?;
        }
        if let Some(endpoints) = projection.get("endpoints") {
            for endpoint in array(endpoints)? {
                let (tag, kind) = identity(endpoint)?;
                if kind != "wireguard"
                    || endpoint["system"] == true
                    || !expected.contains(tag)
                    || !tags.insert(tag)
                {
                    return Err("invalid dial endpoint".into());
                }
            }
        }
        if !tags.remove("direct") || tags != expected {
            return Err("policy/dial node mismatch".into());
        }
        Ok(Self {
            policy,
            projection,
            wg_check: None,
            egress: None,
            egress_families: None,
        })
    }
    #[cfg(any(windows, test))]
    pub(super) fn into_policy(self) -> Policy {
        self.policy
    }
    pub(super) fn with_egress(mut self, name: &str) -> Result<Self, &'static str> {
        super::egress::bind_config(&mut self.projection, name)?;
        self.egress = Some(name.to_owned());
        Ok(self)
    }
    pub(super) fn with_egress_families(
        self,
        name: &str,
        families: super::egress::UplinkFamilies,
    ) -> Result<Self, &'static str> {
        let mut pair = self.with_egress(name)?;
        pair.egress_families = Some(families);
        Ok(pair)
    }
    pub(super) fn egress_name(&self) -> Option<&str> {
        self.egress.as_deref()
    }
    pub(super) fn egress_families(&self) -> Option<super::egress::UplinkFamilies> {
        self.egress_families
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn policy_mut(&mut self) -> &mut Policy {
        &mut self.policy
    }
    #[cfg(any(windows, test))]
    pub(super) fn dial_identity(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.projection.to_string().as_bytes());
        if let Some(check) = &self.wg_check {
            hash.update(check.network.name());
            for prefix in self.policy.private_prefixes() {
                hash.update([0]);
                hash.update(prefix);
            }
        }
        hash.finalize().into()
    }
    pub fn same_dial(&self, other: &Self) -> bool {
        #[cfg(any(windows, test))]
        if self.wg_check.is_some() || other.wg_check.is_some() {
            return self.dial_identity() == other.dial_identity();
        }
        self.projection == other.projection
    }
    pub fn prepare_dial(&self, port: NonZeroU16) -> Result<Dial, &'static str> {
        let mut users = BTreeMap::new();
        let mut wire_users = Vec::new();
        let mut rules = Vec::new();
        for (id, _) in self.policy.names() {
            let user = random_token()?;
            let password = random_token()?;
            rules.push(json!({"auth_user":[user],"action":"route","outbound":id}));
            wire_users.push(json!({"username":user,"password":password}));
            users.insert(id.to_owned(), (user, password));
        }
        if self.egress.is_some() {
            let user = random_token()?;
            let password = random_token()?;
            rules.insert(
                0,
                json!({"auth_user":[user],"action":"route","outbound":"direct"}),
            );
            wire_users.push(json!({"username":user,"password":password}));
            users.insert("direct".to_owned(), (user, password));
        }
        if wire_users.is_empty() {
            return Err("dial has no authenticated nodes");
        }
        let mut config = self.projection.clone();
        #[cfg(any(windows, test))]
        if let Some(check) = self
            .wg_check
            .as_ref()
            .filter(|_| !self.policy.private_prefixes().is_empty())
        {
            let prefixes = self.policy.private_prefixes();
            let user = random_token()?;
            let password = random_token()?;
            config["outbounds"].as_array_mut().ok_or("missing outbounds")?.push(
                json!({"type":"direct","tag":"owned-wg","bind_interface":check.network.name()}));
            rules.push(json!({"auth_user":[user],"ip_cidr":prefixes,"action":"route","outbound":"owned-wg"}));
            wire_users.push(json!({"username":user,"password":password}));
            users.insert("owned-wg".into(),(user,password));
        }
        rules.push(json!({"action":"reject"}));
        config
            .as_object_mut()
            .expect("validated object")
            .remove("format_version");
        config["inbounds"] = json!([{"type":"socks","listen":Ipv4Addr::LOCALHOST.to_string(),"listen_port":port.get(),"users":wire_users}]);
        config["route"] = json!({"default_domain_resolver":"bootstrap","rules":rules});
        Ok(Dial {
            #[cfg(any(windows, test))]
            endpoint: (Ipv4Addr::LOCALHOST, port.get()).into(),
            #[cfg(any(windows, test))]
            identity: self.dial_identity(),
            config,
            users,
            wg_check: self.wg_check.clone(),
        })
    }
}
impl Dial {
    #[cfg(any(windows, test))]
    pub(super) fn endpoint(&self) -> std::net::SocketAddr {
        self.endpoint
    }
    #[cfg(any(windows, test))]
    pub(super) fn matches(&self, pair: &Pair) -> bool {
        self.identity == pair.dial_identity()
    }
    pub fn config(&self) -> &Value {
        &self.config
    }
    pub fn credentials(&self, node: &str) -> Option<(&str, &str)> {
        self.users.get(node).map(|(u, p)| (u.as_str(), p.as_str()))
    }
}
pub enum WireGuard {
    NotConfigured,
    Configured(WireGuardConfig),
}
pub struct WireGuardConfig(Value);
impl WireGuardConfig {
    pub fn config(&self) -> &Value {
        &self.0
    }
}
impl WireGuard {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| "invalid WG projection")?;
        match value["configured"].as_bool() {
            Some(false) => {
                whitelist(&value, &["configured"])?;
                Ok(Self::NotConfigured)
            }
            Some(true) => {
                whitelist(&value, &["configured", "sing_box_config"])?;
                let config = &value["sing_box_config"];
                whitelist(config, &["log", "dns", "outbounds", "endpoints"])?;
                let out = array(&config["outbounds"])?;
                let ep = array(&config["endpoints"])?;
                if out.len() != 1
                    || identity(&out[0])? != ("direct", "direct")
                    || ep.len() != 1
                    || ep[0]["type"] != "wireguard"
                    || ep[0]["system"] != true
                    || ep[0]["name"] != "wg0"
                {
                    return Err("invalid standalone WG config");
                }
                Ok(Self::Configured(WireGuardConfig(config.clone())))
            }
            None => Err("missing WG status"),
        }
    }
}

fn array(value: &Value) -> Result<&[Value], &'static str> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or("expected projection array")
}
fn whitelist(value: &Value, allowed: &[&str]) -> Result<(), &'static str> {
    if value
        .as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err("unexpected projection field")
    }
}
fn identity(value: &Value) -> Result<(&str, &str), &'static str> {
    Ok((
        value["tag"].as_str().ok_or("missing tag")?,
        value["type"].as_str().ok_or("missing type")?,
    ))
}
fn random_token() -> Result<String, &'static str> {
    let mut bytes = [0; 24];
    getrandom::getrandom(&mut bytes).map_err(|_| "credential randomness unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
