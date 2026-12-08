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

pub(super) type WgCheck = std::sync::Arc<dyn Fn(&Policy) -> bool + Send + Sync>;
pub struct Pair {
    pub(super) wg_check: Option<WgCheck>,
    policy: Policy,
    projection: Value,
    egress: Option<String>,
    egress_families: Option<super::egress::UplinkFamilies>,
}
pub struct Dial {
    pub(super) wg_check: Option<WgCheck>,
    config: Value,
    users: BTreeMap<String, (String, String)>,
}

impl Pair {
    pub fn parse(
        policy: &[u8],
        dial: &[u8],
        device: &str,
        profile: &str,
    ) -> Result<Self, &'static str> {
        let policy = Policy::parse(policy, device, profile)?;
        let projection: Value =
            serde_json::from_slice(dial).map_err(|_| "invalid dial projection")?;
        whitelist(
            &projection,
            &["format_version", "dns", "outbounds", "endpoints"],
        )?;
        if projection["format_version"].as_u64() != Some(1) {
            return Err("invalid dial version");
        }
        let mut tags = BTreeSet::new();
        let expected: BTreeSet<_> = policy.names().map(|(id, _)| id).collect();
        for outbound in array(&projection["outbounds"])? {
            let (tag, kind) = identity(outbound)?;
            if tag == "direct" && kind == "direct" {
                if !tags.insert(tag) {
                    return Err("duplicate dial tag");
                }
                continue;
            }
            if !NODE_TYPES.contains(&kind) || !expected.contains(tag) || !tags.insert(tag) {
                return Err("invalid dial outbound");
            }
        }
        if let Some(endpoints) = projection.get("endpoints") {
            for endpoint in array(endpoints)? {
                let (tag, kind) = identity(endpoint)?;
                if kind != "wireguard"
                    || endpoint["system"] == true
                    || !expected.contains(tag)
                    || !tags.insert(tag)
                {
                    return Err("invalid dial endpoint");
                }
            }
        }
        if !tags.remove("direct") || tags != expected {
            return Err("policy/dial node mismatch");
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
        Sha256::digest(self.projection.to_string().as_bytes()).into()
    }
    pub fn same_dial(&self, other: &Self) -> bool {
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
        let prefixes = self.policy.private_prefixes();
        if self.wg_check.is_some() && !prefixes.is_empty() {
            let user = random_token()?;
            let password = random_token()?;
            config["outbounds"].as_array_mut().ok_or("missing outbounds")?.push(
                json!({"type":"direct","tag":"owned-wg","bind_interface":"wg0"}));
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
        Ok(Dial { config, users, wg_check:self.wg_check.clone() })
    }
}
impl Dial {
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
