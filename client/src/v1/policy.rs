use serde::Deserialize;
use std::{collections::BTreeMap, net::IpAddr};

#[cfg(test)]
pub(super) mod formal;

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Member {
    Node(String),
    Group(String),
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Direct,
    Reject,
    Node(String),
    Group(String),
    PrivateNetwork(String),
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Dns {
    Bootstrap,
    FollowRoute,
}

#[derive(Clone, Deserialize)]
struct Group {
    members: Vec<Member>,
    default: Member,
}

#[derive(Clone, Deserialize)]
struct Node {
    display_name: String,
}

// Metadata only. These names must never enter Policy::names (dial authority).
#[derive(Clone, Default, Deserialize)]
struct Preselection {
    groups: BTreeMap<String, Group>,
    nodes: BTreeMap<String, Node>,
}

#[derive(Clone, Deserialize)]
struct RawPolicy {
    format_version: u32,
    device_id: String,
    profile_key: String,
    nodes: BTreeMap<String, Node>,
    groups: BTreeMap<String, Group>,
    #[serde(default)]
    preselection: Preselection,
    rules: Vec<RawRule>,
    #[serde(rename = "final")]
    fallback: Action,
    #[serde(default)]
    private_networks: BTreeMap<String, Network>,
    dns: DnsPolicy,
}

#[derive(Clone, Deserialize)]
struct Network {
    prefixes: Vec<String>,
    on_unavailable: Action,
}

#[derive(Clone, Deserialize)]
struct DnsPolicy {
    hosts: BTreeMap<String, Vec<IpAddr>>,
    bootstrap: Doh,
    upstream: Doh,
    fake_ip: FakePool,
}
#[derive(Clone, Deserialize)]
struct Doh {
    #[serde(rename = "type")]
    kind: String,
    server: IpAddr,
    path: String,
}
#[derive(Clone, Deserialize)]
struct FakePool {
    ipv4_pool: String,
    ipv6_pool: String,
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Clone, Deserialize)]
struct RawRule {
    #[serde(rename = "match")]
    predicates: Any,
    action: Action,
    dns: Dns,
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Any {
    any: Vec<Predicate>,
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    domain_suffix: Vec<String>,
    #[serde(default)]
    domain_keyword: Vec<String>,
    #[serde(default)]
    domain_regex: Vec<String>,
    #[serde(default)]
    ip_cidr: Vec<String>,
    #[serde(default)]
    process_name: Vec<String>,
    #[serde(default)]
    process_path: Vec<String>,
    #[serde(default)]
    invert: bool,
}
#[derive(Clone)]
struct Compiled {
    dto: Predicate,
    regex: Vec<regex::Regex>,
    cidr: Vec<Prefix>,
}
#[derive(Clone, Copy)]
struct Prefix(IpAddr, u32);
impl Prefix {
    fn parse(s: &str) -> Result<Self, &'static str> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self(ip, if ip.is_ipv4() { 32 } else { 128 }));
        }
        let (ip, n) = s.split_once('/').ok_or("invalid prefix")?;
        let ip: IpAddr = ip.parse().map_err(|_| "invalid prefix")?;
        let n: u32 = n.parse().map_err(|_| "invalid prefix")?;
        if n > if ip.is_ipv4() { 32 } else { 128 } {
            return Err("invalid prefix");
        }
        Ok(Self(ip, n))
    }
    fn has(self, ip: IpAddr) -> bool {
        match (self.0, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                self.1 == 0 || (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.1
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                self.1 == 0 || (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.1
            }
            _ => false,
        }
    }
}
#[derive(Default)]
pub struct Context<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Reject,
    Node(String),
    PrivateNetwork(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Route {
        route: Route,
        dns: Dns,
        address: Option<IpAddr>,
    },
    Resolve {
        route: Route,
        dns: Dns,
    },
}

#[derive(Clone)]
pub struct Policy {
    #[cfg(any(windows, test))]
    dns_epoch: super::dns::Epoch,
    raw: RawPolicy,
    rules: Vec<Vec<Compiled>>,
    selected: BTreeMap<String, Member>,
    networks: BTreeMap<String, Vec<Prefix>>,
    pools: [Prefix; 2],
}

/// Windows implementation guardrail for nested selector reads (not a cross-client IRM-1 axiom).
const MAX_GROUP_READS: usize = 32;

impl Policy {
    pub fn parse(bytes: &[u8], device: &str, profile: &str) -> Result<Self, &'static str> {
        let raw: RawPolicy = serde_json::from_slice(bytes).map_err(|_| "invalid v1 policy")?;
        if raw.format_version != 1 || raw.device_id != device || raw.profile_key != profile {
            return Err("policy identity mismatch");
        }
        if raw
            .preselection
            .nodes
            .keys()
            .any(|n| raw.nodes.contains_key(n))
            || raw
                .preselection
                .groups
                .keys()
                .any(|g| raw.groups.contains_key(g))
        {
            return Err("duplicate preselection key");
        }
        for (id, node) in raw.nodes.iter().chain(&raw.preselection.nodes) {
            if id.len() != 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || node.display_name.is_empty()
            {
                return Err("invalid node");
            }
        }
        let rules = raw
            .rules
            .iter()
            .map(|rule| {
                if rule.predicates.any.is_empty() {
                    return Err("empty rule");
                }
                rule.predicates
                    .any
                    .iter()
                    .map(|p| {
                        Ok(Compiled {
                            regex: p
                                .domain_regex
                                .iter()
                                .map(|r| regex::Regex::new(r).map_err(|_| "invalid regex"))
                                .collect::<Result<_, _>>()?,
                            cidr: p
                                .ip_cidr
                                .iter()
                                .map(|p| Prefix::parse(p))
                                .collect::<Result<_, _>>()?,
                            dto: p.clone(),
                        })
                    })
                    .collect::<Result<_, _>>()
            })
            .collect::<Result<_, _>>()?;
        let networks = raw
            .private_networks
            .iter()
            .map(|(k, net)| {
                if net.on_unavailable != Action::Reject || net.prefixes.is_empty() {
                    return Err("invalid private network");
                }
                Ok((
                    k.clone(),
                    net.prefixes
                        .iter()
                        .map(|s| Prefix::parse(s))
                        .collect::<Result<_, _>>()?,
                ))
            })
            .collect::<Result<_, _>>()?;
        for doh in [&raw.dns.bootstrap, &raw.dns.upstream] {
            if doh.kind != "https"
                || !doh.path.starts_with('/')
                || doh.path.starts_with("//")
                || doh.path.contains(['#', '?', '\\'])
            {
                return Err("invalid DoH endpoint");
            }
        }
        let pools = [
            Prefix::parse(&raw.dns.fake_ip.ipv4_pool)?,
            Prefix::parse(&raw.dns.fake_ip.ipv6_pool)?,
        ];
        if !pools[0].0.is_ipv4() || !pools[1].0.is_ipv6() || pools.iter().any(|p| p.1 == 0) {
            return Err("invalid fake IP pools");
        }
        let policy = Self {
            #[cfg(any(windows, test))]
            dns_epoch: super::dns::Epoch::fresh(),
            raw,
            rules,
            selected: BTreeMap::new(),
            networks,
            pools,
        };
        let mut visiting = std::collections::BTreeSet::new();
        let mut heights = BTreeMap::new();
        for name in policy
            .raw
            .groups
            .keys()
            .chain(policy.raw.preselection.groups.keys())
        {
            policy.validate_group(name, 0, &mut visiting, &mut heights)?;
        }
        for action in policy
            .raw
            .rules
            .iter()
            .map(|r| &r.action)
            .chain([&policy.raw.fallback])
        {
            match action {
                Action::Node(n) if !policy.raw.nodes.contains_key(n) => {
                    return Err("unknown route node")
                }
                Action::Group(g) if !policy.raw.groups.contains_key(g) => {
                    return Err("unknown route group")
                }
                Action::PrivateNetwork(n) if !policy.networks.contains_key(n) => {
                    return Err("unknown private network")
                }
                _ => (),
            }
        }
        Ok(policy)
    }
    fn validate_group<'a>(
        &'a self,
        name: &'a str,
        depth: usize,
        visiting: &mut std::collections::BTreeSet<&'a str>,
        heights: &mut BTreeMap<&'a str, usize>,
    ) -> Result<usize, &'static str> {
        if depth >= MAX_GROUP_READS || visiting.contains(name) {
            return Err("group depth or cycle");
        }
        if let Some(&height) = heights.get(name) {
            if depth + height >= MAX_GROUP_READS {
                return Err("group depth or cycle");
            }
            return Ok(height);
        }
        let preview = self.raw.preselection.groups.get(name);
        let group = self
            .raw
            .groups
            .get(name)
            .or(preview)
            .ok_or("unknown group")?;
        if !group.members.contains(&group.default) {
            return Err("invalid group default");
        }
        visiting.insert(name);
        let mut height = 0usize;
        for m in &group.members {
            match m {
                Member::Node(n)
                    if !self.raw.nodes.contains_key(n)
                        && !(preview.is_some() && self.raw.preselection.nodes.contains_key(n)) =>
                {
                    visiting.remove(name);
                    return Err("unknown node");
                }
                Member::Group(g) => {
                    if preview.is_none() && !self.raw.groups.contains_key(g) {
                        return Err("unknown group");
                    }
                    let child = match self.validate_group(g, depth + 1, visiting, heights) {
                        Ok(h) => h,
                        Err(err) => {
                            visiting.remove(name);
                            return Err(err);
                        }
                    };
                    height = height.max(child + 1);
                }
                _ => (),
            }
        }
        visiting.remove(name);
        heights.insert(name, height);
        Ok(height)
    }
    #[cfg(any(windows, test))]
    pub(super) fn selector_view(&self) -> serde_json::Value {
        // Structural reachability, independent of the current/default branch.
        let mut referenced = std::collections::BTreeSet::new();
        let mut pending: Vec<_> = self
            .raw
            .rules
            .iter()
            .map(|r| &r.action)
            .chain([&self.raw.fallback])
            .filter_map(|a| match a {
                Action::Group(g) => Some(g),
                _ => None,
            })
            .collect();
        while let Some(id) = pending.pop() {
            if referenced.insert(id) {
                for member in &self.raw.groups[id].members {
                    if let Member::Group(child) = member {
                        pending.push(child);
                    }
                }
            }
        }
        let groups: BTreeMap<_, _> = self
            .raw
            .groups
            .iter()
            .chain(&self.raw.preselection.groups)
            .map(|(id, group)| {
                (
                    id,
                    serde_json::json!({
                        "members": group.members,
                        "referenced": referenced.contains(id),
                        "selected": self.selected.get(id).unwrap_or(&group.default)
                    }),
                )
            })
            .collect();
        let names: BTreeMap<_, _> = self
            .names()
            .chain(
                self.raw
                    .preselection
                    .nodes
                    .iter()
                    .map(|(id, node)| (id.as_str(), node.display_name.as_str())),
            )
            .collect();
        serde_json::json!({"groups":groups,"names":names})
    }
    pub(super) fn private_prefixes(&self) -> Vec<String> {
        self.networks
            .values()
            .flatten()
            .map(|p| format!("{}/{}", p.0, p.1))
            .collect()
    }
    #[cfg(any(windows, test))]
    pub(super) fn dns_epoch(&self) -> super::dns::Epoch {
        self.dns_epoch
    }

    #[cfg(any(windows, test))]
    pub(super) fn rotate_dns_epoch(&mut self) {
        self.dns_epoch = super::dns::Epoch::fresh();
    }

    #[cfg(any(windows, test))]
    pub(super) fn retain_selection(&mut self, old: &Self) {
        for (group, member) in &old.selected {
            let _ = self.select(group, member.clone());
        }
    }
    pub fn select(&mut self, group: &str, member: Member) -> Result<(), &'static str> {
        if !self
            .raw
            .groups
            .get(group)
            .or_else(|| self.raw.preselection.groups.get(group))
            .is_some_and(|g| g.members.contains(&member))
        {
            return Err("not a group member");
        }
        self.selected.insert(group.into(), member);
        #[cfg(any(windows, test))]
        self.rotate_dns_epoch();
        Ok(())
    }
    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.raw
            .nodes
            .iter()
            .map(|(k, n)| (k.as_str(), n.display_name.as_str()))
    }
    #[cfg(any(windows, test))]
    pub(super) fn fake_pools(&self) -> [(IpAddr, u32); 2] {
        self.pools.map(|p| (p.0, p.1))
    }
    pub(super) fn private_address(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.networks.values().flatten().any(|p| p.has(ip))
    }
    pub fn hosts(&self, name: &str) -> Option<&[IpAddr]> {
        self.raw.dns.hosts.get(&normalized(name)).map(Vec::as_slice)
    }
    pub fn doh(&self, dns: Dns, route: &Route) -> Option<(IpAddr, &str)> {
        let doh = match (dns, route) {
            (_, Route::Reject) => return None,
            (Dns::Bootstrap, _) | (_, Route::Direct | Route::PrivateNetwork(_)) => {
                &self.raw.dns.bootstrap
            }
            (_, Route::Node(_)) => &self.raw.dns.upstream,
        };
        Some((doh.server, &doh.path))
    }
    fn route(&self, action: &Action, ip: Option<IpAddr>, interface_available: bool) -> Route {
        match action {
            Action::Direct => Route::Direct,
            Action::Reject => Route::Reject,
            Action::Node(n) => Route::Node(n.clone()),
            Action::PrivateNetwork(name)
                if interface_available
                    && ip.is_some_and(|ip| self.networks[name].iter().any(|p| p.has(ip))) =>
            {
                Route::PrivateNetwork(name.clone())
            }
            Action::PrivateNetwork(_) => Route::Reject,
            Action::Group(g) => {
                let mut group = g;
                for _ in 0..MAX_GROUP_READS {
                    match self
                        .selected
                        .get(group)
                        .unwrap_or(&self.raw.groups[group].default)
                    {
                        Member::Node(n) => return Route::Node(n.clone()),
                        Member::Group(g) => group = g,
                    }
                }
                Route::Reject
            }
        }
    }
    pub fn decide(&self, context: Context<'_>, interface_available: bool) -> Decision {
        let domain = context.domain.map(normalized);
        if context.ip.is_some_and(|ip| {
            (!interface_available && self.private_address(ip))
                || self.pools.iter().any(|p| p.has(ip))
        }) {
            return Decision::Route {
                route: Route::Reject,
                dns: Dns::FollowRoute,
                address: None,
            };
        }
        for (rule, predicates) in self.raw.rules.iter().zip(&self.rules) {
            if predicates
                .iter()
                .any(|p| p.matches(&context, domain.as_deref()))
            {
                #[cfg(test)]
                formal::commit(self, Some(rule), false);
                return Decision::Route {
                    route: self.route(&rule.action, context.ip, interface_available),
                    dns: rule.dns,
                    address: context.ip,
                };
            }
        }
        let route = self.route(&self.raw.fallback, context.ip, interface_available);
        let dns = Dns::FollowRoute;
        if domain.is_some()
            && context.ip.is_none()
            && route != Route::Reject
            && self.rules.iter().flatten().any(|p| !p.cidr.is_empty())
        {
            #[cfg(test)]
            formal::commit(self, None, true);
            Decision::Resolve { route, dns }
        } else {
            #[cfg(test)]
            formal::commit(self, None, false);
            Decision::Route {
                route,
                dns,
                address: context.ip,
            }
        }
    }
}
fn normalized(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

impl Compiled {
    fn matches(&self, c: &Context<'_>, domain: Option<&str>) -> bool {
        let p = &self.dto;
        let has_domain = !p.domain.is_empty()
            || !p.domain_suffix.is_empty()
            || !p.domain_keyword.is_empty()
            || !self.regex.is_empty();
        let missing = (!self.cidr.is_empty() && c.ip.is_none())
            || (has_domain && domain.is_none())
            || (!p.process_name.is_empty() && c.process_name.is_none())
            || (!p.process_path.is_empty() && c.process_path.is_none());
        if missing {
            return false;
        }
        let has_process = !p.process_name.is_empty() || !p.process_path.is_empty();
        if !has_domain && !has_process && self.cidr.is_empty() {
            return false;
        }
        let domain_ok = !has_domain
            || domain.is_some_and(|d| {
                p.domain.iter().any(|s| d == normalized(s))
                    || p.domain_suffix.iter().any(|s| {
                        let s = normalized(s);
                        d == s
                            || d.strip_suffix(&s)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    })
                    || p.domain_keyword.iter().any(|s| d.contains(&normalized(s)))
                    || self.regex.iter().any(|r| r.is_match(d))
            });
        let ip_ok = self.cidr.is_empty()
            || c.ip
                .is_some_and(|ip| self.cidr.iter().any(|prefix| prefix.has(ip)));
        let name_ok = p.process_name.is_empty()
            || c.process_name
                .is_some_and(|n| p.process_name.iter().any(|s| s.eq_ignore_ascii_case(n)));
        let path_ok = p.process_path.is_empty()
            || c.process_path
                .is_some_and(|n| p.process_path.iter().any(|s| s.eq_ignore_ascii_case(n)));
        p.invert ^ (domain_ok && ip_ok && name_ok && path_ok)
    }
}
