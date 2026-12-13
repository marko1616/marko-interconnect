//! FakeIP allocation table: bounded, append-only for the runtime's lifetime.
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const CAPACITY: usize = 65536;

#[derive(Default)]
pub(super) struct FakeIpTable {
    by_name: BTreeMap<(String, bool), IpAddr>,
    by_ip: BTreeMap<IpAddr, String>,
    /// Every pool ever allocated from, so addresses minted under an older policy
    /// are still recognised as fake (and rejected when unmapped).
    pools: Vec<(IpAddr, u32)>,
}

pub(super) enum Lookup<'a> {
    Domain(&'a str),
    /// Inside a FakeIP pool but unmapped (e.g. a pre-restart leftover).
    Stale,
    Real,
}

impl FakeIpTable {
    pub(super) fn allocate(
        &mut self,
        pool: (IpAddr, u32),
        name: &str,
        v6: bool,
    ) -> io::Result<IpAddr> {
        let key = (name.to_owned(), v6);
        if let Some(ip) = self.by_name.get(&key) {
            return Ok(*ip);
        }
        if self.by_name.len() >= CAPACITY {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !self.pools.contains(&pool) {
            self.pools.push(pool);
        }
        for n in 1..=CAPACITY as u32 {
            let ip = nth(pool, n)?;
            if !contains(pool, ip) {
                break;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = self.by_ip.entry(ip) {
                slot.insert(name.into());
                self.by_name.insert(key, ip);
                return Ok(ip);
            }
        }
        Err(io::ErrorKind::PermissionDenied.into())
    }

    pub(super) fn lookup(&self, ip: IpAddr, current: &[(IpAddr, u32)]) -> Lookup<'_> {
        if let Some(name) = self.by_ip.get(&ip) {
            return Lookup::Domain(name);
        }
        if self
            .pools
            .iter()
            .chain(current)
            .any(|pool| contains(*pool, ip))
        {
            Lookup::Stale
        } else {
            Lookup::Real
        }
    }
}

fn nth(pool: (IpAddr, u32), n: u32) -> io::Result<IpAddr> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    Ok(match pool.0 {
        IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(
            (u32::from(a) & (!0u32 << (32 - pool.1)))
                .checked_add(n)
                .ok_or_else(invalid)?,
        )),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(
            (u128::from(a) & (!0u128 << (128 - pool.1)))
                .checked_add(n.into())
                .ok_or_else(invalid)?,
        )),
    })
}

pub(in crate::v1) fn contains(pool: (IpAddr, u32), ip: IpAddr) -> bool {
    match (pool.0, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= pool.1,
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros() >= pool.1,
        _ => false,
    }
}
