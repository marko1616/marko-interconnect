//! Bounded DNS wire boundary: one IN question, compression cycle bounds, matching replies.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn word(b: &[u8], at: usize) -> io::Result<u16> {
    Ok(u16::from_be_bytes(
        b.get(at..at + 2).ok_or_else(invalid)?.try_into().unwrap(),
    ))
}
fn name(b: &[u8], at: &mut usize) -> io::Result<String> {
    let mut pos = *at;
    let mut jumped = false;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let n = *b.get(pos).ok_or_else(invalid)?;
        if n & 0xc0 == 0xc0 {
            let dest = (word(b, pos)? & 0x3fff) as usize;
            // DNS compression must point backwards; loops/forward references reject.
            if dest < 12 || dest >= pos {
                return Err(invalid());
            }
            if !jumped {
                *at = pos + 2;
                jumped = true;
            }
            pos = dest;
        } else if n == 0 {
            if !jumped {
                *at = pos + 1;
            }
            let value = labels.join(".");
            if value.len() > 253 {
                return Err(invalid());
            }
            return Ok(value);
        } else {
            if n > 63 {
                return Err(invalid());
            }
            pos += 1;
            let label = b.get(pos..pos + n as usize).ok_or_else(invalid)?;
            if !label
                .iter()
                .all(|v| v.is_ascii_alphanumeric() || b"-_".contains(v))
            {
                return Err(invalid());
            }
            labels.push(
                std::str::from_utf8(label)
                    .map_err(|_| invalid())?
                    .to_ascii_lowercase(),
            );
            pos += n as usize;
        }
    }
    Err(invalid())
}
#[derive(Clone)]
pub(super) struct Question {
    pub name: String,
    pub kind: u16,
    end: usize,
}
impl Question {
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() < 12 || b.len() > 65535 || word(b, 4)? != 1 {
            return Err(invalid());
        }
        let mut end = 12;
        let name = name(b, &mut end)?;
        let kind = word(b, end)?;
        if name.is_empty() || word(b, end + 2)? != 1 {
            return Err(invalid());
        }
        end += 4;
        Ok(Self { name, kind, end })
    }
    pub fn request(b: &[u8]) -> io::Result<Self> {
        if word(b, 2)? & 0xf800 != 0 || word(b, 6)? != 0 || word(b, 8)? != 0 {
            return Err(invalid());
        }
        // EDNS is forwarded transparently for upstream queries, never interpreted as a question.
        Self::parse(b)
    }
    // ID-independent replay is safe for a plain question or one well-framed
    // OPT. Forward other extensions (e.g. TSIG) without sharing or rewriting.
    pub fn shareable(&self, b: &[u8]) -> bool {
        match word(b, 10) {
            Ok(0) => self.end == b.len(),
            Ok(1) => {
                b.get(self.end..self.end + 3) == Some(&[0, 0, 41])
                    && word(b, self.end + 9)
                        .is_ok_and(|n| self.end + 11 + usize::from(n) == b.len())
            }
            _ => false,
        }
    }

    pub fn response(&self, request: &[u8], addresses: &[IpAddr], rcode: u8) -> Vec<u8> {
        let addresses: Vec<_> = addresses
            .iter()
            .filter(|ip| matches!((self.kind, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
            .take(64)
            .collect();
        // Re-encode the question so compressed input cannot reference omitted data.
        let mut b = query(&self.name, self.kind).expect("validated question");
        b[..2].copy_from_slice(&request[..2]);
        b[2] = 0x81;
        b[3] = 0x80 | rcode;
        b[6..8].copy_from_slice(&(addresses.len() as u16).to_be_bytes());
        for ip in addresses {
            b.extend([0xc0, 0x0c]);
            b.extend(self.kind.to_be_bytes());
            b.extend([0, 1]);
            b.extend(30u32.to_be_bytes());
            match ip {
                IpAddr::V4(ip) => {
                    b.extend([0, 4]);
                    b.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    b.extend([0, 16]);
                    b.extend(ip.octets());
                }
            }
        }
        b
    }
}
pub(super) fn query(domain: &str, kind: u16) -> io::Result<Vec<u8>> {
    let mut b = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    getrandom::getrandom(&mut b[..2]).map_err(|_| invalid())?;
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid());
        }
        b.push(label.len() as u8);
        b.extend(label.bytes());
    }
    b.push(0);
    b.extend(kind.to_be_bytes());
    b.extend([0, 1]);
    Question::request(&b)?;
    Ok(b)
}
/// One resource record located inside a reply buffer.
struct Record<'a> {
    owner: String,
    kind: u16,
    class: u16,
    ttl: u32,
    ttl_at: usize,
    data: &'a [u8],
    data_at: usize,
    section: Section,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Answer,
    Authority,
    Additional,
}
const KIND_CNAME: u16 = 5;
const KIND_SOA: u16 = 6;
const KIND_OPT: u16 = 41;
/// Walks every record after the question; the records must exactly fill the reply.
fn records(reply: &[u8], mut pos: usize) -> io::Result<Vec<Record<'_>>> {
    let counts = [word(reply, 6)?, word(reply, 8)?, word(reply, 10)?];
    let sections = [Section::Answer, Section::Authority, Section::Additional];
    let mut out = Vec::new();
    for (section, count) in sections.into_iter().zip(counts) {
        for _ in 0..count {
            let owner = name(reply, &mut pos)?;
            let kind = word(reply, pos)?;
            let class = word(reply, pos + 2)?;
            let ttl_at = pos + 4;
            let ttl = u32::from_be_bytes(
                reply
                    .get(ttl_at..ttl_at + 4)
                    .ok_or_else(invalid)?
                    .try_into()
                    .unwrap(),
            );
            let length = word(reply, pos + 8)? as usize;
            let data_at = pos + 10;
            let data = reply.get(data_at..data_at + length).ok_or_else(invalid)?;
            out.push(Record {
                owner,
                kind,
                class,
                ttl,
                ttl_at,
                data,
                data_at,
                section,
            });
            pos = data_at + length;
        }
    }
    if pos != reply.len() {
        return Err(invalid());
    }
    Ok(out)
}
/// How long a validated reply may be reused (RFC 2308 §5 for negative answers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lifetime {
    Positive(u32),
    Negative(u32),
}
/// A validated reply: addresses on the question's CNAME chain, each with its TTL.
pub(super) struct Answer {
    pub addresses: Vec<(IpAddr, u32)>,
    pub lifetime: Option<Lifetime>,
    ttls: Vec<(usize, u32)>,
}
pub(super) fn inspect(request: &[u8], reply: &[u8]) -> io::Result<Answer> {
    let q = Question::request(request)?;
    inspect_question(q, [request[0], request[1]], reply)
}

pub(super) fn inspect_question(q: Question, id: [u8; 2], reply: &[u8]) -> io::Result<Answer> {
    let r = Question::parse(reply)?;
    if id != reply[..2]
        || word(reply, 2)? & 0xfa00 != 0x8000
        || q.name != r.name
        || q.kind != r.kind
    {
        return Err(invalid());
    }
    let code = reply[3] & 15;
    if code != 0 && code != 3 {
        return Err(invalid());
    }
    let all = records(reply, r.end)?;
    let answers: Vec<_> = all
        .iter()
        .filter(|rr| rr.section == Section::Answer && rr.class == 1)
        .collect();
    let mut aliases = std::collections::BTreeMap::new();
    for rr in answers.iter().filter(|rr| rr.kind == KIND_CNAME) {
        let mut at = rr.data_at;
        let alias = name(reply, &mut at)?;
        if at != rr.data_at + rr.data.len() {
            return Err(invalid());
        }
        aliases.insert(rr.owner.clone(), alias);
    }
    let mut accepted = std::collections::BTreeSet::from([q.name.clone()]);
    let mut current = q.name;
    for _ in 0..16 {
        if let Some(next) = aliases.get(&current) {
            if !accepted.insert(next.clone()) {
                return Err(invalid());
            }
            current = next.clone();
        } else {
            break;
        }
    }
    let addresses = answers
        .iter()
        .filter(|rr| accepted.contains(&rr.owner))
        .filter_map(|rr| {
            match (q.kind, rr.kind, rr.data.len()) {
                (1, 1, 4) => Some(IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(rr.data).unwrap(),
                ))),
                (28, 28, 16) => Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(rr.data).unwrap(),
                ))),
                _ => None,
            }
            .map(|ip| (ip, rr.ttl))
        })
        .collect();
    let lifetime = match answers.iter().map(|rr| rr.ttl).min() {
        Some(ttl) => Some(Lifetime::Positive(ttl)),
        None => all
            .iter()
            .filter(|rr| rr.section == Section::Authority && rr.kind == KIND_SOA)
            .map(|rr| rr.ttl)
            .min()
            .map(Lifetime::Negative),
    };
    Ok(Answer {
        ttls: all
            .iter()
            .filter(|r| r.kind != KIND_OPT)
            .map(|r| (r.ttl_at, r.ttl))
            .collect(),
        addresses,
        lifetime,
    })
}
#[cfg(test)]
pub(super) fn validate(request: &[u8], reply: &[u8]) -> io::Result<Vec<IpAddr>> {
    Ok(inspect(request, reply)?
        .addresses
        .into_iter()
        .map(|(ip, _)| ip)
        .collect())
}
/// TTL offsets and bytes are inseparable and cannot be supplied by a cache caller.
pub(super) struct Verified {
    wire: Vec<u8>,
    answer: Answer,
}

impl Verified {
    pub fn new(request: &[u8], wire: Vec<u8>) -> io::Result<Self> {
        let answer = inspect(request, &wire)?;
        Ok(Self { wire, answer })
    }
    pub fn lifetime(&self) -> Option<Lifetime> {
        self.answer.lifetime
    }
    pub fn first_ip(&self) -> Option<IpAddr> {
        self.answer.addresses.first().map(|a| a.0)
    }
    pub fn into_wire(self) -> Vec<u8> {
        self.wire
    }
    pub fn aged(&self, id: [u8; 2], elapsed: u32) -> Vec<u8> {
        let mut out = self.wire.clone();
        out[..2].copy_from_slice(&id);
        if elapsed != 0 {
            for &(at, ttl) in &self.answer.ttls {
                out[at..at + 4].copy_from_slice(&ttl.saturating_sub(elapsed).to_be_bytes());
            }
        }
        out
    }
}
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    #[test]
    fn wire_rejects_spoofs_cycles_and_truncation() {
        let q = query("example.invalid", 1).unwrap();
        let parsed = Question::request(&q).unwrap();
        let a = parsed.response(&q, &["192.0.2.7".parse().unwrap()], 0);
        assert_eq!(validate(&q, &a).unwrap().len(), 1);
        for n in 0..a.len() {
            assert!(validate(&q, &a[..n]).is_err());
        }
        let mut wrong = a.clone();
        wrong[0] ^= 1;
        assert!(validate(&q, &wrong).is_err());
        let mut cycle = q;
        cycle[12] = 0xc0;
        cycle[13] = 12;
        assert!(Question::request(&cycle).is_err());
    }
    /// Hand-built reply: CNAME chain, A records with distinct TTLs, an OPT record.
    pub(in crate::v1) fn reply_with(
        q: &[u8],
        answers: &[(u16, u32, &[u8])],
        soa_ttl: Option<u32>,
    ) -> Vec<u8> {
        let mut b = q.to_vec();
        b[2] = 0x81;
        b[3] = 0x80;
        b[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        b[8..10].copy_from_slice(&u16::from(soa_ttl.is_some()).to_be_bytes());
        b[10..12].copy_from_slice(&1u16.to_be_bytes());
        for (kind, ttl, data) in answers {
            b.extend([0xc0, 0x0c]);
            b.extend(kind.to_be_bytes());
            b.extend([0, 1]);
            b.extend(ttl.to_be_bytes());
            b.extend((data.len() as u16).to_be_bytes());
            b.extend(*data);
        }
        if let Some(ttl) = soa_ttl {
            b.extend([0xc0, 0x0c, 0, 6, 0, 1]);
            b.extend(ttl.to_be_bytes());
            b.extend([0, 22, 0, 0]);
            b.extend([0u8; 20]);
        }
        b.extend([0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]); // OPT, DO bit in "TTL"
        b
    }
    #[test]
    fn inspect_reports_record_ttls_and_lifetimes() {
        let q = query("example.invalid", 1).unwrap();
        let a = reply_with(
            &q,
            &[(1, 300, &[192, 0, 2, 1]), (1, 60, &[192, 0, 2, 2])],
            None,
        );
        let answer = inspect(&q, &a).unwrap();
        assert_eq!(
            answer.addresses,
            vec![
                ("192.0.2.1".parse().unwrap(), 300),
                ("192.0.2.2".parse().unwrap(), 60)
            ]
        );
        assert_eq!(answer.lifetime, Some(Lifetime::Positive(60)));
        let empty = reply_with(&q, &[], Some(900));
        assert_eq!(
            inspect(&q, &empty).unwrap().lifetime,
            Some(Lifetime::Negative(900))
        );
        assert_eq!(
            inspect(&q, &reply_with(&q, &[], None)).unwrap().lifetime,
            None
        );
    }
    #[test]
    fn aged_reply_rewrites_id_and_ttls_but_not_opt() {
        let q = query("example.invalid", 1).unwrap();
        let a = reply_with(
            &q,
            &[(1, 300, &[192, 0, 2, 1]), (1, 5, &[192, 0, 2, 2])],
            None,
        );
        let mut next = query("example.invalid", 1).unwrap();
        next[..2].copy_from_slice(&[a[0] ^ 0xff, a[1]]);
        let reissued = Verified::new(&q, a).unwrap().aged([next[0], next[1]], 10);
        let answer = inspect(&next, &reissued).unwrap();
        assert_eq!(
            answer.addresses.iter().map(|x| x.1).collect::<Vec<_>>(),
            vec![290, 0]
        );
        assert_eq!(
            reissued[reissued.len() - 6..reissued.len() - 2],
            [0, 0, 0x80, 0]
        );
    }
}
