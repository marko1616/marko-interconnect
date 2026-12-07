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
            if dest >= pos {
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
pub(super) fn validate(request: &[u8], reply: &[u8]) -> io::Result<Vec<IpAddr>> {
    let q = Question::request(request)?;
    let r = Question::parse(reply)?;
    if request[..2] != reply[..2]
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
    let mut pos = r.end;
    let mut records = Vec::new();
    let mut aliases = std::collections::BTreeMap::new();
    for index in
        0..(word(reply, 6)? as usize + word(reply, 8)? as usize + word(reply, 10)? as usize)
    {
        let owner = name(reply, &mut pos)?;
        let kind = word(reply, pos)?;
        let class = word(reply, pos + 2)?;
        let length = word(reply, pos + 8)? as usize;
        pos += 10;
        let data = reply.get(pos..pos + length).ok_or_else(invalid)?;
        if index < word(reply, 6)? as usize && class == 1 {
            match (kind, length) {
                (1, 4) => records.push((
                    owner,
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())),
                )),
                (28, 16) => records.push((
                    owner,
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())),
                )),
                (5, _) => {
                    let mut at = pos;
                    let alias = name(reply, &mut at)?;
                    if at != pos + length {
                        return Err(invalid());
                    }
                    aliases.insert(owner, alias);
                }
                _ => (),
            }
        }
        pos += length;
    }
    if pos != reply.len() {
        return Err(invalid());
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
    Ok(records
        .into_iter()
        .filter(|(name, ip)| {
            accepted.contains(name)
                && matches!((q.kind, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)))
        })
        .map(|(_, ip)| ip)
        .collect())
}
#[cfg(test)]
mod tests {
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
}
