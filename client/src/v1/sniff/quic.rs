//! QUIC client Initial decryption (RFC 9001 §5, RFC 9369 for v2) to read the
//! ClientHello carried in CRYPTO frames. Initial keys derive from the client's
//! destination connection ID only, so this is passive observation, not interception.
//!
//! Browsers routinely split a post-quantum ClientHello across two Initial
//! datagrams and scatter CRYPTO frames out of order, so frames are reassembled
//! by offset across a small, bounded number of datagrams.
use super::{tls, Cursor, Progress, Protocol};
use ring::{aead, hkdf};
use std::collections::BTreeMap;

const MAX_DATAGRAMS: u8 = 4;
const MAX_CRYPTO: u64 = 16 * 1024;
const MAX_CID: usize = 20;

struct Version {
    id: u32,
    initial_type: u8,
    salt: [u8; 20],
    labels: [&'static [u8]; 3],
}

const VERSIONS: [Version; 2] = [
    Version {
        id: 0x0000_0001,
        initial_type: 0,
        salt: [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        labels: [b"quic key", b"quic iv", b"quic hp"],
    },
    Version {
        id: 0x6b33_43cf,
        initial_type: 1,
        salt: [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ],
        labels: [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"],
    },
];

/// Client Initial packet protection keys for one destination connection ID.
struct Keys {
    packet: aead::LessSafeKey,
    iv: [u8; 12],
    header: aead::quic::HeaderProtectionKey,
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label with an empty context (RFC 8446 §7.1).
fn expand_label(secret: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let length = (out.len() as u16).to_be_bytes();
    let label_len = [(6 + label.len()) as u8];
    let info: [&[u8]; 5] = [&length, &label_len, b"tls13 ", label, &[0]];
    secret.expand(&info, Len(out.len())).ok()?.fill(out).ok()
}

impl Keys {
    fn client_initial(version: &Version, dcid: &[u8]) -> Option<Self> {
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &version.salt).extract(dcid);
        let mut secret = [0; 32];
        expand_label(&initial, b"client in", &mut secret)?;
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
        let (mut key, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
        expand_label(&client, version.labels[0], &mut key)?;
        expand_label(&client, version.labels[1], &mut iv)?;
        expand_label(&client, version.labels[2], &mut hp)?;
        Some(Self {
            packet: aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).ok()?),
            iv,
            header: aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp).ok()?,
        })
    }

    /// Removes header protection and opens the payload of one Initial packet.
    fn open(&self, packet: &[u8], pn_offset: usize) -> Option<Vec<u8>> {
        let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
        let mask = self.header.new_mask(sample).ok()?;
        let mut header = packet.get(..pn_offset + 4)?.to_vec();
        header[0] ^= mask[0] & 0x0f;
        let pn_len = usize::from(header[0] & 0x03) + 1;
        let mut number = 0u64;
        for i in 0..pn_len {
            header[pn_offset + i] ^= mask[1 + i];
            number = (number << 8) | u64::from(header[pn_offset + i]);
        }
        header.truncate(pn_offset + pn_len);
        let mut nonce = self.iv;
        for (n, b) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *n ^= b;
        }
        let mut payload = packet.get(pn_offset + pn_len..)?.to_vec();
        let plain = self
            .packet
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&header),
                &mut payload,
            )
            .ok()?;
        Some(plain.to_vec())
    }
}

/// CRYPTO stream reassembly keyed by offset; only the contiguous prefix is parsed.
#[derive(Default)]
struct CryptoStream {
    segments: BTreeMap<u64, Vec<u8>>,
}

impl CryptoStream {
    fn insert(&mut self, offset: u64, data: &[u8]) -> Option<()> {
        if offset.checked_add(data.len() as u64)? > MAX_CRYPTO {
            return None;
        }
        let slot = self.segments.entry(offset).or_default();
        if data.len() > slot.len() {
            *slot = data.to_vec();
        }
        Some(())
    }
    fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&offset, data) in &self.segments {
            let have = out.len() as u64;
            if offset > have {
                break;
            }
            let skip = (have - offset) as usize;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }
}

/// Incremental sniffer for the first datagrams of one UDP flow.
#[derive(Default)]
pub(in crate::v1) struct QuicSniffer {
    crypto: CryptoStream,
    datagrams: u8,
}

impl QuicSniffer {
    pub(in crate::v1) fn push(&mut self, datagram: &[u8]) -> Progress {
        self.datagrams += 1;
        if self.datagrams > MAX_DATAGRAMS {
            return Progress::NotMatched;
        }
        let mut rest = datagram;
        let mut opened = false;
        // Coalesced long-header packets share one datagram (RFC 9000 §12.2).
        while let Some(packet) = LongHeader::parse(rest) {
            if packet.is_initial {
                let Some(payload) = Keys::client_initial(packet.version, packet.dcid)
                    .and_then(|keys| keys.open(&rest[..packet.end], packet.pn_offset))
                else {
                    return Progress::NotMatched;
                };
                if self.frames(&payload).is_none() {
                    return Progress::NotMatched;
                }
                opened = true;
            }
            rest = &rest[packet.end..];
        }
        if !opened {
            return Progress::NotMatched;
        }
        tls::client_hello(&self.crypto.prefix()).tagged(Protocol::Quic)
    }

    /// Frames permitted in a client Initial (RFC 9000 §12.4); anything else aborts.
    fn frames(&mut self, payload: &[u8]) -> Option<()> {
        let mut frames = Cursor::new(payload);
        while !frames.is_empty() {
            match frames.varint()? {
                0x00 | 0x01 => (), // PADDING, PING
                kind @ (0x02 | 0x03) => {
                    frames.varint()?; // largest acknowledged
                    frames.varint()?; // delay
                    let ranges = frames.varint()?;
                    frames.varint()?; // first range
                    for _ in 0..ranges.min(256) * 2 {
                        frames.varint()?;
                    }
                    if kind == 0x03 {
                        for _ in 0..3 {
                            frames.varint()?;
                        }
                    }
                }
                0x06 => {
                    let offset = frames.varint()?;
                    let length = usize::try_from(frames.varint()?).ok()?;
                    self.crypto.insert(offset, frames.take(length)?)?;
                }
                0x1c => return Some(()), // CONNECTION_CLOSE: nothing further to learn
                _ => return None,
            }
        }
        Some(())
    }
}

struct LongHeader<'a> {
    version: &'static Version,
    is_initial: bool,
    dcid: &'a [u8],
    pn_offset: usize,
    end: usize,
}

impl<'a> LongHeader<'a> {
    fn parse(buf: &'a [u8]) -> Option<Self> {
        let mut c = Cursor::new(buf);
        let first = c.u8()?;
        if first & 0xc0 != 0xc0 {
            return None; // short header or not QUIC
        }
        let id = c.u32()?;
        let version = VERSIONS.iter().find(|v| v.id == id)?;
        let dcid = c.vec8().filter(|d| d.len() <= MAX_CID)?;
        c.vec8().filter(|s| s.len() <= MAX_CID)?;
        let is_initial = (first >> 4) & 0x03 == version.initial_type;
        if is_initial {
            let token = usize::try_from(c.varint()?).ok()?;
            c.take(token)?;
        } else if (first >> 4) & 0x03 == (version.initial_type + 3) % 4 {
            return None; // Retry packets carry no length field
        }
        let length = usize::try_from(c.varint()?).ok()?;
        let pn_offset = c.position();
        let end = pn_offset.checked_add(length).filter(|e| *e <= buf.len())?;
        Some(Self {
            version,
            is_initial,
            dcid,
            pn_offset,
            end,
        })
    }
}

#[cfg(test)]
pub(in crate::v1) mod tests {
    use super::super::tests::client_hello;
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Raw key material re-derived for assertions (ring keys are opaque).
    fn raw(version: &Version, dcid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &version.salt).extract(dcid);
        let mut secret = [0; 32];
        expand_label(&initial, b"client in", &mut secret).unwrap();
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
        let (mut k, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
        expand_label(&client, version.labels[0], &mut k).unwrap();
        expand_label(&client, version.labels[1], &mut iv).unwrap();
        expand_label(&client, version.labels[2], &mut hp).unwrap();
        (k, iv, hp)
    }

    #[test]
    fn initial_keys_match_rfc_vectors() {
        let dcid = hex("8394c8f03e515708");
        let (k, iv, hp) = raw(&VERSIONS[0], &dcid);
        assert_eq!(k.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let (k, iv, hp) = raw(&VERSIONS[1], &dcid);
        assert_eq!(k.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    fn varint(v: u64) -> Vec<u8> {
        match v {
            0..=63 => vec![v as u8],
            64..=16383 => (0x4000 | v as u16).to_be_bytes().to_vec(),
            _ => (0x8000_0000 | v as u32).to_be_bytes().to_vec(),
        }
    }

    /// Client-side protection of one Initial packet, mirroring RFC 9001 §5.
    pub(in crate::v1) fn protect_v1(dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        protect(&VERSIONS[0], dcid, pn, frames)
    }

    fn protect(version: &Version, dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let (k, iv, hp) = raw(version, dcid);
        let mut payload = frames.to_vec();
        payload.resize(payload.len().max(1162), 0); // PADDING to a full datagram
        let mut header = vec![0xc0 | (version.initial_type << 4) | 0x03];
        header.extend(version.id.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.extend([0, 0]); // empty SCID, empty token
        header.extend(varint(4 + payload.len() as u64 + 16));
        let pn_offset = header.len();
        header.extend(pn.to_be_bytes());
        let mut nonce = iv;
        for (n, b) in nonce[4..].iter_mut().zip(u64::from(pn).to_be_bytes()) {
            *n ^= b;
        }
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &k).unwrap());
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&header),
            &mut payload,
        )
        .unwrap();
        let mut packet = header;
        packet.extend(payload);
        let hpk = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp).unwrap();
        let mask = hpk
            .new_mask(&packet[pn_offset + 4..pn_offset + 20])
            .unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    pub(in crate::v1) fn crypto(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend(varint(offset));
        f.extend(varint(data.len() as u64));
        f.extend(data);
        f
    }

    #[test]
    fn single_initial_yields_sni_for_v1_and_v2() {
        let hello = client_hello(Some("www.Example.org"), &[]);
        for version in &VERSIONS {
            let packet = protect(version, &hex("8394c8f03e515708"), 0, &crypto(0, &hello));
            let Progress::Found(s) = QuicSniffer::default().push(&packet) else {
                panic!("version {:x}", version.id)
            };
            assert_eq!(
                (s.protocol(), s.host()),
                (Protocol::Quic, "www.example.org")
            );
        }
    }

    #[test]
    fn scattered_crypto_frames_across_two_datagrams_reassemble() {
        let pad = vec![(0x0033u16, &[0u8; 1400][..])];
        let hello = client_hello(Some("split.example"), &pad);
        let dcid = [0x5a; 8];
        let (a, b) = hello.split_at(900);
        let (a1, a2) = a.split_at(300);
        // First datagram: out-of-order CRYPTO frames with PING/PADDING between them.
        let mut first = crypto(300, a2);
        first.extend([0x01, 0x00, 0x00]);
        first.extend(crypto(0, a1));
        let mut sniffer = QuicSniffer::default();
        assert_eq!(
            sniffer.push(&protect(&VERSIONS[0], &dcid, 0, &first)),
            Progress::NeedMore
        );
        let second = crypto(900, b);
        let Progress::Found(s) = sniffer.push(&protect(&VERSIONS[0], &dcid, 1, &second)) else {
            panic!()
        };
        assert_eq!(s.host(), "split.example");
    }

    #[test]
    fn non_quic_tampered_and_endless_flows_give_up() {
        assert_eq!(
            QuicSniffer::default().push(b"hello-udp"),
            Progress::NotMatched
        );
        assert_eq!(
            QuicSniffer::default().push(&[0x40; 40]),
            Progress::NotMatched
        );
        let hello = client_hello(Some("a.example"), &[]);
        let mut packet = protect(&VERSIONS[0], &[1; 8], 0, &crypto(0, &hello));
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(QuicSniffer::default().push(&packet), Progress::NotMatched);
        let mut unknown = protect(&VERSIONS[0], &[1; 8], 0, &crypto(0, &hello));
        unknown[1..5].copy_from_slice(&0xff00_001du32.to_be_bytes());
        assert_eq!(QuicSniffer::default().push(&unknown), Progress::NotMatched);
        let mut sniffer = QuicSniffer::default();
        let partial = protect(&VERSIONS[0], &[2; 8], 0, &crypto(0, &hello[..10]));
        for _ in 0..MAX_DATAGRAMS {
            assert_eq!(sniffer.push(&partial), Progress::NeedMore);
        }
        assert_eq!(sniffer.push(&partial), Progress::NotMatched);
        let beyond = protect(&VERSIONS[0], &[3; 8], 0, &crypto(MAX_CRYPTO, b"x"));
        assert_eq!(QuicSniffer::default().push(&beyond), Progress::NotMatched);
    }
}
