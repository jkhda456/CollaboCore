//! IKEv1 (RFC 2409; ISAKMP, RFC 2408; the IPsec DOI, RFC 2407), the pieces the initiator of an
//! L2TP/IPsec connection needs, as strongSwan's charon (keyexchange=ikev1, type=transport) has
//! them: messages and their payloads, phase 1 and phase 2 proposals as SA payloads, the keys
//! (SKEYID with a pre-shared key, SKEYID_d, _a, _e and its expansion, Appendix B), the IV chains
//! (hash(g^xi | g^xr), then each message's last ciphertext block; an exchange after phase 1
//! starts at hash(the last phase 1 block | M-ID)), the hashes that authenticate Main Mode,
//! Quick Mode and informational messages, KEYMAT, and NAT-T's NAT-D (RFC 3947).
use std::collections::HashMap;

use ring::{digest, hmac};

use super::super::ikev2::crypto::Cbc;

pub const HEADER: usize = 28;
pub const VERSION: u8 = 0x10;

pub const EXCHANGE_MAIN: u8 = 2;
pub const EXCHANGE_INFORMATIONAL: u8 = 5;
pub const EXCHANGE_QUICK: u8 = 32;
pub const FLAG_ENCRYPTED: u8 = 0x01;

pub const SA: u8 = 1;
pub const PROPOSAL: u8 = 2;
pub const TRANSFORM: u8 = 3;
pub const KE: u8 = 4;
pub const ID: u8 = 5;
pub const HASH: u8 = 8;
pub const NONCE: u8 = 10;
pub const NOTIFY: u8 = 11;
pub const DELETE: u8 = 12;
pub const VENDOR: u8 = 13;
pub const NAT_D: u8 = 20;
pub const NAT_OA: u8 = 21;
pub const NAT_D_DRAFT: u8 = 130;
pub const NAT_OA_DRAFT: u8 = 131;

pub const DOI_IPSEC: u32 = 1;
pub const SITUATION_IDENTITY_ONLY: u32 = 1;
pub const PROTO_ISAKMP: u8 = 1;
pub const PROTO_ESP: u8 = 3;
pub const KEY_IKE: u8 = 1;

/// Phase 1 attributes and their values.
pub const P1_ENCRYPTION: u16 = 1;
pub const P1_HASH: u16 = 2;
pub const P1_AUTH: u16 = 3;
pub const P1_GROUP: u16 = 4;
pub const P1_LIFE_TYPE: u16 = 11;
pub const P1_LIFE_DURATION: u16 = 12;
pub const P1_KEY_LENGTH: u16 = 14;
pub const ENCR_3DES: u16 = 5;
pub const ENCR_AES_CBC: u16 = 7;
pub const HASH_MD5: u16 = 1;
pub const HASH_SHA1: u16 = 2;
pub const HASH_SHA2_256: u16 = 4;
pub const HASH_SHA2_384: u16 = 5;
pub const HASH_SHA2_512: u16 = 6;
pub const AUTH_PSK: u16 = 1;
pub const LIFE_SECONDS: u16 = 1;

/// Phase 2 (ESP) attributes and their values.
pub const P2_LIFE_TYPE: u16 = 1;
pub const P2_LIFE_DURATION: u16 = 2;
pub const P2_GROUP: u16 = 3;
pub const P2_ENCAPSULATION: u16 = 4;
pub const P2_AUTH: u16 = 5;
pub const P2_KEY_LENGTH: u16 = 6;
pub const ESP_3DES: u8 = 3;
pub const ESP_AES_CBC: u8 = 12;
pub const ESP_AUTH_SHA1: u16 = 2;
pub const ESP_AUTH_SHA2_256: u16 = 5;
pub const ESP_AUTH_SHA2_384: u16 = 6;
pub const ESP_AUTH_SHA2_512: u16 = 7;
pub const MODE_UDP_TRANSPORT: u16 = 4;
pub const MODE_UDP_TRANSPORT_DRAFT: u16 = 61444;

pub const ID_IPV4_ADDR: u8 = 1;
pub const ID_FQDN: u8 = 2;
pub const ID_USER_FQDN: u8 = 3;
pub const ID_IPV6_ADDR: u8 = 5;
pub const ID_KEY_ID: u8 = 11;

/// Notify message types.
pub const INVALID_PAYLOAD_TYPE: u16 = 1;
pub const INVALID_EXCHANGE_TYPE: u16 = 7;
pub const NO_PROPOSAL_CHOSEN: u16 = 14;
pub const PAYLOAD_MALFORMED: u16 = 16;
pub const INVALID_KEY_INFORMATION: u16 = 17;
pub const INVALID_ID_INFORMATION: u16 = 18;
pub const AUTHENTICATION_FAILED: u16 = 24;
pub const INVALID_HASH_INFORMATION: u16 = 23;
pub const INITIAL_CONTACT: u16 = 24578;
pub const R_U_THERE: u16 = 36136;
pub const R_U_THERE_ACK: u16 = 36137;

/// Vendor IDs: NAT-T (RFC 3947, its drafts 02, 02\n and 03), DPD (RFC 3706).
pub const VID_NATT_RFC: [u8; 16] = [0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f];
pub const VID_NATT_02: [u8; 16] = [0xcd, 0x60, 0x46, 0x43, 0x35, 0xdf, 0x21, 0xf8, 0x7c, 0xfd, 0xb2, 0xfc, 0x68, 0xb6, 0xa4, 0x48];
pub const VID_NATT_02N: [u8; 16] = [0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e, 0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f];
pub const VID_NATT_03: [u8; 16] = [0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f, 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56];
pub const VID_DPD: [u8; 16] = [0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00];

pub fn notify_name(kind: u16) -> String {
    match kind {
        INVALID_PAYLOAD_TYPE => "INVALID_PAYLOAD_TYPE".into(),
        INVALID_EXCHANGE_TYPE => "INVALID_EXCHANGE_TYPE".into(),
        NO_PROPOSAL_CHOSEN => "NO_PROPOSAL_CHOSEN".into(),
        PAYLOAD_MALFORMED => "PAYLOAD_MALFORMED".into(),
        INVALID_KEY_INFORMATION => "INVALID_KEY_INFORMATION".into(),
        INVALID_ID_INFORMATION => "INVALID_ID_INFORMATION".into(),
        INVALID_HASH_INFORMATION => "INVALID_HASH_INFORMATION".into(),
        AUTHENTICATION_FAILED => "AUTHENTICATION_FAILED".into(),
        other => format!("notify {other}"),
    }
}

// ---- messages ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub icookie: [u8; 8],
    pub rcookie: [u8; 8],
    pub next: u8,
    pub exchange: u8,
    pub flags: u8,
    pub message_id: u32,
}

impl Header {
    pub fn parse(data: &[u8]) -> Option<Header> {
        if data.len() < HEADER || data[17] >> 4 != 1 {
            return None;
        }
        Some(Header {
            icookie: data[..8].try_into().unwrap(),
            rcookie: data[8..16].try_into().unwrap(),
            next: data[16],
            exchange: data[18],
            flags: data[19],
            message_id: u32::from_be_bytes(data[20..24].try_into().unwrap()),
        })
    }

    fn encode(&self, length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER);
        out.extend_from_slice(&self.icookie);
        out.extend_from_slice(&self.rcookie);
        out.extend_from_slice(&[self.next, VERSION, self.exchange, self.flags]);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&(length as u32).to_be_bytes());
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Payload {
    pub kind: u8,
    pub body: Vec<u8>,
}

impl Payload {
    pub fn new(kind: u8, body: Vec<u8>) -> Payload {
        Payload { kind, body }
    }
}

/// The payloads with their generic headers, chained.
pub fn encode_chain(payloads: &[Payload]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, payload) in payloads.iter().enumerate() {
        let next = payloads.get(i + 1).map(|p| p.kind).unwrap_or(0);
        out.extend_from_slice(&[next, 0]);
        out.extend_from_slice(&((payload.body.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(&payload.body);
    }
    out
}

/// The chain starting with `first` (what follows it, padding, is left).
pub fn parse_chain(mut first: u8, mut data: &[u8]) -> Result<Vec<Payload>, String> {
    let mut payloads = Vec::new();
    while first != 0 {
        if data.len() < 4 {
            return Err("a truncated payload".into());
        }
        let length = u16::from_be_bytes([data[2], data[3]]) as usize;
        if length < 4 || length > data.len() {
            return Err(format!("a payload of type {first} with a wrong length"));
        }
        payloads.push(Payload { kind: first, body: data[4..length].to_vec() });
        first = data[0];
        data = &data[length..];
        if payloads.len() > 64 {
            return Err("too many payloads".into());
        }
    }
    Ok(payloads)
}

/// A message in the clear (phase 1's first four).
pub fn encode_plain(header: &Header, payloads: &[Payload]) -> Vec<u8> {
    let mut header = header.clone();
    header.next = payloads.first().map(|p| p.kind).unwrap_or(0);
    header.flags &= !FLAG_ENCRYPTED;
    let body = encode_chain(payloads);
    let mut out = header.encode(HEADER + body.len());
    out.extend(body);
    out
}

// ---- attributes and proposals ---------------------------------------------------------------

fn attribute(out: &mut Vec<u8>, kind: u16, value: u32) {
    if value <= 0xffff {
        out.extend_from_slice(&(0x8000 | kind).to_be_bytes());
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Attributes: (type, value) — a long value read as a number when it is at most 4 bytes.
fn attributes(mut data: &[u8]) -> Result<Vec<(u16, u32)>, String> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let kind = u16::from_be_bytes([data[0], data[1]]);
        if kind & 0x8000 != 0 {
            out.push((kind & 0x7fff, u16::from_be_bytes([data[2], data[3]]) as u32));
            data = &data[4..];
        } else {
            let length = u16::from_be_bytes([data[2], data[3]]) as usize;
            let value = data.get(4..4 + length).ok_or("a truncated attribute")?;
            let number = if length <= 4 { value.iter().fold(0u32, |acc, b| acc << 8 | *b as u32) } else { u32::MAX };
            out.push((kind, number));
            data = &data[4 + length..];
        }
    }
    Ok(out)
}

/// A phase 1 transform: what the ISAKMP SA is protected with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IkeTransform {
    pub encr: u16,
    pub key_bits: Option<u16>,
    pub hash: u16,
    pub group: u16,
    pub auth: u16,
    pub lifetime: u32,
}

impl IkeTransform {
    pub fn describe(&self) -> String {
        let encr = match (self.encr, self.key_bits) {
            (ENCR_AES_CBC, bits) => format!("AES_CBC_{}", bits.unwrap_or(128)),
            (ENCR_3DES, _) => "3DES_CBC".into(),
            (other, _) => format!("encryption {other}"),
        };
        format!("{encr}/{}/{}", hash_name(self.hash), super::super::ikev2::crypto::group_name(self.group))
    }
}

/// A phase 2 transform: ESP's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EspTransform {
    pub encr: u8,
    pub key_bits: Option<u16>,
    pub auth: u16,
    pub group: Option<u16>,
    pub lifetime: u32,
    pub mode: u16,
}

impl EspTransform {
    pub fn describe(&self) -> String {
        let encr = match (self.encr, self.key_bits) {
            (ESP_AES_CBC, bits) => format!("AES_CBC_{}", bits.unwrap_or(128)),
            (ESP_3DES, _) => "3DES_CBC".into(),
            (other, _) => format!("ESP transform {other}"),
        };
        let auth = match self.auth {
            ESP_AUTH_SHA1 => "HMAC_SHA1_96",
            ESP_AUTH_SHA2_256 => "HMAC_SHA2_256_128",
            ESP_AUTH_SHA2_384 => "HMAC_SHA2_384_192",
            ESP_AUTH_SHA2_512 => "HMAC_SHA2_512_256",
            _ => "HMAC_?",
        };
        format!("{encr}/{auth}")
    }

    /// The encryption key's and integrity key's sizes.
    pub fn key_sizes(&self) -> (usize, usize) {
        let encr = if self.encr == ESP_3DES { 24 } else { self.key_bits.unwrap_or(128) as usize / 8 };
        let integ = match self.auth {
            ESP_AUTH_SHA1 => 20,
            ESP_AUTH_SHA2_256 => 32,
            ESP_AUTH_SHA2_384 => 48,
            _ => 64,
        };
        (encr, integ)
    }

    /// IKEv2's numbers for the same algorithms (the ESP code is IKEv2's).
    pub fn ikev2(&self) -> (super::super::ikev2::crypto::Transform, u16) {
        use super::super::ikev2::crypto as v2;
        let encr = v2::Transform { kind: v2::TYPE_ENCR, id: if self.encr == ESP_3DES { v2::ENCR_3DES } else { v2::ENCR_AES_CBC }, bits: self.key_bits };
        let integ = match self.auth {
            ESP_AUTH_SHA1 => v2::AUTH_HMAC_SHA1_96,
            ESP_AUTH_SHA2_256 => v2::AUTH_HMAC_SHA2_256_128,
            ESP_AUTH_SHA2_384 => v2::AUTH_HMAC_SHA2_384_192,
            _ => v2::AUTH_HMAC_SHA2_512_256,
        };
        (encr, integ)
    }
}

pub fn hash_name(hash: u16) -> &'static str {
    match hash {
        HASH_MD5 => "MD5",
        HASH_SHA1 => "SHA1",
        HASH_SHA2_256 => "SHA2_256",
        HASH_SHA2_384 => "SHA2_384",
        HASH_SHA2_512 => "SHA2_512",
        _ => "hash ?",
    }
}

/// Phase 1's SA payload body: one proposal (ISAKMP), every transform in it (charon's IKEv1
/// proposals, each combination one transform).
pub fn phase1_sa(transforms: &[IkeTransform]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for (i, t) in transforms.iter().enumerate() {
        let mut body = vec![(i + 1) as u8, KEY_IKE, 0, 0];
        attribute(&mut body, P1_ENCRYPTION, t.encr as u32);
        if let Some(bits) = t.key_bits {
            attribute(&mut body, P1_KEY_LENGTH, bits as u32);
        }
        attribute(&mut body, P1_HASH, t.hash as u32);
        attribute(&mut body, P1_AUTH, t.auth as u32);
        attribute(&mut body, P1_GROUP, t.group as u32);
        attribute(&mut body, P1_LIFE_TYPE, LIFE_SECONDS as u32);
        attribute(&mut body, P1_LIFE_DURATION, t.lifetime);
        encoded.push(Payload::new(TRANSFORM, body));
    }
    sa_body(PROTO_ISAKMP, &[], encoded)
}

/// Phase 2's SA payload body: one ESP proposal with this end's SPI.
pub fn phase2_sa(spi: u32, transforms: &[EspTransform]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for (i, t) in transforms.iter().enumerate() {
        let mut body = vec![(i + 1) as u8, t.encr, 0, 0];
        attribute(&mut body, P2_LIFE_TYPE, LIFE_SECONDS as u32);
        attribute(&mut body, P2_LIFE_DURATION, t.lifetime);
        if let Some(group) = t.group {
            attribute(&mut body, P2_GROUP, group as u32);
        }
        attribute(&mut body, P2_ENCAPSULATION, t.mode as u32);
        attribute(&mut body, P2_AUTH, t.auth as u32);
        if let Some(bits) = t.key_bits {
            attribute(&mut body, P2_KEY_LENGTH, bits as u32);
        }
        encoded.push(Payload::new(TRANSFORM, body));
    }
    sa_body(PROTO_ESP, &spi.to_be_bytes(), encoded)
}

fn sa_body(protocol: u8, spi: &[u8], transforms: Vec<Payload>) -> Vec<u8> {
    let mut proposal = vec![1, protocol, spi.len() as u8, transforms.len() as u8];
    proposal.extend_from_slice(spi);
    proposal.extend(encode_chain(&transforms));
    let mut body = DOI_IPSEC.to_be_bytes().to_vec();
    body.extend_from_slice(&SITUATION_IDENTITY_ONLY.to_be_bytes());
    body.extend(encode_chain(&[Payload::new(PROPOSAL, proposal)]));
    body
}

/// The proposal the server chose: its protocol, SPI and transform (id, attributes).
fn chosen(body: &[u8]) -> Result<(u8, Vec<u8>, u8, Vec<(u16, u32)>), String> {
    if body.len() < 8 {
        return Err("a truncated SA".into());
    }
    let proposals = parse_chain(PROPOSAL, &body[8..])?;
    let proposal = proposals.first().ok_or("an SA without a proposal")?;
    let p = &proposal.body;
    if p.len() < 4 {
        return Err("a truncated proposal".into());
    }
    let (protocol, spi_size, count) = (p[1], p[2] as usize, p[3]);
    let spi = p.get(4..4 + spi_size).ok_or("a truncated proposal")?.to_vec();
    if count != 1 {
        return Err(format!("the server's SA has {count} transforms, not the one it chose"));
    }
    let transforms = parse_chain(TRANSFORM, &p[4 + spi_size..])?;
    let t = &transforms.first().ok_or("a proposal without a transform")?.body;
    if t.len() < 4 {
        return Err("a truncated transform".into());
    }
    Ok((protocol, spi, t[1], attributes(&t[4..])?))
}

/// The phase 1 transform in the server's SA, one of ours.
pub fn phase1_chosen(body: &[u8], ours: &[IkeTransform]) -> Result<IkeTransform, String> {
    let (protocol, _, id, attributes) = chosen(body)?;
    if protocol != PROTO_ISAKMP || id != KEY_IKE {
        return Err("the server's SA is not ISAKMP's".into());
    }
    let get = |kind: u16| attributes.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v);
    let found = ours.iter().find(|t| {
        get(P1_ENCRYPTION) == Some(t.encr as u32)
            && get(P1_KEY_LENGTH).map(|b| b as u16) == t.key_bits
            && get(P1_HASH) == Some(t.hash as u32)
            && get(P1_GROUP) == Some(t.group as u32)
            && get(P1_AUTH) == Some(t.auth as u32)
    });
    let mut chosen = *found.ok_or("the server chose a transform this end did not offer")?;
    if let Some(life) = get(P1_LIFE_DURATION).filter(|_| get(P1_LIFE_TYPE) == Some(LIFE_SECONDS as u32)) {
        chosen.lifetime = life;
    }
    Ok(chosen)
}

/// The ESP transform in the server's SA (one of ours) and its SPI.
pub fn phase2_chosen(body: &[u8], ours: &[EspTransform]) -> Result<(EspTransform, u32), String> {
    let (protocol, spi, id, attributes) = chosen(body)?;
    if protocol != PROTO_ESP {
        return Err("the server's quick mode SA is not ESP".into());
    }
    let spi = <[u8; 4]>::try_from(spi.as_slice()).map(u32::from_be_bytes).map_err(|_| "the server's ESP SPI is not 4 bytes")?;
    let get = |kind: u16| attributes.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v);
    let found = ours.iter().find(|t| {
        id == t.encr && get(P2_KEY_LENGTH).map(|b| b as u16) == t.key_bits && get(P2_AUTH) == Some(t.auth as u32) && get(P2_GROUP).map(|g| g as u16) == t.group
    });
    let mut chosen = *found.ok_or("the server chose an ESP transform this end did not offer")?;
    if let Some(mode) = get(P2_ENCAPSULATION) {
        chosen.mode = mode as u16;
    }
    if let Some(life) = get(P2_LIFE_DURATION).filter(|_| get(P2_LIFE_TYPE).is_none_or(|t| t == LIFE_SECONDS as u32)) {
        chosen.lifetime = life;
    }
    Ok((chosen, spi))
}

/// A notify payload's body: DOI, protocol, SPI, type, data.
pub fn notify(protocol: u8, spi: &[u8], kind: u16, data: &[u8]) -> Payload {
    let mut body = DOI_IPSEC.to_be_bytes().to_vec();
    body.extend_from_slice(&[protocol, spi.len() as u8]);
    body.extend_from_slice(&kind.to_be_bytes());
    body.extend_from_slice(spi);
    body.extend_from_slice(data);
    Payload::new(NOTIFY, body)
}

/// A notify's (protocol, SPI, type, data).
pub fn parse_notify(body: &[u8]) -> Option<(u8, Vec<u8>, u16, Vec<u8>)> {
    if body.len() < 8 {
        return None;
    }
    let (protocol, spi_size) = (body[4], body[5] as usize);
    let kind = u16::from_be_bytes([body[6], body[7]]);
    let spi = body.get(8..8 + spi_size)?.to_vec();
    Some((protocol, spi, kind, body[8 + spi_size..].to_vec()))
}

pub fn delete(protocol: u8, spis: &[Vec<u8>]) -> Payload {
    let mut body = DOI_IPSEC.to_be_bytes().to_vec();
    body.extend_from_slice(&[protocol, spis.first().map(|s| s.len()).unwrap_or(0) as u8]);
    body.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for spi in spis {
        body.extend_from_slice(spi);
    }
    Payload::new(DELETE, body)
}

/// A delete's (protocol, SPIs).
pub fn parse_delete(body: &[u8]) -> Option<(u8, Vec<Vec<u8>>)> {
    if body.len() < 8 {
        return None;
    }
    let (protocol, size, count) = (body[4], body[5] as usize, u16::from_be_bytes([body[6], body[7]]) as usize);
    let spis = (0..count).map(|i| body.get(8 + i * size..8 + (i + 1) * size).map(<[u8]>::to_vec)).collect::<Option<Vec<_>>>()?;
    Some((protocol, spis))
}

/// An ID payload's body: type, protocol, port, data.
pub fn id_body(kind: u8, protocol: u8, port: u16, data: &[u8]) -> Vec<u8> {
    let mut body = vec![kind, protocol];
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(data);
    body
}

// ---- keys ------------------------------------------------------------------------------------

pub fn hmac_algorithm(hash: u16) -> hmac::Algorithm {
    match hash {
        HASH_SHA2_256 => hmac::HMAC_SHA256,
        HASH_SHA2_384 => hmac::HMAC_SHA384,
        HASH_SHA2_512 => hmac::HMAC_SHA512,
        _ => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    }
}

pub fn prf(hash: u16, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let key = hmac::Key::new(hmac_algorithm(hash), key);
    let mut context = hmac::Context::with_key(&key);
    for part in parts {
        context.update(part);
    }
    context.sign().as_ref().to_vec()
}

pub fn hash(hash: u16, parts: &[&[u8]]) -> Vec<u8> {
    let algorithm = match hash {
        HASH_SHA2_256 => &digest::SHA256,
        HASH_SHA2_384 => &digest::SHA384,
        HASH_SHA2_512 => &digest::SHA512,
        _ => &digest::SHA1_FOR_LEGACY_USE_ONLY,
    };
    let mut context = digest::Context::new(algorithm);
    for part in parts {
        context.update(part);
    }
    context.finish().as_ref().to_vec()
}

/// NAT-D: HASH(CKY-I | CKY-R | IP | port).
pub fn nat_d(hash_alg: u16, icookie: &[u8; 8], rcookie: &[u8; 8], address: std::net::SocketAddr) -> Vec<u8> {
    let ip = match address.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    hash(hash_alg, &[icookie, rcookie, &ip, &address.port().to_be_bytes()])
}

/// The ISAKMP SA's keys and IV chains.
pub struct Keys {
    pub transform: IkeTransform,
    pub skeyid: Vec<u8>,
    pub skeyid_d: Vec<u8>,
    pub skeyid_a: Vec<u8>,
    cipher: Cbc,
    /// Phase 1's IV chain (its last block, once phase 1 is done), and every other exchange's.
    phase1_iv: Vec<u8>,
    ivs: HashMap<u32, Vec<u8>>,
}

pub struct Derivation<'a> {
    pub psk: &'a [u8],
    pub ni: &'a [u8],
    pub nr: &'a [u8],
    pub gxy: &'a [u8],
    pub gxi: &'a [u8],
    pub gxr: &'a [u8],
    pub icookie: &'a [u8; 8],
    pub rcookie: &'a [u8; 8],
}

impl Keys {
    pub fn derive(transform: IkeTransform, d: Derivation) -> Keys {
        let h = transform.hash;
        // SKEYID = prf(pre-shared-key, Ni_b | Nr_b)
        let skeyid = prf(h, d.psk, &[d.ni, d.nr]);
        let skeyid_d = prf(h, &skeyid, &[d.gxy, d.icookie, d.rcookie, &[0]]);
        let skeyid_a = prf(h, &skeyid, &[&skeyid_d, d.gxy, d.icookie, d.rcookie, &[1]]);
        let skeyid_e = prf(h, &skeyid, &[&skeyid_a, d.gxy, d.icookie, d.rcookie, &[2]]);
        let des3 = transform.encr == ENCR_3DES;
        let key_size = if des3 { 24 } else { transform.key_bits.unwrap_or(128) as usize / 8 };
        // Ka = K1 | K2 | ..., K1 = prf(SKEYID_e, 0), K2 = prf(SKEYID_e, K1) (Appendix B)
        let ka = if skeyid_e.len() >= key_size {
            skeyid_e[..key_size].to_vec()
        } else {
            let mut ka = Vec::new();
            let mut last = vec![0u8];
            while ka.len() < key_size {
                last = prf(h, &skeyid_e, &[&last]);
                ka.extend_from_slice(&last);
            }
            ka.truncate(key_size);
            ka
        };
        let cipher = Cbc::new(des3, &ka);
        let mut phase1_iv = hash(h, &[d.gxi, d.gxr]);
        phase1_iv.truncate(cipher.block_size());
        Keys { transform, skeyid, skeyid_d, skeyid_a, cipher, phase1_iv, ivs: HashMap::new() }
    }

    fn iv(&mut self, message_id: u32) -> Vec<u8> {
        if message_id == 0 {
            return self.phase1_iv.clone();
        }
        let block = self.cipher.block_size();
        let phase1 = self.phase1_iv.clone();
        let h = self.transform.hash;
        self.ivs
            .entry(message_id)
            .or_insert_with(|| {
                let mut iv = hash(h, &[&phase1, &message_id.to_be_bytes()]);
                iv.truncate(block);
                iv
            })
            .clone()
    }

    fn set_iv(&mut self, message_id: u32, last: &[u8]) {
        if message_id == 0 {
            self.phase1_iv = last.to_vec();
        } else {
            if self.ivs.len() > 32 {
                self.ivs.clear();
            }
            self.ivs.insert(message_id, last.to_vec());
        }
    }

    /// An encrypted message: the payloads padded to the block (with zeros), under the
    /// exchange's IV, which then moves on.
    pub fn encrypt(&mut self, header: &Header, payloads: &[Payload]) -> Vec<u8> {
        let mut header = header.clone();
        header.next = payloads.first().map(|p| p.kind).unwrap_or(0);
        header.flags |= FLAG_ENCRYPTED;
        let mut plain = encode_chain(payloads);
        let block = self.cipher.block_size();
        let pad = (block - plain.len() % block) % block;
        plain.extend(std::iter::repeat_n(0u8, pad));
        let iv = self.iv(header.message_id);
        let ciphertext = self.cipher.encrypt(&iv, &plain);
        self.set_iv(header.message_id, &ciphertext[ciphertext.len() - block..]);
        let mut out = header.encode(HEADER + ciphertext.len());
        out.extend(ciphertext);
        out
    }

    /// An encrypted message's payloads (None: it does not decrypt to a payload chain).
    pub fn decrypt(&mut self, data: &[u8]) -> Option<(Header, Vec<Payload>)> {
        let header = Header::parse(data)?;
        let length = (u32::from_be_bytes(data[24..28].try_into().ok()?) as usize).min(data.len());
        let ciphertext = data.get(HEADER..length)?;
        let iv = self.iv(header.message_id);
        let plain = self.cipher.decrypt(&iv, ciphertext)?;
        let payloads = parse_chain(header.next, &plain).ok()?;
        let block = self.cipher.block_size();
        self.set_iv(header.message_id, &ciphertext[ciphertext.len() - block..]);
        Some((header, payloads))
    }

    /// Forgets an exchange's IV (it is over).
    pub fn forget(&mut self, message_id: u32) {
        self.ivs.remove(&message_id);
    }

    /// prf(SKEYID_a, parts): Quick Mode's and informational messages' hashes.
    pub fn hash_a(&self, parts: &[&[u8]]) -> Vec<u8> {
        prf(self.transform.hash, &self.skeyid_a, parts)
    }

    /// prf(SKEYID, parts): Main Mode's HASH_I and HASH_R.
    pub fn hash_main(&self, parts: &[&[u8]]) -> Vec<u8> {
        prf(self.transform.hash, &self.skeyid, parts)
    }

    /// KEYMAT for one SPI: prf(SKEYID_d, [g^xy |] protocol | SPI | Ni_b | Nr_b), expanded.
    pub fn keymat(&self, gxy: Option<&[u8]>, protocol: u8, spi: u32, ni: &[u8], nr: &[u8], length: usize) -> Vec<u8> {
        let h = self.transform.hash;
        let gxy = gxy.unwrap_or(&[]);
        let spi = spi.to_be_bytes();
        let mut out = Vec::new();
        let mut last: Vec<u8> = Vec::new();
        while out.len() < length {
            last = prf(h, &self.skeyid_d, &[&last, gxy, &[protocol], &spi, ni, nr]);
            out.extend_from_slice(&last);
        }
        out.truncate(length);
        out
    }
}

/// The message after its HASH payload (generic headers included, padding not): what Quick
/// Mode's and informational hashes cover.
pub fn after_hash(payloads: &[Payload]) -> Vec<u8> {
    encode_chain(payloads.get(1..).unwrap_or(&[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposals_round_trip() {
        let ours = [
            IkeTransform { encr: ENCR_AES_CBC, key_bits: Some(256), hash: HASH_SHA2_256, group: 14, auth: AUTH_PSK, lifetime: 10800 },
            IkeTransform { encr: ENCR_3DES, key_bits: None, hash: HASH_SHA1, group: 2, auth: AUTH_PSK, lifetime: 10800 },
        ];
        let sa = phase1_sa(&ours);
        // The server's answer: the second transform alone, with a lifetime of its own.
        let mut answer = vec![1, KEY_IKE, 0, 0];
        attribute(&mut answer, P1_ENCRYPTION, ENCR_3DES as u32);
        attribute(&mut answer, P1_HASH, HASH_SHA1 as u32);
        attribute(&mut answer, P1_AUTH, AUTH_PSK as u32);
        attribute(&mut answer, P1_GROUP, 2);
        attribute(&mut answer, P1_LIFE_TYPE, 1);
        attribute(&mut answer, P1_LIFE_DURATION, 86400);
        let chosen = phase1_chosen(&sa_body(PROTO_ISAKMP, &[], vec![Payload::new(TRANSFORM, answer)]), &ours).unwrap();
        assert_eq!(chosen, IkeTransform { lifetime: 86400, ..ours[1] });
        assert!(phase1_chosen(&sa, &ours).is_err());
        let esp = [EspTransform { encr: ESP_AES_CBC, key_bits: Some(128), auth: ESP_AUTH_SHA1, group: None, lifetime: 3600, mode: MODE_UDP_TRANSPORT }];
        let (back, spi) = phase2_chosen(&phase2_sa(0x1234_5678, &esp), &esp).unwrap();
        assert_eq!((back, spi), (esp[0], 0x1234_5678));
        assert_eq!(esp[0].key_sizes(), (16, 20));
    }

    #[test]
    fn chains_and_crypto() {
        let payloads = vec![Payload::new(HASH, vec![1; 20]), Payload::new(NONCE, vec![2; 16]), Payload::new(ID, id_body(ID_IPV4_ADDR, 17, 1701, &[10, 0, 0, 1]))];
        let chain = encode_chain(&payloads);
        assert_eq!(parse_chain(HASH, &chain).unwrap(), payloads);
        assert_eq!(after_hash(&payloads), encode_chain(&payloads[1..]));
        let transform = IkeTransform { encr: ENCR_AES_CBC, key_bits: Some(256), hash: HASH_SHA1, group: 2, auth: AUTH_PSK, lifetime: 10800 };
        let d = Derivation { psk: b"psk", ni: &[1; 16], nr: &[2; 16], gxy: &[3; 128], gxi: &[4; 128], gxr: &[5; 128], icookie: &[6; 8], rcookie: &[7; 8] };
        let mut a = Keys::derive(transform, Derivation { ..d });
        let mut b = Keys::derive(transform, d);
        // SHA-1's 20 bytes are expanded for AES-256's 32 (Appendix B).
        let header = Header { icookie: [6; 8], rcookie: [7; 8], next: 0, exchange: EXCHANGE_MAIN, flags: 0, message_id: 0 };
        for _ in 0..2 {
            let message = a.encrypt(&header, &payloads);
            assert_eq!(message.len() % 16, HEADER % 16);
            let (back, decrypted) = b.decrypt(&message).unwrap();
            assert_eq!((back.next, decrypted), (HASH, payloads.clone()));
        }
        // Another exchange: its own IV from phase 1's last block.
        let quick = Header { exchange: EXCHANGE_QUICK, message_id: 77, ..header };
        let message = a.encrypt(&quick, &payloads);
        assert_eq!(b.decrypt(&message).unwrap().1, payloads);
        assert_eq!(a.keymat(None, PROTO_ESP, 5, &[1], &[2], 52).len(), 52);
    }
}
