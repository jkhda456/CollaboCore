//! IKEv2 messages (RFC 7296 §3): the header, the payload chain and each payload this client
//! sends or reads, the Encrypted payload (§3.14) and its fragments (RFC 7383), and traffic
//! selectors as address ranges.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::crypto::Protection;
use crate::vpn::Cidr;

pub const IKE_SA_INIT: u8 = 34;
pub const IKE_AUTH: u8 = 35;
pub const CREATE_CHILD_SA: u8 = 36;
pub const INFORMATIONAL: u8 = 37;

pub const FLAG_INITIATOR: u8 = 0x08;
pub const FLAG_RESPONSE: u8 = 0x20;

pub const NONE: u8 = 0;
pub const SA: u8 = 33;
pub const KE: u8 = 34;
pub const IDI: u8 = 35;
pub const IDR: u8 = 36;
pub const CERT: u8 = 37;
pub const CERTREQ: u8 = 38;
pub const AUTH: u8 = 39;
pub const NONCE: u8 = 40;
pub const NOTIFY: u8 = 41;
pub const DELETE: u8 = 42;
pub const TSI: u8 = 44;
pub const TSR: u8 = 45;
pub const SK: u8 = 46;
pub const CP: u8 = 47;
pub const EAP: u8 = 48;
pub const SKF: u8 = 53;

// Notify message types: errors, then status.
pub const UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
pub const INVALID_IKE_SPI: u16 = 4;
pub const INVALID_MAJOR_VERSION: u16 = 5;
pub const INVALID_SYNTAX: u16 = 7;
pub const INVALID_MESSAGE_ID: u16 = 9;
pub const INVALID_SPI: u16 = 11;
pub const NO_PROPOSAL_CHOSEN: u16 = 14;
pub const INVALID_KE_PAYLOAD: u16 = 17;
pub const AUTHENTICATION_FAILED: u16 = 24;
pub const SINGLE_PAIR_REQUIRED: u16 = 34;
pub const NO_ADDITIONAL_SAS: u16 = 35;
pub const INTERNAL_ADDRESS_FAILURE: u16 = 36;
pub const FAILED_CP_REQUIRED: u16 = 37;
pub const TS_UNACCEPTABLE: u16 = 38;
pub const INVALID_SELECTORS: u16 = 39;
pub const TEMPORARY_FAILURE: u16 = 43;
pub const CHILD_SA_NOT_FOUND: u16 = 44;
pub const UNACCEPTABLE_ADDRESSES: u16 = 40;
pub const UNEXPECTED_NAT_DETECTED: u16 = 41;
pub const INITIAL_CONTACT: u16 = 16384;
pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
pub const COOKIE: u16 = 16390;
pub const REKEY_SA: u16 = 16393;
pub const MOBIKE_SUPPORTED: u16 = 16396;
pub const ADDITIONAL_IP4_ADDRESS: u16 = 16397;
pub const ADDITIONAL_IP6_ADDRESS: u16 = 16398;
pub const NO_ADDITIONAL_ADDRESSES: u16 = 16399;
pub const UPDATE_SA_ADDRESSES: u16 = 16400;
pub const COOKIE2: u16 = 16401;
pub const AUTH_LIFETIME: u16 = 16403;
pub const MULTIPLE_AUTH_SUPPORTED: u16 = 16404;
pub const ANOTHER_AUTH_FOLLOWS: u16 = 16405;
pub const REDIRECT_SUPPORTED: u16 = 16406;
pub const REDIRECT: u16 = 16407;
pub const REDIRECTED_FROM: u16 = 16408;
pub const EAP_ONLY_AUTHENTICATION: u16 = 16417;
pub const IKEV2_FRAGMENTATION_SUPPORTED: u16 = 16430;
pub const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

pub fn notify_name(kind: u16) -> String {
    match kind {
        UNSUPPORTED_CRITICAL_PAYLOAD => "UNSUPPORTED_CRITICAL_PAYLOAD".into(),
        INVALID_IKE_SPI => "INVALID_IKE_SPI".into(),
        INVALID_MAJOR_VERSION => "INVALID_MAJOR_VERSION".into(),
        INVALID_SYNTAX => "INVALID_SYNTAX".into(),
        INVALID_MESSAGE_ID => "INVALID_MESSAGE_ID".into(),
        INVALID_SPI => "INVALID_SPI".into(),
        NO_PROPOSAL_CHOSEN => "NO_PROPOSAL_CHOSEN".into(),
        INVALID_KE_PAYLOAD => "INVALID_KE_PAYLOAD".into(),
        AUTHENTICATION_FAILED => "AUTHENTICATION_FAILED".into(),
        SINGLE_PAIR_REQUIRED => "SINGLE_PAIR_REQUIRED".into(),
        NO_ADDITIONAL_SAS => "NO_ADDITIONAL_SAS".into(),
        INTERNAL_ADDRESS_FAILURE => "INTERNAL_ADDRESS_FAILURE".into(),
        FAILED_CP_REQUIRED => "FAILED_CP_REQUIRED".into(),
        TS_UNACCEPTABLE => "TS_UNACCEPTABLE".into(),
        INVALID_SELECTORS => "INVALID_SELECTORS".into(),
        TEMPORARY_FAILURE => "TEMPORARY_FAILURE".into(),
        CHILD_SA_NOT_FOUND => "CHILD_SA_NOT_FOUND".into(),
        UNACCEPTABLE_ADDRESSES => "UNACCEPTABLE_ADDRESSES".into(),
        UNEXPECTED_NAT_DETECTED => "UNEXPECTED_NAT_DETECTED".into(),
        other => format!("notify {other}"),
    }
}

// Configuration attributes.
pub const CFG_REQUEST: u8 = 1;
pub const INTERNAL_IP4_ADDRESS: u16 = 1;
pub const INTERNAL_IP4_DNS: u16 = 3;
pub const INTERNAL_IP6_ADDRESS: u16 = 8;
pub const INTERNAL_IP6_DNS: u16 = 10;
pub const INTERNAL_DNS_DOMAIN: u16 = 25;

// ID types.
pub const ID_IPV4_ADDR: u8 = 1;
pub const ID_FQDN: u8 = 2;
pub const ID_RFC822_ADDR: u8 = 3;
pub const ID_IPV6_ADDR: u8 = 5;
pub const ID_DER_ASN1_DN: u8 = 9;
pub const ID_KEY_ID: u8 = 11;

pub const CERT_X509_SIGNATURE: u8 = 4;

pub const HEADER: usize = 28;

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    pub next: u8,
    pub exchange: u8,
    pub flags: u8,
    pub id: u32,
    pub length: u32,
}

impl Header {
    pub fn parse(data: &[u8]) -> Option<Header> {
        if data.len() < HEADER {
            return None;
        }
        Some(Header {
            spi_i: data[0..8].try_into().unwrap(),
            spi_r: data[8..16].try_into().unwrap(),
            next: data[16],
            exchange: data[18],
            flags: data[19],
            id: u32::from_be_bytes(data[20..24].try_into().unwrap()),
            length: u32::from_be_bytes(data[24..28].try_into().unwrap()),
        })
        .filter(|_| data[17] >> 4 == 2)
    }

    pub fn encode(&self, next: u8, length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length);
        out.extend_from_slice(&self.spi_i);
        out.extend_from_slice(&self.spi_r);
        out.push(next);
        out.push(0x20);
        out.push(self.exchange);
        out.push(self.flags);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&(length as u32).to_be_bytes());
        out
    }

    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Payload {
    pub kind: u8,
    pub critical: bool,
    pub body: Vec<u8>,
}

impl Payload {
    pub fn new(kind: u8, body: Vec<u8>) -> Payload {
        Payload { kind, critical: false, body }
    }
}

/// The payloads one after another: the first one's type and the bytes.
pub fn chain(payloads: &[Payload]) -> (u8, Vec<u8>) {
    let mut out = Vec::new();
    for (i, payload) in payloads.iter().enumerate() {
        out.push(payloads.get(i + 1).map(|p| p.kind).unwrap_or(NONE));
        out.push(if payload.critical { 0x80 } else { 0 });
        out.extend_from_slice(&((payload.body.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(&payload.body);
    }
    (payloads.first().map(|p| p.kind).unwrap_or(NONE), out)
}

/// Where an Encrypted (or Encrypted Fragment) payload is in a message.
#[derive(Clone, Copy, Debug)]
pub struct Encrypted {
    pub kind: u8,
    /// Its generic header's offset in the message.
    pub offset: usize,
    /// The first payload inside it.
    pub first: u8,
    pub length: usize,
}

/// A payload chain from `first`: the payloads, and the Encrypted payload if one ends it.
pub fn parse_chain(mut kind: u8, data: &[u8], base: usize) -> Result<(Vec<Payload>, Option<Encrypted>), String> {
    let mut out = Vec::new();
    let mut at = 0;
    while kind != NONE {
        if data.len() < at + 4 {
            return Err("a payload is truncated".into());
        }
        let next = data[at];
        let critical = data[at + 1] & 0x80 != 0;
        let length = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        if length < 4 || at + length > data.len() {
            return Err(format!("payload {kind}'s length is wrong"));
        }
        if kind == SK || kind == SKF {
            return Ok((out, Some(Encrypted { kind, offset: base + at, first: next, length })));
        }
        out.push(Payload { kind, critical, body: data[at + 4..at + length].to_vec() });
        at += length;
        kind = next;
    }
    Ok((out, None))
}

/// A message's header and its (decrypted) payloads.
#[derive(Clone, Debug)]
pub struct Message {
    pub header: Header,
    pub payloads: Vec<Payload>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notify {
    pub protocol: u8,
    pub spi: Vec<u8>,
    pub kind: u16,
    pub data: Vec<u8>,
}

impl Message {
    pub fn find(&self, kind: u8) -> Option<&Payload> {
        self.payloads.iter().find(|p| p.kind == kind)
    }

    pub fn all(&self, kind: u8) -> impl Iterator<Item = &Payload> {
        self.payloads.iter().filter(move |p| p.kind == kind)
    }

    pub fn notifies(&self) -> Vec<Notify> {
        self.all(NOTIFY).filter_map(|p| parse_notify(&p.body)).collect()
    }

    pub fn notify(&self, kind: u16) -> Option<Notify> {
        self.notifies().into_iter().find(|n| n.kind == kind)
    }

    /// The first error notify (types below 16384).
    pub fn error(&self) -> Option<Notify> {
        self.notifies().into_iter().find(|n| n.kind < 16384)
    }
}

/// An unencrypted message (IKE_SA_INIT).
pub fn encode_plain(header: &Header, payloads: &[Payload]) -> Vec<u8> {
    let (first, body) = chain(payloads);
    let mut out = header.encode(first, HEADER + body.len());
    out.extend(body);
    out
}

/// The plaintext of an Encrypted payload: the payloads, padding, the pad length.
fn padded(inner: &[u8], block: usize) -> Vec<u8> {
    let mut plain = inner.to_vec();
    let pad = (block - (inner.len() + 1) % block) % block;
    plain.extend(std::iter::repeat_n(0u8, pad));
    plain.push(pad as u8);
    plain
}

/// A message protected with `protection`: one Encrypted payload, or (`fragment` the largest
/// message to send, and the message bigger) Encrypted Fragment payloads, one message each.
pub fn encode_encrypted(header: &Header, payloads: &[Payload], protection: &Protection, fragment: Option<usize>) -> Vec<Vec<u8>> {
    let (first, inner) = chain(payloads);
    let (block, iv, icv) = (protection.block_size(), protection.iv_size(), protection.icv_size());
    let plain = padded(&inner, block);
    let whole = HEADER + 4 + iv + plain.len() + icv;
    if let Some(limit) = fragment.filter(|limit| whole > *limit) {
        let room = limit.saturating_sub(HEADER + 8 + iv + icv);
        let chunk = ((room / block) * block).saturating_sub(1).max(16);
        let pieces: Vec<&[u8]> = inner.chunks(chunk).collect();
        let total = pieces.len() as u16;
        return pieces
            .iter()
            .enumerate()
            .map(|(i, piece)| {
                let plain = padded(piece, block);
                let sealed = iv + plain.len() + icv;
                let mut out = header.encode(SKF, HEADER + 8 + sealed);
                out.push(if i == 0 { first } else { NONE });
                out.push(0);
                out.extend_from_slice(&((8 + sealed) as u16).to_be_bytes());
                out.extend_from_slice(&(i as u16 + 1).to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
                let body = protection.seal(&out, &plain);
                out.extend(body);
                out
            })
            .collect();
    }
    let mut out = header.encode(SK, whole);
    out.push(first);
    out.push(0);
    out.extend_from_slice(&((4 + iv + plain.len() + icv) as u16).to_be_bytes());
    let body = protection.seal(&out, &plain);
    out.extend(body);
    vec![out]
}

/// The inner payload bytes of a message's Encrypted payload (or of one fragment). (It must be
/// the last payload: what follows it is no part of what is authenticated.)
pub fn decrypt(message: &[u8], encrypted: &Encrypted, protection: &Protection) -> Option<Vec<u8>> {
    let start = encrypted.offset + if encrypted.kind == SKF { 8 } else { 4 };
    let end = encrypted.offset + encrypted.length;
    let mut plain = protection.open(message.get(..start)?, message.get(start..end)?)?;
    let pad = *plain.last()? as usize;
    if pad + 1 > plain.len() {
        return None;
    }
    plain.truncate(plain.len() - pad - 1);
    Some(plain)
}

/// An Encrypted Fragment payload's number and total.
pub fn fragment_numbers(message: &[u8], encrypted: &Encrypted) -> Option<(u16, u16)> {
    let at = encrypted.offset + 4;
    let bytes = message.get(at..at + 4)?;
    Some((u16::from_be_bytes([bytes[0], bytes[1]]), u16::from_be_bytes([bytes[2], bytes[3]])))
}

// ---- payload bodies ------------------------------------------------------------------------

pub fn ke(group: u16, data: &[u8]) -> Payload {
    let mut body = group.to_be_bytes().to_vec();
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(data);
    Payload::new(KE, body)
}

pub fn parse_ke(body: &[u8]) -> Option<(u16, &[u8])> {
    (body.len() >= 4).then(|| (u16::from_be_bytes([body[0], body[1]]), &body[4..]))
}

pub fn notify(protocol: u8, spi: &[u8], kind: u16, data: &[u8]) -> Payload {
    let mut body = vec![protocol, spi.len() as u8];
    body.extend_from_slice(&kind.to_be_bytes());
    body.extend_from_slice(spi);
    body.extend_from_slice(data);
    Payload::new(NOTIFY, body)
}

pub fn parse_notify(body: &[u8]) -> Option<Notify> {
    if body.len() < 4 {
        return None;
    }
    let spi_size = body[1] as usize;
    let spi = body.get(4..4 + spi_size)?.to_vec();
    Some(Notify { protocol: body[0], spi, kind: u16::from_be_bytes([body[2], body[3]]), data: body[4 + spi_size..].to_vec() })
}

pub fn auth(method: u8, data: &[u8]) -> Payload {
    let mut body = vec![method, 0, 0, 0];
    body.extend_from_slice(data);
    Payload::new(AUTH, body)
}

pub fn cert(der: &[u8]) -> Payload {
    let mut body = vec![CERT_X509_SIGNATURE];
    body.extend_from_slice(der);
    Payload::new(CERT, body)
}

pub fn certreq(hashes: &[[u8; 20]]) -> Payload {
    let mut body = vec![CERT_X509_SIGNATURE];
    for hash in hashes {
        body.extend_from_slice(hash);
    }
    Payload::new(CERTREQ, body)
}

pub fn delete(protocol: u8, spis: &[Vec<u8>]) -> Payload {
    let size = spis.first().map(|s| s.len()).unwrap_or(0);
    let mut body = vec![protocol, size as u8];
    body.extend_from_slice(&(spis.len() as u16).to_be_bytes());
    for spi in spis {
        body.extend_from_slice(spi);
    }
    Payload::new(DELETE, body)
}

/// A Delete payload: its protocol and SPIs.
pub fn parse_delete(body: &[u8]) -> Option<(u8, Vec<Vec<u8>>)> {
    if body.len() < 4 {
        return None;
    }
    let (protocol, size) = (body[0], body[1] as usize);
    let count = u16::from_be_bytes([body[2], body[3]]) as usize;
    if size == 0 {
        return Some((protocol, Vec::new()));
    }
    let spis = body[4..].chunks(size).take(count).filter(|s| s.len() == size).map(|s| s.to_vec()).collect();
    Some((protocol, spis))
}

/// A configuration payload: its type and attributes.
pub fn cp(cfg_type: u8, attributes: &[(u16, Vec<u8>)]) -> Payload {
    let mut body = vec![cfg_type, 0, 0, 0];
    for (kind, value) in attributes {
        body.extend_from_slice(&(kind & 0x7fff).to_be_bytes());
        body.extend_from_slice(&(value.len() as u16).to_be_bytes());
        body.extend_from_slice(value);
    }
    Payload::new(CP, body)
}

pub fn parse_cp(body: &[u8]) -> Option<(u8, Vec<(u16, Vec<u8>)>)> {
    if body.len() < 4 {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = &body[4..];
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]) & 0x7fff;
        let length = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let value = rest.get(4..4 + length)?;
        out.push((kind, value.to_vec()));
        rest = &rest[4 + length..];
    }
    Some((body[0], out))
}

// ---- traffic selectors ---------------------------------------------------------------------

pub const TS_IPV4_ADDR_RANGE: u8 = 7;
pub const TS_IPV6_ADDR_RANGE: u8 = 8;

/// A traffic selector: an address range, a protocol (0 any) and a port range.
#[derive(Clone, Debug, PartialEq)]
pub struct Selector {
    pub protocol: u8,
    pub ports: (u16, u16),
    pub start: IpAddr,
    pub end: IpAddr,
}

impl Selector {
    pub fn from_cidr(cidr: Cidr) -> Selector {
        let network = cidr.network().address;
        let end = match network {
            IpAddr::V4(v4) => {
                let host = if cidr.prefix == 0 { u32::MAX } else { u32::MAX >> cidr.prefix };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) | if cidr.prefix >= 32 { 0 } else { host }))
            }
            IpAddr::V6(v6) => {
                let host = if cidr.prefix == 0 { u128::MAX } else if cidr.prefix >= 128 { 0 } else { u128::MAX >> cidr.prefix };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) | host))
            }
        };
        Selector { protocol: 0, ports: (0, 65535), start: network, end }
    }

    /// Everything of one family: 0.0.0.0/0 or ::/0.
    pub fn any(ipv6: bool) -> Selector {
        Selector::from_cidr(Cidr { address: if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }, prefix: 0 })
    }

    pub fn host(ip: IpAddr) -> Selector {
        Selector { protocol: 0, ports: (0, 65535), start: ip, end: ip }
    }

    /// The range as networks.
    pub fn cidrs(&self) -> Vec<Cidr> {
        match (self.start, self.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => range_cidrs(u32::from(start) as u128, u32::from(end) as u128, 32).into_iter().map(|(a, p)| Cidr { address: IpAddr::V4(Ipv4Addr::from(a as u32)), prefix: p }).collect(),
            (IpAddr::V6(start), IpAddr::V6(end)) => range_cidrs(u128::from(start), u128::from(end), 128).into_iter().map(|(a, p)| Cidr { address: IpAddr::V6(Ipv6Addr::from(a)), prefix: p }).collect(),
            _ => Vec::new(),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.start, self.end, ip) {
            (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(ip)) => (u32::from(s)..=u32::from(e)).contains(&u32::from(ip)),
            (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(ip)) => (u128::from(s)..=u128::from(e)).contains(&u128::from(ip)),
            _ => false,
        }
    }
}

/// The fewest networks that cover start..=end exactly (start <= end, both of `bits` bits).
fn range_cidrs(mut start: u128, end: u128, bits: u32) -> Vec<(u128, u8)> {
    // The last address of the block of 2^size addresses at start (start is aligned to it).
    let last = |start: u128, size: u32| if size >= 128 { u128::MAX } else { start + ((1u128 << size) - 1) };
    let mut out = Vec::new();
    loop {
        let mut size = if start == 0 { bits } else { start.trailing_zeros().min(bits) };
        while last(start, size) > end {
            size -= 1;
        }
        out.push((start, (bits - size) as u8));
        if last(start, size) >= end {
            return out;
        }
        start = last(start, size) + 1;
    }
}

pub fn ts(kind: u8, selectors: &[Selector]) -> Payload {
    let mut body = vec![selectors.len() as u8, 0, 0, 0];
    for selector in selectors {
        let (kind, length, start, end) = match (selector.start, selector.end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => (TS_IPV4_ADDR_RANGE, 16u16, s.octets().to_vec(), e.octets().to_vec()),
            (IpAddr::V6(s), IpAddr::V6(e)) => (TS_IPV6_ADDR_RANGE, 40, s.octets().to_vec(), e.octets().to_vec()),
            _ => continue,
        };
        body.push(kind);
        body.push(selector.protocol);
        body.extend_from_slice(&length.to_be_bytes());
        body.extend_from_slice(&selector.ports.0.to_be_bytes());
        body.extend_from_slice(&selector.ports.1.to_be_bytes());
        body.extend(start);
        body.extend(end);
    }
    Payload::new(kind, body)
}

pub fn parse_ts(body: &[u8]) -> Vec<Selector> {
    let mut out = Vec::new();
    let Some(&count) = body.first() else { return out };
    let mut rest = body.get(4..).unwrap_or(&[]);
    for _ in 0..count {
        if rest.len() < 8 {
            break;
        }
        let length = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if length < 8 || length > rest.len() {
            break;
        }
        let ports = (u16::from_be_bytes([rest[4], rest[5]]), u16::from_be_bytes([rest[6], rest[7]]));
        let selector = match (rest[0], length) {
            (TS_IPV4_ADDR_RANGE, 16) => Some((IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&rest[8..12]).unwrap())), IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&rest[12..16]).unwrap())))),
            (TS_IPV6_ADDR_RANGE, 40) => Some((IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&rest[8..24]).unwrap())), IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&rest[24..40]).unwrap())))),
            _ => None,
        };
        if let Some((start, end)) = selector {
            out.push(Selector { protocol: rest[1], ports, start, end });
        }
        rest = &rest[length..];
    }
    out
}

/// A REDIRECT / REDIRECTED_FROM notify's data (RFC 5685 §8): the gateway (an address, or a
/// name) and, after it, a nonce.
pub fn redirect_data(gateway: &str, nonce: &[u8]) -> Vec<u8> {
    let (kind, bytes) = match gateway.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => (1u8, v4.octets().to_vec()),
        Ok(std::net::IpAddr::V6(v6)) => (2u8, v6.octets().to_vec()),
        Err(_) => (3u8, gateway.as_bytes().to_vec()),
    };
    let mut data = vec![kind, bytes.len() as u8];
    data.extend_from_slice(&bytes);
    data.extend_from_slice(nonce);
    data
}

pub fn parse_redirect(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let (&kind, &length) = (data.first()?, data.get(1)?);
    let gateway = data.get(2..2 + length as usize)?;
    let name = match (kind, gateway.len()) {
        (1, 4) => std::net::Ipv4Addr::from(<[u8; 4]>::try_from(gateway).ok()?).to_string(),
        (2, 16) => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(gateway).ok()?).to_string(),
        (3, _) => String::from_utf8(gateway.to_vec()).ok().filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))?,
        _ => return None,
    };
    Some((name, data[2 + length as usize..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::ikev2::crypto::{Protection, Transform, AUTH_HMAC_SHA2_256_128, ENCR_AES_CBC, ENCR_AES_GCM_16, TYPE_ENCR};

    fn sample_header() -> Header {
        Header { spi_i: [1; 8], spi_r: [2; 8], next: 0, exchange: IKE_AUTH, flags: FLAG_INITIATOR, id: 1, length: 0 }
    }

    #[test]
    fn payload_chains_round_trip() {
        let payloads = vec![Payload::new(IDI, [&[ID_FQDN, 0, 0, 0][..], b"client.vpn.test"].concat()), notify(0, &[], INITIAL_CONTACT, &[]), Payload::new(NONCE, vec![7; 32])];
        let message = encode_plain(&sample_header(), &payloads);
        let header = Header::parse(&message).unwrap();
        assert_eq!(header.length as usize, message.len());
        let (parsed, encrypted) = parse_chain(header.next, &message[HEADER..], HEADER).unwrap();
        assert!(encrypted.is_none());
        assert_eq!(parsed, payloads);
        let message = Message { header, payloads: parsed };
        assert_eq!(message.notify(INITIAL_CONTACT).unwrap().kind, INITIAL_CONTACT);
        assert!(message.error().is_none());
    }

    #[test]
    fn encrypted_payloads_and_fragments_open() {
        let suites = [
            Protection::new(Transform { kind: TYPE_ENCR, id: ENCR_AES_CBC, bits: Some(256) }, &[3; 32], Some((AUTH_HMAC_SHA2_256_128, &[4; 32]))),
            Protection::new(Transform { kind: TYPE_ENCR, id: ENCR_AES_GCM_16, bits: Some(128) }, &[5; 20], None),
        ];
        let payloads = vec![Payload::new(CERT, vec![9; 3000]), Payload::new(NONCE, vec![8; 40])];
        for protection in &suites {
            for fragment in [None, Some(1280)] {
                let messages = encode_encrypted(&sample_header(), &payloads, protection, fragment);
                assert_eq!(messages.len(), if fragment.is_some() { 3 } else { 1 });
                let mut inner = Vec::new();
                let mut first = NONE;
                for (i, message) in messages.iter().enumerate() {
                    assert!(message.len() <= fragment.unwrap_or(usize::MAX));
                    let header = Header::parse(message).unwrap();
                    assert_eq!(header.length as usize, message.len());
                    let (outer, encrypted) = parse_chain(header.next, &message[HEADER..], HEADER).unwrap();
                    assert!(outer.is_empty());
                    let encrypted = encrypted.unwrap();
                    if fragment.is_some() {
                        assert_eq!(fragment_numbers(message, &encrypted), Some((i as u16 + 1, 3)));
                    }
                    if i == 0 {
                        first = encrypted.first;
                    }
                    inner.extend(decrypt(message, &encrypted, protection).unwrap());
                    // Tampered, it does not open.
                    let mut bad = message.clone();
                    let last = bad.len() - 1;
                    bad[last] ^= 1;
                    assert!(decrypt(&bad, &encrypted, protection).is_none());
                }
                assert_eq!(parse_chain(first, &inner, 0).unwrap().0, payloads);
            }
        }
    }

    #[test]
    fn selectors_are_networks() {
        let all = Selector::any(false);
        assert_eq!(all.cidrs(), vec![Cidr::parse("0.0.0.0/0").unwrap()]);
        assert_eq!(Selector::any(true).cidrs(), vec![Cidr::parse("::/0").unwrap()]);
        let range = Selector { protocol: 0, ports: (0, 65535), start: "10.0.0.1".parse().unwrap(), end: "10.0.0.6".parse().unwrap() };
        let names: Vec<String> = range.cidrs().iter().map(|c| c.to_string()).collect();
        assert_eq!(names, ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]);
        let net = Selector::from_cidr(Cidr::parse("10.66.0.0/24").unwrap());
        assert_eq!(net.end, "10.66.0.255".parse::<IpAddr>().unwrap());
        assert!(net.contains("10.66.0.9".parse().unwrap()));
        let payload = ts(TSR, &[net.clone(), Selector::host("fd00::1".parse().unwrap())]);
        assert_eq!(parse_ts(&payload.body), vec![net, Selector::host("fd00::1".parse().unwrap())]);
    }
}
