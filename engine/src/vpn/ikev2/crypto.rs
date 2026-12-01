//! IKEv2's algorithms (RFC 7296 §3.3, IANA's transform registry), as this client offers and
//! takes them:
//!
//!   encryption   AES-CBC 128/192/256 and 3DES (with an HMAC), AES-GCM with a 16-byte ICV
//!                (128/256) and ChaCha20-Poly1305 (RFC 5282, RFC 7634: a 4-byte salt from the
//!                key material, an 8-byte IV); for the IKE SA's encrypted payload and for ESP
//!   integrity    HMAC-SHA1-96, HMAC-SHA2-256-128, -384-192, -512-256
//!   TYPE_PRF          HMAC-SHA1, HMAC-SHA2-256/384/512; prf+ (§2.13)
//!   key exchange MODP 1024 to 8192 (RFC 2409, 3526), ECP 256/384 (RFC 5903: x || y, the shared
//!                secret x), Curve25519 (RFC 8031)
//!
//! and the proposals: strongSwan's syntax ("aes256gcm16-prfsha384-ecp384", "aes256-sha256-
//! modp2048", "default"), the SA payload's encoding, and choosing among a peer's offers.
use std::sync::atomic::{AtomicU64, Ordering};

use num_bigint::BigUint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::{agreement, hmac};

use crate::vpn::openvpn::crypto::Aes;

pub const TYPE_ENCR: u8 = 1;
pub const TYPE_PRF: u8 = 2;
pub const TYPE_INTEG: u8 = 3;
pub const TYPE_KE: u8 = 4;
pub const TYPE_ESN: u8 = 5;

pub const ENCR_3DES: u16 = 3;
pub const ENCR_AES_CBC: u16 = 12;
pub const ENCR_AES_GCM_16: u16 = 20;
pub const ENCR_CHACHA20_POLY1305: u16 = 28;

pub const PRF_HMAC_SHA1: u16 = 2;
pub const PRF_HMAC_SHA2_256: u16 = 5;
pub const PRF_HMAC_SHA2_384: u16 = 6;
pub const PRF_HMAC_SHA2_512: u16 = 7;

pub const AUTH_HMAC_SHA1_96: u16 = 2;
pub const AUTH_HMAC_SHA2_256_128: u16 = 12;
pub const AUTH_HMAC_SHA2_384_192: u16 = 13;
pub const AUTH_HMAC_SHA2_512_256: u16 = 14;

pub const MODP_1024: u16 = 2;
pub const MODP_1536: u16 = 5;
pub const MODP_2048: u16 = 14;
pub const MODP_3072: u16 = 15;
pub const MODP_4096: u16 = 16;
pub const MODP_6144: u16 = 17;
pub const MODP_8192: u16 = 18;
pub const ECP_256: u16 = 19;
pub const ECP_384: u16 = 20;
pub const CURVE_25519: u16 = 31;

pub const PROTO_IKE: u8 = 1;
pub const PROTO_ESP: u8 = 3;

/// Key length attribute (TV format, AF set).
const ATTRIBUTE_KEY_LENGTH: u16 = 0x8000 | 14;

// ---- names ---------------------------------------------------------------------------------

pub fn encr_name(id: u16, bits: Option<u16>) -> String {
    match (id, bits) {
        (ENCR_AES_CBC, Some(bits)) => format!("AES_CBC_{bits}"),
        (ENCR_AES_GCM_16, Some(bits)) => format!("AES_GCM_16_{bits}"),
        (ENCR_3DES, _) => "3DES_CBC".into(),
        (ENCR_CHACHA20_POLY1305, _) => "CHACHA20_POLY1305".into(),
        (id, _) => format!("ENCR_{id}"),
    }
}

pub fn prf_name(id: u16) -> String {
    match id {
        PRF_HMAC_SHA1 => "PRF_HMAC_SHA1".into(),
        PRF_HMAC_SHA2_256 => "PRF_HMAC_SHA2_256".into(),
        PRF_HMAC_SHA2_384 => "PRF_HMAC_SHA2_384".into(),
        PRF_HMAC_SHA2_512 => "PRF_HMAC_SHA2_512".into(),
        id => format!("PRF_{id}"),
    }
}

pub fn integ_name(id: u16) -> String {
    match id {
        AUTH_HMAC_SHA1_96 => "HMAC_SHA1_96".into(),
        AUTH_HMAC_SHA2_256_128 => "HMAC_SHA2_256_128".into(),
        AUTH_HMAC_SHA2_384_192 => "HMAC_SHA2_384_192".into(),
        AUTH_HMAC_SHA2_512_256 => "HMAC_SHA2_512_256".into(),
        id => format!("INTEG_{id}"),
    }
}

pub fn group_name(id: u16) -> String {
    match id {
        MODP_1024 => "MODP_1024".into(),
        MODP_1536 => "MODP_1536".into(),
        MODP_2048 => "MODP_2048".into(),
        MODP_3072 => "MODP_3072".into(),
        MODP_4096 => "MODP_4096".into(),
        MODP_6144 => "MODP_6144".into(),
        MODP_8192 => "MODP_8192".into(),
        ECP_256 => "ECP_256".into(),
        ECP_384 => "ECP_384".into(),
        CURVE_25519 => "CURVE_25519".into(),
        id => format!("KE_{id}"),
    }
}

fn is_aead(id: u16) -> bool {
    matches!(id, ENCR_AES_GCM_16 | ENCR_CHACHA20_POLY1305)
}

fn supported_encr(id: u16, bits: Option<u16>) -> bool {
    match id {
        ENCR_AES_CBC => matches!(bits, Some(128 | 192 | 256)),
        ENCR_AES_GCM_16 => matches!(bits, Some(128 | 256)),
        ENCR_3DES | ENCR_CHACHA20_POLY1305 => bits.is_none(),
        _ => false,
    }
}

fn supported(kind: u8, id: u16, bits: Option<u16>) -> bool {
    match kind {
        TYPE_ENCR => supported_encr(id, bits),
        TYPE_PRF => matches!(id, PRF_HMAC_SHA1 | PRF_HMAC_SHA2_256 | PRF_HMAC_SHA2_384 | PRF_HMAC_SHA2_512),
        TYPE_INTEG => matches!(id, AUTH_HMAC_SHA1_96 | AUTH_HMAC_SHA2_256_128 | AUTH_HMAC_SHA2_384_192 | AUTH_HMAC_SHA2_512_256),
        TYPE_KE => modp_prime(id).is_some() || matches!(id, ECP_256 | ECP_384 | CURVE_25519),
        TYPE_ESN => id == 0,
        _ => false,
    }
}

// ---- proposals -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transform {
    pub kind: u8,
    pub id: u16,
    pub bits: Option<u16>,
}

/// One proposal: for each transform type, the algorithms in order of preference.
#[derive(Clone, Debug, PartialEq)]
pub struct Proposal {
    pub number: u8,
    pub protocol: u8,
    pub spi: Vec<u8>,
    pub transforms: Vec<Transform>,
}

impl Proposal {
    pub fn of(&self, kind: u8) -> impl Iterator<Item = &Transform> {
        self.transforms.iter().filter(move |t| t.kind == kind)
    }

    pub fn first(&self, kind: u8) -> Option<Transform> {
        self.of(kind).next().copied()
    }

    /// "AES_GCM_16_256/PRF_HMAC_SHA2_256/CURVE_25519", as strongSwan logs a chosen proposal.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        for t in &self.transforms {
            parts.push(match t.kind {
                TYPE_ENCR => encr_name(t.id, t.bits),
                TYPE_PRF => prf_name(t.id),
                TYPE_INTEG => integ_name(t.id),
                TYPE_KE => group_name(t.id),
                TYPE_ESN => (if t.id == 0 { "NO_EXT_SEQ" } else { "EXT_SEQ" }).into(),
                _ => continue,
            });
        }
        parts.join("/")
    }

    /// The same algorithms without its key exchanges (the first CHILD_SA, made with IKE_AUTH,
    /// has none).
    pub fn without_ke(&self) -> Proposal {
        Proposal { transforms: self.transforms.iter().filter(|t| t.kind != TYPE_KE).copied().collect(), ..self.clone() }
    }
}

/// The SA payload's body for `proposals` (numbered in order).
pub fn encode_proposals(proposals: &[Proposal]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, proposal) in proposals.iter().enumerate() {
        let mut transforms = Vec::new();
        for (i, t) in proposal.transforms.iter().enumerate() {
            let last = i + 1 == proposal.transforms.len();
            let length: u16 = if t.bits.is_some() { 12 } else { 8 };
            transforms.push(if last { 0 } else { 3 });
            transforms.push(0);
            transforms.extend_from_slice(&length.to_be_bytes());
            transforms.push(t.kind);
            transforms.push(0);
            transforms.extend_from_slice(&t.id.to_be_bytes());
            if let Some(bits) = t.bits {
                transforms.extend_from_slice(&ATTRIBUTE_KEY_LENGTH.to_be_bytes());
                transforms.extend_from_slice(&bits.to_be_bytes());
            }
        }
        let length = 8 + proposal.spi.len() + transforms.len();
        out.push(if index + 1 == proposals.len() { 0 } else { 2 });
        out.push(0);
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.push(if proposal.number == 0 { index as u8 + 1 } else { proposal.number });
        out.push(proposal.protocol);
        out.push(proposal.spi.len() as u8);
        out.push(proposal.transforms.len() as u8);
        out.extend_from_slice(&proposal.spi);
        out.extend(transforms);
    }
    out
}

/// An SA payload's proposals (a transform with an attribute other than the key length, or a
/// malformed one, is left out of its proposal).
pub fn decode_proposals(mut body: &[u8]) -> Result<Vec<Proposal>, String> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if body.len() < 8 {
            return Err("a truncated proposal".into());
        }
        let length = u16::from_be_bytes([body[2], body[3]]) as usize;
        if length < 8 || length > body.len() {
            return Err("a proposal's length is wrong".into());
        }
        let (number, protocol, spi_size, count) = (body[4], body[5], body[6] as usize, body[7] as usize);
        let proposal = &body[8..length];
        if proposal.len() < spi_size {
            return Err("a proposal's SPI is truncated".into());
        }
        let spi = proposal[..spi_size].to_vec();
        let mut rest = &proposal[spi_size..];
        let mut transforms = Vec::new();
        for _ in 0..count {
            if rest.len() < 8 {
                return Err("a truncated transform".into());
            }
            let t_length = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            if t_length < 8 || t_length > rest.len() {
                return Err("a transform's length is wrong".into());
            }
            let (kind, id) = (rest[4], u16::from_be_bytes([rest[6], rest[7]]));
            let mut attributes = &rest[8..t_length];
            let mut bits = None;
            let mut unknown = false;
            while attributes.len() >= 4 {
                let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
                let value = u16::from_be_bytes([attributes[2], attributes[3]]);
                if kind == ATTRIBUTE_KEY_LENGTH {
                    bits = Some(value);
                    attributes = &attributes[4..];
                } else if kind & 0x8000 != 0 {
                    unknown = true;
                    attributes = &attributes[4..];
                } else {
                    unknown = true;
                    let skip = 4 + value as usize;
                    attributes = attributes.get(skip..).unwrap_or(&[]);
                }
            }
            if !unknown {
                transforms.push(Transform { kind, id, bits });
            }
            rest = &rest[t_length..];
        }
        out.push(Proposal { number, protocol, spi, transforms });
        body = &body[length..];
        if out.last().map(|_| body.is_empty()).unwrap_or(true) {
            break;
        }
    }
    Ok(out)
}

/// Is `chosen` (a responder's answer: one transform per type) one of the algorithms `offered`?
pub fn accepts(offered: &[Proposal], chosen: &Proposal) -> Result<(), String> {
    let Some(ours) = offered.iter().enumerate().find(|(i, p)| (if p.number == 0 { *i as u8 + 1 } else { p.number }) == chosen.number).map(|(_, p)| p) else {
        return Err(format!("the peer chose proposal {}, which was not offered", chosen.number));
    };
    if ours.protocol != chosen.protocol {
        return Err("the peer chose a proposal of another protocol".into());
    }
    for kind in [TYPE_ENCR, TYPE_PRF, TYPE_INTEG, TYPE_KE, TYPE_ESN] {
        let theirs: Vec<&Transform> = chosen.of(kind).collect();
        if theirs.len() > 1 {
            return Err("the peer chose more than one algorithm of a kind".into());
        }
        let offered_kind: Vec<&Transform> = ours.of(kind).collect();
        match theirs.first() {
            Some(t) if !offered_kind.contains(t) && !(kind == TYPE_INTEG && t.id == 0 && offered_kind.is_empty()) && !(kind == TYPE_KE && t.id == 0) => {
                return Err(format!("the peer chose {}, which was not offered", chosen.describe()));
            }
            None if !offered_kind.is_empty() && kind != TYPE_INTEG && kind != TYPE_KE => {
                return Err(format!("the peer's choice ({}) has no algorithm of transform type {kind}", chosen.describe()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// As the responder: the first of `ours` (in our order) that one of `theirs` holds, as a
/// proposal of one transform per type, numbered as theirs was. `any_ke`: a key exchange the
/// peer asks for is taken even when ours name none (a rekey's PFS is the peer's to want).
pub fn choose(ours: &[Proposal], theirs: &[Proposal], any_ke: bool) -> Option<Proposal> {
    for mine in ours {
        for peer in theirs.iter().filter(|p| p.protocol == mine.protocol) {
            let mut chosen = Vec::new();
            let mut ok = true;
            for kind in [TYPE_ENCR, TYPE_PRF, TYPE_INTEG, TYPE_KE, TYPE_ESN] {
                let peer_kind: Vec<&Transform> = peer.of(kind).collect();
                if peer_kind.is_empty() {
                    continue;
                }
                let mine_kind: Vec<&Transform> = mine.of(kind).collect();
                let pick = match kind {
                    TYPE_KE if mine_kind.is_empty() && any_ke => peer_kind.iter().find(|t| t.id == 0 || supported(TYPE_KE, t.id, None)).copied(),
                    TYPE_KE if mine_kind.is_empty() => peer_kind.iter().find(|t| t.id == 0).copied(),
                    TYPE_ESN if mine_kind.is_empty() => peer_kind.iter().find(|t| t.id == 0).copied(),
                    TYPE_INTEG if mine_kind.is_empty() => peer_kind.iter().find(|t| t.id == 0).copied(),
                    _ => mine_kind.iter().find(|t| peer_kind.contains(t)).copied(),
                };
                match pick {
                    Some(t) => chosen.push(*t),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            // Ours must not need what theirs lacks (an integrity algorithm for a cipher that
            // has none of its own).
            let encr = chosen.iter().find(|t| t.kind == TYPE_ENCR).map(|t| t.id);
            if ok && encr.is_some_and(|id| !is_aead(id)) && !chosen.iter().any(|t| t.kind == TYPE_INTEG && t.id != 0) {
                ok = false;
            }
            if ok && encr.is_some() {
                return Some(Proposal { number: peer.number, protocol: peer.protocol, spi: Vec::new(), transforms: chosen });
            }
        }
    }
    None
}

fn t(kind: u8, id: u16) -> Transform {
    Transform { kind, id, bits: None }
}

fn tb(kind: u8, id: u16, bits: u16) -> Transform {
    Transform { kind, id, bits: Some(bits) }
}

const DEFAULT_GROUPS: [u16; 6] = [CURVE_25519, ECP_256, ECP_384, MODP_2048, MODP_3072, MODP_4096];

/// strongSwan's kind of defaults: an AEAD proposal and a classic one, the strong algorithms.
pub fn default_proposals(protocol: u8) -> Vec<Proposal> {
    let mut aead = vec![tb(TYPE_ENCR, ENCR_AES_GCM_16, 256), tb(TYPE_ENCR, ENCR_AES_GCM_16, 128), t(TYPE_ENCR, ENCR_CHACHA20_POLY1305)];
    let mut classic = vec![tb(TYPE_ENCR, ENCR_AES_CBC, 256), tb(TYPE_ENCR, ENCR_AES_CBC, 128), tb(TYPE_ENCR, ENCR_AES_CBC, 192)];
    let integs = [AUTH_HMAC_SHA2_256_128, AUTH_HMAC_SHA2_384_192, AUTH_HMAC_SHA2_512_256, AUTH_HMAC_SHA1_96];
    classic.extend(integs.iter().map(|id| t(TYPE_INTEG, *id)));
    if protocol == PROTO_IKE {
        let prfs = [PRF_HMAC_SHA2_256, PRF_HMAC_SHA2_384, PRF_HMAC_SHA2_512];
        aead.extend(prfs.iter().map(|id| t(TYPE_PRF, *id)));
        classic.extend(prfs.iter().chain(&[PRF_HMAC_SHA1]).map(|id| t(TYPE_PRF, *id)));
        for proposal in [&mut aead, &mut classic] {
            proposal.extend(DEFAULT_GROUPS.iter().map(|id| t(TYPE_KE, *id)));
        }
    } else {
        aead.push(t(TYPE_ESN, 0));
        classic.push(t(TYPE_ESN, 0));
    }
    vec![
        Proposal { number: 0, protocol, spi: Vec::new(), transforms: aead },
        Proposal { number: 0, protocol, spi: Vec::new(), transforms: classic },
    ]
}

/// One keyword of strongSwan's proposal syntax: Ok(None) for a known algorithm this client does
/// not have.
fn keyword(word: &str) -> Result<Option<Transform>, String> {
    let w = word.to_ascii_lowercase();
    let known_unsupported = [
        "aes128ctr", "aes192ctr", "aes256ctr", "aes128ccm8", "aes128ccm12", "aes128ccm16", "aes256ccm8", "aes256ccm12", "aes256ccm16", "aes128gcm8",
        "aes128gcm12", "aes128gcm64", "aes128gcm96", "aes192gcm8", "aes192gcm12", "aes192gcm16", "aes192gcm", "aes256gcm8", "aes256gcm12", "aes256gcm64",
        "aes256gcm96", "camellia", "camellia128", "camellia192", "camellia256", "blowfish", "cast128", "des", "null", "md5", "md5_128", "aesxcbc",
        "aescmac", "prfmd5", "prfaesxcbc", "prfaescmac", "modp768", "ecp192", "ecp224", "ecp521", "ecp224bp", "ecp256bp", "ecp384bp", "ecp512bp",
        "curve448", "x448", "modp1024s160", "modp2048s224", "modp2048s256", "esn", "sha256_96", "sha2_256_96", "mlkem512", "mlkem768", "mlkem1024",
        "twofish", "serpent", "aes128gmac", "aes256gmac", "aes192",
    ];
    Ok(Some(match w.as_str() {
        "aes" | "aes128" => tb(TYPE_ENCR, ENCR_AES_CBC, 128),
        "aes192" => tb(TYPE_ENCR, ENCR_AES_CBC, 192),
        "aes256" => tb(TYPE_ENCR, ENCR_AES_CBC, 256),
        "3des" => t(TYPE_ENCR, ENCR_3DES),
        "aes128gcm16" | "aes128gcm128" | "aes128gcm" => tb(TYPE_ENCR, ENCR_AES_GCM_16, 128),
        "aes256gcm16" | "aes256gcm128" | "aes256gcm" => tb(TYPE_ENCR, ENCR_AES_GCM_16, 256),
        "chacha20poly1305" => t(TYPE_ENCR, ENCR_CHACHA20_POLY1305),
        "sha" | "sha1" => t(TYPE_INTEG, AUTH_HMAC_SHA1_96),
        "sha256" | "sha2_256" => t(TYPE_INTEG, AUTH_HMAC_SHA2_256_128),
        "sha384" | "sha2_384" => t(TYPE_INTEG, AUTH_HMAC_SHA2_384_192),
        "sha512" | "sha2_512" => t(TYPE_INTEG, AUTH_HMAC_SHA2_512_256),
        "prfsha1" => t(TYPE_PRF, PRF_HMAC_SHA1),
        "prfsha256" => t(TYPE_PRF, PRF_HMAC_SHA2_256),
        "prfsha384" => t(TYPE_PRF, PRF_HMAC_SHA2_384),
        "prfsha512" => t(TYPE_PRF, PRF_HMAC_SHA2_512),
        "modp1024" => t(TYPE_KE, MODP_1024),
        "modp1536" => t(TYPE_KE, MODP_1536),
        "modp2048" => t(TYPE_KE, MODP_2048),
        "modp3072" => t(TYPE_KE, MODP_3072),
        "modp4096" => t(TYPE_KE, MODP_4096),
        "modp6144" => t(TYPE_KE, MODP_6144),
        "modp8192" => t(TYPE_KE, MODP_8192),
        "ecp256" => t(TYPE_KE, ECP_256),
        "ecp384" => t(TYPE_KE, ECP_384),
        "curve25519" | "x25519" => t(TYPE_KE, CURVE_25519),
        "noesn" => t(TYPE_ESN, 0),
        _ if known_unsupported.contains(&w.as_str()) => return Ok(None),
        _ => return Err(format!("{word} is not an algorithm (strongSwan's names: aes256, aes256gcm16, chacha20poly1305, sha256, prfsha256, modp2048, ecp256, curve25519, ...)")),
    }))
}

/// strongSwan's proposal list: "aes256-sha256-modp2048, aes128gcm16-prfsha256-ecp256" (or the
/// keyword "default"); ipsec.conf's "!" at the end (only these) is taken and dropped. An
/// algorithm this client does not have is reported in `unsupported` and left out.
pub fn parse_proposals(text: &str, protocol: u8, unsupported: &mut Vec<String>) -> Result<Vec<Proposal>, String> {
    let text = text.trim().trim_end_matches('!');
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if part.eq_ignore_ascii_case("default") {
            out.extend(default_proposals(protocol));
            continue;
        }
        let mut transforms = Vec::new();
        let mut left_out = Vec::new();
        for word in part.split('-').map(str::trim).filter(|w| !w.is_empty()) {
            match keyword(word)? {
                Some(t) => transforms.push(t),
                None => left_out.push(word.to_string()),
            }
        }
        let has = |kind: u8, transforms: &[Transform]| transforms.iter().any(|t| t.kind == kind);
        let aead = transforms.iter().any(|t| t.kind == TYPE_ENCR && is_aead(t.id));
        if protocol == PROTO_IKE {
            if aead {
                // In an AEAD proposal strongSwan reads the integrity names as PRFs.
                for t in transforms.iter_mut().filter(|t| t.kind == TYPE_INTEG) {
                    t.kind = TYPE_PRF;
                    t.id = match t.id {
                        AUTH_HMAC_SHA1_96 => PRF_HMAC_SHA1,
                        AUTH_HMAC_SHA2_256_128 => PRF_HMAC_SHA2_256,
                        AUTH_HMAC_SHA2_384_192 => PRF_HMAC_SHA2_384,
                        _ => PRF_HMAC_SHA2_512,
                    };
                }
            } else if !has(TYPE_PRF, &transforms) {
                // A TYPE_PRF of each integrity algorithm's hash.
                let prfs: Vec<Transform> = transforms
                    .iter()
                    .filter(|t| t.kind == TYPE_INTEG)
                    .map(|t| match t.id {
                        AUTH_HMAC_SHA1_96 => t_prf(PRF_HMAC_SHA1),
                        AUTH_HMAC_SHA2_256_128 => t_prf(PRF_HMAC_SHA2_256),
                        AUTH_HMAC_SHA2_384_192 => t_prf(PRF_HMAC_SHA2_384),
                        _ => t_prf(PRF_HMAC_SHA2_512),
                    })
                    .collect();
                transforms.extend(prfs);
            }
            transforms.retain(|t| t.kind != TYPE_ESN);
        } else {
            transforms.retain(|t| t.kind != TYPE_PRF);
            if aead {
                transforms.retain(|t| t.kind != TYPE_INTEG);
            }
            if !has(TYPE_ESN, &transforms) {
                transforms.push(t(TYPE_ESN, 0));
            }
        }
        if !left_out.is_empty() {
            unsupported.push(format!("{} (in {part})", left_out.join(", ")));
        }
        let usable = has(TYPE_ENCR, &transforms) && (aead || has(TYPE_INTEG, &transforms)) && (protocol != PROTO_IKE || (has(TYPE_PRF, &transforms) && has(TYPE_KE, &transforms)));
        if usable {
            // An AEAD and a classic cipher in one proposal cannot go together: split them.
            if aead && transforms.iter().any(|t| t.kind == TYPE_ENCR && !is_aead(t.id)) {
                let classic: Vec<Transform> = transforms.iter().filter(|t| !(t.kind == TYPE_ENCR && is_aead(t.id))).copied().collect();
                let only_aead: Vec<Transform> = transforms.iter().filter(|t| !(t.kind == TYPE_ENCR && !is_aead(t.id)) && t.kind != TYPE_INTEG).copied().collect();
                out.push(Proposal { number: 0, protocol, spi: Vec::new(), transforms: only_aead });
                out.push(Proposal { number: 0, protocol, spi: Vec::new(), transforms: classic });
            } else {
                out.push(Proposal { number: 0, protocol, spi: Vec::new(), transforms });
            }
        } else if left_out.is_empty() {
            let what = if protocol == PROTO_IKE { "an encryption algorithm, an integrity algorithm or TYPE_PRF, and a key exchange" } else { "an encryption algorithm (and an integrity algorithm unless it is an AEAD)" };
            return Err(format!("{part}: a proposal needs {what}"));
        }
    }
    if out.is_empty() {
        return Err(format!("{text}: none of these proposals has algorithms the engine supports"));
    }
    Ok(out)
}

fn t_prf(id: u16) -> Transform {
    t(TYPE_PRF, id)
}

// ---- TYPE_PRF and keys --------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Prf(u16);

impl Prf {
    pub fn new(id: u16) -> Option<Prf> {
        supported(TYPE_PRF, id, None).then_some(Prf(id))
    }

    fn algorithm(self) -> hmac::Algorithm {
        match self.0 {
            PRF_HMAC_SHA1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            PRF_HMAC_SHA2_256 => hmac::HMAC_SHA256,
            PRF_HMAC_SHA2_384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA512,
        }
    }

    /// Its output's (and preferred key's) size.
    pub fn size(self) -> usize {
        match self.0 {
            PRF_HMAC_SHA1 => 20,
            PRF_HMAC_SHA2_256 => 32,
            PRF_HMAC_SHA2_384 => 48,
            _ => 64,
        }
    }

    pub fn prf(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let key = hmac::Key::new(self.algorithm(), key);
        let mut context = hmac::Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        context.sign().as_ref().to_vec()
    }

    /// prf+ (§2.13): T1 | T2 | ..., Tn = prf(K, Tn-1 | S | n).
    pub fn prf_plus(self, key: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length + self.size());
        let mut last: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while out.len() < length {
            last = self.prf(key, &[&last, seed, &[counter]]);
            out.extend_from_slice(&last);
            counter = counter.wrapping_add(1);
        }
        out.truncate(length);
        out
    }
}

/// An integrity algorithm: an HMAC truncated to its ICV.
#[derive(Clone)]
pub struct Integ {
    key: hmac::Key,
    icv: usize,
}

pub fn integ_key_size(id: u16) -> usize {
    match id {
        AUTH_HMAC_SHA1_96 => 20,
        AUTH_HMAC_SHA2_256_128 => 32,
        AUTH_HMAC_SHA2_384_192 => 48,
        AUTH_HMAC_SHA2_512_256 => 64,
        _ => 0,
    }
}

impl Integ {
    pub fn new(id: u16, key: &[u8]) -> Integ {
        let (algorithm, icv) = match id {
            AUTH_HMAC_SHA1_96 => (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 12),
            AUTH_HMAC_SHA2_256_128 => (hmac::HMAC_SHA256, 16),
            AUTH_HMAC_SHA2_384_192 => (hmac::HMAC_SHA384, 24),
            _ => (hmac::HMAC_SHA512, 32),
        };
        Integ { key: hmac::Key::new(algorithm, key), icv }
    }

    fn mac(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut context = hmac::Context::with_key(&self.key);
        for part in parts {
            context.update(part);
        }
        context.sign().as_ref()[..self.icv].to_vec()
    }
}

/// Bytes of key material an encryption algorithm takes (an AEAD's salt included).
pub fn encr_key_size(id: u16, bits: Option<u16>) -> usize {
    match id {
        ENCR_3DES => 24,
        ENCR_AES_CBC => bits.unwrap_or(128) as usize / 8,
        ENCR_AES_GCM_16 => bits.unwrap_or(128) as usize / 8 + 4,
        _ => 36,
    }
}

// ---- ciphers -------------------------------------------------------------------------------

#[derive(Clone)]
enum BlockCipher {
    Aes(Aes),
    TripleDes(Box<des::TdesEde3>),
}

impl BlockCipher {
    fn size(&self) -> usize {
        match self {
            BlockCipher::Aes(_) => 16,
            BlockCipher::TripleDes(_) => 8,
        }
    }

    fn encrypt(&self, block: &mut [u8]) {
        match self {
            BlockCipher::Aes(aes) => {
                let mut b: [u8; 16] = block.try_into().unwrap();
                aes.encrypt(&mut b);
                block.copy_from_slice(&b);
            }
            BlockCipher::TripleDes(des) => {
                use des::cipher::BlockCipherEncrypt;
                let mut b = des::cipher::Array::try_from(&*block).unwrap();
                des.encrypt_block(&mut b);
                block.copy_from_slice(&b);
            }
        }
    }

    fn decrypt(&self, block: &mut [u8]) {
        match self {
            BlockCipher::Aes(aes) => {
                let mut b: [u8; 16] = block.try_into().unwrap();
                aes.decrypt(&mut b);
                block.copy_from_slice(&b);
            }
            BlockCipher::TripleDes(des) => {
                use des::cipher::BlockCipherDecrypt;
                let mut b = des::cipher::Array::try_from(&*block).unwrap();
                des.decrypt_block(&mut b);
                block.copy_from_slice(&b);
            }
        }
    }
}

/// CBC with the IV given (IKEv1's messages: the IV is the chain's, not sent).
pub struct Cbc(BlockCipher);

impl Cbc {
    /// AES (16, 24 or 32 bytes of key) or 3DES (24).
    pub fn new(des3: bool, key: &[u8]) -> Cbc {
        if des3 {
            use des::cipher::KeyInit;
            Cbc(BlockCipher::TripleDes(Box::new(des::TdesEde3::new_from_slice(key).unwrap())))
        } else {
            Cbc(BlockCipher::Aes(Aes::new(key)))
        }
    }

    pub fn block_size(&self) -> usize {
        self.0.size()
    }

    /// `plain`'s length a multiple of the block.
    pub fn encrypt(&self, iv: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len());
        let mut previous = iv.to_vec();
        for chunk in plain.chunks(self.0.size()) {
            let mut block: Vec<u8> = chunk.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
            self.0.encrypt(&mut block);
            out.extend_from_slice(&block);
            previous = block;
        }
        out
    }

    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let size = self.0.size();
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(size) {
            return None;
        }
        let mut out = Vec::with_capacity(ciphertext.len());
        let mut previous = iv;
        for chunk in ciphertext.chunks(size) {
            let mut block = chunk.to_vec();
            self.0.decrypt(&mut block);
            out.extend(block.iter().zip(previous).map(|(a, b)| a ^ b));
            previous = chunk;
        }
        Some(out)
    }
}

enum Encryption {
    Cbc(BlockCipher),
    Aead { key: LessSafeKey, salt: [u8; 4] },
}

/// One direction's protection, for the IKE SA's encrypted payload and for ESP alike: what comes
/// before the IV (the IKE header and payload header; ESP's SPI and sequence number) is
/// authenticated, the plaintext (already padded by the caller to `block_size`) encrypted, and
/// the result is IV | ciphertext | ICV.
pub struct Protection {
    encryption: Encryption,
    integ: Option<Integ>,
    /// AEAD IVs: a counter, never the same twice under one key.
    counter: AtomicU64,
}

impl Protection {
    /// `encr_key`: as many bytes as encr_key_size says; `integ` for a non-AEAD cipher.
    pub fn new(encr: Transform, encr_key: &[u8], integ: Option<(u16, &[u8])>) -> Protection {
        let encryption = match encr.id {
            ENCR_AES_CBC => Encryption::Cbc(BlockCipher::Aes(Aes::new(encr_key))),
            ENCR_3DES => {
                use des::cipher::KeyInit;
                Encryption::Cbc(BlockCipher::TripleDes(Box::new(des::TdesEde3::new_from_slice(encr_key).unwrap())))
            }
            id => {
                let (algorithm, key_len) = match (id, encr.bits) {
                    (ENCR_AES_GCM_16, Some(256)) => (&AES_256_GCM, 32),
                    (ENCR_AES_GCM_16, _) => (&AES_128_GCM, 16),
                    _ => (&CHACHA20_POLY1305, 32),
                };
                let key = LessSafeKey::new(UnboundKey::new(algorithm, &encr_key[..key_len]).unwrap());
                Encryption::Aead { key, salt: encr_key[key_len..key_len + 4].try_into().unwrap() }
            }
        };
        let integ = match (&encryption, integ) {
            (Encryption::Cbc(_), Some((id, key))) => Some(Integ::new(id, key)),
            _ => None,
        };
        Protection { encryption, integ, counter: AtomicU64::new(1) }
    }

    /// The plaintext's length must be a multiple of this (AEADs: 1).
    pub fn block_size(&self) -> usize {
        match &self.encryption {
            Encryption::Cbc(cipher) => cipher.size(),
            Encryption::Aead { .. } => 1,
        }
    }

    pub fn iv_size(&self) -> usize {
        match &self.encryption {
            Encryption::Cbc(cipher) => cipher.size(),
            Encryption::Aead { .. } => 8,
        }
    }

    pub fn icv_size(&self) -> usize {
        match (&self.encryption, &self.integ) {
            (Encryption::Aead { .. }, _) => 16,
            (_, Some(integ)) => integ.icv,
            _ => 0,
        }
    }

    /// IV | ciphertext | ICV for `plain` (its length a multiple of block_size), `prefix` the
    /// bytes before them.
    pub fn seal(&self, prefix: &[u8], plain: &[u8]) -> Vec<u8> {
        match &self.encryption {
            Encryption::Cbc(cipher) => {
                let size = cipher.size();
                let mut out = vec![0u8; size];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut out).unwrap();
                let mut previous = out.clone();
                for chunk in plain.chunks(size) {
                    let mut block: Vec<u8> = chunk.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
                    cipher.encrypt(&mut block);
                    out.extend_from_slice(&block);
                    previous = block;
                }
                if let Some(integ) = &self.integ {
                    let icv = integ.mac(&[prefix, &out]);
                    out.extend(icv);
                }
                out
            }
            Encryption::Aead { key, salt } => {
                let iv = self.counter.fetch_add(1, Ordering::Relaxed).to_be_bytes();
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(salt);
                nonce[4..].copy_from_slice(&iv);
                let mut data = plain.to_vec();
                let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(prefix), &mut data).unwrap();
                let mut out = iv.to_vec();
                out.extend(data);
                out.extend_from_slice(tag.as_ref());
                out
            }
        }
    }

    /// The plaintext of IV | ciphertext | ICV, if it is authentic.
    pub fn open(&self, prefix: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let (iv_size, icv_size) = (self.iv_size(), self.icv_size());
        if body.len() < iv_size + icv_size {
            return None;
        }
        match &self.encryption {
            Encryption::Cbc(cipher) => {
                let (data, icv) = body.split_at(body.len() - icv_size);
                if let Some(integ) = &self.integ {
                    let expected = integ.mac(&[prefix, data]);
                    if expected.iter().zip(icv).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0 {
                        return None;
                    }
                }
                let (iv, ciphertext) = data.split_at(iv_size);
                let size = cipher.size();
                if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(size) {
                    return None;
                }
                let mut out = Vec::with_capacity(ciphertext.len());
                let mut previous = iv;
                for chunk in ciphertext.chunks(size) {
                    let mut block = chunk.to_vec();
                    cipher.decrypt(&mut block);
                    out.extend(block.iter().zip(previous).map(|(a, b)| a ^ b));
                    previous = chunk;
                }
                Some(out)
            }
            Encryption::Aead { key, salt } => {
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(salt);
                nonce[4..].copy_from_slice(&body[..8]);
                let mut data = body[8..].to_vec();
                let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(prefix), &mut data).ok()?;
                Some(plain.to_vec())
            }
        }
    }
}

// ---- key exchange --------------------------------------------------------------------------

/// The MODP groups' primes (RFC 2409 §6.2, RFC 3526), generator 2, and the private exponent's
/// size in bytes (strongSwan's).
fn modp_prime(group: u16) -> Option<(&'static str, usize)> {
    Some(match group {
        MODP_1024 => (MODP_1024_PRIME, 32),
        MODP_1536 => (MODP_1536_PRIME, 32),
        MODP_2048 => (MODP_2048_PRIME, 48),
        MODP_3072 => (MODP_3072_PRIME, 48),
        MODP_4096 => (MODP_4096_PRIME, 64),
        MODP_6144 => (MODP_6144_PRIME, 64),
        MODP_8192 => (MODP_8192_PRIME, 64),
        _ => return None,
    })
}

enum Secret {
    Modp { prime: BigUint, exponent: BigUint },
    Ecdh(agreement::EphemeralPrivateKey),
}

/// This end's half of a key exchange.
pub struct KeyExchange {
    pub group: u16,
    pub public: Vec<u8>,
    secret: Secret,
}

fn padded(value: &BigUint, length: usize) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    let mut out = vec![0u8; length.saturating_sub(bytes.len())];
    out.extend(bytes);
    out
}

impl KeyExchange {
    pub fn new(group: u16) -> Option<KeyExchange> {
        let rng = ring::rand::SystemRandom::new();
        if let Some((hex, exponent_size)) = modp_prime(group) {
            let prime = BigUint::parse_bytes(hex.as_bytes(), 16).unwrap();
            let mut bytes = vec![0u8; exponent_size];
            ring::rand::SecureRandom::fill(&rng, &mut bytes).ok()?;
            bytes[0] |= 0x80;
            let exponent = BigUint::from_bytes_be(&bytes);
            let public = BigUint::from(2u8).modpow(&exponent, &prime);
            let public = padded(&public, hex.len() / 2);
            return Some(KeyExchange { group, public, secret: Secret::Modp { prime, exponent } });
        }
        let algorithm = match group {
            ECP_256 => &agreement::ECDH_P256,
            ECP_384 => &agreement::ECDH_P384,
            CURVE_25519 => &agreement::X25519,
            _ => return None,
        };
        let private = agreement::EphemeralPrivateKey::generate(algorithm, &rng).ok()?;
        let public = private.compute_public_key().ok()?;
        // RFC 5903: x || y, without SEC1's 0x04.
        let public = if group == CURVE_25519 { public.as_ref().to_vec() } else { public.as_ref()[1..].to_vec() };
        Some(KeyExchange { group, public, secret: Secret::Ecdh(private) })
    }

    /// g^ir, from the peer's public value (None: not a valid one).
    pub fn shared(self, peer: &[u8]) -> Option<Vec<u8>> {
        match self.secret {
            Secret::Modp { prime, exponent } => {
                if peer.len() != self.public.len() {
                    return None;
                }
                let y = BigUint::from_bytes_be(peer);
                let one = BigUint::from(1u8);
                if y <= one || y >= &prime - &one {
                    return None;
                }
                Some(padded(&y.modpow(&exponent, &prime), self.public.len()))
            }
            Secret::Ecdh(private) => {
                let (algorithm, peer) = match self.group {
                    ECP_256 | ECP_384 => {
                        if peer.len() != self.public.len() {
                            return None;
                        }
                        let mut sec1 = vec![0x04];
                        sec1.extend_from_slice(peer);
                        (if self.group == ECP_256 { &agreement::ECDH_P256 } else { &agreement::ECDH_P384 }, sec1)
                    }
                    _ => (&agreement::X25519, peer.to_vec()),
                };
                agreement::agree_ephemeral(private, &agreement::UnparsedPublicKey::new(algorithm, &peer), |secret| secret.to_vec()).ok()
            }
        }
    }
}

// The primes, from strongSwan's key_exchange.c, each checked there against its definition
// (2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) pi) + k)).
const MODP_1024_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
const MODP_1536_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";
const MODP_2048_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
const MODP_3072_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
const MODP_4096_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF";
const MODP_6144_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AACC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DCC4024FFFFFFFFFFFFFFFF";
const MODP_8192_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AACC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E438777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F924009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_plus_chains_its_blocks() {
        let prf = Prf::new(PRF_HMAC_SHA2_256).unwrap();
        let out = prf.prf_plus(b"key", b"seed", 70);
        let t1 = prf.prf(b"key", &[b"seed", &[1]]);
        let t2 = prf.prf(b"key", &[&t1, b"seed", &[2]]);
        let t3 = prf.prf(b"key", &[&t2, b"seed", &[3]]);
        assert_eq!(out, [t1, t2, t3].concat()[..70].to_vec());
    }

    #[test]
    fn proposals_in_strongswans_syntax() {
        let mut unsupported = Vec::new();
        let ike = parse_proposals("aes256-sha256-modp2048", PROTO_IKE, &mut unsupported).unwrap();
        assert_eq!(ike[0].describe(), "AES_CBC_256/HMAC_SHA2_256_128/MODP_2048/PRF_HMAC_SHA2_256");
        let aead = parse_proposals("aes128gcm16-prfsha384-ecp256, chacha20poly1305-sha512-curve25519", PROTO_IKE, &mut unsupported).unwrap();
        assert_eq!(aead[0].describe(), "AES_GCM_16_128/PRF_HMAC_SHA2_384/ECP_256");
        assert_eq!(aead[1].describe(), "CHACHA20_POLY1305/PRF_HMAC_SHA2_512/CURVE_25519");
        let esp = parse_proposals("aes256gcm16, aes128-sha1-modp2048", PROTO_ESP, &mut unsupported).unwrap();
        assert_eq!(esp[0].describe(), "AES_GCM_16_256/NO_EXT_SEQ");
        assert_eq!(esp[1].describe(), "AES_CBC_128/HMAC_SHA1_96/MODP_2048/NO_EXT_SEQ");
        assert!(unsupported.is_empty());
        let partly = parse_proposals("aes256-camellia256-sha256-ecp521-modp2048", PROTO_IKE, &mut unsupported).unwrap();
        assert_eq!(partly.len(), 1);
        assert!(unsupported[0].contains("camellia256, ecp521"), "{unsupported:?}");
        assert!(parse_proposals("aes256-sha256-modp2048!", PROTO_IKE, &mut unsupported).is_ok());
        assert!(parse_proposals("rot13-sha256", PROTO_IKE, &mut unsupported).unwrap_err().contains("rot13"));
        assert!(parse_proposals("aes256-sha256", PROTO_IKE, &mut unsupported).unwrap_err().contains("key exchange"));
        assert_eq!(parse_proposals("default", PROTO_ESP, &mut unsupported).unwrap(), default_proposals(PROTO_ESP));
    }

    #[test]
    fn sa_payloads_and_choosing() {
        let mut ours = default_proposals(PROTO_IKE);
        ours[0].spi = vec![9; 8];
        let decoded = decode_proposals(&encode_proposals(&ours)).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].number, 1);
        assert_eq!(decoded[0].spi, vec![9; 8]);
        assert_eq!(decoded[1].transforms, ours[1].transforms);
        // A peer offering CBC with SHA-1 and MODP 2048 only.
        let mut unsupported = Vec::new();
        let theirs = parse_proposals("aes128-sha1-modp2048", PROTO_IKE, &mut unsupported).unwrap();
        let theirs = decode_proposals(&encode_proposals(&theirs)).unwrap();
        let chosen = choose(&ours, &theirs, false).unwrap();
        assert_eq!(chosen.describe(), "AES_CBC_128/PRF_HMAC_SHA1/HMAC_SHA1_96/MODP_2048");
        // As the initiator: the responder's answer must be one of ours.
        let numbered = decode_proposals(&encode_proposals(&ours)).unwrap();
        let mut answer = numbered[1].clone();
        answer.transforms = vec![tb(TYPE_ENCR, ENCR_AES_CBC, 256), t(TYPE_PRF, PRF_HMAC_SHA2_256), t(TYPE_INTEG, AUTH_HMAC_SHA2_256_128), t(TYPE_KE, ECP_256)];
        assert!(accepts(&numbered, &answer).is_ok());
        answer.transforms[3] = t(TYPE_KE, MODP_1024);
        assert!(accepts(&numbered, &answer).is_err());
        // ESP: a rekey asking for PFS gets its group although ours name none.
        let esp_ours = default_proposals(PROTO_ESP);
        let esp_theirs = parse_proposals("aes256gcm16-modp3072", PROTO_ESP, &mut unsupported).unwrap();
        let esp_theirs = decode_proposals(&encode_proposals(&esp_theirs)).unwrap();
        assert_eq!(choose(&esp_ours, &esp_theirs, true).unwrap().describe(), "AES_GCM_16_256/MODP_3072/NO_EXT_SEQ");
        assert!(choose(&esp_ours, &esp_theirs, false).is_none());
    }

    #[test]
    fn every_key_exchange_agrees() {
        for group in [MODP_1024, MODP_1536, MODP_2048, MODP_3072, MODP_4096, MODP_6144, MODP_8192, ECP_256, ECP_384, CURVE_25519] {
            let (a, b) = (KeyExchange::new(group).unwrap(), KeyExchange::new(group).unwrap());
            let (a_public, b_public) = (a.public.clone(), b.public.clone());
            let expected = match group {
                ECP_256 => 64,
                ECP_384 => 96,
                CURVE_25519 => 32,
                _ => modp_prime(group).unwrap().0.len() / 2,
            };
            assert_eq!(a_public.len(), expected, "{}", group_name(group));
            let shared = a.shared(&b_public).unwrap();
            assert_eq!(shared, b.shared(&a_public).unwrap(), "{}", group_name(group));
        }
        // A MODP value of 1 is no public key.
        let a = KeyExchange::new(MODP_2048).unwrap();
        let mut one = vec![0u8; 256];
        one[255] = 1;
        assert!(a.shared(&one).is_none());
    }

    #[test]
    fn every_cipher_seals_and_opens() {
        let suites: [(Transform, Option<u16>); 7] = [
            (t(TYPE_ENCR, ENCR_3DES), Some(AUTH_HMAC_SHA1_96)),
            (tb(TYPE_ENCR, ENCR_AES_CBC, 128), Some(AUTH_HMAC_SHA2_256_128)),
            (tb(TYPE_ENCR, ENCR_AES_CBC, 192), Some(AUTH_HMAC_SHA2_384_192)),
            (tb(TYPE_ENCR, ENCR_AES_CBC, 256), Some(AUTH_HMAC_SHA2_512_256)),
            (tb(TYPE_ENCR, ENCR_AES_GCM_16, 128), None),
            (tb(TYPE_ENCR, ENCR_AES_GCM_16, 256), None),
            (t(TYPE_ENCR, ENCR_CHACHA20_POLY1305), None),
        ];
        for (encr, integ) in suites {
            let key: Vec<u8> = (0..encr_key_size(encr.id, encr.bits) as u8).collect();
            let integ_key = vec![7u8; integ.map(integ_key_size).unwrap_or(0)];
            let make = || Protection::new(encr, &key, integ.map(|id| (id, integ_key.as_slice())));
            let (sender, receiver) = (make(), make());
            let plain: Vec<u8> = (0..sender.block_size() * 5).map(|i| i as u8).collect();
            let sealed = sender.seal(b"prefix", &plain);
            assert_eq!(sealed.len(), sender.iv_size() + plain.len() + sender.icv_size());
            assert_eq!(receiver.open(b"prefix", &sealed).unwrap(), plain, "{}", encr_name(encr.id, encr.bits));
            assert!(receiver.open(b"another", &sealed).is_none());
            // Two seals of the same plaintext differ (IVs).
            assert_ne!(sender.seal(b"prefix", &plain), sealed);
        }
    }
}
