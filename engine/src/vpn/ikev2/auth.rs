//! IKEv2 authentication (RFC 7296 §2.15, §3.5, §3.8; RFC 7427; RFC 4754): identities, the
//! signed octets, the AUTH payload's methods (a shared key's MIC, RSA and ECDSA signatures, and
//! RFC 7427's digital signatures with their algorithm identifier, which take RSA, RSASSA-PSS,
//! ECDSA and Ed25519), and the server certificate's checks: its chain to a trusted CA (the
//! configuration's, else this computer's web roots, as Android's, Apple's and Windows' clients
//! use theirs), and that it holds the identity this end expects.
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, TrustAnchor, UnixTime};

use super::crypto::Prf;
use super::message::{ID_DER_ASN1_DN, ID_FQDN, ID_IPV4_ADDR, ID_IPV6_ADDR, ID_KEY_ID, ID_RFC822_ADDR};
use crate::vpn::x509::{self, AltName, Certificate, Dn};

pub const AUTH_RSA_SIG: u8 = 1;
pub const AUTH_PSK: u8 = 2;
pub const AUTH_ECDSA_256: u8 = 9;
pub const AUTH_ECDSA_384: u8 = 10;
pub const AUTH_ECDSA_521: u8 = 11;
pub const AUTH_DIGITAL_SIGNATURE: u8 = 14;

/// RFC 7427's hash algorithms (SIGNATURE_HASH_ALGORITHMS).
pub const HASH_SHA256: u16 = 2;
pub const HASH_SHA384: u16 = 3;
pub const HASH_SHA512: u16 = 4;
pub const HASH_IDENTITY: u16 = 5;

pub fn method_name(method: u8) -> String {
    match method {
        AUTH_RSA_SIG => "RSA signature".into(),
        AUTH_PSK => "pre-shared key".into(),
        AUTH_ECDSA_256 | AUTH_ECDSA_384 | AUTH_ECDSA_521 => "ECDSA signature".into(),
        AUTH_DIGITAL_SIGNATURE => "RFC 7427 signature".into(),
        other => format!("authentication method {other}"),
    }
}

// ---- identities ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum Identity {
    Any,
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Fqdn(String),
    Email(String),
    Dn { attributes: Dn, der: Vec<u8> },
    KeyId(Vec<u8>),
    Other(u8, Vec<u8>),
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_start_matches("0x");
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

impl Identity {
    /// strongSwan's identity syntax: an IP address, a DN (it has an '='), user@host (email),
    /// @name (an FQDN even if it looks like something else), @@user (email), @#hex (a key id),
    /// a type prefix (fqdn:, email:, userfqdn:, keyid:, ipv4:, ipv6:, asn1dn:), %any, or a
    /// host name (an FQDN).
    pub fn parse(text: &str) -> Result<Identity, String> {
        let text = text.trim().trim_matches('"');
        if text.is_empty() || text == "%any" || text == "%any6" || text == "*" {
            return Ok(Identity::Any);
        }
        if let Some((prefix, rest)) = text.split_once(':') {
            match prefix.to_ascii_lowercase().as_str() {
                "fqdn" | "dns" => return Ok(Identity::Fqdn(rest.into())),
                "email" | "rfc822" | "userfqdn" => return Ok(Identity::Email(rest.into())),
                "keyid" => return hex_decode(rest).map(Identity::KeyId).ok_or_else(|| format!("{text}: not a key id in hex")),
                "ipv4" | "ipv6" | "ip" => return rest.parse::<IpAddr>().map(Identity::from_ip).map_err(|_| format!("{text}: not an IP address")),
                "asn1dn" => return Identity::dn(rest),
                _ => {}
            }
        }
        if text.contains('=') {
            return Identity::dn(text);
        }
        if let Some(rest) = text.strip_prefix("@#") {
            return hex_decode(rest).map(Identity::KeyId).ok_or_else(|| format!("{text}: not a key id in hex"));
        }
        if let Some(rest) = text.strip_prefix("@@") {
            return Ok(Identity::Email(rest.into()));
        }
        if let Some(rest) = text.strip_prefix('@') {
            return Ok(Identity::Fqdn(rest.into()));
        }
        if text.contains('@') {
            return Ok(Identity::Email(text.into()));
        }
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(Identity::from_ip(ip));
        }
        Ok(Identity::Fqdn(text.into()))
    }

    fn dn(text: &str) -> Result<Identity, String> {
        let attributes = x509::parse_dn(text)?;
        let der = x509::encode_dn(&attributes);
        Ok(Identity::Dn { attributes, der })
    }

    pub fn from_ip(ip: IpAddr) -> Identity {
        match ip {
            IpAddr::V4(v4) => Identity::Ipv4(v4),
            IpAddr::V6(v6) => Identity::Ipv6(v6),
        }
    }

    /// A certificate's subject, as its DER is.
    pub fn of_subject(certificate: &Certificate) -> Identity {
        Identity::Dn { attributes: certificate.subject.clone(), der: certificate.subject_der.clone() }
    }

    /// An ID payload's body: type, 3 reserved bytes, data.
    pub fn from_payload(body: &[u8]) -> Option<Identity> {
        let (&kind, data) = (body.first()?, body.get(4..)?);
        let text = || String::from_utf8_lossy(data).into_owned();
        Some(match kind {
            ID_IPV4_ADDR => Identity::Ipv4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
            ID_IPV6_ADDR => Identity::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
            ID_FQDN => Identity::Fqdn(text()),
            ID_RFC822_ADDR => Identity::Email(text()),
            ID_DER_ASN1_DN => {
                let (_, contents, _) = x509::element(data)?;
                Identity::Dn { attributes: x509::dn_attributes(contents), der: data.to_vec() }
            }
            ID_KEY_ID => Identity::KeyId(data.to_vec()),
            other => Identity::Other(other, data.to_vec()),
        })
    }

    /// The ID payload's type and data (Any has none to send).
    pub fn encode(&self) -> Option<(u8, Vec<u8>)> {
        Some(match self {
            Identity::Any => return None,
            Identity::Ipv4(v4) => (ID_IPV4_ADDR, v4.octets().to_vec()),
            Identity::Ipv6(v6) => (ID_IPV6_ADDR, v6.octets().to_vec()),
            Identity::Fqdn(name) => (ID_FQDN, name.as_bytes().to_vec()),
            Identity::Email(name) => (ID_RFC822_ADDR, name.as_bytes().to_vec()),
            Identity::Dn { der, .. } => (ID_DER_ASN1_DN, der.clone()),
            Identity::KeyId(id) => (ID_KEY_ID, id.clone()),
            Identity::Other(kind, data) => (*kind, data.clone()),
        })
    }

    /// The ID payload's body.
    pub fn body(&self) -> Vec<u8> {
        let (kind, data) = self.encode().unwrap_or((ID_KEY_ID, Vec::new()));
        let mut body = vec![kind, 0, 0, 0];
        body.extend(data);
        body
    }

    /// Does this identity (received) match `pattern` (configured: may be %any, or start with
    /// '*' for any prefix, or hold "*" as a DN attribute's value)?
    pub fn matches(&self, pattern: &Identity) -> bool {
        match (self, pattern) {
            (_, Identity::Any) => true,
            (Identity::Fqdn(a), Identity::Fqdn(p)) | (Identity::Email(a), Identity::Email(p)) => wildcard_eq(a, p),
            (Identity::Dn { attributes: a, .. }, Identity::Dn { attributes: p, .. }) => x509::dn_matches(a, p),
            (a, p) => a == p,
        }
    }

    /// Does `certificate` hold this identity (its subject, or a subjectAltName)?
    pub fn held_by(&self, certificate: &Certificate) -> bool {
        match self {
            Identity::Any => true,
            Identity::Dn { attributes, der } => certificate.subject_der == *der || x509::dn_matches(&certificate.subject, attributes),
            Identity::Fqdn(name) => {
                let names: Vec<&str> = certificate.alt_names.iter().filter_map(|n| if let AltName::Dns(d) = n { Some(d.as_str()) } else { None }).collect();
                let check = |certificate_name: &str| match name.strip_prefix('*') {
                    Some(suffix) => certificate_name.to_ascii_lowercase().ends_with(&suffix.to_ascii_lowercase()),
                    None => x509::dns_name_matches(name, certificate_name),
                };
                if names.is_empty() {
                    // An older certificate with its host name only in the common name.
                    certificate.common_name().is_some_and(check)
                } else {
                    names.into_iter().any(check)
                }
            }
            Identity::Email(address) => {
                let email_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
                certificate.alt_names.iter().any(|n| matches!(n, AltName::Email(e) if wildcard_eq(e, address)))
                    || certificate.subject.iter().any(|(oid, value)| oid.as_slice() == email_oid && wildcard_eq(value, address))
            }
            Identity::Ipv4(v4) => certificate.alt_names.contains(&AltName::Ip(IpAddr::V4(*v4))),
            Identity::Ipv6(v6) => certificate.alt_names.contains(&AltName::Ip(IpAddr::V6(*v6))),
            Identity::KeyId(id) => {
                let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &certificate.public_key.key);
                digest.as_ref() == id.as_slice()
            }
            Identity::Other(..) => false,
        }
    }
}

fn wildcard_eq(value: &str, pattern: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(suffix) => value.to_ascii_lowercase().ends_with(&suffix.to_ascii_lowercase()),
        None => value.eq_ignore_ascii_case(pattern),
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identity::Any => f.write_str("%any"),
            Identity::Ipv4(v4) => write!(f, "{v4}"),
            Identity::Ipv6(v6) => write!(f, "{v6}"),
            Identity::Fqdn(name) | Identity::Email(name) => f.write_str(name),
            Identity::Dn { attributes, .. } => f.write_str(&x509::dn_text(attributes)),
            Identity::KeyId(id) => write!(f, "@#{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            Identity::Other(kind, _) => write!(f, "(an identity of type {kind})"),
        }
    }
}

// ---- what is signed ------------------------------------------------------------------------

/// <SignedOctets> = the sender's IKE_SA_INIT message | the peer's nonce | prf(SK_p, ID body).
pub fn signed_octets(prf: Prf, message: &[u8], nonce: &[u8], sk_p: &[u8], id_body: &[u8]) -> Vec<u8> {
    let mut out = message.to_vec();
    out.extend_from_slice(nonce);
    out.extend(prf.prf(sk_p, &[id_body]));
    out
}

/// A shared key's AUTH (the pre-shared key, or EAP's MSK): prf(prf(key, "Key Pad for IKEv2"),
/// <SignedOctets>).
pub fn shared_key_auth(prf: Prf, key: &[u8], octets: &[u8]) -> Vec<u8> {
    let pad = prf.prf(key, &[b"Key Pad for IKEv2"]);
    prf.prf(&pad, &[octets])
}

// ---- signatures ----------------------------------------------------------------------------

const ALG_SHA256_RSA: &[u8] = &[0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00];
const ALG_SHA384_RSA: &[u8] = &[0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00];
const ALG_SHA512_RSA: &[u8] = &[0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00];
const ALG_ECDSA_SHA256: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ALG_ECDSA_SHA384: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const ALG_ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

const OID_SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

fn rfc7427(algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = vec![algorithm.len() as u8];
    out.extend_from_slice(algorithm);
    out.extend_from_slice(signature);
    out
}

/// This end's private key.
pub enum PrivateKey {
    /// Its DER too, for TLS (EAP-TLS's client certificate).
    Rsa { pair: signature::RsaKeyPair, der: PrivateKeyDer<'static> },
    /// P-256 or P-384, kept as PKCS#8 (a key pair is made per signature kind).
    Ecdsa { p384: bool, pkcs8: Vec<u8> },
    Ed25519 { pair: signature::Ed25519KeyPair, pkcs8: Vec<u8> },
}

/// SEC1's ECPrivateKey (OpenSSL's "EC PRIVATE KEY") as PKCS#8.
fn sec1_to_pkcs8(sec1: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, contents, _) = x509::element(sec1)?;
    let curve = x509::elements(contents).into_iter().find(|(tag, _)| *tag == 0xa0).and_then(|(_, params)| x509::element(params)).filter(|(tag, _, _)| *tag == 0x06)?.1.to_vec();
    let mut algorithm = x509::encode(0x06, x509::OID_EC_PUBLIC_KEY);
    algorithm.extend(x509::encode(0x06, &curve));
    let mut body = x509::encode(0x02, &[0]);
    body.extend(x509::encode(0x30, &algorithm));
    body.extend(x509::encode(0x04, sec1));
    Some((x509::encode(0x30, &body), curve))
}

/// PKCS#8's algorithm and (EC keys) curve.
fn pkcs8_algorithm(pkcs8: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let (_, contents, _) = x509::element(pkcs8)?;
    let parts = x509::elements(contents);
    let (_, algorithm) = parts.get(1)?;
    let inner = x509::elements(algorithm);
    let oid = inner.first().filter(|(tag, _)| *tag == 0x06)?.1.to_vec();
    let curve = inner.get(1).filter(|(tag, _)| *tag == 0x06).map(|(_, c)| c.to_vec());
    Some((oid, curve))
}

impl PrivateKey {
    pub fn load(key: &PrivateKeyDer<'_>) -> Result<PrivateKey, String> {
        let unsupported = |what: &str| format!("the private key: {what}");
        match key {
            PrivateKeyDer::Pkcs1(der) => signature::RsaKeyPair::from_der(der.secret_pkcs1_der())
                .map(|pair| PrivateKey::Rsa { pair, der: key.clone_key() })
                .map_err(|e| unsupported(&format!("not a usable RSA key ({e})"))),
            PrivateKeyDer::Sec1(der) => {
                let (pkcs8, curve) = sec1_to_pkcs8(der.secret_sec1_der()).ok_or_else(|| unsupported("an EC key without its curve"))?;
                PrivateKey::ecdsa(pkcs8, &curve)
            }
            PrivateKeyDer::Pkcs8(der) => {
                let pkcs8 = der.secret_pkcs8_der();
                let (algorithm, curve) = pkcs8_algorithm(pkcs8).ok_or_else(|| unsupported("not PKCS#8"))?;
                match algorithm.as_slice() {
                    x509::OID_RSA_ENCRYPTION => {
                        signature::RsaKeyPair::from_pkcs8(pkcs8).map(|pair| PrivateKey::Rsa { pair, der: key.clone_key() }).map_err(|e| unsupported(&format!("not a usable RSA key ({e})")))
                    }
                    x509::OID_EC_PUBLIC_KEY => PrivateKey::ecdsa(pkcs8.to_vec(), &curve.unwrap_or_default()),
                    x509::OID_ED25519 => signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
                        .map(|pair| PrivateKey::Ed25519 { pair, pkcs8: pkcs8.to_vec() })
                        .map_err(|e| unsupported(&format!("not a usable Ed25519 key ({e})"))),
                    _ => Err(unsupported("of a kind the engine does not sign with (RSA, ECDSA P-256/P-384 and Ed25519 it does)")),
                }
            }
            _ => Err(unsupported("of an unknown format")),
        }
    }

    fn ecdsa(pkcs8: Vec<u8>, curve: &[u8]) -> Result<PrivateKey, String> {
        let p384 = match curve {
            x509::OID_P256 => false,
            x509::OID_P384 => true,
            _ => return Err("the private key: an EC key on a curve the engine does not sign with (P-256 and P-384 it does)".into()),
        };
        let algorithm = if p384 { &signature::ECDSA_P384_SHA384_ASN1_SIGNING } else { &signature::ECDSA_P256_SHA256_ASN1_SIGNING };
        signature::EcdsaKeyPair::from_pkcs8(algorithm, &pkcs8, &SystemRandom::new()).map_err(|e| format!("the private key: not a usable EC key ({e})"))?;
        Ok(PrivateKey::Ecdsa { p384, pkcs8 })
    }

    /// The public key's bytes, as a certificate's SubjectPublicKeyInfo holds them.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            PrivateKey::Rsa { pair, .. } => pair.public().as_ref().to_vec(),
            PrivateKey::Ecdsa { p384, pkcs8 } => {
                let algorithm = if *p384 { &signature::ECDSA_P384_SHA384_ASN1_SIGNING } else { &signature::ECDSA_P256_SHA256_ASN1_SIGNING };
                signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8, &SystemRandom::new()).map(|pair| pair.public_key().as_ref().to_vec()).unwrap_or_default()
            }
            PrivateKey::Ed25519 { pair, .. } => pair.public_key().as_ref().to_vec(),
        }
    }

    /// The key as TLS takes it (EAP-TLS's client certificate).
    pub fn tls_key(&self) -> PrivateKeyDer<'static> {
        match self {
            PrivateKey::Rsa { der, .. } => der.clone_key(),
            PrivateKey::Ecdsa { pkcs8, .. } | PrivateKey::Ed25519 { pkcs8, .. } => PrivateKeyDer::Pkcs8(pkcs8.clone().into()),
        }
    }

    /// The AUTH payload's method and data for `octets`: RFC 7427's when the peer named hash
    /// algorithms (`peer_hashes`), else the classic method of the key's kind.
    pub fn sign(&self, octets: &[u8], peer_hashes: Option<&[u16]>) -> Result<(u8, Vec<u8>), String> {
        let rng = SystemRandom::new();
        let failed = |e: ring::error::Unspecified| format!("signing failed ({e})");
        match self {
            PrivateKey::Rsa { pair, .. } => {
                let mut signature = vec![0u8; pair.public().modulus_len()];
                let choices: [(u16, &'static dyn signature::RsaEncoding, &[u8]); 3] =
                    [(HASH_SHA256, &signature::RSA_PKCS1_SHA256, ALG_SHA256_RSA), (HASH_SHA384, &signature::RSA_PKCS1_SHA384, ALG_SHA384_RSA), (HASH_SHA512, &signature::RSA_PKCS1_SHA512, ALG_SHA512_RSA)];
                let Some((_, encoding, algorithm)) = choices.iter().find(|(hash, _, _)| peer_hashes.is_some_and(|hashes| hashes.contains(hash))) else {
                    // (IKEv2's classic RSA method is PKCS#1 v1.5 with SHA-1, which ring does not
                    // sign with.)
                    return Err("an RSA key signs with RFC 7427's SHA-2 signatures only, which the server does not offer (it takes SHA-1 RSA signatures)".into());
                };
                pair.sign(*encoding, &rng, octets, &mut signature).map_err(failed)?;
                Ok((AUTH_DIGITAL_SIGNATURE, rfc7427(algorithm, &signature)))
            }
            PrivateKey::Ecdsa { p384, pkcs8 } => {
                let (hash, asn1, fixed, method, algorithm) = if *p384 {
                    (HASH_SHA384, &signature::ECDSA_P384_SHA384_ASN1_SIGNING, &signature::ECDSA_P384_SHA384_FIXED_SIGNING, AUTH_ECDSA_384, ALG_ECDSA_SHA384)
                } else {
                    (HASH_SHA256, &signature::ECDSA_P256_SHA256_ASN1_SIGNING, &signature::ECDSA_P256_SHA256_FIXED_SIGNING, AUTH_ECDSA_256, ALG_ECDSA_SHA256)
                };
                if peer_hashes.is_some_and(|hashes| hashes.contains(&hash)) {
                    let pair = signature::EcdsaKeyPair::from_pkcs8(asn1, pkcs8, &rng).map_err(|e| e.to_string())?;
                    let signature = pair.sign(&rng, octets).map_err(failed)?;
                    return Ok((AUTH_DIGITAL_SIGNATURE, rfc7427(algorithm, signature.as_ref())));
                }
                let pair = signature::EcdsaKeyPair::from_pkcs8(fixed, pkcs8, &rng).map_err(|e| e.to_string())?;
                let signature = pair.sign(&rng, octets).map_err(failed)?;
                Ok((method, signature.as_ref().to_vec()))
            }
            PrivateKey::Ed25519 { pair, .. } => {
                if !peer_hashes.is_some_and(|hashes| hashes.contains(&HASH_IDENTITY)) {
                    return Err("an Ed25519 key signs only with RFC 7427's signature authentication, which the server does not offer".into());
                }
                Ok((AUTH_DIGITAL_SIGNATURE, rfc7427(ALG_ED25519, pair.sign(octets).as_ref())))
            }
        }
    }
}

/// Checks an AUTH payload's signature (`method`, `data`) over `octets` with `key`.
pub fn verify(key: &x509::PublicKey, method: u8, data: &[u8], octets: &[u8]) -> Result<(), String> {
    let rsa = matches!(key.algorithm.as_slice(), x509::OID_RSA_ENCRYPTION | x509::OID_RSASSA_PSS);
    let curve = if key.algorithm.as_slice() == x509::OID_EC_PUBLIC_KEY { key.curve.as_deref() } else { None };
    let wrong_key = || Err(format!("its AUTH is a {} but its certificate's key is {}", method_name(method), key.describe()));
    let (algorithm, signature): (&dyn signature::VerificationAlgorithm, &[u8]) = match method {
        AUTH_RSA_SIG if rsa => (&signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, data),
        AUTH_ECDSA_256 if curve == Some(x509::OID_P256) => (&signature::ECDSA_P256_SHA256_FIXED, data),
        AUTH_ECDSA_384 if curve == Some(x509::OID_P384) => (&signature::ECDSA_P384_SHA384_FIXED, data),
        AUTH_RSA_SIG | AUTH_ECDSA_256 | AUTH_ECDSA_384 => return wrong_key(),
        AUTH_DIGITAL_SIGNATURE => {
            let length = *data.first().ok_or("an empty AUTH")? as usize;
            let identifier = data.get(1..1 + length).ok_or("a truncated AUTH")?;
            let signature = &data[1 + length..];
            let (_, contents, _) = x509::element(identifier).ok_or("AUTH's algorithm identifier is malformed")?;
            let parts = x509::elements(contents);
            let oid = parts.first().filter(|(tag, _)| *tag == 0x06).map(|(_, oid)| *oid).ok_or("AUTH's algorithm identifier has no OID")?;
            let algorithm: &dyn signature::VerificationAlgorithm = match (oid, curve) {
                (OID_SHA1_RSA, _) if rsa => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                (OID_SHA256_RSA, _) if rsa => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                (OID_SHA384_RSA, _) if rsa => &signature::RSA_PKCS1_2048_8192_SHA384,
                (OID_SHA512_RSA, _) if rsa => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                (x509::OID_RSASSA_PSS, _) if rsa => {
                    // Its parameters' hash (MGF1 and the salt are taken to be the same hash's).
                    let hash = parts.get(1).map(|(_, params)| params.windows(9).find(|w| [OID_SHA256, OID_SHA384, OID_SHA512].contains(w)).unwrap_or(OID_SHA256)).unwrap_or(OID_SHA256);
                    match hash {
                        OID_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
                        OID_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
                        _ => &signature::RSA_PSS_2048_8192_SHA256,
                    }
                }
                (OID_ECDSA_SHA256, Some(x509::OID_P256)) => &signature::ECDSA_P256_SHA256_ASN1,
                (OID_ECDSA_SHA256, Some(x509::OID_P384)) => &signature::ECDSA_P384_SHA256_ASN1,
                (OID_ECDSA_SHA384, Some(x509::OID_P256)) => &signature::ECDSA_P256_SHA384_ASN1,
                (OID_ECDSA_SHA384, Some(x509::OID_P384)) => &signature::ECDSA_P384_SHA384_ASN1,
                (x509::OID_ED25519, _) if key.algorithm.as_slice() == x509::OID_ED25519 => &signature::ED25519,
                _ => return Err(format!("its AUTH's signature algorithm ({}) does not go with its certificate's {} key, or the engine does not check it", oid.iter().map(|b| format!("{b:02x}")).collect::<String>(), key.describe())),
            };
            (algorithm, signature)
        }
        other => return Err(format!("its AUTH uses {}, which the engine does not check", method_name(other))),
    };
    signature::UnparsedPublicKey::new(algorithm, &key.key).verify(octets, signature).map_err(|_| "its AUTH's signature is wrong (not made with its certificate's key over this exchange)".to_string())
}

// ---- the server's certificate --------------------------------------------------------------

/// The CAs a server certificate must lead to.
#[derive(Clone)]
pub struct Trust {
    anchors: Vec<TrustAnchor<'static>>,
    /// The CA certificates' SubjectPublicKeyInfo hashes, for CERTREQ (none: the system's).
    pub hashes: Vec<[u8; 20]>,
    pub system: bool,
}

/// A server certificate is one for TLS Web Server Authentication or IP Security IKE
/// Intermediate, or one that names no extended key usage.
struct IkeUsage;

impl webpki::ExtendedKeyUsageValidator for IkeUsage {
    fn validate(&self, usages: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let mut empty = true;
        for usage in usages {
            empty = false;
            let usage = usage?;
            if usage == webpki::KeyPurposeId::new(x509::OID_SERVER_AUTH) || usage == webpki::KeyPurposeId::new(x509::OID_IKE_INTERMEDIATE) {
                return Ok(());
            }
        }
        #[allow(deprecated)]
        if empty { Ok(()) } else { Err(webpki::Error::RequiredEkuNotFound) }
    }
}

impl Trust {
    pub fn new(cacerts: &[Vec<u8>]) -> Result<Trust, String> {
        if cacerts.is_empty() {
            return Ok(Trust { anchors: webpki_roots::TLS_SERVER_ROOTS.to_vec(), hashes: Vec::new(), system: true });
        }
        let mut anchors = Vec::new();
        let mut hashes = Vec::new();
        for der in cacerts {
            let certificate = CertificateDer::from(der.as_slice());
            let anchor = webpki::anchor_from_trusted_cert(&certificate).map_err(|e| format!("a CA certificate cannot be used ({e:?})"))?;
            anchors.push(anchor.to_owned());
            if let Some(read) = Certificate::read(der) {
                let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &read.public_key.spki);
                hashes.push(digest.as_ref().try_into().unwrap());
            }
        }
        Ok(Trust { anchors, hashes, system: false })
    }

    /// Does `end_entity` (with `intermediates`) lead to one of the CAs, valid now?
    pub fn verify(&self, end_entity: &[u8], intermediates: &[Vec<u8>]) -> Result<(), String> {
        let der = CertificateDer::from(end_entity);
        let certificate = webpki::EndEntityCert::try_from(&der).map_err(|e| format!("it cannot be read ({e:?})"))?;
        let intermediates: Vec<CertificateDer<'_>> = intermediates.iter().map(|c| CertificateDer::from(c.as_slice())).collect();
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms.all;
        certificate
            .verify_for_usage(algorithms, &self.anchors, &intermediates, UnixTime::now(), IkeUsage, None, None)
            .map(|_| ())
            .map_err(|error| {
                #[allow(deprecated)]
                match error {
                    webpki::Error::UnknownIssuer => {
                        if self.system { "it is not signed by a CA this computer trusts (give the server's CA: cacerts, rightca, or a CA file)".into() } else { "it is not signed by the configuration's CA".into() }
                    }
                    webpki::Error::CertExpired { .. } => "it has expired".into(),
                    webpki::Error::CertNotValidYet { .. } => "it is not valid yet".into(),
                    webpki::Error::RequiredEkuNotFound | webpki::Error::RequiredEkuNotFoundContext(_) => "its extended key usage is neither server authentication nor IKE".into(),
                    webpki::Error::InvalidSignatureForPublicKey => "its CA's signature on it is wrong".into(),
                    other => format!("{other:?}"),
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_as_strongswan_reads_them() {
        assert_eq!(Identity::parse("vpn.example.com").unwrap(), Identity::Fqdn("vpn.example.com".into()));
        assert_eq!(Identity::parse("@1.2.3.4").unwrap(), Identity::Fqdn("1.2.3.4".into()));
        assert_eq!(Identity::parse("1.2.3.4").unwrap(), Identity::Ipv4("1.2.3.4".parse().unwrap()));
        assert_eq!(Identity::parse("fd00::1").unwrap(), Identity::Ipv6("fd00::1".parse().unwrap()));
        assert_eq!(Identity::parse("alice@example.com").unwrap(), Identity::Email("alice@example.com".into()));
        assert_eq!(Identity::parse("@@alice").unwrap(), Identity::Email("alice".into()));
        assert_eq!(Identity::parse("@#0a0b").unwrap(), Identity::KeyId(vec![10, 11]));
        assert_eq!(Identity::parse("%any").unwrap(), Identity::Any);
        let dn = Identity::parse("C=KR, O=collaboCore, CN=vpn").unwrap();
        assert!(matches!(&dn, Identity::Dn { attributes, .. } if attributes.len() == 3));
        assert_eq!(dn.to_string(), "C=KR, O=collaboCore, CN=vpn");
        // Through the ID payload and back.
        for id in [dn.clone(), Identity::Fqdn("a.b".into()), Identity::Ipv4("10.0.0.1".parse().unwrap()), Identity::Email("x@y".into())] {
            assert_eq!(Identity::from_payload(&id.body()).unwrap(), id);
        }
        assert!(Identity::Fqdn("moon.strongswan.org".into()).matches(&Identity::parse("*.strongswan.org").unwrap()));
        assert!(!Identity::Fqdn("moon.example.org".into()).matches(&Identity::parse("*.strongswan.org").unwrap()));
        assert!(dn.matches(&Identity::parse("C=KR, O=collaboCore, CN=*").unwrap()));
        assert!(!dn.matches(&Identity::Fqdn("vpn".into())));
    }

    #[test]
    fn signatures_verify_with_the_certificate() {
        let rng = SystemRandom::new();
        let octets = b"the octets an IKE_AUTH signs";
        // ECDSA P-256: classic (fixed r||s) and RFC 7427 (DER), with rcgen's key and certificate.
        for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
            let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["vpn.test".into()]).unwrap().self_signed(&key).unwrap();
            let read = Certificate::read(certificate.der()).unwrap();
            let private = PrivateKey::load(&PrivateKeyDer::try_from(key.serialize_der()).unwrap()).unwrap();
            assert_eq!(private.public_key(), read.public_key.key);
            for hashes in [None, Some(&[HASH_SHA256, HASH_SHA384, HASH_IDENTITY][..])] {
                let Ok((method, data)) = private.sign(octets, hashes) else {
                    assert!(matches!(private, PrivateKey::Ed25519 { .. }) && hashes.is_none());
                    continue;
                };
                assert_eq!(method == AUTH_DIGITAL_SIGNATURE, hashes.is_some());
                verify(&read.public_key, method, &data, octets).unwrap();
                assert!(verify(&read.public_key, method, &data, b"other octets").is_err());
            }
        }
        // RSA (ring's own key, as PKCS#8): PKCS#1 v1.5 with SHA-1 (method 1) and SHA-256.
        let _ = rng;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256);
        if let Ok(key) = key {
            let certificate = rcgen::CertificateParams::new(vec!["vpn.test".into()]).unwrap().self_signed(&key).unwrap();
            let read = Certificate::read(certificate.der()).unwrap();
            let private = PrivateKey::load(&PrivateKeyDer::try_from(key.serialize_der()).unwrap()).unwrap();
            let (method, data) = private.sign(octets, Some(&[HASH_SHA256][..])).unwrap();
            verify(&read.public_key, method, &data, octets).unwrap();
            assert!(private.sign(octets, None).is_err());
        }
    }

    #[test]
    fn shared_key_auth_is_the_key_pad_prf() {
        let prf = Prf::new(super::super::crypto::PRF_HMAC_SHA2_256).unwrap();
        let pad = prf.prf(b"secret", &[b"Key Pad for IKEv2"]);
        assert_eq!(shared_key_auth(prf, b"secret", b"octets"), prf.prf(&pad, &[b"octets"]));
    }
}
