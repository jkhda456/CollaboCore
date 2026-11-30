//! What the VPN clients read in X.509 certificates themselves (rustls/webpki check the chains):
//! the subject (its DER, for IKEv2's ID_DER_ASN1_DN, and its attributes, for names written as
//! "C=CH, O=Example, CN=vpn"), the subjectAltNames (DNS, IP, email: the identities a server
//! certificate holds), the public key (for IKEv2's AUTH signatures) and the extended key usages.
use std::net::IpAddr;

/// A DER element: (tag, contents, the whole element, the rest after it).
pub fn element_full(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)? as usize;
    let (length, at) = if first < 0x80 {
        (first, 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for i in 0..count {
            length = (length << 8) | *input.get(2 + i)? as usize;
        }
        (length, 2 + count)
    };
    let contents = input.get(at..at.checked_add(length)?)?;
    Some((tag, contents, &input[..at + length], &input[at + length..]))
}

/// A DER element: (tag, contents, the rest after it).
pub fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    element_full(input).map(|(tag, contents, _, rest)| (tag, contents, rest))
}

/// The elements one after another.
pub fn elements(mut input: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let Some((tag, contents, rest)) = element(input) {
        out.push((tag, contents));
        input = rest;
    }
    out
}

/// A DER length and contents after `tag`.
pub fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(contents);
    out
}

pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// 1.3.6.1.5.5.8.2.2, IP Security IKE Intermediate (RFC 4945).
pub const OID_IKE_INTERMEDIATE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x02, 0x02];
pub const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
const OID_DOMAIN_COMPONENT: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];

/// The names of a distinguished name's attributes, as strongSwan writes and reads them.
const ATTRIBUTES: &[(&str, &[u8])] = &[
    ("CN", &[0x55, 0x04, 0x03]),
    ("C", &[0x55, 0x04, 0x06]),
    ("L", &[0x55, 0x04, 0x07]),
    ("ST", &[0x55, 0x04, 0x08]),
    ("STREET", &[0x55, 0x04, 0x09]),
    ("O", &[0x55, 0x04, 0x0a]),
    ("OU", &[0x55, 0x04, 0x0b]),
    ("T", &[0x55, 0x04, 0x0c]),
    ("D", &[0x55, 0x04, 0x0d]),
    ("SN", &[0x55, 0x04, 0x05]),
    ("serialNumber", &[0x55, 0x04, 0x05]),
    ("S", &[0x55, 0x04, 0x04]),
    ("N", &[0x55, 0x04, 0x29]),
    ("name", &[0x55, 0x04, 0x29]),
    ("G", &[0x55, 0x04, 0x2a]),
    ("I", &[0x55, 0x04, 0x2b]),
    ("dnQualifier", &[0x55, 0x04, 0x2e]),
    ("pseudonym", &[0x55, 0x04, 0x41]),
    ("E", &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]),
    ("emailAddress", &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]),
    ("Email", &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]),
    ("UN", &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x02]),
    ("DC", &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19]),
    ("UID", &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01]),
];

pub fn attribute_name(oid: &[u8]) -> String {
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => "emailAddress".into(),
        [0x55, 0x04, 0x05] => "serialNumber".into(),
        [0x55, 0x04, 0x29] => "name".into(),
        _ => match ATTRIBUTES.iter().find(|(_, o)| *o == oid) {
            Some((name, _)) => name.to_string(),
            None => oid.iter().map(|b| format!("{b:02x}")).collect(),
        },
    }
}

/// A distinguished name's attributes in their order: (OID, value).
pub type Dn = Vec<(Vec<u8>, String)>;

/// The attributes of a Name's DER contents (the SEQUENCE's).
pub fn dn_attributes(name_contents: &[u8]) -> Dn {
    let mut out = Vec::new();
    for (_, set) in elements(name_contents) {
        for (_, attribute) in elements(set) {
            let inner = elements(attribute);
            if let (Some((0x06, oid)), Some((tag, value))) = (inner.first(), inner.get(1)) {
                let value = match tag {
                    // BMPString: UTF-16BE.
                    0x1e => String::from_utf16_lossy(&value.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()),
                    _ => String::from_utf8_lossy(value).into_owned(),
                };
                out.push((oid.to_vec(), value));
            }
        }
    }
    out
}

/// "C=CH, O=Example, CN=vpn".
pub fn dn_text(dn: &Dn) -> String {
    dn.iter().map(|(oid, value)| format!("{}={value}", attribute_name(oid))).collect::<Vec<_>>().join(", ")
}

/// A distinguished name as text ("C=CH, O=Example, CN=vpn", or "/C=CH/O=Example/CN=vpn"); a
/// value may be quoted, and a comma in it escaped with a backslash.
pub fn parse_dn(text: &str) -> Result<Dn, String> {
    let text = text.trim();
    let (separator, text) = match text.strip_prefix('/') {
        Some(rest) => ('/', rest),
        None => (',', text),
    };
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => quoted = !quoted,
            c if c == separator && !quoted => parts.push(std::mem::take(&mut current)),
            // strongSwan also takes a '+' between the attributes of one RDN, and ';'.
            ';' if !quoted && separator == ',' => parts.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    parts.push(current);
    let mut dn = Vec::new();
    for part in parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let Some((name, value)) = part.split_once('=') else {
            return Err(format!("{part}: not NAME=VALUE in the distinguished name {text}"));
        };
        let name = name.trim();
        let Some((_, oid)) = ATTRIBUTES.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) else {
            return Err(format!("{name}: not an attribute of a distinguished name (CN, C, O, OU, L, ST, E, DC, ...)"));
        };
        dn.push((oid.to_vec(), value.trim().to_string()));
    }
    if dn.is_empty() {
        return Err(format!("{text}: an empty distinguished name"));
    }
    Ok(dn)
}

/// The DER of a distinguished name (strongSwan's choice of string types: PrintableString when the
/// value fits it, IA5String for email and DC, UTF8String otherwise).
pub fn encode_dn(dn: &Dn) -> Vec<u8> {
    let mut sets = Vec::new();
    for (oid, value) in dn {
        let printable = value.chars().all(|c| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c));
        let tag = if oid.as_slice() == OID_EMAIL || oid.as_slice() == OID_DOMAIN_COMPONENT {
            0x16
        } else if printable {
            0x13
        } else {
            0x0c
        };
        let mut attribute = encode(0x06, oid);
        attribute.extend(encode(tag, value.as_bytes()));
        sets.extend(encode(0x31, &encode(0x30, &attribute)));
    }
    encode(0x30, &sets)
}

/// Does `dn` match `pattern` (the same attributes in the same order, the values without regard
/// to case; a pattern value "*" matches any)?
pub fn dn_matches(dn: &Dn, pattern: &Dn) -> bool {
    dn.len() == pattern.len() && dn.iter().zip(pattern).all(|((oid, value), (p_oid, p_value))| oid == p_oid && (p_value == "*" || value.eq_ignore_ascii_case(p_value)))
}

/// An identity a certificate holds in its subjectAltName.
#[derive(Clone, Debug, PartialEq)]
pub enum AltName {
    Dns(String),
    Ip(IpAddr),
    Email(String),
}

/// A public key: the algorithm, its curve (EC keys), and the key's bytes (the BIT STRING's).
#[derive(Clone, Debug, PartialEq)]
pub struct PublicKey {
    pub algorithm: Vec<u8>,
    pub curve: Option<Vec<u8>>,
    pub key: Vec<u8>,
    /// The whole SubjectPublicKeyInfo (IKEv2's CERTREQ hashes it).
    pub spki: Vec<u8>,
}

impl PublicKey {
    pub fn describe(&self) -> &'static str {
        match (self.algorithm.as_slice(), self.curve.as_deref()) {
            (OID_RSA_ENCRYPTION, _) | (OID_RSASSA_PSS, _) => "RSA",
            (OID_EC_PUBLIC_KEY, Some(OID_P256)) => "ECDSA P-256",
            (OID_EC_PUBLIC_KEY, Some(OID_P384)) => "ECDSA P-384",
            (OID_EC_PUBLIC_KEY, Some(OID_P521)) => "ECDSA P-521",
            (OID_EC_PUBLIC_KEY, _) => "ECDSA",
            (OID_ED25519, _) => "Ed25519",
            _ => "an unknown kind of",
        }
    }
}

/// Reads a SubjectPublicKeyInfo element.
pub fn read_spki(spki: &[u8]) -> Option<PublicKey> {
    let (_, contents, whole, _) = element_full(spki)?;
    let parts = elements(contents);
    let (_, algorithm) = parts.first()?;
    let (tag, bits) = parts.get(1)?;
    if *tag != 0x03 || bits.is_empty() {
        return None;
    }
    let inner = elements(algorithm);
    let oid = inner.first().filter(|(tag, _)| *tag == 0x06)?.1.to_vec();
    let curve = inner.get(1).filter(|(tag, _)| *tag == 0x06).map(|(_, c)| c.to_vec());
    Some(PublicKey { algorithm: oid, curve, key: bits[1..].to_vec(), spki: whole.to_vec() })
}

/// What a certificate says about its subject.
#[derive(Clone, Debug)]
pub struct Certificate {
    /// The subject Name's DER, whole (tag and length too).
    pub subject_der: Vec<u8>,
    pub subject: Dn,
    pub issuer: Dn,
    pub alt_names: Vec<AltName>,
    pub public_key: PublicKey,
    /// Its extended key usages' OIDs (none: no such extension).
    pub key_usages: Vec<Vec<u8>>,
    /// A CA's (basicConstraints cA).
    pub ca: bool,
}

impl Certificate {
    pub fn read(der: &[u8]) -> Option<Certificate> {
        let (_, certificate, _) = element(der)?;
        let (_, tbs, _) = element(certificate)?;
        let mut rest = tbs;
        let mut next = || -> Option<(u8, &[u8], &[u8])> {
            let (tag, contents, whole, after) = element_full(rest)?;
            rest = after;
            Some((tag, contents, whole))
        };
        let mut field = next()?;
        if field.0 == 0xa0 {
            field = next()?; // version
        }
        let _serial = field;
        let _signature = next()?;
        let issuer = next()?;
        let _validity = next()?;
        let subject = next()?;
        let spki = next()?;
        let public_key = read_spki(spki.2)?;
        let mut certificate = Certificate {
            subject_der: subject.2.to_vec(),
            subject: dn_attributes(subject.1),
            issuer: dn_attributes(issuer.1),
            alt_names: Vec::new(),
            public_key,
            key_usages: Vec::new(),
            ca: false,
        };
        while let Some((tag, contents, _)) = next() {
            if tag != 0xa3 {
                continue;
            }
            let Some((_, extensions, _)) = element(contents) else { continue };
            for (_, extension) in elements(extensions) {
                let inner = elements(extension);
                let Some((_, oid)) = inner.first() else { continue };
                let Some((_, value)) = inner.last() else { continue };
                let Some((_, value, _)) = element(value) else { continue };
                if *oid == OID_BASIC_CONSTRAINTS {
                    certificate.ca = elements(value).first().is_some_and(|(tag, flag)| *tag == 0x01 && flag.first().is_some_and(|b| *b != 0));
                } else if *oid == OID_EXT_KEY_USAGE {
                    certificate.key_usages = elements(value).into_iter().map(|(_, oid)| oid.to_vec()).collect();
                } else if *oid == OID_SUBJECT_ALT_NAME {
                    for (tag, name) in elements(value) {
                        let name = match tag {
                            0x81 => AltName::Email(String::from_utf8_lossy(name).into_owned()),
                            0x82 => AltName::Dns(String::from_utf8_lossy(name).into_owned()),
                            0x87 => match name.len() {
                                4 => AltName::Ip(IpAddr::from(<[u8; 4]>::try_from(name).unwrap())),
                                16 => AltName::Ip(IpAddr::from(<[u8; 16]>::try_from(name).unwrap())),
                                _ => continue,
                            },
                            _ => continue,
                        };
                        certificate.alt_names.push(name);
                    }
                }
            }
        }
        Some(certificate)
    }

    pub fn common_name(&self) -> Option<&str> {
        self.subject.iter().find(|(oid, _)| oid.as_slice() == OID_COMMON_NAME).map(|(_, value)| value.as_str())
    }

    /// "CN=vpn.example.com" or its first name, for messages.
    pub fn describe(&self) -> String {
        let subject = dn_text(&self.subject);
        if !subject.is_empty() {
            return subject;
        }
        match self.alt_names.first() {
            Some(AltName::Dns(name)) | Some(AltName::Email(name)) => name.clone(),
            Some(AltName::Ip(ip)) => ip.to_string(),
            None => "(no subject)".into(),
        }
    }
}

/// A DNS name against a certificate's (which may start with "*." for one label).
pub fn dns_name_matches(name: &str, certificate_name: &str) -> bool {
    let name = name.trim_end_matches('.');
    let certificate_name = certificate_name.trim_end_matches('.');
    if let Some(suffix) = certificate_name.strip_prefix("*.") {
        return match name.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest.eq_ignore_ascii_case(suffix),
            None => false,
        };
    }
    name.eq_ignore_ascii_case(certificate_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_keys_and_usages() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["vpn.example.com".into(), "*.vpn.test".into()]).unwrap();
        params.subject_alt_names.push(rcgen::SanType::IpAddress("192.0.2.7".parse().unwrap()));
        params.subject_alt_names.push(rcgen::SanType::Rfc822Name("admin@example.com".try_into().unwrap()));
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CountryName, "KR");
        params.distinguished_name.push(rcgen::DnType::OrganizationName, "collaboCore");
        params.distinguished_name.push(rcgen::DnType::CommonName, "vpn.example.com");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.self_signed(&key).unwrap();
        let read = Certificate::read(certificate.der()).unwrap();
        assert_eq!(read.common_name(), Some("vpn.example.com"));
        assert_eq!(dn_text(&read.subject), "C=KR, O=collaboCore, CN=vpn.example.com");
        assert_eq!(read.subject, read.issuer);
        assert!(read.alt_names.contains(&AltName::Dns("*.vpn.test".into())));
        assert!(read.alt_names.contains(&AltName::Ip("192.0.2.7".parse().unwrap())));
        assert!(read.alt_names.contains(&AltName::Email("admin@example.com".into())));
        assert_eq!(read.key_usages, vec![OID_SERVER_AUTH.to_vec()]);
        assert_eq!(read.public_key.describe(), "ECDSA P-256");
        assert_eq!(read.public_key.key, key.public_key_raw());
        assert_eq!(read.public_key.spki, rcgen::PublicKeyData::subject_public_key_info(&key));
        // The subject's DER as it is in the certificate, and ours from its text the same.
        assert_eq!(element_full(&read.subject_der).unwrap().0, 0x30);
        let parsed = parse_dn("C=KR, O=collaboCore, CN=vpn.example.com").unwrap();
        assert!(dn_matches(&read.subject, &parsed));
        assert!(dn_matches(&read.subject, &parse_dn("/C=kr/O=COLLABOCORE/CN=*").unwrap()));
        assert!(!dn_matches(&read.subject, &parse_dn("C=KR, CN=vpn.example.com").unwrap()));
        assert_eq!(dn_attributes(element(&encode_dn(&parsed)).unwrap().1), parsed);
        assert!(parse_dn("C=KR, XYZ=1").is_err());
    }

    #[test]
    fn dns_wildcards_cover_one_label() {
        assert!(dns_name_matches("a.vpn.test", "*.vpn.test"));
        assert!(!dns_name_matches("a.b.vpn.test", "*.vpn.test"));
        assert!(!dns_name_matches("vpn.test", "*.vpn.test"));
        assert!(dns_name_matches("VPN.example.com.", "vpn.example.com"));
    }
}
