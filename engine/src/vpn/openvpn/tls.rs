//! The control channel's TLS, as OpenVPN checks it (ssl_verify.c): the server's chain must lead
//! to the configuration's `ca` (no host name is checked: an OpenVPN server's certificate names a
//! server, not a host), and then, when asked, `remote-cert-tls server` (the TLS Web Server
//! Authentication extended key usage) and `verify-x509-name` (the subject or its common name).
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

use super::config::{Config, NameCheck};

#[derive(Debug)]
struct Verifier {
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
    remote_cert_tls: bool,
    name: Option<(String, NameCheck)>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(&parsed, &self.roots, intermediates, now, self.provider.signature_verification_algorithms.all)?;
        let info = CertInfo::read(end_entity).ok_or_else(|| Error::General("the server's certificate cannot be read".into()))?;
        if self.remote_cert_tls && !info.server_auth {
            return Err(Error::General("remote-cert-tls server: the server's certificate is not for TLS Web Server Authentication".into()));
        }
        if let Some((name, check)) = &self.name {
            let ok = match check {
                NameCheck::Subject => &info.subject == name,
                NameCheck::Name => info.common_name.as_deref() == Some(name.as_str()),
                NameCheck::NamePrefix => info.common_name.as_deref().is_some_and(|cn| cn.starts_with(name.as_str())),
            };
            if !ok {
                return Err(Error::General(format!(
                    "verify-x509-name {name}: the server's certificate is \"{}\"",
                    if *check == NameCheck::Subject { info.subject.clone() } else { info.common_name.clone().unwrap_or_default() }
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client_config(config: &Config) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for certificate in &config.ca {
        roots.add(certificate.clone()).map_err(|e| format!("ca: {e}"))?;
    }
    let verifier = Arc::new(Verifier { roots, provider: provider.clone(), remote_cert_tls: config.remote_cert_tls, name: config.verify_name.clone() });
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut tls = match (&config.key, config.cert.is_empty()) {
        (Some(key), false) => builder.with_client_auth_cert(config.cert.clone(), key.clone_key()).map_err(|e| format!("cert/key: {e}"))?,
        _ => builder.with_no_client_auth(),
    };
    // A session of its own each time (no tickets kept), and no name to send.
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_sni = false;
    Ok(Arc::new(tls))
}

/// What OpenVPN looks at in the server's certificate.
#[derive(Debug, Default, PartialEq)]
pub struct CertInfo {
    /// "C=US, ST=CA, O=Example, CN=server", the attributes in their order.
    pub subject: String,
    pub common_name: Option<String>,
    /// Its extended key usage holds TLS Web Server Authentication.
    pub server_auth: bool,
}

/// A DER element: (tag, contents, the rest after it).
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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
    let contents = input.get(at..at + length)?;
    Some((tag, contents, &input[at + length..]))
}

fn elements(mut input: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let Some((tag, contents, rest)) = element(input) {
        out.push((tag, contents));
        input = rest;
    }
    out
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn attribute_name(oid: &[u8]) -> String {
    match oid {
        [0x55, 0x04, 0x03] => "CN".into(),
        [0x55, 0x04, 0x06] => "C".into(),
        [0x55, 0x04, 0x07] => "L".into(),
        [0x55, 0x04, 0x08] => "ST".into(),
        [0x55, 0x04, 0x0a] => "O".into(),
        [0x55, 0x04, 0x0b] => "OU".into(),
        [0x55, 0x04, 0x05] => "serialNumber".into(),
        [0x55, 0x04, 0x29] => "name".into(),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => "emailAddress".into(),
        other => other.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

impl CertInfo {
    pub fn read(certificate: &[u8]) -> Option<CertInfo> {
        let (_, certificate, _) = element(certificate)?;
        let (_, tbs, _) = element(certificate)?;
        let mut fields = elements(tbs).into_iter();
        let mut field = fields.next()?;
        if field.0 == 0xa0 {
            field = fields.next()?; // version
        }
        let _serial = field;
        let _signature = fields.next()?;
        let _issuer = fields.next()?;
        let _validity = fields.next()?;
        let subject = fields.next()?;
        let mut info = CertInfo::default();
        let mut parts = Vec::new();
        for (_, set) in elements(subject.1) {
            for (_, attribute) in elements(set) {
                let inner = elements(attribute);
                let (Some((0x06, oid)), Some((_, value))) = (inner.first(), inner.get(1)) else { continue };
                let value = String::from_utf8_lossy(value).into_owned();
                if *oid == OID_COMMON_NAME {
                    info.common_name.get_or_insert(value.clone());
                }
                parts.push(format!("{}={value}", attribute_name(oid)));
            }
        }
        info.subject = parts.join(", ");
        for (tag, contents) in fields {
            if tag != 0xa3 {
                continue;
            }
            let Some((_, extensions, _)) = element(contents) else { continue };
            for (_, extension) in elements(extensions) {
                let inner = elements(extension);
                if inner.first().map(|(_, oid)| *oid) != Some(OID_EXT_KEY_USAGE) {
                    continue;
                }
                if let Some((_, value)) = inner.last() {
                    if let Some((_, usages, _)) = element(value) {
                        info.server_auth = elements(usages).iter().any(|(_, oid)| *oid == OID_SERVER_AUTH);
                    }
                }
            }
        }
        Some(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_server_certificate() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CountryName, "KR");
        params.distinguished_name.push(rcgen::DnType::OrganizationName, "collaboCore");
        params.distinguished_name.push(rcgen::DnType::CommonName, "vpn-server");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.self_signed(&key).unwrap();
        let info = CertInfo::read(certificate.der()).unwrap();
        assert_eq!(info.common_name.as_deref(), Some("vpn-server"));
        // (in the certificate's own order, which rcgen starts with CN)
        assert_eq!(info.subject, "CN=vpn-server, C=KR, O=collaboCore");
        assert!(info.server_auth);

        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "a-client");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let info = CertInfo::read(params.self_signed(&key).unwrap().der()).unwrap();
        assert!(!info.server_auth);
    }
}
