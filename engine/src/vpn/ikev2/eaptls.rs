//! The EAP methods that run TLS, the peer's side, as strongSwan's libtls (tls_eap.c) and its
//! eap-tls, eap-peap and eap-ttls plugins do them:
//!
//!   framing     EAP-TLS's flags (RFC 5216 §3.1): Start, More fragments, Length; this end's
//!               messages cut at 1024 bytes (strongSwan's fragment_size), each next fragment
//!               sent when the server acknowledges the last (an empty request), the server's
//!               fragments acknowledged with an empty response (SoftEther's acknowledgement,
//!               a request without even the flags, taken too while this end has more to
//!               send, as pppd does); PEAP and TTLS carry their version in the flags: 0 (a
//!               server's Start may offer a higher one, answered with 0, PEAP's negotiation);
//!               the length is put in unfragmented messages too except for PEAP (strongSwan's
//!               include_length)
//!   EAP-TLS     the TLS handshake with this end's certificate (RFC 5216); TLS 1.3 (RFC 9190)
//!               with the server's one-byte "protected success indication", without which
//!               there is no MSK (strongSwan's rule)
//!   PEAP        version 0, Microsoft's: inside the tunnel, EAP without its header (code,
//!               identifier, length) but for the Identity request and the Result TLV
//!               (Success / Failure, answered with the same TLV); phase 2 is EAP-MSCHAPv2
//!               or EAP-MD5
//!   EAP-TTLS    version 0 (RFC 5281): phase 2's EAP in EAP-Message AVPs (code 79, the M flag),
//!               begun by this end's Identity response
//!   keys        TLS 1.2: the MSK is the PRF of the master secret with "client EAP encryption"
//!               (TLS, PEAP) or "ttls keying material" (TTLS) over the two randoms, which is the
//!               exporter without a context; TLS 1.3: the exporter's "EXPORTER_EAP_TLS_Key_Material"
//!               with the method's type as context, 128 bytes of which the first 64 are the MSK
//!   the server  its certificate leads to the configuration's CAs and holds the identity
//!               expected (aaa_id, else the IKE server's)
use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, SignatureScheme};

use super::auth::{Identity, PrivateKey, Trust};
use super::eap::{packet, Peer, Step, REQUEST, RESPONSE, TYPE_IDENTITY, TYPE_PEAP, TYPE_TLS, TYPE_TTLS};
use crate::vpn::x509;

const FLAG_LENGTH: u8 = 0x80;
const FLAG_MORE: u8 = 0x40;
const FLAG_START: u8 = 0x20;
/// The largest EAP message this end sends (strongSwan's fragment_size).
const FRAGMENT: usize = 1024;
/// More TLS-carrying messages than this from the server: something is wrong
/// (strongSwan's max_message_count).
const MAX_MESSAGES: usize = 32;
/// A whole TLS message the server sends: at most this long (strongSwan's TLS_MAX_MESSAGE_LEN
/// is about this).
const MAX_MESSAGE: usize = 65536;
/// Microsoft's EAP-TLV inside PEAP and its Result TLV (mandatory, type 3, length 2).
const TYPE_TLV: u8 = 33;
const RESULT_SUCCESS: [u8; 6] = [0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
const RESULT_FAILURE: [u8; 6] = [0x80, 0x03, 0x00, 0x02, 0x00, 0x02];
/// TTLS's EAP-Message AVP, its flags (M: mandatory, V: a vendor id follows).
const AVP_EAP_MESSAGE: u32 = 79;
const AVP_MANDATORY: u8 = 0x40;
const AVP_VENDOR: u8 = 0x80;

/// How the server's certificate is checked: chained to the CAs, holding the identity.
struct Verifier {
    trust: Arc<Trust>,
    expected: Identity,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the EAP server's certificate, for {}", self.expected)
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let chain: Vec<Vec<u8>> = intermediates.iter().map(|c| c.to_vec()).collect();
        let certificate = x509::Certificate::read(end_entity).ok_or_else(|| rustls::Error::General("the EAP server's certificate cannot be read".into()))?;
        self.trust.verify(end_entity, &chain).map_err(|e| rustls::Error::General(format!("the EAP server's certificate ({}) is not trusted: {e}", certificate.describe())))?;
        if self.expected != Identity::Any && !self.expected.held_by(&certificate) {
            return Err(rustls::Error::General(format!("the EAP server's certificate ({}) is not for {} (aaa_id, or the server's identity)", certificate.describe(), self.expected)));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// What the TLS methods start from: the client configuration (this end's certificate, when
/// it has one) and the name the server is reached as.
#[derive(Clone)]
pub struct TlsSetup {
    config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
    pub has_certificate: bool,
}

impl TlsSetup {
    pub fn new(trust: Arc<Trust>, expected: Identity, certificate: Option<(&[Vec<u8>], &PrivateKey)>) -> Result<TlsSetup, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(Verifier { trust, expected: expected.clone(), provider: provider.clone() });
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = match certificate {
            Some((chain, key)) => {
                let chain = chain.iter().map(|c| CertificateDer::from(c.clone())).collect();
                builder.with_client_auth_cert(chain, key.tls_key()).map_err(|e| format!("this end's certificate for EAP-TLS: {e}"))?
            }
            None => builder.with_no_client_auth(),
        };
        // No session tickets or resumption: every EAP-TLS run is a whole handshake (strongSwan
        // keeps no session cache as a peer either).
        config.resumption = rustls::client::Resumption::disabled();
        let server_name = match &expected {
            Identity::Fqdn(name) => ServerName::try_from(name.clone()).ok(),
            Identity::Ipv4(ip) => Some(ServerName::IpAddress(std::net::IpAddr::V4(*ip).into())),
            Identity::Ipv6(ip) => Some(ServerName::IpAddress(std::net::IpAddr::V6(*ip).into())),
            _ => None,
        };
        if server_name.is_none() {
            config.enable_sni = false;
        }
        let server_name = server_name.unwrap_or_else(|| ServerName::try_from("eap-server.invalid").unwrap());
        Ok(TlsSetup { config: Arc::new(config), server_name, has_certificate: certificate.is_some() })
    }
}

/// One run of EAP-TLS, PEAP or EAP-TTLS.
pub struct TlsMethod {
    kind: u8,
    connection: ClientConnection,
    /// The server's message being gathered from its fragments, and its announced length.
    incoming: Vec<u8>,
    announced: Option<usize>,
    /// What this end still has to send of its message, and whether its first fragment went.
    outgoing: Vec<u8>,
    sent: usize,
    messages: usize,
    /// PEAP / TTLS: the inner method (phase 2), TTLS's AVP bytes not yet whole, whether TTLS's
    /// phase 2 began, PEAP's Result TLV.
    inner: Option<Box<Peer>>,
    avps: Vec<u8>,
    phase2_started: bool,
    result: Option<bool>,
    /// EAP-TLS over TLS 1.3: the server's protected success indication came.
    indication: bool,
    /// Why it cannot go on.
    failed: Option<String>,
}

impl TlsMethod {
    pub fn new(kind: u8, setup: &TlsSetup, inner: Option<Peer>) -> Result<TlsMethod, String> {
        let connection = ClientConnection::new(setup.config.clone(), setup.server_name.clone()).map_err(|e| format!("TLS: {e}"))?;
        Ok(TlsMethod {
            kind,
            connection,
            incoming: Vec::new(),
            announced: None,
            outgoing: Vec::new(),
            sent: 0,
            messages: 0,
            inner: inner.map(Box::new),
            avps: Vec::new(),
            phase2_started: false,
            result: None,
            indication: false,
            failed: None,
        })
    }

    fn name(&self) -> &'static str {
        match self.kind {
            TYPE_TLS => "EAP-TLS",
            TYPE_PEAP => "PEAP",
            _ => "EAP-TTLS",
        }
    }

    /// PEAP and TTLS put their version (0) in the flags; EAP-TLS has none.
    fn version(&self) -> u8 {
        0
    }

    fn ack(&self, identifier: u8) -> Vec<u8> {
        packet(RESPONSE, identifier, Some(self.kind), &[self.version()])
    }

    /// The next piece of this end's message.
    fn fragment(&mut self, identifier: u8) -> Vec<u8> {
        let first = self.sent == 0;
        // EAP header (5), flags (1), the length (4) when it is there.
        let room = FRAGMENT - 6 - if first { 4 } else { 0 };
        let end = (self.sent + room).min(self.outgoing.len());
        let more = end < self.outgoing.len();
        let mut flags = self.version();
        let mut data = Vec::new();
        if more {
            flags |= FLAG_MORE;
        }
        if first && (more || self.kind != TYPE_PEAP) {
            flags |= FLAG_LENGTH;
            data.extend_from_slice(&(self.outgoing.len() as u32).to_be_bytes());
        }
        data.extend_from_slice(&self.outgoing[self.sent..end]);
        self.sent = end;
        if !more {
            self.outgoing.clear();
            self.sent = 0;
        }
        let mut body = vec![flags];
        body.extend_from_slice(&data);
        packet(RESPONSE, identifier, Some(self.kind), &body)
    }

    /// The server's message (`flags` and what follows them).
    pub fn process(&mut self, identifier: u8, data: &[u8]) -> Step {
        self.messages += 1;
        if self.messages > MAX_MESSAGES {
            return Step::Failure(format!("{}: the server sent more than {MAX_MESSAGES} messages", self.name()));
        }
        let Some(&flags) = data.first() else {
            // No flags at all: SoftEther acknowledges a fragment so (pppd takes any request
            // then as the acknowledgement it waits for).
            if !self.outgoing.is_empty() {
                return Step::Respond(self.fragment(identifier));
            }
            return Step::Failure(format!("a truncated {} message", self.name()));
        };
        // The server's Start offers its highest version (this end answers with 0); after it,
        // 0 it is.
        if self.kind != TYPE_TLS && flags & 0x07 != 0 && flags & FLAG_START == 0 {
            return Step::Failure(format!("{} version {} (the engine's is 0)", self.name(), flags & 0x07));
        }
        let mut body = &data[1..];
        if flags & FLAG_START != 0 {
            // The server begins: the ClientHello.
            if self.connection.wants_write() && self.outgoing.is_empty() {
                return self.send_tls(identifier);
            }
            return Step::Failure(format!("{}: the server began again", self.name()));
        }
        if body.is_empty() && self.incoming.is_empty() {
            // An acknowledgement: the next fragment of ours, else (TLS 1.3's last) nothing.
            if !self.outgoing.is_empty() {
                return Step::Respond(self.fragment(identifier));
            }
            return Step::Respond(self.ack(identifier));
        }
        if flags & FLAG_LENGTH != 0 {
            if body.len() < 4 {
                return Step::Failure(format!("a truncated {} message", self.name()));
            }
            let length = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
            if length > MAX_MESSAGE || length < body.len() - 4 {
                return Step::Failure(format!("a {} message of {length} bytes", self.name()));
            }
            if self.incoming.is_empty() {
                self.announced = Some(length);
            }
            body = &body[4..];
        }
        self.incoming.extend_from_slice(body);
        if self.incoming.len() > MAX_MESSAGE {
            return Step::Failure(format!("a {} message longer than it said", self.name()));
        }
        if flags & FLAG_MORE != 0 {
            return Step::Respond(self.ack(identifier));
        }
        let message = std::mem::take(&mut self.incoming);
        self.announced = None;
        if let Err(error) = self.take_tls(identifier, &message) {
            return Step::Failure(error);
        }
        if let Some(why) = self.failed.take() {
            return Step::Failure(why);
        }
        self.send_tls(identifier)
    }

    /// Feeds the server's TLS bytes (of the request `identifier`) in, and handles what comes
    /// out of the tunnel.
    fn take_tls(&mut self, identifier: u8, mut message: &[u8]) -> Result<(), String> {
        while !message.is_empty() {
            let read = self.connection.read_tls(&mut message).map_err(|e| format!("{}: {e}", self.name()))?;
            if read == 0 {
                break;
            }
            // (A failure ends EAP here: the IKE SA is deleted, so no alert is sent.)
            self.connection.process_new_packets().map_err(|e| format!("{}: {}", self.name(), tls_error(&e)))?;
        }
        let mut plain = Vec::new();
        let _ = self.connection.reader().read_to_end(&mut plain);
        if !plain.is_empty() {
            match self.kind {
                TYPE_PEAP => self.peap(identifier, &plain),
                TYPE_TTLS => self.ttls(&plain),
                // TLS 1.3's "protected success indication" (one zero byte), once.
                _ => {
                    if plain != [0] || self.indication || !self.tls13() {
                        self.failed = Some("EAP-TLS: the server sent application data other than its success indication".into());
                    }
                    self.indication = true;
                }
            }
        }
        if self.kind == TYPE_TTLS && !self.connection.is_handshaking() && !self.phase2_started && self.failed.is_none() {
            // Phase 2 begins with this end's (inner) Identity response.
            self.phase2_started = true;
            if let Some(inner) = &self.inner {
                let identity = packet(RESPONSE, 0, Some(TYPE_IDENTITY), inner.identity());
                self.write_avp(&identity);
            }
        }
        Ok(())
    }

    /// Sends what TLS has to send (whole, or its first fragment), else an acknowledgement.
    fn send_tls(&mut self, identifier: u8) -> Step {
        let mut bytes = Vec::new();
        while self.connection.wants_write() {
            if self.connection.write_tls(&mut bytes).is_err() {
                break;
            }
        }
        if bytes.is_empty() {
            return Step::Respond(self.ack(identifier));
        }
        self.outgoing = bytes;
        self.sent = 0;
        Step::Respond(self.fragment(identifier))
    }

    fn write_app(&mut self, data: &[u8]) {
        let _ = self.connection.writer().write_all(data);
    }

    // ---- PEAP --------------------------------------------------------------------------

    /// One message out of the PEAP tunnel (a record's worth: header-less EAP, the Identity
    /// request with its header, or the Result TLV).
    fn peap(&mut self, identifier: u8, data: &[u8]) {
        let Some(inner) = self.inner.as_mut() else { return };
        let whole = data.len() > 4 && data[0] == REQUEST && u16::from_be_bytes([data[2], data[3]]) as usize == data.len();
        let request = if whole && data.len() == 5 && data[4] == TYPE_IDENTITY {
            data.to_vec()
        } else if whole && data.len() == 11 && data[4] == TYPE_TLV {
            let success = data[5..] == RESULT_SUCCESS;
            if !success && data[5..] != RESULT_FAILURE {
                self.failed = Some("PEAP: an unknown Result TLV".into());
                return;
            }
            // The answer is the same TLV (strongSwan's, Windows').
            let inner_ok = success && inner.finished();
            let (outcome, used) = (inner.outcome(), inner.used_name());
            let reply_result = if inner_ok { RESULT_SUCCESS } else { RESULT_FAILURE };
            let mut reply = vec![RESPONSE, data[1], 0, 11, TYPE_TLV];
            reply.extend_from_slice(&reply_result);
            self.write_app(&reply);
            self.result = Some(inner_ok);
            if !success {
                self.failed = Some(match outcome {
                    Some(why) => format!("PEAP: {why}"),
                    None => format!("the server refused the user name or password (PEAP, {used}: Result TLV Failure)"),
                });
            } else if !inner_ok {
                self.failed = Some(format!("PEAP: the server said success before {used} was done"));
            }
            return;
        } else {
            // Header-less: the outer message's identifier (strongSwan's), its length made.
            let mut whole = vec![REQUEST, identifier, 0, 0];
            whole.extend_from_slice(data);
            let length = whole.len() as u16;
            whole[2..4].copy_from_slice(&length.to_be_bytes());
            whole
        };
        match inner.process(&request) {
            Step::Respond(answer) => {
                // Without its header again.
                let compressed = answer.get(4..).unwrap_or(&[]).to_vec();
                self.write_app(&compressed);
            }
            Step::Success => {}
            Step::Failure(why) => self.failed = Some(format!("PEAP: {why}")),
        }
    }

    // ---- TTLS --------------------------------------------------------------------------

    fn write_avp(&mut self, eap: &[u8]) {
        let length = 8 + eap.len();
        let mut avp = AVP_EAP_MESSAGE.to_be_bytes().to_vec();
        avp.push(AVP_MANDATORY);
        avp.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
        avp.extend_from_slice(eap);
        avp.resize(avp.len() + (4 - length % 4) % 4, 0);
        self.write_app(&avp);
    }

    /// AVPs out of the TTLS tunnel: the EAP-Message ones' EAP (one EAP message may span
    /// several, RADIUS's way) goes to the inner method.
    fn ttls(&mut self, data: &[u8]) {
        self.avps.extend_from_slice(data);
        let mut eap = Vec::new();
        let mut at = 0;
        while self.avps.len() >= at + 8 {
            let code = u32::from_be_bytes(self.avps[at..at + 4].try_into().unwrap());
            let flags = self.avps[at + 4];
            let length = u32::from_be_bytes([0, self.avps[at + 5], self.avps[at + 6], self.avps[at + 7]]) as usize;
            let padded = length + (4 - length % 4) % 4;
            if length < 8 {
                self.failed = Some("EAP-TTLS: a malformed AVP".into());
                return;
            }
            if self.avps.len() < at + length {
                break;
            }
            let header = if flags & AVP_VENDOR != 0 { 12 } else { 8 };
            let value = self.avps.get(at + header..at + length).unwrap_or(&[]).to_vec();
            match (code, flags & AVP_VENDOR != 0) {
                (AVP_EAP_MESSAGE, false) => eap.extend_from_slice(&value),
                _ if flags & AVP_MANDATORY != 0 => {
                    self.failed = Some(format!("EAP-TTLS: the server sent AVP {code}, which the engine does not know and must"));
                    return;
                }
                _ => {}
            }
            at = (at + padded).min(self.avps.len());
        }
        self.avps.drain(..at);
        if eap.len() < 4 {
            return;
        }
        let Some(inner) = self.inner.as_mut() else { return };
        match inner.process(&eap) {
            Step::Respond(answer) => self.write_avp(&answer),
            Step::Success => {}
            Step::Failure(why) => self.failed = Some(format!("EAP-TTLS: {why}")),
        }
    }

    // ---- the end -------------------------------------------------------------------------

    /// At the server's EAP-Success: is this end done (the handshake, the inner method)?
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        if self.connection.is_handshaking() {
            return Err(format!("EAP-Success before {}'s TLS handshake was done", self.name()));
        }
        match self.kind {
            TYPE_TLS if self.tls13() && !self.indication => return Err("EAP-Success without the server's protected success indication (EAP-TLS over TLS 1.3, RFC 9190)".into()),
            TYPE_PEAP if self.result != Some(true) => return Err("EAP-Success before PEAP's inner authentication succeeded (its Result TLV)".into()),
            TYPE_TTLS if !self.inner.as_ref().is_some_and(|inner| inner.finished()) => return Err("EAP-Success before EAP-TTLS's inner authentication was done".into()),
            _ => {}
        }
        self.msk()
    }

    fn tls13(&self) -> bool {
        self.connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
    }

    fn msk(&self) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; 128];
        let exported = if self.tls13() {
            self.connection.export_keying_material(&mut out[..], b"EXPORTER_EAP_TLS_Key_Material", Some(&[self.kind])).map(|_| ())
        } else {
            let label: &[u8] = if self.kind == TYPE_TTLS { b"ttls keying material" } else { b"client EAP encryption" };
            self.connection.export_keying_material(&mut out[..64], label, None).map(|_| ())
        };
        exported.map_err(|e| format!("{}: its keys: {e}", self.name()))?;
        out.truncate(64);
        Ok(out)
    }

    pub fn describe(&self) -> String {
        match self.connection.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => format!("{} (TLS 1.3)", self.name()),
            Some(rustls::ProtocolVersion::TLSv1_2) => format!("{} (TLS 1.2)", self.name()),
            _ => self.name().to_string(),
        }
    }
}

/// A TLS error as people read it.
fn tls_error(error: &rustls::Error) -> String {
    match error {
        rustls::Error::General(text) => text.clone(),
        rustls::Error::AlertReceived(alert) => format!("the server sent the alert {alert:?}"),
        rustls::Error::NoCertificatesPresented => "the server sent no certificate".into(),
        rustls::Error::PeerIncompatible(why) => format!("the server's TLS is incompatible ({why:?})"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::ikev2::eap::{SUCCESS, TYPE_MD5};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig, ServerConnection};

    struct Pki {
        ca: Vec<u8>,
        server: (Vec<u8>, Vec<u8>),
        client: (Vec<u8>, Vec<u8>),
    }

    fn pki() -> Pki {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name.push(rcgen::DnType::CommonName, "EAP test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap()).unwrap();
        let leaf = |names: Vec<String>, usage: rcgen::ExtendedKeyUsagePurpose| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(names.clone()).unwrap();
            params.distinguished_name.push(rcgen::DnType::CommonName, names[0].clone());
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &ca).unwrap().der().to_vec(), key.serialize_der())
        };
        // The client's has many names: its TLS messages need more than one EAP fragment.
        let many: Vec<String> = std::iter::once("client.example.com".to_string()).chain((0..60).map(|i| format!("name{i}.client.example.com"))).collect();
        Pki {
            ca: ca.der().to_vec(),
            server: leaf(vec!["radius.example.com".into()], rcgen::ExtendedKeyUsagePurpose::ServerAuth),
            client: leaf(many, rcgen::ExtendedKeyUsagePurpose::ClientAuth),
        }
    }

    fn server(pki: &Pki, tls13: bool, client_auth: bool) -> ServerConnection {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let versions: &[&rustls::SupportedProtocolVersion] = if tls13 { &[&rustls::version::TLS13] } else { &[&rustls::version::TLS12] };
        let builder = ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions).unwrap();
        let builder = if client_auth {
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(pki.ca.clone())).unwrap();
            builder.with_client_cert_verifier(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap())
        } else {
            builder.with_no_client_auth()
        };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server.1.clone()));
        let mut config = builder.with_single_cert(vec![CertificateDer::from(pki.server.0.clone())], key).unwrap();
        config.send_tls13_tickets = 0;
        ServerConnection::new(Arc::new(config)).unwrap()
    }

    fn peer(pki: &Pki, method: u8, expected: &str, password: Option<&str>) -> Peer {
        let key = PrivateKey::load(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.client.1.clone()))).unwrap();
        let chain = vec![pki.client.0.clone()];
        let certificate = (method == TYPE_TLS).then_some((chain.as_slice(), &key));
        let trust = Arc::new(Trust::new(std::slice::from_ref(&pki.ca)).unwrap());
        let setup = TlsSetup::new(trust, Identity::Fqdn(expected.into()), certificate).unwrap();
        Peer::new("alice", password, Some(method), Some(setup))
    }

    /// The server's side of phase 2: called with the client's plaintext once the handshake is
    /// done (first with whatever came with its end), and the identifier the answer goes out
    /// with; gives the plaintext to send, and whether the server is done.
    type Phase2<'a> = dyn FnMut(&[u8], u8) -> (Vec<u8>, bool) + 'a;

    /// An EAP server of `kind` over `tls`, its messages cut at 300 bytes, against `peer`:
    /// the server's MSK, once the peer took EAP-Success.
    fn run(peer: &mut Peer, kind: u8, mut tls: ServerConnection, phase2: &mut Phase2) -> Result<Vec<u8>, String> {
        const SERVER_FRAGMENT: usize = 300;
        let mut id = 1u8;
        let mut request = packet(REQUEST, id, Some(kind), &[FLAG_START]);
        let (mut pending, mut at, mut gathered) = (Vec::new(), 0, Vec::new());
        let (mut started, mut done) = (false, false);
        for _ in 0..200 {
            let response = match peer.process(&request) {
                Step::Respond(response) => response,
                Step::Success => return Err("Success before the server sent it".into()),
                Step::Failure(why) => return Err(why),
            };
            assert_eq!((response[0], response[1]), (RESPONSE, id));
            assert_eq!(u16::from_be_bytes([response[2], response[3]]) as usize, response.len());
            assert!(response.len() <= FRAGMENT, "a fragment of {} bytes", response.len());
            assert_eq!(response[4], kind);
            let flags = response[5];
            assert_eq!(flags & 0x07, 0, "the peer's version");
            let body = if flags & FLAG_LENGTH != 0 { &response[10..] } else { &response[6..] };
            gathered.extend_from_slice(body);
            id = id.wrapping_add(1);
            if flags & FLAG_MORE != 0 {
                request = packet(REQUEST, id, Some(kind), &[0]);
                continue;
            }
            if !gathered.is_empty() {
                let mut input = &std::mem::take(&mut gathered)[..];
                while !input.is_empty() {
                    tls.read_tls(&mut input).unwrap();
                    tls.process_new_packets().map_err(|e| format!("the server's TLS: {e}"))?;
                }
                let mut plain = Vec::new();
                let _ = tls.reader().read_to_end(&mut plain);
                if !tls.is_handshaking() && (!started || !plain.is_empty()) {
                    started = true;
                    let (out, finished) = phase2(&plain, id);
                    tls.writer().write_all(&out).unwrap();
                    done |= finished;
                }
            }
            if at == pending.len() {
                pending.clear();
                at = 0;
                while tls.wants_write() {
                    tls.write_tls(&mut pending).unwrap();
                }
            }
            if at < pending.len() {
                let first = at == 0;
                let end = (at + SERVER_FRAGMENT).min(pending.len());
                let mut body = vec![if end < pending.len() { FLAG_MORE } else { 0 }];
                if first && (end < pending.len() || kind != TYPE_PEAP) {
                    body[0] |= FLAG_LENGTH;
                    body.extend_from_slice(&(pending.len() as u32).to_be_bytes());
                }
                body.extend_from_slice(&pending[at..end]);
                at = end;
                request = packet(REQUEST, id, Some(kind), &body);
                continue;
            }
            if !done {
                return Err("the server has nothing to send and is not done".into());
            }
            return match peer.process(&packet(SUCCESS, id, None, &[])) {
                Step::Success => {
                    let mut out = vec![0u8; 128];
                    if tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                        tls.export_keying_material(&mut out[..], b"EXPORTER_EAP_TLS_Key_Material", Some(&[kind])).unwrap();
                    } else {
                        let label: &[u8] = if kind == TYPE_TTLS { b"ttls keying material" } else { b"client EAP encryption" };
                        tls.export_keying_material(&mut out[..64], label, None).unwrap();
                    }
                    out.truncate(64);
                    Ok(out)
                }
                Step::Failure(why) => Err(why),
                Step::Respond(_) => Err("an answer to EAP-Success".into()),
            };
        }
        Err("too many messages".into())
    }

    fn md5_of(id: u8, password: &str, challenge: &[u8]) -> Vec<u8> {
        let mut hasher = md5::Md5::new();
        md5::Digest::update(&mut hasher, [id]);
        md5::Digest::update(&mut hasher, password.as_bytes());
        md5::Digest::update(&mut hasher, challenge);
        md5::Digest::finalize(hasher).to_vec()
    }
    use md4::Digest;

    #[test]
    fn eap_tls_both_versions_in_fragments() {
        let pki = pki();
        for tls13 in [false, true] {
            let mut client = peer(&pki, TYPE_TLS, "radius.example.com", None);
            // EAP-TLS's phase 2 is nothing; TLS 1.3's server sends its success indication.
            let mut phase2 = |_: &[u8], _: u8| (if tls13 { vec![0] } else { Vec::new() }, true);
            let msk = run(&mut client, TYPE_TLS, server(&pki, tls13, true), &mut phase2).unwrap();
            assert_eq!(client.msk(), Some(msk.as_slice()), "TLS 1.3: {tls13}");
            assert!(client.mutual());
            assert_eq!(client.used_name(), if tls13 { "EAP-TLS (TLS 1.3)" } else { "EAP-TLS (TLS 1.2)" });
        }
        // TLS 1.3 without the success indication: no MSK.
        let mut client = peer(&pki, TYPE_TLS, "radius.example.com", None);
        let error = run(&mut client, TYPE_TLS, server(&pki, true, true), &mut |_: &[u8], _: u8| (Vec::new(), true)).unwrap_err();
        assert!(error.contains("protected success indication"), "{error}");
        // A server that is not the one expected, or not under the CA.
        let mut client = peer(&pki, TYPE_TLS, "vpn.example.com", None);
        let error = run(&mut client, TYPE_TLS, server(&pki, false, true), &mut |_: &[u8], _: u8| (Vec::new(), true)).unwrap_err();
        assert!(error.contains("is not for vpn.example.com"), "{error}");
        let other = self::pki();
        let mut client = peer(&other, TYPE_TLS, "radius.example.com", None);
        let error = run(&mut client, TYPE_TLS, server(&pki, false, true), &mut |_: &[u8], _: u8| (Vec::new(), true)).unwrap_err();
        // (Both CAs have the same name: webpki finds the signature wrong.)
        assert!(error.contains("the EAP server's certificate (CN=radius.example.com) is not trusted"), "{error}");
    }

    #[test]
    fn peap_with_md5_inside() {
        let pki = pki();
        for tls13 in [false, true] {
            let mut client = peer(&pki, TYPE_PEAP, "radius.example.com", Some("pw"));
            let challenge = [7u8; 16];
            let mut state = 0;
            let mut sent_with = 0;
            let mut phase2 = |plain: &[u8], id: u8| {
                state += 1;
                match state {
                    // strongSwan's uncompressed Identity request.
                    1 => (vec![REQUEST, id, 0, 5, TYPE_IDENTITY], false),
                    2 => {
                        assert_eq!(plain, b"\x01alice", "a header-less Identity response");
                        sent_with = id;
                        (vec![TYPE_MD5, 16].into_iter().chain(challenge).collect(), false)
                    }
                    3 => {
                        assert_eq!(plain[..2], [TYPE_MD5, 16]);
                        assert_eq!(plain[2..], md5_of(sent_with, "pw", &challenge)[..], "MD5 with the outer identifier");
                        ([&[REQUEST, id, 0, 11, TYPE_TLV][..], &RESULT_SUCCESS].concat(), false)
                    }
                    _ => {
                        assert_eq!(plain[4..], [&[TYPE_TLV][..], &RESULT_SUCCESS].concat()[..], "the Result TLV answered");
                        (Vec::new(), true)
                    }
                }
            };
            let msk = run(&mut client, TYPE_PEAP, server(&pki, tls13, false), &mut phase2).unwrap();
            assert_eq!(client.msk(), Some(msk.as_slice()));
            assert_eq!(state, 4);
        }
        // The server's Result TLV says failure: refused.
        let mut client = peer(&pki, TYPE_PEAP, "radius.example.com", Some("pw"));
        let mut state = 0;
        let mut phase2 = |_: &[u8], id: u8| {
            state += 1;
            match state {
                1 => (vec![TYPE_MD5, 16].into_iter().chain([1u8; 16]).collect(), false),
                _ => ([&[REQUEST, id, 0, 11, TYPE_TLV][..], &RESULT_FAILURE].concat(), false),
            }
        };
        let error = run(&mut client, TYPE_PEAP, server(&pki, false, false), &mut phase2).unwrap_err();
        assert!(error.contains("refused the user name or password"), "{error}");
    }

    #[test]
    fn ttls_with_md5_inside() {
        let pki = pki();
        let avp = |eap: &[u8]| {
            let length = 8 + eap.len();
            let mut avp = AVP_EAP_MESSAGE.to_be_bytes().to_vec();
            avp.push(AVP_MANDATORY);
            avp.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
            avp.extend_from_slice(eap);
            avp.resize(avp.len() + (4 - length % 4) % 4, 0);
            avp
        };
        for tls13 in [false, true] {
            let mut client = peer(&pki, TYPE_TTLS, "radius.example.com", Some("pw"));
            let challenge = [9u8; 16];
            let mut state = 0;
            let mut phase2 = |plain: &[u8], _: u8| {
                if plain.is_empty() {
                    return (Vec::new(), false); // (TLS 1.2: the client's Identity comes next)
                }
                state += 1;
                let eap = &plain[8..8 + u32::from_be_bytes([0, plain[5], plain[6], plain[7]]) as usize - 8];
                match state {
                    1 => {
                        assert_eq!(eap, [&[RESPONSE, 0, 0, 10, TYPE_IDENTITY][..], b"alice"].concat(), "the client begins phase 2 with its Identity");
                        (avp(&[&[REQUEST, 42, 0, 22, TYPE_MD5, 16][..], &challenge].concat()), false)
                    }
                    _ => {
                        assert_eq!(eap[..6], [RESPONSE, 42, 0, 22, TYPE_MD5, 16]);
                        assert_eq!(eap[6..], md5_of(42, "pw", &challenge)[..]);
                        (Vec::new(), true)
                    }
                }
            };
            let msk = run(&mut client, TYPE_TTLS, server(&pki, tls13, false), &mut phase2).unwrap();
            assert_eq!(client.msk(), Some(msk.as_slice()));
            assert_eq!(state, 2);
        }
    }
}
