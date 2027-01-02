//! API keys for the guest's own HTTPS clients (curl, git, python), added on this side.
//!
//! The request API (`http.rs`) has always put the app's `secrets` on requests the guest makes
//! through it. Programs that open their own TLS connections over the NIC could not get them: TLS
//! runs end to end. For hosts that have a secret, this module takes the connection instead:
//!
//!   guest ──TLS (a certificate for that host from the session CA)──▶ here
//!         here: the request head gets the secret headers (a guest's own copy of them is dropped)
//!   here ──TLS (verified against the real roots, for the host the guest named)──▶ the host
//!         (not verified when the policy's skip_tls_verify, the app's development switch, is on)
//!
//! The session CA is made at start, lives only in this process, and the guest trusts it
//! (/etc/ssl/cert.pem gets it at boot). Every other host's TLS still goes end to end untouched;
//! so does whatever is not TLS on a secret host's ports (ssh to github.com:22, plain HTTP).
//!
//! The keys go to the host the guest's TLS names (its certificate is what is checked), so the
//! request must be for that host too: one whose Host header or absolute URL names another, which
//! a server that many sites share (a CDN) would hand to that other site, is refused (421), and so
//! is a head another server might read in another way (a stray line break, a folded header: 400).
//!
//! What the policy says of the host is said to the guest (403) and the app; under `ask` a host
//! that no list names is asked about, once with the connection's own question when it is the same.
//!
//! One request per connection: the request goes on with `Connection: close`, so a client that
//! wants another request opens another connection, and each one gets the headers. HTTP/1.1 only
//! (the certificate offers no h2), which curl, git and python fall back to.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::egress::Egress;
use crate::http::{is_loopback_ip, Asker, Policy};
use crate::threads;

const MAX_HEAD: usize = 64 * 1024;
/// A chunk's size line, or a trailer.
const MAX_LINE: usize = 16 * 1024;
const IDLE: Duration = Duration::from_secs(120);

/// What the app hears about an intercepted request.
pub struct Event {
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub error: Option<String>,
    /// How many secret headers went with it.
    pub secrets: usize,
    /// It went nowhere: refused here.
    pub blocked: bool,
}

pub type Observer = Arc<dyn Fn(Event) + Send + Sync>;

pub struct Interceptor {
    ca_pem: String,
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    /// The policy's skip_tls_verify: the real host's certificate is not checked.
    unchecked: Arc<rustls::ClientConfig>,
    policy: Arc<RwLock<Policy>>,
    observer: Option<Observer>,
    asker: Option<Asker>,
    /// Where the real host is reached: this computer's network, or the VPN.
    egress: Egress,
}

/// Makes (and keeps) a certificate for each host name the guest asks for.
struct Certificates {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    made: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Certificates")
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_lowercase();
        if let Some(made) = self.made.lock().unwrap().get(&name) {
            return Some(made.clone());
        }
        let made = self.make(&name).map_err(|error| eprintln!("collabo-core: certificate for {name}: {error:#}")).ok()?;
        self.made.lock().unwrap().insert(name, made.clone());
        Some(made)
    }
}

impl Certificates {
    fn make(&self, name: &str) -> Result<Arc<CertifiedKey>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        (params.not_before, params.not_after) = validity();
        // OpenSSL's strict verification (Python's default context) wants the issuer named.
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&key, &self.issuer)?;
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing = rustls::crypto::ring::sign::any_supported_type(&private)?;
        Ok(Arc::new(CertifiedKey::new(vec![certificate.der().clone(), self.ca_der.clone()], signing)))
    }
}

/// From yesterday to a month from now: long enough for a session, short enough for any client.
fn validity() -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::now_utc();
    (now - time::Duration::days(1), now + time::Duration::days(30))
}

impl Interceptor {
    pub fn new(policy: Arc<RwLock<Policy>>, observer: Option<Observer>, asker: Option<Asker>, egress: Egress) -> Result<Arc<Interceptor>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, "collaboCore sandbox session CA");
        params.distinguished_name.push(DnType::OrganizationName, "collaboCore");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        (params.not_before, params.not_after) = validity();
        let ca = params.self_signed(&key)?;
        let certificates = Certificates {
            ca_der: ca.der().clone(),
            issuer: Issuer::new(params, key),
            made: Mutex::new(HashMap::new()),
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(certificates));
        server.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store()?)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut unchecked = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        unchecked.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Arc::new(Interceptor {
            ca_pem: ca.pem(),
            server: Arc::new(server),
            client: Arc::new(client),
            unchecked: Arc::new(unchecked),
            policy,
            observer,
            asker,
            egress,
        }))
    }

    /// The session CA, for the guest's trust store.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Takes a connection the guest opened to `destination`: returns the socket the packet
    /// stack relays the guest's bytes to, with this module on its other end. `approved`: the
    /// "host:port" the app was asked about for this connection and allowed.
    pub fn attach(self: &Arc<Interceptor>, destination: SocketAddr, approved: Option<String>) -> std::io::Result<TcpStream> {
        // A pair of connected sockets (std has no socketpair on Windows): a one-off listener.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let near = TcpStream::connect(listener.local_addr()?)?;
        let (far, _) = listener.accept()?;
        let this = self.clone();
        threads::spawn("intercept", move || {
            if let Err(error) = this.serve(far, destination, approved.as_deref()) {
                eprintln!("collabo-core: intercept {destination}: {error:#}");
            }
        })?;
        Ok(near)
    }

    /// Why this host may not be reached, if so: the guest's connection was allowed for the
    /// address, and the name it now claims must be allowed too, since that is where this goes and
    /// whose keys it gets. A host the lists do not name is the app's to allow, under `ask`.
    fn refuses(&self, policy: &Policy, host: &str, destination: SocketAddr, approved: Option<&str>) -> Option<String> {
        if is_loopback_ip(destination.ip()) && policy.allow_loopback {
            return None;
        }
        let reason = policy.refuses_host(host)?;
        let asker = self.asker.as_ref().filter(|_| policy.ask && policy.unlisted(host));
        let Some(asker) = asker else { return Some(format!("blocked by the network policy: {reason}")) };
        let what = format!("{host}:{}", destination.port());
        match approved == Some(what.as_str()) || asker("net", &what) {
            true => None,
            false => Some(format!("blocked by the network policy: the app did not allow \"{what}\"")),
        }
    }

    fn serve(&self, guest: TcpStream, destination: SocketAddr, approved: Option<&str>) -> Result<()> {
        // TLS starts with the client's handshake record (0x16). Anything else, or a protocol
        // where the server speaks first, goes through untouched.
        guest.set_read_timeout(Some(Duration::from_millis(500)))?;
        let mut first = [0u8; 1];
        let tls = matches!(guest.peek(&mut first), Ok(1) if first[0] == 0x16);
        guest.set_read_timeout(Some(IDLE))?;
        if !tls {
            return pass_through(guest, destination, &self.egress);
        }

        let mut guest = rustls::StreamOwned::new(rustls::ServerConnection::new(self.server.clone())?, guest);
        while guest.conn.is_handshaking() {
            guest.conn.complete_io(&mut guest.sock)?;
        }
        let Some(host) = guest.conn.server_name().map(str::to_lowercase) else {
            bail!("a TLS connection without a server name");
        };
        let policy = self.policy.read().unwrap().clone();
        let secrets = policy.secrets_for_host(&host);
        let origin = format!("https://{host}{}", if destination.port() == 443 { String::new() } else { format!(":{}", destination.port()) });

        // The request head, with the secrets in.
        let mut reader = BufReader::new(&mut guest);
        let head = read_head(&mut reader)?;
        let request = match &head {
            None => Err((431, format!("the request's head is larger than {MAX_HEAD} bytes"))),
            Some(head) => check_request(head, &host).and_then(|request| match self.refuses(&policy, &host, destination, approved) {
                Some(reason) => Err((403, reason)),
                None => Ok(request),
            }),
        };
        let Request { request_line, headers, method, target, names_host } = match request {
            Ok(request) => request,
            Err((status, reason)) => {
                if let Some(observer) = &self.observer {
                    let mut said = head.as_deref().unwrap_or("").split("\r\n").next().unwrap_or("").split(' ');
                    let (method, target) = (said.next().unwrap_or(""), said.next().unwrap_or(""));
                    let url = format!("{origin}{}", if target.starts_with('/') { target } else { "/" });
                    observer(Event { method: method.to_string(), url, status: None, error: Some(reason.clone()), secrets: 0, blocked: true });
                }
                drop(reader);
                return answer(&mut guest, status, &reason);
            }
        };
        let url = format!("{origin}{}", if target.starts_with('/') { target } else { "/" });
        let mut out_head = format!("{request_line}\r\n");
        let (mut length, mut chunked) = (None::<u64>, false);
        for line in headers.split("\r\n").filter(|line| !line.is_empty()) {
            let Some((name, value)) = line.split_once(':') else { continue };
            let name_lower = name.trim().to_lowercase();
            match name_lower.as_str() {
                "content-length" => length = value.trim().parse().ok(),
                "transfer-encoding" => chunked = value.to_lowercase().contains("chunked"),
                _ => {}
            }
            // Framing of the connection is ours; a 100-continue wait would stall this one-way
            // relay (clients send the body after a second anyway).
            if ["connection", "keep-alive", "proxy-connection", "expect"].contains(&name_lower.as_str())
                || secrets.iter().any(|secret| secret.header == name_lower)
            {
                continue;
            }
            out_head.push_str(line);
            out_head.push_str("\r\n");
        }
        for secret in &secrets {
            out_head.push_str(&format!("{}: {}\r\n", secret.header, secret.value));
        }
        if !names_host {
            out_head.push_str(&format!("Host: {}\r\n", &origin["https://".len()..]));
        }
        out_head.push_str("Connection: close\r\n\r\n");

        let report = |status: Option<u16>, error: Option<String>| {
            if let Some(observer) = &self.observer {
                observer(Event { method: method.to_string(), url: url.clone(), status, error: error.map(|e| policy.redact_text(&e)), secrets: secrets.len(), blocked: false });
            }
        };

        // To the real host, verified for the name the guest used.
        let upstream = (|| -> Result<_> {
            let mut socket = self.egress.connect(destination, Duration::from_secs(10))?;
            socket.set_read_timeout(Some(IDLE))?;
            let name = ServerName::try_from(host.clone())?;
            let client = if policy.skip_tls_verify { &self.unchecked } else { &self.client };
            let mut upstream = rustls::StreamOwned::new(rustls::ClientConnection::new(client.clone(), name)?, socket);
            upstream.write_all(out_head.as_bytes())?;
            copy_body(&mut reader, &mut upstream, if chunked { Body::Chunked } else { Body::Length(length.unwrap_or(0)) })?;
            upstream.flush()?;
            Ok(upstream)
        })();
        let mut upstream = match upstream {
            Ok(upstream) => upstream,
            Err(error) => {
                report(None, Some(format!("{error:#}")));
                let _ = guest.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return Err(error);
            }
        };

        // The response, as it comes, with our framing of the connection.
        let mut reader = BufReader::new(&mut upstream);
        let (head, status) = loop {
            let head = match read_head(&mut reader) {
                Ok(Some(head)) => head,
                Ok(None) => {
                    report(None, Some(format!("the answer's head is larger than {MAX_HEAD} bytes")));
                    return answer(&mut guest, 502, "the server's answer has too large a head");
                }
                Err(error) => {
                    report(None, Some(format!("{error:#}")));
                    let _ = answer(&mut guest, 502, "the server closed the connection before its answer");
                    return Err(error);
                }
            };
            let status: u16 = head.split("\r\n").next().unwrap_or("").split(' ').nth(1).and_then(|code| code.parse().ok()).unwrap_or(0);
            // An interim answer (103 Early Hints, a 100 all the same): the answer is still to come.
            if !(100..200).contains(&status) || status == 101 {
                break (head, status);
            }
        };
        let (status_line, headers) = head.split_once("\r\n").unwrap_or((head.as_str(), ""));
        let mut out_head = format!("{status_line}\r\n");
        let (mut length, mut chunked) = (None::<u64>, false);
        for line in headers.split("\r\n").filter(|line| !line.is_empty()) {
            let Some((name, value)) = line.split_once(':') else { continue };
            match name.trim().to_lowercase().as_str() {
                "content-length" => length = value.trim().parse().ok(),
                "transfer-encoding" => chunked = value.to_lowercase().contains("chunked"),
                "connection" | "keep-alive" => continue,
                _ => {}
            }
            out_head.push_str(line);
            out_head.push_str("\r\n");
        }
        out_head.push_str("Connection: close\r\n\r\n");
        guest.write_all(out_head.as_bytes())?;
        let body = if method == "HEAD" || status == 204 || status == 304 || status == 101 {
            Body::Length(0)
        } else if chunked {
            Body::Chunked
        } else {
            length.map(Body::Length).unwrap_or(Body::UntilEnd)
        };
        let copied = copy_body(&mut reader, &mut guest, body);
        report(Some(status), copied.as_ref().err().map(|error| format!("{error:#}")));
        guest.flush()?;
        guest.conn.send_close_notify();
        let _ = guest.flush();
        copied
    }
}

/// Takes any certificate (skip_tls_verify); the handshake's signatures are still checked with
/// the key it holds.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The guest's own trust for the real hosts: Mozilla's roots, or COLLABO_CORE_CA_FILE instead
/// (as for the request API).
fn root_store() -> Result<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    match std::env::var_os("COLLABO_CORE_CA_FILE") {
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(path) => {
            use rustls::pki_types::pem::PemObject;
            for certificate in CertificateDer::pem_file_iter(&path).with_context(|| format!("reading {}", path.to_string_lossy()))? {
                store.add(certificate?)?;
            }
        }
    }
    Ok(store)
}

fn pass_through(guest: TcpStream, destination: SocketAddr, egress: &Egress) -> Result<()> {
    let host = egress.connect(destination, Duration::from_secs(10))?;
    let (mut guest_in, mut host_out) = (guest.try_clone()?, host.try_clone()?);
    let upward = std::thread::Builder::new().name("intercept-up".into()).spawn(move || {
        let _ = std::io::copy(&mut guest_in, &mut host_out);
        let _ = host_out.shutdown(std::net::Shutdown::Write);
    })?;
    let (mut host_in, mut guest_out) = (host, guest);
    let _ = std::io::copy(&mut host_in, &mut guest_out);
    let _ = guest_out.shutdown(std::net::Shutdown::Write);
    let _ = upward.join();
    Ok(())
}

/// A message's head, its last empty line left out; None when it is larger than `MAX_HEAD`.
fn read_head(reader: &mut impl BufRead) -> Result<Option<String>> {
    let mut head = Vec::new();
    loop {
        let before = head.len();
        reader.by_ref().take((MAX_HEAD - before) as u64).read_until(b'\n', &mut head)?;
        if head.ends_with(b"\r\n\r\n") || head == b"\r\n" {
            break;
        }
        if head.len() == MAX_HEAD {
            return Ok(None);
        }
        if head.len() == before {
            bail!("the connection closed before the head ended");
        }
    }
    Ok(Some(String::from_utf8_lossy(&head[..head.len() - 2]).into_owned()))
}

/// A line of a chunked body's framing, its line break included.
fn read_line(reader: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    reader.by_ref().take(MAX_LINE as u64).read_until(b'\n', &mut line)?;
    if line.len() == MAX_LINE {
        bail!("a line of the body's framing is larger than {MAX_LINE} bytes");
    }
    Ok(line)
}

/// A request's head, taken apart.
#[derive(Debug)]
struct Request<'a> {
    request_line: &'a str,
    headers: &'a str,
    method: &'a str,
    target: &'a str,
    /// It has a Host header (`host`, as `check_request` has seen).
    names_host: bool,
}

/// The request in `head`, when it is one for `host` and every server reads it as this module
/// does; or the status and reason it is refused with.
fn check_request<'a>(head: &'a str, host: &str) -> std::result::Result<Request<'a>, (u16, String)> {
    let malformed = |what: &str| (400, format!("a malformed request: {what}"));
    let (request_line, headers) = head.split_once("\r\n").ok_or_else(|| malformed("no request line"))?;
    let lines = || headers.split("\r\n").filter(|line| !line.is_empty());
    if std::iter::once(request_line).chain(lines()).any(|line| line.contains(['\r', '\n', '\0'])) {
        return Err(malformed("a stray line break"));
    }
    if lines().any(|line| line.starts_with([' ', '\t'])) {
        return Err(malformed("a folded header"));
    }
    let parts: Vec<&str> = request_line.split(' ').collect();
    let (method, target) = match parts[..] {
        [method, target, version] if !method.is_empty() && !target.is_empty() && version.starts_with("HTTP/") && !request_line.contains('\t') => (method, target),
        _ => return Err(malformed("its request line")),
    };
    let same = |authority: &str| {
        let authority = authority.trim();
        let name = match authority.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
            _ => authority,
        };
        let plain = |name: &str| name.strip_suffix('.').unwrap_or(name).to_lowercase();
        plain(name) == plain(host)
    };
    let another = |named: &str| (421, format!("the request is for \"{named}\", its TLS connection for \"{host}\", whose keys would go with it"));
    if !target.starts_with('/') && target != "*" {
        let authority = target.split_once("://").map_or(target, |(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""));
        if !same(authority) {
            return Err(another(authority));
        }
    }
    let mut names_host = false;
    for (name, value) in lines().filter_map(|line| line.split_once(':')) {
        if name.trim().eq_ignore_ascii_case("host") {
            if !same(value) {
                return Err(another(value.trim()));
            }
            names_host = true;
        }
    }
    Ok(Request { request_line, headers, method, target, names_host })
}

/// This module's own answer to the guest's request, and the end of the connection.
fn answer(guest: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>, status: u16, reason: &str) -> Result<()> {
    let title = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        _ => "Bad Gateway",
    };
    let body = format!("collaboCore: {reason}\n");
    let head = format!("HTTP/1.1 {status} {title}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    guest.write_all((head + &body).as_bytes())?; // (at once: write! makes a TLS record of each piece)
    guest.conn.send_close_notify();
    guest.flush()?;
    // What the guest is still sending is read for a moment: a socket closed with something
    // unread is reset, and the answer lost with it.
    let _ = guest.sock.shutdown(std::net::Shutdown::Write);
    guest.sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    let _ = std::io::copy(&mut (&guest.sock).take(4 << 20), &mut std::io::sink());
    Ok(())
}

enum Body {
    Length(u64),
    Chunked,
    UntilEnd,
}

/// Copies one message body as its framing says, framing included.
fn copy_body(from: &mut impl BufRead, to: &mut impl Write, body: Body) -> Result<()> {
    match body {
        Body::Length(length) => {
            let copied = std::io::copy(&mut from.take(length), to)?;
            if copied != length {
                bail!("the body ended after {copied} of {length} bytes");
            }
        }
        Body::UntilEnd => {
            // A server that ends the body by closing may skip TLS close_notify; what arrived is
            // the body either way.
            let mut buffer = [0u8; 16 * 1024];
            loop {
                match from.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => to.write_all(&buffer[..read])?,
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Body::Chunked => loop {
            let line = read_line(from)?;
            to.write_all(&line)?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|text| u64::from_str_radix(text.trim().split(';').next().unwrap_or(""), 16).ok())
                .context("a malformed chunk size")?;
            if size == 0 {
                // Trailers, then the empty line.
                loop {
                    let trailer = read_line(from)?;
                    to.write_all(&trailer)?;
                    if trailer == b"\r\n" || trailer.is_empty() {
                        return Ok(());
                    }
                }
            }
            std::io::copy(&mut from.take(size + 2), to)?;
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_for_the_host_its_tls_names() {
        let check = |head: &str| check_request(head, "api.example.com").map(|request| (request.method.to_string(), request.target.to_string(), request.names_host)).map_err(|(status, _)| status);
        let host = |value: &str| check(&format!("GET /a?b HTTP/1.1\r\nAccept: */*\r\nHost: {value}\r\n"));
        for same in ["api.example.com", "API.example.com", "api.example.com:8443", "api.example.com.", " api.example.com "] {
            assert_eq!(host(same), Ok(("GET".into(), "/a?b".into(), true)), "{same}");
        }
        for other in ["evil.example", "", "example.com", "api.example.com.evil.example", "api.example.com@evil.example", "evil.example:443", "api.example.com, evil.example"] {
            assert_eq!(host(other), Err(421), "{other}");
        }
        assert_eq!(check("GET / HTTP/1.0\r\n"), Ok(("GET".into(), "/".into(), false)));
        assert_eq!(check("GET https://api.example.com/x HTTP/1.1\r\nHost: api.example.com\r\n").unwrap().1, "https://api.example.com/x");
        assert_eq!(check("GET https://evil.example/x HTTP/1.1\r\nHost: api.example.com\r\n"), Err(421));
        assert_eq!(check("CONNECT evil.example:443 HTTP/1.1\r\nHost: api.example.com\r\n"), Err(421));
        assert_eq!(check("GET / HTTP/1.1\r\nHost: api.example.com\r\nhost : evil.example\r\n"), Err(421));
        // Read in another way elsewhere: a header of its own after a lone \n, a second request.
        for head in [
            "GET / HTTP/1.1\r\nHost: api.example.com\r\nX: a\nHost: evil.example\r\n",
            "GET / HTTP/1.1\r\nX: a\n\nGET / HTTP/1.1\nHost: evil.example\r\n",
            "GET / HTTP/1.1\r\nHost: api.example.com\r\n evil: x\r\n",
            "GET\thttps://evil.example/\tHTTP/1.1\r\nHost: api.example.com\r\n",
            "GET  / HTTP/1.1\r\n",
            "GET /\r\n",
        ] {
            assert_eq!(check(head), Err(400), "{head:?}");
        }
    }

    #[test]
    fn heads_and_lines_are_bounded() {
        assert_eq!(read_head(&mut "GET / HTTP/1.1\r\na: b\r\n\r\nbody".as_bytes()).unwrap().unwrap(), "GET / HTTP/1.1\r\na: b\r\n");
        let mut endless = BufReader::new(std::io::repeat(b'a'));
        assert!(read_head(&mut endless).unwrap().is_none());
        assert!(read_line(&mut endless).is_err());
        assert!(read_head(&mut "GET / HT".as_bytes()).is_err());
        let mut out = Vec::new();
        copy_body(&mut "3\r\nabc\r\n0\r\n\r\nmore".as_bytes(), &mut out, Body::Chunked).unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
    }
}
