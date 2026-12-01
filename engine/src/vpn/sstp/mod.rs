//! SSTP (MS-SSTP), the client's side as Windows and sstp-client 1.0 speak it, with ppp.rs for
//! the PPP it carries:
//!
//!   transport   TCP to the server (443), through an HTTP proxy's CONNECT when the profile names
//!               one; TLS (rustls) with the server's name, its certificate checked with the
//!               profile's CA (the very certificate given as one is taken too) or the public
//!               roots (COLLABO_CORE_CA_FILE's instead, when set), or not at all
//!               (ignore-cert-warn, sstpc --cert-warn)
//!   HTTP        SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ with a
//!               Content-Length of 2^64-1 and an SSTPCORRELATIONID; the answer must be 200
//!   SSTP        Call Connect Request (PPP), the server's Call Connect Ack with its crypto binding
//!               request (a nonce; the hash: SHA-256 when offered, else SHA-1); PPP in data
//!               packets; once PPP has authenticated, Call Connected with the crypto binding: the
//!               nonce, the hash of the server's certificate and the compound MAC (an HMAC of the
//!               message, keyed by the CMK the HLAK gives: sstp-cmac.c); an echo request after
//!               60 s of silence, the call aborted 60 s after that; Call Disconnect and its Ack,
//!               Call Abort
//!   reconnects  as OpenVPN's: 5 s, doubling to 5 min, the servers in turn; a refused password
//!               stops
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::{digest, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

pub mod config;

use self::config::{Config, Proxy};
use super::ppp::{self, Ppp};
use super::{Link, Settings, Status, Tunnel};

const VERSION: u8 = 0x10;
const MSG_CALL_CONNECT_REQUEST: u16 = 1;
const MSG_CALL_CONNECT_ACK: u16 = 2;
const MSG_CALL_CONNECT_NAK: u16 = 3;
const MSG_CALL_CONNECTED: u16 = 4;
const MSG_CALL_ABORT: u16 = 5;
const MSG_CALL_DISCONNECT: u16 = 6;
const MSG_CALL_DISCONNECT_ACK: u16 = 7;
const MSG_ECHO_REQUEST: u16 = 8;
const MSG_ECHO_RESPONSE: u16 = 9;

const ATTR_ENCAPSULATED_PROTOCOL: u8 = 1;
const ATTR_STATUS_INFO: u8 = 2;
const ATTR_CRYPTO_BINDING: u8 = 3;
const ATTR_CRYPTO_BINDING_REQUEST: u8 = 4;
const PROTOCOL_PPP: u16 = 1;
const HASH_SHA1: u8 = 1;
const HASH_SHA256: u8 = 2;

const PATH: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
/// MS-SSTP's timers: the Call Connect Ack waited for (negotiation), silence before an echo
/// request and after it (hello).
const NEGOTIATION: Duration = Duration::from_secs(60);
const HELLO: Duration = Duration::from_secs(60);
const CONNECT: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(50);

/// The TLS connection, shared by the session (which reads) and the netstack (which sends).
struct Connection {
    tls: rustls::ClientConnection,
    socket: TcpStream,
}

impl Connection {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.tls.writer().write_all(bytes)?;
        self.flush()
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.socket)?;
        }
        Ok(())
    }
}

struct Shared {
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    /// The session's connection, and whether PPP carries IP on it.
    connection: Mutex<Option<Arc<Mutex<Connection>>>>,
    up: AtomicBool,
    stopped: AtomicBool,
}

pub struct Client {
    shared: Arc<Shared>,
}

impl Client {
    pub fn start(config: Config, settings: &Settings, link: Arc<Link>, deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> anyhow::Result<Arc<Client>> {
        let label = settings.label();
        for warning in &config.warnings {
            eprintln!("collabo-core: {label}: {warning}");
        }
        let tls = tls_config(&config).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
        let shared = Arc::new(Shared { link, deliver, connection: Mutex::new(None), up: AtomicBool::new(false), stopped: AtomicBool::new(false) });
        let runner = shared.clone();
        std::thread::Builder::new().name("sstp".into()).spawn(move || run(runner, config, tls))?;
        Ok(Arc::new(Client { shared }))
    }
}

impl Tunnel for Client {
    fn send(&self, packet: Vec<u8>) {
        if !self.shared.up.load(Ordering::Relaxed) {
            return;
        }
        let connection = self.shared.connection.lock().unwrap().clone();
        if let Some(connection) = connection {
            let _ = connection.lock().unwrap().write(&data_packet(&ppp::frame(ppp::IP, &packet)));
        }
    }

    fn stop(&self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        let connection = self.shared.connection.lock().unwrap().clone();
        if let Some(connection) = connection {
            // pppd's LCP Terminate-Request, then the call's end (sstpc's Call Disconnect).
            let mut connection = connection.lock().unwrap();
            if self.shared.up.load(Ordering::Relaxed) {
                let _ = connection.write(&data_packet(&ppp::frame(ppp::LCP, &[5, 0xfe, 0, 16, b'U', b's', b'e', b'r', b' ', b'r', b'e', b'q', b'u', b'e', b's', b't'])));
            }
            let _ = connection.write(&control_packet(MSG_CALL_DISCONNECT, &[]));
        }
    }
}

// ---- TLS -------------------------------------------------------------------------------------

/// The profile's CA (or the public roots), and the very certificate given as a CA accepted
/// too (a server's own self-signed one, as sstpc's --ca-cert takes it); or anything at all
/// (ignore-cert-warn, sstpc --cert-warn).
#[derive(Debug)]
struct Verifier {
    inner: Option<Arc<WebPkiServerVerifier>>,
    pinned: Vec<Vec<u8>>,
    any: bool,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        if self.any {
            return Ok(ServerCertVerified::assertion());
        }
        let checked = match &self.inner {
            Some(inner) => inner.verify_server_cert(end_entity, intermediates, name, ocsp, now),
            None => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)),
        };
        match checked {
            Err(_) if self.pinned.iter().any(|c| c[..] == end_entity[..]) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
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

fn tls_config(config: &Config) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    if config.ca.is_empty() {
        roots.extend(super::public_roots());
    } else {
        for certificate in &config.ca {
            let _ = roots.add(CertificateDer::from(certificate.clone()));
        }
    }
    let inner = match roots.is_empty() || !config.verify {
        true => None,
        false => Some(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|e| format!("ca-cert: {e}"))?),
    };
    let verifier = Arc::new(Verifier { inner, pinned: config.ca.clone(), any: !config.verify, provider: provider.clone() });
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(tls))
}

// ---- packets ---------------------------------------------------------------------------------

fn data_packet(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![VERSION, 0];
    out.extend_from_slice(&((4 + payload.len()) as u16 & 0x0fff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A control packet: its message type and attributes (id, value).
fn control_packet(message: u16, attributes: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut body = message.to_be_bytes().to_vec();
    body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
    for (id, value) in attributes {
        body.extend_from_slice(&[0, *id]);
        body.extend_from_slice(&((4 + value.len()) as u16 & 0x0fff).to_be_bytes());
        body.extend_from_slice(value);
    }
    let mut out = vec![VERSION, 1];
    out.extend_from_slice(&((4 + body.len()) as u16 & 0x0fff).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

enum Packet {
    Data(Vec<u8>),
    Control(u16, Vec<(u8, Vec<u8>)>),
}

/// The next whole packet in `buffer`, taken out of it.
fn take_packet(buffer: &mut Vec<u8>) -> Result<Option<Packet>, String> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    if buffer[0] != VERSION {
        return Err(format!("an SSTP packet of version {:#x}", buffer[0]));
    }
    let length = (u16::from_be_bytes([buffer[2], buffer[3]]) & 0x0fff) as usize;
    if length < 4 {
        return Err("an SSTP packet shorter than its header".into());
    }
    if buffer.len() < length {
        return Ok(None);
    }
    let packet: Vec<u8> = buffer.drain(..length).collect();
    if packet[1] & 1 == 0 {
        return Ok(Some(Packet::Data(packet[4..].to_vec())));
    }
    if packet.len() < 8 {
        return Err("a truncated SSTP control packet".into());
    }
    let message = u16::from_be_bytes([packet[4], packet[5]]);
    let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut attributes = Vec::new();
    let mut rest = &packet[8..];
    for _ in 0..count {
        if rest.len() < 4 {
            return Err("a truncated SSTP attribute".into());
        }
        let length = (u16::from_be_bytes([rest[2], rest[3]]) & 0x0fff) as usize;
        if length < 4 || length > rest.len() {
            return Err("an SSTP attribute of a wrong length".into());
        }
        attributes.push((rest[1], rest[4..length].to_vec()));
        rest = &rest[length..];
    }
    Ok(Some(Packet::Control(message, attributes)))
}

/// The status a Call Connect NAK or Call Abort gives: "attribute N: status S".
fn status_text(attributes: &[(u8, Vec<u8>)]) -> String {
    let statuses: Vec<String> = attributes
        .iter()
        .filter(|(id, value)| *id == ATTR_STATUS_INFO && value.len() >= 8)
        .map(|(_, value)| {
            let status = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            let what = match status {
                1 => "duplicate attribute",
                2 => "unrecognized attribute",
                3 => "invalid attribute length",
                4 => "attribute value not supported",
                5 => "unacceptable frame received",
                6 => "retry count exceeded",
                7 => "invalid frame received",
                8 => "negotiation timeout",
                9 => "attribute not supported in this message",
                10 => "required attribute missing",
                11 => "status info not supported",
                _ => "",
            };
            if what.is_empty() { format!("status {status}") } else { format!("{what} (attribute {})", value[3]) }
        })
        .collect();
    if statuses.is_empty() {
        "no reason given".into()
    } else {
        statuses.join(", ")
    }
}

/// Call Connected with its crypto binding: the nonce, the server certificate's hash and the
/// compound MAC (MS-SSTP 3.2.5.2: the CMK is HMAC(HLAK, "SSTP inner method derived CMK" |
/// length (16 bits, little-endian) | 1); the MAC is HMAC(CMK, the message with the MAC zeroed)).
pub fn call_connected(hash: u8, nonce: &[u8; 32], certificate: &[u8], hlak: &[u8; 32]) -> Vec<u8> {
    let (digest_algorithm, size): (&digest::Algorithm, usize) = if hash == HASH_SHA256 { (&digest::SHA256, 32) } else { (&digest::SHA1_FOR_LEGACY_USE_ONLY, 20) };
    let mut value = vec![0, 0, 0, hash];
    value.extend_from_slice(nonce);
    let mut certificate_hash = digest::digest(digest_algorithm, certificate).as_ref().to_vec();
    certificate_hash.resize(32, 0);
    value.extend_from_slice(&certificate_hash);
    value.extend_from_slice(&[0; 32]);
    let mut packet = control_packet(MSG_CALL_CONNECTED, &[(ATTR_CRYPTO_BINDING, value)]);
    let mac = compound_mac(hash, hlak, &packet);
    packet[80..80 + size].copy_from_slice(&mac[..size]);
    packet
}

fn compound_mac(hash: u8, hlak: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let (algorithm, size) = if hash == HASH_SHA256 { (hmac::HMAC_SHA256, 32u16) } else { (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20u16) };
    let mut seed = b"SSTP inner method derived CMK".to_vec();
    seed.extend_from_slice(&size.to_le_bytes());
    seed.push(1);
    let cmk = hmac::sign(&hmac::Key::new(algorithm, hlak), &seed);
    hmac::sign(&hmac::Key::new(algorithm, cmk.as_ref()), message).as_ref().to_vec()
}

// ---- the session -------------------------------------------------------------------------------

enum Ended {
    Retry(String),
    Stop(String),
    Stopped,
}

fn run(shared: Arc<Shared>, config: Config, tls: Arc<rustls::ClientConfig>) {
    let first_backoff = Duration::from_secs(5);
    let mut backoff = first_backoff;
    loop {
        for (host, port) in &config.servers {
            if shared.stopped.load(Ordering::Relaxed) {
                return;
            }
            let started = Instant::now();
            let ended = Session::run(&shared, &config, &tls, host, *port);
            shared.up.store(false, Ordering::Relaxed);
            *shared.connection.lock().unwrap() = None;
            match ended {
                Ended::Stopped => return,
                Ended::Stop(reason) => {
                    shared.link.set(Status::Down, reason);
                    return;
                }
                Ended::Retry(reason) => {
                    if shared.stopped.load(Ordering::Relaxed) {
                        return;
                    }
                    shared.link.set(Status::Down, format!("{reason}; connecting again"));
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = first_backoff;
                    }
                }
            }
            let until = Instant::now() + backoff;
            while Instant::now() < until {
                if shared.stopped.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(300));
    }
}

/// Where the call is.
enum Call {
    /// Call Connect Request sent, at.
    Requested(Instant),
    /// The server's Ack: its crypto binding request (hash bitmask, nonce); PPP under way.
    Acked { hash: u8, nonce: [u8; 32] },
    /// Call Connected sent.
    Connected,
}

struct Session<'a> {
    shared: &'a Shared,
    config: &'a Config,
    name: String,
    reader: TcpStream,
    connection: Arc<Mutex<Connection>>,
    plain: Vec<u8>,
}

/// The TLS name of the server (its host, as an IP address or a DNS name).
fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(host.to_string()).map_err(|_| format!("{host}: not a name TLS can check")),
    }
}

/// Reads up to the end of an HTTP head; the head and what came after it.
fn read_head(stream: &mut TcpStream, deadline: Instant) -> Result<(String, Vec<u8>), String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buffer[end + 4..].to_vec();
            return Ok((String::from_utf8_lossy(&buffer[..end]).into_owned(), rest));
        }
        if Instant::now() > deadline || buffer.len() > 65536 {
            return Err("no HTTP answer".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("the connection closed".into()),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    super::base64_encode(bytes)
}

/// An HTTP proxy's tunnel to the server.
fn through_proxy(stream: &mut TcpStream, proxy: &Proxy, host: &str, port: u16) -> Result<(), String> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(user) = &proxy.user {
        let credentials = format!("{user}:{}", proxy.password.as_deref().unwrap_or(""));
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64(credentials.as_bytes())));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let (head, _) = read_head(stream, Instant::now() + HELLO)?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("the proxy {}:{} answered: {status}", proxy.host, proxy.port));
    }
    Ok(())
}

impl<'a> Session<'a> {
    fn run(shared: &'a Shared, config: &'a Config, tls: &Arc<rustls::ClientConfig>, host: &str, port: u16) -> Ended {
        let name = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        shared.link.set(Status::Connecting, format!("connecting to {name}"));
        let (connect_host, connect_port) = match &config.proxy {
            Some(proxy) => (proxy.host.as_str(), proxy.port),
            None => (host, port),
        };
        let addresses: Vec<SocketAddr> = match (connect_host, connect_port).to_socket_addrs() {
            Ok(addresses) => addresses.collect(),
            Err(error) => return Ended::Retry(format!("cannot resolve {connect_host}: {error}")),
        };
        let mut stream = None;
        let mut last_error = format!("{connect_host} has no address");
        for address in &addresses {
            match TcpStream::connect_timeout(address, CONNECT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(error) => last_error = format!("{address}: {error}"),
            }
        }
        let Some(mut stream) = stream else { return Ended::Retry(format!("{name}: {last_error}")) };
        let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(TICK));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        if let Some(proxy) = &config.proxy {
            if let Err(error) = through_proxy(&mut stream, proxy, host, port) {
                return Ended::Retry(format!("{name}: {error}"));
            }
        }
        let server = match server_name(host) {
            Ok(server) => server,
            Err(error) => return Ended::Stop(error),
        };
        let writer = match stream.try_clone() {
            Ok(writer) => writer,
            Err(error) => return Ended::Retry(format!("{name}: {error}")),
        };
        let tls = match rustls::ClientConnection::new(tls.clone(), server) {
            Ok(tls) => tls,
            Err(error) => return Ended::Stop(format!("TLS: {error}")),
        };
        let connection = Arc::new(Mutex::new(Connection { tls, socket: writer }));
        let name = if config.proxy.is_some() { format!("{name} (through the proxy)") } else if host.parse::<IpAddr>().is_ok() { name } else { format!("{name} ({peer})") };
        let mut session = Session { shared, config, name, reader: stream, connection, plain: Vec::new() };
        match session.serve(host) {
            Ok(ended) | Err(ended) => ended,
        }
    }

    /// Reads what the server sent (at most one TICK's wait) into `plain`; false: nothing came.
    fn pump(&mut self) -> Result<bool, Ended> {
        let mut buffer = [0u8; 16384];
        let n = match self.reader.read(&mut buffer) {
            Ok(0) => return Err(Ended::Retry(format!("{} closed the connection", self.name))),
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => return Ok(false),
            Err(e) => return Err(Ended::Retry(format!("{}: {e}", self.name))),
        };
        let mut connection = self.connection.lock().unwrap();
        let mut input = &buffer[..n];
        while !input.is_empty() {
            if let Err(e) = connection.tls.read_tls(&mut input) {
                return Err(Ended::Retry(format!("{}: TLS: {e}", self.name)));
            }
            if let Err(error) = connection.tls.process_new_packets() {
                let _ = connection.flush();
                let reason = format!("TLS with {}: {error}", self.name);
                return Err(Ended::Retry(reason));
            }
        }
        let mut chunk = [0u8; 16384];
        loop {
            match connection.tls.reader().read(&mut chunk) {
                Ok(0) => {
                    if self.plain.is_empty() {
                        return Err(Ended::Retry(format!("{} ended TLS", self.name)));
                    }
                    break;
                }
                Ok(n) => self.plain.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(Ended::Retry(format!("{}: TLS: {e}", self.name))),
            }
        }
        connection.flush().map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))?;
        Ok(true)
    }

    fn write(&self, bytes: &[u8]) -> Result<(), Ended> {
        self.connection.lock().unwrap().write(bytes).map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))
    }

    fn stopped(&self) -> Result<(), Ended> {
        if self.shared.stopped.load(Ordering::Relaxed) {
            Err(Ended::Stopped)
        } else {
            Ok(())
        }
    }

    fn serve(&mut self, host: &str) -> Result<Ended, Ended> {
        // TLS.
        self.shared.link.set(Status::Connecting, format!("TLS with {}", self.name));
        self.connection.lock().unwrap().flush().map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))?;
        let deadline = Instant::now() + HANDSHAKE;
        while self.connection.lock().unwrap().tls.is_handshaking() {
            self.stopped()?;
            if Instant::now() > deadline {
                return Err(Ended::Retry(format!("TLS with {}: no answer", self.name)));
            }
            self.pump()?;
        }
        let certificate = self.connection.lock().unwrap().tls.peer_certificates().and_then(|c| c.first().map(|c| c.to_vec())).unwrap_or_default();
        *self.shared.connection.lock().unwrap() = Some(self.connection.clone());

        // HTTP.
        let correlation: [u8; 16] = rand::random();
        let hex: String = correlation.iter().map(|b| format!("{b:02X}")).collect();
        let guid = format!("{{{}-{}-{}-{}-{}}}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
        let host_header = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        let request = format!("SSTP_DUPLEX_POST {PATH} HTTP/1.1\r\nHost: {host_header}\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: {guid}\r\n\r\n");
        self.write(request.as_bytes())?;
        let deadline = Instant::now() + HELLO;
        let head = loop {
            self.stopped()?;
            if let Some(end) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&self.plain[..end]).into_owned();
                self.plain.drain(..end + 4);
                break head;
            }
            if Instant::now() > deadline || self.plain.len() > 65536 {
                return Err(Ended::Retry(format!("{}: no answer to SSTP_DUPLEX_POST", self.name)));
            }
            self.pump()?;
        };
        let status = head.lines().next().unwrap_or("").to_string();
        if status.split_whitespace().nth(1) != Some("200") {
            return Err(Ended::Retry(format!("{} is not an SSTP server here: it answered {status}", self.name)));
        }

        // SSTP.
        self.write(&control_packet(MSG_CALL_CONNECT_REQUEST, &[(ATTR_ENCAPSULATED_PROTOCOL, PROTOCOL_PPP.to_be_bytes().to_vec())]))?;
        let mut call = Call::Requested(Instant::now());
        let mut ppp: Option<Ppp> = None;
        let mut last_received = Instant::now();
        let mut echo_sent: Option<Instant> = None;
        self.shared.link.set(Status::Connecting, format!("SSTP with {}", self.name));
        loop {
            self.stopped()?;
            if self.pump()? {
                last_received = Instant::now();
                echo_sent = None;
            }
            let now = Instant::now();
            while let Some(packet) = take_packet(&mut self.plain).map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))? {
                match packet {
                    Packet::Data(frame) => {
                        if let Some(ppp) = ppp.as_mut() {
                            ppp.input(&frame, now);
                        }
                    }
                    Packet::Control(message, attributes) => match message {
                        MSG_CALL_CONNECT_ACK => {
                            if !matches!(call, Call::Requested(_)) {
                                continue;
                            }
                            let request = attributes.iter().find(|(id, value)| *id == ATTR_CRYPTO_BINDING_REQUEST && value.len() >= 36);
                            let Some((_, value)) = request else {
                                return Err(Ended::Retry(format!("{}: a Call Connect Ack without its crypto binding request", self.name)));
                            };
                            let hash = if value[3] & HASH_SHA256 != 0 { HASH_SHA256 } else { HASH_SHA1 };
                            call = Call::Acked { hash, nonce: value[4..36].try_into().unwrap() };
                            let mut link = Ppp::new(self.config.ppp.clone());
                            link.start(now);
                            ppp = Some(link);
                            self.shared.link.set(Status::Connecting, format!("PPP with {}", self.name));
                        }
                        MSG_CALL_CONNECT_NAK => {
                            let _ = self.write(&control_packet(MSG_CALL_DISCONNECT, &[]));
                            return Err(Ended::Retry(format!("{} refused the call ({})", self.name, status_text(&attributes))));
                        }
                        MSG_ECHO_REQUEST => self.write(&control_packet(MSG_ECHO_RESPONSE, &[]))?,
                        MSG_ECHO_RESPONSE => {}
                        MSG_CALL_DISCONNECT => {
                            let _ = self.write(&control_packet(MSG_CALL_DISCONNECT_ACK, &[]));
                            return Err(Ended::Retry(format!("{} ended the call", self.name)));
                        }
                        MSG_CALL_DISCONNECT_ACK => return Err(Ended::Retry(format!("{} ended the call", self.name))),
                        MSG_CALL_ABORT => return Err(Ended::Retry(format!("{} aborted the call ({})", self.name, status_text(&attributes)))),
                        _ => {}
                    },
                }
            }
            match call {
                Call::Requested(at) if now.duration_since(at) > NEGOTIATION => {
                    return Err(Ended::Retry(format!("{}: no Call Connect Ack in {} s", self.name, NEGOTIATION.as_secs())));
                }
                _ => {}
            }
            // Silence: an echo request, then the end.
            match echo_sent {
                None if now.duration_since(last_received) >= HELLO => {
                    self.write(&control_packet(MSG_ECHO_REQUEST, &[]))?;
                    echo_sent = Some(now);
                }
                Some(at) if now.duration_since(at) >= HELLO => {
                    let _ = self.write(&control_packet(MSG_CALL_ABORT, &[]));
                    return Err(Ended::Retry(format!("{} did not answer for {} s", self.name, (HELLO * 2).as_secs())));
                }
                _ => {}
            }
            let Some(link) = ppp.as_mut() else { continue };
            link.tick(now);
            for frame in link.output() {
                self.write(&data_packet(&frame))?;
            }
            for event in link.events() {
                match event {
                    ppp::Event::Authenticated { method, hlak } => {
                        if let Call::Acked { hash, nonce } = call {
                            self.write(&call_connected(hash, &nonce, &certificate, &hlak))?;
                            call = Call::Connected;
                        }
                        let how = if method.is_empty() { String::new() } else { format!(", authenticated ({method})") };
                        self.shared.link.set(Status::Connecting, format!("IPCP with {}{how}", self.name));
                    }
                    ppp::Event::Up(mut addressing) => {
                        self.config.network.apply(&mut addressing);
                        let address = addressing.addresses.first().map(|a| a.address.to_string()).unwrap_or_default();
                        self.shared.link.configure(addressing);
                        self.shared.up.store(true, Ordering::Relaxed);
                        self.shared.link.set(Status::Up, format!("connected to {}, address {address}", self.name));
                    }
                    ppp::Event::Ip(packet) => (self.shared.deliver)(packet),
                    ppp::Event::Down { reason, fatal } => {
                        self.shared.up.store(false, Ordering::Relaxed);
                        for frame in link.output() {
                            let _ = self.write(&data_packet(&frame));
                        }
                        let _ = self.write(&control_packet(MSG_CALL_DISCONNECT, &[]));
                        let reason = format!("{}: {reason}", self.name);
                        return Err(if fatal { Ended::Stop(reason) } else { Ended::Retry(reason) });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// sstp-client's sstp-cmac.c vectors: the message with the MAC zeroed, the keys, the MAC.
    #[test]
    fn compound_mac_vectors() {
        let mut message = hex("10 01 00 70 00 04 00 01 00 03 00 68 00 00 00 01 0F 1A 2D 58 D4 A3 E3 00 0F AD 3C E4 90 6E 07 B7 07 AA 9E 44 1C CE AC 5C BD 7B 2C C1 C9 D8 6C DF 58 26 B6 29 BD A5 9B 8E 6F D8 DC D2 62 2F D3 4C 53 48 05 A5");
        message.resize(112, 0);
        let mut hlak = [0u8; 32];
        hlak[..16].copy_from_slice(&hex("4B 31 28 F4 39 25 D9 00 6E EF B1 C4 E8 65 15 A1"));
        hlak[16..].copy_from_slice(&hex("D8 8E 56 BA B3 CA 2B DF 03 73 B7 F5 A8 A1 3B 19"));
        assert_eq!(compound_mac(HASH_SHA1, &hlak, &message), hex("69 91 5D D5 83 D8 06 2F EF 16 F6 1D B2 F0 32 90 EC 27 CB 6C"));

        let mut message = hex("10 01 00 70 00 04 00 01 00 03 00 68 00 00 00 02 41 2B 48 9A EB D7 EC C7 D0 89 66 F2 6B E7 CD 72 B2 31 A0 E9 21 0D 7C 91 B3 08 86 2B 03 44 C4 35 79 93 EF 31 4C 49 3D AC E9 F0 2D 60 E7 E6 1C 84 B6 69 0A AF E9 D7 AE EA 92 CB BE 8A D5 99 42 2D");
        message.resize(112, 0);
        hlak[..16].copy_from_slice(&hex("2A 1B B4 0D 55 AB 0F 5E F3 2F 06 F2 B3 CC 73 C4"));
        hlak[16..].copy_from_slice(&hex("8F D3 FA C4 1D 7A 13 15 A1 92 28 D9 02 4C A1 64"));
        assert_eq!(compound_mac(HASH_SHA256, &hlak, &message), hex("52 A6 8E FD 8C FF BF 52 77 0B 8F 0F E8 EC 73 71 65 83 AF 6D 61 1E B6 D1 79 B3 B2 08 40 98 54 49"));

        // EAP-TLS: the HLAK is the MSK's first 32 bytes (pppd's send key as the client).
        let mut message = hex(
            "10 01 00 70 00 04 00 01 00 03 00 68 00 00 00 02 38 8a 1e cb f3 02 ba 02 f9 f3 72 ce 37 48 8e c3 6b 71 a2 8b 5e 1b 19 fb e4 4d 54 65 a6 31 c4 63
             7f f1 50 17 6f a8 e3 8a 1f 40 2d 11 ff 89 ff 11 b6 65 05 ad 7f 9a e8 12 05 27 7b a4 a6 b9 ef 9d",
        );
        message.resize(112, 0);
        hlak.copy_from_slice(&hex("bb 2c 17 ed ba a6 43 b3 d5 11 eb 98 48 79 2b 7c ab 5f 5d 70 9f e9 bd f8 9b 5d ea f5 a8 c1 7d b7"));
        assert_eq!(compound_mac(HASH_SHA256, &hlak, &message), hex("fe 64 73 c7 d1 83 91 4e 48 3f ea 1b 12 a6 e7 60 a4 da 16 b6 2f ab 12 a0 a1 e5 4e 0e c3 25 b2 4e"));
    }

    #[test]
    fn packets() {
        let request = control_packet(MSG_CALL_CONNECT_REQUEST, &[(ATTR_ENCAPSULATED_PROTOCOL, vec![0, 1])]);
        assert_eq!(request, vec![0x10, 0x01, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01]);
        let nonce = [7u8; 32];
        let connected = call_connected(HASH_SHA256, &nonce, b"certificate", &[1; 32]);
        assert_eq!(connected.len(), 112);
        assert_eq!(&connected[..16], &[0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00, 0x68, 0, 0, 0, 2]);
        assert_eq!(&connected[48..80], digest::digest(&digest::SHA256, b"certificate").as_ref());
        let mut zeroed = connected.clone();
        zeroed[80..].fill(0);
        assert_eq!(&connected[80..], &compound_mac(HASH_SHA256, &[1; 32], &zeroed)[..]);
        let mut buffer = data_packet(b"\xff\x03\xc0\x21abc");
        buffer.extend_from_slice(&request[..5]);
        assert!(matches!(take_packet(&mut buffer), Ok(Some(Packet::Data(d))) if d == b"\xff\x03\xc0\x21abc"));
        assert!(matches!(take_packet(&mut buffer), Ok(None)));
        buffer.extend_from_slice(&request[5..]);
        assert!(matches!(take_packet(&mut buffer), Ok(Some(Packet::Control(MSG_CALL_CONNECT_REQUEST, a))) if a == vec![(1, vec![0, 1])]));
        let nak = control_packet(MSG_CALL_CONNECT_NAK, &[(ATTR_STATUS_INFO, vec![0, 0, 0, 1, 0, 0, 0, 4, 0, 1])]);
        let Ok(Some(Packet::Control(_, attributes))) = take_packet(&mut nak.clone()) else { panic!() };
        assert_eq!(status_text(&attributes), "attribute value not supported (attribute 1)");
    }
}
