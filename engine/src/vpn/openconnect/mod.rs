//! OpenConnect: Cisco AnyConnect's SSL VPN as openconnect 9.12 speaks it (ocserv the server it is
//! tested against):
//!
//!   login      HTTPS (rustls; the profile's CA, else the public roots; a pinned certificate
//!              taken as openconnect's --servercert does; this end's certificate when the profile
//!              has one): config-auth "init" POSTed as XML (X-Aggregate-Auth, X-Transcend-
//!              Version), the server's forms filled (the profile's saved form fields, the user
//!              name, the password, the group, hidden values) and sent back as "auth-reply" until
//!              it answers "complete" with the webvpn cookie; cookies kept between requests
//!   tunnel     CONNECT /CSCOSSLC/tunnel on a TLS connection of its own, with the cookie and
//!              openconnect's X-CSTP headers; the server's X-CSTP-Address, -Netmask, -DNS,
//!              -Default-Domain, -Split-Include, -MTU, -DPD, -Keepalive, -Rekey-Time, -Banner
//!   CSTP       "STF\x01" frames: data, DPD request and response, keepalive, disconnect,
//!              terminate; DPD after X-CSTP-DPD seconds of silence, dead after twice that;
//!              keepalives after X-CSTP-Keepalive seconds of quiet; a rekey is a new tunnel
//!              (CONNECT again with the cookie); a bye on exit
//!   reconnects CONNECT again with the cookie (5 s, doubling to 5 min); a refused cookie logs in
//!              again; a refused password stops
//!   no DTLS    CSTP alone, as openconnect --no-dtls (and as it falls back when DTLS fails)
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::digest;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

pub mod config;

use self::config::Config;
use super::{xml, Addressing, Cidr, Link, Settings, Status, Tunnel};

const VERSION: &str = "v9.12";
const PLATFORM: &str = "linux-64";
const CONNECT: Duration = Duration::from_secs(10);
const HTTP_WAIT: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_millis(50);
/// openconnect's base MTU when it cannot tell (calculate_dtls_mtu).
const BASE_MTU: u16 = 1406;

const PKT_DATA: u8 = 0;
const PKT_DPD_OUT: u8 = 3;
const PKT_DPD_RESP: u8 = 4;
const PKT_DISCONN: u8 = 5;
const PKT_KEEPALIVE: u8 = 7;
const PKT_COMPRESSED: u8 = 8;
const PKT_TERM_SERVER: u8 = 9;

fn packet(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(b"STF\x01");
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&[kind, 0]);
    out.extend_from_slice(payload);
    out
}

// ---- TLS ---------------------------------------------------------------------------------------

/// The profile's CA (or the public roots), a pinned certificate taken whatever its chain (pin-
/// sha256: of its public key, sha256: or sha1: of the certificate), or anything at all when the
/// profile says not to check.
#[derive(Debug)]
struct Verifier {
    inner: Option<Arc<WebPkiServerVerifier>>,
    pins: Vec<String>,
    any: bool,
    provider: Arc<CryptoProvider>,
}

/// Does `certificate` match one of openconnect's --servercert pins?
fn pinned(pins: &[String], certificate: &[u8]) -> bool {
    pins.iter().any(|pin| {
        let pin = pin.trim();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        if let Some(b64) = pin.strip_prefix("pin-sha256:") {
            let spki = super::x509::Certificate::read(certificate).map(|c| c.public_key.spki.clone()).unwrap_or_default();
            return super::base64_decode(b64).is_some_and(|want| want == digest::digest(&digest::SHA256, &spki).as_ref());
        }
        let (algorithm, want) = match pin.split_once(':') {
            Some(("sha256", hexdigits)) => (&digest::SHA256, hexdigits),
            Some(("sha1", hexdigits)) => (&digest::SHA1_FOR_LEGACY_USE_ONLY, hexdigits),
            _ => (&digest::SHA1_FOR_LEGACY_USE_ONLY, pin),
        };
        let have = hex(digest::digest(algorithm, certificate).as_ref());
        // openconnect takes a prefix of the hash too.
        !want.is_empty() && have.starts_with(&want.to_ascii_lowercase())
    })
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        if self.any || pinned(&self.pins, end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        match &self.inner {
            Some(inner) => inner.verify_server_cert(end_entity, intermediates, name, ocsp, now),
            None => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)),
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
            roots.add(CertificateDer::from(certificate.clone())).map_err(|e| format!("cacert: {e}"))?;
        }
    }
    let inner = if roots.is_empty() { None } else { Some(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|e| format!("cacert: {e}"))?) };
    let verifier = Arc::new(Verifier { inner, pins: config.pins.clone(), any: !config.verify, provider: provider.clone() });
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let tls = match &config.certificate {
        Some((chain, key)) => {
            let chain = chain.iter().map(|c| CertificateDer::from(c.clone())).collect();
            builder.with_client_auth_cert(chain, key.tls_key()).map_err(|e| format!("usercert: {e}"))?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(tls))
}

/// A TLS connection to the server (or its proxy-less address), blocking.
struct Https {
    tls: rustls::ClientConnection,
    socket: TcpStream,
    plain: Vec<u8>,
    name: String,
}

impl Https {
    fn open(config: &Config, tls: &Arc<rustls::ClientConfig>, host: &str, port: u16) -> Result<Https, String> {
        let addresses: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
        let mut socket = None;
        let mut last = format!("{host} has no address");
        for address in &addresses {
            match TcpStream::connect_timeout(address, CONNECT) {
                Ok(s) => {
                    socket = Some(s);
                    break;
                }
                Err(e) => last = format!("{address}: {e}"),
            }
        }
        let socket = socket.ok_or(last)?;
        let _ = socket.set_nodelay(true);
        let _ = socket.set_read_timeout(Some(TICK));
        let _ = socket.set_write_timeout(Some(Duration::from_secs(30)));
        let peer = socket.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let server = match host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(host.to_string()).map_err(|_| format!("{host}: not a name TLS can check"))?,
        };
        let tls = rustls::ClientConnection::new(tls.clone(), server).map_err(|e| format!("TLS: {e}"))?;
        let display = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
        let name = if host.parse::<IpAddr>().is_ok() { display } else { format!("{display} ({peer})") };
        let _ = config;
        let mut https = Https { tls, socket, plain: Vec::new(), name };
        https.flush()?;
        let deadline = Instant::now() + HTTP_WAIT;
        while https.tls.is_handshaking() {
            if Instant::now() > deadline {
                return Err(format!("TLS with {}: no answer", https.name));
            }
            https.pump()?;
        }
        Ok(https)
    }

    fn flush(&mut self) -> Result<(), String> {
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.socket).map_err(|e| format!("{}: {e}", self.name))?;
        }
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.tls.writer().write_all(bytes).map_err(|e| e.to_string())?;
        self.flush()
    }

    /// What came (one TICK's wait at most) into `plain`; false: nothing.
    fn pump(&mut self) -> Result<bool, String> {
        let mut buffer = [0u8; 16384];
        let n = match self.socket.read(&mut buffer) {
            Ok(0) => return Err(format!("{} closed the connection", self.name)),
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => return Ok(false),
            Err(e) => return Err(format!("{}: {e}", self.name)),
        };
        self.feed(&buffer[..n])?;
        Ok(true)
    }

    /// TLS bytes read elsewhere (the tunnel reads without holding the connection).
    fn feed(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut input = bytes;
        while !input.is_empty() {
            self.tls.read_tls(&mut input).map_err(|e| format!("{}: TLS: {e}", self.name))?;
            if let Err(error) = self.tls.process_new_packets() {
                let _ = self.flush();
                return Err(format!("TLS with {}: {error}", self.name));
            }
        }
        let mut chunk = [0u8; 16384];
        loop {
            match self.tls.reader().read(&mut chunk) {
                Ok(0) => {
                    if self.plain.is_empty() {
                        return Err(format!("{} ended TLS", self.name));
                    }
                    break;
                }
                Ok(n) => self.plain.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("{}: TLS: {e}", self.name)),
            }
        }
        self.flush()
    }

    /// An HTTP response's head (status, headers), the body read as its Content-Length or chunks
    /// say (`body` false: the head alone, what follows stays in `plain`).
    fn response(&mut self, body: bool) -> Result<Response, String> {
        let deadline = Instant::now() + HTTP_WAIT;
        let end = loop {
            if let Some(end) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            if Instant::now() > deadline || self.plain.len() > 1 << 20 {
                return Err(format!("{}: no HTTP answer", self.name));
            }
            self.pump()?;
        };
        let head = String::from_utf8_lossy(&self.plain[..end]).into_owned();
        self.plain.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("").to_string();
        let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("{}: not an HTTP answer: {status_line}", self.name))?;
        let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
        let mut response = Response { status, status_line, headers, body: Vec::new() };
        if !body {
            return Ok(response);
        }
        if response.header("Transfer-Encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
            loop {
                let line_end = loop {
                    if let Some(at) = self.plain.windows(2).position(|w| w == b"\r\n") {
                        break at;
                    }
                    if Instant::now() > deadline {
                        return Err(format!("{}: a chunked body that does not end", self.name));
                    }
                    self.pump()?;
                };
                let size = usize::from_str_radix(String::from_utf8_lossy(&self.plain[..line_end]).split(';').next().unwrap_or("").trim(), 16).map_err(|_| "a bad chunk size")?;
                self.plain.drain(..line_end + 2);
                while self.plain.len() < size + 2 {
                    if Instant::now() > deadline {
                        return Err(format!("{}: a chunk that does not end", self.name));
                    }
                    self.pump()?;
                }
                response.body.extend(self.plain.drain(..size));
                self.plain.drain(..2);
                if size == 0 {
                    return Ok(response);
                }
            }
        }
        let length: usize = response.header("Content-Length").and_then(|l| l.parse().ok()).unwrap_or(0);
        while self.plain.len() < length {
            if Instant::now() > deadline {
                return Err(format!("{}: a body shorter than it said", self.name));
            }
            self.pump()?;
        }
        response.body = self.plain.drain(..length).collect();
        Ok(response)
    }
}

struct Response {
    status: u16,
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
}

// ---- login -------------------------------------------------------------------------------------

/// The cookies the server set (name → value).
type Cookies = BTreeMap<String, String>;

fn take_cookies(response: &Response, cookies: &mut Cookies) {
    for set in response.all("Set-Cookie") {
        let first = set.split(';').next().unwrap_or("");
        if let Some((name, value)) = first.split_once('=') {
            if value.is_empty() {
                cookies.remove(name.trim());
            } else {
                cookies.insert(name.trim().to_string(), value.trim().to_string());
            }
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// openconnect's config-auth query (xmlpost_new_query), its kind's own elements after.
fn query(kind: &str, inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"{kind}\" aggregate-auth-version=\"2\"><version who=\"vpn\">{VERSION}</version><device-id>{PLATFORM}</device-id><capabilities/>{inner}</config-auth>\n"
    )
}

enum Login {
    Cookie(String, Option<String>),
    Refused(String),
}

struct Session<'a> {
    shared: &'a Shared,
    config: &'a Config,
    tls: Arc<rustls::ClientConfig>,
}

impl Session<'_> {
    fn host_header(&self, host: &str, port: u16) -> String {
        let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        if port == 443 { host } else { format!("{host}:{port}") }
    }

    fn post(&self, https: &mut Https, host: &str, port: u16, path: &str, body: &str, cookies: &Cookies) -> Result<Response, String> {
        let mut request = format!("POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n", self.host_header(host, port), self.config.useragent);
        if !cookies.is_empty() {
            let line: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            request.push_str(&format!("Cookie: {}\r\n", line.join("; ")));
        }
        request.push_str("Accept: */*\r\nAccept-Encoding: identity\r\nX-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-Support-HTTP-Auth: true\r\n");
        request.push_str(&format!("Content-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n", body.len()));
        request.push_str(body);
        https.write(request.as_bytes())?;
        https.response(true)
    }

    /// The forms, filled, until the server says complete: the webvpn cookie (and its banner).
    fn login(&self) -> Result<Login, String> {
        let (mut host, mut port, mut path) = (self.config.host.clone(), self.config.port, self.config.path.clone());
        let mut https = Https::open(self.config, &self.tls, &host, port)?;
        self.shared.link.set(Status::Connecting, format!("logging in to {}", https.name));
        let mut cookies = Cookies::new();
        let group = self.config.group.as_ref().map(|g| format!("<group-select>{}</group-select>", escape(g))).unwrap_or_default();
        let url = format!("https://{}{}", self.host_header(&host, port), path);
        let mut body = query("init", &format!("<group-access>{}</group-access>{group}", escape(&url)));
        let mut redirects = 0;
        let mut last_form: Option<String> = None;
        for _ in 0..16 {
            let response = self.post(&mut https, &host, port, &path, &body, &cookies)?;
            take_cookies(&response, &mut cookies);
            if (300..400).contains(&response.status) {
                // A redirect (another host of a cluster): the init again there.
                redirects += 1;
                let location = response.header("Location").ok_or("a redirect without Location")?.to_string();
                if redirects > 3 {
                    return Err(format!("{}: too many redirects", https.name));
                }
                if let Some(rest) = location.strip_prefix("https://") {
                    let (authority, rest_path) = rest.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((rest, "/".into()));
                    let (h, p) = super::profiles::host_port(authority, 443)?;
                    if h != host || p != port {
                        https = Https::open(self.config, &self.tls, &h, p)?;
                    }
                    host = h;
                    port = p;
                    path = rest_path;
                } else {
                    path = location;
                }
                let url = format!("https://{}{}", self.host_header(&host, port), path);
                body = query("init", &format!("<group-access>{}</group-access>{group}", escape(&url)));
                continue;
            }
            if response.status == 401 || response.status == 403 {
                return Ok(Login::Refused(format!("the server refused the login ({})", response.status_line)));
            }
            if response.status != 200 {
                return Err(format!("{} answered the login with {}", https.name, response.status_line));
            }
            let text = String::from_utf8_lossy(&response.body).into_owned();
            let root = xml::parse(&text[text.find("<config-auth").unwrap_or(0)..]).map_err(|e| format!("{}: its answer is not config-auth XML ({e}); the engine does AnyConnect's XML login only", https.name))?;
            match root.attribute("type").unwrap_or("") {
                "complete" => {
                    let cookie = cookies.get("webvpn").cloned().or_else(|| root.find("session-token").map(|t| t.text.clone())).ok_or_else(|| format!("{}: the login completed without a cookie", https.name))?;
                    let banner = root.find("banner").map(|b| b.text.clone()).filter(|b| !b.is_empty());
                    return Ok(Login::Cookie(cookie, banner));
                }
                "auth-request" => {
                    let auth = root.child("auth").ok_or("an auth-request without <auth>")?;
                    let id = auth.attribute("id").unwrap_or("main").to_string();
                    let error = auth.child("error").map(|e| e.text.clone()).filter(|e| !e.is_empty());
                    let form = auth.child("form").ok_or_else(|| format!("{}: an auth-request without a form ({})", https.name, auth.child("message").map(|m| m.text.as_str()).unwrap_or("")))?;
                    // The same form again after it was answered: the answer was refused.
                    let shape = format!("{id}:{}", form.children.iter().map(|i| i.attribute("name").unwrap_or("")).collect::<Vec<_>>().join(","));
                    if let Some(error) = &error {
                        if last_form.as_deref() == Some(&shape) || error.to_ascii_lowercase().contains("fail") {
                            return Ok(Login::Refused(format!("the server refused the user name or password ({error})")));
                        }
                    }
                    if last_form.as_deref() == Some(&shape) {
                        return Ok(Login::Refused("the server asked for the same form again: the user name or password was refused".into()));
                    }
                    last_form = Some(shape);
                    let mut fields = String::new();
                    let mut group_select = String::new();
                    for input in form.children.iter().filter(|c| c.local() == "input" || c.local() == "select") {
                        let name = input.attribute("name").unwrap_or("").to_string();
                        let kind = input.attribute("type").unwrap_or(if input.local() == "select" { "select" } else { "text" }).to_ascii_lowercase();
                        let saved = self.config.form_values.iter().find(|(a, n, _)| (a == &id || a == "*") && n == &name).map(|(_, _, v)| v.clone());
                        let value = match (saved, kind.as_str()) {
                            (Some(v), _) => v,
                            (None, "hidden" | "submit") => input.attribute("value").unwrap_or("").to_string(),
                            (None, "password") => self.config.password.clone().ok_or_else(|| format!("{} asks for {name} (a password): give it (--vpn-password, launcher.conf vpn-password)", https.name))?,
                            (None, "select") => {
                                let options: Vec<&xml::Element> = input.children_named("option").collect();
                                let wanted = self.config.group.as_ref();
                                let chosen = options.iter().find(|o| wanted.is_some_and(|g| o.attribute("value") == Some(g.as_str()) || o.text == *g)).or(options.first());
                                chosen.map(|o| o.attribute("value").map(str::to_string).unwrap_or_else(|| o.text.clone())).unwrap_or_default()
                            }
                            (None, _) if name.contains("user") || name == "username" => self.config.user.clone().ok_or_else(|| format!("{} asks for {name}: give the user name (--vpn-user, launcher.conf vpn-user)", https.name))?,
                            (None, _) => return Err(format!("{} asks for {name} ({}), which the profile does not hold", https.name, input.attribute("label").unwrap_or(&name))),
                        };
                        if name == "group_list" {
                            group_select = format!("<group-select>{}</group-select>", escape(&value));
                            continue;
                        }
                        let tag = match name.as_str() {
                            "answer" | "whichpin" | "new_password" => "password".to_string(),
                            "verify_pin" | "verify_password" => continue,
                            other => other.to_string(),
                        };
                        fields.push_str(&format!("<{tag}>{}</{tag}>", escape(&value)));
                    }
                    let opaque = root.child("opaque").map(|o| xml_text(o)).unwrap_or_default();
                    body = query("auth-reply", &format!("{opaque}<auth>{fields}</auth>{group_select}"));
                    if let Some(action) = form.attribute("action").filter(|a| a.starts_with('/')) {
                        path = action.to_string();
                    }
                }
                other => return Err(format!("{}: a config-auth of type {other}", https.name)),
            }
        }
        Err(format!("{}: the login does not end", https.name))
    }
}

/// An element as XML text again (the opaque block is sent back as it came).
fn xml_text(element: &xml::Element) -> String {
    let attributes: String = element.attributes.iter().map(|(k, v)| format!(" {k}=\"{}\"", escape(v))).collect();
    let children: String = element.children.iter().map(xml_text).collect();
    format!("<{}{attributes}>{}{children}</{}>", element.name, escape(&element.text), element.name)
}

// ---- the tunnel --------------------------------------------------------------------------------

struct Shared {
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    connection: Mutex<Option<Arc<Mutex<Https>>>>,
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
        std::thread::Builder::new().name("openconnect".into()).spawn(move || run(runner, config, tls))?;
        Ok(Arc::new(Client { shared }))
    }
}

impl Tunnel for Client {
    fn send(&self, payload: Vec<u8>) {
        if !self.shared.up.load(Ordering::Relaxed) {
            return;
        }
        let connection = self.shared.connection.lock().unwrap().clone();
        if let Some(connection) = connection {
            let _ = connection.lock().unwrap().write(&packet(PKT_DATA, &payload));
        }
    }

    fn stop(&self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        let connection = self.shared.connection.lock().unwrap().clone();
        if let Some(connection) = connection {
            // openconnect's cstp_bye: DISCONNECT with 0xb0 and the reason.
            let mut bye = vec![0xb0];
            bye.extend_from_slice(b"Client received SIGTERM");
            let _ = connection.lock().unwrap().write(&packet(PKT_DISCONN, &bye));
        }
    }
}

enum Ended {
    Retry(String),
    /// The cookie was refused: log in again.
    Login(String),
    Stop(String),
    Stopped,
}

fn run(shared: Arc<Shared>, config: Config, tls: Arc<rustls::ClientConfig>) {
    let session = Session { shared: &shared, config: &config, tls };
    let first = Duration::from_secs(5);
    let mut backoff = first;
    let mut cookie: Option<String> = None;
    loop {
        if shared.stopped.load(Ordering::Relaxed) {
            return;
        }
        let started = Instant::now();
        let ended = match &cookie {
            Some(c) => tunnel(&session, c),
            None => match session.login() {
                Ok(Login::Cookie(c, banner)) => {
                    if let Some(banner) = banner {
                        shared.link.set(Status::Connecting, format!("the server's banner: {}", banner.lines().next().unwrap_or("")));
                    }
                    cookie = Some(c.clone());
                    tunnel(&session, &c)
                }
                Ok(Login::Refused(why)) => Ended::Stop(why),
                Err(why) => Ended::Retry(why),
            },
        };
        shared.up.store(false, Ordering::Relaxed);
        *shared.connection.lock().unwrap() = None;
        match ended {
            Ended::Stopped => return,
            Ended::Stop(reason) => {
                shared.link.set(Status::Down, reason);
                return;
            }
            Ended::Login(reason) => {
                cookie = None;
                shared.link.set(Status::Down, format!("{reason}; logging in again"));
                continue;
            }
            Ended::Retry(reason) => {
                if shared.stopped.load(Ordering::Relaxed) {
                    return;
                }
                shared.link.set(Status::Down, format!("{reason}; connecting again"));
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = first;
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
        backoff = (backoff * 2).min(Duration::from_secs(300));
    }
}

/// "255.255.255.0" as a prefix length.
fn prefix(mask: &str) -> Option<u8> {
    let mask: std::net::Ipv4Addr = mask.trim().parse().ok()?;
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then_some(bits.leading_ones() as u8)
}

/// What the CONNECT's answer sets up.
fn addressing(response: &Response, config: &Config) -> Result<Addressing, String> {
    let mut addresses = Vec::new();
    if let Some(address) = response.header("X-CSTP-Address") {
        let ip: IpAddr = address.parse().map_err(|_| format!("X-CSTP-Address {address}: not an address"))?;
        let bits = response.header("X-CSTP-Netmask").and_then(prefix).unwrap_or(32);
        addresses.push(Cidr { address: ip, prefix: bits });
    }
    if let Some(address) = response.header("X-CSTP-Address-IP6") {
        if let Ok(cidr) = Cidr::parse_address(address) {
            addresses.push(cidr);
        }
    }
    if addresses.is_empty() {
        return Err("the server gave no address (X-CSTP-Address)".into());
    }
    let dns: Vec<IpAddr> = response.all("X-CSTP-DNS").iter().chain(response.all("X-CSTP-DNS-IP6").iter()).filter_map(|d| d.parse().ok()).collect();
    let search: Vec<String> = response.header("X-CSTP-Default-Domain").map(|d| d.split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default();
    let mut routes: Vec<Cidr> = Vec::new();
    for include in response.all("X-CSTP-Split-Include").iter().chain(response.all("X-CSTP-Split-Include-IP6").iter()) {
        let route = match include.split_once('/') {
            Some((network, mask)) if mask.contains('.') => prefix(mask).and_then(|p| Cidr::parse(&format!("{network}/{p}")).ok()),
            _ => Cidr::parse(include).ok(),
        };
        if let Some(route) = route {
            routes.push(route.network());
        }
    }
    if routes.is_empty() {
        routes.push(Cidr { address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), prefix: 0 });
        if addresses.iter().any(|a| a.address.is_ipv6()) {
            routes.push(Cidr { address: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), prefix: 0 });
        }
    }
    let mtu = response.header("X-CSTP-MTU").and_then(|m| m.parse::<usize>().ok()).unwrap_or(1400).min(config.mtu.map(|m| m as usize).unwrap_or(usize::MAX));
    let mut addressing = Addressing { addresses, dns, search, routes, mtu };
    config.network.apply(&mut addressing);
    Ok(addressing)
}

fn seconds(response: &Response, name: &str) -> Option<Duration> {
    response.header(name).and_then(|v| v.trim().parse::<u64>().ok()).filter(|s| *s > 0).map(Duration::from_secs)
}

/// CONNECT with the cookie, then CSTP until it ends.
fn tunnel(session: &Session, cookie: &str) -> Ended {
    let (shared, config) = (session.shared, session.config);
    let (host, port) = (config.host.as_str(), config.port);
    shared.link.set(Status::Connecting, format!("connecting to {}", session.host_header(host, port)));
    let mut https = match Https::open(config, &session.tls, host, port) {
        Ok(https) => https,
        Err(error) => return Ended::Retry(error),
    };
    let base_mtu = config.mtu.unwrap_or(BASE_MTU);
    let hostname = std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "localhost".into());
    let request = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: {hostname}\r\n\
         X-CSTP-Base-MTU: {base_mtu}\r\nX-CSTP-Address-Type: IPv6,IPv4\r\nX-CSTP-Full-IPv6-Capability: true\r\n\r\n",
        session.host_header(host, port),
        config.useragent
    );
    if let Err(error) = https.write(request.as_bytes()) {
        return Ended::Retry(error);
    }
    let response = match https.response(false) {
        Ok(response) => response,
        Err(error) => return Ended::Retry(error),
    };
    if response.status == 401 || response.status == 403 {
        return Ended::Login(format!("{} refused the cookie ({})", https.name, response.status_line));
    }
    if response.status != 200 {
        return Ended::Retry(format!("{} answered CONNECT with {}", https.name, response.status_line));
    }
    let addressing = match addressing(&response, config) {
        Ok(addressing) => addressing,
        Err(error) => return Ended::Stop(format!("{}: {error}", https.name)),
    };
    let dpd = seconds(&response, "X-CSTP-DPD");
    let keepalive = seconds(&response, "X-CSTP-Keepalive");
    let rekey = seconds(&response, "X-CSTP-Rekey-Time").filter(|_| response.header("X-CSTP-Rekey-Method").is_some_and(|m| m != "none"));
    let name = https.name.clone();
    let address = addressing.addresses.first().map(|a| a.address.to_string()).unwrap_or_default();
    shared.link.configure(addressing);
    let plain = std::mem::take(&mut https.plain);
    let mut reader = match https.socket.try_clone() {
        Ok(reader) => reader,
        Err(error) => return Ended::Retry(format!("{name}: {error}")),
    };
    let connection = Arc::new(Mutex::new(https));
    *shared.connection.lock().unwrap() = Some(connection.clone());
    shared.up.store(true, Ordering::Relaxed);
    shared.link.set(Status::Up, format!("connected to {name}, address {address}"));

    let mut buffer = plain;
    let started = Instant::now();
    let mut last_rx = Instant::now();
    let mut last_tx = Instant::now();
    let mut last_dpd: Option<Instant> = None;
    loop {
        if shared.stopped.load(Ordering::Relaxed) {
            return Ended::Stopped;
        }
        let mut chunk = [0u8; 16384];
        match reader.read(&mut chunk) {
            Ok(0) => return Ended::Retry(format!("{name} closed the connection")),
            Ok(n) => {
                let mut https = connection.lock().unwrap();
                if let Err(error) = https.feed(&chunk[..n]) {
                    return Ended::Retry(error);
                }
                buffer.append(&mut https.plain);
                last_rx = Instant::now();
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(e) => return Ended::Retry(format!("{name}: {e}")),
        }
        while buffer.len() >= 8 {
            if &buffer[..4] != b"STF\x01" {
                return Ended::Retry(format!("{name}: a CSTP packet that does not start with STF"));
            }
            let length = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
            if buffer.len() < 8 + length {
                break;
            }
            let kind = buffer[6];
            let payload: Vec<u8> = buffer[8..8 + length].to_vec();
            buffer.drain(..8 + length);
            match kind {
                PKT_DATA => (shared.deliver)(payload),
                PKT_DPD_OUT => {
                    let _ = connection.lock().unwrap().write(&packet(PKT_DPD_RESP, &payload));
                    last_tx = Instant::now();
                }
                PKT_DPD_RESP | PKT_KEEPALIVE | PKT_COMPRESSED => {}
                PKT_DISCONN => {
                    let reason = String::from_utf8_lossy(payload.get(1..).unwrap_or(&[])).trim().to_string();
                    return Ended::Login(format!("{name} disconnected the tunnel ({reason})"));
                }
                PKT_TERM_SERVER => return Ended::Login(format!("{name} ended the session")),
                _ => {}
            }
        }
        // openconnect's keepalive_action.
        let now = Instant::now();
        if rekey.is_some_and(|r| now.duration_since(started) >= r) {
            return Ended::Retry(format!("{name}: rekeying (a new tunnel)"));
        }
        if let Some(dpd) = dpd {
            if now.duration_since(last_rx) > dpd * 2 {
                return Ended::Retry(format!("{name} did not answer DPD for {} s", (dpd * 2).as_secs()));
            }
            let due = match last_dpd {
                Some(at) if at > last_rx => at + dpd / 2,
                _ => last_rx + dpd,
            };
            if now >= due {
                last_dpd = Some(now);
                let _ = connection.lock().unwrap().write(&packet(PKT_DPD_OUT, &[]));
                last_tx = now;
            }
        }
        if keepalive.is_some_and(|k| now.duration_since(last_tx) >= k) {
            let _ = connection.lock().unwrap().write(&packet(PKT_KEEPALIVE, &[]));
            last_tx = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_and_masks() {
        let der = b"not a certificate, a hash's input";
        let sha1: String = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let sha256: String = digest::digest(&digest::SHA256, der).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert!(pinned(&[format!("sha256:{sha256}")], der));
        assert!(pinned(&[sha1[..12].to_uppercase()], der));
        assert!(!pinned(&["sha256:00".into()], der));
        assert_eq!(prefix("255.255.255.0"), Some(24));
        assert_eq!(prefix("255.0.255.0"), None);
        assert_eq!(packet(PKT_DPD_OUT, &[]), b"STF\x01\x00\x00\x03\x00");
    }

    #[test]
    fn connect_answer() {
        let response = Response {
            status: 200,
            status_line: "HTTP/1.1 200 CONNECTED".into(),
            headers: [
                ("X-CSTP-Address", "10.66.10.2"),
                ("X-CSTP-Netmask", "255.255.255.0"),
                ("X-CSTP-DNS", "10.66.0.1"),
                ("X-CSTP-DNS", "10.66.0.2"),
                ("X-CSTP-Default-Domain", "vpn.test"),
                ("X-CSTP-Split-Include", "10.66.0.0/255.255.0.0"),
                ("X-CSTP-MTU", "1399"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            body: Vec::new(),
        };
        let config = Config::for_tests();
        let a = addressing(&response, &config).unwrap();
        assert_eq!(a.addresses, vec![Cidr::parse("10.66.10.2/24").unwrap()]);
        assert_eq!(a.dns.len(), 2);
        assert_eq!(a.routes, vec![Cidr::parse("10.66.0.0/16").unwrap()]);
        assert_eq!((a.mtu, a.search.clone()), (1399, vec!["vpn.test".to_string()]));
    }

    #[test]
    fn forms() {
        let text = "<?xml version=\"1.0\"?><config-auth client=\"vpn\" type=\"auth-request\"><opaque is-for=\"sg\"><tunnel-group>Office</tunnel-group></opaque>\
            <auth id=\"main\"><message>Please enter your username.</message><form method=\"post\" action=\"/auth\">\
            <input type=\"text\" name=\"username\" label=\"Username:\" /><select name=\"group_list\" label=\"GROUP:\"><option>Office</option><option>Lab</option></select></form></auth></config-auth>";
        let root = xml::parse(text).unwrap();
        assert_eq!(xml_text(root.child("opaque").unwrap()), "<opaque is-for=\"sg\"><tunnel-group>Office</tunnel-group></opaque>");
        assert!(query("init", "<group-access>https://h/</group-access>").contains("<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\"><version who=\"vpn\">v9.12</version><device-id>linux-64</device-id><capabilities/><group-access>"));
    }
}
