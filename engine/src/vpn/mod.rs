//! The VPN the guest's network goes through, when the engine is given one (`--vpn FILE`, the
//! launcher's `vpn = FILE`, the app's `network.vpn`).
//!
//! The guest's side does not change: its NIC still ends in this process (net.rs), and every
//! connection, name and ping it sends is judged by the same policy as before (the lists,
//! `ask`, `privateNetworks`, the loopback rule), as is every request of the request API
//! (http.rs) and of the secret-adding TLS proxy (intercept.rs). What changes is where an allowed
//! connection goes out: instead of a socket of this computer (`egress.rs`'s Host), it is opened
//! again inside the tunnel, by a TCP/IP stack of its own (netstack.rs, smoltcp) that has the
//! tunnel's address, and names are resolved by the tunnel's DNS servers (dns.rs), through it.
//!
//!   guest ── virtio-net ── net.rs (policy) ── egress ──┬─ Host: this computer's sockets
//!                          http.rs, intercept.rs ──────┘─ Vpn: netstack ── tunnel ── UDP/TCP to the server
//!
//! Nothing goes around it: an address outside the tunnel's routes (WireGuard's AllowedIPs, the
//! routes OpenVPN pushes) is refused ("outside the VPN"), not sent directly; a tunnel that is
//! down fails connections instead of falling back; and DNS asks the tunnel's servers only. The
//! one exception is this computer itself (the gateway 192.0.2.1 = its localhost), which
//! `allowHostLoopback` governs as before.
//!
//! The tunnel starts with the engine and keeps itself up (handshakes again, reconnects). The
//! protocols, each in its own module:
//!
//!   wireguard/  WireGuard, from a wg-quick file (wireguard-go's device, ported)
//!   openvpn/    OpenVPN, from a .ovpn file (UDP or TCP, TLS on the control channel)
//!   ikev2/      IKEv2/IPsec, from strongSwan's swanctl.conf or ipsec.conf (ESP in UDP)
pub mod dns;
pub mod ikev2;
pub mod netstack;
pub mod openvpn;
pub mod pkcs12;
pub mod plist;
pub mod wireguard;
pub mod x509;

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

pub use netstack::TcpStream;

/// An address with a prefix length: an interface address (host bits kept) or a network.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    /// A network or a single address; a single address is /32 or /128.
    pub fn parse(text: &str) -> std::result::Result<Cidr, String> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().map_err(|_| format!("{address} is not an IP address"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(prefix) => prefix.trim().parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("the prefix length is 0 to {max}"))?,
        };
        Ok(Cidr { address, prefix })
    }

    /// An interface address as wg-quick takes it (10.0.0.2/24: the address and its network).
    pub fn parse_address(text: &str) -> std::result::Result<Cidr, String> {
        Cidr::parse(text)
    }

    /// The same prefix with the host bits cleared.
    pub fn network(self) -> Cidr {
        Cidr { address: masked(self.address, self.prefix), prefix: self.prefix }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        ip.is_ipv4() == self.address.is_ipv4() && masked(ip, self.prefix) == masked(self.address, self.prefix)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

fn masked(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// The longest prefix among `routes` that holds `ip`, and its index.
#[cfg(test)]
pub fn longest_match(routes: impl IntoIterator<Item = Cidr>, ip: IpAddr) -> Option<(usize, Cidr)> {
    routes.into_iter().enumerate().filter(|(_, route)| route.contains(ip)).max_by_key(|(_, route)| route.prefix)
}

/// Standard base64 (keys in a WireGuard file), padding optional.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.trim().trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// Where the tunnel is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Not up yet, or getting up again (a new handshake, a reconnect).
    Connecting,
    Up,
    /// Not up, and trying again later (the reason says why).
    Down,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Connecting => "connecting",
            Status::Up => "up",
            Status::Down => "down",
        }
    }
}

/// What the tunnel gives this end: addresses, where names are asked, what it carries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Addressing {
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    /// The destinations the tunnel carries (anything else is outside the VPN).
    pub routes: Vec<Cidr>,
    pub mtu: usize,
}

/// The tunnel's state, shared by the protocol (which sets it) and everyone waiting on it.
pub struct Link {
    state: Mutex<LinkState>,
    changed: Condvar,
    observer: Option<Observer>,
    /// The netstack, told about new addressing.
    netstack: OnceLock<Arc<netstack::Netstack>>,
}

struct LinkState {
    status: Status,
    detail: String,
    addressing: Option<Addressing>,
    /// When it was last up (for "down since").
    ups: u32,
}

/// What the app and the logs hear about the tunnel.
#[derive(Clone, Debug)]
pub enum Event {
    /// The tunnel's state changed: `detail` says what happened (the server, the address, the error).
    State { status: Status, detail: String },
}

pub type Observer = Arc<dyn Fn(Event) + Send + Sync>;

impl Link {
    fn new(observer: Option<Observer>) -> Arc<Link> {
        Arc::new(Link {
            state: Mutex::new(LinkState { status: Status::Connecting, detail: "starting".into(), addressing: None, ups: 0 }),
            changed: Condvar::new(),
            observer,
            netstack: OnceLock::new(),
        })
    }

    /// A new state; `detail` is reported when the state or the detail changes.
    pub fn set(&self, status: Status, detail: impl Into<String>) {
        let detail = detail.into();
        let changed = {
            let mut state = self.state.lock().unwrap();
            let changed = state.status != status || state.detail != detail;
            if status == Status::Up && state.status != Status::Up {
                state.ups += 1;
            }
            state.status = status;
            state.detail = detail.clone();
            changed
        };
        self.changed.notify_all();
        if changed {
            if let Some(observer) = &self.observer {
                observer(Event::State { status, detail });
            }
        }
    }

    /// The addresses, DNS and routes the tunnel gives (WireGuard: its file; OpenVPN: what the
    /// server pushes). New addresses end the connections made on the old ones.
    pub fn configure(&self, addressing: Addressing) {
        {
            let mut state = self.state.lock().unwrap();
            if state.addressing.as_ref() == Some(&addressing) {
                return;
            }
            state.addressing = Some(addressing.clone());
        }
        if let Some(netstack) = self.netstack.get() {
            netstack.configure(&addressing);
        }
        self.changed.notify_all();
    }

    pub fn status(&self) -> (Status, String) {
        let state = self.state.lock().unwrap();
        (state.status, state.detail.clone())
    }

    pub fn addressing(&self) -> Option<Addressing> {
        self.state.lock().unwrap().addressing.clone()
    }

    /// Waits until the tunnel has its addressing (and, with `up`, is up), at most until
    /// `deadline`; what it has then.
    pub fn wait(&self, up: bool, deadline: Instant) -> (Status, Option<Addressing>) {
        let mut state = self.state.lock().unwrap();
        loop {
            let ready = state.addressing.is_some() && (!up || state.status == Status::Up);
            let now = Instant::now();
            if ready || now >= deadline {
                return (state.status, state.addressing.clone());
            }
            state = self.changed.wait_timeout(state, deadline - now).unwrap().0;
        }
    }

    /// Why the tunnel cannot carry something right now, for an error message.
    pub fn why_not(&self) -> String {
        let state = self.state.lock().unwrap();
        match state.status {
            Status::Up => "the VPN is up".into(),
            Status::Connecting => format!("the VPN is not connected yet ({})", state.detail),
            Status::Down => format!("the VPN is down ({})", state.detail),
        }
    }
}

/// The IP packets a protocol carries, as the netstack hands them over.
pub trait Tunnel: Send + Sync {
    /// One IP packet from this end, to send through the tunnel.
    fn send(&self, packet: Vec<u8>);
    /// Ends the tunnel (the engine is stopping).
    fn stop(&self);
}

/// The protocols, by what their file looks like.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    WireGuard,
    OpenVpn,
    Ikev2,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::WireGuard => "WireGuard",
            Kind::OpenVpn => "OpenVPN",
            Kind::Ikev2 => "IKEv2",
        }
    }

    /// wg-quick's `[Interface]`; OpenVPN's `client`, `remote` or an inline `<ca>`; swanctl.conf's
    /// `connections {`, ipsec.conf's `conn NAME` or `config setup`, an Apple .mobileconfig, a
    /// strongSwan .sswan.
    pub fn detect(text: &str) -> Option<Kind> {
        if ikev2::config::is_mobileconfig(text) || ikev2::config::is_sswan(text) {
            return Some(Kind::Ikev2);
        }
        let mut words = text.lines().map(|line| line.trim()).filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'));
        words.find_map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower == "[interface]" || lower == "[peer]" {
                return Some(Kind::WireGuard);
            }
            if lower == "connections" || (lower.starts_with("connections") && lower["connections".len()..].trim_start().starts_with('{')) {
                return Some(Kind::Ikev2);
            }
            if lower.starts_with("conn ") || lower == "config setup" {
                return Some(Kind::Ikev2);
            }
            let first = lower.split_whitespace().next().unwrap_or("");
            matches!(first, "client" | "remote" | "dev" | "proto" | "<ca>" | "tls-client" | "auth-user-pass").then_some(Kind::OpenVpn)
        })
    }
}

/// What starts a VPN: its file, and what the file does not hold.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// The configuration text, and the file it came from (relative paths in it are relative to
    /// its folder; None: given as text, e.g. by the app).
    pub text: String,
    pub path: Option<PathBuf>,
    /// The user name and password for a server that asks for them (OpenVPN's auth-user-pass),
    /// when the file does not name a file that has them.
    pub username: Option<String>,
    pub password: Option<String>,
    /// DNS servers to use instead of the tunnel's own.
    pub dns: Vec<IpAddr>,
}

impl Settings {
    pub fn from_file(path: &Path) -> Result<Settings> {
        let bytes = std::fs::read(path).with_context(|| format!("reading the VPN configuration {}", path.display()))?;
        // (A signed .mobileconfig is CMS around its XML: read as text, the XML is still there.)
        let text = String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        Ok(Settings { text, path: Some(path.to_path_buf()), ..Settings::default() })
    }

    /// The name of its file, or of its kind.
    pub fn label(&self) -> String {
        self.path
            .as_ref()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "inline configuration".into())
    }

    /// A path the file names, relative to the file's folder.
    pub fn resolve(&self, name: &str) -> PathBuf {
        let path = Path::new(name);
        match (&self.path, path.is_absolute()) {
            (Some(file), false) => file.parent().unwrap_or(Path::new(".")).join(path),
            _ => path.to_path_buf(),
        }
    }
}

/// A running VPN: the tunnel, the stack inside it, and its resolver.
pub struct Vpn {
    pub kind: Kind,
    pub label: String,
    link: Arc<Link>,
    netstack: Arc<netstack::Netstack>,
    tunnel: Arc<dyn Tunnel>,
    resolver: dns::Resolver,
}

/// The VPNs running, for stop_all.
static RUNNING: Mutex<Vec<Weak<Vpn>>> = Mutex::new(Vec::new());

/// Ends every VPN's tunnel before the engine exits (it leaves with process::exit, which runs no
/// destructors): each tells its server, so the server lets the session go at once (OpenVPN's
/// exit notice, IKEv2's Delete).
pub fn stop_all() {
    let running: Vec<Arc<Vpn>> = RUNNING.lock().unwrap().iter().filter_map(Weak::upgrade).collect();
    for vpn in running {
        vpn.tunnel.stop();
    }
}

/// How long a connection or a name waits for a tunnel that is not up yet.
const WAIT_FOR_TUNNEL: Duration = Duration::from_secs(15);
/// The least a connection through the tunnel is given: a WireGuard peer that lost its session
/// (it restarted) is noticed only when 15 s of data go unanswered (KeepaliveTimeout +
/// RekeyTimeout), and a new handshake follows; the SYN sent next, after TCP's backoff (1, 3, 7,
/// 15, 31 s), must still be in time. (Linux gives a connect 127 s.)
const TUNNEL_CONNECT: Duration = Duration::from_secs(60);

impl Vpn {
    /// Reads the configuration and starts connecting; the tunnel comes up in the background.
    pub fn start(settings: Settings, observer: Option<Observer>) -> Result<Arc<Vpn>> {
        let Some(kind) = Kind::detect(&settings.text) else {
            bail!(
                "{}: not a WireGuard (wg-quick: [Interface], [Peer]), OpenVPN (.ovpn: client, remote) or IKEv2 (strongSwan's swanctl.conf: connections {{ }}, ipsec.conf: conn NAME) configuration",
                settings.label()
            );
        };
        let label = settings.label();
        let link = Link::new(observer);
        let tunnel_slot: Arc<OnceLock<Arc<dyn Tunnel>>> = Arc::new(OnceLock::new());
        let to_tunnel = {
            let slot = tunnel_slot.clone();
            Arc::new(move |packet: Vec<u8>| {
                if let Some(tunnel) = slot.get() {
                    tunnel.send(packet);
                }
            })
        };
        let netstack = netstack::Netstack::start(to_tunnel)?;
        let _ = link.netstack.set(netstack.clone());
        let deliver = {
            let netstack = netstack.clone();
            Arc::new(move |packet: Vec<u8>| netstack.deliver(packet)) as Arc<dyn Fn(Vec<u8>) + Send + Sync>
        };
        let tunnel: Arc<dyn Tunnel> = match kind {
            Kind::WireGuard => {
                let config = wireguard::config::parse(&settings.text).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
                wireguard::Device::start(config, &settings, link.clone(), deliver)?
            }
            Kind::OpenVpn => {
                let config = openvpn::config::parse(&settings.text, &settings).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
                openvpn::Client::start(config, &settings, link.clone(), deliver)?
            }
            Kind::Ikev2 => {
                let config = ikev2::config::parse(&settings.text, &settings).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
                ikev2::Client::start(config, &settings, link.clone(), deliver)?
            }
        };
        let _ = tunnel_slot.set(tunnel.clone());
        let resolver = dns::Resolver::new(settings.dns.clone());
        let vpn = Arc::new(Vpn { kind, label, link, netstack, tunnel, resolver });
        let mut running = RUNNING.lock().unwrap();
        running.retain(|v| v.strong_count() > 0);
        running.push(Arc::downgrade(&vpn));
        Ok(vpn)
    }

    /// Waits at most `timeout` for the tunnel to be up; its state then.
    pub fn wait_up(&self, timeout: Duration) -> (Status, String) {
        self.link.wait(true, Instant::now() + timeout);
        self.link.status()
    }

    /// "WireGuard (wg0.conf)".
    pub fn describe(&self) -> String {
        format!("{} ({})", self.kind.name(), self.label)
    }

    /// The addressing it waits for (at most `deadline`), or why there is none.
    fn addressing(&self, deadline: Instant) -> io::Result<Addressing> {
        match self.link.wait(false, deadline) {
            (_, Some(addressing)) => Ok(addressing),
            (_, None) => Err(io::Error::new(io::ErrorKind::NotConnected, self.link.why_not())),
        }
    }

    /// Is `ip` among the destinations the tunnel carries?
    fn route(&self, addressing: &Addressing, ip: IpAddr) -> io::Result<()> {
        if addressing.routes.iter().any(|route| route.contains(ip)) {
            return Ok(());
        }
        let routes: Vec<String> = addressing.routes.iter().map(Cidr::to_string).collect();
        Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            format!("{ip} is outside the VPN (it carries {})", if routes.is_empty() { "nothing".into() } else { routes.join(", ") }),
        ))
    }

    /// A TCP connection to `address` through the tunnel.
    pub fn connect(&self, address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + timeout.max(TUNNEL_CONNECT);
        let addressing = self.addressing(Instant::now() + WAIT_FOR_TUNNEL.min(timeout))?;
        self.route(&addressing, address.ip())?;
        self.netstack.connect(address, deadline).map_err(|error| match error.kind() {
            io::ErrorKind::TimedOut => match self.link.status().0 {
                Status::Up => error,
                _ => io::Error::new(io::ErrorKind::TimedOut, format!("connection timed out: {}", self.link.why_not())),
            },
            _ => error,
        })
    }

    /// A name's addresses, from the tunnel's DNS servers (IPv4 only unless `ipv6`).
    pub fn resolve(&self, name: &str, ipv6: bool) -> io::Result<Vec<IpAddr>> {
        let addressing = self.addressing(Instant::now() + WAIT_FOR_TUNNEL)?;
        let servers: Vec<IpAddr> = if self.resolver.servers.is_empty() { addressing.dns.clone() } else { self.resolver.servers.clone() };
        if servers.is_empty() {
            let hint = match self.kind {
                Kind::WireGuard => "wg-quick: DNS = ...",
                Kind::OpenVpn => "the server pushes none: dhcp-option DNS",
                Kind::Ikev2 => "the server gives none: its attributes' dns",
            };
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} gives no DNS server ({hint}; --vpn-dns IP names one)", self.describe())));
        }
        for server in &servers {
            self.route(&addressing, *server).map_err(|e| io::Error::new(e.kind(), format!("the DNS server {e}")))?;
        }
        let ipv6 = ipv6 && addressing.addresses.iter().any(|address| address.address.is_ipv6());
        self.resolver.resolve(&self.netstack, &servers, &addressing.search, name, ipv6).map_err(|error| match self.link.status().0 {
            Status::Up => error,
            _ if error.kind() == io::ErrorKind::TimedOut || error.to_string().contains("timed out") => {
                io::Error::new(io::ErrorKind::TimedOut, format!("{error} ({})", self.link.why_not()))
            }
            _ => error,
        })
    }

    /// One echo request through the tunnel: its round trip, or None without a reply.
    pub fn ping(&self, ip: Ipv4Addr, payload: &[u8], timeout: Duration) -> io::Result<Option<Duration>> {
        let addressing = self.addressing(Instant::now() + WAIT_FOR_TUNNEL.min(timeout))?;
        self.route(&addressing, IpAddr::V4(ip))?;
        self.netstack.ping(ip, payload, Instant::now() + timeout)
    }
}

impl Drop for Vpn {
    fn drop(&mut self) {
        self.tunnel.stop();
        self.netstack.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs_hold_their_addresses() {
        let net = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(net.contains("10.1.200.3".parse().unwrap()));
        assert!(!net.contains("10.2.0.1".parse().unwrap()));
        assert!(net.contains("::ffff:10.1.0.9".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(!Cidr::parse("0.0.0.0/0").unwrap().contains("::1".parse().unwrap()));
        assert!(Cidr::parse("::/0").unwrap().contains("2001:db8::1".parse().unwrap()));
        assert_eq!(Cidr::parse("10.0.0.7/24").unwrap().network().to_string(), "10.0.0.0/24");
        assert_eq!(Cidr::parse("192.168.1.1").unwrap().prefix, 32);
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("example.com/8").is_err());
        let routes = [Cidr::parse("0.0.0.0/0").unwrap(), Cidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(longest_match(routes, "10.0.0.1".parse().unwrap()).unwrap().0, 1);
        assert_eq!(longest_match(routes, "1.1.1.1".parse().unwrap()).unwrap().0, 0);
    }

    #[test]
    fn base64_round_trips() {
        for bytes in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0xff; 32]] {
            assert_eq!(base64_decode(&base64_encode(bytes)).unwrap(), bytes);
        }
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert!(base64_decode("a*b").is_none());
    }

    #[test]
    fn kinds_by_their_files() {
        assert_eq!(Kind::detect("# x\n[Interface]\nPrivateKey = k\n"), Some(Kind::WireGuard));
        assert_eq!(Kind::detect("client\ndev tun\nremote vpn.example.com 1194\n"), Some(Kind::OpenVpn));
        assert_eq!(Kind::detect("; comment\nremote 1.2.3.4 443 tcp\n"), Some(Kind::OpenVpn));
        assert_eq!(Kind::detect("connections {\n  home {\n    remote_addrs = vpn\n  }\n}\n"), Some(Kind::Ikev2));
        assert_eq!(Kind::detect("# x\nconfig setup\n\nconn home\n    right=vpn\n"), Some(Kind::Ikev2));
        assert_eq!(Kind::detect("conn home\n    right=vpn\n"), Some(Kind::Ikev2));
        assert_eq!(Kind::detect("{\"type\": \"ikev2-eap\", \"remote\": {\"addr\": \"vpn\"}}"), Some(Kind::Ikev2));
        assert_eq!(Kind::detect("<?xml?><plist><dict><key>PayloadContent</key></dict></plist>"), Some(Kind::Ikev2));
        assert_eq!(Kind::detect("hello\n"), None);
    }
}
