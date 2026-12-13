//! OpenVPN, the client's side, as openvpn 2.x speaks it (ssl.c, ssl_pkt.c, reliable.c,
//! push.c, forward.c), with the netstack as its tun device:
//!
//!   control channel  P_CONTROL_* packets with this end's session id, the ACKs and a message
//!                    packet id, made reliable here (reliable.c: a window, ACKs, retransmission
//!                    with backoff), wrapped by tls-auth / tls-crypt / tls-crypt-v2 (crypto.rs)
//!                    and carrying TLS (rustls, tls.rs); one TLS session per key id
//!   key method 2     both sides' randoms, this end's options string, the user name and
//!                    password, and peer info (IV_VER, IV_PROTO, IV_CIPHERS, …); then
//!                    PUSH_REQUEST, and the server's PUSH_REPLY: address, routes, DNS, cipher,
//!                    peer-id, ping, compression, key-derivation tls-ekm, auth-token
//!   data channel     P_DATA_V1 / P_DATA_V2 (peer-id) with the negotiated cipher; keys from the
//!                    TLS exporter (EKM) or the TLS 1.0 PRF; ping and ping-restart; the server's
//!                    OCC exit notice
//!   renegotiation    a soft reset with the next key id, from either side (reneg-sec), the old
//!                    key kept for receiving 60 s
//!   transport        UDP, or TCP with each packet's length first; the remotes in turn, again
//!                    after connect-retry (5 s, doubling to 5 min); an AUTH_FAILED stops it
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod config;
pub mod crypto;
pub mod tls;

use self::config::{Config, ControlWrap, Proto, Remote};
use self::crypto::{Cipher, DataKey, Framing, Key2, Wrap};
use super::wireguard::noise::ReplayFilter;
use super::{Addressing, Cidr, Link, Settings, Status, Tunnel};

const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
const P_CONTROL_HARD_RESET_CLIENT_V3: u8 = 10;
const P_CONTROL_SOFT_RESET_V1: u8 = 3;
const P_CONTROL_V1: u8 = 4;
const P_ACK_V1: u8 = 5;
const P_DATA_V1: u8 = 6;
const P_DATA_V2: u8 = 9;
const P_CONTROL_WKC_V1: u8 = 11;

const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];
const OCC_MAGIC: [u8; 16] = [0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c];
const OCC_EXIT: u8 = 6;
const EARLY_NEG_START: u32 = 0x0f00_0000;

/// The control channel's window and its retransmission (reliable.c, tls-timeout 2).
const WINDOW: usize = 6;
const RETRANSMIT_FIRST: Duration = Duration::from_secs(2);
const RETRANSMIT_MAX: Duration = Duration::from_secs(60);
/// TLS bytes per control packet (what fits a packet with every header).
const CONTROL_CHUNK: usize = 1100;
/// The old key is still taken this long after a new one (transition-window).
const TRANSITION: Duration = Duration::from_secs(60);
/// Waiting for the server's first answer before trying the next remote.
const FIRST_ANSWER: Duration = Duration::from_secs(15);
const PUSH_REQUEST_EVERY: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(50);

/// How packets reach the server.
#[derive(Clone)]
enum Out {
    Udp(Arc<UdpSocket>),
    Tcp(Arc<Mutex<TcpStream>>),
}

impl Out {
    fn send(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Out::Udp(socket) => socket.send(packet).map(|_| ()),
            Out::Tcp(stream) => {
                let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(packet);
                stream.lock().unwrap().write_all(&framed)
            }
        }
    }
}

/// What the netstack's packets go out with.
struct DataPath {
    out: Out,
    key_id: u8,
    key: DataKey,
    packet_id: u32,
    peer_id: Option<u32>,
    framing: Framing,
    last_sent: Instant,
}

impl DataPath {
    /// One payload (an IP packet, a ping, an OCC message), in the compression framing first.
    fn send(&mut self, payload: &[u8]) {
        let payload = self.framing.frame(payload);
        let payload = &payload[..];
        self.packet_id = self.packet_id.wrapping_add(1);
        let header: Vec<u8> = match self.peer_id {
            Some(peer) => {
                let word = ((P_DATA_V2 as u32) << 3 | self.key_id as u32) << 24 | (peer & 0xff_ffff);
                word.to_be_bytes().to_vec()
            }
            None => vec![P_DATA_V1 << 3 | self.key_id],
        };
        let packet = self.key.seal(&header, self.packet_id, payload);
        let _ = self.out.send(&packet);
        self.last_sent = Instant::now();
    }
}

struct Shared {
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    data: Mutex<Option<DataPath>>,
    stopped: AtomicBool,
}

pub struct Client {
    shared: Arc<Shared>,
}

impl Client {
    pub fn start(config: Config, settings: &Settings, link: Arc<Link>, deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> anyhow::Result<Arc<Client>> {
        let label = settings.label();
        for ignored in &config.ignored {
            eprintln!("collabo-core: {label}: {ignored} acts on this computer; the engine's tunnel does not run it");
        }
        for unknown in &config.unknown {
            eprintln!("collabo-core: {label}: {unknown} is not an option the engine's OpenVPN client knows; left out");
        }
        let tls = tls::client_config(&config).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
        let shared = Arc::new(Shared { link, deliver, data: Mutex::new(None), stopped: AtomicBool::new(false) });
        let runner = shared.clone();
        std::thread::Builder::new().name("openvpn".into()).spawn(move || run(runner, config, tls))?;
        Ok(Arc::new(Client { shared }))
    }
}

impl Tunnel for Client {
    fn send(&self, packet: Vec<u8>) {
        if let Some(data) = self.shared.data.lock().unwrap().as_mut() {
            data.send(&packet);
        }
    }

    fn stop(&self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        if let Some(data) = self.shared.data.lock().unwrap().as_mut() {
            // explicit-exit-notify's OCC exit, so the server lets the session go at once.
            let mut exit = OCC_MAGIC.to_vec();
            exit.push(OCC_EXIT);
            data.send(&exit);
        }
    }
}

/// Why a session ended.
enum Ended {
    /// Try again (the next remote, after connect-retry).
    Retry(String),
    /// The server refused this end's credentials or said HALT: stop.
    Stop(String),
    Stopped,
}

fn run(shared: Arc<Shared>, config: Config, tls: Arc<rustls::ClientConfig>) {
    let mut remotes = config.remotes.clone();
    if config.remote_random {
        for i in (1..remotes.len()).rev() {
            remotes.swap(i, rand::random_range(0..=i));
        }
    }
    let mut backoff = Duration::from_secs(config.connect_retry as u64);
    let mut attempts = 0u32;
    let mut auth_token: Option<String> = None;
    loop {
        for remote in &remotes {
            if shared.stopped.load(Ordering::Relaxed) {
                return;
            }
            let started = Instant::now();
            let ended = Session::run(&shared, &config, &tls, remote, &mut auth_token);
            *shared.data.lock().unwrap() = None;
            match ended {
                Ended::Stopped => return,
                Ended::Stop(reason) => {
                    shared.link.set(Status::Down, reason);
                    return;
                }
                Ended::Retry(reason) => {
                    shared.link.set(Status::Down, format!("{reason}; connecting again"));
                    // A session that lasted is no reason to wait long.
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = Duration::from_secs(config.connect_retry as u64);
                    }
                }
            }
            attempts += 1;
            if config.connect_retry_max > 0 && attempts >= config.connect_retry_max * remotes.len() as u32 {
                shared.link.set(Status::Down, format!("{} tries, as connect-retry-max says; stopped", attempts));
                return;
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

/// One control-channel message on its way: kept until acknowledged.
struct Outgoing {
    opcode: u8,
    payload: Vec<u8>,
    sent: Option<Instant>,
    timeout: Duration,
}

/// One TLS session (key id) on the control channel.
struct KeyState {
    key_id: u8,
    tls: rustls::ClientConnection,
    send_next: u32,
    unacked: BTreeMap<u32, Outgoing>,
    queued: VecDeque<(u8, Vec<u8>)>,
    receive_next: u32,
    received: BTreeMap<u32, (u8, Vec<u8>)>,
    acks: Vec<u32>,
    plaintext: Vec<u8>,
    /// The server's reset arrived (key 0) / ours was sent (a soft reset): TLS may begin.
    started: bool,
    km2_sent: bool,
    server_randoms: Option<([u8; 32], [u8; 32])>,
    pre_master: [u8; 48],
    randoms: ([u8; 32], [u8; 32]),
    created: Instant,
    established: Option<Instant>,
    keys_made: bool,
}

impl KeyState {
    fn new(key_id: u8, tls: &Arc<rustls::ClientConfig>) -> Result<KeyState, String> {
        let name = rustls::pki_types::ServerName::try_from("openvpn-server").unwrap();
        Ok(KeyState {
            key_id,
            tls: rustls::ClientConnection::new(tls.clone(), name).map_err(|e| e.to_string())?,
            send_next: 0,
            unacked: BTreeMap::new(),
            queued: VecDeque::new(),
            receive_next: 0,
            received: BTreeMap::new(),
            acks: Vec::new(),
            plaintext: Vec::new(),
            started: false,
            km2_sent: false,
            server_randoms: None,
            pre_master: rand::random(),
            randoms: (rand::random(), rand::random()),
            created: Instant::now(),
            established: None,
            keys_made: false,
        })
    }
}

/// What the server's PUSH_REPLY (and the configuration) settle.
#[derive(Clone)]
struct Negotiated {
    cipher: Cipher,
    ekm: bool,
    peer_id: Option<u32>,
    framing: Framing,
    ping: Option<u32>,
    ping_restart: Option<u32>,
}

struct Session<'a> {
    shared: &'a Shared,
    config: &'a Config,
    tls: &'a Arc<rustls::ClientConfig>,
    remote: &'a Remote,
    address: SocketAddr,
    out: Out,
    udp: Option<Arc<UdpSocket>>,
    tcp: Option<TcpStream>,
    tcp_buffer: Vec<u8>,
    wrap: Wrap,
    wkc: Option<Vec<u8>>,
    resend_wkc: bool,
    wrap_packet_id: u32,
    wrap_replay: ReplayFilter,
    session_id: [u8; 8],
    remote_session_id: Option<[u8; 8]>,
    keys: Vec<KeyState>,
    data_keys: HashMap<u8, (DataKey, ReplayFilter, Instant)>,
    /// Data keys made from key ids older than the newest, and when they stop being taken.
    retiring: HashMap<u8, Instant>,
    negotiated: Option<Negotiated>,
    push: Vec<String>,
    pushed: bool,
    last_push_request: Option<Instant>,
    last_received: Instant,
    started: Instant,
    auth_token: &'a mut Option<String>,
    next_key_id: u8,
}

fn now_seconds() -> u32 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&((text.len() + 1) as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out.push(0);
}

impl<'a> Session<'a> {
    fn run(
        shared: &'a Shared,
        config: &'a Config,
        tls: &'a Arc<rustls::ClientConfig>,
        remote: &'a Remote,
        auth_token: &'a mut Option<String>,
    ) -> Ended {
        let proto = if remote.proto == Proto::Udp { "udp" } else { "tcp" };
        let name = format!("{}:{} ({proto})", remote.host, remote.port);
        shared.link.set(Status::Connecting, format!("connecting to {name}"));
        let addresses: Vec<SocketAddr> = match (remote.host.as_str(), remote.port).to_socket_addrs() {
            Ok(addresses) => addresses.collect(),
            Err(error) => return Ended::Retry(format!("cannot resolve {}: {error}", remote.host)),
        };
        let Some(address) = addresses.iter().find(|a| a.is_ipv4()).or(addresses.first()).copied() else {
            return Ended::Retry(format!("{} has no address", remote.host));
        };
        let (out, udp, tcp) = match remote.proto {
            Proto::Udp => {
                let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let socket = match UdpSocket::bind(bind).and_then(|s| s.connect(address).map(|_| s)) {
                    Ok(socket) => socket,
                    Err(error) => return Ended::Retry(format!("{name}: {error}")),
                };
                let _ = socket.set_read_timeout(Some(TICK));
                super::large_buffers(&socket);
                let socket = Arc::new(socket);
                (Out::Udp(socket.clone()), Some(socket), None)
            }
            Proto::Tcp => match TcpStream::connect_timeout(&address, Duration::from_secs(10)) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(TICK));
                    let writer = match stream.try_clone() {
                        Ok(writer) => writer,
                        Err(error) => return Ended::Retry(format!("{name}: {error}")),
                    };
                    (Out::Tcp(Arc::new(Mutex::new(writer))), None, Some(stream))
                }
                Err(error) => return Ended::Retry(format!("{name}: {error}")),
            },
        };
        let (wrap, wkc) = match &config.wrap {
            ControlWrap::None => (Wrap::None, None),
            ControlWrap::Auth(key, direction) => (Wrap::tls_auth(key, *direction, config.auth), None),
            ControlWrap::Crypt(key) => (Wrap::tls_crypt(key), None),
            ControlWrap::CryptV2(key, wkc) => (Wrap::tls_crypt(key), Some(wkc.clone())),
        };
        let mut session = Session {
            shared,
            config,
            tls,
            remote,
            address,
            out,
            udp,
            tcp,
            tcp_buffer: Vec::new(),
            wrap_packet_id: if wkc.is_some() { EARLY_NEG_START } else { 0 },
            wrap,
            wkc,
            resend_wkc: false,
            wrap_replay: ReplayFilter::default(),
            session_id: rand::random(),
            remote_session_id: None,
            keys: Vec::new(),
            data_keys: HashMap::new(),
            retiring: HashMap::new(),
            negotiated: None,
            push: Vec::new(),
            pushed: false,
            last_push_request: None,
            last_received: Instant::now(),
            started: Instant::now(),
            auth_token,
            next_key_id: 1,
        };
        match session.serve(&name) {
            Ok(ended) | Err(ended) => ended,
        }
    }

    fn name(&self) -> String {
        let proto = if self.remote.proto == Proto::Udp { "udp" } else { "tcp" };
        if self.remote.host.parse::<IpAddr>().is_ok() {
            format!("{} ({proto})", self.address)
        } else {
            format!("{} ({}, {proto})", self.address, self.remote.host)
        }
    }

    fn serve(&mut self, name: &str) -> Result<Ended, Ended> {
        let mut key = KeyState::new(0, self.tls).map_err(Ended::Stop)?;
        let reset = if self.wkc.is_some() { P_CONTROL_HARD_RESET_CLIENT_V3 } else { P_CONTROL_HARD_RESET_CLIENT_V2 };
        key.queued.push_back((reset, Vec::new()));
        self.keys.push(key);
        self.shared.link.set(Status::Connecting, format!("TLS with {}", self.name()));
        let mut buffer = vec![0u8; 65536];
        loop {
            if self.shared.stopped.load(Ordering::Relaxed) {
                return Ok(Ended::Stopped);
            }
            // What arrived.
            let mut packets = Vec::new();
            match self.receive(&mut buffer, &mut packets) {
                Ok(()) => {}
                Err(error) => return Err(Ended::Retry(format!("{name}: {error}"))),
            }
            for packet in packets {
                self.packet(&packet)?;
            }
            self.progress()?;
            self.timers(name)?;
            self.transmit();
        }
    }

    fn receive(&mut self, buffer: &mut [u8], packets: &mut Vec<Vec<u8>>) -> io::Result<()> {
        if let Some(socket) = &self.udp {
            loop {
                match socket.recv(buffer) {
                    Ok(length) => packets.push(buffer[..length].to_vec()),
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        return Err(io::Error::new(error.kind(), "nothing answers there (connection refused)"));
                    }
                    Err(error) => return Err(error),
                }
                if packets.len() >= 256 {
                    break;
                }
                let _ = socket.set_nonblocking(true);
            }
            let _ = socket.set_nonblocking(false);
            return Ok(());
        }
        let stream = self.tcp.as_mut().unwrap();
        match stream.read(buffer) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::ConnectionReset, "the server closed the connection")),
            Ok(length) => self.tcp_buffer.extend_from_slice(&buffer[..length]),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(error) => return Err(error),
        }
        while self.tcp_buffer.len() >= 2 {
            let length = u16::from_be_bytes([self.tcp_buffer[0], self.tcp_buffer[1]]) as usize;
            if self.tcp_buffer.len() < 2 + length {
                break;
            }
            packets.push(self.tcp_buffer[2..2 + length].to_vec());
            self.tcp_buffer.drain(..2 + length);
        }
        Ok(())
    }

    // ---- what arrives ------------------------------------------------------------------

    fn packet(&mut self, packet: &[u8]) -> Result<(), Ended> {
        let Some(&first) = packet.first() else { return Ok(()) };
        let (opcode, key_id) = (first >> 3, first & 7);
        if opcode == P_DATA_V1 || opcode == P_DATA_V2 {
            return self.data(packet, opcode, key_id);
        }
        if packet.len() < 9 {
            return Ok(());
        }
        let Some((wrap_pid, rest)) = self.wrap.unwrap(packet) else { return Ok(()) };
        if !matches!(self.wrap, Wrap::None) && !self.wrap_replay.validate(wrap_pid as u64, u64::MAX) {
            return Ok(());
        }
        let sid: [u8; 8] = packet[1..9].try_into().unwrap();
        match self.remote_session_id {
            None if opcode == P_CONTROL_HARD_RESET_SERVER_V2 => self.remote_session_id = Some(sid),
            Some(known) if known == sid => {}
            _ => return Ok(()),
        }
        // ACKs, then (for all but P_ACK_V1) the message's own packet id and payload.
        let mut at = 0;
        let count = *rest.get(at).unwrap_or(&0) as usize;
        at += 1;
        let mut acked = Vec::new();
        for _ in 0..count {
            let Some(pid) = rest.get(at..at + 4) else { return Ok(()) };
            acked.push(u32::from_be_bytes(pid.try_into().unwrap()));
            at += 4;
        }
        if count > 0 {
            if rest.get(at..at + 8) != Some(&self.session_id[..]) {
                return Ok(());
            }
            at += 8;
        }
        self.last_received = Instant::now();
        if opcode == P_CONTROL_SOFT_RESET_V1 && !self.keys.iter().any(|k| k.key_id == key_id) {
            // The server renegotiates: a new TLS session for this key id.
            let mut key = KeyState::new(key_id, self.tls).map_err(Ended::Stop)?;
            key.started = true;
            self.keys.push(key);
        }
        let Some(key) = self.keys.iter_mut().find(|k| k.key_id == key_id) else { return Ok(()) };
        for pid in acked {
            key.unacked.remove(&pid);
        }
        if opcode == P_ACK_V1 {
            return Ok(());
        }
        let Some(pid) = rest.get(at..at + 4).map(|p| u32::from_be_bytes(p.try_into().unwrap())) else { return Ok(()) };
        at += 4;
        if !key.acks.contains(&pid) {
            key.acks.push(pid);
        }
        if pid >= key.receive_next && pid < key.receive_next + 64 {
            key.received.entry(pid).or_insert((opcode, rest[at..].to_vec()));
        }
        while let Some((opcode, payload)) = key.received.remove(&key.receive_next) {
            key.receive_next += 1;
            match opcode {
                P_CONTROL_HARD_RESET_SERVER_V2 => {
                    key.started = true;
                    // Early negotiation's TLVs (tls-crypt-v2): the server may want the wrapped key again.
                    let mut tlv = &payload[..];
                    while tlv.len() >= 4 {
                        let (kind, length) = (u16::from_be_bytes([tlv[0], tlv[1]]), u16::from_be_bytes([tlv[2], tlv[3]]) as usize);
                        if kind == 1 && length == 2 && tlv.len() >= 6 && u16::from_be_bytes([tlv[4], tlv[5]]) & 1 != 0 {
                            self.resend_wkc = true;
                        }
                        tlv = tlv.get(4 + length..).unwrap_or(&[]);
                    }
                }
                P_CONTROL_V1 | P_CONTROL_WKC_V1 => {
                    let mut reader = &payload[..];
                    while !reader.is_empty() {
                        if key.tls.read_tls(&mut reader).is_err() {
                            break;
                        }
                    }
                    if let Err(error) = key.tls.process_new_packets() {
                        let _ = key.tls.write_tls(&mut Vec::new());
                        return Err(Ended::Retry(format!("TLS with {}: {error}", self.remote.host)));
                    }
                    let mut chunk = vec![0u8; 16384];
                    loop {
                        match key.tls.reader().read(&mut chunk) {
                            Ok(0) => break,
                            Ok(length) => key.plaintext.extend_from_slice(&chunk[..length]),
                            Err(_) => break,
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn data(&mut self, packet: &[u8], opcode: u8, key_id: u8) -> Result<(), Ended> {
        let header_length = if opcode == P_DATA_V2 { 4 } else { 1 };
        if packet.len() < header_length {
            return Ok(());
        }
        let Some((key, replay, _)) = self.data_keys.get_mut(&key_id) else { return Ok(()) };
        let Some((pid, payload)) = key.open(&packet[..header_length], &packet[header_length..]) else { return Ok(()) };
        if !replay.validate(pid as u64, u32::MAX as u64) {
            return Ok(());
        }
        self.last_received = Instant::now();
        let framing = self.negotiated.as_ref().map(|n| n.framing).unwrap_or(self.config.framing);
        let Some(payload) = framing.unframe(payload) else { return Ok(()) };
        if payload == PING {
            return Ok(());
        }
        if payload.len() >= 17 && payload[..16] == OCC_MAGIC {
            if payload[16] == OCC_EXIT {
                return Err(Ended::Retry(format!("{} is going away (it said so)", self.remote.host)));
            }
            return Ok(());
        }
        if !payload.is_empty() {
            (self.shared.deliver)(payload);
        }
        Ok(())
    }

    // ---- TLS and what goes in it ---------------------------------------------------------

    fn progress(&mut self) -> Result<(), Ended> {
        for index in 0..self.keys.len() {
            if !self.keys[index].started {
                continue;
            }
            if !self.keys[index].tls.is_handshaking() && !self.keys[index].km2_sent {
                let message = self.key_method_2(index);
                let key = &mut self.keys[index];
                let _ = key.tls.writer().write_all(&message);
                key.km2_sent = true;
                key.established = Some(Instant::now());
            }
            // The server's key method 2 message: everything that came in one piece.
            if self.keys[index].km2_sent && self.keys[index].server_randoms.is_none() && self.keys[index].plaintext.len() >= 4 + 1 + 64 + 2 {
                let plaintext = std::mem::take(&mut self.keys[index].plaintext);
                if plaintext[..4] != [0, 0, 0, 0] || plaintext[4] != 2 {
                    return Err(Ended::Retry("the server's key method 2 message is not one".into()));
                }
                let random1: [u8; 32] = plaintext[5..37].try_into().unwrap();
                let random2: [u8; 32] = plaintext[37..69].try_into().unwrap();
                self.keys[index].server_randoms = Some((random1, random2));
                if self.keys[index].key_id != 0 || self.negotiated.is_some() {
                    self.make_keys(index)?;
                }
            }
            // Text messages, each ending in a NUL.
            if self.keys[index].server_randoms.is_some() {
                while let Some(end) = self.keys[index].plaintext.iter().position(|b| *b == 0) {
                    let message: Vec<u8> = self.keys[index].plaintext.drain(..=end).collect();
                    let text = String::from_utf8_lossy(&message[..message.len() - 1]).into_owned();
                    self.control_message(&text)?;
                }
            }
            // TLS's output into control packets.
            let mut outgoing = Vec::new();
            while self.keys[index].tls.wants_write() {
                if self.keys[index].tls.write_tls(&mut outgoing).is_err() {
                    break;
                }
            }
            let key = &mut self.keys[index];
            for chunk in outgoing.chunks(CONTROL_CHUNK) {
                key.queued.push_back((P_CONTROL_V1, chunk.to_vec()));
            }
        }
        // Ask for the configuration once the first key is up, again every 5 s until it comes.
        let ready = self.keys.iter().any(|k| k.key_id == 0 && k.server_randoms.is_some());
        if ready && !self.pushed && self.last_push_request.is_none_or(|t| t.elapsed() >= PUSH_REQUEST_EVERY) {
            self.last_push_request = Some(Instant::now());
            if let Some(key) = self.keys.iter_mut().find(|k| k.key_id == 0) {
                let _ = key.tls.writer().write_all(b"PUSH_REQUEST\0");
                let mut outgoing = Vec::new();
                while key.tls.wants_write() && key.tls.write_tls(&mut outgoing).is_ok() {}
                for chunk in outgoing.chunks(CONTROL_CHUNK) {
                    key.queued.push_back((P_CONTROL_V1, chunk.to_vec()));
                }
            }
        }
        Ok(())
    }

    fn key_method_2(&self, index: usize) -> Vec<u8> {
        let key = &self.keys[index];
        let mut message = vec![0, 0, 0, 0, 2];
        message.extend_from_slice(&key.pre_master);
        message.extend_from_slice(&key.randoms.0);
        message.extend_from_slice(&key.randoms.1);
        let cipher = self.config.cipher.unwrap_or(Cipher::Aes256Gcm);
        let auth = if cipher.is_aead() { "[null-digest]".to_string() } else { self.config.auth.name().to_string() };
        let proto = if self.remote.proto == Proto::Udp { "UDPv4" } else { "TCPv4_CLIENT" };
        let options = format!(
            "V4,dev-type tun,link-mtu {},tun-mtu {},proto {proto},cipher {},auth {auth},keysize {},key-method 2,tls-client",
            self.config.tun_mtu + 49,
            self.config.tun_mtu,
            cipher.name(),
            cipher.key_size() * 8
        );
        write_string(&mut message, &options);
        match (&self.config.credentials, self.auth_token.as_ref()) {
            (Some((user, _)), Some(token)) => {
                write_string(&mut message, user);
                write_string(&mut message, token);
            }
            (Some((user, password)), None) => {
                write_string(&mut message, user);
                write_string(&mut message, password);
            }
            _ => message.extend_from_slice(&[0, 0, 0, 0]),
        }
        let platform = if cfg!(target_os = "windows") {
            "win"
        } else if cfg!(target_os = "macos") {
            "mac"
        } else {
            "linux"
        };
        // DATA_V2 | TLS_KEY_EXPORT | CC_EXIT_NOTIFY | DNS_OPTION_V2. Without TLS_KEY_EXPORT
        // (COLLABO_OPENVPN_NO_EKM, for trying what a 2.4 or 2.5 server does) the keys come
        // from the PRF.
        let ekm = if std::env::var_os("COLLABO_OPENVPN_NO_EKM").is_some() { 0 } else { 1 << 3 };
        let iv_proto = (1 << 1) | ekm | (1 << 7) | (1 << 11);
        let ciphers: Vec<&str> = self.config.data_ciphers.iter().map(|c| c.name()).collect();
        let mut info = format!(
            "IV_VER=2.7.0\nIV_PLAT={platform}\nIV_PROTO={iv_proto}\nIV_NCP=2\nIV_CIPHERS={}\nIV_TCPNL=1\nIV_GUI_VER=collaboCore_{}\n",
            ciphers.join(":"),
            env!("CARGO_PKG_VERSION")
        );
        if self.config.compression {
            info.push_str("IV_LZ4=1\nIV_LZ4v2=1\nIV_LZO=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n");
        }
        write_string(&mut message, &info);
        message
    }

    /// The data channel's keys for a key id whose key method 2 is done.
    fn make_keys(&mut self, index: usize) -> Result<(), Ended> {
        let negotiated = self.negotiated.clone().expect("negotiated before the keys");
        let key = &mut self.keys[index];
        if key.keys_made {
            return Ok(());
        }
        let (server_random1, server_random2) = key.server_randoms.unwrap();
        let mut material = [0u8; 256];
        if negotiated.ekm {
            key.tls
                .export_keying_material(&mut material[..], b"EXPORTER-OpenVPN-datakeys", None)
                .map_err(|e| Ended::Retry(format!("TLS keying material: {e}")))?;
        } else {
            let mut master = [0u8; 48];
            crypto::tls1_prf(&key.pre_master, &[&b"OpenVPN master secret"[..], &key.randoms.0, &server_random1].concat(), &mut master);
            let seed = [&b"OpenVPN key expansion"[..], &key.randoms.1, &server_random2, &self.session_id, &self.remote_session_id.unwrap()].concat();
            crypto::tls1_prf(&master, &seed, &mut material);
        }
        let key2 = Key2::from_bytes(&material).unwrap();
        // The client sends with the first half (key-direction normal).
        let (send, receive) = key2.directions(Some(0));
        let key_id = key.key_id;
        key.keys_made = true;
        key.pre_master = [0; 48];
        self.data_keys.insert(key_id, (DataKey::new(negotiated.cipher, self.config.auth, receive), ReplayFilter::default(), Instant::now()));
        for (old, _) in self.data_keys.iter().filter(|(id, _)| **id != key_id) {
            self.retiring.entry(*old).or_insert(Instant::now() + TRANSITION);
        }
        let mut data = self.shared.data.lock().unwrap();
        *data = Some(DataPath {
            out: self.out.clone(),
            key_id,
            key: DataKey::new(negotiated.cipher, self.config.auth, send),
            packet_id: 0,
            peer_id: negotiated.peer_id,
            framing: negotiated.framing,
            last_sent: Instant::now(),
        });
        Ok(())
    }

    fn control_message(&mut self, text: &str) -> Result<(), Ended> {
        let (command, rest) = text.split_once(',').unwrap_or((text, ""));
        match command {
            "PUSH_REPLY" => {
                let mut more = false;
                for option in rest.split(',').map(str::trim).filter(|o| !o.is_empty()) {
                    match option {
                        "push-continuation 2" => more = true,
                        "push-continuation 1" => {}
                        option => self.push.push(option.to_string()),
                    }
                }
                if !more && !self.pushed {
                    self.pushed = true;
                    self.apply_push()?;
                }
            }
            "AUTH_FAILED" => {
                if rest.starts_with("TEMP") {
                    return Err(Ended::Retry(format!("the server refused for now: {rest}")));
                }
                *self.auth_token = None;
                let reason = if rest.is_empty() { String::new() } else { format!(" ({rest})") };
                return Err(Ended::Stop(format!("{} refused the user name or password (AUTH_FAILED{reason}); not trying again", self.remote.host)));
            }
            "RESTART" => return Err(Ended::Retry(format!("{} asked to reconnect", self.remote.host))),
            "HALT" => return Err(Ended::Stop(format!("{} said HALT; not trying again", self.remote.host))),
            _ => {}
        }
        Ok(())
    }

    /// The server's options: the data channel's and the tunnel's addressing.
    fn apply_push(&mut self) -> Result<(), Ended> {
        let config = self.config;
        let mut cipher: Option<Cipher> = None;
        let mut ekm = false;
        let mut peer_id = None;
        let mut framing = config.framing;
        let mut ping = config.ping;
        let mut ping_restart = config.ping_restart;
        let mut addresses: Vec<Cidr> = Vec::new();
        let mut routes: Vec<Cidr> = config.routes.clone();
        let mut dns: Vec<IpAddr> = config.dns.clone();
        let mut search = config.search.clone();
        let mut redirect = config.redirect_gateway;
        let mut redirect6 = false;
        let mut mtu = config.tun_mtu;
        for option in &self.push {
            let words = config::words(option);
            let word = |i: usize| words.get(i).map(String::as_str).unwrap_or("");
            match word(0) {
                "cipher" => cipher = Cipher::parse(word(1)),
                "key-derivation" if word(1) == "tls-ekm" => ekm = true,
                "protocol-flags" => ekm |= words.iter().any(|w| w == "tls-ekm"),
                "peer-id" => peer_id = word(1).parse().ok(),
                "ping" => ping = word(1).parse().ok(),
                "ping-restart" => ping_restart = word(1).parse().ok(),
                "tun-mtu" => mtu = word(1).parse().unwrap_or(mtu),
                "comp-lzo" => framing = Framing::Byte,
                "compress" => {
                    framing = match word(1) {
                        "" | "stub" | "lz4" => Framing::Swap,
                        "lzo" => Framing::Byte,
                        _ => Framing::V2,
                    }
                }
                "ifconfig" => {
                    if let Ok(local) = word(1).parse::<IpAddr>() {
                        match config::route(word(1), Some(word(2))).filter(|_| word(2).starts_with("255.")) {
                            // subnet: the address and its network
                            Some(network) => {
                                addresses.push(Cidr { address: local, prefix: network.prefix });
                                routes.push(network);
                            }
                            // net30 / p2p: the other end
                            None => {
                                addresses.push(Cidr { address: local, prefix: 32 });
                                if let Some(peer) = config::route(word(2), None) {
                                    routes.push(peer);
                                }
                            }
                        }
                    }
                }
                "ifconfig-ipv6" => {
                    if let Ok(cidr) = Cidr::parse(word(1)) {
                        addresses.push(cidr);
                        routes.push(cidr.network());
                    }
                }
                "route" if !config.route_nopull => {
                    if let Some(route) = config::route(word(1), words.get(2).map(String::as_str)) {
                        routes.push(route);
                    }
                }
                "route-ipv6" if !config.route_nopull => {
                    if let Some(route) = config::route(word(1), None) {
                        routes.push(route);
                    }
                }
                "route-gateway" => {
                    if let Some(gateway) = config::route(word(1), None) {
                        routes.push(gateway);
                    }
                }
                "redirect-gateway" | "redirect-private" if !config.route_nopull => {
                    redirect = true;
                    redirect6 |= words.iter().any(|w| w == "ipv6");
                }
                "dhcp-option" => match word(1).to_ascii_uppercase().as_str() {
                    "DNS" | "DNS6" => dns.extend(word(2).parse::<IpAddr>().ok()),
                    "DOMAIN" | "DOMAIN-SEARCH" => search.push(word(2).to_ascii_lowercase()),
                    _ => {}
                },
                // 2.6's `dns server N address A [A...]`, `dns search-domains D...`
                "dns" if word(1) == "server" && word(3) == "address" => {
                    dns.extend(words[4..].iter().filter_map(|a| a.split(['#', ' ']).next()?.trim_matches(['[', ']']).parse::<IpAddr>().ok()));
                }
                "dns" if word(1) == "search-domains" => search.extend(words[2..].iter().map(|d| d.to_ascii_lowercase())),
                "auth-token" => *self.auth_token = Some(word(1).to_string()),
                _ => {}
            }
        }
        if addresses.is_empty() {
            addresses.extend(config.ifconfig);
            if let Some(ifconfig) = config.ifconfig {
                routes.push(ifconfig.network());
            }
        }
        if addresses.is_empty() {
            return Err(Ended::Retry(format!("{} pushed no address (ifconfig)", self.remote.host)));
        }
        if redirect {
            routes.push(Cidr::parse("0.0.0.0/0").unwrap());
        }
        if redirect6 || (redirect && addresses.iter().any(|a| a.address.is_ipv6())) {
            routes.push(Cidr::parse("::/0").unwrap());
        }
        // A server that does not negotiate (2.3 and older) uses the configuration's `cipher`.
        let cipher = cipher.or(config.cipher).ok_or_else(|| {
            Ended::Stop(format!("{} pushed no cipher, and the configuration names none (cipher AES-256-CBC, ...)", self.remote.host))
        })?;
        self.negotiated = Some(Negotiated { cipher, ekm, peer_id, framing, ping, ping_restart });
        if let Some(index) = self.keys.iter().position(|k| k.key_id == 0) {
            self.make_keys(index)?;
        }
        // Through UDP, packets a little smaller than the link, so the server's own come in one piece.
        let mtu = if self.remote.proto == Proto::Udp { mtu.min(1400) } else { mtu };
        routes.dedup();
        let shown: Vec<String> = addresses.iter().map(Cidr::to_string).collect();
        self.shared.link.configure(Addressing { addresses, dns, search, routes, mtu });
        self.shared.link.set(Status::Up, format!("{} through {}, {}", shown.join(", "), self.name(), cipher.name()));
        Ok(())
    }

    // ---- timers ------------------------------------------------------------------------

    fn timers(&mut self, name: &str) -> Result<(), Ended> {
        let now = Instant::now();
        if self.remote_session_id.is_none() && now.duration_since(self.started) > FIRST_ANSWER {
            return Err(Ended::Retry(format!("no answer from {name}")));
        }
        for key in &self.keys {
            if key.established.is_none() && now.duration_since(key.created) > Duration::from_secs(self.config.hand_window as u64) {
                return Err(Ended::Retry(format!("TLS with {} did not finish in {} s (hand-window)", self.remote.host, self.config.hand_window)));
            }
        }
        if !self.pushed && now.duration_since(self.started) > Duration::from_secs(self.config.hand_window as u64 + 60) {
            return Err(Ended::Retry(format!("{} sent no configuration (PUSH_REPLY)", self.remote.host)));
        }
        if let Some(negotiated) = &self.negotiated {
            if let Some(restart) = negotiated.ping_restart.filter(|s| *s > 0) {
                if now.duration_since(self.last_received) > Duration::from_secs(restart as u64) {
                    return Err(Ended::Retry(format!("nothing from {} for {restart} s (ping-restart)", self.remote.host)));
                }
            }
            if let Some(ping) = negotiated.ping.filter(|s| *s > 0) {
                let mut data = self.shared.data.lock().unwrap();
                if let Some(path) = data.as_mut() {
                    if path.last_sent.elapsed() >= Duration::from_secs(ping as u64) {
                        path.send(&PING);
                    }
                }
            }
        }
        // Old data keys stop being taken; old TLS sessions go.
        let expired: Vec<u8> = self.retiring.iter().filter(|(_, until)| **until <= now).map(|(id, _)| *id).collect();
        for id in expired {
            self.retiring.remove(&id);
            self.data_keys.remove(&id);
            self.keys.retain(|k| k.key_id != id);
        }
        // reneg-sec: this end renegotiates when the newest key gets that old.
        if self.config.reneg_sec > 0 && self.pushed {
            let newest = self.keys.iter().filter(|k| k.keys_made).max_by_key(|k| k.created);
            let renegotiating = self.keys.iter().any(|k| !k.keys_made);
            if let Some(newest) = newest {
                if !renegotiating && now.duration_since(newest.created) > Duration::from_secs(self.config.reneg_sec as u64) {
                    let key_id = self.next_key_id;
                    self.next_key_id = if key_id == 7 { 1 } else { key_id + 1 };
                    let mut key = KeyState::new(key_id, self.tls).map_err(Ended::Stop)?;
                    key.started = true;
                    key.queued.push_back((P_CONTROL_SOFT_RESET_V1, Vec::new()));
                    self.keys.retain(|k| k.key_id != key_id);
                    self.keys.push(key);
                }
            }
        }
        // A key id the server started counts toward ours.
        if let Some(max) = self.keys.iter().map(|k| k.key_id).max() {
            if max >= self.next_key_id {
                self.next_key_id = if max == 7 { 1 } else { max + 1 };
            }
        }
        Ok(())
    }

    // ---- what goes out -----------------------------------------------------------------

    fn control_packet(&mut self, opcode: u8, key_id: u8, acks: &[u32], message: Option<(u32, &[u8])>) -> Vec<u8> {
        let mut head = vec![opcode << 3 | key_id];
        head.extend_from_slice(&self.session_id);
        let mut rest = vec![acks.len() as u8];
        for pid in acks {
            rest.extend_from_slice(&pid.to_be_bytes());
        }
        if !acks.is_empty() {
            rest.extend_from_slice(&self.remote_session_id.unwrap_or_default());
        }
        if let Some((pid, payload)) = message {
            rest.extend_from_slice(&pid.to_be_bytes());
            rest.extend_from_slice(payload);
        }
        self.wrap_packet_id = self.wrap_packet_id.wrapping_add(1);
        let mut packet = self.wrap.wrap(&head, self.wrap_packet_id, now_seconds(), &rest);
        if let Some(wkc) = &self.wkc {
            if opcode == P_CONTROL_HARD_RESET_CLIENT_V3 || opcode == P_CONTROL_WKC_V1 {
                packet.extend_from_slice(wkc);
            }
        }
        packet
    }

    fn transmit(&mut self) {
        let now = Instant::now();
        let mut packets = Vec::new();
        for index in 0..self.keys.len() {
            // Move what waits into the window.
            while self.keys[index].unacked.len() < WINDOW {
                let Some((opcode, payload)) = self.keys[index].queued.pop_front() else { break };
                let key = &mut self.keys[index];
                let pid = key.send_next;
                key.send_next += 1;
                key.unacked.insert(pid, Outgoing { opcode, payload, sent: None, timeout: RETRANSMIT_FIRST });
            }
            let key_id = self.keys[index].key_id;
            let due: Vec<u32> = self.keys[index]
                .unacked
                .iter()
                .filter(|(_, o)| o.sent.is_none_or(|sent| now.duration_since(sent) >= o.timeout))
                .map(|(pid, _)| *pid)
                .collect();
            for pid in due {
                let acks: Vec<u32> = {
                    let key = &mut self.keys[index];
                    let take = key.acks.len().min(4);
                    key.acks.drain(..take).collect()
                };
                let (mut opcode, payload) = {
                    let outgoing = self.keys[index].unacked.get_mut(&pid).unwrap();
                    if outgoing.sent.is_some() {
                        outgoing.timeout = (outgoing.timeout * 2).min(RETRANSMIT_MAX);
                    }
                    outgoing.sent = Some(now);
                    (outgoing.opcode, outgoing.payload.clone())
                };
                // tls-crypt-v2's early negotiation: the first TLS packet carries the wrapped key again.
                if self.resend_wkc && key_id == 0 && opcode == P_CONTROL_V1 && pid == 1 {
                    opcode = P_CONTROL_WKC_V1;
                }
                // The hard reset goes before the server's session is known: no ACKs in it.
                let acks = if self.remote_session_id.is_some() { acks } else { Vec::new() };
                packets.push(self.control_packet(opcode, key_id, &acks, Some((pid, &payload))));
            }
            // ACKs with nothing to ride on.
            while !self.keys[index].acks.is_empty() && self.remote_session_id.is_some() {
                let acks: Vec<u32> = {
                    let key = &mut self.keys[index];
                    let take = key.acks.len().min(8);
                    key.acks.drain(..take).collect()
                };
                packets.push(self.control_packet(P_ACK_V1, key_id, &acks, None));
            }
        }
        for packet in packets {
            let _ = self.out.send(&packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_method_2_strings() {
        let mut out = Vec::new();
        write_string(&mut out, "ab");
        assert_eq!(out, [0, 3, b'a', b'b', 0]);
    }
}
