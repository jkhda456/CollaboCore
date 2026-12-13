//! L2TP/IPsec, the client's side as NetworkManager-l2tp sets it up: strongSwan's charon for
//! IPsec (IKEv1, type=transport, its proposals), xl2tpd for L2TP (a LAC), pppd for PPP (ppp.rs):
//!
//!   IKEv1      Main Mode with a pre-shared key (ikev1.rs): SA, KE + nonce + NAT-D with the NAT-T
//!              and DPD vendor IDs, then the identities and hashes encrypted on the NAT-T port;
//!              this end's NAT-D is faked, as strongSwan's forceencaps does, so ESP goes in UDP
//!              (the one way a process without raw sockets has); Quick Mode for ESP in
//!              UDP-encapsulated transport mode between UDP 1701s (NAT-OA), its keys from KEYMAT;
//!              informational messages: DPD's R-U-THERE answered, Delete, notifies; Quick Mode
//!              again before the ESP SA's lifetime ends, Main Mode again before the ISAKMP SA's;
//!              NAT-T keepalives; Deletes on the way out
//!   L2TP       (RFC 2661) inside ESP (or on its own, UDP 1701, when the profile has no IPsec):
//!              SCCRQ, SCCRP (a challenge answered when there is a tunnel secret), SCCCN, ICRQ,
//!              ICRP, ICCN as xl2tpd sends them, the control channel made reliable (Ns/Nr, ZLB
//!              acknowledgements, retransmission at 1, 2, 4, 8, 8 s), HELLO after 60 s of
//!              silence, StopCCN and CDN both ways; data messages carry PPP
//!   PPP        ppp.rs, its frames in L2TP data messages
//!   reconnects as the others: 5 s, doubling to 5 min; a refused password or key stops
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub mod config;
pub mod ikev1;

use self::config::Config;
use self::ikev1::{EspTransform, Header, IkeTransform, Keys, Payload};
use super::ikev2::crypto::{KeyExchange, Protection};
use super::ppp::{self, Ppp};
use super::wireguard::noise::ReplayFilter;
use super::{Link, Settings, Status, Tunnel};

pub const L2TP_PORT: u16 = 1701;
const TICK: Duration = Duration::from_millis(50);
/// charon's retransmissions (retransmit_timeout 4 s, base 1.8, 5 tries), COLLABO_IKE_RETRANSMIT
/// for tests.
fn retransmits() -> (f64, f64, u32) {
    if let Ok(text) = std::env::var("COLLABO_IKE_RETRANSMIT") {
        let parts: Vec<&str> = text.split(',').collect();
        if let [timeout, base, tries] = parts[..] {
            if let (Ok(timeout), Ok(base), Ok(tries)) = (timeout.trim().parse(), base.trim().parse(), tries.trim().parse()) {
                return (timeout, base, tries);
            }
        }
    }
    (4.0, 1.8, 5)
}
/// NAT-T keepalives (charon's keep_alive).
const KEEPALIVE: Duration = Duration::from_secs(20);
/// Rekeying this long before a lifetime ends (charon's rekeymargin, 9 min; at most half).
const MARGIN: u64 = 540;
/// An old inbound ESP SA still takes packets this long after a new one.
const RETIRED: Duration = Duration::from_secs(60);
/// L2TP's control channel: retransmission (1 s, doubling to 8 s; xl2tpd's max retries 5),
/// HELLO (xl2tpd's HELLO_DELAY).
const L2TP_TIMEOUT: Duration = Duration::from_secs(1);
const L2TP_TIMEOUT_MAX: Duration = Duration::from_secs(8);
const L2TP_RETRIES: u32 = 5;
const HELLO: Duration = Duration::from_secs(60);
/// The window xl2tpd announces (NetworkManager-l2tp's tunnel rws), its speeds.
const RWS: u16 = 8;
const SPEED: u32 = 100_000_000;

/// Where IKE's 500 and NAT-T's 4500, and L2TP's 1701 without IPsec, are (COLLABO_IKE_PORTS=A:B
/// and COLLABO_L2TP_PORT move them, for tests: an unprivileged server has none of them).
fn port(port: u16) -> u16 {
    if port == L2TP_PORT {
        return std::env::var("COLLABO_L2TP_PORT").ok().and_then(|p| p.trim().parse().ok()).unwrap_or(port);
    }
    let moved = std::env::var("COLLABO_IKE_PORTS").ok().and_then(|text| {
        let (ike, natt) = text.split_once(':')?;
        Some((ike.trim().parse::<u16>().ok()?, natt.trim().parse::<u16>().ok()?))
    });
    match (port, moved) {
        (500, Some((ike, _))) => ike,
        (4500, Some((_, natt))) => natt,
        _ => port,
    }
}

// ---- the data path ---------------------------------------------------------------------------

/// ESP's outbound SA.
struct OutEsp {
    spi: u32,
    seq: u32,
    protection: Protection,
}

/// How L2TP goes out (Tunnel::send runs on the netstack's thread).
struct Outbound {
    socket: Arc<UdpSocket>,
    /// The server's NAT-T port (ESP), or its L2TP port (no IPsec).
    to: SocketAddr,
    esp: Option<OutEsp>,
    tunnel: u16,
    session: u16,
    up: bool,
    last_sent: Instant,
}

impl Outbound {
    /// One L2TP message: inside ESP (a UDP header from and to 1701 first), or as it is.
    fn send_l2tp(&mut self, message: &[u8]) {
        let datagram = match self.esp.as_mut() {
            Some(esp) => {
                let mut udp = Vec::with_capacity(8 + message.len());
                udp.extend_from_slice(&L2TP_PORT.to_be_bytes());
                udp.extend_from_slice(&L2TP_PORT.to_be_bytes());
                udp.extend_from_slice(&((8 + message.len()) as u16).to_be_bytes());
                // No checksum (IPv4 allows it; the addresses it would cover are NAT's anyway).
                udp.extend_from_slice(&[0, 0]);
                udp.extend_from_slice(message);
                esp.seq = esp.seq.wrapping_add(1);
                let block = esp.protection.block_size().max(4);
                let pad = (block - (udp.len() + 2) % block) % block;
                udp.extend((1..=pad).map(|i| i as u8));
                udp.push(pad as u8);
                udp.push(17);
                let mut packet = esp.spi.to_be_bytes().to_vec();
                packet.extend_from_slice(&esp.seq.to_be_bytes());
                let body = esp.protection.seal(&packet, &udp);
                packet.extend(body);
                packet
            }
            None => message.to_vec(),
        };
        let _ = self.socket.send_to(&datagram, self.to);
        self.last_sent = Instant::now();
    }

    /// A PPP frame in an L2TP data message (no length, sequence or offset: xl2tpd's).
    fn send_ppp(&mut self, frame: &[u8]) {
        let mut message = Vec::with_capacity(6 + frame.len());
        message.extend_from_slice(&0x0002u16.to_be_bytes());
        message.extend_from_slice(&self.tunnel.to_be_bytes());
        message.extend_from_slice(&self.session.to_be_bytes());
        message.extend_from_slice(frame);
        self.send_l2tp(&message);
    }
}

struct Shared {
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    out: Mutex<Option<Outbound>>,
    stopped: AtomicBool,
    finished: Mutex<bool>,
    done: Condvar,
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
        let shared = Arc::new(Shared { link, deliver, out: Mutex::new(None), stopped: AtomicBool::new(false), finished: Mutex::new(false), done: Condvar::new() });
        let runner = shared.clone();
        std::thread::Builder::new().name("l2tp".into()).spawn(move || {
            run(runner.clone(), config);
            *runner.finished.lock().unwrap() = true;
            runner.done.notify_all();
        })?;
        Ok(Arc::new(Client { shared }))
    }
}

impl Tunnel for Client {
    fn send(&self, packet: Vec<u8>) {
        if let Some(out) = self.shared.out.lock().unwrap().as_mut() {
            if out.up {
                out.send_ppp(&ppp::frame(ppp::IP, &packet));
            }
        }
    }

    /// Stops, and waits (a second at most) for the server to be told: PPP's Terminate, L2TP's
    /// CDN and StopCCN, IKE's Deletes, sent by the session's thread.
    fn stop(&self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        let finished = self.shared.finished.lock().unwrap();
        let _ = self.shared.done.wait_timeout_while(finished, Duration::from_secs(1), |f| !*f);
    }
}

// ---- the session -------------------------------------------------------------------------------

enum Ended {
    Retry(String),
    Stop(String),
    Stopped,
}

fn run(shared: Arc<Shared>, config: Config) {
    let first = Duration::from_secs(5);
    let mut backoff = first;
    loop {
        if shared.stopped.load(Ordering::Relaxed) {
            return;
        }
        let started = Instant::now();
        let ended = Session::run(&shared, &config);
        *shared.out.lock().unwrap() = None;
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

/// The ISAKMP SA.
struct Isakmp {
    icookie: [u8; 8],
    rcookie: [u8; 8],
    keys: Keys,
    /// RFC 3947's NAT-T (else a draft's numbers).
    rfc: bool,
    established: Instant,
}

/// An inbound ESP SA.
struct InEsp {
    spi: u32,
    protection: Protection,
    replay: ReplayFilter,
    retired: Option<Instant>,
}

/// One L2TP control message on its way: kept until acknowledged.
struct Queued {
    ns: u16,
    session: u16,
    avps: Vec<u8>,
    sent: Instant,
    timeout: Duration,
    tries: u32,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum L2tpState {
    WaitSccrp,
    WaitIcrp,
    Connected,
}

const SCCRQ: u16 = 1;
const SCCRP: u16 = 2;
const SCCCN: u16 = 3;
const STOPCCN: u16 = 4;
const HELLO_MESSAGE: u16 = 6;
const ICRQ: u16 = 10;
const ICRP: u16 = 11;
const ICCN: u16 = 12;
const CDN: u16 = 14;

const AVP_MESSAGE_TYPE: u16 = 0;
const AVP_RESULT_CODE: u16 = 1;
const AVP_PROTOCOL_VERSION: u16 = 2;
const AVP_FRAMING_CAPABILITIES: u16 = 3;
const AVP_BEARER_CAPABILITIES: u16 = 4;
const AVP_FIRMWARE_REVISION: u16 = 6;
const AVP_HOST_NAME: u16 = 7;
const AVP_VENDOR_NAME: u16 = 8;
const AVP_ASSIGNED_TUNNEL: u16 = 9;
const AVP_RECEIVE_WINDOW: u16 = 10;
const AVP_CHALLENGE: u16 = 11;
const AVP_CHALLENGE_RESPONSE: u16 = 13;
const AVP_ASSIGNED_SESSION: u16 = 14;
const AVP_CALL_SERIAL: u16 = 15;
const AVP_BEARER_TYPE: u16 = 18;
const AVP_FRAMING_TYPE: u16 = 19;
const AVP_TX_SPEED: u16 = 24;
const AVP_RX_SPEED: u16 = 38;

fn avp(out: &mut Vec<u8>, kind: u16, mandatory: bool, value: &[u8]) {
    let length = (6 + value.len()) as u16;
    out.extend_from_slice(&((if mandatory { 0x8000 } else { 0 }) | length).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(value);
}

/// A control message's AVPs: (type, hidden, value) of vendor 0 (others are skipped).
fn parse_avps(mut data: &[u8]) -> Result<Vec<(u16, bool, Vec<u8>)>, String> {
    let mut out = Vec::new();
    while data.len() >= 6 {
        let flags = u16::from_be_bytes([data[0], data[1]]);
        let length = (flags & 0x03ff) as usize;
        if length < 6 || length > data.len() {
            return Err("an L2TP AVP of a wrong length".into());
        }
        let vendor = u16::from_be_bytes([data[2], data[3]]);
        let kind = u16::from_be_bytes([data[4], data[5]]);
        if vendor == 0 {
            out.push((kind, flags & 0x4000 != 0, data[6..length].to_vec()));
        }
        data = &data[length..];
    }
    Ok(out)
}

/// "a < b" in L2TP's 16-bit sequence space.
fn seq_before(a: u16, b: u16) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000
}

/// A Result Code AVP, for a message.
fn result_text(value: &[u8]) -> String {
    if value.len() < 2 {
        return "no result given".into();
    }
    let result = u16::from_be_bytes([value[0], value[1]]);
    let error = (value.len() >= 4).then(|| u16::from_be_bytes([value[2], value[3]]));
    let message = String::from_utf8_lossy(value.get(4..).unwrap_or(&[])).trim().to_string();
    let mut text = format!("result {result}");
    if let Some(error) = error.filter(|e| *e != 0) {
        text.push_str(&format!(", error {error}"));
    }
    if !message.is_empty() {
        text.push_str(&format!(": {message}"));
    }
    text
}

struct Session<'a> {
    shared: &'a Shared,
    config: &'a Config,
    name: String,
    socket: Arc<UdpSocket>,
    /// The server's IKE and NAT-T ports (or its L2TP port), this end's address.
    ike: SocketAddr,
    natt: SocketAddr,
    local: SocketAddr,
    isakmp: Option<Isakmp>,
    esp_in: Vec<InEsp>,
    /// The current ESP SA: its transform, when it was made, its SPIs.
    esp: Option<(EspTransform, Instant, u32, u32)>,
    /// A response an exchange waits for (its message id), and the last message the server
    /// sent (a retransmission of it is dropped).
    waiting: Option<u32>,
    response: Option<Vec<u8>>,
    last_in: Vec<u8>,
    last_quick3: Option<(u32, Vec<u8>)>,
    // L2TP
    tunnel: u16,
    peer_tunnel: u16,
    session: u16,
    peer_session: u16,
    ns: u16,
    nr: u16,
    queue: VecDeque<Queued>,
    state: L2tpState,
    heard: Instant,
    ack_due: bool,
    ppp: Option<Ppp>,
    up: bool,
}

impl<'a> Session<'a> {
    fn run(shared: &'a Shared, config: &'a Config) -> Ended {
        let host = &config.server;
        shared.link.set(Status::Connecting, format!("connecting to {host}"));
        let address = match (host.as_str(), 0).to_socket_addrs().map(|a| a.collect::<Vec<_>>()) {
            Ok(addresses) => match addresses.iter().find(|a| a.is_ipv4()).or(addresses.first()) {
                Some(a) => a.ip(),
                None => return Ended::Retry(format!("{host} has no address")),
            },
            Err(error) => return Ended::Retry(format!("cannot resolve {host}: {error}")),
        };
        let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = match UdpSocket::bind(bind) {
            Ok(socket) => socket,
            Err(error) => return Ended::Retry(format!("{host}: {error}")),
        };
        super::large_buffers(&socket);
        let _ = socket.set_read_timeout(Some(TICK));
        let (ike, natt) = if config.psk.is_some() {
            (SocketAddr::new(address, port(500)), SocketAddr::new(address, port(4500)))
        } else {
            let l2tp = SocketAddr::new(address, port(L2TP_PORT));
            (l2tp, l2tp)
        };
        // This end's address towards the server (for the IDs and NAT-OA).
        let local = {
            let probe = UdpSocket::bind(bind).and_then(|p| p.connect(ike).map(|_| p)).and_then(|p| p.local_addr());
            match probe {
                Ok(local) => SocketAddr::new(local.ip(), socket.local_addr().map(|a| a.port()).unwrap_or(0)),
                Err(error) => return Ended::Retry(format!("{host}: {error}")),
            }
        };
        let name = if host.parse::<IpAddr>().is_ok() { address.to_string() } else { format!("{host} ({address})") };
        let mut session = Session {
            shared,
            config,
            name,
            socket: Arc::new(socket),
            ike,
            natt,
            local,
            isakmp: None,
            esp_in: Vec::new(),
            esp: None,
            waiting: None,
            response: None,
            last_in: Vec::new(),
            last_quick3: None,
            tunnel: rand::random::<u16>().max(1),
            peer_tunnel: 0,
            session: rand::random::<u16>().max(1),
            peer_session: 0,
            ns: 0,
            nr: 0,
            queue: VecDeque::new(),
            state: L2tpState::WaitSccrp,
            heard: Instant::now(),
            ack_due: false,
            ppp: None,
            up: false,
        };
        let ended = match session.serve() {
            Ok(ended) | Err(ended) => ended,
        };
        if matches!(ended, Ended::Stopped) {
            session.goodbye();
        }
        ended
    }

    fn stopped(&self) -> Result<(), Ended> {
        if self.shared.stopped.load(Ordering::Relaxed) {
            Err(Ended::Stopped)
        } else {
            Ok(())
        }
    }

    fn serve(&mut self) -> Result<Ended, Ended> {
        *self.shared.out.lock().unwrap() =
            Some(Outbound { socket: self.socket.clone(), to: self.natt, esp: None, tunnel: 0, session: 0, up: false, last_sent: Instant::now() });
        if self.config.psk.is_some() {
            self.shared.link.set(Status::Connecting, format!("IKEv1 with {}", self.name));
            self.main_mode()?;
            self.quick_mode()?;
        }
        self.shared.link.set(Status::Connecting, format!("L2TP with {}", self.name));
        let (hostname, tunnel) = (self.config.hostname.clone(), self.tunnel);
        self.send_control(0, SCCRQ, |avps| {
            avp(avps, AVP_PROTOCOL_VERSION, true, &[1, 0]);
            avp(avps, AVP_FRAMING_CAPABILITIES, true, &3u32.to_be_bytes());
            avp(avps, AVP_BEARER_CAPABILITIES, true, &0u32.to_be_bytes());
            avp(avps, AVP_FIRMWARE_REVISION, false, &0x0690u16.to_be_bytes());
            avp(avps, AVP_HOST_NAME, true, hostname.as_bytes());
            avp(avps, AVP_VENDOR_NAME, false, b"xelerance.com");
            avp(avps, AVP_ASSIGNED_TUNNEL, true, &tunnel.to_be_bytes());
            avp(avps, AVP_RECEIVE_WINDOW, true, &RWS.to_be_bytes());
        });
        let mut keepalive = Instant::now();
        loop {
            self.stopped()?;
            if let Some((data, from)) = self.receive()? {
                self.dispatch(&data, from)?;
            }
            self.timers()?;
            if self.config.psk.is_some() && keepalive.elapsed() >= KEEPALIVE {
                let idle = self.shared.out.lock().unwrap().as_ref().is_some_and(|o| o.last_sent.elapsed() >= KEEPALIVE);
                if idle {
                    let _ = self.socket.send_to(&[0xff], self.natt);
                }
                keepalive = Instant::now();
            }
        }
    }

    fn receive(&mut self) -> Result<Option<(Vec<u8>, SocketAddr)>, Ended> {
        let mut buffer = [0u8; 65536];
        match self.socket.recv_from(&mut buffer) {
            Ok((n, from)) => Ok(Some((buffer[..n].to_vec(), from))),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => Ok(None),
            // An ICMP port unreachable from an earlier send.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(None),
            Err(e) => Err(Ended::Retry(format!("{}: {e}", self.name))),
        }
    }

    /// What arrived: IKE (on 500, or after the non-ESP marker on 4500), NAT-T keepalives,
    /// ESP, or (without IPsec) L2TP itself.
    fn dispatch(&mut self, data: &[u8], from: SocketAddr) -> Result<(), Ended> {
        if from.ip() != self.ike.ip() {
            return Ok(());
        }
        if self.config.psk.is_none() {
            return self.l2tp_input(data);
        }
        if from.port() == self.ike.port() {
            return self.ike_message(data);
        }
        if from.port() != self.natt.port() || data == [0xff] {
            return Ok(());
        }
        if data.len() >= 4 && data[..4] == [0; 4] {
            return self.ike_message(&data[4..]);
        }
        self.esp_input(data)
    }

    // ---- IKE ---------------------------------------------------------------------------------

    /// Sends an IKE message (on the NAT-T port, with the non-ESP marker, once floated).
    fn send_ike(&self, message: &[u8], natt: bool) {
        if natt {
            let mut framed = vec![0u8; 4];
            framed.extend_from_slice(message);
            let _ = self.socket.send_to(&framed, self.natt);
        } else {
            let _ = self.socket.send_to(message, self.ike);
        }
    }

    /// Sends `request` and waits for the answer with `message_id`, retransmitting as charon
    /// does; what else arrives meanwhile is handled as usual.
    fn exchange(&mut self, request: &[u8], natt: bool, message_id: u32) -> Result<Vec<u8>, Ended> {
        let (timeout, base, tries) = retransmits();
        self.waiting = Some(message_id);
        self.response = None;
        for attempt in 0..=tries {
            self.send_ike(request, natt);
            let wait = Duration::from_secs_f64(timeout * base.powi(attempt as i32));
            let until = Instant::now() + wait;
            while Instant::now() < until {
                self.stopped()?;
                if let Some((data, from)) = self.receive()? {
                    self.dispatch(&data, from)?;
                }
                if let Some(response) = self.response.take() {
                    self.waiting = None;
                    return Ok(response);
                }
                if self.up {
                    self.timers()?;
                }
            }
        }
        self.waiting = None;
        Err(Ended::Retry(format!("{} did not answer IKE ({} tries)", self.name, tries + 1)))
    }

    fn ike_message(&mut self, data: &[u8]) -> Result<(), Ended> {
        let Some(header) = Header::parse(data) else { return Ok(()) };
        if data == self.last_in.as_slice() {
            // The server's retransmission: our answer to it is sent again (Quick Mode's third).
            if let Some((id, message)) = &self.last_quick3 {
                if header.message_id == *id {
                    let message = message.clone();
                    self.send_ike(&message, true);
                }
            }
            return Ok(());
        }
        self.last_in = data.to_vec();
        if let Some(isakmp) = &self.isakmp {
            if header.icookie != isakmp.icookie || header.rcookie != isakmp.rcookie {
                return Ok(());
            }
        }
        if self.waiting == Some(header.message_id) && header.exchange != ikev1::EXCHANGE_INFORMATIONAL {
            self.response = Some(data.to_vec());
            return Ok(());
        }
        if header.exchange == ikev1::EXCHANGE_INFORMATIONAL {
            return self.informational(data);
        }
        Ok(())
    }

    fn main_mode(&mut self) -> Result<(), Ended> {
        let psk = self.config.psk.clone().unwrap_or_default();
        let icookie: [u8; 8] = rand::random();
        let mut header = Header { icookie, rcookie: [0; 8], next: 0, exchange: ikev1::EXCHANGE_MAIN, flags: 0, message_id: 0 };
        let sa_body = ikev1::phase1_sa(&self.config.ike);
        let mut payloads = vec![Payload::new(ikev1::SA, sa_body.clone())];
        for vid in [ikev1::VID_NATT_RFC, ikev1::VID_NATT_03, ikev1::VID_NATT_02N, ikev1::VID_NATT_02, ikev1::VID_DPD] {
            payloads.push(Payload::new(ikev1::VENDOR, vid.to_vec()));
        }
        let mm1 = ikev1::encode_plain(&header, &payloads);
        let mm2 = self.exchange(&mm1, false, 0)?;
        let (h2, p2) = self.plain(&mm2)?;
        if let Some(why) = refusal(&p2) {
            return Err(Ended::Stop(format!("{}: Main Mode refused: {why}", self.name)));
        }
        header.rcookie = h2.rcookie;
        let sa = p2.iter().find(|p| p.kind == ikev1::SA).ok_or_else(|| Ended::Retry(format!("{}: Main Mode's answer has no SA", self.name)))?;
        let transform: IkeTransform = ikev1::phase1_chosen(&sa.body, &self.config.ike).map_err(|e| Ended::Stop(format!("{}: {e}", self.name)))?;
        let vids: Vec<&[u8]> = p2.iter().filter(|p| p.kind == ikev1::VENDOR).map(|p| p.body.as_slice()).collect();
        let rfc = vids.contains(&&ikev1::VID_NATT_RFC[..]);
        if !rfc && ![ikev1::VID_NATT_03, ikev1::VID_NATT_02N, ikev1::VID_NATT_02].iter().any(|v| vids.contains(&&v[..])) {
            return Err(Ended::Stop(format!(
                "{} does not do NAT-T (ESP in UDP), the one way the engine can send ESP (raw ESP needs privileges)",
                self.name
            )));
        }

        // KE, nonce, NAT-D (the server's address; ours faked: forceencaps).
        let ke = KeyExchange::new(transform.group).ok_or_else(|| Ended::Stop(format!("{}: group {} is not one the engine has", self.name, transform.group)))?;
        let ni: [u8; 32] = rand::random();
        let nat_d = if rfc { ikev1::NAT_D } else { ikev1::NAT_D_DRAFT };
        let fake: [u8; 16] = rand::random();
        let payloads = vec![
            Payload::new(ikev1::KE, ke.public.clone()),
            Payload::new(ikev1::NONCE, ni.to_vec()),
            Payload::new(nat_d, ikev1::nat_d(transform.hash, &header.icookie, &header.rcookie, self.ike)),
            Payload::new(nat_d, ikev1::hash(transform.hash, &[&fake])),
        ];
        let mm3 = ikev1::encode_plain(&header, &payloads);
        let mm4 = self.exchange(&mm3, false, 0)?;
        let (_, p4) = self.plain(&mm4)?;
        if let Some(why) = refusal(&p4) {
            return Err(Ended::Stop(format!("{}: Main Mode refused: {why}", self.name)));
        }
        let gxr = p4.iter().find(|p| p.kind == ikev1::KE).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no KE in Main Mode's answer", self.name)))?;
        let nr = p4.iter().find(|p| p.kind == ikev1::NONCE).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no nonce in Main Mode's answer", self.name)))?;
        let gxi = ke.public.clone();
        let gxy = ke.shared(&gxr).ok_or_else(|| Ended::Retry(format!("{}: its key exchange value is not valid", self.name)))?;
        let mut keys = Keys::derive(transform, ikev1::Derivation { psk: &psk, ni: &ni, nr: &nr, gxy: &gxy, gxi: &gxi, gxr: &gxr, icookie: &header.icookie, rcookie: &header.rcookie });

        // IDii and HASH_I, encrypted, on the NAT-T port (and INITIAL-CONTACT, as charon sends).
        let id_ii = self.config.local_id.clone().unwrap_or_else(|| match self.local.ip() {
            IpAddr::V4(ip) => ikev1::id_body(ikev1::ID_IPV4_ADDR, 0, 0, &ip.octets()),
            IpAddr::V6(ip) => ikev1::id_body(ikev1::ID_IPV6_ADDR, 0, 0, &ip.octets()),
        });
        let hash_i = keys.hash_main(&[&gxi, &gxr, &header.icookie, &header.rcookie, &sa_body, &id_ii]);
        let mut cookies = header.icookie.to_vec();
        cookies.extend_from_slice(&header.rcookie);
        let payloads = vec![Payload::new(ikev1::ID, id_ii), Payload::new(ikev1::HASH, hash_i), ikev1::notify(ikev1::PROTO_ISAKMP, &cookies, ikev1::INITIAL_CONTACT, &[])];
        let mm5 = keys.encrypt(&header, &payloads);
        let mm6 = match self.exchange(&mm5, true, 0) {
            // It answered in the clear and is silent now that the message is encrypted with the
            // key: it could not decrypt it (SoftEther, strongSwan send nothing then).
            Err(Ended::Retry(_)) => {
                return Err(Ended::Stop(format!("{} does not answer Main Mode's encrypted identities: the pre-shared key is not the server's", self.name)));
            }
            other => other?,
        };
        let Some((_, p6)) = keys.decrypt(&mm6) else {
            // A pre-shared key that differs: the server's message does not decrypt.
            return Err(Ended::Stop(format!("{}: Main Mode's last message does not decrypt: the pre-shared key is not the server's", self.name)));
        };
        if let Some(why) = refusal(&p6) {
            return Err(Ended::Stop(format!("{}: Main Mode refused: {why}", self.name)));
        }
        let id_ir = p6.iter().find(|p| p.kind == ikev1::ID).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no ID in Main Mode's last answer", self.name)))?;
        let hash_r = p6.iter().find(|p| p.kind == ikev1::HASH).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no HASH in Main Mode's last answer", self.name)))?;
        let expected = keys.hash_main(&[&gxr, &gxi, &header.rcookie, &header.icookie, &sa_body, &id_ir]);
        if expected != hash_r {
            return Err(Ended::Stop(format!("{}: its HASH_R is wrong: it does not have the pre-shared key", self.name)));
        }
        if let Some(remote) = &self.config.remote_id {
            if !id_matches(&id_ir, remote) {
                return Err(Ended::Stop(format!("{}: it is {}, not {remote} (the profile's remote id)", self.name, id_text(&id_ir))));
            }
        }
        self.isakmp = Some(Isakmp { icookie: header.icookie, rcookie: header.rcookie, keys, rfc, established: Instant::now() });
        self.shared.link.set(Status::Connecting, format!("IKEv1 with {}: ISAKMP SA {}", self.name, transform.describe()));
        Ok(())
    }

    /// A message in the clear (Main Mode's first four).
    fn plain(&self, data: &[u8]) -> Result<(Header, Vec<Payload>), Ended> {
        let header = Header::parse(data).ok_or_else(|| Ended::Retry(format!("{}: an IKE message that is not one", self.name)))?;
        let payloads = ikev1::parse_chain(header.next, &data[ikev1::HEADER..]).map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))?;
        Ok((header, payloads))
    }

    fn quick_mode(&mut self) -> Result<(), Ended> {
        let isakmp = self.isakmp.as_ref().unwrap();
        let header = Header { icookie: isakmp.icookie, rcookie: isakmp.rcookie, next: 0, exchange: ikev1::EXCHANGE_QUICK, flags: 0, message_id: rand::random::<u32>().max(1) };
        let rfc = isakmp.rfc;
        let spi_in: u32 = rand::random::<u32>() | 0x100;
        let mode = if rfc { ikev1::MODE_UDP_TRANSPORT } else { ikev1::MODE_UDP_TRANSPORT_DRAFT };
        let esp: Vec<EspTransform> = self.config.esp.iter().map(|t| EspTransform { mode, ..*t }).collect();
        let ni: [u8; 32] = rand::random();
        let pfs = esp.first().and_then(|t| t.group).and_then(KeyExchange::new);
        let local_ip = match self.local.ip() {
            IpAddr::V4(ip) => (ikev1::ID_IPV4_ADDR, ip.octets().to_vec()),
            IpAddr::V6(ip) => (ikev1::ID_IPV6_ADDR, ip.octets().to_vec()),
        };
        let remote_ip = match self.ike.ip() {
            IpAddr::V4(ip) => (ikev1::ID_IPV4_ADDR, ip.octets().to_vec()),
            IpAddr::V6(ip) => (ikev1::ID_IPV6_ADDR, ip.octets().to_vec()),
        };
        let mut rest = vec![Payload::new(ikev1::SA, ikev1::phase2_sa(spi_in, &esp)), Payload::new(ikev1::NONCE, ni.to_vec())];
        if let Some(ke) = &pfs {
            rest.push(Payload::new(ikev1::KE, ke.public.clone()));
        }
        rest.push(Payload::new(ikev1::ID, ikev1::id_body(local_ip.0, 17, L2TP_PORT, &local_ip.1)));
        rest.push(Payload::new(ikev1::ID, ikev1::id_body(remote_ip.0, 17, L2TP_PORT, &remote_ip.1)));
        // NAT-OAi and NAT-OAr: the addresses as this end sees them (transport mode behind NAT).
        let nat_oa = if rfc { ikev1::NAT_OA } else { ikev1::NAT_OA_DRAFT };
        rest.push(Payload::new(nat_oa, ikev1::id_body(local_ip.0, 0, 0, &local_ip.1)));
        rest.push(Payload::new(nat_oa, ikev1::id_body(remote_ip.0, 0, 0, &remote_ip.1)));
        let isakmp = self.isakmp.as_mut().unwrap();
        let hash1 = isakmp.keys.hash_a(&[&header.message_id.to_be_bytes(), &ikev1::encode_chain(&rest)]);
        let mut payloads = vec![Payload::new(ikev1::HASH, hash1)];
        payloads.extend(rest);
        let qm1 = isakmp.keys.encrypt(&header, &payloads);
        let qm2 = self.exchange(&qm1, true, header.message_id)?;
        let isakmp = self.isakmp.as_mut().unwrap();
        let Some((_, p2)) = isakmp.keys.decrypt(&qm2) else { return Err(Ended::Retry(format!("{}: Quick Mode's answer does not decrypt", self.name))) };
        if p2.first().map(|p| p.kind) != Some(ikev1::HASH) {
            return Err(Ended::Retry(format!("{}: Quick Mode's answer does not start with its HASH", self.name)));
        }
        let expected = isakmp.keys.hash_a(&[&header.message_id.to_be_bytes(), &ni, &ikev1::after_hash(&p2)]);
        if expected != p2[0].body {
            return Err(Ended::Retry(format!("{}: Quick Mode's HASH(2) is wrong", self.name)));
        }
        if let Some(why) = refusal(&p2) {
            return Err(Ended::Stop(format!("{}: Quick Mode refused: {why}", self.name)));
        }
        let sa = p2.iter().find(|p| p.kind == ikev1::SA).ok_or_else(|| Ended::Retry(format!("{}: Quick Mode's answer has no SA", self.name)))?;
        let (chosen, spi_out) = ikev1::phase2_chosen(&sa.body, &esp).map_err(|e| Ended::Stop(format!("{}: {e}", self.name)))?;
        let nr = p2.iter().find(|p| p.kind == ikev1::NONCE).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no nonce in Quick Mode's answer", self.name)))?;
        let gxy = match pfs {
            Some(ke) => {
                let gxr = p2.iter().find(|p| p.kind == ikev1::KE).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}: no KE in Quick Mode's answer (PFS)", self.name)))?;
                Some(ke.shared(&gxr).ok_or_else(|| Ended::Retry(format!("{}: its PFS key exchange value is not valid", self.name)))?)
            }
            None => None,
        };
        // HASH(3) = prf(SKEYID_a, 0 | M-ID | Ni_b | Nr_b)
        let hash3 = isakmp.keys.hash_a(&[&[0], &header.message_id.to_be_bytes(), &ni, &nr]);
        let qm3 = isakmp.keys.encrypt(&header, &[Payload::new(ikev1::HASH, hash3)]);
        // Keys: encryption, then integrity; inbound under our SPI, outbound under the server's.
        let (encr_size, integ_size) = chosen.key_sizes();
        let keymat_in = isakmp.keys.keymat(gxy.as_deref(), ikev1::PROTO_ESP, spi_in, &ni, &nr, encr_size + integ_size);
        let keymat_out = isakmp.keys.keymat(gxy.as_deref(), ikev1::PROTO_ESP, spi_out, &ni, &nr, encr_size + integ_size);
        self.send_ike(&qm3, true);
        self.last_quick3 = Some((header.message_id, qm3));
        let (encr, integ) = chosen.ikev2();
        let inbound = Protection::new(encr.clone(), &keymat_in[..encr_size], Some((integ, &keymat_in[encr_size..])));
        let outbound = Protection::new(encr, &keymat_out[..encr_size], Some((integ, &keymat_out[encr_size..])));
        for old in &mut self.esp_in {
            old.retired.get_or_insert(Instant::now());
        }
        self.esp_in.push(InEsp { spi: spi_in, protection: inbound, replay: ReplayFilter::default(), retired: None });
        let old_spi = self.esp.map(|(_, _, spi, _)| spi);
        self.esp = Some((chosen, Instant::now(), spi_in, spi_out));
        if let Some(out) = self.shared.out.lock().unwrap().as_mut() {
            out.esp = Some(OutEsp { spi: spi_out, seq: 0, protection: outbound });
        }
        if let Some(old) = old_spi {
            // The replaced SA's Delete (charon deletes it once the new one is in).
            self.informational_send(vec![ikev1::delete(ikev1::PROTO_ESP, &[old.to_be_bytes().to_vec()])]);
        }
        self.shared.link.set(Status::Connecting, format!("IKEv1 with {}: ESP {} in UDP", self.name, chosen.describe()));
        Ok(())
    }

    /// An informational message of ours: HASH(1) = prf(SKEYID_a, M-ID | N/D).
    fn informational_send(&mut self, rest: Vec<Payload>) {
        let Some(isakmp) = self.isakmp.as_mut() else { return };
        let header = Header { icookie: isakmp.icookie, rcookie: isakmp.rcookie, next: 0, exchange: ikev1::EXCHANGE_INFORMATIONAL, flags: 0, message_id: rand::random::<u32>().max(1) };
        let hash = isakmp.keys.hash_a(&[&header.message_id.to_be_bytes(), &ikev1::encode_chain(&rest)]);
        let mut payloads = vec![Payload::new(ikev1::HASH, hash)];
        payloads.extend(rest);
        let message = isakmp.keys.encrypt(&header, &payloads);
        isakmp.keys.forget(header.message_id);
        self.send_ike(&message, true);
    }

    fn informational(&mut self, data: &[u8]) -> Result<(), Ended> {
        let Some(isakmp) = self.isakmp.as_mut() else { return Ok(()) };
        let Some((header, payloads)) = isakmp.keys.decrypt(data) else { return Ok(()) };
        isakmp.keys.forget(header.message_id);
        if payloads.first().map(|p| p.kind) != Some(ikev1::HASH) {
            return Ok(());
        }
        let expected = isakmp.keys.hash_a(&[&header.message_id.to_be_bytes(), &ikev1::after_hash(&payloads)]);
        if expected != payloads[0].body {
            return Ok(());
        }
        for payload in &payloads[1..] {
            match payload.kind {
                ikev1::NOTIFY => {
                    let Some((protocol, spi, kind, notify_data)) = ikev1::parse_notify(&payload.body) else { continue };
                    if kind == ikev1::R_U_THERE {
                        self.informational_send(vec![ikev1::notify(protocol, &spi, ikev1::R_U_THERE_ACK, &notify_data)]);
                    } else if kind < 16384 {
                        return Err(Ended::Retry(format!("{} sent {}", self.name, ikev1::notify_name(kind))));
                    }
                }
                ikev1::DELETE => {
                    let Some((protocol, spis)) = ikev1::parse_delete(&payload.body) else { continue };
                    if protocol == ikev1::PROTO_ISAKMP {
                        return Err(Ended::Retry(format!("{} deleted the ISAKMP SA", self.name)));
                    }
                    let current = self.esp.map(|(_, _, _, out)| out);
                    if protocol == ikev1::PROTO_ESP && spis.iter().any(|s| <[u8; 4]>::try_from(s.as_slice()).map(u32::from_be_bytes).ok() == current) {
                        return Err(Ended::Retry(format!("{} deleted the ESP SA", self.name)));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    // ---- ESP and L2TP --------------------------------------------------------------------------

    fn esp_input(&mut self, packet: &[u8]) -> Result<(), Ended> {
        if packet.len() < 8 {
            return Ok(());
        }
        let spi = u32::from_be_bytes(packet[..4].try_into().unwrap());
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        let Some(sa) = self.esp_in.iter_mut().find(|sa| sa.spi == spi) else { return Ok(()) };
        let Some(plain) = sa.protection.open(&packet[..8], &packet[8..]) else { return Ok(()) };
        if !sa.replay.validate(seq as u64, 1 << 32) || plain.len() < 2 {
            return Ok(());
        }
        let (next, pad) = (plain[plain.len() - 1], plain[plain.len() - 2] as usize);
        if next != 17 || pad + 2 + 8 > plain.len() {
            return Ok(());
        }
        let udp = &plain[..plain.len() - 2 - pad];
        if u16::from_be_bytes([udp[0], udp[1]]) != L2TP_PORT {
            return Ok(());
        }
        let length = (u16::from_be_bytes([udp[4], udp[5]]) as usize).clamp(8, udp.len());
        let message = udp[8..length].to_vec();
        self.l2tp_input(&message)
    }

    fn with_out<R>(&self, f: impl FnOnce(&mut Outbound) -> R) -> Option<R> {
        self.shared.out.lock().unwrap().as_mut().map(f)
    }

    /// A control message (Ns/Nr filled in when sent), queued until acknowledged.
    fn send_control(&mut self, session: u16, kind: u16, build: impl FnOnce(&mut Vec<u8>)) {
        let mut avps = Vec::new();
        avp(&mut avps, AVP_MESSAGE_TYPE, true, &kind.to_be_bytes());
        build(&mut avps);
        let ns = self.ns;
        self.ns = self.ns.wrapping_add(1);
        self.queue.push_back(Queued { ns, session, avps, sent: Instant::now(), timeout: L2TP_TIMEOUT, tries: 0 });
        let message = self.control_message(ns, session, &self.queue.back().unwrap().avps.clone());
        self.with_out(|o| o.send_l2tp(&message));
        self.ack_due = false;
    }

    fn control_message(&self, ns: u16, session: u16, avps: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(12 + avps.len());
        message.extend_from_slice(&0xc802u16.to_be_bytes());
        message.extend_from_slice(&((12 + avps.len()) as u16).to_be_bytes());
        message.extend_from_slice(&self.peer_tunnel.to_be_bytes());
        message.extend_from_slice(&session.to_be_bytes());
        message.extend_from_slice(&ns.to_be_bytes());
        message.extend_from_slice(&self.nr.to_be_bytes());
        message.extend_from_slice(avps);
        message
    }

    fn send_zlb(&mut self) {
        let message = self.control_message(self.ns, 0, &[]);
        self.with_out(|o| o.send_l2tp(&message));
        self.ack_due = false;
    }

    fn l2tp_input(&mut self, message: &[u8]) -> Result<(), Ended> {
        if message.len() < 6 {
            return Ok(());
        }
        let flags = u16::from_be_bytes([message[0], message[1]]);
        if flags & 0x000f != 2 {
            return Ok(());
        }
        let mut at = 2;
        let mut length = message.len();
        if flags & 0x4000 != 0 {
            length = (u16::from_be_bytes([message[2], message[3]]) as usize).min(message.len());
            at += 2;
        }
        let message = &message[..length];
        if message.len() < at + 4 {
            return Ok(());
        }
        let tunnel = u16::from_be_bytes([message[at], message[at + 1]]);
        let session = u16::from_be_bytes([message[at + 2], message[at + 3]]);
        at += 4;
        if tunnel != self.tunnel {
            return Ok(());
        }
        let (mut ns, mut nr) = (0u16, 0u16);
        if flags & 0x0800 != 0 {
            if message.len() < at + 4 {
                return Ok(());
            }
            ns = u16::from_be_bytes([message[at], message[at + 1]]);
            nr = u16::from_be_bytes([message[at + 2], message[at + 3]]);
            at += 4;
        }
        if flags & 0x0200 != 0 {
            let Some(offset) = message.get(at..at + 2).map(|o| u16::from_be_bytes([o[0], o[1]]) as usize) else { return Ok(()) };
            at += 2 + offset;
        }
        let Some(body) = message.get(at..) else { return Ok(()) };
        if flags & 0x8000 == 0 {
            // Data: PPP.
            if session == self.session {
                if let Some(ppp) = self.ppp.as_mut() {
                    ppp.input(body, Instant::now());
                }
                self.ppp_events()?;
            }
            return Ok(());
        }
        // Control: the server's Nr acknowledges ours.
        while self.queue.front().is_some_and(|q| seq_before(q.ns, nr)) {
            self.queue.pop_front();
        }
        self.heard = Instant::now();
        if body.is_empty() {
            return Ok(());
        }
        if ns != self.nr {
            if seq_before(ns, self.nr) {
                // Seen before (our acknowledgement was lost): acknowledged again.
                self.send_zlb();
            }
            return Ok(());
        }
        self.nr = self.nr.wrapping_add(1);
        self.ack_due = true;
        let avps = parse_avps(body).map_err(|e| Ended::Retry(format!("{}: {e}", self.name)))?;
        let Some((AVP_MESSAGE_TYPE, false, kind)) = avps.first().map(|(k, h, v)| (*k, *h, v.clone())) else {
            return Err(Ended::Retry(format!("{}: an L2TP control message without its type", self.name)));
        };
        if avps.iter().any(|(_, hidden, _)| *hidden) && self.config.tunnel_secret.is_none() {
            return Err(Ended::Stop(format!("{}: L2TP hides AVPs with a tunnel secret the profile does not have", self.name)));
        }
        let get = |kind: u16| avps.iter().find(|(k, _, _)| *k == kind).map(|(_, _, v)| v.clone());
        let kind = u16::from_be_bytes([kind.first().copied().unwrap_or(0), kind.get(1).copied().unwrap_or(0)]);
        match kind {
            SCCRP if self.state == L2tpState::WaitSccrp => {
                let peer = get(AVP_ASSIGNED_TUNNEL).filter(|v| v.len() == 2).ok_or_else(|| Ended::Retry(format!("{}: SCCRP without its tunnel id", self.name)))?;
                self.peer_tunnel = u16::from_be_bytes([peer[0], peer[1]]);
                let response = match get(AVP_CHALLENGE) {
                    Some(challenge) => {
                        let secret = self.config.tunnel_secret.clone().ok_or_else(|| Ended::Stop(format!("{}: L2TP asks for its tunnel secret, which the profile does not have", self.name)))?;
                        use md5::Digest;
                        let mut h = md5::Md5::new();
                        h.update([SCCCN as u8]);
                        h.update(&secret);
                        h.update(&challenge);
                        Some(h.finalize().to_vec())
                    }
                    None => None,
                };
                self.send_control(0, SCCCN, |avps| {
                    if let Some(response) = &response {
                        avp(avps, AVP_CHALLENGE_RESPONSE, true, response);
                    }
                });
                let serial: u32 = rand::random::<u32>() & 0xffff;
                let session = self.session;
                self.send_control(0, ICRQ, |avps| {
                    avp(avps, AVP_ASSIGNED_SESSION, true, &session.to_be_bytes());
                    avp(avps, AVP_CALL_SERIAL, true, &serial.to_be_bytes());
                    avp(avps, AVP_BEARER_TYPE, true, &0u32.to_be_bytes());
                });
                self.state = L2tpState::WaitIcrp;
            }
            ICRP if self.state == L2tpState::WaitIcrp => {
                let peer = get(AVP_ASSIGNED_SESSION).filter(|v| v.len() == 2).ok_or_else(|| Ended::Retry(format!("{}: ICRP without its session id", self.name)))?;
                self.peer_session = u16::from_be_bytes([peer[0], peer[1]]);
                let peer_session = self.peer_session;
                self.send_control(peer_session, ICCN, |avps| {
                    avp(avps, AVP_TX_SPEED, true, &SPEED.to_be_bytes());
                    // Synchronous framing (xl2tpd's when the server offers it).
                    avp(avps, AVP_FRAMING_TYPE, true, &1u32.to_be_bytes());
                    avp(avps, AVP_RX_SPEED, false, &SPEED.to_be_bytes());
                });
                self.state = L2tpState::Connected;
                let (tunnel, session) = (self.peer_tunnel, self.peer_session);
                self.with_out(|o| {
                    o.tunnel = tunnel;
                    o.session = session;
                });
                self.shared.link.set(Status::Connecting, format!("PPP with {}", self.name));
                let mut link = Ppp::new(self.config.ppp.clone());
                link.start(Instant::now());
                self.ppp = Some(link);
                self.ppp_events()?;
            }
            STOPCCN => {
                self.send_zlb();
                let why = get(AVP_RESULT_CODE).map(|v| result_text(&v)).unwrap_or_default();
                return Err(Ended::Retry(format!("{} closed the L2TP tunnel (StopCCN, {why})", self.name)));
            }
            CDN => {
                self.send_zlb();
                let why = get(AVP_RESULT_CODE).map(|v| result_text(&v)).unwrap_or_default();
                return Err(Ended::Retry(format!("{} ended the L2TP session (CDN, {why})", self.name)));
            }
            _ => {}
        }
        if self.ack_due {
            self.send_zlb();
        }
        Ok(())
    }

    fn ppp_events(&mut self) -> Result<(), Ended> {
        let Some(link) = self.ppp.as_mut() else { return Ok(()) };
        let frames = link.output();
        let events = link.events();
        for frame in frames {
            self.with_out(|o| o.send_ppp(&frame));
        }
        for event in events {
            match event {
                ppp::Event::Authenticated { method, .. } => {
                    let how = if method.is_empty() { String::new() } else { format!(", authenticated ({method})") };
                    self.shared.link.set(Status::Connecting, format!("IPCP with {}{how}", self.name));
                }
                ppp::Event::Up(mut addressing) => {
                    self.config.network.apply(&mut addressing);
                    let address = addressing.addresses.first().map(|a| a.address.to_string()).unwrap_or_default();
                    self.shared.link.configure(addressing);
                    self.with_out(|o| o.up = true);
                    self.up = true;
                    self.shared.link.set(Status::Up, format!("connected to {}, address {address}", self.name));
                }
                ppp::Event::Ip(packet) => (self.shared.deliver)(packet),
                ppp::Event::Down { reason, fatal } => {
                    let reason = format!("{}: {reason}", self.name);
                    return Err(if fatal { Ended::Stop(reason) } else { Ended::Retry(reason) });
                }
            }
        }
        Ok(())
    }

    fn timers(&mut self) -> Result<(), Ended> {
        let now = Instant::now();
        // L2TP's retransmissions.
        let mut resend = Vec::new();
        for queued in self.queue.iter_mut() {
            if now.duration_since(queued.sent) >= queued.timeout {
                if queued.tries >= L2TP_RETRIES {
                    return Err(Ended::Retry(format!("{} stopped answering L2TP", self.name)));
                }
                queued.tries += 1;
                queued.sent = now;
                queued.timeout = (queued.timeout * 2).min(L2TP_TIMEOUT_MAX);
                resend.push((queued.ns, queued.session, queued.avps.clone()));
            }
        }
        for (ns, session, avps) in resend {
            let message = self.control_message(ns, session, &avps);
            self.with_out(|o| o.send_l2tp(&message));
        }
        if self.state == L2tpState::Connected && self.queue.is_empty() && now.duration_since(self.heard) >= HELLO {
            self.heard = now;
            self.send_control(0, HELLO_MESSAGE, |_| {});
        }
        if let Some(link) = self.ppp.as_mut() {
            link.tick(now);
        }
        self.ppp_events()?;
        // Rekeying: Quick Mode before ESP's lifetime ends, Main Mode before ISAKMP's.
        if self.waiting.is_none() && self.up {
            if let Some(isakmp) = &self.isakmp {
                let life = isakmp.keys.transform.lifetime as u64;
                if isakmp.established.elapsed().as_secs() + MARGIN.min(life / 2) >= life {
                    self.shared.link.set(Status::Up, format!("connected to {}, renewing the ISAKMP SA", self.name));
                    let old = self.isakmp.take();
                    self.main_mode()?;
                    self.quick_mode()?;
                    if let Some(old) = old {
                        let mut cookies = old.icookie.to_vec();
                        cookies.extend_from_slice(&old.rcookie);
                        let current = self.isakmp.replace(old);
                        self.informational_send(vec![ikev1::delete(ikev1::PROTO_ISAKMP, &[cookies])]);
                        self.isakmp = current;
                    }
                    self.shared.link.set(Status::Up, format!("connected to {}, ISAKMP SA renewed", self.name));
                    return Ok(());
                }
            }
            if let Some((esp, made, _, _)) = self.esp {
                let life = esp.lifetime as u64;
                if made.elapsed().as_secs() + MARGIN.min(life / 2) >= life {
                    self.quick_mode()?;
                    self.shared.link.set(Status::Up, format!("connected to {}, ESP SA renewed", self.name));
                }
            }
        }
        self.esp_in.retain(|sa| sa.retired.is_none_or(|at| now.duration_since(at) < RETIRED));
        Ok(())
    }

    /// The way out: PPP's Terminate-Request, L2TP's CDN and StopCCN, IKE's Deletes.
    fn goodbye(&mut self) {
        if let Some(link) = self.ppp.as_mut() {
            link.stop(Instant::now());
            for frame in link.output() {
                self.with_out(|o| o.send_ppp(&frame));
            }
        }
        if self.state == L2tpState::Connected {
            let peer_session = self.peer_session;
            let session = self.session;
            self.send_control(peer_session, CDN, |avps| {
                avp(avps, AVP_RESULT_CODE, true, &[0, 3]);
                avp(avps, AVP_ASSIGNED_SESSION, true, &session.to_be_bytes());
            });
        }
        if self.peer_tunnel != 0 {
            let tunnel = self.tunnel;
            self.send_control(0, STOPCCN, |avps| {
                avp(avps, AVP_ASSIGNED_TUNNEL, true, &tunnel.to_be_bytes());
                avp(avps, AVP_RESULT_CODE, true, &[0, 1]);
            });
        }
        if let Some((_, _, spi_in, _)) = self.esp {
            self.informational_send(vec![ikev1::delete(ikev1::PROTO_ESP, &[spi_in.to_be_bytes().to_vec()])]);
        }
        if let Some(isakmp) = &self.isakmp {
            let mut cookies = isakmp.icookie.to_vec();
            cookies.extend_from_slice(&isakmp.rcookie);
            self.informational_send(vec![ikev1::delete(ikev1::PROTO_ISAKMP, &[cookies])]);
        }
    }
}

/// The reason in a notify the server sent instead of its answer (an error type, below 16384).
fn refusal(payloads: &[Payload]) -> Option<String> {
    payloads.iter().filter(|p| p.kind == ikev1::NOTIFY).filter_map(|p| ikev1::parse_notify(&p.body)).find(|(_, _, kind, _)| *kind < 16384).map(|(_, _, kind, _)| ikev1::notify_name(kind))
}

/// An ID payload's body as text.
fn id_text(body: &[u8]) -> String {
    let data = body.get(4..).unwrap_or(&[]);
    match body.first() {
        Some(&ikev1::ID_IPV4_ADDR) if data.len() == 4 => std::net::Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        Some(&ikev1::ID_IPV6_ADDR) if data.len() == 16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()).to_string(),
        Some(&(ikev1::ID_FQDN | ikev1::ID_USER_FQDN | ikev1::ID_KEY_ID)) => String::from_utf8_lossy(data).into_owned(),
        _ => format!("an ID of type {}", body.first().copied().unwrap_or(0)),
    }
}

/// The profile's remote id ("@name", an address, a name) against the server's.
fn id_matches(body: &[u8], expected: &str) -> bool {
    let expected = expected.trim_start_matches('@').trim_start_matches('#');
    id_text(body).eq_ignore_ascii_case(expected)
}
