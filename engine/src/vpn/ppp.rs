//! PPP (RFC 1661), the client's side as pppd 2.5 does it, for the tunnels that carry PPP frames:
//! SSTP and L2TP. The link is the tunnel's own (whole frames, not a serial line), so nothing of
//! HDLC: frames go out with the address and control fields (FF 03) and the whole protocol
//! number, and come in with or without them.
//!
//!   LCP    this end asks for a magic number (and its MRU when it is not 1500); it takes the
//!          server's MRU, ACCM, magic number, PFC and ACFC, and the authentication the server asks
//!          for when this end may do it, else a Nak with what it does, in pppd's order (EAP;
//!          CHAP: MD5, MS-CHAPv2; PAP). EAP asked of an end that has only a password (and no
//!          profile that chose EAP) is Naked once for MS-CHAPv2, as Windows' default would, and
//!          taken when the server asks again: SoftEther asks for EAP, and after an EAP Nak (it
//!          does only EAP-TLS) opens LCP again for MS-CHAPv2 but never challenges (pppd stops
//!          there). A Configure-Request once open starts LCP again. Echo requests every
//!          lcp-echo-interval, the link down after lcp-echo-failure unanswered.
//!   auth   PAP (RFC 1334), CHAP with MD5 (RFC 1994) or MS-CHAPv2 (RFC 2759: the server's
//!          authenticator response is checked), EAP (RFC 3748: ikev2/eap.rs's peer, with
//!          MS-CHAPv2, MD5, TLS, PEAP and TTLS). Out of it comes the key SSTP binds its TLS
//!          session to (MS-SSTP's HLAK).
//!   IPCP   (RFC 1332) the address 0.0.0.0 and RFC 1877's DNS servers asked for, the server's
//!          Naks taken; its own request acknowledged (VJ compression rejected).
//!   other  Protocol-Reject (IPv6CP, CCP: pppd's answer without +ipv6 or compression).
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use super::ikev2::eap::{self, Step};
use super::ikev2::eaptls::TlsSetup;
use super::{Addressing, Cidr};

pub const LCP: u16 = 0xc021;
pub const PAP: u16 = 0xc023;
pub const CHAP: u16 = 0xc223;
pub const EAP: u16 = 0xc227;
pub const IPCP: u16 = 0x8021;
pub const IP: u16 = 0x0021;

const CONFIGURE_REQUEST: u8 = 1;
const CONFIGURE_ACK: u8 = 2;
const CONFIGURE_NAK: u8 = 3;
const CONFIGURE_REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const CODE_REJECT: u8 = 7;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;
const DISCARD_REQUEST: u8 = 11;
const IDENTIFICATION: u8 = 12;
const TIME_REMAINING: u8 = 13;

const LCP_MRU: u8 = 1;
const LCP_ACCM: u8 = 2;
const LCP_AUTH: u8 = 3;
const LCP_MAGIC: u8 = 5;
const LCP_PFC: u8 = 7;
const LCP_ACFC: u8 = 8;

const IPCP_ADDRESS: u8 = 3;
const IPCP_DNS1: u8 = 129;
const IPCP_DNS2: u8 = 131;

const CHAP_MD5: u8 = 5;
const CHAP_MSCHAPV2: u8 = 0x81;

const DEFAULT_MRU: u16 = 1500;
/// pppd's restart timer, max-configure and max-terminate; PAP's timeout and max-transmits.
const RESTART: Duration = Duration::from_secs(3);
const MAX_CONFIGURE: u32 = 10;
const MAX_TERMINATE: u32 = 2;
/// How long CHAP or EAP may take (the server sends the challenges; pppd waits for them as long
/// as the link lasts, the engine not forever).
const AUTH_TIMEOUT: Duration = Duration::from_secs(60);

/// The authentication pppd is told not to do (refuse-pap, refuse-chap: CHAP with MD5,
/// refuse-mschap-v2, refuse-eap).
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Refuse {
    pub pap: bool,
    pub chap: bool,
    pub mschapv2: bool,
    pub eap: bool,
}

/// What the link starts from (pppd's options).
#[derive(Clone)]
pub struct Options {
    /// The name this end authenticates as (pppd's `user` / `name`, "DOMAIN\user" with a domain).
    pub user: String,
    pub password: Option<String>,
    pub refuse: Refuse,
    /// EAP-TLS, PEAP and EAP-TTLS (this end's certificate, the CAs the server is checked with).
    pub tls: Option<TlsSetup>,
    /// The MRU this end asks for (pppd `mru`) and the most it sends (pppd `mtu`).
    pub mru: u16,
    pub mtu: u16,
    /// LCP echo requests every this many seconds (0: none), the link down after this many go
    /// unanswered (0: never).
    pub echo_interval: u32,
    pub echo_failure: u32,
    /// Ask the server for DNS servers (pppd `usepeerdns`).
    pub peer_dns: bool,
    /// The profile chose EAP (an EAP type, a certificate): EAP is taken when asked, not Naked
    /// for MS-CHAPv2 first.
    pub prefer_eap: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options { user: String::new(), password: None, refuse: Refuse::default(), tls: None, mru: DEFAULT_MRU, mtu: DEFAULT_MRU, echo_interval: 0, echo_failure: 0, peer_dns: true, prefer_eap: false }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum AuthKind {
    Pap,
    ChapMd5,
    MsChapV2,
    Eap,
}

impl AuthKind {
    fn name(self) -> &'static str {
        match self {
            AuthKind::Pap => "PAP",
            AuthKind::ChapMd5 => "CHAP-MD5",
            AuthKind::MsChapV2 => "MS-CHAPv2",
            AuthKind::Eap => "EAP",
        }
    }
}

impl Options {
    fn can(&self, kind: AuthKind) -> bool {
        let password = self.password.is_some();
        match kind {
            AuthKind::Pap => password && !self.refuse.pap,
            AuthKind::ChapMd5 => password && !self.refuse.chap,
            AuthKind::MsChapV2 => password && !self.refuse.mschapv2,
            AuthKind::Eap => !self.refuse.eap && (password || self.tls.as_ref().is_some_and(|t| t.has_certificate)),
        }
    }

    /// What a Nak of EAP suggests for a password: MS-CHAPv2 (Windows' default), CHAP-MD5, PAP.
    fn password_method(&self) -> Option<Vec<u8>> {
        let chap = |digest: u8| {
            let mut v = CHAP.to_be_bytes().to_vec();
            v.push(digest);
            v
        };
        if self.can(AuthKind::MsChapV2) {
            Some(chap(CHAP_MSCHAPV2))
        } else if self.can(AuthKind::ChapMd5) {
            Some(chap(CHAP_MD5))
        } else if self.can(AuthKind::Pap) {
            Some(PAP.to_be_bytes().to_vec())
        } else {
            None
        }
    }

    /// CHAP's digest this end names in a Nak (pppd's CHAP_DIGEST: MD5 first).
    fn chap_digest(&self) -> Option<u8> {
        if self.can(AuthKind::ChapMd5) {
            Some(CHAP_MD5)
        } else if self.can(AuthKind::MsChapV2) {
            Some(CHAP_MSCHAPV2)
        } else {
            None
        }
    }
}

/// What happened on the link, for the tunnel that carries it.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// Authentication is done (or the server asked for none): how, and the key MS-SSTP's crypto
    /// binding uses (MS-CHAPv2: this end's send and receive keys; EAP: the MSK's first 32
    /// bytes; otherwise zeros).
    Authenticated { method: String, hlak: [u8; 32] },
    /// IPCP is open: the address and DNS servers the server gave.
    Up(Addressing),
    /// An IP packet from the server.
    Ip(Vec<u8>),
    /// The link is gone: why, and whether trying again is pointless (the server refused the
    /// credentials, or this end cannot do what it asks).
    Down { reason: String, fatal: bool },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Establish,
    Authenticate,
    Network,
    Terminate,
    Dead,
}

/// One protocol's option negotiation (LCP, IPCP): this end's request and the server's.
#[derive(Default)]
struct Negotiation {
    next_id: u8,
    /// Our request on its way: its identifier, when it went out, how many times.
    pending: Option<u8>,
    sent: Option<Instant>,
    tries: u32,
    /// Our request is acknowledged / we acknowledged theirs.
    acked: bool,
    peer_acked: bool,
}

impl Negotiation {
    fn open(&self) -> bool {
        self.acked && self.peer_acked
    }

    fn id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }
}

/// CHAP's state: the last answer (a retransmitted challenge gets it again), MS-CHAPv2's
/// expected authenticator response and keys.
#[derive(Default)]
struct Chap {
    last: Option<(u8, Vec<u8>, Vec<u8>)>,
    authenticator: Option<[u8; 20]>,
    hlak: [u8; 32],
}

pub struct Ppp {
    options: Options,
    phase: Phase,
    lcp: Negotiation,
    ipcp: Negotiation,
    /// LCP: this end's magic number and what it asks for.
    magic: u32,
    ask_mru: Option<u16>,
    ask_magic: bool,
    peer_mru: u16,
    /// The authentication LCP settled on, and its state.
    auth: Option<AuthKind>,
    pap: Option<(u8, Instant, u32)>,
    chap: Chap,
    eap: Option<eap::Peer>,
    auth_started: Option<Instant>,
    authenticated: bool,
    /// EAP was Naked once for a password method.
    eap_declined: bool,
    /// IPCP: the address and DNS servers asked for (None: not asked, or the server rejected it).
    address: Ipv4Addr,
    ask_address: bool,
    dns: [Option<Ipv4Addr>; 2],
    up: bool,
    /// LCP echo: the next one due, how many are unanswered, the identifier.
    echo_due: Option<Instant>,
    echo_pending: u32,
    echo_id: u8,
    terminate: Option<(Instant, u32)>,
    out: VecDeque<Vec<u8>>,
    events: Vec<Event>,
}

/// COLLABO_PPP_TRACE=1: every PPP frame on stderr, in hex (for tests against other servers).
pub fn trace(direction: &str, frame: &[u8]) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("COLLABO_PPP_TRACE").is_some()) {
        let hex: String = frame.iter().take(96).map(|b| format!("{b:02x}")).collect();
        eprintln!("[ppp] {direction} {hex}");
    }
}

/// One PPP frame: address, control, protocol, payload.
pub fn frame(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&[0xff, 0x03]);
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A control packet: code, identifier, length, data.
fn control(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![code, id];
    out.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Configuration options: type, length, value.
fn parse_options(mut data: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    let mut options = Vec::new();
    while !data.is_empty() {
        let (&kind, &length) = (data.first()?, data.get(1)?);
        if length < 2 || length as usize > data.len() {
            return None;
        }
        options.push((kind, data[2..length as usize].to_vec()));
        data = &data[length as usize..];
    }
    Some(options)
}

fn encode_options(options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    out
}

fn ipv4(value: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from)
}

/// The server's words in a PAP or CHAP answer, for a message.
fn message_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

impl Ppp {
    pub fn new(options: Options) -> Ppp {
        let ask_mru = (options.mru != DEFAULT_MRU).then_some(options.mru);
        Ppp {
            options,
            phase: Phase::Establish,
            lcp: Negotiation::default(),
            ipcp: Negotiation::default(),
            magic: rand::random::<u32>() | 1,
            ask_mru,
            ask_magic: true,
            peer_mru: DEFAULT_MRU,
            auth: None,
            pap: None,
            chap: Chap::default(),
            eap: None,
            auth_started: None,
            authenticated: false,
            eap_declined: false,
            address: Ipv4Addr::UNSPECIFIED,
            ask_address: true,
            dns: [Some(Ipv4Addr::UNSPECIFIED), Some(Ipv4Addr::UNSPECIFIED)],
            up: false,
            echo_due: None,
            echo_pending: 0,
            echo_id: 0,
            terminate: None,
            out: VecDeque::new(),
            events: Vec::new(),
        }
    }

    /// Starts LCP.
    pub fn start(&mut self, now: Instant) {
        if !self.options.peer_dns {
            self.dns = [None, None];
        }
        self.send_lcp_request(now);
    }

    /// The frames to send, in order.
    pub fn output(&mut self) -> Vec<Vec<u8>> {
        let frames: Vec<Vec<u8>> = self.out.drain(..).collect();
        for frame in &frames {
            trace(">", frame);
        }
        frames
    }

    pub fn events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    #[cfg(test)]
    pub fn is_up(&self) -> bool {
        self.up
    }

    #[cfg(test)]
    pub fn is_dead(&self) -> bool {
        self.phase == Phase::Dead
    }

    /// Ends the link: LCP's Terminate-Request (pppd's on exit).
    pub fn stop(&mut self, now: Instant) {
        if matches!(self.phase, Phase::Dead | Phase::Terminate) {
            return;
        }
        self.phase = Phase::Terminate;
        self.up = false;
        let id = self.lcp.id();
        self.send(LCP, control(TERMINATE_REQUEST, id, b"User request"));
        self.terminate = Some((now, 1));
    }

    fn send(&mut self, protocol: u16, payload: Vec<u8>) {
        self.out.push_back(frame(protocol, &payload));
    }

    fn down(&mut self, reason: impl Into<String>, fatal: bool) {
        if self.phase == Phase::Dead {
            return;
        }
        self.phase = Phase::Dead;
        self.up = false;
        self.events.push(Event::Down { reason: reason.into(), fatal });
    }

    // ---- input -------------------------------------------------------------------------------

    /// One frame from the server.
    pub fn input(&mut self, frame: &[u8], now: Instant) {
        trace("<", frame);
        if self.phase == Phase::Dead {
            return;
        }
        let mut f = frame;
        if f.len() >= 2 && f[0] == 0xff && f[1] == 0x03 {
            f = &f[2..];
        }
        let Some(&first) = f.first() else { return };
        // A compressed (odd, one byte) protocol field, or the whole two bytes.
        let (protocol, payload) = if first & 1 == 1 {
            (first as u16, &f[1..])
        } else if f.len() >= 2 {
            (u16::from_be_bytes([f[0], f[1]]), &f[2..])
        } else {
            return;
        };
        match protocol {
            LCP => self.lcp_input(payload, now),
            IP => {
                if self.up {
                    self.events.push(Event::Ip(payload.to_vec()));
                }
            }
            PAP | CHAP | EAP => {
                if matches!(self.phase, Phase::Authenticate | Phase::Network) {
                    match protocol {
                        PAP => self.pap_input(payload, now),
                        CHAP => self.chap_input(payload, now),
                        _ => self.eap_input(payload, now),
                    }
                }
            }
            IPCP => {
                if self.phase == Phase::Network {
                    self.ipcp_input(payload, now);
                }
            }
            _ => {
                // Protocol-Reject, only once LCP is open (RFC 1661 §5.7).
                if self.lcp.open() && !matches!(self.phase, Phase::Terminate) {
                    let id = self.lcp.id();
                    let mut data = protocol.to_be_bytes().to_vec();
                    data.extend_from_slice(&payload[..payload.len().min(self.peer_mru as usize - 10)]);
                    self.send(LCP, control(PROTOCOL_REJECT, id, &data));
                }
            }
        }
    }

    fn lcp_input(&mut self, packet: &[u8], now: Instant) {
        let Some((code, id, data)) = parse_control(packet) else { return };
        match code {
            CONFIGURE_REQUEST => {
                if self.phase == Phase::Terminate {
                    return;
                }
                if self.lcp.open() {
                    if self.up {
                        // Renegotiation after the network came up: the tunnel's session ends
                        // (and starts again), as the addresses may not be the same.
                        self.down("the server started LCP again", false);
                        return;
                    }
                    self.restart(now);
                }
                let Some(options) = parse_options(data) else { return };
                let (reply, auth) = self.lcp_request(&options);
                match reply {
                    Some((code, body)) => {
                        self.lcp.peer_acked = false;
                        self.send(LCP, control(code, id, &body));
                        if code == CONFIGURE_REJECT && options.iter().any(|(kind, _)| *kind == LCP_AUTH) && !self.can_any() {
                            let why = if self.options.password.is_none() && self.options.tls.is_none() {
                                "the server asks this end to authenticate, and there is no user name and password (--vpn-user / --vpn-password, launcher.conf vpn-user / vpn-password)".to_string()
                            } else {
                                "the server asks this end to authenticate, and every way it could is refused (refuse-*)".to_string()
                            };
                            self.down(why, true);
                        }
                    }
                    None => {
                        self.auth = auth;
                        self.lcp.peer_acked = true;
                        self.send(LCP, control(CONFIGURE_ACK, id, data));
                        if !self.lcp.acked && self.lcp.pending.is_none() {
                            self.send_lcp_request(now);
                        }
                    }
                }
                self.check_lcp_open(now);
            }
            CONFIGURE_ACK => {
                if self.lcp.pending == Some(id) {
                    self.lcp.pending = None;
                    self.lcp.acked = true;
                    self.check_lcp_open(now);
                }
            }
            CONFIGURE_NAK | CONFIGURE_REJECT => {
                if self.lcp.pending != Some(id) {
                    return;
                }
                let Some(options) = parse_options(data) else { return };
                for (kind, value) in options {
                    match (kind, code) {
                        (LCP_MRU, CONFIGURE_NAK) => {
                            if let Ok(bytes) = <[u8; 2]>::try_from(&value[..]) {
                                let mru = u16::from_be_bytes(bytes);
                                // pppd: the server's MRU when it is no more than ours or 1500.
                                if mru <= self.options.mru || mru <= DEFAULT_MRU {
                                    self.ask_mru = (mru != DEFAULT_MRU).then_some(mru);
                                }
                            }
                        }
                        (LCP_MRU, _) => self.ask_mru = None,
                        (LCP_MAGIC, CONFIGURE_NAK) => self.magic = rand::random::<u32>() | 1,
                        (LCP_MAGIC, _) => self.ask_magic = false,
                        _ => {}
                    }
                }
                self.lcp.pending = None;
                self.lcp.tries = 0;
                self.send_lcp_request(now);
            }
            TERMINATE_REQUEST => {
                self.send(LCP, control(TERMINATE_ACK, id, &[]));
                if self.phase == Phase::Terminate {
                    self.phase = Phase::Dead;
                    return;
                }
                let text = message_text(data);
                let reason = if text.is_empty() { "the server ended the PPP link".to_string() } else { format!("the server ended the PPP link ({text})") };
                self.down(reason, false);
            }
            TERMINATE_ACK => {
                if self.phase == Phase::Terminate {
                    self.phase = Phase::Dead;
                }
            }
            PROTOCOL_REJECT => {
                let protocol = data.get(..2).map(|p| u16::from_be_bytes([p[0], p[1]]));
                if protocol == Some(IPCP) || protocol == Some(IP) {
                    self.down("the server does not carry IPv4 (it rejected IPCP)", true);
                }
            }
            CODE_REJECT => {
                // Only the basic codes are sent; a server that rejects one cannot be talked to.
                if matches!(data.first(), Some(&(CONFIGURE_REQUEST..=TERMINATE_ACK))) {
                    self.down("the server rejected an LCP code it must know", true);
                }
            }
            ECHO_REQUEST => {
                if self.lcp.open() {
                    let mut reply = self.magic_value().to_vec();
                    reply.extend_from_slice(data.get(4..).unwrap_or(&[]));
                    self.send(LCP, control(ECHO_REPLY, id, &reply));
                }
            }
            ECHO_REPLY => self.echo_pending = 0,
            DISCARD_REQUEST | IDENTIFICATION | TIME_REMAINING => {}
            _ => {
                if self.lcp.open() {
                    let id = self.lcp.id();
                    self.send(LCP, control(CODE_REJECT, id, &packet[..packet.len().min(self.peer_mru as usize - 8)]));
                }
            }
        }
    }

    fn magic_value(&self) -> [u8; 4] {
        if self.ask_magic {
            self.magic.to_be_bytes()
        } else {
            [0; 4]
        }
    }

    fn can_any(&self) -> bool {
        [AuthKind::Eap, AuthKind::ChapMd5, AuthKind::MsChapV2, AuthKind::Pap].iter().any(|k| self.options.can(*k))
    }

    /// The server's LCP request: the answer to it (None: acknowledged) and the authentication
    /// it settles.
    fn lcp_request(&mut self, options: &[(u8, Vec<u8>)]) -> (Option<(u8, Vec<u8>)>, Option<AuthKind>) {
        let mut reject = Vec::new();
        let mut nak = Vec::new();
        let mut auth = None;
        let mut seen_auth = false;
        for (kind, value) in options {
            match (*kind, value.len()) {
                (LCP_MRU, 2) => self.peer_mru = u16::from_be_bytes([value[0], value[1]]).max(128),
                (LCP_ACCM, 4) | (LCP_PFC, 0) | (LCP_ACFC, 0) => {}
                (LCP_MAGIC, 4) => {
                    if self.ask_magic && value[..] == self.magic.to_be_bytes() {
                        // The same as ours: a looped-back line, or chance.
                        nak.push((LCP_MAGIC, (rand::random::<u32>() | 1).to_be_bytes().to_vec()));
                    }
                }
                (LCP_AUTH, length) if length >= 2 => {
                    if seen_auth || !self.can_any() {
                        reject.push((*kind, value.clone()));
                        continue;
                    }
                    seen_auth = true;
                    let protocol = u16::from_be_bytes([value[0], value[1]]);
                    let asked = match (protocol, length) {
                        (PAP, 2) => Some(AuthKind::Pap),
                        (CHAP, 3) if value[2] == CHAP_MD5 => Some(AuthKind::ChapMd5),
                        (CHAP, 3) if value[2] == CHAP_MSCHAPV2 => Some(AuthKind::MsChapV2),
                        (EAP, 2) => Some(AuthKind::Eap),
                        _ => None,
                    };
                    if asked == Some(AuthKind::Eap) && self.options.can(AuthKind::Eap) && !self.options.prefer_eap && !self.eap_declined {
                        if let Some(method) = self.options.password_method() {
                            self.eap_declined = true;
                            nak.push((LCP_AUTH, method));
                            continue;
                        }
                    }
                    if let Some(asked) = asked.filter(|k| self.options.can(*k)) {
                        auth = Some(asked);
                        continue;
                    }
                    // pppd's Nak: what this end does instead.
                    let eap = self.options.can(AuthKind::Eap).then(|| EAP.to_be_bytes().to_vec());
                    let chap = self.options.chap_digest().map(|d| {
                        let mut v = CHAP.to_be_bytes().to_vec();
                        v.push(d);
                        v
                    });
                    let pap = self.options.can(AuthKind::Pap).then(|| PAP.to_be_bytes().to_vec());
                    let suggestion = match protocol {
                        PAP => eap.or(chap),
                        CHAP if self.options.chap_digest().is_some() => chap,
                        CHAP => eap.or(pap),
                        EAP => chap.or(pap),
                        _ => eap.or(chap).or(pap),
                    };
                    match suggestion {
                        Some(value) => nak.push((LCP_AUTH, value)),
                        None => reject.push((*kind, value.clone())),
                    }
                }
                _ => reject.push((*kind, value.clone())),
            }
        }
        if !reject.is_empty() {
            (Some((CONFIGURE_REJECT, encode_options(&reject))), None)
        } else if !nak.is_empty() {
            (Some((CONFIGURE_NAK, encode_options(&nak))), None)
        } else {
            (None, auth)
        }
    }

    fn send_lcp_request(&mut self, now: Instant) {
        let mut options = Vec::new();
        if let Some(mru) = self.ask_mru {
            options.push((LCP_MRU, mru.to_be_bytes().to_vec()));
        }
        if self.ask_magic {
            options.push((LCP_MAGIC, self.magic.to_be_bytes().to_vec()));
        }
        let id = self.lcp.id();
        self.lcp.pending = Some(id);
        self.lcp.sent = Some(now);
        self.lcp.tries += 1;
        self.lcp.acked = false;
        self.send(LCP, control(CONFIGURE_REQUEST, id, &encode_options(&options)));
    }

    /// LCP again from the start (a Configure-Request once it was open).
    fn restart(&mut self, now: Instant) {
        self.phase = Phase::Establish;
        self.lcp.acked = false;
        self.lcp.peer_acked = false;
        self.lcp.pending = None;
        self.lcp.tries = 0;
        self.auth = None;
        self.pap = None;
        self.chap = Chap::default();
        self.eap = None;
        self.auth_started = None;
        self.ipcp = Negotiation { next_id: self.ipcp.next_id, ..Negotiation::default() };
        self.echo_due = None;
        self.send_lcp_request(now);
    }

    fn check_lcp_open(&mut self, now: Instant) {
        if self.phase != Phase::Establish || !self.lcp.open() {
            return;
        }
        if self.options.echo_interval > 0 {
            self.echo_due = Some(now + Duration::from_secs(self.options.echo_interval as u64));
            self.echo_pending = 0;
        }
        match self.auth {
            None => self.authenticated(String::new(), [0; 32], now),
            Some(kind) => {
                self.phase = Phase::Authenticate;
                self.auth_started = Some(now);
                if kind == AuthKind::Pap {
                    self.send_pap(now, 1);
                }
            }
        }
    }

    // ---- authentication ------------------------------------------------------------------------

    fn authenticated(&mut self, method: String, hlak: [u8; 32], now: Instant) {
        if self.authenticated {
            return;
        }
        self.authenticated = true;
        self.events.push(Event::Authenticated { method, hlak });
        self.phase = Phase::Network;
        self.send_ipcp_request(now);
    }

    fn send_pap(&mut self, now: Instant, tries: u32) {
        let id = match self.pap {
            Some((id, _, _)) => id,
            None => rand::random(),
        };
        let user = self.options.user.as_bytes();
        let password = self.options.password.as_deref().unwrap_or("").as_bytes();
        let mut data = vec![user.len() as u8];
        data.extend_from_slice(user);
        data.push(password.len() as u8);
        data.extend_from_slice(password);
        self.send(PAP, control(1, id, &data));
        self.pap = Some((id, now, tries));
    }

    fn pap_input(&mut self, packet: &[u8], now: Instant) {
        let Some((code, id, data)) = parse_control(packet) else { return };
        if self.auth != Some(AuthKind::Pap) || self.pap.is_none_or(|(pending, _, _)| pending != id) {
            return;
        }
        let text = data.first().and_then(|&n| data.get(1..1 + n as usize)).map(message_text).unwrap_or_default();
        match code {
            2 => {
                self.pap = None;
                self.authenticated("PAP".into(), [0; 32], now);
            }
            3 => {
                let detail = if text.is_empty() { String::new() } else { format!(": {text}") };
                self.down(format!("the server refused the user name or password (PAP{detail})"), true);
            }
            _ => {}
        }
    }

    fn chap_input(&mut self, packet: &[u8], now: Instant) {
        let Some((code, id, data)) = parse_control(packet) else { return };
        let kind = match self.auth {
            Some(kind @ (AuthKind::ChapMd5 | AuthKind::MsChapV2)) => kind,
            _ => return,
        };
        match code {
            1 => {
                let Some(&size) = data.first() else { return };
                let Some(challenge) = data.get(1..1 + size as usize) else { return };
                if let Some((last_id, last_challenge, response)) = &self.chap.last {
                    if *last_id == id && last_challenge == challenge {
                        let response = response.clone();
                        self.send(CHAP, response);
                        return;
                    }
                }
                let password = self.options.password.clone().unwrap_or_default();
                let user = self.options.user.clone();
                let mut value = Vec::new();
                match kind {
                    AuthKind::ChapMd5 => {
                        use md5::Digest;
                        let mut hasher = md5::Md5::new();
                        hasher.update([id]);
                        hasher.update(password.as_bytes());
                        hasher.update(challenge);
                        value.push(16);
                        value.extend_from_slice(&hasher.finalize());
                    }
                    _ => {
                        let Ok(challenge16) = <[u8; 16]>::try_from(challenge) else {
                            self.down(format!("an MS-CHAPv2 challenge of {} bytes, not 16", challenge.len()), true);
                            return;
                        };
                        // pppd's ChallengeHash: the name after the last backslash (a domain's).
                        let name = user.rsplit('\\').next().unwrap_or(&user);
                        let peer_challenge: [u8; 16] = rand::random();
                        let keys = eap::mschapv2_keys(&password, &challenge16, &peer_challenge, name.as_bytes());
                        self.chap.authenticator = Some(keys.authenticator);
                        // HLAK: this end's MasterSendKey and MasterReceiveKey (the MSK's first
                        // half as eap.rs lays it out, the server's receive key being ours to send).
                        self.chap.hlak.copy_from_slice(&keys.msk[..32]);
                        value.push(49);
                        value.extend_from_slice(&peer_challenge);
                        value.extend_from_slice(&[0; 8]);
                        value.extend_from_slice(&keys.nt_response);
                        value.push(0);
                    }
                }
                value.extend_from_slice(user.as_bytes());
                let response = control(2, id, &value);
                self.chap.last = Some((id, challenge.to_vec(), response.clone()));
                self.send(CHAP, response);
            }
            3 => {
                if self.chap.last.is_none() {
                    return;
                }
                if kind == AuthKind::MsChapV2 {
                    // "S=<40 hex digits> M=<message>"
                    let text = String::from_utf8_lossy(data).into_owned();
                    let given = text.split_whitespace().find_map(|t| t.strip_prefix("S=")).unwrap_or("");
                    let expected: String = self.chap.authenticator.unwrap_or_default().iter().map(|b| format!("{b:02X}")).collect();
                    if !given.eq_ignore_ascii_case(&expected) {
                        self.down("the server's MS-CHAPv2 authenticator response is wrong: it does not know the password (not the server it should be)", true);
                        return;
                    }
                }
                let hlak = if kind == AuthKind::MsChapV2 { self.chap.hlak } else { [0; 32] };
                self.authenticated(kind.name().into(), hlak, now);
            }
            4 => {
                let text = message_text(data);
                let detail = if kind == AuthKind::MsChapV2 { mschap_failure(&text) } else if text.is_empty() { "no reason given".into() } else { text };
                self.down(format!("the server refused the user name or password ({}: {detail})", kind.name()), true);
            }
            _ => {}
        }
    }

    fn eap_input(&mut self, packet: &[u8], now: Instant) {
        if self.auth != Some(AuthKind::Eap) {
            return;
        }
        if self.eap.is_none() {
            self.eap = Some(eap::Peer::new(&self.options.user, self.options.password.as_deref(), None, self.options.tls.clone()));
        }
        let peer = self.eap.as_mut().unwrap();
        match peer.process(packet) {
            Step::Respond(reply) => self.send(EAP, reply),
            Step::Success => {
                let mut hlak = [0u8; 32];
                if let Some(msk) = peer.msk().filter(|m| m.len() >= 32) {
                    hlak.copy_from_slice(&msk[..32]);
                }
                let method = format!("EAP ({})", peer.used_name());
                self.authenticated(method, hlak, now);
            }
            Step::Failure(why) => self.down(why, true),
        }
    }

    // ---- IPCP ----------------------------------------------------------------------------------

    fn send_ipcp_request(&mut self, now: Instant) {
        let mut options = Vec::new();
        if self.ask_address {
            options.push((IPCP_ADDRESS, self.address.octets().to_vec()));
        }
        for (kind, dns) in [(IPCP_DNS1, self.dns[0]), (IPCP_DNS2, self.dns[1])] {
            if let Some(dns) = dns {
                options.push((kind, dns.octets().to_vec()));
            }
        }
        let id = self.ipcp.id();
        self.ipcp.pending = Some(id);
        self.ipcp.sent = Some(now);
        self.ipcp.tries += 1;
        self.ipcp.acked = false;
        self.send(IPCP, control(CONFIGURE_REQUEST, id, &encode_options(&options)));
    }

    fn ipcp_input(&mut self, packet: &[u8], now: Instant) {
        let Some((code, id, data)) = parse_control(packet) else { return };
        match code {
            CONFIGURE_REQUEST => {
                let Some(options) = parse_options(data) else { return };
                if self.ipcp.open() {
                    // IPCP again: the addresses may change.
                    self.down("the server started IPCP again", false);
                    return;
                }
                // The server's own address is taken as it is; anything else (VJ compression, the
                // old IP-Addresses, a DNS server it wants from us) is rejected.
                let reject: Vec<(u8, Vec<u8>)> = options.iter().filter(|(kind, value)| !(*kind == IPCP_ADDRESS && value.len() == 4)).cloned().collect();
                if reject.is_empty() {
                    self.ipcp.peer_acked = true;
                    self.send(IPCP, control(CONFIGURE_ACK, id, data));
                } else {
                    self.ipcp.peer_acked = false;
                    self.send(IPCP, control(CONFIGURE_REJECT, id, &encode_options(&reject)));
                }
                self.check_ipcp_open();
            }
            CONFIGURE_ACK => {
                if self.ipcp.pending == Some(id) {
                    self.ipcp.pending = None;
                    if self.address.is_unspecified() {
                        self.down("the server gave this end no IP address (it acknowledged 0.0.0.0)", true);
                        return;
                    }
                    self.ipcp.acked = true;
                    self.check_ipcp_open();
                }
            }
            CONFIGURE_NAK | CONFIGURE_REJECT => {
                if self.ipcp.pending != Some(id) {
                    return;
                }
                let Some(options) = parse_options(data) else { return };
                for (kind, value) in options {
                    let slot = match kind {
                        IPCP_DNS1 => Some(0),
                        IPCP_DNS2 => Some(1),
                        _ => None,
                    };
                    match (kind, code) {
                        (IPCP_ADDRESS, CONFIGURE_NAK) => {
                            if let Some(address) = ipv4(&value) {
                                self.address = address;
                            }
                        }
                        (IPCP_ADDRESS, _) => {
                            if self.address.is_unspecified() {
                                self.down("the server does not give this end an IP address (it rejected IPCP's IP-Address)", true);
                                return;
                            }
                            self.ask_address = false;
                        }
                        (_, CONFIGURE_NAK) if slot.is_some() => {
                            if let Some(address) = ipv4(&value) {
                                self.dns[slot.unwrap()] = Some(address);
                            }
                        }
                        (_, CONFIGURE_REJECT) if slot.is_some() => self.dns[slot.unwrap()] = None,
                        _ => {}
                    }
                }
                self.ipcp.pending = None;
                self.ipcp.tries = 0;
                self.send_ipcp_request(now);
            }
            TERMINATE_REQUEST => {
                self.send(IPCP, control(TERMINATE_ACK, id, &[]));
                self.down("the server ended IPCP", false);
            }
            CODE_REJECT | TERMINATE_ACK => {}
            _ => {
                let id = self.ipcp.id();
                self.send(IPCP, control(CODE_REJECT, id, &packet[..packet.len().min(self.peer_mru as usize - 8)]));
            }
        }
    }

    fn check_ipcp_open(&mut self) {
        if self.up || !self.ipcp.open() {
            return;
        }
        self.up = true;
        let dns: Vec<IpAddr> = self.dns.iter().flatten().filter(|d| !d.is_unspecified()).map(|d| IpAddr::V4(*d)).collect();
        let addressing = Addressing {
            addresses: vec![Cidr { address: IpAddr::V4(self.address), prefix: 32 }],
            dns,
            search: Vec::new(),
            routes: vec![Cidr { address: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix: 0 }],
            mtu: self.options.mtu.min(self.peer_mru) as usize,
        };
        self.events.push(Event::Up(addressing));
    }

    // ---- timers --------------------------------------------------------------------------------

    pub fn tick(&mut self, now: Instant) {
        match self.phase {
            Phase::Dead => return,
            Phase::Terminate => {
                if let Some((sent, tries)) = self.terminate {
                    if now.duration_since(sent) >= RESTART {
                        if tries >= MAX_TERMINATE {
                            self.phase = Phase::Dead;
                        } else {
                            let id = self.lcp.id();
                            self.send(LCP, control(TERMINATE_REQUEST, id, b"User request"));
                            self.terminate = Some((now, tries + 1));
                        }
                    }
                }
                return;
            }
            _ => {}
        }
        if self.lcp.pending.is_some() && self.lcp.sent.is_some_and(|s| now.duration_since(s) >= RESTART) {
            if self.lcp.tries >= MAX_CONFIGURE {
                self.down("the server did not answer LCP (no PPP from it)", false);
                return;
            }
            self.send_lcp_request(now);
        }
        if self.phase == Phase::Network && self.ipcp.pending.is_some() && self.ipcp.sent.is_some_and(|s| now.duration_since(s) >= RESTART) {
            if self.ipcp.tries >= MAX_CONFIGURE {
                self.down("the server did not answer IPCP", false);
                return;
            }
            self.send_ipcp_request(now);
        }
        if self.phase == Phase::Authenticate {
            if let Some((_, sent, tries)) = self.pap {
                if now.duration_since(sent) >= RESTART {
                    if tries >= MAX_CONFIGURE {
                        self.down("the server did not answer PAP", false);
                        return;
                    }
                    self.send_pap(now, tries + 1);
                }
            }
            if self.auth_started.is_some_and(|s| now.duration_since(s) >= AUTH_TIMEOUT) {
                let method = self.auth.map(|a| a.name()).unwrap_or("authentication");
                self.down(format!("{method} did not finish in {} s", AUTH_TIMEOUT.as_secs()), false);
                return;
            }
        }
        if let Some(due) = self.echo_due {
            if now >= due {
                if self.options.echo_failure > 0 && self.echo_pending >= self.options.echo_failure {
                    self.down(format!("no answer to {} LCP echo requests", self.echo_pending), false);
                    return;
                }
                self.echo_id = self.echo_id.wrapping_add(1);
                let magic = self.magic_value();
                self.send(LCP, control(ECHO_REQUEST, self.echo_id, &magic));
                self.echo_pending += 1;
                self.echo_due = Some(now + Duration::from_secs(self.options.echo_interval as u64));
            }
        }
    }
}

fn parse_control(packet: &[u8]) -> Option<(u8, u8, &[u8])> {
    if packet.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if length < 4 || length > packet.len() {
        return None;
    }
    Some((packet[0], packet[1], &packet[4..length]))
}

/// MS-CHAPv2's failure message: "E=691 R=0 C=... V=3 M=...".
fn mschap_failure(text: &str) -> String {
    let error = text.split_whitespace().find_map(|t| t.strip_prefix("E=")).and_then(|e| e.parse::<u32>().ok());
    let message = text.split_once("M=").map(|(_, m)| m.trim().to_string()).unwrap_or_default();
    let reason = match error {
        Some(646) => "restricted logon hours".into(),
        Some(647) => "account disabled".into(),
        Some(648) => "password expired".into(),
        Some(649) => "no dial-in permission".into(),
        Some(691) => "authentication failure".into(),
        Some(709) => "changing the password failed".into(),
        Some(other) => format!("error {other}"),
        None => "no reason given".into(),
    };
    if message.is_empty() {
        reason
    } else {
        format!("{reason}: {message}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PPP server as SoftEther's and pppd's behave, enough to drive the client.
    struct Server {
        auth: Vec<u8>,
        id: u8,
        challenge: [u8; 16],
        password: String,
        /// Its own Configure-Request is out (one per negotiation, as an RFC 1661 automaton).
        requested: bool,
        names: Vec<Vec<u8>>,
        out: Vec<Vec<u8>>,
    }

    fn unframe(frame: &[u8]) -> (u16, Vec<u8>) {
        assert_eq!(&frame[..2], &[0xff, 0x03]);
        (u16::from_be_bytes([frame[2], frame[3]]), frame[4..].to_vec())
    }

    fn options_of(packet: &[u8]) -> Vec<(u8, Vec<u8>)> {
        parse_options(&packet[4..]).unwrap()
    }

    fn client(password: Option<&str>) -> Ppp {
        Ppp::new(Options { user: "alice".into(), password: password.map(str::to_string), ..Options::default() })
    }

    /// Runs frames between the two until nothing is left; the events the client raised.
    fn exchange(ppp: &mut Ppp, server: &mut Server, now: Instant) -> Vec<Event> {
        let mut events = Vec::new();
        for _ in 0..50 {
            let frames = ppp.output();
            if frames.is_empty() && server.out.is_empty() {
                break;
            }
            for f in frames {
                server.take(&f);
            }
            for f in std::mem::take(&mut server.out) {
                ppp.input(&f, now);
            }
            events.extend(ppp.events());
        }
        events
    }

    impl Server {
        fn new(auth: Vec<u8>) -> Server {
            Server { auth, id: 100, challenge: rand::random(), password: "secret".into(), requested: false, names: Vec::new(), out: Vec::new() }
        }

        fn send(&mut self, protocol: u16, code: u8, data: &[u8]) {
            self.id = self.id.wrapping_add(1);
            self.out.push(frame(protocol, &control(code, self.id, data)));
        }

        fn take(&mut self, f: &[u8]) {
            let (protocol, packet) = unframe(f);
            let (code, id) = (packet[0], packet[1]);
            match (protocol, code) {
                (LCP, CONFIGURE_REQUEST) => {
                    // Ack whatever the client asks, then ask for our authentication.
                    self.out.push(frame(LCP, &control(CONFIGURE_ACK, id, &packet[4..])));
                    if self.requested {
                        return;
                    }
                    self.requested = true;
                    let mut options = vec![(LCP_MAGIC, 0x1234_5678u32.to_be_bytes().to_vec())];
                    if !self.auth.is_empty() {
                        options.push((LCP_AUTH, self.auth.clone()));
                    }
                    self.send(LCP, CONFIGURE_REQUEST, &encode_options(&options));
                }
                (LCP, CONFIGURE_ACK) => {
                    if self.auth == [0xc2, 0x23, CHAP_MSCHAPV2] || self.auth == [0xc2, 0x23, CHAP_MD5] {
                        let mut data = vec![16];
                        data.extend_from_slice(&self.challenge);
                        data.extend_from_slice(b"server");
                        self.send(CHAP, 1, &data);
                    }
                    if self.auth.is_empty() {
                        self.send(IPCP, CONFIGURE_REQUEST, &encode_options(&[(IPCP_ADDRESS, vec![10, 9, 0, 1])]));
                    }
                }
                (LCP, CONFIGURE_NAK) => {
                    // The client's choice instead.
                    self.auth = options_of(&packet)[0].1.clone();
                    let options = vec![(LCP_AUTH, self.auth.clone())];
                    self.send(LCP, CONFIGURE_REQUEST, &encode_options(&options));
                }
                (PAP, 1) => {
                    let user_len = packet[4] as usize;
                    let password = &packet[6 + user_len..];
                    let ok = password == self.password.as_bytes();
                    self.out.push(frame(PAP, &control(if ok { 2 } else { 3 }, id, b"\x07Welcome")));
                    if ok {
                        self.send(IPCP, CONFIGURE_REQUEST, &encode_options(&[(IPCP_ADDRESS, vec![10, 9, 0, 1]), (2, vec![0, 0x2d, 15, 1])]));
                    }
                }
                (CHAP, 2) => {
                    let value = &packet[5..5 + packet[4] as usize];
                    self.names.push(packet[5 + packet[4] as usize..].to_vec());
                    if value.len() == 16 {
                        use md5::Digest;
                        let mut h = md5::Md5::new();
                        h.update([id]);
                        h.update(self.password.as_bytes());
                        h.update(self.challenge);
                        let ok = value == &h.finalize()[..];
                        self.out.push(frame(CHAP, &control(if ok { 3 } else { 4 }, id, b"Welcome")));
                    } else {
                        let peer_challenge: [u8; 16] = value[..16].try_into().unwrap();
                        let keys = eap::mschapv2_keys(&self.password, &self.challenge, &peer_challenge, b"alice");
                        if value[24..48] == keys.nt_response {
                            let hex: String = keys.authenticator.iter().map(|b| format!("{b:02X}")).collect();
                            self.out.push(frame(CHAP, &control(3, id, format!("S={hex} M=Welcome").as_bytes())));
                        } else {
                            self.out.push(frame(CHAP, &control(4, id, b"E=691 R=0 C=00000000000000000000000000000000 V=3 M=Authentication failure")));
                            return;
                        }
                    }
                    self.send(IPCP, CONFIGURE_REQUEST, &encode_options(&[(IPCP_ADDRESS, vec![10, 9, 0, 1])]));
                }
                (IPCP, CONFIGURE_REQUEST) => {
                    let options = options_of(&packet);
                    let address = &options.iter().find(|(k, _)| *k == IPCP_ADDRESS).unwrap().1;
                    if address == &[0, 0, 0, 0] {
                        let mut nak = vec![(IPCP_ADDRESS, vec![10, 9, 0, 7])];
                        if options.iter().any(|(k, _)| *k == IPCP_DNS1) {
                            nak.push((IPCP_DNS1, vec![10, 9, 0, 53]));
                        }
                        self.out.push(frame(IPCP, &control(CONFIGURE_NAK, id, &encode_options(&nak))));
                        // The second DNS server it does not have.
                    } else if options.iter().any(|(k, _)| *k == IPCP_DNS2) {
                        self.out.push(frame(IPCP, &control(CONFIGURE_REJECT, id, &encode_options(&[(IPCP_DNS2, vec![0; 4])]))));
                    } else {
                        self.out.push(frame(IPCP, &control(CONFIGURE_ACK, id, &packet[4..])));
                    }
                }
                (IPCP, CONFIGURE_REJECT) => {
                    // VJ compression rejected: ask again without it.
                    self.send(IPCP, CONFIGURE_REQUEST, &encode_options(&[(IPCP_ADDRESS, vec![10, 9, 0, 1])]));
                }
                (LCP, PROTOCOL_REJECT) => self.out.push(frame(0xffff, b"rejected")),
                _ => {}
            }
        }
    }

    fn up_addressing() -> Addressing {
        Addressing {
            addresses: vec![Cidr::parse("10.9.0.7/32").unwrap()],
            dns: vec!["10.9.0.53".parse().unwrap()],
            search: Vec::new(),
            routes: vec![Cidr::parse("0.0.0.0/0").unwrap()],
            mtu: 1500,
        }
    }

    #[test]
    fn mschapv2_then_ipcp() {
        let now = Instant::now();
        let mut ppp = Ppp::new(Options { user: "CORP\\alice".into(), password: Some("secret".into()), ..Options::default() });
        let mut server = Server::new(vec![0xc2, 0x23, CHAP_MSCHAPV2]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        let Event::Authenticated { method, hlak } = &events[0] else { panic!("{events:?}") };
        assert_eq!(method, "MS-CHAPv2");
        assert_ne!(hlak, &[0; 32]);
        assert_eq!(events[1], Event::Up(up_addressing()));
        assert_eq!(server.names, vec![b"CORP\\alice".to_vec()]);
        assert!(ppp.is_up());
        // IP both ways, and an IPv6CP request rejected.
        ppp.input(&frame(IP, &[0x45, 1, 2, 3]), now);
        assert_eq!(ppp.events(), vec![Event::Ip(vec![0x45, 1, 2, 3])]);
        ppp.input(&frame(0x8057, &control(CONFIGURE_REQUEST, 1, &[1, 10, 0, 0, 0, 0, 0, 0, 0, 1])), now);
        let (protocol, packet) = unframe(&ppp.output()[0]);
        assert_eq!((protocol, packet[0], &packet[4..6]), (LCP, PROTOCOL_REJECT, &[0x80, 0x57][..]));
    }

    #[test]
    fn the_password_refused() {
        let now = Instant::now();
        let mut ppp = Ppp::new(Options { user: "CORP\\alice".into(), password: Some("wrong".into()), ..Options::default() });
        let mut server = Server::new(vec![0xc2, 0x23, CHAP_MSCHAPV2]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert_eq!(
            events,
            vec![Event::Down { reason: "the server refused the user name or password (MS-CHAPv2: authentication failure: Authentication failure)".into(), fatal: true }]
        );
        let mut ppp = Ppp::new(Options { user: "alice".into(), password: Some("wrong".into()), ..Options::default() });
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert_eq!(events, vec![Event::Down { reason: "the server refused the user name or password (PAP: Welcome)".into(), fatal: true }]);
    }

    #[test]
    fn auth_naks_in_pppds_order() {
        let now = Instant::now();
        // The server asks for EAP; this end refuses it: CHAP with MD5 instead (pppd's
        // CHAP_DIGEST), which the server then asks for.
        let mut ppp = Ppp::new(Options { user: "CORP\\alice".into(), password: Some("secret".into()), refuse: Refuse { eap: true, ..Refuse::default() }, ..Options::default() });
        let mut server = Server::new(vec![0xc2, 0x27]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert!(matches!(&events[0], Event::Authenticated { method, hlak } if method == "CHAP-MD5" && hlak == &[0; 32]), "{events:?}");
        assert!(matches!(&events[1], Event::Up(_)));
        // MD5 refused too: MS-CHAPv2.
        let mut ppp = Ppp::new(Options {
            user: "CORP\\alice".into(),
            password: Some("secret".into()),
            refuse: Refuse { eap: true, chap: true, ..Refuse::default() },
            ..Options::default()
        });
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(now);
        ppp.output().into_iter().for_each(|f| server.take(&f));
        // PAP is allowed: taken as asked.
        let frames = std::mem::take(&mut server.out);
        for f in &frames {
            ppp.input(f, now);
        }
        let out = ppp.output();
        let (_, packet) = unframe(out.iter().find(|f| unframe(f).1[0] == CONFIGURE_ACK).unwrap());
        assert_eq!(options_of(&packet)[1], (LCP_AUTH, vec![0xc0, 0x23]));
        // No credentials at all: the request for authentication rejected, and the link down.
        let mut ppp = client(None);
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert!(matches!(&events[0], Event::Down { reason, fatal: true } if reason.contains("no user name and password")), "{events:?}");
    }

    #[test]
    fn pap_and_ipcp_naks_and_rejects() {
        let now = Instant::now();
        let mut ppp = client(Some("secret"));
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert_eq!(events[0], Event::Authenticated { method: "PAP".into(), hlak: [0; 32] });
        assert_eq!(events[1], Event::Up(up_addressing()));
        // No authentication asked: up all the same.
        let mut ppp = client(None);
        let mut server = Server::new(Vec::new());
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert_eq!(events[0], Event::Authenticated { method: String::new(), hlak: [0; 32] });
        assert!(matches!(events[1], Event::Up(_)));
    }

    #[test]
    fn retransmits_echoes_and_terminate() {
        let start = Instant::now();
        let mut ppp = Ppp::new(Options { user: "alice".into(), password: Some("secret".into()), echo_interval: 30, echo_failure: 2, mru: 1400, ..Options::default() });
        ppp.start(start);
        let first = ppp.output();
        assert_eq!(options_of(&unframe(&first[0]).1)[0], (LCP_MRU, 1400u16.to_be_bytes().to_vec()));
        // Unanswered: again every 3 s, ten times, then down.
        let mut now = start;
        for _ in 0..9 {
            now += RESTART;
            ppp.tick(now);
            assert_eq!(ppp.output().len(), 1);
        }
        now += RESTART;
        ppp.tick(now);
        assert_eq!(ppp.events(), vec![Event::Down { reason: "the server did not answer LCP (no PPP from it)".into(), fatal: false }]);

        let mut ppp = Ppp::new(Options { user: "alice".into(), password: Some("secret".into()), echo_interval: 30, echo_failure: 2, ..Options::default() });
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(start);
        exchange(&mut ppp, &mut server, start);
        assert!(ppp.is_up());
        // The server's echo request answered with our magic number.
        ppp.input(&frame(LCP, &control(ECHO_REQUEST, 9, &[0x12, 0x34, 0x56, 0x78, 1, 2])), start);
        let (_, reply) = unframe(&ppp.output()[0]);
        assert_eq!((reply[0], reply[1], &reply[8..]), (ECHO_REPLY, 9, &[1, 2][..]));
        // Ours, twice unanswered, then down.
        ppp.tick(start + Duration::from_secs(30));
        ppp.tick(start + Duration::from_secs(60));
        assert_eq!(ppp.output().len(), 2);
        ppp.tick(start + Duration::from_secs(90));
        assert_eq!(ppp.events(), vec![Event::Down { reason: "no answer to 2 LCP echo requests".into(), fatal: false }]);

        // Terminate: the request, then the server's ack ends it.
        let mut ppp = client(Some("secret"));
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(start);
        exchange(&mut ppp, &mut server, start);
        ppp.stop(start);
        let (protocol, packet) = unframe(&ppp.output()[0]);
        assert_eq!((protocol, packet[0]), (LCP, TERMINATE_REQUEST));
        ppp.input(&frame(LCP, &control(TERMINATE_ACK, packet[1], &[])), start);
        assert!(ppp.is_dead());
        // The server's Terminate-Request: acknowledged, the link down.
        let mut ppp = client(Some("secret"));
        let mut server = Server::new(vec![0xc0, 0x23]);
        ppp.start(start);
        exchange(&mut ppp, &mut server, start);
        ppp.input(&frame(LCP, &control(TERMINATE_REQUEST, 5, b"Idle")), start);
        assert_eq!(unframe(&ppp.output()[0]).1[..2], [TERMINATE_ACK, 5]);
        assert_eq!(ppp.events(), vec![Event::Down { reason: "the server ended the PPP link (Idle)".into(), fatal: false }]);
    }

    #[test]
    fn eap_naked_once_for_a_password() {
        let now = Instant::now();
        // SoftEther asks for EAP: MS-CHAPv2 instead, which it then asks for.
        let mut ppp = client(Some("secret"));
        let mut server = Server::new(vec![0xc2, 0x27]);
        ppp.start(now);
        let events = exchange(&mut ppp, &mut server, now);
        assert!(matches!(&events[0], Event::Authenticated { method, .. } if method == "MS-CHAPv2"), "{events:?}");
        // A server that asks for EAP again gets it.
        let mut ppp = client(Some("secret"));
        ppp.start(now);
        ppp.output();
        let request = |id: u8| frame(LCP, &control(CONFIGURE_REQUEST, id, &encode_options(&[(LCP_AUTH, vec![0xc2, 0x27])])));
        ppp.input(&request(1), now);
        let (_, nak) = unframe(&ppp.output()[0]);
        assert_eq!((nak[0], options_of(&nak)), (CONFIGURE_NAK, vec![(LCP_AUTH, vec![0xc2, 0x23, CHAP_MSCHAPV2])]));
        ppp.input(&request(2), now);
        let (_, ack) = unframe(&ppp.output()[0]);
        assert_eq!(ack[0], CONFIGURE_ACK);
    }

    #[test]
    fn lcp_again_after_eap_is_refused() {
        // A profile that chose EAP, against SoftEther: EAP asked, Identity, EAP-TLS Start; the
        // client cannot (no certificate) and Naks; the server sends LCP Configure-Request with
        // MS-CHAPv2: LCP from the start.
        let now = Instant::now();
        let mut ppp = Ppp::new(Options { user: "alice".into(), password: Some("secret".into()), prefer_eap: true, ..Options::default() });
        let mut server = Server::new(vec![0xc2, 0x27]);
        ppp.start(now);
        exchange(&mut ppp, &mut server, now);
        ppp.input(&frame(EAP, &eap::packet(eap::REQUEST, 1, Some(eap::TYPE_IDENTITY), b"Welcome")), now);
        let (_, identity) = unframe(&ppp.output()[0]);
        assert_eq!(&identity[5..], b"alice");
        ppp.input(&frame(EAP, &eap::packet(eap::REQUEST, 2, Some(eap::TYPE_TLS), &[0x20])), now);
        let (_, nak) = unframe(&ppp.output()[0]);
        assert_eq!(&nak[4..], &[eap::TYPE_NAK, eap::TYPE_MSCHAPV2, eap::TYPE_MD5]);
        server.auth = vec![0xc2, 0x23, CHAP_MSCHAPV2];
        server.send(LCP, CONFIGURE_REQUEST, &encode_options(&[(LCP_AUTH, server.auth.clone())]));
        let events = exchange(&mut ppp, &mut server, now);
        assert!(matches!(&events[0], Event::Authenticated { method, .. } if method == "MS-CHAPv2"), "{events:?}");
        assert!(matches!(events[1], Event::Up(_)));
    }
}
