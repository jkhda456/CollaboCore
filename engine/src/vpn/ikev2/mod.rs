//! IKEv2/IPsec, the client's side (RFC 7296, RFC 4303, RFC 3948), with the netstack as what
//! its tunnel carries, as strongSwan's charon does it for a road warrior:
//!
//!   IKE_SA_INIT   the proposals, a key exchange, nonces; NAT detection with this end's hash
//!                 made up, so the server takes it to be behind a NAT and both use UDP
//!                 encapsulation (strongSwan's encap = yes: ESP in UDP is all a process without
//!                 raw sockets can send); a COOKIE or INVALID_KE_PAYLOAD is answered by trying
//!                 again; IKEV2_FRAGMENTATION_SUPPORTED and SIGNATURE_HASH_ALGORITHMS offered
//!   IKE_AUTH      on the NAT-T port (4500, the non-ESP marker before every IKE message):
//!                 IDi, CERT, CERTREQ, IDr, AUTH (a pre-shared key, a certificate's
//!                 signature), or no AUTH and EAP (EAP-MSCHAPv2, EAP-MD5, EAP-TLS, PEAP,
//!                 EAP-TTLS: eap.rs, eaptls.rs) and then AUTH with the MSK; more than one round
//!                 of these when the configuration has them (RFC 4739, ANOTHER_AUTH_FOLLOWS); a
//!                 configuration request for a virtual IP and DNS servers, and the first
//!                 CHILD_SA; the server proves itself with its certificate (chain, identity,
//!                 signature: auth.rs) or the pre-shared key, or, sending no AUTH first, with
//!                 the EAP method's TLS (EAP-only, RFC 5998)
//!   REDIRECT      RFC 5685: offered in IKE_SA_INIT; the server's REDIRECT there (with this
//!                 end's nonce, else ignored), at the end of IKE_AUTH or later in an
//!                 INFORMATIONAL sends this end to the gateway it names, with REDIRECTED_FROM
//!                 (at most 5 in 5 minutes)
//!   MOBIKE        RFC 4555 when both offer it: DPD carries NAT detection, and a NAT's new
//!                 mapping or a new address of this end's is told with UPDATE_SA_ADDRESSES
//!                 (COOKIE2); a server address that stops answering has the request tried at
//!                 its other addresses (ADDITIONAL_*_ADDRESS), the one that answers taken.
//!                 Without MOBIKE the server follows this end's messages itself
//!   CHILD_SAs     ESP in UDP: AES-GCM, ChaCha20-Poly1305, AES-CBC / 3DES with HMACs; replay
//!                 window; what a packet's destination is in the server's traffic selectors
//!                 picks its SA; more than one child as the configuration has them
//!   staying up    DPD when the server has been quiet (an empty INFORMATIONAL), NAT keepalives,
//!                 rekeying CHILD_SAs and the IKE SA from either side (CREATE_CHILD_SA, with PFS
//!                 when the proposals have a key exchange, collisions settled by the lowest
//!                 nonce, RFC 7296 §2.8.1), the server's AUTH_LIFETIME or reauth_time by
//!                 connecting again, the server's Delete; retransmissions as charon's (4 s,
//!                 x1.8, 5 times); reconnecting with a growing wait; AUTHENTICATION_FAILED stops
//!
//! Configurations: strongSwan's swanctl.conf and ipsec.conf (config.rs).
pub mod auth;
pub mod config;
pub mod crypto;
pub mod eap;
pub mod eaptls;
pub mod message;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use self::auth::{Identity, Trust};
use self::config::{Config, EapAuth, LocalAuth, RemoteAuth, Round};
use self::crypto::{accepts, choose, decode_proposals, encode_proposals, encr_key_size, integ_key_size, KeyExchange, Prf, Proposal, Protection, PROTO_ESP, PROTO_IKE, TYPE_ENCR, TYPE_INTEG, TYPE_KE, TYPE_PRF};
use self::message::*;
use super::wireguard::noise::ReplayFilter;
use super::{x509, Addressing, Cidr, Link, Settings, Status, Tunnel};

const TICK: Duration = Duration::from_millis(50);
const NAT_KEEPALIVE: Duration = Duration::from_secs(20);
/// How often this end's own address is looked at (MOBIKE, roaming).
const LOCAL_CHECK: Duration = Duration::from_secs(2);
/// The tunnel's MTU: 1500 less IP, UDP, ESP's header, IV, padding, trailer and ICV.
const MTU: usize = 1400;
/// A rekeyed CHILD_SA still takes packets this long (unless the server deletes it first), and
/// a rekeyed IKE SA still answers.
const RETIRED: Duration = Duration::from_secs(60);
/// A CHILD_SA the server deleted (and does not make again) is made again this much later.
const RECREATE: Duration = Duration::from_secs(2);
/// A message bigger than this is sent in fragments (strongSwan's fragment_size, 1280 bytes of
/// IP datagram, less the IP and UDP headers and the non-ESP marker).
const FRAGMENT_V4: usize = 1280 - 20 - 8 - 4;
const FRAGMENT_V6: usize = 1280 - 40 - 8 - 4;

/// IKE's retransmissions: charon's retransmit_timeout, retransmit_base, retransmit_tries
/// (COLLABO_IKE_RETRANSMIT=4,1.8,5 sets them, for tests).
#[derive(Clone, Copy)]
struct Retransmit {
    timeout: f64,
    base: f64,
    tries: u32,
}

impl Retransmit {
    fn from_env() -> Retransmit {
        let mut r = Retransmit { timeout: 4.0, base: 1.8, tries: 5 };
        if let Ok(text) = std::env::var("COLLABO_IKE_RETRANSMIT") {
            let parts: Vec<&str> = text.split(',').collect();
            if let [timeout, base, tries] = parts[..] {
                if let (Ok(timeout), Ok(base), Ok(tries)) = (timeout.trim().parse(), base.trim().parse(), tries.trim().parse()) {
                    r = Retransmit { timeout, base, tries };
                }
            }
        }
        r
    }
}

/// Where IKE's port 500 and the NAT-T port 4500 are: there, unless COLLABO_IKE_PORTS=A:B moves
/// them to A and B (for tests: an unprivileged server has neither, and a profile cannot name
/// another).
fn port(port: u16) -> u16 {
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

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut out).unwrap();
    out
}

fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &parts.concat()).as_ref().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---- the data path -------------------------------------------------------------------------

/// One CHILD_SA's outbound half.
struct OutSa {
    child: u32,
    spi: u32,
    seq: u32,
    protection: Protection,
    local: Vec<Selector>,
    remote: Vec<Selector>,
}

/// What the netstack's packets go out with (Tunnel::send runs on the netstack's thread).
struct Outbound {
    socket: Arc<UdpSocket>,
    server: SocketAddr,
    sas: Vec<OutSa>,
    last_sent: Instant,
}

/// The protocol and ports of an IP packet (0s: not TCP or UDP, or not readable).
fn packet_selector(packet: &[u8]) -> Option<(IpAddr, IpAddr, u8, u16, u16)> {
    let (source, destination, protocol, transport) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            (IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)), IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)), packet[9], ihl)
        }
        6 if packet.len() >= 40 => (IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)), IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)), packet[6], 40),
        _ => return None,
    };
    let (sport, dport) = match protocol {
        6 | 17 if packet.len() >= transport + 4 => (u16::from_be_bytes([packet[transport], packet[transport + 1]]), u16::from_be_bytes([packet[transport + 2], packet[transport + 3]])),
        _ => (0, 0),
    };
    Some((source, destination, protocol, sport, dport))
}

fn selector_takes(selector: &Selector, ip: IpAddr, protocol: u8, port: u16) -> bool {
    selector.contains(ip) && (selector.protocol == 0 || selector.protocol == protocol) && (selector.ports == (0, 65535) || (selector.ports.0..=selector.ports.1).contains(&port))
}

impl Outbound {
    fn send(&mut self, packet: &[u8]) {
        let Some((source, destination, protocol, sport, dport)) = packet_selector(packet) else { return };
        // The newest SA of a child first (a rekeyed one's replacement).
        let Some(sa) = self.sas.iter_mut().rev().find(|sa| sa.remote.iter().any(|s| selector_takes(s, destination, protocol, dport)) && (sa.local.is_empty() || sa.local.iter().any(|s| selector_takes(s, source, protocol, sport)))) else {
            return;
        };
        sa.seq = sa.seq.wrapping_add(1);
        let next_header = if packet[0] >> 4 == 6 { 41 } else { 4 };
        // Pad to the cipher's block, and so the trailer ends on 4 bytes (RFC 4303 §2.4).
        let block = sa.protection.block_size().max(4);
        let pad = (block - (packet.len() + 2) % block) % block;
        let mut plain = Vec::with_capacity(packet.len() + pad + 2);
        plain.extend_from_slice(packet);
        plain.extend((1..=pad).map(|i| i as u8));
        plain.push(pad as u8);
        plain.push(next_header);
        let mut esp = sa.spi.to_be_bytes().to_vec();
        esp.extend_from_slice(&sa.seq.to_be_bytes());
        let body = sa.protection.seal(&esp, &plain);
        esp.extend(body);
        let _ = self.socket.send_to(&esp, self.server);
        self.last_sent = Instant::now();
    }
}

struct Shared {
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    out: Mutex<Option<Outbound>>,
    stopped: AtomicBool,
    /// The session thread is done (after its Delete, when stopped).
    finished: Mutex<bool>,
    done: std::sync::Condvar,
}

pub struct Client {
    shared: Arc<Shared>,
}

impl Client {
    pub fn start(config: Config, settings: &Settings, link: Arc<Link>, deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> anyhow::Result<Arc<Client>> {
        let label = settings.label();
        for ignored in &config.ignored {
            eprintln!("collabo-core: {label}: {ignored} acts on this computer or is not made; the engine's tunnel does not do it");
        }
        for unknown in &config.unknown {
            eprintln!("collabo-core: {label}: {unknown} is not an option the engine's IKEv2 client knows; left out");
        }
        for unsupported in &config.unsupported {
            eprintln!("collabo-core: {label}: {unsupported}: algorithms the engine does not have; left out of the proposals");
        }
        let trust = Trust::new(&config.cacerts).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
        let shared = Arc::new(Shared { link, deliver, out: Mutex::new(None), stopped: AtomicBool::new(false), finished: Mutex::new(false), done: std::sync::Condvar::new() });
        let runner = shared.clone();
        std::thread::Builder::new().name("ikev2".into()).spawn(move || {
            run(runner.clone(), config, trust);
            *runner.finished.lock().unwrap() = true;
            runner.done.notify_all();
        })?;
        Ok(Arc::new(Client { shared }))
    }
}

impl Tunnel for Client {
    fn send(&self, packet: Vec<u8>) {
        if let Some(out) = self.shared.out.lock().unwrap().as_mut() {
            out.send(&packet);
        }
    }

    /// Stops, and waits (a second at most) for the server to be told: the INFORMATIONAL
    /// Delete of the IKE SA, sent by the session's thread.
    fn stop(&self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        let finished = self.shared.finished.lock().unwrap();
        let _ = self.shared.done.wait_timeout_while(finished, Duration::from_secs(1), |finished| !*finished);
    }
}

/// Why a session ended.
enum Ended {
    /// Try again (the next server, after a wait).
    Retry(String),
    /// Connect again at once (reauthentication).
    Reauth(String),
    /// The server refused this end's credentials: stop.
    Stop(String),
    /// The server sent this end to another gateway (RFC 5685), from its address.
    Redirect { to: String, from: IpAddr },
    Stopped,
}

/// At most this many redirects in this long (strongSwan's MAX_REDIRECTS,
/// REDIRECT_LOOP_DETECT_PERIOD).
const MAX_REDIRECTS: usize = 5;
const REDIRECT_PERIOD: Duration = Duration::from_secs(300);

fn run(shared: Arc<Shared>, config: Config, trust: Trust) {
    let mut backoff = Duration::from_secs(5);
    let mut redirects: VecDeque<Instant> = VecDeque::new();
    loop {
        for host in &config.remotes {
            let mut target = host.clone();
            let mut from = None;
            loop {
                if shared.stopped.load(Ordering::Relaxed) {
                    return;
                }
                let started = Instant::now();
                let ended = Session::run(&shared, &config, &trust, &target, from);
                *shared.out.lock().unwrap() = None;
                match ended {
                    Ended::Stopped => return,
                    Ended::Stop(reason) => {
                        shared.link.set(Status::Down, reason);
                        return;
                    }
                    Ended::Reauth(reason) => {
                        // At once, to the same server.
                        shared.link.set(Status::Connecting, reason);
                        from = None;
                        continue;
                    }
                    Ended::Redirect { to, from: old } => {
                        redirects.retain(|at| at.elapsed() < REDIRECT_PERIOD);
                        if redirects.len() >= MAX_REDIRECTS {
                            shared.link.set(Status::Down, format!("{target} redirected this end to {to}, but that is more than {MAX_REDIRECTS} redirects in 5 minutes; connecting again"));
                        } else {
                            redirects.push_back(Instant::now());
                            shared.link.set(Status::Connecting, format!("{target} redirected this end to {to}"));
                            target = to;
                            from = Some(old);
                            continue;
                        }
                    }
                    Ended::Retry(reason) => {
                        shared.link.set(Status::Down, format!("{reason}; connecting again"));
                        if started.elapsed() > Duration::from_secs(60) {
                            backoff = Duration::from_secs(5);
                        }
                    }
                }
                break;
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
}

// ---- the session ---------------------------------------------------------------------------

/// An IKE SA's keys and message counters.
struct IkeSa {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    /// This end is its original initiator (the I flag).
    initiator: bool,
    prf: Prf,
    sk_d: Vec<u8>,
    out: Protection,
    inn: Protection,
    sk_p_own: Vec<u8>,
    sk_p_peer: Vec<u8>,
    proposal: Proposal,
    next_id: u32,
    peer_next: u32,
    last_response: Option<(u32, Vec<Vec<u8>>)>,
    /// Rekeyed: kept until deleted, or this long.
    retired: Option<Instant>,
}

/// The keys of an IKE SA (§2.14).
fn derive_ike(proposal: &Proposal, skeyseed: &[u8], ni: &[u8], nr: &[u8], spi_i: [u8; 8], spi_r: [u8; 8], initiator: bool) -> Result<IkeSa, String> {
    let prf = proposal.first(TYPE_PRF).and_then(|t| Prf::new(t.id)).ok_or("the chosen proposal has no PRF the engine has")?;
    let encr = proposal.first(TYPE_ENCR).ok_or("the chosen proposal has no encryption algorithm")?;
    let integ = proposal.first(TYPE_INTEG).filter(|t| t.id != 0);
    let (ek, ak, pk) = (encr_key_size(encr.id, encr.bits), integ.map(|t| integ_key_size(t.id)).unwrap_or(0), prf.size());
    let seed = [ni, nr, &spi_i, &spi_r].concat();
    let material = prf.prf_plus(skeyseed, &seed, pk + 2 * ak + 2 * ek + 2 * pk);
    let mut at = 0;
    let mut take = |n: usize| {
        let part = material[at..at + n].to_vec();
        at += n;
        part
    };
    let (sk_d, sk_ai, sk_ar, sk_ei, sk_er, sk_pi, sk_pr) = (take(pk), take(ak), take(ak), take(ek), take(ek), take(pk), take(pk));
    let protection = |e: &[u8], a: &[u8]| Protection::new(encr, e, integ.map(|t| (t.id, a)));
    let (out, inn, own, peer) = if initiator { (protection(&sk_ei, &sk_ai), protection(&sk_er, &sk_ar), sk_pi, sk_pr) } else { (protection(&sk_er, &sk_ar), protection(&sk_ei, &sk_ai), sk_pr, sk_pi) };
    Ok(IkeSa {
        spi_i,
        spi_r,
        initiator,
        prf,
        sk_d,
        out,
        inn,
        sk_p_own: own,
        sk_p_peer: peer,
        proposal: proposal.clone(),
        next_id: 0,
        peer_next: 0,
        last_response: None,
        retired: None,
    })
}

/// A CHILD_SA's keys (§2.17): this end's outbound and inbound protection.
fn child_keys(prf: Prf, sk_d: &[u8], proposal: &Proposal, shared: Option<&[u8]>, ni: &[u8], nr: &[u8], we_initiated: bool) -> Result<(Protection, Protection), String> {
    let encr = proposal.first(TYPE_ENCR).ok_or("the chosen ESP proposal has no encryption algorithm")?;
    let integ = proposal.first(TYPE_INTEG).filter(|t| t.id != 0);
    let (ek, ak) = (encr_key_size(encr.id, encr.bits), integ.map(|t| integ_key_size(t.id)).unwrap_or(0));
    let seed = [shared.unwrap_or(&[]), ni, nr].concat();
    let material = prf.prf_plus(sk_d, &seed, 2 * (ek + ak));
    let i_to_r = Protection::new(encr, &material[..ek], integ.map(|t| (t.id, &material[ek..ek + ak])));
    let r_to_i = Protection::new(encr, &material[ek + ak..2 * ek + ak], integ.map(|t| (t.id, &material[2 * ek + ak..])));
    Ok(if we_initiated { (i_to_r, r_to_i) } else { (r_to_i, i_to_r) })
}

struct Child {
    id: u32,
    /// Its configuration (config.children's index).
    config: usize,
    spi_in: u32,
    spi_out: u32,
    proposal: Proposal,
    inbound: Protection,
    replay: ReplayFilter,
    local: Vec<Selector>,
    remote: Vec<Selector>,
    rekey_at: Option<Instant>,
    /// Rekeyed: still takes packets until then (or until deleted).
    retired: Option<Instant>,
}

/// One message coming in fragments: the pieces' plaintexts and the first payload's type.
struct Fragments {
    pieces: Vec<Option<Vec<u8>>>,
    first: u8,
    started: Instant,
}

enum Received {
    /// The IKE_SA_INIT response (its bytes, without the marker).
    Init(Vec<u8>),
    /// A response to one of this end's requests: the SA (its SPIi), the message ID.
    Response([u8; 8], u32, Message),
}

/// What answering a request leaves to do once the answer is sent.
enum After {
    Nothing,
    /// The server rekeyed the IKE SA: this is the new one.
    NewIke(Box<IkeSa>),
    /// The server deleted this IKE SA (SPIi).
    DropIke([u8; 8]),
}

struct Session<'a> {
    shared: &'a Shared,
    config: &'a Config,
    trust: &'a Trust,
    host: &'a str,
    socket: Arc<UdpSocket>,
    server: SocketAddr,
    marker: bool,
    retransmit: Retransmit,
    /// The IKE SAs: the last is the current one; earlier ones were rekeyed.
    sas: Vec<IkeSa>,
    children: Vec<Child>,
    next_child: u32,
    fragments: HashMap<([u8; 8], u32, bool), Fragments>,
    fragmentation: bool,
    peer_hashes: Option<Vec<u16>>,
    last_received: Instant,
    /// Rekeys the server made while one of ours of the same SA was on its way: the old
    /// child's (or IKE SA's SPIi) key, the lowest nonce of its exchange, and what it made.
    peer_child_rekeys: HashMap<u32, (Vec<u8>, u32)>,
    peer_ike_rekeys: Vec<([u8; 8], Vec<u8>, [u8; 8])>,
    /// This end's rekey on its way: of this child, of the IKE SA with this SPIi.
    rekeying_child: Option<u32>,
    rekeying_ike: Option<[u8; 8]>,
    ike_rekey_at: Option<Instant>,
    reauth_at: Option<Instant>,
    /// A child the server deleted is made again then.
    recreate_at: Option<Instant>,
    ended: Option<Ended>,
    addresses: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    domains: Vec<String>,
    queue: VecDeque<u32>,
    /// The gateway that sent this end here (RFC 5685's REDIRECTED_FROM).
    redirected_from: Option<IpAddr>,
    /// The server takes several authentication rounds (MULTIPLE_AUTH_SUPPORTED).
    multiple_auth: bool,
    /// MOBIKE (RFC 4555) is on: both offered it.
    mobike: bool,
    /// The server's other addresses (MOBIKE), tried when its address stops answering.
    server_addresses: Vec<IpAddr>,
    /// This end's address as last seen (the source a packet to the server gets), and when.
    local: Option<SocketAddr>,
    local_checked: Instant,
    /// The server's NAT_DETECTION_DESTINATION_IP (this end's address as it sees it) last
    /// given, under which IKE SA: a change is a NAT's new mapping.
    nat_seen: Option<([u8; 8], Vec<u8>)>,
    /// MOBIKE: tell the server this end's address (UPDATE_SA_ADDRESSES) at the next tick.
    update_due: bool,
    /// Where the last message came from.
    last_from: Option<SocketAddr>,
}

/// A time `period` from now, less up to a tenth of it at random (strongSwan's rand_time).
fn jittered(period: Duration) -> Option<Instant> {
    if period.is_zero() {
        return None;
    }
    let jitter = period.as_secs_f64() / 10.0 * rand::random::<f64>();
    Some(Instant::now() + period - Duration::from_secs_f64(jitter))
}

impl<'a> Session<'a> {
    fn run(shared: &'a Shared, config: &'a Config, trust: &'a Trust, host: &'a str, redirected_from: Option<IpAddr>) -> Ended {
        shared.link.set(Status::Connecting, format!("IKE_SA_INIT with {host}"));
        let server = match (host, port(config.port)).to_socket_addrs() {
            Ok(mut addresses) => match addresses.next() {
                Some(address) => address,
                None => return Ended::Retry(format!("{host}: no address")),
            },
            Err(error) => return Ended::Retry(format!("{host}: {error}")),
        };
        let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let socket = match UdpSocket::bind(bind) {
            Ok(socket) => {
                super::large_buffers(&socket);
                Arc::new(socket)
            }
            Err(error) => return Ended::Retry(format!("a UDP socket: {error}")),
        };
        let mut session = Session {
            shared,
            config,
            trust,
            host,
            socket,
            server,
            // A server on another port than 500 takes the NAT-T framing from the start
            // (strongSwan's rule).
            marker: config.port != 500,
            retransmit: Retransmit::from_env(),
            sas: Vec::new(),
            children: Vec::new(),
            next_child: 1,
            fragments: HashMap::new(),
            fragmentation: false,
            peer_hashes: None,
            last_received: Instant::now(),
            peer_child_rekeys: HashMap::new(),
            peer_ike_rekeys: Vec::new(),
            rekeying_child: None,
            rekeying_ike: None,
            ike_rekey_at: None,
            reauth_at: None,
            recreate_at: None,
            ended: None,
            addresses: Vec::new(),
            dns: Vec::new(),
            domains: Vec::new(),
            queue: VecDeque::new(),
            redirected_from,
            multiple_auth: false,
            mobike: false,
            server_addresses: Vec::new(),
            local: None,
            local_checked: Instant::now(),
            nat_seen: None,
            update_due: false,
            last_from: None,
        };
        let ended = match session.establish() {
            Ok(()) => session.serve(),
            Err(ended) => ended,
        };
        if matches!(ended, Ended::Stopped | Ended::Reauth(_) | Ended::Redirect { .. }) && !session.sas.is_empty() {
            // Tell the server, so it lets the session go at once (no answer waited for).
            session.send_delete_now();
        }
        ended
    }

    fn stopped(&self) -> bool {
        self.shared.stopped.load(Ordering::Relaxed)
    }

    fn current(&self) -> &IkeSa {
        self.sas.last().unwrap()
    }

    fn fragment_limit(&self) -> Option<usize> {
        self.fragmentation.then_some(if self.server.is_ipv4() { FRAGMENT_V4 } else { FRAGMENT_V6 })
    }

    fn send_raw(&self, message: &[u8]) {
        if self.marker {
            let mut framed = vec![0u8; 4];
            framed.extend_from_slice(message);
            let _ = self.socket.send_to(&framed, self.server);
        } else {
            let _ = self.socket.send_to(message, self.server);
        }
    }

    fn header(sa: &IkeSa, exchange: u8, response: bool, id: u32) -> Header {
        let mut flags = if sa.initiator { FLAG_INITIATOR } else { 0 };
        if response {
            flags |= FLAG_RESPONSE;
        }
        Header { spi_i: sa.spi_i, spi_r: sa.spi_r, next: 0, exchange, flags, id, length: 0 }
    }

    fn sa_index(&self, spi_i: &[u8; 8]) -> Option<usize> {
        self.sas.iter().rposition(|sa| &sa.spi_i == spi_i)
    }

    // ---- receiving ---------------------------------------------------------------------

    /// Takes in what arrives until `deadline`: ESP is delivered, the server's requests are
    /// answered; an IKE_SA_INIT response or a response to a request of ours is returned.
    fn receive(&mut self, deadline: Instant) -> Option<Received> {
        let mut buffer = vec![0u8; 65536];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let _ = self.socket.set_read_timeout(Some((deadline - now).max(Duration::from_millis(1))));
            let (length, from) = match self.socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(_) => return None,
            };
            if from.ip() != self.server.ip() && !self.server_addresses.contains(&from.ip()) {
                continue;
            }
            self.last_from = Some(from);
            let data = &buffer[..length];
            let ike = if self.marker {
                if data == [0xff] {
                    continue; // a NAT keepalive
                }
                if data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
                    data[4..].to_vec()
                } else {
                    let esp = data.to_vec();
                    self.esp(&esp);
                    continue;
                }
            } else {
                data.to_vec()
            };
            if let Some(received) = self.ike(&ike) {
                return Some(received);
            }
            if self.ended.is_some() {
                return None;
            }
        }
    }

    fn esp(&mut self, packet: &[u8]) {
        if packet.len() < 8 {
            return;
        }
        let spi = u32::from_be_bytes(packet[..4].try_into().unwrap());
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        let Some(child) = self.children.iter_mut().find(|c| c.spi_in == spi) else { return };
        let Some(plain) = child.inbound.open(&packet[..8], &packet[8..]) else { return };
        if !child.replay.validate(seq as u64, 1 << 32) {
            return;
        }
        if plain.len() < 2 {
            return;
        }
        let (next, pad) = (plain[plain.len() - 1], plain[plain.len() - 2] as usize);
        if next == 59 || pad + 2 > plain.len() {
            return; // a dummy packet (RFC 4303 §2.6), or a malformed one
        }
        self.last_received = Instant::now();
        (self.shared.deliver)(plain[..plain.len() - 2 - pad].to_vec());
    }

    /// The payloads of an encrypted message (its fragments gathered first): None until whole,
    /// or when it is not authentic.
    fn open(&mut self, index: usize, data: &[u8], header: &Header) -> Option<Vec<Payload>> {
        let (outer, encrypted) = parse_chain(header.next, data.get(HEADER..)?, HEADER).ok()?;
        let encrypted = encrypted?;
        let sa = &self.sas[index];
        let plain = decrypt(data, &encrypted, &sa.inn)?;
        let (first, inner) = if encrypted.kind == SKF {
            let (number, total) = fragment_numbers(data, &encrypted)?;
            if number == 0 || number > total || total > 64 {
                return None;
            }
            let key = (sa.spi_i, header.id, header.is_response());
            let entry = self.fragments.entry(key).or_insert_with(|| Fragments { pieces: vec![None; total as usize], first: NONE, started: Instant::now() });
            if entry.pieces.len() != total as usize {
                return None;
            }
            if number == 1 {
                entry.first = encrypted.first;
            }
            entry.pieces[number as usize - 1] = Some(plain);
            if entry.pieces.iter().any(Option::is_none) {
                return None;
            }
            let entry = self.fragments.remove(&key).unwrap();
            (entry.first, entry.pieces.into_iter().flatten().flatten().collect::<Vec<u8>>())
        } else {
            (encrypted.first, plain)
        };
        let (mut payloads, _) = parse_chain(first, &inner, 0).ok()?;
        let mut all = outer;
        all.append(&mut payloads);
        Some(all)
    }

    fn ike(&mut self, data: &[u8]) -> Option<Received> {
        let header = Header::parse(data)?;
        if header.length as usize != data.len() {
            return None;
        }
        if header.exchange == IKE_SA_INIT {
            return header.is_response().then(|| Received::Init(data.to_vec()));
        }
        let index = self.sas.iter().rposition(|sa| sa.spi_i == header.spi_i && sa.spi_r == header.spi_r)?;
        // A message the other side sent as its original initiator has the I flag.
        if (header.flags & FLAG_INITIATOR != 0) == self.sas[index].initiator {
            return None;
        }
        if header.is_response() {
            let payloads = self.open(index, data, &header)?;
            self.last_received = Instant::now();
            return Some(Received::Response(header.spi_i, header.id, Message { header, payloads }));
        }
        let sa = &self.sas[index];
        if header.id.wrapping_add(1) == sa.peer_next {
            // Our answer got lost: the same again.
            if let Some((id, packets)) = &sa.last_response {
                if *id == header.id {
                    for packet in packets.clone() {
                        self.send_raw(&packet);
                    }
                }
            }
            return None;
        }
        if header.id != sa.peer_next {
            return None;
        }
        let payloads = self.open(index, data, &header)?;
        self.last_received = Instant::now();
        let message = Message { header: header.clone(), payloads };
        let (answer, after) = self.answer(index, &message);
        let sa = &mut self.sas[index];
        let response = Session::header(sa, header.exchange, true, header.id);
        let limit = self.fragmentation.then_some(if self.server.is_ipv4() { FRAGMENT_V4 } else { FRAGMENT_V6 });
        let packets = encode_encrypted(&response, &answer, &sa.out, limit);
        sa.peer_next = header.id.wrapping_add(1);
        sa.last_response = Some((header.id, packets.clone()));
        for packet in &packets {
            self.send_raw(packet);
        }
        match after {
            After::Nothing => {}
            After::NewIke(new) => {
                let old = self.sas.len() - 1;
                self.sas[old].retired = Some(Instant::now() + RETIRED);
                self.sas.push(*new);
            }
            After::DropIke(spi_i) => self.sas.retain(|sa| sa.spi_i != spi_i),
        }
        None
    }

    // ---- the server's requests ---------------------------------------------------------

    fn answer(&mut self, index: usize, message: &Message) -> (Vec<Payload>, After) {
        match message.header.exchange {
            INFORMATIONAL => self.informational(index, message),
            CREATE_CHILD_SA if index + 1 == self.sas.len() => {
                let theirs = message.find(SA).and_then(|p| decode_proposals(&p.body).ok()).unwrap_or_default();
                if theirs.iter().any(|p| p.protocol == PROTO_IKE) {
                    self.rekeyed_ike(message, theirs)
                } else if let Some(notify) = message.notify(REKEY_SA) {
                    (self.rekeyed_child(message, theirs, &notify), After::Nothing)
                } else {
                    (self.child_from_server(message, theirs), After::Nothing)
                }
            }
            CREATE_CHILD_SA => (vec![notify(0, &[], TEMPORARY_FAILURE, &[])], After::Nothing),
            _ => (Vec::new(), After::Nothing),
        }
    }

    fn informational(&mut self, index: usize, message: &Message) -> (Vec<Payload>, After) {
        let mut answer = Vec::new();
        let mut after = After::Nothing;
        for payload in message.all(DELETE) {
            let Some((protocol, spis)) = parse_delete(&payload.body) else { continue };
            if protocol == PROTO_IKE {
                if index + 1 == self.sas.len() {
                    self.ended = Some(Ended::Retry(format!("{} closed the connection (it deleted the IKE SA)", self.host)));
                } else {
                    after = After::DropIke(self.sas[index].spi_i);
                }
                continue;
            }
            if protocol != PROTO_ESP {
                continue;
            }
            let mut ours = Vec::new();
            let mut gone = Vec::new();
            for spi in spis.iter().filter(|s| s.len() == 4) {
                let spi = u32::from_be_bytes(spi[..4].try_into().unwrap());
                if let Some(child) = self.children.iter().find(|c| c.spi_out == spi) {
                    ours.push(child.spi_in.to_be_bytes().to_vec());
                    gone.push(child.id);
                }
            }
            self.remove_children(&gone);
            if !ours.is_empty() {
                answer.push(delete(PROTO_ESP, &ours));
            }
            if !gone.is_empty() && (0..self.config.children.len()).any(|i| !self.children.iter().any(|c| c.config == i && c.retired.is_none())) {
                // A child of the configuration has no SA now: the server may make it again
                // (strongSwan does after a hard expiry); else this end does, shortly.
                self.recreate_at.get_or_insert(Instant::now() + RECREATE);
            }
        }
        if let Some(lifetime) = message.notify(AUTH_LIFETIME) {
            self.auth_lifetime(&lifetime.data);
        }
        if let Some(redirect) = message.notify(REDIRECT) {
            // The server sends this end elsewhere (RFC 5685 §5): answered, then gone there.
            self.ended = Some(self.redirected(&redirect.data));
        }
        if self.mobike {
            // The server's addresses changed (its UPDATE_SA_ADDRESSES, ADDITIONAL_*): its
            // messages now come from where this one did.
            self.peer_addresses(message);
            let moved = message.notify(UPDATE_SA_ADDRESSES).is_some() || message.notifies().iter().any(|n| matches!(n.kind, ADDITIONAL_IP4_ADDRESS | ADDITIONAL_IP6_ADDRESS | NO_ADDITIONAL_ADDRESSES));
            if let Some(from) = self.last_from.filter(|from| moved && *from != self.server) {
                self.set_server(from);
            }
            if message.notify(NAT_DETECTION_SOURCE_IP).is_some() {
                answer.extend(self.nat_detection());
            }
            if let Some(cookie) = message.notify(COOKIE2) {
                answer.push(notify(0, &[], COOKIE2, &cookie.data));
            }
        }
        (answer, after)
    }

    /// NAT detection for the current IKE SA: this end's source made up (so the server keeps
    /// it behind a NAT: UDP encapsulation stays), the server's as it is.
    fn nat_detection(&self) -> Vec<Payload> {
        let sa = self.current();
        let ip = match self.server.ip() {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        vec![
            notify(0, &[], NAT_DETECTION_SOURCE_IP, &random_bytes::<20>()),
            notify(0, &[], NAT_DETECTION_DESTINATION_IP, &sha1(&[&sa.spi_i, &sa.spi_r, &ip, &self.server.port().to_be_bytes()])),
        ]
    }

    /// Sends IKE and ESP to `server` from now on.
    fn set_server(&mut self, server: SocketAddr) {
        self.server = server;
        if let Some(out) = self.shared.out.lock().unwrap().as_mut() {
            out.server = server;
        }
    }

    /// The server's NAT_DETECTION_DESTINATION_IP in an INFORMATIONAL answer: changed from the
    /// last one under this IKE SA, this end's NAT mapping did (strongSwan's has_mapping_changed).
    fn mapping_changed(&mut self, answer: &Message) -> bool {
        let Some(hash) = answer.notify(NAT_DETECTION_DESTINATION_IP).map(|n| n.data) else { return false };
        let spi = self.current().spi_i;
        let changed = matches!(&self.nat_seen, Some((seen_spi, seen)) if *seen_spi == spi && *seen != hash);
        self.nat_seen = Some((spi, hash));
        changed
    }

    /// MOBIKE (RFC 4555 §3.5): tells the server this end's address is now the one this
    /// message comes from (UPDATE_SA_ADDRESSES, with NAT detection and a COOKIE2 it must give
    /// back).
    fn update_addresses(&mut self) -> Result<(), Ended> {
        self.update_due = false;
        let cookie = random_bytes::<16>().to_vec();
        let mut payloads = vec![notify(0, &[], UPDATE_SA_ADDRESSES, &[]), notify(0, &[], COOKIE2, &cookie)];
        payloads.extend(self.nat_detection());
        let answer = self.request(INFORMATIONAL, payloads)?;
        if let Some(error) = answer.error() {
            return Err(Ended::Retry(format!("{} did not take this end's new address ({})", self.host, notify_name(error.kind))));
        }
        if answer.notify(COOKIE2).map(|n| n.data) != Some(cookie) {
            return Err(Ended::Retry(format!("{}'s answer to this end's new address lacks its COOKIE2", self.host)));
        }
        let _ = self.mapping_changed(&answer);
        Ok(())
    }

    /// This end's address as a packet to the server gets it: changed, MOBIKE tells the
    /// server; without MOBIKE any message from the new address does (strongSwan updates a
    /// peer behind a NAT by it).
    fn check_local(&mut self) -> Result<(), Ended> {
        if self.local_checked.elapsed() < LOCAL_CHECK {
            return Ok(());
        }
        self.local_checked = Instant::now();
        let port = self.socket.local_addr().map(|a| a.port()).unwrap_or(0);
        let now = SocketAddr::new(self.local_ip(), port);
        let before = self.local.replace(now);
        if before.is_none_or(|before| before == now) {
            return Ok(());
        }
        if self.mobike {
            self.update_due = true;
            Ok(())
        } else {
            self.request(INFORMATIONAL, Vec::new()).map(|_| ())
        }
    }

    fn auth_lifetime(&mut self, data: &[u8]) {
        if let Ok(seconds) = <[u8; 4]>::try_from(data) {
            let seconds = u32::from_be_bytes(seconds) as f64;
            // Reauthenticate a little before the server would end it.
            let at = Instant::now() + Duration::from_secs_f64((seconds * 0.9).max(seconds - 60.0).max(1.0));
            self.reauth_at = Some(self.reauth_at.map_or(at, |current| current.min(at)));
        }
    }

    fn new_spi(&self) -> u32 {
        loop {
            let spi = u32::from_be_bytes(random_bytes());
            if spi >= 256 && !self.children.iter().any(|c| c.spi_in == spi) {
                return spi;
            }
        }
    }

    /// The server rekeys a CHILD_SA (§1.3.3): this end answers and takes the new one.
    fn rekeyed_child(&mut self, message: &Message, theirs: Vec<Proposal>, rekey: &Notify) -> Vec<Payload> {
        let Some(old) = <[u8; 4]>::try_from(rekey.spi.as_slice()).ok().map(u32::from_be_bytes).and_then(|spi| self.children.iter().position(|c| c.spi_out == spi && c.retired.is_none())) else {
            return vec![notify(PROTO_ESP, &rekey.spi, CHILD_SA_NOT_FOUND, &[])];
        };
        let config_index = self.children[old].config;
        self.answer_child(message, theirs, config_index, Some(old))
    }

    /// The server makes a CHILD_SA (strongSwan recreates one it closed): this end takes it for
    /// a child of the configuration that has none.
    fn child_from_server(&mut self, message: &Message, theirs: Vec<Proposal>) -> Vec<Payload> {
        let Some(config_index) = (0..self.config.children.len()).find(|i| !self.children.iter().any(|c| c.config == *i && c.retired.is_none())) else {
            return vec![notify(0, &[], NO_ADDITIONAL_SAS, &[])];
        };
        let answer = self.answer_child(message, theirs, config_index, None);
        if self.children.iter().any(|c| c.config == config_index && c.retired.is_none()) {
            self.recreate_at = None;
            self.went_up();
        }
        answer
    }

    /// Answers a CREATE_CHILD_SA for child `config_index` (`old`: the one it rekeys).
    fn answer_child(&mut self, message: &Message, theirs: Vec<Proposal>, config_index: usize, old: Option<usize>) -> Vec<Payload> {
        let ours = &self.config.children[config_index].esp_proposals;
        let Some(mut chosen) = choose(ours, &theirs, true) else {
            return vec![notify(0, &[], NO_PROPOSAL_CHOSEN, &[])];
        };
        let Some(server_spi) = theirs.iter().find(|p| p.number == chosen.number).and_then(|p| <[u8; 4]>::try_from(p.spi.as_slice()).ok()).map(u32::from_be_bytes) else {
            return vec![notify(0, &[], INVALID_SYNTAX, &[])];
        };
        let Some(ni) = message.find(NONCE).map(|p| p.body.clone()) else { return vec![notify(0, &[], INVALID_SYNTAX, &[])] };
        let nr = random_bytes::<32>().to_vec();
        let group = chosen.first(TYPE_KE).map(|t| t.id).filter(|g| *g != 0);
        let mut answer = Vec::new();
        let shared = match group {
            Some(group) => {
                let their_ke = message.find(KE).and_then(|p| parse_ke(&p.body));
                match their_ke {
                    Some((their_group, data)) if their_group == group => {
                        let Some(ke) = KeyExchange::new(group) else { return vec![notify(0, &[], NO_PROPOSAL_CHOSEN, &[])] };
                        let public = ke.public.clone();
                        let Some(shared) = ke.shared(data) else { return vec![notify(0, &[], INVALID_SYNTAX, &[])] };
                        answer.push(ke_payload(group, &public));
                        Some(shared)
                    }
                    _ => return vec![notify(0, &[], INVALID_KE_PAYLOAD, &group.to_be_bytes())],
                }
            }
            None => None,
        };
        let sa = self.current();
        let (out, inn) = match child_keys(sa.prf, &sa.sk_d, &chosen, shared.as_deref(), &ni, &nr, false) {
            Ok(keys) => keys,
            Err(_) => return vec![notify(0, &[], NO_PROPOSAL_CHOSEN, &[])],
        };
        let spi_in = self.new_spi();
        let tsi = message.find(TSI).map(|p| parse_ts(&p.body)).unwrap_or_default();
        let tsr = message.find(TSR).map(|p| parse_ts(&p.body)).unwrap_or_default();
        let (local, remote) = match old {
            Some(old) => (if tsr.is_empty() { self.children[old].local.clone() } else { tsr.clone() }, if tsi.is_empty() { self.children[old].remote.clone() } else { tsi.clone() }),
            None if tsi.is_empty() || tsr.is_empty() => return vec![notify(0, &[], TS_UNACCEPTABLE, &[])],
            None => (tsr.clone(), tsi.clone()),
        };
        let id = self.install_child(config_index, spi_in, server_spi, chosen.clone(), out, inn, local, remote);
        if let Some(old) = old {
            // The old one takes what is on its way, until the server deletes it.
            self.children[old].retired = Some(Instant::now() + RETIRED);
            let old_id = self.children[old].id;
            if self.rekeying_child == Some(old_id) {
                // A collision with this end's rekey of it (settled when ours is answered).
                self.peer_child_rekeys.insert(old_id, (ni.clone().min(nr.clone()), id));
            }
        }
        chosen.spi = spi_in.to_be_bytes().to_vec();
        let mut payloads = vec![Payload::new(SA, encode_proposals(&[chosen])), Payload::new(NONCE, nr)];
        payloads.append(&mut answer);
        payloads.push(ts(TSI, &tsi));
        payloads.push(ts(TSR, &tsr));
        payloads
    }

    /// The server rekeys the IKE SA (§1.3.2): this end answers; the new SA is the server's.
    fn rekeyed_ike(&mut self, message: &Message, theirs: Vec<Proposal>) -> (Vec<Payload>, After) {
        let fail = |kind: u16, data: &[u8]| (vec![notify(0, &[], kind, data)], After::Nothing);
        let Some(mut chosen) = choose(&self.config.ike_proposals, &theirs, false) else { return fail(NO_PROPOSAL_CHOSEN, &[]) };
        let Some(group) = chosen.first(TYPE_KE).map(|t| t.id) else { return fail(NO_PROPOSAL_CHOSEN, &[]) };
        let Some(spi_i) = theirs.iter().find(|p| p.number == chosen.number).and_then(|p| <[u8; 8]>::try_from(p.spi.as_slice()).ok()) else { return fail(INVALID_SYNTAX, &[]) };
        let Some(ni) = message.find(NONCE).map(|p| p.body.clone()) else { return fail(INVALID_SYNTAX, &[]) };
        let Some((their_group, data)) = message.find(KE).and_then(|p| parse_ke(&p.body)) else { return fail(INVALID_SYNTAX, &[]) };
        if their_group != group {
            return fail(INVALID_KE_PAYLOAD, &group.to_be_bytes());
        }
        let Some(ke) = KeyExchange::new(group) else { return fail(NO_PROPOSAL_CHOSEN, &[]) };
        let public = ke.public.clone();
        let Some(shared) = ke.shared(data) else { return fail(INVALID_SYNTAX, &[]) };
        let nr = random_bytes::<32>().to_vec();
        let spi_r: [u8; 8] = random_bytes();
        let old = self.current();
        let skeyseed = old.prf.prf(&old.sk_d, &[&shared, &ni, &nr]);
        let Some(prf) = chosen.first(TYPE_PRF).and_then(|t| Prf::new(t.id)) else { return fail(NO_PROPOSAL_CHOSEN, &[]) };
        let skeyseed = if prf == old.prf { skeyseed } else { prf.prf(&old.sk_d, &[&shared, &ni, &nr]) };
        let Ok(mut new) = derive_ike(&chosen, &skeyseed, &ni, &nr, spi_i, spi_r, false) else { return fail(NO_PROPOSAL_CHOSEN, &[]) };
        new.peer_next = 0;
        new.next_id = 0;
        let old_spi = old.spi_i;
        if self.rekeying_ike == Some(old_spi) {
            self.peer_ike_rekeys.push((old_spi, ni.clone().min(nr.clone()), spi_i));
        }
        chosen.spi = spi_r.to_vec();
        (vec![Payload::new(SA, encode_proposals(&[chosen])), Payload::new(NONCE, nr), ke_payload(group, &public)], After::NewIke(Box::new(new)))
    }

    // ---- this end's requests -----------------------------------------------------------

    /// Sends `payloads` as a request on the IKE SA `spi_i` and waits for its response (taking
    /// in everything else meanwhile), retransmitting as charon does.
    fn request_on(&mut self, spi_i: [u8; 8], exchange: u8, payloads: Vec<Payload>) -> Result<Message, Ended> {
        let index = self.sa_index(&spi_i).ok_or_else(|| Ended::Retry("the IKE SA is gone".into()))?;
        let limit = self.fragment_limit();
        let sa = &mut self.sas[index];
        let id = sa.next_id;
        sa.next_id += 1;
        let header = Session::header(sa, exchange, false, id);
        let packets = encode_encrypted(&header, &payloads, &sa.out, limit);
        let mut timeout = self.retransmit.timeout;
        let mut tries = 0;
        let mut probed = false;
        for packet in &packets {
            self.send_raw(packet);
        }
        let mut deadline = Instant::now() + Duration::from_secs_f64(timeout);
        loop {
            if self.stopped() {
                return Err(Ended::Stopped);
            }
            let until = deadline.min(Instant::now() + TICK);
            if let Some(Received::Response(spi, response_id, message)) = self.receive(until) {
                if spi == spi_i && response_id == id {
                    if let Some(from) = self.last_from.filter(|from| self.mobike && from.ip() != self.server.ip()) {
                        // Answered on another of the server's addresses: the path is there now.
                        let old = self.server.ip();
                        self.set_server(from);
                        self.server_addresses.retain(|a| *a != from.ip());
                        self.server_addresses.push(old);
                        self.update_due = true;
                    }
                    return Ok(message);
                }
            }
            if let Some(ended) = self.ended.take() {
                return Err(ended);
            }
            self.keepalive();
            if Instant::now() >= deadline {
                if tries >= self.retransmit.tries {
                    if self.mobike && !probed && !self.server_addresses.is_empty() {
                        // MOBIKE: the same request to the server's other addresses; the one
                        // that answers is where it is now (then UPDATE_SA_ADDRESSES). On the
                        // configured port, 500 being 4500 (strongSwan's apply_port).
                        probed = true;
                        let natt = port(if self.config.port == 500 { 4500 } else { self.config.port });
                        for address in self.server_addresses.clone() {
                            for packet in &packets {
                                let _ = self.socket.send_to(&[&[0u8; 4][..], packet].concat(), SocketAddr::new(address, natt));
                            }
                        }
                        deadline = Instant::now() + Duration::from_secs_f64(self.retransmit.timeout * 2.0);
                        continue;
                    }
                    return Err(Ended::Retry(format!("{} stopped answering ({} retransmissions)", self.host, tries)));
                }
                tries += 1;
                timeout *= self.retransmit.base;
                deadline = Instant::now() + Duration::from_secs_f64(timeout);
                for packet in &packets {
                    self.send_raw(packet);
                }
            }
        }
    }

    fn request(&mut self, exchange: u8, payloads: Vec<Payload>) -> Result<Message, Ended> {
        let spi = self.current().spi_i;
        self.request_on(spi, exchange, payloads)
    }

    /// An INFORMATIONAL Delete of the current IKE SA, sent once, not waited for.
    fn send_delete_now(&mut self) {
        let limit = self.fragment_limit();
        let Some(sa) = self.sas.last_mut() else { return };
        let id = sa.next_id;
        sa.next_id += 1;
        let header = Session::header(sa, INFORMATIONAL, false, id);
        for packet in encode_encrypted(&header, &[delete(PROTO_IKE, &[])], &sa.out, limit) {
            self.send_raw(&packet);
        }
    }

    fn keepalive(&mut self) {
        if !self.marker {
            return;
        }
        let mut out = self.shared.out.lock().unwrap();
        if let Some(out) = out.as_mut() {
            if out.last_sent.elapsed() >= NAT_KEEPALIVE {
                let _ = self.socket.send_to(&[0xff], self.server);
                out.last_sent = Instant::now();
            }
        }
    }

    // ---- getting up --------------------------------------------------------------------

    fn establish(&mut self) -> Result<(), Ended> {
        let (init_request, init_response, ni, nr) = self.ike_sa_init()?;
        if !self.marker {
            // NAT detected (made so): IKE_AUTH and ESP go to the NAT-T port (RFC 7296 §2.23).
            self.server.set_port(port(4500));
            self.marker = true;
        }
        *self.shared.out.lock().unwrap() = Some(Outbound { socket: self.socket.clone(), server: self.server, sas: Vec::new(), last_sent: Instant::now() });
        self.shared.link.set(Status::Connecting, format!("authenticating with {} ({})", self.host, self.current().proposal.describe()));
        self.ike_auth(&init_request, &init_response, &ni, &nr)?;
        // The other children.
        for index in 1..self.config.children.len() {
            self.create_child(index)?;
        }
        self.went_up();
        Ok(())
    }

    fn ike_sa_init(&mut self) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>), Ended> {
        let proposals = &self.config.ike_proposals;
        let mut group = proposals.iter().find_map(|p| p.first(TYPE_KE)).map(|t| t.id).ok_or_else(|| Ended::Stop("the IKE proposals have no key exchange".into()))?;
        let spi_i: [u8; 8] = random_bytes();
        let ni = random_bytes::<32>().to_vec();
        let mut cookie: Option<Vec<u8>> = None;
        for _ in 0..6 {
            let ke = KeyExchange::new(group).ok_or_else(|| Ended::Stop(format!("key exchange {} is not one the engine has", crypto::group_name(group))))?;
            let mut payloads = Vec::new();
            if let Some(cookie) = &cookie {
                payloads.push(notify(0, &[], COOKIE, cookie));
            }
            payloads.push(Payload::new(SA, encode_proposals(proposals)));
            payloads.push(ke_payload(group, &ke.public));
            payloads.push(Payload::new(NONCE, ni.clone()));
            // NAT_DETECTION_SOURCE_IP made up (strongSwan's forced encapsulation), the
            // destination's as it is.
            payloads.push(notify(0, &[], NAT_DETECTION_SOURCE_IP, &random_bytes::<20>()));
            let ip = match self.server.ip() {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            payloads.push(notify(0, &[], NAT_DETECTION_DESTINATION_IP, &sha1(&[&spi_i, &[0u8; 8], &ip, &self.server.port().to_be_bytes()])));
            if self.config.fragmentation {
                payloads.push(notify(0, &[], IKEV2_FRAGMENTATION_SUPPORTED, &[]));
            }
            let hashes: Vec<u8> = [auth::HASH_SHA256, auth::HASH_SHA384, auth::HASH_SHA512, auth::HASH_IDENTITY].iter().flat_map(|h| h.to_be_bytes()).collect();
            payloads.push(notify(0, &[], SIGNATURE_HASH_ALGORITHMS, &hashes));
            // Redirects are followed (RFC 5685); after one, the gateway it came from is named.
            match self.redirected_from {
                Some(from) => payloads.push(notify(0, &[], REDIRECTED_FROM, &redirect_data(&from.to_string(), &[]))),
                None => payloads.push(notify(0, &[], REDIRECT_SUPPORTED, &[])),
            }
            let header = Header { spi_i, spi_r: [0; 8], next: 0, exchange: IKE_SA_INIT, flags: FLAG_INITIATOR, id: 0, length: 0 };
            let request = encode_plain(&header, &payloads);
            let response = self.init_exchange(&request, &spi_i, &ni)?;
            let parsed = Header::parse(&response).unwrap();
            let (payloads, _) = parse_chain(parsed.next, &response[HEADER..], HEADER).map_err(|e| Ended::Retry(format!("{}'s IKE_SA_INIT answer: {e}", self.host)))?;
            let message = Message { header: parsed.clone(), payloads };
            if let Some(notify) = message.notify(COOKIE) {
                cookie = Some(notify.data);
                continue;
            }
            if let Some(redirect) = message.notify(REDIRECT) {
                return Err(self.redirected(&redirect.data));
            }
            if let Some(error) = message.error() {
                match error.kind {
                    INVALID_KE_PAYLOAD => {
                        let wanted = <[u8; 2]>::try_from(error.data.as_slice()).map(u16::from_be_bytes).unwrap_or(0);
                        if wanted != group && proposals.iter().any(|p| p.of(TYPE_KE).any(|t| t.id == wanted)) {
                            group = wanted;
                            continue;
                        }
                        return Err(Ended::Retry(format!("{} wants key exchange {}, which the proposals do not have", self.host, crypto::group_name(wanted))));
                    }
                    NO_PROPOSAL_CHOSEN => {
                        let offered: Vec<String> = proposals.iter().map(Proposal::describe).collect();
                        return Err(Ended::Retry(format!("{} accepts none of the IKE proposals ({}): NO_PROPOSAL_CHOSEN", self.host, offered.join(", "))));
                    }
                    other => return Err(Ended::Retry(format!("{} refused IKE_SA_INIT: {}", self.host, notify_name(other)))),
                }
            }
            let chosen = message.find(SA).and_then(|p| decode_proposals(&p.body).ok()).and_then(|mut p| p.pop()).ok_or_else(|| Ended::Retry(format!("{}'s IKE_SA_INIT answer has no SA", self.host)))?;
            accepts(proposals, &chosen).map_err(|e| Ended::Retry(format!("{}: {e}", self.host)))?;
            let (their_group, their_public) = message.find(KE).and_then(|p| parse_ke(&p.body)).ok_or_else(|| Ended::Retry(format!("{}'s IKE_SA_INIT answer has no KE", self.host)))?;
            if their_group != group || chosen.first(TYPE_KE).map(|t| t.id) != Some(group) {
                return Err(Ended::Retry(format!("{} answered with another key exchange than asked", self.host)));
            }
            let nr = message.find(NONCE).map(|p| p.body.clone()).filter(|n| (16..=256).contains(&n.len())).ok_or_else(|| Ended::Retry(format!("{}'s IKE_SA_INIT answer has no nonce", self.host)))?;
            let shared = ke.shared(their_public).ok_or_else(|| Ended::Retry(format!("{}'s key exchange value is not valid", self.host)))?;
            self.fragmentation = self.config.fragmentation && message.notify(IKEV2_FRAGMENTATION_SUPPORTED).is_some();
            self.multiple_auth = message.notify(MULTIPLE_AUTH_SUPPORTED).is_some();
            self.peer_hashes = message.notify(SIGNATURE_HASH_ALGORITHMS).map(|n| n.data.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect());
            let prf = chosen.first(TYPE_PRF).and_then(|t| Prf::new(t.id)).ok_or_else(|| Ended::Retry("the chosen proposal has no PRF".into()))?;
            let skeyseed = prf.prf(&[ni.as_slice(), nr.as_slice()].concat(), &[&shared]);
            let sa = derive_ike(&chosen, &skeyseed, &ni, &nr, spi_i, parsed.spi_r, true).map_err(Ended::Retry)?;
            let mut sa = sa;
            sa.next_id = 1;
            self.sas.push(sa);
            return Ok((request, response, ni, nr));
        }
        Err(Ended::Retry(format!("{} keeps asking IKE_SA_INIT again (cookies, key exchanges)", self.host)))
    }

    /// Sends the IKE_SA_INIT request until its answer comes. A REDIRECT without this end's
    /// nonce `ni` is not one (RFC 5685 §5: ignored, so a forged one does not end the attempt;
    /// strongSwan does not look).
    fn init_exchange(&mut self, request: &[u8], spi_i: &[u8; 8], ni: &[u8]) -> Result<Vec<u8>, Ended> {
        let mut timeout = self.retransmit.timeout;
        let mut tries = 0;
        self.send_raw(request);
        let mut deadline = Instant::now() + Duration::from_secs_f64(timeout);
        loop {
            if self.stopped() {
                return Err(Ended::Stopped);
            }
            if let Some(Received::Init(response)) = self.receive(deadline.min(Instant::now() + TICK)) {
                if &response[..8] == spi_i && !forged_redirect(&response, ni) {
                    return Ok(response);
                }
            }
            if Instant::now() >= deadline {
                if tries >= self.retransmit.tries {
                    return Err(Ended::Retry(format!("no answer from {} (UDP port {})", self.host, self.server.port())));
                }
                tries += 1;
                timeout *= self.retransmit.base;
                deadline = Instant::now() + Duration::from_secs_f64(timeout);
                self.send_raw(request);
            }
        }
    }

    /// This end's address as the server sees it before NAT (strongSwan's default identity).
    fn local_ip(&self) -> IpAddr {
        let probe = UdpSocket::bind(if self.server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).and_then(|s| s.connect(self.server).map(|_| s)).and_then(|s| s.local_addr());
        probe.map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// The identity round `round` is done as (IDi).
    fn round_identity(&self, round: &Round) -> Identity {
        match (&round.id, &round.auth) {
            (Some(id), _) => id.clone(),
            (None, LocalAuth::Pubkey { chain, .. }) => x509::Certificate::read(&chain[0]).map(|c| Identity::of_subject(&c)).unwrap_or(Identity::Any),
            (None, LocalAuth::Eap(EapAuth { identity: Some(user), .. })) => Identity::parse(user).unwrap_or_else(|_| Identity::Fqdn(user.clone())),
            (None, LocalAuth::Eap(EapAuth { certificate: Some((chain, _)), .. })) => x509::Certificate::read(&chain[0]).map(|c| Identity::of_subject(&c)).unwrap_or(Identity::Any),
            (None, _) => Identity::from_ip(self.local_ip()),
        }
    }

    /// IKE_AUTH: this end's rounds (RFC 4739 when more than one: ANOTHER_AUTH_FOLLOWS), the
    /// server's AUTH in its first answer (or, EAP-only (RFC 5998), none and a mutual EAP
    /// method), the configuration and the first CHILD_SA in the last answer.
    fn ike_auth(&mut self, init_request: &[u8], init_response: &[u8], ni: &[u8], nr: &[u8]) -> Result<(), Ended> {
        let config = self.config;
        if config.rounds.len() > 1 && !self.multiple_auth {
            return Err(Ended::Stop(format!(
                "{} does not take several authentication rounds (no MULTIPLE_AUTH_SUPPORTED), and the configuration has {}",
                self.host,
                config.rounds.len()
            )));
        }
        let expected = config.expected_remote_id(self.host);
        let (prf, sk_p_own, sk_p_peer) = {
            let sa = self.current();
            (sa.prf, sa.sk_p_own.clone(), sa.sk_p_peer.clone())
        };
        let (child_payloads, spi_in) = self.child_request(0, false);
        let mut child_payloads = Some(child_payloads);
        // The server: its IDr (octets for its AUTH), and whether its AUTH was checked yet.
        let mut server: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut server_verified = false;
        let mut last: Option<Message> = None;
        for (number, round) in config.rounds.iter().enumerate() {
            let first = number == 0;
            let more = number + 1 < config.rounds.len();
            let idi = self.round_identity(round);
            let idi_body = idi.body();
            let octets_i = auth::signed_octets(prf, init_request, nr, &sk_p_own, &idi_body);
            let mut payloads = vec![Payload::new(IDI, idi_body.clone())];
            if let (LocalAuth::Pubkey { chain, .. }, true) = (&round.auth, config.send_cert) {
                payloads.extend(chain.iter().map(|der| cert(der)));
            }
            if first {
                if config.send_certreq && matches!(config.remote_auth, RemoteAuth::Pubkey) {
                    payloads.push(certreq(&self.trust.hashes));
                }
                if config.send_remote_id && expected != Identity::Any {
                    payloads.push(Payload::new(IDR, expected.body()));
                }
            }
            match &round.auth {
                LocalAuth::Psk(secret) => payloads.push(auth(auth::AUTH_PSK, &auth::shared_key_auth(prf, secret, &octets_i))),
                LocalAuth::Pubkey { key, .. } => {
                    let (method, data) = key.sign(&octets_i, self.peer_hashes.as_deref()).map_err(|e| Ended::Stop(format!("{}: {e}", self.host)))?;
                    payloads.push(auth(method, &data));
                }
                LocalAuth::Eap(_) => {}
            }
            if first {
                payloads.push(notify(0, &[], INITIAL_CONTACT, &[]));
                if self.multiple_auth {
                    payloads.push(notify(0, &[], MULTIPLE_AUTH_SUPPORTED, &[]));
                }
                payloads.push(notify(0, &[], EAP_ONLY_AUTHENTICATION, &[]));
                if config.mobike {
                    // (This end's other addresses are the host's; it says so when it moves.)
                    payloads.push(notify(0, &[], MOBIKE_SUPPORTED, &[]));
                    payloads.push(notify(0, &[], NO_ADDITIONAL_ADDRESSES, &[]));
                }
                if let Some(request) = self.configuration_request() {
                    payloads.push(request);
                }
                payloads.extend(child_payloads.take().unwrap_or_default());
            }
            let is_eap = matches!(round.auth, LocalAuth::Eap(_));
            if more && !is_eap {
                payloads.push(notify(0, &[], ANOTHER_AUTH_FOLLOWS, &[]));
            }
            let response = self.request(IKE_AUTH, payloads)?;
            self.refused(&response, round)?;
            if !server_verified && server.is_none() {
                let idr_body = response.find(IDR).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{}'s IKE_AUTH answer has no IDr", self.host)))?;
                let octets_r = auth::signed_octets(prf, init_response, ni, &sk_p_peer, &idr_body);
                if response.find(AUTH).is_some() || !is_eap {
                    self.verify_server(&response, &idr_body, &expected, &octets_r, is_eap)?;
                    server_verified = true;
                } else {
                    // EAP-only: the server proves itself inside EAP (checked after it).
                    let idr = Identity::from_payload(&idr_body).ok_or_else(|| Ended::Retry(format!("{}: its IDr cannot be read", self.host)))?;
                    if !idr.matches(&expected) {
                        return Err(Ended::Retry(format!("{}: it is {idr}, not {expected}", self.host)));
                    }
                }
                if response.notify(ANOTHER_AUTH_FOLLOWS).is_some() {
                    return Err(Ended::Stop(format!("{} authenticates itself in several rounds; the engine checks one", self.host)));
                }
                server = Some((idr_body, octets_r));
            }
            let octets_r = server.as_ref().map(|(_, octets)| octets.clone()).unwrap_or_default();
            let message = match &round.auth {
                LocalAuth::Eap(eap_auth) => {
                    let eap_only = !server_verified;
                    let message = self.eap_round(response, eap_auth, &idi, &expected, &octets_i, &octets_r, eap_only, more)?;
                    server_verified = true;
                    message
                }
                _ => response,
            };
            last = Some(message);
        }
        let last = last.unwrap();
        if let Some(redirect) = last.notify(REDIRECT) {
            // Authenticated, and sent elsewhere (RFC 5685 §6).
            return Err(self.redirected(&redirect.data));
        }
        if let Some(lifetime) = last.notify(AUTH_LIFETIME) {
            self.auth_lifetime(&lifetime.data);
        }
        self.mobike = config.mobike && last.notify(MOBIKE_SUPPORTED).is_some();
        self.peer_addresses(&last);
        if !self.config.reauth_time.is_zero() {
            let at = jittered(self.config.reauth_time).unwrap();
            self.reauth_at = Some(self.reauth_at.map_or(at, |current| current.min(at)));
        }
        self.ike_rekey_at = jittered(self.config.rekey_time);
        // The configuration the server gave.
        if let Some((_, attributes)) = last.find(CP).and_then(|p| parse_cp(&p.body)) {
            for (kind, value) in attributes {
                match (kind, value.len()) {
                    (INTERNAL_IP4_ADDRESS, 4) => self.addresses.push(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(value.as_slice()).unwrap()))),
                    (INTERNAL_IP6_ADDRESS, 17) => self.addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&value[..16]).unwrap()))),
                    (INTERNAL_IP4_DNS, 4) => self.dns.push(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(value.as_slice()).unwrap()))),
                    (INTERNAL_IP6_DNS, 16) => self.dns.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(value.as_slice()).unwrap()))),
                    (INTERNAL_DNS_DOMAIN, n) if n > 0 => self.domains.push(String::from_utf8_lossy(&value).trim_end_matches('.').to_string()),
                    _ => {}
                }
            }
        }
        self.child_response(0, &last, spi_in, None, ni, nr, true)?;
        if self.addresses.is_empty() {
            let local = self.children.first().map(|c| c.local.clone()).unwrap_or_default();
            match local.first().filter(|ts| ts.start == ts.end) {
                Some(ts) => self.addresses.push(ts.start),
                None => return Err(Ended::Retry(format!("{} gave this end no virtual IP (INTERNAL_IP4_ADDRESS)", self.host))),
            }
        }
        Ok(())
    }

    /// The CP request for the virtual IPs and DNS servers (None: no virtual IP asked for).
    fn configuration_request(&self) -> Option<Payload> {
        let mut attributes = Vec::new();
        for vip in &self.config.vips {
            match vip {
                IpAddr::V4(v4) => {
                    attributes.push((INTERNAL_IP4_ADDRESS, if v4.is_unspecified() { Vec::new() } else { v4.octets().to_vec() }));
                    attributes.push((INTERNAL_IP4_DNS, Vec::new()));
                }
                IpAddr::V6(v6) => {
                    attributes.push((INTERNAL_IP6_ADDRESS, if v6.is_unspecified() { Vec::new() } else { [&v6.octets()[..], &[128]].concat() }));
                    attributes.push((INTERNAL_IP6_DNS, Vec::new()));
                }
            }
        }
        if attributes.is_empty() {
            return None;
        }
        attributes.push((INTERNAL_DNS_DOMAIN, Vec::new()));
        Some(cp(CFG_REQUEST, &attributes))
    }

    /// An EAP round: the server's requests answered until EAP-Success, then AUTH with the MSK
    /// (or, from a method without one, SK_pi / SK_pr) both ways. `eap_only`: the server sent no
    /// AUTH of its own; the method must prove it.
    #[allow(clippy::too_many_arguments)]
    fn eap_round(&mut self, mut message: Message, eap_auth: &EapAuth, idi: &Identity, expected: &Identity, octets_i: &[u8], octets_r: &[u8], eap_only: bool, more: bool) -> Result<Message, Ended> {
        let host = self.host;
        let identity = eap_auth.identity.clone().unwrap_or_else(|| idi.to_string());
        let tls_wanted = eap_auth.method.is_none_or(|m| matches!(m, eap::TYPE_TLS | eap::TYPE_PEAP | eap::TYPE_TTLS));
        let tls = if tls_wanted {
            let server = eap_auth.aaa_id.clone().unwrap_or_else(|| expected.clone());
            let certificate = eap_auth.certificate.as_ref().map(|(chain, key)| (chain.as_slice(), key.as_ref()));
            Some(eaptls::TlsSetup::new(Arc::new(self.trust.clone()), server, certificate).map_err(|e| Ended::Stop(format!("{host}: {e}")))?)
        } else {
            None
        };
        let mut peer = eap::Peer::new(&identity, eap_auth.password.as_deref(), eap_auth.method, tls);
        loop {
            let Some(request) = message.find(EAP) else {
                return Err(Ended::Retry(format!("{host} asked for no EAP: it does not authenticate this end with EAP (its remote auth)")));
            };
            match peer.process(&request.body) {
                eap::Step::Respond(answer) => {
                    message = self.request(IKE_AUTH, vec![Payload::new(EAP, answer)])?;
                    self.refused_eap(&message, &peer)?;
                }
                eap::Step::Success => break,
                eap::Step::Failure(reason) => {
                    self.send_delete_now();
                    return Err(Ended::Stop(format!("{host}: {reason}; not trying again")));
                }
            }
        }
        if eap_only && !peer.mutual() {
            return Err(Ended::Retry(format!("{host} sent no AUTH of its own, and {} does not prove the server (EAP-only needs EAP-TLS, PEAP or EAP-TTLS)", peer.used_name())));
        }
        let (key_own, key_peer) = match peer.msk() {
            Some(msk) => (msk.to_vec(), msk.to_vec()),
            None => (self.current().sk_p_own.clone(), self.current().sk_p_peer.clone()),
        };
        let prf = self.current().prf;
        let mine = auth::shared_key_auth(prf, &key_own, octets_i);
        let mut payloads = vec![auth(auth::AUTH_PSK, &mine)];
        if more {
            payloads.push(notify(0, &[], ANOTHER_AUTH_FOLLOWS, &[]));
        }
        let message = self.request(IKE_AUTH, payloads)?;
        self.refused_eap(&message, &peer)?;
        let theirs = message.find(AUTH).map(|p| p.body.clone()).ok_or_else(|| Ended::Retry(format!("{host}'s last IKE_AUTH answer has no AUTH")))?;
        let expected_auth = auth::shared_key_auth(prf, &key_peer, octets_r);
        if theirs.first() != Some(&auth::AUTH_PSK) || !constant_time_eq(&theirs[4..], &expected_auth) {
            return Err(Ended::Retry(format!("{host}'s AUTH after EAP is wrong")));
        }
        Ok(message)
    }

    /// The server's other addresses (MOBIKE's ADDITIONAL_*_ADDRESS, NO_ADDITIONAL_ADDRESSES).
    fn peer_addresses(&mut self, message: &Message) {
        let notifies = message.notifies();
        if !notifies.iter().any(|n| matches!(n.kind, ADDITIONAL_IP4_ADDRESS | ADDITIONAL_IP6_ADDRESS | NO_ADDITIONAL_ADDRESSES)) {
            return;
        }
        self.server_addresses.clear();
        for n in notifies {
            let address = match (n.kind, n.data.len()) {
                (ADDITIONAL_IP4_ADDRESS, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(n.data.as_slice()).unwrap())),
                (ADDITIONAL_IP6_ADDRESS, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(n.data.as_slice()).unwrap())),
                _ => continue,
            };
            if address != self.server.ip() && !self.server_addresses.contains(&address) {
                self.server_addresses.push(address);
            }
        }
    }

    /// A REDIRECT's gateway: connect there (RFC 5685), from the server this end is at now.
    fn redirected(&self, data: &[u8]) -> Ended {
        match parse_redirect(data) {
            Some((gateway, _)) => Ended::Redirect { to: gateway, from: self.server.ip() },
            None => Ended::Retry(format!("{} sent a REDIRECT that cannot be read", self.host)),
        }
    }

    /// AUTHENTICATION_FAILED and its kin: this end's credentials were refused.
    fn refused(&self, message: &Message, round: &Round) -> Result<(), Ended> {
        self.refused_with(message, &round.auth.describe())
    }

    fn refused_eap(&self, message: &Message, peer: &eap::Peer) -> Result<(), Ended> {
        self.refused_with(message, &peer.used_name())
    }

    fn refused_with(&self, message: &Message, what: &str) -> Result<(), Ended> {
        match message.error() {
            Some(error) if error.kind == AUTHENTICATION_FAILED => {
                Err(Ended::Stop(format!("{} refused this end's authentication, with {what} (AUTHENTICATION_FAILED); not trying again", self.host)))
            }
            _ => Ok(()),
        }
    }

    /// The server's AUTH: its certificate (trusted, holding the identity expected) and
    /// signature, or the pre-shared key. `eap`: this end authenticates with EAP after.
    fn verify_server(&self, message: &Message, idr_body: &[u8], expected: &Identity, octets: &[u8], eap: bool) -> Result<String, Ended> {
        let host = self.host;
        let fail = |e: String| Ended::Retry(format!("{host}: {e}"));
        let idr = Identity::from_payload(idr_body).ok_or_else(|| fail("its IDr cannot be read".into()))?;
        let Some(auth_payload) = message.find(AUTH) else {
            return Err(fail(if eap { "it sent no AUTH of its own (it must prove itself with a certificate before EAP)".into() } else { "its IKE_AUTH answer has no AUTH".into() }));
        };
        let (method, data) = (*auth_payload.body.first().unwrap_or(&0), auth_payload.body.get(4..).unwrap_or(&[]));
        match &self.config.remote_auth {
            RemoteAuth::Psk(secret) => {
                if method != auth::AUTH_PSK {
                    return Err(fail(format!("it authenticated with a {}, not the pre-shared key", auth::method_name(method))));
                }
                let prf = self.current().prf;
                if !constant_time_eq(data, &auth::shared_key_auth(prf, secret, octets)) {
                    return Err(fail("its AUTH does not match the pre-shared key".into()));
                }
                if !idr.matches(expected) {
                    return Err(fail(format!("it is {idr}, not {expected}")));
                }
                Ok(idr.to_string())
            }
            RemoteAuth::Pubkey => {
                let certificates: Vec<Vec<u8>> = message.all(CERT).filter(|p| p.body.first() == Some(&CERT_X509_SIGNATURE)).map(|p| p.body[1..].to_vec()).collect();
                let end_entity = if !self.config.remote_certs.is_empty() {
                    // The configuration has its certificate: that one, no CA needed.
                    match certificates.first() {
                        Some(sent) if self.config.remote_certs.contains(sent) => sent.clone(),
                        Some(_) => return Err(fail("its certificate is not the one the configuration has for it".into())),
                        None => self.config.remote_certs[0].clone(),
                    }
                } else {
                    let Some(sent) = certificates.first() else { return Err(fail("it sent no certificate".into())) };
                    self.trust.verify(sent, &certificates[1..]).map_err(|e| {
                        let name = x509::Certificate::read(sent).map(|c| c.describe()).unwrap_or_default();
                        fail(format!("its certificate ({name}) is not trusted: {e}"))
                    })?;
                    sent.clone()
                };
                let certificate = x509::Certificate::read(&end_entity).ok_or_else(|| fail("its certificate cannot be read".into()))?;
                if !idr.held_by(&certificate) {
                    return Err(fail(format!("it says it is {idr}, which its certificate ({}) does not hold", certificate.describe())));
                }
                if !idr.matches(expected) && !expected.held_by(&certificate) {
                    return Err(fail(format!("its certificate ({}) is not for {expected} (remote id)", certificate.describe())));
                }
                auth::verify(&certificate.public_key, method, data, octets).map_err(fail)?;
                Ok(certificate.describe())
            }
        }
    }

    /// The SA, nonce, KE and traffic selectors asking for child `index` (with IKE_AUTH: no
    /// nonce or KE), and the SPI it will come in with.
    fn child_request(&self, index: usize, separate: bool) -> (Vec<Payload>, u32) {
        let child = &self.config.children[index];
        let spi_in = self.new_spi();
        let proposals: Vec<Proposal> = child.esp_proposals.iter().map(|p| Proposal { spi: spi_in.to_be_bytes().to_vec(), ..if separate { p.clone() } else { p.without_ke() } }).collect();
        let mut payloads = vec![Payload::new(SA, encode_proposals(&proposals))];
        let local = if child.local_ts.is_empty() {
            if self.config.vips.is_empty() {
                vec![Selector::host(self.local_ip())]
            } else if !self.addresses.is_empty() {
                self.addresses.iter().map(|a| Selector::host(*a)).collect()
            } else {
                self.config.vips.iter().map(|v| Selector::any(v.is_ipv6())).collect()
            }
        } else {
            child.local_ts.clone()
        };
        let remote = if child.remote_ts.is_empty() { vec![Selector::host(self.server.ip())] } else { child.remote_ts.clone() };
        payloads.push(ts(TSI, &local));
        payloads.push(ts(TSR, &remote));
        (payloads, spi_in)
    }

    /// Takes the CHILD_SA a response made (SA, TSi, TSr), with keys from `ni`, `nr` and the
    /// key exchange's result; its id.
    #[allow(clippy::too_many_arguments)]
    fn child_response(&mut self, index: usize, message: &Message, spi_in: u32, shared: Option<&[u8]>, ni: &[u8], nr: &[u8], first: bool) -> Result<u32, Ended> {
        let host = self.host;
        let name = &self.config.children[index].name;
        if let Some(error) = message.error() {
            let why = match error.kind {
                NO_PROPOSAL_CHOSEN => format!("it accepts none of the ESP proposals of {name}"),
                TS_UNACCEPTABLE => format!("it does not take {name}'s traffic selectors (local_ts, remote_ts)"),
                INTERNAL_ADDRESS_FAILURE => "it has no virtual IP to give (its pool)".into(),
                FAILED_CP_REQUIRED => "it wants this end to ask for a virtual IP (vips = 0.0.0.0)".into(),
                other => notify_name(other),
            };
            return Err(Ended::Retry(format!("{host}: no CHILD_SA: {why}")));
        }
        let chosen = message.find(SA).and_then(|p| decode_proposals(&p.body).ok()).and_then(|mut p| p.pop()).ok_or_else(|| Ended::Retry(format!("{host}: no CHILD_SA in its answer")))?;
        let offered: Vec<Proposal> = self.config.children[index].esp_proposals.iter().map(|p| if first { p.without_ke() } else { p.clone() }).collect();
        accepts(&offered, &chosen).map_err(|e| Ended::Retry(format!("{host}: {e}")))?;
        let spi_out = <[u8; 4]>::try_from(chosen.spi.as_slice()).map(u32::from_be_bytes).map_err(|_| Ended::Retry(format!("{host}: its CHILD_SA has no 4-byte SPI")))?;
        let local = message.find(TSI).map(|p| parse_ts(&p.body)).unwrap_or_default();
        let remote = message.find(TSR).map(|p| parse_ts(&p.body)).unwrap_or_default();
        if remote.is_empty() {
            return Err(Ended::Retry(format!("{host}: its CHILD_SA has no traffic selectors")));
        }
        let sa = self.current();
        let (out, inn) = child_keys(sa.prf, &sa.sk_d, &chosen, shared, ni, nr, true).map_err(Ended::Retry)?;
        Ok(self.install_child(index, spi_in, spi_out, chosen, out, inn, local, remote))
    }

    #[allow(clippy::too_many_arguments)]
    fn install_child(&mut self, config: usize, spi_in: u32, spi_out: u32, proposal: Proposal, out: Protection, inbound: Protection, local: Vec<Selector>, remote: Vec<Selector>) -> u32 {
        let id = self.next_child;
        self.next_child += 1;
        let rekey_at = jittered(self.config.children[config].rekey_time);
        if let Some(outbound) = self.shared.out.lock().unwrap().as_mut() {
            // (Newer SAs are taken first for sending: this one replaces a rekeyed one.)
            outbound.sas.push(OutSa { child: id, spi: spi_out, seq: 0, protection: out, local: local.clone(), remote: remote.clone() });
        }
        self.children.push(Child { id, config, spi_in, spi_out, proposal, inbound, replay: ReplayFilter::default(), local, remote, rekey_at, retired: None });
        id
    }

    fn remove_children(&mut self, ids: &[u32]) {
        self.children.retain(|c| !ids.contains(&c.id));
        if let Some(out) = self.shared.out.lock().unwrap().as_mut() {
            out.sas.retain(|sa| !ids.contains(&sa.child));
        }
    }

    /// A child of the configuration beyond the first: CREATE_CHILD_SA.
    fn create_child(&mut self, index: usize) -> Result<(), Ended> {
        let (mut payloads, spi_in) = self.child_request(index, true);
        let ni = random_bytes::<32>().to_vec();
        payloads.insert(1, Payload::new(NONCE, ni.clone()));
        let group = self.config.children[index].esp_proposals.iter().find_map(|p| p.first(TYPE_KE)).map(|t| t.id);
        let ke = group.and_then(KeyExchange::new);
        if let (Some(group), Some(ke)) = (group, &ke) {
            payloads.insert(2, ke_payload(group, &ke.public));
        }
        let response = self.request(CREATE_CHILD_SA, payloads)?;
        let nr = response.find(NONCE).map(|p| p.body.clone()).unwrap_or_default();
        let shared = match (ke, response.find(KE).and_then(|p| parse_ke(&p.body))) {
            (Some(ke), Some((_, public))) => ke.shared(public),
            _ => None,
        };
        self.child_response(index, &response, spi_in, shared.as_deref(), &ni, &nr, false)?;
        Ok(())
    }

    fn went_up(&mut self) {
        let mut routes: Vec<Cidr> = Vec::new();
        for child in self.children.iter().filter(|c| c.retired.is_none()) {
            for selector in &child.remote {
                for cidr in selector.cidrs() {
                    if !routes.contains(&cidr) {
                        routes.push(cidr);
                    }
                }
            }
        }
        let addresses: Vec<Cidr> = self.addresses.iter().map(|a| Cidr { address: *a, prefix: if a.is_ipv4() { 32 } else { 128 } }).collect();
        // DNS servers the profile names come before the server's.
        let dns = if self.config.dns.is_empty() { self.dns.clone() } else { self.config.dns.clone() };
        self.shared.link.configure(Addressing { addresses: addresses.clone(), dns, search: self.domains.clone(), routes, mtu: self.config.mtu.unwrap_or(MTU).clamp(576, MTU) });
        let names: Vec<String> = self.addresses.iter().map(IpAddr::to_string).collect();
        let proposal = self.children.first().map(|c| c.proposal.describe()).unwrap_or_default();
        self.shared.link.set(Status::Up, format!("{} through {} (connection {}), {}", names.join(", "), self.host, self.config.name, proposal));
    }

    // ---- staying up --------------------------------------------------------------------

    fn serve(&mut self) -> Ended {
        loop {
            if self.stopped() {
                return Ended::Stopped;
            }
            let _ = self.receive(Instant::now() + TICK);
            if let Some(ended) = self.ended.take() {
                return ended;
            }
            if let Err(ended) = self.timers() {
                return ended;
            }
        }
    }

    fn timers(&mut self) -> Result<(), Ended> {
        let now = Instant::now();
        self.keepalive();
        // Rekeyed SAs past their time; fragments that never came whole.
        let expired: Vec<u32> = self.children.iter().filter(|c| c.retired.is_some_and(|t| t <= now)).map(|c| c.id).collect();
        if !expired.is_empty() {
            self.remove_children(&expired);
        }
        let current = self.sas.len() - 1;
        let mut index = 0;
        self.sas.retain(|sa| {
            index += 1;
            index - 1 == current || sa.retired.is_none_or(|t| t > now)
        });
        self.fragments.retain(|_, f| f.started.elapsed() < Duration::from_secs(30));
        if self.reauth_at.is_some_and(|t| t <= now) {
            return Err(Ended::Reauth(format!("reauthenticating with {}", self.host)));
        }
        if self.recreate_at.is_some_and(|t| t <= now) {
            self.recreate_at = None;
            for index in 0..self.config.children.len() {
                if !self.children.iter().any(|c| c.config == index && c.retired.is_none()) {
                    self.create_child(index)?;
                }
            }
            self.went_up();
        }
        if let Some(child) = self.children.iter().find(|c| c.retired.is_none() && c.rekey_at.is_some_and(|t| t <= now)).map(|c| c.id) {
            self.queue.push_back(child);
            if let Some(c) = self.children.iter_mut().find(|c| c.id == child) {
                c.rekey_at = None;
            }
        }
        if let Some(child) = self.queue.pop_front() {
            return self.rekey_child(child);
        }
        if self.ike_rekey_at.is_some_and(|t| t <= now) {
            self.ike_rekey_at = None;
            return self.rekey_ike();
        }
        self.check_local()?;
        if self.update_due {
            return self.update_addresses();
        }
        if self.last_received.elapsed() >= self.config.dpd_delay && !self.config.dpd_delay.is_zero() {
            // Dead peer detection: an INFORMATIONAL (its answer is what counts); with MOBIKE it
            // has NAT detection, so a NAT's new mapping is noticed (strongSwan's).
            self.last_received = Instant::now();
            let payloads = if self.mobike { self.nat_detection() } else { Vec::new() };
            let answer = self.request(INFORMATIONAL, payloads)?;
            if self.mobike && self.mapping_changed(&answer) {
                self.update_due = true;
            }
        }
        Ok(())
    }

    /// This end rekeys a CHILD_SA (§2.8): CREATE_CHILD_SA with REKEY_SA, then the old one's
    /// Delete.
    fn rekey_child(&mut self, id: u32) -> Result<(), Ended> {
        let Some(old) = self.children.iter().position(|c| c.id == id && c.retired.is_none()) else { return Ok(()) };
        let config_index = self.children[old].config;
        let old_spi_in = self.children[old].spi_in;
        let child = &self.config.children[config_index];
        let spi_in = self.new_spi();
        let mut group = child.esp_proposals.iter().find_map(|p| p.first(TYPE_KE)).map(|t| t.id);
        for _ in 0..2 {
            let proposals: Vec<Proposal> = child.esp_proposals.iter().map(|p| Proposal { spi: spi_in.to_be_bytes().to_vec(), ..p.clone() }).collect();
            let ni = random_bytes::<32>().to_vec();
            let ke = group.and_then(KeyExchange::new);
            let mut payloads = vec![notify(PROTO_ESP, &old_spi_in.to_be_bytes(), REKEY_SA, &[]), Payload::new(SA, encode_proposals(&proposals)), Payload::new(NONCE, ni.clone())];
            if let (Some(group), Some(ke)) = (group, &ke) {
                payloads.push(ke_payload(group, &ke.public));
            }
            let (local, remote) = (self.children[old].local.clone(), self.children[old].remote.clone());
            payloads.push(ts(TSI, &local));
            payloads.push(ts(TSR, &remote));
            let sa = self.current();
            let (prf, sk_d) = (sa.prf, sa.sk_d.clone());
            self.rekeying_child = Some(id);
            let response = self.request(CREATE_CHILD_SA, payloads);
            self.rekeying_child = None;
            let response = response?;
            if let Some(error) = response.error() {
                match error.kind {
                    INVALID_KE_PAYLOAD => {
                        group = <[u8; 2]>::try_from(error.data.as_slice()).ok().map(u16::from_be_bytes);
                        continue;
                    }
                    TEMPORARY_FAILURE | NO_ADDITIONAL_SAS => {
                        // (The server is busy, e.g. rekeying itself): again a little later.
                        if let Some(c) = self.children.iter_mut().find(|c| c.id == id) {
                            c.rekey_at = Some(Instant::now() + Duration::from_secs(5 + rand::random_range(0..10)));
                        }
                        return Ok(());
                    }
                    CHILD_SA_NOT_FOUND => return Ok(()), // the server rekeyed or deleted it itself
                    other => return Err(Ended::Retry(format!("{} refused to rekey the CHILD_SA: {}", self.host, notify_name(other)))),
                }
            }
            let Some(old) = self.children.iter().position(|c| c.id == id) else {
                // The server rekeyed it too, won, and deleted it meanwhile: the SA ours made
                // is the redundant one, closed by us (its SPI on our side is spi_in).
                self.peer_child_rekeys.remove(&id);
                let _ = self.request(INFORMATIONAL, vec![delete(PROTO_ESP, &[spi_in.to_be_bytes().to_vec()])]);
                return Ok(());
            };
            let chosen = self.chosen_child(&response, config_index)?;
            let nr = response.find(NONCE).map(|p| p.body.clone()).unwrap_or_default();
            let shared = match (ke, response.find(KE).and_then(|p| parse_ke(&p.body))) {
                (Some(ke), Some((_, public))) => Some(ke.shared(public).ok_or_else(|| Ended::Retry(format!("{}'s key exchange value is not valid", self.host)))?),
                _ => None,
            };
            let spi_out = <[u8; 4]>::try_from(chosen.spi.as_slice()).map(u32::from_be_bytes).map_err(|_| Ended::Retry("a CHILD_SA without a 4-byte SPI".into()))?;
            let (out, inn) = child_keys(prf, &sk_d, &chosen, shared.as_deref(), &ni, &nr, true).map_err(Ended::Retry)?;
            let (local, remote) = (self.children[old].local.clone(), self.children[old].remote.clone());
            let lowest = ni.clone().min(nr.clone());
            let new = self.install_child(config_index, spi_in, spi_out, chosen, out, inn, local, remote);
            if let Some((peer_lowest, _)) = self.peer_child_rekeys.remove(&id) {
                // Both rekeyed it (§2.8.1): the SA made with the lowest nonce is closed by
                // whoever made it. Ours lost: the server's stays, and it deletes the old one.
                if lowest < peer_lowest {
                    return self.close_child(new);
                }
                // Ours stays; the server closes its own, and the old one goes.
            }
            self.children[old].retired = Some(Instant::now() + RETIRED);
            return self.close_child(id);
        }
        Err(Ended::Retry(format!("{} keeps refusing the key exchange to rekey with", self.host)))
    }

    fn chosen_child(&self, response: &Message, config_index: usize) -> Result<Proposal, Ended> {
        let chosen = response.find(SA).and_then(|p| decode_proposals(&p.body).ok()).and_then(|mut p| p.pop()).ok_or_else(|| Ended::Retry(format!("{}: no SA in its CREATE_CHILD_SA answer", self.host)))?;
        accepts(&self.config.children[config_index].esp_proposals, &chosen).map_err(|e| Ended::Retry(format!("{}: {e}", self.host)))?;
        Ok(chosen)
    }

    /// INFORMATIONAL Delete of a CHILD_SA of this end's; gone once answered.
    fn close_child(&mut self, id: u32) -> Result<(), Ended> {
        let Some(child) = self.children.iter().find(|c| c.id == id) else { return Ok(()) };
        let spi = child.spi_in.to_be_bytes().to_vec();
        self.request(INFORMATIONAL, vec![delete(PROTO_ESP, &[spi])])?;
        // (When it was the one sending, the newest other SA of its child takes over.)
        self.remove_children(&[id]);
        Ok(())
    }

    /// This end rekeys the IKE SA (§2.18): CREATE_CHILD_SA with an IKE proposal, then the old
    /// one's Delete.
    fn rekey_ike(&mut self) -> Result<(), Ended> {
        let old_spi = self.current().spi_i;
        let mut group = self.current().proposal.first(TYPE_KE).map(|t| t.id).unwrap_or(crypto::MODP_2048);
        for _ in 0..2 {
            let spi_i: [u8; 8] = random_bytes();
            let ni = random_bytes::<32>().to_vec();
            let ke = KeyExchange::new(group).ok_or_else(|| Ended::Retry("no key exchange to rekey with".into()))?;
            // The current SA's algorithms first.
            let mut proposals = vec![Proposal { number: 0, ..self.current().proposal.clone() }];
            proposals.extend(self.config.ike_proposals.iter().cloned());
            for p in proposals.iter_mut() {
                p.spi = spi_i.to_vec();
                p.number = 0;
            }
            let payloads = vec![Payload::new(SA, encode_proposals(&proposals)), Payload::new(NONCE, ni.clone()), ke_payload(group, &ke.public)];
            self.rekeying_ike = Some(old_spi);
            let response = self.request_on(old_spi, CREATE_CHILD_SA, payloads);
            self.rekeying_ike = None;
            let response = response?;
            if let Some(error) = response.error() {
                match error.kind {
                    INVALID_KE_PAYLOAD => {
                        group = <[u8; 2]>::try_from(error.data.as_slice()).map(u16::from_be_bytes).unwrap_or(group);
                        continue;
                    }
                    TEMPORARY_FAILURE => {
                        self.ike_rekey_at = Some(Instant::now() + Duration::from_secs(5 + rand::random_range(0..10)));
                        return Ok(());
                    }
                    other => return Err(Ended::Retry(format!("{} refused to rekey the IKE SA: {}", self.host, notify_name(other)))),
                }
            }
            let chosen = response.find(SA).and_then(|p| decode_proposals(&p.body).ok()).and_then(|mut p| p.pop()).ok_or_else(|| Ended::Retry(format!("{}: no SA in its IKE rekey answer", self.host)))?;
            // (Numbered as sent: 1 is the current SA's algorithms, then the configuration's.)
            let numbered: Vec<Proposal> = proposals.iter().enumerate().map(|(i, p)| Proposal { number: i as u8 + 1, ..p.clone() }).collect();
            accepts(&numbered, &chosen).map_err(|e| Ended::Retry(format!("{}: {e}", self.host)))?;
            let spi_r = <[u8; 8]>::try_from(chosen.spi.as_slice()).map_err(|_| Ended::Retry("an IKE SA without an 8-byte SPI".into()))?;
            let nr = response.find(NONCE).map(|p| p.body.clone()).unwrap_or_default();
            let public = response.find(KE).and_then(|p| parse_ke(&p.body)).map(|(_, d)| d.to_vec()).unwrap_or_default();
            let shared = ke.shared(&public).ok_or_else(|| Ended::Retry(format!("{}'s key exchange value is not valid", self.host)))?;
            let Some(index) = self.sa_index(&old_spi) else { return Ok(()) };
            let old = &self.sas[index];
            let prf = chosen.first(TYPE_PRF).and_then(|t| Prf::new(t.id)).ok_or_else(|| Ended::Retry("no PRF".into()))?;
            let skeyseed = prf.prf(&old.sk_d, &[&shared, &ni, &nr]);
            let new = derive_ike(&chosen, &skeyseed, &ni, &nr, spi_i, spi_r, true).map_err(Ended::Retry)?;
            let lowest = ni.clone().min(nr.clone());
            if let Some(at) = self.peer_ike_rekeys.iter().position(|(o, _, _)| *o == old_spi) {
                let (_, peer_lowest, _) = self.peer_ike_rekeys.remove(at);
                if lowest < peer_lowest {
                    // Ours is redundant: close it (the server's is current already).
                    self.sas.insert(self.sas.len() - 1, new);
                    let _ = self.request_on(spi_i, INFORMATIONAL, vec![delete(PROTO_IKE, &[])]);
                    self.sas.retain(|sa| sa.spi_i != spi_i);
                    return Ok(());
                }
                // Ours stays current; the server closes its own (current until now).
                let last = self.sas.len() - 1;
                self.sas[last].retired = Some(Instant::now() + RETIRED);
            }
            self.sas.push(new);
            self.ike_rekey_at = jittered(self.config.rekey_time);
            // The old one goes (its Delete on itself).
            let _ = self.request_on(old_spi, INFORMATIONAL, vec![delete(PROTO_IKE, &[])]);
            self.sas.retain(|sa| sa.spi_i != old_spi);
            return Ok(());
        }
        Err(Ended::Retry(format!("{} keeps refusing the key exchange to rekey with", self.host)))
    }
}

/// An IKE_SA_INIT answer that is a REDIRECT without the nonce `ni` (anyone could send it).
fn forged_redirect(response: &[u8], ni: &[u8]) -> bool {
    let Some(header) = Header::parse(response) else { return false };
    let Ok((payloads, _)) = parse_chain(header.next, &response[HEADER..], HEADER) else { return false };
    let message = Message { header, payloads };
    message.notify(REDIRECT).is_some_and(|redirect| parse_redirect(&redirect.data).is_none_or(|(_, nonce)| nonce != ni))
}

fn ke_payload(group: u16, public: &[u8]) -> Payload {
    message::ke(group, public)
}

