//! WireGuard: wireguard-go's device (device/*.go) in this process, with the netstack as its
//! TUN. Peers, cryptokey routing (a packet goes to the peer whose AllowedIPs hold its
//! destination, and is taken only from the peer whose AllowedIPs hold its source), the
//! handshake and its retries, keypair rotation (current, previous, next), the five timers of
//! timers.go, cookie replies (mac2), roaming (a peer's endpoint follows its authenticated
//! packets) and padding are theirs.
//!
//! What differs: the first handshake is sent at once for every peer with an endpoint (the
//! tunnel is up when the engine starts, rather than on the first packet), and a peer whose
//! endpoint is a name has it resolved again when its handshakes keep failing (wireguard-tools'
//! reresolve-dns). This end never sends cookie replies: it answers every handshake as a device
//! that is not under load does.
pub mod config;
pub mod noise;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use self::config::{Config, PeerConfig};
use self::noise::*;
use super::{Addressing, Cidr, Link, Settings, Status, Tunnel};

const DEFAULT_MTU: usize = 1420;
/// Packets held for a peer while its handshake is under way (device.go's QueueStagedSize).
const MAX_STAGED: usize = 128;
const TICK: Duration = Duration::from_millis(50);

struct Keypair {
    send: TransportKey,
    receive: TransportKey,
    send_nonce: u64,
    replay: ReplayFilter,
    created: Instant,
    initiator: bool,
    local_index: u32,
    remote_index: u32,
}

impl Keypair {
    fn sendable(&self) -> bool {
        self.send_nonce < REJECT_AFTER_MESSAGES && self.created.elapsed() < REJECT_AFTER_TIME
    }
}

#[derive(Default)]
struct Timers {
    retransmit_handshake: Option<Instant>,
    send_keepalive: Option<Instant>,
    new_handshake: Option<Instant>,
    zero_key_material: Option<Instant>,
    persistent_keepalive: Option<Instant>,
    handshake_attempts: u32,
    need_another_keepalive: bool,
    sent_last_minute_handshake: bool,
}

fn jitter() -> Duration {
    Duration::from_millis(rand::random_range(0..REKEY_TIMEOUT_JITTER_MAX_MS))
}

struct Peer {
    config: PeerConfig,
    remote: Remote,
    endpoint: Option<SocketAddr>,
    /// Why the endpoint is unknown (its name did not resolve).
    endpoint_error: Option<String>,
    last_resolved: Option<Instant>,
    handshake: Handshake,
    cookies: Cookies,
    current: Option<Keypair>,
    previous: Option<Keypair>,
    next: Option<Keypair>,
    staged: VecDeque<Vec<u8>>,
    timers: Timers,
    last_handshake: Option<Instant>,
    /// Whether the last round of handshakes gave up.
    gave_up: bool,
    rx_bytes: u64,
    tx_bytes: u64,
}

impl Peer {
    fn keypair_mut(&mut self, index: u32) -> Option<&mut Keypair> {
        [&mut self.current, &mut self.previous, &mut self.next].into_iter().flatten().find(|keypair| keypair.local_index == index)
    }

    fn name(&self) -> String {
        match (&self.endpoint, &self.config.endpoint) {
            (Some(address), Some(written)) if written.parse::<SocketAddr>().is_err() => format!("{address} ({written})"),
            (Some(address), _) => address.to_string(),
            (None, Some(written)) => written.clone(),
            (None, None) => format!("peer {}", &super::base64_encode(&self.config.public_key)[..8]),
        }
    }
}

#[derive(Clone, Copy)]
enum Slot {
    Handshake,
    Keypair,
}

struct Inner {
    peers: Vec<Peer>,
    indices: HashMap<u32, (usize, Slot)>,
}

impl Inner {
    fn new_index(&mut self, peer: usize, slot: Slot) -> u32 {
        loop {
            let index: u32 = rand::random();
            if index != 0 && !self.indices.contains_key(&index) {
                self.indices.insert(index, (peer, slot));
                return index;
            }
        }
    }

    fn delete_keypair(&mut self, keypair: Option<Keypair>) {
        if let Some(keypair) = keypair {
            self.indices.remove(&keypair.local_index);
        }
    }
}

pub struct Device {
    identity: Identity,
    /// HASH(LABEL_MAC1 || our public key): mac1 on what peers send us.
    mac1_key: Key,
    inner: Mutex<Inner>,
    socket4: UdpSocket,
    socket6: Option<UdpSocket>,
    mtu: usize,
    link: Arc<Link>,
    deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    stopped: AtomicBool,
}

/// What a locked step leaves to do once the lock is gone.
#[derive(Default)]
struct Outbox {
    datagrams: Vec<(SocketAddr, Vec<u8>)>,
    delivered: Vec<Vec<u8>>,
    status: Option<(Status, String)>,
}

impl Device {
    pub fn start(config: Config, settings: &Settings, link: Arc<Link>, deliver: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> Result<Arc<Device>> {
        let identity = Identity { private: config.private_key, public: public_key(&config.private_key) };
        for ignored in &config.ignored {
            eprintln!("collabo-core: {}: {ignored} is wg-quick's command for this computer; the engine's tunnel does not run it", settings.label());
        }
        let port = config.listen_port.unwrap_or(0);
        let socket4 = UdpSocket::bind(("0.0.0.0", port)).with_context(|| format!("binding UDP port {port} for WireGuard"))?;
        let socket6 = UdpSocket::bind(("::", socket4.local_addr()?.port())).or_else(|_| UdpSocket::bind("[::]:0")).ok();
        super::large_buffers(&socket4);
        if let Some(socket6) = &socket6 {
            super::large_buffers(socket6);
        }
        let mtu = config.mtu.unwrap_or(DEFAULT_MTU);

        let mut routes: Vec<Cidr> = Vec::new();
        let peers: Vec<Peer> = config
            .peers
            .iter()
            .map(|peer| {
                routes.extend(peer.allowed_ips.iter().copied());
                Peer {
                    config: peer.clone(),
                    remote: Remote::new(&identity, peer.public_key, peer.preshared_key),
                    endpoint: None,
                    endpoint_error: None,
                    last_resolved: None,
                    handshake: Handshake::default(),
                    cookies: Cookies::default(),
                    current: None,
                    previous: None,
                    next: None,
                    staged: VecDeque::new(),
                    timers: Timers::default(),
                    last_handshake: None,
                    gave_up: false,
                    rx_bytes: 0,
                    tx_bytes: 0,
                }
            })
            .collect();
        let dns = if settings.dns.is_empty() { config.dns.clone() } else { settings.dns.clone() };
        link.configure(Addressing { addresses: config.addresses.clone(), dns, search: config.search.clone(), routes, mtu });

        let device = Arc::new(Device {
            mac1_key: hash(&[LABEL_MAC1, &identity.public]),
            identity,
            inner: Mutex::new(Inner { peers, indices: HashMap::new() }),
            socket4,
            socket6,
            mtu,
            link,
            deliver,
            stopped: AtomicBool::new(false),
        });
        for socket in [Some(&device.socket4), device.socket6.as_ref()].into_iter().flatten() {
            socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        }
        let receiver = |v6: bool| {
            let device = device.clone();
            move || device.receive_loop(v6)
        };
        std::thread::Builder::new().name("wireguard-rx4".into()).spawn(receiver(false))?;
        if device.socket6.is_some() {
            std::thread::Builder::new().name("wireguard-rx6".into()).spawn(receiver(true))?;
        }
        // Resolving the endpoints may take a while: on the timer thread, which then sends the
        // first handshakes.
        let timers = device.clone();
        std::thread::Builder::new().name("wireguard-timers".into()).spawn(move || {
            timers.resolve_endpoints(true);
            let mut outbox = Outbox::default();
            {
                let mut inner = timers.inner.lock().unwrap();
                for peer in 0..inner.peers.len() {
                    if inner.peers[peer].endpoint.is_some() {
                        timers.send_handshake_initiation(&mut inner, peer, false, &mut outbox);
                    }
                }
                outbox.status = Some(timers.summary(&inner));
            }
            timers.flush(outbox);
            timers.timer_loop();
        })?;
        Ok(device)
    }

    /// Resolves the peers' endpoints by this computer's resolver: all of them at start, later
    /// only those whose handshakes keep failing, at most once a minute each.
    fn resolve_endpoints(&self, all: bool) {
        let wanted: Vec<(usize, String)> = {
            let inner = self.inner.lock().unwrap();
            inner
                .peers
                .iter()
                .enumerate()
                .filter(|(_, peer)| all || peer.endpoint.is_none() || peer.timers.handshake_attempts >= 3)
                .filter(|(_, peer)| all || peer.last_resolved.is_none_or(|last| last.elapsed() > Duration::from_secs(60)))
                .filter_map(|(index, peer)| peer.config.endpoint.clone().map(|endpoint| (index, endpoint)))
                .collect()
        };
        for (index, endpoint) in wanted {
            let resolved = endpoint.to_socket_addrs().map(|addresses| {
                let addresses: Vec<SocketAddr> = addresses.collect();
                // IPv4 first unless only IPv6 can be sent.
                addresses.iter().find(|a| a.is_ipv4()).or(addresses.iter().find(|_| self.socket6.is_some())).copied()
            });
            let mut inner = self.inner.lock().unwrap();
            let peer = &mut inner.peers[index];
            peer.last_resolved = Some(Instant::now());
            match resolved {
                Ok(Some(address)) => {
                    peer.endpoint = Some(address);
                    peer.endpoint_error = None;
                }
                Ok(None) => peer.endpoint_error = Some(format!("{endpoint} has no address this computer can reach")),
                Err(error) => peer.endpoint_error = Some(format!("cannot resolve {endpoint}: {error}")),
            }
        }
    }

    /// The tunnel's state, from its peers': up when any has a session (or had one and is idle:
    /// the next packet makes a new one), down when every peer gave up or cannot be found.
    fn summary(&self, inner: &Inner) -> (Status, String) {
        let addresses = self.link.addressing().map(|a| a.addresses.iter().map(Cidr::to_string).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let with_endpoint: Vec<&Peer> = inner.peers.iter().filter(|peer| peer.config.endpoint.is_some() || peer.endpoint.is_some()).collect();
        if !with_endpoint.is_empty() && with_endpoint.iter().all(|peer| peer.gave_up) {
            let peer = with_endpoint[0];
            let detail = format!("no handshake answer from {} after {} tries; trying again with the next packet", peer.name(), MAX_TIMER_HANDSHAKES + 2);
            return (Status::Down, detail);
        }
        let session = |peer: &&Peer| peer.current.as_ref().is_some_and(|keypair| keypair.created.elapsed() < REJECT_AFTER_TIME);
        let idle = |peer: &&Peer| peer.last_handshake.is_some() && peer.timers.retransmit_handshake.is_none();
        if let Some(peer) = with_endpoint.iter().copied().find(session).or_else(|| with_endpoint.iter().copied().find(idle)) {
            return (Status::Up, format!("{addresses} through {}", peer.name()));
        }
        if let Some(error) = with_endpoint.iter().find_map(|peer| peer.endpoint_error.clone()) {
            return (Status::Down, error);
        }
        match with_endpoint.first() {
            Some(peer) if peer.last_handshake.is_some() => (Status::Connecting, format!("a new handshake with {}", peer.name())),
            Some(peer) => (Status::Connecting, format!("handshake with {}", peer.name())),
            None => (Status::Down, "no peer has an endpoint".into()),
        }
    }

    fn flush(&self, outbox: Outbox) {
        for (to, datagram) in outbox.datagrams {
            let socket = match (to.is_ipv4(), &self.socket6) {
                (true, _) => &self.socket4,
                (false, Some(socket6)) => socket6,
                (false, None) => continue,
            };
            let _ = socket.send_to(&datagram, to);
        }
        for packet in outbox.delivered {
            (self.deliver)(packet);
        }
        if let Some((status, detail)) = outbox.status {
            self.link.set(status, detail);
        }
    }

    // ---- sending (send.go) -------------------------------------------------------------

    fn send_handshake_initiation(&self, inner: &mut Inner, index: usize, retry: bool, outbox: &mut Outbox) {
        let peer = &mut inner.peers[index];
        if !retry {
            peer.timers.handshake_attempts = 0;
        }
        if peer.handshake.last_sent_handshake.is_some_and(|last| last.elapsed() < REKEY_TIMEOUT) {
            return;
        }
        let Some(endpoint) = peer.endpoint else { return };
        peer.handshake.last_sent_handshake = Some(Instant::now());
        let old = peer.handshake.local_index;
        inner.indices.remove(&old);
        let sender = inner.new_index(index, Slot::Handshake);
        let peer = &mut inner.peers[index];
        let Some(mut message) = peer.handshake.create_initiation(&self.identity, &peer.remote, sender) else {
            inner.indices.remove(&sender);
            outbox.status = Some((Status::Down, format!("{}: its public key is not usable", peer.name())));
            return;
        };
        peer.cookies.add_macs(&peer.remote, &mut message);
        self.timers_any_authenticated_packet_traversal(peer);
        peer.timers.send_keepalive = None; // timersAnyAuthenticatedPacketSent
        outbox.datagrams.push((endpoint, message.to_vec()));
        peer.timers.retransmit_handshake = Some(Instant::now() + REKEY_TIMEOUT + jitter());
    }

    fn timers_any_authenticated_packet_traversal(&self, peer: &mut Peer) {
        if let Some(seconds) = peer.config.persistent_keepalive.filter(|s| *s > 0) {
            peer.timers.persistent_keepalive = Some(Instant::now() + Duration::from_secs(seconds as u64));
        }
    }

    /// SendKeepalive: an empty packet, unless something else is about to go anyway.
    fn send_keepalive(&self, inner: &mut Inner, index: usize, outbox: &mut Outbox) {
        if inner.peers[index].staged.is_empty() {
            inner.peers[index].staged.push_back(Vec::new());
        }
        self.send_staged(inner, index, outbox);
    }

    /// SendStagedPackets: everything staged, with the current keypair, or a handshake first.
    fn send_staged(&self, inner: &mut Inner, index: usize, outbox: &mut Outbox) {
        let peer = &mut inner.peers[index];
        if peer.staged.is_empty() {
            return;
        }
        let usable = peer.current.as_ref().is_some_and(Keypair::sendable);
        let Some(endpoint) = peer.endpoint.filter(|_| usable) else {
            return self.send_handshake_initiation(inner, index, false, outbox);
        };
        let mut sent_data = false;
        while let Some(packet) = peer.staged.pop_front() {
            let keypair = peer.current.as_mut().unwrap();
            let counter = keypair.send_nonce;
            if counter >= REJECT_AFTER_MESSAGES {
                peer.staged.push_front(packet);
                return self.send_handshake_initiation(inner, index, false, outbox);
            }
            keypair.send_nonce += 1;
            let mut message = Vec::with_capacity(TRANSPORT_HEADER_SIZE + packet.len() + PADDING_MULTIPLE + TAG_SIZE);
            message.extend_from_slice(&[TYPE_TRANSPORT, 0, 0, 0]);
            message.extend_from_slice(&keypair.remote_index.to_le_bytes());
            message.extend_from_slice(&counter.to_le_bytes());
            let mut body = packet.clone();
            body.resize(packet.len() + padding(packet.len(), self.mtu), 0);
            keypair.send.seal(counter, &mut body);
            message.extend_from_slice(&body);
            peer.tx_bytes += message.len() as u64;
            sent_data |= !packet.is_empty();
            outbox.datagrams.push((endpoint, message));
        }
        self.timers_any_authenticated_packet_traversal(peer);
        peer.timers.send_keepalive = None;
        if sent_data && peer.timers.new_handshake.is_none() {
            // timersDataSent
            peer.timers.new_handshake = Some(Instant::now() + KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + jitter());
        }
        // keepKeyFreshSending
        let keypair = peer.current.as_ref().unwrap();
        if keypair.send_nonce > REKEY_AFTER_MESSAGES || (keypair.initiator && keypair.created.elapsed() > REKEY_AFTER_TIME) {
            self.send_handshake_initiation(inner, index, false, outbox);
        }
    }

    /// BeginSymmetricSession: the keys of a finished handshake become a keypair.
    fn begin_session(&self, inner: &mut Inner, index: usize) -> bool {
        let peer = &mut inner.peers[index];
        let Some((send, receive, initiator)) = peer.handshake.derive_keys() else { return false };
        let local_index = peer.handshake.local_index;
        let keypair = Keypair {
            send: TransportKey::new(&send),
            receive: TransportKey::new(&receive),
            send_nonce: 0,
            replay: ReplayFilter::default(),
            created: Instant::now(),
            initiator,
            local_index,
            remote_index: peer.handshake.remote_index,
        };
        peer.handshake.local_index = 0;
        inner.indices.insert(local_index, (index, Slot::Keypair));
        let peer = &mut inner.peers[index];
        let (previous, next, current) = (peer.previous.take(), peer.next.take(), peer.current.take());
        let mut dropped = Vec::new();
        if initiator {
            match next {
                Some(next) => {
                    peer.previous = Some(next);
                    dropped.push(current);
                }
                None => peer.previous = current,
            }
            dropped.push(previous);
            peer.current = Some(keypair);
        } else {
            peer.current = current;
            peer.next = Some(keypair);
            dropped.push(next);
            dropped.push(previous);
        }
        for keypair in dropped {
            inner.delete_keypair(keypair);
        }
        true
    }

    fn timers_handshake_complete(&self, peer: &mut Peer) {
        peer.timers.retransmit_handshake = None;
        peer.timers.handshake_attempts = 0;
        peer.timers.sent_last_minute_handshake = false;
        peer.last_handshake = Some(Instant::now());
        peer.gave_up = false;
    }

    // ---- receiving (receive.go) ----------------------------------------------------------

    fn receive_loop(self: Arc<Device>, v6: bool) {
        let socket = if v6 { self.socket6.as_ref().unwrap() } else { &self.socket4 };
        let mut buffer = vec![0u8; 65536];
        while !self.stopped.load(Ordering::Relaxed) {
            let (length, from) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                // ICMP port unreachable surfaces here on some systems (Windows: WSAECONNRESET).
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
            };
            let from = match from {
                SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map(|ip| SocketAddr::new(IpAddr::V4(ip), v6.port())).unwrap_or(from),
                v4 => v4,
            };
            let outbox = self.receive(&buffer[..length], from);
            self.flush(outbox);
        }
    }

    fn receive(&self, message: &[u8], from: SocketAddr) -> Outbox {
        let mut outbox = Outbox::default();
        if message.len() < 4 || message[1..4] != [0, 0, 0] {
            return outbox;
        }
        let mut inner = self.inner.lock().unwrap();
        match (message[0], message.len()) {
            (TYPE_INITIATION, INITIATION_SIZE) => self.receive_initiation(&mut inner, message, from, &mut outbox),
            (TYPE_RESPONSE, RESPONSE_SIZE) => self.receive_response(&mut inner, message, from, &mut outbox),
            (TYPE_COOKIE_REPLY, COOKIE_REPLY_SIZE) => {
                let receiver = u32::from_le_bytes(message[4..8].try_into().unwrap());
                if let Some(&(index, _)) = inner.indices.get(&receiver) {
                    let peer = &mut inner.peers[index];
                    peer.cookies.consume_reply(&peer.remote, message);
                }
            }
            (TYPE_TRANSPORT, length) if length >= KEEPALIVE_SIZE => self.receive_transport(&mut inner, message, from, &mut outbox),
            _ => {}
        }
        // The tunnel's state changes with handshakes; the timer thread sees the rest.
        if matches!(message[0], TYPE_INITIATION | TYPE_RESPONSE) {
            let summary = self.summary(&inner);
            if self.link.status() != summary {
                outbox.status = Some(summary);
            }
        }
        outbox
    }

    fn receive_initiation(&self, inner: &mut Inner, message: &[u8], from: SocketAddr, outbox: &mut Outbox) {
        if !check_mac1(&self.mac1_key, message) {
            return;
        }
        let Some(initiation) = open_initiation(&self.identity, message) else { return };
        let Some(index) = inner.peers.iter().position(|peer| peer.config.public_key == initiation.peer_public) else { return };
        {
            let peer = &mut inner.peers[index];
            if !initiation.consume(&peer.remote, &mut peer.handshake, Instant::now()) {
                return;
            }
            peer.endpoint = Some(from);
            self.timers_any_authenticated_packet_traversal(peer);
            peer.timers.new_handshake = None;
        }
        // SendHandshakeResponse
        let old = inner.peers[index].handshake.local_index;
        inner.indices.remove(&old);
        let sender = inner.new_index(index, Slot::Handshake);
        let peer = &mut inner.peers[index];
        peer.handshake.last_sent_handshake = Some(Instant::now());
        let Some(mut response) = peer.handshake.create_response(&peer.remote, sender) else {
            inner.indices.remove(&sender);
            return;
        };
        peer.cookies.add_macs(&peer.remote, &mut response);
        if !self.begin_session(inner, index) {
            return;
        }
        let peer = &mut inner.peers[index];
        peer.timers.zero_key_material = Some(Instant::now() + REJECT_AFTER_TIME * 3);
        self.timers_any_authenticated_packet_traversal(peer);
        peer.timers.send_keepalive = None;
        outbox.datagrams.push((from, response.to_vec()));
    }

    fn receive_response(&self, inner: &mut Inner, message: &[u8], from: SocketAddr, outbox: &mut Outbox) {
        if !check_mac1(&self.mac1_key, message) {
            return;
        }
        let receiver = u32::from_le_bytes(message[8..12].try_into().unwrap());
        let Some(&(index, Slot::Handshake)) = inner.indices.get(&receiver) else { return };
        {
            let peer = &mut inner.peers[index];
            if peer.handshake.local_index != receiver || !peer.handshake.consume_response(&self.identity, &peer.remote, message) {
                return;
            }
            peer.endpoint = Some(from);
            self.timers_any_authenticated_packet_traversal(peer);
            peer.timers.new_handshake = None;
        }
        if !self.begin_session(inner, index) {
            return;
        }
        let peer = &mut inner.peers[index];
        peer.timers.zero_key_material = Some(Instant::now() + REJECT_AFTER_TIME * 3);
        self.timers_handshake_complete(peer);
        self.send_keepalive(inner, index, outbox);
    }

    fn receive_transport(&self, inner: &mut Inner, message: &[u8], from: SocketAddr, outbox: &mut Outbox) {
        let receiver = u32::from_le_bytes(message[4..8].try_into().unwrap());
        let Some(&(index, Slot::Keypair)) = inner.indices.get(&receiver) else { return };
        let counter = u64::from_le_bytes(message[8..16].try_into().unwrap());
        let mut body = message[TRANSPORT_HEADER_SIZE..].to_vec();
        let rotated = {
            let peer = &mut inner.peers[index];
            let Some(keypair) = peer.keypair_mut(receiver) else { return };
            if keypair.created.elapsed() >= REJECT_AFTER_TIME {
                return;
            }
            let Some(length) = keypair.receive.open(counter, &mut body) else { return };
            if !keypair.replay.validate(counter, REJECT_AFTER_MESSAGES) {
                return;
            }
            body.truncate(length);
            // The first packet on the next keypair confirms it (ReceivedWithKeypair).
            if peer.next.as_ref().is_some_and(|next| next.local_index == receiver) {
                let next = peer.next.take();
                let old = std::mem::replace(&mut peer.previous, peer.current.take());
                peer.current = next;
                self.timers_handshake_complete(peer);
                Some(old)
            } else {
                None
            }
        };
        if let Some(old) = rotated {
            inner.delete_keypair(old);
            self.send_staged(inner, index, outbox);
        }
        let handshake = {
            let peer = &mut inner.peers[index];
            peer.endpoint = Some(from);
            peer.rx_bytes += message.len() as u64;
            // keepKeyFreshReceiving
            let mut handshake = false;
            if !peer.timers.sent_last_minute_handshake {
                if let Some(current) = &peer.current {
                    if current.initiator && current.created.elapsed() > REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT {
                        peer.timers.sent_last_minute_handshake = true;
                        handshake = true;
                    }
                }
            }
            self.timers_any_authenticated_packet_traversal(peer);
            peer.timers.new_handshake = None;
            if !body.is_empty() {
                // timersDataReceived
                match peer.timers.send_keepalive {
                    None => peer.timers.send_keepalive = Some(Instant::now() + KEEPALIVE_TIMEOUT),
                    Some(_) => peer.timers.need_another_keepalive = true,
                }
            }
            handshake
        };
        if !body.is_empty() {
            // Only from addresses this peer's AllowedIPs hold (and no other peer's more closely).
            if let Some(packet) = inner_packet(body) {
                if source(&packet).and_then(|source| route_owner(&inner.peers, source)) == Some(index) {
                    outbox.delivered.push(packet);
                }
            }
        }
        if handshake {
            self.send_handshake_initiation(inner, index, false, outbox);
        }
    }

    // ---- timers (timers.go) ------------------------------------------------------------

    fn timer_loop(self: Arc<Device>) {
        while !self.stopped.load(Ordering::Relaxed) {
            std::thread::sleep(TICK);
            let resolve = {
                let inner = self.inner.lock().unwrap();
                inner.peers.iter().any(|peer| {
                    peer.config.endpoint.as_deref().is_some_and(|e| e.parse::<SocketAddr>().is_err())
                        && (peer.endpoint.is_none() || peer.timers.handshake_attempts >= 3)
                        && peer.last_resolved.is_none_or(|last| last.elapsed() > Duration::from_secs(60))
                })
            };
            if resolve {
                self.resolve_endpoints(false);
            }
            let mut outbox = Outbox::default();
            let mut inner = self.inner.lock().unwrap();
            let now = Instant::now();
            for index in 0..inner.peers.len() {
                let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
                if due(inner.peers[index].timers.retransmit_handshake) {
                    inner.peers[index].timers.retransmit_handshake = None;
                    self.expired_retransmit_handshake(&mut inner, index, &mut outbox);
                }
                if due(inner.peers[index].timers.send_keepalive) {
                    inner.peers[index].timers.send_keepalive = None;
                    self.send_keepalive(&mut inner, index, &mut outbox);
                    let peer = &mut inner.peers[index];
                    if peer.timers.need_another_keepalive {
                        peer.timers.need_another_keepalive = false;
                        peer.timers.send_keepalive = Some(Instant::now() + KEEPALIVE_TIMEOUT);
                    }
                }
                if due(inner.peers[index].timers.new_handshake) {
                    // We sent data and heard nothing back for 15 s.
                    inner.peers[index].timers.new_handshake = None;
                    self.send_handshake_initiation(&mut inner, index, false, &mut outbox);
                }
                if due(inner.peers[index].timers.zero_key_material) {
                    inner.peers[index].timers.zero_key_material = None;
                    let peer = &mut inner.peers[index];
                    let keypairs = [peer.current.take(), peer.previous.take(), peer.next.take()];
                    let handshake_index = peer.handshake.local_index;
                    peer.handshake.clear();
                    peer.staged.clear();
                    inner.indices.remove(&handshake_index);
                    for keypair in keypairs {
                        inner.delete_keypair(keypair);
                    }
                }
                if due(inner.peers[index].timers.persistent_keepalive) {
                    inner.peers[index].timers.persistent_keepalive = None;
                    if inner.peers[index].config.persistent_keepalive.is_some_and(|s| s > 0) {
                        self.send_keepalive(&mut inner, index, &mut outbox);
                    }
                }
            }
            let summary = self.summary(&inner);
            drop(inner);
            if self.link.status() != summary {
                outbox.status = Some(summary);
            }
            self.flush(outbox);
        }
    }

    fn expired_retransmit_handshake(&self, inner: &mut Inner, index: usize, outbox: &mut Outbox) {
        let peer = &mut inner.peers[index];
        if peer.timers.handshake_attempts > MAX_TIMER_HANDSHAKES {
            // Given up: nothing waits for this peer any more, until the next packet for it.
            peer.timers.send_keepalive = None;
            peer.staged.clear();
            peer.gave_up = true;
            if peer.timers.zero_key_material.is_none() {
                peer.timers.zero_key_material = Some(Instant::now() + REJECT_AFTER_TIME * 3);
            }
        } else {
            peer.timers.handshake_attempts += 1;
            self.send_handshake_initiation(inner, index, true, outbox);
        }
    }
}

/// The peer whose AllowedIPs hold `ip` most closely (cryptokey routing).
fn route_owner(peers: &[Peer], ip: IpAddr) -> Option<usize> {
    peers
        .iter()
        .enumerate()
        .flat_map(|(index, peer)| peer.config.allowed_ips.iter().map(move |cidr| (index, *cidr)))
        .filter(|(_, cidr)| cidr.contains(ip))
        .max_by_key(|(_, cidr)| cidr.prefix)
        .map(|(index, _)| index)
}

/// A decrypted packet trimmed to its IP length (the padding goes), or None if it is no IP packet.
fn inner_packet(mut packet: Vec<u8>) -> Option<Vec<u8>> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < 20 || total > packet.len() {
                return None;
            }
            packet.truncate(total);
            Some(packet)
        }
        6 if packet.len() >= 40 => {
            let total = 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if total > packet.len() {
                return None;
            }
            packet.truncate(total);
            Some(packet)
        }
        _ => None,
    }
}

fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
        6 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        _ => None,
    }
}

fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

impl Tunnel for Device {
    /// A packet from the netstack: to the peer whose AllowedIPs hold its destination.
    fn send(&self, packet: Vec<u8>) {
        let Some(destination) = destination(&packet) else { return };
        let mut outbox = Outbox::default();
        {
            let mut inner = self.inner.lock().unwrap();
            let Some(index) = route_owner(&inner.peers, destination) else { return };
            let peer = &mut inner.peers[index];
            if peer.staged.len() >= MAX_STAGED {
                peer.staged.pop_front();
            }
            peer.staged.push_back(packet);
            peer.gave_up = false;
            self.send_staged(&mut inner, index, &mut outbox);
        }
        self.flush(outbox);
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    fn keypair_text(private: &Key) -> String {
        super::super::base64_encode(private)
    }

    /// Two devices of ours over loopback UDP: the handshake, packets both ways (one direction
    /// only to the right AllowedIPs), and the tunnel's state.
    #[test]
    fn two_devices_handshake_and_carry_packets() {
        let (a_key, b_key) = (new_private_key(), new_private_key());
        let b_socket_port = {
            let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let b_text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.7.0.1/24\nListenPort = {b_socket_port}\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.7.0.2/32\nEndpoint = 127.0.0.1:1\n",
            keypair_text(&b_key),
            keypair_text(&public_key(&a_key))
        );
        let a_text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.7.0.0/24\nEndpoint = 127.0.0.1:{b_socket_port}\nPersistentKeepalive = 1\n",
            keypair_text(&a_key),
            keypair_text(&public_key(&b_key))
        );
        let (to_a, from_a) = channel::<Vec<u8>>();
        let (to_b, from_b) = channel::<Vec<u8>>();
        let settings = Settings::default();
        let a_link = Link::new(None);
        let b_link = Link::new(None);
        let to_a = Mutex::new(to_a);
        let to_b = Mutex::new(to_b);
        // b first: a's first handshake initiation must find b's port open (else the next one
        // comes 5 s later, REKEY_TIMEOUT, past this test's wait).
        let b = Device::start(config::parse(&b_text).unwrap(), &settings, b_link.clone(), Arc::new(move |p| to_b.lock().unwrap().send(p).unwrap())).unwrap();
        let a = Device::start(config::parse(&a_text).unwrap(), &settings, a_link.clone(), Arc::new(move |p| to_a.lock().unwrap().send(p).unwrap())).unwrap();
        let (status, detail) = {
            a_link.wait(true, Instant::now() + Duration::from_secs(5));
            a_link.status()
        };
        assert_eq!(status, Status::Up, "{detail}");
        assert!(detail.contains("10.7.0.2/32 through 127.0.0.1:"), "{detail}");

        // An IPv4 packet 10.7.0.2 -> 10.7.0.1 (only its header matters to the device).
        let packet = |src: [u8; 4], dst: [u8; 4], n: u8| {
            let mut p = vec![0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0];
            p.extend_from_slice(&src);
            p.extend_from_slice(&dst);
            p.extend_from_slice(&[n, 1, 2, 3]);
            p
        };
        a.send(packet([10, 7, 0, 2], [10, 7, 0, 1], 1));
        let got = from_b.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(got, packet([10, 7, 0, 2], [10, 7, 0, 1], 1));
        b.send(packet([10, 7, 0, 1], [10, 7, 0, 2], 2));
        assert_eq!(from_a.recv_timeout(Duration::from_secs(3)).unwrap(), packet([10, 7, 0, 1], [10, 7, 0, 2], 2));
        // From an address a's AllowedIPs for b do not hold: dropped. (b's own route to 10.7.0.2
        // carries it; the source is what a checks.)
        b.send(packet([10, 9, 9, 9], [10, 7, 0, 2], 3));
        assert!(from_a.recv_timeout(Duration::from_millis(500)).is_err());
        // Nothing routes to an address outside b's AllowedIPs.
        b.send(packet([10, 7, 0, 1], [10, 7, 0, 99], 4));
        assert!(from_a.recv_timeout(Duration::from_millis(300)).is_err());
        a.stop();
        b.stop();
    }

    #[test]
    fn an_unreachable_peer_stays_connecting() {
        let key = new_private_key();
        let text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:9\n",
            keypair_text(&key),
            keypair_text(&public_key(&new_private_key()))
        );
        let link = Link::new(None);
        let device = Device::start(config::parse(&text).unwrap(), &Settings::default(), link.clone(), Arc::new(|_| {})).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let (status, detail) = link.status();
        assert_eq!(status, Status::Connecting);
        assert_eq!(detail, "handshake with 127.0.0.1:9");
        device.stop();
    }
}
