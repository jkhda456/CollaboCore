//! virtio-net (device id 1) plus the small TCP/IP stack behind it, so sockets inside the guest
//! reach the network through the host — the packet-level counterpart of the request API in
//! `http.rs`, and the Rust side of what `@lowland/guest`'s JavaScript stack did.
//!
//! The guest sees one Ethernet link with a gateway that is this process:
//!
//!   guest 192.0.2.2  ──  gateway 192.0.2.1 (this host; also its own 127.0.0.1)
//!
//! What the stack answers: ARP for the gateway, ICMP echo, DNS (the gateway is the guest's
//! resolver, over UDP and TCP: addresses from the host's resolver, other questions passed to
//! the host's DNS servers; a question to any other server goes to that server; all under the
//! same policy, `answer_dns`), and TCP, where every connection is terminated here and proxied
//! to a real socket. UDP other than DNS is not carried.
//!
//! The policy's `private_networks` acts on addresses: a DNS answer keeps only the addresses it
//! lets the name reach, and a connection or ping to one it refuses is refused, whatever name
//! it came from (a hard rule: `ask` does not ask about it).
//!
//! The stack itself drops nothing on the way to the guest (frames wait in a queue until the guest
//! offers a buffer), but the guest may drop what it gets or sends: a qdisc (fq_codel, tc's
//! policers and netem), a full queue of its own. Its TCP is a TCP's all the same:
//!   - the data it sends stays until the guest acknowledges it and goes again after a timeout
//!     (RFC 6298's estimate, backing off) or three duplicate acknowledgments (fast retransmit,
//!     NewReno's recovery, RFC 6582); a congestion window (RFC 5681) keeps what is in flight to
//!     what gets through; a closed window is probed; our SYN-ACK goes again for a repeated SYN;
//!     after `MAX_RETRIES` timeouts in a row the connection is given up (reset), as Linux does;
//!   - what the guest sends past a gap is kept (within the window) until the gap is filled, and
//!     a packet whose checksum is wrong is dropped, so the guest sends it again;
//!   - when the guest's SYN offers them, timestamps (RFC 7323) and SACK (RFC 2018: the ranges
//!     kept past a gap, on our acknowledgments). The guest's TCP needs them to recover from loss as
//!     it does from a Linux peer: without SACK, segments past a gap are acknowledged only once it is
//!     filled, so it measures long round trips; without timestamps, after a timeout it measures
//!     none (Karn), so its timeout kept doubling (20% loss: 23 s and more, an upload stood still).
//!
//! COLLABO_NET_LOSS=TO[,FROM] (for tests) drops that percentage of the TCP frames going to the
//! guest (and coming from it), as a lossy link would.
//!
//! The data a connection holds is bounded the way Linux bounds a socket's buffers, so the flow
//! control of both ends reaches through the stack instead of ending in its memory:
//!   - from the host socket to the guest (a socket's send buffer): at most `HOST_DATA_LIMIT`
//!     waits for the guest's window; past it the reader stops reading, the host's receive
//!     buffer fills, and its window makes the peer wait;
//!   - from the guest to the host socket (a receive buffer): at most `GUEST_DATA_LIMIT` waits
//!     for the host socket. The window the guest is offered (at most `WINDOW`) is what is left of
//!     that, so a slow peer makes the guest wait; it never takes back what it offered (its right
//!     edge does not move left), data past it is not taken, and the guest is told when the window
//!     is half open again (it would otherwise wait for its persist timer);
//!   - all connections together (tcp_mem): past `TOTAL_LIMIT` a connection takes no more than
//!     `GUARANTEED` either way (its reader waits, its window offers no more), which each may
//!     always hold, so one the guest reads goes on while others are full.
//!
//! What the policy allows leaves through `egress.rs`: this computer's sockets and resolver, or,
//! with a VPN, the tunnel (its DNS servers answer the names, connections and pings go through
//! it, and nothing else does).
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr};
use std::sync::mpsc::{channel, Sender};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use wasmtime::SharedMemory;

use crate::dns;
use crate::egress::{Egress, Stream};
use crate::http::{is_loopback_ip, Asker, Policy};
use crate::threads;
use crate::intercept::Interceptor;
use crate::limits::{NetLimits, USED_UP};
use crate::machine::Waker;
use crate::virtio::{write_bytes, Device, Queue};

/// `struct virtio_net_hdr_v1`, which modern virtio-net always uses.
const NET_HEADER: usize = 12;
const FEATURE_MAC: u64 = 1 << 5;

pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const GUEST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const FIN: u8 = 1;
const SYN: u8 = 1 << 1;
const RST: u8 = 1 << 2;
const PSH: u8 = 1 << 3;
const ACK: u8 = 1 << 4;

/// What the guest may receive at once, and the most we send before it acknowledges; also the
/// largest window offered to the guest (no window scaling).
const WINDOW: u32 = 64 * 1024;
const MAX_SEGMENT: usize = 1400;
/// The most of a host socket's data one connection holds for the guest.
const HOST_DATA_LIMIT: usize = 256 * 1024;
/// The most of the guest's data one connection holds for its host socket. More than a window,
/// as a socket's receive buffer is, so the window stays open while the writer catches up.
const GUEST_DATA_LIMIT: usize = 256 * 1024;
/// The most the writer hands the host socket at once (the pieces waiting, joined).
const WRITE_CHUNK: usize = 64 * 1024;
/// The most all connections hold together, both ways, before their readers wait...
const TOTAL_LIMIT: usize = 64 * 1024 * 1024;
/// ...except for what each may always hold.
const GUARANTEED: usize = 64 * 1024;
/// How much of the host socket's data the reader takes at once.
const READ_CHUNK: usize = 32 * 1024;
/// A reader waiting for room looks again this often, whether or not it was woken.
const ROOM_RECHECK: Duration = Duration::from_secs(1);

/// The congestion window's unit (our segments' size), as a sequence-number distance.
const MSS: u32 = MAX_SEGMENT as u32;
/// The congestion window to start with (RFC 6928's ten segments), and its ceiling.
const INITIAL_WINDOW: u32 = 10 * MSS;
const CWND_MAX: u32 = 16 * 1024 * 1024;
/// The retransmission timeout before a round trip is measured, and its bounds (RFC 6298; the
/// floor is Linux's).
const RTO_INITIAL: Duration = Duration::from_secs(1);
const RTO_MIN: Duration = Duration::from_millis(200);
const RTO_MAX: Duration = Duration::from_secs(60);
/// Timeouts in a row after which a connection is given up (Linux's tcp_retries2).
const MAX_RETRIES: u32 = 15;
/// The most of the guest's data past a gap one connection keeps: what the window lets it send,
/// with room for segments that overlap.
const AHEAD_LIMIT: usize = 2 * WINDOW as usize;

/// When the stack next has to look at its connections: a retransmission or a window probe due.
/// One thread waits for it (`Stack::on_timers`).
#[derive(Default)]
struct Timer {
    next: Mutex<Option<Instant>>,
    changed: Condvar,
}

impl Timer {
    /// Makes sure the stack looks by `at`.
    fn arm(&self, at: Instant) {
        let mut next = self.next.lock().unwrap();
        if next.is_none_or(|next| at < next) {
            *next = Some(at);
            self.changed.notify_one();
        }
    }

    /// Waits until the time armed comes (with none armed, until one is).
    fn wait(&self) {
        let mut next = self.next.lock().unwrap();
        loop {
            match *next {
                None => next = self.changed.wait(next).unwrap(),
                Some(at) => {
                    let now = Instant::now();
                    if at <= now {
                        *next = None;
                        return;
                    }
                    next = self.changed.wait_timeout(next, at - now).unwrap().0;
                }
            }
        }
    }
}

/// COLLABO_NET_LOSS (for tests): the share of TCP frames dropped going to the guest, and coming from it.
fn loss() -> (f64, f64) {
    static LOSS: std::sync::OnceLock<(f64, f64)> = std::sync::OnceLock::new();
    *LOSS.get_or_init(|| {
        let Ok(value) = std::env::var("COLLABO_NET_LOSS") else { return (0.0, 0.0) };
        let mut parts = value.split(',').map(|part| part.trim().parse::<f64>().unwrap_or(0.0).clamp(0.0, 100.0) / 100.0);
        let to_guest = parts.next().unwrap_or(0.0);
        (to_guest, parts.next().unwrap_or(to_guest))
    })
}

/// Whether to drop this frame (Ethernet, IPv4 inside) as COLLABO_NET_LOSS asks.
fn lost(frame: &[u8], share: f64) -> bool {
    share > 0.0 && frame.len() > 23 && frame[12..14] == ETHERTYPE_IPV4.to_be_bytes() && frame[23] == PROTO_TCP && rand::random::<f64>() < share
}

/// The guest's TCP data the stack holds, all connections and both ways together.
#[derive(Default)]
struct Held {
    bytes: AtomicUsize,
    /// Readers waiting for `bytes` to fall below `TOTAL_LIMIT`.
    waiting: AtomicUsize,
}

/// A piece of the guest's data on its way to a host socket (or to the gateway's DNS over TCP).
/// It counts against its connection's window and the total until it is dropped: written, or
/// thrown away with the connection.
struct ToHost {
    bytes: Vec<u8>,
    queued: Arc<AtomicUsize>,
    held: Arc<Held>,
}

impl ToHost {
    fn new(bytes: Vec<u8>, queued: &Arc<AtomicUsize>, held: &Arc<Held>) -> ToHost {
        queued.fetch_add(bytes.len(), Ordering::Relaxed);
        held.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        ToHost { bytes, queued: queued.clone(), held: held.clone() }
    }
}

impl Drop for ToHost {
    fn drop(&mut self) {
        self.queued.fetch_sub(self.bytes.len(), Ordering::Relaxed);
        self.held.bytes.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

/// What the host tells the app about the guest's packet-level activity.
#[derive(Debug, Clone)]
pub enum Event {
    /// A question the guest's DNS asked: `host`'s `record` ("A", "MX", ...), of the gateway's
    /// resolver or of `server`, and the addresses the answer gave the guest.
    Dns { host: String, addresses: Vec<String>, blocked: bool, reason: Option<String>, record: String, server: Option<String> },
    Connect { id: u64, ip: String, port: u16, phase: &'static str, blocked: bool, reason: Option<String> },
    /// One echo request the guest sent (ping): answered after `rtt`, or not (timeout / refused).
    Ping { ip: String, rtt: Option<Duration>, blocked: bool, reason: Option<String> },
}

pub type Observer = Arc<dyn Fn(Event) + Send + Sync>;

/// The Internet checksum (RFC 1071) of `parts` laid end to end. Summed 32 bits at a time: a
/// word's two halves count the same in the ones' complement sum once the carries are folded in.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    let mut odd = None;
    for part in parts {
        let mut bytes = *part;
        if let Some(first) = odd.take() {
            if let Some((second, rest)) = bytes.split_first() {
                sum += u16::from_be_bytes([first, *second]) as u64;
                bytes = rest;
            } else {
                odd = Some(first);
            }
        }
        let mut words = bytes.chunks_exact(4);
        for word in &mut words {
            sum += u32::from_be_bytes([word[0], word[1], word[2], word[3]]) as u64;
        }
        let mut pairs = words.remainder().chunks_exact(2);
        for pair in &mut pairs {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u64;
        }
        if let Some(last) = pairs.remainder().first() {
            odd = Some(*last);
        }
    }
    if let Some(last) = odd {
        sum += u16::from_be_bytes([last, 0]) as u64;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A frame on its way to the guest.
type Frame = Vec<u8>;

fn ethernet(payload_type: u16, payload: &[u8]) -> Frame {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&GUEST_MAC);
    frame.extend_from_slice(&GATEWAY_MAC);
    frame.extend_from_slice(&payload_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// An IPv4 packet from the gateway to the guest.
fn ipv4(protocol: u8, source: Ipv4Addr, payload: &[u8]) -> Frame {
    let total = 20 + payload.len();
    let mut header = Vec::with_capacity(20);
    header.push(0x45); // version 4, 5 words of header
    header.push(0); // dscp
    header.extend_from_slice(&(total as u16).to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes()); // identification
    header.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    header.push(64); // ttl
    header.push(protocol);
    header.extend_from_slice(&0u16.to_be_bytes()); // checksum, filled in below
    header.extend_from_slice(&source.octets());
    header.extend_from_slice(&GUEST.octets());
    let sum = checksum(&[&header]);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header.extend_from_slice(payload);
    ethernet(ETHERTYPE_IPV4, &header)
}

/// The checksum over the TCP/UDP pseudo-header and the segment.
fn transport_checksum(protocol: u8, source: Ipv4Addr, destination: Ipv4Addr, segment: &[u8]) -> u16 {
    let [s0, s1, s2, s3] = source.octets();
    let [d0, d1, d2, d3] = destination.octets();
    let [l0, l1] = (segment.len() as u16).to_be_bytes();
    checksum(&[&[s0, s1, s2, s3, d0, d1, d2, d3, 0, protocol, l0, l1], segment])
}

/// What a TCP segment's options say that the stack uses.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
struct TcpOptions {
    sack_permitted: bool,
    /// TSval, TSecr.
    timestamp: Option<(u32, u32)>,
}

fn tcp_options(mut bytes: &[u8]) -> TcpOptions {
    let mut options = TcpOptions::default();
    while let Some((&kind, rest)) = bytes.split_first() {
        match kind {
            0 => break,
            1 => {
                bytes = rest;
                continue;
            }
            _ => {}
        }
        let Some(&length) = rest.first() else { break };
        let length = length as usize;
        if length < 2 || length > bytes.len() {
            break;
        }
        let body = &bytes[2..length];
        match (kind, body.len()) {
            (4, 0) => options.sack_permitted = true,
            (8, 8) => {
                let word = |at: usize| u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
                options.timestamp = Some((word(0), word(4)));
            }
            _ => {}
        }
        bytes = &bytes[length..];
    }
    options
}

/// Our timestamps' clock (RFC 7323): milliseconds, never 0 (a TSecr of 0 is taken for none).
fn timestamp_now() -> u32 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    (START.get_or_init(Instant::now).elapsed().as_millis() as u32).wrapping_add(1)
}

/// One end of a TCP connection the guest opened, with the host socket behind it.
struct Connection {
    id: u64,
    /// The address the guest asked for, as it sees it.
    guest_target: Ipv4Addr,
    guest_port: u16,
    port: u16,
    /// Our sequence numbers: the next to send, the first the guest has not acknowledged, and
    /// past the highest sent (after a timeout `send_next` goes back to `send_unacked`).
    send_next: u32,
    send_unacked: u32,
    send_max: u32,
    /// The sequence number of `outgoing`'s first byte (our SYN's is the one before).
    data_start: u32,
    /// The next byte we expect from the guest.
    receive_next: u32,
    /// What the guest says it can take, and the segment of its that said so (RFC 793's
    /// SND.WL1 and SND.WL2: an older segment does not change it).
    peer_window: u32,
    window_from: (u32, u32),
    /// Data from the host socket (at most `HOST_DATA_LIMIT`): sent and not yet acknowledged,
    /// then waiting for the guest's window.
    outgoing: VecDeque<u8>,
    /// Congestion control (RFC 5681, with NewReno's recovery): the most in flight, the slow
    /// start threshold, bytes acknowledged toward the next segment of growth past it, duplicate
    /// acknowledgments in a row, and, in recovery, the point that ends it.
    cwnd: u32,
    ssthresh: u32,
    grown: u32,
    duplicate_acks: u32,
    recover: Option<u32>,
    /// The round trip (RFC 6298) and the timeout from it; one segment being timed, by its end
    /// and when it went (never one sent again: Karn).
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    timing: Option<(u32, Instant)>,
    /// When to send again (something in flight) or probe a closed window (nothing in flight),
    /// and how many of each in a row.
    deadline: Option<Instant>,
    retries: u32,
    probes: u32,
    timer: Arc<Timer>,
    /// To the host socket's writer thread.
    to_host: Option<Sender<ToHost>>,
    /// The guest's data on its way there, not yet written (at most `GUEST_DATA_LIMIT`).
    queued: Arc<AtomicUsize>,
    /// The right edge of the window last offered to the guest: what it may send up to.
    window_edge: u32,
    /// The guest's data that came past a gap, by sequence number, until the gap is filled (at
    /// most `AHEAD_LIMIT`), and where its FIN is when that came first too.
    ahead: Vec<(u32, Vec<u8>)>,
    ahead_bytes: usize,
    guest_fin_at: Option<u32>,
    /// The latest segment kept past a gap: its range is the first SACK block.
    latest_ahead: Option<u32>,
    /// What the guest's SYN offered and we take up: timestamps (with the one to echo, RFC 7323's
    /// TS.Recent) and SACK.
    timestamps: bool,
    ts_recent: u32,
    sack: bool,
    held: Arc<Held>,
    /// The reader waits for room in `outgoing` (or in the total), on `room` with `connections`.
    reader_waiting: bool,
    room: Arc<Condvar>,
    socket: Option<Stream>,
    established: bool,
    /// The host closed its side: after the data in `outgoing` comes our FIN.
    host_closed: bool,
    fin_sent: bool,
    guest_finished: bool,
}

/// `a` is after `b`, in sequence-number space.
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

impl Connection {
    #[allow(clippy::too_many_arguments)]
    fn new(id: u64, guest_target: Ipv4Addr, guest_port: u16, port: u16, initial: u32, receive_next: u32, peer_window: u32, held: &Arc<Held>, timer: &Arc<Timer>) -> Connection {
        Connection {
            id,
            guest_target,
            guest_port,
            port,
            send_next: initial,
            send_unacked: initial,
            send_max: initial,
            data_start: initial.wrapping_add(1),
            receive_next,
            peer_window: peer_window.max(1),
            window_from: (receive_next.wrapping_sub(1), initial),
            outgoing: VecDeque::new(),
            cwnd: INITIAL_WINDOW,
            ssthresh: u32::MAX,
            grown: 0,
            duplicate_acks: 0,
            recover: None,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: RTO_INITIAL,
            timing: None,
            deadline: None,
            retries: 0,
            probes: 0,
            timer: timer.clone(),
            to_host: None,
            queued: Arc::new(AtomicUsize::new(0)),
            window_edge: receive_next.wrapping_add(WINDOW),
            ahead: Vec::new(),
            ahead_bytes: 0,
            guest_fin_at: None,
            latest_ahead: None,
            timestamps: false,
            ts_recent: 0,
            sack: false,
            held: held.clone(),
            reader_waiting: false,
            room: Arc::new(Condvar::new()),
            socket: None,
            established: false,
            host_closed: false,
            fin_sent: false,
            guest_finished: false,
        }
    }

    fn data_end(&self) -> u32 {
        self.data_start.wrapping_add(self.outgoing.len() as u32)
    }

    /// Our SYN-ACK went and the guest has not acknowledged it yet: nothing else goes before.
    fn syn_unacked(&self) -> bool {
        self.send_unacked == self.data_start.wrapping_sub(1)
    }

    /// Something sent the guest has not acknowledged: data, our SYN or our FIN.
    fn outstanding(&self) -> bool {
        self.send_max != self.send_unacked
    }

    /// The host's data not sent yet (or to send again, after a timeout).
    fn unsent(&self) -> usize {
        (self.data_end().wrapping_sub(self.send_next) as i32).max(0) as usize
    }

    /// The bytes that may go now: what the guest's window and the congestion window leave room
    /// for of what is unsent.
    fn sendable(&self) -> usize {
        if !self.established || self.syn_unacked() {
            return 0;
        }
        let in_flight = self.send_next.wrapping_sub(self.send_unacked);
        (self.peer_window.min(self.cwnd).saturating_sub(in_flight) as usize).min(self.unsent())
    }

    /// `length` bytes of the host's data from `sequence`.
    fn data_at(&self, sequence: u32, length: usize) -> Vec<u8> {
        let from = sequence.wrapping_sub(self.data_start) as usize;
        self.outgoing.range(from..from + length).copied().collect()
    }

    /// What the window last offered still holds past `receive_next`: what the guest may send.
    fn offered(&self) -> usize {
        (self.window_edge.wrapping_sub(self.receive_next) as i32).max(0) as usize
    }

    /// The window to put in a segment now: what is open, but never less than what was offered
    /// already (its right edge does not move left). Remembers its right edge.
    fn advertise(&mut self) -> u32 {
        let over_total = self.held.bytes.load(Ordering::Relaxed) >= TOTAL_LIMIT;
        let window = open_window(self.queued.load(Ordering::Relaxed), over_total).max(self.offered());
        self.window_edge = self.receive_next.wrapping_add(window as u32);
        window as u32
    }

    /// What the guest's SYN offered that we take up (all of it the stack knows).
    fn negotiate(&mut self, options: &TcpOptions) {
        if let Some((tsval, _)) = options.timestamp {
            self.timestamps = true;
            self.ts_recent = tsval;
        }
        self.sack = options.sack_permitted;
    }

    /// The guest's segment `sequence` carried `options`: its timestamp is the one to echo when
    /// the segment is not past a gap and the timestamp not older (RFC 7323 4.3).
    fn heard(&mut self, sequence: u32, options: &TcpOptions) {
        if let Some((tsval, _)) = options.timestamp.filter(|_| self.timestamps) {
            if !after(sequence, self.receive_next) && !after(self.ts_recent, tsval) {
                self.ts_recent = tsval;
            }
        }
    }

    /// A segment of ours to the guest.
    fn segment(&mut self, sequence: u32, flags: u8, data: &[u8]) -> Frame {
        let window = self.advertise();
        let options = self.options(flags);
        tcp_segment_with(self.guest_target, self.guest_port, self.port, sequence, self.receive_next, flags, window, &options, data)
    }

    /// The options on a segment of ours: the timestamps on every one but a reset, once agreed;
    /// SACK-permitted on the SYN-ACK, and later the SACK blocks while something is kept past a gap.
    fn options(&self, flags: u8) -> Vec<u8> {
        let mut options = Vec::new();
        if flags & RST != 0 {
            return options;
        }
        if self.timestamps {
            options.extend_from_slice(&[1, 1, 8, 10]);
            options.extend_from_slice(&timestamp_now().to_be_bytes());
            options.extend_from_slice(&self.ts_recent.to_be_bytes());
        }
        if self.sack && flags & SYN != 0 {
            options.extend_from_slice(&[1, 1, 4, 2]);
        } else if self.sack && !self.ahead.is_empty() {
            // Room in the 40 bytes of options: three blocks beside the timestamps, else four.
            let blocks = self.sack_blocks(if self.timestamps { 3 } else { 4 });
            options.extend_from_slice(&[1, 1, 5, 2 + 8 * blocks.len() as u8]);
            for (start, end) in blocks {
                options.extend_from_slice(&start.to_be_bytes());
                options.extend_from_slice(&end.to_be_bytes());
            }
        }
        options
    }

    /// The ranges of what is kept past a gap (RFC 2018): the one holding the latest segment
    /// kept first, then the others in order; at most `most`.
    fn sack_blocks(&self, most: usize) -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = self.ahead.iter().map(|(start, bytes)| (*start, start.wrapping_add(bytes.len() as u32))).collect();
        ranges.sort_by_key(|(start, _)| start.wrapping_sub(self.receive_next));
        let mut blocks: Vec<(u32, u32)> = Vec::new();
        for (start, end) in ranges {
            match blocks.last_mut() {
                Some(last) if !after(start, last.1) => {
                    if after(end, last.1) {
                        last.1 = end;
                    }
                }
                _ => blocks.push((start, end)),
            }
        }
        if let Some(latest) = self.latest_ahead {
            if let Some(index) = blocks.iter().position(|(start, end)| !after(*start, latest) && after(*end, latest)) {
                let block = blocks.remove(index);
                blocks.insert(0, block);
            }
        }
        blocks.truncate(most);
        blocks
    }

    fn syn_ack(&mut self) -> Frame {
        self.segment(self.data_start.wrapping_sub(1), SYN | ACK, &[])
    }

    /// A repeat of the guest's SYN: nothing to say while the host connects (or the app is
    /// asked), our SYN-ACK again once it has gone (it may have been lost).
    fn repeated_syn(&mut self) -> Option<Frame> {
        (self.established && self.syn_unacked()).then(|| self.syn_ack())
    }

    /// Our SYN-ACK has gone (the first time): the retransmission timer runs for it.
    fn syn_ack_sent(&mut self, now: Instant) {
        self.send_next = self.data_start;
        self.send_max = self.data_start;
        self.set_deadline(now + self.rto);
    }

    /// The first segment the guest has not acknowledged, to send again: our SYN-ACK, data, or
    /// our FIN.
    fn retransmission(&mut self) -> Option<Frame> {
        if self.syn_unacked() {
            return Some(self.syn_ack());
        }
        let sent = self.send_max.wrapping_sub(self.send_unacked) as usize;
        let length = (self.data_end().wrapping_sub(self.send_unacked) as usize).min(sent).min(MAX_SEGMENT);
        if length > 0 {
            let data = self.data_at(self.send_unacked, length);
            return Some(self.segment(self.send_unacked, ACK | PSH, &data));
        }
        (self.fin_sent && self.send_unacked == self.data_end()).then(|| self.segment(self.send_unacked, ACK | FIN, &[]))
    }

    fn set_deadline(&mut self, at: Instant) {
        self.deadline = Some(at);
        self.timer.arm(at);
    }

    /// Data (or our FIN) up to `end` has gone: it may be timed, and the retransmission timer
    /// runs (RFC 6298 5.1; a window probe's timer gives way to it).
    fn sent(&mut self, end: u32, now: Instant) {
        let probing = !self.outstanding();
        if self.send_next == self.send_max && self.timing.is_none() {
            self.timing = Some((end, now));
        }
        self.send_next = end;
        if after(end, self.send_max) {
            self.send_max = end;
        }
        if probing || self.deadline.is_none() {
            self.probes = 0;
            self.set_deadline(now + self.rto);
        }
    }

    /// An acknowledgment from the guest: `ack` and `window` on its segment `sequence`, with or
    /// without data of its own. Says whether the first segment not acknowledged is to go again
    /// now (the third duplicate, or the next gap in recovery).
    fn acknowledged(&mut self, sequence: u32, ack: u32, window: u32, carries_data: bool, now: Instant) -> bool {
        let advanced = ack.wrapping_sub(self.send_unacked);
        if advanced > self.send_max.wrapping_sub(self.send_unacked) {
            return false; // an old acknowledgment, or of something never sent
        }
        let (wl1, wl2) = self.window_from;
        let newer = after(sequence, wl1) || (sequence == wl1 && !after(wl2, ack));
        let window_changed = newer && window != self.peer_window;
        if newer {
            self.peer_window = window;
            self.window_from = (sequence, ack);
        }
        if advanced == 0 {
            // A duplicate (RFC 5681): nothing new, no data, the same window, something out.
            if !carries_data && !window_changed && self.outstanding() && !self.syn_unacked() {
                self.duplicate_acks += 1;
                if self.recover.is_some() {
                    self.cwnd = self.cwnd.saturating_add(MSS); // one more has left the network
                } else if self.duplicate_acks == 3 {
                    let flight = self.send_max.wrapping_sub(self.send_unacked);
                    self.ssthresh = (flight / 2).max(2 * MSS);
                    self.cwnd = self.ssthresh + 3 * MSS;
                    self.recover = Some(self.send_max);
                    self.timing = None;
                    return true;
                }
            }
            return false;
        }

        self.send_unacked = ack;
        if after(ack, self.send_next) {
            self.send_next = ack; // gone back after a timeout, but the guest had more
        }
        let done = ((ack.wrapping_sub(self.data_start) as i32).max(0) as usize).min(self.outgoing.len());
        self.outgoing.drain(..done);
        self.held.bytes.fetch_sub(done, Ordering::Relaxed);
        self.data_start = self.data_start.wrapping_add(done as u32);
        self.duplicate_acks = 0;
        self.retries = 0;
        if let Some((_, at)) = self.timing.filter(|(end, _)| !after(*end, ack)) {
            self.timing = None;
            self.measured(now - at);
        }
        let mut again = false;
        match self.recover {
            Some(recover) if !after(recover, ack) => {
                self.cwnd = self.ssthresh; // all of it is through: recovery is over
                self.recover = None;
            }
            Some(_) => {
                // A partial acknowledgment: the next gap goes at once (RFC 6582).
                self.cwnd = self.cwnd.saturating_sub(advanced).saturating_add(MSS);
                again = true;
            }
            // Growth is for data acknowledged (not our SYN or FIN): slow start, then a segment a window.
            None if self.cwnd < self.ssthresh => self.cwnd = self.cwnd.saturating_add((done as u32).min(2 * MSS)),
            None => {
                self.grown += done as u32;
                if self.grown >= self.cwnd {
                    self.grown -= self.cwnd;
                    self.cwnd = self.cwnd.saturating_add(MSS);
                }
            }
        }
        self.cwnd = self.cwnd.min(CWND_MAX);
        // What we send gets through again: the timeout is the estimate's again, without the
        // backing off (as lwIP does). RFC 6298 keeps it backed off until a round trip is
        // measured, and after a timeout everything up to `send_max` goes again and cannot be
        // timed (Karn): under heavy loss it kept doubling while data was being acknowledged,
        // up to `RTO_MAX` (20% loss: a minute without a segment).
        self.rto = self.estimated_rto();
        // RFC 6298 5.2, 5.3: the timer stops when all is acknowledged, else starts over.
        match self.outstanding() {
            true => self.set_deadline(now + self.rto),
            false => self.deadline = None,
        }
        again
    }

    /// A round trip measured (RFC 6298 2.2, 2.3).
    fn measured(&mut self, rtt: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(srtt) => {
                self.rttvar = (self.rttvar * 3 + srtt.abs_diff(rtt)) / 4;
                self.srtt = Some((srtt * 7 + rtt) / 8);
            }
        }
        self.rto = self.estimated_rto();
    }

    /// The timeout from the round-trip estimate (RFC 6298 2.3), before any is measured the first.
    fn estimated_rto(&self) -> Duration {
        match self.srtt {
            Some(srtt) => (srtt + (self.rttvar * 4).max(Duration::from_millis(1))).clamp(RTO_MIN, RTO_MAX),
            None => RTO_INITIAL,
        }
    }

    /// The retransmission timer went off: what is in flight counts as lost, and it goes again
    /// from the first byte not acknowledged, one segment at first (RFC 5681 3.1, RFC 6298 5.5).
    fn timed_out(&mut self) {
        let flight = self.send_max.wrapping_sub(self.send_unacked);
        self.ssthresh = (flight / 2).max(2 * MSS);
        self.cwnd = MSS;
        self.grown = 0;
        self.recover = None;
        self.duplicate_acks = 0;
        self.timing = None;
        self.retries += 1;
        self.rto = (self.rto * 2).min(RTO_MAX);
        if !self.syn_unacked() {
            self.send_next = self.send_unacked;
        }
    }

    /// Host data for the guest, to be sent as its window allows.
    fn hold(&mut self, bytes: &[u8]) {
        self.outgoing.extend(bytes);
        self.held.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
    }

    /// The guest's data on segment `sequence`: what continues where the last left off goes on to
    /// the host socket (with what had come past the gap it fills), what comes past a gap is kept,
    /// and of either only what the window offered (the guest sends the rest again).
    fn receive(&mut self, sequence: u32, data: &[u8]) {
        let (mut sequence, mut data) = (sequence, data);
        let behind = self.receive_next.wrapping_sub(sequence) as i32;
        if behind > 0 {
            // Partly or all a repeat of what we have.
            if behind as usize >= data.len() {
                return;
            }
            data = &data[behind as usize..];
            sequence = self.receive_next;
        }
        let ahead = sequence.wrapping_sub(self.receive_next) as usize;
        let room = self.offered();
        if data.is_empty() || ahead >= room {
            return;
        }
        let data = &data[..data.len().min(room - ahead)];
        if ahead > 0 {
            if self.ahead_bytes + data.len() > AHEAD_LIMIT
                || self.ahead.iter().any(|(start, bytes)| *start == sequence && bytes.len() >= data.len())
            {
                return;
            }
            self.ahead.retain(|(start, _)| *start != sequence);
            self.ahead.push((sequence, data.to_vec()));
            self.latest_ahead = Some(sequence);
            self.count_ahead();
            return;
        }
        self.receive_next = self.receive_next.wrapping_add(data.len() as u32);
        self.pass_to_host(data);
        // What had come past the gap, now that it is filled.
        while let Some(index) = self.ahead.iter().position(|(start, _)| !after(*start, self.receive_next)) {
            let (start, bytes) = self.ahead.swap_remove(index);
            let skip = self.receive_next.wrapping_sub(start) as usize;
            if skip < bytes.len() {
                self.receive_next = self.receive_next.wrapping_add((bytes.len() - skip) as u32);
                self.pass_to_host(&bytes[skip..]);
            }
        }
        self.count_ahead();
    }

    /// Counts `ahead` again, in `ahead_bytes` and in `held` (all connections' data).
    fn count_ahead(&mut self) {
        let bytes: usize = self.ahead.iter().map(|(_, bytes)| bytes.len()).sum();
        if bytes > self.ahead_bytes {
            self.held.bytes.fetch_add(bytes - self.ahead_bytes, Ordering::Relaxed);
        } else {
            self.held.bytes.fetch_sub(self.ahead_bytes - bytes, Ordering::Relaxed);
        }
        self.ahead_bytes = bytes;
    }

    /// The guest's FIN, after its data up to `at`: the end of its stream once all before it is
    /// here (it may have come past a gap).
    fn guest_fin(&mut self, at: Option<u32>) {
        if let Some(at) = at.filter(|at| !after(self.receive_next, *at)) {
            self.guest_fin_at = Some(at);
        }
        if !self.guest_finished && self.guest_fin_at == Some(self.receive_next) {
            self.receive_next = self.receive_next.wrapping_add(1);
            self.guest_finished = true;
            self.ahead.clear();
            self.count_ahead();
            // The guest will send nothing more: let the host peer see the end of the stream. The
            // writer thread shuts the socket's sending side once it has written what is queued;
            // shutting it here would overtake that data (`printf 'GET ...' | nc` got no answer).
            self.to_host = None;
        }
    }

    /// Passes the guest's data on to the host socket's writer (it counts until written).
    fn pass_to_host(&self, bytes: &[u8]) {
        if let Some(to_host) = &self.to_host {
            // A writer that has stopped hands the piece back, and dropping it uncounts it.
            let _ = to_host.send(ToHost::new(bytes.to_vec(), &self.queued, &self.held));
        }
    }
}

/// The window open to a connection holding `queued` of the guest's data: what is left of
/// `GUEST_DATA_LIMIT` (past the total limit, of `GUARANTEED`), at most `WINDOW`.
fn open_window(queued: usize, over_total: bool) -> usize {
    let limit = if over_total { GUARANTEED } else { GUEST_DATA_LIMIT };
    limit.saturating_sub(queued).min(WINDOW as usize)
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.held.bytes.fetch_sub(self.outgoing.len() + self.ahead_bytes, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Pending {
    frames: VecDeque<Frame>,
}

/// The stack: every connection, and the frames waiting for the guest.
pub struct Stack {
    policy: Arc<RwLock<Policy>>,
    observer: Option<Observer>,
    waker: Mutex<Waker>,
    pending: Mutex<Pending>,
    connections: Mutex<HashMap<(u16, Ipv4Addr, u16), Connection>>,
    held: Arc<Held>,
    /// The connections' retransmission and window-probe timers, together.
    timer: Arc<Timer>,
    /// Addresses DNS handed out, and the name that asked for them: a connection to an address
    /// is allowed when the name it came from is.
    resolved: Mutex<HashMap<Ipv4Addr, Vec<String>>>,
    next_id: Mutex<u64>,
    /// Asks the app about hosts neither list names, when the policy says `ask`.
    asker: Option<Asker>,
    /// Takes the TLS connections to hosts that have secrets, to add them (intercept.rs).
    interceptor: Option<Arc<Interceptor>>,
    /// Echo requests on their way (a thread each).
    pings: AtomicUsize,
    /// DNS questions over UDP being answered (a thread each).
    dns_questions: AtomicUsize,
    /// The DNS servers (`host:53`) the app is being asked about.
    dns_asking: Mutex<HashSet<String>>,
    /// Where allowed traffic goes out: this computer, or the VPN.
    egress: Egress,
    /// How much of it, and how fast (limits.rs).
    limits: Option<Arc<NetLimits>>,
    /// `MAX_CONNECTIONS`, or what this process can have: found out by its files, and by its
    /// threads when they run out (`no_thread`).
    max_connections: AtomicUsize,
    /// That there are too many has been reported (once, until they are down to half).
    said_full: AtomicBool,
}

/// Connections of the guest's at once, open or opening (two or three threads and as many sockets
/// each, here): past this a SYN is dropped, as by a server whose backlog is full, and the guest
/// sends it again. Fewer when this process may not have that many files open.
const MAX_CONNECTIONS: usize = 1024;
const MIN_CONNECTIONS: usize = 16;
/// The files a connection takes (its socket and two copies, the interceptor's pair), and those
/// left to everything else (shared folders).
const FILES_PER_CONNECTION: usize = 5;
const FILES_FOR_OTHERS: usize = 256;

const MAX_PINGS: usize = 32;
/// As long as ping waits by default, so a slow host still answers.
const PING_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DNS_QUESTIONS: usize = 64;
/// How long the gateway's resolver waits for each of this computer's DNS servers.
const DNS_SERVER_WAIT: Duration = Duration::from_secs(2);
/// How long it waits in all, at least, before it says SERVFAIL (which a client takes for the
/// answer): systemd-resolved asks again 5 s after a lost packet, and then has the answer.
const DNS_FORWARD_WAIT: Duration = Duration::from_millis(6500);
/// How long a server the guest chose has to answer (dig waits 5 s before it asks again).
const DNS_REMOTE_WAIT: Duration = Duration::from_secs(5);
/// How much longer than this computer's resolver its DNS server may take for its answer to an
/// A or AAAA question to be the one the guest gets.
const DNS_SECOND_OPINION: Duration = Duration::from_millis(300);

/// What to do with a connection the guest opens.
enum Decision {
    Allow,
    Refuse(String),
    /// Ask the app about this "host:port" first.
    Ask(String),
}

impl Stack {
    pub fn new(
        policy: Arc<RwLock<Policy>>,
        observer: Option<Observer>,
        asker: Option<Asker>,
        interceptor: Option<Arc<Interceptor>>,
        egress: Egress,
        limits: Option<Arc<NetLimits>>,
    ) -> Arc<Stack> {
        let stack = Arc::new(Stack {
            policy,
            observer,
            waker: Mutex::new(Waker::default()),
            pending: Mutex::new(Pending::default()),
            connections: Mutex::new(HashMap::new()),
            held: Arc::new(Held::default()),
            timer: Arc::new(Timer::default()),
            resolved: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
            asker,
            interceptor,
            pings: AtomicUsize::new(0),
            dns_questions: AtomicUsize::new(0),
            dns_asking: Mutex::new(HashSet::new()),
            egress,
            limits,
            max_connections: AtomicUsize::new(match threads::open_files() {
                Some(files) => (files.saturating_sub(FILES_FOR_OTHERS) / FILES_PER_CONNECTION).clamp(MIN_CONNECTIONS, MAX_CONNECTIONS),
                None => MAX_CONNECTIONS,
            }),
            said_full: AtomicBool::new(false),
        });
        if let Some(limits) = &stack.limits {
            let weak = Arc::downgrade(&stack);
            limits.at_the_end(move || {
                if let Some(stack) = weak.upgrade() {
                    stack.end_all(USED_UP);
                }
            });
        }
        let (weak, timer) = (Arc::downgrade(&stack), stack.timer.clone());
        std::thread::Builder::new()
            .name("net-timers".into())
            .spawn(move || loop {
                timer.wait();
                let Some(stack) = weak.upgrade() else { return };
                stack.on_timers();
            })
            .expect("a thread for the network's timers");
        stack
    }

    /// Resets every connection.
    fn end_all(&self, reason: &str) {
        let mut closed = Vec::new();
        {
            let mut connections = self.connections.lock().unwrap();
            let mut frames = Vec::new();
            for key in connections.keys().copied().collect::<Vec<_>>() {
                let Some(connection) = connections.get_mut(&key) else { continue };
                let sequence = connection.send_next;
                frames.push(connection.segment(sequence, RST | ACK, &[]));
                closed.push((connection.id, connection.guest_target.to_string(), connection.port));
                self.forget(&mut connections, &key);
            }
            self.queue(frames);
        }
        self.wake();
        for (id, ip, port) in closed {
            self.report(Event::Connect { id, ip, port, phase: "closed", blocked: false, reason: Some(reason.into()) });
        }
    }

    /// Whether the guest has moved all the data it may.
    fn used_up(&self) -> bool {
        self.limits.as_ref().is_some_and(|limits| limits.used_up())
    }

    /// The device to give the machine.
    pub fn device(self: &Arc<Stack>) -> Box<dyn Device> {
        Box::new(NetDevice { stack: self.clone() })
    }

    /// The kernel command line that tells the guest its address.
    pub fn kernel_arguments() -> Vec<String> {
        vec![format!("collabo.ip={GUEST}"), format!("collabo.gw={GATEWAY}")]
    }

    fn report(&self, event: Event) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }

    fn send(&self, frame: Frame) {
        self.queue(vec![frame]);
        self.wake();
    }

    /// Frames for the guest, in this order. A connection's are queued while `connections` is
    /// still held, so they leave in the order they were made: with timestamps, one that left
    /// after a later one could be dropped by the guest's PAWS check (its timestamp older than
    /// the one it has seen).
    fn queue(&self, frames: Vec<Frame>) {
        if !frames.is_empty() {
            self.pending.lock().unwrap().frames.extend(frames.into_iter().filter(|frame| !lost(frame, loss().0)));
        }
    }

    fn wake(&self) {
        self.waker.lock().unwrap().wake();
    }

    /// May the guest reach this address (as `address`, really `target`) on `port`?
    /// `port` None: a ping, asked about as "host (ping)".
    fn decide(&self, address: Ipv4Addr, target: Ipv4Addr, port: Option<u16>) -> Decision {
        let policy = self.policy.read().unwrap();
        // The gateway is this computer: `allowHostLoopback` alone governs it. So is 0.0.0.0: a
        // connection to it arrives at this computer's localhost.
        if is_loopback_ip(IpAddr::V4(target)) {
            return match policy.allow_loopback {
                true => Decision::Allow,
                false => Decision::Refuse("the host's own services (192.0.2.1 = its localhost) are not allowed".into()),
            };
        }
        let names = self.resolved.lock().unwrap().get(&address).cloned().unwrap_or_default();
        let ip = address.to_string();
        // The private networks' rule, on the address: by any name it came from, or as itself.
        let by_address = policy.refuses_address(&ip, IpAddr::V4(address));
        if let Some(reason) = by_address.filter(|_| names.iter().all(|name| policy.refuses_address(name, IpAddr::V4(address)).is_some())) {
            return Decision::Refuse(reason);
        }
        if names.iter().any(|name| policy.refuses_host(name).is_none()) {
            return Decision::Allow;
        }
        let Some(reason) = policy.refuses_host(&ip) else { return Decision::Allow };
        // A name (or, without one, the address) that no list mentions: the app decides.
        if policy.ask && self.asker.is_some() {
            let unlisted = match names.is_empty() {
                true => policy.unlisted(&ip).then_some(ip.as_str()),
                false => names.iter().find(|name| policy.unlisted(name)).map(String::as_str),
            };
            if let Some(host) = unlisted {
                return Decision::Ask(match port {
                    Some(port) => format!("{host}:{port}"),
                    None => format!("{host} (ping)"),
                });
            }
        }
        Decision::Refuse(match names.first() {
            Some(name) => policy.refuses_host(name).unwrap_or(reason),
            None => format!("{address} was not resolved from an allowed name"),
        })
    }

    // ---- what arrives from the guest ----------------------------------------------------

    fn receive_frame(self: &Arc<Stack>, frame: &[u8]) {
        if frame.len() < 14 || lost(frame, loss().1) {
            return;
        }
        match u16::from_be_bytes([frame[12], frame[13]]) {
            ETHERTYPE_ARP => self.receive_arp(&frame[14..]),
            ETHERTYPE_IPV4 => self.receive_ipv4(&frame[14..]),
            _ => {}
        }
    }

    /// Answers "who has 192.0.2.1" so the guest can send us anything at all.
    fn receive_arp(&self, packet: &[u8]) {
        if packet.len() < 28 || u16::from_be_bytes([packet[6], packet[7]]) != 1 {
            return; // not an ARP request
        }
        let target = Ipv4Addr::new(packet[24], packet[25], packet[26], packet[27]);
        if target != GATEWAY {
            return;
        }
        let sender_mac = &packet[8..14];
        let sender_ip = &packet[14..18];
        let mut reply = Vec::with_capacity(28);
        reply.extend_from_slice(&[0, 1]); // ethernet
        reply.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        reply.extend_from_slice(&[6, 4, 0, 2]); // lengths, reply
        reply.extend_from_slice(&GATEWAY_MAC);
        reply.extend_from_slice(&GATEWAY.octets());
        reply.extend_from_slice(sender_mac);
        reply.extend_from_slice(sender_ip);
        self.send(ethernet(ETHERTYPE_ARP, &reply));
    }

    fn receive_ipv4(self: &Arc<Stack>, packet: &[u8]) {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return;
        }
        let header_length = (packet[0] & 0xf) as usize * 4;
        let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if packet.len() < header_length || total < header_length || packet.len() < total {
            return;
        }
        let protocol = packet[9];
        let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let payload = &packet[header_length..total];
        // A packet damaged on the guest's side (netem's corrupt, say) is dropped, as a host's
        // stack drops it: TCP sends it again. (The guest computes every checksum: the device
        // offers no checksum offload.)
        let intact = checksum(&[&packet[..header_length]]) == 0
            && match protocol {
                PROTO_TCP => transport_checksum(PROTO_TCP, source, destination, payload) == 0,
                PROTO_UDP => payload.len() < 8 || payload[6..8] == [0, 0] || transport_checksum(PROTO_UDP, source, destination, payload) == 0,
                PROTO_ICMP => checksum(&[payload]) == 0,
                _ => true,
            };
        if !intact {
            return;
        }
        match protocol {
            PROTO_ICMP => self.receive_icmp(destination, payload),
            PROTO_UDP => self.receive_udp(destination, payload),
            PROTO_TCP => self.receive_tcp(destination, payload),
            _ => {}
        }
    }

    /// An echo request. The gateway is this process and answers at once (how the guest checks
    /// its link); any other address gets a real echo from this computer, under the policy, and
    /// the guest sees that host's answer and round trip — or no answer, as a real ping would.
    fn receive_icmp(self: &Arc<Stack>, destination: Ipv4Addr, payload: &[u8]) {
        if payload.len() < 8 || payload[0] != 8 {
            return;
        }
        if destination == GATEWAY {
            return self.send(echo_reply(destination, payload));
        }
        // `ping -f` must not become a thread per packet.
        if self.pings.fetch_add(1, Ordering::Relaxed) >= MAX_PINGS {
            self.pings.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let (stack, request) = (self.clone(), payload.to_vec());
        let started = threads::spawn("ping", move || {
            stack.ping(destination, &request);
            stack.pings.fetch_sub(1, Ordering::Relaxed);
        });
        if started.is_err() {
            self.pings.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn ping(&self, destination: Ipv4Addr, request: &[u8]) {
        let ip = destination.to_string();
        let refused = match self.decide(destination, destination, None) {
            _ if self.used_up() => Some(USED_UP.into()),
            Decision::Allow => None,
            Decision::Refuse(reason) => Some(reason),
            Decision::Ask(what) => match self.asker.as_ref().is_some_and(|ask| ask("net", &what)) {
                true => None,
                false => Some(format!("blocked by the network policy: the app did not allow \"{what}\"")),
            },
        };
        if let Some(reason) = refused {
            return self.report(Event::Ping { ip, rtt: None, blocked: true, reason: Some(reason) });
        }
        // The guest's own data goes out; the reply it gets carries its own identifier and
        // sequence number back (this computer's socket uses others).
        match self.egress.ping(destination, &request[8..], PING_TIMEOUT) {
            Ok(Some(rtt)) => {
                if self.limits.as_ref().is_some_and(|limits| !limits.count(2 * request.len())) {
                    return;
                }
                self.send(echo_reply(destination, request));
                self.report(Event::Ping { ip, rtt: Some(rtt), blocked: false, reason: None });
            }
            Ok(None) => self.report(Event::Ping { ip, rtt: None, blocked: false, reason: Some("no reply".into()) }),
            Err(error) => self.report(Event::Ping { ip, rtt: None, blocked: false, reason: Some(format!("{error:#}")) }),
        }
    }

    // ---- DNS ----------------------------------------------------------------------------

    /// A datagram to some address's port 53: a DNS question, answered in a thread of its own
    /// (this computer's resolver, or a server, may take seconds; the guest's other traffic must
    /// not wait for it). Other UDP is not carried.
    fn receive_udp(self: &Arc<Stack>, destination: Ipv4Addr, payload: &[u8]) {
        if payload.len() < 8 {
            return;
        }
        let source_port = u16::from_be_bytes([payload[0], payload[1]]);
        let destination_port = u16::from_be_bytes([payload[2], payload[3]]);
        let length = u16::from_be_bytes([payload[4], payload[5]]) as usize;
        if destination_port != dns::PORT || length < 8 || payload.len() < length {
            return;
        }
        // A flood of questions must not become a flood of threads: past this many the guest's
        // resolver asks again, as it would of a busy server.
        if self.dns_questions.fetch_add(1, Ordering::Relaxed) >= MAX_DNS_QUESTIONS {
            self.dns_questions.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let (stack, query) = (self.clone(), payload[8..length].to_vec());
        let started = threads::spawn("dns-question", move || {
            if let Some(answer) = stack.answer_dns(&query, destination, false) {
                stack.send_udp(destination, destination_port, source_port, &answer);
            }
            stack.dns_questions.fetch_sub(1, Ordering::Relaxed);
        });
        if started.is_err() {
            self.dns_questions.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// A datagram to the guest from `source`'s `port`.
    fn send_udp(&self, source: Ipv4Addr, port: u16, guest_port: u16, payload: &[u8]) {
        let mut datagram = Vec::with_capacity(8 + payload.len());
        datagram.extend_from_slice(&port.to_be_bytes());
        datagram.extend_from_slice(&guest_port.to_be_bytes());
        datagram.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        datagram.extend_from_slice(&0u16.to_be_bytes());
        datagram.extend_from_slice(payload);
        let sum = transport_checksum(PROTO_UDP, source, GUEST, &datagram);
        datagram[6..8].copy_from_slice(&if sum == 0 { 0xffff } else { sum }.to_be_bytes());
        self.send(ipv4(PROTO_UDP, source, &datagram));
    }

    /// The answer to one DNS message the guest sent to `server`'s port 53 (over TCP when `tcp`),
    /// or None for none at all (as from a server that is not there).
    ///
    /// The gateway is the guest's resolver (its resolv.conf names it). Its A and AAAA answers
    /// are this computer's resolver's (`Egress::resolve`: getaddrinfo, with the hosts file and
    /// whatever else this computer consults; with a VPN, the tunnel's DNS servers): what this
    /// computer itself would connect to, and what the guest's connections by name are judged
    /// by. When this computer's DNS server, asked the same at the same time, gives the same
    /// addresses, its own answer goes instead (with its CNAMEs and TTLs, as dig shows them).
    /// Every other question (another type or class, DNSSEC's records (DO), no recursion (RD
    /// clear)) goes as it is to this computer's DNS servers (`Egress::dns_servers`, or the VPN's)
    /// and their answer comes back; an opcode other than QUERY is NOTIMP.
    ///
    /// Any other address is a server the guest chose. The policy judges it as a connection to
    /// its port 53 (refused: REFUSED; `ask` asks), and the question goes there as it is. The
    /// addresses in its answer are not this computer's resolver's, so the guest's connections
    /// to them are not judged by the name it asked about.
    ///
    /// Either way the policy reads the question's name first (a refused one is NXDOMAIN, and
    /// the question goes nowhere), then every address in the answer: one it refuses is taken
    /// out, and an A or AAAA answer left with none is NXDOMAIN.
    fn answer_dns(self: &Arc<Stack>, bytes: &[u8], server: Ipv4Addr, tcp: bool) -> Option<Vec<u8>> {
        let Some(limits) = &self.limits else { return self.answer_question(bytes, server, tcp) };
        if limits.used_up() {
            let query = dns::Message::parse(bytes).ok().filter(|query| !query.is_response())?;
            return Some(dns::reply(&query, dns::REFUSED, &[]));
        }
        let answer = self.answer_question(bytes, server, tcp);
        limits.count(bytes.len() + answer.as_ref().map_or(0, Vec::len)).then_some(answer)?
    }

    fn answer_question(self: &Arc<Stack>, bytes: &[u8], server: Ipv4Addr, tcp: bool) -> Option<Vec<u8>> {
        let query = dns::Message::parse(bytes).ok()?;
        if query.is_response() {
            return None;
        }
        // One question, as resolvers send; none goes only to a server the guest chose (a probe
        // such as nmap's, which then sees that server's answer or none, as from a real one).
        let question = query.one_question();
        if question.is_none() && (server == GATEWAY || query.question_count() > 1) {
            return Some(dns::reply(&query, dns::FORMERR, &[]));
        }
        let name = question.map(|question| question.name.clone()).unwrap_or_default();
        let fit = |answer: Vec<u8>| if tcp { answer } else { dns::fit_udp(&query, answer) };
        let report = |addresses: Vec<String>, blocked: bool, reason: Option<String>| {
            self.report(Event::Dns {
                host: name.clone(),
                addresses,
                blocked,
                reason,
                record: question.map_or_else(|| "NONE".into(), |question| dns::type_name(question.kind)),
                server: (server != GATEWAY).then(|| server.to_string()),
            })
        };

        let refused = question.and_then(|_| {
            let policy = self.policy.read().unwrap();
            // With `ask`, an unlisted name resolves: the question comes when the guest connects,
            // with the port, and the address alone lets nothing through.
            policy.refuses_host(&name).filter(|_| !(policy.ask && self.asker.is_some() && policy.unlisted(&name)))
        });
        if let Some(reason) = refused {
            report(Vec::new(), true, Some(reason));
            return Some(fit(dns::reply(&query, dns::NXDOMAIN, &[])));
        }

        if server != GATEWAY {
            match self.decide(server, server, Some(dns::PORT)) {
                Decision::Allow => {}
                Decision::Refuse(reason) => {
                    report(Vec::new(), true, Some(reason));
                    return Some(fit(dns::reply(&query, dns::REFUSED, &[])));
                }
                Decision::Ask(what) => {
                    let asker = self.asker.clone()?;
                    // The guest asks again while the app decides: those go unanswered.
                    if !self.dns_asking.lock().unwrap().insert(what.clone()) {
                        return None;
                    }
                    let allowed = asker("net", &what);
                    self.dns_asking.lock().unwrap().remove(&what);
                    if !allowed {
                        report(Vec::new(), true, Some(format!("blocked by the network policy: the app did not allow \"{what}\"")));
                        return Some(fit(dns::reply(&query, dns::REFUSED, &[])));
                    }
                }
            }
            let to = SocketAddr::new(IpAddr::V4(server), dns::remote_port());
            return match self.egress.dns_exchange(to, bytes, false, Instant::now() + DNS_REMOTE_WAIT) {
                Ok(answer) => {
                    let (answer, addresses, blocked, reason) = self.screen(&query, answer, false);
                    report(addresses, blocked, reason);
                    Some(fit(answer))
                }
                Err(error) => {
                    report(Vec::new(), false, Some(format!("{server}: {error}")));
                    None
                }
            };
        }

        let question = question.expect("the gateway's questions have one");
        if query.opcode() != 0 {
            return Some(fit(dns::reply(&query, dns::NOTIMP, &[])));
        }
        let dnssec = query.edns().is_some_and(|edns| edns.dnssec_ok);
        if matches!(question.kind, dns::A | dns::AAAA) && question.class == dns::IN && query.recursion_desired() && !dnssec {
            let (answer, failed) = self.answer_address(&query, bytes, tcp);
            let (answer, addresses, blocked, reason) = self.screen(&query, answer, true);
            report(addresses, blocked, reason.or(failed));
            return Some(fit(answer));
        }
        match self.forward(bytes, tcp, 2) {
            Ok(answer) => {
                let (answer, addresses, blocked, reason) = self.screen(&query, answer, true);
                report(addresses, blocked, reason);
                Some(fit(answer))
            }
            Err(error) => {
                report(Vec::new(), false, Some(error.to_string()));
                Some(fit(dns::reply(&query, dns::SERVFAIL, &[])))
            }
        }
    }

    /// The gateway's answer to an A or AAAA question (before the policy's look at its
    /// addresses), and why this computer's resolver found none, if it did not.
    fn answer_address(self: &Arc<Stack>, query: &dns::Message, bytes: &[u8], tcp: bool) -> (Vec<u8>, Option<String>) {
        let question = query.one_question().expect("one question");
        let kind = question.kind;
        // This computer's DNS server, asked at the same time.
        let theirs = {
            let (sender, receiver) = channel();
            let (stack, bytes) = (self.clone(), bytes.to_vec());
            // (without a thread the sender is gone, and there is no second opinion)
            let _ = threads::spawn("dns-server", move || {
                let _ = sender.send(stack.forward(&bytes, tcp, 1));
            });
            receiver
        };
        // The host's getaddrinfo looks up both kinds at once anyway: whether the name has any
        // address says whether it exists. Through a VPN, AAAA is asked for only when wanted.
        let found = self.egress.resolve(&question.name, kind == dns::AAAA || matches!(self.egress, Egress::Host));
        let theirs = theirs.recv_timeout(DNS_SECOND_OPINION).ok().and_then(Result::ok);
        let theirs_parsed = theirs.as_deref().and_then(|bytes| dns::Message::parse(bytes).ok()).filter(|message| !message.truncated());
        match found {
            Ok(addresses) => {
                let mut ours: Vec<IpAddr> = addresses.into_iter().filter(|ip| ip.is_ipv4() == (kind == dns::A)).collect();
                ours.dedup();
                if let Some(message) = theirs_parsed.filter(|message| message.rcode() == 0) {
                    let mut given: Vec<IpAddr> = message
                        .records
                        .iter()
                        .filter(|record| record.section == dns::Section::Answer && record.kind == kind)
                        .filter_map(|record| message.address(record))
                        .collect();
                    let (mut sorted_ours, mut sorted_given) = (ours.clone(), std::mem::take(&mut given));
                    sorted_ours.sort();
                    sorted_ours.dedup();
                    sorted_given.sort();
                    sorted_given.dedup();
                    if sorted_ours == sorted_given {
                        return (theirs.unwrap(), None);
                    }
                }
                let records: Vec<(u16, u32, Vec<u8>)> = ours
                    .iter()
                    .map(|ip| match ip {
                        IpAddr::V4(v4) => (dns::A, 60, v4.octets().to_vec()),
                        IpAddr::V6(v6) => (dns::AAAA, 60, v6.octets().to_vec()),
                    })
                    .collect();
                (dns::reply(query, 0, &records), None)
            }
            Err(error) => match theirs_parsed.filter(|message| message.rcode() == dns::NXDOMAIN) {
                Some(_) => (theirs.unwrap(), Some(error.to_string())),
                None => (dns::reply(query, dns::NXDOMAIN, &[]), Some(error.to_string())),
            },
        }
    }

    /// The gateway's question to this computer's DNS servers (or the VPN's), each in turn,
    /// `rounds` times round over UDP; the first that answers (one that fails, SERVFAIL or
    /// REFUSED, leaves it to the next, as a C library's resolver does). With more than one round
    /// the last try lasts until DNS_FORWARD_WAIT.
    fn forward(&self, bytes: &[u8], tcp: bool, rounds: usize) -> std::io::Result<Vec<u8>> {
        let servers = self.egress.dns_servers()?;
        if servers.is_empty() {
            return Err(std::io::Error::other("this computer has no DNS server"));
        }
        let mut failed = None;
        let mut last_error = None;
        let patient = (rounds > 1).then(|| Instant::now() + DNS_FORWARD_WAIT);
        let rounds = if tcp { 1 } else { rounds };
        for round in 1..=rounds {
            for (index, server) in servers.iter().enumerate() {
                let mut deadline = Instant::now() + DNS_SERVER_WAIT;
                if round == rounds && index + 1 == servers.len() && failed.is_none() {
                    deadline = patient.map_or(deadline, |patient| patient.max(deadline));
                }
                match self.egress.dns_exchange(*server, bytes, tcp, deadline) {
                    Ok(answer) if matches!(answer[3] & 0xf, dns::SERVFAIL | dns::REFUSED) => failed = Some(answer),
                    Ok(answer) => return Ok(answer),
                    Err(error) => last_error = Some(std::io::Error::new(error.kind(), format!("the DNS server {server}: {error}"))),
                }
            }
            if failed.is_some() {
                break;
            }
        }
        failed.ok_or_else(|| last_error.unwrap_or_else(|| std::io::Error::other("no answer")))
    }

    /// `answer` (to `query`) as the policy lets the guest have it: without the addresses it
    /// refuses (NXDOMAIN when an A or AAAA answer is left with none). A `trusted` answer (the
    /// gateway's) is what the guest's connections by name are judged by: its addresses are
    /// kept with the name. Returns the answer, its addresses, and whether (and why) the
    /// policy took them all.
    fn screen(&self, query: &dns::Message, answer: Vec<u8>, trusted: bool) -> (Vec<u8>, Vec<String>, bool, Option<String>) {
        let question = query.one_question();
        let Ok(message) = dns::Message::parse(&answer) else {
            // Cut off by its server: the guest asks again over TCP.
            if let Some(cut) = dns::cut_short(query, &answer) {
                return (cut, Vec::new(), false, None);
            }
            return (dns::reply(query, dns::SERVFAIL, &[]), Vec::new(), false, Some("an answer that does not read as DNS".into()));
        };
        let mut refused: Vec<usize> = Vec::new();
        let mut reason = None;
        let mut kept: Vec<(dns::Section, String, IpAddr)> = Vec::new();
        {
            let policy = self.policy.read().unwrap();
            for (index, record) in message.records.iter().enumerate() {
                let Some(ip) = message.address(record) else { continue };
                // An answer's addresses are the question's name's (through its CNAMEs); the
                // others, their own names'.
                let host = match (record.section, question) {
                    (dns::Section::Answer, Some(question)) => question.name.clone(),
                    _ => dns::name_text(&record.owner),
                };
                match policy.refuses_address(&host, ip) {
                    Some(why) => {
                        reason.get_or_insert(why);
                        refused.push(index);
                    }
                    None => kept.push((record.section, host, ip)),
                }
            }
        }
        let answered = |section: dns::Section| section == dns::Section::Answer;
        let all_taken = question.is_some_and(|question| matches!(question.kind, dns::A | dns::AAAA))
            && refused.iter().any(|index| answered(message.records[*index].section))
            && !kept.iter().any(|(section, ..)| answered(*section));
        if all_taken {
            let everything: Vec<usize> = (0..message.records.len()).filter(|index| message.records[*index].kind != dns::OPT).collect();
            return (dns::without(&message, &everything, dns::NXDOMAIN), Vec::new(), true, reason);
        }
        if trusted {
            let mut resolved = self.resolved.lock().unwrap();
            for (_, host, ip) in &kept {
                if let IpAddr::V4(v4) = ip {
                    let names = resolved.entry(*v4).or_default();
                    if !names.contains(host) {
                        names.push(host.clone());
                    }
                }
            }
        }
        let addresses = kept.iter().filter(|(section, ..)| answered(*section)).map(|(_, _, ip)| ip.to_string()).collect();
        let answer = match refused.is_empty() {
            true => answer,
            false => dns::without(&message, &refused, message.rcode()),
        };
        (answer, addresses, false, None)
    }

    /// The gateway's port 53 over TCP: the same resolver, for answers too long for UDP and the
    /// clients that ask over TCP. It is not this computer's port 53 (`allowHostLoopback` is
    /// not asked): each message the guest sends is answered by `answer_dns`, in order.
    fn open_dns(self: &Arc<Stack>, key: (u16, Ipv4Addr, u16), id: u64, sequence: u32, window: u32, options: &TcpOptions, guest_port: u16) {
        let (sender, receiver) = channel::<ToHost>();
        let reply = {
            let mut connections = self.connections.lock().unwrap();
            if let Some(connection) = connections.get_mut(&key) {
                let again = connection.repeated_syn();
                drop(connections);
                return again.into_iter().for_each(|frame| self.send(frame));
            }
            if self.full(connections.len(), id, GATEWAY, dns::PORT) {
                return;
            }
            let initial = rand_sequence();
            let mut connection = Connection::new(id, GATEWAY, guest_port, dns::PORT, initial, sequence.wrapping_add(1), window, &self.held, &self.timer);
            connection.negotiate(options);
            let reply = connection.syn_ack();
            connection.syn_ack_sent(Instant::now());
            connection.to_host = Some(sender);
            connection.established = true;
            connections.insert(key, connection);
            reply
        };
        self.send(reply);
        let stack = self.clone();
        let started = threads::spawn("dns-tcp", move || {
            let mut buffer: Vec<u8> = Vec::new();
            while let Ok(piece) = receiver.recv() {
                buffer.extend_from_slice(&piece.bytes);
                while buffer.len() >= 2 && buffer.len() >= 2 + u16::from_be_bytes([buffer[0], buffer[1]]) as usize {
                    let length = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                    let message: Vec<u8> = buffer.drain(..2 + length).skip(2).collect();
                    let Some(answer) = stack.answer_dns(&message, GATEWAY, true) else { continue };
                    {
                        let mut connections = stack.connections.lock().unwrap();
                        let Some(connection) = connections.get_mut(&key) else { return };
                        connection.hold(&(answer.len() as u16).to_be_bytes());
                        connection.hold(&answer);
                    }
                    stack.flush(Some(key), false);
                }
                // The questions it carried are answered: its room in the window is the guest's
                // again (while they were being answered, the guest could not pile up more).
                drop(piece);
                stack.taken_by_host(key);
            }
            // The guest has finished sending (or the connection is gone): so has the resolver.
            if let Some(connection) = stack.connections.lock().unwrap().get_mut(&key) {
                connection.host_closed = true;
            }
            stack.flush(Some(key), false);
        });
        if let Err(error) = started {
            self.fail(key, self.no_thread(&error));
        }
    }

    // ---- TCP ----------------------------------------------------------------------------

    fn receive_tcp(self: &Arc<Stack>, destination: Ipv4Addr, segment: &[u8]) {
        if segment.len() < 20 {
            return;
        }
        let source_port = u16::from_be_bytes([segment[0], segment[1]]);
        let destination_port = u16::from_be_bytes([segment[2], segment[3]]);
        let sequence = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
        let acknowledged = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
        let offset = (segment[12] >> 4) as usize * 4;
        let flags = segment[13];
        let window = u16::from_be_bytes([segment[14], segment[15]]) as u32;
        if segment.len() < offset || offset < 20 {
            return;
        }
        let data = &segment[offset..];
        let options = tcp_options(&segment[20..offset]);
        let key = (source_port, destination, destination_port);

        if flags & SYN != 0 && flags & ACK == 0 {
            self.open(key, sequence, window, &options, destination, destination_port, source_port);
            return;
        }

        let mut connections = self.connections.lock().unwrap();
        let Some(connection) = connections.get_mut(&key) else {
            // Nothing here. The gateway is this computer: tell the guest so it fails at once
            // instead of waiting. Whether any other address has a host at all is not known here,
            // so a segment that opens nothing (a port scanner's ACK, FIN or null probe) goes
            // unanswered, as behind a firewall, instead of with a reset that says a host is up
            // (`nmap -sn` found every address up). The guest's own connections never get here:
            // the stack forgets one only after it has told the guest (a reset, or both FINs).
            if flags & RST == 0 && destination == GATEWAY {
                let reply = tcp_segment(destination, source_port, destination_port, acknowledged, 0, RST, 0, &[]);
                drop(connections);
                self.send(reply);
            }
            return;
        };

        if flags & RST != 0 {
            let id = connection.id;
            let (ip, port) = (connection.guest_target.to_string(), connection.port);
            self.forget(&mut connections, &key);
            drop(connections);
            self.report(Event::Connect { id, ip, port, phase: "closed", blocked: false, reason: None });
            return;
        }

        let again = match flags & ACK != 0 && connection.acknowledged(sequence, acknowledged, window, !data.is_empty(), Instant::now()) {
            true => connection.retransmission(),
            false => None,
        };

        // Data that continues where the last left off goes on (with what had come past the gap it
        // fills), data past a gap is kept; of either only what the window holds. Anything not
        // the next is acknowledged at once (the guest counts the duplicates and sends the gap
        // again). A segment that is not the next one and carries nothing is a zero-window probe
        // or a keepalive (the byte before the next): answered with an acknowledgment and the
        // window, as Linux does, or the guest would take the connection for dead.
        connection.heard(sequence, &options);
        let in_order = sequence == connection.receive_next;
        connection.receive(sequence, data);
        connection.guest_fin((flags & FIN != 0).then(|| sequence.wrapping_add(data.len() as u32)));
        let acknowledge = !data.is_empty() || flags & FIN != 0 || !in_order;
        if let Some(frame) = again {
            self.queue(vec![frame]);
        }
        drop(connections);
        self.flush(Some(key), acknowledge);
    }

    /// A SYN: check the policy, then connect on the host in a thread of its own.
    #[allow(clippy::too_many_arguments)]
    fn open(self: &Arc<Stack>, key: (u16, Ipv4Addr, u16), sequence: u32, window: u32, options: &TcpOptions, destination: Ipv4Addr, port: u16, guest_port: u16) {
        let id = {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            *next
        };
        // The gateway's port 53 is the guest's resolver; the rest of the gateway is this
        // computer, so that is where the connection really goes.
        if destination == GATEWAY && port == dns::PORT {
            return self.open_dns(key, id, sequence, window, options, guest_port);
        }
        if self.used_up() {
            return self.refuse(id, destination, port, guest_port, sequence, USED_UP.into());
        }
        let target = if destination == GATEWAY { Ipv4Addr::LOCALHOST } else { destination };
        let asking = match self.decide(destination, target, Some(port)) {
            Decision::Allow => None,
            Decision::Refuse(reason) => return self.refuse(id, destination, port, guest_port, sequence, reason),
            Decision::Ask(what) => Some(what),
        };

        let initial = rand_sequence();
        {
            let mut connections = self.connections.lock().unwrap();
            if let Some(connection) = connections.get_mut(&key) {
                let again = connection.repeated_syn();
                drop(connections);
                return again.into_iter().for_each(|frame| self.send(frame));
            }
            if self.full(connections.len(), id, destination, port) {
                return;
            }
            let mut connection = Connection::new(id, destination, guest_port, port, initial, sequence.wrapping_add(1), window, &self.held, &self.timer);
            connection.negotiate(options);
            connections.insert(key, connection);
        }
        let address = SocketAddr::new(IpAddr::V4(target), port);
        let Some(what) = asking else {
            self.report(Event::Connect { id, ip: destination.to_string(), port, phase: "open", blocked: false, reason: None });
            return self.connect(key, address, None);
        };
        // The user may take a while; the guest keeps resending its SYN, which the connection
        // entry above absorbs, until the answer.
        let (stack, asker) = (self.clone(), self.asker.clone().expect("Decision::Ask needs an asker"));
        let started = threads::spawn("ask", move || match asker("net", &what) {
            true => {
                stack.report(Event::Connect { id, ip: destination.to_string(), port, phase: "open", blocked: false, reason: None });
                stack.connect(key, address, Some(what));
            }
            false => {
                stack.forget(&mut stack.connections.lock().unwrap(), &key);
                let reason = format!("blocked by the network policy: the app did not allow \"{what}\"");
                stack.refuse(id, destination, port, guest_port, sequence, reason);
            }
        });
        if let Err(error) = started {
            self.fail(key, self.no_thread(&error));
        }
    }

    /// Whether there are already as many connections as there may be (`MAX_CONNECTIONS`): a new
    /// one's SYN is then dropped, which the guest sends again.
    fn full(&self, connections: usize, id: u64, destination: Ipv4Addr, port: u16) -> bool {
        let most = self.max_connections.load(Ordering::Relaxed);
        if connections < most {
            if connections <= most / 2 {
                self.said_full.store(false, Ordering::Relaxed);
            }
            return false;
        }
        if !self.said_full.swap(true, Ordering::Relaxed) {
            let reason = format!("{connections} connections are open, as many as there may be: new ones wait until some end");
            self.report(Event::Connect { id, ip: destination.to_string(), port, phase: "failed", blocked: false, reason: Some(reason) });
        }
        true
    }

    /// Why a connection could not be: this computer lets the process have no more threads. The
    /// guest's processes need theirs too (one each), and the app's requests, so from now on there
    /// are at most half as many connections as it came to.
    fn no_thread(&self, error: &std::io::Error) -> String {
        let half = self.connections.lock().unwrap().len() / 2;
        self.max_connections.fetch_min(half.max(MIN_CONNECTIONS), Ordering::Relaxed);
        format!("no thread for it on this computer: {error}")
    }

    /// Gives up connection `key`: the guest sees it reset, the app sees why.
    fn fail(&self, key: (u16, Ipv4Addr, u16), reason: String) {
        let (id, ip, port) = {
            let mut connections = self.connections.lock().unwrap();
            let Some(connection) = connections.get_mut(&key) else { return };
            let about = (connection.id, connection.guest_target.to_string(), connection.port);
            let reply = tcp_segment(
                connection.guest_target,
                connection.guest_port,
                connection.port,
                connection.send_next,
                connection.receive_next,
                RST | ACK,
                0,
                &[],
            );
            self.forget(&mut connections, &key);
            self.queue(vec![reply]);
            about
        };
        self.wake();
        self.report(Event::Connect { id, ip, port, phase: "failed", blocked: false, reason: Some(reason) });
    }

    /// Turns a connection away: the guest sees it reset, the app sees why.
    fn refuse(&self, id: u64, destination: Ipv4Addr, port: u16, guest_port: u16, sequence: u32, reason: String) {
        self.report(Event::Connect {
            id,
            ip: destination.to_string(),
            port,
            phase: "failed",
            blocked: true,
            reason: Some(reason),
        });
        self.send(tcp_segment(destination, guest_port, port, 0, sequence.wrapping_add(1), RST | ACK, 0, &[]));
    }

    /// The interceptor, when this connection goes to a host the app has secrets for.
    fn interceptor_for(&self, address: SocketAddr, guest_target: Ipv4Addr) -> Option<Arc<Interceptor>> {
        let interceptor = self.interceptor.as_ref()?;
        let names = match is_loopback_ip(address.ip()) {
            true => vec!["localhost".to_string()],
            false => self.resolved.lock().unwrap().get(&guest_target).cloned().unwrap_or_default(),
        };
        let policy = self.policy.read().unwrap();
        names.iter().any(|name| policy.has_secret_for(name)).then(|| interceptor.clone())
    }

    /// Connects on the host; the guest waits for the SYN-ACK this produces. `approved`: the
    /// "host:port" the app was asked about for it and allowed.
    fn connect(self: &Arc<Stack>, key: (u16, Ipv4Addr, u16), address: SocketAddr, approved: Option<String>) {
        let owner = self.clone();
        let guest_target = key.1;
        let started = threads::spawn("connect", move || {
            let socket = match owner.interceptor_for(address, guest_target) {
                Some(interceptor) => interceptor.attach(address, approved).map(Stream::Host),
                None => owner.egress.connect(address, Duration::from_secs(10)),
            };
            let mut connections = owner.connections.lock().unwrap();
            let Some(connection) = connections.get_mut(&key) else { return };
            match socket {
                Ok(socket) => {
                    let _ = socket.set_nodelay(true);
                    connection.socket = socket.try_clone().ok();
                    connection.established = true;
                    let (sender, receiver) = channel::<ToHost>();
                    connection.to_host = Some(sender);
                    let reply = connection.syn_ack();
                    connection.syn_ack_sent(Instant::now());
                    drop(connections);
                    owner.send(reply);

                    // One thread writes what the guest sends, another reads what comes back.
                    let writer = socket.try_clone();
                    let stack = owner.clone();
                    let started = threads::spawn("to-host", move || {
                        let Ok(mut socket) = writer else { return };
                        let chunk = stack.limits.as_ref().map_or(WRITE_CHUNK, |limits| limits.pieces().1.min(WRITE_CHUNK));
                        // The guest's segments are small: what has piled up goes in one write.
                        let mut joined = Vec::with_capacity(WRITE_CHUNK);
                        while let Ok(first) = receiver.recv() {
                            let mut pieces = vec![first];
                            let mut length = pieces[0].bytes.len();
                            while length < chunk {
                                let Ok(piece) = receiver.try_recv() else { break };
                                length += piece.bytes.len();
                                pieces.push(piece);
                            }
                            if stack.limits.as_ref().is_some_and(|limits| !limits.uploading(length)) {
                                break;
                            }
                            let written = match pieces.len() {
                                1 => socket.write_all(&pieces[0].bytes),
                                _ => {
                                    joined.clear();
                                    pieces.iter().for_each(|piece| joined.extend_from_slice(&piece.bytes));
                                    socket.write_all(&joined)
                                }
                            };
                            if written.is_err() {
                                break;
                            }
                            drop(pieces);
                            stack.taken_by_host(key);
                        }
                        let _ = socket.shutdown(Shutdown::Write);
                    });
                    if let Err(error) = started.and_then(|()| owner.read_from_host(key, socket)) {
                        owner.fail(key, owner.no_thread(&error));
                    }
                }
                Err(error) => {
                    drop(connections);
                    owner.fail(key, error.to_string());
                }
            }
        });
        if let Err(error) = started {
            self.fail(key, self.no_thread(&error));
        }
    }

    /// Reads the host socket until it ends, handing what it gets to the guest. It reads only
    /// while the connection has room for it: otherwise the data stays in the host's socket,
    /// whose window then holds the peer back.
    fn read_from_host(self: &Arc<Stack>, key: (u16, Ipv4Addr, u16), mut socket: Stream) -> std::io::Result<()> {
        let stack = self.clone();
        threads::spawn("from-host", move || {
            let chunk = stack.limits.as_ref().map_or(READ_CHUNK, |limits| limits.pieces().0.min(READ_CHUNK));
            while let Some(room) = stack.wait_for_room(key) {
                // A buffer per read: a reader waiting for room (there may be hundreds) keeps none.
                let mut buffer = vec![0u8; room.min(chunk)];
                match socket.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        // Too fast: what came waits here, and what comes after it in the socket.
                        if stack.limits.as_ref().is_some_and(|limits| !limits.downloaded(read)) {
                            break;
                        }
                        let mut connections = stack.connections.lock().unwrap();
                        let Some(connection) = connections.get_mut(&key) else { break };
                        connection.hold(&buffer[..read]);
                        drop(connections);
                        stack.flush(Some(key), false);
                    }
                }
            }
            {
                let mut connections = stack.connections.lock().unwrap();
                if let Some(connection) = connections.get_mut(&key) {
                    connection.host_closed = true;
                }
            }
            stack.flush(Some(key), false);
        })
    }

    /// Waits until connection `key` may take more of its host socket's data, and says how much;
    /// None when the connection is gone. Past `HOST_DATA_LIMIT` it waits for the guest to take
    /// half of that; past `TOTAL_LIMIT` (all connections) for the total to fall, unless the
    /// connection holds less than `GUARANTEED`.
    fn wait_for_room(&self, key: (u16, Ipv4Addr, u16)) -> Option<usize> {
        let mut connections = self.connections.lock().unwrap();
        let mut counted = false; // in `held.waiting`
        let room = loop {
            let Some(connection) = connections.get_mut(&key) else { break None };
            let holds = connection.outgoing.len();
            let over_total = self.held.bytes.load(Ordering::Relaxed) >= TOTAL_LIMIT;
            let limit = if over_total { GUARANTEED } else { HOST_DATA_LIMIT };
            if holds < limit {
                connection.reader_waiting = false;
                break Some(limit - holds);
            }
            let for_total = over_total && holds < HOST_DATA_LIMIT;
            connection.reader_waiting = true;
            if for_total != counted {
                match for_total {
                    true => self.held.waiting.fetch_add(1, Ordering::Relaxed),
                    false => self.held.waiting.fetch_sub(1, Ordering::Relaxed),
                };
                counted = for_total;
            }
            // Woken by flush, forget or wake_for_total; looking again now and then all the same.
            let room = connection.room.clone();
            connections = room.wait_timeout(connections, ROOM_RECHECK).unwrap().0;
        };
        if counted {
            self.held.waiting.fetch_sub(1, Ordering::Relaxed);
        }
        room
    }

    /// Wakes the readers waiting for room in the total when there is some. The caller holds
    /// `connections`, so a reader has either not looked yet or is waiting.
    fn wake_for_total(&self, connections: &HashMap<(u16, Ipv4Addr, u16), Connection>) {
        if self.held.waiting.load(Ordering::Relaxed) == 0 || self.held.bytes.load(Ordering::Relaxed) >= TOTAL_LIMIT {
            return;
        }
        for connection in connections.values().filter(|connection| connection.reader_waiting) {
            connection.room.notify_one();
        }
    }

    /// The host socket (or the gateway's resolver) has taken some of the guest's data on
    /// connection `key`. When the window the guest was last offered is under half and half is
    /// open again, it is told at once: it may be waiting for room, and would otherwise only probe
    /// on its persist timer.
    fn taken_by_host(&self, key: (u16, Ipv4Addr, u16)) {
        let update = {
            let connections = self.connections.lock().unwrap();
            self.wake_for_total(&connections);
            connections.get(&key).is_some_and(|connection| {
                let half = WINDOW as usize / 2;
                let over_total = self.held.bytes.load(Ordering::Relaxed) >= TOTAL_LIMIT;
                connection.offered() < half && open_window(connection.queued.load(Ordering::Relaxed), over_total) >= half
            })
        };
        if update {
            self.flush(Some(key), true);
        }
    }

    /// Takes a connection out (closing its socket), waking its reader if it waits for room (it
    /// then ends) and, with what it held given back, those waiting for room in the total.
    fn forget(&self, connections: &mut HashMap<(u16, Ipv4Addr, u16), Connection>, key: &(u16, Ipv4Addr, u16)) {
        let Some(mut connection) = connections.remove(key) else { return };
        close_socket(&mut connection);
        if connection.reader_waiting {
            connection.room.notify_one();
        }
        drop(connection);
        self.wake_for_total(connections);
    }

    /// Sends what it can of every connection's data, then a FIN when the host is done.
    fn flush(&self, only: Option<(u16, Ipv4Addr, u16)>, acknowledge: bool) {
        let mut frames: Vec<Frame> = Vec::new();
        let mut finished: Vec<((u16, Ipv4Addr, u16), u64, String, u16)> = Vec::new();
        let now = Instant::now();
        let queued;
        {
            let mut connections = self.connections.lock().unwrap();
            let keys: Vec<_> = match only {
                Some(key) => vec![key],
                None => connections.keys().copied().collect(),
            };
            for key in keys {
                let Some(connection) = connections.get_mut(&key) else { continue };
                if !connection.established {
                    continue;
                }
                let before = frames.len();
                while connection.sendable() > 0 {
                    let take = connection.sendable().min(MAX_SEGMENT);
                    let sequence = connection.send_next;
                    let data = connection.data_at(sequence, take);
                    frames.push(connection.segment(sequence, ACK | PSH, &data));
                    connection.sent(sequence.wrapping_add(take as u32), now);
                }
                // The reader waits for room: half of it is free again (a socket's writer is
                // woken the same way, so it does not wake for every segment).
                if connection.reader_waiting && connection.outgoing.len() <= HOST_DATA_LIMIT / 2 {
                    connection.room.notify_one();
                }
                // Our FIN follows the last of the data (again, when that went again).
                if connection.host_closed && !connection.syn_unacked() && connection.send_next == connection.data_end() {
                    let sequence = connection.send_next;
                    frames.push(connection.segment(sequence, ACK | FIN, &[]));
                    connection.sent(sequence.wrapping_add(1), now);
                    connection.fin_sent = true;
                } else if acknowledge && frames.len() == before {
                    // Nothing to carry: acknowledge what the guest sent.
                    let sequence = connection.send_next;
                    frames.push(connection.segment(sequence, ACK, &[]));
                }
                // A window too small for what waits, and nothing in flight to bring news of it
                // opening: the persist timer probes it.
                if !connection.outstanding() && connection.unsent() > 0 && connection.sendable() == 0 && connection.deadline.is_none() {
                    connection.probes = 0;
                    connection.set_deadline(now + connection.rto);
                }
                if connection.fin_sent && connection.guest_finished && !connection.outstanding() {
                    finished.push((key, connection.id, connection.guest_target.to_string(), connection.port));
                }
            }
            queued = !frames.is_empty();
            for (key, ..) in &finished {
                self.forget(&mut connections, key);
            }
            self.wake_for_total(&connections);
            self.queue(std::mem::take(&mut frames));
        }
        if queued {
            self.wake();
        }
        for (_, id, ip, port) in finished {
            self.report(Event::Connect { id, ip, port, phase: "closed", blocked: false, reason: None });
        }
    }

    /// The connections whose timer has gone off: what the guest has not acknowledged goes again
    /// (from its first byte, as the congestion window allows: one segment at first), a closed
    /// window is probed (with the byte before the next, which the guest answers with its window),
    /// and a connection that timed out `MAX_RETRIES` times in a row is given up: reset, as Linux
    /// resets one whose peer is gone.
    fn on_timers(self: &Arc<Stack>) {
        let now = Instant::now();
        let (mut frames, mut resend, mut closed) = (Vec::new(), Vec::new(), Vec::new());
        {
            let mut connections = self.connections.lock().unwrap();
            let mut given_up = Vec::new();
            let mut next: Option<Instant> = None;
            for (key, connection) in connections.iter_mut() {
                match connection.deadline {
                    Some(at) if at <= now => connection.deadline = None,
                    Some(at) => {
                        next = Some(next.map_or(at, |next| next.min(at)));
                        continue;
                    }
                    None => continue,
                }
                if !connection.established {
                    continue;
                }
                if connection.outstanding() {
                    if connection.retries >= MAX_RETRIES {
                        given_up.push(*key);
                        continue;
                    }
                    connection.timed_out();
                    match connection.syn_unacked() {
                        true => frames.push(connection.syn_ack()),
                        false => resend.push(*key),
                    }
                    connection.deadline = Some(now + connection.rto);
                } else if connection.sendable() > 0 {
                    resend.push(*key); // what the windows let go, should it be waiting
                } else if connection.unsent() > 0 {
                    let probe = connection.send_next.wrapping_sub(1);
                    frames.push(connection.segment(probe, ACK, &[]));
                    connection.probes = (connection.probes + 1).min(16);
                    connection.deadline = Some(now + (connection.rto * (1 << connection.probes)).min(RTO_MAX));
                }
                if let Some(at) = connection.deadline {
                    next = Some(next.map_or(at, |next| next.min(at)));
                }
            }
            for key in given_up {
                let Some(connection) = connections.get_mut(&key) else { continue };
                let sequence = connection.send_next;
                frames.push(connection.segment(sequence, RST | ACK, &[]));
                closed.push((connection.id, connection.guest_target.to_string(), connection.port));
                self.forget(&mut connections, &key);
            }
            if let Some(at) = next {
                self.timer.arm(at);
            }
            if !frames.is_empty() {
                self.queue(std::mem::take(&mut frames));
                self.wake();
            }
        }
        for key in resend {
            self.flush(Some(key), false);
        }
        for (id, ip, port) in closed {
            let reason = Some(format!("the guest acknowledged nothing through {MAX_RETRIES} retransmissions"));
            self.report(Event::Connect { id, ip, port, phase: "closed", blocked: false, reason });
        }
    }
}

fn close_socket(connection: &mut Connection) {
    connection.to_host = None;
    if let Some(socket) = connection.socket.take() {
        let _ = socket.shutdown(Shutdown::Both);
    }
}

/// The echo reply to an echo request, from `source`.
fn echo_reply(source: Ipv4Addr, request: &[u8]) -> Frame {
    let mut reply = request.to_vec();
    reply[0] = 0;
    reply[2..4].copy_from_slice(&[0, 0]);
    let sum = checksum(&[&reply]);
    reply[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv4(PROTO_ICMP, source, &reply)
}

/// A TCP segment from `source` (the address the guest is talking to) back to the guest.
#[allow(clippy::too_many_arguments)]
fn tcp_segment(
    source: Ipv4Addr,
    guest_port: u16,
    port: u16,
    sequence: u32,
    acknowledged: u32,
    flags: u8,
    window: u32,
    data: &[u8],
) -> Frame {
    tcp_segment_with(source, guest_port, port, sequence, acknowledged, flags, window, &[], data)
}

/// The same with `options` (a multiple of 4 bytes, at most 40).
#[allow(clippy::too_many_arguments)]
fn tcp_segment_with(
    source: Ipv4Addr,
    guest_port: u16,
    port: u16,
    sequence: u32,
    acknowledged: u32,
    flags: u8,
    window: u32,
    options: &[u8],
    data: &[u8],
) -> Frame {
    debug_assert!(options.len() % 4 == 0 && options.len() <= 40);
    let mut segment = Vec::with_capacity(20 + options.len() + data.len());
    segment.extend_from_slice(&port.to_be_bytes());
    segment.extend_from_slice(&guest_port.to_be_bytes());
    segment.extend_from_slice(&sequence.to_be_bytes());
    segment.extend_from_slice(&acknowledged.to_be_bytes());
    segment.push((((20 + options.len()) / 4) << 4) as u8); // header length in words
    segment.push(flags);
    segment.extend_from_slice(&(window.min(0xffff) as u16).to_be_bytes());
    segment.extend_from_slice(&0u16.to_be_bytes()); // checksum
    segment.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    segment.extend_from_slice(options);
    segment.extend_from_slice(data);
    let sum = transport_checksum(PROTO_TCP, source, GUEST, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4(PROTO_TCP, source, &segment)
}

fn rand_sequence() -> u32 {
    use rand::Rng;
    rand::rng().random()
}

/// The virtio device: queue 0 carries frames to the guest, queue 1 the ones it sends.
struct NetDevice {
    stack: Arc<Stack>,
}

impl Device for NetDevice {
    fn device_id(&self) -> u32 {
        1
    }

    fn features(&self) -> u64 {
        FEATURE_MAC
    }

    fn config(&self) -> Vec<u8> {
        GUEST_MAC.to_vec()
    }

    fn attach_waker(&mut self, waker: Waker) {
        *self.stack.waker.lock().unwrap() = waker;
    }

    fn notify(&mut self, queue_index: u16, queue: &mut Queue, memory: &SharedMemory) -> Result<Vec<u32>> {
        if queue_index != 1 {
            return Ok(Vec::new());
        }
        let mut irqs = Vec::new();
        while let Some(chain) = queue.pop()? {
            let mut frame = Vec::new();
            for buffer in &chain.buffers {
                if buffer.writable {
                    continue;
                }
                if let Some(bytes) = crate::machine::guest_bytes(memory, buffer.address as u32, buffer.length) {
                    frame.extend_from_slice(&bytes);
                }
            }
            if frame.len() > NET_HEADER {
                self.stack.receive_frame(&frame[NET_HEADER..]);
            }
            irqs.push(queue.release(chain, 0)?);
        }
        Ok(irqs)
    }

    fn poll(&mut self, queues: &mut [Option<Queue>], memory: &SharedMemory) -> Result<Vec<u32>> {
        let Some(Some(queue)) = queues.first_mut() else { return Ok(Vec::new()) };
        let mut irqs = Vec::new();
        loop {
            let frame = {
                let mut pending = self.stack.pending.lock().unwrap();
                match pending.frames.pop_front() {
                    Some(frame) => frame,
                    None => break,
                }
            };
            let Some(chain) = queue.pop()? else {
                self.stack.pending.lock().unwrap().frames.push_front(frame);
                break;
            };
            // virtio_net_hdr_v1, all zero but for the one buffer this frame uses.
            let mut packet = vec![0u8; NET_HEADER];
            packet[10] = 1;
            packet.extend_from_slice(&frame);
            let mut written = 0usize;
            for buffer in &chain.buffers {
                if !buffer.writable || written >= packet.len() {
                    continue;
                }
                let take = (buffer.length as usize).min(packet.len() - written);
                written += write_bytes(memory, buffer.address, &packet[written..written + take]);
            }
            irqs.push(queue.release(chain, written as u32)?);
        }
        Ok(irqs)
    }

    fn reset(&mut self) {
        self.stack.pending.lock().unwrap().frames.clear();
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    /// The checksum two bytes at a time, as RFC 1071 states it.
    fn reference_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn checksum_matches_rfc_1071_however_split() {
        for length in [0usize, 1, 2, 3, 5, 20, 21, 1399, 1400, 65535] {
            let bytes: Vec<u8> = (0..length).map(|_| rand::random()).collect();
            let want = reference_checksum(&bytes);
            assert_eq!(checksum(&[&bytes]), want, "length {length}");
            for cut in [0, 1, 3, length / 2, length.saturating_sub(1)] {
                let cut = cut.min(length);
                let (a, b) = bytes.split_at(cut);
                assert_eq!(checksum(&[a, b]), want, "length {length} cut {cut}");
            }
        }
        // A segment with its checksum in place sums to zero: what an intact one looks like.
        let segment = tcp_segment(GATEWAY, 40000, 80, 1, 2, ACK | PSH, 100, b"hello, odd length");
        let ip = &segment[14..];
        assert_eq!(checksum(&[&ip[..20]]), 0);
        assert_eq!(transport_checksum(PROTO_TCP, GATEWAY, GUEST, &ip[20..]), 0);
        let mut damaged = ip[20..].to_vec();
        damaged[25] ^= 0x10;
        assert_ne!(transport_checksum(PROTO_TCP, GATEWAY, GUEST, &damaged), 0);
    }

    const GUEST_ISN: u32 = 0xffff_f000; // wraps soon: sequence arithmetic must
    const OUR_ISN: u32 = 0xffff_ff00;

    fn connection() -> (Connection, Receiver<ToHost>) {
        let (held, timer) = (Arc::new(Held::default()), Arc::new(Timer::default()));
        let mut connection = Connection::new(1, GATEWAY, 40000, 80, OUR_ISN, GUEST_ISN.wrapping_add(1), WINDOW, &held, &timer);
        let (sender, receiver) = channel();
        connection.to_host = Some(sender);
        connection.established = true;
        connection.syn_ack();
        connection.syn_ack_sent(Instant::now());
        (connection, receiver)
    }

    fn received(receiver: &Receiver<ToHost>) -> Vec<u8> {
        receiver.try_iter().flat_map(|piece| piece.bytes.clone()).collect()
    }

    #[test]
    fn data_past_a_gap_is_kept_until_the_gap_is_filled() {
        let (mut c, to_host) = connection();
        let start = c.receive_next;
        let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
        c.receive(start.wrapping_add(1000), &data[1000..2000]); // past a gap
        c.receive(start.wrapping_add(3000), &data[3000..4000]); // past another
        c.receive(start.wrapping_add(1500), &data[1500..2500]); // overlapping what is kept
        assert!(received(&to_host).is_empty());
        assert_eq!(c.receive_next, start);
        assert_eq!(c.held.bytes.load(Ordering::Relaxed), c.ahead_bytes);
        c.receive(start, &data[..1000]); // the first gap filled
        assert_eq!(c.receive_next, start.wrapping_add(2500));
        c.receive(start.wrapping_add(2000), &data[2000..3000]); // partly a repeat, fills the second
        assert_eq!(c.receive_next, start.wrapping_add(4000));
        assert_eq!(received(&to_host), data);
        assert!(c.ahead.is_empty());
        assert_eq!(c.ahead_bytes, 0);
        // A repeat of it all changes nothing.
        c.receive(start, &data);
        assert!(received(&to_host).is_empty());
    }

    #[test]
    fn only_what_the_window_offered_is_taken() {
        let (mut c, to_host) = connection();
        let start = c.receive_next;
        let edge = c.offered();
        c.receive(start.wrapping_add(edge as u32 - 10), &[7u8; 100]); // past a gap, partly past the edge
        assert_eq!(c.ahead_bytes, 10);
        c.receive(start.wrapping_add(edge as u32), &[8u8; 10]); // all past the edge
        assert_eq!(c.ahead_bytes, 10);
        c.receive(start, &vec![1u8; edge - 10]);
        assert_eq!(received(&to_host).len(), edge);
    }

    #[test]
    fn a_fin_past_a_gap_ends_the_stream_once_the_gap_is_filled() {
        let (mut c, to_host) = connection();
        let start = c.receive_next;
        c.receive(start.wrapping_add(5), b"world");
        c.guest_fin(Some(start.wrapping_add(10)));
        assert!(!c.guest_finished);
        c.receive(start, b"hello");
        c.guest_fin(None);
        assert!(c.guest_finished);
        assert_eq!(c.receive_next, start.wrapping_add(11));
        assert_eq!(received(&to_host), b"helloworld");
        assert!(c.to_host.is_none());
        c.guest_fin(Some(start.wrapping_add(10))); // its FIN again
        assert_eq!(c.receive_next, start.wrapping_add(11));
    }

    /// Sends what the windows allow, as flush does; the sequence numbers sent.
    fn send_all(c: &mut Connection) -> Vec<u32> {
        let mut sent = Vec::new();
        while c.sendable() > 0 {
            let take = c.sendable().min(MAX_SEGMENT);
            sent.push(c.send_next);
            c.sent(c.send_next.wrapping_add(take as u32), Instant::now());
        }
        sent
    }

    fn ack(c: &mut Connection, ack: u32) -> bool {
        let sequence = c.receive_next;
        c.acknowledged(sequence, ack, WINDOW, false, Instant::now())
    }

    #[test]
    fn nothing_goes_before_the_syn_ack_is_acknowledged() {
        let (mut c, _to_host) = connection();
        c.hold(&[0u8; 5000]);
        assert_eq!(c.sendable(), 0);
        assert!(c.repeated_syn().is_some());
        assert!(!ack(&mut c, OUR_ISN.wrapping_add(1)));
        assert!(c.repeated_syn().is_none());
        assert_eq!(c.sendable(), 5000);
    }

    #[test]
    fn three_duplicates_send_the_first_unacknowledged_again_and_recovery_ends_at_the_point() {
        let (mut c, _to_host) = connection();
        ack(&mut c, OUR_ISN.wrapping_add(1));
        let data: Vec<u8> = (0..20 * MAX_SEGMENT).map(|i| (i * 7) as u8).collect();
        c.hold(&data);
        let sent = send_all(&mut c);
        assert_eq!(sent.len(), 10); // the initial congestion window
        let first = c.data_start;
        let one = first.wrapping_add(MSS);
        assert!(!ack(&mut c, one)); // the first arrived, the second was lost
        assert_eq!(c.outgoing.len(), 19 * MAX_SEGMENT);
        assert!(!ack(&mut c, one));
        assert!(!ack(&mut c, one));
        assert!(ack(&mut c, one)); // the third duplicate
        let again = c.retransmission().unwrap();
        let tcp = &again[34..];
        assert_eq!(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]), one);
        assert_eq!(&tcp[20..], &data[MAX_SEGMENT..2 * MAX_SEGMENT]);
        let recover = c.recover.unwrap();
        // A partial acknowledgment: the next gap at once. Then all of it: recovery is over.
        assert!(ack(&mut c, one.wrapping_add(2 * MSS)));
        assert!(c.recover.is_some());
        assert!(!ack(&mut c, recover));
        assert!(c.recover.is_none());
        assert_eq!(c.cwnd, c.ssthresh);
        assert_eq!(c.data_start, recover);
    }

    #[test]
    fn a_timeout_goes_back_and_a_later_acknowledgment_moves_past_it() {
        let (mut c, _to_host) = connection();
        ack(&mut c, OUR_ISN.wrapping_add(1));
        c.hold(&[5u8; 10 * MAX_SEGMENT]);
        c.host_closed = true;
        send_all(&mut c);
        let rto = c.rto;
        c.timed_out();
        assert_eq!(c.send_next, c.send_unacked);
        assert_eq!(c.cwnd, MSS);
        assert_eq!(c.rto, rto * 2);
        assert_eq!(send_all(&mut c).len(), 1); // one segment at first
        // The guest had all but the first: once that came, it acknowledges everything.
        let end = c.data_end();
        assert!(!ack(&mut c, end));
        assert_eq!(c.send_next, end);
        assert!(c.outgoing.is_empty());
        assert_eq!(c.retries, 0);
        assert_eq!(c.rto, rto); // backed off no more: what is sent gets through again
    }

    #[test]
    fn an_older_segment_does_not_change_the_window() {
        let (mut c, _to_host) = connection();
        let ours = OUR_ISN.wrapping_add(1);
        let sequence = c.receive_next;
        c.acknowledged(sequence.wrapping_add(100), ours, 1000, true, Instant::now());
        assert_eq!(c.peer_window, 1000);
        c.acknowledged(sequence, ours, 50000, false, Instant::now()); // sent before it, arriving after
        assert_eq!(c.peer_window, 1000);
        c.acknowledged(sequence.wrapping_add(100), ours, 0, false, Instant::now());
        assert_eq!(c.peer_window, 0);
    }

    /// A Linux SYN's options: MSS, SACK permitted, timestamps, NOP, window scale.
    const LINUX_SYN_OPTIONS: [u8; 20] = [2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0x30, 0x39, 0, 0, 0, 0, 1, 3, 3, 7];

    #[test]
    fn a_linux_syn_offers_sack_and_timestamps() {
        assert_eq!(tcp_options(&LINUX_SYN_OPTIONS), TcpOptions { sack_permitted: true, timestamp: Some((12345, 0)) });
        assert_eq!(tcp_options(&[]), TcpOptions::default());
        assert_eq!(tcp_options(&[8, 10, 1, 2]), TcpOptions::default()); // cut short
        assert_eq!(tcp_options(&[1, 1, 0, 4, 2]), TcpOptions::default()); // after the end
    }

    /// The TCP header's options of a frame of ours, and the data after them.
    fn options_of(frame: &[u8]) -> (TcpOptions, &[u8]) {
        let tcp = &frame[34..];
        let length = (tcp[12] >> 4) as usize * 4;
        assert_eq!(transport_checksum(PROTO_TCP, GATEWAY, GUEST, tcp), 0);
        (tcp_options(&tcp[20..length]), &tcp[length..])
    }

    #[test]
    fn the_syn_ack_takes_up_what_the_syn_offered_and_every_segment_echoes_the_timestamp() {
        let (mut c, _to_host) = connection();
        c.negotiate(&tcp_options(&LINUX_SYN_OPTIONS));
        let syn_ack = c.syn_ack();
        let (options, _) = options_of(&syn_ack);
        assert!(options.sack_permitted);
        assert_eq!(options.timestamp.map(|(_, echo)| echo), Some(12345));
        ack(&mut c, OUR_ISN.wrapping_add(1));
        // A later segment of the guest's, not past a gap: its timestamp is the one echoed; an
        // older one, or one past a gap, is not.
        let next = c.receive_next;
        c.heard(next, &TcpOptions { sack_permitted: false, timestamp: Some((20000, 1)) });
        c.heard(next, &TcpOptions { sack_permitted: false, timestamp: Some((19999, 1)) });
        c.heard(next.wrapping_add(500), &TcpOptions { sack_permitted: false, timestamp: Some((30000, 1)) });
        c.hold(b"some data");
        let sequence = c.send_next;
        let segment = c.segment(sequence, ACK | PSH, b"some data");
        let (options, data) = options_of(&segment);
        assert_eq!(options.timestamp.map(|(_, echo)| echo), Some(20000));
        assert!(!options.sack_permitted);
        assert_eq!(data, b"some data");
        let reset = c.segment(sequence, RST | ACK, &[]);
        let (options, _) = options_of(&reset);
        assert_eq!(options, TcpOptions::default());
    }

    #[test]
    fn sack_blocks_say_what_is_kept_past_a_gap_the_latest_first() {
        let (mut c, _to_host) = connection();
        c.negotiate(&tcp_options(&LINUX_SYN_OPTIONS));
        let start = c.receive_next;
        let at = |offset: u32| start.wrapping_add(offset);
        c.receive(at(1000), &[0; 500]);
        c.receive(at(1500), &[0; 500]); // joins the one before
        c.receive(at(3000), &[0; 100]);
        c.receive(at(5000), &[0; 100]);
        c.receive(at(7000), &[0; 100]);
        c.receive(at(3050), &[0; 100]); // the latest: overlaps the block at 3000
        assert_eq!(c.sack_blocks(4), vec![(at(3000), at(3150)), (at(1000), at(2000)), (at(5000), at(5100)), (at(7000), at(7100))]);
        let options = c.options(ACK);
        assert_eq!(options.len(), 40); // timestamps and three blocks: all the room there is
        assert_eq!(&options[12..16], &[1, 1, 5, 26]);
        c.receive(start, &[0; 1000]); // the first gap filled
        assert_eq!(c.sack_blocks(4), vec![(at(3000), at(3150)), (at(5000), at(5100)), (at(7000), at(7100))]);
    }

    #[test]
    fn an_old_or_impossible_acknowledgment_is_ignored() {
        let (mut c, _to_host) = connection();
        ack(&mut c, OUR_ISN.wrapping_add(1));
        c.hold(&[1u8; 3000]);
        send_all(&mut c);
        let before = (c.send_unacked, c.outgoing.len());
        let beyond = c.send_max.wrapping_add(1);
        assert!(!ack(&mut c, beyond));
        assert!(!ack(&mut c, OUR_ISN));
        assert_eq!((c.send_unacked, c.outgoing.len()), before);
    }
}
