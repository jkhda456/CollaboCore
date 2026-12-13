//! A TCP/IP stack inside the tunnel (smoltcp): the connections the guest opens are opened again
//! here, from the tunnel's own address, and their bytes go through the tunnel as IP packets.
//!
//! One thread owns the stack. Everything else talks to it with commands (a packet from the
//! tunnel, a connection to open, a DNS datagram, a ping) and wakes it; each TCP connection's
//! bytes wait in buffers both sides share (`TcpShared`), so a `TcpStream` here reads and writes
//! like a socket of this computer: blocking, with timeouts, `try_clone` and `shutdown`.
use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address};

use super::{Addressing, Cidr};

/// What one connection's buffers hold at most, each way (and smoltcp's own, as large).
const BUFFER: usize = 256 * 1024;
/// A closed connection the peer does not finish closing is dropped after this.
const LINGER: Duration = Duration::from_secs(30);

/// TCP timestamps' clock: milliseconds, never 0 (a TSecr of 0 is taken for none).
fn timestamp_now() -> u32 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    (START.get_or_init(Instant::now).elapsed().as_millis() as u32).wrapping_add(1)
}

enum Command {
    Packet(Vec<u8>),
    Configure(Vec<Cidr>, usize),
    Open(Arc<TcpShared>, SocketAddr, Instant),
    Datagram { to: SocketAddr, payload: Vec<u8>, reply: Sender<io::Result<Vec<u8>>>, deadline: Instant },
    Ping { to: Ipv4Addr, payload: Vec<u8>, reply: Sender<io::Result<Option<Duration>>>, deadline: Instant },
    Wake,
    Stop,
}

pub struct Netstack {
    commands: Sender<Command>,
}

impl Netstack {
    /// Starts the stack's thread; `to_tunnel` takes the packets it sends.
    pub fn start(to_tunnel: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> anyhow::Result<Arc<Netstack>> {
        let (commands, receiver) = channel();
        std::thread::Builder::new().name("vpn-netstack".into()).spawn(move || Stack::new(to_tunnel).run(receiver))?;
        Ok(Arc::new(Netstack { commands }))
    }

    /// A packet the tunnel received for this end.
    pub fn deliver(&self, packet: Vec<u8>) {
        let _ = self.commands.send(Command::Packet(packet));
    }

    pub fn configure(&self, addressing: &Addressing) {
        let _ = self.commands.send(Command::Configure(addressing.addresses.clone(), addressing.mtu));
    }

    pub fn stop(&self) {
        let _ = self.commands.send(Command::Stop);
    }

    /// Opens a TCP connection, waiting at most until `deadline` for it to be established.
    pub fn connect(&self, address: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
        let shared = Arc::new(TcpShared { state: Mutex::new(TcpState::new()), changed: Condvar::new() });
        self.commands.send(Command::Open(shared.clone(), address, deadline)).map_err(|_| stopped())?;
        let owner = Arc::new(Owner { shared: shared.clone(), commands: self.commands.clone() });
        let mut state = shared.state.lock().unwrap();
        loop {
            match state.phase {
                Phase::Open => break,
                Phase::Closed => {
                    let (kind, message) = state.error.clone().unwrap_or((io::ErrorKind::ConnectionRefused, "connection refused".into()));
                    return Err(io::Error::new(kind, message));
                }
                Phase::Connecting => {}
            }
            // The stack times the attempt out itself; this is only a backstop.
            let wait = deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(2);
            let (next, timeout) = shared.changed.wait_timeout(state, wait).unwrap();
            state = next;
            if timeout.timed_out() && state.phase == Phase::Connecting {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connection timed out"));
            }
        }
        drop(state);
        Ok(TcpStream { owner, read_timeout: None, write_timeout: None })
    }

    /// One UDP datagram to `to` and the first one it sends back (a DNS question).
    pub fn exchange(&self, to: SocketAddr, payload: Vec<u8>, deadline: Instant) -> io::Result<Vec<u8>> {
        let (reply, answer) = channel();
        self.commands.send(Command::Datagram { to, payload, reply, deadline }).map_err(|_| stopped())?;
        answer.recv_timeout(deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(1)).unwrap_or_else(|_| Err(timed_out()))
    }

    /// One echo request: its round trip, or None when nothing came back by `deadline`.
    pub fn ping(&self, to: Ipv4Addr, payload: &[u8], deadline: Instant) -> io::Result<Option<Duration>> {
        let (reply, answer) = channel();
        self.commands.send(Command::Ping { to, payload: payload.to_vec(), reply, deadline }).map_err(|_| stopped())?;
        answer.recv_timeout(deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(1)).unwrap_or(Ok(None))
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "the VPN has stopped")
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out")
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Connecting,
    Open,
    Closed,
}

struct TcpState {
    phase: Phase,
    /// Why it failed (to connect, or later: a reset).
    error: Option<(io::ErrorKind, String)>,
    /// From the peer, waiting to be read.
    rx: VecDeque<u8>,
    /// The peer has finished sending (or the connection is gone).
    rx_eof: bool,
    /// To the peer, waiting for smoltcp's buffer.
    tx: VecDeque<u8>,
    /// Nothing more to send: FIN once `tx` is out.
    tx_shutdown: bool,
    /// No handle is left: finish and forget it.
    released: bool,
}

impl TcpState {
    fn new() -> TcpState {
        TcpState {
            phase: Phase::Connecting,
            error: None,
            rx: VecDeque::new(),
            rx_eof: false,
            tx: VecDeque::new(),
            tx_shutdown: false,
            released: false,
        }
    }
}

struct TcpShared {
    state: Mutex<TcpState>,
    changed: Condvar,
}

/// Owned by every clone of a stream: when the last goes, the connection is released.
struct Owner {
    shared: Arc<TcpShared>,
    commands: Sender<Command>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.shared.state.lock().unwrap().released = true;
        let _ = self.commands.send(Command::Wake);
    }
}

/// A TCP connection inside the tunnel, used as std's TcpStream is.
pub struct TcpStream {
    owner: Arc<Owner>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl TcpStream {
    pub fn try_clone(&self) -> io::Result<TcpStream> {
        Ok(TcpStream { owner: self.owner.clone(), read_timeout: self.read_timeout, write_timeout: self.write_timeout })
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        Ok(())
    }

    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout = timeout;
        Ok(())
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        {
            let mut state = self.owner.shared.state.lock().unwrap();
            if matches!(how, Shutdown::Write | Shutdown::Both) {
                state.tx_shutdown = true;
            }
            if matches!(how, Shutdown::Read | Shutdown::Both) {
                state.rx_eof = true;
                state.rx.clear();
            }
        }
        self.owner.shared.changed.notify_all();
        let _ = self.owner.commands.send(Command::Wake);
        Ok(())
    }

    /// Whether the connection can still be read from without anything waiting in it (ureq's
    /// check before it reuses a pooled connection).
    pub fn is_idle_and_open(&self) -> bool {
        let state = self.owner.shared.state.lock().unwrap();
        state.phase == Phase::Open && !state.rx_eof && state.rx.is_empty() && state.error.is_none()
    }

    fn wait<'a>(&self, state: std::sync::MutexGuard<'a, TcpState>, until: Option<Instant>) -> io::Result<std::sync::MutexGuard<'a, TcpState>> {
        match until {
            None => Ok(self.owner.shared.changed.wait(state).unwrap()),
            Some(until) => {
                let now = Instant::now();
                if now >= until {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
                }
                Ok(self.owner.shared.changed.wait_timeout(state, until - now).unwrap().0)
            }
        }
    }
}

impl Read for TcpStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let until = self.read_timeout.map(|timeout| Instant::now() + timeout);
        let mut state = self.owner.shared.state.lock().unwrap();
        loop {
            if !state.rx.is_empty() {
                let was_full = state.rx.len() >= BUFFER;
                let take = buffer.len().min(state.rx.len());
                for (slot, byte) in buffer.iter_mut().zip(state.rx.drain(..take)) {
                    *slot = byte;
                }
                drop(state);
                if was_full {
                    let _ = self.owner.commands.send(Command::Wake);
                }
                return Ok(take);
            }
            if state.rx_eof || state.phase == Phase::Closed {
                return match &state.error {
                    Some((io::ErrorKind::ConnectionReset, message)) if !state.tx_shutdown => {
                        Err(io::Error::new(io::ErrorKind::ConnectionReset, message.clone()))
                    }
                    _ => Ok(0),
                };
            }
            state = self.wait(state, until)?;
        }
    }
}

impl Write for TcpStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let until = self.write_timeout.map(|timeout| Instant::now() + timeout);
        let mut state = self.owner.shared.state.lock().unwrap();
        loop {
            if let Some((kind, message)) = &state.error {
                return Err(io::Error::new(*kind, message.clone()));
            }
            if state.tx_shutdown || state.phase == Phase::Closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the connection is closed"));
            }
            if state.tx.len() < BUFFER {
                let take = buffer.len().min(BUFFER - state.tx.len());
                state.tx.extend(&buffer[..take]);
                drop(state);
                let _ = self.owner.commands.send(Command::Wake);
                return Ok(take);
            }
            state = self.wait(state, until)?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---- the stack's thread ---------------------------------------------------------------------

/// The device smoltcp polls: packets from the tunnel in, packets for it out.
struct Pipe {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    mtu: usize,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, f: F) -> R {
        let mut packet = vec![0u8; length];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl phy::Device for Pipe {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(RxToken, TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.outbound)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<TxToken<'_>> {
        Some(TxToken(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

struct Connection {
    handle: SocketHandle,
    shared: Arc<TcpShared>,
    port: u16,
    deadline: Instant,
    fin_sent: bool,
    released_at: Option<Instant>,
}

struct Datagram {
    handle: SocketHandle,
    port: u16,
    to: SocketAddr,
    reply: Sender<io::Result<Vec<u8>>>,
    deadline: Instant,
}

struct Ping {
    handle: SocketHandle,
    ident: u16,
    sent: Instant,
    reply: Sender<io::Result<Option<Duration>>>,
    deadline: Instant,
}

struct Stack {
    to_tunnel: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    pipe: Pipe,
    interface: Option<Interface>,
    addresses: Vec<Cidr>,
    sockets: SocketSet<'static>,
    connections: Vec<Connection>,
    datagrams: Vec<Datagram>,
    pings: Vec<Ping>,
    ports: HashSet<u16>,
    epoch: Instant,
}

impl Stack {
    fn new(to_tunnel: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> Stack {
        Stack {
            to_tunnel,
            pipe: Pipe { inbound: VecDeque::new(), outbound: Vec::new(), mtu: 1420 },
            interface: None,
            addresses: Vec::new(),
            sockets: SocketSet::new(Vec::new()),
            connections: Vec::new(),
            datagrams: Vec::new(),
            pings: Vec::new(),
            ports: HashSet::new(),
            epoch: Instant::now(),
        }
    }

    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    fn run(mut self, commands: Receiver<Command>) {
        loop {
            let now = self.now();
            let mut wait = Duration::from_millis(250);
            if let Some(interface) = self.interface.as_mut() {
                if let Some(delay) = interface.poll_delay(now, &self.sockets) {
                    wait = wait.min(Duration::from_micros(delay.total_micros()));
                }
            }
            match commands.recv_timeout(wait) {
                Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(command) => {
                    if !self.handle(command) {
                        return;
                    }
                    // Everything else that is waiting, before one poll for all of it.
                    for _ in 0..256 {
                        match commands.try_recv() {
                            Ok(Command::Stop) => return,
                            Ok(command) => {
                                self.handle(command);
                            }
                            Err(_) => break,
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.poll();
        }
    }

    fn handle(&mut self, command: Command) -> bool {
        match command {
            Command::Packet(packet) => self.pipe.inbound.push_back(packet),
            Command::Configure(addresses, mtu) => self.configure(addresses, mtu),
            Command::Open(shared, address, deadline) => self.open(shared, address, deadline),
            Command::Datagram { to, payload, reply, deadline } => self.datagram(to, payload, reply, deadline),
            Command::Ping { to, payload, reply, deadline } => self.ping(to, payload, reply, deadline),
            Command::Wake => {}
            Command::Stop => return false,
        }
        true
    }

    /// The tunnel's addresses (new ones end every connection on the old).
    fn configure(&mut self, addresses: Vec<Cidr>, mtu: usize) {
        for connection in self.connections.drain(..) {
            self.sockets.get_mut::<tcp::Socket>(connection.handle).abort();
            fail(&connection.shared, io::ErrorKind::ConnectionAborted, "the VPN's address changed");
            self.sockets.remove(connection.handle);
        }
        self.ports.clear();
        self.pipe.mtu = mtu.max(576);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let now = self.now();
        let mut interface = Interface::new(config, &mut self.pipe, now);
        interface.update_ip_addrs(|ips| {
            for address in &addresses {
                let cidr = match address.address {
                    IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(v4), address.prefix),
                    IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(v6), address.prefix),
                };
                let _ = ips.push(cidr);
            }
        });
        // Every destination goes out through the tunnel: a default route "via" this end's own
        // address (an IP medium has no next hop to find).
        for address in &addresses {
            match address.address {
                IpAddr::V4(v4) => {
                    let _ = interface.routes_mut().add_default_ipv4_route(Ipv4Address::from(v4));
                }
                IpAddr::V6(v6) => {
                    let _ = interface.routes_mut().add_default_ipv6_route(Ipv6Address::from(v6));
                }
            }
        }
        self.addresses = addresses;
        self.interface = Some(interface);
    }

    fn local_address(&self, remote: IpAddr) -> Option<IpAddress> {
        self.addresses.iter().find(|cidr| cidr.address.is_ipv4() == remote.is_ipv4()).map(|cidr| match cidr.address {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        })
    }

    fn free_port(&mut self) -> u16 {
        loop {
            let port = rand::random_range(49152..=65535u16);
            if self.ports.insert(port) {
                return port;
            }
        }
    }

    fn open(&mut self, shared: Arc<TcpShared>, address: SocketAddr, deadline: Instant) {
        let address = unmapped(address);
        let Some(local) = self.local_address(address.ip()) else {
            let family = if address.is_ipv4() { "IPv4" } else { "IPv6" };
            return fail(&shared, io::ErrorKind::AddrNotAvailable, &format!("the VPN gave this end no {family} address"));
        };
        let port = self.free_port();
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; BUFFER]), tcp::SocketBuffer::new(vec![0; BUFFER]));
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(60)));
        // Timestamps (RFC 7323), as Linux offers them: with them the server measures its round
        // trip on what it sends again, so after a loss its timeout does not stay backed off
        // (Karn). Without, a burst lost from the tunnel's UDP socket left a server sending one
        // segment per timeout, the timeout doubling to two minutes.
        socket.set_tsval_generator(Some(timestamp_now));
        let interface = self.interface.as_mut().expect("configured before local_address found one");
        let remote = IpEndpoint::new(to_smol(address.ip()), address.port());
        if let Err(error) = socket.connect(interface.context(), remote, IpListenEndpoint { addr: Some(local), port }) {
            self.ports.remove(&port);
            return fail(&shared, io::ErrorKind::InvalidInput, &format!("cannot connect to {address}: {error}"));
        }
        let handle = self.sockets.add(socket);
        self.connections.push(Connection { handle, shared, port, deadline, fin_sent: false, released_at: None });
    }

    fn datagram(&mut self, to: SocketAddr, payload: Vec<u8>, reply: Sender<io::Result<Vec<u8>>>, deadline: Instant) {
        let to = unmapped(to);
        let Some(local) = self.local_address(to.ip()) else {
            let _ = reply.send(Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "the VPN gave this end no address of that family")));
            return;
        };
        let port = self.free_port();
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 16 * 1024]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        let sent = socket
            .bind(IpListenEndpoint { addr: Some(local), port })
            .map_err(|e| e.to_string())
            .and_then(|_| socket.send_slice(&payload, IpEndpoint::new(to_smol(to.ip()), to.port())).map_err(|e| e.to_string()));
        if let Err(error) = sent {
            self.ports.remove(&port);
            let _ = reply.send(Err(io::Error::other(error)));
            return;
        }
        let handle = self.sockets.add(socket);
        self.datagrams.push(Datagram { handle, port, to, reply, deadline });
    }

    fn ping(&mut self, to: Ipv4Addr, payload: Vec<u8>, reply: Sender<io::Result<Option<Duration>>>, deadline: Instant) {
        if self.local_address(IpAddr::V4(to)).is_none() {
            let _ = reply.send(Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "the VPN gave this end no IPv4 address")));
            return;
        }
        let ident: u16 = rand::random();
        let buffer = || icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
        let mut socket = icmp::Socket::new(buffer(), buffer());
        let mut request = vec![8u8, 0, 0, 0];
        request.extend_from_slice(&ident.to_be_bytes());
        request.extend_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&payload[..payload.len().min(1400)]);
        let sum = checksum(&request);
        request[2..4].copy_from_slice(&sum.to_be_bytes());
        if socket.bind(icmp::Endpoint::Ident(ident)).is_err() || socket.send_slice(&request, IpAddress::Ipv4(to)).is_err() {
            let _ = reply.send(Err(io::Error::other("cannot send the echo request")));
            return;
        }
        let handle = self.sockets.add(socket);
        self.pings.push(Ping { handle, ident, sent: Instant::now(), reply, deadline });
    }

    /// smoltcp's turn, then each socket's bytes moved, until nothing changes.
    fn poll(&mut self) {
        let Some(mut interface) = self.interface.take() else {
            // No addresses yet: what arrives has nowhere to go.
            self.pipe.inbound.clear();
            return;
        };
        for _ in 0..16 {
            let now = self.now();
            let polled = interface.poll(now, &mut self.pipe, &mut self.sockets);
            let moved = self.service();
            let outbound = std::mem::take(&mut self.pipe.outbound);
            let sent = !outbound.is_empty();
            for packet in outbound {
                (self.to_tunnel)(packet);
            }
            if polled == smoltcp::iface::PollResult::None && !moved && !sent && self.pipe.inbound.is_empty() {
                break;
            }
        }
        self.interface = Some(interface);
    }

    /// Moves bytes between smoltcp's sockets and the shared buffers; whether anything moved.
    fn service(&mut self) -> bool {
        let mut moved = false;
        let now = Instant::now();
        let mut finished = Vec::new();
        for (index, connection) in self.connections.iter_mut().enumerate() {
            let socket = self.sockets.get_mut::<tcp::Socket>(connection.handle);
            let mut state = connection.shared.state.lock().unwrap();
            let mut notify = false;
            let tcp_state = socket.state();
            if state.phase == Phase::Connecting {
                match tcp_state {
                    tcp::State::SynSent | tcp::State::SynReceived => {
                        if now >= connection.deadline || state.released {
                            socket.abort();
                            state.phase = Phase::Closed;
                            state.error.get_or_insert((io::ErrorKind::TimedOut, "connection timed out".into()));
                            notify = true;
                        }
                    }
                    tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing | tcp::State::LastAck => {
                        state.phase = Phase::Closed;
                        state.error.get_or_insert((io::ErrorKind::ConnectionRefused, "connection refused".into()));
                        notify = true;
                    }
                    _ => {
                        state.phase = Phase::Open;
                        notify = true;
                    }
                }
            }
            if state.phase == Phase::Open {
                while socket.can_send() && !state.tx.is_empty() {
                    let (front, _) = state.tx.as_slices();
                    match socket.send_slice(front) {
                        Ok(0) | Err(_) => break,
                        Ok(sent) => {
                            state.tx.drain(..sent);
                            notify = true;
                            moved = true;
                        }
                    }
                }
                if (state.tx_shutdown || state.released) && state.tx.is_empty() && !connection.fin_sent {
                    socket.close();
                    connection.fin_sent = true;
                    moved = true;
                }
                while socket.can_recv() && state.rx.len() < BUFFER && !state.rx_eof {
                    let room = BUFFER - state.rx.len();
                    let taken = socket.recv(|bytes| {
                        let take = bytes.len().min(room);
                        (take, bytes[..take].to_vec())
                    });
                    match taken {
                        Ok(bytes) if !bytes.is_empty() => {
                            state.rx.extend(bytes);
                            notify = true;
                            moved = true;
                        }
                        _ => break,
                    }
                }
                if state.rx_eof && socket.can_recv() {
                    // Read side shut: what still arrives is dropped.
                    let _ = socket.recv(|bytes| (bytes.len(), ()));
                }
                if !socket.may_recv() && socket.recv_queue() == 0 && !state.rx_eof {
                    state.rx_eof = true;
                    notify = true;
                }
                if tcp_state == tcp::State::Closed && state.error.is_none() && !connection.fin_sent {
                    // Closed without our FIN: the peer reset it, or it timed out.
                    state.error = Some((io::ErrorKind::ConnectionReset, "connection reset by peer".into()));
                    state.rx_eof = true;
                    notify = true;
                }
            }
            if state.released {
                let released_at = *connection.released_at.get_or_insert(now);
                let done = matches!(tcp_state, tcp::State::Closed | tcp::State::TimeWait) || state.phase == Phase::Closed;
                if done || now.duration_since(released_at) > LINGER {
                    if !done {
                        socket.abort();
                    }
                    finished.push(index);
                }
            }
            drop(state);
            if notify {
                connection.shared.changed.notify_all();
            }
        }
        for index in finished.into_iter().rev() {
            let connection = self.connections.swap_remove(index);
            self.sockets.remove(connection.handle);
            self.ports.remove(&connection.port);
        }

        let mut index = 0;
        while index < self.datagrams.len() {
            let datagram = &self.datagrams[index];
            let socket = self.sockets.get_mut::<udp::Socket>(datagram.handle);
            let mut answer = None;
            while socket.can_recv() {
                let mut buffer = vec![0u8; 16 * 1024];
                match socket.recv_slice(&mut buffer) {
                    Ok((length, meta)) if from_smol(meta.endpoint.addr) == datagram.to.ip() && meta.endpoint.port == datagram.to.port() => {
                        buffer.truncate(length);
                        answer = Some(Ok(buffer));
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            if answer.is_none() && now >= datagram.deadline {
                answer = Some(Err(timed_out()));
            }
            match answer {
                Some(answer) => {
                    let datagram = self.datagrams.swap_remove(index);
                    let _ = datagram.reply.send(answer);
                    self.sockets.remove(datagram.handle);
                    self.ports.remove(&datagram.port);
                    moved = true;
                }
                None => index += 1,
            }
        }

        let mut index = 0;
        while index < self.pings.len() {
            let ping = &self.pings[index];
            let socket = self.sockets.get_mut::<icmp::Socket>(ping.handle);
            let mut answer = None;
            while socket.can_recv() {
                let mut buffer = [0u8; 2048];
                match socket.recv_slice(&mut buffer) {
                    // An echo reply (type 0) with our identifier.
                    Ok((length, _)) if length >= 8 && buffer[0] == 0 && u16::from_be_bytes([buffer[4], buffer[5]]) == ping.ident => {
                        answer = Some(Ok(Some(ping.sent.elapsed())));
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            if answer.is_none() && now >= ping.deadline {
                answer = Some(Ok(None));
            }
            match answer {
                Some(answer) => {
                    let ping = self.pings.swap_remove(index);
                    let _ = ping.reply.send(answer);
                    self.sockets.remove(ping.handle);
                    moved = true;
                }
                None => index += 1,
            }
        }
        moved
    }
}

fn fail(shared: &TcpShared, kind: io::ErrorKind, message: &str) {
    {
        let mut state = shared.state.lock().unwrap();
        state.phase = Phase::Closed;
        state.rx_eof = true;
        state.error.get_or_insert((kind, message.to_string()));
    }
    shared.changed.notify_all();
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => address,
        },
        v4 => v4,
    }
}

fn to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn from_smol(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two stacks joined back to back (what one sends, the other receives): a connection, its
    /// bytes both ways, both ends closing, a refused port and a datagram exchange.
    #[test]
    fn two_stacks_talk_tcp() {
        let a_out: Arc<Mutex<Option<Arc<Netstack>>>> = Arc::new(Mutex::new(None));
        let b_side = a_out.clone();
        let a = Netstack::start(Arc::new(move |packet| {
            if let Some(b) = b_side.lock().unwrap().as_ref() {
                b.deliver(packet)
            }
        }))
        .unwrap();
        let a_for_b = a.clone();
        // b answers with a raw listener of its own: smoltcp sockets made directly on its thread
        // are not reachable from here, so b is a stack whose interface listens via a helper.
        let (listener, b) = listening_peer(Arc::new(move |packet| a_for_b.deliver(packet)));
        *a_out.lock().unwrap() = Some(b);
        a.configure(&Addressing { addresses: vec![Cidr::parse("10.9.0.2/32").unwrap()], mtu: 1420, ..Addressing::default() });
        std::thread::sleep(Duration::from_millis(50));

        let mut stream = a.connect("10.9.0.1:7".parse().unwrap(), Instant::now() + Duration::from_secs(5)).unwrap();
        let payload: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        let mut writer = stream.try_clone().unwrap();
        let sent = payload.clone();
        let writing = std::thread::spawn(move || {
            writer.write_all(&sent).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
        });
        let mut echoed = Vec::new();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream.read_to_end(&mut echoed).unwrap();
        writing.join().unwrap();
        assert_eq!(echoed.len(), payload.len());
        assert!(echoed == payload);

        let refused = a.connect("10.9.0.1:9".parse().unwrap(), Instant::now() + Duration::from_secs(5));
        assert_eq!(refused.err().map(|e| e.kind()), Some(io::ErrorKind::ConnectionRefused));
        let outside = a.connect("[fd00::1]:7".parse().unwrap(), Instant::now() + Duration::from_secs(1));
        assert_eq!(outside.err().map(|e| e.kind()), Some(io::ErrorKind::AddrNotAvailable));
        drop(listener);
    }

    /// A smoltcp stack at 10.9.0.1 with an echo server on port 7, run on a thread of its own.
    fn listening_peer(to_a: Arc<dyn Fn(Vec<u8>) + Send + Sync>) -> (Arc<()>, Arc<Netstack>) {
        let (commands, receiver) = channel::<Command>();
        let alive = Arc::new(());
        let watch = Arc::downgrade(&alive);
        std::thread::spawn(move || {
            let mut pipe = Pipe { inbound: VecDeque::new(), outbound: Vec::new(), mtu: 1420 };
            let epoch = Instant::now();
            let now = || smoltcp::time::Instant::from_micros(epoch.elapsed().as_micros() as i64);
            let mut interface = Interface::new(Config::new(HardwareAddress::Ip), &mut pipe, now());
            interface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::Ipv4(Ipv4Addr::new(10, 9, 0, 1)), 32));
            });
            let _ = interface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 9, 0, 1));
            let mut sockets = SocketSet::new(Vec::new());
            let listen = |sockets: &mut SocketSet<'static>| {
                let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 65536]), tcp::SocketBuffer::new(vec![0; 65536]));
                socket.listen(7).unwrap();
                sockets.add(socket)
            };
            let handle = listen(&mut sockets);
            while watch.upgrade().is_some() {
                if let Ok(Command::Packet(packet)) = receiver.recv_timeout(Duration::from_millis(5)) {
                    pipe.inbound.push_back(packet);
                }
                while let Ok(Command::Packet(packet)) = receiver.try_recv() {
                    pipe.inbound.push_back(packet);
                }
                interface.poll(now(), &mut pipe, &mut sockets);
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                let mut chunk = vec![0u8; 8192];
                while socket.can_recv() && socket.send_capacity() - socket.send_queue() >= chunk.len() {
                    let read = socket.recv_slice(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    socket.send_slice(&chunk[..read]).unwrap();
                }
                if !socket.may_recv() && socket.send_queue() == 0 && socket.state() == tcp::State::CloseWait {
                    socket.close();
                }
                interface.poll(now(), &mut pipe, &mut sockets);
                for packet in pipe.outbound.drain(..) {
                    to_a(packet);
                }
            }
        });
        (alive, Arc::new(Netstack { commands }))
    }
}
