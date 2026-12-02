//! Where the guest's allowed traffic leaves this process: this computer's own sockets, or the
//! VPN (vpn/). net.rs (the guest's sockets, its DNS and pings), http.rs (the request API) and
//! intercept.rs (the secret-adding TLS proxy) open every outbound connection and resolve every
//! name here, after the policy has allowed it.
//!
//! With a VPN nothing falls back to this computer's network: names are the tunnel's DNS
//! servers' answers, and a connection or ping goes through the tunnel or fails. Only this
//! computer itself (127.0.0.0/8, ::1 — the gateway 192.0.2.1 is its localhost), which the policy
//! allows only with `allowHostLoopback`, is reached directly.
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::vpn::Vpn;

#[derive(Clone, Default)]
pub enum Egress {
    #[default]
    Host,
    Vpn(Arc<Vpn>),
}

/// An outbound connection, either way.
pub enum Stream {
    Host(TcpStream),
    Vpn(crate::vpn::TcpStream),
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    }
}

impl Egress {
    pub fn connect(&self, address: SocketAddr, timeout: Duration) -> io::Result<Stream> {
        match self {
            Egress::Vpn(vpn) if !is_loopback(address.ip()) => vpn.connect(address, timeout).map(Stream::Vpn),
            _ => TcpStream::connect_timeout(&address, timeout).map(Stream::Host),
        }
    }

    /// A name's addresses; IPv6 ones only when asked for (the guest's DNS takes IPv4 only).
    pub fn resolve(&self, name: &str, ipv6: bool) -> io::Result<Vec<IpAddr>> {
        match self {
            Egress::Host => {
                let mut found: Vec<IpAddr> = (name, 0u16).to_socket_addrs()?.map(|a| a.ip()).filter(|ip| ipv6 || ip.is_ipv4()).collect();
                found.dedup();
                Ok(found)
            }
            Egress::Vpn(vpn) => vpn.resolve(name, ipv6),
        }
    }

    /// Where the guest's resolver sends the questions it does not answer from `resolve`: this
    /// computer's DNS servers, or the VPN's.
    pub fn dns_servers(&self) -> io::Result<Vec<SocketAddr>> {
        match self {
            Egress::Host => Ok(crate::dns::system_servers()),
            Egress::Vpn(vpn) => Ok(vpn.dns_servers()?.into_iter().map(|ip| SocketAddr::new(ip, crate::dns::PORT)).collect()),
        }
    }

    /// One DNS question to `server` and its answer, over UDP or TCP, by `deadline`.
    pub fn dns_exchange(&self, server: SocketAddr, query: &[u8], tcp: bool, deadline: Instant) -> io::Result<Vec<u8>> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no time left"));
        }
        if tcp {
            let mut stream = self.connect(server, left)?;
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            stream.set_read_timeout(Some(left))?;
            stream.set_write_timeout(Some(left))?;
            let answer = crate::dns::exchange_stream(&mut stream, query)?;
            let _ = stream.shutdown(Shutdown::Both);
            return Ok(answer);
        }
        match self {
            Egress::Vpn(vpn) if !is_loopback(server.ip()) => vpn.dns_exchange(server, query, deadline),
            _ => crate::dns::exchange_udp(server, query, deadline),
        }
    }

    /// One echo request with `payload`: its round trip, or None without a reply by `timeout`.
    pub fn ping(&self, ip: Ipv4Addr, payload: &[u8], timeout: Duration) -> anyhow::Result<Option<Duration>> {
        match self {
            Egress::Vpn(vpn) if !ip.is_loopback() => Ok(vpn.ping(ip, payload, timeout)?),
            _ => Ok(crate::icmp::echo(ip, payload, timeout)?.map(|reply| reply.rtt)),
        }
    }
}

impl Stream {
    pub fn try_clone(&self) -> io::Result<Stream> {
        match self {
            Stream::Host(stream) => stream.try_clone().map(Stream::Host),
            Stream::Vpn(stream) => stream.try_clone().map(Stream::Vpn),
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Stream::Host(stream) => stream.shutdown(how),
            Stream::Vpn(stream) => stream.shutdown(how),
        }
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Stream::Host(stream) => stream.set_nodelay(nodelay),
            Stream::Vpn(_) => Ok(()),
        }
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Stream::Host(stream) => stream.set_read_timeout(timeout),
            Stream::Vpn(stream) => stream.set_read_timeout(timeout),
        }
    }

    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Stream::Host(stream) => stream.set_write_timeout(timeout),
            Stream::Vpn(stream) => stream.set_write_timeout(timeout),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Host(stream) => stream.read(buffer),
            Stream::Vpn(stream) => stream.read(buffer),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Host(stream) => stream.write(buffer),
            Stream::Vpn(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Host(stream) => stream.flush(),
            Stream::Vpn(stream) => stream.flush(),
        }
    }
}

// ---- the request API's connections (ureq) --------------------------------------------------

use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport};

/// ureq's first connector when there is a VPN: it opens the connection (through the tunnel,
/// or to this computer's loopback) where ureq's TcpConnector would have opened a socket.
#[derive(Debug)]
pub struct VpnConnector(pub Egress);

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Egress::Host => f.write_str("Host"),
            Egress::Vpn(vpn) => write!(f, "Vpn({})", vpn.describe()),
        }
    }
}

impl<In: Transport> Connector<In> for VpnConnector {
    type Out = Either<In, StreamTransport>;

    fn connect(&self, details: &ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(chained) = chained {
            return Ok(Some(Either::A(chained)));
        }
        let timeout = match details.timeout.after {
            ureq::unversioned::transport::time::Duration::Exact(after) => after,
            _ => Duration::from_secs(30),
        };
        let mut last_error = None;
        for address in details.addrs.iter() {
            match self.0.connect(*address, timeout) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    let config = &details.config;
                    let buffers = LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size());
                    return Ok(Some(Either::B(StreamTransport { stream, buffers, read_timeout: None })));
                }
                Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(ureq::Error::Timeout(details.timeout.reason)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(ureq::Error::Io(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "no address to connect to"))))
    }
}

/// ureq's TcpTransport, over a Stream.
pub struct StreamTransport {
    stream: Stream,
    buffers: LazyBuffers,
    read_timeout: Option<Duration>,
}

impl std::fmt::Debug for StreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamTransport")
    }
}

fn exact(timeout: NextTimeout) -> Option<Duration> {
    match timeout.after {
        ureq::unversioned::transport::time::Duration::Exact(after) if !after.is_zero() => Some(after),
        _ => None,
    }
}

fn timeout_error(error: io::Error, timeout: NextTimeout) -> ureq::Error {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ureq::Error::Timeout(timeout.reason),
        _ => ureq::Error::Io(error),
    }
}

impl Transport for StreamTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.set_write_timeout(exact(timeout)).map_err(ureq::Error::Io)?;
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output).map_err(|error| timeout_error(error, timeout))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let wanted = exact(timeout);
        if wanted != self.read_timeout {
            self.stream.set_read_timeout(wanted).map_err(ureq::Error::Io)?;
            self.read_timeout = wanted;
        }
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input).map_err(|error| timeout_error(error, timeout))?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        match &self.stream {
            Stream::Vpn(stream) => stream.is_idle_and_open(),
            Stream::Host(stream) => {
                // ureq's probe: nothing to read, and not closed.
                if stream.set_nonblocking(true).is_err() {
                    return false;
                }
                let mut byte = [0u8];
                let open = matches!(stream.peek(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock);
                let _ = stream.set_nonblocking(false);
                open
            }
        }
    }
}
