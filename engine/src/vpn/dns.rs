//! Names resolved through the tunnel, by the tunnel's DNS servers (wg-quick's DNS =, what an
//! OpenVPN server pushes), so no question goes to this computer's resolver: A (and AAAA when the
//! tunnel has IPv6) over UDP, again over TCP when the answer is truncated; answers are kept for
//! their TTL (5 s to 5 min).
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::netstack::Netstack;

const TRIES_PER_SERVER: usize = 2;
const PER_TRY: Duration = Duration::from_secs(2);
const MAX_CACHED: usize = 1024;

pub struct Resolver {
    /// Servers to ask instead of the tunnel's (Settings::dns).
    pub servers: Vec<IpAddr>,
    cache: Mutex<HashMap<(String, bool), (Vec<IpAddr>, Instant)>>,
}

const A: u16 = 1;
const AAAA: u16 = 28;
const CNAME: u16 = 5;

impl Resolver {
    pub fn new(servers: Vec<IpAddr>) -> Resolver {
        Resolver { servers, cache: Mutex::new(HashMap::new()) }
    }

    pub fn resolve(&self, netstack: &Netstack, servers: &[IpAddr], search: &[String], name: &str, ipv6: bool) -> io::Result<Vec<IpAddr>> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if name == "localhost" || name.ends_with(".localhost") {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        if name.is_empty() || name.len() > 253 || name.split('.').any(|label| label.is_empty() || label.len() > 63) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name:?} is not a host name")));
        }
        if let Some((addresses, expires)) = self.cache.lock().unwrap().get(&(name.clone(), ipv6)) {
            if Instant::now() < *expires {
                return Ok(addresses.clone());
            }
        }
        // A single label tries the search domains first, as resolv.conf's ndots:1 does.
        let mut candidates: Vec<String> = Vec::new();
        if !name.contains('.') {
            candidates.extend(search.iter().map(|domain| format!("{name}.{domain}")));
        }
        candidates.push(name.clone());
        let mut last_error = None;
        for candidate in &candidates {
            match self.lookup(netstack, servers, candidate, ipv6) {
                Ok((addresses, ttl)) if !addresses.is_empty() => {
                    let mut cache = self.cache.lock().unwrap();
                    if cache.len() >= MAX_CACHED {
                        let now = Instant::now();
                        cache.retain(|_, (_, expires)| *expires > now);
                        if cache.len() >= MAX_CACHED {
                            cache.clear();
                        }
                    }
                    let ttl = Duration::from_secs(ttl.clamp(5, 300) as u64);
                    cache.insert((name.clone(), ipv6), (addresses.clone(), Instant::now() + ttl));
                    return Ok(addresses);
                }
                Ok(_) => last_error = Some(io::Error::new(io::ErrorKind::NotFound, format!("{name}: no address (VPN DNS)"))),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name}: no such name"))))
    }

    /// One name at the servers in turn: its addresses (A, then AAAA) and the smallest TTL.
    fn lookup(&self, netstack: &Netstack, servers: &[IpAddr], name: &str, ipv6: bool) -> io::Result<(Vec<IpAddr>, u32)> {
        let mut addresses = Vec::new();
        let mut ttl = u32::MAX;
        let kinds: &[u16] = if ipv6 { &[A, AAAA] } else { &[A] };
        for &kind in kinds {
            match self.ask(netstack, servers, name, kind) {
                Ok(answer) => {
                    ttl = ttl.min(answer.ttl);
                    addresses.extend(answer.addresses);
                }
                // No such name: the other record type will not have it either.
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error),
                Err(error) if kind == A || addresses.is_empty() => return Err(error),
                Err(_) => {}
            }
        }
        Ok((addresses, if ttl == u32::MAX { 60 } else { ttl }))
    }

    fn ask(&self, netstack: &Netstack, servers: &[IpAddr], name: &str, kind: u16) -> io::Result<Answer> {
        let mut last_error = None;
        for server in servers {
            let to = SocketAddr::new(*server, 53);
            for _ in 0..TRIES_PER_SERVER {
                let id: u16 = rand::random();
                let query = query(id, name, kind);
                let reply = match netstack.exchange(to, query.clone(), Instant::now() + PER_TRY) {
                    Ok(reply) => reply,
                    Err(error) => {
                        last_error = Some(io::Error::new(error.kind(), format!("{name}: the VPN's DNS server {server}: {error}")));
                        continue;
                    }
                };
                match parse(&reply, id, kind) {
                    Ok(Parsed::Truncated) => match self.ask_tcp(netstack, to, name, kind) {
                        Ok(answer) => return Ok(answer),
                        Err(error) => last_error = Some(error),
                    },
                    Ok(Parsed::Answer(answer)) => return Ok(answer),
                    Ok(Parsed::NoSuchName) => {
                        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{name}: no such name (VPN DNS {server})")));
                    }
                    Ok(Parsed::Failed(code)) => {
                        last_error = Some(io::Error::other(format!("{name}: the VPN's DNS server {server} answered {}", rcode_name(code))));
                        break;
                    }
                    Err(message) => last_error = Some(io::Error::other(format!("{name}: {message}"))),
                }
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("no DNS server")))
    }

    fn ask_tcp(&self, netstack: &Netstack, to: SocketAddr, name: &str, kind: u16) -> io::Result<Answer> {
        use std::io::{Read, Write};
        let id: u16 = rand::random();
        let query = query(id, name, kind);
        let mut stream = netstack.connect(to, Instant::now() + PER_TRY * 2)?;
        stream.set_read_timeout(Some(PER_TRY * 2))?;
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        stream.write_all(&framed)?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length)?;
        let mut reply = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut reply)?;
        match parse(&reply, id, kind).map_err(io::Error::other)? {
            Parsed::Answer(answer) => Ok(answer),
            Parsed::NoSuchName => Err(io::Error::new(io::ErrorKind::NotFound, format!("{name}: no such name"))),
            Parsed::Truncated => Err(io::Error::other(format!("{name}: truncated over TCP too"))),
            Parsed::Failed(code) => Err(io::Error::other(format!("{name}: {}", rcode_name(code)))),
        }
    }
}

fn rcode_name(code: u8) -> String {
    match code {
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("rcode {other}"),
    }
}

/// A question with recursion desired and an EDNS0 OPT record offering 1232-byte answers.
fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut message = Vec::with_capacity(32 + name.len());
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    // OPT: root name, type 41, class = UDP payload size, ttl 0, no data.
    message.extend_from_slice(&[0, 0, 41]);
    message.extend_from_slice(&1232u16.to_be_bytes());
    message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    message
}

struct Answer {
    addresses: Vec<IpAddr>,
    ttl: u32,
}

enum Parsed {
    Answer(Answer),
    NoSuchName,
    Truncated,
    Failed(u8),
}

fn skip_name(message: &[u8], mut at: usize) -> Result<usize, String> {
    for _ in 0..128 {
        let length = *message.get(at).ok_or("a name runs past the message")? as usize;
        if length == 0 {
            return Ok(at + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Ok(at + 2);
        }
        at += 1 + length;
    }
    Err("a name with too many labels".into())
}

fn parse(message: &[u8], id: u16, kind: u16) -> Result<Parsed, String> {
    if message.len() < 12 {
        return Err("a DNS answer shorter than its header".into());
    }
    if u16::from_be_bytes([message[0], message[1]]) != id || message[2] & 0x80 == 0 {
        return Err("not the answer to this question".into());
    }
    if message[2] & 0x02 != 0 {
        return Ok(Parsed::Truncated);
    }
    match message[3] & 0x0f {
        0 => {}
        3 => return Ok(Parsed::NoSuchName),
        code => return Ok(Parsed::Failed(code)),
    }
    let questions = u16::from_be_bytes([message[4], message[5]]);
    let answers = u16::from_be_bytes([message[6], message[7]]);
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(message, at)? + 4;
    }
    let mut addresses = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        at = skip_name(message, at)?;
        let header = message.get(at..at + 10).ok_or("an answer runs past the message")?;
        let record = u16::from_be_bytes([header[0], header[1]]);
        let record_ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        let data = message.get(at + 10..at + 10 + length).ok_or("an answer runs past the message")?;
        at += 10 + length;
        match (record, length) {
            (A, 4) if kind == A => addresses.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (AAAA, 16) if kind == AAAA => addresses.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()))),
            (CNAME, _) => {}
            _ => continue,
        }
        ttl = ttl.min(record_ttl);
    }
    Ok(Parsed::Answer(Answer { addresses, ttl: if ttl == u32::MAX { 60 } else { ttl } }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_answers() {
        let question = query(0x1234, "www.example.com", A);
        assert_eq!(&question[12..17], &[3, b'w', b'w', b'w', 7]);
        // The answer: the question, a CNAME, then an A record pointing at the CNAME's target.
        let mut answer = question[..12].to_vec();
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[7] = 2;
        answer[11] = 0;
        answer.extend_from_slice(&question[12..question.len() - 11]);
        answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xc0, 12]);
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 216, 34]);
        match parse(&answer, 0x1234, A).unwrap() {
            Parsed::Answer(answer) => {
                assert_eq!(answer.addresses, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
                assert_eq!(answer.ttl, 30);
            }
            _ => panic!("not an answer"),
        }
        assert!(parse(&answer, 0x9999, A).is_err());
        answer[3] = 0x83;
        assert!(matches!(parse(&answer, 0x1234, A).unwrap(), Parsed::NoSuchName));
        answer[2] |= 0x02;
        assert!(matches!(parse(&answer, 0x1234, A).unwrap(), Parsed::Truncated));
    }
}
