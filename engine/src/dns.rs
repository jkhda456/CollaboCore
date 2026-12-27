//! The guest's DNS, for net.rs: DNS messages read and written, this computer's DNS servers, and
//! one question put to a server (egress.rs carries it, over this computer's sockets or the VPN).
//!
//! What the guest's resolver at the gateway answers, and how, is net.rs's (`Stack::answer_dns`).
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const PORT: u16 = 53;

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
pub const OPT: u16 = 41;
pub const IN: u16 = 1;

pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

const QR: u16 = 0x8000;
const AA: u16 = 0x0400;
const TC: u16 = 0x0200;
const RD: u16 = 0x0100;
const RA: u16 = 0x0080;

/// The most a reply over UDP carries: what fits in one frame of the guest's 1500-byte link
/// (the stack sends no fragments).
pub const UDP_MOST: usize = 1500 - 20 - 8;
/// What a client without EDNS takes over UDP (RFC 1035).
const UDP_PLAIN: usize = 512;

/// A name's labels as they are on the wire (case kept).
pub type Labels = Vec<Vec<u8>>;

/// The name at `at`, every compression pointer followed: its labels, and where it ends in the
/// message (after its first pointer, if it has one). Pointers only lead backwards, so a message
/// cannot make this loop.
fn read_name(message: &[u8], mut at: usize) -> Option<(Labels, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut length = 0;
    loop {
        let byte = *message.get(at)? as usize;
        match byte & 0xc0 {
            0x00 if byte == 0 => return Some((labels, end.unwrap_or(at + 1))),
            0x00 => {
                let label = message.get(at + 1..at + 1 + byte)?;
                length += 1 + byte;
                if length > 255 {
                    return None;
                }
                labels.push(label.to_vec());
                at += 1 + byte;
            }
            0xc0 => {
                let target = (byte & 0x3f) << 8 | *message.get(at + 1)? as usize;
                end.get_or_insert(at + 2);
                if target >= at {
                    return None;
                }
                at = target;
            }
            _ => return None, // 0x40 and 0x80: label types nobody uses
        }
    }
}

/// A name as the policy reads it: lower case, dots between the labels, no dot at the end
/// ("" is the root).
pub fn name_text(labels: &[Vec<u8>]) -> String {
    let parts: Vec<String> = labels.iter().map(|label| String::from_utf8_lossy(label).to_lowercase()).collect();
    parts.join(".")
}

/// A record type's name as dig writes it.
pub fn type_name(kind: u16) -> String {
    let name = match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        24 => "SIG",
        25 => "KEY",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        39 => "DNAME",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        _ => return format!("TYPE{kind}"),
    };
    name.into()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

pub struct Record {
    pub section: Section,
    pub owner: Labels,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    /// Where its data is in the message.
    data: std::ops::Range<usize>,
}

/// A DNS message read: the header, its one question, and where its records are.
pub struct Message<'a> {
    pub bytes: &'a [u8],
    pub id: u16,
    pub flags: u16,
    questions: u16,
    pub question: Option<Question>,
    /// Where the question section ends (the records start).
    question_end: usize,
    pub records: Vec<Record>,
}

pub struct Question {
    pub labels: Labels,
    pub name: String,
    pub kind: u16,
    pub class: u16,
}

/// EDNS (RFC 6891): what the client takes over UDP, and whether it wants DNSSEC's records.
pub struct Edns {
    pub udp_size: u16,
    pub dnssec_ok: bool,
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Message<'a>, &'static str> {
        if bytes.len() < 12 {
            return Err("shorter than a DNS header");
        }
        let word = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let (id, flags, questions) = (word(0), word(2), word(4));
        let counts = [(Section::Answer, word(6)), (Section::Authority, word(8)), (Section::Additional, word(10))];
        let mut at = 12;
        let mut question = None;
        for _ in 0..questions {
            let (labels, end) = read_name(bytes, at).ok_or("a question's name is not one")?;
            let fixed = bytes.get(end..end + 4).ok_or("a question runs past the message")?;
            let (kind, class) = (u16::from_be_bytes([fixed[0], fixed[1]]), u16::from_be_bytes([fixed[2], fixed[3]]));
            if question.is_none() {
                question = Some(Question { name: name_text(&labels), labels, kind, class });
            }
            at = end + 4;
        }
        let question_end = at;
        let mut records = Vec::new();
        for (section, count) in counts {
            for _ in 0..count {
                let (owner, end) = read_name(bytes, at).ok_or("a record's name is not one")?;
                let fixed = bytes.get(end..end + 10).ok_or("a record runs past the message")?;
                let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
                let class = u16::from_be_bytes([fixed[2], fixed[3]]);
                let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
                let length = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
                let data = end + 10..end + 10 + length;
                if data.end > bytes.len() {
                    return Err("a record's data runs past the message");
                }
                at = data.end;
                records.push(Record { section, owner, kind, class, ttl, data });
            }
        }
        Ok(Message { bytes, id, flags, questions, question, question_end, records })
    }

    pub fn is_response(&self) -> bool {
        self.flags & QR != 0
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0xf) as u8
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0xf) as u8
    }

    pub fn truncated(&self) -> bool {
        self.flags & TC != 0
    }

    pub fn recursion_desired(&self) -> bool {
        self.flags & RD != 0
    }

    pub fn question_count(&self) -> u16 {
        self.questions
    }

    /// A query with exactly one question (what every resolver sends).
    pub fn one_question(&self) -> Option<&Question> {
        (self.questions == 1).then_some(self.question.as_ref()).flatten()
    }

    pub fn edns(&self) -> Option<Edns> {
        let opt = self.records.iter().find(|record| record.section == Section::Additional && record.kind == OPT)?;
        Some(Edns { udp_size: opt.class, dnssec_ok: opt.ttl & 0x8000 != 0 })
    }

    pub fn data(&self, record: &Record) -> &'a [u8] {
        &self.bytes[record.data.clone()]
    }

    /// The address an A or AAAA record holds.
    pub fn address(&self, record: &Record) -> Option<IpAddr> {
        let data = self.data(record);
        match (record.kind, record.class, data.len()) {
            (A, IN, 4) => Some(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (AAAA, IN, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()))),
            _ => None,
        }
    }

    /// The most this query's client takes in one UDP reply: 512 bytes without EDNS, else what
    /// it says (at least 512), within one frame of the guest's link.
    pub fn udp_limit(&self) -> usize {
        match self.edns() {
            Some(edns) => (edns.udp_size as usize).clamp(UDP_PLAIN, UDP_MOST),
            None => UDP_PLAIN,
        }
    }

    /// Is `reply` the answer to this query: its id, and its question (or none, as some servers
    /// send with an error)?
    pub fn answered_by(&self, reply: &[u8]) -> bool {
        if reply.len() < 12 || reply[..2] != self.bytes[..2] || reply[2] & 0x80 == 0 {
            return false;
        }
        if u16::from_be_bytes([reply[4], reply[5]]) == 0 {
            return true;
        }
        let ours = &self.bytes[4..6];
        let question = &self.bytes[12..self.question_end];
        reply[4..6] == *ours && reply.get(12..12 + question.len()).is_some_and(|theirs| theirs.eq_ignore_ascii_case(question))
    }
}

/// An answer of our own to `query` (one that has one question): `rcode`, and these records
/// (type, ttl, data) for the question's name in the answer section. The query's opcode and
/// recursion desired come back, recursion is available, and a query with EDNS gets an OPT.
pub fn reply(query: &Message, rcode: u8, answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
    reply_with(query, rcode, 0, answers)
}

/// What goes back over UDP instead of an answer too long for it: the answer's header with TC
/// set, the question, no records (RFC 2181 9): the client asks again over TCP.
pub fn truncated(query: &Message, answer: &Message) -> Vec<u8> {
    reply_with(query, answer.rcode(), TC | (answer.flags & AA), &[])
}

/// The same for an answer that does not read as a message because its server cut it off in the
/// middle of a record (systemd-resolved does), when it says so (TC). None for any other.
pub fn cut_short(query: &Message, answer: &[u8]) -> Option<Vec<u8>> {
    let flags = u16::from_be_bytes([*answer.get(2)?, *answer.get(3)?]);
    (flags & TC != 0 && query.answered_by(answer)).then(|| reply_with(query, (flags & 0xf) as u8, TC | (flags & AA), &[]))
}

fn reply_with(query: &Message, rcode: u8, flags: u16, answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
    let edns = query.edns();
    let mut out = Vec::with_capacity(query.question_end + 11 + answers.len() * 32);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&(QR | (query.flags & (0x7800 | RD)) | RA | flags | rcode as u16 & 0xf).to_be_bytes());
    out.extend_from_slice(&query.questions.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(edns.is_some() as u16).to_be_bytes());
    out.extend_from_slice(&query.bytes[12..query.question_end]);
    let question = query.question.as_ref();
    for (kind, ttl, data) in answers {
        out.extend_from_slice(&0xc00cu16.to_be_bytes()); // the question's name
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&question.map_or(IN, |q| q.class).to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    if let Some(edns) = edns {
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, if edns.dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
    }
    out
}

/// An answer with only the question when `answer` is too long for UDP to this client.
pub fn fit_udp(query: &Message, answer: Vec<u8>) -> Vec<u8> {
    if answer.len() <= query.udp_limit() {
        return answer;
    }
    match Message::parse(&answer) {
        Ok(parsed) => truncated(query, &parsed),
        Err(_) => reply_with(query, SERVFAIL, TC, &[]),
    }
}

/// `message` again without the records at these indexes (into `records`), its rcode `rcode`.
/// Removing bytes would move what later compression pointers point at, so every name is read
/// out and written again, compressed as RFC 1035 allows (owner names, and names inside the
/// data of RFC 1035's own types; RFC 3597 6).
pub fn without(message: &Message, drop: &[usize], rcode: u8) -> Vec<u8> {
    let kept: Vec<&Record> = message.records.iter().enumerate().filter(|(index, _)| !drop.contains(index)).map(|(_, record)| record).collect();
    let mut writer = Writer::default();
    writer.out.extend_from_slice(&message.id.to_be_bytes());
    writer.out.extend_from_slice(&((message.flags & !0xf) | rcode as u16 & 0xf).to_be_bytes());
    writer.out.extend_from_slice(&message.questions.min(1).to_be_bytes());
    for section in [Section::Answer, Section::Authority, Section::Additional] {
        writer.out.extend_from_slice(&(kept.iter().filter(|record| record.section == section).count() as u16).to_be_bytes());
    }
    if let (Some(question), true) = (&message.question, message.questions > 0) {
        writer.name(&question.labels, true);
        writer.out.extend_from_slice(&question.kind.to_be_bytes());
        writer.out.extend_from_slice(&question.class.to_be_bytes());
    }
    for record in kept {
        writer.name(&record.owner, true);
        writer.out.extend_from_slice(&record.kind.to_be_bytes());
        writer.out.extend_from_slice(&record.class.to_be_bytes());
        writer.out.extend_from_slice(&record.ttl.to_be_bytes());
        let length_at = writer.out.len();
        writer.out.extend_from_slice(&[0, 0]);
        if writer.data(message.bytes, record).is_none() {
            // Data that does not read as its type says: as it came (it has no names we know of).
            writer.out.truncate(length_at + 2);
            writer.out.extend_from_slice(message.data(record));
        }
        let length = (writer.out.len() - length_at - 2) as u16;
        writer.out[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
    }
    writer.out
}

#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    /// Where each name (lower case, as on the wire) written so far starts.
    names: HashMap<Vec<u8>, u16>,
}

impl Writer {
    fn name(&mut self, labels: &[Vec<u8>], compress: bool) {
        for index in 0..labels.len() {
            let mut key = Vec::new();
            for label in &labels[index..] {
                key.push(label.len() as u8);
                key.extend(label.iter().map(u8::to_ascii_lowercase));
            }
            if compress {
                if let Some(&offset) = self.names.get(&key) {
                    self.out.extend_from_slice(&(0xc000 | offset).to_be_bytes());
                    return;
                }
            }
            if self.out.len() < 0x4000 {
                self.names.entry(key).or_insert(self.out.len() as u16);
            }
            self.out.push(labels[index].len() as u8);
            self.out.extend_from_slice(&labels[index]);
        }
        self.out.push(0);
    }

    /// A record's data with the names in it read out of `message` and written again (None when
    /// it does not read as its type).
    fn data(&mut self, message: &[u8], record: &Record) -> Option<()> {
        let range = record.data.clone();
        let mut at = range.start;
        // (fixed bytes before the names, how many names, may they be compressed, the rest raw)
        let (before, names, compress) = match record.kind {
            2..=5 | 7..=9 | 12 => (0, 1, true), // NS, MD, MF, CNAME, MB, MG, MR, PTR
            6 => (0, 2, true),                  // SOA (then 20 bytes)
            14 => (0, 2, true),                 // MINFO
            15 => (2, 1, true),                 // MX
            17 => (0, 2, false),                // RP
            18 | 21 | 36 => (2, 1, false),      // AFSDB, RT, KX
            26 => (2, 2, false),                // PX
            33 => (6, 1, false),                // SRV
            39 => (0, 1, false),                // DNAME
            35 => {
                // NAPTR: order, preference, flags, services, regexp, replacement
                let mut end = at + 4;
                for _ in 0..3 {
                    end += 1 + *message.get(end)? as usize;
                }
                (end - at, 1, false)
            }
            _ => return None,
        };
        self.out.extend_from_slice(message.get(at..at + before)?);
        at += before;
        for _ in 0..names {
            let (labels, end) = read_name(message, at)?;
            if end > range.end {
                return None;
            }
            self.name(&labels, compress);
            at = end;
        }
        if at > range.end {
            return None;
        }
        self.out.extend_from_slice(&message[at..range.end]);
        Some(())
    }
}

// ---- this computer's DNS servers ----------------------------------------------------------

/// This computer's DNS servers, where the gateway's resolver sends what it does not answer
/// from this computer's resolver: COLLABO_SYSTEM_DNS ("IP[:port],...", for tests) when set,
/// else /etc/resolv.conf's nameservers (127.0.0.1 when it names none, as the C library does),
/// or on Windows those of the network adapters that are up. Read again every few seconds, as
/// networks change.
pub fn system_servers() -> Vec<SocketAddr> {
    static CACHE: Mutex<Option<(Instant, Vec<SocketAddr>)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
    if let Some((read, servers)) = cache.as_ref() {
        if read.elapsed() < Duration::from_secs(5) {
            return servers.clone();
        }
    }
    let servers = match std::env::var("COLLABO_SYSTEM_DNS") {
        Ok(list) => list.split(',').filter_map(|server| parse_server(server.trim())).collect(),
        Err(_) => platform_servers(),
    };
    *cache = Some((Instant::now(), servers.clone()));
    servers
}

/// "192.0.2.53", "192.0.2.53:5353", "2001:db8::1", "[2001:db8::1]:5353", "fe80::1%eth0".
fn parse_server(text: &str) -> Option<SocketAddr> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some(address);
    }
    let (ip, scope) = match text.trim_start_matches('[').trim_end_matches(']').split_once('%') {
        Some((ip, scope)) => (ip, Some(scope)),
        None => (text, None),
    };
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), PORT)),
        IpAddr::V6(v6) => {
            let scope = scope.map_or(0, scope_id);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(v6, PORT, 0, scope)))
        }
    }
}

#[cfg(unix)]
fn scope_id(scope: &str) -> u32 {
    if let Ok(index) = scope.parse() {
        return index;
    }
    let Ok(name) = std::ffi::CString::new(scope) else { return 0 };
    // SAFETY: a valid C string for the call's duration.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

#[cfg(not(unix))]
fn scope_id(scope: &str) -> u32 {
    scope.parse().unwrap_or(0)
}

/// resolv.conf's `nameserver` lines (read on Unix hosts; the tests run it everywhere).
#[cfg_attr(not(unix), allow(dead_code))]
fn resolv_conf_servers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            parse_server(words.next()?)
        })
        .collect()
}

#[cfg(unix)]
fn platform_servers() -> Vec<SocketAddr> {
    let servers = resolv_conf_servers(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    match servers.is_empty() {
        true => vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PORT)],
        false => servers,
    }
}

#[cfg(windows)]
fn platform_servers() -> Vec<SocketAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut servers: Vec<(u32, SocketAddr)> = Vec::new();
    // SAFETY: the buffer is as big as GetAdaptersAddresses says it needs (u64s, so aligned for
    // its structures); the list it writes there is read only while the buffer lives, through
    // the pointers it set, and each socket address only as far as its length says.
    unsafe {
        for _ in 0..3 {
            buffer = vec![0u64; (size as usize).div_ceil(8)];
            let status = GetAdaptersAddresses(0, flags, std::ptr::null(), buffer.as_mut_ptr().cast(), &mut size);
            match status {
                0 => break,
                ERROR_BUFFER_OVERFLOW => continue,
                _ => return Vec::new(),
            }
        }
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let this = &*adapter;
            if this.OperStatus == IfOperStatusUp {
                let mut server = this.FirstDnsServerAddress;
                while !server.is_null() {
                    let address = (*server).Address;
                    if let Some(found) = sockaddr(address.lpSockaddr as *const u8, address.iSockaddrLength) {
                        // fec0:0:0:ffff::1-3: Windows' placeholders where no server is known.
                        let placeholder = matches!(found.ip(), IpAddr::V6(v6) if v6.segments()[..4] == [0xfec0, 0, 0, 0xffff]);
                        if !placeholder {
                            servers.push((this.Ipv4Metric, found));
                        }
                    }
                    server = (*server).Next;
                }
            }
            adapter = this.Next;
        }
    }
    // The interface Windows itself would use first (the lowest metric) first.
    servers.sort_by_key(|(metric, _)| *metric);
    let mut unique: Vec<SocketAddr> = Vec::new();
    for (_, server) in servers {
        if !unique.contains(&server) {
            unique.push(server);
        }
    }
    unique
}

/// A SOCKADDR_IN or SOCKADDR_IN6, port 53.
#[cfg(windows)]
unsafe fn sockaddr(pointer: *const u8, length: i32) -> Option<SocketAddr> {
    if pointer.is_null() || length < 16 {
        return None;
    }
    let bytes = std::slice::from_raw_parts(pointer, length as usize);
    match u16::from_ne_bytes([bytes[0], bytes[1]]) {
        2 => Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7])), PORT)),
        23 if bytes.len() >= 28 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap());
            let scope = u32::from_ne_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(ip, PORT, 0, scope)))
        }
        _ => None,
    }
}

#[cfg(not(any(unix, windows)))]
fn platform_servers() -> Vec<SocketAddr> {
    Vec::new()
}

/// The port a question the guest puts to a server's port 53 really goes to: 53, unless
/// COLLABO_DNS_PORT moves it (for tests: an unprivileged server cannot have 53).
pub fn remote_port() -> u16 {
    std::env::var("COLLABO_DNS_PORT").ok().and_then(|port| port.trim().parse().ok()).unwrap_or(PORT)
}

// ---- one question, one answer ---------------------------------------------------------------

/// Over a stream (TCP): the question with its two-byte length, then the answer that comes back.
pub fn exchange_stream(stream: &mut (impl Read + Write), query: &[u8]) -> io::Result<Vec<u8>> {
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    stream.write_all(&framed)?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer)?;
    Ok(answer)
}

/// Over this computer's UDP: the first datagram that answers the question, by `deadline`.
pub fn exchange_udp(server: SocketAddr, query: &[u8], deadline: Instant) -> io::Result<Vec<u8>> {
    let parsed = Message::parse(query).map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = std::net::UdpSocket::bind(local)?;
    socket.connect(server)?;
    socket.send(query)?;
    let mut buffer = vec![0u8; 65535];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer"));
        }
        socket.set_read_timeout(Some(left))?;
        let read = match socket.recv(&mut buffer) {
            Ok(read) => read,
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer"))
            }
            Err(error) => return Err(error),
        };
        if parsed.answered_by(&buffer[..read]) {
            return Ok(buffer[..read].to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A question for `name` (`kind`), recursion desired, with EDNS (`udp`) or without.
    fn query(name: &str, kind: u16, udp: Option<u16>) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, udp.is_some() as u8];
        for label in name.split('.').filter(|label| !label.is_empty()) {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&IN.to_be_bytes());
        if let Some(size) = udp {
            message.extend_from_slice(&[0, 0, 41]);
            message.extend_from_slice(&size.to_be_bytes());
            message.extend_from_slice(&[0, 0, 0x80, 0, 0, 0]);
        }
        message
    }

    #[test]
    fn reads_a_query() {
        let bytes = query("WWW.Example.com", 15, Some(4096));
        let message = Message::parse(&bytes).unwrap();
        let question = message.one_question().unwrap();
        assert_eq!(question.name, "www.example.com");
        assert_eq!((question.kind, question.class), (15, IN));
        assert!(!message.is_response() && message.recursion_desired());
        let edns = message.edns().unwrap();
        assert!(edns.dnssec_ok);
        assert_eq!(edns.udp_size, 4096);
        assert_eq!(message.udp_limit(), UDP_MOST);
        let plain = query("example.com", 1, None);
        assert_eq!(Message::parse(&plain).unwrap().udp_limit(), 512);
        assert!(Message::parse(&plain[..20]).is_err());
        let root = query(".", 2, None);
        assert_eq!(Message::parse(&root).unwrap().one_question().unwrap().name, "");
    }

    #[test]
    fn pointers_only_lead_back() {
        // A name that points at itself.
        let mut bytes = query("a", 1, None);
        bytes.truncate(12);
        bytes.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(Message::parse(&bytes).is_err());
    }

    /// An answer to `query`: a CNAME to target.example.com, then its A records, then glue.
    fn answer(query: &[u8], addresses: &[[u8; 4]]) -> Vec<u8> {
        let mut out = query[..12].to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[7] = 1 + addresses.len() as u8;
        out[11] = 1;
        let question_end = Message::parse(query).unwrap().question_end;
        out.extend_from_slice(&query[12..question_end]);
        // CNAME → "target" + pointer to "example.com" (at 12 + 4 in "www.example.com")
        out.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 9, 6]);
        let target = out.len() - 1;
        out.extend_from_slice(b"target");
        out.extend_from_slice(&[0xc0, 16]);
        for address in addresses {
            out.extend_from_slice(&[0xc0, target as u8, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4]);
            out.extend_from_slice(address);
        }
        // An additional AAAA for target, pointing at its name inside the CNAME's data.
        out.extend_from_slice(&[0xc0, target as u8, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        out.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        out
    }

    #[test]
    fn drops_records_and_keeps_the_names() {
        let question = query("www.example.com", 1, None);
        let bytes = answer(&question, &[[10, 0, 0, 1], [93, 184, 216, 34]]);
        let message = Message::parse(&bytes).unwrap();
        assert!(Message::parse(&question).unwrap().answered_by(&bytes));
        assert_eq!(message.records.len(), 4);
        assert_eq!(name_text(&message.records[1].owner), "target.example.com");
        assert_eq!(message.address(&message.records[1]), Some("10.0.0.1".parse().unwrap()));

        // Without the first A record: everything after it moves, and still reads the same.
        let rewritten = without(&message, &[1], 0);
        let again = Message::parse(&rewritten).unwrap();
        assert_eq!(again.records.len(), 3);
        assert_eq!(again.question.as_ref().unwrap().name, "www.example.com");
        assert_eq!(again.records[0].kind, 5);
        let (cname, _) = read_name(again.bytes, again.records[0].data.start).unwrap();
        assert_eq!(name_text(&cname), "target.example.com");
        assert_eq!(again.address(&again.records[1]), Some("93.184.216.34".parse().unwrap()));
        assert_eq!(name_text(&again.records[2].owner), "target.example.com");
        assert_eq!(again.records[2].section, Section::Additional);
        assert_eq!(again.records[1].ttl, 256);
        // Compressed as before: no longer than the original less one record.
        assert!(rewritten.len() <= bytes.len() - 16);

        // NXDOMAIN, nothing left.
        let none = without(&message, &[0, 1, 2, 3], NXDOMAIN);
        let none = Message::parse(&none).unwrap();
        assert_eq!(none.rcode(), NXDOMAIN);
        assert!(none.records.is_empty());
    }

    #[test]
    fn rewrites_the_data_of_known_types() {
        // MX 10 mail.example.com (compressed against the question), SOA in the authority.
        let question = query("example.com", 15, None);
        let mut out = question.clone();
        out[2] = 0x81;
        out[7] = 1;
        out[9] = 1;
        out.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 9, 0, 10, 4]);
        out.extend_from_slice(b"mail");
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 32, 2]);
        out.extend_from_slice(b"ns");
        out.extend_from_slice(&[0xc0, 12, 4]);
        out.extend_from_slice(b"host");
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]);
        let message = Message::parse(&out).unwrap();
        let rewritten = without(&message, &[], 0);
        assert_eq!(rewritten, out, "the same compression gives the same bytes");
        let again = Message::parse(&rewritten).unwrap();
        let (exchange, _) = read_name(again.bytes, again.records[0].data.start + 2).unwrap();
        assert_eq!(name_text(&exchange), "mail.example.com");
    }

    #[test]
    fn replies_of_our_own() {
        let bytes = query("example.com", 1, Some(1232));
        let message = Message::parse(&bytes).unwrap();
        let out = reply(&message, 0, &[(A, 60, vec![93, 184, 216, 34])]);
        let parsed = Message::parse(&out).unwrap();
        assert!(parsed.is_response() && parsed.recursion_desired());
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.address(&parsed.records[0]), Some("93.184.216.34".parse().unwrap()));
        assert!(parsed.edns().unwrap().dnssec_ok);
        assert!(message.answered_by(&out));

        // Too long for UDP: the question and TC, nothing else.
        let many: Vec<(u16, u32, Vec<u8>)> = (0..100).map(|i| (A, 60, vec![10, 0, 0, i as u8])).collect();
        let long = reply(&Message::parse(&query("example.com", 1, None)).unwrap(), 0, &many);
        let plain = query("example.com", 1, None);
        let plain = Message::parse(&plain).unwrap();
        let cut = fit_udp(&plain, long);
        let cut = Message::parse(&cut).unwrap();
        assert!(cut.truncated());
        assert!(cut.records.is_empty());
    }

    #[test]
    fn an_answer_cut_in_the_middle_of_a_record() {
        let bytes = query("", 48, Some(1232));
        let message = Message::parse(&bytes).unwrap();
        let mut whole = reply(&message, 0, &[(48, 60, vec![1; 264]), (46, 60, vec![2; 286])]);
        whole.truncate(400);
        assert!(Message::parse(&whole).is_err());
        assert!(cut_short(&message, &whole).is_none(), "broken, and not said to be cut");
        whole[2] |= (TC >> 8) as u8;
        let cut = cut_short(&message, &whole).unwrap();
        let cut = Message::parse(&cut).unwrap();
        assert!(cut.truncated() && cut.rcode() == 0);
        assert!(cut.records.iter().all(|record| record.kind == OPT));
        whole[0] ^= 1;
        assert!(cut_short(&message, &whole).is_none(), "another question's");
    }

    #[test]
    fn servers_from_resolv_conf() {
        let text = "# comment\nnameserver 127.0.0.53\noptions edns0\nnameserver 2001:db8::1\nnameserver fe80::1%1\nsearch .\n";
        let servers = resolv_conf_servers(text);
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0], "127.0.0.53:53".parse().unwrap());
        assert_eq!(servers[1], "[2001:db8::1]:53".parse().unwrap());
        match servers[2] {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 1),
            _ => panic!("not IPv6"),
        }
        assert_eq!(parse_server("127.0.0.1:5353"), Some("127.0.0.1:5353".parse().unwrap()));
        assert_eq!(parse_server("nonsense"), None);
    }
}
