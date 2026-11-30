//! clientname.c: the client's address and its (reverse-looked-up, forward-checked) name,
//! both cached for the process, and the PROXY protocol header (v1 and v2) a load balancer
//! may send before the rsync greeting.

use crate::core::*;
use crate::rs::Rs;
use crate::socket::{gai_err, get_addr_info, get_name_info, AI_CANONNAME, AI_NUMERICHOST, NI_NAMEREQD, NI_NUMERICHOST, NI_NUMERICSERV};
use crate::{bail, bfmt};

const DEFAULT_NAME: &[u8] = b"UNKNOWN";
const PROXYV2SIG: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const PROXY_V2_SIG_SIZE: usize = 12;
const PROXY_V2_HEADER_SIZE: usize = PROXY_V2_SIG_SIZE + 1 + 1 + 2;
/// sizeof the C union: v2's header plus two 108-byte unix addresses.
const PROXY_HDR_SIZE: usize = PROXY_V2_HEADER_SIZE + 216;
const PROXY_V1_LINE: usize = 108;
const CMD_LOCAL: u8 = 0;
const CMD_PROXY: u8 = 1;
const PROXY_FAM_TCPV4: u8 = 0x11;
const PROXY_FAM_TCPV6: u8 = 0x21;
/// The C buffers are 100 bytes (strlcpy keeps 99).
const BUF_MAX: usize = 99;

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

/// strtol(s, &end, 10) on a NUL-less slice: (value, end index).
fn strtol10(s: &[u8], start: usize) -> (i64, usize) {
    let mut i = start;
    while i < s.len() && (s[i] == b' ' || (9..=13).contains(&s[i])) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut v: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
        i += 1;
    }
    if i == ds {
        return (0, start);
    }
    (if neg { -v } else { v }, i)
}

/// valid_ipaddr(): an IPv4 or IPv6 address (with a %scope when allowed)?
pub fn valid_ipaddr(s: &[u8], allow_scope: bool) -> bool {
    let hex = |c: u8| c.is_ascii_hexdigit();
    let mut i = 0usize;
    if s.contains(&b':') {
        let mut saw_double_colon = false;
        let mut ipv4_at_end = false;
        if at(s, 0) == b':' {
            i += 1;
            if at(s, i) != b':' {
                return false;
            }
            saw_double_colon = true;
            i += 1;
        }
        let mut count = 0;
        while count < 8 {
            if at(s, i) == 0 {
                return saw_double_colon;
            }
            if allow_scope && at(s, i) == b'%' {
                if saw_double_colon {
                    break;
                }
                return false;
            }
            if !s[i..].contains(&b':') && s[i..].contains(&b'.') {
                if (!saw_double_colon && count != 6) || (saw_double_colon && count > 6) {
                    return false;
                }
                ipv4_at_end = true;
                break;
            }
            // 1-4 hex digits.
            if !hex(at(s, i)) {
                return false;
            }
            i += 1;
            let mut n = 1;
            while hex(at(s, i)) {
                n += 1;
                if n > 4 {
                    return false;
                }
                i += 1;
            }
            if at(s, i) == b':' {
                i += 1;
                if at(s, i) == 0 {
                    return false;
                }
                if at(s, i) == b':' {
                    if saw_double_colon {
                        return false;
                    }
                    saw_double_colon = true;
                    i += 1;
                }
            }
            count += 1;
        }
        if !ipv4_at_end {
            if allow_scope && at(s, i) == b'%' {
                i += 1;
                while at(s, i).is_ascii_alphanumeric() {
                    i += 1;
                }
            }
            return at(s, i) == 0 && i > 0 && s[i - 1] != b'%';
        }
    }
    for k in 0..4 {
        if k > 0 {
            if at(s, i) != b'.' {
                return false;
            }
            i += 1;
        }
        let (n, end) = strtol10(s, i);
        if n > 255 || n < 0 || end <= i || end > i + 3 {
            return false;
        }
        i = end;
    }
    at(s, i) == 0
}

fn truncate_buf(mut b: Bytes) -> Bytes {
    b.truncate(BUF_MAX);
    b
}

/// compare_addrinfo_sockaddr(): false when identical (like strcmp's 0).
fn addrinfo_differs(me: &mut Rs, ai: &crate::socket::AddrInfo, ss: &libc::sockaddr_storage) -> bool {
    let fn_ = "compare_addrinfo_sockaddr";
    let ss_family = ss.ss_family as i32;
    if ai.family != ss_family {
        me.rprintf(FLOG, bfmt!("{}: response family {} != {}\n", fn_, ai.family, ss_family));
        return true;
    }
    unsafe {
        if ss_family == libc::AF_INET {
            let a = &*(ss as *const _ as *const libc::sockaddr_in);
            let b = &*(&ai.addr as *const _ as *const libc::sockaddr_in);
            return a.sin_addr.s_addr != b.sin_addr.s_addr;
        }
        if ss_family == libc::AF_INET6 {
            if (ai.addrlen as usize) < std::mem::size_of::<libc::sockaddr_in6>() {
                me.rprintf(FLOG, bfmt!("{}: too short sockaddr_in6; length={}\n", fn_, ai.addrlen));
                return true;
            }
            let a = &*(ss as *const _ as *const libc::sockaddr_in6);
            let b = &*(&ai.addr as *const _ as *const libc::sockaddr_in6);
            if a.sin6_addr.s6_addr != b.sin6_addr.s6_addr {
                return true;
            }
            return a.sin6_scope_id != b.sin6_scope_id;
        }
    }
    true
}

impl Rs {
    /// client_sockaddr(): the peer's address, an IPv4-mapped IPv6 one turned back into
    /// IPv4.
    fn client_sockaddr(&mut self, fd: i32) -> R<(libc::sockaddr_storage, libc::socklen_t)> {
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe { libc::getpeername(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) } != 0 {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("getpeername on fd{} failed", fd));
            bail!(RERR_SOCKETIO);
        }
        if ss.ss_family as i32 == libc::AF_INET6 {
            let sin6 = unsafe { *(&ss as *const _ as *const libc::sockaddr_in6) };
            let a = sin6.sin6_addr.s6_addr;
            if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
                let mut out: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let sin = unsafe { &mut *(&mut out as *mut _ as *mut libc::sockaddr_in) };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = sin6.sin6_port;
                sin.sin_addr.s_addr = u32::from_ne_bytes([a[12], a[13], a[14], a[15]]);
                return Ok((out, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t));
            }
        }
        Ok((ss, len))
    }

    /// client_addr(): the client's IP address as a string (cached).
    pub fn client_addr(&mut self, fd: i32) -> R<Bytes> {
        if !self.ds.ipaddr_buf.is_empty() {
            return Ok(self.ds.ipaddr_buf.clone());
        }
        if self.o.am_daemon < 0 {
            // A daemon over --rsh: the remote shell's environment says who it is.
            let mut b = b"0.0.0.0".to_vec();
            for v in ["REMOTE_HOST", "SSH_CONNECTION", "SSH_CLIENT", "SSH2_CLIENT"] {
                if let Some(e) = std::env::var_os(v) {
                    use std::os::unix::ffi::OsStrExt;
                    b = truncate_buf(e.as_bytes().to_vec());
                    if let Some(p) = b.iter().position(|&c| c == b' ') {
                        b.truncate(p);
                    }
                    break;
                }
            }
            self.ds.ipaddr_buf = b.clone();
            if valid_ipaddr(&b, true) {
                return Ok(b);
            }
        }
        let (ss, len) = self.client_sockaddr(fd)?;
        if let Ok(h) = get_name_info(&ss as *const _ as *const libc::sockaddr, len, NI_NUMERICHOST, false) {
            self.ds.ipaddr_buf = truncate_buf(h);
        }
        Ok(self.ds.ipaddr_buf.clone())
    }

    /// client_name(): the client's DNS name (cached), "UNKNOWN" when anything goes wrong,
    /// including a forward lookup that doesn't lead back to the address.
    pub fn client_name(&mut self, ipaddr: &[u8]) -> Bytes {
        if !self.ds.name_buf.is_empty() {
            return self.ds.name_buf.clone();
        }
        self.ds.name_buf = DEFAULT_NAME.to_vec();
        if ipaddr == b"0.0.0.0" {
            return self.ds.name_buf.clone();
        }
        let answer = match get_addr_info(Some(ipaddr), None, 0, libc::SOCK_STREAM, AI_NUMERICHOST) {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => return self.ds.name_buf.clone(),
            Err(e) => {
                self.rprintf(FLOG, bfmt!("malformed address {}: {}\n", Bs(ipaddr), gai_err(e)));
                return self.ds.name_buf.clone();
            }
        };
        let a = &answer[0];
        let ss_len = match a.family {
            libc::AF_INET => std::mem::size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>(),
            _ => {
                // NOISY_DEATH
                self.rprintf(FERROR, b"Unknown ai_family value\n".to_vec());
                std::process::exit(RERR_UNSUPPORTED);
            }
        };
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        unsafe { std::ptr::copy_nonoverlapping(&a.addr as *const _ as *const u8, &mut ss as *mut _ as *mut u8, ss_len) };
        match get_name_info(&ss as *const _ as *const libc::sockaddr, ss_len as libc::socklen_t, NI_NAMEREQD | NI_NUMERICSERV, true) {
            Err(e) => {
                self.ds.name_buf = DEFAULT_NAME.to_vec();
                self.rprintf(FLOG, bfmt!("name lookup failed for {}: {}\n", Bs(ipaddr), gai_err(e)));
            }
            Ok(n) => {
                self.ds.name_buf = truncate_buf(n);
                self.check_name(ipaddr, &ss);
            }
        }
        self.ds.name_buf.clone()
    }

    /// check_name(): the forward lookup of name_buf must give back the address, or we
    /// may be being spoofed (then the name becomes "UNKNOWN").
    fn check_name(&mut self, ipaddr: &[u8], ss: &libc::sockaddr_storage) {
        let name = self.ds.name_buf.clone();
        let res0 = match get_addr_info(Some(&name), None, ss.ss_family as i32, libc::SOCK_STREAM, AI_CANONNAME) {
            Ok(r) => r,
            Err(e) => {
                self.rprintf(FLOG, bfmt!("forward name lookup for {} failed: {}\n", Bs(&name), gai_err(e)));
                self.ds.name_buf = DEFAULT_NAME.to_vec();
                return;
            }
        };
        let mut found = false;
        for r in &res0 {
            if !addrinfo_differs(self, r, ss) {
                found = true;
                break;
            }
        }
        if res0.is_empty() {
            self.rprintf(FLOG, bfmt!("no known address for \"{}\": spoofed address?\n", Bs(&name)));
            self.ds.name_buf = DEFAULT_NAME.to_vec();
        } else if !found {
            self.rprintf(FLOG, bfmt!("{} is not a known address for \"{}\": spoofed address?\n", Bs(ipaddr), Bs(&name)));
            self.ds.name_buf = DEFAULT_NAME.to_vec();
        }
    }

    /// log_formatted()'s %a: client_addr(0), an exit recorded for the next fallible call.
    pub fn client_addr_cached(&mut self) -> Bytes {
        match self.client_addr(0) {
            Ok(a) => a,
            Err(e) => {
                self.set_pending_exit(e);
                self.ds.ipaddr_buf.clone()
            }
        }
    }

    /// log_formatted()'s %h: client_name(client_addr(0)).
    pub fn client_name_cached(&mut self) -> Bytes {
        let a = self.client_addr_cached();
        self.client_name(&a)
    }

    /// read_proxy_protocol_header(): a PROXY v1 line or v2 block; the source address it
    /// carries becomes the client address.  Ok(false) for a bad header.
    pub fn read_proxy_protocol_header(&mut self, fd: i32) -> R<bool> {
        let mut hdr = vec![0u8; PROXY_HDR_SIZE];
        self.read_buf(fd, &mut hdr[..PROXY_V2_SIG_SIZE])?;
        if &hdr[..PROXY_V2_SIG_SIZE] == PROXYV2SIG {
            self.read_buf(fd, &mut hdr[PROXY_V2_SIG_SIZE..PROXY_V2_HEADER_SIZE])?;
            let ver_cmd = hdr[PROXY_V2_SIG_SIZE];
            let fam = hdr[PROXY_V2_SIG_SIZE + 1];
            let ver = (ver_cmd & 0xf0) >> 4;
            let cmd = ver_cmd & 0x0f;
            let size = ((hdr[PROXY_V2_SIG_SIZE + 2] as usize) << 8) + hdr[PROXY_V2_SIG_SIZE + 3] as usize;
            if ver != 2 || size + PROXY_V2_HEADER_SIZE > PROXY_HDR_SIZE {
                return Ok(false);
            }
            self.read_buf(fd, &mut hdr[PROXY_V2_HEADER_SIZE..PROXY_V2_HEADER_SIZE + size])?;
            let addr = &hdr[PROXY_V2_HEADER_SIZE..];
            return Ok(match cmd {
                CMD_PROXY => match fam {
                    PROXY_FAM_TCPV4 => {
                        if size != 12 {
                            return Ok(false);
                        }
                        self.ds.ipaddr_buf = ntop(libc::AF_INET, &addr[..4]);
                        valid_ipaddr(&self.ds.ipaddr_buf, false)
                    }
                    PROXY_FAM_TCPV6 => {
                        if size != 36 {
                            return Ok(false);
                        }
                        self.ds.ipaddr_buf = ntop(libc::AF_INET6, &addr[..16]);
                        valid_ipaddr(&self.ds.ipaddr_buf, false)
                    }
                    // An unsupported protocol: ignore the proxy data and accept the
                    // connection as a normal socket address.
                    _ => true,
                },
                CMD_LOCAL => true,
                _ => false,
            });
        }
        if &hdr[..5] == b"PROXY" {
            let mut line: Bytes = hdr[..PROXY_V2_SIG_SIZE].to_vec();
            if !line.contains(&b'\n') {
                loop {
                    let mut c = [0u8; 1];
                    self.read_buf(fd, &mut c)?;
                    line.push(c[0]);
                    if c[0] == b'\n' {
                        break;
                    }
                    if line.len() >= PROXY_V1_LINE - 1 {
                        return Ok(false);
                    }
                }
            }
            // The line must end in "\r\n" (with nothing after it).
            let line = till_nul(&line).to_vec();
            let endc = match line.iter().position(|&c| c == b'\r') {
                Some(e) => e,
                None => return Ok(false),
            };
            if at(&line, endc + 1) != b'\n' || endc + 2 != line.len() {
                return Ok(false);
            }
            let l = &line[..endc];
            let mut p = 5;
            if !(at(l, p) == b' ' || (9..=13).contains(&at(l, p))) {
                return Ok(false);
            }
            p += 1;
            if l[p..].starts_with(b"TCP4") || l[p..].starts_with(b"TCP6") {
                p += 4;
            } else if l[p..].starts_with(b"UNKNOWN") {
                return Ok(true);
            } else {
                return Ok(false);
            }
            if !(at(l, p) == b' ' || (9..=13).contains(&at(l, p))) {
                return Ok(false);
            }
            p += 1;
            let field = |p: usize| -> Option<(Bytes, usize)> {
                let sp = l[p..].iter().position(|&c| c == b' ')?;
                Some((l[p..p + sp].to_vec(), p + sp + 1))
            };
            let (src, p) = match field(p) {
                Some(f) => f,
                None => return Ok(false),
            };
            if !valid_ipaddr(&src, false) {
                return Ok(false);
            }
            self.ds.ipaddr_buf = truncate_buf(src);
            let (dst, p) = match field(p) {
                Some(f) => f,
                None => return Ok(false),
            };
            if !valid_ipaddr(&dst, false) {
                return Ok(false);
            }
            let (sport, p) = match field(p) {
                Some(f) => f,
                None => return Ok(false),
            };
            let port_ok = |s: &[u8]| {
                let (v, end) = strtol10(s, 0);
                end == s.len() && v != 0
            };
            if !port_ok(&sport) || !port_ok(&l[p..]) {
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false)
    }
}

/// inet_ntop() of a raw address.
pub fn ntop(af: i32, a: &[u8]) -> Bytes {
    let mut buf = [0 as libc::c_char; 100];
    let p = unsafe { crate::socket::inet_ntop(af, a.as_ptr() as *const libc::c_void, buf.as_mut_ptr(), buf.len() as libc::socklen_t) };
    if p.is_null() {
        return Vec::new();
    }
    unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_bytes().to_vec()
}
