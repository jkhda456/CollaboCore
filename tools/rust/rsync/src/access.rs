//! access.c: "hosts allow" / "hosts deny" (and "proxy protocol hosts") matching — host
//! name wildcards (with an optional forward lookup of the configured name), @netgroups,
//! and addresses with a /bits or /mask.

use crate::core::*;
use crate::rs::Rs;
use crate::socket::{gai_err, get_addr_info, inet_pton, AddrInfo, AI_NUMERICHOST};
use crate::bfmt;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
extern "C" {
    fn innetgr(netgroup: *const libc::c_char, host: *const libc::c_char, user: *const libc::c_char, domain: *const libc::c_char) -> libc::c_int;
}

/// The address bytes of an AF_INET/AF_INET6 result.
fn addr_bytes(ai: &AddrInfo) -> Option<Vec<u8>> {
    unsafe {
        match ai.family {
            libc::AF_INET => Some((*(&ai.addr as *const _ as *const libc::sockaddr_in)).sin_addr.s_addr.to_ne_bytes().to_vec()),
            libc::AF_INET6 => Some((*(&ai.addr as *const _ as *const libc::sockaddr_in6)).sin6_addr.s6_addr.to_vec()),
            _ => None,
        }
    }
}

fn scope_id(ai: &AddrInfo) -> u32 {
    unsafe { (*(&ai.addr as *const _ as *const libc::sockaddr_in6)).sin6_scope_id }
}

fn match_binary(b1: &[u8], b2: &[u8], mask: &[u8], addrlen: usize) -> bool {
    (0..addrlen).all(|i| (b1[i] ^ b2[i]) & mask[i] == 0)
}

fn make_mask(mask: &mut [u8], plen: i64, addrlen: usize) {
    let w = (plen >> 3) as usize;
    let b = (plen & 7) as u32;
    for m in mask.iter_mut().take(w.min(addrlen)) {
        *m = 0xff;
    }
    if w < addrlen {
        mask[w] = (0xffu32 << (8 - b)) as u8;
    }
    for m in mask.iter_mut().take(addrlen).skip(w + 1) {
        *m = 0;
    }
}

impl Rs {
    /// match_hostname(): the (reverse-DNS) host name against a wildcard token, then,
    /// with "forward lookup", the token's addresses against the client's.  `host` None is
    /// undetermined_hostname ("reverse lookup" off); a forward match then names it.
    fn match_hostname(&mut self, host: &mut Option<Bytes>, addr: &[u8], tok: &[u8], deny: bool) -> bool {
        let h: Bytes = host.clone().unwrap_or_else(|| crate::clientserver::UNDETERMINED_HOSTNAME.to_vec());
        if h.is_empty() {
            return false;
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        if tok.first() == Some(&b'@') && tok.len() > 1 {
            let g = cstr(&tok[1..]);
            let hc = cstr(&h);
            return unsafe { innetgr(g.as_ptr(), hc.as_ptr(), std::ptr::null(), std::ptr::null()) } != 0;
        }
        if crate::wildmatch::iwildmatch(tok, &h) {
            return true;
        }
        if !self.ds.allow_forward_dns {
            return false;
        }
        // Quietly not a host name: an address, or a wildcarded entry.
        if tok.iter().all(|c| b".0123456789".contains(c)) || tok.iter().any(|c| b":/*?[".contains(c)) {
            return false;
        }
        let res0 = match get_addr_info(Some(tok), None, libc::AF_UNSPEC, libc::SOCK_STREAM, 0) {
            Ok(r) => r,
            // A deny-list name we cannot resolve fails closed (we can't prove the peer
            // isn't it); an allow-list one is just not a match.
            Err(_) => return deny,
        };
        let resa = get_addr_info(Some(addr), None, libc::AF_UNSPEC, libc::SOCK_STREAM, AI_NUMERICHOST).ok().and_then(|v| v.into_iter().next());
        let resa = match resa {
            Some(r) => r,
            None => return false,
        };
        let a = match addr_bytes(&resa) {
            Some(a) => a,
            None => return false,
        };
        for res in &res0 {
            if res.family != resa.family {
                continue;
            }
            if res.family == libc::AF_INET6 {
                let rs = scope_id(res);
                if rs != 0 && scope_id(&resa) != rs {
                    continue;
                }
            }
            let t = match addr_bytes(res) {
                Some(t) => t,
                None => continue,
            };
            if a == t {
                // With reverse lookups off, the configured name beats UNDETERMINED.
                if host.is_none() {
                    *host = Some(tok.to_vec());
                }
                return true;
            }
        }
        false
    }

    /// match_address(): an address token, optionally with /bits or /netmask.
    fn match_address(&mut self, addr: &[u8], tok: &[u8]) -> bool {
        if addr.is_empty() {
            return false;
        }
        let (t, p): (&[u8], Option<&[u8]>) = match tok.iter().position(|&c| c == b'/') {
            Some(i) => (&tok[..i], Some(&tok[i + 1..])),
            None => (tok, None),
        };
        // Quietly not an address: a host name.
        if !t.iter().all(|c| b".0123456789".contains(c)) && !t.contains(&b':') {
            return false;
        }
        let resa = match get_addr_info(Some(addr), None, libc::AF_UNSPEC, libc::SOCK_STREAM, AI_NUMERICHOST) {
            Ok(r) if !r.is_empty() => r.into_iter().next().unwrap(),
            _ => return false,
        };
        let rest = match get_addr_info(Some(t), None, libc::AF_UNSPEC, libc::SOCK_STREAM, AI_NUMERICHOST) {
            Ok(r) if !r.is_empty() => r.into_iter().next().unwrap(),
            Ok(_) => return false,
            Err(e) => {
                self.rprintf(FLOG, bfmt!("error matching address {}: {}\n", Bs(t), gai_err(e)));
                return false;
            }
        };
        if rest.family != resa.family {
            return false;
        }
        let addrlen = match resa.family {
            libc::AF_INET => 4,
            libc::AF_INET6 => {
                let ts = scope_id(&rest);
                if ts != 0 && scope_id(&resa) != ts {
                    return false;
                }
                16
            }
            _ => {
                self.rprintf(FLOG, bfmt!("unknown family {}\n", rest.family));
                return false;
            }
        };
        let a = addr_bytes(&resa).unwrap();
        let tb = addr_bytes(&rest).unwrap();
        let mut mask = [0u8; 16];
        let mut bits: i64 = -1;
        match p {
            Some(p) => {
                let pc = cstr(p);
                if unsafe { inet_pton(resa.family, pc.as_ptr(), mask.as_mut_ptr() as *mut libc::c_void) } <= 0 {
                    // strtol(): the whole rest must be the number.
                    let s = String::from_utf8_lossy(p);
                    let s = s.trim_start();
                    let ok = !p.is_empty() && {
                        let d = s.strip_prefix(['+', '-']).unwrap_or(s);
                        !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
                    };
                    if !ok {
                        self.rprintf(FLOG, bfmt!("malformed mask in {}\n", Bs(tok)));
                        return false;
                    }
                    bits = s.parse::<i64>().unwrap_or(i64::MAX);
                    if bits == 0 {
                        return true;
                    }
                    if bits < 0 || bits > (addrlen as i64) << 3 {
                        self.rprintf(FLOG, bfmt!("malformed mask in {}\n", Bs(tok)));
                        return false;
                    }
                }
            }
            None => bits = 128,
        }
        if bits >= 0 {
            make_mask(&mut mask, bits, addrlen);
        }
        match_binary(&a, &tb, &mask, addrlen)
    }

    fn access_match(&mut self, list: &[u8], addr: &[u8], host: &mut Option<Bytes>, deny: bool) -> bool {
        let list2 = list.to_ascii_lowercase();
        for tok in list2.split(|&c| c == b' ' || c == b',' || c == b'\t').filter(|t| !t.is_empty()) {
            if self.match_hostname(host, addr, tok, deny) || self.match_address(addr, tok) {
                return true;
            }
        }
        false
    }

    /// allow_access(): the module's allow/deny lists against the client.
    pub fn allow_access(&mut self, addr: &[u8], host: &mut Option<Bytes>, i: i32) -> bool {
        let allow_list = Some(self.lp_hosts_allow(i)).filter(|l| !l.is_empty());
        let deny_list = Some(self.lp_hosts_deny(i)).filter(|l| !l.is_empty());
        self.ds.allow_forward_dns = self.lp_forward_lookup(i);
        // An allow-list match always allows access.
        if let Some(a) = &allow_list {
            if self.access_match(a, addr, host, false) {
                return true;
            }
            // An allow-list without a deny-list refuses the rest.
            if deny_list.is_none() {
                return false;
            }
        }
        // A deny-list match (past any allow-list) always refuses access.
        if let Some(d) = &deny_list {
            if self.access_match(d, addr, host, true) {
                return false;
            }
        }
        true
    }

    /// allow_proxy_protocol_peer(): may this peer send a PROXY header?
    pub fn allow_proxy_protocol_peer(&mut self, list: &[u8], addr: &[u8], host: &mut Option<Bytes>) -> bool {
        if list.is_empty() {
            return false;
        }
        self.ds.allow_forward_dns = false;
        self.access_match(list, addr, host, false)
    }
}
