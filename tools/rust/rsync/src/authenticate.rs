//! authenticate.c: the daemon's challenge/response login ("auth users", "secrets file")
//! and the client's answer (--password-file, $RSYNC_PASSWORD, or a prompt).

use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

extern "C" {
    fn getpass(prompt: *const libc::c_char) -> *mut libc::c_char;
}

/// base64_encode(): the simple bit-at-a-time encoder (with '=' padding when asked).
pub fn base64_encode(buf: &[u8], pad: bool) -> Bytes {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let len = buf.len();
    let bytes = (len * 8 + 5) / 6;
    let mut out = Vec::with_capacity(bytes + 3);
    for i in 0..bytes {
        let byte_offset = (i * 6) / 8;
        let bit_offset = (i * 6) % 8;
        let idx = if bit_offset < 3 {
            (buf[byte_offset] >> (2 - bit_offset)) & 0x3F
        } else {
            let mut x = (buf[byte_offset] << (bit_offset - 2)) & 0x3F;
            if byte_offset + 1 < len {
                x |= buf[byte_offset + 1] >> (8 - (bit_offset - 2));
            }
            x
        };
        out.push(B64[idx as usize]);
    }
    while pad && out.len() % 4 != 0 {
        out.push(b'=');
    }
    out
}

/// 32 bytes from the kernel CSPRNG.
fn get_random_bytes(buf: &mut [u8]) -> bool {
    let fd = unsafe { libc::open(b"/dev/urandom\0".as_ptr() as *const libc::c_char, libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    let mut got = 0;
    while got < buf.len() {
        let n = unsafe { libc::read(fd, buf[got..].as_mut_ptr() as *mut libc::c_void, buf.len() - got) };
        if n <= 0 {
            break;
        }
        got += n as usize;
    }
    unsafe { libc::close(fd) };
    got == buf.len()
}

/// The "line"s fgets(line, 1024, fh) would return (a long line comes in pieces), each cut
/// at a NUL as the string functions after it see it.
fn fgets_lines(data: &[u8], size: usize) -> Vec<Bytes> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let mut j = i;
        while j < data.len() && j - i < size - 1 {
            j += 1;
            if data[j - 1] == b'\n' {
                break;
            }
        }
        out.push(till_nul(&data[i..j]).to_vec());
        i = j;
    }
    out
}

/// conf_strtok() (util1.c) over a whole string: split on whitespace and commas, or, when
/// the value starts with a comma, on commas alone (trimming each token).  No empty tokens.
pub fn conf_tokens(s: &[u8]) -> Vec<Bytes> {
    let is_space = |c: u8| c == b' ' || (9..=13).contains(&c);
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let s = &s[i..];
    if s.first() == Some(&b',') {
        return s[1..]
            .split(|&c| c == b',')
            .map(|t| {
                let a = t.iter().position(|&c| !is_space(c)).unwrap_or(t.len());
                let b = t.iter().rposition(|&c| !is_space(c)).map_or(a, |p| p + 1);
                t[a..b.max(a)].to_vec()
            })
            .filter(|t| !t.is_empty())
            .collect();
    }
    s.split(|&c| b" ,\t\r\n".contains(&c)).filter(|t| !t.is_empty()).map(|t| t.to_vec()).collect()
}

fn force_memzero(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { std::ptr::write_volatile(x, 0) };
    }
}

impl Rs {
    /// gen_challenge(): base64 of a digest over 32 random bytes plus addr, time and pid.
    fn gen_challenge(&mut self, addr: &[u8]) -> R<Bytes> {
        let mut input = [0u8; 32];
        let a = &addr[..addr.len().min(16)];
        input[..a.len()].copy_from_slice(a);
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        unsafe { libc::gettimeofday(&mut tv, std::ptr::null_mut()) };
        input[16..20].copy_from_slice(&(tv.tv_sec as u32).to_le_bytes());
        input[20..24].copy_from_slice(&(tv.tv_usec as u32).to_le_bytes());
        input[24..28].copy_from_slice(&(unsafe { libc::getpid() } as u32).to_le_bytes());
        let num = self.ds.auth_csum_num;
        let len = self.sum_init(Some(num), 0)?;
        let mut rnd = [0u8; 32];
        if get_random_bytes(&mut rnd) {
            self.sum_update(&rnd);
        } else {
            self.rprintf(FWARNING, b"gen_challenge: /dev/urandom unavailable, falling back to time-based challenge\n".to_vec());
        }
        self.sum_update(&input);
        let digest = self.sum_end();
        Ok(base64_encode(&digest[..len.min(digest.len())], false))
    }

    /// generate_hash(): base64 of the digest of password + challenge.
    fn generate_hash(&mut self, input: &[u8], challenge: &[u8]) -> R<Bytes> {
        let num = self.ds.auth_csum_num;
        let len = self.sum_init(Some(num), 0)?;
        self.sum_update(input);
        self.sum_update(challenge);
        let buf = self.sum_end();
        Ok(base64_encode(&buf[..len.min(buf.len())], false))
    }

    /// check_secret(): find the user's (or @group's) line in the secrets file and check
    /// the response; the error, or None when it matched.
    fn check_secret(&mut self, module: i32, user: &[u8], group: Option<&[u8]>, challenge: &[u8], pass: &[u8]) -> R<Option<&'static str>> {
        let fname = self.lp_secrets_file(module);
        // A planted symlink would be followed and the strict-modes check would run on
        // its target: refuse symlinks not owned by uid 0 or our euid.
        if fname.is_empty() {
            return Ok(Some("no secrets file"));
        }
        let fd = self.open_no_attacker_symlinks(&fname, libc::O_RDONLY, 0);
        if fd < 0 {
            return Ok(Some("no secrets file"));
        }
        let mut st = crate::syscall::zstat();
        let mut ok = true;
        if self.do_fstat(fd, &mut st) == -1 {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("fstat({})", Bs(&fname)));
            ok = false;
        } else if self.lp_strict_modes(module) {
            if st.st_mode & 0o6 != 0 {
                self.rprintf(FLOG, b"secrets file must not be other-accessible (see strict modes option)\n".to_vec());
                ok = false;
            } else if unsafe { libc::getuid() } == 0 && st.st_uid != 0 {
                self.rprintf(FLOG, b"secrets file must be owned by root when running as root (see strict modes)\n".to_vec());
                ok = false;
            }
        }
        if !ok {
            unsafe { libc::close(fd) };
            return Ok(Some("ignoring secrets file"));
        }
        if user.first() == Some(&b'#') {
            // Reject an attempt to match a comment.
            unsafe { libc::close(fd) };
            return Ok(Some("invalid username"));
        }
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
            if n <= 0 {
                break;
            }
            data.extend_from_slice(&chunk[..n as usize]);
        }
        unsafe { libc::close(fd) };
        let mut user: Option<&[u8]> = Some(user);
        let mut group: Option<&[u8]> = group;
        let mut err: Option<&'static str> = Some("secret not found");
        let mut lines = fgets_lines(&data, 1024);
        force_memzero(&mut data);
        for line in lines.iter() {
            if user.is_none() && group.is_none() {
                break;
            }
            // strtok(line, "\n\r"): the first run without CR/LF.
            let a = match line.iter().position(|&c| c != b'\n' && c != b'\r') {
                Some(a) => a,
                None => continue,
            };
            let b = line[a..].iter().position(|&c| c == b'\n' || c == b'\r').map_or(line.len(), |p| a + p);
            let mut s = &line[a..b];
            let is_group = s.first() == Some(&b'@');
            if is_group {
                s = &s[1..];
            }
            let want = if is_group { group } else { user };
            let w = match want {
                Some(w) => w,
                None => continue,
            };
            if !s.starts_with(w) || s.get(w.len()) != Some(&b':') {
                continue;
            }
            let mut pass2 = self.generate_hash(&s[w.len() + 1..], challenge)?;
            let matched = pass == pass2.as_slice();
            force_memzero(&mut pass2);
            if matched {
                err = None;
                break;
            }
            err = Some("password mismatch");
            // Don't look for the name again.
            if is_group {
                group = None;
            } else {
                user = None;
            }
        }
        for l in lines.iter_mut() {
            force_memzero(l);
        }
        Ok(err)
    }

    /// getpassf(): the first line of the --password-file ("-" is stdin).
    fn getpassf(&mut self, filename: Option<&[u8]>) -> R<Option<Bytes>> {
        let filename = match filename {
            Some(f) => f.to_vec(),
            None => return Ok(None),
        };
        let mut buffer: Vec<u8> = Vec::new();
        if filename == b"-" {
            // fgets(buffer, 512, stdin)
            loop {
                if buffer.len() >= 511 {
                    break;
                }
                let mut c = 0u8;
                if unsafe { libc::read(0, &mut c as *mut u8 as *mut libc::c_void, 1) } != 1 {
                    break;
                }
                buffer.push(c);
                if c == b'\n' {
                    break;
                }
            }
        } else {
            // Its first line goes to the daemon, so a planted symlink would leak the
            // target's content: refuse symlinks not owned by uid 0 or our euid.
            let fd = self.open_no_attacker_symlinks(&filename, libc::O_RDONLY, 0);
            if fd < 0 {
                let e = errno();
                self.rsyserr(FERROR, e, &bfmt!("could not open password file {}", Bs(&filename)));
                bail!(RERR_SYNTAX);
            }
            let mut st = crate::syscall::zstat();
            if self.do_fstat(fd, &mut st) == -1 {
                let e = errno();
                self.rsyserr(FERROR, e, &bfmt!("fstat({})", Bs(&filename)));
                bail!(RERR_SYNTAX);
            }
            if st.st_mode & 0o6 != 0 {
                self.rprintf(FERROR, b"ERROR: password file must not be other-accessible\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            if unsafe { libc::getuid() } == 0 && st.st_uid != 0 {
                self.rprintf(FERROR, b"ERROR: password file must be owned by root when running as root\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            buffer = vec![0u8; 511];
            let n = unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut libc::c_void, 511) };
            unsafe { libc::close(fd) };
            buffer.truncate(n.max(0) as usize);
        }
        let b = till_nul(&buffer);
        let end = b.iter().position(|&c| c == b'\n' || c == b'\r').unwrap_or(b.len());
        if end > 0 {
            let p = b[..end].to_vec();
            force_memzero(&mut buffer);
            return Ok(Some(p));
        }
        self.rprintf(FERROR, bfmt!("ERROR: failed to read a password from {}\n", Bs(&filename)));
        bail!(RERR_SYNTAX);
    }

    /// auth_server(): None when authentication failed, Some("") for anonymous access,
    /// otherwise the user name.  `leader` starts the challenge line.
    pub fn auth_server(&mut self, f_in: i32, f_out: i32, module: i32, host: &[u8], addr: &[u8], leader: &[u8]) -> R<Option<Bytes>> {
        let users = self.lp_auth_users(module);
        // No auth list: anyone may come in.
        if users.is_empty() {
            return Ok(Some(Vec::new()));
        }
        self.ds.auth_csum_num = self.negotiate_daemon_auth(f_out, false)?;
        let name = self.lp_name(module);
        // The operator's minimum digest ("auth digest"): lower rank is stronger.
        let min_digest = self.lp_auth_digest(module);
        if !min_digest.is_empty() {
            let floor_rank = crate::checksum::auth_digest_rank(&min_digest);
            let nn = self.cs.valid_auth_checksums.negotiated.map(|i| self.cs.valid_auth_checksums.list[i].name).unwrap_or("");
            let got_rank = crate::checksum::auth_digest_rank(nn.as_bytes());
            if floor_rank < 0 {
                self.rprintf(
                    FLOG,
                    bfmt!(
                        "auth failed on module {} from {} ({}): the configured 'auth digest = {}' is not a supported digest on this build\n",
                        Bs(&name), Bs(host), Bs(addr), Bs(&min_digest)
                    ),
                );
                return Ok(None);
            }
            if got_rank < 0 || got_rank > floor_rank {
                self.rprintf(
                    FLOG,
                    bfmt!(
                        "auth failed on module {} from {} ({}): negotiated auth digest {} is weaker than the required 'auth digest = {}'\n",
                        Bs(&name), Bs(host), Bs(addr), nn, Bs(&min_digest)
                    ),
                );
                return Ok(None);
            }
        }
        let mut challenge = self.gen_challenge(addr)?;
        let mut l = leader.to_vec();
        l.extend_from_slice(&challenge);
        l.push(b'\n');
        self.io_printf(f_out, &l)?;
        let line = self.read_line_old(f_in, BIGPATHBUFLEN, false)?;
        let (user, mut pass) = match line.as_ref().and_then(|l| l.iter().position(|&c| c == b' ').map(|p| (l[..p].to_vec(), l[p + 1..].to_vec()))) {
            Some(x) => x,
            None => {
                self.rprintf(FLOG, bfmt!("auth failed on module {} from {} ({}): invalid challenge response\n", Bs(&name), Bs(host), Bs(addr)));
                return Ok(None);
            }
        };
        // conf_strtok(): a leading comma splits on commas alone, so an entry (a group name)
        // may contain spaces.
        let mut auth_uid_groups: Option<Vec<Option<Bytes>>> = None;
        let mut group_match: Option<Bytes> = None;
        let mut matched = false;
        let mut opt_ch = 0u8;
        for mut tok in conf_tokens(&users) {
            // A trailing :deny, :ro or :rw.
            if let Some(p) = tok.iter().position(|&c| c == b':') {
                let opts = tok[p + 1..].to_vec();
                tok.truncate(p);
                opt_ch = opts.first().copied().unwrap_or(0).to_ascii_lowercase();
                if opt_ch == b'r' {
                    opt_ch = opts.get(1).copied().unwrap_or(0).to_ascii_lowercase();
                    if opt_ch == b'o' {
                        opt_ch = b'r';
                    } else if opt_ch != b'w' {
                        opt_ch = 0;
                    }
                } else if opt_ch != b'd' {
                    opt_ch = 0;
                }
            } else {
                opt_ch = 0;
            }
            if tok.first() != Some(&b'@') {
                if crate::wildmatch::wildmatch(&tok, &user) {
                    matched = true;
                    break;
                }
            } else {
                // Is the user a real one, in a group matching tok+1?
                if auth_uid_groups.is_none() {
                    let mut v = Vec::new();
                    if let Some(uid) = self.user_to_uid(&user, false)? {
                        if let Ok(gids) = self.getallgroups(uid) {
                            for g in gids {
                                v.push(self.gid_to_group(g));
                            }
                        }
                    }
                    auth_uid_groups = Some(v);
                }
                let groups = auth_uid_groups.as_ref().unwrap();
                if let Some(g) = groups.iter().flatten().find(|g| crate::wildmatch::wildmatch(&tok[1..], g)) {
                    group_match = Some(g.clone());
                    matched = true;
                    break;
                }
            }
        }
        let err: Option<&'static str> = if !matched {
            Some("no matching rule")
        } else if opt_ch == b'd' {
            Some("denied by rule")
        } else {
            self.check_secret(module, &user, group_match.as_deref(), &challenge, &pass)?
        };
        force_memzero(&mut challenge);
        force_memzero(&mut pass);
        if let Some(e) = err {
            self.rprintf(FLOG, bfmt!("auth failed on module {} from {} ({}) for {}: {}\n", Bs(&name), Bs(host), Bs(addr), Bs(&user), e));
            return Ok(None);
        }
        if opt_ch == b'r' {
            self.read_only = true;
        } else if opt_ch == b'w' {
            self.read_only = false;
        }
        Ok(Some(user))
    }

    /// auth_client(): answer the daemon's challenge.
    pub fn auth_client(&mut self, fd: i32, user: Option<&[u8]>, challenge: &[u8]) -> R<()> {
        let user: Bytes = match user {
            Some(u) if !u.is_empty() => u.to_vec(),
            _ => b"nobody".to_vec(),
        };
        self.ds.auth_csum_num = self.negotiate_daemon_auth(-1, true)?;
        let pf = self.o.password_file.clone();
        let mut pass: Bytes = match self.getpassf(pf.as_deref())? {
            Some(p) => p,
            None => match std::env::var_os("RSYNC_PASSWORD") {
                Some(p) => {
                    use std::os::unix::ffi::OsStrExt;
                    p.as_bytes().to_vec()
                }
                None => {
                    let p = unsafe { getpass(b"Password: \0".as_ptr() as *const libc::c_char) };
                    if p.is_null() {
                        Vec::new()
                    } else {
                        unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes().to_vec()
                    }
                }
            },
        };
        let pass2 = self.generate_hash(&pass, challenge)?;
        force_memzero(&mut pass);
        self.io_printf(fd, &bfmt!("{} {}\n", Bs(&user), Bs(&pass2)))
    }
}
