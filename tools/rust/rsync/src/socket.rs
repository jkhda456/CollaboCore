//! socket.c: outgoing connections (with $RSYNC_PROXY and $RSYNC_CONNECT_PROG), the
//! daemon's listening sockets and accept loop, and "socket options".
//!
//! No fork in the guest: the accept loop starts each connection as a new rsync process
//! (our own binary, the accepted socket as its stdin), which then runs start_daemon() as
//! the forked child would; sock_exec() spawns the shell for $RSYNC_CONNECT_PROG.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

const PROXY_BUF_SIZE: usize = 1024;
/// How long each poll() pass waits before re-checking a pending connect().
const CONNECT_POLL_SLICE: i32 = 100;
const SOCKETPAIR_ACCEPT_TIMEOUT: i64 = 60;
const SOCKETPAIR_ACCEPT_SLICE: i32 = 100;

extern "C" {
    fn gai_strerror(errcode: libc::c_int) -> *const libc::c_char;
    fn getnameinfo(
        sa: *const libc::sockaddr,
        salen: libc::socklen_t,
        host: *mut libc::c_char,
        hostlen: libc::socklen_t,
        serv: *mut libc::c_char,
        servlen: libc::socklen_t,
        flags: libc::c_int,
    ) -> libc::c_int;
    fn getaddrinfo(node: *const libc::c_char, service: *const libc::c_char, hints: *const libc::addrinfo, res: *mut *mut libc::addrinfo) -> libc::c_int;
    fn freeaddrinfo(res: *mut libc::addrinfo);
    pub fn inet_ntop(af: libc::c_int, src: *const libc::c_void, dst: *mut libc::c_char, size: libc::socklen_t) -> *const libc::c_char;
    pub fn inet_pton(af: libc::c_int, src: *const libc::c_char, dst: *mut libc::c_void) -> libc::c_int;
}

pub const AI_PASSIVE: i32 = 0x01;
pub const AI_CANONNAME: i32 = 0x02;
pub const AI_NUMERICHOST: i32 = 0x04;
pub const NI_NUMERICHOST: i32 = 0x01;
pub const NI_NUMERICSERV: i32 = 0x02;
pub const NI_NAMEREQD: i32 = 0x08;

/// One getaddrinfo() result, with its sockaddr copied out.
#[derive(Clone)]
pub struct AddrInfo {
    pub family: i32,
    pub socktype: i32,
    pub protocol: i32,
    pub addr: libc::sockaddr_storage,
    pub addrlen: libc::socklen_t,
}

impl AddrInfo {
    pub fn sa(&self) -> *const libc::sockaddr {
        &self.addr as *const libc::sockaddr_storage as *const libc::sockaddr
    }
}

pub fn gai_err(e: i32) -> String {
    unsafe {
        let p = gai_strerror(e);
        if p.is_null() {
            return format!("error {}", e);
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// getaddrinfo(): the results in order, or the EAI_* code.
pub fn get_addr_info(node: Option<&[u8]>, service: Option<&[u8]>, family: i32, socktype: i32, flags: i32) -> Result<Vec<AddrInfo>, i32> {
    let n = node.map(cstr);
    let s = service.map(cstr);
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = family;
    hints.ai_socktype = socktype;
    hints.ai_flags = flags;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    let r = unsafe {
        getaddrinfo(
            n.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            s.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            &hints,
            &mut res,
        )
    };
    if r != 0 {
        return Err(r);
    }
    let mut out = Vec::new();
    let mut p = res;
    while !p.is_null() {
        let ai = unsafe { &*p };
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = (ai.ai_addrlen as usize).min(std::mem::size_of::<libc::sockaddr_storage>());
        if !ai.ai_addr.is_null() {
            unsafe { std::ptr::copy_nonoverlapping(ai.ai_addr as *const u8, &mut ss as *mut _ as *mut u8, len) };
        }
        out.push(AddrInfo { family: ai.ai_family, socktype: ai.ai_socktype, protocol: ai.ai_protocol, addr: ss, addrlen: len as libc::socklen_t });
        p = ai.ai_next;
    }
    unsafe { freeaddrinfo(res) };
    Ok(out)
}

/// getnameinfo() for the host part: (host, EAI code or 0).
pub fn get_name_info(sa: *const libc::sockaddr, len: libc::socklen_t, flags: i32, want_serv: bool) -> Result<Bytes, i32> {
    let mut host = [0 as libc::c_char; 1025];
    let mut serv = [0 as libc::c_char; 100];
    let r = unsafe {
        getnameinfo(
            sa,
            len,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            if want_serv { serv.as_mut_ptr() } else { std::ptr::null_mut() },
            if want_serv { serv.len() as libc::socklen_t } else { 0 },
            flags,
        )
    };
    if r != 0 {
        return Err(r);
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_bytes().to_vec())
}

pub fn sockaddr_family(ss: &libc::sockaddr_storage) -> i32 {
    ss.ss_family as i32
}

fn shell_quote_connect_host(host: &[u8]) -> Bytes {
    let mut q = vec![b'\''];
    for &c in host {
        if c == b'\'' {
            q.extend_from_slice(b"'\\''");
        } else {
            q.push(c);
        }
    }
    q.push(b'\'');
    q
}

/// %H goes into a command line a shell runs (maybe twice, via `sh -c '... %H ...'`), so
/// only characters that stay data through such a pass are allowed, and none at the start
/// that changes an argument's meaning (see socket.c for the full reasoning).
fn shell_unsafe_connect_host(host: &[u8]) -> bool {
    match host.first() {
        None => return true,
        Some(c) if b"-+~%".contains(c) => return true,
        _ => {}
    }
    !host.iter().all(|&c| c.is_ascii_alphanumeric() || b"._:-%+~".contains(&c))
}

pub fn is_a_socket(fd: i32) -> bool {
    let mut v: libc::c_int = 0;
    let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, &mut v as *mut _ as *mut libc::c_void, &mut l) == 0 }
}

/// A SIGCHLD handler for the accept loop: reap the connection processes.
extern "C" fn sigchld_handler(_sig: libc::c_int) {
    unsafe {
        let e = *libc::__errno_location();
        while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {}
        *libc::__errno_location() = e;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SockOpt {
    Bool,
    Int,
    On,
}

fn socket_option(name: &[u8]) -> Option<(i32, i32, i32, SockOpt)> {
    Some(match name {
        b"SO_KEEPALIVE" => (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0, SockOpt::Bool),
        b"SO_REUSEADDR" => (libc::SOL_SOCKET, libc::SO_REUSEADDR, 0, SockOpt::Bool),
        b"SO_BROADCAST" => (libc::SOL_SOCKET, libc::SO_BROADCAST, 0, SockOpt::Bool),
        b"TCP_NODELAY" => (libc::IPPROTO_TCP, libc::TCP_NODELAY, 0, SockOpt::Bool),
        b"IPTOS_LOWDELAY" => (libc::IPPROTO_IP, libc::IP_TOS, 0x10, SockOpt::On),
        b"IPTOS_THROUGHPUT" => (libc::IPPROTO_IP, libc::IP_TOS, 0x08, SockOpt::On),
        b"SO_SNDBUF" => (libc::SOL_SOCKET, libc::SO_SNDBUF, 0, SockOpt::Int),
        b"SO_RCVBUF" => (libc::SOL_SOCKET, libc::SO_RCVBUF, 0, SockOpt::Int),
        b"SO_SNDLOWAT" => (libc::SOL_SOCKET, libc::SO_SNDLOWAT, 0, SockOpt::Int),
        b"SO_RCVLOWAT" => (libc::SOL_SOCKET, libc::SO_RCVLOWAT, 0, SockOpt::Int),
        b"SO_SNDTIMEO" => (libc::SOL_SOCKET, libc::SO_SNDTIMEO, 0, SockOpt::Int),
        b"SO_RCVTIMEO" => (libc::SOL_SOCKET, libc::SO_RCVTIMEO, 0, SockOpt::Int),
        _ => return None,
    })
}

fn setsockopt_int(fd: i32, level: i32, opt: i32, v: i32) -> i32 {
    unsafe { libc::setsockopt(fd, level, opt, &v as *const i32 as *const libc::c_void, std::mem::size_of::<i32>() as libc::socklen_t) }
}

/// Our own executable, for the processes that stand in for fork().
pub fn self_exe() -> std::ffi::CString {
    std::ffi::CString::new("/proc/self/exe").unwrap()
}

/// posix_spawn() with the given fd mapping (target fd <- source fd), a clean signal state,
/// and an optional new session; the PATH is searched when `path_search`.
pub fn spawn_with_fds(prog: &[u8], argv: &[Bytes], fds: &[(i32, i32)], close: &[i32], setsid: bool, path_search: bool) -> Result<i32, i32> {
    let p = cstr(prog);
    let args: Vec<std::ffi::CString> = argv.iter().map(|a| cstr(a)).collect();
    let mut av: Vec<*mut libc::c_char> = args.iter().map(|a| a.as_ptr() as *mut libc::c_char).collect();
    av.push(std::ptr::null_mut());
    let mut pid: libc::pid_t = -1;
    let r = unsafe {
        let mut fa: libc::posix_spawn_file_actions_t = std::mem::zeroed();
        libc::posix_spawn_file_actions_init(&mut fa);
        for &(to, from) in fds {
            if from == to {
                // dup2(fd, fd) would leave FD_CLOEXEC set; go through a spare slot.
                libc::posix_spawn_file_actions_adddup2(&mut fa, from, 1023);
                libc::posix_spawn_file_actions_adddup2(&mut fa, 1023, to);
                libc::posix_spawn_file_actions_addclose(&mut fa, 1023);
            } else {
                libc::posix_spawn_file_actions_adddup2(&mut fa, from, to);
            }
        }
        for &c in close {
            libc::posix_spawn_file_actions_addclose(&mut fa, c);
        }
        let mut at: libc::posix_spawnattr_t = std::mem::zeroed();
        libc::posix_spawnattr_init(&mut at);
        let mut def: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut def);
        for s in [libc::SIGPIPE, libc::SIGUSR1, libc::SIGUSR2, libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGCHLD, libc::SIGXFSZ, libc::SIGALRM] {
            libc::sigaddset(&mut def, s);
        }
        libc::posix_spawnattr_setsigdefault(&mut at, &def);
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::posix_spawnattr_setsigmask(&mut at, &empty);
        let mut flags = libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK;
        if setsid {
            flags |= libc::POSIX_SPAWN_SETSID as libc::c_int;
        }
        libc::posix_spawnattr_setflags(&mut at, flags as libc::c_short);
        extern "C" {
            static environ: *const *mut libc::c_char;
        }
        let r = if path_search {
            libc::posix_spawnp(&mut pid, p.as_ptr(), &fa, &at, av.as_ptr(), environ)
        } else {
            libc::posix_spawn(&mut pid, p.as_ptr(), &fa, &at, av.as_ptr(), environ)
        };
        libc::posix_spawn_file_actions_destroy(&mut fa);
        libc::posix_spawnattr_destroy(&mut at);
        r
    };
    if r != 0 {
        return Err(r);
    }
    Ok(pid)
}

/// Spawn our own binary (for a fork() stand-in); falls back to argv[0] by PATH.
pub fn spawn_self(argv0: &[u8], args: &[Bytes], fds: &[(i32, i32)], close: &[i32], setsid: bool) -> Result<i32, i32> {
    let mut av = vec![argv0.to_vec()];
    av.extend_from_slice(args);
    match spawn_with_fds(b"/proc/self/exe", &av, fds, close, setsid, false) {
        Ok(p) => Ok(p),
        Err(_) => spawn_with_fds(argv0, &av, fds, close, setsid, true),
    }
}

/// shell_exec() (main.c): system(cmd), or $RSYNC_SHELL -c cmd; the wait status.
pub fn shell_exec(cmd: &[u8]) -> i32 {
    match std::env::var_os("RSYNC_SHELL") {
        None => {
            let c = cstr(cmd);
            unsafe { libc::system(c.as_ptr()) }
        }
        Some(sh) => {
            use std::os::unix::ffi::OsStrExt;
            let sh = sh.as_bytes().to_vec();
            let argv = vec![sh.clone(), b"-c".to_vec(), cmd.to_vec()];
            let pid = match spawn_with_fds(&sh, &argv, &[], &[], false, true) {
                Ok(p) => p,
                // The forked child's execlp() failed: _exit(1).
                Err(_) => return 1 << 8,
            };
            let mut status = 0;
            loop {
                let r = unsafe { libc::waitpid(pid, &mut status, 0) };
                if r == -1 && errno() == libc::EINTR {
                    continue;
                }
                return if r < 0 { -1 } else { status };
            }
        }
    }
}

impl Rs {
    /// The CONNECT request to a web proxy, with "Basic" auth when a user and password
    /// were given.
    fn establish_proxy_connection(&mut self, fd: i32, host: &[u8], port: i32, proxy_user: Option<&[u8]>, proxy_pass: Option<&[u8]>) -> bool {
        if host.iter().any(|&c| c < 0x20 || c == 0x7f) {
            self.rprintf(FERROR, b"invalid control character in proxy CONNECT host\n".to_vec());
            return false;
        }
        let (authhdr, authbuf): (&[u8], Bytes) = match (proxy_user, proxy_pass) {
            (Some(u), Some(p)) => {
                let mut b = u.to_vec();
                b.push(b':');
                b.extend_from_slice(p);
                b.truncate(PROXY_BUF_SIZE - 1);
                let len = b.len();
                if (len * 8 + 5) / 6 >= PROXY_BUF_SIZE - 3 {
                    self.rprintf(FERROR, b"authentication information is too long\n".to_vec());
                    return false;
                }
                (b"\r\nProxy-Authorization: Basic ", crate::authenticate::base64_encode(&b, true))
            }
            _ => (b"", Vec::new()),
        };
        let req = bfmt!("CONNECT {}:{} HTTP/1.0{}{}\r\n\r\n", Bs(host), port, Bs(authhdr), Bs(&authbuf));
        if req.is_empty() || req.len() >= PROXY_BUF_SIZE {
            self.rprintf(FERROR, b"proxy CONNECT request too long\n".to_vec());
            return false;
        }
        if unsafe { libc::write(fd, req.as_ptr() as *const libc::c_void, req.len()) } != req.len() as isize {
            let e = errno();
            self.rsyserr(FERROR, e, b"failed to write to proxy");
            return false;
        }
        // One line, a byte at a time (the rest must stay unread).
        let read_line = |me: &mut Rs, what: &str| -> Option<Bytes> {
            let mut buf = Vec::new();
            loop {
                if buf.len() >= PROXY_BUF_SIZE - 1 {
                    me.rprintf(FERROR, bfmt!("proxy response {}too long\n", what));
                    return None;
                }
                let mut c = 0u8;
                if unsafe { libc::read(fd, &mut c as *mut u8 as *mut libc::c_void, 1) } != 1 {
                    let e = errno();
                    me.rsyserr(FERROR, e, b"failed to read from proxy");
                    return None;
                }
                if c == b'\n' {
                    return Some(buf);
                }
                buf.push(c);
            }
        };
        let mut line = match read_line(self, "line ") {
            Some(l) => l,
            None => return false,
        };
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.starts_with(b"HTTP/") {
            self.rprintf(FERROR, bfmt!("bad response from proxy -- {}\n", Bs(&line)));
            return false;
        }
        let mut i = 5;
        while i < line.len() && (line[i].is_ascii_digit() || line[i] == b'.') {
            i += 1;
        }
        while i < line.len() && line[i] == b' ' {
            i += 1;
        }
        if line.get(i) != Some(&b'2') {
            self.rprintf(FERROR, bfmt!("bad response from proxy -- {}\n", Bs(&line)));
            return false;
        }
        // Throw away the rest of the HTTP header.
        loop {
            let l = match read_line(self, "header line ") {
                Some(l) => l,
                None => return false,
            };
            if l.is_empty() || l == b"\r" {
                break;
            }
        }
        true
    }

    /// try_bind_local(): bind a new socket to the local address; false on failure.
    fn try_bind_local(&mut self, s: i32, family: i32, socktype: i32, bind_addr: &[u8]) -> bool {
        let res = match get_addr_info(Some(bind_addr), None, family, socktype, AI_PASSIVE) {
            Ok(r) => r,
            Err(e) => {
                self.rprintf(FERROR, bfmt!("{}: getaddrinfo {}: {}\n", RSYNC_NAME, Bs(bind_addr), gai_err(e)));
                return false;
            }
        };
        res.iter().any(|r| unsafe { libc::bind(s, r.sa(), r.addrlen) } != -1)
    }

    /// connect_polled(): connect, waiting with poll() rather than in the kernel; Err is
    /// (errno, the --contimeout "alarm" fired).  `deadline` is that alarm (0: none).
    fn connect_polled(&mut self, s: i32, ai: &AddrInfo, deadline: i64) -> Result<(), (i32, bool)> {
        crate::util::set_nonblocking(s);
        let fin = |e: i32| {
            crate::util::set_blocking(s);
            if e == 0 { Ok(()) } else { Err((e, false)) }
        };
        if unsafe { libc::connect(s, ai.sa(), ai.addrlen) } == 0 {
            return fin(0);
        }
        let e = errno();
        if e != libc::EINPROGRESS && e != libc::EINTR {
            return fin(e);
        }
        let mut pfd = libc::pollfd { fd: s, events: libc::POLLOUT, revents: 0 };
        loop {
            if deadline > 0 && crate::io::now() >= deadline {
                crate::util::set_blocking(s);
                return Err((libc::ETIMEDOUT, true));
            }
            pfd.revents = 0;
            if unsafe { libc::poll(&mut pfd, 1, CONNECT_POLL_SLICE) } < 0 {
                let e = errno();
                if e == libc::EINTR {
                    continue;
                }
                return fin(e);
            }
            if pfd.revents == 0 {
                continue;
            }
            let mut err: libc::c_int = 0;
            let mut errlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if unsafe { libc::getsockopt(s, libc::SOL_SOCKET, libc::SO_ERROR, &mut err as *mut _ as *mut libc::c_void, &mut errlen) } < 0 {
                let e = errno();
                return fin(e);
            }
            return fin(err);
        }
    }

    /// open_socket_out(): a TCP connection to host:port (or through $RSYNC_PROXY), trying
    /// each address in turn; -1 on failure.
    pub fn open_socket_out(&mut self, host: &[u8], port: i32, bind_addr: Option<&[u8]>, af_hint: i32) -> R<i32> {
        let env_proxy = std::env::var_os("RSYNC_PROXY").map(|v| {
            use std::os::unix::ffi::OsStrExt;
            v.as_bytes().to_vec()
        });
        let proxied = env_proxy.as_ref().map_or(false, |p| !p.is_empty());
        let mut proxy_user: Option<Bytes> = None;
        let mut proxy_pass: Option<Bytes> = None;
        let h: Bytes;
        let portbuf: Bytes;
        if proxied {
            let mut buffer = env_proxy.unwrap();
            buffer.truncate(1023);
            let mut hp: Bytes = buffer.clone();
            if let Some(at) = buffer.iter().rposition(|&c| c == b'@') {
                hp = buffer[at + 1..].to_vec();
                let up = &buffer[..at];
                match up.iter().position(|&c| c == b':') {
                    None => {
                        self.rprintf(FERROR, b"invalid proxy specification: should be USER:PASS@HOST:PORT\n".to_vec());
                        return Ok(-1);
                    }
                    Some(c) => {
                        proxy_user = Some(up[..c].to_vec());
                        proxy_pass = Some(up[c + 1..].to_vec());
                    }
                }
            }
            match hp.iter().position(|&c| c == b':') {
                None => {
                    self.rprintf(FERROR, b"invalid proxy specification: should be HOST:PORT\n".to_vec());
                    return Ok(-1);
                }
                Some(c) => {
                    let mut p = hp[c + 1..].to_vec();
                    p.truncate(9);
                    portbuf = p;
                    h = hp[..c].to_vec();
                }
            }
            if self.debug_gte(DEBUG_CONNECT, 1) {
                self.rprintf(FINFO, bfmt!("connection via http proxy {} port {}\n", Bs(&h), Bs(&portbuf)));
            }
        } else {
            portbuf = port.to_string().into_bytes();
            h = host.to_vec();
        }
        let res0 = match get_addr_info(Some(&h), Some(&portbuf), af_hint, libc::SOCK_STREAM, 0) {
            Ok(r) => r,
            Err(e) => {
                self.rprintf(FERROR, bfmt!("{}: getaddrinfo: {} {}: {}\n", RSYNC_NAME, Bs(&h), Bs(&portbuf), gai_err(e)));
                return Ok(-1);
            }
        };
        let mut errnos = vec![0i32; res0.len()];
        let mut s = -1;
        for (j, res) in res0.iter().enumerate() {
            s = unsafe { libc::socket(res.family, res.socktype | libc::SOCK_CLOEXEC, res.protocol) };
            if s < 0 {
                continue;
            }
            if let Some(b) = bind_addr {
                if !self.try_bind_local(s, res.family, libc::SOCK_STREAM, b) {
                    unsafe { libc::close(s) };
                    s = -1;
                    continue;
                }
            }
            let deadline = if self.o.connect_timeout > 0 { crate::io::now() + self.o.connect_timeout as i64 } else { 0 };
            let so = self.o.sockopts.clone();
            self.set_socket_options(s, so.as_deref());
            if let Err((e, timed_out)) = self.connect_polled(s, res, deadline) {
                if timed_out {
                    bail!(RERR_CONTIMEOUT);
                }
                errnos[j] = e;
                unsafe { libc::close(s) };
                s = -1;
            }
            if s < 0 {
                continue;
            }
            if proxied && !self.establish_proxy_connection(s, host, port, proxy_user.as_deref(), proxy_pass.as_deref()) {
                unsafe { libc::close(s) };
                s = -1;
                continue;
            }
            if self.debug_gte(DEBUG_CONNECT, 2) {
                let b = match get_name_info(res.sa(), res.addrlen, NI_NUMERICHOST, false) {
                    Ok(b) => b,
                    Err(e) => bfmt!("*getnameinfo failure: {}*", gai_err(e)),
                };
                self.rprintf(FINFO, bfmt!("Connected to {} ({})\n", Bs(&h), Bs(&b)));
            }
            break;
        }
        if s < 0 || self.debug_gte(DEBUG_CONNECT, 2) {
            for (j, res) in res0.iter().enumerate() {
                if errnos[j] == 0 {
                    continue;
                }
                let b = match get_name_info(res.sa(), res.addrlen, NI_NUMERICHOST, false) {
                    Ok(b) => b,
                    Err(e) => bfmt!("*getnameinfo failure: {}*", gai_err(e)),
                };
                self.rsyserr(FERROR, errnos[j], &bfmt!("failed to connect to {} ({})", Bs(&h), Bs(&b)));
            }
        }
        Ok(s)
    }

    /// open_socket_out_wrapped(): open_socket_out(), unless $RSYNC_CONNECT_PROG says to run
    /// a program on a socket pair instead (%H is the host).
    pub fn open_socket_out_wrapped(&mut self, host: &[u8], port: i32, bind_addr: Option<&[u8]>, af_hint: i32) -> R<i32> {
        use std::os::unix::ffi::OsStrExt;
        let mut prog: Option<Bytes> = std::env::var_os("RSYNC_CONNECT_PROG").map(|v| v.as_bytes().to_vec());
        if let Some(p) = prog.clone() {
            if p.contains(&b'%') {
                if shell_unsafe_connect_host(host) {
                    self.rprintf(FERROR, b"unsafe host characters for RSYNC_CONNECT_PROG\n".to_vec());
                    return Ok(-1);
                }
                let qhost = shell_quote_connect_host(host);
                let mut t = Vec::new();
                let mut i = 0;
                while i < p.len() {
                    if p[i] == b'%' {
                        match p.get(i + 1) {
                            Some(b'%') => {
                                i += 1;
                            }
                            Some(b'H') => {
                                t.extend_from_slice(&qhost);
                                i += 2;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    t.push(p[i]);
                    i += 1;
                }
                prog = Some(t);
            }
        }
        if self.debug_gte(DEBUG_CONNECT, 1) {
            let pre = if prog.is_some() { "Using RSYNC_CONNECT_PROG instead of " } else { "" };
            self.rprintf(FINFO, bfmt!("{}opening tcp connection to {} port {}\n", pre, Bs(host), port));
        }
        if let Some(p) = prog {
            return self.sock_exec(&p);
        }
        self.open_socket_out(host, port, bind_addr, af_hint)
    }

    /// open_socket_in(): the listening sockets for every address of bind_addr.
    fn open_socket_in(&mut self, socktype: i32, port: i32, bind_addr: Option<&[u8]>, af_hint: i32) -> Option<Vec<i32>> {
        let portbuf = port.to_string().into_bytes();
        let all = match get_addr_info(bind_addr, Some(&portbuf), af_hint, socktype, AI_PASSIVE) {
            Ok(r) => r,
            Err(e) => {
                let b = bind_addr.map_or(b"(null)".to_vec(), |b| b.to_vec());
                self.rprintf(FERROR, bfmt!("{}: getaddrinfo: bind address {}: {}\n", RSYNC_NAME, Bs(&b), gai_err(e)));
                return None;
            }
        };
        let mut socks = Vec::new();
        let mut errmsgs: Vec<Bytes> = Vec::new();
        for r in &all {
            let s = unsafe { libc::socket(r.family, r.socktype | libc::SOCK_CLOEXEC, r.protocol) };
            if s == -1 {
                let e = errno();
                errmsgs.push(bfmt!("socket({},{},{}) failed: {}\n", r.family, r.socktype, r.protocol, strerror(e)));
                continue;
            }
            setsockopt_int(s, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
            match self.o.sockopts.clone() {
                Some(so) => self.set_socket_options(s, Some(&so)),
                None => {
                    let so = self.lp_socket_options();
                    self.set_socket_options(s, Some(&so));
                }
            }
            if r.family == libc::AF_INET6 && setsockopt_int(s, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1) < 0 && self.o.default_af_hint != libc::AF_INET6 {
                unsafe { libc::close(s) };
                continue;
            }
            if unsafe { libc::bind(s, r.sa(), r.addrlen) } < 0 {
                let e = errno();
                errmsgs.push(bfmt!("bind() failed: {} (address-family {})\n", strerror(e), r.family));
                unsafe { libc::close(s) };
                continue;
            }
            socks.push(s);
        }
        for m in errmsgs {
            if socks.is_empty() || self.debug_gte(DEBUG_BIND, 1) {
                self.rwrite(FLOG, &m, false);
            }
        }
        if socks.is_empty() {
            self.rprintf(FERROR, bfmt!("unable to bind any inbound sockets on port {}\n", port));
            return None;
        }
        Some(socks)
    }

    /// start_accept_loop(): listen, and start a connection process for each client (our
    /// own binary in the daemon's accepted-connection mode, the socket on its stdin).
    pub fn start_accept_loop(&mut self, port: i32) -> R<()> {
        let ba = self.o.bind_address.clone();
        let af = self.o.default_af_hint;
        let sp = match self.open_socket_in(libc::SOCK_STREAM, port, ba.as_deref(), af) {
            Some(s) => s,
            None => bail!(RERR_SOCKETIO),
        };
        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(sp.len());
        for (i, &s) in sp.iter().enumerate() {
            if unsafe { libc::listen(s, self.lp_listen_backlog()) } < 0 {
                let e = errno();
                self.rsyserr(FERROR, e, b"listen() on socket failed");
                if e == libc::EADDRINUSE && i > 0 {
                    self.rprintf(FINFO, b"Try using --ipv4 or --ipv6 to avoid this listen() error.\n".to_vec());
                }
                bail!(RERR_SOCKETIO);
            }
            pfds.push(libc::pollfd { fd: s, events: libc::POLLIN, revents: 0 });
        }
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_flags = libc::SA_NOCLDSTOP;
            sa.sa_sigaction = sigchld_handler as *const () as usize;
            libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
        }
        let argv0 = self.raw_argv.first().cloned().unwrap_or_else(|| b"rsync".to_vec());
        let args: Vec<Bytes> = self.raw_argv.iter().skip(1).cloned().collect();
        loop {
            // Close the log file before the potentially very long wait, so that it can be
            // trimmed by another process instead of growing forever.
            self.logfile_close();
            for p in pfds.iter_mut() {
                p.revents = 0;
            }
            if unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) } < 1 {
                self.poll_os_signals()?;
                continue;
            }
            let mut fd = -1;
            for p in &pfds {
                if p.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
                    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                    let mut addrlen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    fd = unsafe { libc::accept4(p.fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut addrlen, libc::SOCK_CLOEXEC) };
                    break;
                }
            }
            if fd < 0 {
                continue;
            }
            // The forked child's fn(fd, fd): the connection on stdin (start_daemon(0, 0)),
            // stdout and stderr as ours; the listening sockets and the pid file are
            // close-on-exec.
            std::env::set_var(crate::clientserver::ENV_DAEMON_CHILD, "1");
            let r = spawn_self(&argv0, &args, &[(0, fd)], &[], false);
            std::env::remove_var(crate::clientserver::ENV_DAEMON_CHILD);
            if let Err(e) = r {
                self.rsyserr(FERROR, e, b"could not create child server process");
                unsafe { libc::close(fd) };
                // This might have happened because we're overloaded.  Sleep briefly
                // before trying to accept again.
                unsafe { libc::sleep(2) };
                continue;
            }
            unsafe { libc::close(fd) };
        }
    }

    /// set_socket_options(): "SO_KEEPALIVE TCP_NODELAY SO_SNDBUF=1024 ...".
    pub fn set_socket_options(&mut self, fd: i32, options: Option<&[u8]>) {
        let options = match options {
            Some(o) if !o.is_empty() => o.to_vec(),
            _ => return,
        };
        for tok in options.split(|&c| c == b' ' || c == b'\t' || c == b',').filter(|t| !t.is_empty()) {
            let (name, value, got_value) = match tok.iter().position(|&c| c == b'=') {
                Some(p) => (&tok[..p], atoi(&tok[p + 1..]), true),
                None => (tok, 1, false),
            };
            let (level, opt, onval, t) = match socket_option(name) {
                Some(o) => o,
                None => {
                    self.rprintf(FERROR, bfmt!("Unknown socket option {}\n", Bs(name)));
                    continue;
                }
            };
            let ret = match t {
                SockOpt::Bool | SockOpt::Int => setsockopt_int(fd, level, opt, value),
                SockOpt::On => {
                    if got_value {
                        self.rprintf(FERROR, bfmt!("syntax error -- {} does not take a value\n", Bs(name)));
                    }
                    setsockopt_int(fd, level, opt, onval)
                }
            };
            if ret != 0 {
                let e = errno();
                self.rsyserr(FERROR, e, &bfmt!("failed to set socket option {}", Bs(name)));
            }
        }
    }

    /// socketpair_tcp(): a connected loopback TCP pair, checked to be our own connection
    /// (nobody else's that raced in on the listener).  Only for RSYNC_CONNECT_PROG.
    fn socketpair_tcp(&mut self) -> Result<[i32; 2], i32> {
        let mut fd = [-1i32, -1i32];
        let mut listener = -1;
        let r: Result<(), i32> = (|| unsafe {
            listener = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if listener == -1 {
                return Err(errno());
            }
            let mut sock2: libc::sockaddr_in = std::mem::zeroed();
            sock2.sin_family = libc::AF_INET as libc::sa_family_t;
            sock2.sin_addr.s_addr = u32::to_be(0x7f00_0001);
            let mut sock: libc::sockaddr_in = std::mem::zeroed();
            let mut socklen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let slen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::bind(listener, &sock2 as *const _ as *const libc::sockaddr, slen) != 0
                || libc::listen(listener, 1) != 0
                || libc::getsockname(listener, &mut sock as *mut _ as *mut libc::sockaddr, &mut socklen) != 0
            {
                return Err(errno());
            }
            fd[1] = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if fd[1] == -1 {
                return Err(errno());
            }
            crate::util::set_nonblocking(fd[1]);
            sock.sin_addr.s_addr = u32::to_be(0x7f00_0001);
            let mut connect_done = false;
            if libc::connect(fd[1], &sock as *const _ as *const libc::sockaddr, slen) == -1 {
                if errno() != libc::EINPROGRESS {
                    return Err(errno());
                }
            } else {
                connect_done = true;
            }
            // A polled, non-blocking accept(): a blocking one can miss its wakeup.
            crate::util::set_nonblocking(listener);
            let deadline = crate::io::now() + SOCKETPAIR_ACCEPT_TIMEOUT;
            let mut ready_but_empty = false;
            let mut pfd = libc::pollfd { fd: listener, events: libc::POLLIN, revents: 0 };
            loop {
                let mut sl = slen;
                fd[0] = libc::accept4(listener, &mut sock2 as *mut _ as *mut libc::sockaddr, &mut sl, libc::SOCK_CLOEXEC);
                if fd[0] != -1 {
                    break;
                }
                let e = errno();
                if e != libc::EAGAIN && e != libc::EWOULDBLOCK && e != libc::EINTR {
                    return Err(e);
                }
                if crate::io::now() >= deadline {
                    return Err(libc::ETIMEDOUT);
                }
                if ready_but_empty {
                    if libc::poll(std::ptr::null_mut(), 0, SOCKETPAIR_ACCEPT_SLICE) < 0 && errno() != libc::EINTR {
                        return Err(errno());
                    }
                    ready_but_empty = false;
                    continue;
                }
                pfd.revents = 0;
                let n = libc::poll(&mut pfd, 1, SOCKETPAIR_ACCEPT_SLICE);
                if n < 0 && errno() != libc::EINTR {
                    return Err(errno());
                }
                ready_but_empty = n > 0;
            }
            crate::util::set_blocking(fd[0]);
            libc::close(listener);
            listener = -1;
            crate::util::set_blocking(fd[1]);
            if !connect_done && libc::connect(fd[1], &sock as *const _ as *const libc::sockaddr, slen) != 0 && errno() != libc::EISCONN {
                return Err(errno());
            }
            // The connection we accepted must be the one we just made.
            let mut peer: libc::sockaddr_in = std::mem::zeroed();
            let mut local: libc::sockaddr_in = std::mem::zeroed();
            let mut plen = slen;
            let mut llen = slen;
            if libc::getpeername(fd[0], &mut peer as *mut _ as *mut libc::sockaddr, &mut plen) != 0
                || libc::getsockname(fd[1], &mut local as *mut _ as *mut libc::sockaddr, &mut llen) != 0
                || peer.sin_family as i32 != libc::AF_INET
                || local.sin_family as i32 != libc::AF_INET
                || peer.sin_addr.s_addr != u32::to_be(0x7f00_0001)
                || local.sin_addr.s_addr != u32::to_be(0x7f00_0001)
                || peer.sin_port != local.sin_port
            {
                return Err(libc::EPERM);
            }
            Ok(())
        })();
        match r {
            Ok(()) => Ok(fd),
            Err(e) => {
                unsafe {
                    for f in [fd[0], fd[1], listener] {
                        if f != -1 {
                            libc::close(f);
                        }
                    }
                }
                Err(e)
            }
        }
    }

    /// sock_exec(): run `prog` (by the shell) on one end of a TCP socket pair; the other
    /// end is our connection.
    fn sock_exec(&mut self, prog: &[u8]) -> R<i32> {
        let fd = match self.socketpair_tcp() {
            Ok(f) => f,
            Err(e) => {
                self.rsyserr(FERROR, e, b"socketpair_tcp failed");
                return Ok(-1);
            }
        };
        if self.debug_gte(DEBUG_CMD, 1) {
            self.rprintf(FINFO, bfmt!("Running socket program: \"{}\"\n", Bs(prog)));
        }
        // The forked child's exit(shell_exec(prog)): the shell itself, on fd[1].
        let r = match std::env::var_os("RSYNC_SHELL") {
            None => spawn_with_fds(b"/bin/sh", &[b"sh".to_vec(), b"-c".to_vec(), prog.to_vec()], &[(0, fd[1]), (1, fd[1])], &[], false, false),
            Some(sh) => {
                use std::os::unix::ffi::OsStrExt;
                let sh = sh.as_bytes().to_vec();
                spawn_with_fds(&sh, &[sh.clone(), b"-c".to_vec(), prog.to_vec()], &[(0, fd[1]), (1, fd[1])], &[], false, true)
            }
        };
        unsafe { libc::close(fd[1]) };
        if let Err(e) = r {
            self.rsyserr(FERROR, e, b"fork");
            unsafe { libc::close(fd[0]) };
            bail!(RERR_IPC);
        }
        Ok(fd[0])
    }
}
