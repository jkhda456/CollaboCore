//! clientserver.c: the rsync:// client side (greeting, module, auth, args) and the
//! daemon: rsyncd.conf modules, access and auth checks, chroot/setuid, the exec hooks,
//! the pid file, and the listening daemon's start-up.
//!
//! Where C forks, this starts processes instead (there is no fork in the guest):
//! - each connection is a process of its own (inetd mode, or a listener's accept loop
//!   that starts our binary again with the socket on its stdin and ENV_DAEMON_CHILD
//!   set), because chroot, setuid and the environment are process-wide;
//! - becoming a daemon starts our binary again (ENV_DAEMON_DETACHED, a new session) and
//!   exits;
//! - "early exec", "pre-xfer exec" and the "name converter" are started before the
//!   chroot/setuid, as C forks them, as our binary in a helper mode (HELPER_PRE_EXEC)
//!   that does what the forked child does: read the request and args from the pipe into
//!   RSYNC_REQUEST/RSYNC_ARG#, then run the command by the shell;
//! - "post-xfer exec": C forks and the parent waits for the child that carries on; here a
//!   helper (HELPER_POST_XFER) is started at that point and the daemon writes its exit
//!   status to it when the process ends (postxfer_notify()).  A daemon killed by a signal
//!   writes nothing, and the helper reports a raw status of -1.

use crate::core::*;
use crate::exclude::FL_DAEMON;
use crate::options::*;
use crate::rs::Rs;
use crate::socket::{shell_exec, spawn_self};
use crate::{bail, bfmt};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicI32, Ordering};

/// Used when "reverse lookup" is off.
pub const UNDETERMINED_HOSTNAME: &[u8] = b"UNDETERMINED";
/// Set (to "1") for a connection process started by the accept loop.
pub const ENV_DAEMON_CHILD: &str = "RSYNC_INTERNAL_DAEMON_CHILD";
/// Set for the process that carries on as the detached daemon.
pub const ENV_DAEMON_DETACHED: &str = "RSYNC_INTERNAL_DAEMON_DETACHED";
/// argv[1] of the exec-hook helper: `rsync HELPER_PRE_EXEC CMD`.
pub const HELPER_PRE_EXEC: &[u8] = b"--rsync-internal-pre-exec";
/// argv[1] of the post-xfer helper: `rsync HELPER_POST_XFER 0|1 CMD` (1: close stdout).
pub const HELPER_POST_XFER: &[u8] = b"--rsync-internal-post-xfer";

const EARLY_INPUT_CMD: &[u8] = b"#early_input=";
/// Fallback bound on each peer-driven handshake phase when no positive "timeout" is set;
/// a module can shorten it but not extend it.
const DAEMON_HANDSHAKE_TIMEOUT: i32 = 60;
const NOBODY_USER: &[u8] = b"nobody";
const NOBODY_GROUP: &[u8] = b"nogroup";

/// The post-xfer helper's status pipe (process-wide: written as the process exits).
static POSTXFER_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" {
    fn tzset();
}

/// clientserver.c's (and clientname.c's, access.c's) file statics.
#[derive(Clone)]
pub struct DaemonState {
    pub rl_nulls: bool,
    pub early_input: Option<Bytes>,
    pub namecvt_pid: i32,
    pub namecvt_fd_req: i32,
    pub namecvt_fd_ans: i32,
    pub pid_file_fd: i32,
    pub gid_list: Vec<u32>,
    /// The negotiated daemon-auth digest (CSUM_MD4_OLD for an old md4 peer).
    pub auth_csum_num: i32,
    pub ipaddr_buf: Bytes,
    pub name_buf: Bytes,
    pub allow_forward_dns: bool,
}

impl Default for DaemonState {
    fn default() -> Self {
        DaemonState {
            rl_nulls: false,
            early_input: None,
            namecvt_pid: 0,
            namecvt_fd_req: -1,
            namecvt_fd_ans: -1,
            pid_file_fd: -1,
            gid_list: Vec::new(),
            auth_csum_num: 0,
            ipaddr_buf: Vec::new(),
            name_buf: Vec::new(),
            allow_forward_dns: false,
        }
    }
}

/// A host for messages: None is undetermined_hostname.
pub fn host_str(h: &Option<Bytes>) -> Bytes {
    h.clone().unwrap_or_else(|| UNDETERMINED_HOSTNAME.to_vec())
}

pub fn set_env_str(var: &str, s: &[u8]) {
    std::env::set_var(var, OsStr::from_bytes(s));
}

pub fn set_env_num(var: &str, num: i64) {
    std::env::set_var(var, num.to_string());
}

fn wifexited(s: i32) -> bool {
    s & 0x7f == 0
}

fn wexitstatus(s: i32) -> i32 {
    (s >> 8) & 0xff
}

/// The process is ending with `code`: tell the post-xfer helper (as the C parent's
/// waitpid() would learn it).
pub fn postxfer_notify(code: i32) {
    let fd = POSTXFER_FD.swap(-1, Ordering::SeqCst);
    if fd < 0 {
        return;
    }
    let raw = (code & 0xff) << 8;
    let s = format!("{}\n", raw);
    unsafe {
        libc::write(fd, s.as_ptr() as *const libc::c_void, s.len());
        libc::close(fd);
    }
}

/// Close everything above stderr except `keep` (a fork child's copies are gone by exec;
/// a spawned process gets whatever was not close-on-exec, which it must not hold).
fn close_inherited_fds(keep: &[i32]) {
    let mut fds: Vec<i32> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                fds.push(n);
            }
        }
    } else {
        fds.extend(3..1024);
    }
    for fd in fds {
        if fd > 2 && !keep.contains(&fd) {
            unsafe { libc::close(fd) };
        }
    }
}

/// read_arg_from_pipe(): one NUL-terminated arg (a too-long one is truncated); None on
/// EOF or a read error.
fn read_arg_from_pipe(fd: i32, limit: usize) -> Option<Bytes> {
    let mut buf = Vec::new();
    loop {
        let mut c = 0u8;
        let got = unsafe { libc::read(fd, &mut c as *mut u8 as *mut libc::c_void, 1) };
        if got != 1 {
            if got < 0 && errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        if c == 0 {
            break;
        }
        if buf.len() < limit - 1 {
            buf.push(c);
        } else {
            *buf.last_mut().unwrap() = c;
        }
    }
    Some(buf)
}

/// The forked child of start_pre_exec(): the request and args from stdin into the
/// environment, then the command by the shell with the rest of the pipe as its stdin.
pub fn pre_exec_helper(cmd: &[u8]) -> i32 {
    close_inherited_fds(&[]);
    let req = match read_arg_from_pipe(0, BIGPATHBUFLEN) {
        Some(r) if !r.is_empty() => r,
        _ => return 1,
    };
    set_env_str("RSYNC_REQUEST", &req);
    let mut j = 0;
    loop {
        match read_arg_from_pipe(0, BIGPATHBUFLEN) {
            None => return 1,
            Some(a) if a.is_empty() => break,
            Some(a) => {
                set_env_str(&format!("RSYNC_ARG{}", j), &a);
                j += 1;
            }
        }
    }
    let status = shell_exec(cmd);
    if !wifexited(status) {
        return 1;
    }
    wexitstatus(status)
}

/// The waiting parent of "post-xfer exec": the daemon's exit status from stdin into
/// RSYNC_RAW_STATUS/RSYNC_EXIT_STATUS, then the command.
pub fn post_xfer_helper(close_stdout: bool, cmd: &[u8]) -> i32 {
    close_inherited_fds(&[]);
    let mut data = Vec::new();
    let mut b = [0u8; 64];
    loop {
        let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, b.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        data.extend_from_slice(&b[..n as usize]);
    }
    // The parent closed the connection (f_in, and f_out when it differs).
    unsafe { libc::close(0) };
    if close_stdout {
        unsafe { libc::close(1) };
    }
    let mut status: i32 = String::from_utf8_lossy(&data).trim().parse().unwrap_or(-1);
    set_env_num("RSYNC_RAW_STATUS", status as i64);
    status = if status != -1 && wifexited(status) { wexitstatus(status) } else { -1 };
    set_env_num("RSYNC_EXIT_STATUS", status as i64);
    if shell_exec(cmd) < 0 {
        status = -1;
    }
    status
}

/// A pipe whose both ends are close-on-exec.
fn cloexec_pipe() -> Option<[i32; 2]> {
    let mut p = [-1i32; 2];
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return None;
    }
    Some(p)
}

/// is_inetd_socket(): a connected IP stream (or a named Unix one) on fd.
fn is_inetd_socket(fd: i32) -> bool {
    let mut t: libc::c_int = 0;
    let mut tl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut pl = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    unsafe {
        if libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, &mut t as *mut _ as *mut libc::c_void, &mut tl) != 0
            || t != libc::SOCK_STREAM
            || libc::getpeername(fd, &mut peer as *mut _ as *mut libc::sockaddr, &mut pl) != 0
        {
            return false;
        }
    }
    let fam = peer.ss_family as i32;
    if fam == libc::AF_INET || fam == libc::AF_INET6 {
        return true;
    }
    if fam == libc::AF_UNIX {
        let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut ll = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe { libc::getsockname(fd, &mut local as *mut _ as *mut libc::sockaddr, &mut ll) } != 0 || local.ss_family as i32 != libc::AF_UNIX {
            return false;
        }
        let off = std::mem::size_of::<libc::sa_family_t>();
        if (ll as usize) <= off {
            return false;
        }
        let un = unsafe { &*(&local as *const _ as *const libc::sockaddr_un) };
        let n = ((ll as usize) - off).min(un.sun_path.len());
        return un.sun_path[..n].iter().any(|&c| c != 0);
    }
    false
}

/// sscanf(buf, "@RSYNCD: %d.%d", ...): (conversions, protocol, sub).
fn scan_greeting(buf: &[u8]) -> (i32, i32, i32) {
    if !buf.starts_with(b"@RSYNCD:") {
        return (0, 0, 0);
    }
    let ws = |c: u8| c == b' ' || (9..=13).contains(&c);
    let num = |i: &mut usize| -> Option<i32> {
        while *i < buf.len() && ws(buf[*i]) {
            *i += 1;
        }
        let st = *i;
        if *i < buf.len() && (buf[*i] == b'+' || buf[*i] == b'-') {
            *i += 1;
        }
        let ds = *i;
        while *i < buf.len() && buf[*i].is_ascii_digit() {
            *i += 1;
        }
        if *i == ds {
            *i = st;
            return None;
        }
        Some(atoi(&buf[st..*i]))
    };
    let mut i = 8;
    let p = match num(&mut i) {
        Some(p) => p,
        None => return (0, 0, 0),
    };
    if buf.get(i) != Some(&b'.') {
        return (1, p, 0);
    }
    i += 1;
    match num(&mut i) {
        Some(s) => (2, p, s),
        None => (1, p, 0),
    }
}

/// A started exec hook: its pid and our ends of its pipes.
struct PreExec {
    pid: i32,
    arg_fd: i32,
    err_fd: i32,
}

impl Rs {
    fn daemon_handshake_timeout(&self, module: i32) -> i32 {
        let t = self.lp_timeout(module);
        if t <= 0 || t > DAEMON_HANDSHAKE_TIMEOUT {
            DAEMON_HANDSHAKE_TIMEOUT
        } else {
            t
        }
    }

    /// start_socket_client(): connect to an rsyncd, pick the module (or list them), and
    /// hand over to client_run().  -1 for a start-up error.
    pub fn start_socket_client(&mut self, host: &[u8], remote_argv: Vec<Bytes>, argv: Vec<Bytes>) -> R<i32> {
        // Redundant with start_inband_exchange(), but before a socket is opened.
        if remote_argv.first().and_then(|a| a.first()) == Some(&b'/') {
            self.rprintf(FERROR, b"ERROR: The remote path must start with a module name not a /\n".to_vec());
            return Ok(-1);
        }
        let (user, host): (Option<Bytes>, Bytes) = match host.iter().rposition(|&c| c == b'@') {
            Some(p) => (Some(host[..p].to_vec()), host[p + 1..].to_vec()),
            None => (None, host.to_vec()),
        };
        let (port, ba, af) = (self.o.rsync_port, self.o.bind_address.clone(), self.o.default_af_hint);
        let fd = self.open_socket_out_wrapped(&host, port, ba.as_deref(), af)?;
        if fd == -1 {
            bail!(RERR_SOCKETIO);
        }
        self.setup_iconv()?;
        let ret = self.start_inband_exchange(fd, fd, user.as_deref(), &remote_argv)?;
        if ret != 0 {
            return Ok(ret);
        }
        self.client_run(fd, fd, crate::pipe::ChildRef::None, argv)
    }

    /// exchange_protocols(): greetings both ways (and the motd from a daemon); false on
    /// failure (-1).
    fn exchange_protocols(&mut self, f_in: i32, f_out: i32, am_client: bool) -> R<bool> {
        self.output_daemon_greeting(f_out, am_client)?;
        if !am_client {
            let motd = self.lp_motd_file();
            if !motd.is_empty() {
                // The motd goes to every client, so a planted symlink would leak its
                // target: refuse symlinks not owned by uid 0 or our euid.
                let fd = self.open_no_attacker_symlinks(&motd, libc::O_RDONLY, 0);
                if fd >= 0 {
                    let mut buf = vec![0u8; 1023];
                    loop {
                        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                        if n <= 0 {
                            break;
                        }
                        self.write_buf(f_out, &buf[..n as usize])?;
                    }
                    unsafe { libc::close(fd) };
                    self.write_sbuf(f_out, b"\n")?;
                }
            }
        }
        // (This strips the \n.)
        let buf = match self.read_line_old(f_in, 1024, false)? {
            Some(b) => b,
            None => {
                if am_client {
                    self.rprintf(FERROR, b"rsync: did not see server greeting\n".to_vec());
                }
                return Ok(false);
            }
        };
        let (n, rp, rs) = scan_greeting(&buf);
        if n < 1 {
            if am_client {
                self.rprintf(FERROR, bfmt!("rsync: server sent \"{}\" rather than greeting\n", Bs(&buf)));
            } else {
                self.io_printf(f_out, b"@ERROR: protocol startup error\n")?;
            }
            return Ok(false);
        }
        self.compat.remote_protocol = rp;
        let mut remote_sub = if n >= 2 { rs } else { -1 };
        if remote_sub < 0 {
            if rp >= 30 {
                if am_client {
                    self.rprintf(FERROR, bfmt!("rsync: the server omitted the subprotocol value: {}\n", Bs(&buf)));
                } else {
                    self.io_printf(f_out, &bfmt!("@ERROR: your client omitted the subprotocol value: {}\n", Bs(&buf)))?;
                }
                return Ok(false);
            }
            remote_sub = 0;
        }
        let rest = if buf.len() > 9 { &buf[9..] } else { &b""[..] };
        match rest.iter().position(|&c| c == b' ') {
            Some(p) => {
                let mut c = rest[p + 1..].to_vec();
                if let Some(nl) = c.iter().position(|&x| x == b'\n') {
                    c.truncate(nl);
                }
                self.compat.daemon_auth_choices = Some(c);
            }
            None => {
                self.compat.daemon_auth_choices = None;
                if rp > 31 {
                    if am_client {
                        self.rprintf(FERROR, bfmt!("rsync: the server omitted the digest name list: {}\n", Bs(&buf)));
                    } else {
                        self.io_printf(f_out, &bfmt!("@ERROR: your client omitted the digest name list: {}\n", Bs(&buf)))?;
                    }
                    return Ok(false);
                }
            }
        }
        let our_sub = 0; // get_subprotocol_version(): SUBPROTOCOL_VERSION is 0
        if self.protocol_version > rp {
            self.protocol_version = rp;
            if remote_sub != 0 {
                self.protocol_version -= 1;
            }
        } else if self.protocol_version == rp && remote_sub != our_sub {
            self.protocol_version -= 1;
        }
        if self.protocol_version >= 30 {
            self.ds.rl_nulls = true;
        }
        Ok(true)
    }

    /// start_inband_exchange(): the client's half of the daemon handshake (on a socket,
    /// or a remote shell running a daemon).  0, or -1 on failure.
    pub fn start_inband_exchange(&mut self, f_in: i32, f_out: i32, user: Option<&[u8]>, argv: &[Bytes]) -> R<i32> {
        let first = argv.first().cloned().unwrap_or_default();
        if first.first() == Some(&b'/') {
            self.rprintf(FERROR, b"ERROR: The remote path must start with a module name\n".to_vec());
            return Ok(-1);
        }
        let modlen = first.iter().position(|&c| c == b'/').unwrap_or(first.len());
        let mut modname: Bytes = first[..modlen].to_vec();
        modname.push(b'/');
        let user: Option<Bytes> = match user {
            Some(u) => Some(u.to_vec()),
            None => std::env::var_os("USER").or_else(|| std::env::var_os("LOGNAME")).map(|v| v.as_bytes().to_vec()),
        };
        if !self.exchange_protocols(f_in, f_out, true)? {
            return Ok(-1);
        }
        if let Some(eif) = self.o.early_input_file.clone() {
            // Refuse symlinks not owned by uid 0 or our euid anywhere in the path.
            let fd = self.open_no_attacker_symlinks(&eif, libc::O_RDONLY, 0);
            let mut st = crate::syscall::zstat();
            if fd < 0 || self.do_fstat(fd, &mut st) < 0 {
                let e = errno();
                self.rsyserr(FERROR, e, &bfmt!("failed to open {}", Bs(&eif)));
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                return Ok(-1);
            }
            let mut left = st.st_size as i64;
            if left > BIGPATHBUFLEN as i64 {
                self.rprintf(FERROR, bfmt!("{} is > {} bytes.\n", Bs(&eif), BIGPATHBUFLEN));
                unsafe { libc::close(fd) };
                return Ok(-1);
            }
            if left > 0 {
                self.io_printf(f_out, &bfmt!("{}{}\n", Bs(EARLY_INPUT_CMD), left))?;
                let mut buf = vec![0u8; left as usize];
                while left > 0 {
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, left as usize) };
                    if n <= 0 {
                        // feof()
                        self.rprintf(FERROR, bfmt!("Early EOF in {}\n", Bs(&eif)));
                        unsafe { libc::close(fd) };
                        return Ok(-1);
                    }
                    self.write_buf(f_out, &buf[..n as usize])?;
                    left -= n as i64;
                }
            }
            unsafe { libc::close(fd) };
        }
        let mut sargs: Vec<Option<Bytes>> = Vec::new();
        self.server_options(&mut sargs)?;
        if sargs.len() >= MAX_ARGS - 2 {
            self.rprintf(FERROR, b"internal: args[] overflowed in do_cmd()\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        sargs.push(Some(b".".to_vec()));
        // Unless --old-args: make sure that an arg won't split at a module name.
        let line: Bytes = bfmt!(" {}", Bs(&modname));
        let find = |hay: &[u8], from: usize| -> Option<usize> {
            if line.is_empty() || hay.len() < line.len() {
                return None;
            }
            (from..=hay.len() - line.len()).find(|&i| hay[i..].starts_with(&line))
        };
        for a in argv {
            if sargs.len() >= MAX_ARGS - 1 {
                self.rprintf(FERROR, b"internal: args[] overflowed in do_cmd()\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            if a.len() == modlen && a[..] == modname[..modlen] {
                // We send "modname/".
                sargs.push(Some(modname.clone()));
                continue;
            }
            let mut extra = a.first() == Some(&b'-');
            if self.o.old_style_args == 0 && find(a, 0).is_some() {
                extra = true;
            }
            if !extra {
                sargs.push(Some(a.clone()));
                continue;
            }
            let mut t = Vec::with_capacity(a.len() + 8);
            if a.first() == Some(&b'-') {
                t.extend_from_slice(b"./");
            }
            let mut i = 0;
            while i < a.len() {
                if self.o.old_style_args == 0 && a[i] == b' ' && a[i..].starts_with(&line) {
                    t.push(b'[');
                    t.push(a[i]);
                    t.push(b']');
                } else {
                    t.push(a[i]);
                }
                i += 1;
            }
            sargs.push(Some(t));
        }
        if self.debug_gte(DEBUG_CMD, 1) {
            let shown: Vec<Bytes> = sargs.iter().take_while(|a| a.is_some()).map(|a| a.clone().unwrap()).collect();
            self.print_child_argv("sending daemon args:", &shown);
        }
        self.io_printf(f_out, &bfmt!("{}\n", Bs(&modname[..modlen])))?;
        // Old servers may just drop the connection here, rather than sending a proper
        // EXIT command.
        self.io.kluge_around_eof = if self.o.list_only != 0 && self.protocol_version < 25 { 1 } else { 0 };
        loop {
            let line = match self.read_line_old(f_in, BIGPATHBUFLEN, false)? {
                Some(l) => l,
                None => {
                    self.rprintf(FERROR, b"rsync: didn't get server startup line\n".to_vec());
                    return Ok(-1);
                }
            };
            if line.starts_with(b"@RSYNCD: AUTHREQD ") {
                self.auth_client(f_out, user.as_deref(), &line[18..])?;
                continue;
            }
            if line == b"@RSYNCD: OK" {
                break;
            }
            if line == b"@RSYNCD: EXIT" {
                // The end of a module listing: no transfer, just exit.
                self.flush_stdout();
                std::process::exit(0);
            }
            if line.starts_with(b"@ERROR") {
                // Always fatal; the server now closes the socket.
                self.rprintf(FERROR, bfmt!("{}\n", Bs(&line)));
                return Ok(-1);
            }
            // A motd line or a module listing (no way to tell them apart).
            if self.o.output_motd != 0 {
                self.rprintf(FINFO, bfmt!("{}\n", Bs(&line)));
            }
        }
        self.io.kluge_around_eof = 0;
        if self.ds.rl_nulls {
            for a in &sargs {
                // Stop at the --secluded-args NULL.
                match a {
                    Some(a) => {
                        self.write_sbuf(f_out, a)?;
                        self.write_byte(f_out, 0)?;
                    }
                    None => break,
                }
            }
            self.write_byte(f_out, 0)?;
        } else {
            for a in &sargs {
                let s: Bytes = a.clone().unwrap_or_else(|| b"(null)".to_vec());
                self.io_printf(f_out, &bfmt!("{}\n", Bs(&s)))?;
            }
            self.write_sbuf(f_out, b"\n")?;
        }
        if self.o.protect_args != 0 {
            let mut pa: Vec<Bytes> = vec![b"rsync".to_vec()];
            if let Some(s) = sargs.iter().position(|a| a.is_none()) {
                for a in &sargs[s + 1..] {
                    pa.push(a.clone().unwrap_or_default());
                }
            }
            self.send_protected_args(f_out, &pa)?;
        }
        if self.protocol_version < 23 && (self.protocol_version == 22 || self.o.am_sender == 0) {
            self.io_start_multiplex_in(f_in);
        }
        Ok(0)
    }

    /// start_pre_exec(): start an exec hook that first reads the request and args from
    /// a pipe (our `arg_fd`); with `want_err`, its stdout comes back on `err_fd`.
    fn start_pre_exec(&mut self, cmd: &[u8], want_err: bool) -> Option<PreExec> {
        let err = if want_err {
            match cloexec_pipe() {
                Some(p) => Some(p),
                None => return None,
            }
        } else {
            None
        };
        let arg = match cloexec_pipe() {
            Some(p) => p,
            None => {
                if let Some(e) = err {
                    unsafe {
                        libc::close(e[0]);
                        libc::close(e[1]);
                    }
                }
                return None;
            }
        };
        let mut fds = vec![(0, arg[0])];
        if let Some(e) = err {
            fds.push((1, e[1]));
        }
        let argv0 = self.raw_argv.first().cloned().unwrap_or_else(|| b"rsync".to_vec());
        let r = spawn_self(&argv0, &[HELPER_PRE_EXEC.to_vec(), cmd.to_vec()], &fds, &[], false);
        unsafe {
            libc::close(arg[0]);
            if let Some(e) = err {
                libc::close(e[1]);
            }
        }
        match r {
            Ok(pid) => {
                crate::util::set_blocking(arg[1]);
                if let Some(e) = err {
                    crate::util::set_blocking(e[0]);
                }
                Some(PreExec { pid, arg_fd: arg[1], err_fd: err.map_or(-1, |e| e[0]) })
            }
            Err(e) => {
                unsafe {
                    libc::close(arg[1]);
                    if let Some(p) = err {
                        libc::close(p[0]);
                    }
                }
                set_errno(e);
                None
            }
        }
    }

    fn write_pre_exec_args(&mut self, write_fd: i32, request: Option<&[u8]>, early_argv: Option<&[Bytes]>, argv: Option<&[Bytes]>, exec_type: i32) -> R<()> {
        let request: &[u8] = request.unwrap_or(b"(NONE)");
        let mut out = request.to_vec();
        out.push(0);
        let mut j = 0;
        if let Some(ea) = early_argv {
            for a in ea {
                out.extend_from_slice(a);
                out.push(0);
            }
            // Skip the arg0 name in argv.
            j = 1;
        }
        if let Some(av) = argv {
            for a in av.iter().skip(j) {
                out.extend_from_slice(a);
                out.push(0);
            }
        }
        out.push(0);
        if exec_type == 1 {
            if let Some(ei) = &self.ds.early_input {
                out.extend_from_slice(ei);
            }
        }
        self.write_buf(write_fd, &out)?;
        // The name converter needs this left open.
        if exec_type != 2 {
            unsafe { libc::close(write_fd) };
        }
        Ok(())
    }

    /// finish_pre_exec(): its output (CRLF made LF) and its exit; an error message, or
    /// None when it succeeded.
    fn finish_pre_exec(&mut self, desc: &str, pid: i32, read_fd: i32) -> Option<Bytes> {
        let mut buf: Bytes = Vec::new();
        if read_fd >= 0 {
            let mut tmp = vec![0u8; BIGPATHBUFLEN - 1];
            while buf.len() < BIGPATHBUFLEN - 1 {
                let want = BIGPATHBUFLEN - 1 - buf.len();
                let n = unsafe { libc::read(read_fd, tmp.as_mut_ptr() as *mut libc::c_void, want) };
                if n <= 0 {
                    if n < 0 && errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                buf.extend_from_slice(&tmp[..n as usize]);
            }
            unsafe { libc::close(read_fd) };
            let b = till_nul(&buf).to_vec();
            buf.clear();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') {
                    i += 1;
                    continue;
                }
                buf.push(b[i]);
                i += 1;
            }
        }
        let mut status = -1;
        let w = loop {
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r == -1 && errno() == libc::EINTR {
                continue;
            }
            break r;
        };
        if w < 0 || !wifexited(status) || wexitstatus(status) != 0 {
            if w < 0 {
                status = -1;
            }
            let e = errno();
            let (s1, s2) = if status < 0 { (": ".to_string(), strerror(e)) } else { (String::new(), String::new()) };
            let colon = if buf.is_empty() { "" } else { ":" };
            return Some(bfmt!("{} returned failure ({}){}{}{}\n{}", desc, status, s1, s2, colon, Bs(&buf)));
        }
        None
    }

    fn path_failure(&mut self, f_out: i32, dir: &[u8], was_chdir: bool) -> R<i32> {
        if was_chdir {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("chdir {} failed", Bs(dir)));
        } else {
            self.rprintf(FLOG, bfmt!("normalize_path({}) failed\n", Bs(dir)));
        }
        self.io_printf(f_out, b"@ERROR: chdir failed\n")?;
        Ok(-1)
    }

    /// normalize_path(): None when the path would be too long.
    fn normalize_path_opt(&self, path: &[u8]) -> Option<(Bytes, usize)> {
        if path.first() != Some(&b'/') && self.fs.curr_dir.len() + 1 + path.len() >= MAXPATHLEN {
            return None;
        }
        Some(self.normalize_path(path))
    }

    fn add_a_group(&mut self, f_out: i32, gname: &[u8]) -> R<bool> {
        match self.group_to_gid(gname, true)? {
            Some(g) => {
                self.ds.gid_list.push(g);
                Ok(true)
            }
            None => {
                self.rprintf(FLOG, bfmt!("Invalid gid {}\n", Bs(gname)));
                self.io_printf(f_out, &bfmt!("@ERROR: invalid gid {}\n", Bs(gname)))?;
                Ok(false)
            }
        }
    }

    fn want_all_groups(&mut self, f_out: i32, uid: u32) -> R<bool> {
        match self.getallgroups(uid) {
            Ok(g) => {
                self.ds.gid_list.extend(g);
                Ok(true)
            }
            Err(err) => {
                let e = errno();
                self.rsyserr(FLOG, e, err.as_bytes());
                self.io_printf(f_out, &bfmt!("@ERROR: {}\n", err))?;
                Ok(false)
            }
        }
    }

    /// rsync_module(): serve module i to the client.  -1 when refused.
    fn rsync_module(&mut self, f_in: i32, f_out: i32, i: i32, addr: &[u8], mut host: Option<Bytes>) -> R<i32> {
        let name = self.lp_name(i);
        let mut use_chroot = self.lp_use_chroot(i); // 1 yes, 0 no, -1 unset
        set_env_str("RSYNC_MODULE_NAME", &name);
        let cs = self.lp_charset(i);
        self.o.iconv_opt = Some(cs.clone());
        if !cs.is_empty() {
            self.setup_iconv()?;
        }
        self.o.iconv_opt = None;
        // Reverse lookup off globally but on for this module: do it now, before the
        // access check.
        if host.is_none() && self.lp_reverse_lookup(i) {
            let a = self.client_addr(f_in)?;
            host = Some(self.client_name(&a));
        }
        set_env_str("RSYNC_HOST_NAME", &host_str(&host));
        set_env_str("RSYNC_HOST_ADDR", addr);
        if !self.allow_access(addr, &mut host, i) {
            let h = host_str(&host);
            self.rprintf(FLOG, bfmt!("rsync denied on module {} from {} ({})\n", Bs(&name), Bs(&h), Bs(addr)));
            if !self.lp_list(i) {
                self.io_printf(f_out, &bfmt!("@ERROR: Unknown module '{}'\n", Bs(&name)))?;
            } else {
                self.io_printf(f_out, &bfmt!("@ERROR: access denied to {} from {} ({})\n", Bs(&name), Bs(&h), Bs(addr)))?;
            }
            return Ok(-1);
        }
        let hs = host_str(&host);
        if self.o.am_daemon > 0 {
            self.rprintf(FLOG, bfmt!("rsync allowed access on module {} from {} ({})\n", Bs(&name), Bs(&hs), Bs(addr)));
        }
        let (lf, mc) = (self.lp_lock_file(i), self.lp_max_connections(i));
        if !self.claim_connection(&lf, mc) {
            let e = errno();
            if e != 0 {
                self.rsyserr(FLOG, e, &bfmt!("failed to open lock file {}", Bs(&lf)));
                self.io_printf(f_out, b"@ERROR: failed to open lock file\n")?;
            } else {
                self.rprintf(FLOG, bfmt!("max connections ({}) reached\n", mc));
                self.io_printf(f_out, &bfmt!("@ERROR: max connections ({}) reached -- try again later\n", mc))?;
            }
            return Ok(-1);
        }
        // (May also be overridden by auth_server().)
        self.read_only = self.lp_read_only(i);
        // The module's timeout policy can tighten the deadline while the claimed slot is
        // awaiting authentication.
        let t = self.daemon_handshake_timeout(i);
        self.set_daemon_handshake_timeout(t);
        let au = self.auth_server(f_in, f_out, i, &hs, addr, b"@RSYNCD: AUTHREQD ")?;
        let au = match au {
            Some(a) => a,
            None => {
                self.io_printf(f_out, &bfmt!("@ERROR: auth failed on module {}\n", Bs(&name)))?;
                return Ok(-1);
            }
        };
        set_env_str("RSYNC_USER_NAME", &au);
        self.auth_user = Some(au.clone());
        // Local setup and the operator's hooks don't count against the peer's read time.
        self.set_daemon_handshake_timeout(0);
        self.module_id = i;
        let mid = i;
        if self.lp_transfer_logging(mid) && self.o.logfile_format.is_none() {
            self.o.logfile_format = Some(self.lp_log_format(mid));
        }
        if log_format_has(self.o.logfile_format.as_deref(), b'i') {
            self.o.logfile_format_has_i = 1;
        }
        if self.o.logfile_format_has_i != 0 || log_format_has(self.o.logfile_format.as_deref(), b'o') {
            self.o.logfile_format_has_o_or_i = 1;
        }
        let mut uid = unsafe { libc::getuid() };
        self.o.am_root = (uid == 0) as i32;
        let lu = self.lp_uid(mid);
        let p: Option<Bytes> = if !lu.is_empty() { Some(lu) } else if self.o.am_root != 0 { Some(NOBODY_USER.to_vec()) } else { None };
        let set_uid = match p {
            Some(p) => match self.user_to_uid(&p, true)? {
                Some(u) => {
                    uid = u;
                    true
                }
                None => {
                    self.rprintf(FLOG, bfmt!("Invalid uid {}\n", Bs(&p)));
                    self.io_printf(f_out, &bfmt!("@ERROR: invalid uid {}\n", Bs(&p)))?;
                    return Ok(-1);
                }
            },
            None => false,
        };
        let lg = self.lp_gid(mid);
        let gids = if lg.is_empty() { Vec::new() } else { crate::authenticate::conf_tokens(&lg) };
        if let Some(first) = gids.first() {
            // The "*" gid must be the first item in the list.
            if first == b"*" {
                if !self.want_all_groups(f_out, uid)? {
                    return Ok(-1);
                }
            } else if !self.add_a_group(f_out, first)? {
                return Ok(-1);
            }
            for g in &gids[1..] {
                if !self.add_a_group(f_out, g)? {
                    return Ok(-1);
                }
            }
        } else if self.o.am_root != 0 && !self.add_a_group(f_out, NOBODY_GROUP)? {
            return Ok(-1);
        }
        let mut module_dir = self.lp_path(mid);
        if module_dir.is_empty() {
            self.rprintf(FLOG, bfmt!("No path specified for module {}\n", Bs(&name)));
            self.io_printf(f_out, b"@ERROR: no path setting.\n")?;
            return Ok(-1);
        }
        let find_dot = |d: &[u8]| -> Option<usize> { d.windows(3).position(|w| w == b"/./") };
        if use_chroot < 0 {
            if find_dot(&module_dir).is_some() {
                // The module expects a chroot inner & outer path.
                use_chroot = 1;
            } else if unsafe { libc::chroot(b"/\0".as_ptr() as *const libc::c_char) } < 0 {
                let e = errno();
                self.rprintf(FLOG, bfmt!("chroot test failed: {}. Switching 'use chroot' from unset to false.\n", strerror(e)));
                use_chroot = 0;
            } else {
                if unsafe { libc::chdir(b"/\0".as_ptr() as *const libc::c_char) } < 0 {
                    let e = errno();
                    self.rsyserr(FLOG, e, b"chdir(\"/\") failed");
                }
                use_chroot = 1;
            }
        }
        let module_chdir: Bytes;
        let full_module_path: Bytes;
        let mut module_dirlen: usize;
        if use_chroot != 0 {
            if let Some(p) = find_dot(&module_dir) {
                module_chdir = match self.normalize_path_opt(&module_dir[..p]) {
                    Some((d, _)) => d,
                    None => return self.path_failure(f_out, &module_dir[..p], false),
                };
                let inner = match self.normalize_path_opt(&module_dir[p + 2..]) {
                    Some(x) => x,
                    None => return self.path_failure(f_out, &module_dir[p..], false),
                };
                full_module_path = self.normalize_path_opt(&module_dir).map_or(module_dir.clone(), |x| x.0);
                module_dirlen = inner.1;
                module_dir = inner.0;
            } else {
                module_chdir = match self.normalize_path_opt(&module_dir) {
                    Some((d, _)) => d,
                    None => return self.path_failure(f_out, &module_dir, false),
                };
                full_module_path = module_chdir.clone();
                module_dir = b"/".to_vec();
                module_dirlen = 1;
            }
        } else {
            let (d, l) = match self.normalize_path_opt(&module_dir) {
                Some(x) => x,
                None => return self.path_failure(f_out, &module_dir, false),
            };
            module_chdir = d.clone();
            module_dirlen = l;
            module_dir = d.clone();
            full_module_path = d;
        }
        set_env_str("RSYNC_MODULE_PATH", &full_module_path);
        self.full_module_path = Some(full_module_path);
        if module_dirlen == 1 {
            module_dirlen = 0;
            self.set_filter_dir(b"/");
        } else {
            let md = module_dir[..module_dirlen.min(module_dir.len())].to_vec();
            self.set_filter_dir(&md);
        }
        self.module_dir = Some(module_dir.clone());
        self.module_dirlen = module_dirlen;
        // From here to the end of the excludes, everything loaded is the operator's own
        // configuration (the ownership walk, without the module confinement that
        // peer-driven merges get).
        self.ex.daemon_config_filter_file = true;
        let p = self.lp_filter(mid);
        let t = self.rule_template(FILTRULE_WORD_SPLIT);
        self.parse_filter_str(FL_DAEMON, &p, t, XFLG_ABS_IF_SLASH | XFLG_DIR2WILD3)?;
        let p = self.lp_include_from(mid);
        let t = self.rule_template(FILTRULE_INCLUDE);
        self.parse_filter_file(FL_DAEMON, &p, t, XFLG_ABS_IF_SLASH | XFLG_DIR2WILD3 | XFLG_OLD_PREFIXES | XFLG_FATAL_ERRORS)?;
        let p = self.lp_include(mid);
        let t = self.rule_template(FILTRULE_INCLUDE | FILTRULE_WORD_SPLIT);
        self.parse_filter_str(FL_DAEMON, &p, t, XFLG_ABS_IF_SLASH | XFLG_DIR2WILD3 | XFLG_OLD_PREFIXES)?;
        let p = self.lp_exclude_from(mid);
        let t = self.rule_template(0);
        self.parse_filter_file(FL_DAEMON, &p, t, XFLG_ABS_IF_SLASH | XFLG_DIR2WILD3 | XFLG_OLD_PREFIXES | XFLG_FATAL_ERRORS)?;
        let p = self.lp_exclude(mid);
        let t = self.rule_template(FILTRULE_WORD_SPLIT);
        self.parse_filter_str(FL_DAEMON, &p, t, XFLG_ABS_IF_SLASH | XFLG_DIR2WILD3 | XFLG_OLD_PREFIXES)?;
        self.ex.daemon_config_filter_file = false;
        self.log_init(true)?;

        let mut pre_exec: Option<PreExec> = None;
        let early_exec = self.lp_early_exec(mid)?;
        let prexfer_exec = self.lp_prexfer_exec(mid)?;
        let postxfer_exec = self.lp_postxfer_exec(mid)?;
        let name_converter = self.lp_name_converter(mid)?;
        if (!early_exec.is_empty() || !prexfer_exec.is_empty() || !postxfer_exec.is_empty() || !name_converter.is_empty())
            && std::env::var_os("RSYNC_NO_XFER_EXEC").is_none()
        {
            set_env_num("RSYNC_PID", unsafe { libc::getpid() } as i64);
            // post-xfer exec: C forks, the parent waits for the child that carries on as
            // the daemon and then runs the command.
            if !postxfer_exec.is_empty() {
                let pp = match cloexec_pipe() {
                    Some(p) => p,
                    None => {
                        let e = errno();
                        self.rsyserr(FLOG, e, b"fork failed");
                        self.io_printf(f_out, b"@ERROR: fork failed\n")?;
                        return Ok(-1);
                    }
                };
                let argv0 = self.raw_argv.first().cloned().unwrap_or_else(|| b"rsync".to_vec());
                let close_out = if f_out != f_in && f_out == 1 { b"1".to_vec() } else { b"0".to_vec() };
                let r = spawn_self(&argv0, &[HELPER_POST_XFER.to_vec(), close_out, postxfer_exec.clone()], &[(0, pp[0])], &[], false);
                unsafe { libc::close(pp[0]) };
                match r {
                    Ok(_) => POSTXFER_FD.store(pp[1], Ordering::SeqCst),
                    Err(e) => {
                        unsafe { libc::close(pp[1]) };
                        self.rsyserr(FLOG, e, b"fork failed");
                        self.io_printf(f_out, b"@ERROR: fork failed\n")?;
                        return Ok(-1);
                    }
                }
            }
            // early exec: run it and wait for it.
            if !early_exec.is_empty() {
                let pe = match self.start_pre_exec(&early_exec, false) {
                    Some(p) => p,
                    None => {
                        let e = errno();
                        self.rsyserr(FLOG, e, b"early exec preparation failed");
                        self.io_printf(f_out, b"@ERROR: early exec preparation failed\n")?;
                        return Ok(-1);
                    }
                };
                self.write_pre_exec_args(pe.arg_fd, None, None, None, 1)?;
                if self.finish_pre_exec("early exec", pe.pid, -1).is_some() {
                    let e = errno();
                    self.rsyserr(FLOG, e, b"early exec failed");
                    self.io_printf(f_out, b"@ERROR: early exec failed\n")?;
                    return Ok(-1);
                }
            }
            // pre-xfer exec: it first waits for the user's request on its pipe.
            if !prexfer_exec.is_empty() {
                match self.start_pre_exec(&prexfer_exec, true) {
                    Some(p) => pre_exec = Some(p),
                    None => {
                        let e = errno();
                        self.rsyserr(FLOG, e, b"pre-xfer exec preparation failed");
                        self.io_printf(f_out, b"@ERROR: pre-xfer exec preparation failed\n")?;
                        return Ok(-1);
                    }
                }
            }
            if !name_converter.is_empty() {
                match self.start_pre_exec(&name_converter, true) {
                    Some(p) => {
                        self.ds.namecvt_pid = p.pid;
                        self.ds.namecvt_fd_req = p.arg_fd;
                        self.ds.namecvt_fd_ans = p.err_fd;
                    }
                    None => {
                        let e = errno();
                        self.rsyserr(FLOG, e, b"name-converter exec preparation failed");
                        self.io_printf(f_out, b"@ERROR: name-converter exec preparation failed\n")?;
                        return Ok(-1);
                    }
                }
            }
        }
        self.ds.early_input = None;

        let mut module_chdir = module_chdir;
        if use_chroot != 0 {
            // Cache the timezone data before the chroot hides /etc/localtime.
            unsafe { tzset() };
            let c = cstr(&module_chdir);
            if unsafe { libc::chroot(c.as_ptr()) } != 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("chroot(\"{}\") failed", Bs(&module_chdir)));
                self.io_printf(f_out, b"@ERROR: chroot failed\n")?;
                return Ok(-1);
            }
            // (Our real cwd is otherwise left outside the new root.)
            unsafe { libc::chdir(b"/\0".as_ptr() as *const libc::c_char) };
            self.am_chrooted = true;
            module_chdir = module_dir.clone();
        }
        if !self.change_dir(Some(&module_chdir), CD_NORMAL)? {
            return self.path_failure(f_out, &module_chdir, true);
        }
        // Pin the module root by identity now (cwd is the served root and we are still
        // privileged): the sender's later scans resolve against this fd.
        self.module_dirfd = if self.fs.cwd_fd >= 0 {
            crate::rs::dup_fd(self.fs.cwd_fd)
        } else {
            unsafe { libc::open(b".\0".as_ptr() as *const libc::c_char, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) }
        };
        if module_dirlen != 0 {
            self.sanitize_paths = true;
        }
        self.o.munge_symlinks = self.lp_munge_symlinks(mid);
        if self.o.munge_symlinks < 0 {
            self.o.munge_symlinks = (use_chroot == 0 || module_dirlen != 0) as i32;
        }
        if self.o.munge_symlinks != 0 {
            // The prefix without its trailing slash.
            let prefix = &SYMLINK_PREFIX[..SYMLINK_PREFIX.len() - 1];
            let mut st = crate::syscall::zstat();
            if self.do_stat(prefix, &mut st) == 0 && s_isdir(st.st_mode as u32) {
                self.rprintf(FLOG, bfmt!("Symlink munging is unsafe when a {} directory exists.\n", Bs(prefix)));
                self.io_printf(f_out, b"@ERROR: daemon security issue -- contact admin\n")?;
                bail!(RERR_UNSUPPORTED);
            }
        }
        // Secure symlink handling for a non-chrooted module, and for a chroot module
        // with a /./ inner boundary (the chroot confines the outer path, not the inner
        // module): no TOCTOU races between path checks and opens.
        self.use_secure_symlinks = self.o.am_daemon != 0 && (!self.am_chrooted || module_dirlen != 0) && !self.symlink_optout_allowed();

        if !self.ds.gid_list.is_empty() {
            let gl = self.ds.gid_list.clone();
            if unsafe { libc::setgid(gl[0]) } != 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("setgid {} failed", gl[0]));
                self.io_printf(f_out, b"@ERROR: setgid failed\n")?;
                return Ok(-1);
            }
            // Set the group(s) we want to be active.
            if unsafe { libc::setgroups(gl.len() as _, gl.as_ptr()) } != 0 {
                let e = errno();
                self.rsyserr(FLOG, e, b"setgroups failed");
                self.io_printf(f_out, b"@ERROR: setgroups failed\n")?;
                return Ok(-1);
            }
            self.our_gid = unsafe { libc::getgid() };
        }
        if set_uid {
            if unsafe { libc::setuid(uid) } < 0 || unsafe { libc::seteuid(uid) } < 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("setuid {} failed", uid));
                self.io_printf(f_out, b"@ERROR: setuid failed\n")?;
                return Ok(-1);
            }
            self.our_uid = unsafe { libc::getuid() };
            self.o.am_root = (self.our_uid == 0) as i32;
        }
        let td = self.lp_temp_dir(mid);
        if !td.is_empty() {
            if td.len() >= MAXPATHLEN - 10 {
                self.rprintf(FLOG, bfmt!("the 'temp dir' value for {} is WAY too long -- ignoring.\n", Bs(&name)));
                self.o.tmpdir = None;
            } else {
                self.o.tmpdir = Some(td);
            }
        }
        // One absolute bound across both read_args() calls: an anonymous module must not
        // be pinned by an argument trickled forever.
        let t = self.daemon_handshake_timeout(mid);
        self.set_daemon_handshake_timeout(t);
        self.io_printf(f_out, b"@RSYNCD: OK\n")?;

        let rl_nulls = self.ds.rl_nulls;
        let (mut argv, mut request) = self.read_args(f_in, Some(&name), BIGPATHBUFLEN, rl_nulls, true, true)?;
        let mut orig_argv = argv.clone();
        let save_munge_symlinks = self.o.munge_symlinks;
        // Future verbosity is controlled by the client's options.
        self.reset_output_levels();
        let mut parsed = self.parse_arguments(&argv)?;
        let orig_early_argv: Option<Vec<Bytes>>;
        if self.o.protect_args != 0 && parsed.is_some() {
            orig_early_argv = Some(orig_argv.clone());
            self.o.protect_args = 2;
            let (a2, r2) = self.read_args(f_in, Some(&name), BIGPATHBUFLEN, true, false, true)?;
            argv = a2;
            if r2.is_some() {
                request = r2;
            }
            orig_argv = argv.clone();
            parsed = self.parse_arguments(&argv)?;
        } else {
            orig_early_argv = None;
        }
        self.set_daemon_handshake_timeout(0);
        let ret = parsed.is_some();
        let argv: Vec<Bytes> = match parsed {
            Some(a) => a,
            None => argv,
        };
        // The user's setting unless the module sets True or False.
        if self.lp_open_noatime(mid) >= 0 {
            self.o.open_noatime = self.lp_open_noatime(mid);
        }
        // The client mustn't control this.
        self.o.munge_symlinks = save_munge_symlinks;
        if self.o.am_daemon > 0 {
            // A non-rsh-run daemon doesn't have stderr for messages.
            self.o.msgs2stderr = 0;
        }
        let mut err_msg: Option<Bytes> = None;
        if let Some(pe) = pre_exec.take() {
            self.write_pre_exec_args(pe.arg_fd, request.as_deref(), orig_early_argv.as_deref(), Some(&orig_argv), 0)?;
            err_msg = self.finish_pre_exec("pre-xfer exec", pe.pid, pe.err_fd);
        }
        if self.ds.namecvt_pid != 0 {
            let fd = self.ds.namecvt_fd_req;
            self.write_pre_exec_args(fd, request.as_deref(), orig_early_argv.as_deref(), Some(&orig_argv), 2)?;
        }
        // Don't let someone try to be tricky.
        self.o.am_server = 1;
        self.o.quiet = 0;
        if self.lp_ignore_errors(mid) {
            self.o.ignore_errors = 1;
        }
        if self.o.write_batch < 0 {
            self.o.dry_run = 1;
        }
        if self.lp_fake_super(mid) {
            if self.o.preserve_xattrs > 1 {
                self.o.preserve_xattrs = 1;
            }
            self.o.am_root = -1;
        } else if self.o.am_root < 0 {
            // Treat --fake-super from the client as --super.
            self.o.am_root = 2;
        }
        if self.o.filesfrom_fd == 0 {
            self.o.filesfrom_fd = f_in;
        }
        if let Some(req) = &request {
            let dir = if self.o.am_sender != 0 { "on" } else { "to" };
            if !au.is_empty() {
                self.rprintf(FLOG, bfmt!("rsync {} {} from {}@{} ({})\n", dir, Bs(req), Bs(&au), Bs(&hs), Bs(addr)));
            } else {
                self.rprintf(FLOG, bfmt!("rsync {} {} from {} ({})\n", dir, Bs(req), Bs(&hs), Bs(addr)));
            }
        }
        // Remember an explicit deletion-output request before max verbosity clamps
        // INFO_DEL (stdout_format also tells the server to send deletion names).
        if self.protocol_version >= 29 && self.info_gte(INFO_DEL, 1) && self.o.stdout_format.is_none() {
            self.o.stdout_format = Some(b"X".to_vec());
        }
        // Don't allow the logs to be flooded too fast.
        let mv = self.lp_max_verbosity(mid);
        self.limit_output_verbosity(mv);

        if self.protocol_version < 23 && (self.protocol_version == 22 || self.o.am_sender != 0) {
            self.io_start_multiplex_out(f_out)?;
        } else if !ret || err_msg.is_some() {
            // Get multiplexing started so the error gets back to the client, which
            // means finishing the protocol setup first in later versions.
            self.setup_protocol(f_out, f_in)?;
            if self.o.am_sender == 0 {
                // The option parsing failed, so it may not have seen the client's
                // --files-from: look for it by hand, or the socket would be in the wrong
                // state for the error message.
                if self.o.files_from.is_none() && argv.iter().any(|a| a.starts_with(b"--files-from")) {
                    self.o.files_from = Some(Vec::new());
                }
                if self.o.files_from.is_some() {
                    self.write_byte(f_out, 0)?;
                }
            }
            self.io_start_multiplex_out(f_out)?;
        }
        if !ret || err_msg.is_some() {
            if let Some(em) = err_msg {
                let mut rest: &[u8] = &em;
                while let Some(p) = rest.iter().position(|&c| c == b'\n') {
                    self.rwrite(FERROR, &rest[..p + 1], false);
                    rest = &rest[p + 1..];
                }
                if !rest.is_empty() {
                    self.rprintf(FERROR, bfmt!("{}\n", Bs(rest)));
                }
                self.io_flush(MSG_FLUSH)?;
            } else {
                self.option_error();
            }
            self.msleep(400);
            bail!(RERR_UNSUPPORTED);
        }
        if self.o.iconv_opt.is_none() {
            self.iconv.send = None;
            self.iconv.recv = None;
        }
        if self.o.numeric_ids == 0 {
            let nid = self.lp_numeric_ids(mid);
            let on = if use_chroot != 0 { nid != 0 && name_converter.is_empty() } else { nid == 1 };
            if on {
                // --numeric-ids without changing the protocol.
                self.o.numeric_ids = -1;
            }
        }
        let lt = self.lp_timeout(mid);
        if lt != 0 && (self.o.io_timeout == 0 || lt < self.o.io_timeout) {
            self.set_io_timeout(lt);
        }
        // Our incoming/outgoing chmod goes after the user's (ours win); a receiver also
        // keeps just ours, for when --perms wasn't given.
        let p = if self.o.am_sender != 0 { self.lp_outgoing_chmod(mid) } else { self.lp_incoming_chmod(mid) };
        if !p.is_empty() {
            let um = unsafe {
                let u = libc::umask(0);
                libc::umask(u);
                u as u32
            };
            match crate::chmod::parse_chmod_umask(&p, &mut self.o.chmod_modes, um) {
                Some(m) => self.daemon_chmod_modes = Some(m),
                None => {
                    let w = if self.o.am_sender != 0 { "outgo" } else { "incom" };
                    self.rprintf(FLOG, bfmt!("Invalid \"{}ing chmod\" directive: {}\n", w, Bs(&p)));
                }
            }
        }
        self.start_server(f_in, f_out, argv)?;
        Ok(0)
    }

    pub fn namecvt_active(&self) -> bool {
        self.ds.namecvt_pid != 0
    }

    /// namecvt_call() for an id: the name, or None.
    pub fn namecvt_call_id(&mut self, cmd: &str, id: u32) -> Option<Bytes> {
        self.namecvt_call(cmd, None, id).and_then(|(n, _)| n)
    }

    /// namecvt_call() for a name: the id, or None.
    pub fn namecvt_call_name(&mut self, cmd: &str, name: &[u8]) -> Option<u32> {
        self.namecvt_call(cmd, Some(name), 0).map(|(_, id)| id)
    }

    /// namecvt_call(): one request to the name converter, one line back.  An exit that
    /// C takes here is recorded for the next fallible call.
    fn namecvt_call(&mut self, cmd: &str, name: Option<&[u8]>, id: u32) -> Option<(Option<Bytes>, u32)> {
        let req: Bytes = match name {
            Some(n) => {
                if n.iter().any(|&c| c < b' ' || c == 0x7f) {
                    self.rprintf(FERROR, bfmt!("invalid name-converter token: {}\n", Bs(n)));
                    return None;
                }
                bfmt!("{} {}\n", cmd, Bs(n))
            }
            None => bfmt!("{} {}\n", cmd, id as libc::c_long),
        };
        if req.len() >= 1024 {
            self.rprintf(FERROR, b"namecvt_call() request was too large.\n".to_vec());
            self.set_pending_exit(crate::xc!(RERR_UNSUPPORTED));
            return None;
        }
        let fd = self.ds.namecvt_fd_req;
        loop {
            let got = unsafe { libc::write(fd, req.as_ptr() as *const libc::c_void, req.len()) };
            if got == req.len() as isize {
                break;
            }
            if got < 0 && errno() == libc::EINTR {
                continue;
            }
            self.rprintf(FERROR, b"Connection to name-converter failed.\n".to_vec());
            self.set_pending_exit(crate::xc!(RERR_SOCKETIO));
            return None;
        }
        let afd = self.ds.namecvt_fd_ans;
        let buf = match self.read_line_old(afd, 1024, false) {
            Ok(Some(b)) => b,
            Ok(None) => return None,
            Err(e) => {
                self.set_pending_exit(e);
                return None;
            }
        };
        if name.is_some() {
            // An unknown name returns an empty line, and atol("") would map it to root:
            // all digits, in range, or nothing.
            if buf.is_empty() || !buf.iter().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let v: u64 = std::str::from_utf8(&buf).ok()?.parse().ok()?;
            if v > u32::MAX as u64 {
                return None;
            }
            Some((None, v as u32))
        } else {
            Some((Some(buf), id))
        }
    }

    /// send_listing(): the modules with "list = yes".
    fn send_listing(&mut self, fd: i32) -> R<()> {
        let n = self.lp_num_modules();
        for i in 0..n {
            if self.lp_list(i) {
                let (nm, c) = (self.lp_name(i), self.lp_comment(i));
                self.io_printf(fd, &bfmt!("{:<15}\t{}\n", Bs(&nm), Bs(&c)))?;
            }
        }
        if self.protocol_version >= 25 {
            self.io_printf(fd, b"@RSYNCD: EXIT\n")?;
        }
        Ok(())
    }

    fn proxy_peer_allowed(&mut self, fd: i32) -> R<bool> {
        let mut host: Option<Bytes> = None;
        let addr = self.client_addr(fd)?;
        let list = self.lp_proxy_protocol_hosts();
        if !self.allow_proxy_protocol_peer(&list, &addr, &mut host) {
            let h = host_str(&host);
            self.rprintf(FLOG, bfmt!("proxy protocol rejected from untrusted peer {} ({})\n", Bs(&h), Bs(&addr)));
            return Ok(false);
        }
        Ok(true)
    }

    fn load_config(&mut self, globals_only: bool) -> R<bool> {
        if self.o.config_file.is_none() {
            self.o.config_file = Some(if self.o.am_daemon < 0 && self.o.am_root <= 0 { RSYNCD_USERCONF } else { RSYNCD_SYSCONF }.as_bytes().to_vec());
        }
        let cf = self.o.config_file.clone().unwrap();
        Ok(self.lp_load(&cf, globals_only)? != 0)
    }

    /// start_daemon(): a client has connected; talk to it.  -1 (the exit status) when
    /// the connection ends without a transfer.
    pub fn start_daemon(&mut self, f_in: i32, f_out: i32) -> R<i32> {
        // am_server is only set for a daemon run by a remote shell; am_daemon -1 marks
        // that one once am_server is forced on.
        if self.o.am_server != 0 {
            self.o.am_daemon = -1;
        }
        self.io_set_sock_fds(f_in, f_out);
        // The config file comes before anything that might log, so that "log file" is
        // honoured when run by inetd and by a remote shell.
        if !self.load_config(false)? {
            bail!(RERR_SYNTAX);
        }
        self.niceness_apply();
        // Bound the handshake before any peer input is read (the PROXY header too); an
        // rsh-run daemon has no shared slot to exhaust.
        if self.o.am_daemon > 0 {
            let t = self.daemon_handshake_timeout(-1);
            self.set_daemon_handshake_timeout(t);
        }
        if self.lp_proxy_protocol() && (!self.proxy_peer_allowed(f_in)? || !self.read_proxy_protocol_header(f_in)?) {
            return Ok(-1);
        }
        // The reverse DNS lookup before chroot/setuid (the result is cached), when any
        // module (or the global section) wants it, so that host-name ACLs still work
        // where DNS doesn't (in a chroot).
        let mut need_reverse = self.lp_reverse_lookup(-1);
        let n = self.lp_num_modules();
        for j in 0..n {
            if need_reverse {
                break;
            }
            if self.lp_reverse_lookup(j) {
                need_reverse = true;
            }
        }
        if need_reverse {
            let a = self.client_addr(f_in)?;
            self.client_name(&a);
        }
        let p = self.lp_daemon_chroot();
        if !p.is_empty() {
            // Initialise syslog before the chroot.
            self.log_init(false)?;
            unsafe { tzset() };
            let c = cstr(&p);
            if unsafe { libc::chroot(c.as_ptr()) } < 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("daemon chroot(\"{}\") failed", Bs(&p)));
                return Ok(-1);
            }
            // Deliberately not am_chrooted: that means the kernel confines paths at the
            // module boundary, and the daemon chroot doesn't.
            if unsafe { libc::chdir(b"/\0".as_ptr() as *const libc::c_char) } < 0 {
                let e = errno();
                self.rsyserr(FLOG, e, b"daemon chdir(\"/\") failed");
                return Ok(-1);
            }
        }
        let p = self.lp_daemon_gid();
        if !p.is_empty() {
            let gid = match self.group_to_gid(&p, true)? {
                Some(g) => g,
                None => {
                    self.rprintf(FLOG, bfmt!("Invalid daemon gid: {}\n", Bs(&p)));
                    return Ok(-1);
                }
            };
            if unsafe { libc::setgid(gid) } < 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("Unable to set group to daemon gid {}", gid));
                return Ok(-1);
            }
            self.our_gid = unsafe { libc::getgid() };
        }
        let p = self.lp_daemon_uid();
        if !p.is_empty() {
            let uid = match self.user_to_uid(&p, true)? {
                Some(u) => u,
                None => {
                    self.rprintf(FLOG, bfmt!("Invalid daemon uid: {}\n", Bs(&p)));
                    return Ok(-1);
                }
            };
            if unsafe { libc::setuid(uid) } < 0 {
                let e = errno();
                self.rsyserr(FLOG, e, &bfmt!("Unable to set user to daemon uid {}", uid));
                return Ok(-1);
            }
            self.our_uid = unsafe { libc::getuid() };
            self.o.am_root = (self.our_uid == 0) as i32;
        }
        let addr = self.client_addr(f_in)?;
        let host: Option<Bytes> = if self.lp_reverse_lookup(-1) { Some(self.client_name(&addr)) } else { None };
        let hs = host_str(&host);
        self.rprintf(FLOG, bfmt!("connect from {} ({})\n", Bs(&hs), Bs(&addr)));
        if self.o.am_daemon > 0 {
            self.set_socket_options(f_in, Some(b"SO_KEEPALIVE"));
            crate::util::set_nonblocking(f_in);
        }
        if !self.exchange_protocols(f_in, f_out, false)? {
            return Ok(-1);
        }
        let mut line = match self.read_line_old(f_in, 1024, false)? {
            Some(l) => l,
            None => return Ok(-1),
        };
        if line.starts_with(EARLY_INPUT_CMD) {
            let len = atol(&line[EARLY_INPUT_CMD.len()..]);
            if len <= 0 || len > BIGPATHBUFLEN as i64 {
                self.io_printf(f_out, b"@ERROR: invalid early_input length\n")?;
                return Ok(-1);
            }
            let mut ei = vec![0u8; len as usize];
            self.read_buf(f_in, &mut ei)?;
            self.ds.early_input = Some(ei);
            line = match self.read_line_old(f_in, 1024, false)? {
                Some(l) => l,
                None => return Ok(-1),
            };
        }
        if line.is_empty() || line == b"#list" {
            self.rprintf(FLOG, bfmt!("module-list request from {} ({})\n", Bs(&hs), Bs(&addr)));
            self.send_listing(f_out)?;
            return Ok(-1);
        }
        if line.first() == Some(&b'#') {
            // Some sort of command that we don't understand.
            self.io_printf(f_out, &bfmt!("@ERROR: Unknown command '{}'\n", Bs(&line)))?;
            return Ok(-1);
        }
        let i = self.lp_number(&line);
        if i < 0 {
            self.rprintf(FLOG, bfmt!("unknown module '{}' tried from {} ({})\n", Bs(&line), Bs(&hs), Bs(&addr)));
            self.io_printf(f_out, &bfmt!("@ERROR: Unknown module '{}'\n", Bs(&line)))?;
            return Ok(-1);
        }
        // (C installs remember_children() for SIGCHLD here; without a SIGCHLD handler
        // waitpid() finds every child itself.)
        self.rsync_module(f_in, f_out, i, &addr, host)
    }

    /// create_pid_file(): write our pid to "pid file" and keep it locked.
    fn create_pid_file(&mut self) -> R<()> {
        let pid_file = self.lp_pid_file();
        if pid_file.is_empty() {
            return Ok(());
        }
        // Pin the (trusted, operator-configured) parent directory, so the checks and the
        // open all resolve the leaf against one directory; only the leaf is no-follow.
        let (dir, base): (Bytes, Bytes) = match pid_file.iter().rposition(|&c| c == b'/') {
            Some(s) => {
                let dlen = if s == 0 { 1 } else { s };
                if dlen >= MAXPATHLEN {
                    self.rprintf(FLOG, bfmt!("pid file path is too long: {}\n", Bs(&pid_file)));
                    bail!(RERR_FILEIO);
                }
                (pid_file[..dlen].to_vec(), pid_file[s + 1..].to_vec())
            }
            None => (b".".to_vec(), pid_file.clone()),
        };
        let pdfd = self.do_open(&dir, libc::O_RDONLY | libc::O_DIRECTORY, 0);
        if pdfd < 0 {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("failed to open pid-file directory \"{}\"", Bs(&dir)));
            bail!(RERR_FILEIO);
        }
        let mut st1 = crate::syscall::zstat();
        let mut st2 = crate::syscall::zstat();
        let mut fail: Option<&str> = None;
        let mut fd = -1;
        // (These checks make sure that a temp-style lock dir is handled safely.)
        let lr = self.do_lstat_atfd(pdfd, &base, &mut st1);
        if lr != 0 {
            st1.st_mode = 0;
        }
        if lr == 0 && !s_isreg(st1.st_mode as u32) && self.do_unlink_atfd(pdfd, &base, 0) < 0 {
            fail = Some("unlink");
        } else {
            fd = self.do_open_atfd(pdfd, &base, libc::O_RDWR | libc::O_CREAT, 0o664);
            if fd < 0 {
                fail = Some(if s_isreg(st1.st_mode as u32) { "open" } else { "create" });
            } else if !self.lock_range(fd, 0, 4) {
                fail = Some("lock");
            } else if self.do_fstat(fd, &mut st1) < 0 {
                fail = Some("fstat opened");
            } else if st1.st_size > 32 {
                fail = Some("find small");
            } else if self.do_lstat_atfd(pdfd, &base, &mut st2) < 0 {
                fail = Some("lstat");
            } else if !s_isreg(st1.st_mode as u32) {
                fail = Some("avoid file overwrite race for");
            } else if st1.st_dev != st2.st_dev || st1.st_ino != st2.st_ino {
                fail = Some("verify stat info for");
            } else if self.do_ftruncate(fd, 0) < 0 {
                fail = Some("truncate");
            } else {
                let pid = unsafe { libc::getpid() };
                let s = format!("{}\n", pid);
                if unsafe { libc::write(fd, s.as_ptr() as *const libc::c_void, s.len()) } != s.len() as isize {
                    fail = Some("write");
                }
                // Removed on exit, even if the write failed.
                self.cleanup_set_pid(pid);
            }
        }
        let e = errno();
        unsafe { libc::close(pdfd) };
        self.ds.pid_file_fd = fd;
        if let Some(f) = fail {
            let msg = bfmt!("failed to {} pid file {}: {}\n", f, Bs(&pid_file), strerror(e));
            let _ = std::io::Write::write_all(&mut std::io::stderr(), &msg);
            self.rprintf(FLOG, msg);
            bail!(RERR_FILEIO);
        }
        // Left open so that the lock stays (close-on-exec, so connection processes don't
        // hold it).
        if fd >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        Ok(())
    }

    /// become_daemon(): start our binary again as the detached daemon (a new session,
    /// /dev/null for stdio once it has made the pid file) and exit.
    fn become_daemon(&mut self) -> R<()> {
        let null = unsafe { libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC) };
        let argv0 = self.raw_argv.first().cloned().unwrap_or_else(|| b"rsync".to_vec());
        let args: Vec<Bytes> = self.raw_argv.iter().skip(1).cloned().collect();
        std::env::set_var(ENV_DAEMON_DETACHED, "1");
        let r = spawn_self(&argv0, &args, &[(0, null), (1, null)], &[], true);
        std::env::remove_var(ENV_DAEMON_DETACHED);
        if null >= 0 {
            unsafe { libc::close(null) };
        }
        if let Err(e) = r {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("failed to fork: {}\n", strerror(e)).as_bytes());
            bail!(RERR_FILEIO);
        }
        unsafe { libc::_exit(0) };
    }

    /// The detached daemon's half of become_daemon(): the pid file, then stdio to
    /// /dev/null.
    fn finish_become_daemon(&mut self) -> R<()> {
        self.create_pid_file()?;
        for i in 0..3 {
            unsafe {
                libc::close(i);
                libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
            }
        }
        Ok(())
    }

    /// daemon_main(): `rsync --daemon` — a connection from inetd, or the listener.
    pub fn daemon_main(&mut self) -> R<i32> {
        if std::env::var_os(ENV_DAEMON_CHILD).is_some() {
            // A connection process from our accept loop: the socket is stdin.
            std::env::remove_var(ENV_DAEMON_CHILD);
            self.logfile_reopen();
            return self.start_daemon(0, 0);
        }
        if is_inetd_socket(0) {
            // Run by inetd: stdout and stderr go to /dev/null, so that nothing
            // (library functions, getopt) can write to them.
            for i in 1..3 {
                unsafe {
                    libc::close(i);
                    libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
                }
            }
            return self.start_daemon(0, 0);
        }
        let detached = std::env::var_os(ENV_DAEMON_DETACHED).is_some();
        if detached {
            std::env::remove_var(ENV_DAEMON_DETACHED);
        }
        if !self.load_config(true)? {
            let cf = self.o.config_file.clone().unwrap_or_default();
            let _ = std::io::Write::write_all(&mut std::io::stderr(), &bfmt!("Failed to parse config file: {}\n", Bs(&cf)));
            bail!(RERR_SYNTAX);
        }
        self.set_dparams(false);
        self.niceness_apply();
        // "proxy protocol = true" with no trusted list rejects everything (fail-closed):
        // say so while stderr is still open.
        if self.lp_proxy_protocol() && self.lp_proxy_protocol_hosts().is_empty() && !detached {
            self.rprintf(
                FWARNING,
                b"\"proxy protocol = true\" but \"proxy protocol hosts\" is unset: all connections will be rejected as untrusted proxy peers.  Set \"proxy protocol hosts\" to your trusted proxy's address.\n".to_vec(),
            );
        }
        if detached {
            self.finish_become_daemon()?;
        } else if self.o.no_detach != 0 {
            self.create_pid_file()?;
        } else {
            self.become_daemon()?;
        }
        if self.o.rsync_port == 0 {
            self.o.rsync_port = self.lp_rsync_port();
            if self.o.rsync_port == 0 {
                self.o.rsync_port = RSYNC_PORT;
            }
        }
        if self.o.bind_address.is_none() {
            let b = self.lp_bind_address();
            if !b.is_empty() {
                self.o.bind_address = Some(b);
            }
        }
        self.log_init(false)?;
        let port = self.o.rsync_port;
        self.rprintf(FLOG, bfmt!("rsyncd version {} starting, listening on port {}\n", RSYNC_VERSION, port));
        self.start_accept_loop(port)?;
        Ok(-1)
    }
}
