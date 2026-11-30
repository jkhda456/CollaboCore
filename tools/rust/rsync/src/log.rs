//! log.c: rwrite()/rprintf()/rsyserr(), the log file, log_format expansion (%n, %i, ...),
//! log_item()/log_delete() and log_exit().

use crate::core::*;
use crate::flist::FileStruct;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};
use std::io::Write;

#[derive(Clone, Copy, PartialEq)]
pub enum OutBuf {
    Default,
    None,
    Line,
    Full,
}

#[derive(Default)]
pub struct LogState {
    pub log_initialised: bool,
    pub logfile_was_closed: bool,
    pub logfile: Option<std::fs::File>,
    pub syslog_open: bool,
    pub in_block: bool,
    pub got_xfer_error: bool,
    pub output_needs_newline: i32,
    pub send_msgs_to_gen: bool,
    pub initial_data_written: i64,
    pub initial_data_read: i64,
    pub stdout_buf: Vec<u8>,
}

impl Clone for LogState {
    fn clone(&self) -> Self {
        LogState {
            log_initialised: self.log_initialised,
            logfile_was_closed: self.logfile_was_closed,
            logfile: self.logfile.as_ref().and_then(|f| f.try_clone().ok()),
            syslog_open: self.syslog_open,
            in_block: false,
            got_xfer_error: self.got_xfer_error,
            output_needs_newline: self.output_needs_newline,
            send_msgs_to_gen: self.send_msgs_to_gen,
            initial_data_written: self.initial_data_written,
            initial_data_read: self.initial_data_read,
            stdout_buf: Vec::new(),
        }
    }
}

pub fn rerr_name(code: i32) -> Option<&'static str> {
    Some(match code {
        RERR_SYNTAX => "syntax or usage error",
        RERR_PROTOCOL => "protocol incompatibility",
        RERR_FILESELECT => "errors selecting input/output files, dirs",
        RERR_UNSUPPORTED => "requested action not supported",
        RERR_STARTCLIENT => "error starting client-server protocol",
        RERR_SOCKETIO => "error in socket IO",
        RERR_FILEIO => "error in file IO",
        RERR_STREAMIO => "error in rsync protocol data stream",
        RERR_MESSAGEIO => "errors with program diagnostics",
        RERR_IPC => "error in IPC code",
        RERR_CRASHED => "sibling process crashed",
        RERR_TERMINATED => "sibling process terminated abnormally",
        RERR_SIGNAL1 => "received SIGUSR1",
        RERR_SIGNAL => "received SIGINT, SIGTERM, or SIGHUP",
        RERR_WAITCHILD => "waitpid() failed",
        RERR_MALLOC => "error allocating core memory buffers",
        RERR_PARTIAL => "some files/attrs were not transferred (see previous errors)",
        RERR_VANISHED => "some files vanished before they could be transferred",
        RERR_DEL_LIMIT => "the --max-delete limit stopped deletions",
        RERR_TIMEOUT => "timeout in data send/receive",
        RERR_CONTIMEOUT => "timeout waiting for daemon connection",
        RERR_CMD_FAILED => "remote shell failed",
        RERR_CMD_KILLED => "remote shell killed",
        RERR_CMD_RUN => "remote command could not be run",
        RERR_CMD_NOTFOUND => "remote command not found",
        _ => return None,
    })
}

/// The character set rsync's output checks against (from the locale environment).
pub fn locale_is_utf8() -> bool {
    for v in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(s) = std::env::var(v) {
            if s.is_empty() {
                continue;
            }
            let l = s.to_ascii_lowercase();
            return l.contains("utf-8") || l.contains("utf8");
        }
    }
    false
}

/// The length of the UTF-8 character at the start of `b` and whether it is a control
/// character (mbrtowc in a UTF-8 locale), or 0 for an invalid/incomplete sequence.
fn utf8_char_len(b: &[u8]) -> (usize, bool) {
    let c = b[0];
    let n = if c < 0x80 {
        1
    } else if c & 0xE0 == 0xC0 {
        2
    } else if c & 0xF0 == 0xE0 {
        3
    } else if c & 0xF8 == 0xF0 {
        4
    } else {
        return (0, false);
    };
    if b.len() < n {
        return (0, false);
    }
    match std::str::from_utf8(&b[..n]) {
        Ok(s) => {
            let ch = s.chars().next().unwrap() as u32;
            let ctrl = ch != b'\t' as u32 && (ch < 0x20 || (0x7f..=0x9f).contains(&ch));
            (n, ctrl)
        }
        Err(_) => (0, false),
    }
}

/// filtered_fwrite()'s escaping: control chars (and, without -8, what the locale says is
/// not a character) become \#ooo.
pub fn filter_bytes(input: &[u8], use_isprint: bool, utf8: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 8);
    let mut i = 0;
    while i < input.len() {
        let byte = input[i];
        let mut char_len = 0usize;
        let mut is_control = false;
        if !use_isprint && byte >= 0x80 && utf8 {
            let (n, c) = utf8_char_len(&input[i..]);
            char_len = n;
            is_control = c;
        }
        let escape;
        if char_len != 0 {
            escape = is_control;
        } else {
            char_len = 1;
            let rest = &input[i..];
            escape = (rest.len() > 4 && rest[0] == b'\\' && rest[1] == b'#' && rest[2].is_ascii_digit() && rest[3].is_ascii_digit() && rest[4].is_ascii_digit())
                || (byte != b'\t'
                    && ((use_isprint && !(0x20..0x7f).contains(&byte)) || byte < b' ' || byte == 0x7f || (0x80..=0x9f).contains(&byte)));
        }
        if escape {
            for &b in &input[i..i + char_len] {
                out.extend_from_slice(&[b'\\', b'#', b'0' + ((b >> 6) & 7), b'0' + ((b >> 3) & 7), b'0' + (b & 7)]);
            }
        } else {
            out.extend_from_slice(&input[i..i + char_len]);
        }
        i += char_len;
    }
    out
}

fn syslog_priority(code: i32) -> libc::c_int {
    if code == FINFO || code == FLOG { libc::LOG_INFO } else { libc::LOG_WARNING }
}

impl Rs {
    pub fn write_stdout(&mut self, b: &[u8]) {
        if self.stdout_mode == OutBuf::None {
            let _ = std::io::stdout().write_all(b);
            let _ = std::io::stdout().flush();
            return;
        }
        let _ = std::io::stdout().write_all(b);
        if self.stdout_mode == OutBuf::Line && b.contains(&b'\n') {
            let _ = std::io::stdout().flush();
        }
    }

    pub fn flush_stdout(&mut self) {
        let _ = std::io::stdout().flush();
    }

    fn write_to(&mut self, to_stderr: bool, b: &[u8]) -> bool {
        if to_stderr {
            let _ = std::io::stdout().flush();
            std::io::stderr().write_all(b).is_ok()
        } else {
            let r = std::io::stdout().write_all(b).is_ok();
            r
        }
    }

    fn flush_to(&mut self, to_stderr: bool) {
        if to_stderr {
            let _ = std::io::stderr().flush();
        } else {
            let _ = std::io::stdout().flush();
        }
    }

    fn logit(&mut self, priority: libc::c_int, buf: &[u8]) {
        if self.log.logfile_was_closed {
            self.logfile_reopen();
        }
        if let Some(f) = self.log.logfile.as_mut() {
            let mut b: &[u8] = buf;
            let trailing = if b.last() == Some(&b'\n') {
                b = &b[..b.len() - 1];
                Some(b'\n')
            } else {
                None
            };
            let mut line = format!("{} [{}] ", crate::util::timestring(crate::io::now()), self.my_pid).into_bytes();
            line.extend_from_slice(&filter_bytes(b, false, true));
            if let Some(t) = trailing {
                line.push(t);
            }
            let _ = f.write_all(&line);
            let _ = f.flush();
        } else {
            let mut m = buf.to_vec();
            m.retain(|&c| c != 0);
            let c = std::ffi::CString::new(m).unwrap();
            let fmt = std::ffi::CString::new("%s").unwrap();
            unsafe { libc::syslog(priority, fmt.as_ptr(), c.as_ptr()) };
        }
    }

    fn syslog_init(&mut self) {
        let tag = std::ffi::CString::new(self.lp_syslog_tag(self.module_id)).unwrap();
        let tag: &'static std::ffi::CStr = Box::leak(tag.into_boxed_c_str());
        let fac = self.lp_syslog_facility(self.module_id);
        unsafe { libc::openlog(tag.as_ptr(), libc::LOG_PID | libc::LOG_NDELAY, fac) };
        self.log.syslog_open = true;
    }

    fn logfile_open(&mut self) {
        let name = self.o.logfile_name.clone().unwrap_or_default();
        let old = unsafe { libc::umask(0o022 | self.orig_umask) };
        let fd = self.open_no_attacker_symlinks(&name, libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT, 0o644);
        let e = errno();
        unsafe { libc::umask(old) };
        if fd >= 0 {
            use std::os::unix::io::FromRawFd;
            self.log.logfile = Some(unsafe { std::fs::File::from_raw_fd(fd) });
        } else {
            self.syslog_init();
            self.rsyserr(FERROR, e, &bfmt!("failed to open log-file {}", Bs(&name)));
            self.rprintf(FINFO, b"Ignoring \"log file\" setting.\n".to_vec());
            self.o.logfile_name = Some(Vec::new());
        }
    }

    pub fn log_init(&mut self, restart: bool) -> R<()> {
        if self.log.log_initialised {
            if !restart {
                return Ok(());
            }
            let lf = self.lp_log_file(self.module_id);
            let cur = self.o.logfile_name.clone().unwrap_or_default();
            if cur != lf {
                if self.log.logfile.is_some() {
                    self.log.logfile = None;
                } else {
                    unsafe { libc::closelog() };
                }
                self.o.logfile_name = None;
            } else if !cur.is_empty() {
                return Ok(());
            } else if self.lp_syslog_facility(-1) != self.lp_syslog_facility(self.module_id)
                || self.lp_syslog_tag(-1) != self.lp_syslog_tag(self.module_id)
            {
                unsafe { libc::closelog() };
            } else {
                return Ok(());
            }
        } else {
            self.log.log_initialised = true;
        }
        let _ = crate::util::timestring(crate::io::now());
        if self.o.am_daemon != 0 && self.o.logfile_name.is_none() {
            self.o.logfile_name = Some(self.lp_log_file(self.module_id));
        }
        if self.o.logfile_name.as_ref().map_or(false, |n| !n.is_empty()) {
            self.logfile_open();
        } else {
            self.syslog_init();
        }
        Ok(())
    }

    pub fn logfile_close(&mut self) {
        if self.log.logfile.is_some() {
            self.log.logfile_was_closed = true;
            self.log.logfile = None;
        }
    }

    pub fn logfile_reopen(&mut self) {
        if self.log.logfile_was_closed {
            self.log.logfile_was_closed = false;
            self.logfile_open();
        }
    }

    /// rwrite(): route one message by its log code.
    pub fn rwrite(&mut self, mut code: i32, buf: &[u8], mut is_utf8: bool) {
        let mut to_stderr = self.o.msgs2stderr == 1;
        if self.o.msgs2stderr == 1 {
            if self.o.am_daemon > 0 && code != FCLIENT {
                code = FLOG;
            }
        } else if self.log.send_msgs_to_gen {
            if let Err(e) = self.send_msg(code, buf, 0) {
                self.set_pending_exit(e);
            }
            return;
        }
        if code == FERROR_SOCKET {
            code = FERROR;
        } else if code == FERROR_UTF8 {
            is_utf8 = true;
            code = FERROR;
        }
        if code == FCLIENT {
            code = FINFO;
        } else if self.o.am_daemon != 0 || self.o.logfile_name.is_some() {
            if self.log.in_block {
                return;
            }
            self.log.in_block = true;
            if !self.log.log_initialised {
                let _ = self.log_init(false);
            }
            let mlen = buf.len().min(2047);
            let mut m = buf[..mlen].to_vec();
            if let Some(z) = m.iter().position(|&c| c == 0) {
                m.truncate(z);
            }
            self.logit(syslog_priority(code), &m);
            self.log.in_block = false;
            if code == FLOG || (self.o.am_daemon != 0 && self.o.am_server == 0) {
                return;
            }
        } else if code == FLOG {
            return;
        }
        match code {
            FERROR_XFER | FERROR | FWARNING => {
                if code == FERROR_XFER {
                    self.log.got_xfer_error = true;
                }
                to_stderr = true;
            }
            FINFO => {
                if self.o.quiet != 0 {
                    return;
                }
            }
            _ => {
                let w = self.who_am_i();
                let _ = writeln!(std::io::stderr(), "Bad logcode in rwrite(): {} [{}]", code, w);
                self.set_pending_exit(crate::xc!(RERR_MESSAGEIO));
                return;
            }
        }
        if self.o.am_server != 0 && self.o.msgs2stderr != 1 && (self.o.msgs2stderr != 2 || !to_stderr) {
            let mut msg = code;
            if self.protocol_version < 30 {
                if msg == MSG_ERROR {
                    msg = MSG_ERROR_XFER;
                } else if msg == MSG_WARNING {
                    msg = MSG_INFO;
                }
            }
            match self.send_msg(msg, buf, if is_utf8 { 0 } else { 1 }) {
                Ok(true) => return,
                Ok(false) => {}
                Err(e) => {
                    self.set_pending_exit(e);
                    return;
                }
            }
            if self.o.am_daemon > 0 {
                return;
            }
            to_stderr = true;
        }
        if self.log.output_needs_newline != 0 {
            self.write_to(to_stderr, b"\n");
            self.log.output_needs_newline = 0;
        }
        let mut b = buf;
        let trailing_nl = if b.last() == Some(&b'\n') {
            b = &b[..b.len() - 1];
            true
        } else {
            false
        };
        let check_chars = self.iconv.chck_active();
        let mut out = if check_chars {
            filter_bytes(b, false, self.iconv.local_is_utf8())
        } else {
            // With -8, filtered_fwrite() still decodes multibyte chars (mbrtowc in the
            // locale) so that an encoded C1 control is escaped whole.
            filter_bytes(b, self.o.allow_8bit_chars == 0, self.iconv.local_is_utf8())
        };
        if trailing_nl {
            out.push(b'\n');
        }
        if !self.write_to(to_stderr, &out) {
            self.set_pending_exit(crate::xc!(RERR_MESSAGEIO));
            return;
        }
        if trailing_nl {
            self.flush_to(to_stderr);
        }
    }

    pub fn rput_progress(&mut self) {
        if self.o.quiet != 0 {
            return;
        }
        let to_stderr = self.o.msgs2stderr == 1;
        self.write_to(to_stderr, b"\r");
        self.flush_to(to_stderr);
    }

    pub fn rprintf(&mut self, code: i32, msg: Bytes) {
        let mut msg = msg;
        if msg.len() > BIGPATHBUFLEN - 1 {
            let nl = msg.last() == Some(&b'\n');
            msg.truncate(BIGPATHBUFLEN - 1);
            let l = msg.len();
            msg[l - 6..l - 1].copy_from_slice(b"[...]");
            msg.truncate(l - 1);
            if nl {
                *msg.last_mut().unwrap() = b'\n';
            }
        }
        self.rwrite(code, &msg, false);
    }

    pub fn rsyserr(&mut self, code: i32, errcode: i32, msg: &[u8]) {
        let w = self.who_am_i();
        let mut b = bfmt!("{}: [{}] ", RSYNC_NAME, w);
        b.extend_from_slice(msg);
        b.extend_from_slice(format!(": {} ({})\n", strerror(errcode), errcode).as_bytes());
        if b.len() >= BIGPATHBUFLEN {
            self.set_pending_exit(crate::xc!(RERR_MESSAGEIO));
            return;
        }
        self.rwrite(code, &b, false);
    }

    pub fn rflush(&mut self, code: i32) {
        if self.o.am_daemon != 0 || code == FLOG {
            return;
        }
        if self.o.am_server == 0 && (code == FINFO || code == FCLIENT) {
            self.flush_to(false);
        } else {
            self.flush_to(true);
        }
    }

    pub fn remember_initial_stats(&mut self) {
        self.log.initial_data_read = self.io.total_data_read;
        self.log.initial_data_written = self.io.total_data_written;
    }

    /// log_formatted(): expand the % escapes of a log format for one file.
    fn log_formatted(&mut self, code: i32, format: &[u8], op: &str, file: &FileStruct, fname: Option<&[u8]>, iflags: i32, hlink: Option<&[u8]>) -> R<()> {
        if format.len() > MAXPATHLEN {
            self.rprintf(FERROR, b"log-format string is WAY too long!\n".to_vec());
            bail!(RERR_MESSAGEIO);
        }
        let mut out: Bytes = Vec::new();
        let f = format;
        let mut i = 0usize;
        while i < f.len() {
            if f[i] != b'%' {
                out.push(f[i]);
                i += 1;
                continue;
            }
            let s = i;
            i += 1;
            let mut humanize = 0;
            let mut fmt: Bytes = Vec::new();
            while i < f.len() && f[i] == b'\'' {
                humanize += 1;
                i += 1;
            }
            if i < f.len() && f[i] == b'-' {
                fmt.push(b'-');
                i += 1;
            }
            while i < f.len() && f[i].is_ascii_digit() && fmt.len() + 1 < 32 - 8 {
                fmt.push(f[i]);
                i += 1;
            }
            while i < f.len() && f[i] == b'\'' {
                humanize += 1;
                i += 1;
            }
            if i >= f.len() {
                out.extend_from_slice(&f[s..]);
                break;
            }
            let c = f[i];
            let mut n: Option<Bytes> = None;
            let mut padded = false;
            match c {
                b'h' => {
                    if self.o.am_daemon != 0 {
                        n = Some(if self.lp_reverse_lookup(self.module_id) {
                            self.client_name_cached()
                        } else {
                            b"UNDETERMINED".to_vec()
                        });
                    }
                }
                b'a' => {
                    if self.o.am_daemon != 0 {
                        n = Some(self.client_addr_cached());
                    }
                }
                b'l' => {
                    let v = crate::util::do_big_num(file.length(), humanize, None);
                    n = Some(pad_str(&fmt, v.as_bytes()));
                    padded = true;
                }
                b'U' => {
                    let v = if self.uid_ndx { file.uid } else { 0 };
                    n = Some(pad_str(&fmt, v.to_string().as_bytes()));
                    padded = true;
                }
                b'G' => {
                    if !self.gid_ndx || file.flags & FLAG_SKIP_GROUP != 0 {
                        n = Some(b"DEFAULT".to_vec());
                    } else {
                        n = Some(pad_str(&fmt, file.gid.to_string().as_bytes()));
                        padded = true;
                    }
                }
                b'p' => {
                    n = Some(pad_str(&fmt, self.my_pid.to_string().as_bytes()));
                    padded = true;
                }
                b'M' => {
                    n = Some(crate::util::timestring(file.modtime).replace(' ', "-").into_bytes());
                }
                b'B' => {
                    let p = crate::util::permstring(file.mode);
                    n = Some(p[1..].to_vec());
                }
                b'o' => n = Some(op.as_bytes().to_vec()),
                b'f' => {
                    let c0: Bytes = match fname {
                        Some(f) => f.to_vec(),
                        None => self.f_name(file),
                    };
                    let mut nn: Bytes;
                    if self.o.am_sender != 0 && file.pathname.is_some() {
                        let j = crate::util::pathjoin(file.pathname.as_deref().unwrap(), &c0);
                        nn = crate::util::clean_fname(&j, 0).unwrap_or(j);
                    } else if self.o.am_daemon != 0 && c0.first() != Some(&b'/') {
                        let cd = self.fs.curr_dir.clone();
                        let base = if self.module_dirlen <= cd.len() { &cd[self.module_dirlen..] } else { &b""[..] };
                        let j = crate::util::pathjoin(base, &c0);
                        nn = crate::util::clean_fname(&j, 0).unwrap_or(j);
                    } else {
                        nn = crate::util::clean_fname(&c0, 0).unwrap_or(c0);
                    }
                    if nn.first() == Some(&b'/') {
                        nn.remove(0);
                    }
                    n = Some(nn);
                }
                b'n' => {
                    let mut c0: Bytes = match fname {
                        Some(f) => f.to_vec(),
                        None => self.f_name(file),
                    };
                    if s_isdir(file.mode) {
                        c0.push(b'/');
                    }
                    n = Some(c0);
                }
                b'L' => {
                    let (prefix, val): (&[u8], Bytes) = if let Some(h) = hlink.filter(|h| !h.is_empty()) {
                        (b" => ", h.to_vec())
                    } else if s_islnk(file.mode) && fname.is_none() {
                        (b" -> ", file.symlink.clone().unwrap_or_default())
                    } else {
                        if fmt.is_empty() {
                            i += 1;
                            continue;
                        }
                        (b"    ", Vec::new())
                    };
                    let mut r = prefix.to_vec();
                    r.extend_from_slice(&pad_str(&fmt, &val));
                    n = Some(r);
                    padded = true;
                }
                b'm' => n = Some(self.lp_name(self.module_id)),
                b't' => n = Some(crate::util::timestring(crate::io::now()).into_bytes()),
                b'P' => n = self.full_module_path.clone(),
                b'u' => n = self.auth_user.clone(),
                b'b' | b'c' => {
                    let b: i64 = if iflags & ITEM_TRANSFER == 0 {
                        0
                    } else if (self.o.am_sender != 0) ^ (c == b'c') {
                        self.io.total_data_written - self.log.initial_data_written
                    } else {
                        self.io.total_data_read - self.log.initial_data_read
                    };
                    let v = crate::util::do_big_num(b, humanize, None);
                    n = Some(pad_str(&fmt, v.as_bytes()));
                    padded = true;
                }
                b'C' => {
                    let mut r: Option<Bytes> = None;
                    if s_isreg(file.mode) {
                        if self.o.always_checksum != 0 && iflags & ITEM_DELETED == 0 {
                            let t = self.file_sum_type();
                            r = file.sum.as_ref().and_then(|s| self.sum_as_hex(t, s, true)).map(|s| s.into_bytes());
                        } else if iflags & ITEM_TRANSFER != 0 {
                            let t = self.xfer_sum_type();
                            let sfs = self.sender_file_sum.clone();
                            r = self.sum_as_hex(t, &sfs, false).map(|s| s.into_bytes());
                        }
                    }
                    if r.is_none() {
                        let t = if self.o.always_checksum != 0 { self.file_sum_type() } else { self.xfer_sum_type() };
                        let l = self.csum_len_for_type(t, self.o.always_checksum != 0);
                        r = Some(vec![b' '; l * 2]);
                    }
                    n = r;
                }
                b'i' => {
                    if iflags & ITEM_DELETED != 0 {
                        n = Some(b"*deleting  ".to_vec());
                    } else {
                        n = Some(self.itemize_string(file, iflags, op));
                    }
                }
                b'%' => n = Some(b"%".to_vec()),
                _ => {}
            }
            match n {
                None => {
                    // Unknown escapes are left in place.
                    out.extend_from_slice(&f[s..=i]);
                }
                Some(v) => {
                    if !padded && !fmt.is_empty() {
                        out.extend_from_slice(&pad_str(&fmt, &v));
                    } else {
                        out.extend_from_slice(&v);
                    }
                }
            }
            i += 1;
            if out.len() >= MAXPATHLEN + 1024 {
                self.rprintf(FERROR, bfmt!("buffer overflow expanding %{} -- exiting\n", c as char));
                bail!(RERR_MESSAGEIO);
            }
        }
        out.push(b'\n');
        self.rwrite(code, &out, false);
        self.pending_exit()
    }

    fn itemize_string(&self, file: &FileStruct, iflags: i32, op: &str) -> Bytes {
        let mut c = [0u8; 11];
        c[0] = if iflags & ITEM_LOCAL_CHANGE != 0 {
            if iflags & ITEM_XNAME_FOLLOWS != 0 { b'h' } else { b'c' }
        } else if iflags & ITEM_TRANSFER == 0 {
            b'.'
        } else if !self.local_server && op.starts_with('s') {
            b'<'
        } else {
            b'>'
        };
        if s_islnk(file.mode) {
            c[1] = b'L';
            c[3] = b'.';
            c[4] = if iflags & ITEM_REPORT_TIME == 0 {
                b'.'
            } else if self.o.preserve_mtimes == 0 || !self.receiver_symlink_times || iflags & ITEM_REPORT_TIMEFAIL != 0 {
                b'T'
            } else {
                b't'
            };
        } else {
            c[1] = if s_isdir(file.mode) {
                b'd'
            } else if is_special(file.mode) {
                b'S'
            } else if is_device(file.mode) {
                b'D'
            } else {
                b'f'
            };
            c[3] = if iflags & ITEM_REPORT_SIZE == 0 { b'.' } else { b's' };
            c[4] = if iflags & ITEM_REPORT_TIME == 0 {
                b'.'
            } else if self.o.preserve_mtimes == 0 {
                b'T'
            } else {
                b't'
            };
        }
        c[2] = if iflags & ITEM_REPORT_CHANGE == 0 { b'.' } else { b'c' };
        c[5] = if iflags & ITEM_REPORT_PERMS == 0 { b'.' } else { b'p' };
        c[6] = if iflags & ITEM_REPORT_OWNER == 0 { b'.' } else { b'o' };
        c[7] = if iflags & ITEM_REPORT_GROUP == 0 { b'.' } else { b'g' };
        c[8] = if iflags & (ITEM_REPORT_ATIME | ITEM_REPORT_CRTIME) == 0 {
            b'.'
        } else if iflags & ITEM_REPORT_ATIME != 0 && iflags & ITEM_REPORT_CRTIME != 0 {
            b'b'
        } else if iflags & ITEM_REPORT_ATIME != 0 {
            b'u'
        } else {
            b'n'
        };
        c[9] = if iflags & ITEM_REPORT_ACL == 0 { b'.' } else { b'a' };
        c[10] = if iflags & ITEM_REPORT_XATTR == 0 { b'.' } else { b'x' };
        if iflags & (ITEM_IS_NEW | ITEM_MISSING_DATA) != 0 {
            let ch = if iflags & ITEM_IS_NEW != 0 { b'+' } else { b'?' };
            for x in c[2..].iter_mut() {
                *x = ch;
            }
        } else if c[0] == b'.' || c[0] == b'h' || c[0] == b'c' {
            if c[2..].iter().all(|&x| x == b'.') {
                for x in c[2..].iter_mut() {
                    *x = b' ';
                }
            }
        }
        c.to_vec()
    }

    pub fn log_item(&mut self, code: i32, file: &FileStruct, iflags: i32, hlink: Option<&[u8]>) -> R<()> {
        let op = if self.o.am_sender != 0 { "send" } else { "recv" };
        if code != FLOG && self.o.am_server == 0 {
            if let Some(sf) = self.o.stdout_format.clone() {
                self.log_formatted(FCLIENT, &sf, op, file, None, iflags, hlink)?;
            }
        }
        if code != FCLIENT {
            if let Some(lf) = self.o.logfile_format.clone() {
                if !lf.is_empty() {
                    self.log_formatted(FLOG, &lf, op, file, None, iflags, hlink)?;
                }
            }
        }
        Ok(())
    }

    pub fn maybe_log_item(&mut self, file: &FileStruct, iflags: i32, itemizing: bool, buf: &[u8]) -> R<()> {
        let significant = iflags & SIGNIFICANT_ITEM_FLAGS;
        let see_item = itemizing
            && (significant != 0 || !buf.is_empty() || self.o.stdout_format_has_i > 1 || (self.info_gte(INFO_NAME, 2) && self.o.stdout_format_has_i != 0));
        let local_change = iflags & ITEM_LOCAL_CHANGE != 0 && significant != 0;
        if self.o.am_server != 0 {
            if self.o.logfile_name.is_some()
                && self.o.dry_run == 0
                && see_item
                && (significant != 0 || self.o.logfile_format_has_i != 0)
            {
                self.log_item(FLOG, file, iflags, Some(buf))?;
            }
        } else if see_item || local_change || !buf.is_empty() || (s_isdir(file.mode) && significant != 0) {
            let code = if significant != 0 || self.o.logfile_format_has_i != 0 { FINFO } else { FCLIENT };
            self.log_item(code, file, iflags, Some(buf))?;
        }
        Ok(())
    }

    pub fn log_delete(&mut self, fname: &[u8], mode: u32) -> R<()> {
        let mut file = FileStruct::default();
        file.mode = mode;
        let len = fname.len();
        if self.info_gte(INFO_DEL, 1) || self.o.stdout_format.is_some() {
            if self.o.am_server != 0 && self.protocol_version >= 29 && len < MAXPATHLEN {
                let mut m = fname.to_vec();
                if s_isdir(mode) {
                    m.push(0);
                }
                let g = self.am_generator as i32;
                self.send_msg(MSG_DELETED, &m, g)?;
            } else {
                let fmt = if self.o.stdout_format_has_o_or_i != 0 {
                    self.o.stdout_format.clone().unwrap()
                } else {
                    b"deleting %n".to_vec()
                };
                self.log_formatted(FCLIENT, &fmt, "del.", &file, Some(fname), ITEM_DELETED, None)?;
            }
        }
        if self.o.logfile_name.is_none() || self.o.dry_run != 0 || self.o.logfile_format.is_none() {
            return Ok(());
        }
        let fmt = if self.o.logfile_format_has_o_or_i != 0 {
            self.o.logfile_format.clone().unwrap()
        } else {
            b"deleting %n".to_vec()
        };
        self.log_formatted(FLOG, &fmt, "del.", &file, Some(fname), ITEM_DELETED, None)
    }

    pub fn log_exit(&mut self, code: i32, file: &str, line: u32) {
        if code == 0 || self.o.am_sender != 0 {
            let (w, r, s) = (self.big_num(self.stats.total_written), self.big_num(self.stats.total_read), self.big_num(self.stats.total_size));
            self.rprintf(FLOG, bfmt!("sent {} bytes  received {} bytes  total size {}\n", w, r, s));
        }
        if code != 0 && self.o.am_server != 2 {
            let name = rerr_name(code).unwrap_or("unexplained error");
            let w = self.who_am_i();
            if code == RERR_VANISHED {
                self.rprintf(
                    FWARNING,
                    bfmt!("rsync warning: {} (code {}) at {}({}) [{}={}]\n", name, code, file, line, w, RSYNC_VERSION),
                );
            } else {
                self.rprintf(
                    FERROR,
                    bfmt!("rsync error: {} (code {}) at {}({}) [{}={}]\n", name, code, file, line, w, RSYNC_VERSION),
                );
            }
        }
    }
}

/// printf("%Ns") / ("%-Ns") of a byte string: the width counts bytes.
pub fn pad_str(fmt: &[u8], v: &[u8]) -> Bytes {
    if fmt.is_empty() {
        return v.to_vec();
    }
    let left = fmt[0] == b'-';
    let w = atoi(if left { &fmt[1..] } else { fmt }).max(0) as usize;
    if v.len() >= w {
        return v.to_vec();
    }
    let pad = vec![b' '; w - v.len()];
    if left {
        let mut r = v.to_vec();
        r.extend_from_slice(&pad);
        r
    } else {
        let mut r = pad;
        r.extend_from_slice(v);
        r
    }
}
