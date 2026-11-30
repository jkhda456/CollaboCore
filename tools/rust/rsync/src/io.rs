//! io.c: the buffered, multiplexed socket I/O.  The three circular buffers (in, out, msg), the
//! MSG_* framing, keep-alives, timeouts and the files-from forwarding are rsync's own, kept
//! as they are so that what goes over the wire is the same.

use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt, xc};

pub const SELECT_TIMEOUT: i32 = 60;

const PIO_NEED_INPUT: i32 = 1 << 0;
const PIO_NEED_OUTROOM: i32 = 1 << 1;
const PIO_NEED_MSGROOM: i32 = 1 << 2;
const PIO_CONSUME_INPUT: i32 = 1 << 4;
const PIO_INPUT_AND_CONSUME: i32 = PIO_NEED_INPUT | PIO_CONSUME_INPUT;
const PIO_NEED_FLAGS: i32 = PIO_NEED_INPUT | PIO_NEED_OUTROOM | PIO_NEED_MSGROOM;

const REMOTE_OPTION_ERROR: &[u8] = b"rsync: on remote machine: -";
const REMOTE_OPTION_ERROR2: &[u8] = b": unknown option";
const FILESFROM_BUFLEN: usize = 2048;
const MAX_DAEMON_ARGS: usize = MAX_ARGS * 16;

const POLL_RD_BITS: i16 = libc::POLLIN | libc::POLLPRI | libc::POLLERR | libc::POLLHUP;
const POLL_WR_BITS: i16 = libc::POLLOUT | libc::POLLERR | libc::POLLHUP;

static INT_BYTE_EXTRA: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, //
    2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5, 6, //
];

pub fn round_up_1024(siz: usize) -> usize {
    if siz & (1024 - 1) != 0 { (siz | (1024 - 1)) + 1 } else { siz }
}

#[derive(Clone, Default)]
pub struct Xbuf {
    pub buf: Vec<u8>,
    pub pos: usize,
    pub len: usize,
    pub size: usize,
}

impl Xbuf {
    pub fn alloc(&mut self, sz: usize) {
        self.buf = vec![0u8; sz];
        self.size = sz;
        self.pos = 0;
        self.len = 0;
    }
    pub fn realloc(&mut self, sz: usize) {
        self.buf.resize(sz, 0);
        self.size = sz;
    }
    pub fn free(&mut self) {
        self.buf = Vec::new();
        self.size = 0;
        self.pos = 0;
        self.len = 0;
    }
    pub fn is_alloc(&self) -> bool {
        !self.buf.is_empty()
    }
}

fn iobuf_was_reduced(siz: usize) -> bool {
    siz & 0xFF != 0
}
fn iobuf_restore_size(siz: usize) -> usize {
    (siz | 0xFF) + 1
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FeStatus {
    Success,
    Redo,
    NoSend,
}

#[derive(Clone, Default)]
pub struct FlistNdxList {
    pub items: std::collections::VecDeque<i32>,
}

impl FlistNdxList {
    pub fn push(&mut self, ndx: i32) {
        self.items.push_back(ndx);
    }
    pub fn pop(&mut self) -> i32 {
        self.items.pop_front().unwrap_or(-1)
    }
}

#[derive(Clone)]
pub struct IoState {
    pub inb: Xbuf,
    pub out: Xbuf,
    pub msg: Xbuf,
    pub in_fd: i32,
    pub out_fd: i32,
    pub in_multiplexed: i32,
    pub out_empty_len: usize,
    pub raw_data_header_pos: usize,
    pub raw_flushing_ends_before: usize,
    pub raw_input_ends_before: usize,

    pub csum_length: i32,
    pub allowed_lull: i32,
    pub msgdone_cnt: i32,
    pub forward_flist_data: bool,
    pub flist_receiving_enabled: bool,
    pub kluge_around_eof: i32,
    pub got_kill_signal: i32,
    pub sock_f_in: i32,
    pub sock_f_out: i32,
    pub total_data_read: i64,
    pub total_data_written: i64,
    pub num_dev_ino_buf: [u8; 20],

    last_io_in: i64,
    last_io_out: i64,
    daemon_handshake_deadline: i64,
    client_connect_deadline: i64,
    write_batch_monitor_in: i32,
    write_batch_monitor_out: i32,
    ff_forward_fd: i32,
    ff_reenable_multiplex: i32,
    ff_lastchar: u8,
    ff_xb: Xbuf,
    select_timeout: i32,
    active_filecnt: i32,
    active_bytecnt: i64,
    first_message: bool,
    redo_list: FlistNdxList,
    hlink_list: FlistNdxList,
    growing_msg_buffer: bool,
    wndx_prev_positive: i32,
    wndx_prev_negative: i32,
    rndx_prev_positive: i32,
    rndx_prev_negative: i32,
    bw_prior: Option<std::time::Instant>,
    bw_total_written: i64,
}

impl Default for IoState {
    fn default() -> Self {
        IoState {
            inb: Xbuf::default(),
            out: Xbuf::default(),
            msg: Xbuf::default(),
            in_fd: -1,
            out_fd: -1,
            in_multiplexed: 0,
            out_empty_len: 0,
            raw_data_header_pos: 0,
            raw_flushing_ends_before: 0,
            raw_input_ends_before: 0,
            csum_length: SHORT_SUM_LENGTH,
            allowed_lull: 0,
            msgdone_cnt: 0,
            forward_flist_data: false,
            flist_receiving_enabled: false,
            kluge_around_eof: 0,
            got_kill_signal: -1,
            sock_f_in: -1,
            sock_f_out: -1,
            total_data_read: 0,
            total_data_written: 0,
            num_dev_ino_buf: [0; 20],
            last_io_in: 0,
            last_io_out: 0,
            daemon_handshake_deadline: 0,
            client_connect_deadline: 0,
            write_batch_monitor_in: -1,
            write_batch_monitor_out: -1,
            ff_forward_fd: -1,
            ff_reenable_multiplex: -1,
            ff_lastchar: 0,
            ff_xb: Xbuf::default(),
            select_timeout: SELECT_TIMEOUT,
            active_filecnt: 0,
            active_bytecnt: 0,
            first_message: true,
            redo_list: FlistNdxList::default(),
            hlink_list: FlistNdxList::default(),
            growing_msg_buffer: false,
            wndx_prev_positive: -1,
            wndx_prev_negative: 1,
            rndx_prev_positive: -1,
            rndx_prev_negative: 1,
            bw_prior: None,
            bw_total_written: 0,
        }
    }
}

pub fn now() -> i64 {
    unsafe { libc::time(std::ptr::null_mut()) as i64 }
}

pub fn ival(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn sival(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn ival64(b: &[u8], off: usize) -> i64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    i64::from_le_bytes(a)
}

pub fn sival64(b: &mut [u8], off: usize, v: i64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn sys_read(fd: i32, buf: &mut [u8]) -> isize {
    unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) }
}

fn sys_write(fd: i32, buf: &[u8]) -> isize {
    unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) }
}

fn poll_fds(pfds: &mut [libc::pollfd], timeout: i32) -> i32 {
    unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout) }
}

fn pfd(fd: i32, events: i16) -> libc::pollfd {
    libc::pollfd { fd, events, revents: 0 }
}

impl Rs {
    #[inline]
    fn in_multiplexed(&self) -> bool {
        self.io.in_multiplexed != 0
    }
    #[inline]
    fn in_multiplexed_and_ready(&self) -> bool {
        self.io.in_multiplexed > 0
    }
    #[inline]
    pub fn out_multiplexed(&self) -> bool {
        self.io.out_empty_len != 0
    }

    fn poll_timeout_ms(&self) -> i32 {
        let mut secs = self.io.select_timeout;
        if secs <= 0 || secs > SELECT_TIMEOUT {
            secs = SELECT_TIMEOUT;
        }
        secs * 1000
    }

    fn handshake_poll_timeout_ms(&mut self) -> R<i32> {
        let mut timeout = self.poll_timeout_ms();
        if self.io.daemon_handshake_deadline == 0 && self.io.client_connect_deadline == 0 {
            return Ok(timeout);
        }
        let n = now();
        if self.io.daemon_handshake_deadline != 0 {
            let left = self.io.daemon_handshake_deadline - n;
            if left <= 0 {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("[{}] daemon handshake timeout -- exiting\n", w));
                bail!(RERR_TIMEOUT);
            }
            if left <= (i32::MAX / 1000) as i64 && left * 1000 < timeout as i64 {
                timeout = (left * 1000) as i32;
            }
        }
        if self.io.client_connect_deadline != 0 {
            let left = self.io.client_connect_deadline - n;
            if left <= 0 {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("[{}] connection timed out -- exiting\n", w));
                bail!(RERR_CONTIMEOUT);
            }
            if left <= (i32::MAX / 1000) as i64 && left * 1000 < timeout as i64 {
                timeout = (left * 1000) as i32;
            }
        }
        Ok(timeout)
    }

    fn check_timeout(&mut self, allow_keepalive: bool, keepalive_flags: i32) -> R<()> {
        if self.o.io_timeout == 0 {
            return Ok(());
        }
        let t = now();
        if allow_keepalive {
            self.maybe_send_keepalive(t, keepalive_flags)?;
        }
        if self.io.last_io_in == 0 {
            self.io.last_io_in = t;
        }
        if self.am_receiver {
            return Ok(());
        }
        let chk = self.io.last_io_out.max(self.io.last_io_in);
        if t - chk >= self.o.io_timeout as i64 {
            if self.o.am_server != 0 {
                self.o.msgs2stderr = 1;
            }
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("[{}] io timeout after {} seconds -- exiting\n", w, (t - chk) as i32));
            bail!(RERR_TIMEOUT);
        }
        Ok(())
    }

    fn whine_about_eof(&mut self, allow_kluge: bool) -> Exit {
        if self.io.kluge_around_eof != 0 && allow_kluge {
            if self.io.kluge_around_eof > 0 {
                return xc!(0);
            }
            for _ in 0..(10 * 1000 / 20) {
                if self.sig.got_sigusr2() {
                    return self.receive_sigusr2();
                }
                self.msleep(20);
            }
        }
        let n = self.big_num(self.stats.total_read);
        let w = self.who_am_i();
        self.rprintf(
            FERROR,
            bfmt!("{}: connection unexpectedly closed ({} bytes received so far) [{}]\n", RSYNC_NAME, n, w),
        );
        xc!(RERR_STREAMIO)
    }

    /// The pending "signals" for this (pseudo-)process, as perform_io() checks them.
    fn check_signals(&mut self, flush_ok: bool) -> R<()> {
        self.poll_os_signals()?;
        if self.io.got_kill_signal > 0 {
            return Err(self.handle_kill_signal(flush_ok));
        }
        if self.sig.got_sigusr2() {
            return Err(self.receive_sigusr2());
        }
        if self.sig.take_sigusr1() {
            self.called_from_signal_handler = true;
            bail!(RERR_SIGNAL1);
        }
        Ok(())
    }

    /// safe_read(): a looping read from an fd that is not the socket (or before buffering).
    pub fn safe_read(&mut self, fd: i32, buf: &mut [u8]) -> R<usize> {
        let len = buf.len();
        let mut got = 0usize;
        debug_assert!(fd != self.io.in_fd);
        loop {
            if self.sig.got_sigusr2() {
                return Err(self.receive_sigusr2());
            }
            self.poll_os_signals()?;
            let mut p = [pfd(fd, libc::POLLIN | libc::POLLPRI), pfd(self.sig.wake_fd(), libc::POLLIN)];
            let np = if p[1].fd >= 0 { 2 } else { 1 };
            let to = self.handshake_poll_timeout_ms()?;
            let cnt = poll_fds(&mut p[..np], to);
            if np == 2 && p[1].revents != 0 {
                self.sig.drain_wake();
            }
            if cnt <= 0 || (p[0].revents == 0) {
                if cnt < 0 {
                    let e = errno();
                    if e != libc::EINTR && e != libc::EAGAIN {
                        self.rsyserr(FERROR, e, b"safe_read poll failed");
                        bail!(RERR_FILEIO);
                    }
                }
                self.check_timeout(true, MSK_ALLOW_FLUSH)?;
                continue;
            }
            if p[0].revents & libc::POLLNVAL != 0 {
                self.rsyserr(FERROR, libc::EBADF, b"safe_read poll failed");
                bail!(RERR_FILEIO);
            }
            if p[0].revents & POLL_RD_BITS != 0 {
                let n = sys_read(fd, &mut buf[got..]);
                if self.debug_gte(DEBUG_IO, 2) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] safe_read({})={}\n", w, fd, n));
                }
                if n == 0 {
                    break;
                }
                if n < 0 {
                    let e = errno();
                    if e == libc::EINTR {
                        continue;
                    }
                    if e == libc::EAGAIN {
                        continue;
                    }
                    self.rsyserr(FERROR, e, &bfmt!("safe_read failed to read {} bytes", len));
                    bail!(RERR_STREAMIO);
                }
                got += n as usize;
                if got == len {
                    break;
                }
            }
        }
        Ok(got)
    }

    fn what_fd_is(&self, fd: i32) -> String {
        if fd == self.io.sock_f_out {
            "socket".into()
        } else if fd == self.io.out_fd {
            "message fd".into()
        } else if fd == self.batch_fd {
            "batch file".into()
        } else {
            format!("fd {}", fd)
        }
    }

    pub fn safe_write(&mut self, fd: i32, mut buf: &[u8]) -> R<()> {
        debug_assert!(fd != self.io.out_fd);
        if self.sig.got_sigusr2() {
            return Err(self.receive_sigusr2());
        }
        let total = buf.len();
        let n = sys_write(fd, buf);
        if n as usize == buf.len() && n >= 0 {
            return Ok(());
        }
        if n < 0 {
            let e = errno();
            if e != libc::EINTR && e != libc::EWOULDBLOCK && e != libc::EAGAIN {
                let w = self.what_fd_is(fd);
                self.rsyserr(FERROR, e, &bfmt!("safe_write failed to write {} bytes to {}", total, w));
                bail!(RERR_STREAMIO);
            }
        } else {
            buf = &buf[n as usize..];
        }
        while !buf.is_empty() {
            if self.sig.got_sigusr2() {
                return Err(self.receive_sigusr2());
            }
            let mut p = [pfd(fd, libc::POLLOUT)];
            let cnt = poll_fds(&mut p, self.poll_timeout_ms());
            if cnt <= 0 {
                if cnt < 0 {
                    let e = errno();
                    if e != libc::EINTR && e != libc::EAGAIN {
                        let w = self.what_fd_is(fd);
                        self.rsyserr(FERROR, e, &bfmt!("safe_write poll failed on {}", w));
                        bail!(RERR_FILEIO);
                    }
                }
                self.poll_os_signals()?;
                if self.o.io_timeout != 0 {
                    self.maybe_send_keepalive(now(), MSK_ALLOW_FLUSH)?;
                }
                continue;
            }
            if p[0].revents & libc::POLLNVAL != 0 {
                let w = self.what_fd_is(fd);
                self.rsyserr(FERROR, libc::EBADF, &bfmt!("safe_write poll failed on {}", w));
                bail!(RERR_FILEIO);
            }
            if p[0].revents & POLL_WR_BITS != 0 {
                let n = sys_write(fd, buf);
                if n < 0 {
                    let e = errno();
                    if e == libc::EINTR || e == libc::EAGAIN {
                        continue;
                    }
                    let w = self.what_fd_is(fd);
                    self.rsyserr(FERROR, e, &bfmt!("safe_write failed to write {} bytes to {}", total, w));
                    bail!(RERR_STREAMIO);
                }
                buf = &buf[n as usize..];
            }
        }
        Ok(())
    }

    fn forward_filesfrom_data(&mut self) -> R<()> {
        let fd = self.io.ff_forward_fd;
        let start = self.io.ff_xb.len;
        let size = self.io.ff_xb.size;
        let n = sys_read(fd, &mut self.io.ff_xb.buf[start..size]);
        if n <= 0 {
            if n == 0 || errno() != libc::EINTR {
                self.io.ff_forward_fd = -1;
                let ofd = self.io.out_fd;
                let k = if self.io.ff_lastchar != 0 { 2 } else { 1 };
                self.write_buf(ofd, &b"\0\0"[..k])?;
                self.io.ff_xb.free();
                if self.io.ff_reenable_multiplex >= 0 {
                    let f = self.io.ff_reenable_multiplex;
                    self.io_start_multiplex_out(f)?;
                }
                self.free_implied_include_partial_string();
            }
            return Ok(());
        }
        let mut len = n as usize;
        if self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] files-from read={}\n", w, len));
        }
        if self.filesfrom_convert {
            len += self.io.ff_xb.len;
        }
        if self.o.eol_nulls == 0 {
            for b in self.io.ff_xb.buf[..len].iter_mut() {
                if *b == b'\n' || *b == b'\r' {
                    *b = 0;
                }
            }
        }
        if self.io.ff_lastchar != 0 {
            self.io.ff_xb.pos = 0;
        } else {
            let mut s = 0;
            while len > 0 && self.io.ff_xb.buf[s] == 0 {
                s += 1;
                len -= 1;
            }
            self.io.ff_xb.pos = s;
        }
        if self.filesfrom_convert && len > 0 {
            // Each null-terminated name converted on its own, skipping empties.
            let base = self.io.ff_xb.pos;
            let data: Vec<u8> = self.io.ff_xb.buf[base..base + len].to_vec();
            let mut sob = 0usize;
            let mut s = 0usize;
            let mut first = self.io.ff_lastchar == 0;
            while s != data.len() {
                let c = data[s];
                s += 1;
                if c == 0 {
                    let name = data[sob..s - 1].to_vec();
                    self.add_implied_include(&name, 0)?;
                    let conv = self.iconv_send_bytes(&name, first, true, true);
                    let ofd = self.io.out_fd;
                    self.write_buf(ofd, &conv)?;
                    self.write_buf(ofd, b"\0")?;
                    while s != data.len() && data[s] == 0 {
                        s += 1;
                    }
                    sob = s;
                    first = true;
                }
            }
            if s == sob {
                self.io.ff_lastchar = 0;
                self.io.ff_xb.len = 0;
            } else {
                let part = data[sob..s].to_vec();
                self.implied_include_partial_string(&part);
                let (conv, rest) = self.iconv_send_partial(&part, first);
                let ofd = self.io.out_fd;
                self.write_buf(ofd, &conv)?;
                self.io.ff_xb.buf[..rest.len()].copy_from_slice(&rest);
                self.io.ff_xb.len = rest.len();
                self.io.ff_lastchar = b'x';
            }
            return Ok(());
        }
        if len > 0 {
            let f0 = self.io.ff_xb.pos;
            let eob = f0 + len;
            let mut f = f0;
            let mut t = 0usize;
            let mut cur = 0usize;
            while f != eob {
                let c = self.io.ff_xb.buf[f];
                self.io.ff_xb.buf[t] = c;
                t += 1;
                f += 1;
                if c == 0 {
                    let name = self.io.ff_xb.buf[cur..t - 1].to_vec();
                    self.add_implied_include(&name, 0)?;
                    cur = t;
                    while f != eob && self.io.ff_xb.buf[f] == 0 {
                        f += 1;
                    }
                }
            }
            let part = self.io.ff_xb.buf[cur..t].to_vec();
            self.implied_include_partial_string(&part);
            self.io.ff_lastchar = self.io.ff_xb.buf[f - 1];
            if t != 0 {
                let data = self.io.ff_xb.buf[..t].to_vec();
                let ofd = self.io.out_fd;
                self.write_buf(ofd, &data)?;
            }
        }
        Ok(())
    }

    fn reduce_out_size(&mut self, which: u8, new_size: usize) {
        let xb = if which == b'o' { &mut self.io.out } else { &mut self.io.msg };
        if new_size < xb.size {
            let old = xb.size;
            xb.size = new_size;
            if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 4) {
                let w = self.who_am_i();
                let name = if which == b'o' { "iobuf.out" } else { "iobuf.msg" };
                self.rprintf(FINFO, bfmt!("[{}] reduced size of {} (-{})\n", w, name, (old - new_size) as i32));
            }
        }
    }

    fn restore_size(&mut self, which: u8) {
        let xb = if which == b'o' { &mut self.io.out } else if which == b'm' { &mut self.io.msg } else { return };
        if iobuf_was_reduced(xb.size) {
            let new_size = iobuf_restore_size(xb.size);
            let old = xb.size;
            xb.size = new_size;
            if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 4) {
                let w = self.who_am_i();
                let name = if which == b'o' { "iobuf.out" } else { "iobuf.msg" };
                self.rprintf(FINFO, bfmt!("[{}] restored size of {} (+{})\n", w, name, (new_size - old) as i32));
            }
        }
    }

    fn handle_kill_signal(&mut self, flush_ok: bool) -> Exit {
        self.io.got_kill_signal = -1;
        self.flush_ok_after_signal = flush_ok;
        xc!(RERR_SIGNAL)
    }

    /// perform_io(): returns the position of the wanted input in iobuf.in.buf.
    fn perform_io(&mut self, needed: usize, flags: i32) -> R<usize> {
        let mut empty_buf_len = 0usize;
        if self.io.inb.len == 0 && self.io.inb.pos != 0 {
            if self.io.raw_input_ends_before != 0 {
                self.io.raw_input_ends_before -= self.io.inb.pos;
            }
            self.io.inb.pos = 0;
        }

        match flags & PIO_NEED_FLAGS {
            PIO_NEED_INPUT => {
                if self.io.inb.size < needed {
                    let sz = self.io.inb.size;
                    self.rprintf(
                        FERROR,
                        bfmt!("need to read {} bytes, iobuf.in.buf is only {} bytes.\n", needed, sz),
                    );
                    bail!(RERR_PROTOCOL);
                }
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 3) {
                    let w = self.who_am_i();
                    let c = if flags & PIO_CONSUME_INPUT != 0 { "consume&" } else { "" };
                    self.rprintf(FINFO, bfmt!("[{}] perform_io({}, {}input)\n", w, needed, c));
                }
            }
            PIO_NEED_OUTROOM => {
                if self.io.out.size - self.io.out_empty_len < needed {
                    eprintln!(
                        "need to write {} bytes, iobuf.out.buf is only {} bytes.",
                        needed,
                        self.io.out.size - self.io.out_empty_len
                    );
                    bail!(RERR_PROTOCOL);
                }
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 3) {
                    let w = self.who_am_i();
                    let f = if self.io.out.len + needed > self.io.out.size {
                        self.io.out.len + needed - self.io.out.size
                    } else {
                        0
                    };
                    self.rprintf(FINFO, bfmt!("[{}] perform_io({}, outroom) needs to flush {}\n", w, needed, f));
                }
            }
            PIO_NEED_MSGROOM => {
                if self.io.msg.size < needed {
                    eprintln!("need to write {} bytes, iobuf.msg.buf is only {} bytes.", needed, self.io.msg.size);
                    bail!(RERR_PROTOCOL);
                }
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 3) {
                    let w = self.who_am_i();
                    let f = if self.io.msg.len + needed > self.io.msg.size {
                        self.io.msg.len + needed - self.io.msg.size
                    } else {
                        0
                    };
                    self.rprintf(FINFO, bfmt!("[{}] perform_io({}, msgroom) needs to flush {}\n", w, needed, f));
                }
            }
            0 => {
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 3) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] perform_io({}, {})\n", w, needed, flags));
                }
            }
            _ => bail!(RERR_UNSUPPORTED),
        }

        loop {
            match flags & PIO_NEED_FLAGS {
                PIO_NEED_INPUT => {
                    if self.io.inb.len >= needed {
                        break;
                    }
                }
                PIO_NEED_OUTROOM => {
                    if self.io.out.len + needed <= self.io.out.size {
                        break;
                    }
                }
                PIO_NEED_MSGROOM => {
                    if self.io.msg.len + needed <= self.io.msg.size {
                        break;
                    }
                }
                _ => {}
            }

            let mut pfds: [libc::pollfd; 4] = [pfd(-1, 0); 4];
            let mut npfds = 0usize;
            let mut max_fd = -1;
            let mut in_pollpos: i32 = -1;
            let mut out_pollpos: i32 = -1;
            let mut ff_pollpos: i32 = -1;
            // which buffer we flush: 0 none, b'o' out, b'm' msg
            let mut out: u8 = 0;

            if self.io.in_fd >= 0 && self.io.inb.size - self.io.inb.len != 0 {
                if self.o.read_batch == 0 || self.batch_fd >= 0 {
                    pfds[npfds] = pfd(self.io.in_fd, libc::POLLIN | libc::POLLPRI);
                    in_pollpos = npfds as i32;
                    npfds += 1;
                }
                if self.io.in_fd > max_fd {
                    max_fd = self.io.in_fd;
                }
            }

            if self.io.ff_forward_fd >= 0 && self.io.out.size - self.io.out.len > FILESFROM_BUFLEN * 2 {
                pfds[npfds] = pfd(self.io.ff_forward_fd, libc::POLLIN);
                ff_pollpos = npfds as i32;
                npfds += 1;
                if self.io.ff_forward_fd > max_fd {
                    max_fd = self.io.ff_forward_fd;
                }
            }

            if self.io.out_fd >= 0 {
                if self.io.raw_flushing_ends_before != 0
                    || (self.io.msg.len == 0
                        && self.io.out.len > self.io.out_empty_len
                        && flags & PIO_NEED_MSGROOM == 0)
                {
                    if self.out_multiplexed() && self.io.raw_flushing_ends_before == 0 {
                        self.io.raw_flushing_ends_before = self.io.out.pos + self.io.out.len;
                        let hdr = (((MPLEX_BASE + MSG_DATA) as u32) << 24) + (self.io.out.len - 4) as u32;
                        let hp = self.io.raw_data_header_pos;
                        sival(&mut self.io.out.buf, hp, hdr);
                        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 1) {
                            let w = self.who_am_i();
                            let l = self.io.out.len - 4;
                            self.rprintf(FINFO, bfmt!("[{}] send_msg({}, {})\n", w, MSG_DATA, l));
                        }
                        self.io.raw_data_header_pos = self.io.raw_flushing_ends_before;
                        if self.io.raw_data_header_pos >= self.io.out.size {
                            self.io.raw_data_header_pos -= self.io.out.size;
                        } else if self.io.raw_data_header_pos + 4 > self.io.out.size {
                            let p = self.io.raw_data_header_pos;
                            self.reduce_out_size(b'o', p);
                            self.io.raw_data_header_pos = 0;
                        }
                        self.io.out.len += 4;
                    }
                    empty_buf_len = self.io.out_empty_len;
                    out = b'o';
                } else if self.io.msg.len != 0 {
                    empty_buf_len = 0;
                    out = b'm';
                }
                if out != 0 {
                    if in_pollpos >= 0 && self.io.out_fd == self.io.in_fd {
                        pfds[in_pollpos as usize].events |= libc::POLLOUT;
                        out_pollpos = in_pollpos;
                    } else {
                        pfds[npfds] = pfd(self.io.out_fd, libc::POLLOUT);
                        out_pollpos = npfds as i32;
                        npfds += 1;
                    }
                    if self.io.out_fd > max_fd {
                        max_fd = self.io.out_fd;
                    }
                }
            }

            if max_fd < 0 {
                match flags & PIO_NEED_FLAGS {
                    PIO_NEED_INPUT => {
                        self.io.inb.len = 0;
                        if self.io.kluge_around_eof == 2 {
                            bail!(0);
                        }
                        if self.io.in_fd == -2 {
                            return Err(self.whine_about_eof(true));
                        }
                        self.rprintf(FERROR, b"error in perform_io: no fd for input.\n".to_vec());
                        bail!(RERR_PROTOCOL);
                    }
                    PIO_NEED_OUTROOM | PIO_NEED_MSGROOM => {
                        self.o.msgs2stderr = 1;
                        self.drain_multiplex_messages()?;
                        if self.io.out_fd == -2 {
                            return Err(self.whine_about_eof(true));
                        }
                        self.rprintf(FERROR, b"error in perform_io: no fd for output.\n".to_vec());
                        bail!(RERR_PROTOCOL);
                    }
                    _ => break,
                }
            }

            self.check_signals(true)?;

            let mut poll_timeout;
            if self.extra_flist_sending_enabled {
                if self.file_total - self.file_old_total < MAX_FILECNT_LOOKAHEAD && self.in_multiplexed_and_ready() {
                    poll_timeout = 0;
                } else {
                    self.extra_flist_sending_enabled = false;
                    poll_timeout = self.poll_timeout_ms();
                }
            } else {
                poll_timeout = self.poll_timeout_ms();
            }

            let wake = self.sig.wake_fd();
            let wake_pos = if wake >= 0 {
                pfds[npfds] = pfd(wake, libc::POLLIN);
                npfds += 1;
                npfds - 1
            } else {
                usize::MAX
            };
            if poll_timeout != 0 && self.sig.has_pending() {
                poll_timeout = 0;
            }
            let mut cnt = poll_fds(&mut pfds[..npfds], poll_timeout);
            let poll_errno = errno();
            if wake_pos != usize::MAX && pfds[wake_pos].revents != 0 {
                self.sig.drain_wake();
                if cnt > 0 {
                    cnt -= 1;
                }
                pfds[wake_pos].revents = 0;
            }

            if cnt <= 0 {
                if cnt < 0 && poll_errno == libc::EBADF {
                    self.o.msgs2stderr = 1;
                    bail!(RERR_SOCKETIO);
                }
                if self.extra_flist_sending_enabled {
                    self.extra_flist_sending_enabled = false;
                    let f = self.io.sock_f_out;
                    self.send_extra_file_list(f, -1)?;
                    self.extra_flist_sending_enabled = !self.flist_eof;
                } else {
                    self.check_timeout(flags & PIO_NEED_INPUT != 0, 0)?;
                }
                for p in pfds.iter_mut() {
                    p.revents = 0;
                }
            }

            if cnt > 0 {
                for p in pfds[..npfds].iter() {
                    if p.revents & libc::POLLNVAL != 0 {
                        self.o.msgs2stderr = 1;
                        self.rsyserr(FERROR, libc::EBADF, b"perform_io: poll reported an invalid fd");
                        bail!(RERR_SOCKETIO);
                    }
                }
            }

            if self.io.in_fd >= 0 && in_pollpos >= 0 && pfds[in_pollpos as usize].revents & POLL_RD_BITS != 0 {
                let mut pos = self.io.inb.pos + self.io.inb.len;
                let len;
                if pos >= self.io.inb.size {
                    pos -= self.io.inb.size;
                    len = self.io.inb.size - self.io.inb.len;
                } else {
                    len = self.io.inb.size - pos;
                }
                let fd = self.io.in_fd;
                let mut n = sys_read(fd, &mut self.io.inb.buf[pos..pos + len]);
                if n <= 0 {
                    if n == 0 {
                        if self.o.read_batch == 0 || self.batch_fd < 0 || self.am_generator {
                            self.io.in_fd = -2;
                        }
                        self.batch_fd = -1;
                        continue;
                    }
                    let e = errno();
                    if e == libc::EINTR || e == libc::EWOULDBLOCK || e == libc::EAGAIN {
                        n = 0;
                    } else {
                        if self.io.in_fd == self.io.sock_f_in {
                            if self.o.am_sender != 0 {
                                self.o.msgs2stderr = 1;
                            }
                            self.rsyserr(FERROR_SOCKET, e, b"read error");
                        } else {
                            self.rsyserr(FERROR, e, b"read error");
                        }
                        bail!(RERR_SOCKETIO);
                    }
                }
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] recv={}\n", w, n));
                }
                if self.o.io_timeout != 0 {
                    self.io.last_io_in = now();
                    if flags & PIO_NEED_INPUT != 0 {
                        let t = self.io.last_io_in;
                        self.maybe_send_keepalive(t, 0)?;
                    }
                }
                self.stats.total_read += n as i64;
                self.io.inb.len += n as usize;
            }

            if self.o.stop_at_utime != 0 && now() >= self.o.stop_at_utime {
                self.rprintf(FERROR, b"stopping at requested limit\n".to_vec());
                bail!(RERR_TIMEOUT);
            }

            if out != 0 && out_pollpos >= 0 && pfds[out_pollpos as usize].revents & POLL_WR_BITS != 0 {
                let (opos, olen, osize) = {
                    let x = if out == b'o' { &self.io.out } else { &self.io.msg };
                    (x.pos, x.len, x.size)
                };
                let mut len = if self.io.raw_flushing_ends_before != 0 {
                    self.io.raw_flushing_ends_before - opos
                } else {
                    olen
                };
                if self.bwlimit_writemax != 0 && len > self.bwlimit_writemax {
                    len = self.bwlimit_writemax;
                }
                if opos + len > osize {
                    len = osize - opos;
                }
                let fd = self.io.out_fd;
                let mut n = {
                    let x = if out == b'o' { &self.io.out } else { &self.io.msg };
                    sys_write(fd, &x.buf[opos..opos + len])
                };
                if n <= 0 {
                    let e = errno();
                    if n == 0 || e == libc::EINTR || e == libc::EWOULDBLOCK || e == libc::EAGAIN {
                        n = 0;
                    } else {
                        self.o.msgs2stderr = 1;
                        self.io.out_fd = -2;
                        self.io.out.len = 0;
                        self.io.msg.len = 0;
                        self.io.raw_flushing_ends_before = 0;
                        self.rsyserr(FERROR_SOCKET, e, b"write error");
                        self.drain_multiplex_messages()?;
                        bail!(RERR_SOCKETIO);
                    }
                }
                if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
                    let w = self.who_am_i();
                    let nm = if out == b'o' { "out" } else { "msg" };
                    self.rprintf(FINFO, bfmt!("[{}] {} sent={}\n", w, nm, n));
                }
                if self.o.io_timeout != 0 {
                    self.io.last_io_out = now();
                }
                self.stats.total_written += n as i64;
                if self.bwlimit_writemax != 0 {
                    self.sleep_for_bwlimit(n as i64);
                }
                let n = n as usize;
                let x = if out == b'o' { &mut self.io.out } else { &mut self.io.msg };
                x.pos += n;
                let mut restore = false;
                let mut reset_hdr = false;
                if x.pos == x.size {
                    if self.io.raw_flushing_ends_before != 0 {
                        self.io.raw_flushing_ends_before -= x.size;
                    }
                    x.pos = 0;
                    restore = true;
                } else if x.pos == self.io.raw_flushing_ends_before {
                    self.io.raw_flushing_ends_before = 0;
                }
                x.len -= n;
                if x.len == empty_buf_len {
                    x.pos = 0;
                    restore = true;
                    if empty_buf_len != 0 {
                        reset_hdr = true;
                    }
                }
                if restore {
                    self.restore_size(out);
                }
                if reset_hdr {
                    self.io.raw_data_header_pos = 0;
                }
            }

            self.check_signals(true)?;

            if self.in_multiplexed_and_ready() && flags & PIO_NEED_INPUT == 0 {
                while self.io.raw_input_ends_before == 0 && self.io.inb.len > 512 {
                    self.read_a_msg()?;
                }
                if self.io.flist_receiving_enabled && self.io.inb.len > 512 {
                    self.wait_for_receiver()?;
                }
            }

            if self.io.ff_forward_fd >= 0 && ff_pollpos >= 0 && pfds[ff_pollpos as usize].revents & POLL_RD_BITS != 0 {
                self.forward_filesfrom_data()?;
            }
        }

        self.check_signals(true)?;

        let data = self.io.inb.pos;
        if flags & PIO_CONSUME_INPUT != 0 {
            self.io.inb.len -= needed;
            self.io.inb.pos += needed;
            if self.io.inb.pos == self.io.raw_input_ends_before {
                self.io.raw_input_ends_before = 0;
            }
            if self.io.inb.pos >= self.io.inb.size {
                self.io.inb.pos -= self.io.inb.size;
                if self.io.raw_input_ends_before != 0 {
                    self.io.raw_input_ends_before -= self.io.inb.size;
                }
            }
        }
        Ok(data)
    }

    fn raw_read_buf(&mut self, buf: &mut [u8]) -> R<()> {
        let len = buf.len();
        let pos = self.io.inb.pos;
        let data = self.perform_io(len, PIO_INPUT_AND_CONSUME)?;
        if self.io.inb.pos <= pos && len != 0 {
            let siz = len - self.io.inb.pos;
            buf[..siz].copy_from_slice(&self.io.inb.buf[data..data + siz]);
            let ip = self.io.inb.pos;
            buf[siz..].copy_from_slice(&self.io.inb.buf[..ip]);
        } else {
            buf.copy_from_slice(&self.io.inb.buf[data..data + len]);
        }
        Ok(())
    }

    fn raw_read_int(&mut self) -> R<i32> {
        let mut b = [0u8; 4];
        if self.io.inb.size - self.io.inb.pos >= 4 {
            let d = self.perform_io(4, PIO_INPUT_AND_CONSUME)?;
            b.copy_from_slice(&self.io.inb.buf[d..d + 4]);
        } else {
            self.raw_read_buf(&mut b)?;
        }
        Ok(i32::from_le_bytes(b))
    }

    pub fn noop_io_until_death(&mut self) -> R<()> {
        if !self.io.inb.is_alloc()
            || !self.io.out.is_alloc()
            || self.io.in_fd < 0
            || self.io.out_fd < 0
            || self.io.kluge_around_eof != 0
        {
            return Ok(());
        }
        if self.o.msgs2stderr != 0 && self.daemon_connection >= 0 {
            return Ok(());
        }
        self.io.kluge_around_eof = 2;
        if self.o.io_timeout == 0 {
            self.set_io_timeout(60);
        }
        let mut buf = [0u8; 1024];
        loop {
            let f = self.io.in_fd;
            self.read_buf(f, &mut buf)?;
        }
    }

    /// Buffer a message for the multiplexed output (not used for normal MSG_DATA).
    pub fn send_msg(&mut self, code: i32, buf: &[u8], mut convert: i32) -> R<bool> {
        let want_debug = self.debug_gte(DEBUG_IO, 1) && convert >= 0 && (self.o.msgs2stderr == 1 || code != MSG_INFO);
        if !self.out_multiplexed() {
            return Ok(false);
        }
        if self.io.growing_msg_buffer {
            return Ok(false);
        }
        if want_debug {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] send_msg({}, {})\n", w, code, buf.len()));
        }
        if convert > 0 && !self.iconv.send_active() {
            convert = 0;
        }
        let conv_buf;
        let payload: &[u8] = if convert > 0 {
            conv_buf = self.iconv_send_bytes(buf, true, true, true);
            &conv_buf
        } else {
            buf
        };
        let len = payload.len();
        let needed = len + 4 + 3;
        if self.io.msg.len + needed > self.io.msg.size {
            if self.o.am_sender != 0 {
                self.perform_io(needed, PIO_NEED_MSGROOM)?;
            } else {
                let old_size = self.io.msg.size;
                self.restore_size(b'm');
                self.io.growing_msg_buffer = true;
                let ns = self.io.msg.size * 2;
                // realloc_xbuf()'s my_alloc() --max-alloc check.  On failure the flag
                // stays set, as C's static does through the exit_cleanup().
                self.check_alloc(ns, 1, "io.rs", line!())?;
                self.io.msg.realloc(ns);
                self.io.growing_msg_buffer = false;
                let (p, l) = (self.io.msg.pos, self.io.msg.len);
                if p + l > old_size {
                    let n = p + l - old_size;
                    let (a, b) = self.io.msg.buf.split_at_mut(old_size);
                    b[..n].copy_from_slice(&a[..n]);
                }
            }
        }
        let mut pos = self.io.msg.pos + self.io.msg.len;
        if pos >= self.io.msg.size {
            pos -= self.io.msg.size;
        } else if pos + 4 > self.io.msg.size {
            self.reduce_out_size(b'm', pos);
            pos = 0;
        }
        let hdr = pos;
        self.io.msg.len += 4;
        pos += 4;
        if pos == self.io.msg.size {
            pos = 0;
        }
        let msize = self.io.msg.size;
        let mpos = self.io.msg.pos;
        if pos >= mpos && msize - pos < len {
            let siz = msize - pos;
            self.io.msg.buf[pos..pos + siz].copy_from_slice(&payload[..siz]);
            self.io.msg.buf[..len - siz].copy_from_slice(&payload[siz..]);
        } else {
            self.io.msg.buf[pos..pos + len].copy_from_slice(payload);
        }
        self.io.msg.len += len;
        sival(&mut self.io.msg.buf, hdr, (((MPLEX_BASE + code) as u32) << 24) + len as u32);
        if want_debug && convert > 0 {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] converted msg len={}\n", w, len));
        }
        Ok(true)
    }

    pub fn send_msg_int(&mut self, code: i32, num: i32) -> R<()> {
        if self.debug_gte(DEBUG_IO, 1) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] send_msg_int({}, {})\n", w, code, num));
        }
        self.send_msg(code, &num.to_le_bytes(), -1)?;
        Ok(())
    }

    pub fn send_msg_success(&mut self, fname: &[u8], num: i32) -> R<()> {
        if self.am_generator && self.o.write_batch < 0 && self.o.remove_source_files != 0 {
            return Ok(());
        }
        if self.local_server {
            if self.debug_gte(DEBUG_IO, 1) {
                let w = self.who_am_i();
                self.rprintf(FINFO, bfmt!("[{}] send_msg_success({})\n", w, num));
            }
            let mut b = [0u8; 20];
            if self.o.remove_source_files != 0 {
                let mut st = crate::syscall::zstat();
                if self.do_stat(fname, &mut st) < 0 {
                    st = crate::syscall::zstat();
                }
                sival64(&mut b, 4, st.st_dev as i64);
                sival64(&mut b, 12, st.st_ino as i64);
            }
            sival(&mut b, 0, num as u32);
            self.io.num_dev_ino_buf = b;
            self.send_msg(MSG_SUCCESS, &b, -1)?;
        } else {
            self.send_msg_int(MSG_SUCCESS, num)?;
        }
        Ok(())
    }

    fn got_flist_entry_status(&mut self, status: FeStatus, ndx: i32) -> R<()> {
        let fl = self.flist_for_ndx(ndx, "got_flist_entry_status")?;
        let ndx_start = self.flists[fl].ndx_start;
        if ndx < ndx_start {
            bail!(RERR_PROTOCOL);
        }
        let fi = (ndx - ndx_start) as usize;
        if self.o.remove_source_files != 0 {
            self.io.active_filecnt -= 1;
            self.io.active_bytecnt -= self.file(self.flists[fl].files[fi]).length();
        }
        if self.inc_recurse {
            self.flists[fl].in_progress -= 1;
        }
        match status {
            FeStatus::Success | FeStatus::NoSend => {
                if status == FeStatus::Success && self.o.remove_source_files != 0 && self.o.write_batch >= 0 {
                    if self.local_server {
                        let b = self.io.num_dev_ino_buf;
                        self.send_msg(MSG_SUCCESS, &b, -1)?;
                    } else {
                        self.send_msg_int(MSG_SUCCESS, ndx)?;
                    }
                }
                if self.o.preserve_hard_links != 0 && self.file(self.flists[fl].files[fi]).flags & FLAG_HLINKED != 0 {
                    if status == FeStatus::NoSend {
                        self.io.hlink_list.push(-2);
                    }
                    self.io.hlink_list.push(ndx);
                    if self.inc_recurse {
                        self.flists[fl].in_progress += 1;
                    }
                }
            }
            FeStatus::Redo => {
                if self.o.read_batch != 0 {
                    if self.inc_recurse {
                        self.flists[fl].in_progress += 1;
                    }
                    return Ok(());
                }
                if self.inc_recurse {
                    self.flists[fl].to_redo += 1;
                }
                self.io.redo_list.push(ndx);
            }
        }
        Ok(())
    }

    pub fn io_set_sock_fds(&mut self, f_in: i32, f_out: i32) {
        self.io.sock_f_in = f_in;
        self.io.sock_f_out = f_out;
    }

    pub fn set_io_timeout(&mut self, mut secs: i32) {
        if secs < 0 {
            secs = 0;
        }
        self.o.io_timeout = secs;
        let mut lull = ((secs as i64 + 1) / 2) as i32;
        if lull > i32::MAX / 5 {
            lull = i32::MAX / 5;
        }
        self.io.allowed_lull = lull;
        if secs == 0 || lull > SELECT_TIMEOUT {
            self.io.select_timeout = SELECT_TIMEOUT;
        } else {
            self.io.select_timeout = lull;
        }
        if self.o.read_batch != 0 {
            self.io.allowed_lull = 0;
        }
    }

    pub fn allowed_lull(&self) -> i32 {
        self.io.allowed_lull
    }

    pub fn set_daemon_handshake_timeout(&mut self, secs: i32) {
        self.io.daemon_handshake_deadline = if secs > 0 { now() + secs as i64 } else { 0 };
    }

    pub fn set_client_connect_timeout(&mut self, secs: i32) {
        self.io.client_connect_deadline = if secs > 0 { now() + secs as i64 } else { 0 };
    }

    fn check_for_d_option_error(&mut self, msg: &[u8]) {
        const RSYNC263_OPTS: &[u8] = b"BCDHIKLPRSTWabceghlnopqrtuvxz";
        if msg.first() != Some(&b'r') || !msg.starts_with(REMOTE_OPTION_ERROR) {
            return;
        }
        let m = &msg[REMOTE_OPTION_ERROR.len()..];
        if m.first() == Some(&b'-') {
            return;
        }
        let colon = match m.iter().position(|&c| c == b':') {
            Some(c) => c,
            None => return,
        };
        if !m[colon..].starts_with(REMOTE_OPTION_ERROR2) {
            return;
        }
        let mut saw_d = false;
        for &c in &m[..colon] {
            if c == b'd' {
                saw_d = true;
            } else if c == b'e' {
                break;
            } else if !RSYNC263_OPTS.contains(&c) {
                return;
            }
        }
        if saw_d {
            self.rprintf(FWARNING, b"*** Try using \"--old-d\" if remote rsync is <= 2.6.3 ***\n".to_vec());
        }
    }

    pub fn increment_active_files(&mut self, ndx: i32, itemizing: bool, code: i32) -> R<()> {
        loop {
            let limit = if self.io.active_bytecnt >= 128 * 1024 { 10 } else { 50 };
            if self.io.active_filecnt < limit {
                break;
            }
            self.check_for_finished_files(itemizing, code, false)?;
            if self.io.active_filecnt < limit {
                break;
            }
            self.wait_for_receiver()?;
        }
        self.io.active_filecnt += 1;
        let cf = self.cur_flist;
        let start = self.flists[cf].ndx_start;
        self.io.active_bytecnt += self.file(self.flists[cf].files[(ndx - start) as usize]).length();
        Ok(())
    }

    pub fn get_redo_num(&mut self) -> i32 {
        self.io.redo_list.pop()
    }

    pub fn get_hlink_num(&mut self) -> i32 {
        self.io.hlink_list.pop()
    }

    pub fn start_filesfrom_forwarding(&mut self, fd: i32) -> R<()> {
        if self.protocol_version < 31 && self.out_multiplexed() {
            self.io.msg.pos = 0;
            self.io.msg.len = 0;
            self.io.ff_reenable_multiplex = self.io_end_multiplex_out(MPLX_TO_BUFFERED)?;
        }
        self.io.ff_forward_fd = fd;
        self.io.ff_xb.alloc(FILESFROM_BUFLEN);
        Ok(())
    }

    /// read_line(): returns the line (without its terminator), truncated to bufsiz-1 bytes.
    pub fn read_line(&mut self, fd: i32, bufsiz: usize, flags: i32) -> R<Bytes> {
        loop {
            let mut s: Vec<u8> = Vec::new();
            let eob = bufsiz.saturating_sub(1);
            loop {
                let ch;
                if fd == self.io.in_fd {
                    ch = self.read_byte(fd)?;
                } else {
                    let mut c = [0u8; 1];
                    if self.safe_read(fd, &mut c)? == 0 {
                        break;
                    }
                    ch = c[0];
                }
                let eol = if flags & RL_EOL_NULLS != 0 { ch == 0 } else { ch == b'\r' || ch == b'\n' };
                if eol {
                    if flags & RL_DUMP_COMMENTS != 0 && s.is_empty() {
                        continue;
                    }
                    break;
                }
                if s.len() < eob {
                    s.push(ch);
                }
            }
            if flags & RL_DUMP_COMMENTS != 0 && (s.first() == Some(&b'#') || s.first() == Some(&b';')) {
                continue;
            }
            if flags & RL_CONVERT != 0 {
                let mut out = self.iconv_recv_bytes(&s);
                out.truncate(bufsiz.saturating_sub(1));
                return Ok(out);
            }
            return Ok(s);
        }
    }

    /// read_args(): returns (argv, request).
    pub fn read_args(
        &mut self,
        f_in: i32,
        mod_name: Option<&[u8]>,
        bufsiz: usize,
        rl_nulls: bool,
        unescape: bool,
        want_request: bool,
    ) -> R<(Vec<Bytes>, Option<Bytes>)> {
        let mut rl_flags = if rl_nulls { RL_EOL_NULLS } else { 0 };
        if self.o.protect_args != 0 && self.iconv.recv_active() {
            rl_flags |= RL_CONVERT;
        }
        let mut argv: Vec<Bytes> = Vec::new();
        if mod_name.is_some() && self.o.protect_args == 0 {
            argv.push(b"rsyncd".to_vec());
        }
        let mut request: Option<Bytes> = None;
        let mut dot_pos = 0usize;
        loop {
            let buf = self.read_line(f_in, bufsiz, rl_flags)?;
            if buf.is_empty() {
                break;
            }
            if mod_name.is_some() && argv.len() >= MAX_DAEMON_ARGS - 1 {
                self.rprintf(FERROR, b"too many daemon arguments\n".to_vec());
                bail!(RERR_PROTOCOL);
            }
            if dot_pos != 0 {
                if want_request {
                    let r = request.get_or_insert_with(Vec::new);
                    if r.len() < 1024 {
                        if !r.is_empty() {
                            r.push(b' ');
                        }
                        r.extend_from_slice(&buf);
                    }
                }
                if let Some(m) = mod_name {
                    self.glob_expand_module(m, &buf, &mut argv)?;
                } else {
                    self.glob_expand(&buf, &mut argv)?;
                }
            } else {
                let mut p = buf.clone();
                if unescape {
                    unbackslash_arg(&mut p);
                }
                let is_dot = p == b".";
                argv.push(p);
                if is_dot {
                    dot_pos = argv.len();
                }
            }
        }
        self.glob_expand_reset();
        Ok((argv, request))
    }

    pub fn io_start_buffering_out(&mut self, f_out: i32) -> bool {
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_start_buffering_out({})\n", w, f_out));
        }
        if self.io.out.is_alloc() {
            if self.io.out_fd == -1 {
                self.io.out_fd = f_out;
            }
            return false;
        }
        self.io.out.alloc(round_up_1024(IO_BUFFER_SIZE * 2));
        self.io.out_fd = f_out;
        true
    }

    pub fn io_start_buffering_in(&mut self, f_in: i32) -> bool {
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_start_buffering_in({})\n", w, f_in));
        }
        if self.io.inb.is_alloc() {
            if self.io.in_fd == -1 {
                self.io.in_fd = f_in;
            }
            return false;
        }
        self.io.inb.alloc(round_up_1024(IO_BUFFER_SIZE));
        self.io.in_fd = f_in;
        true
    }

    pub fn io_end_buffering_in(&mut self, free_buffers: bool) {
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            let m = if free_buffers { "FREE" } else { "KEEP" };
            self.rprintf(FINFO, bfmt!("[{}] io_end_buffering_in(IOBUF_{}_BUFS)\n", w, m));
        }
        if free_buffers {
            self.io.inb.free();
        } else {
            self.io.inb.pos = 0;
            self.io.inb.len = 0;
        }
        self.io.in_fd = -1;
    }

    pub fn io_end_buffering_out(&mut self, free_buffers: bool) -> R<()> {
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            let m = if free_buffers { "FREE" } else { "KEEP" };
            self.rprintf(FINFO, bfmt!("[{}] io_end_buffering_out(IOBUF_{}_BUFS)\n", w, m));
        }
        self.io_flush(FULL_FLUSH)?;
        if free_buffers {
            self.io.out.free();
            self.io.msg.free();
        }
        self.io.out_fd = -1;
        Ok(())
    }

    pub fn maybe_flush_socket(&mut self, important: bool) -> R<()> {
        if self.flist_eof
            && self.io.out.is_alloc()
            && self.io.out.len > self.io.out_empty_len
            && (important || now() - self.io.last_io_out >= 5)
        {
            self.io_flush(NORMAL_FLUSH)?;
        }
        Ok(())
    }

    pub fn maybe_send_keepalive(&mut self, t: i64, flags: i32) -> R<()> {
        if flags & MSK_ACTIVE_RECEIVER != 0 {
            self.io.last_io_in = t;
        }
        if self.o.am_sender == 0 && !self.am_receiver && !self.am_generator {
            return Ok(());
        }
        if t - self.io.last_io_out >= self.io.allowed_lull as i64 {
            if self.am_receiver && t - self.io.last_io_in >= self.o.io_timeout as i64 {
                return Ok(());
            }
            if self.io.msg.len == 0 && self.io.out.len == self.io.out_empty_len {
                self.send_msg(MSG_DATA, b"", 0)?;
            }
            if flags & MSK_ALLOW_FLUSH == 0 {
            } else if self.io.msg.len != 0 {
                let n = self.io.msg.size - self.io.msg.len + 1;
                self.perform_io(n, PIO_NEED_MSGROOM)?;
            } else if self.io.out.len > self.io.out_empty_len {
                self.io_flush(NORMAL_FLUSH)?;
            }
        }
        Ok(())
    }

    pub fn start_flist_forward(&mut self, ndx: i32) -> R<()> {
        let f = self.io.out_fd;
        self.write_int(f, ndx)?;
        self.io.forward_flist_data = true;
        Ok(())
    }

    pub fn stop_flist_forward(&mut self) {
        self.io.forward_flist_data = false;
    }

    fn read_a_msg(&mut self) -> R<()> {
        self.io.in_multiplexed = -1;
        let tag = self.raw_read_int()?;
        let msg_bytes = (tag & 0xFFFFFF) as usize;
        let tag = (tag >> 24) - MPLEX_BASE;
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 1) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] got msg={}, len={}\n", w, tag, msg_bytes));
        }
        let invalid_msg = |s: &mut Rs| -> Exit {
            let w = s.who_am_i();
            let inc = if s.inc_recurse { "/inc" } else { "" };
            s.rprintf(FERROR, bfmt!("invalid multi-message {}:{} [{}{}]\n", tag, msg_bytes, w, inc));
            xc!(RERR_STREAMIO)
        };
        let overflow = |s: &mut Rs| -> Exit {
            let w = s.who_am_i();
            let inc = if s.inc_recurse { "/inc" } else { "" };
            s.rprintf(FERROR, bfmt!("multiplexing overflow {}:{} [{}{}]\n", tag, msg_bytes, w, inc));
            xc!(RERR_STREAMIO)
        };
        match tag {
            MSG_DATA => {
                if msg_bytes != 0 {
                    self.io.raw_input_ends_before = self.io.inb.pos + msg_bytes;
                }
                self.io.in_multiplexed = 1;
            }
            MSG_STATS => {
                if msg_bytes != 8 || !self.am_generator {
                    return Err(invalid_msg(self));
                }
                let mut b = [0u8; 8];
                self.raw_read_buf(&mut b)?;
                self.stats.total_read = i64::from_ne_bytes(b);
                self.io.in_multiplexed = 1;
            }
            MSG_BLOCK_STATS => {
                if msg_bytes != 8 || self.protocol_version < 33 || (!self.am_generator && self.o.am_sender == 0) {
                    return Err(invalid_msg(self));
                }
                let mut b = [0u8; 8];
                self.raw_read_buf(&mut b)?;
                self.stats.touched_blocks_4k = ival64(&b, 0);
                self.io.in_multiplexed = 1;
                if self.o.am_server != 0 && self.am_generator {
                    self.send_msg(MSG_BLOCK_STATS, &b, 0)?;
                }
            }
            MSG_REDO => {
                if msg_bytes != 4 || !self.am_generator {
                    return Err(invalid_msg(self));
                }
                let val = self.raw_read_int()?;
                self.io.in_multiplexed = 1;
                self.got_flist_entry_status(FeStatus::Redo, val)?;
            }
            MSG_IO_ERROR => {
                if msg_bytes != 4 {
                    return Err(invalid_msg(self));
                }
                let val = self.raw_read_int()? & IOERR_VALID_MASK;
                self.io_error |= val;
                if self.am_receiver {
                    self.send_msg_int(MSG_IO_ERROR, val)?;
                }
                self.io.in_multiplexed = 1;
            }
            MSG_IO_TIMEOUT => {
                if msg_bytes != 4 || self.o.am_server != 0 || self.am_generator {
                    return Err(invalid_msg(self));
                }
                let val = self.raw_read_int()?;
                self.io.in_multiplexed = 1;
                if val > 0 && val <= 86400 && (self.o.io_timeout == 0 || self.o.io_timeout > val) {
                    if self.info_gte(INFO_MISC, 2) {
                        self.rprintf(FINFO, bfmt!("Setting --timeout={} to match server\n", val));
                    }
                    self.set_io_timeout(val);
                }
            }
            MSG_NOOP => {
                if msg_bytes != 0 {
                    return Err(invalid_msg(self));
                }
                if self.o.am_sender != 0 {
                    self.maybe_send_keepalive(now(), MSK_ALLOW_FLUSH)?;
                }
                self.io.in_multiplexed = 1;
            }
            MSG_DELETED => {
                if msg_bytes >= BIGPATHBUFLEN {
                    return Err(overflow(self));
                }
                let mut data = vec![0u8; msg_bytes];
                if self.am_generator {
                    self.raw_read_buf(&mut data)?;
                    self.send_msg(MSG_DELETED, &data, 1)?;
                    self.io.in_multiplexed = 1;
                    return Ok(());
                }
                self.raw_read_buf(&mut data)?;
                if self.iconv.recv_active() {
                    let add_null = data.last() == Some(&0);
                    let body = if add_null { &data[..data.len() - 1] } else { &data[..] };
                    let mut conv = self.iconv_recv_to_local(body);
                    if conv.len() + add_null as usize >= BIGPATHBUFLEN {
                        return Err(overflow(self));
                    }
                    if add_null {
                        conv.push(0);
                    }
                    data = conv;
                }
                if !data.is_empty() && *data.last().unwrap() == 0 {
                    data.pop();
                    self.log_delete(&data, S_IFDIR)?;
                } else {
                    self.log_delete(&data, S_IFREG)?;
                }
                self.io.in_multiplexed = 1;
            }
            MSG_SUCCESS => {
                let want = if self.local_server { 4 + 8 + 8 } else { 4 };
                if msg_bytes != want {
                    return Err(invalid_msg(self));
                }
                let mut b = [0u8; 20];
                self.raw_read_buf(&mut b[..msg_bytes])?;
                self.io.num_dev_ino_buf = b;
                let val = ival(&b, 0);
                self.io.in_multiplexed = 1;
                if self.am_generator {
                    self.got_flist_entry_status(FeStatus::Success, val)?;
                } else {
                    self.successful_send(val)?;
                }
            }
            MSG_NO_SEND => {
                if msg_bytes != 4 {
                    return Err(invalid_msg(self));
                }
                let val = self.raw_read_int()?;
                if self.am_generator {
                    self.got_flist_entry_status(FeStatus::NoSend, val)?;
                } else {
                    self.send_msg_int(MSG_NO_SEND, val)?;
                }
                self.io.in_multiplexed = 1;
            }
            MSG_ERROR_SOCKET | MSG_ERROR_UTF8 | MSG_CLIENT | MSG_LOG | MSG_INFO | MSG_ERROR | MSG_ERROR_XFER
            | MSG_WARNING => {
                if matches!(tag, MSG_ERROR_SOCKET | MSG_ERROR_UTF8 | MSG_CLIENT | MSG_LOG) {
                    if !self.am_generator {
                        return Err(invalid_msg(self));
                    }
                    if tag == MSG_ERROR_SOCKET {
                        self.o.msgs2stderr = 1;
                    }
                }
                if msg_bytes >= BIGPATHBUFLEN {
                    return Err(overflow(self));
                }
                let mut data = vec![0u8; msg_bytes];
                self.raw_read_buf(&mut data)?;
                let g = !self.am_generator;
                self.rwrite(tag, &data, g);
                self.pending_exit()?;
                self.io.in_multiplexed = 1;
                if self.io.first_message {
                    if self.o.list_only != 0 && self.o.am_sender == 0 && tag == 1 {
                        self.check_for_d_option_error(&data);
                    }
                    self.io.first_message = false;
                }
            }
            MSG_ERROR_EXIT => {
                let val = if msg_bytes == 4 {
                    self.raw_read_int()?
                } else if msg_bytes == 0 {
                    0
                } else {
                    return Err(invalid_msg(self));
                };
                self.io.in_multiplexed = 1;
                if self.debug_gte(DEBUG_EXIT, 3) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] got MSG_ERROR_EXIT with {} bytes\n", w, msg_bytes));
                }
                if msg_bytes == 0 {
                    if self.o.am_sender == 0 && !self.am_generator {
                        if self.debug_gte(DEBUG_EXIT, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] sending MSG_ERROR_EXIT (len 0)\n", w));
                        }
                        self.send_msg(MSG_ERROR_EXIT, b"", 0)?;
                        self.io_flush(FULL_FLUSH)?;
                    }
                } else if self.protocol_version >= 31 {
                    if self.am_generator || self.am_receiver {
                        if self.debug_gte(DEBUG_EXIT, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] sending MSG_ERROR_EXIT with exit_code {}\n", w, val));
                        }
                        self.send_msg_int(MSG_ERROR_EXIT, val)?;
                    } else {
                        if self.debug_gte(DEBUG_EXIT, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] sending MSG_ERROR_EXIT (len 0)\n", w));
                        }
                        self.send_msg(MSG_ERROR_EXIT, b"", 0)?;
                    }
                }
                let mut e = xc!(val);
                e.quiet = true;
                return Err(e);
            }
            _ => {
                let w = self.who_am_i();
                let inc = if self.inc_recurse { "/inc" } else { "" };
                self.rprintf(FERROR, bfmt!("unexpected tag {} [{}{}]\n", tag, w, inc));
                bail!(RERR_STREAMIO);
            }
        }
        Ok(())
    }

    fn drain_multiplex_messages(&mut self) -> R<()> {
        while self.in_multiplexed_and_ready() && self.io.inb.len != 0 {
            if self.io.raw_input_ends_before != 0 {
                let raw_len = self.io.raw_input_ends_before - self.io.inb.pos;
                self.io.raw_input_ends_before = 0;
                if raw_len >= self.io.inb.len {
                    self.io.inb.len = 0;
                    break;
                }
                self.io.inb.len -= raw_len;
                self.io.inb.pos += raw_len;
                if self.io.inb.pos >= self.io.inb.size {
                    self.io.inb.pos -= self.io.inb.size;
                }
            }
            self.read_a_msg()?;
        }
        Ok(())
    }

    pub fn wait_for_receiver(&mut self) -> R<()> {
        if self.io.raw_input_ends_before == 0 {
            self.read_a_msg()?;
        }
        if self.io.raw_input_ends_before != 0 {
            let f = self.io.in_fd;
            let ndx = self.read_int(f)?;
            if ndx < 0 {
                match ndx {
                    NDX_FLIST_EOF => {
                        self.flist_eof = true;
                        if self.debug_gte(DEBUG_FLIST, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
                        }
                    }
                    NDX_DONE => self.io.msgdone_cnt += 1,
                    _ => bail!(RERR_STREAMIO),
                }
            } else {
                self.io.flist_receiving_enabled = false;
                if self.debug_gte(DEBUG_FLIST, 2) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] receiving flist for dir {}\n", w, ndx));
                }
                let f = self.io.in_fd;
                let fl = self.recv_file_list(f, ndx)?;
                self.flists[fl].parent_ndx = ndx;
                if self.o.preserve_hard_links != 0 {
                    self.match_hard_links(fl)?;
                }
                self.io.flist_receiving_enabled = true;
            }
        }
        Ok(())
    }

    pub fn msgdone_cnt(&self) -> i32 {
        self.io.msgdone_cnt
    }

    pub fn read_shortint(&mut self, f: i32) -> R<u16> {
        let mut b = [0u8; 2];
        self.read_buf(f, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    pub fn read_int(&mut self, f: i32) -> R<i32> {
        let mut b = [0u8; 4];
        self.read_buf(f, &mut b)?;
        Ok(i32::from_le_bytes(b))
    }

    pub fn read_uint(&mut self, f: i32) -> R<u32> {
        let mut b = [0u8; 4];
        self.read_buf(f, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_varint(&mut self, f: i32) -> R<i32> {
        let mut u = [0u8; 5];
        let ch = self.read_byte(f)?;
        let extra = INT_BYTE_EXTRA[(ch / 4) as usize] as usize;
        if extra != 0 {
            let bit: u8 = 1u8 << (8 - extra);
            if extra >= 5 {
                self.rprintf(FERROR, b"Overflow in read_varint()\n".to_vec());
                bail!(RERR_STREAMIO);
            }
            self.read_buf(f, &mut u[..extra])?;
            u[extra] = ch & (bit.wrapping_sub(1));
        } else {
            u[0] = ch;
        }
        Ok(i32::from_le_bytes([u[0], u[1], u[2], u[3]]))
    }

    pub fn read_varlong(&mut self, f: i32, min_bytes: u8) -> R<i64> {
        let min_bytes = min_bytes as usize;
        let mut u = [0u8; 9];
        let mut b2 = [0u8; 8];
        self.read_buf(f, &mut b2[..min_bytes])?;
        u[..min_bytes - 1].copy_from_slice(&b2[1..min_bytes]);
        let extra = INT_BYTE_EXTRA[(b2[0] / 4) as usize] as usize;
        if extra != 0 {
            let bit: u8 = 1u8 << (8 - extra);
            if min_bytes + extra > 9 {
                self.rprintf(FERROR, b"Overflow in read_varlong()\n".to_vec());
                bail!(RERR_STREAMIO);
            }
            self.read_buf(f, &mut u[min_bytes - 1..min_bytes - 1 + extra])?;
            u[min_bytes + extra - 1] = b2[0] & bit.wrapping_sub(1);
        } else {
            u[min_bytes + extra - 1] = b2[0];
        }
        Ok(i64::from_le_bytes([u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7]]))
    }

    pub fn read_int_bounded(&mut self, f: i32, lo: i32, hi: i32, what: &str) -> R<i32> {
        let v = self.read_int(f)?;
        if v < lo || v > hi {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("wire value {} out of range: {} not in [{},{}] [{}]\n", what, v, lo, hi, w));
            bail!(RERR_PROTOCOL);
        }
        Ok(v)
    }

    pub fn read_varint_bounded(&mut self, f: i32, lo: i32, hi: i32, what: &str) -> R<i32> {
        let v = self.read_varint(f)?;
        if v < lo || v > hi {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("wire value {} out of range: {} not in [{},{}] [{}]\n", what, v, lo, hi, w));
            bail!(RERR_PROTOCOL);
        }
        Ok(v)
    }

    pub fn read_varint_size(&mut self, f: i32, max: usize, what: &str) -> R<usize> {
        let v = self.read_varint(f)?;
        if v < 0 || v as usize > max {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("wire size {} out of range: {} > {} [{}]\n", what, v, max, w));
            bail!(RERR_PROTOCOL);
        }
        Ok(v as usize)
    }

    pub fn read_longint(&mut self, f: i32) -> R<i64> {
        let num = self.read_int(f)?;
        if num != -1 {
            return Ok(num as i64);
        }
        let mut b = [0u8; 8];
        self.read_buf(f, &mut b)?;
        Ok((ival(&b, 0) as u32 as i64) | ((ival(&b, 4) as i64) << 32))
    }

    pub fn read_buf(&mut self, f: i32, buf: &mut [u8]) -> R<()> {
        if f != self.io.in_fd {
            if self.safe_read(f, buf)? != buf.len() {
                return Err(self.whine_about_eof(false));
            }
            if f == self.io.write_batch_monitor_in {
                let bf = self.batch_fd;
                self.safe_write(bf, buf)?;
            }
            return Ok(());
        }
        if !self.in_multiplexed() {
            self.raw_read_buf(buf)?;
            self.io.total_data_read += buf.len() as i64;
            if self.io.forward_flist_data {
                let o = self.io.out_fd;
                self.write_buf(o, buf)?;
            }
            if f == self.io.write_batch_monitor_in {
                let bf = self.batch_fd;
                self.safe_write(bf, buf)?;
            }
            return Ok(());
        }
        let mut off = 0usize;
        let len = buf.len();
        loop {
            while self.io.raw_input_ends_before == 0 {
                self.read_a_msg()?;
            }
            let mut siz = (len - off).min(self.io.raw_input_ends_before - self.io.inb.pos);
            if siz >= self.io.inb.size {
                siz = self.io.inb.size;
            }
            self.raw_read_buf(&mut buf[off..off + siz])?;
            self.io.total_data_read += siz as i64;
            if self.io.forward_flist_data {
                let o = self.io.out_fd;
                self.write_buf(o, &buf[off..off + siz])?;
            }
            if f == self.io.write_batch_monitor_in {
                let bf = self.batch_fd;
                self.safe_write(bf, &buf[off..off + siz])?;
            }
            off += siz;
            if off == len {
                break;
            }
        }
        Ok(())
    }

    pub fn read_vec(&mut self, f: i32, len: usize) -> R<Bytes> {
        let mut v = vec![0u8; len];
        self.read_buf(f, &mut v)?;
        Ok(v)
    }

    pub fn read_byte(&mut self, f: i32) -> R<u8> {
        let mut c = [0u8; 1];
        self.read_buf(f, &mut c)?;
        Ok(c[0])
    }

    /// read_vstring(): Ok(None) for an over-long string (after the message).
    pub fn read_vstring(&mut self, f: i32, bufsize: usize) -> R<Option<Bytes>> {
        let mut len = self.read_byte(f)? as usize;
        if len & 0x80 != 0 {
            len = (len & !0x80) * 0x100 + self.read_byte(f)? as usize;
        }
        if len >= bufsize {
            self.rprintf(FERROR, bfmt!("over-long vstring received ({} > {})\n", len, bufsize - 1));
            return Ok(None);
        }
        let v = if len != 0 { self.read_vec(f, len)? } else { Vec::new() };
        Ok(Some(v))
    }

    pub fn read_sum_head(&mut self, f: i32) -> R<crate::checksum::SumStruct> {
        let max_blength = if self.protocol_version < 30 { OLD_MAX_BLOCK_SIZE } else { MAX_BLOCK_SIZE };
        let mut sum = crate::checksum::SumStruct::default();
        sum.count = self.read_int(f)?;
        if sum.count < 0 {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid checksum count {} [{}]\n", sum.count, w));
            bail!(RERR_PROTOCOL);
        }
        let xl = self.xfer_sum_len;
        if xl > 0 && sum.count as usize > usize::MAX / xl {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid checksum count {} (too large) [{}]\n", sum.count, w));
            bail!(RERR_PROTOCOL);
        }
        if sum.count as usize > usize::MAX / 24 {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid checksum count {} (sum_buf overflow) [{}]\n", sum.count, w));
            bail!(RERR_PROTOCOL);
        }
        sum.blength = self.read_int(f)?;
        if sum.blength < 0 || sum.blength > max_blength {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid block length {} [{}]\n", sum.blength, w));
            bail!(RERR_PROTOCOL);
        }
        if sum.count != 0 && sum.blength == 0 {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid zero block length [{}]\n", w));
            bail!(RERR_PROTOCOL);
        }
        sum.s2length = if self.protocol_version < 27 { self.io.csum_length } else { self.read_int(f)? };
        if sum.s2length < 0 || sum.s2length as usize > xl {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid checksum length {} [{}]\n", sum.s2length, w));
            bail!(RERR_PROTOCOL);
        }
        sum.remainder = self.read_int(f)?;
        if sum.remainder < 0 || sum.remainder > sum.blength {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid remainder length {} [{}]\n", sum.remainder, w));
            bail!(RERR_PROTOCOL);
        }
        Ok(sum)
    }

    pub fn write_sum_head(&mut self, f: i32, sum: Option<&crate::checksum::SumStruct>) -> R<()> {
        let null = crate::checksum::SumStruct::default();
        let s = sum.unwrap_or(&null);
        let (c, b, s2, r) = (s.count, s.blength, s.s2length, s.remainder);
        self.write_int(f, c)?;
        self.write_int(f, b)?;
        if self.protocol_version >= 27 {
            self.write_int(f, s2)?;
        }
        self.write_int(f, r)?;
        Ok(())
    }

    fn sleep_for_bwlimit(&mut self, bytes_written: i64) {
        const ONE_SEC: i64 = 1_000_000;
        let bwlimit = self.o.bwlimit as i64;
        self.io.bw_total_written += bytes_written;
        let start = std::time::Instant::now();
        if let Some(prior) = self.io.bw_prior {
            let elapsed = start.duration_since(prior).as_micros() as i64;
            self.io.bw_total_written -= elapsed * bwlimit / (ONE_SEC / 1024);
            if self.io.bw_total_written < 0 {
                self.io.bw_total_written = 0;
            }
        }
        let sleep_usec = self.io.bw_total_written * (ONE_SEC / 1024) / bwlimit;
        if sleep_usec < ONE_SEC / 10 {
            self.io.bw_prior = Some(start);
            return;
        }
        std::thread::sleep(std::time::Duration::from_micros(sleep_usec as u64));
        let p = std::time::Instant::now();
        self.io.bw_prior = Some(p);
        let elapsed = p.duration_since(start).as_micros() as i64;
        self.io.bw_total_written = (sleep_usec - elapsed) * bwlimit / (ONE_SEC / 1024);
    }

    pub fn io_flush(&mut self, flush_type: i32) -> R<()> {
        if self.io.out.len > self.io.out_empty_len {
            if flush_type == FULL_FLUSH {
                let n = self.io.out.size - self.io.out_empty_len;
                self.perform_io(n, PIO_NEED_OUTROOM)?;
            } else if flush_type == NORMAL_FLUSH {
                let n = self.io.out.size - self.io.out.len + 1;
                self.perform_io(n, PIO_NEED_OUTROOM)?;
            }
        }
        if self.io.msg.len != 0 {
            let n = self.io.msg.size;
            self.perform_io(n, PIO_NEED_MSGROOM)?;
        }
        Ok(())
    }

    pub fn write_shortint(&mut self, f: i32, x: u16) -> R<()> {
        self.write_buf(f, &x.to_le_bytes())
    }

    pub fn write_int(&mut self, f: i32, x: i32) -> R<()> {
        self.write_buf(f, &x.to_le_bytes())
    }

    pub fn write_varint(&mut self, f: i32, x: i32) -> R<()> {
        let mut b = [0u8; 5];
        b[1..5].copy_from_slice(&x.to_le_bytes());
        let mut cnt = 4usize;
        while cnt > 1 && b[cnt] == 0 {
            cnt -= 1;
        }
        let bit: u8 = 1u8 << (7 - cnt + 1);
        if b[cnt] >= bit {
            cnt += 1;
            b[0] = !(bit.wrapping_sub(1));
        } else if cnt > 1 {
            b[0] = b[cnt] | !(bit.wrapping_mul(2).wrapping_sub(1));
        } else {
            b[0] = b[1];
        }
        self.write_buf(f, &b[..cnt])
    }

    pub fn write_varlong(&mut self, f: i32, x: i64, min_bytes: u8) -> R<()> {
        let min_bytes = min_bytes as usize;
        let mut b = [0u8; 9];
        b[1..9].copy_from_slice(&x.to_le_bytes());
        let mut cnt = 8usize;
        while cnt > min_bytes && b[cnt] == 0 {
            cnt -= 1;
        }
        let bit: u8 = 1u8 << (7 - cnt + min_bytes);
        if b[cnt] >= bit {
            cnt += 1;
            b[0] = !(bit.wrapping_sub(1));
        } else if cnt > min_bytes {
            b[0] = b[cnt] | !(bit.wrapping_mul(2).wrapping_sub(1));
        } else {
            b[0] = b[cnt];
        }
        self.write_buf(f, &b[..cnt])
    }

    pub fn write_longint(&mut self, f: i32, x: i64) -> R<()> {
        let mut b = [0u8; 12];
        b[4..8].copy_from_slice(&(x as u32).to_le_bytes());
        if x <= 0x7FFFFFFF && x >= 0 {
            return self.write_buf(f, &b[4..8]);
        }
        b[0..4].copy_from_slice(&[0xFF; 4]);
        b[8..12].copy_from_slice(&((x >> 32) as u32).to_le_bytes());
        self.write_buf(f, &b)
    }

    pub fn write_bigbuf(&mut self, f: i32, mut buf: &[u8]) -> R<()> {
        let half_max = (self.io.out.size - self.io.out_empty_len) / 2;
        while buf.len() > half_max + 1024 {
            self.write_buf(f, &buf[..half_max])?;
            buf = &buf[half_max..];
        }
        self.write_buf(f, buf)
    }

    pub fn write_buf(&mut self, f: i32, buf: &[u8]) -> R<()> {
        let len = buf.len();
        if f != self.io.out_fd {
            self.safe_write(f, buf)?;
        } else {
            if self.io.out.len + len > self.io.out.size {
                self.perform_io(len, PIO_NEED_OUTROOM)?;
            }
            let mut pos = self.io.out.pos + self.io.out.len;
            if pos >= self.io.out.size {
                pos -= self.io.out.size;
            }
            let (opos, osize) = (self.io.out.pos, self.io.out.size);
            if pos >= opos && osize - pos < len {
                let siz = osize - pos;
                self.io.out.buf[pos..pos + siz].copy_from_slice(&buf[..siz]);
                self.io.out.buf[..len - siz].copy_from_slice(&buf[siz..]);
            } else {
                self.io.out.buf[pos..pos + len].copy_from_slice(buf);
            }
            self.io.out.len += len;
            self.io.total_data_written += len as i64;
        }
        if f == self.io.write_batch_monitor_out {
            let bf = self.batch_fd;
            self.safe_write(bf, buf)?;
        }
        Ok(())
    }

    pub fn write_sbuf(&mut self, f: i32, buf: &[u8]) -> R<()> {
        self.write_buf(f, buf)
    }

    pub fn write_byte(&mut self, f: i32, c: u8) -> R<()> {
        self.write_buf(f, &[c])
    }

    pub fn write_vstring(&mut self, f: i32, s: &[u8]) -> R<()> {
        let len = s.len();
        let mut lenbuf = [0u8; 3];
        let mut lb = 0usize;
        if len > 0x7F {
            if len > 0x7FFF {
                self.rprintf(FERROR, bfmt!("attempting to send over-long vstring ({} > {})\n", len, 0x7FFF));
                bail!(RERR_PROTOCOL);
            }
            lenbuf[lb] = (len / 0x100 + 0x80) as u8;
            lb += 1;
        }
        lenbuf[lb] = len as u8;
        self.write_buf(f, &lenbuf[..lb + 1])?;
        if len != 0 {
            self.write_buf(f, s)?;
        }
        Ok(())
    }

    pub fn write_ndx(&mut self, f: i32, mut ndx: i32) -> R<()> {
        if self.protocol_version < 30 || self.o.read_batch != 0 {
            return self.write_int(f, ndx);
        }
        let mut b = [0u8; 6];
        let mut cnt = 0usize;
        let diff;
        if ndx >= 0 {
            diff = ndx.wrapping_sub(self.io.wndx_prev_positive);
            self.io.wndx_prev_positive = ndx;
        } else if ndx == NDX_DONE {
            return self.write_buf(f, &[0]);
        } else {
            b[cnt] = 0xFF;
            cnt += 1;
            ndx = -ndx;
            diff = ndx.wrapping_sub(self.io.wndx_prev_negative);
            self.io.wndx_prev_negative = ndx;
        }
        if diff < 0xFE && diff > 0 {
            b[cnt] = diff as u8;
            cnt += 1;
        } else if diff < 0 || diff > 0x7FFF {
            b[cnt] = 0xFE;
            b[cnt + 1] = ((ndx >> 24) | 0x80) as u8;
            b[cnt + 2] = ndx as u8;
            b[cnt + 3] = (ndx >> 8) as u8;
            b[cnt + 4] = (ndx >> 16) as u8;
            cnt += 5;
        } else {
            b[cnt] = 0xFE;
            b[cnt + 1] = (diff >> 8) as u8;
            b[cnt + 2] = diff as u8;
            cnt += 3;
        }
        self.write_buf(f, &b[..cnt])
    }

    pub fn read_ndx(&mut self, f: i32) -> R<i32> {
        if self.protocol_version < 30 {
            return self.read_int(f);
        }
        let mut b = [0u8; 4];
        self.read_buf(f, &mut b[..1])?;
        let neg;
        if b[0] == 0xFF {
            self.read_buf(f, &mut b[..1])?;
            neg = true;
        } else if b[0] == 0 {
            return Ok(NDX_DONE);
        } else {
            neg = false;
        }
        let prev = if neg { self.io.rndx_prev_negative } else { self.io.rndx_prev_positive };
        let unum: u32;
        if b[0] == 0xFE {
            self.read_buf(f, &mut b[..2])?;
            if b[0] & 0x80 != 0 {
                b[3] = b[0] & !0x80;
                b[0] = b[1];
                let mut t = [0u8; 2];
                self.read_buf(f, &mut t)?;
                b[1] = t[0];
                b[2] = t[1];
                unum = u32::from_le_bytes(b);
            } else {
                unum = ((b[0] as u32) << 8).wrapping_add(b[1] as u32).wrapping_add(prev as u32);
            }
        } else {
            unum = (b[0] as u32).wrapping_add(prev as u32);
        }
        if unum > i32::MAX as u32 {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid file index: {} [{}]\n", unum, w));
            bail!(RERR_PROTOCOL);
        }
        let num = unum as i32;
        if neg {
            self.io.rndx_prev_negative = num;
            Ok(-num)
        } else {
            self.io.rndx_prev_positive = num;
            Ok(num)
        }
    }

    /// read_line_old(): Ok(None) on I/O error or truncation.
    pub fn read_line_old(&mut self, fd: i32, bufsiz: usize, eof_ok: bool) -> R<Option<Bytes>> {
        let mut out = Vec::new();
        let mut room = bufsiz - 1;
        while room > 0 {
            let mut c = [0u8; 1];
            if self.safe_read(fd, &mut c)? == 0 {
                if eof_ok {
                    break;
                }
                return Ok(None);
            }
            if c[0] == 0 {
                return Ok(None);
            }
            if c[0] == b'\n' {
                break;
            }
            if c[0] != b'\r' {
                out.push(c[0]);
                room -= 1;
            }
        }
        if room > 0 { Ok(Some(out)) } else { Ok(None) }
    }

    pub fn io_printf(&mut self, fd: i32, s: &[u8]) -> R<()> {
        if s.len() >= BIGPATHBUFLEN {
            self.rprintf(FERROR, b"io_printf() was too long for the buffer.\n".to_vec());
            bail!(RERR_PROTOCOL);
        }
        self.write_sbuf(fd, s)
    }

    pub fn io_start_multiplex_out(&mut self, fd: i32) -> R<()> {
        self.io_flush(FULL_FLUSH)?;
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_start_multiplex_out({})\n", w, fd));
        }
        if !self.io.msg.is_alloc() {
            self.io.msg.alloc(round_up_1024(IO_BUFFER_SIZE));
        }
        self.io.out_empty_len = 4;
        self.io_start_buffering_out(fd);
        self.io.got_kill_signal = 0;
        self.io.raw_data_header_pos = self.io.out.pos + self.io.out.len;
        self.io.out.len += 4;
        Ok(())
    }

    pub fn io_start_multiplex_in(&mut self, fd: i32) {
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_start_multiplex_in({})\n", w, fd));
        }
        self.io.in_multiplexed = 1;
        self.io_start_buffering_in(fd);
    }

    pub fn io_end_multiplex_in(&mut self, mode: i32) -> i32 {
        let ret = if self.io.in_multiplexed != 0 { self.io.in_fd } else { -1 };
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_end_multiplex_in(mode={})\n", w, mode));
        }
        self.io.in_multiplexed = 0;
        if mode == MPLX_SWITCHING {
            self.io.raw_input_ends_before = 0;
        }
        if mode != MPLX_TO_BUFFERED {
            self.io_end_buffering_in(mode != 0);
        }
        ret
    }

    pub fn io_end_multiplex_out(&mut self, mode: i32) -> R<i32> {
        let ret = if self.io.out_empty_len != 0 { self.io.out_fd } else { -1 };
        if self.o.msgs2stderr == 1 && self.debug_gte(DEBUG_IO, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] io_end_multiplex_out(mode={})\n", w, mode));
        }
        if mode != MPLX_TO_BUFFERED {
            self.io_end_buffering_out(mode != 0)?;
        } else {
            self.io_flush(FULL_FLUSH)?;
        }
        self.io.out.len = 0;
        self.io.out_empty_len = 0;
        if self.io.got_kill_signal > 0 {
            return Err(self.handle_kill_signal(false));
        }
        self.io.got_kill_signal = -1;
        Ok(ret)
    }

    pub fn start_write_batch(&mut self, fd: i32) -> R<()> {
        let bf = self.batch_fd;
        let pv = self.protocol_version;
        self.write_int(bf, pv)?;
        if pv >= 30 {
            let cf = self.compat_flags;
            self.write_varint(bf, cf)?;
        }
        let cs = self.o.checksum_seed;
        self.write_int(bf, cs)?;
        if self.o.am_sender != 0 {
            self.io.write_batch_monitor_out = fd;
        } else {
            self.io.write_batch_monitor_in = fd;
        }
        Ok(())
    }

    pub fn stop_write_batch(&mut self) {
        self.io.write_batch_monitor_out = -1;
        self.io.write_batch_monitor_in = -1;
    }

    // --- io.h's protocol-dependent helpers ---
    pub fn read_varint30(&mut self, f: i32) -> R<i32> {
        if self.protocol_version < 30 { self.read_int(f) } else { self.read_varint(f) }
    }
    pub fn read_varlong30(&mut self, f: i32, min_bytes: u8) -> R<i64> {
        if self.protocol_version < 30 { self.read_longint(f) } else { self.read_varlong(f, min_bytes) }
    }
    pub fn write_varint30(&mut self, f: i32, x: i32) -> R<()> {
        if self.protocol_version < 30 { self.write_int(f, x) } else { self.write_varint(f, x) }
    }
    pub fn write_varlong30(&mut self, f: i32, x: i64, min_bytes: u8) -> R<()> {
        if self.protocol_version < 30 { self.write_longint(f, x) } else { self.write_varlong(f, x, min_bytes) }
    }

    pub fn in_fd(&self) -> i32 {
        self.io.in_fd
    }
    pub fn out_fd(&self) -> i32 {
        self.io.out_fd
    }
}

fn unbackslash_arg(s: &mut Vec<u8>) {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            i += 1;
        }
        out.push(s[i]);
        i += 1;
    }
    *s = out;
}

pub use crate::options::{DEBUG_EXIT, DEBUG_FLIST, DEBUG_IO, INFO_MISC};
