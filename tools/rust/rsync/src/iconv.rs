//! --iconv (rsync.c's setup_iconv() and iconvbufs()) over the C library's iconv.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

#[allow(non_camel_case_types)]
type iconv_t = *mut libc::c_void;

extern "C" {
    fn iconv_open(tocode: *const libc::c_char, fromcode: *const libc::c_char) -> iconv_t;
    fn iconv(cd: iconv_t, inbuf: *mut *mut libc::c_char, inbytesleft: *mut usize, outbuf: *mut *mut libc::c_char, outbytesleft: *mut usize) -> usize;
    fn iconv_close(cd: iconv_t) -> libc::c_int;
    fn nl_langinfo(item: libc::nl_item) -> *const libc::c_char;
}

pub const UTF8_CHARSET: &[u8] = b"UTF-8";

pub const ICB_EXPAND_OUT: i32 = 1 << 0;
pub const ICB_INCLUDE_BAD: i32 = 1 << 1;
pub const ICB_INCLUDE_INCOMPLETE: i32 = 1 << 2;
pub const ICB_CIRCULAR_OUT: i32 = 1 << 3;
pub const ICB_INIT: i32 = 1 << 4;

/// One conversion descriptor; a cloned state (a forked pseudo-process) opens its own.
pub struct Ic {
    cd: iconv_t,
    to: Bytes,
    from: Bytes,
}

unsafe impl Send for Ic {}

impl Ic {
    pub fn open(to: &[u8], from: &[u8]) -> Option<Ic> {
        let t = cstr(to);
        let f = cstr(from);
        let cd = unsafe { iconv_open(t.as_ptr(), f.as_ptr()) };
        if cd as isize == -1 {
            return None;
        }
        Some(Ic { cd, to: to.to_vec(), from: from.to_vec() })
    }

    /// iconvbufs() for a whole input: (output, input bytes consumed, errno or 0).
    pub fn conv(&self, input: &[u8], flags: i32) -> (Bytes, usize, i32) {
        if flags & ICB_INIT != 0 {
            unsafe { iconv(self.cd, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        }
        let mut out: Bytes = Vec::with_capacity(input.len() * 2 + 16);
        let mut ipos = 0usize;
        let mut err = 0;
        let mut tmp = vec![0u8; (input.len() * 2).max(64)];
        'outer: while ipos < input.len() {
            loop {
                let mut ib = unsafe { input.as_ptr().add(ipos) } as *mut libc::c_char;
                let mut icnt = input.len() - ipos;
                let mut ob = tmp.as_mut_ptr() as *mut libc::c_char;
                let mut ocnt = tmp.len();
                let r = unsafe { iconv(self.cd, &mut ib, &mut icnt, &mut ob, &mut ocnt) };
                let produced = tmp.len() - ocnt;
                out.extend_from_slice(&tmp[..produced]);
                ipos = input.len() - icnt;
                if r != usize::MAX {
                    break;
                }
                let e = errno();
                match e {
                    libc::EINTR => continue,
                    libc::E2BIG => continue,
                    libc::EINVAL => {
                        if flags & ICB_INCLUDE_INCOMPLETE == 0 {
                            err = e;
                            break 'outer;
                        }
                    }
                    libc::EILSEQ => {
                        if flags & ICB_INCLUDE_BAD == 0 {
                            err = e;
                            break 'outer;
                        }
                    }
                    _ => {
                        err = e;
                        break 'outer;
                    }
                }
                out.push(input[ipos]);
                ipos += 1;
                if ipos >= input.len() {
                    break;
                }
            }
        }
        set_errno(err);
        (out, ipos, err)
    }
}

impl Clone for Ic {
    fn clone(&self) -> Self {
        Ic::open(&self.to, &self.from).expect("iconv_open")
    }
}

impl Drop for Ic {
    fn drop(&mut self) {
        unsafe { iconv_close(self.cd) };
    }
}

#[derive(Clone, Default)]
pub struct IconvState {
    pub send: Option<Ic>,
    pub recv: Option<Ic>,
    pub chck: Option<Ic>,
    pub local_utf8: bool,
}

impl IconvState {
    pub fn send_active(&self) -> bool {
        self.send.is_some()
    }
    pub fn recv_active(&self) -> bool {
        self.recv.is_some()
    }
    pub fn chck_active(&self) -> bool {
        self.chck.is_some()
    }
    pub fn local_is_utf8(&self) -> bool {
        self.local_utf8
    }
}

pub fn default_charset() -> Bytes {
    let p = unsafe { nl_langinfo(libc::CODESET) };
    if p.is_null() {
        return Vec::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes().to_vec()
}

fn flag_bits(init: bool, bad: bool, incomplete: bool) -> i32 {
    (if init { ICB_INIT } else { 0 }) | (if bad { ICB_INCLUDE_BAD } else { 0 }) | (if incomplete { ICB_INCLUDE_INCOMPLETE } else { 0 })
}

impl Rs {
    pub fn setup_iconv(&mut self) -> R<()> {
        let defset = default_charset();
        self.iconv.local_utf8 = {
            let d = String::from_utf8_lossy(&defset).to_ascii_lowercase();
            d == "utf-8" || d == "utf8"
        };
        if self.o.am_server == 0 && self.o.allow_8bit_chars == 0 {
            self.iconv.chck = Ic::open(&defset, &defset);
            if self.debug_gte(DEBUG_ICONV, 2) {
                if self.iconv.chck.is_none() {
                    let e = errno();
                    self.rprintf(
                        FINFO,
                        bfmt!("msg checking via isprint() (iconv_open(\"{}\", \"{}\") errno: {})\n", Bs(&defset), Bs(&defset), e),
                    );
                } else {
                    self.rprintf(FINFO, bfmt!("msg checking charset: {}\n", Bs(&defset)));
                }
            }
        } else {
            self.iconv.chck = None;
        }
        let mut opt = match self.o.iconv_opt.clone() {
            Some(o) => o,
            None => return Ok(()),
        };
        if let Some(c) = opt.iter().position(|&b| b == b',') {
            if self.o.am_server != 0 {
                opt = opt[c + 1..].to_vec();
            } else {
                opt.truncate(c);
            }
            self.o.iconv_opt = Some(opt.clone());
        }
        let charset = if opt.is_empty() || opt == b"." { defset.clone() } else { opt.clone() };
        match Ic::open(UTF8_CHARSET, &charset) {
            Some(i) => self.iconv.send = Some(i),
            None => {
                self.rprintf(FERROR, bfmt!("iconv_open(\"{}\", \"{}\") failed\n", Bs(UTF8_CHARSET), Bs(&charset)));
                bail!(RERR_UNSUPPORTED);
            }
        }
        match Ic::open(&charset, UTF8_CHARSET) {
            Some(i) => self.iconv.recv = Some(i),
            None => {
                self.rprintf(FERROR, bfmt!("iconv_open(\"{}\", \"{}\") failed\n", Bs(&charset), Bs(UTF8_CHARSET)));
                bail!(RERR_UNSUPPORTED);
            }
        }
        if self.debug_gte(DEBUG_ICONV, 1) {
            let w = self.who_am_i();
            let cs = if charset.is_empty() { b"[LOCALE]".to_vec() } else { charset };
            self.rprintf(FINFO, bfmt!("[{}] charset: {}\n", w, Bs(&cs)));
        }
        Ok(())
    }

    /// Local -> UTF-8 with the given iconvbufs() flags; unconverted data is kept.
    pub fn iconv_send_bytes(&self, buf: &[u8], init: bool, bad: bool, incomplete: bool) -> Bytes {
        match &self.iconv.send {
            Some(ic) => ic.conv(buf, flag_bits(init, bad, incomplete)).0,
            None => buf.to_vec(),
        }
    }

    /// A trailing partial name of --files-from data: (converted, bytes kept for later).
    pub fn iconv_send_partial(&self, buf: &[u8], init: bool) -> (Bytes, Bytes) {
        match &self.iconv.send {
            Some(ic) => {
                let (o, used, _) = ic.conv(buf, flag_bits(init, true, false));
                (o, buf[used..].to_vec())
            }
            None => (buf.to_vec(), Vec::new()),
        }
    }

    pub fn iconv_recv_bytes(&self, buf: &[u8]) -> Bytes {
        match &self.iconv.recv {
            Some(ic) => ic.conv(buf, ICB_INIT | ICB_INCLUDE_BAD | ICB_INCLUDE_INCOMPLETE).0,
            None => buf.to_vec(),
        }
    }

    pub fn iconv_recv_to_local(&self, buf: &[u8]) -> Bytes {
        self.iconv_recv_bytes(buf)
    }

    /// A strict name conversion: None (errno set) when it can't be converted whole.
    pub fn iconv_recv_name(&self, name: &[u8]) -> Option<Bytes> {
        match &self.iconv.recv {
            Some(ic) => {
                let (o, used, e) = ic.conv(name, ICB_INIT);
                if e != 0 || used != name.len() {
                    set_errno(if e != 0 { e } else { libc::EINVAL });
                    return None;
                }
                Some(o)
            }
            None => Some(name.to_vec()),
        }
    }

    pub fn iconv_send_name(&self, name: &[u8]) -> Option<Bytes> {
        match &self.iconv.send {
            Some(ic) => {
                let (o, used, e) = ic.conv(name, ICB_INIT);
                if e != 0 || used != name.len() {
                    set_errno(if e != 0 { e } else { libc::EINVAL });
                    return None;
                }
                Some(o)
            }
            None => Some(name.to_vec()),
        }
    }
}
