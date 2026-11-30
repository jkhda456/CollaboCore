//! xattrs.c: extended attributes (-X), and --fake-super's "user.rsync.%stat".
//!
//! The xattr lists are kept as in rsync: each distinct list is stored once
//! (`XaState.lists`, sent by index) and long values travel as a checksum unless the
//! receiver asks for them.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::StatX;
use crate::syscall::Stat;
use crate::{bail, bfmt};
use std::collections::HashMap;

const MAX_XATTR_DIGEST_LEN: usize = 16;
const MAX_FULL_DATUM: usize = 32;
const MAX_XATTR_LIST_BYTES: usize = 512 * 1024 * 1024;
const MAX_XATTR_VALUE_BYTES: usize = 128 * 1024 * 1024;

const XSTATE_ABBREV: u8 = 1;
const XSTATE_DONE: u8 = 2;
const XSTATE_TODO: u8 = 3;

const USER_PREFIX: &[u8] = b"user.";
const SYSTEM_PREFIX: &[u8] = b"system.";
const RSYNC_PREFIX: &[u8] = b"user.rsync.";
const RPRE_LEN: usize = 11;
const XSTAT_SUFFIX: &[u8] = b"stat";
const XACC_ACL_SUFFIX: &[u8] = b"aacl";
const XDEF_ACL_SUFFIX: &[u8] = b"dacl";
pub const XSTAT_ATTR: &[u8] = b"user.rsync.%stat";

/// One xattr (rsync_xa).  `name` has no trailing NUL (C's name_len counts one).
#[derive(Clone, Debug)]
pub struct RsyncXa {
    pub name: Bytes,
    /// The value, or (abbreviated) a state byte and the value's checksum.
    pub datum: Bytes,
    pub datum_len: usize,
    /// XATTR_ABBREV(): `datum` holds the checksum form.
    pub abbrev: bool,
    pub num: i32,
}

impl RsyncXa {
    fn name_len(&self) -> usize {
        self.name.len() + 1
    }
}

pub type XattrList = Vec<RsyncXa>;

#[derive(Clone, Debug)]
struct XaList {
    ndx: i32,
    key: u64,
    items: XattrList,
}

#[derive(Clone, Default)]
pub struct XaState {
    lists: Vec<XaList>,
    /// rsync_xal_h: hash of a list's content -> the lists with that hash, in store order.
    by_key: HashMap<u64, Vec<i32>>,
    prior_xattr_count: Option<usize>,
}

fn has_prefix(s: &[u8], p: &[u8]) -> bool {
    s.starts_with(p)
}

fn fnv(h: &mut u64, b: &[u8]) {
    for &c in b {
        *h ^= c as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

fn xattr_lookup_hash(l: &XattrList, sum_len: usize) -> u64 {
    let mut key: u64 = 0xcbf29ce484222325;
    fnv(&mut key, &(l.len() as u64).to_le_bytes());
    for x in l {
        fnv(&mut key, &x.name);
        if x.datum_len > MAX_FULL_DATUM {
            fnv(&mut key, &x.datum[..sum_len.min(x.datum.len())]);
        } else {
            fnv(&mut key, &x.datum[..x.datum_len.min(x.datum.len())]);
        }
    }
    key
}

fn datum_tail(x: &RsyncXa, sum_len: usize) -> &[u8] {
    let e = (1 + sum_len).min(x.datum.len());
    &x.datum[1.min(e)..e]
}

fn lists_equal(a: &XattrList, b: &XattrList, sum_len: usize) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (x, y) in a.iter().zip(b.iter()) {
        if x.name_len() != y.name_len() || x.datum_len != y.datum_len || x.name != y.name {
            return false;
        }
        if x.datum_len > MAX_FULL_DATUM {
            if datum_tail(x, sum_len) != datum_tail(y, sum_len) {
                return false;
            }
        } else if x.datum[..x.datum_len] != y.datum[..y.datum_len] {
            return false;
        }
    }
    true
}

// ---- lib/sysxattrs.c (Linux), relative paths resolved against our working directory ----

impl Rs {
    fn xa_path(&self, path: &[u8]) -> std::ffi::CString {
        if path.first() != Some(&b'/') && self.fs.cwd_fd >= 0 {
            let mut p = format!("/proc/self/fd/{}/", self.fs.cwd_fd).into_bytes();
            p.extend_from_slice(path);
            return cstr(&p);
        }
        cstr(path)
    }

    pub fn sys_llistxattr(&self, path: &[u8], buf: &mut [u8]) -> isize {
        let p = self.xa_path(path);
        unsafe { libc::llistxattr(p.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) }
    }
    pub fn sys_flistxattr(&self, fd: i32, buf: &mut [u8]) -> isize {
        unsafe { libc::flistxattr(fd, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) }
    }
    pub fn sys_lgetxattr(&self, path: &[u8], name: &[u8], buf: &mut [u8]) -> isize {
        let p = self.xa_path(path);
        let n = cstr(name);
        let bp = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr() as *mut libc::c_void };
        unsafe { libc::lgetxattr(p.as_ptr(), n.as_ptr(), bp, buf.len()) }
    }
    pub fn sys_fgetxattr(&self, fd: i32, name: &[u8], buf: &mut [u8]) -> isize {
        let n = cstr(name);
        let bp = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr() as *mut libc::c_void };
        unsafe { libc::fgetxattr(fd, n.as_ptr(), bp, buf.len()) }
    }
    pub fn sys_lsetxattr(&self, path: &[u8], name: &[u8], val: &[u8]) -> i32 {
        let p = self.xa_path(path);
        let n = cstr(name);
        unsafe { libc::lsetxattr(p.as_ptr(), n.as_ptr(), val.as_ptr() as *const libc::c_void, val.len(), 0) }
    }
    pub fn sys_fsetxattr(&self, fd: i32, name: &[u8], val: &[u8]) -> i32 {
        let n = cstr(name);
        unsafe { libc::fsetxattr(fd, n.as_ptr(), val.as_ptr() as *const libc::c_void, val.len(), 0) }
    }
    pub fn sys_lremovexattr(&self, path: &[u8], name: &[u8]) -> i32 {
        let p = self.xa_path(path);
        let n = cstr(name);
        unsafe { libc::lremovexattr(p.as_ptr(), n.as_ptr()) }
    }
    pub fn sys_fremovexattr(&self, fd: i32, name: &[u8]) -> i32 {
        let n = cstr(name);
        unsafe { libc::fremovexattr(fd, n.as_ptr()) }
    }

    fn xa_listxattr(&self, fname: &[u8], fd: i32, buf: &mut [u8]) -> isize {
        if fd >= 0 {
            self.sys_flistxattr(fd, buf)
        } else {
            self.sys_llistxattr(fname, buf)
        }
    }

    fn xa_getxattr(&self, fname: &[u8], fd: i32, name: &[u8], buf: &mut [u8]) -> isize {
        if fd >= 0 {
            self.sys_fgetxattr(fd, name, buf)
        } else {
            self.sys_lgetxattr(fname, name, buf)
        }
    }

    /// get_xattr_names(): the names (without their NULs), or None after an error.
    fn get_xattr_names(&mut self, fname: &[u8], fd: i32) -> Option<Vec<Bytes>> {
        let mut buf = vec![0u8; 1024];
        let len;
        loop {
            let l = self.xa_listxattr(fname, fd, &mut buf);
            if l >= 0 {
                if l as usize <= buf.len() {
                    len = l as usize;
                    break;
                }
            } else {
                let e = errno();
                if e == libc::ENOTSUP {
                    return Some(Vec::new());
                }
                if e != libc::ERANGE {
                    let ff = self.full_fname(fname);
                    let a = self.big_num(buf.len() as i64);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("get_xattr_names: llistxattr({},{}) failed", Bs(&ff), a));
                    return None;
                }
            }
            let l = self.xa_listxattr(fname, fd, &mut []);
            if l < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("get_xattr_names: llistxattr({},{}) failed", Bs(&ff), 0));
                return None;
            }
            buf = vec![0u8; l as usize + 1024];
        }
        Some(buf[..len].split(|&c| c == 0).filter(|n| !n.is_empty()).map(|n| n.to_vec()).collect())
    }

    /// get_xattr_data(): the value, or None (after a message unless missing is OK).
    fn get_xattr_data(&mut self, fname: &[u8], fd: i32, name: &[u8], no_missing_error: bool) -> Option<Bytes> {
        let dl = self.xa_getxattr(fname, fd, name, &mut []);
        if dl < 0 {
            let e = errno();
            if e == libc::ENOTSUP || no_missing_error {
                return None;
            }
            let ff = self.full_fname(fname);
            self.rsyserr(FERROR_XFER, e, &bfmt!("get_xattr_data: lgetxattr({},\"{}\",0) failed", Bs(&ff), Bs(name)));
            return None;
        }
        let dl = dl as usize;
        let mut v = vec![0u8; dl];
        if dl != 0 {
            let l = self.xa_getxattr(fname, fd, name, &mut v);
            if l as usize != dl || l < 0 {
                let ff = self.full_fname(fname);
                if l < 0 {
                    let e = errno();
                    self.rsyserr(FERROR_XFER, e, &bfmt!("get_xattr_data: lgetxattr({},\"{}\",{}) failed", Bs(&ff), Bs(name), dl));
                } else {
                    self.rprintf(FERROR_XFER, bfmt!("get_xattr_data: lgetxattr({},\"{}\",{}) returned {}\n", Bs(&ff), Bs(name), dl, l));
                }
                return None;
            }
        }
        Some(v)
    }

    fn xattr_sum(&mut self, data: &[u8]) -> Bytes {
        let num = self.cs.xattr_sum_num;
        let seed = self.o.checksum_seed;
        let _ = self.sum_init(Some(num), seed);
        self.sum_update(data);
        let mut s = self.sum_end();
        s.resize(MAX_XATTR_DIGEST_LEN, 0);
        s
    }

    fn rsync_xal_get(&mut self, fname: &[u8], fd: i32, out: &mut XattrList) -> i32 {
        let names = match self.get_xattr_names(fname, fd) {
            Some(n) => n,
            None => return -1,
        };
        let user_only = if self.o.am_sender != 0 { false } else { self.o.am_root == 0 };
        for name in names {
            let name_len = name.len() + 1;
            if self.ex.saw_xattr_filter {
                if self.name_is_excluded(&name, NAME_IS_XATTR, ALL_FILTERS) {
                    continue;
                }
            } else if if user_only { !has_prefix(&name, USER_PREFIX) } else { has_prefix(&name, SYSTEM_PREFIX) } {
                continue;
            }
            if name_len > RPRE_LEN && name.get(RPRE_LEN) == Some(&b'%') && has_prefix(&name, RSYNC_PREFIX) {
                let suf = &name[RPRE_LEN + 1..];
                if (self.o.am_sender != 0 && self.o.preserve_xattrs < 2)
                    || (self.o.am_root < 0 && (suf == XSTAT_SUFFIX || suf == XACC_ACL_SUFFIX || suf == XDEF_ACL_SUFFIX))
                {
                    continue;
                }
            }
            let data = match self.get_xattr_data(fname, fd, &name, false) {
                Some(d) => d,
                None => return -1,
            };
            let datum_len = data.len();
            let (datum, abbrev) = if datum_len > MAX_FULL_DATUM {
                let mut d = vec![XSTATE_ABBREV];
                d.extend_from_slice(&self.xattr_sum(&data));
                (d, true)
            } else {
                (data, false)
            };
            out.push(RsyncXa { name, datum, datum_len, abbrev, num: 0 });
        }
        if out.len() > 1 {
            out.sort_by(|a, b| a.name.cmp(&b.name));
        }
        for (i, x) in out.iter_mut().enumerate() {
            x.num = i as i32 + 1;
        }
        0
    }

    /// get_xattr(): read fname's xattrs into sx.xattr (fd >= 0: through that held fd).
    pub fn get_xattr(&mut self, fname: &[u8], fd: i32, sx: &mut StatX) -> i32 {
        sx.xattr = Some(Vec::new());
        let m = sx.st.st_mode as u32;
        if s_isreg(m) || s_isdir(m) {
        } else if s_islnk(m) {
            if self.o.preserve_links == 0 {
                return 0;
            }
        } else if is_special(m) {
            if self.o.preserve_specials == 0 {
                return 0;
            }
        } else if is_device(m) {
            if self.o.preserve_devices == 0 {
                return 0;
            }
        } else if m == 0 {
            // IS_MISSING_FILE()
            return 0;
        }
        let mut l = Vec::new();
        if self.rsync_xal_get(fname, fd, &mut l) < 0 {
            sx.xattr = None;
            return -1;
        }
        sx.xattr = Some(l);
        0
    }

    /// copy_xattrs(): copy every (applicable) xattr of source onto dest.
    pub fn copy_xattrs(&mut self, source: &[u8], source_fd: i32, dest: &[u8], dest_fd: i32) -> i32 {
        let names = match self.get_xattr_names(source, source_fd) {
            Some(n) => n,
            None => return -1,
        };
        let user_only = if self.o.am_sender != 0 { false } else { self.o.am_root <= 0 };
        for name in names {
            if self.ex.saw_xattr_filter {
                if self.name_is_excluded(&name, NAME_IS_XATTR, ALL_FILTERS) {
                    continue;
                }
            } else if if user_only { !has_prefix(&name, USER_PREFIX) } else { has_prefix(&name, SYSTEM_PREFIX) } {
                continue;
            }
            let data = match self.get_xattr_data(source, source_fd, &name, false) {
                Some(d) => d,
                None => return -1,
            };
            let r = if dest_fd >= 0 { self.sys_fsetxattr(dest_fd, &name, &data) } else { self.sys_lsetxattr(dest, &name, &data) };
            if r < 0 {
                let e = errno();
                let ff = self.full_fname(dest);
                self.rsyserr(FERROR_XFER, e, &bfmt!("copy_xattrs: {}setxattr({},\"{}\") failed", if dest_fd >= 0 { "f" } else { "l" }, Bs(&ff), Bs(&name)));
                set_errno(if e != 0 { e } else { libc::EINVAL });
                return -1;
            }
        }
        0
    }

    fn find_matching_xattr(&self, l: &XattrList) -> i32 {
        let sl = self.cs.xattr_sum_len;
        let key = xattr_lookup_hash(l, sl);
        if let Some(refs) = self.xa.by_key.get(&key) {
            for &n in refs {
                if lists_equal(&self.xa.lists[n as usize].items, l, sl) {
                    return n;
                }
            }
        }
        -1
    }

    fn rsync_xal_store(&mut self, l: XattrList) -> i32 {
        let ndx = self.xa.lists.len() as i32;
        let key = xattr_lookup_hash(&l, self.cs.xattr_sum_len);
        self.xa.lists.push(XaList { ndx, key, items: l });
        self.xa.by_key.entry(key).or_default().push(ndx);
        ndx
    }

    /// send_xattr(): send this entry's list (or the index of an identical one sent before).
    pub fn send_xattr(&mut self, f: i32, sx: &mut StatX) -> R<i32> {
        let list = sx.xattr.take().unwrap_or_default();
        let mut ndx = self.find_matching_xattr(&list);
        self.write_varint(f, ndx + 1)?;
        if ndx < 0 {
            self.write_varint(f, list.len() as i32)?;
            let sl = self.cs.xattr_sum_len;
            for x in &list {
                let mut name: &[u8] = &x.name;
                if x.name_len() > RPRE_LEN && self.o.am_root < 0 && x.name.get(RPRE_LEN) != Some(&b'%') && has_prefix(&x.name, RSYNC_PREFIX) {
                    name = &x.name[RPRE_LEN..];
                }
                self.write_varint(f, (name.len() + 1) as i32)?;
                self.write_varint(f, x.datum_len as i32)?;
                self.write_buf(f, name)?;
                self.write_buf(f, b"\0")?;
                if x.datum_len > MAX_FULL_DATUM {
                    self.write_buf(f, &x.datum[1..1 + sl])?;
                } else {
                    self.write_bigbuf(f, &x.datum[..x.datum_len])?;
                }
            }
            ndx = self.rsync_xal_store(list);
        }
        Ok(ndx)
    }

    /// xattr_diff(): whether the file's xattrs need changing (find_all also marks the
    /// abbreviated values the generator must request).
    pub fn xattr_diff(&mut self, fid: Fid, sx: Option<&StatX>, find_all: bool) -> bool {
        let empty: XattrList = Vec::new();
        let rec: &XattrList = match sx.and_then(|s| s.xattr.as_ref()) {
            Some(x) => x,
            None => &empty,
        };
        let xn = self.file(fid).xattr_ndx;
        let sl = self.cs.xattr_sum_len;
        let snd: &mut XattrList = if xn >= 0 {
            &mut self.xa.lists[xn as usize].items
        } else {
            return !rec.is_empty();
        };
        let mut xattrs_equal = true;
        if snd.len() != rec.len() {
            if !find_all {
                return true;
            }
            xattrs_equal = false;
        }
        let (mut si, mut ri) = (0usize, 0usize);
        while si < snd.len() {
            let cmp = if ri < rec.len() { snd[si].name.cmp(&rec[ri].name) as i32 } else { -1 };
            let same;
            if cmp > 0 {
                same = false;
            } else if snd[si].datum_len > MAX_FULL_DATUM {
                same = cmp == 0 && snd[si].datum_len == rec[ri].datum_len && datum_tail(&snd[si], sl) == datum_tail(&rec[ri], sl);
                if !same && find_all && snd[si].datum[0] == XSTATE_ABBREV {
                    snd[si].datum[0] = XSTATE_TODO;
                }
            } else {
                same = cmp == 0 && snd[si].datum_len == rec[ri].datum_len && snd[si].datum[..snd[si].datum_len] == rec[ri].datum[..rec[ri].datum_len.min(rec[ri].datum.len())];
            }
            if !same {
                if !find_all {
                    return true;
                }
                xattrs_equal = false;
            }
            if cmp <= 0 {
                si += 1;
            }
            if cmp >= 0 {
                ri += 1;
            }
        }
        if ri < rec.len() {
            xattrs_equal = false;
        }
        !xattrs_equal
    }

    /// send_xattr_request(): generator (fname None) asks for the abbreviated values it
    /// needs; the sender (fname Some) sends them.  f_out < 0 only marks ABBREV as DONE.
    pub fn send_xattr_request(&mut self, fname: Option<&[u8]>, fid: Fid, f_out: i32) -> R<()> {
        let xn = self.file(fid).xattr_ndx;
        if xn < 0 {
            return Ok(());
        }
        let cnt = self.xa.lists[xn as usize].items.len();
        let mut prior_req = 0;
        for i in 0..cnt {
            let (dl, state, num, name) = {
                let x = &self.xa.lists[xn as usize].items[i];
                (x.datum_len, x.datum[0], x.num, x.name.clone())
            };
            if dl <= MAX_FULL_DATUM {
                continue;
            }
            match state {
                XSTATE_ABBREV => {
                    if self.am_generator {
                        self.xa.lists[xn as usize].items[i].datum[0] = XSTATE_DONE;
                    }
                    continue;
                }
                XSTATE_TODO => {}
                _ => continue,
            }
            self.xa.lists[xn as usize].items[i].datum[0] = XSTATE_DONE;
            self.write_varint(f_out, num - prior_req)?;
            prior_req = num;
            if let Some(fname) = fname {
                match self.get_xattr_data(fname, -1, &name, false) {
                    Some(d) => {
                        self.write_varint(f_out, d.len() as i32)?;
                        self.write_bigbuf(f_out, &d)?;
                    }
                    None => {
                        self.rprintf(FERROR_XFER, bfmt!("failed to re-read xattr {} for {}\n", Bs(&name), Bs(fname)));
                        self.write_varint(f_out, 0)?;
                    }
                }
            }
        }
        if f_out >= 0 {
            self.write_byte(f_out, 0)?;
        }
        Ok(())
    }

    /// recv_xattr_request(): the sender marks what was asked for; the receiver stores
    /// the values in place of their checksums.  Returns whether data arrived.
    pub fn recv_xattr_request(&mut self, fid: Fid, f_in: i32) -> R<bool> {
        let xn = self.file(fid).xattr_ndx;
        if xn < 0 {
            self.rprintf(FERROR, b"recv_xattr_request: internal data error!\n".to_vec());
            bail!(RERR_PROTOCOL);
        }
        let xn = xn as usize;
        let count = self.xa.lists[xn].items.len();
        let mut cnt = count as i32;
        let mut ri = 0usize;
        let mut num: i32 = 0;
        let mut got = false;
        loop {
            let rel_pos = self.read_varint(f_in)?;
            if rel_pos == 0 {
                break;
            }
            match num.checked_add(rel_pos) {
                Some(n) => num = n,
                None => {
                    let w = self.who_am_i();
                    self.rprintf(FERROR, bfmt!("xattr rel_pos accumulation overflow [{}]\n", w));
                    bail!(RERR_PROTOCOL);
                }
            }
            let items_num = |me: &Rs, i: usize| me.xa.lists[xn].items.get(i).map_or(i32::MIN, |x| x.num);
            if self.o.am_sender != 0 {
                if rel_pos < 0 {
                    while (cnt as usize) < count && items_num(self, ri) > num {
                        ri = ri.wrapping_sub(1);
                        cnt += 1;
                    }
                } else {
                    while cnt > 1 && items_num(self, ri) < num {
                        ri += 1;
                        cnt -= 1;
                    }
                }
            } else {
                let mut j = count;
                while j > 1 && items_num(self, ri) != num {
                    cnt -= 1;
                    if cnt != 0 {
                        ri += 1;
                    } else {
                        cnt = count as i32;
                        ri = 0;
                    }
                    j -= 1;
                }
            }
            if cnt == 0 || items_num(self, ri) != num {
                let w = self.who_am_i();
                let n = self.f_name_id(fid);
                self.rprintf(FERROR, bfmt!("[{}] could not find xattr #{} for {}\n", w, num, Bs(&n)));
                bail!(RERR_PROTOCOL);
            }
            let (abbrev, st, nm, dl) = {
                let x = &self.xa.lists[xn].items[ri];
                (x.abbrev, x.datum[0], x.name.clone(), x.datum_len)
            };
            if !abbrev || st != XSTATE_ABBREV {
                let w = self.who_am_i();
                let n = self.f_name_id(fid);
                self.rprintf(FERROR, bfmt!("[{}] internal abbrev error on {} ({}, len={})!\n", w, Bs(&n), Bs(&nm), dl));
                bail!(RERR_PROTOCOL);
            }
            if self.o.am_sender != 0 {
                self.xa.lists[xn].items[ri].datum[0] = XSTATE_TODO;
                continue;
            }
            let dl = self.read_varint_size(f_in, MAX_WIRE_XATTR_DATALEN as usize, "xattr datum_len")?;
            if dl > MAX_XATTR_VALUE_BYTES {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("xattr datum_len exceeds per-value limit [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            let data = self.read_vec(f_in, dl)?;
            let x = &mut self.xa.lists[xn].items[ri];
            x.datum_len = dl;
            x.datum = data;
            x.abbrev = false;
            got = true;
        }
        Ok(got)
    }

    /// receive_xattr(): read an entry's xattr list (or the index of an earlier one).
    pub fn receive_xattr(&mut self, f: i32, fid: Fid) -> R<()> {
        let mut need_sort = false;
        let ndx = self.read_varint(f)?;
        if ndx < 0 || ndx as usize > self.xa.lists.len() {
            let n = self.f_name_id(fid);
            self.rprintf(FERROR, bfmt!("receive_xattr: xa index {} out of range for {}\n", ndx, Bs(&n)));
            bail!(RERR_STREAMIO);
        }
        if ndx != 0 {
            self.file_mut(fid).xattr_ndx = ndx - 1;
            return Ok(());
        }
        let count = self.read_varint_bounded(f, 0, MAX_WIRE_XATTR_COUNT, "xattr count")?;
        let mut temp: XattrList = Vec::with_capacity(count as usize);
        let mut total: usize = 0;
        let sl = self.cs.xattr_sum_len;
        for num in 1..=count {
            let name_len = self.read_varint_size(f, MAX_WIRE_XATTR_NAMELEN as usize, "xattr name_len")?;
            let datum_len = self.read_varint_size(f, MAX_WIRE_XATTR_DATALEN as usize, "xattr datum_len")?;
            let abbrev = datum_len > MAX_FULL_DATUM;
            if datum_len > MAX_XATTR_VALUE_BYTES {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("xattr datum_len exceeds per-value limit [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            total = match total.checked_add(name_len).and_then(|t| t.checked_add(datum_len)) {
                Some(t) => t,
                None => return Err(self.overflow_exit("receive_xattr")),
            };
            if total > MAX_XATTR_LIST_BYTES {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("xattr list exceeds per-file limit [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            let mut name = self.read_vec(f, name_len)?;
            if name_len < 1 || name[name_len - 1] != 0 {
                self.rprintf(FERROR, b"Invalid xattr name received (missing trailing \\0).\n".to_vec());
                bail!(RERR_FILEIO);
            }
            name.pop();
            let datum = if !abbrev {
                self.read_vec(f, datum_len)?
            } else {
                let mut d = vec![XSTATE_ABBREV];
                d.extend_from_slice(&self.read_vec(f, sl)?);
                d.resize(1 + MAX_XATTR_DIGEST_LEN.max(sl), 0);
                d
            };
            if self.ex.saw_xattr_filter && self.name_is_excluded(&name, NAME_IS_XATTR, ALL_FILTERS) {
                continue;
            }
            if self.o.am_root <= 0 && !has_prefix(&name, USER_PREFIX) {
                if self.o.am_root == 0 && !self.ex.saw_xattr_filter {
                    continue;
                }
                let mut n = RSYNC_PREFIX.to_vec();
                n.extend_from_slice(&name);
                name = n;
                need_sort = true;
            }
            if self.o.preserve_xattrs < 2 && name.len() + 1 > RPRE_LEN && name.get(RPRE_LEN) == Some(&b'%') && has_prefix(&name, RSYNC_PREFIX) {
                continue;
            }
            temp.push(RsyncXa { name, datum, datum_len, abbrev, num });
        }
        if need_sort && temp.len() > 1 {
            temp.sort_by(|a, b| a.name.cmp(&b.name));
        }
        let ndx = self.rsync_xal_store(temp);
        self.file_mut(fid).xattr_ndx = ndx;
        Ok(())
    }

    /// cache_tmp_xattr(): keep sx's xattrs as a (temporary) stored list for the file.
    pub fn cache_tmp_xattr(&mut self, fid: Fid, sx: &mut StatX) {
        let l = match sx.xattr.take() {
            Some(l) => l,
            None => return,
        };
        if self.xa.prior_xattr_count.is_none() {
            self.xa.prior_xattr_count = Some(self.xa.lists.len());
        }
        let mut ndx = self.find_matching_xattr(&l);
        if ndx < 0 {
            ndx = self.rsync_xal_store(l);
        }
        self.file_mut(fid).xattr_ndx = ndx;
    }

    pub fn uncache_tmp_xattrs(&mut self) {
        if let Some(prior) = self.xa.prior_xattr_count.take() {
            while self.xa.lists.len() > prior {
                let l = self.xa.lists.pop().unwrap();
                if let Some(v) = self.xa.by_key.get_mut(&l.key) {
                    v.retain(|&n| n != l.ndx);
                    if v.is_empty() {
                        self.xa.by_key.remove(&l.key);
                    }
                }
            }
        }
    }

    fn rsync_xal_set(&mut self, fname: &[u8], xn: usize, fnamecmp: &[u8], sx: &mut StatX, fd: i32) -> i32 {
        let names = match self.get_xattr_names(fname, fd) {
            Some(n) => n,
            None => return -1,
        };
        let user_only = self.o.am_root <= 0;
        let mut ret = 0;
        let count = self.xa.lists[xn].items.len();
        let sl = self.cs.xattr_sum_len;
        let fl = if fd >= 0 { "f" } else { "l" };
        for i in 0..count {
            let (name, abbrev, dl) = {
                let x = &self.xa.lists[xn].items[i];
                (x.name.clone(), x.abbrev, x.datum_len)
            };
            if abbrev {
                let still_abbrev = |me: &mut Rs| -> i32 {
                    if me.am_generator {
                        return 0;
                    }
                    let ff = me.full_fname(fname);
                    me.rprintf(FERROR, bfmt!("Missing abbreviated xattr value, {}, for {}\n", Bs(&name), Bs(&ff)));
                    -1
                };
                let data = match self.get_xattr_data(fnamecmp, -1, &name, true) {
                    Some(d) if d.len() == dl => d,
                    _ => {
                        if still_abbrev(self) < 0 {
                            ret = -1;
                        }
                        continue;
                    }
                };
                let sum = self.xattr_sum(&data);
                if sum[..sl] != self.xa.lists[xn].items[i].datum[1..1 + sl] {
                    if still_abbrev(self) < 0 {
                        ret = -1;
                    }
                    continue;
                }
                if fname == fnamecmp {
                } else if (if fd >= 0 { self.sys_fsetxattr(fd, &name, &data) } else { self.sys_lsetxattr(fname, &name, &data) }) < 0 {
                    let e = errno();
                    let ff = self.full_fname(fname);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("rsync_xal_set: {}setxattr({},\"{}\") failed", fl, Bs(&ff), Bs(&name)));
                    ret = -1;
                } else {
                    sx.st.st_mtime = -1;
                }
                if self.am_generator {
                    continue;
                }
                let x = &mut self.xa.lists[xn].items[i];
                x.datum = data;
                x.abbrev = false;
                continue;
            }
            let datum = self.xa.lists[xn].items[i].datum[..dl].to_vec();
            if (if fd >= 0 { self.sys_fsetxattr(fd, &name, &datum) } else { self.sys_lsetxattr(fname, &name, &datum) }) < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("rsync_xal_set: {}setxattr({},\"{}\") failed", fl, Bs(&ff), Bs(&name)));
                ret = -1;
            } else {
                sx.st.st_mtime = -1;
            }
        }
        for name in names {
            if self.ex.saw_xattr_filter {
                if self.name_is_excluded(&name, NAME_IS_XATTR, ALL_FILTERS) {
                    continue;
                }
            } else if if user_only { !has_prefix(&name, USER_PREFIX) } else { has_prefix(&name, SYSTEM_PREFIX) } {
                continue;
            }
            if self.o.am_root < 0 && name.len() + 1 > RPRE_LEN && name.get(RPRE_LEN) == Some(&b'%') && name == XSTAT_ATTR {
                continue;
            }
            if self.xa.lists[xn].items.iter().any(|x| x.name == name) {
                continue;
            }
            if (if fd >= 0 { self.sys_fremovexattr(fd, &name) } else { self.sys_lremovexattr(fname, &name) }) < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("rsync_xal_set: {}removexattr({},\"{}\") failed", fl, Bs(&ff), Bs(&name)));
                ret = -1;
            } else {
                sx.st.st_mtime = -1;
            }
        }
        ret
    }

    /// set_xattr(): give fname the entry's xattrs (fd >= 0: through that held fd).
    pub fn set_xattr(&mut self, fname: &[u8], fid: Fid, fnamecmp: &[u8], sx: &mut StatX, fd: i32) -> R<i32> {
        if self.o.dry_run != 0 {
            return Ok(1);
        }
        if self.read_only || self.o.list_only != 0 {
            set_errno(libc::EROFS);
            return Ok(-1);
        }
        let sm = sx.st.st_mode as u32;
        let mut added_write_perm = false;
        if self.o.am_root == 0 && !s_islnk(sm) && self.sys_faccessat(libc::AT_FDCWD, fname, libc::W_OK, 0) < 0 {
            let m = (sm & CHMOD_BITS) | S_IWUSR;
            let r = if fd >= 0 { unsafe { libc::fchmod(fd, m as libc::mode_t) } } else { self.do_chmod_at(fname, m) };
            if r == 0 {
                added_write_perm = true;
            }
        }
        let restore = |me: &mut Rs| {
            if added_write_perm {
                if fd >= 0 {
                    unsafe { libc::fchmod(fd, sm as libc::mode_t) };
                } else {
                    me.do_chmod_at(fname, sm);
                }
            }
        };
        let xn = self.file(fid).xattr_ndx;
        if xn < 0 {
            restore(self);
            return Ok(0);
        }
        let r = self.rsync_xal_set(fname, xn as usize, fnamecmp, sx, fd);
        restore(self);
        Ok(r)
    }

    /// get_stat_xattr(): fold a --fake-super %stat xattr into xst (or fst).  0 if found.
    pub fn get_stat_xattr(&mut self, fname: Option<&[u8]>, fd: i32, fst: &mut Stat, xst: Option<&mut Stat>) -> i32 {
        let fm = fst.st_mode as u32;
        if self.o.am_root >= 0 || is_device(fm) || is_special(fm) {
            return -1;
        }
        let mut buf = [0u8; 256];
        let (len, fname): (isize, Bytes) = match fname {
            Some(n) => (self.sys_lgetxattr(n, XSTAT_ATTR, &mut buf[..255]), n.to_vec()),
            None => (self.sys_fgetxattr(fd, XSTAT_ATTR, &mut buf[..255]), b"fd".to_vec()),
        };
        let target: &mut Stat = match xst {
            Some(x) => {
                *x = *fst;
                x
            }
            None => fst,
        };
        if len < 0 {
            let e = errno();
            if e == libc::ENOTSUP || e == libc::ENODATA {
                return -1;
            }
            if e == libc::EPERM && s_islnk(fm) {
                target.st_uid = 0;
                target.st_gid = 0;
                return 0;
            }
            let ff = self.full_fname(&fname);
            self.rsyserr(FERROR_XFER, e, &bfmt!("failed to read xattr {} for {}", Bs(XSTAT_ATTR), Bs(&ff)));
            return -1;
        }
        let s = &buf[..len as usize];
        let parsed = parse_stat_xattr(s);
        let (mode, maj, min, uid, gid) = match parsed {
            Some(p) => p,
            None => {
                let ff = self.full_fname(&fname);
                self.rprintf(FERROR, bfmt!("Corrupt {} xattr attached to {}: \"{}\"\n", Bs(XSTAT_ATTR), Bs(&ff), Bs(s)));
                self.set_pending_exit(crate::xc!(RERR_FILEIO));
                return -1;
            }
        };
        target.st_mode = mode as _;
        target.st_rdev = libc::makedev(maj as u32, min as u32) as _;
        target.st_uid = uid as u32;
        target.st_gid = gid as u32;
        0
    }

    /// set_stat_xattr(): store the --fake-super %stat metadata on fname.
    pub fn set_stat_xattr(&mut self, fname: &[u8], fid: Fid, new_mode: u32, fd: i32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.read_only || self.o.list_only != 0 {
            let ff = self.full_fname(fname);
            self.rsyserr(FERROR_XFER, libc::EROFS, &bfmt!("failed to write xattr {} for {}", Bs(XSTAT_ATTR), Bs(&ff)));
            return -1;
        }
        let mut fst = crate::syscall::zstat();
        let mut xst = crate::syscall::zstat();
        if fd >= 0 {
            if self.do_fstat(fd, &mut fst) < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("failed to re-stat {}", Bs(&ff)));
                return -1;
            }
            if self.get_stat_xattr(None, fd, &mut fst, Some(&mut xst)) < 0 {
                xst = fst;
                xst.st_mode = 0;
            }
        } else if self.x_lstat_x(fname, &mut fst, Some(&mut xst)) < 0 {
            let e = errno();
            let ff = self.full_fname(fname);
            self.rsyserr(FERROR_XFER, e, &bfmt!("failed to re-stat {}", Bs(&ff)));
            return -1;
        }
        let fst_mode = fst.st_mode as u32 & (S_IFMT | CHMOD_BITS);
        let fmode = new_mode & (S_IFMT | CHMOD_BITS);
        let (fu, fg, frdev) = {
            let f = self.file(fid);
            (f.uid, f.gid, f.rdev)
        };
        let rdev: u64 = if is_device(fmode) { libc::makedev(frdev.0, frdev.1) as u64 } else { 0 };
        let mode = (fst_mode & S_IFMT) | (fmode & ACCESSPERMS) | if s_isdir(fst_mode) { 0o700 } else { 0o600 };
        if fst_mode != mode {
            if fd >= 0 {
                unsafe { libc::fchmod(fd, mode as libc::mode_t) };
            } else {
                self.do_chmod_at(fname, mode);
            }
        }
        let fst_rdev: u64 = if is_device(fst_mode) { fst.st_rdev as u64 } else { 0 };
        if mode == fmode && fst_rdev == rdev && fst.st_uid == fu && fst.st_gid == fg {
            if xst.st_mode != 0 && (if fd >= 0 { self.sys_fremovexattr(fd, XSTAT_ATTR) } else { self.sys_lremovexattr(fname, XSTAT_ATTR) }) < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("delete of stat xattr failed for {}", Bs(&ff)));
                return -1;
            }
            return 0;
        }
        if xst.st_mode as u32 != fmode || xst.st_rdev as u64 != rdev || xst.st_uid != fu || xst.st_gid != fg {
            let (ma, mi) = (libc::major(rdev as _), libc::minor(rdev as _));
            let buf = format!("{:o} {},{} {}:{}", fmode, ma as i32, mi as i32, fu, fg).into_bytes();
            let r = if fd >= 0 { self.sys_fsetxattr(fd, XSTAT_ATTR, &buf) } else { self.sys_lsetxattr(fname, XSTAT_ATTR, &buf) };
            if r < 0 {
                let e = errno();
                if e == libc::EPERM && s_islnk(fst_mode) {
                    return 0;
                }
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("failed to write xattr {} for {}", Bs(XSTAT_ATTR), Bs(&ff)));
                return -1;
            }
        }
        0
    }

    pub fn x_stat_x(&mut self, fname: &[u8], fst: &mut Stat, xst: Option<&mut Stat>) -> i32 {
        let ret = self.do_stat_at(fname, fst);
        self.x_fold(ret, Some(fname), -1, fst, xst)
    }

    pub fn x_lstat_x(&mut self, fname: &[u8], fst: &mut Stat, xst: Option<&mut Stat>) -> i32 {
        let ret = self.do_lstat_at(fname, fst);
        self.x_fold(ret, Some(fname), -1, fst, xst)
    }

    pub fn x_fstat_x(&mut self, fd: i32, fst: &mut Stat, xst: Option<&mut Stat>) -> i32 {
        let ret = self.do_fstat(fd, fst);
        self.x_fold(ret, None, fd, fst, xst)
    }

    fn x_fold(&mut self, ret: i32, fname: Option<&[u8]>, fd: i32, fst: &mut Stat, xst: Option<&mut Stat>) -> i32 {
        let e = errno();
        match xst {
            Some(x) => {
                if ret < 0 || self.get_stat_xattr(fname, fd, fst, Some(x)) < 0 {
                    x.st_mode = 0;
                }
            }
            None => {
                if ret >= 0 {
                    self.get_stat_xattr(fname, fd, fst, None);
                }
            }
        }
        set_errno(e);
        ret
    }

    /// x_stat()/x_lstat()/x_fstat() with a NULL xst: the %stat data replaces fst's.
    pub fn x_stat(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.x_stat_x(path, st, None)
    }

    pub fn x_lstat(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.x_lstat_x(path, st, None)
    }

    pub fn x_fstat(&mut self, fd: i32, st: &mut Stat) -> i32 {
        self.x_fstat_x(fd, st, None)
    }
}

/// sscanf("%o %d,%d %d:%d").
fn parse_stat_xattr(s: &[u8]) -> Option<(u32, i32, i32, i32, i32)> {
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < s.len() && (s[*i] == b' ' || s[*i] == b'\t' || s[*i] == b'\n') {
            *i += 1;
        }
    };
    let num = |i: &mut usize, radix: u32| -> Option<i64> {
        skip_ws(i);
        let st = *i;
        let neg = if *i < s.len() && (s[*i] == b'-' || s[*i] == b'+') {
            *i += 1;
            s[st] == b'-'
        } else {
            false
        };
        let ds = *i;
        while *i < s.len() && (s[*i] as char).is_digit(radix) {
            *i += 1;
        }
        if *i == ds {
            return None;
        }
        let v = i64::from_str_radix(std::str::from_utf8(&s[ds..*i]).ok()?, radix).ok()?;
        Some(if neg { -v } else { v })
    };
    let lit = |i: &mut usize, c: u8| -> Option<()> {
        if *i < s.len() && s[*i] == c {
            *i += 1;
            Some(())
        } else {
            None
        }
    };
    let mode = num(&mut i, 8)? as u32;
    let ma = num(&mut i, 10)? as i32;
    lit(&mut i, b',')?;
    let mi = num(&mut i, 10)? as i32;
    let uid = num(&mut i, 10)? as i32;
    lit(&mut i, b':')?;
    let gid = num(&mut i, 10)? as i32;
    Some((mode, ma, mi, uid, gid))
}
