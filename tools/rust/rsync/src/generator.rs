//! generator.c, part 1: deletion (--delete-*), attribute comparison and itemizing, the
//! quick check, the block-checksum send, fuzzy and --*-dest basis files, and the
//! per-entry helpers on the held directory fds.  recv_generator() and generate_files()
//! are in gen_main.rs.

use crate::checksum::SumStruct;
use crate::core::*;
use crate::flist::{Fid, FileList};
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::StatX;
use crate::syscall::{zstat, Stat};
use crate::{bail, bfmt};
use std::collections::HashSet;


pub struct DeferredSymlink {
    pub fid: Fid,
    pub ndx: i32,
    pub fname: Bytes,
    pub itemizing: bool,
    pub code: i32,
}

pub struct GenState {
    pub maybe_attrs_report: i32,
    pub maybe_attrs_accurate_time: i32,
    deldelay_size: usize,
    deldelay_buf: Vec<u8>,
    deldelay_cnt: usize,
    deldelay_fd: i32,
    read_pos: usize,
    pub loopchk_limit: i32,
    pub dir_tweaking: bool,
    pub symlink_timeset_failed_flags: i32,
    pub need_retouch_dir_times: bool,
    pub need_retouch_dir_perms: bool,
    pub solo_file: Option<Bytes>,
    pub defer_symlinks: bool,
    pub deferred_symlinks: Vec<DeferredSymlink>,
    del_already_warned: bool,
    del_dev_tbl: Option<HashSet<i64>>,
    pub phase: i32,
    pub dflt_perms: u32,
    pub implied_dirs_are_missing: bool,
    // recv_generator()'s statics
    pub parent_dirname: Bytes,
    pub prior_dir_file: Option<Fid>,
    pub dry_missing_dir: Option<Fid>,
    pub skip_dir: Option<Fid>,
    pub fuzzy_dirlist: Vec<Option<FileList>>,
    pub need_fuzzy_dirlist: bool,
    pub touch_counter: i32,
}

impl Default for GenState {
    fn default() -> Self {
        GenState {
            maybe_attrs_report: 0,
            maybe_attrs_accurate_time: 0,
            deldelay_size: 0,
            deldelay_buf: Vec::new(),
            deldelay_cnt: 0,
            deldelay_fd: -1,
            read_pos: 0,
            loopchk_limit: 0,
            dir_tweaking: false,
            symlink_timeset_failed_flags: 0,
            need_retouch_dir_times: false,
            need_retouch_dir_perms: false,
            solo_file: None,
            defer_symlinks: false,
            deferred_symlinks: Vec::new(),
            del_already_warned: false,
            del_dev_tbl: None,
            phase: 0,
            dflt_perms: 0,
            implied_dirs_are_missing: false,
            parent_dirname: Vec::new(),
            prior_dir_file: None,
            dry_missing_dir: None,
            skip_dir: None,
            fuzzy_dirlist: (0..=MAX_BASIS_DIRS).map(|_| None).collect(),
            need_fuzzy_dirlist: false,
            touch_counter: 0,
        }
    }
}

impl Clone for GenState {
    /// A forked pseudo-process (the receiver) gets the generator's settings, not its
    /// open delete-delay file or deferred work.
    fn clone(&self) -> Self {
        GenState {
            maybe_attrs_report: self.maybe_attrs_report,
            maybe_attrs_accurate_time: self.maybe_attrs_accurate_time,
            loopchk_limit: self.loopchk_limit,
            dir_tweaking: self.dir_tweaking,
            symlink_timeset_failed_flags: self.symlink_timeset_failed_flags,
            solo_file: self.solo_file.clone(),
            phase: self.phase,
            dflt_perms: self.dflt_perms,
            implied_dirs_are_missing: self.implied_dirs_are_missing,
            ..Default::default()
        }
    }
}

pub fn get_file_type(mode: u32) -> i32 {
    if s_isreg(mode) {
        FT_REG
    } else if s_islnk(mode) {
        FT_SYMLINK
    } else if s_isdir(mode) {
        FT_DIR
    } else if is_special(mode) {
        FT_SPECIAL
    } else if is_device(mode) {
        FT_DEVICE
    } else {
        FT_UNSUPPORTED
    }
}

pub fn leaf(p: &[u8]) -> &[u8] {
    crate::rsync::leaf_of(p)
}

pub fn makedev(maj: u32, min: u32) -> u64 {
    libc::makedev(maj, min) as u64
}

impl Rs {
    fn fdirname(&self, fid: Fid) -> Option<Bytes> {
        self.file(fid).dirname.as_ref().map(|d| (**d).clone())
    }

    /// Run flist_find() on one of the generator's lists without cloning it.
    pub fn flist_find_cur(&mut self, fl: usize, fid_like: &crate::flist::FileStruct) -> i32 {
        let l = std::mem::take(&mut self.flists[fl]);
        let r = self.flist_find(&l, fid_like);
        self.flists[fl] = l;
        r
    }

    // ---- --delete-delay ----

    fn start_delete_delay_temp(&mut self) -> bool {
        let save = self.o.dry_run;
        self.o.dry_run = 0;
        let mut ok = false;
        if let Some(mut t) = self.get_tmpname(b"deldelay", false) {
            let fd = self.do_mkstemp(&mut t, 0o600);
            if fd >= 0 {
                self.gen.deldelay_fd = fd;
                self.do_unlink(&t);
                ok = true;
            }
        }
        if !ok {
            let s = if self.inc_recurse { "" } else { " -- switching to --delete-after" };
            self.rprintf(FINFO, bfmt!("NOTE: Unable to create delete-delay temp file{}.\n", s));
            self.o.delete_during = 0;
            self.o.delete_after = (!self.inc_recurse) as i32;
        }
        self.o.dry_run = save;
        ok
    }

    fn flush_delete_delay(&mut self) -> bool {
        if self.gen.deldelay_fd < 0 && !self.start_delete_delay_temp() {
            return false;
        }
        let n = self.gen.deldelay_cnt;
        let w = unsafe { libc::write(self.gen.deldelay_fd, self.gen.deldelay_buf.as_ptr() as *const libc::c_void, n) };
        if w != n as isize {
            let e = errno();
            self.rsyserr(FERROR, e, b"flush of delete-delay buffer");
            self.o.delete_during = 0;
            self.o.delete_after = (!self.inc_recurse) as i32;
            unsafe { libc::close(self.gen.deldelay_fd) };
            return false;
        }
        self.gen.deldelay_cnt = 0;
        true
    }

    fn remember_delete(&mut self, mode: u32, fname: &[u8], flags: i32) -> bool {
        if self.gen.deldelay_cnt == self.gen.deldelay_size && !self.flush_delete_delay() {
            return false;
        }
        if flags & DEL_NO_UID_WRITE != 0 {
            let c = self.gen.deldelay_cnt;
            self.gen.deldelay_buf[c] = b'!';
            self.gen.deldelay_cnt += 1;
        }
        let mut rec = format!("{:x} ", mode as i32).into_bytes();
        rec.extend_from_slice(fname);
        rec.push(0);
        loop {
            let c = self.gen.deldelay_cnt;
            if c + rec.len() <= self.gen.deldelay_size {
                self.gen.deldelay_buf[c..c + rec.len()].copy_from_slice(&rec);
                self.gen.deldelay_cnt += rec.len();
                break;
            }
            if !self.flush_delete_delay() {
                return false;
            }
        }
        true
    }

    /// read_delay_line(): (mode, flags, name), or None at the end/error.
    fn read_delay_line(&mut self) -> Option<(u32, i32, Bytes)> {
        let j;
        loop {
            let rp = self.gen.read_pos;
            let cnt = self.gen.deldelay_cnt;
            let mut k = rp;
            while k < cnt && self.gen.deldelay_buf[k] != 0 {
                k += 1;
            }
            if k < cnt {
                j = k;
                break;
            }
            if self.gen.deldelay_fd < 0 {
                if k > rp {
                    self.rprintf(FERROR, b"ERROR: invalid data in delete-delay file.\n".to_vec());
                }
                return None;
            }
            self.gen.deldelay_cnt -= rp;
            if self.gen.deldelay_cnt == self.gen.deldelay_size {
                self.rprintf(FERROR, b"ERROR: invalid data in delete-delay file.\n".to_vec());
                return None;
            }
            if self.gen.deldelay_cnt != 0 && rp != 0 {
                let c = self.gen.deldelay_cnt;
                self.gen.deldelay_buf.copy_within(rp..rp + c, 0);
            }
            let c = self.gen.deldelay_cnt;
            let sz = self.gen.deldelay_size;
            let len = unsafe { libc::read(self.gen.deldelay_fd, self.gen.deldelay_buf[c..].as_mut_ptr() as *mut libc::c_void, sz - c) };
            if len == 0 {
                if self.gen.deldelay_cnt != 0 {
                    self.rprintf(FERROR, b"ERROR: unexpected EOF in delete-delay file.\n".to_vec());
                }
                return None;
            }
            if len < 0 {
                let e = errno();
                self.rsyserr(FERROR, e, b"reading delete-delay file");
                return None;
            }
            self.gen.deldelay_cnt += len as usize;
            self.gen.read_pos = 0;
        }
        let rp = self.gen.read_pos;
        let line = self.gen.deldelay_buf[rp..j].to_vec();
        let (flags, body) = if line.first() == Some(&b'!') { (DEL_NO_UID_WRITE, &line[1..]) } else { (0, &line[..]) };
        let sp = body.iter().position(|&c| c == b' ');
        let hex_end = body.iter().position(|c| !c.is_ascii_hexdigit()).unwrap_or(body.len());
        let (mode, name) = match sp {
            Some(s) if hex_end > 0 => match u32::from_str_radix(std::str::from_utf8(&body[..hex_end]).unwrap_or(""), 16) {
                Ok(m) => (m, body[s + 1..].to_vec()),
                Err(_) => {
                    self.rprintf(FERROR, b"ERROR: invalid data in delete-delay file.\n".to_vec());
                    return None;
                }
            },
            _ => {
                self.rprintf(FERROR, b"ERROR: invalid data in delete-delay file.\n".to_vec());
                return None;
            }
        };
        self.gen.read_pos = j + 1;
        if name.len() + 1 > MAXPATHLEN {
            self.rprintf(FERROR, b"ERROR: filename too long in delete-delay file.\n".to_vec());
            return None;
        }
        Some((mode, flags, name))
    }

    pub fn do_delayed_deletions(&mut self) -> R<()> {
        if self.gen.deldelay_fd >= 0 {
            if self.gen.deldelay_cnt != 0 && !self.flush_delete_delay() {
                return Ok(());
            }
            unsafe { libc::lseek(self.gen.deldelay_fd, 0, libc::SEEK_SET) };
        }
        while let Some((mode, flags, name)) = self.read_delay_line() {
            self.delete_item(&name, mode, flags | DEL_RECURSE)?;
        }
        if self.gen.deldelay_fd >= 0 {
            unsafe { libc::close(self.gen.deldelay_fd) };
        }
        Ok(())
    }

    pub fn init_delete_delay(&mut self) {
        self.gen.deldelay_size = BIGPATHBUFLEN * 4;
        self.gen.deldelay_buf = vec![0u8; self.gen.deldelay_size];
    }

    /// delete_in_dir(): delete what in the directory isn't in the current file list.
    /// None finishes the per-directory filter state.
    pub fn delete_in_dir(&mut self, fbuf: Option<&[u8]>, fid: Option<Fid>, fs_dev: i64) -> R<()> {
        let fbuf = match fbuf {
            None => return self.change_local_filter_dir(None, 0),
            Some(f) => f,
        };
        let fid = fid.unwrap();
        if self.debug_gte(DEBUG_DEL, 2) {
            self.rprintf(FINFO, bfmt!("delete_in_dir({})\n", Bs(fbuf)));
        }
        if self.io.allowed_lull != 0 {
            self.maybe_send_keepalive(crate::io::now(), MSK_ALLOW_FLUSH)?;
        }
        if self.io_error & IOERR_GENERAL != 0 && self.o.ignore_errors == 0 {
            if self.gen.del_already_warned {
                return Ok(());
            }
            self.rprintf(FINFO, b"IO error encountered -- skipping file deletion\n".to_vec());
            self.gen.del_already_warned = true;
            return Ok(());
        }
        let depth = self.file(fid).depth;
        self.change_local_filter_dir(Some(fbuf), depth)?;
        if self.o.one_file_system != 0 {
            let top = self.file(fid).flags & FLAG_TOP_DIR != 0;
            let tbl = self.gen.del_dev_tbl.get_or_insert_with(HashSet::new);
            if top {
                tbl.insert(fs_dev + 1);
                self.filesystem_dev = fs_dev as u64;
            } else if self.filesystem_dev != fs_dev as u64 {
                if !tbl.contains(&(fs_dev + 1)) {
                    return Ok(());
                }
                self.filesystem_dev = fs_dev as u64;
            }
        }
        let dirlist = match self.get_dirlist(fbuf, 0)? {
            Some(d) => d,
            None => return Ok(()),
        };
        let cur = self.cur_flist;
        let res: R<()> = (|| {
            for &id in dirlist.files.iter().rev() {
                if !self.file(id).is_active() {
                    continue;
                }
                let (fl, mode) = (self.file(id).flags, self.file(id).mode);
                if fl & FLAG_MOUNT_DIR != 0 && s_isdir(mode) {
                    if self.info_gte(INFO_MOUNT, 1) {
                        let n = self.f_name_id(id);
                        self.rprintf(FINFO, bfmt!("cannot delete mount point: {}\n", Bs(&n)));
                    }
                    continue;
                }
                let mut fp = self.file(id).clone();
                let l = std::mem::take(&mut self.flists[cur]);
                let found = self.flist_find_ignore_dirness(&l, &mut fp);
                self.flists[cur] = l;
                if found < 0 {
                    let mut flags = DEL_RECURSE;
                    if mode & S_IWUSR == 0 && self.o.am_root == 0 && fl & FLAG_OWNED_BY_US != 0 {
                        flags |= DEL_NO_UID_WRITE;
                    }
                    let delbuf = self.f_name_id(id);
                    if self.o.delete_during == 2 {
                        if !self.remember_delete(mode, &delbuf, flags) {
                            break;
                        }
                    } else {
                        self.delete_item(&delbuf, mode, flags)?;
                    }
                }
            }
            Ok(())
        })();
        self.flist_free_temp(dirlist);
        res
    }

    /// do_delete_pass(): --delete-before / --delete-after over the whole list.
    pub fn do_delete_pass(&mut self) -> R<()> {
        if self.o.dry_run > 1 || self.o.list_only != 0 {
            return Ok(());
        }
        let cur = self.cur_flist;
        let sorted = self.flists[cur].sorted().clone();
        for &id in &sorted {
            if !self.file(id).is_active() {
                continue;
            }
            let fbuf = self.f_name_id(id);
            let (flags, depth) = (self.file(id).flags, self.file(id).depth);
            if flags & FLAG_CONTENT_DIR == 0 {
                self.change_local_filter_dir(Some(&fbuf), depth)?;
                continue;
            }
            if self.debug_gte(DEBUG_DEL, 1) && flags & FLAG_TOP_DIR != 0 {
                self.rprintf(FINFO, bfmt!("deleting in {}\n", Bs(&fbuf)));
            }
            let mut st = zstat();
            let kd = self.o.keep_dirlinks != 0;
            if self.link_stat(&fbuf, &mut st, kd) < 0 || !s_isdir(st.st_mode as u32) {
                continue;
            }
            self.delete_in_dir(Some(&fbuf), Some(id), st.st_dev as i64)?;
        }
        self.delete_in_dir(None, None, 0)?;
        if self.info_gte(INFO_FLIST, 2) && self.o.am_server == 0 {
            self.rprintf(FINFO, b"                    ".to_vec());
            self.rput_progress();
        }
        Ok(())
    }

    // ---- attribute comparison ----

    pub fn mtime_differs(&self, st: &Stat, fid: Fid) -> bool {
        let f = self.file(fid);
        !self.same_time(st.st_mtime as i64, st.st_mtime_nsec as u64, f.modtime, f.mod_nsec as u64)
    }

    fn any_time_differs(&self, sx: &StatX, fid: Fid) -> bool {
        self.mtime_differs(&sx.st, fid)
    }

    fn perms_differ(&self, fid: Fid, sx: &StatX) -> bool {
        let fm = self.file(fid).mode;
        let sm = sx.st.st_mode as u32;
        if self.o.preserve_perms != 0 {
            return (sm & CHMOD_BITS) != (fm & CHMOD_BITS);
        }
        if self.o.preserve_executability != 0 {
            return (sm & 0o111 != 0) != (fm & 0o111 != 0);
        }
        false
    }

    fn ownership_differs(&self, fid: Fid, sx: &StatX) -> bool {
        let f = self.file(fid);
        if self.o.am_root != 0 && self.uid_ndx && sx.st.st_uid != f.uid {
            return true;
        }
        if self.gid_ndx && f.flags & FLAG_SKIP_GROUP == 0 && sx.st.st_gid != f.gid {
            return true;
        }
        false
    }

    fn xattrs_differ(&mut self, fname: &[u8], fid: Fid, sx: &mut StatX) -> bool {
        if self.o.preserve_xattrs != 0 {
            if sx.xattr.is_none() {
                self.get_xattr(fname, -1, sx);
            }
            if self.xattr_diff(fid, Some(sx), false) {
                return true;
            }
        }
        false
    }

    pub fn unchanged_attrs(&mut self, fname: &[u8], fid: Fid, sx: &mut StatX) -> R<bool> {
        let fm = self.file(fid).mode;
        if s_islnk(fm) {
            if self.o.preserve_mtimes != 0 && self.o.omit_link_times == 0 && self.any_time_differs(sx, fid) {
                return Ok(false);
            }
            if self.perms_differ(fid, sx) {
                return Ok(false);
            }
            if self.ownership_differs(fid, sx) {
                return Ok(false);
            }
            if self.xattrs_differ(fname, fid, sx) {
                return Ok(false);
            }
        } else {
            if self.o.preserve_mtimes != 0 && self.any_time_differs(sx, fid) {
                return Ok(false);
            }
            if self.perms_differ(fid, sx) {
                return Ok(false);
            }
            if self.ownership_differs(fid, sx) {
                return Ok(false);
            }
            if self.xattrs_differ(fname, fid, sx) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// itemize(): send (or, before protocol 29, log) an item's change flags.
    /// An empty xname is C's NULL/"".
    pub fn itemize(&mut self, fnamecmp: &[u8], fid: Fid, ndx: i32, statret: i32, sx: &mut StatX, mut iflags: i32, fnamecmp_type: u8, xname: &[u8]) -> R<()> {
        let (fmode, flen, fflags, fuid, fgid, fatime) = {
            let f = self.file(fid);
            (f.mode, f.len, f.flags, f.uid, f.gid, f.atime)
        };
        if statret >= 0 {
            let keep_time = if self.o.preserve_mtimes == 0 {
                false
            } else if s_isdir(fmode) {
                self.o.omit_dir_times == 0
            } else if s_islnk(fmode) {
                self.o.omit_link_times == 0
            } else {
                true
            };
            let sm = sx.st.st_mode as u32;
            if s_isreg(fmode) && flen != sx.st.st_size as i64 {
                iflags |= ITEM_REPORT_SIZE;
            }
            if fflags & FLAG_TIME_FAILED != 0 {
                if iflags & ITEM_LOCAL_CHANGE != 0 {
                    iflags |= self.gen.symlink_timeset_failed_flags;
                }
            } else if if keep_time {
                self.mtime_differs(&sx.st, fid)
            } else {
                iflags & (ITEM_TRANSFER | ITEM_LOCAL_CHANGE) != 0 && iflags & ITEM_MATCHED == 0 && (iflags & ITEM_XNAME_FOLLOWS == 0 || !xname.is_empty())
            } {
                iflags |= ITEM_REPORT_TIME;
            }
            if self.o.preserve_atimes != 0 && !s_isdir(fmode) && !s_islnk(fmode) && !self.same_time(fatime, 0, sx.st.st_atime as i64, 0) {
                iflags |= ITEM_REPORT_ATIME;
            }
            if self.o.preserve_perms != 0 {
                if (sm & CHMOD_BITS) != (fmode & CHMOD_BITS) {
                    iflags |= ITEM_REPORT_PERMS;
                }
            } else if self.o.preserve_executability != 0 && ((sm & 0o111 != 0) != (fmode & 0o111 != 0)) {
                iflags |= ITEM_REPORT_PERMS;
            }
            if self.uid_ndx && self.o.am_root != 0 && fuid != sx.st.st_uid {
                iflags |= ITEM_REPORT_OWNER;
            }
            if self.gid_ndx && fflags & FLAG_SKIP_GROUP == 0 && sx.st.st_gid != fgid {
                iflags |= ITEM_REPORT_GROUP;
            }
            if self.o.preserve_xattrs != 0 {
                if sx.xattr.is_none() {
                    self.get_xattr(fnamecmp, -1, sx);
                }
                if self.xattr_diff(fid, Some(sx), true) {
                    iflags |= ITEM_REPORT_XATTR;
                }
            }
        } else {
            if self.o.preserve_xattrs != 0 && self.xattr_diff(fid, None, true) {
                iflags |= ITEM_REPORT_XATTR;
            }
            iflags |= ITEM_IS_NEW;
        }
        iflags &= 0xffff;
        if (iflags & (SIGNIFICANT_ITEM_FLAGS | ITEM_REPORT_XATTR) != 0 || self.info_gte(INFO_NAME, 2) || self.o.stdout_format_has_i > 1 || !xname.is_empty())
            && self.o.read_batch == 0
        {
            let sfo = self.io.sock_f_out;
            if self.protocol_version >= 29 {
                if ndx >= 0 {
                    self.write_ndx(sfo, ndx)?;
                }
                self.write_shortint(sfo, iflags as u16)?;
                if iflags & ITEM_BASIS_TYPE_FOLLOWS != 0 {
                    self.write_byte(sfo, fnamecmp_type)?;
                }
                if iflags & ITEM_XNAME_FOLLOWS != 0 {
                    self.write_vstring(sfo, xname)?;
                }
                if self.o.preserve_xattrs != 0 && self.o.do_xfers != 0 && iflags & (ITEM_REPORT_XATTR | ITEM_TRANSFER) != 0 {
                    let fd = if iflags & ITEM_REPORT_XATTR != 0 && !(self.compat.want_xattr_optim && bits_set(iflags as u32, (ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE) as u32)) {
                        sfo
                    } else {
                        -1
                    };
                    self.send_xattr_request(None, fid, fd)?;
                }
            } else if ndx >= 0 {
                let code = if self.o.logfile_format_has_i != 0 { FINFO } else { FCLIENT };
                let f = self.file(fid).clone();
                self.log_item(code, &f, iflags, Some(xname))?;
            }
        }
        Ok(())
    }

    /// quick_check_ok(): whether the item looks unchanged (an unsupported type counts as yes).
    pub fn quick_check_ok(&mut self, ftype: i32, fname: &[u8], fid: Fid, st: &Stat) -> R<bool> {
        match ftype {
            FT_REG => {
                let flen = self.file(fid).len;
                if st.st_size as i64 != flen {
                    return Ok(false);
                }
                if self.o.always_checksum > 0 {
                    let sum = self.file_checksum(fname, st.st_size as i64)?;
                    let n = self.fl.flist_csum_len;
                    let fs = self.file(fid).sum.clone().unwrap_or_default();
                    return Ok(sum.get(..n) == fs.get(..n));
                }
                if self.o.size_only > 0 {
                    return Ok(true);
                }
                if self.o.ignore_times != 0 {
                    return Ok(false);
                }
                if self.mtime_differs(st, fid) {
                    return Ok(false);
                }
            }
            FT_DIR => {}
            FT_SYMLINK => {
                let l = match self.do_readlink(fname, MAXPATHLEN - 1) {
                    Some(l) if !l.is_empty() => l,
                    _ => return Ok(false),
                };
                if self.file(fid).symlink.as_deref() != Some(&l[..]) {
                    return Ok(false);
                }
            }
            FT_SPECIAL => {
                if (self.file(fid).mode & S_IFMT) != (st.st_mode as u32 & S_IFMT) {
                    return Ok(false);
                }
            }
            FT_DEVICE => {
                let (ma, mi) = self.file(fid).rdev;
                if st.st_rdev as u64 != makedev(ma, mi) {
                    return Ok(false);
                }
            }
            _ => return Ok(true),
        }
        Ok(true)
    }

    fn sum_sizes_sqroot(&mut self, len: i64) -> SumStruct {
        let mut sum = SumStruct::default();
        let max_s2length = SUM_LENGTH.min(self.xfer_sum_len as i32);
        if len < 0 {
            sum.count = -1;
            return sum;
        }
        let blength: i32 = if self.o.block_size != 0 {
            self.o.block_size
        } else if len <= (BLOCK_SIZE as i64) * (BLOCK_SIZE as i64) {
            BLOCK_SIZE
        } else {
            let max_blength = if self.protocol_version < 30 { OLD_MAX_BLOCK_SIZE } else { MAX_BLOCK_SIZE };
            let mut c: i32 = 1;
            let mut l = len;
            loop {
                l >>= 2;
                if l == 0 {
                    break;
                }
                c = c.wrapping_shl(1);
            }
            if c < 0 || c >= max_blength {
                max_blength
            } else {
                let mut b: i32 = 0;
                loop {
                    b |= c;
                    if len < (b as i64) * (b as i64) {
                        b &= !c;
                    }
                    c >>= 1;
                    if c < 8 {
                        break;
                    }
                }
                b.max(BLOCK_SIZE)
            }
        };
        let csum_length = self.io.csum_length;
        let s2length = if self.protocol_version < 27 {
            csum_length
        } else if csum_length == SUM_LENGTH {
            max_s2length
        } else {
            let mut b = BLOCKSUM_BIAS;
            let mut l = len;
            loop {
                l >>= 1;
                if l == 0 {
                    break;
                }
                b += 2;
            }
            let mut c = blength;
            loop {
                c >>= 1;
                if c == 0 || b == 0 {
                    break;
                }
                b -= 1;
            }
            let s = (b + 1 - 32 + 7) / 8;
            s.max(csum_length).min(max_s2length)
        };
        sum.flength = len;
        sum.blength = blength;
        sum.s2length = s2length;
        sum.remainder = (len % blength as i64) as i32;
        let l = len / blength as i64 + (sum.remainder != 0) as i64;
        sum.count = l as i32;
        if sum.count as i64 != l {
            sum.count = -1;
        }
        if sum.count != 0 && self.debug_gte(DEBUG_DELTASUM, 2) {
            let c = self.big_num(sum.count as i64);
            let fl = self.big_num(sum.flength);
            self.rprintf(FINFO, bfmt!("count={} rem={} blength={} s2length={} flength={}\n", c, sum.remainder, sum.blength, sum.s2length, fl));
        }
        sum
    }

    /// generate_and_send_sums(): the block checksums of the basis file.
    pub fn generate_and_send_sums(&mut self, fd: i32, mut len: i64, f_out: i32, f_copy: i32) -> R<i32> {
        let sum = self.sum_sizes_sqroot(len);
        if sum.count < 0 {
            return Ok(-1);
        }
        self.write_sum_head(f_out, Some(&sum))?;
        if self.o.append_mode > 0 && f_copy < 0 {
            return Ok(0);
        }
        let mut mapbuf = if len > 0 { Some(crate::fileio::map_file(fd, len, MAX_MAP_SIZE, sum.blength)) } else { None };
        let mut offset: i64 = 0;
        let mut sum2 = vec![0u8; MAX_DIGEST_LEN];
        for i in 0..sum.count {
            let n1 = len.min(sum.blength as i64) as i32;
            let data: Vec<u8> = match mapbuf.as_mut() {
                Some(m) => {
                    let mut mm = std::mem::replace(m, crate::fileio::map_file(-1, 0, 0, 0));
                    let r = self.map_ptr(&mut mm, offset, n1);
                    let v = match r {
                        Ok(ix) => mm.p[ix..ix + n1 as usize].to_vec(),
                        Err(e) => {
                            *m = mm;
                            return Err(e);
                        }
                    };
                    *m = mm;
                    v
                }
                None => Vec::new(),
            };
            len -= n1 as i64;
            offset += n1 as i64;
            if f_copy >= 0 {
                crate::util::full_write(f_copy, &data);
                if self.o.append_mode > 0 {
                    continue;
                }
            }
            let sum1 = crate::checksum::get_checksum1(&data);
            self.get_checksum2(&data, &mut sum2)?;
            if self.debug_gte(DEBUG_DELTASUM, 3) {
                let a = self.big_num(i as i64);
                let b = self.big_num(offset - n1 as i64);
                self.rprintf(FINFO, bfmt!("chunk[{}] offset={} len={} sum1={:08x}\n", a, b, n1, sum1));
            }
            self.write_int(f_out, sum1 as i32)?;
            self.write_buf(f_out, &sum2[..sum.s2length as usize])?;
        }
        Ok(0)
    }

    /// find_fuzzy(): a similar-named file in the same dir (or the --*-dest dirs).
    pub fn find_fuzzy(&mut self, fid: Fid) -> Option<(Fid, u8)> {
        let fname = self.file(fid).basename.clone();
        let flen = self.file(fid).len;
        let fmod = self.file(fid).modtime;
        let fname_suf = crate::util::find_filename_suffix(&fname).to_vec();
        let mut lowest_dist: u32 = 25 << 16;
        let mut lowest: Option<(Fid, u8)> = None;
        let nb = self.o.fuzzy_basis as usize;
        for i in 0..nb {
            let files = match &self.gen.fuzzy_dirlist[i] {
                Some(d) => d.files.clone(),
                None => continue,
            };
            for &fp in &files {
                let f = self.file(fp);
                if !f.is_active() || !s_isreg(f.mode) || f.len == 0 || f.flags & FLAG_FILE_SENT != 0 {
                    continue;
                }
                if f.len == flen && self.same_time(f.modtime, 0, fmod, 0) {
                    if self.debug_gte(DEBUG_FUZZY, 2) {
                        let n = self.f_name_id(fp);
                        self.rprintf(FINFO, bfmt!("fuzzy size/modtime match for {}\n", Bs(&n)));
                    }
                    return Some((fp, FNAMECMP_FUZZY + i as u8));
                }
            }
        }
        for i in 0..nb {
            let files = match &self.gen.fuzzy_dirlist[i] {
                Some(d) => d.files.clone(),
                None => continue,
            };
            for &fp in &files {
                let f = self.file(fp);
                if !f.is_active() || !s_isreg(f.mode) || f.len == 0 || f.flags & FLAG_FILE_SENT != 0 {
                    continue;
                }
                let name = f.basename.clone();
                let suf = crate::util::find_filename_suffix(&name).to_vec();
                let mut dist = crate::util::fuzzy_distance(&name, &fname, lowest_dist);
                if dist < 0xFFFF0000 {
                    dist = dist.wrapping_add(crate::util::fuzzy_distance(&suf, &fname_suf, 0xFFFF0000).wrapping_mul(10));
                }
                if self.debug_gte(DEBUG_FUZZY, 2) {
                    let n = self.f_name_id(fp);
                    self.rprintf(FINFO, bfmt!("fuzzy distance for {} = {}.{:05}\n", Bs(&n), (dist >> 16) as i32, (dist & 0xFFFF) as i32));
                }
                if dist <= lowest_dist {
                    lowest_dist = dist;
                    lowest = Some((fp, FNAMECMP_FUZZY + i as u8));
                }
            }
        }
        lowest
    }

    /// copy_altdest_file(): copy a --copy-dest match into place.
    fn copy_altdest_file(&mut self, src: &[u8], dest: &[u8], fid: Fid) -> R<i32> {
        let save = self.o.preserve_xattrs;
        let (fd_w, copy_to) = if self.o.inplace != 0 {
            (-1, dest.to_vec())
        } else {
            match self.open_tmpfile(dest, fid)? {
                Some((fd, name)) => (fd, name),
                None => return Ok(-1),
            }
        };
        self.cleanup_set(Some(&copy_to), None, None, -1, -1);
        let mode = self.file(fid).mode;
        if self.copy_file(src, &copy_to, fd_w, mode) < 0 {
            if self.info_gte(INFO_COPY, 1) {
                let e = errno();
                let ff = self.full_fname(src);
                self.rsyserr(FINFO, e, &bfmt!("copy_file {} => {}", Bs(&ff), Bs(&copy_to)));
            }
            self.do_unlink_at(&copy_to);
            self.cleanup_disable();
            return Ok(-1);
        }
        let partialptr = if self.o.partial_dir.is_some() { self.partial_dir_fname(dest) } else { None };
        self.o.preserve_xattrs = 0;
        let ok = self.finish_transfer(dest, &copy_to, Some(src), partialptr.as_deref(), fid, true, false);
        self.o.preserve_xattrs = save;
        self.cleanup_disable();
        Ok(if ok? { 0 } else { -1 })
    }

    /// basis_link_stat(): stat a --*-dest candidate through the confined resolvers.
    fn basis_link_stat(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        if self.o.am_daemon == 0 && self.o.am_root >= 0 && !self.symlink_optout_allowed() {
            let (dfd, lf) = self.owner_walk_parent(path);
            if dfd < 0 {
                return -1;
            }
            let r = self.link_stat_at(dfd, &lf, st, false);
            let e = errno();
            unsafe { libc::close(dfd) };
            set_errno(e);
            return r;
        }
        if self.o.am_daemon != 0 && !self.am_chrooted && path.first() == Some(&b'/') && !self.symlink_optout_allowed() {
            let save = self.fs.operator_path_resolve;
            self.fs.operator_path_resolve = true;
            let (dfd, lf) = self.owner_walk_parent(path);
            self.fs.operator_path_resolve = save;
            if dfd < 0 {
                return -1;
            }
            if self.o.am_root >= 0 {
                let r = self.do_lstat_atfd(dfd, &lf, st);
                let e = errno();
                unsafe { libc::close(dfd) };
                set_errno(e);
                return r;
            }
            let lfd = self.do_open_atfd(dfd, &lf, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0);
            let e = errno();
            unsafe { libc::close(dfd) };
            if lfd < 0 {
                set_errno(e);
                return -1;
            }
            if self.do_fstat(lfd, st) < 0 {
                let e = errno();
                unsafe { libc::close(lfd) };
                set_errno(e);
                return -1;
            }
            let mut xst = zstat();
            if self.get_stat_xattr(None, lfd, st, Some(&mut xst)) == 0 {
                *st = xst;
            }
            unsafe { libc::close(lfd) };
            return 0;
        }
        if self.o.am_daemon != 0 && self.am_chrooted && self.module_dirlen != 0 && path.first() != Some(&b'/') && !self.symlink_optout_allowed() {
            if let Some(s) = path.iter().rposition(|&c| c == b'/') {
                if s >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return -1;
                }
                let dfd = self.secure_relative_dirfd(None, &path[..s]);
                if dfd < 0 {
                    return -1;
                }
                let r = self.link_stat_at(dfd, &path[s + 1..], st, false);
                let e = errno();
                unsafe { libc::close(dfd) };
                set_errno(e);
                return r;
            }
        }
        self.link_stat(path, st, false)
    }

    /// try_dests_reg(): -2 done, -1 nothing, else the basis-dir index (cmpbuf set).
    pub fn try_dests_reg(&mut self, fid: Fid, fname: &[u8], ndx: i32, cmpbuf: &mut Bytes, sx: &mut StatX, find_exact_for_existing: bool, itemizing: bool, mut code: i32) -> R<i32> {
        let real_st = sx.st;
        let mut best_match: i32 = -1;
        let mut match_level = 0;
        let nb = self.o.basis_dir.len();
        let mut j = 0usize;
        while j < nb {
            *cmpbuf = crate::util::pathjoin(&self.o.basis_dir[j], fname);
            let cb = cmpbuf.clone();
            if self.basis_link_stat(&cb, &mut sx.st) < 0 || !s_isreg(sx.st.st_mode as u32) {
                j += 1;
                continue;
            }
            if match_level == 0 {
                best_match = j as i32;
                match_level = 1;
            }
            let st = sx.st;
            if !self.quick_check_ok(FT_REG, &cb, fid, &st)? {
                j += 1;
                continue;
            }
            if match_level == 1 {
                best_match = j as i32;
                match_level = 2;
            }
            if self.unchanged_attrs(&cb, fid, sx)? {
                best_match = j as i32;
                match_level = 3;
                break;
            }
            sx.xattr = None;
            j += 1;
        }
        let got_nothing = |sx: &mut StatX| -> R<i32> {
            sx.st = real_st;
            Ok(-1)
        };
        if match_level == 0 {
            return got_nothing(sx);
        }
        let mut j = j as i32;
        if j != best_match {
            j = best_match;
            *cmpbuf = crate::util::pathjoin(&self.o.basis_dir[j as usize], fname);
            let cb = cmpbuf.clone();
            if self.basis_link_stat(&cb, &mut sx.st) < 0 {
                return got_nothing(sx);
            }
        }
        let cb = cmpbuf.clone();
        let mut try_a_copy = false;
        if match_level == 3 && self.o.alt_dest_type != COPY_DEST {
            if find_exact_for_existing {
                if self.o.alt_dest_type == LINK_DEST && real_st.st_dev == sx.st.st_dev && real_st.st_ino == sx.st.st_ino {
                    return Ok(-1);
                }
                if self.do_unlink_at(fname) < 0 && errno() != libc::ENOENT {
                    return got_nothing(sx);
                }
            }
            if self.o.alt_dest_type == LINK_DEST {
                let op = self.o.am_daemon == 0;
                if op {
                    self.fs.operator_path_resolve = true;
                }
                let hlok = self.hard_link_one(fid, fname, &cb, true);
                if op {
                    self.fs.operator_path_resolve = false;
                }
                if !hlok {
                    try_a_copy = true;
                } else {
                    if self.o.preserve_atimes != 0 {
                        self.set_file_attrs(fname, fid, Some(sx), None, 0)?;
                    }
                    if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                        let st = sx.st;
                        self.finish_hard_link(fid, fname, ndx, Some(&st), itemizing, code, j)?;
                    }
                    if self.gen.maybe_attrs_report == 0 && (self.info_gte(INFO_NAME, 2) || self.o.stdout_format_has_i > 1) {
                        self.itemize(&cb, fid, ndx, 1, sx, ITEM_LOCAL_CHANGE | ITEM_XNAME_FOLLOWS, 0, b"")?;
                    }
                }
            } else if itemizing {
                self.itemize(&cb, fid, ndx, 0, sx, 0, 0, b"")?;
            }
            if !try_a_copy {
                if self.info_gte(INFO_NAME, 2) && self.gen.maybe_attrs_report != 0 {
                    self.rprintf(FCLIENT, bfmt!("{} is uptodate\n", Bs(fname)));
                }
                return Ok(-2);
            }
        }
        if !try_a_copy && find_exact_for_existing {
            return got_nothing(sx);
        }
        if try_a_copy || match_level >= 2 {
            if self.o.dry_run == 0 && self.copy_altdest_file(&cb, fname, fid)? < 0 {
                if find_exact_for_existing {
                    return got_nothing(sx);
                }
                return Ok(-1);
            }
            if itemizing {
                self.itemize(&cb, fid, ndx, 0, sx, ITEM_LOCAL_CHANGE, 0, b"")?;
            }
            if self.gen.maybe_attrs_report != 0 && ((!itemizing && self.info_gte(INFO_NAME, 1) && match_level == 2) || (self.info_gte(INFO_NAME, 2) && match_level == 3)) {
                code = if match_level == 3 { FCLIENT } else { FINFO };
                self.rprintf(code, bfmt!("{}{}\n", Bs(fname), if match_level == 3 { " is uptodate" } else { "" }));
            }
            if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                let st = sx.st;
                self.finish_hard_link(fid, fname, ndx, Some(&st), itemizing, code, -1)?;
            }
            return Ok(-2);
        }
        Ok(FNAMECMP_BASIS_DIR_LOW as i32 + j)
    }

    /// try_dests_non(): -2 done, -3 matched but could not hard-link, -1 nothing, else j.
    pub fn try_dests_non(&mut self, fid: Fid, fname: &[u8], ndx: i32, cmpbuf: &mut Bytes, sx: &mut StatX, itemizing: bool, code: i32) -> R<i32> {
        let fmode = self.file(fid).mode;
        let ftype = get_file_type(fmode);
        if ftype == FT_REG || ftype == FT_UNSUPPORTED {
            self.rprintf(FERROR, bfmt!("internal: try_dests_non() called with invalid mode ({:o})\n", fmode as i32));
            bail!(RERR_UNSUPPORTED);
        }
        let mut best_match: i32 = -1;
        let mut match_level = 0;
        let nb = self.o.basis_dir.len();
        let mut j = 0usize;
        while j < nb {
            *cmpbuf = crate::util::pathjoin(&self.o.basis_dir[j], fname);
            let cb = cmpbuf.clone();
            if self.basis_link_stat(&cb, &mut sx.st) < 0 {
                j += 1;
                continue;
            }
            if ftype != get_file_type(sx.st.st_mode as u32) {
                j += 1;
                continue;
            }
            if match_level < 1 {
                match_level = 1;
                best_match = j as i32;
            }
            let st = sx.st;
            if !self.quick_check_ok(ftype, &cb, fid, &st)? {
                j += 1;
                continue;
            }
            if match_level < 2 {
                match_level = 2;
                best_match = j as i32;
            }
            if self.unchanged_attrs(&cb, fid, sx)? {
                match_level = 3;
                best_match = j as i32;
                break;
            }
            j += 1;
        }
        if match_level == 0 {
            return Ok(-1);
        }
        let mut j = j as i32;
        if j != best_match {
            j = best_match;
            *cmpbuf = crate::util::pathjoin(&self.o.basis_dir[j as usize], fname);
            let cb = cmpbuf.clone();
            if self.basis_link_stat(&cb, &mut sx.st) < 0 {
                return Ok(-1);
            }
        }
        let cb = cmpbuf.clone();
        if match_level == 3 {
            let mut cannot_hardlink = false;
            if self.o.alt_dest_type == LINK_DEST && !s_isdir(fmode) {
                if self.do_link_at(&cb, fname) < 0 {
                    cannot_hardlink = true;
                    match_level = 2;
                } else if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                    self.finish_hard_link(fid, fname, ndx, None, itemizing, code, -1)?;
                }
            } else {
                match_level = 2;
            }
            if itemizing && self.o.stdout_format_has_i != 0 && (self.info_gte(INFO_NAME, 2) || self.o.stdout_format_has_i > 1) {
                let chg = if self.o.alt_dest_type == COMPARE_DEST && ftype != FT_DIR {
                    0
                } else {
                    ITEM_LOCAL_CHANGE + if match_level == 3 { ITEM_XNAME_FOLLOWS } else { 0 }
                };
                self.itemize(&cb, fid, ndx, 0, sx, chg + ITEM_MATCHED, 0, b"")?;
            }
            if self.info_gte(INFO_NAME, 2) && self.gen.maybe_attrs_report != 0 {
                self.rprintf(FCLIENT, bfmt!("{}{} is uptodate\n", Bs(fname), if ftype == FT_DIR { "/" } else { "" }));
            }
            return Ok(if cannot_hardlink { -3 } else { -2 });
        }
        Ok(j)
    }

    pub fn list_file_entry(&mut self, fid: Fid) {
        let f = self.file(fid).clone();
        if !f.is_active() {
            return;
        }
        let mtime_str = crate::util::timestring(f.modtime);
        let size_width: usize = if self.o.human_readable != 0 { 14 } else { 11 };
        let mtime_width = 1 + mtime_str.len();
        let atime_width = if self.o.preserve_atimes != 0 { mtime_width } else { 0 };
        let name = self.f_name(&f);
        if self.o.missing_args == 2 && f.mode == 0 {
            let w = 10 + 1 + size_width + mtime_width + atime_width;
            self.rprintf(FINFO, bfmt!("{:<w$} {}\n", "*missing", Bs(&name), w = w));
        } else {
            let atime_str = if self.o.preserve_atimes != 0 && !s_isdir(f.mode) { crate::util::timestring(f.atime) } else { String::new() };
            let perm = crate::util::permstring(f.mode);
            let (arrow, lnk): (&str, Bytes) = if self.o.preserve_links != 0 && s_islnk(f.mode) {
                (" -> ", f.symlink.clone().unwrap_or_default())
            } else {
                ("", Vec::new())
            };
            let hn = self.human_num(f.len);
            self.rprintf(
                FINFO,
                bfmt!("{} {:>sw$} {}{:>aw$}{:>cw$} {}{}{}\n", Bs(&perm), hn, mtime_str, atime_str, "", Bs(&name), arrow, Bs(&lnk), sw = size_width, aw = atime_width, cw = 0),
            );
        }
    }

    pub fn is_below(&mut self, fid: Fid, subtree: Fid) -> bool {
        let (d1, d2) = (self.file(fid).depth, self.file(subtree).depth);
        if d1 <= d2 {
            return false;
        }
        if !self.gen.implied_dirs_are_missing {
            return true;
        }
        let (a, b) = (self.file(fid).clone(), self.file(subtree).clone());
        self.f_name_has_prefix(&a, &b)
    }

    // ---- per-entry ops on the entry's held dir fd ----

    pub fn gen_entry_stat(&mut self, fname: &[u8], fid: Fid, st: &mut Stat, follow_dirlinks: bool) -> i32 {
        let dn = self.fdirname(fid);
        if self.o.am_root >= 0 {
            let dfd = self.held_dfd_for(fname, dn.as_deref());
            if dfd >= 0 {
                return self.link_stat_at(dfd, leaf(fname), st, follow_dirlinks);
            }
        }
        self.link_stat(fname, st, follow_dirlinks)
    }

    pub fn gen_entry_mkdir(&mut self, fname: &[u8], fid: Fid, mode: u32) -> i32 {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(fname, dn.as_deref());
        if dfd >= 0 {
            return self.do_mkdir_atfd(dfd, leaf(fname), mode);
        }
        self.do_mkdir_at(fname, mode)
    }

    pub fn gen_entry_chmod(&mut self, fname: &[u8], fid: Fid, mode: u32) -> i32 {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(fname, dn.as_deref());
        if dfd >= 0 {
            return self.do_chmod_atfd(dfd, leaf(fname), mode);
        }
        self.do_chmod_at(fname, mode)
    }

    pub fn gen_entry_set_times(&mut self, fname: &[u8], fid: Fid, st: &Stat) {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(fname, dn.as_deref());
        if dfd >= 0 && self.set_times_at(dfd, leaf(fname), st) != -2 {
            return;
        }
        self.set_times(fname, st);
    }

    fn gen_entry_symlink(&mut self, slnk: &[u8], path: &[u8], fid: Fid) -> i32 {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(path, dn.as_deref());
        if dfd >= 0 {
            return self.do_symlink_atfd(slnk, dfd, leaf(path));
        }
        self.do_symlink_at(slnk, path)
    }

    fn gen_entry_mknod(&mut self, path: &[u8], fid: Fid, mode: u32, rdev: u64) -> i32 {
        if !s_issock(mode) {
            let dn = self.fdirname(fid);
            let dfd = self.held_dfd_for(path, dn.as_deref());
            if dfd >= 0 {
                // mknodat() exists here, so there is no unconfined fallback.
                return self.do_mknod_atfd(dfd, leaf(path), mode, rdev);
            }
        }
        self.do_mknod_at(path, mode, rdev)
    }

    fn gen_entry_unlink(&mut self, path: &[u8], fid: Fid) -> i32 {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(path, dn.as_deref());
        if dfd >= 0 {
            return self.do_unlink_atfd(dfd, leaf(path), 0);
        }
        self.do_unlink_at(path)
    }

    fn gen_entry_rename(&mut self, opath: &[u8], npath: &[u8], fid: Fid) -> i32 {
        let dn = self.fdirname(fid);
        let od = self.held_dfd_for(opath, dn.as_deref());
        let nd = self.held_dfd_for(npath, dn.as_deref());
        if od >= 0 && nd >= 0 {
            return self.do_rename_atfd(od, leaf(opath), nd, leaf(npath));
        }
        self.do_rename_at(opath, npath)
    }

    /// gen_entry_copy_xattrs(): copy a basis item's xattrs through held fds.
    pub fn gen_entry_copy_xattrs(&mut self, src: &[u8], fname: &[u8], fid: Fid) -> i32 {
        let dn = self.fdirname(fid);
        let dfd = self.held_dfd_for(fname, dn.as_deref());
        let fmode = self.file(fid).mode;
        let odir = if s_isdir(fmode) { libc::O_DIRECTORY } else { 0 };
        let mut xfd = -1;
        let mut sfd = -1;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        if dfd >= 0 {
            let c = cstr(leaf(fname));
            xfd = unsafe { libc::openat(dfd, c.as_ptr(), flags) };
            if xfd < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("gen_entry_copy_xattrs: openat({}) failed", Bs(&ff)));
                return -1;
            }
        } else if self.secure_relpath_active() {
            xfd = self.secure_relative_open(None, fname, flags | odir, 0);
            if xfd < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("gen_entry_copy_xattrs: secure open of {} failed", Bs(&ff)));
                return -1;
            }
        }
        if self.secure_relpath_active() && !src.is_empty() && !self.symlink_optout_allowed() {
            if src[0] != b'/' {
                sfd = self.secure_relative_open(None, src, libc::O_RDONLY | libc::O_NOFOLLOW | odir, 0);
            } else {
                let save = self.fs.operator_path_resolve;
                self.fs.operator_path_resolve = true;
                let (sdfd, lf) = self.owner_walk_parent(src);
                self.fs.operator_path_resolve = save;
                if sdfd >= 0 {
                    let c = cstr(&lf);
                    sfd = unsafe { libc::openat(sdfd, c.as_ptr(), flags | odir) };
                    let e = errno();
                    unsafe { libc::close(sdfd) };
                    set_errno(e);
                }
            }
            if sfd < 0 {
                let e = errno();
                let ff = self.full_fname(src);
                self.rsyserr(FERROR_XFER, e, &bfmt!("gen_entry_copy_xattrs: secure open of basis {} failed", Bs(&ff)));
                if xfd >= 0 {
                    unsafe { libc::close(xfd) };
                }
                return -1;
            }
        }
        let r = self.copy_xattrs(src, sfd, fname, xfd);
        if sfd >= 0 {
            unsafe { libc::close(sfd) };
        }
        if xfd >= 0 {
            unsafe { libc::close(xfd) };
        }
        r
    }

    /// atomic_create(): make a symlink, hard link or device, replacing what's there
    /// through a temp name and a rename.
    pub fn atomic_create(&mut self, fid: Fid, fname: &[u8], slnk: Option<&[u8]>, hlnk: Option<&[u8]>, rdev: (u32, u32), sx: &mut StatX, del_for_flag: i32) -> R<bool> {
        let dir_in_the_way = del_for_flag != 0 && s_isdir(sx.st.st_mode as u32);
        let mut tmpname: Option<Bytes> = None;
        let skip_atomic = if del_for_flag == 0 || dir_in_the_way || self.o.tmpdir.is_some() {
            true
        } else {
            tmpname = self.get_tmpname(fname, true);
            tmpname.is_none()
        };
        if del_for_flag != 0 {
            if self.o.make_backups > 0 && !dir_in_the_way {
                if self.make_backup(fname, skip_atomic)? == 0 {
                    return Ok(false);
                }
            } else if skip_atomic {
                let del_opts = if self.o.delete_mode != 0 || self.o.force_delete != 0 { DEL_RECURSE } else { 0 };
                if self.delete_item(fname, sx.st.st_mode as u32, del_opts | del_for_flag)? != DR_SUCCESS {
                    return Ok(false);
                }
            }
        }
        let create_name: Bytes = if skip_atomic { fname.to_vec() } else { tmpname.clone().unwrap() };
        if let Some(sl) = slnk {
            if self.gen_entry_symlink(sl, &create_name, fid) < 0 {
                let e = errno();
                let ff = self.full_fname(&create_name);
                self.rsyserr(FERROR_XFER, e, &bfmt!("symlink {} -> \"{}\" failed", Bs(&ff), Bs(sl)));
                return Ok(false);
            }
        } else if let Some(hl) = hlnk {
            if !self.hard_link_one(fid, &create_name, hl, false) {
                return Ok(false);
            }
        } else {
            let mode = self.file(fid).mode;
            if self.gen_entry_mknod(&create_name, fid, mode, makedev(rdev.0, rdev.1)) < 0 {
                let e = errno();
                if s_issock(mode) && (e == libc::EOPNOTSUPP || e == libc::ENOSYS) {
                    let ff = self.full_fname(&create_name);
                    self.rprintf(FWARNING, bfmt!("skipping socket (creation unsupported here): {}\n", Bs(&ff)));
                    return Ok(false);
                }
                let ff = self.full_fname(&create_name);
                self.rsyserr(FERROR_XFER, e, &bfmt!("mknod {} failed", Bs(&ff)));
                return Ok(false);
            }
        }
        if !skip_atomic {
            let t = tmpname.unwrap();
            if self.gen_entry_rename(&t, fname, fid) < 0 {
                let e = errno();
                let ft = self.full_fname(&t);
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("rename {} -> \"{}\" failed", Bs(&ft), Bs(&ff)));
                self.gen_entry_unlink(&t, fid);
                return Ok(false);
            }
        }
        Ok(true)
    }
}
