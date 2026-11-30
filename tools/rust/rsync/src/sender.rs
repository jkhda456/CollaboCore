//! sender.c: the sending side — confined opens of the source files, receiving the
//! generator's block checksums, --remove-source-files, and send_files() (its main loop).

use crate::checksum::{SumBuf, SumStruct};
use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::syscall::zstat;
use crate::{bail, bfmt};

#[derive(Clone, Default)]
pub struct SendState {}

fn split_dir(p: &[u8]) -> (&[u8], &[u8]) {
    match p.iter().rposition(|&c| c == b'/') {
        Some(s) => (&p[..s], &p[s + 1..]),
        None => (b"", p),
    }
}

impl Rs {
    /// The module subdir that a relative pathname is under ("" for an absolute one).
    fn orig_subdir(&self, path: &[u8]) -> Bytes {
        if path.first() == Some(&b'/') {
            return Vec::new();
        }
        let od = self.fl.orig_dir.clone().unwrap_or_default();
        od.get(self.module_dirlen..).map(|s| s.to_vec()).unwrap_or_default()
    }

    /// secure_sender_parent_fd(): (dir fd, leaf); fd -1 with errno 0 means "use the path".
    fn secure_sender_parent_fd(&mut self, fid: Fid, fname: &[u8]) -> (i32, Bytes) {
        if fname.is_empty() || self.symlink_optout_allowed() {
            set_errno(0);
            return (-1, Vec::new());
        }
        if self.filesfrom_owner_walk_active() {
            return self.owner_walk_parent(fname);
        }
        let md = self.module_dir.clone();
        if self.o.am_daemon == 0 || md.as_ref().map_or(true, |m| m.first() != Some(&b'/')) {
            let (dir, bname) = split_dir(fname);
            let bname = bname.to_vec();
            if fname.contains(&b'/') {
                if dir.len() >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return (-1, bname);
                }
                if fname[0] == b'/' {
                    let mut rel = dir;
                    while rel.first() == Some(&b'/') {
                        rel = &rel[1..];
                    }
                    return (self.secure_relative_dirfd(Some(b"/"), rel), bname);
                }
                let dfd = self.held_dir_path_fd(None, Some(dir));
                if dfd >= 0 {
                    return (unsafe { libc::dup(dfd) }, bname);
                }
                if errno() != 0 {
                    return (-1, bname);
                }
                return (self.secure_relative_dirfd(None, dir), bname);
            }
            set_errno(0);
            return (-1, bname);
        }
        let md = md.unwrap();
        let path: Bytes = self.file(fid).pathname.as_ref().map(|p| (**p).clone()).unwrap_or_default();
        let mut sp = self.orig_subdir(&path);
        sp.insert(0, b'/');
        sp.push(b'/');
        sp.extend_from_slice(&path);
        if !path.is_empty() {
            sp.push(b'/');
        }
        sp.extend_from_slice(fname);
        if sp.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return (-1, Vec::new());
        }
        let mut relp: &[u8] = &sp;
        while relp.first() == Some(&b'/') {
            relp = &relp[1..];
        }
        let dfd = match relp.iter().rposition(|&c| c == b'/') {
            Some(s) => self.secure_relative_dirfd(Some(&md), &relp[..s]),
            None => self.secure_relative_dirfd(Some(&md), b""),
        };
        let bname = split_dir(fname).1.to_vec();
        if dfd >= 0 {
            unsafe {
                let fl = libc::fcntl(dfd, libc::F_GETFD);
                if fl >= 0 {
                    libc::fcntl(dfd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                }
            }
        }
        (dfd, bname)
    }

    /// sender_open_confined(): open beneath anchor through the held ancestor dir fds.
    fn sender_open_confined(&mut self, anchor: Option<&[u8]>, relpath: &[u8], mut flags: i32) -> i32 {
        let (dir, bname) = split_dir(relpath);
        if relpath.contains(&b'/') && dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        let dfd = self.held_dir_path_fd(anchor, Some(dir));
        if dfd < 0 {
            return self.secure_relative_open(anchor, relpath, flags | libc::O_NOFOLLOW, 0);
        }
        let c = cstr(bname);
        unsafe { libc::openat(dfd, c.as_ptr(), flags | libc::O_NOFOLLOW, 0) }
    }

    /// sender_open_copylinks_confined(): follow in-tree symlinks for -L/-k and friends,
    /// refusing a target outside the anchor.
    fn sender_open_copylinks_confined(&mut self, anchor: Option<&[u8]>, relpath: &[u8]) -> i32 {
        let extra = if self.o.open_noatime != 0 { libc::O_NOATIME } else { 0 };
        if relpath.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let mut cur: Bytes = relpath.to_vec();
        for _ in 0..32 {
            let (dir, bname) = {
                let (d, b) = split_dir(&cur);
                (d.to_vec(), b.to_vec())
            };
            let md = self.module_dir.clone();
            let pdfd = if self.o.am_daemon != 0 && self.module_dirfd >= 0 && md.is_some() && anchor.is_some() && anchor == md.as_deref() {
                let mdf = self.module_dirfd;
                self.secure_relative_dirfd_at_beneath(mdf, &dir)
            } else {
                self.secure_relative_dirfd(anchor, &dir)
            };
            if pdfd < 0 {
                return -1;
            }
            match self.do_readlink_atfd(pdfd, &bname, MAXPATHLEN - 1) {
                None => {
                    let e = errno();
                    let fd = if e == libc::EINVAL {
                        let c = cstr(&bname);
                        unsafe { libc::openat(pdfd, c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | extra, 0) }
                    } else {
                        -1
                    };
                    let e2 = errno();
                    unsafe { libc::close(pdfd) };
                    set_errno(if e != libc::EINVAL { e } else { e2 });
                    return fd;
                }
                Some(tgt) => {
                    unsafe { libc::close(pdfd) };
                    if tgt.first() == Some(&b'/') {
                        set_errno(libc::ELOOP);
                        return -1;
                    }
                    let mut n = dir.clone();
                    if !dir.is_empty() {
                        n.push(b'/');
                    }
                    n.extend_from_slice(&tgt);
                    if n.len() >= MAXPATHLEN {
                        set_errno(libc::ENAMETOOLONG);
                        return -1;
                    }
                    cur = n;
                }
            }
        }
        set_errno(libc::ELOOP);
        -1
    }

    /// receive_sums(): the generator's block checksums for one file.
    fn receive_sums(&mut self, f: i32) -> R<SumStruct> {
        let lull_mod = if self.protocol_version >= 31 { 0 } else { self.io.allowed_lull * 5 };
        let mut s = self.read_sum_head(f)?;
        s.sums = Vec::new();
        if self.debug_gte(DEBUG_DELTASUM, 3) {
            let c = self.big_num(s.count as i64);
            self.rprintf(FINFO, bfmt!("count={} n={} rem={}\n", c, s.blength, s.remainder));
        }
        if self.o.append_mode > 0 {
            s.flength = s.count as i64 * s.blength as i64;
            if s.remainder != 0 {
                s.flength -= (s.blength - s.remainder) as i64;
            }
            return Ok(s);
        }
        if s.count == 0 {
            return Ok(s);
        }
        let xl = self.xfer_sum_len;
        s.sums = vec![SumBuf::default(); s.count as usize];
        s.sum2_array = vec![0u8; s.count as usize * xl];
        let mut offset: i64 = 0;
        for i in 0..s.count {
            let iu = i as usize;
            s.sums[iu].sum1 = self.read_int(f)? as u32;
            let d = self.read_vec(f, s.s2length as usize)?;
            s.sum2_array[iu * xl..iu * xl + d.len()].copy_from_slice(&d);
            s.sums[iu].offset = offset;
            s.sums[iu].flags = 0;
            s.sums[iu].len = if i == s.count - 1 && s.remainder != 0 { s.remainder } else { s.blength };
            offset += s.sums[iu].len as i64;
            if lull_mod != 0 && i % lull_mod == 0 {
                self.maybe_send_keepalive(crate::io::now(), 1)?;
            }
            if self.debug_gte(DEBUG_DELTASUM, 3) {
                let o = self.big_num(s.sums[iu].offset);
                self.rprintf(FINFO, bfmt!("chunk[{}] len={} offset={} sum1={:08x}\n", i, s.sums[iu].len, o, s.sums[iu].sum1));
            }
        }
        s.flength = offset;
        Ok(s)
    }

    /// successful_send(): --remove-source-files, after the receiver confirmed the file.
    pub fn successful_send(&mut self, ndx: i32) -> R<()> {
        if self.o.remove_source_files == 0 {
            return Ok(());
        }
        let fl = self.flist_for_ndx(ndx, "successful_send")?;
        if ndx < self.flists[fl].ndx_start {
            bail!(RERR_PROTOCOL);
        }
        let fid = self.flists[fl].files[(ndx - self.flists[fl].ndx_start) as usize];
        if !self.change_pathname(Some(fid), None, false)? {
            return Ok(());
        }
        let fname = self.f_name_id(fid);
        let (dfd, bname) = self.secure_sender_parent_fd(fid, &fname);
        let secure_errno = if dfd < 0 { errno() } else { 0 };
        let fail = |me: &mut Rs, op: &str, e: i32, dfd: i32| {
            if e == libc::ENOENT {
                me.rprintf(FINFO, bfmt!("sender file already removed: {}\n", Bs(&fname)));
            } else {
                me.rsyserr(FERROR_XFER, e, &bfmt!("sender failed to {} {}", op, Bs(&fname)));
            }
            if dfd >= 0 {
                unsafe { libc::close(dfd) };
            }
        };
        if dfd < 0 && secure_errno != 0 {
            fail(self, "secure-open-parent", secure_errno, dfd);
            return Ok(());
        }
        let mut st = zstat();
        let cl = self.o.copy_links != 0;
        let r = if dfd >= 0 {
            if cl {
                self.do_stat_atfd(dfd, &bname, &mut st)
            } else {
                self.do_lstat_atfd(dfd, &bname, &mut st)
            }
        } else if cl {
            self.do_stat(&fname, &mut st)
        } else {
            self.do_lstat(&fname, &mut st)
        };
        if r < 0 {
            let e = errno();
            fail(self, "re-lstat", e, dfd);
            return Ok(());
        }
        if self.local_server {
            let b = self.io.num_dev_ino_buf;
            if st.st_dev as i64 == crate::io::ival64(&b, 4) && st.st_ino as i64 == crate::io::ival64(&b, 12) {
                self.rprintf(FERROR_XFER, bfmt!("ERROR: Skipping sender remove of destination file: {}\n", Bs(&fname)));
                if dfd >= 0 {
                    unsafe { libc::close(dfd) };
                }
                return Ok(());
            }
        }
        let (flen, fmod, fnsec, fflags) = {
            let f = self.file(fid);
            (f.len, f.modtime, f.mod_nsec, f.flags)
        };
        let nsec_bump = fflags & FLAG_MOD_NSEC != 0;
        if st.st_size as i64 != flen || st.st_mtime as i64 != fmod || (nsec_bump && st.st_mtime_nsec as u32 != fnsec) {
            self.rprintf(FERROR_XFER, bfmt!("ERROR: Skipping sender remove for changed file: {}\n", Bs(&fname)));
            if dfd >= 0 {
                unsafe { libc::close(dfd) };
            }
            return Ok(());
        }
        let r = if dfd >= 0 { self.do_unlink_atfd(dfd, &bname, 0) } else { self.do_unlink(&fname) };
        if r < 0 {
            let e = errno();
            fail(self, "remove", e, dfd);
            return Ok(());
        }
        if self.info_gte(INFO_REMOVE, 1) {
            self.rprintf(FINFO, bfmt!("sender removed {}\n", Bs(&fname)));
        }
        if dfd >= 0 {
            unsafe { libc::close(dfd) };
        }
        Ok(())
    }

    fn write_ndx_and_attrs(&mut self, f_out: i32, ndx: i32, iflags: i32, fname: &[u8], fid: Fid, fnamecmp_type: u8, xname: Option<&[u8]>) -> R<()> {
        self.write_ndx(f_out, ndx)?;
        if self.protocol_version < 29 {
            return Ok(());
        }
        self.write_shortint(f_out, iflags as u16)?;
        if iflags & ITEM_BASIS_TYPE_FOLLOWS != 0 {
            self.write_byte(f_out, fnamecmp_type)?;
        }
        if iflags & ITEM_XNAME_FOLLOWS != 0 {
            self.write_vstring(f_out, xname.unwrap_or(b""))?;
        }
        if self.o.preserve_xattrs != 0
            && iflags & ITEM_REPORT_XATTR != 0
            && self.o.do_xfers != 0
            && !(self.compat.want_xattr_optim && bits_set(iflags as u32, (ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE) as u32))
        {
            self.send_xattr_request(Some(fname), fid, f_out)?;
        }
        Ok(())
    }

    fn count_created(&mut self, fid: Fid) {
        let m = self.file(fid).mode;
        self.stats.created_files += 1;
        if s_isreg(m) {
        } else if s_isdir(m) {
            self.stats.created_dirs += 1;
        } else if s_islnk(m) {
            self.stats.created_symlinks += 1;
        } else if is_device(m) {
            self.stats.created_devices += 1;
        } else {
            self.stats.created_specials += 1;
        }
    }

    /// send_files(): the sender's main loop.
    pub fn send_files(&mut self, f_in: i32, f_out: i32) -> R<()> {
        let mut phase = 0;
        let max_phase = if self.protocol_version >= 29 { 2 } else { 1 };
        let itemizing = if self.o.am_server != 0 { self.o.logfile_format_has_i != 0 } else { self.o.stdout_format_has_i != 0 };
        let log_code = if self.o.log_before_transfer != 0 { FLOG } else { FINFO };
        let f_xfer = if self.o.write_batch < 0 { self.batch_fd } else { f_out };
        let save_io_error = self.io_error;
        if self.debug_gte(DEBUG_SEND, 1) {
            self.rprintf(FINFO, b"send_files starting\n".to_vec());
        }
        if self.o.whole_file < 0 {
            self.o.whole_file = 0;
        }
        self.progress_init();
        loop {
            if self.inc_recurse {
                self.send_extra_file_list(f_out, MIN_FILECNT_LOOKAHEAD)?;
                self.extra_flist_sending_enabled = !self.flist_eof;
            }
            let na = self.read_ndx_and_attrs(f_in, f_out);
            self.extra_flist_sending_enabled = false;
            let na = na?;
            let ndx = na.ndx;
            let iflags = na.iflags;
            let fnamecmp_type = na.fnamecmp_type;
            let xname = na.xname.clone();
            if ndx == NDX_DONE {
                if self.o.am_server == 0 && self.cur_flist < self.flists.len() {
                    self.set_current_file_index(None, 0);
                    if self.info_gte(INFO_PROGRESS, 2) {
                        self.end_progress(0)?;
                    }
                }
                if self.inc_recurse && !self.flists.is_empty() {
                    self.file_old_total -= self.flists[0].used();
                    self.flist_free_first();
                    if !self.flists.is_empty() {
                        if self.cur_flist == 0 {
                            self.file_old_total = self.flists[0].used();
                        }
                        self.write_ndx(f_out, NDX_DONE)?;
                        continue;
                    }
                }
                phase += 1;
                if phase > max_phase {
                    break;
                }
                if self.debug_gte(DEBUG_SEND, 1) {
                    self.rprintf(FINFO, bfmt!("send_files phase={}\n", phase));
                }
                self.write_ndx(f_out, NDX_DONE)?;
                continue;
            }
            if self.inc_recurse {
                self.send_extra_file_list(f_out, MIN_FILECNT_LOOKAHEAD)?;
            }
            let c = self.cur_flist;
            let fid = if ndx - self.flists[c].ndx_start >= 0 {
                self.flists[c].files[(ndx - self.flists[c].ndx_start) as usize]
            } else {
                let pn = self.flists[c].parent_ndx;
                if pn < 0 || pn >= self.dir_flist().used() {
                    bail!(RERR_PROTOCOL);
                }
                self.dir_flist().files[pn as usize]
            };
            if !self.file(fid).is_active() {
                self.rprintf(FERROR, bfmt!("rsync: refusing transfer of cleared file index {}\n", ndx));
                bail!(RERR_PROTOCOL);
            }
            let (path, slash): (Bytes, &str) = match self.file(fid).pathname.as_ref() {
                Some(p) => ((**p).clone(), "/"),
                None => (Vec::new(), ""),
            };
            if !self.change_pathname(Some(fid), None, false)? {
                continue;
            }
            let fname = self.f_name_id(fid);
            if self.debug_gte(DEBUG_SEND, 1) {
                self.rprintf(FINFO, bfmt!("send_files({}, {}{}{})\n", ndx, Bs(&path), slash, Bs(&fname)));
            }
            if self.o.preserve_xattrs != 0
                && iflags & ITEM_REPORT_XATTR != 0
                && self.o.do_xfers != 0
                && !(self.compat.want_xattr_optim && bits_set(iflags as u32, (ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE) as u32))
            {
                self.recv_xattr_request(fid, f_in)?;
            }
            if iflags & ITEM_TRANSFER == 0 {
                let f = self.file(fid).clone();
                self.maybe_log_item(&f, iflags, itemizing, xname.as_deref().unwrap_or(b""))?;
                self.write_ndx_and_attrs(f_out, ndx, iflags, &fname, fid, fnamecmp_type, xname.as_deref())?;
                if iflags & ITEM_IS_NEW != 0 {
                    self.count_created(fid);
                }
                continue;
            }
            if phase == 2 {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("got transfer request in phase 2 [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            if self.file(fid).flags & FLAG_FILE_SENT != 0 {
                if self.io.csum_length == SHORT_SUM_LENGTH {
                    self.o.make_backups = -self.o.make_backups;
                    self.o.append_mode = -self.o.append_mode;
                    self.io.csum_length = SUM_LENGTH;
                }
            } else {
                if self.io.csum_length != SHORT_SUM_LENGTH {
                    self.o.make_backups = -self.o.make_backups;
                    self.o.append_mode = -self.o.append_mode;
                    self.io.csum_length = SHORT_SUM_LENGTH;
                }
                if iflags & ITEM_IS_NEW != 0 {
                    self.stats.created_files += 1;
                }
            }
            self.mat.updating_basis_file = (self.compat.inplace_partial && fnamecmp_type == FNAMECMP_PARTIAL_DIR)
                || (self.o.inplace != 0 && if self.protocol_version >= 29 { fnamecmp_type == FNAMECMP_FNAME } else { self.o.make_backups <= 0 });
            if self.o.am_server == 0 {
                self.set_current_file_index(Some(fid), ndx);
            }
            self.stats.xferred_files += 1;
            self.stats.total_transferred_size += self.file(fid).len;
            self.remember_initial_stats();
            if self.o.do_xfers == 0 {
                let f = self.file(fid).clone();
                self.log_item(FCLIENT, &f, iflags, None)?;
                self.write_ndx_and_attrs(f_out, ndx, iflags, &fname, fid, fnamecmp_type, xname.as_deref())?;
                continue;
            }
            let mut s = self.receive_sums(f_in)?;
            let copyish = self.o.copy_links != 0 || self.o.copy_unsafe_links != 0 || self.o.copy_dirlinks != 0 || self.o.insecure_links != 0;
            let fd: i32 = if self.symlink_optout_allowed() {
                self.do_open_checklinks(&fname)
            } else if self.secure_relpath_active() {
                let mut sp = self.orig_subdir(&path);
                sp.insert(0, b'/');
                sp.push(b'/');
                sp.extend_from_slice(&path);
                sp.extend_from_slice(slash.as_bytes());
                sp.extend_from_slice(&fname);
                if sp.len() >= MAXPATHLEN {
                    self.io_error |= IOERR_GENERAL;
                    self.rprintf(FERROR_XFER, bfmt!("path too long: {}{}{}\n", Bs(&path), slash, Bs(&fname)));
                    if self.protocol_version >= 30 {
                        self.send_msg_int(MSG_NO_SEND, ndx)?;
                    }
                    continue;
                }
                let mut relp: &[u8] = &sp;
                while relp.first() == Some(&b'/') {
                    relp = &relp[1..];
                }
                let relp = relp.to_vec();
                let md = self.module_dir.clone();
                if copyish {
                    self.sender_open_copylinks_confined(md.as_deref(), &relp)
                } else {
                    self.sender_open_confined(md.as_deref(), &relp, libc::O_RDONLY)
                }
            } else if !copyish {
                if self.o.files_from.is_some() {
                    self.do_open_checklinks(&fname)
                } else {
                    let (fd, matched) = self.open_sender_source_path(&fname, libc::O_RDONLY | libc::O_NOFOLLOW);
                    if matched {
                        fd
                    } else if fname.first() == Some(&b'/') {
                        let mut relp: &[u8] = &fname;
                        while relp.first() == Some(&b'/') {
                            relp = &relp[1..];
                        }
                        let relp = relp.to_vec();
                        self.sender_open_confined(Some(b"/"), &relp, libc::O_RDONLY)
                    } else {
                        self.sender_open_confined(None, &fname, libc::O_RDONLY)
                    }
                }
            } else {
                self.do_open_checklinks(&fname)
            };
            if fd == -1 {
                let e = errno();
                let ff = self.full_fname(&fname);
                if e == libc::ENOENT {
                    let c = if self.o.am_daemon != 0 && self.protocol_version < 28 { FERROR } else { FWARNING };
                    self.io_error |= IOERR_VANISHED;
                    self.rprintf(c, bfmt!("file has vanished: {}\n", Bs(&ff)));
                } else {
                    self.io_error |= IOERR_GENERAL;
                    self.rsyserr(FERROR_XFER, e, &bfmt!("send_files failed to open {}", Bs(&ff)));
                }
                if self.protocol_version >= 30 {
                    self.send_msg_int(MSG_NO_SEND, ndx)?;
                }
                continue;
            }
            let mut st = zstat();
            if self.do_fstat(fd, &mut st) != 0 {
                let e = errno();
                self.io_error |= IOERR_GENERAL;
                self.rsyserr(FERROR_XFER, e, b"fstat failed");
                unsafe { libc::close(fd) };
                bail!(RERR_FILEIO);
            }
            if is_device(st.st_mode as u32) {
                if self.o.copy_devices == 0 {
                    self.rprintf(FERROR, b"attempt to copy device contents without --copy-devices\n".to_vec());
                    bail!(RERR_PROTOCOL);
                }
                if st.st_size == 0 {
                    st.st_size = self.get_device_size(fd, &fname) as _;
                }
            }
            if self.o.append_mode > 0 && (st.st_size as i64) < self.file(fid).len {
                let ff = self.full_fname(&fname);
                self.rprintf(FWARNING, bfmt!("skipped diminished file: {}\n", Bs(&ff)));
                unsafe { libc::close(fd) };
                if self.protocol_version >= 30 {
                    self.send_msg_int(MSG_NO_SEND, ndx)?;
                }
                continue;
            }
            let size = st.st_size as i64;
            let mut mbuf = if size != 0 {
                let rs = (s.blength * 3).max(MAX_MAP_SIZE);
                Some(crate::fileio::map_file(fd, size, rs, s.blength))
            } else {
                None
            };
            if self.debug_gte(DEBUG_DELTASUM, 2) {
                let b = self.big_num(size);
                self.rprintf(FINFO, bfmt!("send_files mapped {}{}{} of size {}\n", Bs(&path), slash, Bs(&fname), b));
            }
            self.write_ndx_and_attrs(f_out, ndx, iflags, &fname, fid, fnamecmp_type, xname.as_deref())?;
            self.write_sum_head(f_xfer, Some(&s))?;
            if self.debug_gte(DEBUG_DELTASUM, 2) {
                self.rprintf(FINFO, bfmt!("calling match_sums {}{}{}\n", Bs(&path), slash, Bs(&fname)));
            }
            if self.o.log_before_transfer != 0 {
                let f = self.file(fid).clone();
                self.log_item(FCLIENT, &f, iflags, None)?;
            } else if self.o.am_server == 0 && self.info_gte(INFO_NAME, 1) && self.info_eq(INFO_PROGRESS, 1) {
                self.rprintf(FCLIENT, bfmt!("{}\n", Bs(&fname)));
            }
            self.set_compression(&fname);
            self.match_sums(f_xfer, &mut s, mbuf.as_mut(), size)?;
            if self.info_gte(INFO_PROGRESS, 1) {
                self.end_progress(size)?;
            } else if crate::rs::want_progress_now() {
                self.instant_progress(&fname)?;
            }
            let f = self.file(fid).clone();
            self.log_item(log_code, &f, iflags, None)?;
            if let Some(m) = &mbuf {
                let j = m.status;
                if j != 0 {
                    self.io_error |= IOERR_GENERAL;
                    let ff = self.full_fname(&fname);
                    self.rsyserr(FERROR_XFER, j, &bfmt!("read errors mapping {}", Bs(&ff)));
                }
            }
            unsafe { libc::close(fd) };
            if self.debug_gte(DEBUG_SEND, 1) {
                self.rprintf(FINFO, bfmt!("sender finished {}{}{}\n", Bs(&path), slash, Bs(&fname)));
            }
            self.file_mut(fid).flags |= FLAG_FILE_SENT;
        }
        if self.o.make_backups < 0 {
            self.o.make_backups = -self.o.make_backups;
        }
        if self.io_error != save_io_error && self.protocol_version >= 30 {
            let e = self.io_error;
            self.send_msg_int(MSG_IO_ERROR, e)?;
        }
        if self.debug_gte(DEBUG_SEND, 1) {
            self.rprintf(FINFO, b"send files finished\n".to_vec());
        }
        self.clear_sender_source_roots();
        self.match_report();
        self.write_ndx(f_out, NDX_DONE)
    }
}
