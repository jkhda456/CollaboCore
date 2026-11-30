//! rsync.c: per-file attribute setting, finishing a transfer, the protected-args send,
//! and reading an index with its item flags.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::syscall::{zstat, Stat};
use crate::{bail, bfmt};

const UPDATED_OWNER: i32 = 1 << 0;
const UPDATED_GROUP: i32 = 1 << 1;
const UPDATED_MTIME: i32 = 1 << 2;
const UPDATED_ATIME: i32 = 1 << 3;
const UPDATED_ACLS: i32 = 1 << 4;
const UPDATED_MODE: i32 = 1 << 5;

/// stat_x: a stat plus the ACL/xattr data read for it.
#[derive(Clone)]
pub struct StatX {
    pub st: Stat,
    pub crtime: i64,
    pub acc_acl: Option<Box<crate::acls::RsyncAcl>>,
    pub def_acl: Option<Box<crate::acls::RsyncAcl>>,
    pub xattr: Option<crate::xattrs::XattrList>,
}

impl Default for StatX {
    fn default() -> Self {
        StatX { st: zstat(), crtime: 0, acc_acl: None, def_acl: None, xattr: None }
    }
}

impl StatX {
    pub fn acl_ready(&self) -> bool {
        self.acc_acl.is_some()
    }
    pub fn free_acl(&mut self) {
        self.acc_acl = None;
        self.def_acl = None;
    }
}

/// read_ndx_and_attrs() result.
pub struct NdxAttrs {
    pub ndx: i32,
    pub iflags: i32,
    pub fnamecmp_type: u8,
    /// None when no name followed (C's len -1).
    pub xname: Option<Bytes>,
}

/// dest_mode(): the permissions for a file when --perms is off.
pub fn dest_mode(flist_mode: u32, stat_mode: u32, dflt_perms: u32, exists: bool, preserve_executability: bool) -> u32 {
    if exists {
        let mut new_mode = (flist_mode & !CHMOD_BITS) | (stat_mode & CHMOD_BITS);
        if preserve_executability && s_isreg(flist_mode) {
            if flist_mode & 0o111 == 0 {
                new_mode &= !0o111;
            } else if stat_mode & 0o111 == 0 {
                new_mode |= (new_mode & 0o444) >> 2;
            }
        }
        new_mode
    } else {
        flist_mode & (!CHMOD_BITS | dflt_perms)
    }
}

fn st_mtime_nsec(st: &Stat) -> u32 {
    st.st_mtime_nsec as u32
}

impl Rs {
    pub fn send_protected_args(&mut self, fd: i32, args: &[Bytes]) -> R<()> {
        let convert = self.iconv.send_active();
        if self.debug_gte(DEBUG_CMD, 1) {
            self.print_child_argv("protected args:", &args[1..]);
        }
        let mut all: Vec<&[u8]> = vec![b"rsync"];
        for a in &args[1..] {
            all.push(a);
        }
        for a in all {
            if a.is_empty() {
                self.write_buf(fd, b".\0")?;
            } else if convert {
                let mut o = self.iconv_send_bytes(a, true, true, true);
                o.push(0);
                self.write_buf(fd, &o)?;
            } else {
                self.write_buf(fd, a)?;
                self.write_buf(fd, b"\0")?;
            }
        }
        self.write_byte(fd, 0)
    }

    pub fn read_ndx_and_attrs(&mut self, f_in: i32, f_out: i32) -> R<NdxAttrs> {
        let mut ndx;
        loop {
            loop {
                ndx = self.read_ndx(f_in)?;
                if ndx >= 0 {
                    break;
                }
                if ndx == NDX_DONE {
                    return Ok(NdxAttrs { ndx, iflags: 0, fnamecmp_type: FNAMECMP_FNAME, xname: None });
                }
                if ndx == NDX_DEL_STATS {
                    self.read_del_stats(f_in)?;
                    if self.o.am_sender != 0 && self.o.am_server != 0 {
                        self.write_del_stats(f_out)?;
                    }
                    continue;
                }
                if !self.inc_recurse || self.o.am_sender != 0 {
                    let last = self.flists.last().map_or(-1, |l| l.ndx_start + l.used() - 1);
                    let w = self.who_am_i();
                    self.rprintf(FERROR, bfmt!("Invalid file index: {} ({} - {}) [{}]\n", ndx, NDX_DONE, last, w));
                    bail!(RERR_PROTOCOL);
                }
                if ndx == NDX_FLIST_EOF {
                    self.flist_eof = true;
                    if self.debug_gte(DEBUG_FLIST, 3) {
                        let w = self.who_am_i();
                        self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
                    }
                    self.write_int(f_out, NDX_FLIST_EOF)?;
                    continue;
                }
                ndx = NDX_FLIST_OFFSET - ndx;
                let dused = self.fl.dir_flist.as_ref().map_or(0, |d| d.used());
                if ndx < 0 || ndx >= dused {
                    ndx = NDX_FLIST_OFFSET - ndx;
                    let w = self.who_am_i();
                    self.rprintf(
                        FERROR,
                        bfmt!("Invalid dir index: {} ({} - {}) [{}]\n", ndx, NDX_FLIST_OFFSET, NDX_FLIST_OFFSET - dused + 1, w),
                    );
                    bail!(RERR_PROTOCOL);
                }
                if self.debug_gte(DEBUG_FLIST, 2) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] receiving flist for dir {}\n", w, ndx));
                }
                self.start_flist_forward(ndx)?;
                let fl = self.recv_file_list(f_in, ndx)?;
                self.flists[fl].parent_ndx = ndx;
                self.stop_flist_forward();
            }
            let iflags = if self.protocol_version >= 29 { self.read_shortint(f_in)? as i32 } else { ITEM_TRANSFER | ITEM_MISSING_DATA };
            if self.protocol_version < 30 && self.cur_flist < self.flists.len() && ndx == self.flists[self.cur_flist].used() && iflags == ITEM_IS_NEW {
                if self.o.am_sender != 0 {
                    self.maybe_send_keepalive(crate::io::now(), MSK_ALLOW_FLUSH)?;
                }
                continue;
            }
            let fl = self.flist_for_ndx(ndx, "read_ndx_and_attrs")?;
            if fl != self.cur_flist {
                self.cur_flist = fl;
                if self.o.am_sender != 0 {
                    let mut t = 0;
                    for i in 0..=fl {
                        t += self.flists[i].used();
                    }
                    self.file_old_total = t;
                }
            }
            let mut fnamecmp_type = FNAMECMP_FNAME;
            if iflags & ITEM_BASIS_TYPE_FOLLOWS != 0 {
                fnamecmp_type = self.read_byte(f_in)?;
            }
            let xname = if iflags & ITEM_XNAME_FOLLOWS != 0 {
                let mut b = match self.read_vstring(f_in, MAXPATHLEN)? {
                    Some(b) => b,
                    None => bail!(RERR_PROTOCOL),
                };
                if fnamecmp_type >= FNAMECMP_FUZZY {
                    b = self.sanitize_path(&b, Some(b""), 0, SP_DEFAULT).unwrap_or_default();
                }
                Some(b)
            } else {
                None
            };
            if iflags & ITEM_TRANSFER != 0 {
                let c = &self.flists[self.cur_flist];
                let i = ndx - c.ndx_start;
                if i < 0 || !s_isreg(self.file(c.files[i as usize]).mode) {
                    let w = self.who_am_i();
                    self.rprintf(FERROR, bfmt!("received request to transfer non-regular file: {} [{}]\n", ndx, w));
                    bail!(RERR_PROTOCOL);
                }
            }
            return Ok(NdxAttrs { ndx, iflags, fnamecmp_type, xname });
        }
    }

    fn same_mtime(&self, fid: Fid, st: &Stat, extra_accuracy: bool) -> bool {
        let f = self.file(fid);
        let f1 = f.mod_nsec;
        let f2 = st_mtime_nsec(st);
        if extra_accuracy {
            return f.modtime == st.st_mtime as i64 && f1 == f2;
        }
        self.same_time(f.modtime, f1 as u64, st.st_mtime as i64, f2 as u64)
    }

    /// set_file_attrs(): returns the UPDATED_* bits (0 also on failure).
    pub fn set_file_attrs(&mut self, fname: &[u8], fid: Fid, sxp: Option<&mut StatX>, fnamecmp: Option<&[u8]>, mut flags: i32) -> R<i32> {
        let mut updated = 0;
        let mut sx2 = StatX::default();
        let file_mode = self.file(fid).mode;
        let mut new_mode = file_mode;
        let inherit;
        let fdirname: Option<Bytes> = self.file(fid).dirname.as_ref().map(|d| (**d).clone());
        let own;
        let sxp: &mut StatX = match sxp {
            Some(s) => {
                inherit = self.o.preserve_perms == 0 && self.file(fid).flags & FLAG_DIR_CREATED != 0;
                own = false;
                s
            }
            None => {
                if self.o.dry_run != 0 {
                    return Ok(1);
                }
                let sdfd = if self.o.am_root >= 0 { self.held_dfd_for(fname, fdirname.as_deref()) } else { -1 };
                let sret = if sdfd >= 0 {
                    let leaf = leaf_of(fname).to_vec();
                    self.link_stat_at(sdfd, &leaf, &mut sx2.st, false)
                } else {
                    self.link_stat(fname, &mut sx2.st, false)
                };
                if sret < 0 {
                    let e = errno();
                    let ff = self.full_fname(fname);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("stat {} failed", Bs(&ff)));
                    return Ok(0);
                }
                inherit = self.o.preserve_perms == 0;
                own = true;
                &mut sx2
            }
        };
        let _ = own;
        let dfd = self.held_dfd_for(fname, fdirname.as_deref());
        let leaf: Bytes = leaf_of(fname).to_vec();
        let st_mode = sxp.st.st_mode as u32;
        let mut held_fd = -1;
        let mut xattr_refuse = false;
        let want_fd_ops = self.o.preserve_xattrs != 0 || self.o.am_root < 0;
        let regdirfifo = |m: u32| s_isreg(m) || s_isdir(m) || s_isfifo(m);
        if dfd >= 0 && regdirfifo(st_mode) && want_fd_ops {
            let c = cstr(&leaf);
            held_fd = unsafe { libc::openat(dfd, c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC) };
        }
        if held_fd < 0 && !self.fs.operator_path_resolve && self.secure_relpath_active() && regdirfifo(st_mode) && want_fd_ops {
            let odir = if s_isdir(st_mode) { libc::O_DIRECTORY } else { 0 };
            held_fd = self.secure_relative_open(None, fname, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | odir, 0);
            if held_fd < 0 && fname.contains(&b'/') {
                xattr_refuse = true;
            }
        }
        let op_pin = self.fs.operator_path_resolve && dfd < 0 && !self.symlink_optout_allowed() && regdirfifo(new_mode);
        let mut op_leaf_fd = -1;
        let mut op_refuse = false;
        if op_pin {
            op_leaf_fd = self.do_open_at(fname, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC, 0);
            if op_leaf_fd < 0 && (self.o.am_root != 0 || errno() == libc::ELOOP) {
                op_refuse = true;
            }
            if op_leaf_fd >= 0 {
                if held_fd >= 0 {
                    unsafe { libc::close(held_fd) };
                }
                held_fd = op_leaf_fd;
            }
        }
        if inherit && s_isdir(new_mode) && st_mode & S_ISGID != 0 {
            new_mode |= S_ISGID;
        }
        if let Some(m) = &self.daemon_chmod_modes {
            if !s_islnk(new_mode) {
                new_mode = crate::chmod::tweak_mode(new_mode, m);
            }
        }
        // (No ACL support: rsync is built without SUPPORT_ACLS here.)
        let fu = self.file(fid).uid;
        let fg = self.file(fid).gid;
        let fflags = self.file(fid).flags;
        let change_uid = self.o.am_root != 0 && self.uid_ndx && sxp.st.st_uid != fu;
        let change_gid = self.gid_ndx && fflags & FLAG_SKIP_GROUP == 0 && sxp.st.st_gid != fg;
        let result: R<()> = (|| -> R<()> {
            if change_uid || change_gid {
                if self.debug_gte(DEBUG_OWN, 1) {
                    if change_uid {
                        self.rprintf(FINFO, bfmt!("set uid of {} from {} to {}\n", Bs(fname), sxp.st.st_uid, fu));
                    }
                    if change_gid {
                        self.rprintf(FINFO, bfmt!("set gid of {} from {} to {}\n", Bs(fname), sxp.st.st_gid, fg));
                    }
                }
                if self.o.am_root >= 0 {
                    let uid = if change_uid { fu } else { sxp.st.st_uid };
                    let gid = if change_gid { fg } else { sxp.st.st_gid };
                    let r = if op_leaf_fd >= 0 {
                        self.do_fchown(op_leaf_fd, uid, gid)
                    } else if op_refuse {
                        set_errno(libc::ELOOP);
                        -1
                    } else if dfd >= 0 {
                        self.do_lchown_atfd(dfd, &leaf, uid, gid)
                    } else {
                        self.do_lchown_at(fname, uid, gid)
                    };
                    if r != 0 {
                        let e = errno();
                        let ff = self.full_fname(fname);
                        self.rsyserr(FERROR_XFER, e, &bfmt!("{} {} failed", if change_uid { "chown" } else { "chgrp" }, Bs(&ff)));
                        return Err(crate::xc!(-1));
                    }
                    if uid == u32::MAX && sxp.st.st_uid != u32::MAX {
                        let ff = self.full_fname(fname);
                        self.rprintf(FERROR_XFER, bfmt!("uid 4294967295 (-1) is impossible to set on {}\n", Bs(&ff)));
                    }
                    if gid == u32::MAX && sxp.st.st_gid != u32::MAX {
                        let ff = self.full_fname(fname);
                        self.rprintf(FERROR_XFER, bfmt!("gid 4294967295 (-1) is impossible to set on {}\n", Bs(&ff)));
                    }
                    if sxp.st.st_mode as u32 & (S_ISUID | S_ISGID) != 0 {
                        let kd = self.o.keep_dirlinks != 0 && s_isdir(sxp.st.st_mode as u32);
                        if dfd >= 0 {
                            self.link_stat_at(dfd, &leaf, &mut sxp.st, kd);
                        } else {
                            self.link_stat(fname, &mut sxp.st, kd);
                        }
                    }
                }
                if change_uid {
                    updated |= UPDATED_OWNER;
                }
                if change_gid {
                    updated |= UPDATED_GROUP;
                }
            }
            if self.o.am_root < 0 && !op_refuse && !xattr_refuse {
                self.set_stat_xattr(fname, fid, new_mode, held_fd);
            }
            if self.o.preserve_xattrs != 0 && !op_refuse && !xattr_refuse {
                if let Some(cmp) = fnamecmp {
                    self.set_xattr(fname, fid, cmp, sxp, held_fd)?;
                }
            }
            let sm = sxp.st.st_mode as u32;
            if (self.o.omit_dir_times != 0 && s_isdir(sm)) || (self.o.omit_link_times != 0 && s_islnk(sm)) {
                flags |= ATTRS_SKIP_MTIME | ATTRS_SKIP_ATIME | ATTRS_SKIP_CRTIME;
            } else {
                if self.o.preserve_mtimes == 0 {
                    flags |= ATTRS_SKIP_MTIME;
                }
                if self.o.preserve_atimes == 0 || s_isdir(sm) {
                    flags |= ATTRS_SKIP_ATIME;
                }
                if sxp.st.st_ino == 2 && s_isdir(sm) {
                    flags |= ATTRS_SKIP_CRTIME;
                }
            }
            let mut st2 = sxp.st;
            if flags & ATTRS_SKIP_MTIME == 0 && !self.same_mtime(fid, &sxp.st, flags & ATTRS_ACCURATE_TIME != 0) {
                st2.st_mtime = self.file(fid).modtime as _;
                st2.st_mtime_nsec = self.file(fid).mod_nsec as _;
                updated |= UPDATED_MTIME;
            }
            if flags & ATTRS_SKIP_ATIME == 0 {
                let fa = self.file(fid).atime;
                if flags & ATTRS_ACCURATE_TIME != 0 || !self.same_time(sxp.st.st_atime as i64, 0, fa, 0) {
                    st2.st_atime = fa as _;
                    st2.st_atime_nsec = 0;
                    updated |= UPDATED_ATIME;
                }
            }
            if updated & (UPDATED_MTIME | UPDATED_ATIME) != 0 {
                let ret = if op_leaf_fd >= 0 {
                    self.do_futimens(op_leaf_fd, &st2)
                } else if op_refuse {
                    set_errno(libc::ELOOP);
                    -1
                } else {
                    let r = if dfd >= 0 { self.set_times_at(dfd, &leaf, &st2) } else { -2 };
                    if r == -2 {
                        self.set_times(fname, &st2)
                    } else {
                        r
                    }
                };
                if ret < 0 {
                    let e = errno();
                    let ff = self.full_fname(fname);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("failed to set times on {}", Bs(&ff)));
                    return Err(crate::xc!(-1));
                }
                if ret > 0 {
                    updated &= !(UPDATED_MTIME | UPDATED_ATIME);
                    self.file_mut(fid).flags |= FLAG_TIME_FAILED;
                }
            }
            let _ = UPDATED_ACLS;
            if (sxp.st.st_mode as u32 & CHMOD_BITS) != (new_mode & CHMOD_BITS) {
                let ret = if self.o.am_root < 0 {
                    0
                } else if op_leaf_fd >= 0 {
                    self.do_fchmod(op_leaf_fd, new_mode)
                } else if op_refuse {
                    set_errno(libc::ELOOP);
                    -1
                } else if dfd >= 0 && !s_islnk(new_mode) {
                    self.do_chmod_atfd(dfd, &leaf, new_mode)
                } else {
                    self.do_chmod_at(fname, new_mode)
                };
                if ret < 0 {
                    let e = errno();
                    let ff = self.full_fname(fname);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("failed to set permissions on {}", Bs(&ff)));
                    return Err(crate::xc!(-1));
                }
                if ret == 0 {
                    updated |= UPDATED_MODE;
                }
            }
            if self.info_gte(INFO_NAME, 2) && flags & ATTRS_REPORT != 0 {
                if updated != 0 {
                    self.rprintf(FCLIENT, bfmt!("{}\n", Bs(fname)));
                } else {
                    self.rprintf(FCLIENT, bfmt!("{} is uptodate\n", Bs(fname)));
                }
            }
            Ok(())
        })();
        if held_fd >= 0 && held_fd != op_leaf_fd {
            unsafe { libc::close(held_fd) };
        }
        if op_leaf_fd >= 0 {
            unsafe { libc::close(op_leaf_fd) };
        }
        match result {
            Ok(()) => Ok(updated),
            // The "goto cleanup" exits (an error already reported).
            Err(e) if e.code == -1 => Ok(updated),
            Err(e) => Err(e),
        }
    }

    /// finish_transfer(): rename the temp file into place and set its attributes.
    pub fn finish_transfer(&mut self, fname: &[u8], fnametmp: &[u8], fnamecmp: Option<&[u8]>, partialptr: Option<&[u8]>, fid: Fid, ok_to_set_time: bool, overwriting_basis: bool) -> R<bool> {
        let temp_copy_name: Option<Bytes> = partialptr.filter(|p| p.first() != Some(&b'/')).map(|p| p.to_vec());
        let attr_flags = if ok_to_set_time { ATTRS_ACCURATE_TIME } else { ATTRS_SKIP_MTIME | ATTRS_SKIP_ATIME | ATTRS_SKIP_CRTIME };
        let mut fnamecmp: Option<Bytes> = fnamecmp.map(|x| x.to_vec());
        let fnametmp2: Bytes;
        if self.o.inplace != 0 {
            if self.debug_gte(DEBUG_RECV, 1) {
                self.rprintf(FINFO, bfmt!("finishing {}\n", Bs(fname)));
            }
            fnametmp2 = fname.to_vec();
        } else {
            if self.o.make_backups > 0 && overwriting_basis {
                let ok = self.make_backup(fname, false)?;
                if ok == 0 {
                    bail!(RERR_FILEIO);
                }
                if ok == 1 && fnamecmp.as_deref() == Some(fname) {
                    fnamecmp = self.get_backup_name(fname);
                }
            }
            self.fs.operator_path_resolve = true;
            let r = self.set_file_attrs(fnametmp, fid, None, fnamecmp.as_deref(), attr_flags);
            self.fs.operator_path_resolve = false;
            r?;
            if self.debug_gte(DEBUG_RECV, 1) {
                self.rprintf(FINFO, bfmt!("renaming {} to {}\n", Bs(fnametmp), Bs(fname)));
            }
            let mode = self.file(fid).mode;
            let fdn: Option<Bytes> = self.file(fid).dirname.as_ref().map(|d| (**d).clone());
            let ret = self.robust_rename(fnametmp, fname, temp_copy_name.as_deref(), mode, Some(fdn.as_deref()));
            if ret < 0 {
                let e = errno();
                let ff = self.full_fname(fnametmp);
                self.rsyserr(FERROR_XFER, e, &bfmt!("{} {} -> \"{}\"", if ret == -2 { "copy" } else { "rename" }, Bs(&ff), Bs(fname)));
                let moved = match partialptr {
                    Some(p) if !(ret == -2 && temp_copy_name.is_some()) => self.robust_rename(fnametmp, p, None, mode, Some(fdn.as_deref())) >= 0,
                    _ => false,
                };
                if !moved {
                    self.do_unlink_at(fnametmp);
                }
                return Ok(false);
            }
            if ret == 0 {
                return Ok(true);
            }
            fnametmp2 = temp_copy_name.clone().unwrap_or_else(|| fname.to_vec());
        }
        self.set_file_attrs(&fnametmp2, fid, None, fnamecmp.as_deref(), attr_flags)?;
        if let Some(tc) = &temp_copy_name {
            if self.do_rename_at(&fnametmp2, fname) < 0 {
                let e = errno();
                let ff = self.full_fname(&fnametmp2);
                self.rsyserr(FERROR_XFER, e, &bfmt!("rename {} -> \"{}\"", Bs(&ff), Bs(fname)));
                return Ok(false);
            }
            self.handle_partial_dir(tc, PDIR_DELETE);
        }
        Ok(true)
    }
}

pub fn leaf_of(p: &[u8]) -> &[u8] {
    match p.iter().rposition(|&c| c == b'/') {
        Some(s) => &p[s + 1..],
        None => p,
    }
}
