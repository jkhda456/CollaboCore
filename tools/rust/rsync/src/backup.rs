//! backup.c: --backup / --backup-dir.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::StatX;
use crate::syscall::zstat;
use crate::bfmt;

impl Rs {
    pub fn backup_metadata_hardened(&self) -> bool {
        self.secure_relpath_active() && !self.symlink_optout_allowed()
    }

    pub fn backup_source_fd(&mut self, path: &[u8]) -> i32 {
        if self.backup_metadata_hardened() && !path.is_empty() {
            let save = self.fs.operator_path_resolve;
            self.fs.operator_path_resolve = true;
            let fd = self.do_open_at(path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC, 0);
            self.fs.operator_path_resolve = save;
            return fd;
        }
        -1
    }

    /// -1 error, 0 missing (or removed), 1 a directory.
    fn validate_backup_dir(&mut self, path: &[u8]) -> R<i32> {
        let mut st = zstat();
        if self.do_lstat_at(path, &mut st) < 0 {
            let e = errno();
            if e == libc::ENOENT {
                return Ok(0);
            }
            self.rsyserr(FERROR, e, &bfmt!("backup lstat {} failed", Bs(path)));
            return Ok(-1);
        }
        let m = st.st_mode as u32;
        if !s_isdir(m) {
            let flags = get_del_for_flag(m) | DEL_FOR_BACKUP | DEL_RECURSE;
            if self.delete_item(path, m, flags)? == DR_SUCCESS {
                return Ok(0);
            }
            return Ok(-1);
        }
        Ok(1)
    }

    /// Read a source item's xattrs into the temp cache (through a confined fd when hardened).
    fn backup_cache_meta(&mut self, path: &[u8], fid: crate::flist::Fid, sx: &mut StatX) {
        let bfd = self.backup_source_fd(path);
        if !self.backup_metadata_hardened() || bfd >= 0 {
            if self.o.preserve_xattrs != 0 {
                self.get_xattr(path, bfd, sx);
                self.cache_tmp_xattr(fid, sx);
                sx.xattr = None;
            }
        }
        if bfd >= 0 {
            unsafe { libc::close(bfd) };
        }
    }

    fn copy_valid_path(&mut self, fname: &[u8]) -> R<bool> {
        let base = self.o.backup_dir_len as usize;
        let suffix = self.o.backup_suffix.clone().unwrap_or_default();
        let old_rel: Bytes = self.o.backup_dir_buf.get(base..).map(|s| s.to_vec()).unwrap_or_default();
        let mut name = 0usize;
        let mut i = 0;
        while i < fname.len() && i < old_rel.len() && fname[i] == old_rel[i] {
            if old_rel[i] == b'/' {
                name = i + 1;
            }
            i += 1;
        }
        if fname.len() + suffix.len() >= self.o.backup_dir_remainder {
            self.rprintf(FERROR, b"backup filename too long\n".to_vec());
            self.o.backup_dir_buf.truncate(base + name.min(old_rel.len()));
            return Ok(false);
        }
        let mut rel = fname.to_vec();
        rel.extend_from_slice(&suffix);
        self.o.backup_dir_buf.truncate(base);
        self.o.backup_dir_buf.extend_from_slice(&rel);
        let full = self.o.backup_dir_buf.clone();
        let find = |from: usize| rel[from..].iter().position(|&c| c == b'/').map(|p| from + p);
        let mut b;
        loop {
            b = match find(name) {
                None => return Ok(true),
                Some(x) => x,
            };
            let val = self.validate_backup_dir(&full[..base + b])?;
            if val == 0 {
                break;
            }
            if val < 0 {
                self.o.backup_dir_buf.truncate(base + name);
                return Ok(false);
            }
            name = b + 1;
        }
        let mut ret = true;
        let mut bo = Some(b);
        'dirs: while let Some(b) = bo {
            let dir = full[..base + b].to_vec();
            loop {
                if self.do_mkdir_at(&dir, ACCESSPERMS) >= 0 {
                    break;
                }
                let e = errno();
                if e == libc::EEXIST {
                    let val = self.validate_backup_dir(&dir)?;
                    if val > 0 {
                        break;
                    }
                    if val == 0 {
                        continue;
                    }
                } else {
                    self.rsyserr(FERROR, e, &bfmt!("backup mkdir {} failed", Bs(&dir)));
                }
                self.o.backup_dir_buf.truncate(base + name);
                ret = false;
                break 'dirs;
            }
            let relp = rel[..b].to_vec();
            let mut sx = StatX::default();
            if self.x_stat(&relp, &mut sx.st) < 0 {
                let e = errno();
                let ff = self.full_fname(&relp);
                self.rsyserr(FERROR, e, &bfmt!("backup stat {} failed", Bs(&ff)));
            } else if let Some(f) = self.make_file(&relp, None, None, 0, NO_FILTERS)? {
                let fid = self.alloc_file(f);
                self.backup_cache_meta(&relp, fid, &mut sx);
                self.set_file_attrs(&dir, fid, None, None, 0)?;
                self.release_file(fid);
            }
            name = b + 1;
            bo = find(name);
        }
        self.uncache_tmp_xattrs();
        Ok(ret)
    }

    /// get_backup_name(): the backup path for fname (None after an error message).
    pub fn get_backup_name(&mut self, fname: &[u8]) -> Option<Bytes> {
        if self.o.backup_dir.is_some() {
            if !self.backup_initialized {
                let bl = self.o.backup_dir_len as usize;
                let mut dirbuf = self.o.backup_dir_buf[..bl.min(self.o.backup_dir_buf.len())].to_vec();
                if bl > 1 {
                    dirbuf.truncate(bl - 1);
                }
                if self.make_path(&dirbuf, 0) < 0 {
                    return None;
                }
                self.backup_initialized = true;
            }
            return match self.copy_valid_path(fname) {
                Ok(true) => Some(self.o.backup_dir_buf.clone()),
                Ok(false) => None,
                Err(e) => {
                    self.set_pending_exit(e);
                    None
                }
            };
        }
        let suffix = self.o.backup_suffix.clone().unwrap_or_default();
        if fname.len() + suffix.len() < MAXPATHLEN {
            let mut b = fname.to_vec();
            b.extend_from_slice(&suffix);
            self.o.backup_dir_buf = b.clone();
            return Some(b);
        }
        self.rprintf(FERROR, b"backup filename too long\n".to_vec());
        None
    }

    fn link_or_rename(&mut self, from: &[u8], to: &[u8], prefer_rename: bool, st: &crate::syscall::Stat) -> i32 {
        let m = st.st_mode as u32;
        if !prefer_rename {
            if self.do_link_at(from, to) == 0 {
                if self.debug_gte(DEBUG_BACKUP, 1) {
                    self.rprintf(FINFO, bfmt!("make_backup: HLINK {} successful.\n", Bs(from)));
                }
                return 2;
            }
            let e = errno();
            if !s_isreg(m) || e == libc::EEXIST || e == libc::EISDIR {
                return 0;
            }
        }
        if self.do_rename_at(from, to) == 0 {
            if st.st_nlink > 1 && !s_isdir(m) {
                self.robust_unlink(from);
            }
            if self.debug_gte(DEBUG_BACKUP, 1) {
                self.rprintf(FINFO, bfmt!("make_backup: RENAME {} successful.\n", Bs(from)));
            }
            return 1;
        }
        0
    }

    fn make_backup_inner(&mut self, fname: &[u8], prefer_rename: bool) -> R<i32> {
        let mut sx = StatX::default();
        if self.x_lstat(fname, &mut sx.st) < 0 {
            return Ok(3);
        }
        let buf = match self.get_backup_name(fname) {
            Some(b) => b,
            None => {
                self.pending_exit()?;
                return Ok(0);
            }
        };
        let smode = sx.st.st_mode as u32;
        let mut ret;
        'success: {
            if self.o.preserve_links != 0 && s_islnk(smode) && self.o.safe_symlinks != 0 {
                match self.do_readlink(fname, MAXPATHLEN - 1) {
                    Some(l) if !l.is_empty() => {
                        if crate::util::unsafe_symlink(&l, fname) {
                            if self.info_gte(INFO_SYMSAFE, 1) {
                                self.rprintf(FINFO, bfmt!("not backing up unsafe symlink \"{}\" -> \"{}\"\n", Bs(fname), Bs(&l)));
                            }
                            ret = 2;
                            break 'success;
                        }
                    }
                    _ => {
                        if self.info_gte(INFO_SYMSAFE, 1) {
                            self.rprintf(FINFO, bfmt!("not backing up symlink with unreadable target \"{}\"\n", Bs(fname)));
                        }
                        ret = 2;
                        break 'success;
                    }
                }
            }
            let st = sx.st;
            ret = self.link_or_rename(fname, &buf, prefer_rename, &st);
            if ret != 0 {
                break 'success;
            }
            let e = errno();
            if e == libc::EEXIST || e == libc::EISDIR {
                let mut bakst = zstat();
                if self.do_lstat_at(&buf, &mut bakst) == 0 {
                    let bm = bakst.st_mode as u32;
                    let flags = get_del_for_flag(bm) | DEL_FOR_BACKUP | DEL_RECURSE;
                    if self.delete_item(&buf, bm, flags)? != DR_SUCCESS {
                        return Ok(0);
                    }
                }
                ret = self.link_or_rename(fname, &buf, prefer_rename, &st);
                if ret != 0 {
                    break 'success;
                }
            }
            let f = match self.make_file(fname, None, Some(&st), 0, NO_FILTERS)? {
                Some(f) => f,
                None => return Ok(3),
            };
            let fid = self.alloc_file(f);
            self.backup_cache_meta(fname, fid, &mut sx);
            let fmode = self.file(fid).mode;
            if (self.o.am_root != 0 && self.o.preserve_devices != 0 && is_device(fmode)) || (self.o.preserve_specials != 0 && is_special(fmode)) {
                if self.do_mknod_at(&buf, fmode, sx.st.st_rdev as u64) < 0 {
                    let e = errno();
                    let ff = self.full_fname(&buf);
                    self.rsyserr(FERROR, e, &bfmt!("mknod {} failed", Bs(&ff)));
                } else if self.debug_gte(DEBUG_BACKUP, 1) {
                    self.rprintf(FINFO, bfmt!("make_backup: DEVICE {} successful.\n", Bs(fname)));
                }
                ret = 2;
            }
            if ret == 0 && self.o.preserve_links != 0 && s_islnk(fmode) {
                let sl = self.file(fid).symlink.clone().unwrap_or_default();
                if self.o.safe_symlinks != 0 && crate::util::unsafe_symlink(&sl, fname) {
                    if self.info_gte(INFO_SYMSAFE, 1) {
                        self.rprintf(FINFO, bfmt!("not backing up unsafe symlink \"{}\" -> \"{}\"\n", Bs(fname), Bs(&sl)));
                    }
                    ret = 2;
                } else {
                    if self.do_symlink_at(&sl, &buf) < 0 {
                        let e = errno();
                        let ff = self.full_fname(&buf);
                        self.rsyserr(FERROR, e, &bfmt!("link {} -> \"{}\"", Bs(&ff), Bs(&sl)));
                    } else if self.debug_gte(DEBUG_BACKUP, 1) {
                        self.rprintf(FINFO, bfmt!("make_backup: SYMLINK {} successful.\n", Bs(fname)));
                    }
                    ret = 2;
                }
            }
            if ret == 0 && !s_isreg(fmode) {
                if self.info_gte(INFO_NONREG, 1) {
                    self.rprintf(FINFO, bfmt!("make_bak: skipping non-regular file {}\n", Bs(fname)));
                }
                self.release_file(fid);
                self.uncache_tmp_xattrs();
                return Ok(3);
            }
            if ret == 0 {
                if self.copy_file(fname, &buf, -1, fmode) < 0 {
                    let e = errno();
                    let ff = self.full_fname(fname);
                    self.rsyserr(FERROR, e, &bfmt!("keep_backup failed: {} -> \"{}\"", Bs(&ff), Bs(&buf)));
                    self.release_file(fid);
                    self.uncache_tmp_xattrs();
                    return Ok(0);
                }
                if self.debug_gte(DEBUG_BACKUP, 1) {
                    self.rprintf(FINFO, bfmt!("make_backup: COPY {} successful.\n", Bs(fname)));
                }
                ret = 2;
            }
            let save = self.o.preserve_xattrs;
            self.o.preserve_xattrs = 0;
            let r = self.set_file_attrs(&buf, fid, None, Some(fname), ATTRS_ACCURATE_TIME);
            self.o.preserve_xattrs = save;
            self.release_file(fid);
            self.uncache_tmp_xattrs();
            r?;
        }
        if self.info_gte(INFO_BACKUP, 1) {
            self.rprintf(FINFO, bfmt!("backed up {} to {}\n", Bs(fname), Bs(&buf)));
        }
        Ok(ret)
    }

    /// make_backup(): 0 failure, 1 moved, 2 copied/linked, 3 nothing to back up.
    pub fn make_backup(&mut self, fname: &[u8], prefer_rename: bool) -> R<i32> {
        self.fs.operator_path_resolve = true;
        let r = self.make_backup_inner(fname, prefer_rename);
        self.fs.operator_path_resolve = false;
        r
    }
}

pub fn get_del_for_flag(mode: u32) -> i32 {
    if s_isreg(mode) {
        DEL_FOR_FILE
    } else if s_isdir(mode) {
        DEL_FOR_DIR
    } else if s_islnk(mode) {
        DEL_FOR_SYMLINK
    } else if is_device(mode) {
        DEL_FOR_DEVICE
    } else if is_special(mode) {
        DEL_FOR_SPECIAL
    } else {
        // C's exit_cleanup(RERR_UNSUPPORTED) for an unknown file type.
        DEL_FOR_SPECIAL
    }
}
