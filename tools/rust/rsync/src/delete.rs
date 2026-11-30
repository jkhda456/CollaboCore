//! delete.c: deleting files and (recursively) directories.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

#[derive(Clone)]
pub struct DelState {
    pub skipped_deletes: i32,
    /// The held fd of the directory delete_dir_contents() is emptying, and its path.
    del_dirfd: i32,
    del_dir_prefix: Bytes,
}

impl Default for DelState {
    fn default() -> Self {
        DelState { skipped_deletes: 0, del_dirfd: -1, del_dir_prefix: Vec::new() }
    }
}

impl DelState {
    /// A forked pseudo-process starts outside any recursive delete.
    pub fn for_child(&self) -> Self {
        DelState { skipped_deletes: self.skipped_deletes, del_dirfd: -1, del_dir_prefix: Vec::new() }
    }
}

impl Rs {
    fn del_held_dfd(&self, path: &[u8]) -> Option<(i32, Bytes)> {
        let p = &self.del.del_dir_prefix;
        if self.del.del_dirfd >= 0 && path.len() > p.len() && path.starts_with(p) && path[p.len()] == b'/' && !path[p.len() + 1..].contains(&b'/') {
            return Some((self.del.del_dirfd, path[p.len() + 1..].to_vec()));
        }
        None
    }

    fn del_chmod(&mut self, fbuf: &[u8], mode: u32) {
        match self.del_held_dfd(fbuf) {
            Some((dfd, leaf)) => {
                self.do_chmod_atfd(dfd, &leaf, mode);
            }
            None => {
                self.do_chmod_at(fbuf, mode);
            }
        }
    }

    fn del_unlink(&mut self, fbuf: &[u8]) -> i32 {
        if let Some((dfd, leaf)) = self.del_held_dfd(fbuf) {
            if self.do_unlink_atfd(dfd, &leaf, 0) == 0 {
                return 0;
            }
        }
        self.robust_unlink(fbuf)
    }

    fn is_backup_file(&self, fname: &[u8]) -> bool {
        let suf = self.o.backup_suffix.as_deref().unwrap_or(b"");
        fname.len() > suf.len() && fname.ends_with(suf)
    }

    fn delete_dir_contents(&mut self, fname: &[u8], flags: i32) -> R<i32> {
        if self.debug_gte(DEBUG_DEL, 3) {
            self.rprintf(FINFO, bfmt!("delete_dir_contents({}) flags={}\n", Bs(fname), flags));
        }
        let save_filters = self.push_local_filters(fname)?;
        self.fl.non_perishable_cnt = 0;
        let dirlist = self.get_dirlist(fname, 0)?;
        let mut ret = if self.fl.non_perishable_cnt != 0 { DR_NOT_EMPTY } else { DR_SUCCESS };
        let r: R<()> = (|| {
            let dl = match &dirlist {
                Some(d) if d.used() != 0 => d,
                _ => return Ok(()),
            };
            if flags & DEL_RECURSE == 0 {
                ret = DR_NOT_EMPTY;
                return Ok(());
            }
            let mut prefix = fname.to_vec();
            if fname != b"/" {
                prefix.push(b'/');
            }
            let flags = (flags & !(DEL_RECURSE | DEL_MAKE_ROOM | DEL_NO_UID_WRITE)) | DEL_DIR_IS_EMPTY;
            let save_fd = self.del.del_dirfd;
            let save_prefix = std::mem::take(&mut self.del.del_dir_prefix);
            self.del.del_dirfd = self.open_dir_secure(Some(fname));
            self.del.del_dir_prefix = fname.to_vec();
            let files = dl.files.clone();
            let mut res = Ok(());
            for &id in files.iter().rev() {
                let fp = self.file(id).clone();
                if fp.flags & FLAG_MOUNT_DIR != 0 && s_isdir(fp.mode) {
                    if self.debug_gte(DEBUG_DEL, 1) {
                        let n = self.f_name(&fp);
                        self.rprintf(FINFO, bfmt!("mount point, {}, pins parent directory\n", Bs(&n)));
                    }
                    ret = DR_NOT_EMPTY;
                    continue;
                }
                let mut path = prefix.clone();
                path.extend_from_slice(&fp.basename);
                if path.len() >= MAXPATHLEN {
                    path.truncate(MAXPATHLEN - 1);
                }
                if fp.mode & S_IWUSR == 0 && self.o.am_root == 0 && fp.flags & FLAG_OWNED_BY_US != 0 {
                    self.del_chmod(&path, fp.mode | S_IWUSR);
                }
                if s_isdir(fp.mode) {
                    match self.delete_dir_contents(&path, flags | DEL_RECURSE) {
                        Ok(r) if r != DR_SUCCESS => ret = DR_NOT_EMPTY,
                        Ok(_) => {}
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    }
                }
                match self.delete_item(&path, fp.mode, flags) {
                    Ok(r) if r != DR_SUCCESS => ret = DR_NOT_EMPTY,
                    Ok(_) => {}
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                }
            }
            if self.del.del_dirfd >= 0 {
                unsafe { libc::close(self.del.del_dirfd) };
            }
            self.del.del_dirfd = save_fd;
            self.del.del_dir_prefix = save_prefix;
            res
        })();
        if let Some(d) = dirlist {
            self.flist_free_temp(d);
        }
        self.pop_local_filters(save_filters);
        r?;
        if ret == DR_NOT_EMPTY {
            self.rprintf(FINFO, bfmt!("cannot delete non-empty directory: {}\n", Bs(fname)));
        }
        Ok(ret)
    }

    /// delete_item(): DR_SUCCESS, DR_FAILURE, DR_AT_LIMIT or DR_NOT_EMPTY.
    pub fn delete_item(&mut self, fbuf: &[u8], mode: u32, flags: i32) -> R<i32> {
        if self.debug_gte(DEBUG_DEL, 2) {
            self.rprintf(FINFO, bfmt!("delete_item({}) mode={:o} flags={}\n", Bs(fbuf), mode, flags));
        }
        if flags & DEL_NO_UID_WRITE != 0 {
            self.del_chmod(fbuf, mode | S_IWUSR);
        }
        let mut ret;
        'check_ret: {
            if s_isdir(mode) && flags & DEL_DIR_IS_EMPTY == 0 {
                self.fl.ignore_perishable = true;
                let r = self.delete_dir_contents(fbuf, flags);
                self.fl.ignore_perishable = false;
                ret = r?;
                if ret == DR_NOT_EMPTY || ret == DR_AT_LIMIT {
                    break 'check_ret;
                }
            }
            if flags & DEL_MAKE_ROOM == 0 && self.o.max_delete >= 0 && self.stats.deleted_files >= self.o.max_delete {
                self.del.skipped_deletes += 1;
                return Ok(DR_AT_LIMIT);
            }
            let what;
            let ok;
            if s_isdir(mode) {
                what = "rmdir";
                ok = match self.del_held_dfd(fbuf) {
                    Some((dfd, leaf)) => self.do_unlink_atfd(dfd, &leaf, libc::AT_REMOVEDIR),
                    None => self.do_rmdir_at(fbuf),
                } == 0;
            } else if self.o.make_backups > 0 && flags & DEL_FOR_BACKUP == 0 && (self.o.backup_dir.is_some() || !self.is_backup_file(fbuf)) {
                let b = self.make_backup(fbuf, true)?;
                if b == 2 {
                    what = "unlink";
                    ok = self.del_unlink(fbuf) == 0;
                } else {
                    what = "make_backup";
                    ok = b != 0;
                }
            } else {
                what = "unlink";
                ok = self.del_unlink(fbuf) == 0;
            }
            if ok {
                if flags & DEL_MAKE_ROOM == 0 {
                    self.log_delete(fbuf, mode)?;
                    self.stats.deleted_files += 1;
                    if s_isreg(mode) {
                    } else if s_isdir(mode) {
                        self.stats.deleted_dirs += 1;
                    } else if s_islnk(mode) {
                        self.stats.deleted_symlinks += 1;
                    } else if is_device(mode) {
                        self.stats.deleted_devices += 1;
                    } else {
                        self.stats.deleted_specials += 1;
                    }
                }
                ret = DR_SUCCESS;
            } else {
                let e = errno();
                if s_isdir(mode) && e == libc::ENOTEMPTY {
                    self.rprintf(FINFO, bfmt!("cannot delete non-empty directory: {}\n", Bs(fbuf)));
                    ret = DR_NOT_EMPTY;
                } else if e != libc::ENOENT {
                    self.rsyserr(FERROR_XFER, e, &bfmt!("delete_file: {}({}) failed", what, Bs(fbuf)));
                    ret = DR_FAILURE;
                } else {
                    ret = DR_SUCCESS;
                }
            }
        }
        if ret != DR_SUCCESS && flags & DEL_MAKE_ROOM != 0 {
            let desc = match flags & DEL_MAKE_ROOM {
                DEL_FOR_FILE => "regular file",
                DEL_FOR_DIR => "directory",
                DEL_FOR_SYMLINK => "symlink",
                DEL_FOR_DEVICE => "device file",
                DEL_FOR_SPECIAL => "special file",
                _ => bail!(RERR_UNSUPPORTED),
            };
            let nb = if flags & DEL_FOR_BACKUP != 0 { "backup" } else { "new" };
            self.rprintf(FERROR_XFER, bfmt!("could not make way for {} {}: {}\n", nb, desc, Bs(fbuf)));
        }
        Ok(ret)
    }
}
