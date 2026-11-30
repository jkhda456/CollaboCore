//! generator.c, part 2: recv_generator() (one entry), the hard-link and redo
//! bookkeeping, directory touch-up, and generate_files() (the generator's main loop).

use crate::core::*;
use crate::flist::Fid;
use crate::generator::*;
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::{dest_mode, StatX};
use crate::syscall::{zstat, Stat};
use crate::{bail, bfmt};

/// The labels recv_generator()'s regular-file code jumps between.
#[derive(Clone, Copy, PartialEq)]
enum L {
    Main,
    PrepareToOpen,
    PretendMissing,
    NotifyOthers,
    ReturnWithSuccess,
    Cleanup,
}

impl Rs {
    fn free_fuzzy_dirlists(&mut self) {
        for i in 0..self.gen.fuzzy_dirlist.len() {
            if let Some(d) = self.gen.fuzzy_dirlist[i].take() {
                self.flist_free_temp(d);
            }
        }
    }

    fn skipping_dir_contents(&mut self, fid: Fid) {
        self.rprintf(FERROR, b"*** Skipping any contents from this failed directory ***\n".to_vec());
        self.gen.skip_dir = Some(fid);
        self.file_mut(fid).flags |= FLAG_MISSING_DIR;
    }

    fn cur_ndx_start(&self) -> i32 {
        self.flists.get(self.cur_flist).map_or(0, |l| l.ndx_start)
    }

    /// recv_generator(): act on one entry of the current file list.
    pub fn recv_generator(&mut self, fname_in: &[u8], fid: Fid, ndx: i32, itemizing_in: bool, code_in: i32, f_out: i32) -> R<()> {
        let mut fname: Bytes = fname_in.to_vec();
        let mut itemizing = itemizing_in;
        let mut code = code_in;
        let ftype = get_file_type(self.file(fid).mode);
        let is_dir: i32 = if ftype != FT_DIR {
            0
        } else if self.inc_recurse && ndx != self.cur_ndx_start() - 1 {
            -1
        } else {
            1
        };
        let mut del_opts = if self.o.delete_mode != 0 || self.o.force_delete != 0 { DEL_RECURSE } else { 0 };
        if self.debug_gte(DEBUG_GENR, 1) {
            self.rprintf(FINFO, bfmt!("recv_generator({},{})\n", Bs(&fname), ndx));
        }
        if self.o.list_only != 0 {
            if is_dir < 0 || (is_dir != 0 && self.o.implied_dirs == 0 && self.file(fid).flags & FLAG_IMPLIED_DIR != 0) {
                return Ok(());
            }
            self.list_file_entry(fid);
            return Ok(());
        }
        self.gen.maybe_attrs_accurate_time = if self.o.always_checksum != 0 { ATTRS_ACCURATE_TIME } else { 0 };
        if let Some(sd) = self.gen.skip_dir {
            if self.is_below(fid, sd) {
                if is_dir != 0 {
                    self.file_mut(fid).flags |= FLAG_MISSING_DIR;
                } else if self.file(fid).is_hlinked() {
                    self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
                }
                return Ok(());
            }
            self.gen.skip_dir = None;
        }
        let mut sx = StatX::default();
        if self.daemon_filter_list_active() && fname != b"." {
            if self.check_filter(crate::exclude::FL_DAEMON, FLOG, &fname, is_dir) < 0 {
                if is_dir < 0 {
                    return Ok(());
                }
                if self.file(fid).is_hlinked() {
                    self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
                }
                self.rprintf(FERROR_XFER, bfmt!("ERROR: daemon refused to receive {} \"{}\"\n", if is_dir != 0 { "directory" } else { "file" }, Bs(&fname)));
                if is_dir != 0 {
                    self.skipping_dir_contents(fid);
                }
                return Ok(());
            }
        }
        let mut statret: i32;
        let mut stat_errno: i32;
        let dry_missing = match self.gen.dry_missing_dir {
            Some(d) => self.is_below(fid, d),
            None => false,
        };
        let mut parent_is_dry_missing = self.o.dry_run > 1 || dry_missing;
        if !parent_is_dry_missing {
            let dn: Bytes = self.file(fid).dirname.as_ref().map(|d| (**d).clone()).unwrap_or_else(|| b".".to_vec());
            self.gen.dry_missing_dir = None;
            if self.gen.parent_dirname != dn {
                if !self.inc_recurse && dn != b"." && self.gen.prior_dir_file.map_or(true, |p| self.f_name_id(p) != dn) {
                    let cur = self.cur_flist;
                    let l = std::mem::take(&mut self.flists[cur]);
                    let j = self.flist_find_name(&l, &dn, -1);
                    self.flists[cur] = l;
                    let mut ok = false;
                    if j >= 0 {
                        let f = self.flists[cur].sorted()[j as usize];
                        let fm = self.file(f).mode;
                        if s_isdir(fm) || (self.o.missing_args == 2 && self.file(fid).mode == 0 && fm == 0) {
                            ok = true;
                        }
                    }
                    if !ok && self.o.missing_args == 2 && self.file(fid).mode == 0 && j < 0 {
                        self.rprintf(FERROR, bfmt!("WARNING: parent dir is absent in the file list: {}\n", Bs(&dn)));
                    } else if !ok {
                        let bn = self.file(fid).basename.clone();
                        self.rprintf(FERROR, bfmt!("ABORTING due to invalid path from sender: {}/{}\n", Bs(&dn), Bs(&bn)));
                        bail!(RERR_PROTOCOL);
                    }
                }
                if self.o.relative_paths != 0 && self.o.implied_dirs == 0 && self.file(fid).mode != 0 && self.do_stat_at(&dn, &mut sx.st) < 0 {
                    if self.o.dry_run != 0 {
                        parent_is_dry_missing = true;
                    } else if self.make_path(&fname, MKP_DROP_NAME | MKP_SKIP_SLASH) < 0 {
                        let e = errno();
                        let ff = self.full_fname(&dn);
                        self.rsyserr(FERROR_XFER, e, &bfmt!("recv_generator: mkdir {} failed", Bs(&ff)));
                    }
                }
                if !parent_is_dry_missing && self.o.fuzzy_basis != 0 {
                    self.free_fuzzy_dirlists();
                    self.gen.need_fuzzy_dirlist = true;
                }
            }
            if !parent_is_dry_missing {
                self.gen.parent_dirname = dn;
            }
        }
        if parent_is_dry_missing {
            self.free_fuzzy_dirlists();
            self.gen.parent_dirname = Vec::new();
            statret = -1;
            stat_errno = libc::ENOENT;
        } else {
            let fd = self.o.keep_dirlinks != 0 && is_dir != 0;
            statret = self.gen_entry_stat(&fname, fid, &mut sx.st, fd);
            stat_errno = errno();
        }
        if self.o.missing_args == 2 && self.file(fid).mode == 0 {
            if self.filter_list_active() && self.check_filter(crate::exclude::FL_FILTER, FINFO, &fname, is_dir) < 0 {
                return Ok(());
            }
            if statret == 0 {
                self.delete_item(&fname, sx.st.st_mode as u32, del_opts)?;
            }
            return Ok(());
        }
        if self.o.ignore_non_existing > 0 && statret == -1 && stat_errno == libc::ENOENT {
            if is_dir != 0 {
                if is_dir < 0 {
                    return Ok(());
                }
                self.gen.skip_dir = Some(fid);
                self.file_mut(fid).flags |= FLAG_MISSING_DIR;
            } else if self.file(fid).is_hlinked() {
                self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
            }
            if self.info_gte(INFO_SKIP, 1) {
                self.rprintf(FINFO, bfmt!("not creating new {} \"{}\"\n", if is_dir != 0 { "directory" } else { "file" }, Bs(&fname)));
            }
            return Ok(());
        }
        if statret == 0 && sx.st.st_mode as u32 & S_IWUSR == 0 && self.o.am_root == 0 && sx.st.st_uid == self.our_uid {
            del_opts |= DEL_NO_UID_WRITE;
        }
        let stype = if statret == 0 { get_file_type(sx.st.st_mode as u32) } else { FT_UNSUPPORTED };
        if self.o.ignore_existing > 0 && statret == 0 && (is_dir == 0 || stype != FT_DIR) {
            if self.info_gte(INFO_SKIP, 1) && is_dir >= 0 {
                let mut suf = "";
                if self.info_gte(INFO_SKIP, 2) {
                    let st = sx.st;
                    suf = if ftype != stype {
                        " (type change)"
                    } else if !self.quick_check_ok(ftype, &fname, fid, &st)? {
                        if self.o.always_checksum != 0 { " (sum change)" } else { " (file change)" }
                    } else if !self.unchanged_attrs(&fname, fid, &mut sx)? {
                        " (attr change)"
                    } else {
                        " (uptodate)"
                    };
                }
                self.rprintf(FINFO, bfmt!("{} exists{}\n", Bs(&fname), suf));
            }
            if self.file(fid).is_hlinked() {
                self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
            }
            return Ok(());
        }
        let mut fnamecmp: Bytes = fname.clone();
        let mut cmpbuf: Bytes = Vec::new();
        if is_dir != 0 {
            return self.gen_dir(&fname, fid, ndx, itemizing, code, f_out, is_dir, statret, stype, del_opts, sx);
        }
        if self.o.preserve_perms == 0 {
            let exists = statret == 0 && stype != FT_DIR;
            let m = dest_mode(self.file(fid).mode, sx.st.st_mode as u32, self.gen.dflt_perms, exists, self.o.preserve_executability != 0);
            self.file_mut(fid).mode = m;
        }
        if self.o.preserve_hard_links != 0 && self.file(fid).hlink_not_first() && self.hard_link_check(fid, ndx, &fname, statret, &mut sx, itemizing, code)? != 0 {
            return Ok(());
        }
        if self.o.preserve_links != 0 && ftype == FT_SYMLINK {
            let sl = self.file(fid).symlink.clone().unwrap_or_default();
            if self.o.safe_symlinks != 0 && crate::util::unsafe_symlink(&sl, &fname) {
                if self.info_gte(INFO_NAME, 1) {
                    if self.gen.solo_file.is_some() {
                        fname = self.f_name_id(fid);
                    }
                    self.rprintf(FINFO, bfmt!("ignoring unsafe symlink \"{}\" -> \"{}\"\n", Bs(&fname), Bs(&sl)));
                }
                return Ok(());
            }
            if statret == 0 {
                let st = sx.st;
                if stype == FT_SYMLINK && self.quick_check_ok(stype, &fname, fid, &st)? {
                    let mar = self.gen.maybe_attrs_report;
                    self.set_file_attrs(&fname, fid, Some(&mut sx), None, mar)?;
                    if itemizing {
                        self.itemize(&fname, fid, ndx, 0, &mut sx, 0, 0, b"")?;
                    }
                    if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                        let st = sx.st;
                        self.finish_hard_link(fid, &fname, ndx, Some(&st), itemizing, code, -1)?;
                    }
                    if self.o.remove_source_files == 1 {
                        return self.return_with_success(&fname, ndx);
                    }
                    return Ok(());
                }
            } else if !self.o.basis_dir.is_empty() {
                let j = self.try_dests_non(fid, &fname, ndx, &mut cmpbuf, &mut sx, itemizing, code)?;
                if j == -3 {
                    itemizing = false;
                    code = FNONE;
                } else if j == -2 {
                    if self.o.alt_dest_type != COPY_DEST {
                        return Ok(());
                    }
                    itemizing = false;
                    code = FNONE;
                } else if j >= 0 {
                    statret = 1;
                    fnamecmp = cmpbuf.clone();
                }
            }
            if self.gen.defer_symlinks {
                self.gen.deferred_symlinks.push(DeferredSymlink { fid, ndx, fname: fname.clone(), itemizing, code });
                return Ok(());
            }
            let del = if statret == 0 { DEL_FOR_SYMLINK } else { 0 };
            if self.atomic_create(fid, &fname, Some(&sl), None, (0, 0), &mut sx, del)? {
                self.set_file_attrs(&fname, fid, None, None, 0)?;
                if itemizing {
                    if statret == 0 && stype != FT_SYMLINK {
                        statret = -1;
                    }
                    self.itemize(&fnamecmp, fid, ndx, statret, &mut sx, ITEM_LOCAL_CHANGE | ITEM_REPORT_CHANGE, 0, b"")?;
                }
                if code != FNONE && self.info_gte(INFO_NAME, 1) {
                    self.rprintf(code, bfmt!("{} -> {}\n", Bs(&fname), Bs(&sl)));
                }
                if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                    self.finish_hard_link(fid, &fname, ndx, None, itemizing, code, -1)?;
                }
                if self.o.remove_source_files != 0 {
                    return self.return_with_success(&fname, ndx);
                }
            }
            return Ok(());
        }
        let ap = self.o.am_root != 0 && self.o.preserve_devices != 0 && ftype == FT_DEVICE;
        if self.o.drop_devices == 0 && (ap || (self.o.preserve_specials != 0 && ftype == FT_SPECIAL)) {
            let dest_existed = statret == 0;
            let (rdev, del_for_flag) = if ftype == FT_DEVICE { (self.file(fid).rdev, DEL_FOR_DEVICE) } else { ((0, 0), DEL_FOR_SPECIAL) };
            if statret == 0 {
                let st = sx.st;
                if ftype != stype {
                    statret = -1;
                } else if self.quick_check_ok(ftype, &fname, fid, &st)? {
                    let mar = self.gen.maybe_attrs_report;
                    self.set_file_attrs(&fname, fid, Some(&mut sx), None, mar)?;
                    if itemizing {
                        self.itemize(&fname, fid, ndx, 0, &mut sx, 0, 0, b"")?;
                    }
                    if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                        let st = sx.st;
                        self.finish_hard_link(fid, &fname, ndx, Some(&st), itemizing, code, -1)?;
                    }
                    if self.o.remove_source_files == 1 {
                        return self.return_with_success(&fname, ndx);
                    }
                    return Ok(());
                }
            } else if !self.o.basis_dir.is_empty() {
                let j = self.try_dests_non(fid, &fname, ndx, &mut cmpbuf, &mut sx, itemizing, code)?;
                if j == -3 {
                    itemizing = false;
                    code = FNONE;
                } else if j == -2 {
                    if self.o.alt_dest_type != COPY_DEST {
                        return Ok(());
                    }
                    itemizing = false;
                    code = FNONE;
                } else if j >= 0 {
                    statret = 1;
                    fnamecmp = cmpbuf.clone();
                }
            }
            if self.debug_gte(DEBUG_GENR, 1) {
                let m = self.file(fid).mode;
                self.rprintf(FINFO, bfmt!("mknod({}, 0{:o}, [{},{}])\n", Bs(&fname), m as i32, rdev.0 as i64, rdev.1 as i64));
            }
            let del = if dest_existed { del_for_flag } else { 0 };
            if self.atomic_create(fid, &fname, None, None, rdev, &mut sx, del)? {
                self.set_file_attrs(&fname, fid, None, None, 0)?;
                if itemizing {
                    self.itemize(&fnamecmp, fid, ndx, statret, &mut sx, ITEM_LOCAL_CHANGE | ITEM_REPORT_CHANGE, 0, b"")?;
                }
                if code != FNONE && self.info_gte(INFO_NAME, 1) {
                    self.rprintf(code, bfmt!("{}\n", Bs(&fname)));
                }
                if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                    self.finish_hard_link(fid, &fname, ndx, None, itemizing, code, -1)?;
                }
                if self.o.remove_source_files == 1 {
                    return self.return_with_success(&fname, ndx);
                }
            }
            return Ok(());
        }
        if ftype != FT_REG {
            if self.info_gte(INFO_NONREG, 1) {
                if self.gen.solo_file.is_some() {
                    fname = self.f_name_id(fid);
                }
                self.rprintf(FINFO, bfmt!("skipping non-regular file \"{}\"\n", Bs(&fname)));
            }
            return Ok(());
        }
        self.gen_reg(fname, fid, ndx, itemizing, code, f_out, statret, stat_errno, stype, del_opts, sx, fnamecmp, cmpbuf)
    }

    fn return_with_success(&mut self, fname: &[u8], ndx: i32) -> R<()> {
        if self.o.dry_run == 0 {
            self.send_msg_success(fname, ndx)?;
        }
        Ok(())
    }

    fn gen_dir(&mut self, fname: &[u8], fid: Fid, ndx: i32, mut itemizing: bool, mut code: i32, f_out: i32, is_dir: i32, mut statret: i32, stype: i32, del_opts: i32, mut sx: StatX) -> R<()> {
        if self.o.implied_dirs == 0 && self.file(fid).flags & FLAG_IMPLIED_DIR != 0 {
            return Ok(());
        }
        let added_perms: u32 = if self.o.am_root < 0 { S_IRUSR | S_IWUSR | S_IXUSR } else { 0 };
        if is_dir < 0 {
            if self.o.preserve_mtimes == 0 || self.o.omit_dir_times != 0 {
                return Ok(());
            }
            if statret == 0 && (stype == FT_DIR || self.delete_item(fname, sx.st.st_mode as u32, del_opts | DEL_FOR_DIR)? != DR_SUCCESS) {
                return Ok(());
            }
            let m = (self.file(fid).mode | added_perms) & 0o700;
            if self.gen_entry_mkdir(fname, fid, m) == 0 {
                self.file_mut(fid).flags |= FLAG_DIR_CREATED;
            }
            return Ok(());
        }
        if statret == 0 && stype != FT_DIR {
            if self.delete_item(fname, sx.st.st_mode as u32, del_opts | DEL_FOR_DIR)? != DR_SUCCESS {
                self.skipping_dir_contents(fid);
                return Ok(());
            }
            statret = -1;
        }
        if self.o.dry_run != 0 && statret != 0 {
            if self.gen.dry_missing_dir.is_none() {
                self.gen.dry_missing_dir = Some(fid);
            }
            self.file_mut(fid).flags |= FLAG_MISSING_DIR;
        }
        let mut real_sx = StatX { st: sx.st, ..Default::default() };
        let real_ret = statret;
        if self.file(fid).flags & FLAG_DIR_CREATED != 0 {
            statret = -1;
        }
        if self.o.preserve_perms == 0 {
            let m = dest_mode(self.file(fid).mode, sx.st.st_mode as u32, self.gen.dflt_perms, statret == 0, self.o.preserve_executability != 0);
            self.file_mut(fid).mode = m;
        }
        let mut fnamecmp: Bytes = fname.to_vec();
        let mut cmpbuf: Bytes = Vec::new();
        if statret != 0 && !self.o.basis_dir.is_empty() {
            let j = self.try_dests_non(fid, fname, ndx, &mut cmpbuf, &mut sx, itemizing, code)?;
            if j == -2 {
                itemizing = false;
                code = FNONE;
                statret = 1;
            } else if j >= 0 {
                statret = 1;
                fnamecmp = cmpbuf.clone();
            }
        }
        if itemizing && f_out != -1 {
            self.itemize(&fnamecmp, fid, ndx, statret, &mut sx, if statret != 0 { ITEM_LOCAL_CHANGE } else { 0 }, 0, b"")?;
        }
        let fmode = self.file(fid).mode;
        if real_ret != 0 && self.gen_entry_mkdir(fname, fid, fmode | added_perms) < 0 && errno() != libc::EEXIST {
            self.reset_dir_fd_cache();
            let e = errno();
            let failed = self.o.relative_paths == 0
                || e != libc::ENOENT
                || self.make_path(fname, MKP_DROP_NAME | MKP_SKIP_SLASH) < 0
                || (self.gen_entry_mkdir(fname, fid, fmode | added_perms) < 0 && errno() != libc::EEXIST);
            if failed {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("recv_generator: mkdir {} failed", Bs(&ff)));
                self.skipping_dir_contents(fid);
                return Ok(());
            }
        }
        if self.o.preserve_xattrs != 0 && statret == 1 {
            self.gen_entry_copy_xattrs(&cmpbuf, fname, fid);
        }
        let upd = self.set_file_attrs(fname, fid, if real_ret != 0 { None } else { Some(&mut real_sx) }, None, 0)?;
        if upd != 0 && self.info_gte(INFO_NAME, 1) && code != FNONE && f_out != -1 {
            self.rprintf(code, bfmt!("{}/\n", Bs(fname)));
        }
        let fmode = self.file(fid).mode;
        if self.o.am_root == 0 && (fmode & S_IRWXU) != S_IRWXU && self.gen.dir_tweaking {
            let m = fmode | S_IRWXU;
            if self.gen_entry_chmod(fname, fid, m) < 0 {
                let e = errno();
                let ff = self.full_fname(fname);
                self.rsyserr(FERROR_XFER, e, &bfmt!("failed to modify permissions on {}", Bs(&ff)));
            }
            self.gen.need_retouch_dir_perms = true;
        }
        if real_ret != 0 && self.o.one_file_system != 0 {
            real_sx.st.st_dev = self.filesystem_dev as _;
        }
        if self.inc_recurse {
            if self.o.one_file_system != 0 {
                let d = real_sx.st.st_dev as u64;
                self.file_mut(fid).dir_dev = (libc::major(d as _) as u32, libc::minor(d as _) as u32);
            }
        } else if self.o.delete_during != 0 && f_out != -1 && self.gen.phase == 0 && self.file(fid).flags & FLAG_MISSING_DIR == 0 {
            if self.file(fid).flags & FLAG_CONTENT_DIR != 0 {
                self.delete_in_dir(Some(fname), Some(fid), real_sx.st.st_dev as i64)?;
            } else {
                let d = self.file(fid).depth;
                self.change_local_filter_dir(Some(fname), d)?;
            }
        }
        self.gen.prior_dir_file = Some(fid);
        Ok(())
    }

    fn gen_reg(&mut self, mut fname: Bytes, fid: Fid, ndx: i32, itemizing: bool, code: i32, f_out: i32, mut statret: i32, mut stat_errno: i32, stype: i32, del_opts: i32, mut sx: StatX, mut fnamecmp: Bytes, mut cmpbuf: Bytes) -> R<()> {
        let flen = self.file(fid).len;
        if self.o.max_size >= 0 && flen > self.o.max_size {
            if self.info_gte(INFO_SKIP, 1) {
                if self.gen.solo_file.is_some() {
                    fname = self.f_name_id(fid);
                }
                self.rprintf(FINFO, bfmt!("{} is over max-size\n", Bs(&fname)));
            }
            return Ok(());
        }
        if self.o.min_size >= 0 && flen < self.o.min_size {
            if self.info_gte(INFO_SKIP, 1) {
                if self.gen.solo_file.is_some() {
                    fname = self.f_name_id(fid);
                }
                self.rprintf(FINFO, bfmt!("{} is under min-size\n", Bs(&fname)));
            }
            return Ok(());
        }
        if self.o.update_only > 0 && statret == 0 && stype == FT_REG && self.file(fid).modtime - (sx.st.st_mtime as i64) < self.o.modify_window as i64 {
            if self.info_gte(INFO_SKIP, 1) {
                self.rprintf(FINFO, bfmt!("{} is newer\n", Bs(&fname)));
            }
            if self.file(fid).is_hlinked() {
                self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
            }
            return Ok(());
        }
        let mut fnamecmp_type: u8 = FNAMECMP_FNAME;
        if statret == 0 && !(stype == FT_REG || (self.o.write_devices != 0 && stype == FT_DEVICE)) {
            if self.delete_item(&fname, sx.st.st_mode as u32, del_opts | DEL_FOR_FILE)? != DR_SUCCESS {
                return Ok(());
            }
            statret = -1;
            stat_errno = libc::ENOENT;
        }
        if !self.o.basis_dir.is_empty() && (statret != 0 || self.o.alt_dest_type != COPY_DEST) {
            let j = self.try_dests_reg(fid, &fname, ndx, &mut cmpbuf, &mut sx, statret == 0, itemizing, code)?;
            if j == -2 {
                if self.o.remove_source_files == 1 {
                    return self.return_with_success(&fname, ndx);
                }
                return Ok(());
            }
            if j >= 0 {
                fnamecmp = cmpbuf.clone();
                fnamecmp_type = j as u8;
                statret = 0;
            }
        }
        let mut real_sx = StatX { st: sx.st, ..Default::default() };
        let mut real_ret = statret;
        let mut partial_st: Stat = zstat();
        let mut partialptr: Option<Bytes> = None;
        let mut fd: i32 = -1;
        let mut f_copy: i32 = -1;
        let mut back_file: Option<Fid> = None;
        let mut backupptr: Option<Bytes> = None;
        let mut fuzzy_name: Option<Bytes> = None;
        let mut label = L::Main;
        if self.o.partial_dir.is_some() {
            if let Some(p) = self.partial_dir_fname(&fname) {
                if self.link_stat(&p, &mut partial_st, false) == 0 && s_isreg(partial_st.st_mode as u32) {
                    partialptr = Some(p);
                    if statret != 0 {
                        label = L::PrepareToOpen;
                    }
                }
            }
        }
        let res: R<()> = (|| -> R<()> {
            loop {
                match label {
                    L::Main => {
                        if statret != 0 && self.o.fuzzy_basis != 0 {
                            if self.gen.need_fuzzy_dirlist {
                                let dn: Bytes = self.file(fid).dirname.as_ref().map(|d| (**d).clone()).unwrap_or_else(|| b".".to_vec());
                                for i in 0..self.o.fuzzy_basis as usize {
                                    let dir = if i == 0 {
                                        dn.clone()
                                    } else {
                                        let p = crate::util::pathjoin(&self.o.basis_dir[i - 1], &dn);
                                        if p.len() >= MAXPATHLEN {
                                            continue;
                                        }
                                        p
                                    };
                                    let mut d = self.get_dirlist(&dir, GDL_IGNORE_FILTER_RULES | GDL_PERHAPS_DIR)?;
                                    if let Some(l) = &d {
                                        if l.used() == 0 {
                                            let l = d.take().unwrap();
                                            self.flist_free_temp(l);
                                        }
                                    }
                                    self.gen.fuzzy_dirlist[i] = d;
                                }
                                self.gen.need_fuzzy_dirlist = false;
                            }
                            if let Some((ff, t)) = self.find_fuzzy(fid) {
                                fnamecmp_type = t;
                                cmpbuf = self.f_name_id(ff);
                                if self.debug_gte(DEBUG_FUZZY, 1) {
                                    self.rprintf(FINFO, bfmt!("fuzzy basis selected for {}: {}\n", Bs(&fname), Bs(&cmpbuf)));
                                }
                                sx.st.st_size = self.file(ff).len as _;
                                statret = 0;
                                fnamecmp = cmpbuf.clone();
                                fuzzy_name = Some(self.file(ff).basename.clone());
                            }
                        }
                        if statret != 0 {
                            if self.o.preserve_hard_links != 0 && self.file(fid).hlink_not_last() {
                                self.file_mut(fid).flags |= FLAG_HLINK_WAIT;
                                let c = self.cur_flist;
                                self.flists[c].in_progress += 1;
                                label = L::Cleanup;
                                continue;
                            }
                            if stat_errno == libc::ENOENT {
                                label = L::NotifyOthers;
                                continue;
                            }
                            let ff = self.full_fname(&fname);
                            self.rsyserr(FERROR_XFER, stat_errno, &bfmt!("recv_generator: failed to stat {}", Bs(&ff)));
                            label = L::Cleanup;
                            continue;
                        }
                        if self.o.write_devices != 0 && is_device(sx.st.st_mode as u32) && sx.st.st_size == 0 {
                            fd = self.do_open_nofollow(&fnamecmp, libc::O_RDONLY);
                            if fd >= 0 {
                                let sz = self.get_device_size(fd, &fnamecmp);
                                sx.st.st_size = sz as _;
                                real_sx.st.st_size = sz as _;
                            }
                        }
                        let st = sx.st;
                        if fnamecmp_type <= FNAMECMP_BASIS_DIR_HIGH || fnamecmp_type >= FNAMECMP_FUZZY {
                        } else if self.quick_check_ok(FT_REG, &fnamecmp, fid, &st)? {
                            if let Some(p) = &partialptr {
                                self.fs.operator_path_resolve = true;
                                self.do_unlink_at(p);
                                self.fs.operator_path_resolve = false;
                                self.handle_partial_dir(p, PDIR_DELETE);
                            }
                            let fl = self.gen.maybe_attrs_report | self.gen.maybe_attrs_accurate_time;
                            self.set_file_attrs(&fname, fid, Some(&mut sx), None, fl)?;
                            if itemizing {
                                self.itemize(&fnamecmp, fid, ndx, statret, &mut sx, 0, 0, b"")?;
                            }
                            if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                                let st = sx.st;
                                self.finish_hard_link(fid, &fname, ndx, Some(&st), itemizing, code, -1)?;
                            }
                            label = if self.o.remove_source_files != 1 { L::Cleanup } else { L::ReturnWithSuccess };
                            continue;
                        }
                        if self.o.append_mode > 0 && sx.st.st_size as i64 >= self.file(fid).len {
                            if self.file(fid).is_hlinked() {
                                self.handle_skipped_hlink(fid, itemizing, code, f_out)?;
                            }
                            label = L::Cleanup;
                            continue;
                        }
                        label = L::PrepareToOpen;
                    }
                    L::PrepareToOpen => {
                        if let Some(p) = &partialptr {
                            sx.st = partial_st;
                            fnamecmp = p.clone();
                            fnamecmp_type = FNAMECMP_PARTIAL_DIR;
                            statret = 0;
                        }
                        if self.o.do_xfers == 0 {
                            label = L::NotifyOthers;
                            continue;
                        }
                        let inplace_backup = self.o.inplace != 0 && self.o.make_backups > 0 && fnamecmp_type == FNAMECMP_FNAME;
                        if self.o.read_batch != 0 || self.o.whole_file != 0 {
                            if inplace_backup {
                                self.fs.operator_path_resolve = true;
                                let bp = match self.get_backup_name(&fname) {
                                    Some(b) => b,
                                    None => {
                                        self.fs.operator_path_resolve = false;
                                        self.pending_exit()?;
                                        label = L::Cleanup;
                                        continue;
                                    }
                                };
                                backupptr = Some(bp.clone());
                                match self.make_file(&fname, None, None, 0, NO_FILTERS)? {
                                    None => {
                                        self.fs.operator_path_resolve = false;
                                        label = L::PretendMissing;
                                        continue;
                                    }
                                    Some(f) => {
                                        let bf = self.alloc_file(f);
                                        let m = self.file(bf).mode;
                                        if self.copy_file(&fname, &bp, -1, m) < 0 {
                                            self.fs.operator_path_resolve = false;
                                            self.release_file(bf);
                                            label = L::Cleanup;
                                            continue;
                                        }
                                        back_file = Some(bf);
                                    }
                                }
                                self.fs.operator_path_resolve = false;
                            }
                            label = L::NotifyOthers;
                            continue;
                        }
                        if let Some(d0) = self.gen.fuzzy_dirlist[0].take() {
                            let f = self.file(fid).clone();
                            let j = self.flist_find(&d0, &f);
                            if j >= 0 {
                                let id = d0.sorted()[j as usize];
                                self.file_mut(id).flags |= FLAG_FILE_SENT;
                            }
                            self.gen.fuzzy_dirlist[0] = Some(d0);
                        }
                        if fd < 0 {
                            fd = self.do_open_checklinks(&fnamecmp);
                            if fd < 0 {
                                let e = errno();
                                let ff = self.full_fname(&fnamecmp);
                                self.rsyserr(FERROR, e, &bfmt!("failed to open {}, continuing", Bs(&ff)));
                                label = L::PretendMissing;
                                continue;
                            }
                        }
                        if inplace_backup {
                            self.fs.operator_path_resolve = true;
                            let bp = match self.get_backup_name(&fname) {
                                Some(b) => b,
                                None => {
                                    self.fs.operator_path_resolve = false;
                                    self.pending_exit()?;
                                    label = L::Cleanup;
                                    continue;
                                }
                            };
                            backupptr = Some(bp.clone());
                            let bf = match self.make_file(&fname, None, None, 0, NO_FILTERS)? {
                                None => {
                                    self.fs.operator_path_resolve = false;
                                    label = L::PretendMissing;
                                    continue;
                                }
                                Some(f) => self.alloc_file(f),
                            };
                            if self.robust_unlink(&bp) != 0 && errno() != libc::ENOENT {
                                let e = errno();
                                self.fs.operator_path_resolve = false;
                                let ff = self.full_fname(&bp);
                                self.rsyserr(FERROR_XFER, e, &bfmt!("unlink {}", Bs(&ff)));
                                self.release_file(bf);
                                label = L::Cleanup;
                                continue;
                            }
                            f_copy = self.do_open_at(&bp, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_EXCL, 0o600);
                            if f_copy < 0 {
                                let e = errno();
                                self.fs.operator_path_resolve = false;
                                let ff = self.full_fname(&bp);
                                self.rsyserr(FERROR_XFER, e, &bfmt!("open {}", Bs(&ff)));
                                self.release_file(bf);
                                label = L::Cleanup;
                                continue;
                            }
                            back_file = Some(bf);
                            self.fs.operator_path_resolve = false;
                            fnamecmp_type = FNAMECMP_BACKUP;
                        }
                        if self.debug_gte(DEBUG_DELTASUM, 3) {
                            let b = self.big_num(sx.st.st_size as i64);
                            self.rprintf(FINFO, bfmt!("gen mapped {} of size {}\n", Bs(&fnamecmp), b));
                        }
                        if self.debug_gte(DEBUG_DELTASUM, 2) {
                            self.rprintf(FINFO, bfmt!("generating and sending sums for {}\n", ndx));
                        }
                        label = L::NotifyOthers;
                    }
                    L::PretendMissing => {
                        if self.o.preserve_hard_links != 0 && self.file(fid).hlink_not_last() {
                            self.file_mut(fid).flags |= FLAG_HLINK_WAIT;
                            let c = self.cur_flist;
                            self.flists[c].in_progress += 1;
                            label = L::Cleanup;
                            continue;
                        }
                        statret = -1;
                        real_ret = -1;
                        label = L::NotifyOthers;
                    }
                    L::NotifyOthers => {
                        if self.o.remove_source_files != 0 && self.o.delay_updates == 0 && self.gen.phase == 0 && self.o.dry_run == 0 {
                            self.increment_active_files(ndx, itemizing, code)?;
                        }
                        if self.inc_recurse && (self.o.dry_run == 0 || self.o.write_batch < 0) {
                            let c = self.cur_flist;
                            self.flists[c].in_progress += 1;
                        }
                        if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                            self.file_mut(fid).flags |= FLAG_FILE_SENT;
                        }
                        self.write_ndx(f_out, ndx)?;
                        if itemizing {
                            let mut iflags = ITEM_TRANSFER;
                            if self.o.always_checksum > 0 {
                                iflags |= ITEM_REPORT_CHANGE;
                            }
                            if fnamecmp_type != FNAMECMP_FNAME {
                                iflags |= ITEM_BASIS_TYPE_FOLLOWS;
                            }
                            if fnamecmp_type >= FNAMECMP_FUZZY {
                                iflags |= ITEM_XNAME_FOLLOWS;
                            }
                            let xn = fuzzy_name.clone().unwrap_or_default();
                            self.itemize(&fnamecmp, fid, -1, real_ret, &mut real_sx, iflags, fnamecmp_type, &xn)?;
                            real_sx.xattr = None;
                        }
                        if self.o.do_xfers == 0 {
                            if self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked() {
                                let st = sx.st;
                                self.finish_hard_link(fid, &fname, ndx, Some(&st), itemizing, code, -1)?;
                            }
                            label = L::Cleanup;
                            continue;
                        }
                        if self.o.read_batch != 0 {
                            label = L::Cleanup;
                            continue;
                        }
                        if statret != 0 || self.o.whole_file != 0 || sx.st.st_size <= 0 {
                            self.write_sum_head(f_out, None)?;
                        } else if self.generate_and_send_sums(fd, sx.st.st_size as i64, f_out, f_copy)? < 0 {
                            self.rprintf(FWARNING, bfmt!("WARNING: file is too large for checksum sending: {}\n", Bs(&fnamecmp)));
                            self.write_sum_head(f_out, None)?;
                        }
                        label = L::Cleanup;
                    }
                    L::ReturnWithSuccess => {
                        if self.o.dry_run == 0 {
                            self.send_msg_success(&fname, ndx)?;
                        }
                        label = L::Cleanup;
                    }
                    L::Cleanup => return Ok(()),
                }
            }
        })();
        // cleanup:
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        if let Some(bf) = back_file {
            let save = self.o.preserve_xattrs;
            let bp = backupptr.clone().unwrap_or_default();
            if self.o.preserve_xattrs != 0 && f_copy >= 0 {
                let bfd = self.backup_source_fd(&fname);
                if !self.backup_metadata_hardened() || bfd >= 0 {
                    self.copy_xattrs(&fname, bfd, &bp, f_copy);
                }
                if bfd >= 0 {
                    unsafe { libc::close(bfd) };
                }
                self.o.preserve_xattrs = 0;
            }
            if f_copy >= 0 {
                unsafe { libc::close(f_copy) };
            }
            let r2 = self.set_file_attrs(&bp, bf, None, None, 0);
            self.o.preserve_xattrs = save;
            if self.info_gte(INFO_BACKUP, 1) {
                self.rprintf(FINFO, bfmt!("backed up {} to {}\n", Bs(&fname), Bs(&bp)));
            }
            self.release_file(bf);
            res?;
            r2?;
            return Ok(());
        }
        res
    }

    fn handle_skipped_hlink(&mut self, fid: Fid, itemizing: bool, code: i32, f_out: i32) -> R<()> {
        let save = self.cur_flist;
        let (new_last_ndx, fl) = self.skip_hard_link(fid);
        if new_last_ndx < 0 {
            return Ok(());
        }
        let fl = fl.unwrap();
        self.cur_flist = fl;
        let f = self.flists[fl].files[(new_last_ndx - self.flists[fl].ndx_start) as usize];
        if self.file(f).flags & FLAG_HLINK_WAIT != 0 {
            self.file_mut(f).flags &= !FLAG_HLINK_WAIT;
            self.flists[fl].in_progress -= 1;
        }
        let fbuf = self.f_name_id(f);
        let r = self.recv_generator(&fbuf, f, new_last_ndx, itemizing, code, f_out);
        self.cur_flist = save;
        r
    }

    /// touch_up_dirs(): restore the dirs' permissions and times (ndx < 0: all of them).
    fn touch_up_dirs(&mut self, ndx: i32) -> R<()> {
        let files = self.dir_flist().files.clone();
        let (start, end) = if ndx < 0 { (0i32, files.len() as i32 - 1) } else { (ndx, ndx) };
        let mut i = start;
        while i <= end {
            let id = files[i as usize];
            let (active, mode, flags) = {
                let f = self.file(id);
                (f.is_active(), f.mode, f.flags)
            };
            if active && s_isdir(mode) && !(self.o.implied_dirs == 0 && flags & FLAG_IMPLIED_DIR != 0) {
                if self.debug_gte(DEBUG_TIME, 2) {
                    let n = self.f_name_id(id);
                    self.rprintf(FINFO, bfmt!("touch_up_dirs: {} ({})\n", Bs(&n), i));
                }
                let fix_dir_perms = self.o.am_root == 0 && mode & S_IWUSR == 0;
                if !(flags & FLAG_MISSING_DIR != 0 || !(self.gen.need_retouch_dir_times || fix_dir_perms)) {
                    let fname = self.f_name_id(id);
                    if fix_dir_perms {
                        self.gen_entry_chmod(&fname, id, mode);
                    }
                    if self.gen.need_retouch_dir_times {
                        let mut st = zstat();
                        if self.gen_entry_stat(&fname, id, &mut st, false) == 0 && self.mtime_differs(&st, id) {
                            st.st_mtime = self.file(id).modtime as _;
                            st.st_mtime_nsec = self.file(id).mod_nsec as _;
                            self.gen_entry_set_times(&fname, id, &st);
                        }
                    }
                    if self.gen.touch_counter >= self.gen.loopchk_limit {
                        if self.io.allowed_lull != 0 {
                            self.maybe_send_keepalive(crate::io::now(), MSK_ALLOW_FLUSH)?;
                        } else {
                            self.maybe_flush_socket(false)?;
                        }
                        self.gen.touch_counter = 0;
                    }
                }
            }
            i += 1;
            self.gen.touch_counter += 1;
        }
        Ok(())
    }

    pub fn check_for_finished_files(&mut self, itemizing: bool, code: i32, check_redo: bool) -> R<()> {
        loop {
            if self.o.preserve_hard_links != 0 {
                let mut ndx = self.get_hlink_num();
                if ndx != -1 {
                    let send_failed = ndx == -2;
                    if send_failed {
                        ndx = self.get_hlink_num();
                    }
                    let fl = self.flist_for_ndx(ndx, "check_for_finished_files.1")?;
                    if ndx < self.flists[fl].ndx_start {
                        bail!(RERR_PROTOCOL);
                    }
                    let f = self.flists[fl].files[(ndx - self.flists[fl].ndx_start) as usize];
                    let sfo = self.io.sock_f_out;
                    if send_failed {
                        self.handle_skipped_hlink(f, itemizing, code, sfo)?;
                    } else {
                        let n = self.f_name_id(f);
                        self.finish_hard_link(f, &n, ndx, None, itemizing, code, -1)?;
                    }
                    self.flists[fl].in_progress -= 1;
                    continue;
                }
            }
            if check_redo {
                let ndx = self.get_redo_num();
                if ndx != -1 {
                    let (save_max, save_min) = (self.o.max_size, self.o.min_size);
                    self.io.csum_length = SUM_LENGTH;
                    self.o.max_size = -1;
                    self.o.min_size = -1;
                    self.flip_redo_opts();
                    self.o.ignore_times += 1;
                    let save_flist = self.cur_flist;
                    let r: R<()> = (|| {
                        self.cur_flist = self.flist_for_ndx(ndx, "check_for_finished_files.2")?;
                        let c = self.cur_flist;
                        if ndx < self.flists[c].ndx_start {
                            bail!(RERR_PROTOCOL);
                        }
                        let f = self.flists[c].files[(ndx - self.flists[c].ndx_start) as usize];
                        let fbuf = match &self.gen.solo_file {
                            Some(s) => s.clone(),
                            None => self.f_name_id(f),
                        };
                        let sfo = self.io.sock_f_out;
                        self.recv_generator(&fbuf, f, ndx, itemizing, code, sfo)?;
                        let c = self.cur_flist;
                        self.flists[c].to_redo -= 1;
                        Ok(())
                    })();
                    self.cur_flist = save_flist;
                    self.io.csum_length = SHORT_SUM_LENGTH;
                    self.o.max_size = save_max;
                    self.o.min_size = save_min;
                    self.flip_redo_opts();
                    self.o.ignore_times -= 1;
                    r?;
                    continue;
                }
            }
            if self.cur_flist == 0 || self.flists.is_empty() {
                break;
            }
            if self.flists[0].in_progress != 0 || self.flists[0].to_redo != 0 {
                break;
            }
            let sfo = self.io.sock_f_out;
            self.write_ndx(sfo, NDX_DONE)?;
            if self.o.read_batch == 0 && !self.flist_eof {
                let mut old_total = 0;
                for i in 0..self.cur_flist.min(self.flists.len()) {
                    old_total += self.flists[i].used();
                }
                let important = !self.flist_eof && self.file_total - old_total < MIN_FILECNT_LOOKAHEAD / 2;
                self.maybe_flush_socket(important)?;
            }
            if self.o.delete_during == 2 || !self.gen.dir_tweaking {
            } else {
                let p = self.flists[0].parent_ndx;
                if p >= 0 && p < self.dir_flist().used() {
                    self.touch_up_dirs(p)?;
                }
            }
            self.flist_free_first();
        }
        Ok(())
    }

    fn flip_redo_opts(&mut self) {
        let o = &mut self.o;
        o.ignore_existing = -o.ignore_existing;
        o.ignore_non_existing = -o.ignore_non_existing;
        o.update_only = -o.update_only;
        o.always_checksum = -o.always_checksum;
        o.size_only = -o.size_only;
        o.append_mode = -o.append_mode;
        o.make_backups = -o.make_backups;
    }

    fn create_deferred_symlinks(&mut self) -> R<()> {
        let list = std::mem::take(&mut self.gen.deferred_symlinks);
        for ds in list {
            let mut sx = StatX::default();
            let mut statret = self.gen_entry_stat(&ds.fname, ds.fid, &mut sx.st, false);
            let sl = self.file(ds.fid).symlink.clone().unwrap_or_default();
            let del = if statret == 0 { DEL_FOR_SYMLINK } else { 0 };
            if self.atomic_create(ds.fid, &ds.fname, Some(&sl), None, (0, 0), &mut sx, del)? {
                self.set_file_attrs(&ds.fname, ds.fid, None, None, 0)?;
                if ds.itemizing {
                    if statret == 0 && !s_islnk(sx.st.st_mode as u32) {
                        statret = -1;
                    }
                    self.itemize(&ds.fname, ds.fid, ds.ndx, statret, &mut sx, ITEM_LOCAL_CHANGE | ITEM_REPORT_CHANGE, 0, b"")?;
                }
                if ds.code != FNONE && self.info_gte(INFO_NAME, 1) {
                    self.rprintf(ds.code, bfmt!("{} -> {}\n", Bs(&ds.fname), Bs(&sl)));
                }
            }
        }
        Ok(())
    }

    fn early_delay_done_msg(&self) -> bool {
        self.o.delay_updates == 0 && !self.gen.defer_symlinks
    }

    fn early_delete_done_msg(&self) -> bool {
        !(self.o.delete_during == 2 || self.o.delete_after != 0 || self.gen.defer_symlinks)
    }

    /// generate_files(): the generator's main loop.
    pub fn generate_files(&mut self, f_out: i32, local_name: Option<&[u8]>) -> R<()> {
        let itemizing;
        let code;
        if self.protocol_version >= 29 {
            itemizing = true;
            self.gen.maybe_attrs_report = if self.o.stdout_format_has_i != 0 { 0 } else { ATTRS_REPORT };
            code = if self.o.logfile_format_has_i != 0 { FNONE } else { FLOG };
        } else if self.o.am_daemon != 0 {
            itemizing = self.o.logfile_format_has_i != 0 && self.o.do_xfers != 0;
            self.gen.maybe_attrs_report = ATTRS_REPORT;
            code = if itemizing || self.o.do_xfers == 0 { FCLIENT } else { FINFO };
        } else if self.o.am_server == 0 {
            itemizing = self.o.stdout_format_has_i != 0;
            self.gen.maybe_attrs_report = if self.o.stdout_format_has_i != 0 { 0 } else { ATTRS_REPORT };
            code = if itemizing { FNONE } else { FINFO };
        } else {
            itemizing = false;
            self.gen.maybe_attrs_report = ATTRS_REPORT;
            code = FINFO;
        }
        let save_info_flist = self.o.info_levels[INFO_FLIST];
        let save_info_progress = self.o.info_levels[INFO_PROGRESS];
        self.gen.solo_file = local_name.map(|l| l.to_vec());
        self.gen.dir_tweaking = !(self.o.list_only != 0 || local_name.is_some() || self.o.dry_run != 0);
        self.gen.need_retouch_dir_times = self.o.preserve_mtimes != 0 && self.o.omit_dir_times == 0;
        self.gen.loopchk_limit = if self.io.allowed_lull != 0 { self.io.allowed_lull * 5 } else { 200 };
        self.gen.symlink_timeset_failed_flags = ITEM_REPORT_TIME | if self.protocol_version >= 30 || self.o.am_server == 0 { ITEM_REPORT_TIMEFAIL } else { 0 };
        self.gen.implied_dirs_are_missing = self.o.relative_paths != 0 && self.o.implied_dirs == 0 && self.protocol_version < 30;
        self.gen.defer_symlinks = self.o.delay_symlinks != 0 && self.o.dry_run == 0;
        if self.debug_gte(DEBUG_GENR, 1) {
            let p = unsafe { libc::getpid() };
            self.rprintf(FINFO, bfmt!("generator starting pid={}\n", p));
        }
        let solo = local_name.is_some();
        if self.o.delete_before != 0 && !solo && self.flists[self.cur_flist].used() > 0 {
            self.do_delete_pass()?;
        }
        if self.o.delete_during == 2 {
            self.init_delete_delay();
        }
        self.o.info_levels[INFO_FLIST] = 0;
        self.o.info_levels[INFO_PROGRESS] = 0;
        if self.o.append_mode > 0 || self.o.whole_file < 0 {
            self.o.whole_file = 0;
        }
        if self.debug_gte(DEBUG_FLIST, 1) {
            let s = if self.o.whole_file != 0 { "disabled for local transfer or --whole-file" } else { "enabled" };
            self.rprintf(FINFO, bfmt!("delta-transmission {}\n", s));
        }
        self.gen.dflt_perms = ACCESSPERMS & !self.orig_umask;
        let mut next_loopchk = 0;
        loop {
            if self.o.preserve_hard_links != 0 && self.inc_recurse {
                while !self.flist_eof && self.file_total < MIN_FILECNT_LOOKAHEAD / 2 {
                    self.wait_for_receiver()?;
                }
            }
            let c = self.cur_flist;
            let pn = self.flists[c].parent_ndx;
            if self.inc_recurse && pn >= 0 && pn < self.dir_flist().used() {
                let fp = self.dir_flist().files[pn as usize];
                let fbuf = match &self.gen.solo_file {
                    Some(s) => s.clone(),
                    None => self.f_name_id(fp),
                };
                let ndx = self.flists[c].ndx_start - 1;
                self.recv_generator(&fbuf, fp, ndx, itemizing, code, f_out)?;
                if self.o.delete_during != 0 && self.o.dry_run < 2 && self.o.list_only == 0 && self.file(fp).flags & FLAG_MISSING_DIR == 0 {
                    if self.file(fp).flags & FLAG_CONTENT_DIR != 0 {
                        let dirdev = if self.o.one_file_system != 0 {
                            let d = self.file(fp).dir_dev;
                            makedev(d.0, d.1) as i64
                        } else {
                            0
                        };
                        self.delete_in_dir(Some(&fbuf), Some(fp), dirdev)?;
                    } else {
                        let d = self.file(fp).depth;
                        self.change_local_filter_dir(Some(&fbuf), d)?;
                    }
                }
            }
            let (low, high) = (self.flists[self.cur_flist].low, self.flists[self.cur_flist].high);
            let mut i = low;
            while i <= high {
                let c = self.cur_flist;
                let id = self.flists[c].sorted()[i as usize];
                if !self.file(id).is_active() {
                    i += 1;
                    continue;
                }
                let start = self.flists[c].ndx_start;
                let ndx = if self.o.need_unsorted_flist != 0 { self.file(id).unsort_ndx } else { i + start };
                let fbuf = match &self.gen.solo_file {
                    Some(s) => s.clone(),
                    None => self.f_name_id(id),
                };
                self.recv_generator(&fbuf, id, ndx, itemizing, code, f_out)?;
                self.check_for_finished_files(itemizing, code, false)?;
                if i + start >= next_loopchk {
                    if self.io.allowed_lull != 0 {
                        self.maybe_send_keepalive(crate::io::now(), MSK_ALLOW_FLUSH)?;
                    } else {
                        self.maybe_flush_socket(false)?;
                    }
                    next_loopchk += self.gen.loopchk_limit;
                }
                i += 1;
            }
            if !self.inc_recurse {
                self.write_ndx(f_out, NDX_DONE)?;
                break;
            }
            loop {
                self.check_for_finished_files(itemizing, code, true)?;
                if self.cur_flist + 1 < self.flists.len() || self.flist_eof {
                    break;
                }
                self.wait_for_receiver()?;
            }
            // C: `while ((cur_flist = cur_flist->next) != NULL)` leaves it NULL, so
            // check_for_finished_files() goes on to send the last flist's NDX_DONE.
            if self.cur_flist + 1 >= self.flists.len() {
                self.cur_flist = usize::MAX;
                break;
            }
            self.cur_flist += 1;
        }
        if self.o.delete_during != 0 {
            self.delete_in_dir(None, None, 0)?;
        }
        self.gen.phase += 1;
        if self.debug_gte(DEBUG_GENR, 1) {
            let p = self.gen.phase;
            self.rprintf(FINFO, bfmt!("generate_files phase={}\n", p));
        }
        loop {
            self.check_for_finished_files(itemizing, code, true)?;
            if self.io.msgdone_cnt != 0 {
                break;
            }
            self.wait_for_receiver()?;
        }
        self.gen.phase += 1;
        if self.debug_gte(DEBUG_GENR, 1) {
            let p = self.gen.phase;
            self.rprintf(FINFO, bfmt!("generate_files phase={}\n", p));
        }
        self.write_ndx(f_out, NDX_DONE)?;
        if self.protocol_version >= 29 && self.early_delay_done_msg() {
            self.write_ndx(f_out, NDX_DONE)?;
        }
        if self.protocol_version >= 31 && self.early_delete_done_msg() {
            if self.o.delete_mode != 0 || self.o.force_delete != 0 || self.o.read_batch != 0 {
                self.write_del_stats(f_out)?;
            }
            if self.early_delay_done_msg() {
                self.write_ndx(f_out, NDX_DONE)?;
            }
        }
        loop {
            self.check_for_finished_files(itemizing, code, false)?;
            if self.io.msgdone_cnt > 1 {
                break;
            }
            self.wait_for_receiver()?;
        }
        if self.gen.defer_symlinks {
            self.create_deferred_symlinks()?;
        }
        if self.protocol_version >= 29 {
            self.gen.phase += 1;
            if self.debug_gte(DEBUG_GENR, 1) {
                let p = self.gen.phase;
                self.rprintf(FINFO, bfmt!("generate_files phase={}\n", p));
            }
            if !self.early_delay_done_msg() {
                self.write_ndx(f_out, NDX_DONE)?;
                if self.protocol_version >= 31 && self.early_delete_done_msg() {
                    self.write_ndx(f_out, NDX_DONE)?;
                }
            }
            while self.io.msgdone_cnt == 2 {
                self.wait_for_receiver()?;
            }
        }
        self.o.info_levels[INFO_FLIST] = save_info_flist;
        self.o.info_levels[INFO_PROGRESS] = save_info_progress;
        if self.o.delete_during == 2 {
            self.do_delayed_deletions()?;
        }
        if self.o.delete_after != 0 && !solo && self.file_total > 0 {
            self.do_delete_pass()?;
        }
        if self.o.max_delete >= 0 && self.del.skipped_deletes != 0 {
            let n = self.comma_num(self.del.skipped_deletes as i64);
            self.rprintf(FWARNING, bfmt!("Deletions stopped due to --max-delete limit ({} skipped)\n", n));
            self.io_error |= IOERR_DEL_LIMIT;
        }
        if self.protocol_version >= 31 {
            if !self.early_delete_done_msg() {
                if self.o.delete_mode != 0 || self.o.force_delete != 0 || self.o.read_batch != 0 {
                    self.write_del_stats(f_out)?;
                }
                self.write_ndx(f_out, NDX_DONE)?;
            }
            while self.io.msgdone_cnt == 3 {
                self.wait_for_receiver()?;
            }
        }
        if (self.gen.need_retouch_dir_perms || self.gen.need_retouch_dir_times) && self.gen.dir_tweaking && (!self.inc_recurse || self.o.delete_during == 2) {
            self.touch_up_dirs(-1)?;
        }
        if self.debug_gte(DEBUG_GENR, 1) {
            self.rprintf(FINFO, b"generate_files finished\n".to_vec());
        }
        Ok(())
    }
}
