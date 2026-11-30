//! hlink.c: hard-link groups — the sender's dev/inode table, the receiver's grouping of
//! the file list, and linking each group member to the first one that is done.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::StatX;
use crate::syscall::{zstat, Stat};
use crate::{bail, bfmt};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub enum Prior {
    /// Not finished yet: the (wire) index of the last member seen so far.
    Pending(i32),
    /// Finished: the name of the member to link to.
    Done(Bytes),
}

#[derive(Clone, Default)]
pub struct HlState {
    pub dev_tbl: Option<HashMap<i64, HashMap<i64, i32>>>,
    pub prior_hlinks: Option<HashMap<i32, Prior>>,
}

impl Rs {
    pub fn init_hard_links(&mut self) {
        if self.o.am_sender != 0 || self.protocol_version < 30 {
            self.hl.dev_tbl = Some(HashMap::new());
        } else if self.inc_recurse {
            self.hl.prior_hlinks = Some(HashMap::new());
        }
    }

    /// idev_find(): the stored value for dev:ino, -1 when new.
    pub fn idev_find(&mut self, dev: i64, ino: i64) -> i32 {
        let t = self.hl.dev_tbl.get_or_insert_with(HashMap::new);
        let created = !t.contains_key(&(dev + 1));
        let inner = t.entry(dev + 1).or_default();
        let v = *inner.get(&ino).unwrap_or(&-1);
        if created && self.debug_gte(DEBUG_HLINK, 3) {
            let w = self.who_am_i();
            let b = self.big_num(dev);
            self.rprintf(FINFO, bfmt!("[{}] created hashtable for dev {}\n", w, b));
        }
        v
    }

    pub fn idev_set(&mut self, dev: i64, ino: i64, val: i32) {
        let t = self.hl.dev_tbl.get_or_insert_with(HashMap::new);
        t.entry(dev + 1).or_default().insert(ino, val);
    }

    pub fn idev_destroy(&mut self) {
        self.hl.dev_tbl = None;
    }

    fn match_gnums(&mut self, fl: usize, ndx_list: &mut Vec<i32>) -> R<()> {
        let sorted = self.flists[fl].sorted().clone();
        let ndx_start = self.flists[fl].ndx_start;
        let arena = &self.fl.arena;
        ndx_list.sort_by(|a, b| {
            let g1 = arena[sorted[*a as usize] as usize].hl_gnum;
            let g2 = arena[sorted[*b as usize] as usize].hl_gnum;
            g1.cmp(&g2).then(a.cmp(b))
        });
        let unsort = self.o.need_unsorted_flist != 0 && (self.o.am_sender == 0 || self.inc_recurse);
        let count = ndx_list.len();
        let mut from = 0usize;
        while from < count {
            let mut file = sorted[ndx_list[from] as usize];
            let mut gnum = self.file(file).hl_gnum;
            let mut prev: i32;
            let mut pending_node = false;
            if self.inc_recurse {
                let ph = self.hl.prior_hlinks.get_or_insert_with(HashMap::new);
                match ph.get(&gnum).cloned() {
                    None => {
                        if gnum < ndx_start {
                            self.rprintf(FERROR, bfmt!("hard-link gnum {} precedes flist start {}\n", gnum, ndx_start));
                            bail!(RERR_PROTOCOL);
                        }
                        self.hl.prior_hlinks.as_mut().unwrap().insert(gnum, Prior::Pending(0));
                        self.file_mut(file).flags |= FLAG_HLINK_FIRST;
                        prev = -1;
                        pending_node = true;
                    }
                    Some(Prior::Pending(p)) => {
                        pending_node = true;
                        prev = p;
                        match self.file_at_ndx(prev) {
                            Some((_, pf)) => self.file_mut(pf).flags &= !FLAG_HLINK_LAST,
                            None => {
                                self.file_mut(file).flags |= FLAG_HLINK_FIRST;
                                prev = -1;
                            }
                        }
                    }
                    Some(Prior::Done(_)) => prev = -1,
                }
            } else {
                self.file_mut(file).flags |= FLAG_HLINK_FIRST;
                prev = -1;
            }
            while from < count - 1 {
                let file_next = sorted[ndx_list[from + 1] as usize];
                let gnum_next = self.file(file_next).hl_gnum;
                if gnum != gnum_next {
                    break;
                }
                self.file_mut(file).hl_prev = prev;
                prev = if unsort { self.file(file).unsort_ndx } else { ndx_list[from] + ndx_start };
                file = file_next;
                gnum = gnum_next;
                from += 1;
            }
            if prev < 0 && !self.inc_recurse {
                let f = self.file_mut(file);
                f.flags &= !(FLAG_HLINKED | FLAG_HLINK_FIRST);
                f.flags |= FLAG_HLINK_DONE;
                from += 1;
                continue;
            }
            self.file_mut(file).flags |= FLAG_HLINK_LAST;
            self.file_mut(file).hl_prev = prev;
            if self.inc_recurse && pending_node {
                let p = if unsort { self.file(file).unsort_ndx } else { ndx_list[from] + ndx_start };
                self.hl.prior_hlinks.as_mut().unwrap().insert(gnum, Prior::Pending(p));
            }
            from += 1;
        }
        Ok(())
    }

    pub fn match_hard_links(&mut self, fl: usize) -> R<()> {
        if self.o.list_only == 0 && self.flists[fl].used() != 0 {
            let mut ndx_list: Vec<i32> = Vec::new();
            let sorted = self.flists[fl].sorted().clone();
            for (i, &id) in sorted.iter().enumerate() {
                if self.file(id).is_hlinked() {
                    ndx_list.push(i as i32);
                }
            }
            if !ndx_list.is_empty() {
                self.match_gnums(fl, &mut ndx_list)?;
            }
        }
        if self.protocol_version < 30 {
            self.idev_destroy();
        }
        Ok(())
    }

    fn maybe_hard_link(&mut self, fid: Fid, ndx: i32, fname: &[u8], statret: i32, sx: &mut StatX, oldname: &[u8], old_st: &Stat, realname: &[u8], itemizing: bool, code: i32) -> R<i32> {
        if statret == 0 && sx.st.st_dev == old_st.st_dev && sx.st.st_ino == old_st.st_ino {
            if itemizing {
                self.itemize(fname, fid, ndx, statret, sx, ITEM_LOCAL_CHANGE | ITEM_XNAME_FOLLOWS, 0, b"")?;
            }
            if self.info_gte(INFO_NAME, 2) && self.gen.maybe_attrs_report != 0 {
                self.rprintf(FCLIENT, bfmt!("{} is uptodate\n", Bs(fname)));
            }
            self.file_mut(fid).flags |= FLAG_HLINK_DONE;
            return Ok(0);
        }
        let del = if statret == 0 { DEL_FOR_FILE } else { 0 };
        if self.atomic_create(fid, fname, None, Some(oldname), (0, 0), sx, del)? {
            if itemizing {
                self.itemize(fname, fid, ndx, statret, sx, ITEM_LOCAL_CHANGE | ITEM_XNAME_FOLLOWS, 0, realname)?;
            }
            if code != FNONE && self.info_gte(INFO_NAME, 1) {
                self.rprintf(code, bfmt!("{} => {}\n", Bs(fname), Bs(realname)));
            }
            return Ok(0);
        }
        Ok(-1)
    }

    /// check_prior(): (finished name, prev_ndx, list of the prior member).
    fn check_prior(&mut self, fid: Fid, gnum: i32) -> (Option<Bytes>, i32, Option<usize>) {
        let mut prev_ndx = self.file(fid).hl_prev;
        loop {
            if prev_ndx < 0 {
                break;
            }
            let (fl, fp) = match self.file_at_ndx(prev_ndx) {
                Some(x) => x,
                None => break,
            };
            if self.file(fp).flags & FLAG_SKIP_HLINK == 0 {
                return (None, prev_ndx, Some(fl));
            }
            prev_ndx = self.file(fp).hl_prev;
            self.file_mut(fid).hl_prev = prev_ndx;
        }
        if prev_ndx >= 0 {
            self.file_mut(fid).hl_prev = -1;
        }
        if self.inc_recurse {
            if let Some(n) = self.hl.prior_hlinks.as_ref().and_then(|p| p.get(&gnum)).cloned() {
                match n {
                    Prior::Done(name) => return (Some(name), -1, None),
                    Prior::Pending(_) => self.file_mut(fid).hl_prev = -1,
                }
            }
        }
        (None, -1, None)
    }

    /// hard_link_check(): 0 = process the file, 1 = skip it, -1 = error.
    pub fn hard_link_check(&mut self, fid: Fid, ndx: i32, fname: &[u8], mut statret: i32, sx: &mut StatX, mut itemizing: bool, mut code: i32) -> R<i32> {
        let gnum = if self.inc_recurse { self.file(fid).hl_gnum } else { -1 };
        let (mut prev_name, mut prev_ndx, mut flist) = self.check_prior(fid, gnum);
        let mut realname = prev_name.clone();
        if prev_name.is_none() {
            let fl = match flist {
                None => {
                    if self.debug_gte(DEBUG_HLINK, 2) {
                        let n = self.f_name_id(fid);
                        self.rprintf(FINFO, bfmt!("hlink for {} ({},{}): virtual first\n", ndx, Bs(&n), gnum));
                    }
                    return Ok(0);
                }
                Some(f) => f,
            };
            let mut prev_file = self.flists[fl].files[(prev_ndx - self.flists[fl].ndx_start) as usize];
            if self.file(prev_file).flags & FLAG_HLINK_DONE == 0 {
                if self.file(prev_file).flags & FLAG_FILE_SENT != 0 {
                    let pp = self.file(prev_file).hl_prev;
                    if pp >= 0 && self.file_at_ndx(pp).is_some() {
                        self.file_mut(fid).hl_prev = pp;
                    } else {
                        self.file_mut(fid).hl_prev = -1;
                    }
                    self.file_mut(prev_file).hl_prev = ndx;
                    self.file_mut(fid).flags |= FLAG_FILE_SENT | FLAG_HLINK_WAIT;
                    let c = self.cur_flist;
                    self.flists[c].in_progress += 1;
                    if self.debug_gte(DEBUG_HLINK, 2) {
                        let n = self.f_name_id(fid);
                        let hp = self.file(fid).hl_prev;
                        self.rprintf(FINFO, bfmt!("hlink for {} ({},{}): waiting for {}\n", ndx, Bs(&n), gnum, hp));
                    }
                    return Ok(1);
                }
                if self.debug_gte(DEBUG_HLINK, 2) {
                    let n = self.f_name_id(fid);
                    self.rprintf(FINFO, bfmt!("hlink for {} ({},{}): looking for a leader\n", ndx, Bs(&n), gnum));
                }
                return Ok(0);
            }
            if self.file(prev_file).flags & FLAG_HLINK_FIRST == 0 {
                let (pn, pnd, pfl) = self.check_prior(prev_file, gnum);
                prev_name = pn.clone();
                realname = pn;
                prev_ndx = pnd;
                flist = pfl;
                self.file_mut(fid).hl_prev = prev_ndx;
            }
            if prev_name.is_none() {
                let fl = flist.unwrap();
                prev_file = self.flists[fl].files[(prev_ndx - self.flists[fl].ndx_start) as usize];
                let alt_dest = self.file(prev_file).hl_prev;
                if self.debug_gte(DEBUG_HLINK, 2) {
                    let n = self.f_name_id(fid);
                    self.rprintf(FINFO, bfmt!("hlink for {} ({},{}): found flist match (alt {})\n", ndx, Bs(&n), gnum, alt_dest));
                }
                if alt_dest >= 0 && self.o.dry_run != 0 {
                    let pn = self.f_name_id(prev_file);
                    prev_name = Some(crate::util::pathjoin(&self.o.basis_dir[alt_dest as usize], &pn));
                    realname = Some(pn);
                } else {
                    let pn = self.f_name_id(prev_file);
                    prev_name = Some(pn.clone());
                    realname = Some(pn);
                }
            }
        }
        let prev_name = prev_name.unwrap();
        let realname = realname.unwrap_or_else(|| prev_name.clone());
        if self.debug_gte(DEBUG_HLINK, 2) {
            let n = self.f_name_id(fid);
            self.rprintf(FINFO, bfmt!("hlink for {} ({},{}): leader is {} ({})\n", ndx, Bs(&n), gnum, prev_ndx, Bs(&prev_name)));
        }
        let mut prev_st = zstat();
        if self.link_stat(&prev_name, &mut prev_st, false) < 0 {
            let e = errno();
            if self.o.dry_run == 0 || e != libc::ENOENT {
                let ff = self.full_fname(&prev_name);
                self.rsyserr(FERROR_XFER, e, &bfmt!("stat {} failed", Bs(&ff)));
                return Ok(-1);
            }
            prev_st = zstat();
        }
        if statret < 0 && !self.o.basis_dir.is_empty() {
            let mut alt_sx = StatX::default();
            let mut cmpbuf: Bytes = Vec::new();
            let nb = self.o.basis_dir.len();
            for j in 0..nb {
                cmpbuf = crate::util::pathjoin(&self.o.basis_dir[j], fname);
                alt_sx = StatX::default();
                if self.link_stat(&cmpbuf, &mut alt_sx.st, false) < 0 {
                    continue;
                }
                if self.o.alt_dest_type == LINK_DEST {
                    if prev_st.st_dev != alt_sx.st.st_dev || prev_st.st_ino != alt_sx.st.st_ino {
                        continue;
                    }
                    statret = 1;
                    if self.o.stdout_format_has_i == 0 || (!self.info_gte(INFO_NAME, 2) && self.o.stdout_format_has_i < 2) {
                        itemizing = false;
                        code = FNONE;
                        if self.info_gte(INFO_NAME, 2) && self.gen.maybe_attrs_report != 0 {
                            self.rprintf(FCLIENT, bfmt!("{} is uptodate\n", Bs(fname)));
                        }
                    }
                    break;
                }
                let st = alt_sx.st;
                if !s_isreg(self.file(fid).mode) || !self.quick_check_ok(FT_REG, &cmpbuf, fid, &st)? {
                    continue;
                }
                statret = 1;
                if self.unchanged_attrs(&cmpbuf, fid, &mut alt_sx)? {
                    break;
                }
            }
            if statret == 1 {
                sx.st = alt_sx.st;
                if self.o.preserve_acls != 0 && !s_islnk(self.file(fid).mode) {
                    sx.free_acl();
                    if !alt_sx.acl_ready() {
                        self.get_acl(&cmpbuf, sx);
                    } else {
                        sx.acc_acl = alt_sx.acc_acl.take();
                        sx.def_acl = alt_sx.def_acl.take();
                    }
                }
                if self.o.preserve_xattrs != 0 {
                    sx.xattr = None;
                    if alt_sx.xattr.is_none() {
                        self.get_xattr(&cmpbuf, -1, sx);
                    } else {
                        sx.xattr = alt_sx.xattr.take();
                    }
                }
            }
        }
        if self.maybe_hard_link(fid, ndx, fname, statret, sx, &prev_name, &prev_st, &realname, itemizing, code)? < 0 {
            return Ok(0);
        }
        if self.o.remove_source_files == 1 && self.o.do_xfers != 0 {
            self.send_msg_success(fname, ndx)?;
        }
        Ok(1)
    }

    pub fn hard_link_one(&mut self, fid: Fid, fname: &[u8], oldname: &[u8], terse: bool) -> bool {
        if self.do_link_at(oldname, fname) < 0 {
            let e = errno();
            let code;
            if terse {
                if !self.info_gte(INFO_NAME, 1) {
                    return false;
                }
                code = FINFO;
            } else {
                code = FERROR_XFER;
            }
            let ff = self.full_fname(fname);
            self.rsyserr(code, e, &bfmt!("link {} => {} failed", Bs(&ff), Bs(oldname)));
            return false;
        }
        self.file_mut(fid).flags |= FLAG_HLINK_DONE;
        true
    }

    pub fn finish_hard_link(&mut self, fid: Fid, fname: &[u8], fin_ndx: i32, stp: Option<&Stat>, itemizing: bool, code: i32, alt_dest: i32) -> R<()> {
        let mut st = zstat();
        let mut prev_ndx = self.file(fid).hl_prev;
        let stv: Stat;
        match stp {
            Some(s) => stv = *s,
            None => {
                if prev_ndx >= 0 {
                    if self.link_stat(fname, &mut st, false) < 0 && self.o.dry_run == 0 {
                        let e = errno();
                        let ff = self.full_fname(fname);
                        self.rsyserr(FERROR_XFER, e, &bfmt!("stat {} failed", Bs(&ff)));
                        return Ok(());
                    }
                }
                stv = st;
            }
        }
        self.file_mut(fid).flags |= FLAG_HLINK_FIRST | FLAG_HLINK_DONE;
        self.file_mut(fid).hl_prev = alt_dest;
        let our_name: Bytes = if alt_dest >= 0 && self.o.dry_run != 0 {
            let n = self.f_name_id(fid);
            crate::util::pathjoin(&self.o.basis_dir[alt_dest as usize], &n)
        } else {
            fname.to_vec()
        };
        let mut file = fid;
        while prev_ndx >= 0 {
            let ndx = prev_ndx;
            let (fl, f2) = match self.file_at_ndx(ndx) {
                Some(x) => x,
                None => break,
            };
            file = f2;
            {
                let f = self.file_mut(file);
                f.flags = (f.flags & !FLAG_HLINK_FIRST) | FLAG_HLINK_DONE;
                prev_ndx = f.hl_prev;
                f.hl_prev = fin_ndx;
            }
            let pname = self.f_name_id(file);
            let mut psx = StatX::default();
            let prev_statret = self.link_stat(&pname, &mut psx.st, false);
            let val = self.maybe_hard_link(file, ndx, &pname, prev_statret, &mut psx, &our_name, &stv, fname, itemizing, code)?;
            if self.file(file).flags & FLAG_HLINK_WAIT != 0 {
                self.file_mut(file).flags &= !FLAG_HLINK_WAIT;
                self.flists[fl].in_progress -= 1;
            }
            if val < 0 {
                continue;
            }
            if self.o.remove_source_files == 1 && self.o.do_xfers != 0 {
                self.send_msg_success(fname, ndx)?;
            }
        }
        if self.inc_recurse {
            let gnum = self.file(file).hl_gnum;
            let n = self.hl.prior_hlinks.as_ref().and_then(|p| p.get(&gnum)).cloned();
            match n {
                None => {
                    let pn = self.f_name_id(file);
                    self.rprintf(FERROR, bfmt!("Unable to find a hlink node for {} ({})\n", gnum, Bs(&pn)));
                    bail!(RERR_MESSAGEIO);
                }
                Some(Prior::Done(old)) => {
                    let pn = self.f_name_id(file);
                    self.rprintf(
                        FINFO,
                        bfmt!("hlink: group {} already finished at {}; re-rooting at {} ({})\n", gnum, Bs(&old), Bs(&our_name), Bs(&pn)),
                    );
                }
                Some(Prior::Pending(_)) => {}
            }
            self.hl.prior_hlinks.as_mut().unwrap().insert(gnum, Prior::Done(our_name));
        }
        Ok(())
    }

    /// skip_hard_link(): the index of a prior member that now becomes the last, or -1.
    pub fn skip_hard_link(&mut self, fid: Fid) -> (i32, Option<usize>) {
        self.file_mut(fid).flags |= FLAG_SKIP_HLINK;
        if self.file(fid).flags & FLAG_HLINK_LAST == 0 {
            return (-1, None);
        }
        let g = self.file(fid).hl_gnum;
        let (_, prev_ndx, fl) = self.check_prior(fid, g);
        if prev_ndx >= 0 {
            let fl = fl.unwrap();
            let f = self.flists[fl].files[(prev_ndx - self.flists[fl].ndx_start) as usize];
            if self.file(f).flags & (FLAG_HLINK_DONE | FLAG_FILE_SENT) != 0 {
                return (-1, None);
            }
            self.file_mut(f).flags |= FLAG_HLINK_LAST;
            return (prev_ndx, Some(fl));
        }
        (prev_ndx, None)
    }
}
