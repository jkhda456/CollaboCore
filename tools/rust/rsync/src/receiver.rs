//! receiver.c: the receiving pseudo-process — temp files, the basis-file opens, the
//! delta reconstruction (receive_data), --delay-updates, batch replay bookkeeping and
//! recv_files() (its main loop).

use crate::core::*;
use crate::flist::Fid;
use crate::io::FlistNdxList;
use crate::options::*;
use crate::rs::Rs;
use crate::rsync::dest_mode;
use crate::syscall::zstat;
use crate::util::BitBag;
use crate::{bail, bfmt};

const TMPNAME_SUFFIX: &[u8] = b".XXXXXX";
const TMPNAME_SUFFIX_LEN: usize = 7;
const MAX_UNIQUE_NUMBER: u32 = 999999;
const MAX_UNIQUE_LOOP: u32 = 100;
const NAME_MAX: usize = 255;
const CHUNK_SIZE: i64 = 32 * 1024;

#[derive(Clone)]
pub struct RecvState {
    pub fio: crate::fileio::FioState,
    delayed_bits: Option<BitBag>,
    phase: i32,
    redoing: bool,
    batch_redo_list: FlistNdxList,
    updating_basis_or_equiv: bool,
    counter_limit: u32,
    redo_ndx: i32,
    gen_next_ndx: i32,
    gen_done_cnt: i32,
    gen_got_eof: bool,
    /// The receive_data() file checksum (C's static file_sum1).
    file_sum1: Bytes,
}

impl Default for RecvState {
    fn default() -> Self {
        RecvState {
            fio: Default::default(),
            delayed_bits: None,
            phase: 0,
            redoing: false,
            batch_redo_list: Default::default(),
            updating_basis_or_equiv: false,
            counter_limit: 0,
            redo_ndx: -1,
            gen_next_ndx: -1,
            gen_done_cnt: 0,
            gen_got_eof: false,
            file_sum1: Vec::new(),
        }
    }
}

impl Rs {
    /// secure_basis_open(): open a basis/output path under the receiver's confinement.
    fn secure_basis_open(&mut self, basedir: Option<&[u8]>, relpath: &[u8], flags: i32, mode: u32) -> i32 {
        let joined = |me: &mut Rs| -> Option<Bytes> {
            match basedir {
                Some(b) => {
                    let p = crate::util::pathjoin(b, relpath);
                    if p.len() >= MAXPATHLEN {
                        set_errno(libc::ENAMETOOLONG);
                        let _ = me;
                        return None;
                    }
                    Some(p)
                }
                None => Some(relpath.to_vec()),
            }
        };
        if self.symlink_optout_allowed() {
            return match joined(self) {
                Some(p) => self.do_open(&p, flags, mode),
                None => -1,
            };
        }
        if self.fs.operator_path_resolve {
            let p = match joined(self) {
                Some(p) => p,
                None => return -1,
            };
            let (dfd, lf) = self.owner_walk_parent(&p);
            if dfd < 0 {
                return -1;
            }
            let fd = self.do_open_atfd(dfd, &lf, flags, mode);
            let e = if fd < 0 { errno() } else { 0 };
            unsafe { libc::close(dfd) };
            set_errno(e);
            return fd;
        }
        if self.o.am_daemon == 0 || (self.am_chrooted && self.module_dirlen == 0) {
            return match joined(self) {
                Some(p) => self.do_open(&p, flags, mode),
                None => -1,
            };
        }
        if basedir.is_none() && relpath.first() == Some(&b'/') {
            let s = relpath.iter().rposition(|&c| c == b'/').unwrap();
            let lf = &relpath[s + 1..];
            let dir: &[u8] = if s == 0 { b"/" } else { &relpath[..s] };
            if dir.len() >= MAXPATHLEN {
                set_errno(libc::ENAMETOOLONG);
                return -1;
            }
            return self.secure_relative_open(Some(dir), lf, flags, mode);
        }
        self.secure_relative_open(basedir, relpath, flags, mode)
    }

    fn secure_recv_open(&mut self, path: &[u8], flags: i32, mode: u32, owner_walk: bool) -> i32 {
        let save = self.fs.operator_path_resolve;
        if owner_walk {
            self.fs.operator_path_resolve = true;
        }
        let fd = self.secure_basis_open(None, path, flags, mode);
        self.fs.operator_path_resolve = save;
        fd
    }

    /// open_readonly_inplace(): open a read-only file for --inplace, restoring its mode.
    fn open_readonly_inplace(&mut self, fname: &[u8], one_inplace: bool) -> i32 {
        if self.use_secure_symlinks || one_inplace {
            let cfd = self.secure_recv_open(fname, libc::O_RDONLY | libc::O_NOFOLLOW, 0, one_inplace);
            let fail = |cfd: i32| -> i32 {
                let e = errno();
                if cfd >= 0 {
                    unsafe { libc::close(cfd) };
                }
                set_errno(e);
                -1
            };
            if cfd < 0 {
                return fail(cfd);
            }
            let mut cst = zstat();
            if self.do_fstat(cfd, &mut cst) < 0 || !s_isreg(cst.st_mode as u32) {
                set_errno(libc::EACCES);
                return fail(cfd);
            }
            let prior = cst.st_mode as u32 & CHMOD_BITS;
            if prior & S_IWUSR != 0 {
                set_errno(libc::EACCES);
                return fail(cfd);
            }
            if unsafe { libc::fchmod(cfd, (prior | S_IWUSR) as libc::mode_t) } < 0 {
                return fail(cfd);
            }
            let mut fd = self.secure_recv_open(fname, libc::O_WRONLY, 0o600, one_inplace);
            let mut open_errno = errno();
            if unsafe { libc::fchmod(cfd, prior as libc::mode_t) } < 0 {
                let re = errno();
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                fd = -1;
                open_errno = re;
            }
            unsafe { libc::close(cfd) };
            set_errno(open_errno);
            return fd;
        }
        let mut cst = zstat();
        if self.do_stat(fname, &mut cst) < 0 {
            set_errno(libc::EACCES);
            return -1;
        }
        let m = cst.st_mode as u32;
        if !s_isreg(m) || m & CHMOD_BITS & S_IWUSR != 0 {
            set_errno(libc::EACCES);
            return -1;
        }
        let prior = m & CHMOD_BITS;
        if self.do_chmod_at(fname, prior | S_IWUSR) < 0 {
            return -1;
        }
        let mut fd = self.do_open(fname, libc::O_WRONLY, 0o600);
        let mut open_errno = errno();
        if self.do_chmod_at(fname, prior) < 0 {
            let re = errno();
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            fd = -1;
            open_errno = re;
        }
        set_errno(open_errno);
        fd
    }

    /// get_tmpname(): ".name.XXXXXX" next to fname (or in --temp-dir); None if too long.
    pub fn get_tmpname(&mut self, fname: &[u8], make_unique: bool) -> Option<Bytes> {
        let mut t: Bytes = Vec::new();
        if let Some(td) = &self.o.tmpdir {
            t.extend_from_slice(&td[..td.len().min(MAXPATHLEN - 3)]);
            t.push(b'/');
        }
        let f: &[u8] = match fname.iter().rposition(|&c| c == b'/') {
            Some(s) => {
                if self.o.tmpdir.is_none() {
                    t.extend_from_slice(&fname[..s + 1]);
                }
                &fname[s + 1..]
            }
            None => fname,
        };
        let mut f = f;
        if self.o.tmpdir.is_none() {
            if f.first() == Some(&b'.') {
                f = &f[1..];
            }
            t.push(b'.');
        }
        let length = t.len();
        let maxname = (MAXPATHLEN as isize - length as isize - TMPNAME_SUFFIX_LEN as isize).min(NAME_MAX as isize - 1 - TMPNAME_SUFFIX_LEN as isize);
        if maxname < 0 {
            self.rprintf(FERROR_XFER, bfmt!("temporary filename too long: {}\n", Bs(fname)));
            return None;
        }
        let maxname = maxname as usize;
        if maxname != 0 {
            let mut added = f.len().min(maxname - 1);
            t.extend_from_slice(&f[..added]);
            if added < f.len() && f[added] & 0x80 != 0 {
                while t.last().map_or(false, |&c| c & 0x80 != 0) {
                    t.pop();
                    added -= 1;
                }
            }
            let _ = added;
            if t.last() == Some(&b'.') {
                t.pop();
            }
        } else {
            t.pop();
        }
        if make_unique {
            if self.rcv.counter_limit == 0 {
                let mut cl = (unsafe { libc::getpid() } as u32).wrapping_add(MAX_UNIQUE_LOOP);
                if cl > MAX_UNIQUE_NUMBER || cl < MAX_UNIQUE_LOOP {
                    cl = MAX_UNIQUE_LOOP;
                }
                self.rcv.counter_limit = cl;
            }
            let mut counter = self.rcv.counter_limit - MAX_UNIQUE_LOOP;
            let base = t.len();
            loop {
                t.truncate(base);
                let s = format!(".{}", counter);
                t.extend_from_slice(&s.as_bytes()[..s.len().min(TMPNAME_SUFFIX_LEN)]);
                if self.sys_faccessat(libc::AT_FDCWD, &t, libc::F_OK, 0) < 0 {
                    break;
                }
                counter += 1;
                if counter >= self.rcv.counter_limit {
                    return None;
                }
            }
        } else {
            t.extend_from_slice(TMPNAME_SUFFIX);
        }
        Some(t)
    }

    /// open_tmpfile(): (fd, temp name); None after reporting the failure.
    pub fn open_tmpfile(&mut self, fname: &[u8], fid: Fid) -> R<Option<(i32, Bytes)>> {
        let mut t = match self.get_tmpname(fname, false) {
            Some(t) => t,
            None => return Ok(None),
        };
        let added: u32 = if self.o.am_root < 0 { S_IRUSR | S_IWUSR } else { S_IWUSR };
        let perms = (self.file(fid).mode | added) & INITACCESSPERMS;
        let fd = if self.secure_relpath_active() {
            let dn: Option<Bytes> = self.file(fid).dirname.as_ref().map(|d| (**d).clone());
            let dfd = self.held_dfd_for(&t, dn.as_deref());
            if dfd >= 0 {
                let s = t.iter().rposition(|&c| c == b'/').map_or(0, |p| p + 1);
                let mut lf = t[s..].to_vec();
                let fd = self.do_mkstemp_atfd(dfd, &mut lf, perms);
                t.truncate(s);
                t.extend_from_slice(&lf);
                fd
            } else {
                let op = self.o.tmpdir.is_some();
                self.secure_mkstemp(&mut t, perms, op)
            }
        } else {
            self.do_mkstemp(&mut t, perms)
        };
        if fd == -1 {
            let e = errno();
            let ff = self.full_fname(&t);
            self.rsyserr(FERROR_XFER, e, &bfmt!("mkstemp {} failed", Bs(&ff)));
            return Ok(None);
        }
        Ok(Some((fd, t)))
    }

    /// receive_data(): rebuild the file from literal data and basis blocks.  Returns
    /// whether the whole-file checksum matched.
    fn receive_data(&mut self, f_in: i32, fname_r: Option<&[u8]>, fd_r: i32, size_r: i64, fname: Option<&[u8]>, fd: i32, fid: Fid, inplace_sizing: bool) -> R<bool> {
        let total_size = self.file(fid).len;
        let fmode = self.file(fid).mode;
        let mut offset: i64 = 0;
        self.reset_block_tracker();
        let fname_s: Bytes = fname.map(|f| f.to_vec()).unwrap_or_default();
        if self.o.preallocate_files != 0 && fd != -1 && total_size > 0 && (!inplace_sizing || total_size > size_r) {
            let r = self.do_fallocate(fd, 0, total_size);
            self.rcv.fio.preallocated_len = r;
            if r < 0 {
                let e = errno();
                let ff = self.full_fname(&fname_s);
                self.rsyserr(FWARNING, e, &bfmt!("do_fallocate {}", Bs(&ff)));
            }
        } else if inplace_sizing {
            if self.o.sparse_files > 0 && self.o.whole_file != 0 && fd >= 0 && self.do_ftruncate(fd, 0) == 0 {
                self.rcv.fio.preallocated_len = 0;
            } else {
                self.rcv.fio.preallocated_len = size_r;
            }
        } else {
            self.rcv.fio.preallocated_len = 0;
        }
        let mut sum = self.read_sum_head(f_in)?;
        let mut mapbuf = if fd_r >= 0 && size_r > 0 {
            let read_size = (sum.blength * 2).max(16 * 1024);
            let m = crate::fileio::map_file(fd_r, size_r, read_size, sum.blength);
            if self.debug_gte(DEBUG_DELTASUM, 2) {
                let b = self.big_num(size_r);
                self.rprintf(FINFO, bfmt!("recv mapped {} of size {}\n", Bs(fname_r.unwrap_or(b"")), b));
            }
            Some(m)
        } else {
            None
        };
        let xn = self.cs.xfer_sum_num;
        let seed = self.o.checksum_seed;
        self.sum_init(Some(xn), seed)?;
        let mut map_bytes = |me: &mut Rs, m: &mut crate::fileio::MapStruct, off: i64, len: i32| -> R<Bytes> {
            let ix = me.map_ptr(m, off, len)?;
            Ok(m.p[ix..ix + len as usize].to_vec())
        };
        if self.o.append_mode > 0 {
            sum.flength = sum.count as i64 * sum.blength as i64;
            if sum.remainder != 0 {
                sum.flength -= (sum.blength - sum.remainder) as i64;
            }
            if self.o.append_mode == 2 {
                if let Some(m) = mapbuf.as_mut() {
                    let mut j = CHUNK_SIZE;
                    while j < sum.flength {
                        if self.info_gte(INFO_PROGRESS, 1) {
                            self.show_progress(offset, total_size)?;
                        }
                        let d = map_bytes(self, m, offset, CHUNK_SIZE as i32)?;
                        self.sum_update(&d);
                        offset = j;
                        j += CHUNK_SIZE;
                    }
                    if offset < sum.flength {
                        let len = (sum.flength - offset) as i32;
                        if self.info_gte(INFO_PROGRESS, 1) {
                            self.show_progress(offset, total_size)?;
                        }
                        let d = map_bytes(self, m, offset, len)?;
                        self.sum_update(&d);
                    }
                }
            }
            offset = sum.flength;
            if fd != -1 {
                let j = self.do_lseek(fd, offset, libc::SEEK_SET);
                if j != offset {
                    let e = errno();
                    let ff = self.full_fname(&fname_s);
                    let (a, b) = (self.big_num(j), self.big_num(offset));
                    self.rsyserr(FERROR_XFER, e, &bfmt!("lseek of {} returned {}, not {}", Bs(&ff), a, b));
                    bail!(RERR_FILEIO);
                }
            }
        }
        let report_write_error = |me: &mut Rs| -> Exit {
            let e = errno();
            let ff = me.full_fname(&fname_s);
            me.rsyserr(FERROR_XFER, e, &bfmt!("write failed on {}", Bs(&ff)));
            crate::xc!(RERR_FILEIO)
        };
        loop {
            let (i, data) = self.recv_token(f_in)?;
            if i == 0 {
                break;
            }
            if self.info_gte(INFO_PROGRESS, 1) {
                self.show_progress(offset, total_size)?;
            }
            if self.io.allowed_lull != 0 {
                self.maybe_send_keepalive(crate::io::now(), MSK_ALLOW_FLUSH | MSK_ACTIVE_RECEIVER)?;
            }
            if i > 0 {
                let data = match data {
                    Some(d) => d,
                    None => {
                        let w = self.who_am_i();
                        self.rprintf(FERROR, bfmt!("Invalid literal token with no data [{}]\n", w));
                        bail!(RERR_PROTOCOL);
                    }
                };
                if self.debug_gte(DEBUG_DELTASUM, 3) {
                    let b = self.big_num(offset);
                    self.rprintf(FINFO, bfmt!("data recv {} at {}\n", i, b));
                }
                self.stats.literal_data += i as i64;
                self.cl.cleanup_got_literal = true;
                self.sum_update(&data[..i as usize]);
                if fd != -1 && self.write_file(fd, false, offset, &data[..i as usize]) != i {
                    return Err(report_write_error(self));
                }
                offset += i as i64;
                continue;
            }
            let i = -(i + 1);
            if i < 0 || i >= sum.count {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("Invalid block index {} (count={}) [{}]\n", i, sum.count, w));
                bail!(RERR_PROTOCOL);
            }
            let offset2 = i as i64 * sum.blength as i64;
            let mut len = sum.blength;
            if i == sum.count - 1 && sum.remainder != 0 {
                len = sum.remainder;
            }
            self.stats.matched_data += len as i64;
            let m = match mapbuf.as_mut() {
                Some(m) => m,
                None => {
                    if fd != -1 {
                        let ff = self.full_fname(&fname_s);
                        let w = self.who_am_i();
                        self.rprintf(FERROR, bfmt!("got a block match with no basis file for {} [{}]\n", Bs(&ff), w));
                        bail!(RERR_PROTOCOL);
                    }
                    offset += len as i64;
                    continue;
                }
            };
            if self.debug_gte(DEBUG_DELTASUM, 3) {
                let (a, b) = (self.big_num(offset2), self.big_num(offset));
                let seek = if self.rcv.updating_basis_or_equiv && offset == offset2 { " (seek)" } else { "" };
                self.rprintf(FINFO, bfmt!("chunk[{}] of size {} at {} offset={}{}\n", i, len, a, b, seek));
            }
            let map = map_bytes(self, m, offset2, len)?;
            self.see_token(&map)?;
            self.sum_update(&map);
            if self.rcv.updating_basis_or_equiv && offset == offset2 && fd != -1 {
                if self.skip_matched(fd, offset, &map) < 0 {
                    return Err(report_write_error(self));
                }
                offset += len as i64;
                continue;
            }
            if fd != -1 && self.write_file(fd, false, offset, &map) != len {
                return Err(report_write_error(self));
            }
            offset += len as i64;
        }
        if fd != -1 && offset > 0 {
            if self.o.sparse_files > 0 {
                let ub = self.rcv.updating_basis_or_equiv;
                if self.sparse_end(fd, offset, ub) != 0 {
                    return Err(report_write_error(self));
                }
            } else if self.flush_write_file(fd) < 0 {
                return Err(report_write_error(self));
            }
        }
        if (inplace_sizing || self.rcv.fio.preallocated_len > offset) && fd != -1 && !is_device(fmode) {
            if self.do_ftruncate(fd, offset) < 0 {
                let e = errno();
                let ff = self.full_fname(&fname_s);
                self.rsyserr(FERROR_XFER, e, &bfmt!("ftruncate failed on {}", Bs(&ff)));
            }
        }
        if self.info_gte(INFO_PROGRESS, 1) {
            self.end_progress(total_size)?;
        }
        let file_sum1 = self.sum_end();
        self.rcv.file_sum1 = file_sum1.clone();
        if self.o.do_fsync != 0 && fd != -1 && unsafe { libc::fsync(fd) } != 0 {
            let e = errno();
            let ff = self.full_fname(&fname_s);
            self.rsyserr(FERROR, e, &bfmt!("fsync failed on {}", Bs(&ff)));
            bail!(RERR_FILEIO);
        }
        drop(mapbuf);
        let xl = self.xfer_sum_len;
        let sfs = self.read_vec(f_in, xl)?;
        self.sender_file_sum[..xl].copy_from_slice(&sfs);
        if self.debug_gte(DEBUG_DELTASUM, 2) {
            self.rprintf(FINFO, b"got file_sum\n".to_vec());
        }
        if fd != -1 && file_sum1.get(..xl) != Some(&sfs[..]) {
            return Ok(false);
        }
        Ok(true)
    }

    fn discard_receive_data(&mut self, f_in: i32, fid: Fid) -> R<()> {
        self.receive_data(f_in, None, -1, 0, None, -1, fid, false)?;
        Ok(())
    }

    fn handle_delayed_updates(&mut self, local_name: Option<&[u8]>) -> R<()> {
        let bits = match self.rcv.delayed_bits.take() {
            Some(b) => b,
            None => return Ok(()),
        };
        let mut ndx = -1;
        loop {
            ndx = bits.next_bit(ndx);
            if ndx < 0 {
                break;
            }
            let c = self.cur_flist;
            let fid = self.flists[c].files[ndx as usize];
            let fname = match local_name {
                Some(l) => l.to_vec(),
                None => self.f_name_id(fid),
            };
            if let Some(pp) = self.partial_dir_fname(&fname) {
                if self.o.make_backups > 0 && self.make_backup(&fname, false)? == 0 {
                    continue;
                }
                if self.debug_gte(DEBUG_RECV, 1) {
                    self.rprintf(FINFO, bfmt!("renaming {} to {}\n", Bs(&pp), Bs(&fname)));
                }
                self.fs.operator_path_resolve = true;
                let r = self.do_rename_at(&pp, &fname);
                self.fs.operator_path_resolve = false;
                if r < 0 {
                    let e = errno();
                    let ff = self.full_fname(&fname);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("rename failed for {} (from {})", Bs(&ff), Bs(&pp)));
                } else {
                    if self.o.remove_source_files != 0 || (self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked()) {
                        self.send_msg_success(&fname, ndx)?;
                    }
                    self.handle_partial_dir(&pp, PDIR_DELETE);
                }
            }
        }
        self.rcv.delayed_bits = Some(bits);
        Ok(())
    }

    fn no_batched_update(&mut self, ndx: i32, is_redo: bool) -> R<()> {
        let fl = self.flist_for_ndx(ndx, "no_batched_update")?;
        if ndx < self.flists[fl].ndx_start {
            bail!(RERR_PROTOCOL);
        }
        let f = self.flists[fl].files[(ndx - self.flists[fl].ndx_start) as usize];
        let n = self.f_name_id(f);
        self.rprintf(FERROR_XFER, bfmt!("(No batched update for{} \"{}\")\n", if is_redo { " resend of" } else { "" }, Bs(&n)));
        if self.inc_recurse && self.o.dry_run == 0 {
            self.send_msg_int(MSG_NO_SEND, ndx)?;
        }
        Ok(())
    }

    fn we_want_redo(&mut self, desired: i32) -> R<bool> {
        while self.rcv.redo_ndx < desired {
            if self.rcv.redo_ndx >= 0 {
                let r = self.rcv.redo_ndx;
                self.no_batched_update(r, true)?;
            }
            self.rcv.redo_ndx = self.rcv.batch_redo_list.pop();
            if self.rcv.redo_ndx < 0 {
                return Ok(false);
            }
        }
        if self.rcv.redo_ndx == desired {
            self.rcv.redo_ndx = -1;
            return Ok(true);
        }
        Ok(false)
    }

    fn gen_wants_ndx(&mut self, desired: i32, flist_num: i32) -> R<bool> {
        if self.rcv.gen_got_eof {
            return Ok(false);
        }
        self.io_flush(FULL_FLUSH)?;
        while self.rcv.gen_next_ndx < desired {
            if self.inc_recurse && flist_num <= self.rcv.gen_done_cnt {
                return Ok(false);
            }
            if self.rcv.gen_next_ndx >= 0 {
                let n = self.rcv.gen_next_ndx;
                self.no_batched_update(n, false)?;
            }
            let bg = self.batch_gen_fd;
            self.rcv.gen_next_ndx = self.read_int(bg)?;
            if self.rcv.gen_next_ndx < 0 {
                if self.inc_recurse {
                    self.rcv.gen_done_cnt += 1;
                    continue;
                }
                self.rcv.gen_got_eof = true;
                return Ok(false);
            }
        }
        if self.rcv.gen_next_ndx == desired {
            self.rcv.gen_next_ndx = -1;
            return Ok(true);
        }
        Ok(false)
    }

    fn flip_redo_state(&mut self) {
        if self.o.keep_partial != 0 && self.o.partial_dir.is_none() {
            self.o.make_backups = -self.o.make_backups;
        }
        if self.o.append_mode != 0 {
            self.o.sparse_files = -self.o.sparse_files;
        }
        self.o.append_mode = -self.o.append_mode;
    }

    /// recv_files(): the receiver's main loop.
    pub fn recv_files(&mut self, f_in: i32, f_out: i32, local_name: Option<&[u8]>) -> R<()> {
        let itemizing = if self.o.am_server != 0 { self.o.logfile_format_has_i != 0 } else { self.o.stdout_format_has_i != 0 };
        let log_code = if self.o.log_before_transfer != 0 { FLOG } else { FINFO };
        let max_phase = if self.protocol_version >= 29 { 2 } else { 1 };
        let dflt_perms = ACCESSPERMS & !self.orig_umask;
        if self.debug_gte(DEBUG_RECV, 1) {
            let u = self.flists[self.cur_flist].used();
            self.rprintf(FINFO, bfmt!("recv_files({}) starting\n", u));
        }
        if self.o.delay_updates != 0 {
            let u = self.flists[self.cur_flist].used();
            self.rcv.delayed_bits = Some(BitBag::new(u + 1));
        }
        if self.o.whole_file < 0 {
            self.o.whole_file = 0;
        }
        self.progress_init();
        loop {
            self.cleanup_disable();
            let na = self.read_ndx_and_attrs(f_in, f_out)?;
            let mut ndx = na.ndx;
            let iflags = na.iflags;
            let mut fnamecmp_type = na.fnamecmp_type;
            let xname: Bytes = na.xname.clone().unwrap_or_default();
            if ndx == NDX_DONE {
                if self.o.am_server == 0 && self.cur_flist < self.flists.len() {
                    self.set_current_file_index(None, 0);
                    if self.info_gte(INFO_PROGRESS, 2) {
                        self.end_progress(0)?;
                    }
                }
                if self.inc_recurse && !self.flists.is_empty() {
                    if self.o.read_batch != 0 {
                        ndx = self.flists[0].used() + self.flists[0].ndx_start;
                        let fnum = self.flists[0].flist_num;
                        self.gen_wants_ndx(ndx, fnum)?;
                    }
                    self.flist_free_first();
                    if !self.flists.is_empty() {
                        continue;
                    }
                } else if self.o.read_batch != 0 && !self.flists.is_empty() {
                    ndx = self.flists[0].used();
                    let fnum = self.flists[0].flist_num;
                    self.gen_wants_ndx(ndx, fnum)?;
                }
                self.rcv.phase += 1;
                if self.rcv.phase > max_phase {
                    break;
                }
                if self.debug_gte(DEBUG_RECV, 1) {
                    let p = self.rcv.phase;
                    self.rprintf(FINFO, bfmt!("recv_files phase={}\n", p));
                }
                if self.rcv.phase == 2 && self.o.delay_updates != 0 {
                    self.handle_delayed_updates(local_name)?;
                }
                self.write_int(f_out, NDX_DONE)?;
                continue;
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
            let fname: Bytes = match local_name {
                Some(l) => l.to_vec(),
                None => self.f_name_id(fid),
            };
            if self.debug_gte(DEBUG_RECV, 1) {
                self.rprintf(FINFO, bfmt!("recv_files({})\n", Bs(&fname)));
            }
            if self.daemon_filter_list_active() && fname != b"." {
                let ff = if s_isdir(self.file(fid).mode) { NAME_IS_DIR } else { NAME_IS_FILE };
                if self.check_filter(crate::exclude::FL_DAEMON, FLOG, &fname, ff) < 0 {
                    self.rprintf(FERROR, bfmt!("ERROR: rejecting file transfer request for daemon excluded file: {}\n", Bs(&fname)));
                    bail!(RERR_PROTOCOL);
                }
            }
            let xopt = self.compat.want_xattr_optim && bits_set(iflags as u32, (ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE) as u32);
            if self.o.preserve_xattrs != 0 && iflags & ITEM_REPORT_XATTR != 0 && self.o.do_xfers != 0 && !xopt {
                self.recv_xattr_request(fid, f_in)?;
            }
            if iflags & ITEM_TRANSFER == 0 {
                let f = self.file(fid).clone();
                self.maybe_log_item(&f, iflags, itemizing, &xname)?;
                if self.o.preserve_xattrs != 0 && iflags & ITEM_REPORT_XATTR != 0 && self.o.do_xfers != 0 && !bits_set(iflags as u32, (ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE) as u32) {
                    self.set_file_attrs(&fname, fid, None, Some(&fname), 0)?;
                }
                if iflags & ITEM_IS_NEW != 0 {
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
                continue;
            }
            if self.rcv.phase == 2 {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("got transfer request in phase 2 [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            if self.file(fid).flags & FLAG_FILE_SENT != 0 {
                if self.io.csum_length == SHORT_SUM_LENGTH {
                    self.flip_redo_state();
                    self.io.csum_length = SUM_LENGTH;
                    self.rcv.redoing = true;
                }
            } else {
                if self.io.csum_length != SHORT_SUM_LENGTH {
                    self.flip_redo_state();
                    self.io.csum_length = SHORT_SUM_LENGTH;
                    self.rcv.redoing = false;
                }
                if iflags & ITEM_IS_NEW != 0 {
                    self.stats.created_files += 1;
                }
            }
            if self.o.am_server == 0 {
                self.set_current_file_index(Some(fid), ndx);
            }
            self.stats.xferred_files += 1;
            self.stats.total_transferred_size += self.file(fid).len;
            self.cl.cleanup_got_literal = false;
            if self.o.read_batch != 0 {
                let fnum = self.flists[self.cur_flist].flist_num;
                let wanted = if self.rcv.redoing { self.we_want_redo(ndx)? } else { self.gen_wants_ndx(ndx, fnum)? };
                if !wanted {
                    let r = if self.rcv.redoing { " resend of" } else { "" };
                    self.rprintf(FINFO, bfmt!("(Skipping batched update for{} \"{}\")\n", r, Bs(&fname)));
                    self.discard_receive_data(f_in, fid)?;
                    self.file_mut(fid).flags |= FLAG_FILE_SENT;
                    continue;
                }
            }
            self.remember_initial_stats();
            if self.o.do_xfers == 0 {
                let f = self.file(fid).clone();
                self.log_item(FCLIENT, &f, iflags, None)?;
                if self.o.read_batch != 0 {
                    self.discard_receive_data(f_in, fid)?;
                }
                continue;
            }
            if self.o.write_batch < 0 {
                let f = self.file(fid).clone();
                self.log_item(FCLIENT, &f, iflags, None)?;
                if self.o.am_server == 0 {
                    self.discard_receive_data(f_in, fid)?;
                }
                if self.inc_recurse {
                    self.send_msg_success(&fname, ndx)?;
                }
                continue;
            }
            // partialptr: None is C's NULL; (name, true) when it is fname itself.
            let mut partialptr: Option<(Bytes, bool)> = if self.o.partial_dir.is_some() {
                self.partial_dir_fname(&fname).map(|p| (p, false))
            } else {
                Some((fname.clone(), true))
            };
            let mut basedir: Option<Bytes> = None;
            let mut fnamecmp: Option<Bytes>;
            // Which buffer fnamecmp is (C compares these pointers).
            let mut cmp_is_fname: bool;
            let mut cmp_is_partial: bool;
            let fdirname: Option<Bytes> = self.file(fid).dirname.as_ref().map(|d| (**d).clone());
            if self.protocol_version >= 29 {
                cmp_is_fname = false;
                cmp_is_partial = false;
                match fnamecmp_type {
                    FNAMECMP_FNAME => {
                        fnamecmp = Some(fname.clone());
                        cmp_is_fname = true;
                    }
                    FNAMECMP_PARTIAL_DIR => {
                        fnamecmp = partialptr.as_ref().map(|p| p.0.clone());
                        if let Some((_, isf)) = &partialptr {
                            cmp_is_partial = true;
                            cmp_is_fname = *isf;
                        }
                    }
                    FNAMECMP_BACKUP => {
                        fnamecmp = self.get_backup_name(&fname);
                        self.pending_exit()?;
                    }
                    FNAMECMP_FUZZY => {
                        if self.o.fuzzy_basis == 0 {
                            self.rprintf(FERROR_XFER, bfmt!("rsync: refusing malicious fuzzy operation for {}\n", Bs(&xname)));
                            bail!(RERR_PROTOCOL);
                        }
                        if let Some(d) = &fdirname {
                            basedir = Some(d.clone());
                        }
                        fnamecmp = Some(xname.clone());
                    }
                    t => {
                        let cnt = self.o.basis_dir.len() as u8;
                        if t > FNAMECMP_FUZZY && t - FNAMECMP_FUZZY <= cnt {
                            let k = (t - (FNAMECMP_FUZZY + 1)) as usize;
                            fnamecmp_type = k as u8;
                            basedir = Some(match &fdirname {
                                Some(d) => crate::util::pathjoin(&self.o.basis_dir[k], d),
                                None => self.o.basis_dir[k].clone(),
                            });
                            fnamecmp = Some(xname.clone());
                        } else if t >= cnt {
                            self.rprintf(FERROR, bfmt!("invalid basis_dir index: {}.\n", t));
                            bail!(RERR_PROTOCOL);
                        } else {
                            basedir = Some(self.o.basis_dir[t as usize].clone());
                            fnamecmp = Some(fname.clone());
                            cmp_is_fname = true;
                        }
                    }
                }
                let refused = match &fnamecmp {
                    None => true,
                    Some(c) => {
                        let c = c.clone();
                        self.daemon_filter_list_active() && self.check_filter(crate::exclude::FL_DAEMON, FLOG, &c, 0) < 0
                    }
                };
                if refused {
                    fnamecmp = Some(fname.clone());
                    fnamecmp_type = FNAMECMP_FNAME;
                    cmp_is_fname = true;
                    cmp_is_partial = partialptr.as_ref().map_or(false, |p| p.1);
                }
            } else {
                cmp_is_partial = false;
                if self.o.inplace != 0 && self.o.make_backups > 0 {
                    match self.get_backup_name(&fname) {
                        None => {
                            self.pending_exit()?;
                            fnamecmp = Some(fname.clone());
                            cmp_is_fname = true;
                            cmp_is_partial = partialptr.as_ref().map_or(false, |p| p.1);
                        }
                        Some(b) => {
                            fnamecmp = Some(b);
                            fnamecmp_type = FNAMECMP_BACKUP;
                            cmp_is_fname = false;
                        }
                    }
                } else if self.o.partial_dir.is_some() && partialptr.is_some() {
                    fnamecmp = partialptr.as_ref().map(|p| p.0.clone());
                    cmp_is_fname = false;
                    cmp_is_partial = true;
                } else {
                    fnamecmp = Some(fname.clone());
                    cmp_is_fname = true;
                    cmp_is_partial = partialptr.as_ref().map_or(false, |p| p.1);
                }
            }
            let mut fnamecmp: Bytes = fnamecmp.unwrap();
            let mut fd1: i32;
            if fnamecmp_type == FNAMECMP_PARTIAL_DIR && fnamecmp.first() != Some(&b'/') {
                fd1 = self.secure_relative_open(None, &fnamecmp, libc::O_RDONLY, 0);
            } else {
                let bdfd = if basedir.is_none() { self.held_dfd_for(&fnamecmp, fdirname.as_deref()) } else { -1 };
                if bdfd >= 0 {
                    let lf = crate::rsync::leaf_of(&fnamecmp).to_vec();
                    fd1 = self.do_open_atfd(bdfd, &lf, libc::O_RDONLY, 0);
                } else {
                    if (basedir.is_some() && self.o.am_daemon == 0) || fnamecmp_type == FNAMECMP_PARTIAL_DIR {
                        self.fs.operator_path_resolve = true;
                    }
                    fd1 = self.secure_basis_open(basedir.as_deref(), &fnamecmp, libc::O_RDONLY, 0);
                    self.fs.operator_path_resolve = false;
                }
            }
            if fnamecmp_type == FNAMECMP_PARTIAL_DIR && fd1 == -1 {
                if self.o.am_daemon != 0 && self.compat.inplace_partial {
                    self.rprintf(FERROR, bfmt!("rsync: refusing unconfined partial basis for {}\n", Bs(&fname)));
                    bail!(RERR_PROTOCOL);
                }
                fnamecmp = fname.clone();
                fnamecmp_type = FNAMECMP_FNAME;
                cmp_is_fname = true;
                cmp_is_partial = partialptr.as_ref().map_or(false, |p| p.1);
            }
            if fd1 == -1 && self.protocol_version < 29 {
                if !cmp_is_fname {
                    fnamecmp = fname.clone();
                    fnamecmp_type = FNAMECMP_FNAME;
                    cmp_is_fname = true;
                    cmp_is_partial = partialptr.as_ref().map_or(false, |p| p.1);
                    fd1 = self.do_open_nofollow(&fnamecmp, libc::O_RDONLY);
                }
                if fd1 == -1 && !self.o.basis_dir.is_empty() {
                    basedir = Some(self.o.basis_dir[0].clone());
                    fnamecmp = fname.clone();
                    fnamecmp_type = FNAMECMP_BASIS_DIR_LOW;
                    if self.o.am_daemon == 0 {
                        self.fs.operator_path_resolve = true;
                    }
                    fd1 = self.secure_basis_open(basedir.as_deref(), &fnamecmp, libc::O_RDONLY, 0);
                    self.fs.operator_path_resolve = false;
                }
            }
            if let Some(b) = &basedir {
                fnamecmp = crate::util::pathjoin(b, &fnamecmp);
                cmp_is_fname = false;
                cmp_is_partial = false;
            }
            let one_inplace = self.compat.inplace_partial && self.o.partial_dir.is_some() && fnamecmp_type == FNAMECMP_PARTIAL_DIR && fd1 != -1;
            self.rcv.updating_basis_or_equiv = one_inplace || (self.o.inplace != 0 && (cmp_is_fname || fnamecmp_type == FNAMECMP_BACKUP));
            let mut st = zstat();
            if fd1 != -1 && self.do_fstat(fd1, &mut st) != 0 {
                let e = errno();
                let ff = self.full_fname(&fnamecmp);
                self.rsyserr(FERROR_XFER, e, &bfmt!("fstat {} failed", Bs(&ff)));
                self.discard_receive_data(f_in, fid)?;
                unsafe { libc::close(fd1) };
                if self.inc_recurse {
                    self.send_msg_int(MSG_NO_SEND, ndx)?;
                }
                continue;
            }
            if fd1 != -1 && s_isdir(st.st_mode as u32) && cmp_is_fname {
                let ff = self.full_fname(&fnamecmp);
                self.rprintf(FERROR_XFER, bfmt!("recv_files: {} is a directory\n", Bs(&ff)));
                self.discard_receive_data(f_in, fid)?;
                unsafe { libc::close(fd1) };
                if self.inc_recurse {
                    self.send_msg_int(MSG_NO_SEND, ndx)?;
                }
                continue;
            }
            let write_to_device = self.o.write_devices != 0 && is_device(st.st_mode as u32);
            if write_to_device {
                if fd1 != -1 && st.st_size == 0 {
                    st.st_size = self.get_device_size(fd1, &fname) as _;
                }
            } else if fd1 != -1 && !s_isreg(st.st_mode as u32) {
                unsafe { libc::close(fd1) };
                fd1 = -1;
            }
            if self.o.preserve_perms == 0 {
                let exists = fd1 != -1;
                let m = dest_mode(self.file(fid).mode, st.st_mode as u32, dflt_perms, exists, self.o.preserve_executability != 0);
                self.file_mut(fid).mode = m;
            }
            let fnametmp: Bytes;
            let fd2: i32;
            if self.o.inplace != 0 || one_inplace {
                fnametmp = if one_inplace { partialptr.as_ref().unwrap().0.clone() } else { fname.clone() };
                let mut fd = if self.secure_relpath_active() {
                    self.secure_recv_open(&fnametmp, libc::O_WRONLY | libc::O_CREAT, 0o600, one_inplace)
                } else {
                    self.do_open(&fnametmp, libc::O_WRONLY | libc::O_CREAT, 0o600)
                };
                if fd == -1 && errno() == libc::EACCES {
                    fd = if self.use_secure_symlinks || one_inplace {
                        self.secure_recv_open(&fnametmp, libc::O_WRONLY, 0o600, one_inplace)
                    } else {
                        self.do_open(&fnametmp, libc::O_WRONLY, 0o600)
                    };
                }
                if fd == -1 && errno() == libc::EACCES {
                    fd = self.open_readonly_inplace(&fnametmp, one_inplace);
                }
                if fd == -1 {
                    let e = errno();
                    let ff = self.full_fname(&fnametmp);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("open {} failed", Bs(&ff)));
                } else if self.rcv.updating_basis_or_equiv {
                    self.cleanup_set(None, None, Some(fid), fd1, fd);
                }
                fd2 = fd;
            } else {
                match self.open_tmpfile(&fname, fid)? {
                    Some((fd, t)) => {
                        let pp = partialptr.as_ref().map(|p| p.0.clone());
                        self.cleanup_set(Some(&t), pp.as_deref(), Some(fid), fd1, fd);
                        fd2 = fd;
                        fnametmp = t;
                    }
                    None => {
                        fd2 = -1;
                        fnametmp = Vec::new();
                    }
                }
            }
            if fd2 == -1 {
                self.discard_receive_data(f_in, fid)?;
                if fd1 != -1 {
                    unsafe { libc::close(fd1) };
                }
                if self.inc_recurse {
                    self.send_msg_int(MSG_NO_SEND, ndx)?;
                }
                continue;
            }
            if self.o.log_before_transfer != 0 {
                let f = self.file(fid).clone();
                self.log_item(FCLIENT, &f, iflags, None)?;
            } else if self.o.am_server == 0 && self.info_gte(INFO_NAME, 1) && self.info_eq(INFO_PROGRESS, 1) {
                self.rprintf(FINFO, bfmt!("{}\n", Bs(&fname)));
            }
            let mut saved_mode = 0;
            if write_to_device {
                saved_mode = self.file(fid).mode;
                self.file_mut(fid).mode = S_IFBLK | (saved_mode & ACCESSPERMS);
            }
            let inplace_sizing = self.o.inplace != 0 || one_inplace;
            let r = self.receive_data(f_in, Some(&fnamecmp), fd1, st.st_size as i64, Some(&fname), fd2, fid, inplace_sizing);
            if write_to_device {
                self.file_mut(fid).mode = saved_mode;
            }
            let mut recv_ok: i32 = if r? { 1 } else { 0 };
            let f = self.file(fid).clone();
            self.log_item(log_code, &f, iflags, None)?;
            if crate::rs::want_progress_now() {
                self.instant_progress(&fname)?;
            }
            if fd1 != -1 {
                unsafe { libc::close(fd1) };
            }
            if unsafe { libc::close(fd2) } < 0 {
                let e = errno();
                let ff = self.full_fname(&fnametmp);
                self.rsyserr(FERROR, e, &bfmt!("close failed on {}", Bs(&ff)));
                bail!(RERR_FILEIO);
            }
            if (recv_ok != 0 && (self.o.delay_updates == 0 || partialptr.is_none())) || self.o.inplace != 0 {
                if partialptr.as_ref().map_or(false, |p| p.1) {
                    partialptr = None;
                }
                let pp = partialptr.as_ref().map(|p| p.0.clone());
                if !self.finish_transfer(&fname, &fnametmp, Some(&fnamecmp), pp.as_deref(), fid, recv_ok != 0, true)? {
                    recv_ok = -1;
                } else if cmp_is_partial && partialptr.is_some() {
                    let p = pp.unwrap();
                    if !one_inplace {
                        self.fs.operator_path_resolve = true;
                        self.do_unlink_at(&p);
                        self.fs.operator_path_resolve = false;
                    }
                    self.handle_partial_dir(&p, PDIR_DELETE);
                }
            } else if self.o.keep_partial != 0 && partialptr.is_some() && (!one_inplace || self.o.delay_updates != 0) {
                let p = partialptr.as_ref().unwrap().0.clone();
                if !self.handle_partial_dir(&p, PDIR_CREATE) {
                    let n = match local_name {
                        Some(l) => l.to_vec(),
                        None => self.f_name_id(fid),
                    };
                    let what = if recv_ok != 0 { "completed file" } else { "partial file" };
                    self.rprintf(FERROR, bfmt!("Unable to create partial-dir for {} -- discarding {}.\n", Bs(&n), what));
                    self.do_unlink_at(&fnametmp);
                    recv_ok = -1;
                } else if !self.finish_transfer(&p, &fnametmp, Some(&fnamecmp), None, fid, recv_ok != 0, self.o.partial_dir.is_none())? {
                    recv_ok = -1;
                } else if self.o.delay_updates != 0 && recv_ok != 0 {
                    if let Some(b) = self.rcv.delayed_bits.as_mut() {
                        b.set(ndx);
                    }
                    recv_ok = 2;
                } else {
                    partialptr = None;
                }
            } else if !one_inplace {
                self.do_unlink_at(&fnametmp);
            }
            self.cleanup_disable();
            if self.o.read_batch != 0 {
                self.file_mut(fid).flags |= FLAG_FILE_SENT;
            }
            match recv_ok {
                2 => {}
                1 => {
                    if self.o.remove_source_files != 0 || self.inc_recurse || (self.o.preserve_hard_links != 0 && self.file(fid).is_hlinked()) {
                        self.send_msg_success(&fname, ndx)?;
                    }
                }
                0 => {
                    let redoing = self.rcv.redoing;
                    let msgtype = if redoing { FERROR_XFER } else { FWARNING };
                    if msgtype == FERROR_XFER || self.info_gte(INFO_NAME, 1) || self.o.stdout_format_has_i != 0 {
                        let keptstr = if !(self.o.keep_partial != 0 && partialptr.is_some()) && self.o.inplace == 0 {
                            "discarded"
                        } else if self.o.partial_dir.is_some() {
                            "put into partial-dir"
                        } else {
                            "retained"
                        };
                        let (errstr, redostr) = if msgtype == FERROR_XFER {
                            ("ERROR", "")
                        } else {
                            ("WARNING", if self.o.read_batch != 0 { " (may try again)" } else { " (will try again)" })
                        };
                        let n = if local_name.is_some() { self.f_name_id(fid) } else { fname.clone() };
                        self.rprintf(msgtype, bfmt!("{}: {} failed verification -- update {}{}.\n", errstr, Bs(&n), keptstr, redostr));
                    }
                    if !redoing {
                        if self.o.read_batch != 0 {
                            self.rcv.batch_redo_list.push(ndx);
                        }
                        self.send_msg_int(MSG_REDO, ndx)?;
                        self.file_mut(fid).flags |= FLAG_FILE_SENT;
                    } else if self.inc_recurse {
                        self.send_msg_int(MSG_NO_SEND, ndx)?;
                    }
                }
                _ => {
                    if self.inc_recurse {
                        self.send_msg_int(MSG_NO_SEND, ndx)?;
                    }
                }
            }
        }
        if self.o.make_backups < 0 {
            self.o.make_backups = -self.o.make_backups;
        }
        if self.rcv.phase == 2 && self.o.delay_updates != 0 {
            self.handle_delayed_updates(local_name)?;
        }
        if self.debug_gte(DEBUG_RECV, 1) {
            self.rprintf(FINFO, b"recv_files finished\n".to_vec());
        }
        Ok(())
    }
}
