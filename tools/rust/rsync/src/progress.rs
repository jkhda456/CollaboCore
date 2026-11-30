//! progress.c: --progress / --info=progress2 output.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::{clear_want_progress, want_progress_now, Rs};
use crate::bfmt;

const PROGRESS_HISTORY_SECS: usize = 5;

#[derive(Clone, Copy, Default)]
struct Ph {
    sec: i64,
    usec: i64,
    ofs: i64,
}

#[derive(Clone, Default)]
pub struct ProgState {
    ph_start: Ph,
    ph_list: [Ph; PROGRESS_HISTORY_SECS],
    newest_hpos: usize,
    oldest_hpos: usize,
    current_file_index: i32,
    last_len: usize,
    pgrp: Option<i32>,
}

fn now_tv() -> Ph {
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    unsafe { libc::gettimeofday(&mut tv, std::ptr::null_mut()) };
    Ph { sec: tv.tv_sec as i64, usec: tv.tv_usec as i64, ofs: 0 }
}

fn msdiff(t1: &Ph, t2: &Ph) -> u64 {
    ((t2.sec - t1.sec) * 1000 + (t2.usec - t1.usec) / 1000) as u64
}

impl Rs {
    fn rprint_progress(&mut self, ofs: i64, size: i64, now: &Ph, mut is_last: bool) -> R<()> {
        let mut eol: Bytes;
        let rate: f64;
        let remain: f64;
        if is_last {
            let nf = self.stats.num_files;
            let cfi = self.prog.current_file_index;
            eol = format!(" (xfr#{}, {}-chk={}/{})\n", self.stats.xferred_files, if self.flist_eof { "to" } else { "ir" }, nf - cfi - 1, nf).into_bytes();
            if self.info_gte(INFO_PROGRESS, 2) {
                let len = eol.len() - 1;
                if self.prog.last_len < len {
                    self.prog.last_len = len;
                }
                eol.truncate(len);
                while eol.len() < self.prog.last_len {
                    eol.push(b' ');
                }
                is_last = false;
            }
            let mut diff = msdiff(&self.prog.ph_start, now);
            if self.prog.ph_start.sec == 0 || diff == 0 {
                diff = 1;
            }
            rate = (ofs - self.prog.ph_start.ofs) as f64 * 1000.0 / diff as f64;
            remain = diff as f64 / 1000.0;
        } else {
            eol = b"  ".to_vec();
            let o = self.prog.ph_list[self.prog.oldest_hpos];
            let mut diff = msdiff(&o, now);
            if diff == 0 {
                diff = 1;
            }
            rate = (ofs - o.ofs) as f64 * 1000.0 / diff as f64;
            remain = if rate != 0.0 { (size - ofs) as f64 / rate } else { 0.0 };
        }
        let rembuf = if remain < 0.0 || remain > 9999.0 * 3600.0 {
            "  ??:??:??".to_string()
        } else {
            format!("{:4}:{:02}:{:02}", (remain / 3600.0) as u32, ((remain / 60.0) as u32) % 60, (remain as u32) % 60)
        };
        self.log.output_needs_newline = 0;
        let pct = if ofs == size { 100 } else { (100.0 * ofs as f64 / size as f64) as i32 };
        let rhl = if self.o.human_readable == 1 { 2 } else { self.o.human_readable };
        let rate_str = if rate >= i64::MAX as f64 { ">MAX ".to_string() } else { crate::util::do_big_num(rate as i64, rhl, None) };
        self.rput_progress();
        let hn = self.human_num(ofs);
        self.rprintf(FCLIENT, bfmt!("{:>15}B {:3}% {:>7}B/s {}{}", hn, pct, rate_str, rembuf, Bs(&eol)));
        if !is_last && self.o.quiet == 0 {
            self.log.output_needs_newline = 1;
            self.rflush(FCLIENT);
        }
        Ok(())
    }

    pub fn progress_init(&mut self) {
        if self.o.am_server == 0 && !self.info_gte(INFO_PROGRESS, 1) {
            let n = now_tv();
            self.prog.ph_start.sec = n.sec;
            self.prog.ph_start.usec = n.usec;
        }
    }

    pub fn set_current_file_index(&mut self, fid: Option<Fid>, ndx: i32) {
        let c = self.cur_flist.min(self.flists.len().saturating_sub(1));
        if self.flists.is_empty() {
            return;
        }
        let (used, start, num) = (self.flists[c].used(), self.flists[c].ndx_start, self.flists[c].flist_num);
        let mut cfi = match fid {
            None => used + start - 1,
            Some(f) if self.o.need_unsorted_flist != 0 => {
                let fs = self.file(f).clone();
                let l = std::mem::take(&mut self.flists[c]);
                let j = self.flist_find(&l, &fs);
                self.flists[c] = l;
                j + start
            }
            Some(_) => ndx,
        };
        cfi -= num;
        self.prog.current_file_index = cfi;
    }

    pub fn instant_progress(&mut self, fname: &[u8]) -> R<()> {
        if self.o.stdout_format_has_i == 0 && !self.info_gte(INFO_NAME, 1) {
            self.rprintf(FINFO, bfmt!("{}\n", Bs(fname)));
        }
        self.end_progress(0)?;
        clear_want_progress();
        Ok(())
    }

    pub fn end_progress(&mut self, size: i64) -> R<()> {
        if self.o.am_server == 0 {
            let now = now_tv();
            if self.info_gte(INFO_PROGRESS, 2) || want_progress_now() {
                let (a, b) = (self.stats.total_transferred_size, self.stats.total_size);
                self.rprint_progress(a, b, &now, true)?;
            } else {
                self.rprint_progress(size, size, &now, true)?;
                self.prog.ph_start = Ph::default();
            }
        }
        Ok(())
    }

    pub fn show_progress(&mut self, mut ofs: i64, mut size: i64) -> R<()> {
        if self.o.am_server != 0 {
            return Ok(());
        }
        if self.prog.pgrp.is_none() {
            self.prog.pgrp = Some(unsafe { libc::getpgrp() });
        }
        let now = now_tv();
        if self.info_gte(INFO_PROGRESS, 2) {
            ofs = self.stats.total_transferred_size - size + ofs;
            size = self.stats.total_size;
        }
        if self.prog.ph_start.sec == 0 {
            let nh = self.prog.ph_list[self.prog.newest_hpos];
            if msdiff(&nh, &now) <= 1500 {
                self.prog.ph_start = Ph { sec: nh.sec, usec: nh.usec, ofs: 0 };
            } else {
                self.prog.ph_start = Ph { sec: now.sec, usec: now.usec, ofs };
            }
            let s = self.prog.ph_start;
            for p in self.prog.ph_list.iter_mut() {
                *p = s;
            }
        } else {
            let nh = self.prog.ph_list[self.prog.newest_hpos];
            if msdiff(&nh, &now) < 1000 {
                return Ok(());
            }
            self.prog.newest_hpos = self.prog.oldest_hpos;
            self.prog.oldest_hpos = (self.prog.oldest_hpos + 1) % PROGRESS_HISTORY_SECS;
            let n = self.prog.newest_hpos;
            self.prog.ph_list[n] = Ph { sec: now.sec, usec: now.usec, ofs };
        }
        let tc = unsafe { libc::tcgetpgrp(1) };
        if tc != self.prog.pgrp.unwrap() && tc != -1 {
            return Ok(());
        }
        self.rprint_progress(ofs, size, &now, false)
    }
}
