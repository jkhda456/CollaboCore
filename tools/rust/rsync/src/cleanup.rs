//! cleanup.c: _exit_cleanup() — what happens on the way out (keeping a --partial file,
//! the final flush, the exit code, the error message, MSG_ERROR_EXIT).
//!
//! An exit is `Err(Exit)` returned to the top of the pseudo-process, which calls
//! `exit_cleanup()` and then ends (the process, or the pseudo-process's thread) with
//! the code it returns.

use crate::core::*;
use crate::flist::Fid;
use crate::options::*;
use crate::rs::Rs;
use crate::bfmt;

#[derive(Clone)]
pub struct CleanupState {
    pub cleanup_got_literal: bool,
    fname: Option<Bytes>,
    new_fname: Option<Bytes>,
    file: Option<Fid>,
    fd_r: i32,
    fd_w: i32,
    pub cleanup_pid: i32,
    switch_step: i32,
    exit_code: i32,
    exit_file: &'static str,
    exit_line: u32,
    first_code: i32,
}

impl Default for CleanupState {
    fn default() -> Self {
        CleanupState {
            cleanup_got_literal: false,
            fname: None,
            new_fname: None,
            file: None,
            fd_r: -1,
            fd_w: -1,
            cleanup_pid: 0,
            switch_step: 0,
            exit_code: 0,
            exit_file: "",
            exit_line: 0,
            first_code: 0,
        }
    }
}

impl Rs {
    pub fn cleanup_disable(&mut self) {
        self.cl.fname = None;
        self.cl.new_fname = None;
        self.cl.fd_r = -1;
        self.cl.fd_w = -1;
        self.cl.cleanup_got_literal = false;
    }

    pub fn cleanup_set(&mut self, fnametmp: Option<&[u8]>, fname: Option<&[u8]>, file: Option<Fid>, fd_r: i32, fd_w: i32) {
        self.cl.fname = fnametmp.map(|f| f.to_vec());
        self.cl.new_fname = fname.map(|f| f.to_vec());
        self.cl.file = file;
        self.cl.fd_r = fd_r;
        self.cl.fd_w = fd_w;
    }

    pub fn cleanup_set_pid(&mut self, pid: i32) {
        self.cl.cleanup_pid = pid;
    }

    /// kill_all(): signal every child (pseudo-processes through their signal pipes).
    pub fn kill_all(&mut self, sig: i32) {
        for c in &self.children {
            if sig == libc::SIGUSR1 {
                c.sig.send_usr1();
            } else if sig == libc::SIGUSR2 {
                c.sig.send_usr2();
            }
        }
        let me = unsafe { libc::getpid() };
        for &p in &self.kill_pids {
            if p > 0 && p != me {
                unsafe { libc::kill(p, sig) };
            }
        }
    }

    /// One _exit_cleanup() step; an error in it is a recursive exit_cleanup().
    fn cleanup_step(&mut self, step: i32, code: i32, line: i64) -> R<()> {
        match step {
            0 => {
                self.cl.first_code = code;
                if self.log.output_needs_newline != 0 {
                    self.write_stdout(b"\n");
                    self.log.output_needs_newline = 0;
                }
                if self.debug_gte(DEBUG_EXIT, 2) {
                    let w = self.who_am_i();
                    let f = self.cl.exit_file;
                    self.rprintf(FINFO, bfmt!("[{}] _exit_cleanup(code={}, file={}, line={}): entered\n", w, code, f, line));
                }
            }
            1 => {
                if self.cleanup_child_pid != -1 {
                    let mut status = 0;
                    let pid = unsafe { libc::waitpid(self.cleanup_child_pid, &mut status, libc::WNOHANG) };
                    if pid == self.cleanup_child_pid {
                        let st = libc::WEXITSTATUS(status);
                        if st > self.cl.exit_code {
                            self.cl.exit_code = st;
                        }
                    }
                }
            }
            2 => {
                if self.cl.cleanup_got_literal && (self.cl.fname.is_some() || self.cl.fd_w != -1) {
                    if self.cl.fd_r != -1 {
                        unsafe { libc::close(self.cl.fd_r) };
                        self.cl.fd_r = -1;
                    }
                    if self.cl.fd_w != -1 {
                        if !self.called_from_signal_handler {
                            let fd = self.cl.fd_w;
                            self.flush_write_file(fd);
                        }
                        unsafe { libc::close(self.cl.fd_w) };
                        self.cl.fd_w = -1;
                    }
                    if let (Some(_), Some(nf)) = (&self.cl.fname, self.cl.new_fname.clone()) {
                        if self.o.keep_partial != 0 && self.handle_partial_dir(&nf, PDIR_CREATE) {
                            let fname = self.cl.fname.take().unwrap();
                            let mut tweak_modtime = false;
                            let fid = self.cl.file.unwrap();
                            if self.o.partial_dir.is_none() {
                                tweak_modtime = true;
                                self.file_mut(fid).modtime = 0;
                            }
                            let np = self.o.partial_dir.is_none();
                            self.finish_transfer(&nf, &fname, None, None, fid, tweak_modtime, np)?;
                        }
                    }
                }
            }
            3 => {
                if self.flush_ok_after_signal {
                    self.flush_ok_after_signal = false;
                    if code == RERR_SIGNAL {
                        self.io_flush(FULL_FLUSH)?;
                    }
                }
                if self.cl.exit_code == 0 && code == 0 {
                    self.io_flush(FULL_FLUSH)?;
                }
            }
            4 => {
                if let Some(f) = self.cl.fname.clone() {
                    self.do_unlink_at(&f);
                }
                if self.cl.exit_code != 0 {
                    self.kill_all(libc::SIGUSR1);
                }
                if self.cl.cleanup_pid != 0 && self.cl.cleanup_pid == unsafe { libc::getpid() } {
                    let pidf = self.lp_pid_file();
                    if !pidf.is_empty() {
                        let c = cstr(&pidf);
                        unsafe { libc::unlink(c.as_ptr()) };
                    }
                }
                if self.cl.exit_code == 0 {
                    if code != 0 {
                        self.cl.exit_code = code;
                    }
                    if self.io_error & IOERR_DEL_LIMIT != 0 {
                        self.cl.exit_code = RERR_DEL_LIMIT;
                    }
                    if self.io_error & IOERR_VANISHED != 0 {
                        self.cl.exit_code = RERR_VANISHED;
                    }
                    if self.io_error & IOERR_GENERAL != 0 || self.log.got_xfer_error {
                        self.cl.exit_code = RERR_PARTIAL;
                    }
                }
                let ec = self.cl.exit_code;
                if (ec != 0 && line > 0) || self.o.am_daemon != 0 || (self.o.logfile_name.is_some() && (self.o.am_server != 0 || !self.info_gte(INFO_STATS, 1))) {
                    let (f, l) = (self.cl.exit_file, self.cl.exit_line);
                    self.log_exit(ec, f, l);
                }
            }
            5 => {
                if self.debug_gte(DEBUG_EXIT, 1) {
                    let w = self.who_am_i();
                    let (fc, f, l, ec) = (self.cl.first_code, self.cl.exit_file, self.cl.exit_line, self.cl.exit_code);
                    let dr = if self.o.dry_run != 0 { " (DRY RUN)" } else { "" };
                    self.rprintf(FINFO, bfmt!("[{}] _exit_cleanup(code={}, file={}, line={}): about to call exit({}){}\n", w, fc, f, l, ec, dr));
                }
            }
            6 => {
                let ec = self.cl.exit_code;
                if ec != 0 && ec != RERR_SOCKETIO && ec != RERR_STREAMIO && ec != RERR_SIGNAL1 && ec != RERR_TIMEOUT && !self.shutting_down {
                    if self.protocol_version >= 31 || self.am_receiver {
                        if line > 0 {
                            if self.debug_gte(DEBUG_EXIT, 3) {
                                let w = self.who_am_i();
                                self.rprintf(FINFO, bfmt!("[{}] sending MSG_ERROR_EXIT with exit_code {}\n", w, ec));
                            }
                            self.send_msg_int(MSG_ERROR_EXIT, ec)?;
                        }
                        if self.o.am_sender == 0 {
                            self.io_flush(MSG_FLUSH)?;
                        }
                        self.noop_io_until_death()?;
                    } else if self.o.am_sender == 0 {
                        self.io_flush(MSG_FLUSH)?;
                    }
                }
            }
            7 => {
                if self.o.am_server != 0 && self.cl.exit_code != 0 {
                    self.msleep(100);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// _exit_cleanup(): returns the code to exit with.
    pub fn exit_cleanup(&mut self, e: Exit) -> i32 {
        if e.direct {
            // _exit() with no cleanup (the receiver's SIGUSR2 wrap-up).
            return e.code;
        }
        let mut code = e.code;
        let mut file = e.file;
        let mut line: i64 = if e.quiet { -(e.line as i64) } else { e.line as i64 };
        loop {
            if self.cl.exit_code == 0 {
                self.cl.exit_code = code;
                self.cl.exit_file = file;
                self.cl.exit_line = line.unsigned_abs() as u32;
            }
            if self.o.am_server != 0 && code == 0 {
                self.o.am_server = 2;
            }
            let mut failed: Option<Exit> = None;
            while self.cl.switch_step <= 7 {
                let step = self.cl.switch_step;
                self.cl.switch_step += 1;
                if let Err(e2) = self.cleanup_step(step, code, line) {
                    failed = Some(e2);
                    break;
                }
            }
            match failed {
                None => break,
                Some(e2) => {
                    if e2.direct {
                        return e2.code;
                    }
                    code = e2.code;
                    file = e2.file;
                    line = if e2.quiet { -(e2.line as i64) } else { e2.line as i64 };
                }
            }
        }
        if !self.called_from_signal_handler {
            self.flush_stdout();
        }
        self.cl.exit_code
    }
}
