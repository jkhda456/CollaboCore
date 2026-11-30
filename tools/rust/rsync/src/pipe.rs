//! pipe.c: the remote-shell child (a real process, posix_spawn) and the local
//! transfer's server side (a pseudo-process on a thread, see rs.rs), plus the
//! pseudo-process plumbing that stands in for fork().

use crate::core::*;
use crate::options::*;
use crate::rs::{Child, ProcSig, Rs};
use crate::{bail, bfmt};

extern "C" {
    fn posix_spawn_file_actions_addfchdir_np(fa: *mut libc::posix_spawn_file_actions_t, fd: libc::c_int) -> libc::c_int;
}

/// A real child process (the remote shell).
pub struct ProcChild {
    pub pid: i32,
    /// The exec failed: the status the child would have exited with.
    pub fake_status: Option<i32>,
}

/// What a waited-for child (real or pseudo) ended with.
pub enum ChildEnd {
    Exited(i32),
    Signaled,
}

impl Rs {
    /// piped_child(): run the remote shell connected to a pair of sockets.
    pub fn piped_child(&mut self, command: &[Bytes]) -> R<(ProcChild, i32, i32)> {
        if self.debug_gte(DEBUG_CMD, 1) {
            self.print_child_argv("opening connection using:", command);
        }
        let (to_child, from_child) = match (crate::util::fd_pair(), crate::util::fd_pair()) {
            (Some(a), Some(b)) => (a, b),
            _ => {
                let e = errno();
                self.rsyserr(FERROR, e, b"pipe");
                bail!(RERR_IPC);
            }
        };
        crate::util::set_blocking(to_child[0]);
        if self.o.blocking_io > 0 {
            crate::util::set_blocking(from_child[1]);
        }
        let args: Vec<std::ffi::CString> = command.iter().map(|a| cstr(a)).collect();
        let mut argv: Vec<*mut libc::c_char> = args.iter().map(|a| a.as_ptr() as *mut libc::c_char).collect();
        argv.push(std::ptr::null_mut());
        let mut pid: libc::pid_t = -1;
        let r = unsafe {
            let mut fa: libc::posix_spawn_file_actions_t = std::mem::zeroed();
            libc::posix_spawn_file_actions_init(&mut fa);
            libc::posix_spawn_file_actions_adddup2(&mut fa, to_child[0], 0);
            libc::posix_spawn_file_actions_adddup2(&mut fa, from_child[1], 1);
            if self.fs.cwd_fd >= 0 {
                posix_spawn_file_actions_addfchdir_np(&mut fa, self.fs.cwd_fd);
            }
            let mut at: libc::posix_spawnattr_t = std::mem::zeroed();
            libc::posix_spawnattr_init(&mut at);
            // The child starts with default signal dispositions and no blocked signals.
            let mut def: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut def);
            for s in [libc::SIGPIPE, libc::SIGUSR1, libc::SIGUSR2, libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGCHLD, libc::SIGXFSZ] {
                libc::sigaddset(&mut def, s);
            }
            libc::posix_spawnattr_setsigdefault(&mut at, &def);
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::posix_spawnattr_setsigmask(&mut at, &empty);
            libc::posix_spawnattr_setflags(&mut at, (libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK) as libc::c_short);
            extern "C" {
                static environ: *const *mut libc::c_char;
            }
            let r = libc::posix_spawnp(&mut pid, argv[0], &fa, &at, argv.as_ptr(), environ);
            libc::posix_spawn_file_actions_destroy(&mut fa);
            libc::posix_spawnattr_destroy(&mut at);
            r
        };
        unsafe {
            libc::close(from_child[1]);
            libc::close(to_child[0]);
        }
        if r != 0 {
            // As a forked child whose exec failed: it reports and exits, and we see EOF.
            self.rsyserr(FERROR, r, &bfmt!("Failed to exec {}", Bs(&command[0])));
            self.log_exit(RERR_IPC, crate::core::src_name(file!()), line!());
            return Ok((ProcChild { pid: -1, fake_status: Some(RERR_IPC) }, from_child[0], to_child[1]));
        }
        self.kill_pids.push(pid);
        Ok((ProcChild { pid, fake_status: None }, from_child[0], to_child[1]))
    }

    /// Start a pseudo-process: `child` (a fork_state()) runs `body` on its own thread
    /// and ends as a process would — exit_cleanup(), then closing its descriptors.
    pub fn spawn_pseudo<F>(&mut self, mut child: Rs, owned_fds: Vec<i32>, body: F) -> R<usize>
    where
        F: FnOnce(&mut Rs) -> R<()> + Send + 'static,
    {
        let sig = child.sig.clone();
        child.owned_fds = owned_fds;
        let h = std::thread::Builder::new().stack_size(16 << 20).spawn(move || {
            let mut c = child;
            c.my_pid = crate::rs::gettid();
            let r = body(&mut c);
            let code = match r {
                Ok(()) => c.exit_cleanup(crate::xc!(0)),
                Err(e) => c.exit_cleanup(e),
            };
            c.end_pseudo_process();
            code
        });
        let h = match h {
            Ok(h) => h,
            Err(_) => {
                self.rsyserr(FERROR, libc::EAGAIN, b"fork");
                bail!(RERR_IPC);
            }
        };
        self.children.push(Child { sig, handle: Some(h), pid: 0 });
        Ok(self.children.len() - 1)
    }

    /// What a pseudo-process's exit does to its descriptors.
    pub fn end_pseudo_process(&mut self) {
        for fd in std::mem::take(&mut self.owned_fds) {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
        if self.fs.cwd_fd >= 0 {
            unsafe { libc::close(self.fs.cwd_fd) };
            self.fs.cwd_fd = -1;
        }
        self.reset_dir_fd_cache();
        if self.module_dirfd >= 0 {
            unsafe { libc::close(self.module_dirfd) };
            self.module_dirfd = -1;
        }
        // A pseudo-process's children die with it (their parent exited).
        for c in self.children.iter_mut() {
            if let Some(h) = c.handle.take() {
                c.sig.send_usr1();
                let _ = h.join();
            }
        }
    }

    /// local_child(): the local transfer's server side, on a pseudo-process.
    pub fn local_child(&mut self, args: Vec<Bytes>) -> R<(usize, i32, i32)> {
        let (to_child, from_child) = match (crate::util::fd_pair(), crate::util::fd_pair()) {
            (Some(a), Some(b)) => (a, b),
            _ => {
                let e = errno();
                self.rsyserr(FERROR, e, b"pipe");
                bail!(RERR_IPC);
            }
        };
        let mut c = self.fork_state();
        c.sig = ProcSig::new();
        c.o.am_sender = 0;
        c.o.am_server = 1;
        c.niceness_use_remote();
        c.o.filesfrom_fd = -1;
        c.o.munge_symlinks = 0;
        c.o.chmod_modes = None;
        if c.o.logfile_name.is_some() {
            c.o.logfile_name = None;
            c.logfile_close();
        }
        let ci = to_child[0];
        let co = from_child[1];
        let idx = self.spawn_pseudo(c, vec![ci, co], move |me: &mut Rs| {
            if !me.o.remote_options.is_empty() {
                let mut rv = vec![b"rsync".to_vec()];
                rv.extend(me.o.remote_options.clone());
                if me.parse_arguments(&rv)?.is_none() {
                    me.option_error();
                    bail!(RERR_SYNTAX);
                }
            }
            me.setup_iconv()?;
            me.start_server(ci, co, args)
        })?;
        Ok((idx, from_child[0], to_child[1]))
    }

    /// wait_process(): a pseudo-process child (by index) or a real one.
    pub fn wait_child_nohang(&mut self, which: &ChildRef) -> Option<ChildEnd> {
        match which {
            ChildRef::Pseudo(i) => {
                let c = &mut self.children[*i];
                match &c.handle {
                    Some(h) if h.is_finished() => {
                        let h = c.handle.take().unwrap();
                        Some(ChildEnd::Exited(h.join().unwrap_or(RERR_CRASHED)))
                    }
                    Some(_) => None,
                    None => Some(ChildEnd::Exited(0)),
                }
            }
            ChildRef::Real(pid, fake) => {
                if let Some(s) = fake {
                    return Some(ChildEnd::Exited(*s));
                }
                let mut status = 0;
                let r = loop {
                    let r = unsafe { libc::waitpid(*pid, &mut status, libc::WNOHANG) };
                    if r == -1 && errno() == libc::EINTR {
                        continue;
                    }
                    break r;
                };
                if r == 0 {
                    return None;
                }
                if r < 0 {
                    return Some(ChildEnd::Exited(-1));
                }
                if libc::WIFEXITED(status) {
                    Some(ChildEnd::Exited(libc::WEXITSTATUS(status)))
                } else {
                    Some(ChildEnd::Signaled)
                }
            }
            ChildRef::None => Some(ChildEnd::Exited(0)),
        }
    }

    /// wait_process_with_flush(): wait for a child, flushing our output meanwhile.
    pub fn wait_process_with_flush(&mut self, which: &ChildRef) -> R<i32> {
        loop {
            if let Some(end) = self.wait_child_nohang(which) {
                return Ok(match end {
                    ChildEnd::Exited(-1) => {
                        let e = errno();
                        self.rsyserr(FERROR, e, b"waitpid");
                        RERR_WAITCHILD
                    }
                    ChildEnd::Exited(c) => c,
                    ChildEnd::Signaled => RERR_TERMINATED,
                });
            }
            self.msleep(20);
            self.io_flush(FULL_FLUSH)?;
        }
    }
}

/// The child client_run() waits for: none (a daemon socket), the remote shell, or the
/// local server's pseudo-process.
#[derive(Clone)]
pub enum ChildRef {
    None,
    Real(i32, Option<i32>),
    Pseudo(usize),
}
