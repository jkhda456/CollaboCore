//! The state of one rsync "process".  rsync keeps it in C globals and forks to get a
//! second copy; here it is one struct, and a fork is a clone handed to a new thread
//! (with its own copies of the descriptors it holds, see `fork_state`).

use crate::core::*;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::Arc;

#[derive(Clone, Default, Debug)]
pub struct Stats {
    pub total_size: i64,
    pub total_transferred_size: i64,
    pub total_written: i64,
    pub total_read: i64,
    pub literal_data: i64,
    pub matched_data: i64,
    pub touched_blocks_4k: i64,
    pub flist_buildtime: i64,
    pub flist_xfertime: i64,
    pub flist_size: i64,
    pub num_files: i32,
    pub num_dirs: i32,
    pub num_symlinks: i32,
    pub num_devices: i32,
    pub num_specials: i32,
    pub created_files: i32,
    pub created_dirs: i32,
    pub created_symlinks: i32,
    pub created_devices: i32,
    pub created_specials: i32,
    pub deleted_files: i32,
    pub deleted_dirs: i32,
    pub deleted_symlinks: i32,
    pub deleted_devices: i32,
    pub deleted_specials: i32,
    pub xferred_files: i32,
}

/// The "signals" one pseudo-process can receive: SIGUSR1/SIGUSR2 sent by its parent (a
/// flag plus a byte on a wake-up pipe that its poll() watches).  Real signals from outside
/// (SIGINT, SIGTERM, ...) are counted process-wide and seen by every pseudo-process.
pub struct ProcSig {
    usr1: AtomicBool,
    usr2: AtomicBool,
    wake_r: i32,
    wake_w: i32,
    pub exited: AtomicBool,
    pub exit_code: AtomicI32,
}

impl ProcSig {
    pub fn new() -> Arc<ProcSig> {
        let mut fds = [-1i32; 2];
        unsafe {
            if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
                fds = [-1, -1];
            }
        }
        let s = Arc::new(ProcSig {
            usr1: AtomicBool::new(false),
            usr2: AtomicBool::new(false),
            wake_r: fds[0],
            wake_w: fds[1],
            exited: AtomicBool::new(false),
            exit_code: AtomicI32::new(0),
        });
        register_wake_fd(fds[1]);
        s
    }
    pub fn got_sigusr2(&self) -> bool {
        self.usr2.load(Ordering::SeqCst)
    }
    pub fn take_sigusr1(&self) -> bool {
        self.usr1.swap(false, Ordering::SeqCst)
    }
    pub fn has_pending(&self) -> bool {
        self.usr1.load(Ordering::SeqCst) || self.usr2.load(Ordering::SeqCst) || os_signal_pending()
    }
    pub fn wake_fd(&self) -> i32 {
        self.wake_r
    }
    pub fn drain_wake(&self) {
        let mut b = [0u8; 64];
        unsafe { while libc::read(self.wake_r, b.as_mut_ptr() as *mut libc::c_void, b.len()) > 0 {} }
    }
    fn wake(&self) {
        unsafe { libc::write(self.wake_w, b"x".as_ptr() as *const libc::c_void, 1) };
    }
    pub fn send_usr1(&self) {
        self.usr1.store(true, Ordering::SeqCst);
        self.wake();
    }
    pub fn send_usr2(&self) {
        self.usr2.store(true, Ordering::SeqCst);
        self.wake();
    }
}

impl Drop for ProcSig {
    fn drop(&mut self) {
        unregister_wake_fd(self.wake_w);
        unsafe {
            libc::close(self.wake_r);
            libc::close(self.wake_w);
        }
    }
}

// ---- process-wide OS signals ----
static SIG_GEN: AtomicU32 = AtomicU32::new(0);
static LAST_SIG: AtomicI32 = AtomicI32::new(0);
static SIG_USR1_GEN: AtomicU32 = AtomicU32::new(0);
static WANT_PROGRESS: AtomicBool = AtomicBool::new(false);
const MAX_WAKE: usize = 64;
static WAKE_FDS: [AtomicI32; MAX_WAKE] = [const { AtomicI32::new(-1) }; MAX_WAKE];

fn register_wake_fd(fd: i32) {
    if fd < 0 {
        return;
    }
    for s in WAKE_FDS.iter() {
        if s.compare_exchange(-1, fd, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            return;
        }
    }
}

fn unregister_wake_fd(fd: i32) {
    for s in WAKE_FDS.iter() {
        let _ = s.compare_exchange(fd, -1, Ordering::SeqCst, Ordering::SeqCst);
    }
}

fn wake_all() {
    for s in WAKE_FDS.iter() {
        let fd = s.load(Ordering::SeqCst);
        if fd >= 0 {
            unsafe { libc::write(fd, b"s".as_ptr() as *const libc::c_void, 1) };
        }
    }
}

extern "C" fn on_term_signal(sig: libc::c_int) {
    LAST_SIG.store(sig, Ordering::SeqCst);
    SIG_GEN.fetch_add(1, Ordering::SeqCst);
    wake_all();
}

extern "C" fn on_usr1(_sig: libc::c_int) {
    SIG_USR1_GEN.fetch_add(1, Ordering::SeqCst);
    wake_all();
}

extern "C" fn on_info(_sig: libc::c_int) {
    WANT_PROGRESS.store(true, Ordering::SeqCst);
}

fn os_signal_pending() -> bool {
    false
}

pub fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_flags = libc::SA_NOCLDSTOP;
        sa.sa_sigaction = on_term_signal as usize;
        for s in [libc::SIGINT, libc::SIGHUP, libc::SIGTERM] {
            libc::sigaction(s, &sa, std::ptr::null_mut());
        }
        sa.sa_sigaction = on_usr1 as usize;
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        sa.sa_sigaction = on_info as usize;
        libc::sigaction(libc::SIGVTALRM, &sa, std::ptr::null_mut());
        sa.sa_sigaction = libc::SIG_IGN;
        libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGXFSZ, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut());
    }
}

pub fn want_progress_now() -> bool {
    WANT_PROGRESS.load(Ordering::SeqCst)
}

pub fn clear_want_progress() {
    WANT_PROGRESS.store(false, Ordering::SeqCst);
}

pub fn take_want_progress() -> bool {
    WANT_PROGRESS.swap(false, Ordering::SeqCst)
}

/// A child pseudo-process: a thread running a cloned state.
pub struct Child {
    pub sig: Arc<ProcSig>,
    pub handle: Option<std::thread::JoinHandle<i32>>,
    pub pid: i32,
}

pub struct Rs {
    pub o: crate::options::Opts,
    pub io: crate::io::IoState,
    pub fs: crate::syscall::FsState,
    pub log: crate::log::LogState,
    pub ex: crate::exclude::ExState,
    pub cs: crate::checksum::CsState,
    pub fl: crate::flist::FlState,
    pub gen: crate::generator::GenState,
    pub rcv: crate::receiver::RecvState,
    pub snd: crate::sender::SendState,
    pub hl: crate::hlink::HlState,
    pub uid: crate::uidlist::UidState,
    pub tok: crate::token::TokState,
    pub xa: crate::xattrs::XaState,
    pub acl: crate::acls::AclState,
    pub prog: crate::progress::ProgState,
    pub lp: crate::loadparm::LpState,
    pub nice: crate::niceness::NiceState,
    pub iconv: crate::iconv::IconvState,
    pub del: crate::delete::DelState,
    pub compat: crate::compat::CompatState,
    pub cl: crate::cleanup::CleanupState,
    pub stats: Stats,
    pub sig: Arc<ProcSig>,
    pub children: Vec<Child>,
    /// Real child processes (the remote shell) that kill_all() signals; a forked
    /// pseudo-process inherits the list, as a fork inherits all_pids.
    pub kill_pids: Vec<i32>,
    /// clientserver.c: a daemon module served without a chroot (or inside one with /./).
    pub use_secure_symlinks: bool,
    pub am_chrooted: bool,
    pub mat: crate::matching::MatchState,
    pub batch: crate::batch::BatchState,
    /// Descriptors this pseudo-process closes when it ends (a fork child's own ends).
    pub owned_fds: Vec<i32>,
    pub cd_initialised: bool,
    pub cd_skipped_chdir: bool,
    /// main() returned from daemon_main() (no exit_cleanup()).
    pub daemon_returned: bool,

    pub flists: Vec<crate::flist::FileList>,
    pub cur_flist: usize,

    pub protocol_version: i32,
    pub compat_flags: i32,
    pub am_receiver: bool,
    pub am_generator: bool,
    pub local_server: bool,
    pub daemon_connection: i32,
    pub batch_fd: i32,
    pub batch_gen_fd: i32,
    pub io_error: i32,
    pub file_total: i32,
    pub file_old_total: i32,
    pub flist_eof: bool,
    pub inc_recurse: bool,
    pub extra_flist_sending_enabled: bool,
    pub xfer_sum_len: usize,
    pub module_id: i32,
    pub module_dir: Option<Bytes>,
    pub module_dirlen: usize,
    pub module_dirfd: i32,
    pub full_module_path: Option<Bytes>,
    pub auth_user: Option<Bytes>,
    pub read_only: bool,
    pub sanitize_paths: bool,
    pub curr_dir_depth: i32,
    pub max_alloc: usize,
    pub bwlimit_writemax: usize,
    pub client_info: Bytes,
    pub trust_sender_args: bool,
    pub trust_sender_filter: bool,
    pub called_from_signal_handler: bool,
    pub flush_ok_after_signal: bool,
    pub shutting_down: bool,
    pub filesfrom_convert: bool,
    pub partial_fname: Bytes,
    pub robust_counter: i32,
    pub stdout_mode: crate::log::OutBuf,
    pub pending: Option<Exit>,
    pub my_pid: i32,
    pub orig_umask: u32,
    pub our_uid: u32,
    pub our_gid: u32,
    pub uid_ndx: bool,
    pub gid_ndx: bool,
    pub receiver_symlink_times: bool,
    pub sender_file_sum: Bytes,
    pub sender_keeps_checksum: bool,
    pub need_messages_from_generator: bool,
    pub raw_argv: Vec<Bytes>,
    pub cooked_argv: Vec<Bytes>,
    pub starttime: i64,
    pub endtime: i64,
    pub total_read: i64,
    pub total_written: i64,
    pub seen_sig_gen: u32,
    pub seen_usr1_gen: u32,
    pub filesystem_dev: u64,
    pub cleanup_child_pid: i32,
    pub remote_child: Option<crate::pipe::ProcChild>,
    pub backup_initialized: bool,
    /// clientserver.c: the module's "incoming chmod" (receiving) or "outgoing chmod".
    pub daemon_chmod_modes: Option<crate::chmod::ChmodModes>,
    /// clientserver.c, clientname.c, access.c statics.
    pub ds: crate::clientserver::DaemonState,
}

impl Rs {
    pub fn new() -> Rs {
        Rs {
            o: Default::default(),
            io: Default::default(),
            fs: Default::default(),
            log: Default::default(),
            ex: Default::default(),
            cs: Default::default(),
            fl: Default::default(),
            gen: Default::default(),
            rcv: Default::default(),
            snd: Default::default(),
            hl: Default::default(),
            uid: Default::default(),
            tok: Default::default(),
            xa: Default::default(),
            acl: Default::default(),
            prog: Default::default(),
            lp: Default::default(),
            nice: Default::default(),
            iconv: Default::default(),
            del: Default::default(),
            compat: Default::default(),
            cl: Default::default(),
            stats: Default::default(),
            sig: ProcSig::new(),
            children: Vec::new(),
            kill_pids: Vec::new(),
            use_secure_symlinks: false,
            am_chrooted: false,
            mat: Default::default(),
            batch: Default::default(),
            owned_fds: Vec::new(),
            cd_initialised: false,
            cd_skipped_chdir: false,
            daemon_returned: false,
            flists: Vec::new(),
            cur_flist: usize::MAX,
            protocol_version: PROTOCOL_VERSION,
            compat_flags: 0,
            am_receiver: false,
            am_generator: false,
            local_server: false,
            daemon_connection: 0,
            batch_fd: -1,
            batch_gen_fd: -1,
            io_error: 0,
            file_total: 0,
            file_old_total: 0,
            flist_eof: false,
            inc_recurse: false,
            extra_flist_sending_enabled: false,
            xfer_sum_len: 0,
            module_id: -1,
            module_dir: None,
            module_dirlen: 0,
            module_dirfd: -1,
            full_module_path: None,
            auth_user: None,
            read_only: false,
            sanitize_paths: false,
            curr_dir_depth: 0,
            max_alloc: crate::options::DEFAULT_MAX_ALLOC,
            bwlimit_writemax: 0,
            client_info: Vec::new(),
            trust_sender_args: false,
            trust_sender_filter: false,
            called_from_signal_handler: false,
            flush_ok_after_signal: false,
            shutting_down: false,
            filesfrom_convert: false,
            partial_fname: Vec::new(),
            robust_counter: 1,
            stdout_mode: crate::log::OutBuf::Default,
            pending: None,
            my_pid: unsafe { libc::getpid() },
            orig_umask: 0,
            our_uid: 0,
            our_gid: 0,
            uid_ndx: false,
            gid_ndx: false,
            receiver_symlink_times: false,
            sender_file_sum: vec![0u8; MAX_DIGEST_LEN],
            sender_keeps_checksum: false,
            need_messages_from_generator: false,
            raw_argv: Vec::new(),
            cooked_argv: Vec::new(),
            starttime: 0,
            endtime: 0,
            total_read: 0,
            total_written: 0,
            seen_sig_gen: 0,
            seen_usr1_gen: 0,
            filesystem_dev: 0,
            cleanup_child_pid: -1,
            remote_child: None,
            backup_initialized: false,
            daemon_chmod_modes: None,
            ds: Default::default(),
        }
    }

    /// The state a forked child starts with: a copy of ours, its own signal pipe and its
    /// own copies of our descriptors.
    pub fn fork_state(&self) -> Rs {
        let mut c = Rs {
            o: self.o.clone(),
            io: self.io.clone(),
            fs: self.fs.clone(),
            log: self.log.clone(),
            ex: self.ex.clone(),
            cs: self.cs.clone(),
            fl: self.fl.clone(),
            gen: self.gen.clone(),
            rcv: self.rcv.clone(),
            snd: self.snd.clone(),
            hl: self.hl.clone(),
            uid: self.uid.clone(),
            tok: self.tok.clone(),
            xa: self.xa.clone(),
            acl: self.acl.clone(),
            prog: self.prog.clone(),
            lp: self.lp.clone(),
            nice: self.nice.clone(),
            iconv: self.iconv.clone(),
            del: self.del.clone(),
            compat: self.compat.clone(),
            cl: self.cl.clone(),
            stats: self.stats.clone(),
            sig: ProcSig::new(),
            children: Vec::new(),
            kill_pids: self.kill_pids.clone(),
            use_secure_symlinks: self.use_secure_symlinks,
            am_chrooted: self.am_chrooted,
            mat: self.mat.clone(),
            batch: self.batch.clone(),
            owned_fds: Vec::new(),
            cd_initialised: self.cd_initialised,
            cd_skipped_chdir: self.cd_skipped_chdir,
            daemon_returned: false,
            flists: self.flists.clone(),
            cur_flist: self.cur_flist,
            protocol_version: self.protocol_version,
            compat_flags: self.compat_flags,
            am_receiver: self.am_receiver,
            am_generator: self.am_generator,
            local_server: self.local_server,
            daemon_connection: self.daemon_connection,
            batch_fd: self.batch_fd,
            batch_gen_fd: self.batch_gen_fd,
            io_error: self.io_error,
            file_total: self.file_total,
            file_old_total: self.file_old_total,
            flist_eof: self.flist_eof,
            inc_recurse: self.inc_recurse,
            extra_flist_sending_enabled: self.extra_flist_sending_enabled,
            xfer_sum_len: self.xfer_sum_len,
            module_id: self.module_id,
            module_dir: self.module_dir.clone(),
            module_dirlen: self.module_dirlen,
            module_dirfd: self.module_dirfd,
            full_module_path: self.full_module_path.clone(),
            auth_user: self.auth_user.clone(),
            read_only: self.read_only,
            sanitize_paths: self.sanitize_paths,
            curr_dir_depth: self.curr_dir_depth,
            max_alloc: self.max_alloc,
            bwlimit_writemax: self.bwlimit_writemax,
            client_info: self.client_info.clone(),
            trust_sender_args: self.trust_sender_args,
            trust_sender_filter: self.trust_sender_filter,
            called_from_signal_handler: false,
            flush_ok_after_signal: false,
            shutting_down: self.shutting_down,
            filesfrom_convert: self.filesfrom_convert,
            partial_fname: self.partial_fname.clone(),
            robust_counter: self.robust_counter,
            stdout_mode: self.stdout_mode,
            pending: None,
            my_pid: self.my_pid,
            orig_umask: self.orig_umask,
            our_uid: self.our_uid,
            our_gid: self.our_gid,
            uid_ndx: self.uid_ndx,
            gid_ndx: self.gid_ndx,
            receiver_symlink_times: self.receiver_symlink_times,
            sender_file_sum: self.sender_file_sum.clone(),
            sender_keeps_checksum: self.sender_keeps_checksum,
            need_messages_from_generator: self.need_messages_from_generator,
            raw_argv: self.raw_argv.clone(),
            cooked_argv: self.cooked_argv.clone(),
            starttime: self.starttime,
            endtime: self.endtime,
            total_read: self.total_read,
            total_written: self.total_written,
            seen_sig_gen: self.seen_sig_gen,
            seen_usr1_gen: self.seen_usr1_gen,
            filesystem_dev: self.filesystem_dev,
            cleanup_child_pid: -1,
            remote_child: None,
            backup_initialized: self.backup_initialized,
            daemon_chmod_modes: self.daemon_chmod_modes.clone(),
            ds: self.ds.clone(),
        };
        c.fs.dup_for_child();
        if c.module_dirfd >= 0 {
            c.module_dirfd = dup_fd(c.module_dirfd);
        }
        c
    }

    /// Record an exit that happened where it couldn't be returned (inside rprintf), to be
    /// returned by the next fallible call.
    pub fn set_pending_exit(&mut self, e: Exit) {
        if self.pending.is_none() {
            self.pending = Some(e);
        }
    }

    pub fn pending_exit(&mut self) -> R<()> {
        match self.pending.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn who_am_i(&self) -> &'static str {
        if self.o.am_starting_up != 0 {
            return if self.o.am_server != 0 { "server" } else { "client" };
        }
        if self.o.am_sender != 0 {
            "sender"
        } else if self.am_generator {
            "generator"
        } else if self.am_receiver {
            "receiver"
        } else {
            "Receiver"
        }
    }

    /// Look at signals delivered to the whole process (sig_int(), sigusr1_handler()).
    pub fn poll_os_signals(&mut self) -> R<()> {
        let g = SIG_USR1_GEN.load(Ordering::SeqCst);
        if g != self.seen_usr1_gen {
            self.seen_usr1_gen = g;
            self.called_from_signal_handler = true;
            crate::bail!(RERR_SIGNAL1);
        }
        let g = SIG_GEN.load(Ordering::SeqCst);
        if g == self.seen_sig_gen {
            return Ok(());
        }
        self.seen_sig_gen = g;
        let sig = LAST_SIG.load(Ordering::SeqCst);
        self.called_from_signal_handler = true;
        self.msleep(400);
        if self.o.am_daemon != 0 && self.o.am_server == 0 && sig == libc::SIGTERM {
            crate::bail!(0);
        }
        if self.io.got_kill_signal == 0 && (self.o.am_server != 0 || self.am_receiver) {
            self.io.got_kill_signal = sig;
            self.called_from_signal_handler = false;
            return Ok(());
        }
        crate::bail!(RERR_SIGNAL);
    }

    /// receive_sigusr2(): the receiver's wrap-up (an _exit without the cleanup).
    pub fn receive_sigusr2(&mut self) -> Exit {
        if self.o.am_server == 0 {
            self.output_summary();
        }
        let code = if self.log.got_xfer_error { RERR_PARTIAL } else { 0 };
        let mut e = crate::xc!(code);
        e.quiet = true;
        e.direct = true;
        e
    }
}

pub fn dup_fd(fd: i32) -> i32 {
    if fd < 0 {
        return fd;
    }
    unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) }
}

/// gettid(), used as the pid of a pseudo-process thread.
pub fn gettid() -> i32 {
    unsafe { libc::syscall(libc::SYS_gettid) as i32 }
}
