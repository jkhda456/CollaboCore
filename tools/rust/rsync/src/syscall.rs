//! syscall.c: the do_*() wrappers, their symlink-race-safe *_at() variants, the
//! ownership walk for operator-supplied paths (open_no_attacker_symlinks), the confined
//! relative resolver (secure_relative_open) and the held-dirfd cache.
//!
//! One difference from the C code: a forked child of rsync has its own working directory,
//! but here the generator/receiver pair (and a local transfer's server side) are threads of
//! one process.  So every relative path is resolved against this pseudo-process's own
//! directory fd: AT_FDCWD in the code below means "our cwd", and `fdr()` turns it into that
//! fd at each system call.

use crate::core::*;
use crate::rs::Rs;
use std::ffi::CString;

pub type Stat = libc::stat;

pub fn zstat() -> Stat {
    unsafe { std::mem::zeroed() }
}

pub const AT_FDCWD: i32 = libc::AT_FDCWD;
const SECURE_OPEN_MAXSYMLINKS: i32 = 40;
const DS_MAXDEPTH: usize = 1024;
const DPC_MAXDEPTH: usize = 64;

#[inline]
pub fn nofollow_hit_symlink(e: i32) -> bool {
    e == libc::ELOOP
}

pub fn directory_traverse_flags() -> i32 {
    libc::O_PATH | libc::O_DIRECTORY
}

fn c(p: &[u8]) -> CString {
    cstr(p)
}

#[derive(Clone)]
pub struct FsState {
    /// The directory relative paths resolve against (owned), or -1 for the process cwd.
    pub cwd_fd: i32,
    pub curr_dir: Bytes,
    pub operator_path_resolve: bool,
    pub filesfrom_owner_walk_override: bool,
    dpc_anchor: Option<Option<Bytes>>,
    dpc_base: i32,
    dpc_fd: Vec<i32>,
    dpc_name: Vec<Bytes>,
    chmod_step: i32,
    pub times_step: i32,
    emfile_warned: bool,
}

impl Default for FsState {
    fn default() -> Self {
        FsState {
            cwd_fd: -1,
            curr_dir: Vec::new(),
            operator_path_resolve: false,
            filesfrom_owner_walk_override: false,
            dpc_anchor: None,
            dpc_base: -1,
            dpc_fd: Vec::new(),
            dpc_name: Vec::new(),
            chmod_step: 0,
            times_step: 0,
            emfile_warned: false,
        }
    }
}

impl FsState {
    /// For a "forked" pseudo-process: its own copies of the descriptors this state holds.
    pub fn dup_for_child(&mut self) {
        if self.cwd_fd >= 0 {
            self.cwd_fd = unsafe { libc::fcntl(self.cwd_fd, libc::F_DUPFD_CLOEXEC, 3) };
        }
        self.dpc_anchor = None;
        self.dpc_base = -1;
        self.dpc_fd.clear();
        self.dpc_name.clear();
    }
}

struct DirStack {
    fds: Vec<i32>,
    abspath: Bytes,
}

fn split_parent(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let slash = path.iter().rposition(|&b| b == b'/')?;
    Some((&path[..slash], &path[slash + 1..]))
}

fn path_has_dotdot_component(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(|c| c == b"..")
}

fn fd_pin_tail(p: &[u8]) -> Option<&'static [u8]> {
    // Returns a static marker for the std* aliases; otherwise the tail is p's own suffix,
    // which we report through fd_pin_tail_of() below.
    let _ = p;
    None
}

/// fd_pin_tail(): the tail after a recognised fd-pin prefix ("" for the pin dir itself).
fn fd_pin_tail_of(p: &[u8]) -> Option<Bytes> {
    if let Some(s) = p.strip_prefix(b"/dev/") {
        if let Some(t) = s.strip_prefix(b"fd") {
            return if t.is_empty() || t[0] == b'/' { Some(t.to_vec()) } else { None };
        }
        if let Some(t) = s.strip_prefix(b"std") {
            if t.starts_with(b"in") {
                return Some(b"/0".to_vec());
            }
            if t.starts_with(b"out") {
                return Some(b"/1".to_vec());
            }
            if t.starts_with(b"err") {
                return Some(b"/2".to_vec());
            }
        }
        return None;
    }
    let s = p.strip_prefix(b"/proc/")?;
    let s: &[u8] = if let Some(t) = s.strip_prefix(b"self/") {
        &s[4..4 + t.len() + 1]
    } else {
        let d = s.iter().take_while(|c| c.is_ascii_digit()).count();
        if d == 0 || s.get(d) != Some(&b'/') {
            return None;
        }
        &s[d..]
    };
    let t = s.strip_prefix(b"/fd")?;
    if t.is_empty() || t[0] == b'/' { Some(t.to_vec()) } else { None }
}

fn is_exact_fd_pin(p: &[u8]) -> bool {
    let tail = match fd_pin_tail_of(p) {
        Some(t) => t,
        None => return false,
    };
    if tail.first() != Some(&b'/') {
        return false;
    }
    let digits = &tail[1..];
    !digits.is_empty() && digits.iter().all(|c| c.is_ascii_digit())
}

fn abspath_step(abspath: &mut Bytes, comp: &[u8]) -> i32 {
    if comp == b"." {
        return 0;
    }
    if comp == b".." {
        match abspath.iter().rposition(|&b| b == b'/') {
            Some(s) => abspath.truncate(s),
            None => abspath.clear(),
        }
        return 0;
    }
    if abspath.len() + 1 + comp.len() >= MAXPATHLEN {
        set_errno(libc::ENAMETOOLONG);
        return -1;
    }
    if abspath.last() != Some(&b'/') {
        abspath.push(b'/');
    }
    abspath.extend_from_slice(comp);
    0
}

pub fn unc_root_len(path: &[u8]) -> usize {
    if path.len() < 3 || path[0] != b'/' || path[1] != b'/' || path[2] == b'/' {
        return 0;
    }
    let rest = &path[2..];
    let se = match rest.iter().position(|&b| b == b'/') {
        Some(x) => x + 2,
        None => return 0,
    };
    if se == 2 || se + 1 >= path.len() || path[se + 1] == b'/' {
        return 0;
    }
    match path[se + 1..].iter().position(|&b| b == b'/') {
        Some(x) => se + 1 + x,
        None => path.len(),
    }
}

impl Rs {
    /// AT_FDCWD -> this pseudo-process's working directory.
    #[inline]
    pub fn fdr(&self, dfd: i32) -> i32 {
        if dfd == AT_FDCWD && self.fs.cwd_fd >= 0 { self.fs.cwd_fd } else { dfd }
    }

    // ---- raw *at() calls (AT_FDCWD = our cwd) ----
    pub fn sys_openat(&self, dfd: i32, name: &[u8], flags: i32, mode: u32) -> i32 {
        let n = c(name);
        unsafe { libc::openat(self.fdr(dfd), n.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) }
    }
    pub fn sys_fstatat(&self, dfd: i32, name: &[u8], st: &mut Stat, flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::fstatat(self.fdr(dfd), n.as_ptr(), st, flags) }
    }
    pub fn sys_unlinkat(&self, dfd: i32, name: &[u8], flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::unlinkat(self.fdr(dfd), n.as_ptr(), flags) }
    }
    pub fn sys_mkdirat(&self, dfd: i32, name: &[u8], mode: u32) -> i32 {
        let n = c(name);
        unsafe { libc::mkdirat(self.fdr(dfd), n.as_ptr(), mode as libc::mode_t) }
    }
    pub fn sys_renameat(&self, od: i32, on: &[u8], nd: i32, nn: &[u8]) -> i32 {
        let (a, b) = (c(on), c(nn));
        unsafe { libc::renameat(self.fdr(od), a.as_ptr(), self.fdr(nd), b.as_ptr()) }
    }
    pub fn sys_linkat(&self, od: i32, on: &[u8], nd: i32, nn: &[u8], flags: i32) -> i32 {
        let (a, b) = (c(on), c(nn));
        unsafe { libc::linkat(self.fdr(od), a.as_ptr(), self.fdr(nd), b.as_ptr(), flags) }
    }
    pub fn sys_symlinkat(&self, target: &[u8], dfd: i32, name: &[u8]) -> i32 {
        let (a, b) = (c(target), c(name));
        unsafe { libc::symlinkat(a.as_ptr(), self.fdr(dfd), b.as_ptr()) }
    }
    pub fn sys_readlinkat(&self, dfd: i32, name: &[u8], bufsiz: usize) -> Option<Bytes> {
        let n = c(name);
        let mut buf = vec![0u8; bufsiz.max(1)];
        let r = unsafe {
            libc::readlinkat(self.fdr(dfd), n.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, bufsiz)
        };
        if r < 0 {
            return None;
        }
        buf.truncate(r as usize);
        Some(buf)
    }
    pub fn sys_fchmodat(&self, dfd: i32, name: &[u8], mode: u32, flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::fchmodat(self.fdr(dfd), n.as_ptr(), mode as libc::mode_t, flags) }
    }
    pub fn sys_fchownat(&self, dfd: i32, name: &[u8], uid: u32, gid: u32, flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::fchownat(self.fdr(dfd), n.as_ptr(), uid, gid, flags) }
    }
    pub fn sys_utimensat(&self, dfd: i32, name: &[u8], t: &[libc::timespec; 2], flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::utimensat(self.fdr(dfd), n.as_ptr(), t.as_ptr(), flags) }
    }
    pub fn sys_mknodat(&self, dfd: i32, name: &[u8], mode: u32, dev: u64) -> i32 {
        let n = c(name);
        unsafe { libc::mknodat(self.fdr(dfd), n.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) }
    }
    pub fn sys_mkfifoat(&self, dfd: i32, name: &[u8], mode: u32) -> i32 {
        let n = c(name);
        unsafe { libc::mkfifoat(self.fdr(dfd), n.as_ptr(), mode as libc::mode_t) }
    }
    pub fn sys_faccessat(&self, dfd: i32, name: &[u8], amode: i32, flags: i32) -> i32 {
        let n = c(name);
        unsafe { libc::faccessat(self.fdr(dfd), n.as_ptr(), amode, flags) }
    }

    // ---- the plain wrappers (relative to our cwd) ----
    fn ro_or_lo(&self) -> bool {
        if self.read_only || self.o.list_only != 0 {
            set_errno(libc::EROFS);
            return true;
        }
        false
    }

    pub fn do_unlink(&mut self, path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_unlinkat(AT_FDCWD, path, 0)
    }

    pub fn secure_relpath_active(&self) -> bool {
        if self.symlink_optout_allowed() {
            return false;
        }
        if self.o.am_daemon != 0 && self.o.am_chrooted != 0 && self.module_dirlen != 0 {
            return true;
        }
        self.o.am_chrooted == 0 && (self.o.am_daemon != 0 || self.o.am_sender == 0)
    }

    pub fn symlink_optout_allowed(&self) -> bool {
        if self.o.am_daemon != 0 {
            return self.module_id >= 0 && self.lp_insecure_links(self.module_id);
        }
        self.o.insecure_links != 0
    }

    pub fn filesfrom_owner_walk_active(&self) -> bool {
        self.o.am_daemon == 0
            && self.o.am_sender != 0
            && self.o.files_from.is_some()
            && self.o.copy_unsafe_links == 0
            && self.o.copy_dirlinks == 0
            && self.o.insecure_links == 0
            && (self.o.copy_links == 0 || self.fs.filesfrom_owner_walk_override)
    }

    fn confinement_root(&self) -> Option<Bytes> {
        if self.o.am_daemon != 0 {
            return self.module_dir.clone();
        }
        self.o.confine_root.clone()
    }

    pub fn open_anchor_dirfd(&self, path: &[u8]) -> i32 {
        if self.module_dirfd >= 0 && self.o.am_daemon != 0 && self.module_dir.as_deref() == Some(path) {
            return unsafe { libc::fcntl(self.module_dirfd, libc::F_DUPFD_CLOEXEC, 3) };
        }
        self.sys_openat(AT_FDCWD, path, directory_traverse_flags(), 0)
    }

    fn abspath_outside_confinement(&self, abspath: &[u8], fin: bool) -> bool {
        let root = match self.confinement_root() {
            Some(r) => r,
            None => return false,
        };
        let rootlen = root.len();
        if rootlen <= 1 {
            return false;
        }
        let enforce = self.fs.operator_path_resolve || self.filesfrom_owner_walk_active();
        let mut ap: Bytes = abspath.to_vec();
        if self.o.am_daemon == 0 {
            if let Some(t) = fd_pin_tail_of(&ap) {
                if t.is_empty() {
                    return false;
                }
            }
            if is_exact_fd_pin(&ap) {
                let p = c(&ap);
                let mut buf = vec![0u8; MAXPATHLEN];
                let n = unsafe { libc::readlink(p.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, MAXPATHLEN - 1) };
                if n <= 0 || buf[0] != b'/' {
                    return enforce;
                }
                buf.truncate(n as usize);
                ap = buf;
            }
        }
        if ap.starts_with(&root) && (ap.len() == rootlen || ap[rootlen] == b'/') {
            return false;
        }
        let alen = ap.len();
        if alen == 0 || (root.starts_with(&ap) && root.get(alen) == Some(&b'/')) {
            return enforce && fin;
        }
        enforce
    }

    fn check_abspath_leaf(&self, base: &[u8], leaf: &[u8]) -> i32 {
        if base.is_empty() {
            if self.abspath_outside_confinement(base, true) {
                set_errno(libc::ELOOP);
                return -1;
            }
            return 0;
        }
        let mut la = base.to_vec();
        if la.last() != Some(&b'/') {
            la.push(b'/');
        }
        la.extend_from_slice(leaf);
        if la.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        if self.abspath_outside_confinement(&la, true) {
            set_errno(libc::ELOOP);
            return -1;
        }
        0
    }

    /// getcwd(): the physical path of our working directory.
    pub fn physical_cwd(&self) -> Option<Bytes> {
        if self.fs.cwd_fd >= 0 {
            let link = format!("/proc/self/fd/{}", self.fs.cwd_fd);
            if let Ok(p) = std::fs::read_link(&link) {
                use std::os::unix::ffi::OsStringExt;
                return Some(p.into_os_string().into_vec());
            }
            return Some(self.fs.curr_dir.clone());
        }
        std::env::current_dir().ok().map(|p| {
            use std::os::unix::ffi::OsStringExt;
            p.into_os_string().into_vec()
        })
    }

    fn ona_open(&mut self, path: &[u8], flags: i32, mode: u32, out_abs: Option<&mut Bytes>) -> i32 {
        let dtf = directory_traverse_flags() | libc::O_CLOEXEC;
        if path.is_empty() {
            set_errno(libc::EINVAL);
            return -1;
        }
        if self.symlink_optout_allowed() {
            return self.sys_openat(AT_FDCWD, path, flags, mode);
        }
        let trusted_uid = unsafe { libc::geteuid() };
        let mut dfd = AT_FDCWD;
        let mut dfd_owns = false;
        let mut abspath: Bytes = Vec::new();
        if self.o.am_daemon != 0 && self.module_dir.as_ref().map_or(false, |m| m.first() == Some(&b'/')) {
            abspath = self.module_dir.clone().unwrap();
        } else if self.o.confine_root.is_some() {
            match self.physical_cwd() {
                Some(p) => abspath = p,
                None => return -1,
            }
        }
        let mut is_anchored = !abspath.is_empty();
        let ptail = fd_pin_tail_of(path);
        let mut pin_transit = self.o.am_daemon == 0 && self.o.confine_root.is_some() && ptail.is_some();
        if path.len() >= MAXPATHLEN * 2 {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let mut remaining: Bytes = path.to_vec();
        let mut out_abs = out_abs;
        if remaining[0] == b'/' {
            dfd = self.sys_openat(AT_FDCWD, b"/", dtf, 0);
            if dfd < 0 {
                return -1;
            }
            dfd_owns = true;
            abspath.clear();
            let n = remaining.iter().take_while(|&&b| b == b'/').count();
            remaining.drain(..n);
            is_anchored = true;
        }
        let mut loops = 40;
        let mut retfd = -1;
        let mut saved_errno = 0;
        let close_own = |dfd: i32, owns: bool| {
            if owns {
                unsafe { libc::close(dfd) };
            }
        };
        'walk: loop {
            if remaining.is_empty() {
                break;
            }
            let slash = remaining.iter().position(|&b| b == b'/');
            let comp_len = slash.unwrap_or(remaining.len());
            if comp_len == 0 || comp_len >= MAXPATHLEN {
                saved_errno = if comp_len == 0 { libc::EINVAL } else { libc::ENAMETOOLONG };
                close_own(dfd, dfd_owns);
                set_errno(saved_errno);
                return retfd;
            }
            let comp: Bytes = remaining[..comp_len].to_vec();
            let is_last = slash.is_none();
            let mut lst = zstat();
            if self.sys_fstatat(dfd, &comp, &mut lst, libc::AT_SYMLINK_NOFOLLOW) < 0 {
                let e = errno();
                if is_last && e == libc::ENOENT && flags & libc::O_CREAT != 0 {
                    if abspath_step(&mut abspath, &comp) < 0 {
                        saved_errno = errno();
                    } else if !pin_transit && self.abspath_outside_confinement(&abspath, true) {
                        saved_errno = libc::ELOOP;
                    } else {
                        retfd = self.sys_openat(dfd, &comp, flags | libc::O_NOFOLLOW, mode);
                        saved_errno = errno();
                    }
                    break 'walk;
                }
                saved_errno = e;
                break 'walk;
            }
            if s_islnk(lst.st_mode as u32) {
                let namespace_pin = is_anchored
                    && ((abspath == b"/proc" && comp == b"self")
                        || (abspath == b"/dev"
                            && (comp == b"fd" || comp == b"stdin" || comp == b"stdout" || comp == b"stderr")));
                if !namespace_pin && lst.st_uid != 0 && lst.st_uid != trusted_uid {
                    self.rprintf(
                        FERROR,
                        b"refusing to follow a symlink owned by an untrusted user; use --insecure-links locally or \"insecure links = yes\" in a daemon module ONLY if every path component is trusted\n".to_vec(),
                    );
                    saved_errno = libc::ELOOP;
                    break 'walk;
                }
                loops -= 1;
                if loops < 0 {
                    saved_errno = libc::ELOOP;
                    break 'walk;
                }
                let target = match self.sys_readlinkat(dfd, &comp, MAXPATHLEN - 1) {
                    Some(t) => t,
                    None => {
                        saved_errno = errno();
                        break 'walk;
                    }
                };
                let abstail = fd_pin_tail_of(&abspath);
                let is_fd_dir = abstail.as_deref() == Some(&b""[..]) && is_anchored;
                if is_fd_dir
                    && (target.starts_with(b"pipe:[") || target.starts_with(b"socket:[") || target.starts_with(b"anon_inode:"))
                {
                    if !is_last {
                        saved_errno = libc::ENOTDIR;
                        break 'walk;
                    }
                    if self.o.confine_root.is_some() {
                        saved_errno = libc::ENOENT;
                        break 'walk;
                    }
                    retfd = self.sys_openat(dfd, &comp, (flags & !libc::O_NOFOLLOW) | libc::O_CLOEXEC, mode);
                    if retfd >= 0 {
                        let mut pst = zstat();
                        if unsafe { libc::fstat(retfd, &mut pst) } < 0
                            || s_isreg(pst.st_mode as u32)
                            || s_isdir(pst.st_mode as u32)
                        {
                            unsafe { libc::close(retfd) };
                            retfd = -1;
                            set_errno(libc::ELOOP);
                        }
                    }
                    saved_errno = if retfd < 0 { errno() } else { 0 };
                    break 'walk;
                }
                let tail: Bytes = match slash {
                    Some(s) => remaining[s..].to_vec(),
                    None => Vec::new(),
                };
                let mut rebuilt = target.clone();
                rebuilt.extend_from_slice(&tail);
                if rebuilt.len() >= MAXPATHLEN * 2 {
                    saved_errno = libc::ENAMETOOLONG;
                    break 'walk;
                }
                if target[0] == b'/' {
                    close_own(dfd, dfd_owns);
                    dfd = self.sys_openat(AT_FDCWD, b"/", dtf, 0);
                    if dfd < 0 {
                        saved_errno = errno();
                        dfd_owns = false;
                        break 'walk;
                    }
                    dfd_owns = true;
                    abspath.clear();
                    is_anchored = true;
                    pin_transit = pin_transit && fd_pin_tail_of(&rebuilt).is_some();
                    let n = rebuilt.iter().take_while(|&&b| b == b'/').count();
                    remaining = rebuilt[n..].to_vec();
                } else {
                    remaining = rebuilt;
                }
                continue;
            }
            if is_last {
                if abspath_step(&mut abspath, &comp) < 0 {
                    saved_errno = errno();
                    break 'walk;
                }
                if !pin_transit && self.abspath_outside_confinement(&abspath, true) {
                    saved_errno = libc::ELOOP;
                    break 'walk;
                }
                retfd = self.sys_openat(dfd, &comp, flags | libc::O_NOFOLLOW, mode);
                saved_errno = errno();
                if retfd >= 0 {
                    if let Some(o) = out_abs.as_deref_mut() {
                        *o = if abspath.is_empty() { b"/".to_vec() } else { abspath.clone() };
                    }
                }
                break 'walk;
            }
            if !s_isdir(lst.st_mode as u32) {
                saved_errno = libc::ENOTDIR;
                break 'walk;
            }
            if abspath_step(&mut abspath, &comp) < 0 {
                saved_errno = errno();
                break 'walk;
            }
            if !pin_transit && self.abspath_outside_confinement(&abspath, false) {
                saved_errno = libc::ELOOP;
                break 'walk;
            }
            let next = self.sys_openat(dfd, &comp, dtf | libc::O_NOFOLLOW, 0);
            if next < 0 {
                saved_errno = errno();
                break 'walk;
            }
            close_own(dfd, dfd_owns);
            dfd = next;
            dfd_owns = true;
            match slash {
                Some(s) => {
                    let n = remaining[s..].iter().take_while(|&&b| b == b'/').count();
                    remaining.drain(..s + n);
                }
                None => remaining.clear(),
            }
            if remaining.is_empty() {
                // Resolved entirely to a directory.
                if flags & libc::O_DIRECTORY != 0 {
                    if !pin_transit && self.abspath_outside_confinement(&abspath, true) {
                        saved_errno = libc::ELOOP;
                        break 'walk;
                    }
                    retfd = self.sys_openat(dfd, b".", flags | libc::O_NOFOLLOW, mode);
                    saved_errno = if retfd < 0 { errno() } else { 0 };
                    if let Some(o) = out_abs.as_deref_mut() {
                        *o = if abspath.is_empty() { b"/".to_vec() } else { abspath.clone() };
                    }
                } else {
                    saved_errno = libc::EISDIR;
                }
                break 'walk;
            }
        }
        if remaining.is_empty() && retfd < 0 && saved_errno == 0 {
            // A path of only slashes ("/"): the walk resolved to the start dir.
            if flags & libc::O_DIRECTORY != 0 {
                if !pin_transit && self.abspath_outside_confinement(&abspath, true) {
                    saved_errno = libc::ELOOP;
                } else {
                    retfd = self.sys_openat(dfd, b".", flags | libc::O_NOFOLLOW, mode);
                    saved_errno = if retfd < 0 { errno() } else { 0 };
                    if let Some(o) = out_abs.as_deref_mut() {
                        *o = if abspath.is_empty() { b"/".to_vec() } else { abspath.clone() };
                    }
                }
            } else {
                saved_errno = libc::EISDIR;
            }
        }
        close_own(dfd, dfd_owns);
        set_errno(saved_errno);
        retfd
    }

    pub fn open_no_attacker_symlinks(&mut self, path: &[u8], flags: i32, mode: u32) -> i32 {
        self.ona_open(path, flags, mode, None)
    }

    pub fn open_no_attacker_symlinks_dirfd(&mut self, path: &[u8]) -> i32 {
        self.ona_open(path, directory_traverse_flags(), 0, None)
    }

    /// owner_walk_parent(): the parent's dirfd and the leaf.
    pub fn owner_walk_parent(&mut self, path: &[u8]) -> (i32, Bytes) {
        let (dir, bname): (Bytes, Bytes) = match path.iter().rposition(|&b| b == b'/') {
            None => (b".".to_vec(), path.to_vec()),
            Some(s) => {
                let d = if s == 0 { b"/".to_vec() } else { path[..s].to_vec() };
                (d, path[s + 1..].to_vec())
            }
        };
        if dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return (-1, bname);
        }
        let mut pabs: Bytes = Vec::new();
        let dfd = self.ona_open(&dir, directory_traverse_flags(), 0, Some(&mut pabs));
        if dfd < 0 {
            return (-1, bname);
        }
        if !pabs.is_empty() && self.check_abspath_leaf(&pabs, &bname) < 0 {
            let e = errno();
            unsafe { libc::close(dfd) };
            set_errno(e);
            return (-1, bname);
        }
        (dfd, bname)
    }

    /// The parent dirfd for a do_*_at() wrapper: Ok(None) means "use the plain call".
    fn at_parent(&mut self, path: &[u8]) -> Result<Option<(i32, Bytes)>, ()> {
        if self.fs.operator_path_resolve {
            if self.symlink_optout_allowed() {
                return Ok(None);
            }
            let (dfd, b) = self.owner_walk_parent(path);
            if dfd < 0 {
                return Err(());
            }
            return Ok(Some((dfd, b)));
        }
        if !self.secure_relpath_active() || path.is_empty() || path[0] == b'/' {
            return Ok(None);
        }
        let (dir, bname) = match split_parent(path) {
            Some(x) => x,
            None => return Ok(None),
        };
        if dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return Err(());
        }
        let dfd = self.secure_relative_dirfd(None, dir);
        if dfd < 0 {
            return Err(());
        }
        Ok(Some((dfd, bname.to_vec())))
    }

    fn close_keep_errno(fd: i32) {
        let e = errno();
        unsafe { libc::close(fd) };
        set_errno(e);
    }

    pub fn do_unlink_at(&mut self, path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        match self.at_parent(path) {
            Err(()) => -1,
            Ok(None) => self.sys_unlinkat(AT_FDCWD, path, 0),
            Ok(Some((dfd, b))) => {
                let r = self.sys_unlinkat(dfd, &b, 0);
                Self::close_keep_errno(dfd);
                r
            }
        }
    }

    pub fn do_symlink(&mut self, lnk: &[u8], path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.o.am_root < 0 {
            let fd = self.sys_openat(AT_FDCWD, path, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, S_IWUSR | S_IRUSR);
            if fd < 0 {
                return -1;
            }
            let mut ok = unsafe { libc::write(fd, lnk.as_ptr() as *const libc::c_void, lnk.len()) } == lnk.len() as isize;
            if unsafe { libc::close(fd) } < 0 {
                ok = false;
            }
            return if ok { 0 } else { -1 };
        }
        self.sys_symlinkat(lnk, AT_FDCWD, path)
    }

    fn fake_super_file(&self, dfd: i32, bname: &[u8], content: Option<&[u8]>) -> i32 {
        let fd = self.sys_openat(
            dfd,
            bname,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
            S_IWUSR | S_IRUSR,
        );
        if fd < 0 {
            return -1;
        }
        let mut ret = 0;
        if let Some(l) = content {
            if unsafe { libc::write(fd, l.as_ptr() as *const libc::c_void, l.len()) } != l.len() as isize {
                ret = -1;
            }
        }
        if unsafe { libc::close(fd) } < 0 {
            ret = -1;
        }
        ret
    }

    pub fn do_symlink_at(&mut self, lnk: &[u8], path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let (dfd, bname, owns);
        if self.fs.operator_path_resolve {
            if self.symlink_optout_allowed() {
                return self.do_symlink(lnk, path);
            }
            let (d, b) = self.owner_walk_parent(path);
            if d < 0 {
                return -1;
            }
            dfd = d;
            bname = b;
            owns = true;
        } else {
            if !self.secure_relpath_active() || path.is_empty() || path[0] == b'/' {
                return self.do_symlink(lnk, path);
            }
            match split_parent(path) {
                Some((dir, b)) => {
                    if dir.len() >= MAXPATHLEN {
                        set_errno(libc::ENAMETOOLONG);
                        return -1;
                    }
                    let d = self.secure_relative_dirfd(None, dir);
                    if d < 0 {
                        return -1;
                    }
                    dfd = d;
                    bname = b.to_vec();
                    owns = true;
                }
                None => {
                    dfd = AT_FDCWD;
                    bname = path.to_vec();
                    owns = false;
                }
            }
        }
        let ret = if self.o.am_root < 0 {
            self.fake_super_file(dfd, &bname, Some(lnk))
        } else {
            self.sys_symlinkat(lnk, dfd, &bname)
        };
        if owns {
            Self::close_keep_errno(dfd);
        }
        ret
    }

    pub fn do_readlink(&mut self, path: &[u8], bufsiz: usize) -> Option<Bytes> {
        if self.o.am_root < 0 {
            let fd = self.do_open_nofollow(path, libc::O_RDONLY);
            if fd >= 0 {
                let mut buf = vec![0u8; bufsiz];
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, bufsiz) };
                unsafe { libc::close(fd) };
                if n < 0 {
                    return None;
                }
                buf.truncate(n as usize);
                return Some(buf);
            }
            if !nofollow_hit_symlink(errno()) {
                return None;
            }
            if self.o.am_sender == 0 {
                return Some(Vec::new());
            }
        }
        self.sys_readlinkat(AT_FDCWD, path, bufsiz)
    }

    pub fn do_readlink_atfd(&mut self, dfd: i32, name: &[u8], bufsiz: usize) -> Option<Bytes> {
        if self.o.am_root < 0 {
            let fd = self.sys_openat(dfd, name, libc::O_RDONLY | libc::O_NOFOLLOW, 0);
            if fd >= 0 {
                let mut buf = vec![0u8; bufsiz];
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, bufsiz) };
                unsafe { libc::close(fd) };
                if n < 0 {
                    return None;
                }
                buf.truncate(n as usize);
                return Some(buf);
            }
            if !nofollow_hit_symlink(errno()) {
                return None;
            }
            if self.o.am_sender == 0 {
                return Some(Vec::new());
            }
        }
        self.sys_readlinkat(dfd, name, bufsiz)
    }

    pub fn do_link(&mut self, old: &[u8], new: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_linkat(AT_FDCWD, old, AT_FDCWD, new, 0)
    }

    /// The two-path wrappers (link, rename) resolve each side on its own.
    fn at_side(&mut self, path: &[u8], reuse: Option<(&[u8], i32)>) -> Result<(i32, Bytes, bool, Bytes), ()> {
        if path[0] == b'/' {
            if !self.symlink_optout_allowed() {
                self.fs.operator_path_resolve = true;
                let (d, b) = self.owner_walk_parent(path);
                self.fs.operator_path_resolve = false;
                if d < 0 {
                    return Err(());
                }
                return Ok((d, b, true, Vec::new()));
            }
            return Ok((AT_FDCWD, path.to_vec(), false, Vec::new()));
        }
        match split_parent(path) {
            Some((dir, b)) => {
                if dir.len() >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return Err(());
                }
                if let Some((odir, ofd)) = reuse {
                    if odir == dir {
                        return Ok((ofd, b.to_vec(), false, dir.to_vec()));
                    }
                }
                let d = self.secure_relative_dirfd(None, dir);
                if d < 0 {
                    return Err(());
                }
                Ok((d, b.to_vec(), true, dir.to_vec()))
            }
            None => Ok((AT_FDCWD, path.to_vec(), false, Vec::new())),
        }
    }

    fn two_path_at(&mut self, old: &[u8], new: &[u8], link: bool) -> i32 {
        let plain = |s: &mut Rs| {
            if link {
                s.sys_linkat(AT_FDCWD, old, AT_FDCWD, new, 0)
            } else {
                s.sys_renameat(AT_FDCWD, old, AT_FDCWD, new)
            }
        };
        if !self.secure_relpath_active() || old.is_empty() || new.is_empty() {
            return plain(self);
        }
        if self.fs.operator_path_resolve {
            if self.symlink_optout_allowed() {
                return plain(self);
            }
            let (od, ob) = self.owner_walk_parent(old);
            if od < 0 {
                return -1;
            }
            let (nd, nb) = self.owner_walk_parent(new);
            if nd < 0 {
                Self::close_keep_errno(od);
                return -1;
            }
            let r = if link { self.sys_linkat(od, &ob, nd, &nb, 0) } else { self.sys_renameat(od, &ob, nd, &nb) };
            let e = errno();
            unsafe {
                libc::close(nd);
                libc::close(od);
            }
            set_errno(e);
            return r;
        }
        let (od, ob, oown, odir) = match self.at_side(old, None) {
            Ok(x) => x,
            Err(()) => return -1,
        };
        let reuse = if oown && !odir.is_empty() { Some((&odir[..], od)) } else { None };
        let (nd, nb, nown, _) = match self.at_side(new, reuse) {
            Ok(x) => x,
            Err(()) => {
                if oown {
                    Self::close_keep_errno(od);
                }
                return -1;
            }
        };
        let r = if link { self.sys_linkat(od, &ob, nd, &nb, 0) } else { self.sys_renameat(od, &ob, nd, &nb) };
        let e = errno();
        if nown {
            unsafe { libc::close(nd) };
        }
        if oown {
            unsafe { libc::close(od) };
        }
        set_errno(e);
        r
    }

    pub fn do_link_at(&mut self, old: &[u8], new: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.two_path_at(old, new, true)
    }

    pub fn do_lchown(&mut self, path: &[u8], uid: u32, gid: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_fchownat(AT_FDCWD, path, uid, gid, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_lchown_at(&mut self, fname: &[u8], uid: u32, gid: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.fs.operator_path_resolve && !fname.is_empty() {
            if self.symlink_optout_allowed() {
                return self.do_lchown(fname, uid, gid);
            }
            let (dfd, b) = self.owner_walk_parent(fname);
            if dfd < 0 {
                return -1;
            }
            let r = self.sys_fchownat(dfd, &b, uid, gid, libc::AT_SYMLINK_NOFOLLOW);
            Self::close_keep_errno(dfd);
            return r;
        }
        let saved = self.fs.operator_path_resolve;
        self.fs.operator_path_resolve = false;
        let p = self.at_parent(fname);
        self.fs.operator_path_resolve = saved;
        match p {
            Err(()) => -1,
            Ok(None) => self.do_lchown(fname, uid, gid),
            Ok(Some((dfd, b))) => {
                let r = self.sys_fchownat(dfd, &b, uid, gid, libc::AT_SYMLINK_NOFOLLOW);
                Self::close_keep_errno(dfd);
                r
            }
        }
    }

    pub fn do_mknod(&mut self, path: &[u8], mode: u32, dev: u64) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.o.am_root < 0 {
            let fd = self.sys_openat(AT_FDCWD, path, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, S_IWUSR | S_IRUSR);
            if fd < 0 || unsafe { libc::close(fd) } < 0 {
                return -1;
            }
            return 0;
        }
        if self.sys_mknodat(AT_FDCWD, path, mode, dev) == 0 {
            return 0;
        }
        if s_isfifo(mode) {
            return self.sys_mkfifoat(AT_FDCWD, path, mode);
        }
        if s_issock(mode) {
            return self.bind_socket_node(path, mode);
        }
        -1
    }

    fn bind_socket_node(&mut self, path: &[u8], mode: u32) -> i32 {
        // socket + bind() at a path relative to our cwd: bind() has no *at() form, so
        // go through /proc/self/fd when our cwd is not the process cwd.
        let full: Bytes = if path[0] == b'/' || self.fs.cwd_fd < 0 {
            path.to_vec()
        } else {
            let mut p = format!("/proc/self/fd/{}/", self.fs.cwd_fd).into_bytes();
            p.extend_from_slice(path);
            p
        };
        let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if full.len() >= sa.sun_path.len() {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        for (i, &b) in full.iter().enumerate() {
            sa.sun_path[i] = b as libc::c_char;
        }
        sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let sock = unsafe { libc::socket(libc::PF_UNIX, libc::SOCK_STREAM, 0) };
        if sock < 0 {
            return -1;
        }
        let cp = c(&full);
        if unsafe { libc::unlink(cp.as_ptr()) } < 0 && errno() != libc::ENOENT {
            return -1;
        }
        if unsafe {
            libc::bind(sock, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_un>() as u32)
        } < 0
        {
            return -1;
        }
        unsafe { libc::close(sock) };
        self.do_chmod(path, mode)
    }

    pub fn do_mknod_at(&mut self, path: &[u8], mode: u32, dev: u64) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.fs.operator_path_resolve {
            if self.symlink_optout_allowed() {
                return self.do_mknod(path, mode, dev);
            }
            let (dfd, b) = self.owner_walk_parent(path);
            if dfd < 0 {
                return -1;
            }
            let mut ret = if self.o.am_root < 0 {
                self.fake_super_file(dfd, &b, None)
            } else {
                self.sys_mknodat(dfd, &b, mode, dev)
            };
            if ret < 0 && self.o.am_root >= 0 {
                if s_isfifo(mode) {
                    ret = self.sys_mkfifoat(dfd, &b, mode);
                } else if s_issock(mode) {
                    set_errno(libc::EOPNOTSUPP);
                }
            }
            Self::close_keep_errno(dfd);
            return ret;
        }
        if !self.secure_relpath_active() || path.is_empty() || path[0] == b'/' {
            return self.do_mknod(path, mode, dev);
        }
        let (dfd, b, owns) = match split_parent(path) {
            Some((dir, b)) => {
                if dir.len() >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return -1;
                }
                let d = self.secure_relative_dirfd(None, dir);
                if d < 0 {
                    return -1;
                }
                (d, b.to_vec(), true)
            }
            None => (AT_FDCWD, path.to_vec(), false),
        };
        if self.o.am_root < 0 {
            let r = self.fake_super_file(dfd, &b, None);
            if owns {
                Self::close_keep_errno(dfd);
            }
            return r;
        }
        let mut ret = self.sys_mknodat(dfd, &b, mode, dev);
        if ret < 0 {
            if s_isfifo(mode) {
                ret = self.sys_mkfifoat(dfd, &b, mode);
            } else if s_issock(mode) {
                if dfd == AT_FDCWD {
                    ret = self.do_mknod(path, mode, dev);
                } else {
                    set_errno(libc::EOPNOTSUPP);
                }
            }
        }
        if owns {
            Self::close_keep_errno(dfd);
        }
        ret
    }

    pub fn do_rmdir(&mut self, path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_unlinkat(AT_FDCWD, path, libc::AT_REMOVEDIR)
    }

    pub fn do_rmdir_at(&mut self, path: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        match self.at_parent(path) {
            Err(()) => -1,
            Ok(None) => self.sys_unlinkat(AT_FDCWD, path, libc::AT_REMOVEDIR),
            Ok(Some((dfd, b))) => {
                let r = self.sys_unlinkat(dfd, &b, libc::AT_REMOVEDIR);
                Self::close_keep_errno(dfd);
                r
            }
        }
    }

    pub fn do_open(&mut self, path: &[u8], mut flags: i32, mode: u32) -> i32 {
        if flags != libc::O_RDONLY {
            if self.o.dry_run != 0 {
                set_errno(0);
                return -1;
            }
            if self.ro_or_lo() {
                return -1;
            }
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        self.sys_openat(AT_FDCWD, path, flags, mode)
    }

    pub fn do_open_at(&mut self, path: &[u8], mut flags: i32, mode: u32) -> i32 {
        if flags != libc::O_RDONLY {
            if self.o.dry_run != 0 {
                set_errno(0);
                return -1;
            }
            if self.ro_or_lo() {
                return -1;
            }
        }
        if self.fs.operator_path_resolve {
            if self.symlink_optout_allowed() {
                return self.do_open(path, flags, mode);
            }
            let (dfd, b) = self.owner_walk_parent(path);
            if dfd < 0 {
                return -1;
            }
            let r = self.sys_openat(dfd, &b, flags | libc::O_NOFOLLOW, mode);
            Self::close_keep_errno(dfd);
            return r;
        }
        if !self.secure_relpath_active() || path.is_empty() || path[0] == b'/' {
            return self.do_open(path, flags, mode);
        }
        let (dir, b) = match split_parent(path) {
            Some(x) => x,
            None => return self.do_open(path, flags, mode),
        };
        if dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let dfd = self.secure_relative_dirfd(None, dir);
        if dfd < 0 {
            return -1;
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        let r = self.sys_openat(dfd, b, flags | libc::O_NOFOLLOW, mode);
        Self::close_keep_errno(dfd);
        r
    }

    pub fn do_chmod(&mut self, path: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let code = if s_islnk(mode) {
            self.sys_fchmodat(AT_FDCWD, path, mode & CHMOD_BITS, libc::AT_SYMLINK_NOFOLLOW)
        } else {
            self.sys_fchmodat(AT_FDCWD, path, mode & CHMOD_BITS, 0)
        };
        let _ = self.fs.chmod_step;
        if code != 0 && (self.o.preserve_perms != 0 || self.o.preserve_executability != 0) {
            return code;
        }
        0
    }

    fn do_fchmodat_nofollow(&mut self, dfd: i32, name: &[u8], mode: u32) -> i32 {
        let mode = mode & CHMOD_BITS;
        let mut st = zstat();
        if self.do_lstat_atfd(dfd, name, &mut st) < 0 {
            return -1;
        }
        let m = st.st_mode as u32;
        if s_islnk(m) {
            set_errno(libc::ELOOP);
            return -1;
        }
        if s_isreg(m) || s_isdir(m) || s_isfifo(m) {
            let oflags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
            let fd = self.sys_openat(dfd, name, oflags, 0);
            if fd >= 0 {
                let r = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
                Self::close_keep_errno(fd);
                return r;
            }
            if errno() == libc::ELOOP || errno() == libc::EMLINK {
                return -1;
            }
        }
        let r = self.sys_fchmodat(dfd, name, mode, libc::AT_SYMLINK_NOFOLLOW);
        if r == 0 {
            return 0;
        }
        let e = errno();
        if e != libc::ENOTSUP && e != libc::EOPNOTSUPP && e != libc::ENOSYS {
            return r;
        }
        self.rprintf(FWARNING, crate::bfmt!("do_chmod: no symlink-safe chmod for \"{}\"; mode not set\n", Bs(name)));
        1
    }

    pub fn do_chmod_at(&mut self, fname: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.fs.operator_path_resolve && !fname.is_empty() && !s_islnk(mode) {
            if self.symlink_optout_allowed() {
                return self.do_chmod(fname, mode);
            }
            let (dfd, b) = self.owner_walk_parent(fname);
            if dfd < 0 {
                return -1;
            }
            let r = self.do_fchmodat_nofollow(dfd, &b, mode);
            Self::close_keep_errno(dfd);
            return r;
        }
        if !self.secure_relpath_active() || fname.is_empty() || fname[0] == b'/' || s_islnk(mode) {
            return self.do_chmod(fname, mode);
        }
        let (dir, b) = match split_parent(fname) {
            Some(x) => x,
            None => return self.do_chmod(fname, mode),
        };
        if dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let dfd = self.secure_relative_dirfd(None, dir);
        if dfd < 0 {
            return -1;
        }
        let b = b.to_vec();
        let r = self.do_fchmodat_nofollow(dfd, &b, mode);
        Self::close_keep_errno(dfd);
        r
    }

    pub fn do_rename(&mut self, old: &[u8], new: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_renameat(AT_FDCWD, old, AT_FDCWD, new)
    }

    pub fn do_rename_at(&mut self, old: &[u8], new: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.two_path_at(old, new, false)
    }

    pub fn do_ftruncate(&mut self, fd: i32, size: i64) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        loop {
            let r = unsafe { libc::ftruncate(fd, size as libc::off_t) };
            if r < 0 && errno() == libc::EINTR {
                continue;
            }
            return r;
        }
    }

    pub fn do_mkdir(&mut self, path: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let p = trim_trailing_slashes(path);
        self.sys_mkdirat(AT_FDCWD, &p, mode)
    }

    pub fn do_mkdir_at(&mut self, path: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let p = trim_trailing_slashes(path);
        match self.at_parent(&p) {
            Err(()) => -1,
            Ok(None) => self.sys_mkdirat(AT_FDCWD, &p, mode),
            Ok(Some((dfd, b))) => {
                let r = self.sys_mkdirat(dfd, &b, mode);
                Self::close_keep_errno(dfd);
                r
            }
        }
    }

    /// do_mkstemp(): the template's XXXXXX is replaced in place.
    pub fn do_mkstemp(&mut self, template: &mut Bytes, perms: u32) -> i32 {
        if self.o.dry_run != 0 {
            set_errno(0);
            return -1;
        }
        if self.read_only {
            set_errno(libc::EROFS);
            return -1;
        }
        let (dir, base) = match split_parent(template) {
            Some((d, b)) => (if d.is_empty() { b"/".to_vec() } else { d.to_vec() }, b.to_vec()),
            None => (Vec::new(), template.clone()),
        };
        let dfd = if dir.is_empty() {
            AT_FDCWD
        } else {
            let d = self.sys_openat(AT_FDCWD, &dir, directory_traverse_flags(), 0);
            if d < 0 {
                return -1;
            }
            d
        };
        let mut b = base.clone();
        let fd = self.mkstemp_loop(dfd, &mut b, perms | S_IWUSR, false);
        if dfd != AT_FDCWD {
            Self::close_keep_errno(dfd);
        }
        if fd >= 0 {
            let l = template.len();
            template[l - 6..].copy_from_slice(&b[b.len() - 6..]);
        }
        fd
    }

    fn mkstemp_loop(&mut self, dfd: i32, filename: &mut Bytes, perms: u32, nofollow: bool) -> i32 {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let l = filename.len();
        if l < 6 || &filename[l - 6..] != b"XXXXXX" {
            set_errno(libc::EINVAL);
            return -1;
        }
        let mut fd = -1;
        for _ in 0..100 {
            let mut r = [0u8; 6];
            rand_bytes(&mut r);
            for i in 0..6 {
                filename[l - 6 + i] = LETTERS[r[i] as usize % LETTERS.len()];
            }
            let fl = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | if nofollow { libc::O_NOFOLLOW } else { 0 };
            fd = self.sys_openat(dfd, filename, fl, perms);
            if fd >= 0 {
                break;
            }
            if errno() != libc::EEXIST {
                return -1;
            }
        }
        if fd >= 0 && unsafe { libc::fchmod(fd, perms as libc::mode_t) } != 0 && self.o.preserve_perms != 0 {
            let e = errno();
            unsafe { libc::close(fd) };
            self.sys_unlinkat(dfd, filename, 0);
            set_errno(e);
            return -1;
        }
        fd
    }

    pub fn do_stat(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.sys_fstatat(AT_FDCWD, path, st, 0)
    }

    pub fn do_lstat(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.sys_fstatat(AT_FDCWD, path, st, libc::AT_SYMLINK_NOFOLLOW)
    }

    fn do_xstat_at(&mut self, path: &[u8], st: &mut Stat, at_flags: i32) -> i32 {
        match self.at_parent(path) {
            Err(()) => -1,
            Ok(None) => self.sys_fstatat(AT_FDCWD, path, st, at_flags),
            Ok(Some((dfd, b))) => {
                let r = self.sys_fstatat(dfd, &b, st, at_flags);
                Self::close_keep_errno(dfd);
                r
            }
        }
    }

    pub fn do_stat_at(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.do_xstat_at(path, st, 0)
    }

    pub fn do_lstat_at(&mut self, path: &[u8], st: &mut Stat) -> i32 {
        self.do_xstat_at(path, st, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_fstat(&self, fd: i32, st: &mut Stat) -> i32 {
        unsafe { libc::fstat(fd, st) }
    }

    pub fn do_lseek(&self, fd: i32, off: i64, whence: i32) -> i64 {
        unsafe { libc::lseek(fd, off as libc::off_t, whence) as i64 }
    }

    fn times_of(st: &Stat) -> [libc::timespec; 2] {
        let mut t: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
        t[0].tv_sec = st.st_atime;
        t[0].tv_nsec = st.st_atime_nsec;
        t[1].tv_sec = st.st_mtime;
        t[1].tv_nsec = st.st_mtime_nsec;
        t
    }

    pub fn do_utimensat(&mut self, path: &[u8], st: &Stat) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let t = Self::times_of(st);
        self.sys_utimensat(AT_FDCWD, path, &t, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_utimensat_at(&mut self, path: &[u8], st: &Stat) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if !self.secure_relpath_active() || path.is_empty() || path[0] == b'/' {
            return self.do_utimensat(path, st);
        }
        let (dir, b) = match split_parent(path) {
            Some(x) => x,
            None => return self.do_utimensat(path, st),
        };
        if dir.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let t = Self::times_of(st);
        let dfd = self.secure_relative_dirfd(None, dir);
        if dfd < 0 {
            return -1;
        }
        let r = self.sys_utimensat(dfd, b, &t, libc::AT_SYMLINK_NOFOLLOW);
        Self::close_keep_errno(dfd);
        r
    }

    pub fn do_utimes(&mut self, path: &[u8], st: &Stat) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let mut t = Self::times_of(st);
        t[0].tv_nsec = t[0].tv_nsec / 1000 * 1000;
        t[1].tv_nsec = t[1].tv_nsec / 1000 * 1000;
        self.sys_utimensat(AT_FDCWD, path, &t, 0)
    }

    pub fn do_fallocate(&mut self, fd: i32, offset: i64, mut length: i64) -> i64 {
        let opts = if (self.o.inplace != 0 || self.o.preallocate_files != 0) && self.o.sparse_files <= 0 {
            libc::FALLOC_FL_KEEP_SIZE
        } else {
            0
        };
        if self.o.dry_run != 0 {
            set_errno(0);
            return -1;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if length & 1 != 0 {
            length += 1;
        } else {
            length -= 1;
        }
        let ret = unsafe { libc::fallocate(fd, opts, offset as libc::off_t, length as libc::off_t) };
        if ret < 0 {
            return ret as i64;
        }
        if opts == 0 {
            let mut st = zstat();
            if self.do_fstat(fd, &mut st) < 0 {
                return length;
            }
            return st.st_blocks as i64 * 512;
        }
        length
    }

    pub fn do_punch_hole(&mut self, fd: i32, pos: i64, mut len: i64) -> i32 {
        unsafe {
            if libc::fallocate(fd, libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, pos as libc::off_t, len as libc::off_t) == 0 {
                if self.do_lseek(fd, len, libc::SEEK_CUR) != pos + len {
                    return -1;
                }
                return 0;
            }
            if libc::fallocate(fd, libc::FALLOC_FL_ZERO_RANGE, pos as libc::off_t, len as libc::off_t) == 0 {
                if self.do_lseek(fd, len, libc::SEEK_CUR) != pos + len {
                    return -1;
                }
                return 0;
            }
        }
        let zeros = [0u8; 4096];
        while len > 0 {
            let chunk = len.min(zeros.len() as i64) as usize;
            let w = unsafe { libc::write(fd, zeros.as_ptr() as *const libc::c_void, chunk) };
            if w <= 0 {
                if w < 0 && errno() == libc::EINTR {
                    continue;
                }
                return -1;
            }
            len -= w as i64;
        }
        0
    }

    pub fn do_open_nofollow(&mut self, path: &[u8], mut flags: i32) -> i32 {
        if flags != libc::O_RDONLY {
            if self.o.dry_run != 0 {
                set_errno(0);
                return -1;
            }
            if self.ro_or_lo() {
                return -1;
            }
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        self.sys_openat(AT_FDCWD, path, flags | libc::O_NOFOLLOW, 0)
    }

    // ---- the dirfd-stack resolver ----
    fn ds_new(&self, anchor: i32) -> DirStack {
        DirStack { fds: vec![anchor], abspath: Vec::new() }
    }

    fn ds_free(&self, ds: &mut DirStack) {
        while ds.fds.len() > 1 {
            unsafe { libc::close(ds.fds.pop().unwrap()) };
        }
    }

    fn ds_cur(ds: &DirStack) -> i32 {
        *ds.fds.last().unwrap()
    }

    fn ds_take(&self, ds: &mut DirStack) -> i32 {
        if ds.fds.len() > 1 {
            return ds.fds.pop().unwrap();
        }
        self.sys_openat(ds.fds[0], b".", directory_traverse_flags(), 0)
    }

    fn ds_path_push(ds: &mut DirStack, comp: &[u8]) -> i32 {
        if ds.abspath.is_empty() {
            return 0;
        }
        if ds.abspath.len() + 1 + comp.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        if ds.abspath.last() != Some(&b'/') {
            ds.abspath.push(b'/');
        }
        ds.abspath.extend_from_slice(comp);
        0
    }

    fn ds_path_pop(ds: &mut DirStack) {
        if ds.abspath.is_empty() {
            return;
        }
        if let Some(s) = ds.abspath.iter().rposition(|&b| b == b'/') {
            if s != 0 {
                ds.abspath.truncate(s);
            }
        }
    }

    fn ds_descend(&mut self, ds: &mut DirStack, part: &[u8], hops: &mut i32) -> i32 {
        if part == b"." {
            return 0;
        }
        if part == b".." {
            if ds.fds.len() == 1 {
                set_errno(libc::ELOOP);
                return -1;
            }
            unsafe { libc::close(ds.fds.pop().unwrap()) };
            Self::ds_path_pop(ds);
            return 0;
        }
        let fd = self.sys_openat(Self::ds_cur(ds), part, directory_traverse_flags() | libc::O_NOFOLLOW, 0);
        if fd != -1 {
            if ds.fds.len() >= DS_MAXDEPTH {
                unsafe { libc::close(fd) };
                set_errno(libc::ENOMEM);
                return -1;
            }
            ds.fds.push(fd);
            if Self::ds_path_push(ds, part) < 0 {
                return -1;
            }
            if self.abspath_outside_confinement(&ds.abspath, false) {
                set_errno(libc::ELOOP);
                return -1;
            }
            return 0;
        }
        let e = errno();
        if e != libc::ENOTDIR && !nofollow_hit_symlink(e) {
            if (e == libc::EMFILE || e == libc::ENFILE) && !self.fs.emfile_warned {
                self.fs.emfile_warned = true;
                self.rprintf(
                    FWARNING,
                    b"out of file descriptors resolving a deep path; raise the open-file limit (e.g. `ulimit -n`)\n".to_vec(),
                );
                set_errno(e);
            }
            return -1;
        }
        let open_errno = e;
        let buf = match self.sys_readlinkat(Self::ds_cur(ds), part, MAXPATHLEN - 1) {
            Some(b) => b,
            None => {
                if errno() == libc::EINVAL {
                    set_errno(open_errno);
                }
                return -1;
            }
        };
        if buf.is_empty() || buf.len() >= MAXPATHLEN - 1 {
            set_errno(libc::ELOOP);
            return -1;
        }
        if buf[0] == b'/' {
            set_errno(libc::ELOOP);
            return -1;
        }
        *hops -= 1;
        if *hops < 0 {
            set_errno(libc::ELOOP);
            return -1;
        }
        self.ds_walk_path(ds, &buf, hops)
    }

    fn ds_walk_path(&mut self, ds: &mut DirStack, path: &[u8], hops: &mut i32) -> i32 {
        for comp in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            if self.ds_descend(ds, comp, hops) < 0 {
                return -1;
            }
        }
        0
    }

    fn secure_walk_at(&mut self, anchor_fd: i32, anchor_abspath: Option<&[u8]>, relpath: &[u8], flags: i32, mode: u32, hops: &mut i32) -> i32 {
        let mut ds = self.ds_new(anchor_fd);
        if let Some(a) = anchor_abspath {
            if a.first() == Some(&b'/') {
                ds.abspath = a.to_vec();
            }
        }
        let mut pc = relpath.to_vec();
        while pc.len() > 1 && *pc.last().unwrap() == b'/' {
            pc.pop();
        }
        let parts: Vec<Bytes> = pc.split(|&b| b == b'/').filter(|c| !c.is_empty()).map(|c| c.to_vec()).collect();
        let mut retfd = -1;
        let n = parts.len();
        let ret = 'w: {
            for (i, part) in parts.iter().enumerate() {
                let is_last = i + 1 == n;
                if part == b"." || part == b".." {
                    if self.ds_descend(&mut ds, part, hops) < 0 {
                        break 'w retfd;
                    }
                    if is_last {
                        if flags & libc::O_DIRECTORY != 0 && self.abspath_outside_confinement(&ds.abspath, true) {
                            set_errno(libc::ELOOP);
                        } else if flags & libc::O_DIRECTORY != 0 {
                            retfd = self.sys_openat(Self::ds_cur(&ds), b".", flags | libc::O_NOFOLLOW, mode);
                        } else {
                            set_errno(libc::EISDIR);
                        }
                        break 'w retfd;
                    }
                    continue;
                }
                if is_last && flags & libc::O_DIRECTORY == 0 {
                    if self.check_abspath_leaf(&ds.abspath.clone(), part) < 0 {
                        break 'w retfd;
                    }
                    let nfd = self.sys_openat(Self::ds_cur(&ds), part, directory_traverse_flags() | libc::O_NOFOLLOW, 0);
                    if nfd == -1 && (errno() == libc::ENOTDIR || errno() == libc::ENOENT) {
                        retfd = self.sys_openat(Self::ds_cur(&ds), part, flags | libc::O_NOFOLLOW, mode);
                        break 'w retfd;
                    }
                    if nfd == -1 {
                        break 'w retfd;
                    }
                    unsafe { libc::close(nfd) };
                    set_errno(libc::EISDIR);
                    break 'w retfd;
                }
                if is_last && flags & libc::O_NOFOLLOW != 0 {
                    if self.check_abspath_leaf(&ds.abspath.clone(), part) < 0 {
                        break 'w retfd;
                    }
                    retfd = self.sys_openat(Self::ds_cur(&ds), part, flags | libc::O_NOFOLLOW, mode);
                    break 'w retfd;
                }
                if self.ds_descend(&mut ds, part, hops) < 0 {
                    if !is_last && errno() == libc::ENOTDIR {
                        set_errno(libc::ELOOP);
                    }
                    break 'w retfd;
                }
                if is_last {
                    if self.abspath_outside_confinement(&ds.abspath, true) {
                        set_errno(libc::ELOOP);
                        break 'w retfd;
                    }
                    retfd = self.sys_openat(Self::ds_cur(&ds), b".", flags | libc::O_NOFOLLOW, mode);
                    break 'w retfd;
                }
            }
            if n == 0 {
                if flags & libc::O_DIRECTORY != 0 && self.abspath_outside_confinement(&ds.abspath, true) {
                    set_errno(libc::ELOOP);
                } else if flags & libc::O_DIRECTORY != 0 && anchor_fd != AT_FDCWD {
                    retfd = self.sys_openat(anchor_fd, b".", flags | libc::O_NOFOLLOW, mode);
                } else {
                    set_errno(libc::EISDIR);
                }
            }
            retfd
        };
        let e = errno();
        self.ds_free(&mut ds);
        set_errno(e);
        ret
    }

    pub fn secure_relative_open(&mut self, basedir: Option<&[u8]>, relpath: &[u8], mut flags: i32, mode: u32) -> i32 {
        if relpath.first() == Some(&b'/') {
            set_errno(libc::EINVAL);
            return -1;
        }
        let mut basedir: Option<Bytes> = basedir.map(|b| b.to_vec());
        let mut relpath: Bytes = relpath.to_vec();
        let mut reanchored = false;
        let module_dir = self.module_dir.clone();
        if self.o.am_daemon != 0
            && (self.o.am_chrooted == 0 || self.module_dirlen != 0)
            && module_dir.as_ref().map_or(false, |m| m.first() == Some(&b'/'))
            && basedir.as_ref().map_or(true, |b| b.first() != Some(&b'/'))
            && (path_has_dotdot_component(&relpath)
                || basedir.as_ref().map_or(false, |b| path_has_dotdot_component(b)))
        {
            let md = module_dir.unwrap();
            let mdl = self.module_dirlen;
            let cd = self.fs.curr_dir.clone();
            if cd.len() >= mdl && cd[..mdl] == md[..mdl.min(md.len())] && (cd.len() == mdl || cd[mdl] == b'/') {
                let mut p = &cd[mdl..];
                while p.first() == Some(&b'/') {
                    p = &p[1..];
                }
                let mut m: Bytes = p.to_vec();
                if !p.is_empty() {
                    m.push(b'/');
                }
                if let Some(b) = &basedir {
                    m.extend_from_slice(b);
                    m.push(b'/');
                }
                m.extend_from_slice(&relpath);
                if m.len() >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return -1;
                }
                basedir = Some(md);
                relpath = m;
                reanchored = true;
            }
        }
        if !reanchored {
            if path_has_dotdot_component(&relpath) {
                set_errno(libc::EINVAL);
                return -1;
            }
            if let Some(b) = &basedir {
                if b.first() != Some(&b'/') && path_has_dotdot_component(b) {
                    set_errno(libc::EINVAL);
                    return -1;
                }
            }
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        let mut dirfd = AT_FDCWD;
        let mut hops = SECURE_OPEN_MAXSYMLINKS;
        if let Some(b) = &basedir {
            if b.first() == Some(&b'/') {
                dirfd = self.open_anchor_dirfd(b);
                if dirfd == -1 {
                    return -1;
                }
            } else {
                let mut bds = self.ds_new(AT_FDCWD);
                if self.ds_walk_path(&mut bds, b, &mut hops) < 0 {
                    let e = errno();
                    self.ds_free(&mut bds);
                    set_errno(e);
                    return -1;
                }
                dirfd = self.ds_take(&mut bds);
                self.ds_free(&mut bds);
                if dirfd == -1 {
                    return -1;
                }
            }
        }
        let anchor_abspath: Option<Bytes> = match &basedir {
            None => Some(self.fs.curr_dir.clone()),
            Some(b) if b.first() == Some(&b'/') => Some(b.clone()),
            _ => None,
        };
        let r = self.secure_walk_at(dirfd, anchor_abspath.as_deref(), &relpath, flags, mode, &mut hops);
        if dirfd != AT_FDCWD {
            Self::close_keep_errno(dirfd);
        }
        r
    }

    pub fn secure_relative_dirfd(&mut self, basedir: Option<&[u8]>, relpath: &[u8]) -> i32 {
        self.secure_relative_open(basedir, relpath, directory_traverse_flags(), 0)
    }

    fn secure_relative_open_at_internal(&mut self, anchor_fd: i32, relpath: &[u8], mut flags: i32, mode: u32, allow_dotdot: bool) -> i32 {
        let mut hops = SECURE_OPEN_MAXSYMLINKS;
        if relpath.first() == Some(&b'/') {
            set_errno(libc::EINVAL);
            return -1;
        }
        if !allow_dotdot && path_has_dotdot_component(relpath) {
            set_errno(libc::EINVAL);
            return -1;
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        self.secure_walk_at(anchor_fd, None, relpath, flags, mode, &mut hops)
    }

    pub fn secure_relative_open_at(&mut self, anchor_fd: i32, relpath: &[u8], flags: i32, mode: u32) -> i32 {
        self.secure_relative_open_at_internal(anchor_fd, relpath, flags, mode, false)
    }

    pub fn secure_relative_open_at_beneath(&mut self, anchor_fd: i32, relpath: &[u8], flags: i32, mode: u32) -> i32 {
        self.secure_relative_open_at_internal(anchor_fd, relpath, flags, mode, true)
    }

    pub fn secure_relative_dirfd_at_beneath(&mut self, anchor_fd: i32, relpath: &[u8]) -> i32 {
        self.secure_relative_open_at_internal(anchor_fd, relpath, directory_traverse_flags(), 0, true)
    }

    pub fn do_mkstemp_atfd(&mut self, dfd: i32, filename: &mut Bytes, perms: u32) -> i32 {
        self.mkstemp_loop(dfd, filename, perms | S_IWUSR, true)
    }

    pub fn secure_mkstemp(&mut self, template: &mut Bytes, perms: u32, operator_path: bool) -> i32 {
        if template.starts_with(b"../") || template.windows(4).any(|w| w == b"/../") {
            set_errno(libc::EINVAL);
            return -1;
        }
        if operator_path && self.symlink_optout_allowed() {
            return self.do_mkstemp(template, perms);
        }
        let mut dirfd = AT_FDCWD;
        let slash = template.iter().rposition(|&b| b == b'/');
        if let Some(s) = slash {
            let dir: Bytes = if s == 0 { b"/".to_vec() } else { template[..s].to_vec() };
            if dir.len() >= MAXPATHLEN {
                set_errno(libc::ENAMETOOLONG);
                return -1;
            }
            dirfd = if operator_path {
                self.open_no_attacker_symlinks_dirfd(&dir)
            } else {
                self.secure_relative_dirfd(Some(&dir), b".")
            };
            if dirfd < 0 {
                return -1;
            }
        }
        let mut fname: Bytes = match slash {
            Some(s) => template[s + 1..].to_vec(),
            None => template.clone(),
        };
        let fd = self.do_mkstemp_atfd(dirfd, &mut fname, perms);
        let e = errno();
        if dirfd != AT_FDCWD {
            unsafe { libc::close(dirfd) };
        }
        set_errno(e);
        if fd >= 0 {
            let l = template.len();
            let fl = fname.len();
            template[l - 6..].copy_from_slice(&fname[fl - 6..]);
        }
        fd
    }

    pub fn do_open_checklinks(&mut self, path: &[u8]) -> i32 {
        if self.o.copy_links != 0 || self.o.copy_unsafe_links != 0 {
            return self.do_open(path, libc::O_RDONLY, 0);
        }
        if self.o.am_sender != 0
            && self.o.am_daemon == 0
            && self.o.files_from.is_some()
            && self.o.copy_dirlinks == 0
            && !self.symlink_optout_allowed()
        {
            let (dfd, b) = self.owner_walk_parent(path);
            if dfd < 0 {
                return -1;
            }
            let mut fl = libc::O_RDONLY | libc::O_NOFOLLOW;
            if self.o.open_noatime != 0 {
                fl |= libc::O_NOATIME;
            }
            let fd = self.sys_openat(dfd, &b, fl, 0);
            let e = if fd < 0 { errno() } else { 0 };
            unsafe { libc::close(dfd) };
            set_errno(e);
            return fd;
        }
        self.do_open_nofollow(path, libc::O_RDONLY)
    }

    pub fn open_dir_secure(&mut self, dirname: Option<&[u8]>) -> i32 {
        if !self.secure_relpath_active() {
            set_errno(0);
            return -1;
        }
        match dirname {
            None => self.sys_openat(AT_FDCWD, b".", directory_traverse_flags(), 0),
            Some(d) if d.is_empty() => self.sys_openat(AT_FDCWD, b".", directory_traverse_flags(), 0),
            Some(d) if d[0] == b'/' => {
                set_errno(0);
                -1
            }
            Some(d) => self.secure_relative_dirfd(None, d),
        }
    }

    pub fn reset_dir_fd_cache(&mut self) {
        while let Some(fd) = self.fs.dpc_fd.pop() {
            unsafe { libc::close(fd) };
        }
        self.fs.dpc_name.clear();
        if self.fs.dpc_base >= 0 {
            unsafe { libc::close(self.fs.dpc_base) };
        }
        self.fs.dpc_base = -1;
        self.fs.dpc_anchor = None;
    }

    fn dpc_dir_fd(&mut self, anchor: Option<&[u8]>, dirpath: Option<&[u8]>) -> i32 {
        if let Some(a) = anchor {
            if a.first() != Some(&b'/') {
                set_errno(0);
                return -1;
            }
        }
        let dirpath = dirpath.unwrap_or(b"");
        if dirpath.first() == Some(&b'/') {
            set_errno(0);
            return -1;
        }
        let want_anchor: Option<Bytes> = anchor.map(|a| a.to_vec());
        if self.fs.dpc_anchor.as_ref() != Some(&want_anchor) || self.fs.dpc_base < 0 {
            self.reset_dir_fd_cache();
            let b = self.open_anchor_dirfd(anchor.unwrap_or(b"."));
            if b < 0 {
                return -1;
            }
            self.fs.dpc_base = b;
            self.fs.dpc_anchor = Some(want_anchor);
        }
        if dirpath.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return -1;
        }
        let mut comps: Vec<&[u8]> = Vec::new();
        for c in dirpath.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            if c == b"." {
                continue;
            }
            if c == b".." {
                set_errno(0);
                return -1;
            }
            if comps.len() >= DPC_MAXDEPTH || c.len() >= 256 {
                self.reset_dir_fd_cache();
                set_errno(0);
                return -1;
            }
            comps.push(c);
        }
        let mut p = 0;
        while p < self.fs.dpc_fd.len() && p < comps.len() && self.fs.dpc_name[p] == comps[p] {
            p += 1;
        }
        while self.fs.dpc_fd.len() > p {
            unsafe { libc::close(self.fs.dpc_fd.pop().unwrap()) };
            self.fs.dpc_name.pop();
        }
        for comp in &comps[p..] {
            let afd = *self.fs.dpc_fd.last().unwrap_or(&self.fs.dpc_base);
            let mut ds = self.ds_new(afd);
            let mut hops = SECURE_OPEN_MAXSYMLINKS;
            if self.ds_descend(&mut ds, comp, &mut hops) < 0 {
                let e = errno();
                self.ds_free(&mut ds);
                set_errno(e);
                return -1;
            }
            let fd = self.ds_take(&mut ds);
            self.ds_free(&mut ds);
            if fd < 0 {
                return -1;
            }
            self.fs.dpc_name.push(comp.to_vec());
            self.fs.dpc_fd.push(fd);
        }
        if comps.is_empty() { self.fs.dpc_base } else { *self.fs.dpc_fd.last().unwrap() }
    }

    pub fn held_dir_path_fd(&mut self, anchor: Option<&[u8]>, dirpath: Option<&[u8]>) -> i32 {
        self.dpc_dir_fd(anchor, dirpath)
    }

    pub fn get_dir_fd(&mut self, dirname: Option<&[u8]>) -> i32 {
        if !self.secure_relpath_active() {
            set_errno(0);
            return -1;
        }
        self.dpc_dir_fd(None, dirname)
    }

    /// held_dfd_for(): the cached dir fd when `path` sits directly in `dirname`.
    pub fn held_dfd_for(&mut self, path: &[u8], dirname: Option<&[u8]>) -> i32 {
        if path.is_empty() || path[0] == b'/' {
            return -1;
        }
        let dn = dirname.unwrap_or(b"");
        let plen = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        if dn.len() != plen || &path[..plen] != dn {
            return -1;
        }
        self.get_dir_fd(dirname)
    }

    pub fn do_unlink_atfd(&mut self, dfd: i32, name: &[u8], flags: i32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_unlinkat(dfd, name, flags)
    }

    pub fn do_mkdir_atfd(&mut self, dfd: i32, name: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_mkdirat(dfd, name, mode)
    }

    pub fn do_chmod_atfd(&mut self, dfd: i32, name: &[u8], mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.do_fchmodat_nofollow(dfd, name, mode)
    }

    pub fn do_lchown_atfd(&mut self, dfd: i32, name: &[u8], uid: u32, gid: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_fchownat(dfd, name, uid, gid, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_fchown(&mut self, fd: i32, uid: u32, gid: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        unsafe { libc::fchown(fd, uid, gid) }
    }

    pub fn do_fchmod(&mut self, fd: i32, mode: u32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        unsafe { libc::fchmod(fd, mode as libc::mode_t) }
    }

    pub fn do_futimens(&mut self, fd: i32, st: &Stat) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let t = Self::times_of(st);
        unsafe { libc::futimens(fd, t.as_ptr()) }
    }

    pub fn do_utimensat_atfd(&mut self, dfd: i32, name: &[u8], st: &Stat) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        let t = Self::times_of(st);
        self.sys_utimensat(dfd, name, &t, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_open_atfd(&mut self, dfd: i32, name: &[u8], mut flags: i32, mode: u32) -> i32 {
        if flags != libc::O_RDONLY {
            if self.o.dry_run != 0 {
                set_errno(0);
                return -1;
            }
            if self.ro_or_lo() {
                return -1;
            }
        }
        if self.o.open_noatime != 0 {
            flags |= libc::O_NOATIME;
        }
        self.sys_openat(dfd, name, flags | libc::O_NOFOLLOW, mode)
    }

    pub fn do_symlink_atfd(&mut self, lnk: &[u8], dfd: i32, name: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.o.am_root < 0 {
            return self.fake_super_file(dfd, name, Some(lnk));
        }
        self.sys_symlinkat(lnk, dfd, name)
    }

    pub fn do_mknod_atfd(&mut self, dfd: i32, name: &[u8], mode: u32, dev: u64) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        if self.o.am_root < 0 {
            return self.fake_super_file(dfd, name, None);
        }
        if self.sys_mknodat(dfd, name, mode, dev) == 0 {
            return 0;
        }
        if s_isfifo(mode) {
            return self.sys_mkfifoat(dfd, name, mode);
        }
        if s_issock(mode) {
            set_errno(libc::EOPNOTSUPP);
            return -1;
        }
        -1
    }

    pub fn do_rename_atfd(&mut self, od: i32, on: &[u8], nd: i32, nn: &[u8]) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_renameat(od, on, nd, nn)
    }

    pub fn do_link_atfd(&mut self, od: i32, on: &[u8], nd: i32, nn: &[u8], flags: i32) -> i32 {
        if self.o.dry_run != 0 {
            return 0;
        }
        if self.ro_or_lo() {
            return -1;
        }
        self.sys_linkat(od, on, nd, nn, flags)
    }

    pub fn do_lstat_atfd(&mut self, dfd: i32, name: &[u8], st: &mut Stat) -> i32 {
        self.sys_fstatat(dfd, name, st, libc::AT_SYMLINK_NOFOLLOW)
    }

    pub fn do_stat_atfd(&mut self, dfd: i32, name: &[u8], st: &mut Stat) -> i32 {
        self.sys_fstatat(dfd, name, st, 0)
    }
}

pub fn trim_trailing_slashes(name: &[u8]) -> Bytes {
    let mut v = name.to_vec();
    while v.len() > 1 && *v.last().unwrap() == b'/' {
        v.pop();
    }
    v
}

fn rand_bytes(buf: &mut [u8]) {
    let p = CString::new("/dev/urandom").unwrap();
    let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd >= 0 {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        unsafe { libc::close(fd) };
        if n == buf.len() as isize {
            return;
        }
    }
    for b in buf.iter_mut() {
        *b = unsafe { libc::rand() } as u8;
    }
}

#[allow(dead_code)]
fn _unused() {
    let _ = fd_pin_tail(b"");
}
