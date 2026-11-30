//! flist.c: building, sending, receiving, sorting and cleaning the file lists.
//!
//! The file_structs live in one arena (`FlState::arena`) and the file lists hold their
//! indices: in rsync the same entry is often in two lists at once (a directory in the
//! current list and in dir_flist), and a flag set through one must show in the other.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::syscall::{zstat, Stat, AT_FDCWD};
use crate::{bail, bfmt};
use std::sync::Arc;

pub type Fid = u32;

#[derive(Clone, Default, Debug)]
pub struct FileStruct {
    pub dirname: Option<Arc<Bytes>>,
    /// Empty for a cleared (inactive) entry.
    pub basename: Bytes,
    pub modtime: i64,
    pub len: i64,
    pub mode: u32,
    pub flags: u32,
    pub mod_nsec: u32,
    pub symlink: Option<Bytes>,
    pub pathname: Option<Arc<Bytes>>,
    pub depth: i32,
    pub uid: u32,
    pub gid: u32,
    pub acl_ndx: i32,
    pub xattr_ndx: i32,
    pub unsort_ndx: i32,
    pub atime: i64,
    pub crtime: i64,
    pub hl_gnum: i32,
    pub hl_prev: i32,
    pub dir_parent: i32,
    pub dir_first_child: i32,
    pub dir_next_sibling: i32,
    pub relnames: Option<Vec<(u8, Bytes)>>,
    pub dir_defacl: u32,
    pub dir_dev: (u32, u32),
    pub rdev: (u32, u32),
    pub sum: Option<Bytes>,
    /// The pool the entry was made in: 0 main lists, 1 dir_flist, 2 temp (own list).
    pub pool: u8,
}

impl FileStruct {
    pub fn length(&self) -> i64 {
        self.len
    }
    pub fn is_active(&self) -> bool {
        !self.basename.is_empty()
    }
    pub fn is_hlinked(&self) -> bool {
        self.flags & FLAG_HLINKED != 0
    }
    pub fn hlink_not_first(&self) -> bool {
        bits_set_n_unset(self.flags, FLAG_HLINKED, FLAG_HLINK_FIRST)
    }
    pub fn hlink_not_last(&self) -> bool {
        bits_set_n_unset(self.flags, FLAG_HLINKED, FLAG_HLINK_LAST)
    }
}

#[derive(Clone, Default, Debug)]
pub struct FileList {
    pub files: Vec<Fid>,
    sorted_v: Vec<Fid>,
    pub separate_sorted: bool,
    pub low: i32,
    pub high: i32,
    pub ndx_start: i32,
    pub flist_num: i32,
    pub parent_ndx: i32,
    pub in_progress: i32,
    pub to_redo: i32,
    pub temp: bool,
}

impl FileList {
    pub fn used(&self) -> i32 {
        self.files.len() as i32
    }
    pub fn sorted(&self) -> &Vec<Fid> {
        if self.separate_sorted { &self.sorted_v } else { &self.files }
    }
    pub fn sorted_mut(&mut self) -> &mut Vec<Fid> {
        if self.separate_sorted { &mut self.sorted_v } else { &mut self.files }
    }
    pub fn set_sorted_copy(&mut self) {
        self.sorted_v = self.files.clone();
        self.separate_sorted = true;
    }
}

const NORMAL_NAME: u8 = 0;
const SLASH_ENDING_NAME: u8 = 1;
const DOTDIR_NAME: u8 = 2;
const MISSING_NAME: u8 = 3;

#[derive(Clone, Default)]
struct SendEntryStatics {
    modtime: i64,
    atime: i64,
    mode: u32,
    dev: i64,
    rdev: (u32, u32),
    rdev_major: u32,
    uid: u32,
    gid: u32,
    user_name: Option<Bytes>,
    group_name: Option<Bytes>,
    lastname: Bytes,
}

#[derive(Clone, Default)]
struct RecvEntryStatics {
    modtime: i64,
    atime: i64,
    crtime: i64,
    mode: u32,
    dev: i64,
    rdev: (u32, u32),
    rdev_major: u32,
    uid: u32,
    gid: u32,
    gid_flags: u32,
    lastname: Bytes,
    lastdir: Option<Arc<Bytes>>,
    lastdir_depth: i32,
    lastdir_len: i32,
    del_hier_name_len: usize,
    in_del_hier: i32,
    hl_cnt: i32,
}

#[derive(Clone)]
pub struct SourceRoot {
    dev: u64,
    ino: u64,
    path: Bytes,
}

#[derive(Clone)]
pub struct FlState {
    pub arena: Vec<FileStruct>,
    free: Vec<Fid>,
    pub dir_flist: Option<FileList>,
    pub dir_flist_is_cur: bool,
    pub send_dir_ndx: i32,
    pub send_dir_depth: i32,
    pub flist_cnt: i32,
    pub flist_csum_len: usize,
    pub show_filelist_progress: bool,
    pub flist_count_offset: i32,
    tmp_rdev: (u32, u32),
    tmp_dev: i64,
    tmp_ino: i64,
    tmp_sum: Bytes,
    se: SendEntryStatics,
    re: RecvEntryStatics,
    mf_lastdir: Option<Arc<Bytes>>,
    pub pathname: Option<Arc<Bytes>>,
    pub orig_dir: Option<Bytes>,
    sfl_lastdir: Option<Arc<Bytes>>,
    sfl_lastdir_len: i32,
    ip_lastpath: Bytes,
    ip_lastpath_struct: Option<Fid>,
    scan_dirfd: i32,
    scan_dir_prefix: Bytes,
    roots: Vec<SourceRoot>,
    root_fd: i32,
    root_fd_owner: usize,
    found_prefix: bool,
    pub ignore_perishable: bool,
    pub non_perishable_cnt: i32,
}

impl Default for FlState {
    fn default() -> Self {
        FlState {
            arena: Vec::new(),
            free: Vec::new(),
            dir_flist: None,
            dir_flist_is_cur: false,
            send_dir_ndx: -1,
            send_dir_depth: -1,
            flist_cnt: 0,
            flist_csum_len: 0,
            show_filelist_progress: false,
            flist_count_offset: 0,
            tmp_rdev: (0, 0),
            tmp_dev: -1,
            tmp_ino: 0,
            tmp_sum: vec![0; MAX_DIGEST_LEN],
            se: Default::default(),
            re: RecvEntryStatics { lastdir_len: -1, ..Default::default() },
            mf_lastdir: None,
            pathname: None,
            orig_dir: None,
            sfl_lastdir: None,
            sfl_lastdir_len: -1,
            ip_lastpath: Vec::new(),
            ip_lastpath_struct: None,
            scan_dirfd: -1,
            scan_dir_prefix: Vec::new(),
            roots: Vec::new(),
            root_fd: -1,
            root_fd_owner: usize::MAX,
            found_prefix: false,
            ignore_perishable: false,
            non_perishable_cnt: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FncState {
    Dir,
    Slash,
    Base,
    Trailing,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum FncType {
    Path,
    Item,
}

fn is_dot_name(b: &[u8]) -> bool {
    b == b"."
}

/// MAKEDEV/major/minor as glibc encodes them.
pub fn dev_major(d: u64) -> u32 {
    (((d >> 32) & 0xfffff000) | ((d >> 8) & 0xfff)) as u32
}
pub fn dev_minor(d: u64) -> u32 {
    (((d >> 12) & 0xffffff00) | (d & 0xff)) as u32
}
pub fn makedev(ma: u32, mi: u32) -> u64 {
    let (ma, mi) = (ma as u64, mi as u64);
    ((ma & 0xfffff000) << 32) | ((ma & 0xfff) << 8) | ((mi & 0xffffff00) << 12) | (mi & 0xff)
}

impl Rs {
    // ---- arena ----
    pub fn alloc_file(&mut self, f: FileStruct) -> Fid {
        if let Some(id) = self.fl.free.pop() {
            self.fl.arena[id as usize] = f;
            id
        } else {
            self.fl.arena.push(f);
            (self.fl.arena.len() - 1) as Fid
        }
    }

    pub fn release_file(&mut self, id: Fid) {
        self.fl.arena[id as usize] = FileStruct::default();
        self.fl.free.push(id);
    }

    #[inline]
    pub fn file(&self, id: Fid) -> &FileStruct {
        &self.fl.arena[id as usize]
    }

    #[inline]
    pub fn file_mut(&mut self, id: Fid) -> &mut FileStruct {
        &mut self.fl.arena[id as usize]
    }

    pub fn dir_flist(&self) -> &FileList {
        if self.fl.dir_flist_is_cur {
            &self.flists[self.cur_flist]
        } else {
            self.fl.dir_flist.as_ref().unwrap()
        }
    }

    pub fn dir_flist_mut(&mut self) -> &mut FileList {
        if self.fl.dir_flist_is_cur {
            let c = self.cur_flist;
            &mut self.flists[c]
        } else {
            self.fl.dir_flist.as_mut().unwrap()
        }
    }

    pub fn has_dir_flist(&self) -> bool {
        if self.fl.dir_flist_is_cur { self.cur_flist < self.flists.len() } else { self.fl.dir_flist.is_some() }
    }

    pub fn init_flist(&mut self) {
        if self.debug_gte(DEBUG_FLIST, 4) {
            self.rprintf(FINFO, b"FILE_STRUCT_LEN=24, EXTRA_LEN=4\n".to_vec());
        }
        self.fl.flist_csum_len = self.csum_len_for_type(self.cs.file_sum_num, true);
        self.fl.show_filelist_progress =
            self.info_gte(INFO_FLIST, 1) && self.o.xfer_dirs != 0 && self.o.am_server == 0 && !self.inc_recurse;
    }

    fn start_filelist_progress(&mut self, kind: &str) {
        if self.o.quiet != 0 {
            return;
        }
        self.rprintf(FCLIENT, bfmt!("{} ... ", kind));
        self.log.output_needs_newline = 1;
        self.rflush(FINFO);
    }

    fn emit_filelist_progress(&mut self, count: i32) {
        if self.o.quiet != 0 {
            return;
        }
        if self.log.output_needs_newline == 2 {
            self.log.output_needs_newline = 0;
        }
        let c = self.comma_num(count as i64);
        self.rprintf(FCLIENT, bfmt!(" {} files...", c));
        self.rput_progress();
        self.log.output_needs_newline = 2;
    }

    fn maybe_emit_filelist_progress(&mut self, count: i32) {
        if self.info_gte(INFO_FLIST, 2) && self.fl.show_filelist_progress && count % 100 == 0 {
            self.emit_filelist_progress(count);
        }
    }

    fn finish_filelist_progress(&mut self, used: i32) {
        self.log.output_needs_newline = 0;
        if self.info_gte(INFO_FLIST, 2) {
            let c = self.comma_num(used as i64);
            let s = if used == 1 { " " } else { "s " };
            self.rprintf(FINFO, bfmt!("{} file{}to consider\n", c, s));
        } else {
            self.rprintf(FINFO, b"done\n".to_vec());
        }
    }

    pub fn show_flist_stats(&mut self) {}

    // ---- source roots (the sender's operator-selected roots) ----
    fn sender_source_full_path(&self, path: &[u8]) -> Option<Bytes> {
        let full = if path.first() == Some(&b'/') {
            path.to_vec()
        } else {
            crate::util::pathjoin(&self.fs.curr_dir, path)
        };
        if full.len() >= MAXPATHLEN {
            set_errno(libc::ENAMETOOLONG);
            return None;
        }
        Some(crate::util::clean_fname(&full, CFN_COLLAPSE_DOT_DOT_DIRS | CFN_DROP_TRAILING_DOT_DIR).unwrap_or(full))
    }

    fn remember_sender_source_root(&mut self, path: &[u8], st: &Stat) -> R<()> {
        let full = match self.sender_source_full_path(path) {
            Some(f) => f,
            None => {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("[{}] buffer overflow: remember_sender_source_root (file=flist.rs, line={})\n", w, line!()));
                bail!(RERR_MALLOC);
            }
        };
        if self.fl.roots.iter().any(|r| r.path == full) {
            return Ok(());
        }
        self.fl.roots.insert(0, SourceRoot { dev: st.st_dev as u64, ino: st.st_ino as u64, path: full });
        if self.fl.root_fd_owner != usize::MAX {
            self.fl.root_fd_owner += 1;
        }
        Ok(())
    }

    fn remember_sender_source_arg(&mut self, path: &[u8], st: &Stat) -> R<()> {
        if s_isdir(st.st_mode as u32) {
            return self.remember_sender_source_root(path, st);
        }
        let full = match self.sender_source_full_path(path) {
            Some(f) => f,
            None => {
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("[{}] buffer overflow: remember_sender_source_arg (file=flist.rs, line={})\n", w, line!()));
                bail!(RERR_MALLOC);
            }
        };
        let slash = match full.iter().rposition(|&b| b == b'/') {
            Some(s) => s,
            None => return Ok(()),
        };
        let parent: Bytes = if slash == 0 { b"/".to_vec() } else { full[..slash].to_vec() };
        let mut pst = zstat();
        if self.do_stat(&parent, &mut pst) == 0 && s_isdir(pst.st_mode as u32) {
            self.remember_sender_source_root(&parent, &pst)?;
        }
        Ok(())
    }

    fn sender_source_root_fd_for(&mut self, idx: usize) -> i32 {
        if self.fl.root_fd_owner == idx && self.fl.root_fd >= 0 {
            return self.fl.root_fd;
        }
        if self.fl.root_fd >= 0 {
            unsafe { libc::close(self.fl.root_fd) };
        }
        self.fl.root_fd = -1;
        self.fl.root_fd_owner = usize::MAX;
        let p = self.fl.roots[idx].path.clone();
        let fd = self.open_anchor_dirfd(&p);
        if fd < 0 {
            return -1;
        }
        let mut st = zstat();
        let err = if self.do_fstat(fd, &mut st) < 0 {
            errno()
        } else if st.st_dev as u64 != self.fl.roots[idx].dev || st.st_ino as u64 != self.fl.roots[idx].ino {
            libc::ELOOP
        } else {
            0
        };
        if err != 0 {
            unsafe { libc::close(fd) };
            set_errno(err);
            return -1;
        }
        self.fl.root_fd_owner = idx;
        self.fl.root_fd = fd;
        fd
    }

    /// open_sender_source_path(): (fd, matched).
    pub fn open_sender_source_path(&mut self, path: &[u8], flags: i32) -> (i32, bool) {
        if self.fl.roots.is_empty() {
            return (-1, false);
        }
        let full = match self.sender_source_full_path(path) {
            Some(f) => f,
            None => return (-1, false),
        };
        let mut best: Option<usize> = None;
        let mut best_len = 0;
        for (i, r) in self.fl.roots.iter().enumerate() {
            let len = r.path.len();
            if len > best_len
                && full.starts_with(&r.path)
                && (r.path[len - 1] == b'/' || full.len() == len || full[len] == b'/')
            {
                best = Some(i);
                best_len = len;
            }
        }
        let b = match best {
            Some(b) => b,
            None => return (-1, false),
        };
        let rootfd = self.sender_source_root_fd_for(b);
        if rootfd < 0 {
            return (-1, true);
        }
        let mut rel = &full[best_len..];
        while rel.first() == Some(&b'/') {
            rel = &rel[1..];
        }
        let rel: Bytes = if rel.is_empty() { b".".to_vec() } else { rel.to_vec() };
        (self.secure_relative_open_at(rootfd, &rel, flags, 0), true)
    }

    pub fn clear_sender_source_roots(&mut self) {
        if self.fl.root_fd >= 0 {
            unsafe { libc::close(self.fl.root_fd) };
        }
        self.fl.root_fd = -1;
        self.fl.root_fd_owner = usize::MAX;
        self.fl.roots.clear();
    }

    // ---- stats of source files ----
    fn filesfrom_link_stat(&mut self, path: &[u8], st: &mut Stat, follow_dirlinks: bool) -> i32 {
        let (dfd, bname) = self.owner_walk_parent(path);
        if dfd < 0 {
            return -1;
        }
        if self.o.am_root < 0 {
            unsafe { libc::close(dfd) };
            return self.link_stat(path, st, follow_dirlinks);
        }
        let mut ret = self.do_lstat_atfd(dfd, &bname, st);
        if ret == 0 && s_islnk(st.st_mode as u32) && (follow_dirlinks || self.o.copy_links != 0) {
            let t = self.open_no_attacker_symlinks_dirfd(path);
            if t >= 0 {
                ret = self.do_fstat(t, st);
                unsafe { libc::close(t) };
            } else {
                let e = errno();
                if e != libc::ENOENT && e != libc::ENOTDIR && e != libc::EACCES {
                    ret = -1;
                }
            }
        }
        let e = if ret < 0 { errno() } else { 0 };
        unsafe { libc::close(dfd) };
        set_errno(e);
        ret
    }

    fn filesfrom_readlink(&mut self, path: &[u8]) -> Option<Bytes> {
        let (dfd, bname) = self.owner_walk_parent(path);
        if dfd < 0 {
            return None;
        }
        let r = self.do_readlink_atfd(dfd, &bname, MAXPATHLEN - 1);
        let e = if r.is_none() { errno() } else { 0 };
        unsafe { libc::close(dfd) };
        set_errno(e);
        r
    }

    fn scan_leaf<'a>(&self, path: &'a [u8]) -> Option<&'a [u8]> {
        if self.fl.scan_dirfd < 0 || self.o.am_root < 0 || self.filesfrom_owner_walk_active() {
            return None;
        }
        let p = &self.fl.scan_dir_prefix;
        if path.len() > p.len() && path.starts_with(p) && path[p.len()] == b'/' && !path[p.len() + 1..].contains(&b'/') {
            return Some(&path[p.len() + 1..]);
        }
        None
    }

    fn scan_link_stat(&mut self, path: &[u8], st: &mut Stat, follow_dirlinks: bool) -> i32 {
        if let Some(leaf) = self.scan_leaf(path) {
            let leaf = leaf.to_vec();
            let fd = self.fl.scan_dirfd;
            return self.link_stat_at(fd, &leaf, st, follow_dirlinks);
        }
        if self.filesfrom_owner_walk_active() {
            return self.filesfrom_link_stat(path, st, follow_dirlinks);
        }
        self.link_stat(path, st, follow_dirlinks)
    }

    fn scan_readlink(&mut self, path: &[u8]) -> Option<Bytes> {
        if let Some(leaf) = self.scan_leaf(path) {
            let leaf = leaf.to_vec();
            let fd = self.fl.scan_dirfd;
            return self.do_readlink_atfd(fd, &leaf, MAXPATHLEN - 1);
        }
        if self.filesfrom_owner_walk_active() {
            return self.filesfrom_readlink(path);
        }
        self.do_readlink(path, MAXPATHLEN - 1)
    }

    /// readlink_stat(): fills st and, for a symlink, linkbuf.
    fn readlink_stat(&mut self, path: &[u8], st: &mut Stat, linkbuf: &mut Bytes) -> i32 {
        let cd = self.o.copy_dirlinks != 0;
        if self.scan_link_stat(path, st, cd) < 0 {
            return -1;
        }
        if s_islnk(st.st_mode as u32) {
            let l = match self.scan_readlink(path) {
                Some(l) => l,
                None => return -1,
            };
            *linkbuf = l;
            if self.o.copy_unsafe_links != 0 && crate::util::unsafe_symlink(linkbuf, path) {
                if self.info_gte(INFO_SYMSAFE, 1) {
                    self.rprintf(FINFO, bfmt!("copying unsafe symlink \"{}\" -> \"{}\"\n", Bs(path), Bs(linkbuf)));
                }
                return self.x_stat(path, st);
            }
            if self.o.munge_symlinks != 0 && self.o.am_sender != 0 && linkbuf.len() > SYMLINK_PREFIX.len() && linkbuf.starts_with(SYMLINK_PREFIX) {
                linkbuf.drain(..SYMLINK_PREFIX.len());
            }
        }
        0
    }

    pub fn link_stat(&mut self, path: &[u8], st: &mut Stat, follow_dirlinks: bool) -> i32 {
        if self.o.copy_links != 0 {
            return self.x_stat(path, st);
        }
        if self.x_lstat(path, st) < 0 {
            return -1;
        }
        if follow_dirlinks && s_islnk(st.st_mode as u32) {
            let mut s2 = zstat();
            if self.x_stat(path, &mut s2) == 0 && s_isdir(s2.st_mode as u32) {
                *st = s2;
            }
        }
        0
    }

    pub fn link_stat_at(&mut self, dfd: i32, name: &[u8], st: &mut Stat, follow_dirlinks: bool) -> i32 {
        if self.o.copy_links != 0 {
            return self.do_stat_atfd(dfd, name, st);
        }
        if self.do_lstat_atfd(dfd, name, st) < 0 {
            return -1;
        }
        if follow_dirlinks && s_islnk(st.st_mode as u32) {
            let mut s2 = zstat();
            if self.do_stat_atfd(dfd, name, &mut s2) == 0 && s_isdir(s2.st_mode as u32) {
                *st = s2;
            }
        }
        0
    }

    fn path_is_daemon_excluded(&mut self, path: &[u8], ignore_filename: bool) -> bool {
        if self.daemon_filter_list_active() {
            let mut i = 1;
            while i < path.len() {
                if path[i] == b'/' {
                    if self.check_daemon_filter(FLOG, &path[..i].to_vec(), true) < 0 {
                        set_errno(libc::ENOENT);
                        return true;
                    }
                }
                i += 1;
            }
            if !ignore_filename && self.check_daemon_filter(FLOG, &path.to_vec(), true) < 0 {
                set_errno(libc::ENOENT);
                return true;
            }
        }
        false
    }

    fn is_excluded(&mut self, fname: &[u8], is_dir: bool, level: i32) -> bool {
        self.name_is_excluded(fname, if is_dir { NAME_IS_DIR } else { NAME_IS_FILE }, level)
    }

    /// change_pathname(): file != None → its pathname; else dir (None = the start dir).
    /// `dup_check` is the C code's negative dirlen.
    pub fn change_pathname(&mut self, file: Option<Fid>, dir: Option<Arc<Bytes>>, dup_check: bool) -> R<bool> {
        let orig_dir = self.fl.orig_dir.clone().unwrap_or_default();
        let target: Option<Arc<Bytes>>;
        if dup_check {
            let d = dir.clone().unwrap();
            if d.first() != Some(&b'/') {
                self.change_dir(Some(&orig_dir), CD_SKIP_CHDIR)?;
            }
            if self.path_is_daemon_excluded(&d, false) {
                return self.change_pathname_error(&d, &orig_dir);
            }
            target = Some(d);
        } else {
            if let Some(fid) = file {
                let p = self.file(fid).pathname.clone();
                if opt_arc_eq(&self.fl.pathname, &p) {
                    return Ok(true);
                }
                target = p;
            } else {
                if opt_arc_eq(&self.fl.pathname, &dir) {
                    return Ok(true);
                }
                target = dir;
            }
            if let Some(d) = &target {
                if d.first() != Some(&b'/') {
                    self.change_dir(Some(&orig_dir), CD_SKIP_CHDIR)?;
                }
            }
        }
        self.fl.pathname = target.clone();
        let d: Bytes = match &target {
            Some(d) => (**d).clone(),
            None => orig_dir.clone(),
        };
        if !self.change_dir(Some(&d), CD_NORMAL)? {
            return self.change_pathname_error(&d, &orig_dir);
        }
        Ok(true)
    }

    fn change_pathname_error(&mut self, dir: &[u8], orig_dir: &[u8]) -> R<bool> {
        let e = errno();
        self.io_error |= IOERR_GENERAL;
        let ff = self.full_fname(dir);
        self.rsyserr(FERROR_XFER, e, &bfmt!("change_dir {} failed", Bs(&ff)));
        if dir != orig_dir {
            self.change_dir(Some(orig_dir), CD_NORMAL)?;
        }
        self.fl.pathname = None;
        Ok(false)
    }

    fn send_file_entry(&mut self, f: i32, fname: &[u8], fid: Fid, symlink: Option<&[u8]>, ndx: i32, first_ndx: i32) -> R<()> {
        let file = self.file(fid).clone();
        let pv = self.protocol_version;
        let mut xflags: u32;
        if s_isreg(file.mode) {
            xflags = 0;
        } else if s_isdir(file.mode) {
            self.stats.num_dirs += 1;
            if pv >= 30 {
                if file.flags & FLAG_CONTENT_DIR != 0 {
                    xflags = file.flags & FLAG_TOP_DIR;
                } else if file.flags & FLAG_IMPLIED_DIR != 0 {
                    xflags = XMIT_TOP_DIR | XMIT_NO_CONTENT_DIR;
                } else {
                    xflags = XMIT_NO_CONTENT_DIR;
                }
            } else {
                xflags = file.flags & FLAG_TOP_DIR;
            }
        } else {
            if s_islnk(file.mode) {
                self.stats.num_symlinks += 1;
            } else if is_device(file.mode) {
                self.stats.num_devices += 1;
            } else if is_special(file.mode) {
                self.stats.num_specials += 1;
            }
            xflags = 0;
        }
        let se = &mut self.fl.se;
        if file.mode == se.mode {
            xflags |= XMIT_SAME_MODE;
        } else {
            se.mode = file.mode;
        }
        let mode = se.mode;
        let tmp_rdev = self.fl.tmp_rdev;
        let se = &mut self.fl.se;
        if self.o.preserve_devices != 0 && is_device(mode) {
            if pv < 28 {
                if tmp_rdev == se.rdev {
                    xflags |= XMIT_SAME_RDEV_PRE28;
                } else {
                    se.rdev = tmp_rdev;
                }
            } else {
                se.rdev = tmp_rdev;
                if se.rdev.0 == se.rdev_major {
                    xflags |= XMIT_SAME_RDEV_MAJOR;
                } else {
                    se.rdev_major = se.rdev.0;
                }
                if pv < 30 && se.rdev.1 <= 0xFF {
                    xflags |= XMIT_RDEV_MINOR_8_PRE30;
                }
            }
        } else if self.o.preserve_specials != 0 && is_special(mode) && pv < 31 {
            if pv < 28 {
                xflags |= XMIT_SAME_RDEV_PRE28;
            } else {
                se.rdev = (se.rdev_major, 0);
                xflags |= XMIT_SAME_RDEV_MAJOR;
                if pv < 30 {
                    xflags |= XMIT_RDEV_MINOR_8_PRE30;
                }
            }
        } else if pv < 28 {
            se.rdev = (0, 0);
        }
        let have_last = !self.fl.se.lastname.is_empty();
        if self.o.preserve_uid == 0 || (file.uid == self.fl.se.uid && have_last) {
            xflags |= XMIT_SAME_UID;
        } else {
            self.fl.se.uid = file.uid;
            if self.o.numeric_ids == 0 {
                let n = self.add_uid(file.uid);
                self.fl.se.user_name = n.clone();
                if self.inc_recurse && n.is_some() {
                    xflags |= XMIT_USER_NAME_FOLLOWS;
                }
            }
        }
        if self.o.preserve_gid == 0 || (file.gid == self.fl.se.gid && have_last) {
            xflags |= XMIT_SAME_GID;
        } else {
            self.fl.se.gid = file.gid;
            if self.o.numeric_ids == 0 {
                let n = self.add_gid(file.gid);
                self.fl.se.group_name = n.clone();
                if self.inc_recurse && n.is_some() {
                    xflags |= XMIT_GROUP_NAME_FOLLOWS;
                }
            }
        }
        let se = &mut self.fl.se;
        if file.modtime == se.modtime {
            xflags |= XMIT_SAME_TIME;
        } else {
            se.modtime = file.modtime;
        }
        if file.flags & FLAG_MOD_NSEC != 0 && pv >= 31 {
            xflags |= XMIT_MOD_NSEC;
        }
        let atimes = self.o.preserve_atimes != 0;
        if atimes && !s_isdir(mode) {
            if file.atime == se.atime {
                xflags |= XMIT_SAME_ATIME;
            } else {
                se.atime = file.atime;
            }
        }
        let mut first_hlink_ndx = -1;
        if self.fl.tmp_dev != -1 {
            if pv >= 30 {
                let (d, i) = (self.fl.tmp_dev, self.fl.tmp_ino);
                let v = self.idev_find(d, i);
                first_hlink_ndx = v;
                if first_hlink_ndx < 0 {
                    self.idev_set(d, i, first_ndx + ndx);
                    xflags |= XMIT_HLINK_FIRST;
                }
                if self.debug_gte(DEBUG_HLINK, 1) {
                    let w = self.who_am_i();
                    if first_hlink_ndx >= 0 {
                        let ab = if first_hlink_ndx >= first_ndx { "" } else { "un" };
                        self.rprintf(FINFO, bfmt!("[{}] #{} hard-links #{} ({}abbrev)\n", w, first_ndx + ndx, first_hlink_ndx, ab));
                    } else if self.debug_gte(DEBUG_HLINK, 3) {
                        let (a, b) = (self.big_num(d), self.big_num(i));
                        self.rprintf(FINFO, bfmt!("[{}] dev:inode for #{} is {}:{}\n", w, first_ndx + ndx, a, b));
                    }
                }
            } else if self.fl.tmp_dev == self.fl.se.dev {
                if pv >= 28 {
                    xflags |= XMIT_SAME_DEV_PRE30;
                }
            } else {
                self.fl.se.dev = self.fl.tmp_dev;
            }
            xflags |= XMIT_HLINKED;
        }
        let last = &self.fl.se.lastname;
        let mut l1 = 0usize;
        while l1 < last.len() && l1 < fname.len() && fname[l1] == last[l1] && l1 < 255 {
            l1 += 1;
        }
        let l2 = fname.len() - l1;
        if l1 > 0 {
            xflags |= XMIT_SAME_NAME;
        }
        if l2 > 255 {
            xflags |= XMIT_LONG_NAME;
        }
        if self.compat.xfer_flags_as_varint {
            let v = if xflags != 0 { xflags } else { XMIT_EXTENDED_FLAGS };
            self.write_varint(f, v as i32)?;
        } else if pv >= 28 {
            if xflags == 0 && !s_isdir(mode) {
                xflags |= XMIT_TOP_DIR;
            }
            if xflags & 0xFF00 != 0 || xflags == 0 {
                xflags |= XMIT_EXTENDED_FLAGS;
                self.write_shortint(f, xflags as u16)?;
            } else {
                self.write_byte(f, xflags as u8)?;
            }
        } else {
            if xflags & 0xFF == 0 {
                xflags |= if s_isdir(mode) { XMIT_LONG_NAME } else { XMIT_TOP_DIR };
            }
            self.write_byte(f, xflags as u8)?;
        }
        if xflags & XMIT_SAME_NAME != 0 {
            self.write_byte(f, l1 as u8)?;
        }
        if xflags & XMIT_LONG_NAME != 0 {
            self.write_varint30(f, l2 as i32)?;
        } else {
            self.write_byte(f, l2 as u8)?;
        }
        self.write_buf(f, &fname[l1..])?;
        let skip_rest = first_hlink_ndx >= 0 && {
            self.write_varint(f, first_hlink_ndx)?;
            first_hlink_ndx >= first_ndx
        };
        if !skip_rest {
            self.write_varlong30(f, file.len, 3)?;
            if xflags & XMIT_SAME_TIME == 0 {
                if pv >= 30 {
                    self.write_varlong(f, file.modtime, 4)?;
                } else {
                    self.write_int(f, file.modtime as i32)?;
                }
            }
            if xflags & XMIT_MOD_NSEC != 0 {
                self.write_varint(f, file.mod_nsec as i32)?;
            }
            if xflags & XMIT_SAME_MODE == 0 {
                self.write_int(f, mode as i32)?;
            }
            if atimes && !s_isdir(mode) && xflags & XMIT_SAME_ATIME == 0 {
                self.write_varlong(f, file.atime, 4)?;
            }
            if self.o.preserve_uid != 0 && xflags & XMIT_SAME_UID == 0 {
                let uid = self.fl.se.uid;
                if pv < 30 {
                    self.write_int(f, uid as i32)?;
                } else {
                    self.write_varint(f, uid as i32)?;
                    if xflags & XMIT_USER_NAME_FOLLOWS != 0 {
                        let n = self.fl.se.user_name.clone().unwrap_or_default();
                        self.write_byte(f, n.len() as u8)?;
                        self.write_buf(f, &n)?;
                    }
                }
            }
            if self.o.preserve_gid != 0 && xflags & XMIT_SAME_GID == 0 {
                let gid = self.fl.se.gid;
                if pv < 30 {
                    self.write_int(f, gid as i32)?;
                } else {
                    self.write_varint(f, gid as i32)?;
                    if xflags & XMIT_GROUP_NAME_FOLLOWS != 0 {
                        let n = self.fl.se.group_name.clone().unwrap_or_default();
                        self.write_byte(f, n.len() as u8)?;
                        self.write_buf(f, &n)?;
                    }
                }
            }
            if (self.o.preserve_devices != 0 && is_device(mode)) || (self.o.preserve_specials != 0 && is_special(mode) && pv < 31) {
                let rdev = self.fl.se.rdev;
                if pv < 28 {
                    if xflags & XMIT_SAME_RDEV_PRE28 == 0 {
                        self.write_int(f, makedev(rdev.0, rdev.1) as i32)?;
                    }
                } else {
                    if xflags & XMIT_SAME_RDEV_MAJOR == 0 {
                        self.write_varint30(f, rdev.0 as i32)?;
                    }
                    if pv >= 30 {
                        self.write_varint(f, rdev.1 as i32)?;
                    } else if xflags & XMIT_RDEV_MINOR_8_PRE30 != 0 {
                        self.write_byte(f, rdev.1 as u8)?;
                    } else {
                        self.write_int(f, rdev.1 as i32)?;
                    }
                }
            }
            if let Some(l) = symlink {
                if !l.is_empty() {
                    self.write_varint30(f, l.len() as i32)?;
                    self.write_buf(f, l)?;
                }
            }
            if self.fl.tmp_dev != -1 && pv < 30 {
                let (dev, ino) = (self.fl.se.dev, self.fl.tmp_ino);
                if pv < 26 {
                    self.write_int(f, (dev + 1) as i32)?;
                    self.write_int(f, ino as i32)?;
                } else {
                    if xflags & XMIT_SAME_DEV_PRE30 == 0 {
                        self.write_longint(f, dev + 1)?;
                    }
                    self.write_longint(f, ino)?;
                }
            }
            if self.o.always_checksum != 0 && (s_isreg(mode) || pv < 28) {
                let l = self.fl.flist_csum_len;
                let sum = if s_isreg(mode) { self.fl.tmp_sum[..l].to_vec() } else { vec![0u8; l] };
                self.write_buf(f, &sum)?;
            }
        }
        self.fl.se.lastname = fname.to_vec();
        if s_isreg(mode) || s_islnk(mode) {
            self.stats.total_size += file.len;
        }
        Ok(())
    }

    fn recv_file_entry(&mut self, f: i32, fl: &mut FileList, xflags_in: u32) -> R<Fid> {
        let mut xflags = xflags_in;
        let pv = self.protocol_version;
        let mut l1 = 0usize;
        if xflags & XMIT_SAME_NAME != 0 {
            l1 = self.read_byte(f)? as usize;
        }
        let l2 = if xflags & XMIT_LONG_NAME != 0 { self.read_varint30(f)? as u32 as usize } else { self.read_byte(f)? as usize };
        if l2 >= MAXPATHLEN.saturating_sub(l1) || l1 > self.fl.re.lastname.len() {
            let ln = self.fl.re.lastname.clone();
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("overflow: xflags=0x{:x} l1={} l2={} lastname={} [{}]\n", xflags, l1, l2, Bs(&ln), w));
            self.rprintf(FERROR, bfmt!("[{}] buffer overflow: recv_file_entry (file=flist.rs, line={})\n", w, line!()));
            bail!(RERR_MALLOC);
        }
        let mut thisname: Bytes = self.fl.re.lastname[..l1].to_vec();
        let rest = self.read_vec(f, l2)?;
        thisname.extend_from_slice(&rest);
        if let Some(z) = thisname.iter().position(|&c| c == 0) {
            thisname.truncate(z);
        }
        self.fl.re.lastname = thisname.clone();
        if self.iconv.recv_active() {
            match self.iconv_recv_name(&thisname) {
                Some(c) => thisname = c,
                None => {
                    self.io_error |= IOERR_GENERAL;
                    let w = self.who_am_i();
                    let ln = self.fl.re.lastname.clone();
                    let e = errno();
                    self.rprintf(FERROR_UTF8, bfmt!("[{}] cannot convert filename: {} ({})\n", w, Bs(&ln), strerror(e)));
                    thisname.clear();
                }
            }
        }
        if !thisname.is_empty() {
            let bad = match crate::util::clean_fname(&thisname, CFN_REFUSE_DOT_DOT_DIRS) {
                None => true,
                Some(c) => {
                    thisname = c;
                    self.o.relative_paths == 0 && thisname.first() == Some(&b'/')
                }
            };
            if bad {
                self.rprintf(FERROR, bfmt!("ABORTING due to unsafe pathname from sender: {}\n", Bs(&thisname)));
                bail!(RERR_UNSUPPORTED);
            }
        }
        if self.sanitize_paths {
            thisname = self.sanitize_path(&thisname, Some(b""), 0, SP_DEFAULT).unwrap_or_default();
        }
        let (dirpart, basename): (Option<&[u8]>, Bytes) = match thisname.iter().rposition(|&b| b == b'/') {
            Some(s) => (Some(&thisname[..s]), thisname[s + 1..].to_vec()),
            None => (None, thisname.clone()),
        };
        if let Some(dp) = dirpart {
            let re = &self.fl.re;
            if dp.len() as i32 != re.lastdir_len || re.lastdir.as_ref().map_or(true, |l| &l[..] != dp) {
                self.fl.re.lastdir = Some(Arc::new(dp.to_vec()));
                self.fl.re.lastdir_len = dp.len() as i32;
                self.fl.re.lastdir_depth = crate::util::count_dir_elements(dp);
            }
        }
        let has_dir = dirpart.is_some();
        let mut first_hlink_ndx: i32 = -1;
        let mut file_length: i64;
        let mut modtime_nsec: u32 = 0;
        let mut real_isreg;
        let mut linkname_len: i32;
        let mut copied_from: Option<Fid> = None;
        'create: {
            if pv >= 30 && bits_set_n_unset(xflags, XMIT_HLINKED, XMIT_HLINK_FIRST) {
                first_hlink_ndx = self.read_varint(f)?;
                let lim = fl.ndx_start + fl.used();
                if first_hlink_ndx < 0 || first_hlink_ndx >= lim {
                    self.rprintf(FERROR, bfmt!("hard-link reference out of range: {} ({})\n", first_hlink_ndx, lim));
                    bail!(RERR_PROTOCOL);
                }
                if self.debug_gte(DEBUG_HLINK, 1) {
                    let w = self.who_am_i();
                    let ab = if first_hlink_ndx >= fl.ndx_start { "" } else { "un" };
                    self.rprintf(FINFO, bfmt!("[{}] #{} hard-links #{} ({}abbrev)\n", w, fl.used() + fl.ndx_start, first_hlink_ndx, ab));
                }
                if first_hlink_ndx >= fl.ndx_start {
                    let first = self.file(fl.files[(first_hlink_ndx - fl.ndx_start) as usize]).clone();
                    file_length = first.len;
                    self.fl.re.modtime = first.modtime;
                    modtime_nsec = if first.flags & FLAG_MOD_NSEC != 0 { first.mod_nsec } else { 0 };
                    self.fl.re.mode = first.mode;
                    let mode = first.mode;
                    if self.o.preserve_atimes != 0 && !s_isdir(mode) {
                        self.fl.re.atime = first.atime;
                    }
                    if self.o.preserve_uid != 0 {
                        self.fl.re.uid = first.uid;
                    }
                    if self.o.preserve_gid != 0 {
                        self.fl.re.gid = first.gid;
                    }
                    if self.o.preserve_devices != 0 && is_device(mode) {
                        self.fl.re.rdev_major = first.rdev.0;
                        self.fl.re.rdev = first.rdev;
                    }
                    linkname_len = if self.o.preserve_links != 0 && s_islnk(mode) {
                        first.symlink.as_ref().map_or(0, |s| s.len()) as i32 + 1
                    } else if s_islnk(mode) {
                        1
                    } else {
                        0
                    };
                    real_isreg = s_isreg(mode);
                    copied_from = Some(fl.files[(first_hlink_ndx - fl.ndx_start) as usize]);
                    break 'create;
                }
            }
            file_length = self.read_varlong30(f, 3)?;
            if xflags & XMIT_SAME_TIME == 0 {
                if pv >= 30 {
                    self.fl.re.modtime = self.read_varlong(f, 4)?;
                } else {
                    self.fl.re.modtime = self.read_uint(f)? as i64;
                }
            }
            if xflags & XMIT_MOD_NSEC != 0 {
                modtime_nsec = self.read_varint_bounded(f, 0, MAX_WIRE_NSEC, "modtime_nsec")? as u32;
            } else {
                modtime_nsec = 0;
            }
            if self.o.preserve_crtimes != 0 {
                if xflags & XMIT_CRTIME_EQ_MTIME != 0 {
                    self.fl.re.crtime = self.fl.re.modtime;
                } else {
                    self.fl.re.crtime = self.read_varlong(f, 4)?;
                }
            }
            if xflags & XMIT_SAME_MODE == 0 {
                let mode = self.read_int(f)? as u32;
                self.fl.re.mode = mode;
                if mode != 0 || self.o.missing_args != 2 {
                    if !s_isreg(mode) && !s_isdir(mode) && !s_islnk(mode) && !s_ischr(mode) && !s_isblk(mode) && !s_isfifo(mode) && !s_issock(mode) {
                        let ln = self.fl.re.lastname.clone();
                        let w = self.who_am_i();
                        self.rprintf(FERROR, bfmt!("invalid file mode 0{:o} for {} [{}]\n", mode, Bs(&ln), w));
                        bail!(RERR_PROTOCOL);
                    }
                }
            }
            let mut mode = self.fl.re.mode;
            if self.o.preserve_atimes != 0 && !s_isdir(mode) && xflags & XMIT_SAME_ATIME == 0 {
                self.fl.re.atime = self.read_varlong(f, 4)?;
            }
            if let Some(cm) = &self.o.chmod_modes {
                if !s_islnk(mode) && mode != 0 {
                    mode = crate::chmod::tweak_mode(mode, cm);
                    self.fl.re.mode = mode;
                }
            }
            if self.o.preserve_uid != 0 && xflags & XMIT_SAME_UID == 0 {
                if pv < 30 {
                    self.fl.re.uid = self.read_int(f)? as u32;
                } else {
                    let mut uid = self.read_varint(f)? as u32;
                    if xflags & XMIT_USER_NAME_FOLLOWS != 0 {
                        uid = self.recv_user_name(f, uid)?;
                    } else if self.inc_recurse && self.o.am_root != 0 && (self.o.numeric_ids == 0 || self.o.usermap.is_some()) {
                        uid = self.match_uid(uid);
                    }
                    self.fl.re.uid = uid;
                }
            }
            if self.o.preserve_gid != 0 && xflags & XMIT_SAME_GID == 0 {
                if pv < 30 {
                    self.fl.re.gid = self.read_int(f)? as u32;
                } else {
                    let mut gid = self.read_varint(f)? as u32;
                    self.fl.re.gid_flags = 0;
                    if xflags & XMIT_GROUP_NAME_FOLLOWS != 0 {
                        let (g, fl2) = self.recv_group_name(f, gid)?;
                        gid = g;
                        self.fl.re.gid_flags = fl2;
                    } else if self.inc_recurse && (self.o.am_root == 0 || self.o.numeric_ids == 0 || self.o.groupmap.is_some()) {
                        let (g, fl2) = self.match_gid(gid);
                        gid = g;
                        self.fl.re.gid_flags = fl2;
                    }
                    self.fl.re.gid = gid;
                }
            }
            if (self.o.preserve_devices != 0 && is_device(mode)) || (self.o.preserve_specials != 0 && is_special(mode) && pv < 31) {
                if pv < 28 {
                    if xflags & XMIT_SAME_RDEV_PRE28 == 0 {
                        let d = self.read_int(f)? as u32 as u64;
                        self.fl.re.rdev = (dev_major(d), dev_minor(d));
                    }
                } else {
                    if xflags & XMIT_SAME_RDEV_MAJOR == 0 {
                        self.fl.re.rdev_major = self.read_varint30(f)? as u32;
                    }
                    let minor = if pv >= 30 {
                        self.read_varint(f)? as u32
                    } else if xflags & XMIT_RDEV_MINOR_8_PRE30 != 0 {
                        self.read_byte(f)? as u32
                    } else {
                        self.read_int(f)? as u32
                    };
                    self.fl.re.rdev = (self.fl.re.rdev_major, minor);
                }
                file_length = 0;
            } else if is_device(mode) {
                file_length = 0;
            } else if pv < 28 {
                self.fl.re.rdev = (0, 0);
            }
            if self.o.preserve_links != 0 && s_islnk(mode) {
                linkname_len = self.read_varint30(f)? + 1;
                if linkname_len <= 0 || linkname_len as usize > MAXPATHLEN {
                    self.rprintf(FERROR, bfmt!("overflow: linkname_len={}\n", linkname_len - 1));
                    let w = self.who_am_i();
                    self.rprintf(FERROR, bfmt!("[{}] buffer overflow: recv_file_entry (file=flist.rs, line={})\n", w, line!()));
                    bail!(RERR_MALLOC);
                }
            } else if s_islnk(mode) {
                linkname_len = 1;
            } else {
                linkname_len = 0;
            }
            if self.o.copy_devices != 0 && is_device(mode) {
                self.fl.re.mode = S_IFREG | (mode & ACCESSPERMS);
                self.fl.re.modtime = crate::io::now();
                real_isreg = false;
            } else {
                real_isreg = s_isreg(mode);
            }
        }
        let mode = self.fl.re.mode;
        if self.o.preserve_hard_links != 0 && pv < 28 && real_isreg {
            xflags |= XMIT_HLINKED;
        }
        if file_length < 0 {
            self.rprintf(FERROR, b"Offset underflow: file-length is negative\n".to_vec());
            bail!(RERR_UNSUPPORTED);
        }
        if (thisname == b"." || thisname == b"/.") && !s_isdir(mode) {
            self.rprintf(FERROR, bfmt!("ERROR: rejecting non-directory transfer-root entry: {}\n", Bs(&thisname)));
            bail!(RERR_PROTOCOL);
        }
        let is_root = if thisname.first() == Some(&b'/') { thisname == b"/." } else { thisname == b"." };
        if !is_root {
            let filt = if s_isdir(mode) { NAME_IS_DIR } else { NAME_IS_FILE };
            if !self.trust_sender_filter && self.filter_list_active() && self.check_server_filter_main(FINFO, &thisname, filt) < 0 {
                self.rprintf(FERROR, bfmt!("ERROR: rejecting excluded file-list name: {}\n", Bs(&thisname)));
                bail!(RERR_UNSUPPORTED);
            }
            if self.implied_filter_list_active() && self.check_implied_filter(FINFO, &thisname, filt) <= 0 {
                self.rprintf(FERROR, bfmt!("ERROR: rejecting unrequested file-list name: {}\n", Bs(&thisname)));
                bail!(RERR_UNSUPPORTED);
            }
        }
        let mut file = FileStruct::default();
        file.pool = if self.inc_recurse && s_isdir(mode) { 1 } else { 0 };
        file.basename = basename.clone();
        if self.o.preserve_hard_links != 0 && xflags & XMIT_HLINKED != 0 && !s_isdir(mode) {
            file.flags |= FLAG_HLINKED;
        }
        file.modtime = self.fl.re.modtime;
        if modtime_nsec != 0 {
            file.flags |= FLAG_MOD_NSEC;
            file.mod_nsec = modtime_nsec;
        }
        file.len = file_length;
        if file_length > 0xFFFFFFFF && s_isreg(mode) {
            file.flags |= FLAG_LENGTH64;
        }
        file.mode = mode;
        if self.o.preserve_uid != 0 {
            file.uid = self.fl.re.uid;
        }
        if self.o.preserve_gid != 0 {
            file.gid = self.fl.re.gid;
            file.flags |= self.fl.re.gid_flags;
        }
        if self.o.preserve_atimes != 0 && !s_isdir(mode) {
            file.atime = self.fl.re.atime;
        }
        if self.o.preserve_crtimes != 0 {
            file.crtime = self.fl.re.crtime;
        }
        file.unsort_ndx = fl.used() + fl.ndx_start;
        if has_dir {
            file.dirname = self.fl.re.lastdir.clone();
            file.depth = self.fl.re.lastdir_depth + 1;
        } else {
            file.depth = 1;
        }
        if s_isdir(mode) {
            if basename == b"." {
                file.depth -= 1;
            }
            if pv >= 30 {
                if self.implied_filter_list_active()
                    && self.is_implied_parent_dir(&thisname)
                    && (xflags & XMIT_NO_CONTENT_DIR == 0 || xflags & XMIT_TOP_DIR == 0)
                {
                    if self.debug_gte(DEBUG_FILTER, 1) {
                        let w = self.who_am_i();
                        self.rprintf(
                            FINFO,
                            bfmt!("[{}] receiver downgraded implied-parent dir {} to non-content (sender xflags=0x{:x})\n", w, Bs(&thisname), xflags),
                        );
                    }
                    xflags |= XMIT_NO_CONTENT_DIR | XMIT_TOP_DIR;
                }
                if xflags & XMIT_NO_CONTENT_DIR == 0 {
                    if xflags & XMIT_TOP_DIR != 0 {
                        file.flags |= FLAG_TOP_DIR;
                    }
                    file.flags |= FLAG_CONTENT_DIR;
                } else if xflags & XMIT_TOP_DIR != 0 {
                    file.flags |= FLAG_IMPLIED_DIR;
                }
            } else if xflags & XMIT_TOP_DIR != 0 {
                if self.implied_filter_list_active() && self.is_implied_parent_dir(&thisname) {
                    file.flags |= FLAG_IMPLIED_DIR;
                } else {
                    self.fl.re.in_del_hier = self.o.recurse;
                    self.fl.re.del_hier_name_len = if file.depth == 0 { 0 } else { l1 + l2 };
                    let ln = &self.fl.re.lastname;
                    let d = self.fl.re.del_hier_name_len;
                    if self.o.relative_paths != 0 && d > 2 && d <= ln.len() && ln[d - 1] == b'.' && ln[d - 2] == b'/' {
                        self.fl.re.del_hier_name_len -= 2;
                    }
                    file.flags |= FLAG_TOP_DIR | FLAG_CONTENT_DIR;
                }
            } else if self.fl.re.in_del_hier != 0 {
                let d = self.fl.re.del_hier_name_len;
                let ln = &self.fl.re.lastname;
                if self.o.relative_paths == 0 || d == 0 || (l1 >= d && ln.get(d) == Some(&b'/')) {
                    file.flags |= FLAG_CONTENT_DIR;
                } else {
                    self.fl.re.in_del_hier = 0;
                }
            }
        }
        if self.o.preserve_devices != 0 && is_device(mode) {
            file.rdev = self.fl.re.rdev;
        }
        if linkname_len != 0 {
            if self.o.preserve_links == 0 {
                file.symlink = Some(Vec::new());
            } else if let Some(c) = copied_from {
                file.symlink = self.file(c).symlink.clone();
            } else {
                let mut l = self.read_vec(f, (linkname_len - 1) as usize)?;
                if self.compat.sender_symlink_iconv && self.iconv.recv_active() {
                    match self.iconv_recv_name(&l) {
                        Some(c) => l = c,
                        None => {
                            self.io_error |= IOERR_GENERAL;
                            let w = self.who_am_i();
                            let ff = self.full_fname(&thisname);
                            let e = errno();
                            self.rprintf(FERROR_XFER, bfmt!("[{}] cannot convert symlink data for: {} ({})\n", w, Bs(&ff), strerror(e)));
                            file.basename.clear();
                            l.clear();
                        }
                    }
                }
                if self.o.munge_symlinks != 0 {
                    let mut m = SYMLINK_PREFIX.to_vec();
                    m.extend_from_slice(&l);
                    l = m;
                } else if self.sanitize_paths && !l.is_empty() {
                    let d = self.fl.re.lastdir_depth;
                    l = self.sanitize_path(&l, Some(b""), d, SP_DEFAULT).unwrap_or_default();
                }
                file.symlink = Some(l);
            }
        }
        if self.o.preserve_hard_links != 0 && xflags & XMIT_HLINKED != 0 {
            if pv >= 30 {
                file.hl_gnum = if xflags & XMIT_HLINK_FIRST != 0 { fl.ndx_start + fl.used() } else { first_hlink_ndx };
            } else {
                let ino;
                if pv < 26 {
                    self.fl.re.dev = self.read_int(f)? as i64;
                    ino = self.read_int(f)? as i64;
                } else {
                    if xflags & XMIT_SAME_DEV_PRE30 == 0 {
                        self.fl.re.dev = self.read_longint(f)?;
                    }
                    ino = self.read_longint(f)?;
                }
                let dev = self.fl.re.dev;
                let mut ndx = self.idev_find(dev, ino);
                if ndx < 0 {
                    ndx = self.fl.re.hl_cnt;
                    self.idev_set(dev, ino, ndx);
                    self.fl.re.hl_cnt += 1;
                }
                file.hl_gnum = ndx;
            }
        }
        if self.o.always_checksum != 0 && (real_isreg || pv < 28) {
            let l = self.fl.flist_csum_len;
            let sum = if let Some(c) = copied_from {
                self.file(c).sum.clone().unwrap_or_else(|| vec![0; l])
            } else {
                self.read_vec(f, l)?
            };
            if real_isreg {
                file.sum = Some(sum);
            }
        }
        let fid = self.alloc_file(file);
        if self.o.preserve_acls != 0 && !s_islnk(mode) {
            self.receive_acl(f, fid)?;
        }
        if self.o.preserve_xattrs != 0 {
            self.receive_xattr(f, fid)?;
        }
        if s_isreg(mode) || s_islnk(mode) {
            self.stats.total_size += file_length;
        }
        Ok(fid)
    }

    /// make_file(): a file_struct for a named file (None if excluded or on error).
    pub fn make_file(&mut self, fname: &[u8], flist: Option<&FileList>, stp: Option<&Stat>, mut flags: u32, filter_level: i32) -> R<Option<FileStruct>> {
        if fname.len() >= MAXPATHLEN {
            self.io_error |= IOERR_GENERAL;
            self.rprintf(FERROR_XFER, bfmt!("skipping overly long name: {}\n", Bs(fname)));
            return Ok(None);
        }
        let mut thisname = crate::util::clean_fname(fname, 0).unwrap_or_default();
        if self.sanitize_paths {
            thisname = self.sanitize_path(&thisname, Some(b""), 0, SP_DEFAULT).unwrap_or_default();
        }
        let mut st = zstat();
        let mut linkname: Bytes = Vec::new();
        if let Some(s) = stp.filter(|s| s_isdir(s.st_mode as u32) || s.st_mode == 0) {
            st = *s;
        } else if self.readlink_stat(&thisname, &mut st, &mut linkname) != 0 {
            let save_errno = errno();
            if filter_level != NO_FILTERS && (self.is_excluded(&thisname, false, filter_level) || self.is_excluded(&thisname, true, filter_level)) {
                if self.fl.ignore_perishable && save_errno != libc::ENOENT {
                    self.fl.non_perishable_cnt += 1;
                }
                return Ok(None);
            }
            if save_errno == libc::ENOENT {
                let mut lst = zstat();
                if (self.o.copy_links != 0 || self.o.copy_unsafe_links != 0 || self.o.copy_dirlinks != 0)
                    && self.x_lstat(&thisname, &mut lst) == 0
                    && s_islnk(lst.st_mode as u32)
                {
                    self.io_error |= IOERR_GENERAL;
                    let ff = self.full_fname(&thisname);
                    self.rprintf(FERROR_XFER, bfmt!("symlink has no referent: {}\n", Bs(&ff)));
                } else {
                    let c = if self.o.am_daemon != 0 && self.protocol_version < 28 { FERROR } else { FWARNING };
                    self.io_error |= IOERR_VANISHED;
                    let ff = self.full_fname(&thisname);
                    self.rprintf(c, bfmt!("file has vanished: {}\n", Bs(&ff)));
                }
            } else {
                self.io_error |= IOERR_GENERAL;
                let ff = self.full_fname(&thisname);
                self.rsyserr(FERROR_XFER, save_errno, &bfmt!("readlink_stat({}) failed", Bs(&ff)));
            }
            return Ok(None);
        } else if st.st_mode == 0 {
            self.io_error |= IOERR_GENERAL;
            let ff = self.full_fname(&thisname);
            self.rprintf(FINFO, bfmt!("skipping file with bogus (zero) st_mode: {}\n", Bs(&ff)));
            return Ok(None);
        }
        if filter_level != NO_FILTERS {
            if s_isdir(st.st_mode as u32) {
                if self.o.xfer_dirs == 0 {
                    self.rprintf(FINFO, bfmt!("skipping directory {}\n", Bs(&thisname)));
                    return Ok(None);
                }
                if self.o.one_file_system != 0 && st.st_dev as u64 != self.filesystem_dev && bits_set_n_unset(flags, FLAG_CONTENT_DIR, FLAG_TOP_DIR) {
                    if self.o.one_file_system > 1 {
                        if self.info_gte(INFO_MOUNT, 1) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] skipping mount-point dir {}\n", w, Bs(&thisname)));
                        }
                        return Ok(None);
                    }
                    flags |= FLAG_MOUNT_DIR;
                    flags &= !FLAG_CONTENT_DIR;
                }
            } else {
                flags &= !FLAG_CONTENT_DIR;
            }
            if self.is_excluded(&thisname, s_isdir(st.st_mode as u32), filter_level) {
                if self.fl.ignore_perishable {
                    self.fl.non_perishable_cnt += 1;
                }
                return Ok(None);
            }
            if self.lp_ignore_nonreadable(self.module_id) && !s_islnk(st.st_mode as u32) && self.sys_faccessat(AT_FDCWD, &thisname, libc::R_OK, 0) != 0 {
                return Ok(None);
            }
        }
        let pool: u8 = match flist {
            Some(fl) if !fl.temp && s_isdir(st.st_mode as u32) && flags & FLAG_DIVERT_DIRS != 0 => 1,
            Some(fl) if fl.temp => 2,
            Some(_) => 0,
            None => 3,
        };
        if self.debug_gte(DEBUG_FLIST, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] make_file({},*,{})\n", w, Bs(&thisname), filter_level));
        }
        let (dirpart, basename): (Option<Bytes>, Bytes) = match thisname.iter().rposition(|&b| b == b'/') {
            Some(s) => (Some(thisname[..s].to_vec()), thisname[s + 1..].to_vec()),
            None => (None, thisname.clone()),
        };
        if let Some(dp) = &dirpart {
            if self.fl.mf_lastdir.as_ref().map_or(true, |l| &l[..] != &dp[..]) {
                self.fl.mf_lastdir = Some(Arc::new(dp.clone()));
            }
        }
        if self.o.copy_devices != 0 && self.o.am_sender != 0 && is_device(st.st_mode as u32) {
            if st.st_size == 0 {
                let fd = self.do_open_checklinks(fname);
                if fd >= 0 {
                    st.st_size = self.get_device_size(fd, fname) as _;
                    unsafe { libc::close(fd) };
                }
            }
            st.st_mode = (S_IFREG | (st.st_mode as u32 & ACCESSPERMS)) as _;
            st.st_mtime = crate::io::now() as _;
        }
        let mut file = FileStruct::default();
        file.pool = pool;
        file.basename = basename.clone();
        if self.o.always_checksum != 0 && self.o.am_sender != 0 && s_isreg(st.st_mode as u32) {
            let s = self.file_checksum(&thisname, st.st_size as i64)?;
            let l = s.len().min(MAX_DIGEST_LEN);
            self.fl.tmp_sum[..l].copy_from_slice(&s[..l]);
        }
        if self.o.preserve_hard_links != 0 && flist.map_or(false, |f| !f.temp) {
            let m = st.st_mode as u32;
            if if self.protocol_version >= 28 { !s_isdir(m) && st.st_nlink > 1 } else { s_isreg(m) } {
                self.fl.tmp_dev = st.st_dev as i64;
                self.fl.tmp_ino = st.st_ino as i64;
            } else {
                self.fl.tmp_dev = -1;
            }
        }
        let m = st.st_mode as u32;
        if is_device(m) {
            let r = st.st_rdev as u64;
            self.fl.tmp_rdev = (dev_major(r), dev_minor(r));
            file.rdev = self.fl.tmp_rdev;
            st.st_size = 0;
        } else if is_special(m) {
            st.st_size = 0;
        }
        file.flags = flags;
        file.modtime = st.st_mtime as i64;
        let nsec = st.st_mtime_nsec as u64;
        if nsec != 0 && nsec <= MAX_WIRE_NSEC as u64 && self.protocol_version >= 31 {
            file.flags |= FLAG_MOD_NSEC;
            file.mod_nsec = nsec as u32;
        }
        file.len = st.st_size as i64;
        if st.st_size as i64 > 0xFFFFFFFF && s_isreg(m) {
            file.flags |= FLAG_LENGTH64;
        }
        file.mode = m;
        if self.o.preserve_uid != 0 {
            file.uid = st.st_uid;
        }
        if self.o.preserve_gid != 0 {
            file.gid = st.st_gid;
        }
        if self.am_generator && st.st_uid == self.our_uid {
            file.flags |= FLAG_OWNED_BY_US;
        }
        if self.o.preserve_atimes != 0 && !s_isdir(m) {
            file.atime = st.st_atime as i64;
        }
        if dirpart.is_some() {
            file.dirname = self.fl.mf_lastdir.clone();
        }
        if s_islnk(m) {
            file.symlink = Some(linkname);
        }
        if self.o.am_sender != 0 {
            file.pathname = self.fl.pathname.clone();
        } else if flist.is_none() {
            file.depth = 0;
        }
        if basename.is_empty() {
            return Ok(None);
        }
        if self.sender_keeps_checksum && s_isreg(m) {
            let l = self.fl.flist_csum_len;
            file.sum = Some(self.fl.tmp_sum[..l].to_vec());
        }
        file.unsort_ndx = self.stats.num_dirs;
        Ok(Some(file))
    }

    pub fn get_device_size(&mut self, fd: i32, fname: &[u8]) -> i64 {
        let off = self.do_lseek(fd, 0, libc::SEEK_END);
        if off == -1 {
            let e = errno();
            self.rsyserr(FERROR, e, &bfmt!("failed to get device size via seek: {}", Bs(fname)));
            return 0;
        }
        if self.do_lseek(fd, 0, libc::SEEK_SET) != 0 {
            let e = errno();
            self.rsyserr(FERROR, e, &bfmt!("failed to seek device back to start: {}", Bs(fname)));
        }
        off
    }

    /// send_file_name(): make the entry, send it (f >= 0) and add it to the list.
    fn send_file_name(&mut self, f: i32, fl: &mut FileList, fname: &[u8], stp: Option<&Stat>, flags: u32, filter_level: i32) -> R<Option<Fid>> {
        let mut file = match self.make_file(fname, Some(fl), stp, flags, filter_level)? {
            Some(x) => x,
            None => return Ok(None),
        };
        if let Some(cm) = &self.o.chmod_modes {
            if !s_islnk(file.mode) && file.mode != 0 {
                file.mode = crate::chmod::tweak_mode(file.mode, cm);
            }
        }
        let fid = self.alloc_file(file);
        if f >= 0 {
            let mut symlink: Option<Bytes> = None;
            let fm = self.file(fid).mode;
            if self.o.preserve_links != 0 && s_islnk(fm) {
                let s = self.file(fid).symlink.clone().unwrap_or_default();
                if s.is_empty() {
                    self.io_error |= IOERR_GENERAL;
                    let n = self.f_name_id(fid);
                    let ff = self.full_fname(&n);
                    self.rprintf(FERROR_XFER, bfmt!("skipping symlink with 0-length value: {}\n", Bs(&ff)));
                    self.release_file(fid);
                    return Ok(None);
                }
                symlink = Some(s);
            }
            let fbuf: Bytes;
            if self.iconv.send_active() {
                let n = self.f_name_id(fid);
                match self.iconv_send_name(&n) {
                    Some(c) => fbuf = c,
                    None => {
                        self.io_error |= IOERR_GENERAL;
                        let w = self.who_am_i();
                        let e = errno();
                        self.rprintf(FERROR_XFER, bfmt!("[{}] cannot convert filename: {} ({})\n", w, Bs(&n), strerror(e)));
                        self.release_file(fid);
                        return Ok(None);
                    }
                }
                if let Some(s) = &symlink {
                    if self.compat.sender_symlink_iconv {
                        match self.iconv_send_name(s) {
                            Some(c) => symlink = Some(c),
                            None => {
                                self.io_error |= IOERR_GENERAL;
                                let ff = self.full_fname(&n);
                                let w = self.who_am_i();
                                let e = errno();
                                self.rprintf(FERROR_XFER, bfmt!("[{}] cannot convert symlink data for: {} ({})\n", w, Bs(&ff), strerror(e)));
                                self.release_file(fid);
                                return Ok(None);
                            }
                        }
                    }
                }
            } else {
                fbuf = self.f_name_id(fid);
            }
            let mut sx = crate::rsync::StatX::default();
            if self.o.preserve_acls != 0 && !s_islnk(fm) {
                sx.st.st_mode = fm as _;
                if self.get_acl(fname, &mut sx) < 0 {
                    self.io_error |= IOERR_GENERAL;
                    self.release_file(fid);
                    return Ok(None);
                }
            }
            if self.o.preserve_xattrs != 0 {
                sx.st.st_mode = fm as _;
                if self.get_xattr(fname, -1, &mut sx) < 0 {
                    self.io_error |= IOERR_GENERAL;
                    self.release_file(fid);
                    return Ok(None);
                }
            }
            self.send_file_entry(f, &fbuf, fid, symlink.as_deref(), fl.used(), fl.ndx_start)?;
            if self.o.preserve_acls != 0 && !s_islnk(fm) {
                self.send_acl(f, &mut sx)?;
            }
            if self.o.preserve_xattrs != 0 {
                let x = self.send_xattr(f, &mut sx)?;
                self.file_mut(fid).xattr_ndx = x;
            }
        }
        let c = fl.used() + self.fl.flist_count_offset;
        self.maybe_emit_filelist_progress(c);
        fl.files.push(fid);
        Ok(Some(fid))
    }

    fn send_if_directory(&mut self, f: i32, fl: &mut FileList, fid: Fid, fbuf: &mut Bytes, ol: usize, flags: u32) -> R<()> {
        let is_dot_dir = ol >= 1 && fbuf[ol - 1] == b'.' && (ol == 1 || fbuf[ol - 2] == b'/');
        let file = self.file(fid);
        if s_isdir(file.mode) && file.flags & FLAG_MOUNT_DIR == 0 && file.is_active() {
            let mut name = self.f_name_id(fid);
            if name.len() > 1 && *name.last().unwrap() == b'/' {
                name.pop();
            }
            let len = name.len();
            let save = self.push_local_filters(&name)?;
            self.send_directory(f, fl, &mut name, len, flags)?;
            self.pop_local_filters(save);
            fbuf.truncate(ol);
            if is_dot_dir && ol >= 1 {
                fbuf[ol - 1] = b'.';
            }
        }
        Ok(())
    }

    // ---- sorting ----
    pub fn f_name_cmp_ids(&mut self, a: Fid, b: Fid) -> i32 {
        let pv = self.protocol_version;
        let (f1, f2) = (&self.fl.arena[a as usize], &self.fl.arena[b as usize]);
        let (r, fp) = f_name_cmp_raw(Some(f1), Some(f2), pv);
        if fp {
            self.fl.found_prefix = true;
        }
        r
    }

    pub fn f_name_cmp(&mut self, f1: &FileStruct, f2: &FileStruct) -> i32 {
        let (r, fp) = f_name_cmp_raw(Some(f1), Some(f2), self.protocol_version);
        if fp {
            self.fl.found_prefix = true;
        }
        r
    }

    pub fn f_name_has_prefix(&mut self, f1: &FileStruct, f2: &FileStruct) -> bool {
        let (_, fp) = f_name_cmp_raw(Some(f1), Some(f2), self.protocol_version);
        fp
    }

    fn fsort(&mut self, ids: &mut [Fid]) {
        if ids.len() <= 1 {
            return;
        }
        let pv = self.protocol_version;
        let arena = &self.fl.arena;
        let cmp = |a: &Fid, b: &Fid| {
            let r = f_name_cmp_raw(Some(&arena[*a as usize]), Some(&arena[*b as usize]), pv).0;
            r.cmp(&0)
        };
        if self.o.use_qsort != 0 {
            ids.sort_unstable_by(cmp);
        } else {
            ids.sort_by(cmp);
        }
    }

    pub fn clear_file(&mut self, id: Fid) {
        let f = self.file_mut(id);
        f.dirname = None;
        f.modtime = 0;
        f.mode = 0;
        f.flags = 0;
        f.basename.clear();
        f.len = 1;
        f.depth = 1;
    }

    fn flist_sort_and_clean(&mut self, fl: &mut FileList, strip_root: bool) {
        if fl.used() == 0 {
            fl.high = -1;
            fl.low = 0;
            return;
        }
        {
            let mut v = std::mem::take(fl.sorted_mut());
            self.fsort(&mut v);
            *fl.sorted_mut() = v;
        }
        let used = fl.used();
        let mut i;
        let mut prev_i;
        if self.o.am_sender == 0 || self.inc_recurse {
            i = 0;
            prev_i = 0;
            while i < used {
                if self.file(fl.sorted()[i as usize]).is_active() {
                    prev_i = i;
                    break;
                }
                i += 1;
            }
            fl.low = prev_i;
        } else {
            i = used - 1;
            prev_i = i;
            fl.low = 0;
        }
        loop {
            i += 1;
            if i >= used {
                break;
            }
            let fid = fl.sorted()[i as usize];
            if !self.file(fid).is_active() {
                continue;
            }
            let pid = fl.sorted()[prev_i as usize];
            let j: i32;
            if self.f_name_cmp_ids(fid, pid) == 0 {
                j = prev_i;
            } else if self.protocol_version >= 29 && s_isdir(self.file(fid).mode) {
                let save_mode = self.file(fid).mode;
                fl.high = prev_i;
                self.file_mut(fid).mode = S_IFREG;
                let probe = self.file(fid).clone();
                j = self.flist_find(fl, &probe);
                self.file_mut(fid).mode = save_mode;
            } else {
                j = -1;
            }
            if j >= 0 {
                let (keep, drop);
                if s_isdir(self.file(fid).mode) {
                    let fpid = fl.sorted()[j as usize];
                    if !s_isdir(self.file(fpid).mode) {
                        keep = i;
                        drop = j;
                    } else {
                        if self.o.am_sender != 0 {
                            self.file_mut(fid).flags |= FLAG_DUPLICATE;
                        } else {
                            let ff = self.file(fid).flags;
                            let fp = self.file_mut(fpid);
                            fp.flags |= ff & (FLAG_TOP_DIR | FLAG_CONTENT_DIR);
                            fp.flags &= ff | !FLAG_IMPLIED_DIR;
                        }
                        keep = j;
                        drop = i;
                    }
                } else {
                    keep = j;
                    drop = i;
                }
                if self.o.am_sender == 0 {
                    if self.debug_gte(DEBUG_DUP, 1) {
                        let n = self.f_name_id(fid);
                        let d = drop + fl.ndx_start;
                        self.rprintf(FINFO, bfmt!("removing duplicate name {} from file list ({})\n", Bs(&n), d));
                    }
                    let did = fl.sorted()[drop as usize];
                    self.clear_file(did);
                }
                if keep == i {
                    if fl.low == drop {
                        let mut jj = drop + 1;
                        while jj < i && !self.file(fl.sorted()[jj as usize]).is_active() {
                            jj += 1;
                        }
                        fl.low = jj;
                    }
                    prev_i = i;
                }
            } else {
                prev_i = i;
            }
        }
        fl.high = prev_i;
        if strip_root {
            for k in fl.low..=fl.high {
                let id = fl.sorted()[k as usize];
                let f = self.file_mut(id);
                if let Some(d) = f.dirname.clone() {
                    // C: strip the slashes, then an empty dirname ("/tmp" has "") is NULL.
                    let n = d.iter().take_while(|&&c| c == b'/').count();
                    if n == d.len() {
                        f.dirname = None;
                    } else if n > 0 {
                        f.dirname = Some(Arc::new(d[n..].to_vec()));
                    }
                }
            }
        }
        if self.o.prune_empty_dirs != 0 && self.o.am_sender == 0 {
            self.prune_empty_dirs_pass(fl);
        }
    }

    fn prune_empty_dirs_pass(&mut self, fl: &mut FileList) {
        let mut prev_i: i32 = 0;
        let mut prev_depth: i32 = 0;
        let s = fl.sorted().clone();
        let mut i = fl.low;
        while i <= fl.high {
            let fid = s[i as usize];
            let (mode, depth) = (self.file(fid).mode, self.file(fid).depth);
            if s_isdir(mode) && depth != 0 {
                let mut j = prev_depth;
                while j >= depth {
                    let fp = s[prev_i as usize];
                    if self.file(fp).depth >= 0 {
                        break;
                    }
                    prev_i = -self.file(fp).depth - 1;
                    self.clear_file(fp);
                    j -= 1;
                }
                prev_depth = depth;
                let n = self.f_name_id(fid);
                if self.is_excluded(&n, true, ALL_FILTERS) {
                    let mut j = prev_depth - 1;
                    loop {
                        let fp = s[prev_i as usize];
                        if self.file(fp).depth >= 0 {
                            break;
                        }
                        prev_i = -self.file(fp).depth - 1;
                        self.file_mut(fp).depth = j;
                        j -= 1;
                    }
                } else {
                    self.file_mut(fid).depth = -prev_i - 1;
                }
                prev_i = i;
            } else {
                let mut j = prev_depth;
                loop {
                    let fp = s[prev_i as usize];
                    if self.file(fp).depth >= 0 {
                        break;
                    }
                    prev_i = -self.file(fp).depth - 1;
                    self.file_mut(fp).depth = j;
                    j -= 1;
                }
            }
            i += 1;
        }
        loop {
            let fp = s[prev_i as usize];
            if self.file(fp).depth >= 0 {
                break;
            }
            prev_i = -self.file(fp).depth - 1;
            self.clear_file(fp);
        }
        let mut i = fl.low;
        while i <= fl.high {
            if self.file(s[i as usize]).is_active() {
                break;
            }
            i += 1;
        }
        fl.low = i;
        let mut i = fl.high;
        while i >= fl.low {
            if self.file(s[i as usize]).is_active() {
                break;
            }
            i -= 1;
        }
        fl.high = i;
    }

    fn output_flist(&mut self, fl: &FileList) {
        let w = self.who_am_i();
        self.rprintf(FINFO, bfmt!("[{}] flist start={}, used={}, low={}, high={}\n", w, fl.ndx_start, fl.used(), fl.low, fl.high));
        for i in 0..fl.used() {
            let fid = fl.files[i as usize];
            let file = self.file(fid).clone();
            let uidbuf = if (self.o.am_root != 0 || self.o.am_sender != 0) && self.uid_ndx { format!(" uid={}", file.uid) } else { String::new() };
            let gidbuf = if self.gid_ndx {
                let (a, b) = if file.flags & FLAG_SKIP_GROUP != 0 { ("(", ")") } else { ("", "") };
                format!(" gid={}{}{}", a, file.gid, b)
            } else {
                String::new()
            };
            let depthbuf = if self.o.am_sender == 0 { file.depth.to_string() } else { String::new() };
            let (root, dir, slash, name, trail): (Bytes, Bytes, &str, Bytes, &str) = if file.is_active() {
                let root = if self.o.am_sender != 0 {
                    file.pathname.as_ref().map_or(b"<NULL>".to_vec(), |p| (**p).clone())
                } else {
                    depthbuf.into_bytes()
                };
                let (d, s) = match &file.dirname {
                    Some(d) => ((**d).clone(), "/"),
                    None => (Vec::new(), ""),
                };
                (root, d, s, file.basename.clone(), if s_isdir(file.mode) { "/" } else { "" })
            } else {
                (Vec::new(), Vec::new(), "", Vec::new(), "")
            };
            let len = self.comma_num(file.len);
            self.rprintf(
                FINFO,
                bfmt!(
                    "[{}] i={} {} {}{}{}{} mode=0{:o} len={}{}{} flags={:x}\n",
                    w,
                    i + fl.ndx_start,
                    Bs(&root),
                    Bs(&dir),
                    slash,
                    Bs(&name),
                    trail,
                    file.mode,
                    len,
                    uidbuf,
                    gidbuf,
                    file.flags
                ),
            );
        }
    }

    pub fn f_name_id(&self, id: Fid) -> Bytes {
        f_name(self.file(id))
    }

    pub fn f_name(&self, f: &FileStruct) -> Bytes {
        f_name(f)
    }

    /// flist_find(): the index (in sorted order) of an identically-named item, or -1.
    pub fn flist_find(&mut self, fl: &FileList, f: &FileStruct) -> i32 {
        let mut low = fl.low;
        let mut high = fl.high;
        let s = fl.sorted();
        while low <= high {
            let mid = (low + high) / 2;
            let mut mid_up;
            if self.file(s[mid as usize]).is_active() {
                mid_up = mid;
            } else {
                mid_up = mid + self.file(s[mid as usize]).depth;
                if !self.file(s[mid_up as usize]).is_active() {
                    loop {
                        mid_up += self.file(s[mid_up as usize]).depth;
                        if self.file(s[mid_up as usize]).is_active() {
                            break;
                        }
                    }
                    let m = s[mid as usize];
                    self.file_mut(m).depth = mid_up - mid;
                }
                if mid_up > high {
                    high = mid - self.file(s[mid as usize]).len as i32;
                    if !self.file(s[high as usize]).is_active() {
                        loop {
                            high -= self.file(s[high as usize]).len as i32;
                            if self.file(s[high as usize]).is_active() {
                                break;
                            }
                        }
                        let m = s[mid as usize];
                        self.file_mut(m).len = (mid - high) as i64;
                    }
                    continue;
                }
            }
            let cand = self.file(s[mid_up as usize]).clone();
            let diff = self.f_name_cmp(&cand, f);
            if diff == 0 {
                if self.protocol_version < 29 && s_isdir(cand.mode) != s_isdir(f.mode) {
                    return -1;
                }
                return mid_up;
            }
            if diff < 0 {
                low = mid_up + 1;
            } else {
                high = mid - 1;
            }
        }
        -1
    }

    pub fn flist_find_name(&mut self, fl: &FileList, fname: &[u8], want_dir_match: i32) -> i32 {
        let mut f = FileStruct::default();
        match fname.iter().rposition(|&b| b == b'/') {
            Some(s) => {
                f.basename = fname[s + 1..].to_vec();
                f.dirname = Some(Arc::new(fname[..s].to_vec()));
            }
            None => f.basename = fname.to_vec(),
        }
        f.mode = if want_dir_match > 0 { S_IFDIR } else { S_IFREG };
        if want_dir_match < 0 {
            return self.flist_find_ignore_dirness(fl, &mut f);
        }
        self.flist_find(fl, &f)
    }

    pub fn flist_find_ignore_dirness(&mut self, fl: &FileList, f: &mut FileStruct) -> i32 {
        let ndx = self.flist_find(fl, f);
        if ndx >= 0 {
            return ndx;
        }
        let save = f.mode;
        f.mode = if s_isdir(f.mode) { S_IFREG } else { S_IFDIR };
        let ndx = self.flist_find(fl, f);
        f.mode = save;
        ndx
    }

    // ---- flist objects ----
    fn flist_new(&mut self, temp: bool) -> FileList {
        let mut fl = FileList { temp, parent_ndx: 0, ..Default::default() };
        if !temp {
            if self.flists.is_empty() {
                fl.ndx_start = if self.inc_recurse { 1 } else { 0 };
                fl.flist_num = fl.ndx_start;
            } else {
                let prev = self.flists.last().unwrap();
                fl.ndx_start = prev.ndx_start + prev.used() + 1;
                fl.flist_num = prev.flist_num + 1;
            }
            self.fl.flist_cnt += 1;
        }
        fl
    }

    /// Add a new (non-temp) list at the end of the chain; returns its index.
    fn flist_push(&mut self, fl: FileList) -> usize {
        self.flists.push(fl);
        self.flists.len() - 1
    }

    /// flist_free() of a temp list.
    pub fn flist_free_temp(&mut self, fl: FileList) {
        for &id in &fl.files {
            self.release_file(id);
        }
    }

    /// flist_free(first_flist).
    pub fn flist_free_first(&mut self) {
        if self.flists.is_empty() {
            return;
        }
        let fl = self.flists.remove(0);
        if self.flists.is_empty() {
            self.cur_flist = usize::MAX;
            self.file_total = 0;
            self.fl.flist_cnt = 0;
        } else {
            if self.cur_flist == 0 {
                self.cur_flist = 0;
            } else if self.cur_flist != usize::MAX {
                self.cur_flist -= 1;
            }
            self.file_total -= fl.used();
            self.fl.flist_cnt -= 1;
        }
        // With inc_recurse the directories live in dir_flist's pool (FileStruct.pool 1),
        // which C never frees: touch_up_dirs() still walks them after the last flist.
        let keep_dirs = self.inc_recurse;
        for &id in &fl.files {
            if keep_dirs && self.file(id).pool == 1 {
                continue;
            }
            self.release_file(id);
        }
    }

    pub fn first_flist(&self) -> Option<usize> {
        if self.flists.is_empty() { None } else { Some(0) }
    }

    /// flist_for_ndx(): the list holding file index ndx.
    pub fn flist_for_ndx(&mut self, ndx: i32, fatal_error_loc: &str) -> R<usize> {
        let mut fl = self.cur_flist;
        if fl >= self.flists.len() {
            if self.flists.is_empty() {
                return self.flist_ndx_error(ndx, fatal_error_loc);
            }
            fl = self.flists.len() - 1;
        }
        while ndx < self.flists[fl].ndx_start - 1 {
            if fl == 0 {
                return self.flist_ndx_error(ndx, fatal_error_loc);
            }
            fl -= 1;
        }
        while ndx >= self.flists[fl].ndx_start + self.flists[fl].used() {
            fl += 1;
            if fl >= self.flists.len() {
                return self.flist_ndx_error(ndx, fatal_error_loc);
            }
        }
        Ok(fl)
    }

    fn flist_ndx_error(&mut self, ndx: i32, loc: &str) -> R<usize> {
        if loc.is_empty() {
            return Ok(usize::MAX);
        }
        let first = self.flists.first().map_or(0, |f| f.ndx_start - 1);
        let last = self.flists.last().map_or(-1, |f| f.ndx_start + f.used() - 1);
        let w = self.who_am_i();
        self.rprintf(FERROR, bfmt!("File-list index {} not in {} - {} ({}) [{}]\n", ndx, first, last, loc, w));
        bail!(RERR_PROTOCOL);
    }

    /// The file at a (global) file index, if the index is in a list.
    pub fn file_at_ndx(&mut self, ndx: i32) -> Option<(usize, Fid)> {
        let fl = self.flist_for_ndx(ndx, "").ok()?;
        if fl == usize::MAX {
            return None;
        }
        let l = &self.flists[fl];
        if ndx < l.ndx_start {
            return None;
        }
        Some((fl, l.files[(ndx - l.ndx_start) as usize]))
    }

    // ---- send_directory / implied dirs ----
    fn secure_opendir(&mut self, fbuf: &[u8]) -> i32 {
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let dfd;
        if self.filesfrom_owner_walk_active() {
            dfd = self.open_no_attacker_symlinks(fbuf, dir_flags, 0);
        } else {
            let (fd, matched) = if self.o.am_daemon == 0 && self.o.am_sender != 0 { self.open_sender_source_path(fbuf, dir_flags) } else { (-1, false) };
            if matched {
                dfd = fd;
            } else if self.o.am_daemon != 0
                && (self.o.am_chrooted == 0 || self.module_dirlen != 0)
                && self.module_dir.as_ref().map_or(false, |m| m.first() == Some(&b'/'))
                && fbuf.first() != Some(&b'/')
                && self.module_dirfd >= 0
                && self.fs.curr_dir.len() >= self.module_dirlen
                && self.fs.curr_dir.starts_with(&self.module_dir.clone().unwrap()[..self.module_dirlen])
                && (self.fs.curr_dir.len() == self.module_dirlen || self.fs.curr_dir[self.module_dirlen] == b'/')
            {
                let mut p = &self.fs.curr_dir[self.module_dirlen..];
                while p.first() == Some(&b'/') {
                    p = &p[1..];
                }
                let mut m = p.to_vec();
                if !p.is_empty() {
                    m.push(b'/');
                }
                m.extend_from_slice(fbuf);
                if m.len() >= MAXPATHLEN {
                    set_errno(libc::ENAMETOOLONG);
                    return -1;
                }
                if m.is_empty() {
                    m = b".".to_vec();
                }
                let mfd = self.module_dirfd;
                dfd = self.secure_relative_open_at(mfd, &m, dir_flags, 0);
            } else if fbuf.first() == Some(&b'/') {
                let n = fbuf.iter().take_while(|&&c| c == b'/').count();
                let rel = fbuf[n..].to_vec();
                dfd = self.secure_relative_open(Some(b"/"), &rel, dir_flags, 0);
            } else {
                dfd = self.secure_relative_open(None, fbuf, dir_flags, 0);
            }
        }
        dfd
    }

    /// send_directory(): fbuf holds the dir name (len bytes); entries are appended.
    fn send_directory(&mut self, f: i32, fl: &mut FileList, fbuf: &mut Bytes, len: usize, flags: u32) -> R<()> {
        let divert_dirs = flags & FLAG_DIVERT_DIRS != 0;
        let start = fl.used();
        let filter_level = if f == -2 { SERVER_FILTERS } else { ALL_FILTERS };
        fbuf.truncate(len);
        let dfd = if f >= 0
            && !self.symlink_optout_allowed()
            && (self.secure_relpath_active()
                || !(self.o.copy_links != 0 || self.o.copy_unsafe_links != 0 || self.o.copy_dirlinks != 0 || self.o.insecure_links != 0))
        {
            self.secure_opendir(fbuf)
        } else {
            self.sys_openat(AT_FDCWD, fbuf, libc::O_RDONLY | libc::O_DIRECTORY, 0)
        };
        if dfd < 0 {
            let e = errno();
            if e == libc::ENOENT {
                if self.o.am_sender != 0 {
                    let fb = fbuf.clone();
                    self.interpret_stat_error(&fb, true, e);
                }
                return Ok(());
            }
            if e == libc::ENOTDIR && flags & FLAG_PERHAPS_DIR != 0 {
                return Ok(());
            }
            self.io_error |= IOERR_GENERAL;
            let ff = self.full_fname(fbuf);
            self.rsyserr(FERROR_XFER, e, &bfmt!("opendir {} failed", Bs(&ff)));
            return Ok(());
        }
        let scan_fd = unsafe { libc::fcntl(dfd, libc::F_DUPFD_CLOEXEC, 3) };
        let names = match crate::util::read_dir_fd(dfd) {
            Some(n) => n,
            None => Vec::new(),
        };
        let mut prefix = fbuf.clone();
        let remainder: usize;
        if len == 1 && fbuf[0] == b'/' {
            remainder = MAXPATHLEN - 1;
        } else if len < MAXPATHLEN - 1 {
            prefix.push(b'/');
            remainder = MAXPATHLEN - (len + 1);
        } else {
            remainder = 0;
        }
        let save_scan = (self.fl.scan_dirfd, std::mem::take(&mut self.fl.scan_dir_prefix));
        self.fl.scan_dirfd = scan_fd;
        self.fl.scan_dir_prefix = fbuf[..len].to_vec();
        let mut res = Ok(());
        for dname in names {
            if dname == b"." || dname == b".." {
                continue;
            }
            if dname.len() >= remainder {
                self.io_error |= IOERR_GENERAL;
                let over = dname.len() - remainder + 1;
                self.rprintf(FERROR_XFER, bfmt!("filename overflows max-path len by {}: {}/{}\n", over, Bs(&fbuf[..len]), Bs(&dname)));
                continue;
            }
            let mut full = prefix.clone();
            full.extend_from_slice(&dname);
            if let Err(e) = self.send_file_name(f, fl, &full, None, flags, filter_level) {
                res = Err(e);
                break;
            }
        }
        if scan_fd >= 0 {
            unsafe { libc::close(scan_fd) };
        }
        self.fl.scan_dirfd = save_scan.0;
        self.fl.scan_dir_prefix = save_scan.1;
        res?;
        fbuf.truncate(len);
        if f >= 0 && self.o.recurse != 0 && !divert_dirs {
            let end = fl.used() - 1;
            let mut i = start;
            while i <= end {
                let id = fl.files[i as usize];
                self.send_if_directory(f, fl, id, fbuf, len, flags)?;
                i += 1;
            }
        }
        Ok(())
    }

    fn interpret_stat_error(&mut self, fname: &[u8], is_dir: bool, e: i32) {
        if e == libc::ENOENT {
            self.io_error |= IOERR_VANISHED;
            let ff = self.full_fname(fname);
            self.rprintf(FWARNING, bfmt!("{} has vanished: {}\n", if is_dir { "directory" } else { "file" }, Bs(&ff)));
        } else {
            self.io_error |= IOERR_GENERAL;
            let ff = self.full_fname(fname);
            self.rsyserr(FERROR_XFER, e, &bfmt!("link_stat {} failed", Bs(&ff)));
        }
    }

    fn send_implied_dirs(&mut self, f: i32, fl: &mut FileList, fname: &[u8], start: usize, limit: usize, flags: u32, name_type: u8) -> R<()> {
        let flags = (flags | FLAG_IMPLIED_DIR) & !(FLAG_TOP_DIR | FLAG_CONTENT_DIR);
        let saved = self.take_filter_list();
        let r = self.send_implied_dirs_inner(f, fl, fname, start, limit, flags, name_type);
        self.restore_filter_list(saved);
        r
    }

    fn send_implied_dirs_inner(&mut self, f: i32, fl: &mut FileList, fname: &[u8], mut start: usize, limit: usize, flags: u32, name_type: u8) -> R<()> {
        let mut depth = 0;
        let need_new_dir;
        if self.inc_recurse {
            let lp = &self.fl.ip_lastpath;
            let same = self
                .fl
                .ip_lastpath_struct
                .map_or(false, |id| opt_arc_eq(&self.file(id).pathname, &self.fl.pathname))
                && lp.len() == limit
                && &fname[..limit] == &lp[..];
            need_new_dir = !same;
        } else {
            let lp = self.fl.ip_lastpath.clone();
            let mut tp = 0usize;
            let mut matched_all = false;
            loop {
                if tp == limit {
                    let c = lp.get(tp).copied().unwrap_or(0);
                    if c == b'/' || c == 0 {
                        matched_all = true;
                    }
                    break;
                }
                if lp.get(tp).copied().unwrap_or(0) != fname[tp] {
                    break;
                }
                if fname[tp] == b'/' {
                    start = tp;
                    depth += 1;
                }
                tp += 1;
            }
            if matched_all {
                return Ok(());
            }
            need_new_dir = true;
        }
        if need_new_dir {
            let save_copy_links = self.o.copy_links;
            let save_xfer_dirs = self.o.xfer_dirs;
            let save_ffow = self.fs.filesfrom_owner_walk_override;
            if self.filesfrom_owner_walk_active() {
                self.fs.filesfrom_owner_walk_override = true;
            }
            self.o.copy_links = 1;
            self.o.xfer_dirs = 1;
            let path = &fname[..limit];
            let mut s = start;
            loop {
                let next = path[s + 1.min(path.len() - s)..].iter().position(|&c| c == b'/').map(|p| p + s + 1);
                let n = match next {
                    Some(n) if n > s => n,
                    _ => break,
                };
                let part = path[..n].to_vec();
                let file = self.send_file_name(f, fl, &part, None, flags, ALL_FILTERS)?;
                depth += 1;
                if !self.inc_recurse {
                    if let Some(id) = file {
                        if s_isdir(self.file(id).mode) {
                            self.change_local_filter_dir(Some(&part), depth)?;
                        }
                    }
                }
                s = n;
            }
            let part = path.to_vec();
            let file = self.send_file_name(f, fl, &part, None, flags, ALL_FILTERS)?;
            if self.inc_recurse {
                let keep = file.filter(|&id| s_isdir(self.file(id).mode));
                self.fl.ip_lastpath_struct = keep;
            } else if let Some(id) = file {
                if s_isdir(self.file(id).mode) {
                    depth += 1;
                    self.change_local_filter_dir(Some(&part), depth)?;
                }
            }
            self.fl.ip_lastpath = path.to_vec();
            self.o.copy_links = save_copy_links;
            self.o.xfer_dirs = save_xfer_dirs;
            self.fs.filesfrom_owner_walk_override = save_ffow;
            if !self.inc_recurse {
                return Ok(());
            }
        }
        let lps = match self.fl.ip_lastpath_struct {
            Some(id) => id,
            None => return Ok(()),
        };
        let rest = fname[limit + 1..].to_vec();
        self.file_mut(lps).relnames.get_or_insert_with(Vec::new).push((name_type, rest));
        Ok(())
    }

    fn send1extra(&mut self, f: i32, fid: Fid, fl: &mut FileList) -> R<()> {
        let flags = FLAG_DIVERT_DIRS | FLAG_CONTENT_DIR;
        if !self.file(fid).is_active() {
            return Ok(());
        }
        let mut fbuf = self.f_name_id(fid);
        let dlen = fbuf.len();
        if !self.change_pathname(Some(fid), None, false)? {
            bail!(RERR_FILESELECT);
        }
        let sdd = self.fl.send_dir_depth;
        self.change_local_filter_dir(Some(&fbuf.clone()), sdd)?;
        if self.file(fid).flags & FLAG_CONTENT_DIR != 0 {
            if self.o.one_file_system != 0 {
                let mut st = zstat();
                let cd = self.o.copy_dirlinks != 0;
                if self.scan_link_stat(&fbuf.clone(), &mut st, cd) != 0 {
                    let e = errno();
                    let fb = fbuf.clone();
                    self.interpret_stat_error(&fb, true, e);
                    return Ok(());
                }
                self.filesystem_dev = st.st_dev as u64;
            }
            self.send_directory(f, fl, &mut fbuf, dlen, flags)?;
        }
        if self.o.relative_paths == 0 {
            return Ok(());
        }
        let relnames = match self.file_mut(fid).relnames.take() {
            Some(r) => r,
            None => return Ok(()),
        };
        for (name_type, rn) in relnames {
            fbuf.truncate(dlen);
            fbuf.push(b'/');
            fbuf.extend_from_slice(&rn);
            if fbuf.len() >= MAXPATHLEN {
                continue;
            }
            let after = dlen + 1;
            if let Some(sl) = fbuf[after..].iter().position(|&c| c == b'/') {
                let fb = fbuf.clone();
                self.send_implied_dirs(f, fl, &fb, after, after + sl, flags, name_type)?;
                continue;
            }
            if name_type != NORMAL_NAME {
                let mut st = zstat();
                if name_type != MISSING_NAME && self.scan_link_stat(&fbuf.clone(), &mut st, true) != 0 {
                    let e = errno();
                    let fb = fbuf.clone();
                    self.interpret_stat_error(&fb, true, e);
                    continue;
                }
                let fb = fbuf.clone();
                self.send_file_name(f, fl, &fb, Some(&st), FLAG_TOP_DIR | flags, ALL_FILTERS)?;
            } else {
                let fb = fbuf.clone();
                self.send_file_name(f, fl, &fb, None, FLAG_TOP_DIR | flags, ALL_FILTERS)?;
            }
        }
        Ok(())
    }

    fn write_end_of_flist(&mut self, f: i32, send_io_error: bool) -> R<()> {
        if self.compat.xfer_flags_as_varint {
            self.write_varint(f, 0)?;
            let e = if send_io_error { self.io_error } else { 0 };
            self.write_varint(f, e)?;
        } else if send_io_error {
            self.write_shortint(f, (XMIT_EXTENDED_FLAGS | XMIT_IO_ERROR_ENDLIST) as u16)?;
            let e = self.io_error;
            self.write_varint(f, e)?;
        } else {
            self.write_byte(f, 0)?;
        }
        Ok(())
    }

    fn fatal_unsafe_io_error(&mut self) -> Exit {
        let w = if self.o.delete_during == 2 { "delay" } else { "during" };
        self.rprintf(FERROR_XFER, bfmt!("FATAL I/O ERROR: dying to avoid a --delete-{} issue with a pre-3.0.7 receiver.\n", w));
        crate::xc!(RERR_UNSUPPORTED)
    }

    fn add_dirs_to_tree(&mut self, parent_ndx: i32, from: &FileList, mut dir_cnt: i32) {
        let parent_id = if parent_ndx < 0 { None } else { Some(self.dir_flist().sorted()[parent_ndx as usize]) };
        let mut dp: Option<Fid> = None;
        let mut i = 0usize;
        while dir_cnt > 0 {
            let fid = from.sorted()[i];
            i += 1;
            if !s_isdir(self.file(fid).mode) {
                continue;
            }
            self.dir_flist_mut().files.push(fid);
            let used = self.dir_flist().used();
            dir_cnt -= 1;
            if self.file(fid).basename == b"." {
                continue;
            }
            if let Some(d) = dp {
                self.file_mut(d).dir_next_sibling = used - 1;
            } else if let Some(p) = parent_id {
                self.file_mut(p).dir_first_child = used - 1;
            } else {
                self.fl.send_dir_ndx = used - 1;
            }
            dp = Some(fid);
            let f = self.file_mut(fid);
            f.dir_parent = parent_ndx;
            f.dir_first_child = -1;
        }
        if let Some(d) = dp {
            self.file_mut(d).dir_next_sibling = -1;
        }
    }

    pub fn send_extra_file_list(&mut self, f: i32, at_least: i32) -> R<()> {
        if self.flist_eof {
            return Ok(());
        }
        let at_least = if at_least < 0 { self.file_total - self.file_old_total + 1 } else { at_least };
        let save_io_error = self.io_error;
        while self.file_total - self.file_old_total < at_least {
            let sdn = self.fl.send_dir_ndx;
            let mut fid = self.dir_flist().sorted()[sdn as usize];
            let dstart = self.stats.num_dirs;
            let pathname = self.file(fid).pathname.clone();
            let mut fl = self.flist_new(false);
            let start_write = self.stats.total_written;
            let dir_ndx = if self.o.need_unsorted_flist != 0 { self.file(fid).unsort_ndx } else { sdn };
            self.write_ndx(f, NDX_FLIST_OFFSET - dir_ndx)?;
            fl.parent_ndx = sdn;
            self.send1extra(f, fid, &mut fl)?;
            let mut prev_flags = self.file(fid).flags;
            loop {
                let nd = self.file(fid).dir_next_sibling;
                if nd < 0 {
                    break;
                }
                let nfid = self.dir_flist().sorted()[nd as usize];
                if self.file(nfid).flags & FLAG_DUPLICATE == 0 {
                    break;
                }
                self.fl.send_dir_ndx = nd;
                fid = nfid;
                if opt_arc_eq(&self.file(fid).pathname, &pathname) && prev_flags & FLAG_CONTENT_DIR != 0 {
                    self.file_mut(fid).flags &= !FLAG_CONTENT_DIR;
                }
                self.send1extra(f, fid, &mut fl)?;
                prev_flags = self.file(fid).flags;
            }
            if self.io_error == save_io_error || self.o.ignore_errors != 0 {
                self.write_end_of_flist(f, false)?;
            } else if self.compat.use_safe_inc_flist {
                self.write_end_of_flist(f, true)?;
            } else {
                if self.o.delete_during != 0 {
                    return Err(self.fatal_unsafe_io_error());
                }
                self.write_end_of_flist(f, false)?;
            }
            if self.o.need_unsorted_flist != 0 {
                fl.set_sorted_copy();
            }
            self.flist_sort_and_clean(&mut fl, false);
            let sdn = self.fl.send_dir_ndx;
            let nd = self.stats.num_dirs - dstart;
            self.add_dirs_to_tree(sdn, &fl, nd);
            self.file_total += fl.used();
            self.stats.flist_size += self.stats.total_written - start_write;
            self.stats.num_files += fl.used();
            if self.debug_gte(DEBUG_FLIST, 3) {
                self.output_flist(&fl);
            }
            self.flist_push(fl);
            let dp = fid;
            if self.file(dp).dir_first_child >= 0 {
                self.fl.send_dir_ndx = self.file(dp).dir_first_child;
                self.fl.send_dir_depth += 1;
            } else {
                let mut dp = dp;
                loop {
                    if self.file(dp).dir_next_sibling >= 0 {
                        break;
                    }
                    let p = self.file(dp).dir_parent;
                    self.fl.send_dir_ndx = p;
                    if p < 0 {
                        self.write_ndx(f, NDX_FLIST_EOF)?;
                        self.flist_eof = true;
                        if self.debug_gte(DEBUG_FLIST, 3) {
                            let w = self.who_am_i();
                            self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
                        }
                        self.change_local_filter_dir(None, 0)?;
                        if self.io_error != save_io_error && self.protocol_version == 30 && self.o.ignore_errors == 0 {
                            let e = self.io_error;
                            self.send_msg_int(MSG_IO_ERROR, e)?;
                        }
                        return Ok(());
                    }
                    self.fl.send_dir_depth -= 1;
                    dp = self.dir_flist().sorted()[p as usize];
                }
                self.fl.send_dir_ndx = self.file(dp).dir_next_sibling;
            }
        }
        if self.io_error != save_io_error && self.protocol_version == 30 && self.o.ignore_errors == 0 {
            let e = self.io_error;
            self.send_msg_int(MSG_IO_ERROR, e)?;
        }
        Ok(())
    }

    /// send_file_list(): returns the index of the new list in self.flists (None if empty).
    pub fn send_file_list(&mut self, f: i32, argv: &[Bytes]) -> R<usize> {
        let mut flags: u32 = if self.o.recurse != 0 { FLAG_CONTENT_DIR } else { 0 };
        let reading_remotely = self.o.filesfrom_host.is_some();
        let rl_flags = (if reading_remotely { 0 } else { RL_DUMP_COMMENTS })
            | (if self.filesfrom_convert { RL_CONVERT } else { 0 })
            | (if self.o.eol_nulls != 0 || reading_remotely { RL_EOL_NULLS } else { 0 });
        let mut implied_dot_dir = 0;
        self.rprintf(FLOG, b"building file list\n".to_vec());
        if self.fl.show_filelist_progress {
            self.start_filelist_progress("building file list");
        } else if self.inc_recurse && self.info_gte(INFO_FLIST, 1) && self.o.am_server == 0 {
            self.rprintf(FCLIENT, b"sending incremental file list\n".to_vec());
        }
        let start_write = self.stats.total_written;
        let start_tv = std::time::Instant::now();
        if self.o.relative_paths != 0 && self.protocol_version >= 30 {
            self.o.implied_dirs = 1;
        }
        if self.o.preserve_hard_links != 0 && self.protocol_version >= 30 && self.flists.is_empty() {
            self.init_hard_links();
        }
        let mut fl = self.flist_new(false);
        if self.inc_recurse {
            self.fl.dir_flist = Some(self.flist_new(true));
            self.fl.dir_flist_is_cur = false;
            flags |= FLAG_DIVERT_DIRS;
        } else {
            self.fl.dir_flist_is_cur = true;
        }
        let disable_buffering = self.io_start_buffering_out(f);
        let mut use_ff_fd = false;
        let mut reenable_multiplex = -1;
        if self.o.filesfrom_fd >= 0 {
            if let Some(a0) = argv.first() {
                if !self.change_dir(Some(a0), CD_NORMAL)? {
                    let e = errno();
                    let ff = self.full_fname(a0);
                    self.rsyserr(FERROR_XFER, e, &bfmt!("change_dir {} failed", Bs(&ff)));
                    bail!(RERR_FILESELECT);
                }
            }
            if self.protocol_version < 31 {
                reenable_multiplex = self.io_end_multiplex_in(MPLX_TO_BUFFERED);
            }
            use_ff_fd = true;
        }
        if self.fl.orig_dir.is_none() {
            self.fl.orig_dir = Some(self.fs.curr_dir.clone());
        }
        let mut args = argv.iter();
        // While building, the new list is not yet in self.flists: make_file() checks
        // "flist->prev" (a main list) through the `temp` flag.
        let mut st = zstat();
        loop {
            let mut fbuf: Bytes;
            if use_ff_fd {
                let fd = self.o.filesfrom_fd;
                fbuf = self.read_line(fd, MAXPATHLEN, rl_flags)?;
                if fbuf.is_empty() {
                    break;
                }
                fbuf = self.sanitize_path(&fbuf, Some(b""), 0, SP_KEEP_DOT_DIRS).unwrap_or_default();
            } else {
                match args.next() {
                    None => break,
                    Some(a) => {
                        fbuf = a.clone();
                        if self.sanitize_paths {
                            fbuf = self.sanitize_path(&fbuf, Some(b""), 0, SP_KEEP_DOT_DIRS).unwrap_or_default();
                        }
                    }
                }
            }
            let mut len = fbuf.len();
            let mut name_type;
            if self.o.relative_paths != 0 {
                name_type = NORMAL_NAME;
            } else if len == 0 || fbuf[len - 1] == b'/' {
                if len == 2 && fbuf[0] == b'.' {
                    fbuf.truncate(1);
                    len = 1;
                } else {
                    if len + 1 >= MAXPATHLEN {
                        return Err(self.overflow_exit("send_file_list"));
                    }
                    fbuf.push(b'.');
                    len += 1;
                }
                name_type = DOTDIR_NAME;
            } else if len > 1 && fbuf[len - 1] == b'.' && fbuf[len - 2] == b'.' && (len == 2 || fbuf[len - 3] == b'/') {
                if len + 2 >= MAXPATHLEN {
                    return Err(self.overflow_exit("send_file_list"));
                }
                fbuf.extend_from_slice(b"/.");
                len += 2;
                name_type = DOTDIR_NAME;
            } else if fbuf[len - 1] == b'.' && (len == 1 || fbuf[len - 2] == b'/') {
                name_type = DOTDIR_NAME;
            } else {
                name_type = NORMAL_NAME;
            }
            let mut dir: Option<Bytes> = None;
            let mut fname: Bytes;
            if self.o.relative_paths == 0 {
                match fbuf.iter().rposition(|&c| c == b'/') {
                    Some(p) => {
                        dir = Some(if p == 0 { b"/".to_vec() } else { fbuf[..p].to_vec() });
                        fname = fbuf[p + 1..].to_vec();
                        len = fname.len();
                    }
                    None => fname = fbuf.clone(),
                }
            } else {
                match crate::util::find_sub(&fbuf, b"/./") {
                    Some(p) => {
                        dir = Some(if p == 0 { b"/".to_vec() } else { crate::util::clean_fname(&fbuf[..p], 0).unwrap_or_default() });
                        let mut q = p + 3;
                        while q < fbuf.len() && fbuf[q] == b'/' {
                            q += 1;
                        }
                        fname = fbuf[q..].to_vec();
                    }
                    None => fname = fbuf.clone(),
                }
                if fname.len() > 2 && fname[0] == b'.' && fname[1] == b'/' && implied_dot_dir == 0 {
                    implied_dot_dir = -1;
                }
                fname = crate::util::clean_fname(&fname, CFN_KEEP_TRAILING_SLASH | CFN_DROP_TRAILING_DOT_DIR).unwrap_or_default();
                len = fname.len();
                if len == 1 {
                    if fname[0] == b'/' {
                        fname = b"/.".to_vec();
                        len = 2;
                        name_type = DOTDIR_NAME;
                    } else if fname[0] == b'.' {
                        name_type = DOTDIR_NAME;
                    }
                } else if fname[len - 1] == b'/' {
                    fname.pop();
                    len -= 1;
                    if len == 1 && fname[0] == b'.' {
                        name_type = DOTDIR_NAME;
                    } else {
                        name_type = SLASH_ENDING_NAME;
                    }
                }
                let mut p = 0;
                while let Some(off) = crate::util::find_sub(&fname[p..], b"..") {
                    let q = p + off;
                    let after = fname.get(q + 2).copied().unwrap_or(0);
                    if (after == b'/' || after == 0) && (q == 0 || fname[q - 1] == b'/') {
                        self.rprintf(FERROR, bfmt!("found \"..\" dir in relative path: {}\n", Bs(&fname)));
                        bail!(RERR_SYNTAX);
                    }
                    p = q + 2;
                }
            }
            if fname.is_empty() {
                len = 1;
                fname = b".".to_vec();
                name_type = DOTDIR_NAME;
            }
            let dirlen = dir.as_ref().map_or(0, |d| d.len()) as i32;
            let same = dirlen == self.fl.sfl_lastdir_len
                && (dirlen == 0 || self.fl.sfl_lastdir.as_ref().map_or(false, |l| Some(&l[..]) == dir.as_deref()));
            let ok = if !same {
                let r = self.change_pathname(None, dir.clone().map(Arc::new), dir.is_some())?;
                if r {
                    self.fl.sfl_lastdir = self.fl.pathname.clone();
                    self.fl.sfl_lastdir_len = self.fl.pathname.as_ref().map_or(0, |p| p.len()) as i32;
                }
                r
            } else {
                let ld = self.fl.sfl_lastdir.clone();
                self.change_pathname(None, ld, false)?
            };
            if !ok {
                if implied_dot_dir < 0 {
                    implied_dot_dir = 0;
                }
                continue;
            }
            if implied_dot_dir < 0 {
                implied_dot_dir = 1;
                self.send_file_name(f, &mut fl, b".", None, (flags | FLAG_IMPLIED_DIR) & !FLAG_CONTENT_DIR, ALL_FILTERS)?;
            }
            let fbuf = fname;
            st = zstat();
            let follow = self.o.copy_dirlinks != 0 || name_type != NORMAL_NAME;
            let mut failed = self.scan_link_stat(&fbuf, &mut st, follow) != 0;
            let mut fe = if failed { errno() } else { 0 };
            if !failed && name_type != DOTDIR_NAME && self.is_excluded(&fbuf, s_isdir(st.st_mode as u32), SERVER_FILTERS) {
                failed = true;
                fe = errno();
            }
            if !failed && self.o.relative_paths != 0 && self.path_is_daemon_excluded(&fbuf, true) {
                failed = true;
                fe = errno();
            }
            if failed {
                if fe != libc::ENOENT || self.o.missing_args == 0 {
                    if fe != libc::ENOENT {
                        self.io_error |= IOERR_GENERAL;
                    }
                    let ff = self.full_fname(&fbuf);
                    self.rsyserr(FERROR_XFER, fe, &bfmt!("link_stat {} failed", Bs(&ff)));
                    continue;
                } else if self.o.missing_args == 1 {
                    continue;
                } else {
                    st = zstat();
                }
            }
            if name_type != DOTDIR_NAME && st.st_mode != 0 && self.is_excluded(&fbuf, s_isdir(st.st_mode as u32), ALL_FILTERS) {
                continue;
            }
            if s_isdir(st.st_mode as u32) && self.o.xfer_dirs == 0 {
                self.rprintf(FINFO, bfmt!("skipping directory {}\n", Bs(&fbuf)));
                continue;
            }
            if self.o.am_daemon == 0 && !use_ff_fd && st.st_mode != 0 && (self.o.relative_paths != 0 || s_isdir(st.st_mode as u32)) {
                self.remember_sender_source_arg(&fbuf, &st)?;
            }
            if self.inc_recurse && self.o.relative_paths != 0 && !fbuf.is_empty() {
                if let Some(p0) = fbuf[1..].iter().position(|&c| c == b'/').map(|x| x + 1) {
                    let mut p = p0;
                    let fnp: usize;
                    if p == 1 && fbuf[0] == b'.' {
                        match fbuf[p + 1..].iter().position(|&c| c == b'/') {
                            Some(q) => {
                                p = p + 1 + q;
                                fnp = p;
                            }
                            None => fnp = usize::MAX,
                        }
                    } else {
                        fnp = p;
                    }
                    let nt = if st.st_mode == 0 { MISSING_NAME } else { name_type };
                    self.send_implied_dirs(f, &mut fl, &fbuf, 0, p, flags, nt)?;
                    if fnp == p {
                        continue;
                    }
                }
            } else if self.o.implied_dirs != 0 {
                if let Some(p) = fbuf.iter().rposition(|&c| c == b'/') {
                    if p != 0 {
                        self.send_implied_dirs(f, &mut fl, &fbuf, 0, p, flags, 0)?;
                    }
                }
            }
            if self.o.one_file_system != 0 {
                self.filesystem_dev = st.st_dev as u64;
            }
            if self.o.recurse != 0 || (self.o.xfer_dirs != 0 && name_type != NORMAL_NAME) {
                let file = self.send_file_name(f, &mut fl, &fbuf, Some(&st), FLAG_TOP_DIR | FLAG_CONTENT_DIR | flags, NO_FILTERS)?;
                let fid = match file {
                    Some(x) => x,
                    None => continue,
                };
                if self.inc_recurse {
                    if name_type == DOTDIR_NAME {
                        if self.fl.send_dir_depth < 0 {
                            self.fl.send_dir_depth = 0;
                            let d = self.fl.send_dir_depth;
                            self.change_local_filter_dir(Some(&fbuf), d)?;
                        }
                        let mut fb = fbuf.clone();
                        self.send_directory(f, &mut fl, &mut fb, len, flags)?;
                    }
                } else {
                    let mut fb = fbuf.clone();
                    self.send_if_directory(f, &mut fl, fid, &mut fb, len, flags)?;
                }
            } else {
                self.send_file_name(f, &mut fl, &fbuf, Some(&st), flags, NO_FILTERS)?;
            }
        }
        if reenable_multiplex >= 0 {
            self.io_start_multiplex_in(reenable_multiplex);
        }
        let end_tv = std::time::Instant::now();
        self.stats.flist_buildtime = end_tv.duration_since(start_tv).as_millis() as i64;
        if self.stats.flist_buildtime == 0 {
            self.stats.flist_buildtime = 1;
        }
        let start_tv = end_tv;
        if self.io_error == 0 || self.o.ignore_errors != 0 {
            self.write_end_of_flist(f, false)?;
        } else if self.compat.use_safe_inc_flist {
            self.write_end_of_flist(f, true)?;
        } else {
            if self.o.delete_during != 0 && self.inc_recurse {
                return Err(self.fatal_unsafe_io_error());
            }
            self.write_end_of_flist(f, false)?;
        }
        if self.o.preserve_hard_links != 0 && self.protocol_version >= 30 && !self.inc_recurse {
            self.idev_destroy();
        }
        if self.fl.show_filelist_progress {
            self.finish_filelist_progress(fl.used());
        }
        self.stats.flist_xfertime = std::time::Instant::now().duration_since(start_tv).as_millis() as i64;
        if self.o.need_unsorted_flist != 0 {
            fl.set_sorted_copy();
        }
        self.flist_sort_and_clean(&mut fl, false);
        self.file_total += fl.used();
        self.file_old_total += fl.used();
        if self.o.numeric_ids <= 0 && !self.inc_recurse {
            self.send_id_lists(f)?;
        }
        if self.protocol_version < 30 {
            let e = if self.o.ignore_errors != 0 { 0 } else { self.io_error };
            self.write_int(f, e)?;
        } else if !self.compat.use_safe_inc_flist && self.io_error != 0 && self.o.ignore_errors == 0 {
            let e = self.io_error;
            self.send_msg_int(MSG_IO_ERROR, e)?;
        }
        if disable_buffering {
            self.io_end_buffering_out(true)?;
        }
        self.stats.flist_size = self.stats.total_written - start_write;
        self.stats.num_files = fl.used();
        if self.debug_gte(DEBUG_FLIST, 3) {
            self.output_flist(&fl);
        }
        if self.debug_gte(DEBUG_FLIST, 2) {
            self.rprintf(FINFO, b"send_file_list done\n".to_vec());
        }
        let idx = self.flist_push(fl);
        self.cur_flist = idx;
        if self.inc_recurse {
            self.fl.send_dir_depth = 1;
            let fl = self.flists[idx].clone();
            let nd = self.stats.num_dirs;
            self.add_dirs_to_tree(-1, &fl, nd);
            let low_is_dot = self.file_total != 0 && self.file(fl.sorted()[fl.low as usize]).basename == b".";
            if !low_is_dot {
                self.flists[idx].parent_ndx = -1;
            }
            if self.fl.send_dir_ndx < 0 {
                self.write_ndx(f, NDX_FLIST_EOF)?;
                self.flist_eof = true;
                if self.debug_gte(DEBUG_FLIST, 3) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
                }
            } else if self.file_total == 1 {
                self.send_extra_file_list(f, 1)?;
            }
        } else {
            self.flist_eof = true;
            if self.debug_gte(DEBUG_FLIST, 3) {
                let w = self.who_am_i();
                self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
            }
        }
        Ok(idx)
    }

    pub fn overflow_exit(&mut self, msg: &str) -> Exit {
        let w = self.who_am_i();
        self.rprintf(FERROR, bfmt!("[{}] buffer overflow: {} (file=flist.rs, line={})\n", w, msg, line!()));
        crate::xc!(RERR_MALLOC)
    }

    /// recv_file_list(): returns the index of the new list in self.flists.
    pub fn recv_file_list(&mut self, f: i32, dir_ndx: i32) -> R<usize> {
        if self.flists.is_empty() {
            if self.fl.show_filelist_progress {
                self.start_filelist_progress("receiving file list");
            } else if self.inc_recurse && self.info_gte(INFO_FLIST, 1) && self.o.am_server == 0 {
                self.rprintf(FCLIENT, b"receiving incremental file list\n".to_vec());
            }
            self.rprintf(FLOG, b"receiving file list\n".to_vec());
            if let Some(m) = self.o.usermap.clone() {
                self.parse_name_map(&m, true)?;
            }
            if let Some(m) = self.o.groupmap.clone() {
                self.parse_name_map(&m, false)?;
            }
        }
        let start_read = self.stats.total_read;
        if self.o.preserve_hard_links != 0 && self.flists.is_empty() {
            self.init_hard_links();
        }
        if self.inc_recurse && dir_ndx >= 0 {
            if self.flists.is_empty() {
                self.rprintf(FERROR_XFER, b"rsync: refusing sub-flist after final flist was freed\n".to_vec());
                bail!(RERR_PROTOCOL);
            }
            let used = self.dir_flist().used();
            if dir_ndx >= used {
                self.rprintf(FERROR_XFER, bfmt!("rsync: refusing invalid dir_ndx {} >= {}\n", dir_ndx as u32, used as u32));
                bail!(RERR_PROTOCOL);
            }
            let fid = self.dir_flist().files[dir_ndx as usize];
            if !self.file(fid).is_active() {
                self.rprintf(FERROR_XFER, bfmt!("rsync: refusing flist for cleared dir_ndx {}\n", dir_ndx));
                bail!(RERR_PROTOCOL);
            }
            if self.file(fid).flags & FLAG_GOT_DIR_FLIST != 0 {
                self.rprintf(FERROR_XFER, bfmt!("rsync: refusing malicious duplicate flist for dir {}\n", dir_ndx));
                bail!(RERR_PROTOCOL);
            }
            self.file_mut(fid).flags |= FLAG_GOT_DIR_FLIST;
        }
        let mut fl = self.flist_new(false);
        let dstart;
        if self.inc_recurse {
            if fl.ndx_start == 1 {
                self.fl.dir_flist = Some(self.flist_new(true));
                self.fl.dir_flist_is_cur = false;
            }
            dstart = self.dir_flist().used();
        } else {
            self.fl.dir_flist_is_cur = true;
            dstart = 0;
        }
        let mut good_dirname: Option<Bytes> = None;
        let mut dir_entries: Vec<Fid> = Vec::new();
        loop {
            let flags: u32;
            if self.compat.xfer_flags_as_varint {
                let fl2 = self.read_varint(f)?;
                if fl2 == 0 {
                    let err = self.read_varint(f)?;
                    if self.o.ignore_errors == 0 {
                        self.io_error |= err & IOERR_VALID_MASK;
                    }
                    break;
                }
                flags = fl2 as u32;
            } else {
                let mut fl2 = self.read_byte(f)? as u32;
                if fl2 == 0 {
                    break;
                }
                if self.protocol_version >= 28 && fl2 & XMIT_EXTENDED_FLAGS != 0 {
                    fl2 |= (self.read_byte(f)? as u32) << 8;
                }
                if fl2 == XMIT_EXTENDED_FLAGS | XMIT_IO_ERROR_ENDLIST {
                    if !self.compat.use_safe_inc_flist {
                        self.rprintf(FERROR, bfmt!("Invalid flist flag: {:x}\n", fl2));
                        bail!(RERR_PROTOCOL);
                    }
                    let err = self.read_varint(f)?;
                    if self.o.ignore_errors == 0 {
                        self.io_error |= err & IOERR_VALID_MASK;
                    }
                    break;
                }
                flags = fl2;
            }
            let fid = self.recv_file_entry(f, &mut fl, flags)?;
            if self.inc_recurse {
                let file = self.file(fid);
                let mut cur_dir: Bytes = file.dirname.as_ref().map_or(Vec::new(), |d| (**d).clone());
                if self.o.relative_paths != 0 && cur_dir.first() == Some(&b'/') {
                    cur_dir.remove(0);
                }
                if good_dirname.as_ref() != Some(&cur_dir) {
                    let d: Option<Bytes> = if dir_ndx >= 0 {
                        let did = self.dir_flist().files[dir_ndx as usize];
                        if self.file(did).is_active() { Some(self.f_name_id(did)) } else { None }
                    } else {
                        Some(Vec::new())
                    };
                    if d.as_ref() != Some(&cur_dir) {
                        let b = self.file(fid).basename.clone();
                        self.rprintf(FERROR, bfmt!("ABORTING due to invalid path from sender: {}/{}\n", Bs(&cur_dir), Bs(&b)));
                        bail!(RERR_UNSUPPORTED);
                    }
                    good_dirname = Some(cur_dir);
                }
            }
            let mode = self.file(fid).mode;
            if s_isreg(mode) {
            } else if s_isdir(mode) {
                if self.inc_recurse {
                    dir_entries.push(fid);
                    self.dir_flist_mut().files.push(fid);
                }
                self.stats.num_dirs += 1;
            } else if s_islnk(mode) {
                self.stats.num_symlinks += 1;
            } else if is_device(mode) {
                self.stats.num_devices += 1;
            } else {
                self.stats.num_specials += 1;
            }
            fl.files.push(fid);
            let u = fl.used();
            self.maybe_emit_filelist_progress(u);
            if self.debug_gte(DEBUG_FLIST, 2) {
                let n = self.f_name_id(fid);
                self.rprintf(FINFO, bfmt!("recv_file_name({})\n", Bs(&n)));
            }
        }
        self.file_total += fl.used();
        if self.debug_gte(DEBUG_FLIST, 2) {
            self.rprintf(FINFO, bfmt!("received {} names\n", fl.used()));
        }
        if self.fl.show_filelist_progress {
            self.finish_filelist_progress(fl.used());
        }
        if self.o.need_unsorted_flist != 0 {
            fl.set_sorted_copy();
            if self.inc_recurse && self.dir_flist().used() > dstart {
                let d = self.dir_flist_mut();
                if !d.separate_sorted {
                    d.sorted_v = d.files.clone();
                    d.separate_sorted = true;
                } else {
                    let n = d.files.len();
                    let add: Vec<Fid> = d.files[dstart as usize..n].to_vec();
                    d.sorted_v.truncate(dstart as usize);
                    d.sorted_v.extend(add);
                }
                let mut tail: Vec<Fid> = self.dir_flist().sorted()[dstart as usize..].to_vec();
                self.fsort(&mut tail);
                let d = self.dir_flist_mut();
                d.sorted_mut().truncate(dstart as usize);
                d.sorted_mut().extend(tail);
            }
        } else if self.inc_recurse && self.dir_flist().used() > dstart {
            let mut tail: Vec<Fid> = self.dir_flist().files[dstart as usize..].to_vec();
            self.fsort(&mut tail);
            let d = self.dir_flist_mut();
            d.files.truncate(dstart as usize);
            d.files.extend(tail);
        }
        let _ = dir_entries;
        let is_inc = self.inc_recurse;
        if !is_inc && f >= 0 {
            // recv_id_list() works on the list once it is ours.
        }
        let idx;
        if is_inc {
            self.flist_sort_and_clean(&mut fl, self.o.relative_paths != 0);
            idx = self.flist_push(fl);
        } else {
            idx = self.flist_push(fl);
            if f >= 0 {
                self.recv_id_list(f, idx)?;
                self.flist_eof = true;
                if self.debug_gte(DEBUG_FLIST, 3) {
                    let w = self.who_am_i();
                    self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
                }
            }
            let mut fl = std::mem::take(&mut self.flists[idx]);
            self.flist_sort_and_clean(&mut fl, self.o.relative_paths != 0);
            self.flists[idx] = fl;
        }
        if self.cur_flist == usize::MAX || self.cur_flist >= self.flists.len() {
            self.cur_flist = idx;
        }
        if self.protocol_version < 30 {
            let err = self.read_int(f)?;
            if self.o.ignore_errors == 0 {
                self.io_error |= err & IOERR_VALID_MASK;
            }
        } else if self.inc_recurse && self.flists[idx].ndx_start == 1 {
            let fl = &self.flists[idx];
            let ok = self.file_total != 0
                && self.dir_flist().used() != 0
                && fl.low >= 0
                && (fl.low as usize) < fl.sorted().len()
                && self.file(fl.sorted()[fl.low as usize]).basename == b".";
            if !ok {
                self.flists[idx].parent_ndx = -1;
            }
        }
        if self.debug_gte(DEBUG_FLIST, 3) {
            let fl = self.flists[idx].clone();
            self.output_flist(&fl);
        }
        if self.debug_gte(DEBUG_FLIST, 2) {
            self.rprintf(FINFO, b"recv_file_list done\n".to_vec());
        }
        self.stats.flist_size += self.stats.total_read - start_read;
        self.stats.num_files += self.flists[idx].used();
        Ok(idx)
    }

    pub fn recv_additional_file_list(&mut self, f: i32) -> R<()> {
        let mut ndx = self.read_ndx(f)?;
        if ndx == NDX_FLIST_EOF {
            self.flist_eof = true;
            if self.debug_gte(DEBUG_FLIST, 3) {
                let w = self.who_am_i();
                self.rprintf(FINFO, bfmt!("[{}] flist_eof=1\n", w));
            }
            self.change_local_filter_dir(None, 0)?;
        } else {
            ndx = NDX_FLIST_OFFSET - ndx;
            let used = self.dir_flist().used();
            if ndx < 0 || ndx >= used {
                let n2 = NDX_FLIST_OFFSET - ndx;
                let w = self.who_am_i();
                self.rprintf(FERROR, bfmt!("[{}] Invalid dir index: {} ({} - {})\n", w, n2, NDX_FLIST_OFFSET, NDX_FLIST_OFFSET - used + 1));
                bail!(RERR_PROTOCOL);
            }
            if self.debug_gte(DEBUG_FLIST, 3) {
                let w = self.who_am_i();
                self.rprintf(FINFO, bfmt!("[{}] receiving flist for dir {}\n", w, ndx));
            }
            let fl = self.recv_file_list(f, ndx)?;
            self.flists[fl].parent_ndx = ndx;
        }
        Ok(())
    }

    /// get_dirlist(): a non-recursive scan of a directory as a temp list.
    pub fn get_dirlist(&mut self, dirname: &[u8], flags: u32) -> R<Option<FileList>> {
        if dirname.len() >= MAXPATHLEN {
            return Ok(None);
        }
        let mut fl = self.flist_new(true);
        let save_recurse = self.o.recurse;
        let save_xfer_dirs = self.o.xfer_dirs;
        let save_prune = self.o.prune_empty_dirs;
        let fd = if flags & GDL_IGNORE_FILTER_RULES != 0 { -2 } else { -1 };
        let mut sflags = FLAG_CONTENT_DIR;
        if flags & GDL_PERHAPS_DIR != 0 {
            sflags |= FLAG_PERHAPS_DIR;
        }
        self.o.recurse = 0;
        self.o.xfer_dirs = 1;
        let mut d = dirname.to_vec();
        let l = d.len();
        let r = self.send_directory(fd, &mut fl, &mut d, l, sflags);
        self.o.xfer_dirs = save_xfer_dirs;
        self.o.recurse = save_recurse;
        r?;
        if self.info_gte(INFO_PROGRESS, 1) {
            self.fl.flist_count_offset += fl.used();
        }
        self.o.prune_empty_dirs = 0;
        self.flist_sort_and_clean(&mut fl, false);
        self.o.prune_empty_dirs = save_prune;
        if self.debug_gte(DEBUG_FLIST, 3) {
            self.output_flist(&fl);
        }
        Ok(Some(fl))
    }
}

pub fn opt_arc_eq(a: &Option<Arc<Bytes>>, b: &Option<Arc<Bytes>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

pub fn f_name(f: &FileStruct) -> Bytes {
    if !f.is_active() {
        return Vec::new();
    }
    match &f.dirname {
        Some(d) => {
            let mut v = (**d).clone();
            v.push(b'/');
            v.extend_from_slice(&f.basename);
            v
        }
        None => f.basename.clone(),
    }
}

/// f_name_cmp(): (result, found_prefix).
pub fn f_name_cmp_raw(f1: Option<&FileStruct>, f2: Option<&FileStruct>, pv: i32) -> (i32, bool) {
    let t_path = if pv >= 29 { FncType::Path } else { FncType::Item };
    let a1 = f1.filter(|f| f.is_active());
    let a2 = f2.filter(|f| f.is_active());
    let (f1, f2) = match (a1, a2) {
        (None, None) => return (0, false),
        (None, Some(_)) => return (-1, false),
        (Some(_), None) => return (1, false),
        (Some(a), Some(b)) => (a, b),
    };
    let mut found_prefix = false;
    let same_dir = match (&f1.dirname, &f2.dirname) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a[..] == b[..],
        _ => false,
    };
    let empty: &[u8] = b"";
    let slash: &[u8] = b"/";
    let (mut c1, mut c2): (&[u8], &[u8]);
    let (mut s1, mut s2);
    let (mut t1, mut t2);
    fn base_start(f: &FileStruct, t_path: FncType) -> (&[u8], FncState, FncType) {
        let t = if s_isdir(f.mode) { t_path } else { FncType::Item };
        if t == FncType::Path && is_dot_name(&f.basename) {
            (b"", FncState::Trailing, FncType::Item)
        } else {
            (&f.basename[..], FncState::Base, t)
        }
    }
    if same_dir || f1.dirname.is_none() {
        let (c, s, t) = base_start(f1, t_path);
        c1 = c;
        s1 = s;
        t1 = t;
    } else {
        c1 = &f1.dirname.as_ref().unwrap()[..];
        s1 = FncState::Dir;
        t1 = t_path;
    }
    if same_dir || f2.dirname.is_none() {
        let (c, s, t) = base_start(f2, t_path);
        c2 = c;
        s2 = s;
        t2 = t;
    } else {
        c2 = &f2.dirname.as_ref().unwrap()[..];
        s2 = FncState::Dir;
        t2 = t_path;
    }
    if t1 != t2 {
        return (if t1 == FncType::Path { 1 } else { -1 }, false);
    }
    let (mut i1, mut i2) = (0usize, 0usize);
    loop {
        if i1 >= c1.len() {
            match s1 {
                FncState::Dir => {
                    s1 = FncState::Slash;
                    c1 = slash;
                    i1 = 0;
                }
                FncState::Slash => {
                    let (c, s, t) = base_start(f1, t_path);
                    c1 = c;
                    s1 = s;
                    t1 = t;
                    i1 = 0;
                }
                FncState::Base => {
                    s1 = FncState::Trailing;
                    if t1 == FncType::Path {
                        c1 = slash;
                        i1 = 0;
                    } else {
                        t1 = FncType::Item;
                    }
                }
                FncState::Trailing => t1 = FncType::Item,
            }
            if i2 < c2.len() && t1 != t2 {
                return (if t1 == FncType::Path { 1 } else { -1 }, found_prefix);
            }
        }
        if i2 >= c2.len() {
            match s2 {
                FncState::Dir => {
                    s2 = FncState::Slash;
                    c2 = slash;
                    i2 = 0;
                }
                FncState::Slash => {
                    let (c, s, t) = base_start(f2, t_path);
                    c2 = c;
                    s2 = s;
                    t2 = t;
                    i2 = 0;
                }
                FncState::Base => {
                    s2 = FncState::Trailing;
                    if t2 == FncType::Path {
                        c2 = slash;
                        i2 = 0;
                    } else {
                        found_prefix = true;
                        if i1 >= c1.len() {
                            return (0, found_prefix);
                        }
                        t2 = FncType::Item;
                    }
                }
                FncState::Trailing => {
                    found_prefix = true;
                    if i1 >= c1.len() {
                        return (0, found_prefix);
                    }
                    t2 = FncType::Item;
                }
            }
            if t1 != t2 {
                return (if t1 == FncType::Path { 1 } else { -1 }, found_prefix);
            }
        }
        let a = if i1 < c1.len() { c1[i1] as i32 } else { 0 };
        let b = if i2 < c2.len() { c2[i2] as i32 } else { 0 };
        i1 += 1;
        i2 += 1;
        let dif = a - b;
        if dif != 0 {
            return (dif, found_prefix);
        }
        let _ = empty;
    }
}
