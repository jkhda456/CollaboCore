//! `Dir` with the *at system calls.
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use super::{Kind, Open, SetTime, Stat, Version, LONGEST_TARGET, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};

/// A folder, open.
#[derive(Clone)]
pub struct Dir(Arc<OwnedFd>);

/// Opened to stand for the folder only: Linux needs no permission to read it for that.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FOLDER: i32 = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const FOLDER: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

fn c(name: impl AsRef<OsStr>) -> Result<CString> {
    Ok(CString::new(name.as_ref().as_bytes())?)
}

fn done(result: libc::c_int) -> Result<()> {
    match result {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// `openat`, again when a signal interrupts it.
fn openat(dir: i32, name: &CStr, flags: i32, mode: u32) -> Result<OwnedFd> {
    loop {
        // SAFETY: a NUL-terminated name; the descriptor it returns is ours alone.
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd >= 0 {
            // SAFETY: as above.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let error = Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// The folder at `path` (relative, of plain names) under `dir`, with no link anywhere on the way;
/// None where the kernel has no openat2 (before 5.6, or a seccomp filter without it) or the path
/// is too long for it.
#[cfg(target_os = "linux")]
fn openat2(dir: i32, path: Vec<u8>) -> Option<Result<OwnedFd>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static MISSING: AtomicBool = AtomicBool::new(false);
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const NO_MAGICLINKS: u64 = 0x02;
    const NO_SYMLINKS: u64 = 0x04;
    const BENEATH: u64 = 0x08;
    if MISSING.load(Ordering::Relaxed) || path.len() >= libc::PATH_MAX as usize {
        return None;
    }
    let path = CString::new(path).ok()?;
    let how = OpenHow { flags: (FOLDER | libc::O_NOFOLLOW) as u64, mode: 0, resolve: NO_MAGICLINKS | NO_SYMLINKS | BENEATH };
    loop {
        // SAFETY: a NUL-terminated path and the structure, with its size, which the call reads.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, dir, path.as_ptr(), &how, std::mem::size_of::<OpenHow>()) };
        if fd >= 0 {
            // SAFETY: a new descriptor, ours alone.
            return Some(Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }));
        }
        let error = Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            // (EPERM: what old seccomp filters answer; openat gives the real error)
            Some(libc::ENOSYS | libc::EPERM) => {
                MISSING.store(true, Ordering::Relaxed);
                return None;
            }
            // (EAGAIN: something was renamed meanwhile, and the kernel would not say)
            Some(libc::EAGAIN) => return None,
            _ => return Some(Err(error)),
        }
    }
}

/// The attribute that makes a file a marked one, its value the link's target.
const MARK: &CStr = c"user.collabo.symlink";
/// Its permissions, by which `stat` knows where to look for the mark.
const MARKED_MODE: u32 = 0o444;

pub(super) fn looks_marked(mode: u32, size: u64) -> bool {
    mode == S_IFREG | MARKED_MODE && (1..=LONGEST_TARGET as u64).contains(&size)
}

fn mark_of(file: &File) -> Option<String> {
    let mut target = vec![0u8; LONGEST_TARGET + 1];
    let (fd, name, value, size) = (file.as_raw_fd(), MARK.as_ptr(), target.as_mut_ptr().cast(), target.len());
    // SAFETY: a NUL-terminated name, and a buffer as long as it says.
    #[cfg(target_vendor = "apple")]
    let length = unsafe { libc::fgetxattr(fd, name, value, size, 0, 0) };
    #[cfg(not(target_vendor = "apple"))]
    let length = unsafe { libc::fgetxattr(fd, name, value, size) };
    target.truncate(usize::try_from(length).ok()?);
    String::from_utf8(target).ok()
}

fn set_mark(file: &File, target: &str) -> Result<()> {
    let (fd, name, value, size) = (file.as_raw_fd(), MARK.as_ptr(), target.as_ptr().cast(), target.len());
    // SAFETY: a NUL-terminated name, and a value as long as it says.
    #[cfg(target_vendor = "apple")]
    return done(unsafe { libc::fsetxattr(fd, name, value, size, 0, 0) });
    #[cfg(not(target_vendor = "apple"))]
    done(unsafe { libc::fsetxattr(fd, name, value, size, 0) })
}

impl Dir {
    /// The target a marked file stands for; None for anything else.
    pub(super) fn marked(&self, name: impl AsRef<OsStr>) -> Option<String> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        mark_of(&File::from(openat(self.fd(), &c(name).ok()?, flags, 0).ok()?))
    }

    pub(super) fn make_marked(&self, target: &str, name: &OsStr) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut file = self.open(name, &Open { write: true, create: true, exclusive: true, mode: 0o600, ..Default::default() })?;
        // (for whoever looks at it on the host)
        std::io::Write::write_all(&mut file, target.as_bytes())?;
        set_mark(&file, target)?;
        file.set_permissions(std::fs::Permissions::from_mode(MARKED_MODE))
    }

    /// The share's folder itself, the only one opened by a path.
    pub fn open_root(path: &Path) -> Result<Dir> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        Ok(Dir(Arc::new(openat(libc::AT_FDCWD, &path, FOLDER, 0)?)))
    }

    fn fd(&self) -> i32 {
        self.0.as_raw_fd()
    }

    /// The folder `names` lead to from this one, each a folder and none a link.
    pub fn walk(&self, names: &[impl AsRef<OsStr>]) -> Result<Dir> {
        #[cfg(target_os = "linux")]
        if names.len() > 1 {
            if let Some(opened) = openat2(self.fd(), names.iter().map(|name| name.as_ref().as_bytes()).collect::<Vec<_>>().join(&b'/')) {
                return Ok(Dir(Arc::new(opened?)));
            }
        }
        self.walk_each(names)
    }

    /// `walk`, a folder at a time.
    pub(super) fn walk_each(&self, names: &[impl AsRef<OsStr>]) -> Result<Dir> {
        let mut dir = self.clone();
        for name in names {
            let name = c(name)?;
            let opened = openat(dir.fd(), &name, FOLDER | libc::O_NOFOLLOW, 0);
            // A folder that may be passed through but not read: O_SEARCH.
            #[cfg(target_vendor = "apple")]
            let opened = match opened {
                Err(error) if error.raw_os_error() == Some(libc::EACCES) => {
                    openat(dir.fd(), &name, 0x4000_0000 | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW, 0)
                }
                opened => opened,
            };
            dir = Dir(Arc::new(opened?));
        }
        Ok(dir)
    }

    pub fn stat_itself(&self, name: impl AsRef<OsStr>) -> Result<Stat> {
        let name = c(name)?;
        // SAFETY: a NUL-terminated name, and a zeroed structure that fstatat fills.
        let stat = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            done(libc::fstatat(self.fd(), name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW))?;
            stat
        };
        let time = |sec: i64, nsec: i64| if sec < 0 { (0, 0) } else { (sec as u64, nsec as u32) };
        Ok(Stat {
            mode: stat.st_mode as u32,
            size: stat.st_size as u64,
            may_be_marked: looks_marked(stat.st_mode as u32, stat.st_size as u64),
            nlink: stat.st_nlink as u32,
            atime: time(stat.st_atime as i64, stat.st_atime_nsec as i64),
            mtime: time(stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        })
    }

    /// Opens a regular file, and nothing else: a FIFO or a device of the host is not the guest's
    /// to open (O_NONBLOCK: nor may opening one wait).
    pub fn open(&self, name: impl AsRef<OsStr>, how: &Open) -> Result<File> {
        let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        flags |= match (how.read, how.write) {
            (true, true) => libc::O_RDWR,
            (false, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };
        for (set, flag) in [
            (how.append, libc::O_APPEND),
            (how.truncate, libc::O_TRUNC),
            (how.create, libc::O_CREAT),
            (how.create && how.exclusive, libc::O_EXCL),
        ] {
            if set {
                flags |= flag;
            }
        }
        let file = File::from(openat(self.fd(), &c(name)?, flags, how.mode)?);
        let metadata = file.metadata()?;
        let kind = metadata.file_type();
        match () {
            _ if Stat::of(&metadata).may_be_marked && mark_of(&file).is_some() => Err(Error::from_raw_os_error(libc::ELOOP)),
            _ if kind.is_file() => Ok(file),
            _ if kind.is_dir() => Err(Error::from_raw_os_error(libc::EISDIR)),
            _ => Err(Error::from_raw_os_error(libc::EACCES)),
        }
    }

    pub fn mkdir(&self, name: impl AsRef<OsStr>, mode: u32) -> Result<()> {
        let name = c(name)?;
        // SAFETY: a NUL-terminated name, here and in the calls below.
        done(unsafe { libc::mkdirat(self.fd(), name.as_ptr(), mode as libc::mode_t) })
    }

    /// `folder` (whether it leads to one) matters on Windows only.
    pub fn symlink(&self, target: &str, name: impl AsRef<OsStr>, _folder: bool) -> Result<()> {
        let (target, name) = (c(target)?, c(name)?);
        done(unsafe { libc::symlinkat(target.as_ptr(), self.fd(), name.as_ptr()) })
    }

    pub fn link_itself(&self, name: impl AsRef<OsStr>) -> Result<String> {
        let name = c(name)?;
        let mut target = vec![0u8; 4096];
        loop {
            // SAFETY: the buffer is as long as it says.
            let read = unsafe { libc::readlinkat(self.fd(), name.as_ptr(), target.as_mut_ptr().cast(), target.len()) };
            if read < 0 {
                return Err(Error::last_os_error());
            }
            if (read as usize) < target.len() {
                target.truncate(read as usize);
                return Ok(String::from_utf8_lossy(&target).into_owned());
            }
            target.resize(target.len() * 2, 0);
        }
    }

    pub fn unlink(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = c(name)?;
        done(unsafe { libc::unlinkat(self.fd(), name.as_ptr(), 0) })
    }

    pub fn rmdir(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = c(name)?;
        done(unsafe { libc::unlinkat(self.fd(), name.as_ptr(), libc::AT_REMOVEDIR) })
    }

    pub fn rename(&self, from: impl AsRef<OsStr>, to_dir: &Dir, to: impl AsRef<OsStr>) -> Result<()> {
        let (from, to) = (c(from)?, c(to)?);
        done(unsafe { libc::renameat(self.fd(), from.as_ptr(), to_dir.fd(), to.as_ptr()) })
    }

    /// Permissions (07777). A link has none of its own: an error on Linux.
    pub fn set_mode(&self, name: impl AsRef<OsStr>, mode: u32) -> Result<()> {
        let name = c(name)?;
        let mode = (mode & 0o7777) as libc::mode_t;
        let set = done(unsafe { libc::fchmodat(self.fd(), name.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) });
        // glibc before 2.32 does not know the flag: what it does since, by /proc.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if set.as_ref().is_err_and(|error| matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL))) {
            return chmod_by_proc(self.fd(), &name, mode);
        }
        set
    }

    pub fn set_times(&self, name: impl AsRef<OsStr>, atime: SetTime, mtime: SetTime) -> Result<()> {
        let spec = |time: SetTime| match time {
            SetTime::Omit => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT as _ },
            SetTime::Now => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW as _ },
            SetTime::At(sec, nsec) => libc::timespec { tv_sec: sec as _, tv_nsec: nsec as _ },
        };
        let times = [spec(atime), spec(mtime)];
        let name = c(name)?;
        // SAFETY: two timespecs, which utimensat only reads.
        done(unsafe { libc::utimensat(self.fd(), name.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })
    }

    /// What is in it, `.` and `..` aside.
    pub fn entries(&self) -> Result<Vec<(OsString, Kind)>> {
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                // SAFETY: the stream fdopendir gave.
                unsafe { libc::closedir(self.0) };
            }
        }
        let own = openat(self.fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0)?;
        // SAFETY: a descriptor of a folder; the stream owns it from then on.
        let stream = unsafe { libc::fdopendir(own.as_raw_fd()) };
        if stream.is_null() {
            return Err(Error::last_os_error());
        }
        std::mem::forget(own);
        let stream = Stream(stream);
        let mut names = Vec::new();
        loop {
            // SAFETY: errno is this thread's; readdir's entry is read before the next call.
            let (name, kind) = unsafe {
                clear_errno();
                let entry = libc::readdir(stream.0);
                if entry.is_null() {
                    let error = Error::last_os_error();
                    return if error.raw_os_error() == Some(0) { Ok(names) } else { Err(error) };
                }
                (CStr::from_ptr((*entry).d_name.as_ptr()), (*entry).d_type)
            };
            if name != c"." && name != c".." {
                let name = OsStr::from_bytes(name.to_bytes()).to_os_string();
                let kind = match kind {
                    libc::DT_DIR => Kind::Folder,
                    libc::DT_LNK => Kind::Link,
                    // (some file systems do not say; one that is gone since is nothing)
                    libc::DT_UNKNOWN => match self.stat_itself(&name).map(|stat| stat.mode & S_IFMT) {
                        Ok(S_IFDIR) => Kind::Folder,
                        Ok(S_IFLNK) => Kind::Link,
                        _ => Kind::Other,
                    },
                    _ => Kind::Other,
                };
                names.push((name, kind));
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn chmod_by_proc(dir: i32, name: &CStr, mode: libc::mode_t) -> Result<()> {
    let file = File::from(openat(dir, name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0)?);
    if file.metadata()?.file_type().is_symlink() {
        return Err(Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    // SAFETY: a NUL-terminated path; the descriptor it names is open until the end.
    done(unsafe { libc::chmod(path.as_ptr(), mode) })
}

pub fn version(file: &File) -> Option<Version> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().ok()?;
    let ns = |s: i64, ns: i64| i128::from(s) * 1_000_000_000 + i128::from(ns);
    Some(Version {
        id: (metadata.dev(), metadata.ino()),
        size: metadata.len(),
        modified: ns(metadata.mtime(), metadata.mtime_nsec()),
        changed: ns(metadata.ctime(), metadata.ctime_nsec()),
    })
}

pub fn now() -> i128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos() as i128)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn chmod_without_the_flag() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("collabo-share-dir-chmod-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("f"), "").unwrap();
    std::os::unix::fs::symlink("f", base.join("l")).unwrap();
    let dir = Dir::open_root(&base).unwrap();
    chmod_by_proc(dir.fd(), c"f", 0o640).unwrap();
    assert!(chmod_by_proc(dir.fd(), c"l", 0o777).is_err());
    assert_eq!(std::fs::metadata(base.join("f")).unwrap().permissions().mode() & 0o7777, 0o640);
    std::fs::remove_dir_all(base).unwrap();
}

unsafe fn clear_errno() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let errno = libc::__errno_location();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let errno = libc::__error();
    *errno = 0;
}

const _: () = assert!(libc::S_IFMT as u32 == S_IFMT);
