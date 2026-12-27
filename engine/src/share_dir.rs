//! A folder of the host shared with the guest, held open: everything in it is reached from that
//! handle, one folder at a time, and never through a symbolic link.
//!
//! A path cannot say "inside the share": the host resolves it anew at each call, and whatever
//! changes the folder meanwhile (the guest itself, through a node it still holds; another mount
//! of the same folder; a program of the host) may have put a link where a folder was. So no path
//! goes to the host here. A folder is a handle ([`Dir`]); a file is one plain name in it, and
//! every operation on it refuses to follow a link at that name (or works on the link itself).
//! What a handle stands for cannot be swapped: at worst it is a folder moved elsewhere since.
//!
//! Linux walks with one `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`) where the kernel has
//! it, else, as macOS, with an `openat(O_NOFOLLOW)` per folder; Windows with an `NtCreateFile`
//! relative to the parent's handle per folder, the reparse point itself opened and looked at.
//!
//! A symbolic link that leads out of the share is kept as a *marked file*: a small regular file
//! whose mark (an extended attribute; a stream on Windows) is the link's target. The guest sees
//! a link; a program of the host finds nothing to follow. fs.rs decides which links those are.
use std::ffi::{OsStr, OsString};
use std::io::{Error, ErrorKind, Result};

#[cfg(unix)]
#[path = "share_dir/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "share_dir/windows.rs"]
mod imp;

pub use imp::Dir;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// The name of a [`Dir`] itself, for `stat`, `set_mode` and `set_times`. The guest cannot give it
/// (fs.rs `validate_name`).
pub const ITSELF: &str = ".";

/// What a file is, by `lstat` (times: seconds and nanoseconds since the epoch, 0 before it).
#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub mode: u32,
    pub size: u64,
    pub nlink: u32,
    pub atime: (u64, u32),
    pub mtime: (u64, u32),
    /// It looks as marked files do, at a glance: the mark itself decides.
    may_be_marked: bool,
}

/// Which file an open file is and when it last changed, in ns since 1970 (Windows: 1601). `changed` is
/// what no program sets: the inode's ctime, NTFS's ChangeTime.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Version {
    pub id: (u64, u64),
    pub size: u64,
    pub modified: i128,
    pub changed: i128,
}

impl Version {
    /// None where the file system does not tell.
    pub fn of(file: &std::fs::File) -> Option<Version> {
        imp::version(file).filter(|version| version.changed != 0)
    }

    /// Whether a later change is sure to give another `changed`: clocks are coarse (FAT's: 2 s), and
    /// one ahead of ours (a server's) tells nothing.
    pub fn settled(&self) -> bool {
        imp::now() - self.changed > 3_000_000_000
    }
}

/// What a folder's entry is, as far as looking for links goes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Folder,
    Link,
    Other,
}

/// The longest target of a link (Linux's PATH_MAX, its NUL aside).
const LONGEST_TARGET: usize = 4095;

/// `Dir` as the guest is to see it; what is really there: `stat_itself`, `link_itself`.
impl Dir {
    pub fn stat(&self, name: impl AsRef<OsStr>) -> Result<Stat> {
        let stat = self.stat_itself(&name)?;
        if stat.may_be_marked {
            if let Some(target) = self.marked(&name) {
                return Ok(Stat { mode: S_IFLNK | 0o777, size: target.len() as u64, nlink: 1, ..stat });
            }
        }
        Ok(stat)
    }

    pub fn read_link(&self, name: impl AsRef<OsStr>) -> Result<String> {
        self.link_itself(&name).or_else(|error| self.marked(&name).ok_or(error))
    }

    /// A link as a marked file. An error where the file system has no place for the mark.
    pub fn mark_link(&self, target: &str, name: impl AsRef<OsStr>) -> Result<()> {
        if target.is_empty() || target.len() > LONGEST_TARGET {
            return Err(ErrorKind::InvalidInput.into());
        }
        let made = self.make_marked(target, name.as_ref());
        match &made {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => return made,
            Ok(()) if self.stat(&name).is_ok_and(|stat| stat.is_symlink()) => return made,
            _ => {}
        }
        let _ = self.unlink(&name);
        Err(match made {
            Err(error) if error.kind() == ErrorKind::StorageFull => error,
            _ => Error::from(ErrorKind::PermissionDenied),
        })
    }

    /// The names in it, `.` and `..` aside.
    pub fn names(&self) -> Result<Vec<OsString>> {
        Ok(self.entries()?.into_iter().map(|(name, _)| name).collect())
    }
}

impl Stat {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    /// Of a file that is open. Unix permissions where the platform has them; elsewhere the
    /// read-only flag decides.
    pub fn of(metadata: &std::fs::Metadata) -> Stat {
        #[cfg(unix)]
        let (mode, nlink) = {
            use std::os::unix::fs::MetadataExt;
            (metadata.mode(), metadata.nlink() as u32)
        };
        #[cfg(not(unix))]
        let (mode, nlink) = {
            let permissions = if metadata.permissions().readonly() { 0o555 } else { 0o755 };
            let kind = metadata.file_type();
            if kind.is_symlink() {
                (S_IFLNK | 0o777, 1)
            } else if kind.is_dir() {
                (S_IFDIR | permissions, 2)
            } else {
                (S_IFREG | permissions, 1)
            }
        };
        let since = |time: std::io::Result<std::time::SystemTime>| {
            let since = time.ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
            (since.as_secs(), since.subsec_nanos())
        };
        #[cfg(unix)]
        let may_be_marked = imp::looks_marked(mode, metadata.len());
        #[cfg(windows)]
        let may_be_marked = imp::looks_marked(metadata);
        Stat { mode, nlink, may_be_marked, size: metadata.len(), atime: since(metadata.accessed()), mtime: since(metadata.modified()) }
    }
}

/// How to open a file.
#[derive(Clone, Copy, Debug, Default)]
pub struct Open {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub truncate: bool,
    pub create: bool,
    /// With `create`: only if it is not there.
    pub exclusive: bool,
    /// The permissions of a file it creates (Windows has none to give).
    #[cfg_attr(windows, allow(dead_code))]
    pub mode: u32,
}

/// A time to set: left as it is, the host's now, or the one given (seconds and nanoseconds since
/// the epoch).
#[derive(Clone, Copy, Debug)]
pub enum SetTime {
    Omit,
    Now,
    At(u64, u32),
}

impl SetTime {
    /// As std has it; an error for one it cannot hold.
    pub fn time(self) -> std::io::Result<Option<std::time::SystemTime>> {
        match self {
            SetTime::Omit => Ok(None),
            SetTime::Now => Ok(Some(std::time::SystemTime::now())),
            SetTime::At(sec, nsec) => std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(sec))
                .and_then(|time| time.checked_add(std::time::Duration::from_nanos(nsec as u64)))
                .map(Some)
                .ok_or_else(|| std::io::ErrorKind::InvalidInput.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn folder(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("collabo-share-dir-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("share")).unwrap();
        path.canonicalize().unwrap()
    }

    const READ: Open = Open { read: true, write: false, append: false, truncate: false, create: false, exclusive: false, mode: 0 };

    #[test]
    fn files_and_folders() {
        let base = folder("files");
        let root = Dir::open_root(&base.join("share")).unwrap();
        root.mkdir("a", 0o755).unwrap();
        let a = root.walk(&["a"]).unwrap();
        a.mkdir("b", 0o755).unwrap();
        let b = root.walk(&["a", "b"]).unwrap();
        let write = Open { write: true, create: true, exclusive: true, mode: 0o644, ..Default::default() };
        b.open("한 글.txt", &write).unwrap().write_all(b"hello").unwrap();
        assert_eq!(b.open("한 글.txt", &write).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        let stat = b.stat("한 글.txt").unwrap();
        assert!(stat.is_file() && stat.size == 5 && b.stat(ITSELF).unwrap().is_dir());
        b.open("한 글.txt", &Open { write: true, append: true, ..Default::default() }).unwrap().write_all(b"!").unwrap();
        let mut text = String::new();
        b.open("한 글.txt", &READ).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello!");
        b.open("한 글.txt", &Open { write: true, truncate: true, ..Default::default() }).unwrap();
        assert_eq!(b.stat("한 글.txt").unwrap().size, 0);
        b.set_times("한 글.txt", SetTime::Omit, SetTime::At(1_600_000_000, 123_456_700)).unwrap();
        assert_eq!(b.stat("한 글.txt").unwrap().mtime, (1_600_000_000, 123_456_700));
        b.set_times(ITSELF, SetTime::Now, SetTime::At(1_500_000_000, 0)).unwrap();
        assert_eq!(b.stat(ITSELF).unwrap().mtime.0, 1_500_000_000);
        // a folder is no file, nor the other way round
        assert!(a.open("b", &READ).is_err() && a.unlink("b").is_err() && b.rmdir("한 글.txt").is_err());
        assert!(root.walk(&["a", "b", "한 글.txt"]).is_err());
        // renames, over a file too
        b.open("x", &write).unwrap();
        b.rename("한 글.txt", &a, "x").unwrap();
        a.rename("x", &b, "x").unwrap();
        assert_eq!((a.names().unwrap(), b.names().unwrap()), (vec!["b".into()], vec!["x".into()]));
        assert!(a.rmdir("b").is_err());
        b.unlink("x").unwrap();
        drop(b);
        a.rmdir("b").unwrap();
        for n in 0..500 {
            a.open(&format!("{n}-{}", "n".repeat(100)), &write).unwrap();
        }
        assert_eq!(a.names().unwrap().len(), 500);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A link to `target`, a folder or a file; false where this user may not make one (Windows).
    fn link(dir: &Dir, target: &str, name: &str, folder: bool) -> bool {
        match dir.symlink(target, name, folder) {
            Ok(()) => true,
            Err(error) if cfg!(windows) => {
                eprintln!("no symbolic links here ({error}): not tested");
                false
            }
            Err(error) => panic!("{error}"),
        }
    }

    #[test]
    fn links_are_never_followed() {
        let base = folder("links");
        std::fs::create_dir(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/secret"), "secret").unwrap();
        let root = Dir::open_root(&base.join("share")).unwrap();
        let up = if cfg!(windows) { r"..\outside" } else { "../outside" };
        let secret = if cfg!(windows) { r"..\outside\secret" } else { "../outside/secret" };
        if !link(&root, up, "d", true) || !link(&root, secret, "f", false) || !link(&root, "nowhere", "dangling", false) {
            return;
        }
        assert!(root.stat("d").unwrap().is_symlink() && root.stat("f").unwrap().is_symlink());
        assert_eq!((root.read_link("d").unwrap(), root.read_link("f").unwrap()), (up.to_string(), secret.to_string()));
        assert!(root.walk(&["d"]).is_err() && root.walk(&["d", "secret"]).is_err());
        for how in [
            READ,
            Open { write: true, ..Default::default() },
            Open { write: true, truncate: true, ..Default::default() },
            Open { write: true, create: true, truncate: true, mode: 0o644, ..Default::default() },
        ] {
            assert!(root.open("f", &how).is_err() && root.open("d", &how).is_err() && root.open("dangling", &how).is_err(), "{how:?}");
        }
        let before = std::fs::metadata(base.join("outside/secret")).unwrap();
        let _ = root.set_mode("f", 0o777);
        let _ = root.set_times("f", SetTime::At(1, 0), SetTime::At(1, 0));
        let after = std::fs::metadata(base.join("outside/secret")).unwrap();
        assert_eq!((before.permissions(), before.modified().unwrap()), (after.permissions(), after.modified().unwrap()));
        assert_eq!(std::fs::read(base.join("outside/secret")).unwrap(), b"secret");
        assert!(!base.join("share/nowhere").exists());
        root.rename("f", &root, "g").unwrap();
        root.unlink("g").unwrap();
        assert!(base.join("outside/secret").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn marked_files_are_links() {
        let base = folder("marked");
        let root = Dir::open_root(&base.join("share")).unwrap();
        if let Err(error) = root.mark_link("../outside/x", "l") {
            eprintln!("no marks on this file system ({error}): not tested");
            return;
        }
        assert!(std::fs::symlink_metadata(base.join("share/l")).unwrap().is_file());
        assert!(root.stat("l").unwrap().is_symlink() && root.stat("l").unwrap().size == 12);
        assert_eq!(root.read_link("l").unwrap(), "../outside/x");
        for how in [READ, Open { write: true, create: true, truncate: true, ..Default::default() }] {
            assert!(root.open("l", &how).is_err());
        }
        assert!(root.walk(&["l"]).is_err());
        assert_eq!(root.mark_link("y", "l").unwrap_err().kind(), ErrorKind::AlreadyExists);
        root.set_times("l", SetTime::Omit, SetTime::At(1_000_000_000, 0)).unwrap();
        root.rename("l", &root, "한").unwrap();
        assert_eq!((root.read_link("한").unwrap(), root.stat("한").unwrap().mtime.0), ("../outside/x".to_string(), 1_000_000_000));
        // one that only looks like it
        let file = root.open("f", &Open { write: true, create: true, mode: 0o644, ..Default::default() }).unwrap();
        (&file).write_all(b"text").unwrap();
        root.set_mode("f", 0o444).unwrap();
        assert!(root.stat("f").unwrap().is_file() && root.read_link("f").is_err() && root.open("f", &READ).is_ok());
        root.unlink("한").unwrap();
        assert!(root.stat("한").is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Another thread keeps swapping a folder for a link out of the share: whatever is reached
    /// through that name is the folder's, never what is outside.
    #[test]
    fn a_folder_swapped_for_a_link_leads_nowhere() {
        let base = folder("race");
        std::fs::create_dir_all(base.join("outside/sub")).unwrap();
        std::fs::write(base.join("outside/sub/f"), "outside").unwrap();
        let root = Dir::open_root(&base.join("share")).unwrap();
        root.mkdir("real", 0o755).unwrap();
        root.walk(&["real"]).unwrap().mkdir("sub", 0o755).unwrap();
        std::fs::write(base.join("share/real/sub/f"), "inside").unwrap();
        if !link(&root, if cfg!(windows) { r"..\outside" } else { "../outside" }, "link", true) {
            return;
        }
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (mut inside, mut refused) = (0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = root.rename("real", &root, "d");
                    let _ = root.rename("d", &root, "real");
                    let _ = root.rename("link", &root, "d");
                    let _ = root.rename("d", &root, "link");
                }
            });
            let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < until {
                // (both ways to walk, by turns)
                let sub = if (inside + refused) % 2 == 0 { root.walk(&["d", "sub"]) } else { root.walk_each(&["d", "sub"]) };
                let read = sub.and_then(|sub| {
                    assert!(!sub.names().unwrap_or_default().contains(&"planted".into()));
                    let _ = sub.open("planted", &Open { write: true, create: true, mode: 0o644, ..Default::default() });
                    let _ = sub.unlink("planted");
                    let mut text = String::new();
                    sub.open("f", &READ)?.read_to_string(&mut text)?;
                    Ok(text)
                });
                match read {
                    Ok(text) => {
                        assert_eq!(text, "inside");
                        inside += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert!(inside > 0 && refused > 0, "the race was not run: {inside} read, {refused} refused");
        assert_eq!(std::fs::read_dir(base.join("outside/sub")).unwrap().count(), 1);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn what_is_no_regular_file_is_not_opened() {
        let base = folder("fifo");
        let path = std::ffi::CString::new(base.join("share/pipe").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let root = Dir::open_root(&base.join("share")).unwrap();
        // (an open that waited for the other end would hang here)
        assert!(root.open("pipe", &READ).is_err() && root.open("pipe", &Open { read: true, write: true, ..Default::default() }).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Deeper than a path can be long (PATH_MAX): the walk goes on folder by folder.
    #[cfg(unix)]
    #[test]
    fn deeper_than_a_path() {
        let base = folder("deep");
        let root = Dir::open_root(&base.join("share")).unwrap();
        let name = "n".repeat(200);
        let mut names: Vec<&str> = Vec::new();
        for _ in 0..30 {
            root.walk(&names).unwrap().mkdir(&name, 0o755).unwrap();
            names.push(&name);
        }
        assert!(root.walk(&names).unwrap().stat(ITSELF).unwrap().is_dir());
        while names.pop().is_some() {
            root.walk(&names).unwrap().rmdir(&name).unwrap();
        }
        std::fs::remove_dir_all(base).unwrap();
    }
}
