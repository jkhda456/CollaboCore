//! virtio-fs (device id 26): a folder of the host mounted inside the guest.
//!
//! The guest speaks FUSE over the virtqueue; this is the server. The wire structs mirror
//! `include/uapi/linux/fuse.h` of the kernel this ships with, little-endian throughout, and
//! the port follows the host JavaScript `virtio/fs.ts` — including its rule that the guest
//! resolves paths one component at a time, so a symlink is handed back as a symlink and is
//! never followed on the host.
//!
//! A node is a name in its parent node, not a path: a request walks from the share's own handle
//! down those names, and no step of it follows a link (share_dir.rs). So a folder that was moved
//! takes everything under it along, and a link put where something else was leads nowhere,
//! whoever put it there: this guest, another mount of the same folder, a program of the host.
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Result};
use wasmtime::SharedMemory;

pub(crate) use crate::share_dir::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::limits::DiskWrites;
use crate::share_dir::{Dir, Kind, Open, SetTime, Stat, Version, ITSELF};
use crate::virtio::{write_bytes, Chain, Device, Queue};

const IN_HEADER_SIZE: usize = 40;
pub(crate) const OUT_HEADER_SIZE: usize = 16;
pub(crate) const ATTR_SIZE: usize = 88;
pub(crate) const ENTRY_OUT_SIZE: usize = 40 + ATTR_SIZE;
pub(crate) const ATTR_OUT_SIZE: usize = 16 + ATTR_SIZE;
pub(crate) const OPEN_OUT_SIZE: usize = 16;
const INIT_OUT_SIZE: usize = 64;
const WRITE_OUT_SIZE: usize = 8;
pub(crate) const STATFS_OUT_SIZE: usize = 80;

pub(crate) const OP_LOOKUP: u32 = 1;
pub(crate) const OP_FORGET: u32 = 2;
pub(crate) const OP_GETATTR: u32 = 3;
pub(crate) const OP_SETATTR: u32 = 4;
pub(crate) const OP_READLINK: u32 = 5;
pub(crate) const OP_SYMLINK: u32 = 6;
pub(crate) const OP_MKDIR: u32 = 9;
pub(crate) const OP_UNLINK: u32 = 10;
pub(crate) const OP_RMDIR: u32 = 11;
pub(crate) const OP_RENAME: u32 = 12;
pub(crate) const OP_OPEN: u32 = 14;
pub(crate) const OP_READ: u32 = 15;
pub(crate) const OP_WRITE: u32 = 16;
pub(crate) const OP_STATFS: u32 = 17;
pub(crate) const OP_RELEASE: u32 = 18;
pub(crate) const OP_FSYNC: u32 = 20;
pub(crate) const OP_FLUSH: u32 = 25;
pub(crate) const OP_INIT: u32 = 26;
pub(crate) const OP_OPENDIR: u32 = 27;
pub(crate) const OP_READDIR: u32 = 28;
pub(crate) const OP_RELEASEDIR: u32 = 29;
pub(crate) const OP_FSYNCDIR: u32 = 30;
pub(crate) const OP_ACCESS: u32 = 34;
pub(crate) const OP_CREATE: u32 = 35;
pub(crate) const OP_INTERRUPT: u32 = 36;
pub(crate) const OP_DESTROY: u32 = 38;
pub(crate) const OP_BATCH_FORGET: u32 = 42;

const INIT_ASYNC_READ: u32 = 1;
const INIT_BIG_WRITES: u32 = 1 << 5;
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
const INIT_AUTO_INVAL_DATA: u32 = 1 << 12;
const INIT_MAX_PAGES: u32 = 1 << 22;
const INIT_EXT: u32 = 1 << 30;

const SETATTR_MODE: u32 = 1;
const SETATTR_SIZE: u32 = 1 << 3;
const SETATTR_ATIME: u32 = 1 << 4;
const SETATTR_MTIME: u32 = 1 << 5;
const SETATTR_FH: u32 = 1 << 6;
const SETATTR_ATIME_NOW: u32 = 1 << 7;
const SETATTR_MTIME_NOW: u32 = 1 << 8;


pub(crate) const ENOENT: i32 = 2;
pub(crate) const EIO: i32 = 5;
pub(crate) const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
pub(crate) const ENOTDIR: i32 = 20;
pub(crate) const EISDIR: i32 = 21;
pub(crate) const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
pub(crate) const EROFS: i32 = 30;
const EXDEV: i32 = 18;
#[cfg(unix)]
const EOPNOTSUPP: i32 = 95;
const ENAMETOOLONG: i32 = 36;
const ENOTEMPTY: i32 = 39;
const ELOOP: i32 = 40;
pub(crate) const ENOSYS: i32 = 38;

/// A failure the guest should see as an errno rather than a broken device.
#[derive(Debug)]
pub(crate) struct FsError(pub(crate) i32);

pub(crate) type FsResult<T> = std::result::Result<T, FsError>;

impl From<std::io::Error> for FsError {
    fn from(error: std::io::Error) -> FsError {
        use std::io::ErrorKind::*;
        FsError(match error.kind() {
            NotFound => ENOENT,
            PermissionDenied => EACCES,
            AlreadyExists => EEXIST,
            InvalidInput => EINVAL,
            IsADirectory => EISDIR,
            NotADirectory => ENOTDIR,
            DirectoryNotEmpty => ENOTEMPTY,
            ReadOnlyFilesystem => EROFS,
            StorageFull => ENOSPC,
            Unsupported => ENOSYS,
            CrossesDevices => EXDEV,
            ResourceBusy => 16,
            // (Windows: a name with a character it does not take)
            InvalidFilename => if cfg!(windows) { EINVAL } else { ENAMETOOLONG },
            // (macOS has another number for it)
            #[cfg(unix)]
            _ if error.raw_os_error() == Some(libc::ELOOP) => ELOOP,
            _ => match error.raw_os_error() {
                Some(code) if code > 0 => code,
                _ => EIO,
            },
        })
    }
}

/// Reads little-endian fields out of a request.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    pub(crate) fn take(&mut self, length: usize) -> FsResult<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or(FsError(EINVAL))?;
        let slice = self.bytes.get(self.at..end).ok_or(FsError(EINVAL))?;
        self.at = end;
        Ok(slice)
    }

    pub(crate) fn u32(&mut self) -> FsResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(crate) fn u64(&mut self) -> FsResult<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub(crate) fn skip(&mut self, length: usize) -> FsResult<()> {
        self.take(length).map(|_| ())
    }

    /// The next NUL-terminated string, as FUSE writes path components.
    pub(crate) fn cstring(&mut self) -> FsResult<String> {
        let rest = self.bytes.get(self.at..).ok_or(FsError(EINVAL))?;
        let end = rest.iter().position(|byte| *byte == 0).ok_or(FsError(EINVAL))?;
        let text = std::str::from_utf8(&rest[..end]).map_err(|_| FsError(EINVAL))?.to_string();
        self.at += end + 1;
        Ok(text)
    }
}

/// Builds a response payload (everything after `fuse_out_header`).
#[derive(Default)]
pub(crate) struct Writer {
    pub(crate) bytes: Vec<u8>,
}

impl Writer {
    pub(crate) fn u32(&mut self, value: u32) -> &mut Writer {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn u64(&mut self, value: u64) -> &mut Writer {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn i32(&mut self, value: i32) -> &mut Writer {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn u16(&mut self, value: u16) -> &mut Writer {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) -> &mut Writer {
        self.bytes.extend_from_slice(value);
        self
    }

    pub(crate) fn zeros(&mut self, length: usize) -> &mut Writer {
        self.bytes.resize(self.bytes.len() + length, 0);
        self
    }

    /// FUSE dirents are padded to a multiple of 8 bytes.
    pub(crate) fn pad8(&mut self) {
        let padding = self.bytes.len().wrapping_neg() & 7;
        self.zeros(padding);
    }
}

/// What the guest is told about a file.
pub(crate) struct Attributes {
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) nlink: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) rdev: u32,
    pub(crate) atime: (u64, u32),
    pub(crate) mtime: (u64, u32),
    pub(crate) ctime: (u64, u32),
}

impl Attributes {
    fn of(ino: u64, stat: &Stat) -> Attributes {
        Attributes {
            ino,
            size: stat.size,
            mode: stat.mode,
            nlink: stat.nlink,
            // the guest runs as root, and the host's ids mean nothing to it
            uid: 0,
            gid: 0,
            rdev: 0,
            atime: stat.atime,
            mtime: stat.mtime,
            ctime: stat.mtime,
        }
    }
}

pub(crate) fn write_attr(out: &mut Writer, attributes: &Attributes) {
    out.u64(attributes.ino)
        .u64(attributes.size)
        .u64(attributes.size.div_ceil(512))
        .u64(attributes.atime.0)
        .u64(attributes.mtime.0)
        .u64(attributes.ctime.0)
        .u32(attributes.atime.1)
        .u32(attributes.mtime.1)
        .u32(attributes.ctime.1)
        .u32(attributes.mode)
        .u32(attributes.nlink)
        .u32(attributes.uid)
        .u32(attributes.gid)
        .u32(attributes.rdev)
        .u32(4096) // blksize
        .u32(0); // flags
}

pub(crate) fn dirent_type(mode: u32) -> u32 {
    match mode & S_IFMT {
        0o010000 => 1,
        0o020000 => 2,
        S_IFDIR => 4,
        0o060000 => 6,
        S_IFREG => 8,
        S_IFLNK => 10,
        0o140000 => 12,
        _ => 8,
    }
}

/// A path component from the guest. Anything that could step outside the share is refused.
fn validate_name(name: &str) -> FsResult<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(FsError(EINVAL));
    }
    // (a ':' would name a stream of a file, or a drive)
    if cfg!(windows) && name.contains(['\\', ':']) {
        return Err(FsError(EINVAL));
    }
    Ok(name)
}

/// One file or directory the guest knows about, addressed by its FUSE node id: `name` in the
/// node `parent` (the root, 1, is its own parent and has no name).
struct NodeRecord {
    name: String,
    parent: u64,
    /// No longer there: removed, or something else renamed over it. Only its open handles are
    /// left; what has its name now is another node.
    gone: bool,
    lookups: u64,
    handles: u32,
    children: u32,
    /// The file all that the guest holds of this node in its page cache is of, as of the last OPEN.
    cached: Option<Version>,
}

struct HandleRecord {
    node: u64,
    directory: bool,
    file: Option<File>,
    /// Which file it is, not only by its name (which another may have by now).
    file_id: Option<(u64, u64)>,
    /// A directory's names as its first READDIR read them, which the later ones continue: see
    /// OP_READDIR.
    listing: Option<Vec<String>>,
}

/// A host folder shared with the guest.
pub struct Share {
    /// The name the guest mounts: `mount -t virtiofs TAG /path`.
    pub tag: String,
    pub host_path: PathBuf,
    pub read_only: bool,
    /// Whether the guest may leave links on the host that lead out of the folder. Otherwise it
    /// keeps them, but as marked files (share_dir.rs), which no program of the host follows.
    pub outside_links: bool,
    /// What may be written, all shares together.
    pub limit: Option<Arc<DiskWrites>>,
}

/// Whether a link to `target`, in a folder `depth` folders below the share's, leads to something
/// in the share, however the folders on the way are arranged.
///
/// `..` may only come first, as there it goes up from where the link really is; after a name it
/// goes up from wherever that name, itself a link perhaps, leads.
fn stays_inside(target: &str, depth: usize) -> bool {
    if target.starts_with('/') || (cfg!(windows) && target.contains(['\\', ':'])) {
        return false;
    }
    let (mut up, mut named) = (0, false);
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." if named => return false,
            ".." => up += 1,
            // (Windows drops these ends, and "..  " may be "..")
            _ if cfg!(windows) && part.ends_with(['.', ' ']) => return false,
            _ => named = true,
        }
    }
    up <= depth
}

/// The virtio-fs device serving one share.
pub struct FsDevice {
    share: Share,
    /// The shared folder, held open.
    root: Dir,
    nodes: HashMap<u64, NodeRecord>,
    /// The node of a name in a parent node.
    ids: HashMap<(u64, String), u64>,
    handles: HashMap<u64, HandleRecord>,
    next_node: u64,
    next_handle: u64,
    /// Writes that came too soon for the limit (limits.rs), with their time and queue, in order.
    held: VecDeque<(Instant, u16, Chain)>,
}

/// Whether a link in `dir`, or below it, leads out of the share once `dir`, now `was` folders
/// below the share's, is only `is`. (`below`: how far down the search is.)
fn leads_out_after(dir: &Dir, was: usize, is: usize, below: usize) -> FsResult<bool> {
    if below > DEEPEST {
        return Err(FsError(ELOOP));
    }
    for (name, kind) in dir.entries()? {
        let out = match kind {
            Kind::Folder => leads_out_after(&dir.walk(&[&name])?, was + 1, is + 1, below + 1)?,
            Kind::Link => {
                let target = dir.link_itself(&name)?;
                stays_inside(&target, was) && !stays_inside(&target, is)
            }
            Kind::Other => false,
        };
        if out {
            return Ok(true);
        }
    }
    Ok(false)
}

/// How many folders down a node may be: what a guest nests deeper, it cannot use.
const DEEPEST: usize = 4096;

impl FsDevice {
    pub fn new(share: Share) -> Result<FsDevice> {
        let tag_length = share.tag.as_bytes().len();
        if tag_length == 0 || tag_length > 36 {
            bail!("a virtio-fs tag must be between 1 and 36 bytes: {:?}", share.tag);
        }
        let root = share
            .host_path
            .canonicalize()
            .map_err(|error| anyhow::anyhow!("mounting {}: {error}", share.host_path.display()))?;
        if !root.is_dir() {
            bail!("{} is not a directory", root.display());
        }

        let folder = Dir::open_root(&root).map_err(|error| anyhow::anyhow!("mounting {}: {error}", root.display()))?;

        let mut device = FsDevice {
            share: Share { host_path: root, ..share },
            root: folder,
            nodes: HashMap::new(),
            ids: HashMap::new(),
            handles: HashMap::new(),
            next_node: 2,
            next_handle: 1,
            held: VecDeque::new(),
        };
        device.nodes.insert(1, NodeRecord { name: String::new(), parent: 1, gone: false, lookups: 1, handles: 0, children: 0, cached: None });
        Ok(device)
    }

    fn node(&self, id: u64) -> FsResult<&NodeRecord> {
        self.nodes.get(&id).ok_or(FsError(ENOENT))
    }

    /// The names that lead to a node from the root.
    fn names(&self, id: u64) -> FsResult<Vec<&str>> {
        let mut names = Vec::new();
        let mut current = id;
        while current != 1 {
            let record = self.node(current)?;
            if record.gone {
                return Err(FsError(ENOENT));
            }
            if names.len() == DEEPEST {
                return Err(FsError(ELOOP));
            }
            names.push(record.name.as_str());
            current = record.parent;
        }
        names.reverse();
        Ok(names)
    }

    /// The folder a node is, opened: an error when it is none, or a link is on the way.
    fn dir(&self, id: u64) -> FsResult<Dir> {
        Ok(self.root.walk(&self.names(id)?)?)
    }

    /// Where a node is: the folder it is in, and its name there.
    fn place(&self, id: u64) -> FsResult<(Dir, &str)> {
        if id == 1 {
            return Ok((self.root.clone(), ITSELF));
        }
        let record = self.node(id)?;
        if record.gone {
            return Err(FsError(ENOENT));
        }
        Ok((self.dir(record.parent)?, &record.name))
    }

    /// An open file of a node that is gone, which is all that is left of it.
    fn left_open(&self, id: u64) -> Option<&File> {
        self.nodes.get(&id).filter(|record| record.gone)?;
        self.handles.values().filter(|handle| handle.node == id).find_map(|handle| handle.file.as_ref())
    }

    fn stat(&self, id: u64) -> FsResult<Stat> {
        if let Some(file) = self.left_open(id) {
            return Ok(Stat::of(&file.metadata()?));
        }
        let (dir, name) = self.place(id)?;
        Ok(dir.stat(name)?)
    }

    /// The node id for a name, remembering it so the guest can refer to it again.
    fn intern(&mut self, parent: u64, name: &str) -> u64 {
        let key = (parent, name.to_string());
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        let id = self.next_node;
        self.next_node += 1;
        self.ids.insert(key, id);
        self.nodes.insert(id, NodeRecord { name: name.to_string(), parent, gone: false, lookups: 0, handles: 0, children: 0, cached: None });
        if let Some(record) = self.nodes.get_mut(&parent) {
            record.children += 1;
        }
        id
    }

    /// A node is no longer at its name.
    fn detach(&mut self, id: u64) {
        if let Some(record) = self.nodes.get_mut(&id) {
            if !record.gone {
                record.gone = true;
                self.ids.remove(&(record.parent, record.name.clone()));
            }
        }
    }

    /// Drops a node the guest has forgotten, and any parent kept alive only by it.
    fn collect(&mut self, id: u64) {
        let mut current = id;
        while current != 1 {
            let Some(record) = self.nodes.get(&current) else { return };
            if record.lookups > 0 || record.handles > 0 || record.children > 0 {
                return;
            }
            let parent = record.parent;
            self.detach(current);
            self.nodes.remove(&current);
            if let Some(record) = self.nodes.get_mut(&parent) {
                record.children = record.children.saturating_sub(1);
            }
            current = parent;
        }
    }

    fn forget(&mut self, id: u64, count: u64) {
        if let Some(record) = self.nodes.get_mut(&id) {
            record.lookups = record.lookups.saturating_sub(count);
        }
        self.collect(id);
    }

    fn handle(&self, fh: u64, directory: bool) -> FsResult<&HandleRecord> {
        match self.handles.get(&fh) {
            Some(record) if record.directory == directory => Ok(record),
            _ => Err(FsError(EBADF)),
        }
    }

    fn add_handle(&mut self, node: u64, directory: bool, file: Option<File>) -> u64 {
        let fh = self.next_handle;
        self.next_handle += 1;
        let file_id = file.as_ref().and_then(Version::of).map(|version| version.id);
        self.handles.insert(fh, HandleRecord { node, directory, file, file_id, listing: None });
        if let Some(record) = self.nodes.get_mut(&node) {
            record.handles += 1;
        }
        fh
    }

    /// The open flags for `file`, just opened at the node: whether what the guest has of it in its page
    /// cache is still the file's (without FOPEN_KEEP_CACHE it drops that and reads all again). It is
    /// when the file is the one of the last OPEN and has not changed since, however it was read
    /// meanwhile. (The guest's own writes count as changes: they are the host's to order.)
    fn open_flags(&mut self, node: u64, file: &File) -> u32 {
        let now = Version::of(file).filter(Version::settled);
        // A handle of the file that had this name before goes on filling the same page cache.
        let mixed = self.handles.values().any(|open| open.node == node && open.file_id != now.map(|version| version.id));
        let Some(record) = self.nodes.get_mut(&node) else { return 0 };
        let keep = now.is_some() && record.cached == now && !mixed;
        record.cached = now.filter(|_| !mixed);
        if keep { FOPEN_KEEP_CACHE } else { 0 }
    }

    fn remove_handle(&mut self, fh: u64) {
        if let Some(record) = self.handles.remove(&fh) {
            if let Some(node) = self.nodes.get_mut(&record.node) {
                node.handles = node.handles.saturating_sub(1);
            }
            self.collect(record.node);
        }
    }

    fn writable(&self) -> FsResult<()> {
        match self.share.read_only {
            true => Err(FsError(EROFS)),
            false => Ok(()),
        }
    }

    /// Writes an entry (a node plus its attributes) for LOOKUP, MKDIR, SYMLINK and CREATE.
    fn write_entry(&mut self, out: &mut Writer, id: u64, stat: &Stat, validity: u64) {
        if let Some(record) = self.nodes.get_mut(&id) {
            record.lookups += 1;
        }
        out.u64(id).u64(1).u64(validity).u64(validity).u32(0).u32(0);
        write_attr(out, &Attributes::of(id, stat));
    }

    /// The guest's open flags, as the share allows them.
    fn how(&self, flags: u32) -> FsResult<Open> {
        const O_WRONLY: u32 = 1;
        const O_RDWR: u32 = 2;
        const O_EXCL: u32 = 0o200;
        const O_TRUNC: u32 = 0o1000;
        const O_APPEND: u32 = 0o2000;
        let access = flags & 3;
        let how = Open {
            read: access == 0 || access == O_RDWR,
            write: access == O_WRONLY || access == O_RDWR,
            append: flags & O_APPEND != 0,
            truncate: flags & O_TRUNC != 0,
            exclusive: flags & O_EXCL != 0,
            ..Default::default()
        };
        if how.write || how.truncate {
            self.writable()?;
        }
        Ok(how)
    }

    /// Makes a link in `dir`, the folder that node `parent` is.
    fn link(&self, dir: &Dir, parent: u64, name: &str, target: &str) -> FsResult<()> {
        if !self.share.outside_links && !stays_inside(target, self.names(parent)?.len()) {
            return Ok(dir.mark_link(target, name)?);
        }
        #[cfg(windows)]
        let folder = self.leads_to_folder(parent, target);
        #[cfg(not(windows))]
        let folder = false;
        match dir.symlink(target, name, folder) {
            // ERROR_PRIVILEGE_NOT_HELD: without Developer Mode, the guest has its links this way.
            Err(error) if cfg!(windows) && error.raw_os_error() == Some(1314) => Ok(dir.mark_link(target, name)?),
            result => Ok(result?),
        }
    }

    /// Renames on the host. A link moved up may lead out from there: it is marked instead. A
    /// folder with such a link in it is refused as if it were on another file system, on which
    /// `mv` and the like copy it, and so make its links anew.
    fn move_entry(&self, from: u64, old: &str, to: u64, new: &str) -> FsResult<()> {
        let (from_dir, to_dir) = (self.dir(from)?, self.dir(to)?);
        let (was, is) = (self.names(from)?.len(), self.names(to)?.len());
        if is < was && !self.share.outside_links {
            let stat = from_dir.stat_itself(old)?;
            if stat.is_dir() && leads_out_after(&from_dir.walk(&[old])?, was + 1, is + 1, 0)? {
                return Err(FsError(EXDEV));
            }
            if stat.is_symlink() {
                let target = from_dir.link_itself(old)?;
                if stays_inside(&target, was) && !stays_inside(&target, is) {
                    // (a name of its own first: what is at `new` is replaced at once)
                    let made = format!(".collabo-link-{}-{}", std::process::id(), self.next_node);
                    to_dir.mark_link(&target, &made)?;
                    if let Err(error) = to_dir.rename(&made, &to_dir, new) {
                        let _ = to_dir.unlink(&made);
                        return Err(error.into());
                    }
                    return Ok(from_dir.unlink(old)?);
                }
            }
        }
        Ok(from_dir.rename(old, &to_dir, new)?)
    }

    /// Whether a link's target is a folder of the share, which Windows wants to know of a link it
    /// makes. Looked for inside the share only: asking the host about a target the guest chose
    /// (`\\server\share`) would have it connect there.
    #[cfg(any(windows, test))]
    fn leads_to_folder(&self, parent: u64, target: &str) -> bool {
        if target.starts_with(['/', '\\']) {
            return false;
        }
        let Ok(mut names) = self.names(parent) else { return false };
        for part in target.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." => {
                    if names.pop().is_none() {
                        return false;
                    }
                }
                part if validate_name(part).is_ok() => names.push(part),
                _ => return false,
            }
        }
        self.root.walk(&names).is_ok()
    }

    /// The nodes after a rename: the one moved keeps its id, under its new name (and all below it
    /// with it, their names being in it); what it replaced is gone.
    fn renamed(&mut self, from: (u64, String), to: (u64, String)) {
        if from == to {
            return;
        }
        let moved = self.ids.get(&from).copied();
        if let Some(replaced) = self.ids.get(&to).copied() {
            self.detach(replaced);
            self.collect(replaced);
        }
        let Some(id) = moved else { return };
        // The host does not move a folder into itself; a node that says so is out of date.
        let mut above = to.0;
        while above != 1 {
            if above == id {
                self.detach(id);
                return;
            }
            above = self.nodes.get(&above).map_or(1, |record| record.parent);
        }
        self.ids.remove(&from);
        if let Some(record) = self.nodes.get_mut(&id) {
            record.name = to.1.clone();
            record.parent = to.0;
        }
        self.ids.insert(to.clone(), id);
        if from.0 != to.0 {
            if let Some(record) = self.nodes.get_mut(&to.0) {
                record.children += 1;
            }
            if let Some(record) = self.nodes.get_mut(&from.0) {
                record.children = record.children.saturating_sub(1);
            }
            self.collect(from.0);
        }
    }

    /// Handles one FUSE request, returning the payload that follows `fuse_out_header`.
    fn process(&mut self, opcode: u32, nodeid: u64, body: &mut Reader, capacity: usize) -> FsResult<Option<Writer>> {
        let mut out = Writer::default();
        let room = capacity.saturating_sub(OUT_HEADER_SIZE);
        // One second of metadata and name caching in the guest, as the JavaScript host uses.
        const VALIDITY: u64 = 1;

        match opcode {
            OP_INIT => out = init(body, 0)?,
            OP_LOOKUP => {
                let name = body.cstring()?;
                let stat = self.dir(nodeid)?.stat(validate_name(&name)?)?;
                let id = self.intern(nodeid, &name);
                self.write_entry(&mut out, id, &stat, VALIDITY);
            }
            OP_FORGET => {
                let count = body.u64()?;
                self.forget(nodeid, count);
                return Ok(None);
            }
            OP_BATCH_FORGET => {
                let count = body.u32()?;
                body.skip(4)?;
                for _ in 0..count {
                    let id = body.u64()?;
                    let lookups = body.u64()?;
                    self.forget(id, lookups);
                }
                return Ok(None);
            }
            OP_GETATTR => {
                let stat = self.stat(nodeid)?;
                out.u64(VALIDITY).u32(0).u32(0);
                write_attr(&mut out, &Attributes::of(nodeid, &stat));
            }
            OP_SETATTR => {
                let valid = body.u32()?;
                body.skip(4)?;
                let fh = body.u64()?;
                let size = body.u64()?;
                body.skip(8)?; // lock_owner
                let atime_sec = body.u64()?;
                let mtime_sec = body.u64()?;
                body.skip(8)?; // ctime
                let atime_nsec = body.u32()?;
                let mtime_nsec = body.u32()?;
                body.skip(4)?; // ctimensec
                let mode = body.u32()?;
                if valid & (SETATTR_SIZE | SETATTR_MODE | SETATTR_ATIME | SETATTR_MTIME) != 0 {
                    self.writable()?;
                }
                if valid & SETATTR_SIZE != 0 {
                    let limit = self.share.limit.clone();
                    let set_len = |file: &File| match grow(limit.as_deref(), file, size) {
                        true => Ok(file.set_len(size)?),
                        false => Err(FsError(ENOSPC)),
                    };
                    // Truncating through the handle keeps an open file's position valid.
                    if valid & SETATTR_FH != 0 {
                        set_len(self.handle(fh, false)?.file.as_ref().ok_or(FsError(EBADF))?)?;
                    } else if let Some(file) = self.left_open(nodeid) {
                        set_len(file)?;
                    } else {
                        let (dir, name) = self.place(nodeid)?;
                        set_len(&dir.open(name, &Open { write: true, ..Default::default() })?)?;
                    }
                }
                #[cfg(unix)]
                if valid & SETATTR_MODE != 0 {
                    use std::os::unix::fs::PermissionsExt;
                    // A set-id file would run as this user for the host's other users.
                    let mode = match self.stat(nodeid)? {
                        stat if stat.is_symlink() => return Err(FsError(EOPNOTSUPP)),
                        stat if stat.is_dir() => mode & 0o7777,
                        _ => mode & 0o1777,
                    };
                    match self.left_open(nodeid) {
                        Some(file) => file.set_permissions(std::fs::Permissions::from_mode(mode))?,
                        None => {
                            let (dir, name) = self.place(nodeid)?;
                            dir.set_mode(name, mode)?;
                        }
                    }
                }
                #[cfg(not(unix))]
                let _ = mode;
                // Times (utimensat, touch, cp -p, tar): the ones given, or the host's now (the
                // guest's UTIME_NOW, as the files' other times are the host's), on the file itself
                // rather than a symlink's target.
                if valid & (SETATTR_ATIME | SETATTR_MTIME) != 0 {
                    let time = |set: u32, now: u32, sec: u64, nsec: u32| match (valid & set != 0, valid & now != 0) {
                        (false, _) => SetTime::Omit,
                        (true, true) => SetTime::Now,
                        (true, false) => SetTime::At(sec, nsec),
                    };
                    let atime = time(SETATTR_ATIME, SETATTR_ATIME_NOW, atime_sec, atime_nsec);
                    let mtime = time(SETATTR_MTIME, SETATTR_MTIME_NOW, mtime_sec, mtime_nsec);
                    if let Some(file) = self.left_open(nodeid) {
                        let mut times = std::fs::FileTimes::new();
                        if let Some(time) = atime.time()? {
                            times = times.set_accessed(time);
                        }
                        if let Some(time) = mtime.time()? {
                            times = times.set_modified(time);
                        }
                        file.set_times(times)?;
                    } else {
                        let (dir, name) = self.place(nodeid)?;
                        dir.set_times(name, atime, mtime)?;
                    }
                }
                let stat = self.stat(nodeid)?;
                out.u64(VALIDITY).u32(0).u32(0);
                write_attr(&mut out, &Attributes::of(nodeid, &stat));
            }
            OP_READLINK => {
                let (dir, name) = self.place(nodeid)?;
                out.bytes(dir.read_link(name)?.as_bytes());
            }
            OP_SYMLINK => {
                self.writable()?;
                let name = body.cstring()?;
                let target = body.cstring()?;
                let dir = self.dir(nodeid)?;
                self.link(&dir, nodeid, validate_name(&name)?, &target)?;
                let stat = dir.stat(&name)?;
                let id = self.intern(nodeid, &name);
                self.write_entry(&mut out, id, &stat, VALIDITY);
            }
            OP_MKDIR => {
                self.writable()?;
                let mode = body.u32()?;
                let umask = body.u32()?;
                let name = body.cstring()?;
                let dir = self.dir(nodeid)?;
                let mode = mode & !umask & 0o7777;
                dir.mkdir(validate_name(&name)?, mode)?;
                // (what the host's own umask took off)
                let _ = dir.set_mode(&name, mode);
                let stat = dir.stat(&name)?;
                let id = self.intern(nodeid, &name);
                self.write_entry(&mut out, id, &stat, VALIDITY);
            }
            OP_UNLINK | OP_RMDIR => {
                self.writable()?;
                let name = body.cstring()?;
                let dir = self.dir(nodeid)?;
                match opcode {
                    OP_UNLINK => dir.unlink(validate_name(&name)?)?,
                    _ => dir.rmdir(validate_name(&name)?)?,
                }
                if let Some(id) = self.ids.get(&(nodeid, name)).copied() {
                    self.detach(id);
                    self.forget(id, u64::MAX);
                }
            }
            OP_RENAME => {
                self.writable()?;
                let new_parent = body.u64()?;
                let old_name = body.cstring()?;
                let new_name = body.cstring()?;
                validate_name(&old_name)?;
                validate_name(&new_name)?;
                self.move_entry(nodeid, &old_name, new_parent, &new_name)?;
                self.renamed((nodeid, old_name), (new_parent, new_name));
            }
            OP_OPEN => {
                let flags = body.u32()?;
                let how = self.how(flags)?;
                let (dir, name) = self.place(nodeid)?;
                let file = dir.open(name, &how)?;
                let flags = self.open_flags(nodeid, &file);
                let fh = self.add_handle(nodeid, false, Some(file));
                out.u64(fh).u32(flags).i32(-1);
            }
            OP_OPENDIR => {
                self.dir(nodeid)?;
                let fh = self.add_handle(nodeid, true, None);
                out.u64(fh).u32(0).i32(-1);
            }
            OP_CREATE => {
                self.writable()?;
                let flags = body.u32()?;
                let mode = body.u32()?;
                let umask = body.u32()?;
                body.skip(4)?;
                let name = body.cstring()?;
                let how = Open { create: true, mode: mode & !umask & 0o777, ..self.how(flags)? };
                let file = self.dir(nodeid)?.open(validate_name(&name)?, &how)?;
                let stat = Stat::of(&file.metadata()?);
                let id = self.intern(nodeid, &name);
                self.write_entry(&mut out, id, &stat, VALIDITY);
                let fh = self.add_handle(id, false, Some(file));
                out.u64(fh).u32(0).i32(-1);
            }
            OP_READ => {
                let fh = body.u64()?;
                let offset = body.u64()?;
                let size = body.u32()? as usize;
                // (the guest reads at most 1 MiB at once, INIT's 16 pages)
                let want = size.min(room).min(4 << 20);
                let mut buffer = vec![0u8; want];
                let record = self.handles.get_mut(&fh).filter(|record| !record.directory).ok_or(FsError(EBADF))?;
                let file = record.file.as_mut().ok_or(FsError(EBADF))?;
                file.seek(SeekFrom::Start(offset))?;
                let mut read = 0;
                while read < want {
                    match file.read(&mut buffer[read..])? {
                        0 => break,
                        count => read += count,
                    }
                }
                buffer.truncate(read);
                out.bytes(&buffer);
            }
            OP_WRITE => {
                self.writable()?;
                let fh = body.u64()?;
                let offset = body.u64()?;
                let size = body.u32()? as usize;
                body.skip(4 + 8 + 4 + 4)?; // write_flags, lock_owner, flags, padding
                let mut data = body.take(size)?.to_vec();
                let limit = self.share.limit.clone();
                let record = self.handles.get_mut(&fh).filter(|record| !record.directory).ok_or(FsError(EBADF))?;
                let file = record.file.as_mut().ok_or(FsError(EBADF))?;
                if let Some(limit) = limit.filter(|_| size > 0) {
                    if !grow(Some(&limit), file, offset) {
                        return Err(FsError(ENOSPC));
                    }
                    // What still fits is written, as on a full disk.
                    data.truncate(limit.count(size as u64) as usize);
                    if data.is_empty() {
                        return Err(FsError(ENOSPC));
                    }
                }
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&data)?;
                out.u32(data.len() as u32).u32(0);
            }
            OP_FLUSH => {
                let fh = body.u64()?;
                if let Some(file) = self.handles.get(&fh).and_then(|record| record.file.as_ref()) {
                    sync(file, true)?;
                }
            }
            OP_FSYNC | OP_FSYNCDIR => {
                let fh = body.u64()?;
                let flags = body.u32()?;
                if let Some(file) = self.handles.get(&fh).and_then(|record| record.file.as_ref()) {
                    sync(file, flags & 1 != 0)?;
                }
            }
            OP_RELEASE | OP_RELEASEDIR => {
                let fh = body.u64()?;
                self.handle(fh, opcode == OP_RELEASEDIR)?;
                self.remove_handle(fh);
            }
            OP_READDIR => {
                let fh = body.u64()?;
                let offset = body.u64()? as usize;
                let size = body.u32()? as usize;
                let node = self.handle(fh, true)?.node;
                let limit = size.min(room);
                let parent = self.node(node)?.parent;
                let dir = self.dir(node)?;

                // The guest resumes by index, into the names this handle's first READDIR read
                // (after "." and "..", in whatever order the host gives), which it keeps: a
                // listing read again would shift under entries removed in between, as `rm -rf`
                // removes them while it reads, and skip some (it then found the directory not
                // empty). Offset 0 (a rewinddir) reads it anew.
                let cached = self.handles.get_mut(&fh).and_then(|record| record.listing.take()).filter(|_| offset > 0);
                let listing = match cached {
                    Some(listing) => listing,
                    // (a name that is not UTF-8 is one the guest could not ask for)
                    None => {
                        let names = dir.names()?.into_iter().filter_map(|name| name.into_string().ok());
                        names.filter(|name| validate_name(name).is_ok()).collect()
                    }
                };
                for index in offset..listing.len() + 2 {
                    let name = match index {
                        0 => ".",
                        1 => "..",
                        _ => listing[index - 2].as_str(),
                    };
                    let length = (24 + name.len() + 7) & !7;
                    if out.bytes.len() + length > limit {
                        break;
                    }
                    let (id, mode) = match index {
                        0 => (node, S_IFDIR),
                        1 => (parent, S_IFDIR),
                        _ => match dir.stat(name) {
                            Ok(stat) => (self.intern(node, name), stat.mode),
                            Err(_) => continue,
                        },
                    };
                    out.u64(id).u64(index as u64 + 1).u32(name.len() as u32).u32(dirent_type(mode));
                    out.bytes(name.as_bytes());
                    out.pad8();
                    // An entry the guest does not go on to look up must not pin its node forever.
                    self.collect(id);
                }
                if let Some(record) = self.handles.get_mut(&fh) {
                    record.listing = Some(listing);
                }
            }
            OP_STATFS => {
                // The host filesystem's real numbers need a platform call; report a large,
                // fixed size instead, and let a real write fail with the host's own error.
                // (With a limit on what may be written: that, and what is left of it.)
                const BLOCKS: u64 = 1 << 24; // 64 GiB of 4 KiB blocks
                let (blocks, free) = match self.share.limit.as_ref().and_then(|limit| limit.space()) {
                    Some((total, left)) => (total / 4096, left / 4096),
                    None => (BLOCKS, BLOCKS / 2),
                };
                out.u64(blocks)
                    .u64(free)
                    .u64(free)
                    .u64(1 << 20)
                    .u64(1 << 20)
                    .u32(4096)
                    .u32(255)
                    .u32(4096)
                    .u32(0)
                    .zeros(24);
            }
            OP_ACCESS => {
                let _mask = body.u32()?;
                self.stat(nodeid)?;
            }
            OP_INTERRUPT => return Ok(None),
            OP_DESTROY => {
                let open: Vec<u64> = self.handles.keys().copied().collect();
                for fh in open {
                    self.remove_handle(fh);
                }
            }
            _ => return Err(FsError(ENOSYS)),
        }

        if out.bytes.len() > room {
            return Err(FsError(EIO));
        }
        Ok(Some(out))
    }
}

/// The answer to FUSE_INIT: what every server does, and the `extra` flags a server also wants
/// when the guest offers them.
pub(crate) fn init(body: &mut Reader, extra: u32) -> FsResult<Writer> {
    let mut out = Writer::default();
    let major = body.u32()?;
    let minor = body.u32()?;
    let max_readahead = body.u32()?;
    let flags = body.u32()?;
    if major != 7 {
        if major < 7 {
            return Err(FsError(EIO));
        }
        // A newer guest retries with our major; only the version answers.
        out.u32(7).u32(45);
        return Ok(out);
    }
    let supported = INIT_ASYNC_READ | INIT_BIG_WRITES | INIT_AUTO_INVAL_DATA | INIT_MAX_PAGES | INIT_EXT | extra;
    let flags = flags & supported;
    out.u32(7)
        .u32(minor.min(45))
        .u32(max_readahead.min(1024 * 1024))
        .u32(flags)
        .u16(12) // max_background
        .u16(9) // congestion_threshold
        .u32(1024 * 1024) // max_write
        .u32(1) // time_gran
        .u16(if flags & INIT_MAX_PAGES == 0 { 0 } else { 16 })
        .u16(0) // map_alignment
        .u32(0) // flags2
        .u32(0) // max_stack_depth
        .u16(0) // request_timeout
        .zeros(22);
    Ok(out)
}

/// Push a file's writes to disk (only its data when `data_only`, as fdatasync).
fn sync(file: &std::fs::File, data_only: bool) -> std::io::Result<()> {
    let result = match data_only {
        true => file.sync_data(),
        false => file.sync_all(),
    };
    match result {
        // FlushFileBuffers only works on a handle opened for writing; a file the guest opened to
        // read has nothing to flush, and failing its close() breaks Python (PermissionError).
        #[cfg(windows)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        result => result,
    }
}

/// Counts the hole that a file gets when it is made to reach `end`, where the host's file system
/// may give it real space (NTFS does; elsewhere a hole is none). False: there is no room for it.
fn grow(limit: Option<&DiskWrites>, file: &File, end: u64) -> bool {
    let Some(limit) = limit.filter(|_| cfg!(windows)) else { return true };
    let hole = file.metadata().map_or(0, |metadata| end.saturating_sub(metadata.len()));
    if hole == 0 {
        return true;
    }
    limit.space().is_none_or(|(_, left)| hole <= left) && limit.count(hole) == hole
}

/// The bytes a request has for a file: 0 for all but WRITE.
fn written_by(chain: &Chain, memory: &SharedMemory) -> u64 {
    const WRITE_IN_SIZE: u64 = 40;
    let request = || chain.buffers.iter().filter(|buffer| !buffer.writable);
    // (the header's second word; the guest's driver has it in the first buffer)
    let opcode = request()
        .next()
        .filter(|header| header.length >= 8)
        .and_then(|header| crate::machine::guest_bytes(memory, header.address as u32, 8))
        .map(|header| u32::from_le_bytes(header[4..].try_into().unwrap()));
    match opcode {
        Some(OP_WRITE) => {
            request().map(|buffer| buffer.length as u64).sum::<u64>().saturating_sub(IN_HEADER_SIZE as u64 + WRITE_IN_SIZE)
        }
        _ => 0,
    }
}

impl Device for FsDevice {
    fn device_id(&self) -> u32 {
        26
    }

    fn config(&self) -> Vec<u8> {
        config(&self.share.tag)
    }

    fn notify(&mut self, queue_index: u16, queue: &mut Queue, memory: &SharedMemory) -> Result<Vec<u32>> {
        let Some(limit) = self.share.limit.clone().filter(|_| !self.share.read_only) else {
            return serve(self, queue, memory);
        };
        let mut irqs = Vec::new();
        while let Some(chain) = queue.pop()? {
            // Counted by what the request holds, not by what it says.
            let wait = match written_by(&chain, memory) {
                0 => None,
                bytes => limit.wait(bytes),
            };
            match wait {
                Some(time) => self.held.push_back((time, queue_index, chain)),
                None => irqs.push(finish(self, queue, chain, memory)?),
            }
        }
        Ok(irqs)
    }

    /// The writes whose time has come.
    fn poll(&mut self, queues: &mut [Option<Queue>], memory: &SharedMemory) -> Result<Vec<u32>> {
        let mut irqs = Vec::new();
        while self.held.front().is_some_and(|(time, ..)| *time <= Instant::now()) {
            let Some((_, queue_index, chain)) = self.held.pop_front() else { break };
            if let Some(Some(queue)) = queues.get_mut(queue_index as usize) {
                irqs.push(finish(self, queue, chain, memory)?);
            }
        }
        Ok(irqs)
    }

    fn attach_waker(&mut self, waker: crate::machine::Waker) {
        if let Some(limit) = &self.share.limit {
            limit.attach_waker(waker);
        }
    }

    fn reset(&mut self) {
        self.held.clear();
    }
}

impl Server for FsDevice {
    fn process(&mut self, opcode: u32, nodeid: u64, body: &mut Reader, capacity: usize) -> FsResult<Option<Writer>> {
        FsDevice::process(self, opcode, nodeid, body, capacity)
    }
}

/// What answers the guest's FUSE requests: a host folder ([`FsDevice`]), or the boot images
/// (image_fs.rs). `process` returns the payload that follows `fuse_out_header`, or `None` for
/// the requests that have no reply.
pub(crate) trait Server {
    fn process(&mut self, opcode: u32, nodeid: u64, body: &mut Reader, capacity: usize) -> FsResult<Option<Writer>>;
}

/// `struct virtio_fs_config { char tag[36]; u32 num_request_queues; }`
pub(crate) fn config(tag: &str) -> Vec<u8> {
    let mut config = vec![0u8; 40];
    let tag = tag.as_bytes();
    config[..tag.len()].copy_from_slice(tag);
    config[36..40].copy_from_slice(&1u32.to_le_bytes());
    config
}

/// Answers every request waiting on the queue.
pub(crate) fn serve(server: &mut impl Server, queue: &mut Queue, memory: &SharedMemory) -> Result<Vec<u32>> {
    let mut irqs = Vec::new();
    while let Some(chain) = queue.pop()? {
        irqs.push(finish(server, queue, chain, memory)?);
    }
    Ok(irqs)
}

/// Answers one request. Returns the IRQ to raise.
fn finish(server: &mut impl Server, queue: &mut Queue, chain: Chain, memory: &SharedMemory) -> Result<u32> {
    let mut request = Vec::new();
    let mut capacity = 0usize;
    let mut targets = Vec::new();
    for buffer in &chain.buffers {
        if buffer.writable {
            capacity += buffer.length as usize;
            targets.push((buffer.address, buffer.length as usize));
        } else {
            match crate::machine::guest_bytes(memory, buffer.address as u32, buffer.length) {
                Some(bytes) => request.extend_from_slice(&bytes),
                None => bail!("virtio-fs request buffer outside guest memory"),
            }
        }
    }

    let (unique, response) = answer(server, &request, capacity);
    let written = match capacity >= OUT_HEADER_SIZE {
        true => {
            let mut bytes = Vec::with_capacity(OUT_HEADER_SIZE + response.1.len());
            bytes.extend_from_slice(&((OUT_HEADER_SIZE + response.1.len()) as u32).to_le_bytes());
            bytes.extend_from_slice(&response.0.to_le_bytes());
            bytes.extend_from_slice(&unique.to_le_bytes());
            bytes.extend_from_slice(&response.1);
            scatter(memory, &targets, &bytes)?
        }
        false => 0,
    };
    queue.release(chain, written as u32)
}

/// Parses one request and produces `(unique, (error, payload))`.
fn answer(server: &mut impl Server, request: &[u8], capacity: usize) -> (u64, (i32, Vec<u8>)) {
    let mut body = Reader::new(request);
    let header = (|| -> FsResult<(u32, u32, u64, u64)> {
        let length = body.u32()?;
        let opcode = body.u32()?;
        let unique = body.u64()?;
        let nodeid = body.u64()?;
        body.skip(IN_HEADER_SIZE - 24)?;
        if length as usize != request.len() || (length as usize) < IN_HEADER_SIZE {
            return Err(FsError(EINVAL));
        }
        Ok((length, opcode, unique, nodeid))
    })();

    let (opcode, unique, nodeid) = match header {
        Ok((_, opcode, unique, nodeid)) => (opcode, unique, nodeid),
        Err(error) => return (0, (-error.0, Vec::new())),
    };
    if capacity < minimum_capacity(opcode) {
        return (unique, (-EINVAL, Vec::new()));
    }
    match server.process(opcode, nodeid, &mut body, capacity) {
        Ok(Some(payload)) => (unique, (0, payload.bytes)),
        // FORGET and INTERRUPT have no reply at all.
        Ok(None) => (unique, (0, Vec::new())),
        Err(error) => (unique, (-error.0, Vec::new())),
    }
}

/// The smallest response buffer an opcode needs, so a short one fails as EINVAL rather than
/// as a truncated reply.
fn minimum_capacity(opcode: u32) -> usize {
    match opcode {
        OP_FORGET | OP_BATCH_FORGET | OP_INTERRUPT => 0,
        OP_INIT => OUT_HEADER_SIZE + INIT_OUT_SIZE,
        OP_LOOKUP | OP_SYMLINK | OP_MKDIR => OUT_HEADER_SIZE + ENTRY_OUT_SIZE,
        OP_GETATTR | OP_SETATTR => OUT_HEADER_SIZE + ATTR_OUT_SIZE,
        OP_OPEN | OP_OPENDIR => OUT_HEADER_SIZE + OPEN_OUT_SIZE,
        OP_CREATE => OUT_HEADER_SIZE + ENTRY_OUT_SIZE + OPEN_OUT_SIZE,
        OP_WRITE => OUT_HEADER_SIZE + WRITE_OUT_SIZE,
        OP_STATFS => OUT_HEADER_SIZE + STATFS_OUT_SIZE,
        _ => OUT_HEADER_SIZE,
    }
}

/// Spreads a response across the writable buffers the guest offered.
fn scatter(memory: &SharedMemory, targets: &[(u64, usize)], bytes: &[u8]) -> Result<usize> {
    let mut written = 0;
    for (address, length) in targets {
        if written >= bytes.len() {
            break;
        }
        let take = (*length).min(bytes.len() - written);
        let done = write_bytes(memory, *address, &bytes[written..written + take]);
        written += done;
        if done < take {
            break;
        }
    }
    if written < bytes.len() {
        bail!("virtio-fs response does not fit the guest's buffers");
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest that sends what it likes, as a kernel taken over would.
    struct Guest(FsDevice);

    impl Guest {
        /// (With links as the guest asks for them, for the tests to have links that lead out.)
        fn new(path: &std::path::Path, read_only: bool) -> Guest {
            let share = Share { tag: "t".into(), host_path: path.into(), read_only, outside_links: true, limit: None };
            Guest(FsDevice::new(share).unwrap())
        }

        fn careful(path: &std::path::Path) -> Guest {
            let mut guest = Guest::new(path, false);
            guest.0.share.outside_links = false;
            guest
        }

        fn read_link(&mut self, parent: u64, name: &str) -> String {
            let out = self.ask(OP_LOOKUP, parent, &text(&[name])).unwrap();
            // fuse_entry_out: the node, then its attributes at 40, whose mode is at 60
            assert_eq!(u32::from_le_bytes(out[100..104].try_into().unwrap()) & S_IFMT, S_IFLNK, "{name}");
            let node = u64::from_le_bytes(out[..8].try_into().unwrap());
            String::from_utf8(self.ask(OP_READLINK, node, &[]).unwrap()).unwrap()
        }

        fn ask(&mut self, opcode: u32, node: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
            match self.0.process(opcode, node, &mut Reader::new(body), 1 << 20) {
                Ok(out) => Ok(out.map(|out| out.bytes).unwrap_or_default()),
                Err(FsError(errno)) => Err(errno),
            }
        }

        /// A request whose answer begins with a node or a handle.
        fn id(&mut self, opcode: u32, node: u64, body: &[u8]) -> Result<u64, i32> {
            self.ask(opcode, node, body).map(|out| u64::from_le_bytes(out[..8].try_into().unwrap()))
        }

        fn lookup(&mut self, node: u64, name: &str) -> Result<u64, i32> {
            self.id(OP_LOOKUP, node, &text(&[name]))
        }

        fn mkdir(&mut self, node: u64, name: &str) -> Result<u64, i32> {
            self.id(OP_MKDIR, node, &[numbers(&[0o755, 0]), text(&[name])].concat())
        }

        fn symlink(&mut self, node: u64, name: &str, target: &str) -> Result<u64, i32> {
            self.id(OP_SYMLINK, node, &text(&[name, target]))
        }

        fn rename(&mut self, from: u64, old: &str, to: u64, new: &str) -> Result<(), i32> {
            self.ask(OP_RENAME, from, &[to.to_le_bytes().to_vec(), text(&[old, new])].concat()).map(|_| ())
        }

        /// The new node, and its handle.
        fn create(&mut self, node: u64, name: &str) -> Result<(u64, u64), i32> {
            let out = self.ask(OP_CREATE, node, &[numbers(&[2, 0o644, 0, 0]), text(&[name])].concat())?;
            let at = |at: usize| u64::from_le_bytes(out[at..at + 8].try_into().unwrap());
            Ok((at(0), at(out.len() - 16)))
        }

        fn setattr(&mut self, node: u64, valid: u32, size: u64, mode: u32) -> Result<Vec<u8>, i32> {
            let mut body = numbers(&[valid, 0, 0, 0]);
            body.extend(size.to_le_bytes());
            body.extend([0u8; 44]); // lock_owner, times
            body.extend(numbers(&[mode, 0, 0, 0, 0]));
            self.ask(OP_SETATTR, node, &body)
        }

        fn names(&mut self, node: u64) -> Result<String, i32> {
            let fh = self.id(OP_OPENDIR, node, &numbers(&[0, 0]))?;
            let out = self.ask(OP_READDIR, node, &[fh.to_le_bytes().to_vec(), 0u64.to_le_bytes().to_vec(), numbers(&[65536, 0])].concat());
            self.ask(OP_RELEASEDIR, node, &fh.to_le_bytes()).unwrap();
            Ok(String::from_utf8_lossy(&out?).into_owned())
        }

        /// Everything that would touch `victim`, were `node` the folder it is in; all must fail.
        fn reaches_nothing(&mut self, node: u64) {
            assert!(self.lookup(node, "victim").is_err());
            assert!(self.create(node, "planted").is_err());
            assert!(self.mkdir(node, "planted").is_err());
            assert!(self.symlink(node, "planted", "x").is_err());
            assert!(self.ask(OP_UNLINK, node, &text(&["victim"])).is_err());
            assert!(self.ask(OP_RMDIR, node, &text(&["folder"])).is_err());
            assert!(self.rename(node, "victim", 1, "taken").is_err());
            assert!(self.rename(1, "bait", node, "planted").is_err());
            assert!(self.names(node).is_err());
        }
    }

    fn numbers(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|value| value.to_le_bytes()).collect()
    }

    fn text(values: &[&str]) -> Vec<u8> {
        values.iter().flat_map(|value| value.bytes().chain([0])).collect()
    }

    /// `share/` with a file `bait`, beside an `outside/` that has to stay as it is. None where
    /// this user may not make links (Windows).
    fn folders(name: &str) -> Option<PathBuf> {
        let base = std::env::temp_dir().join(format!("collabo-fs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("share")).unwrap();
        std::fs::create_dir_all(base.join("outside/folder")).unwrap();
        std::fs::write(base.join("outside/victim"), "0123456789").unwrap();
        std::fs::write(base.join("share/bait"), "").unwrap();
        let base = base.canonicalize().unwrap();
        let mut guest = Guest::new(&base.join("share"), false);
        if guest.symlink(1, "try", "bait").is_err() && cfg!(windows) {
            eprintln!("no symbolic links here: not tested");
            return None;
        }
        guest.ask(OP_UNLINK, 1, &text(&["try"])).unwrap();
        Some(base)
    }

    fn untouched(base: PathBuf) {
        let outside = base.join("outside");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 2);
        assert!(outside.join("folder").is_dir());
        assert_eq!(std::fs::read(outside.join("victim")).unwrap(), b"0123456789");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(outside.join("victim")).unwrap().permissions().mode() & 0o111, 0);
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// OPEN lets the guest keep what it has of a file only while the file is the same and unchanged.
    #[test]
    fn the_page_cache_is_kept_while_the_file_is_the_same() {
        let base = std::env::temp_dir().join(format!("collabo-fs-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (file, other) = (base.join("file"), base.join("other"));
        std::fs::write(&file, "one").unwrap();
        std::fs::write(&other, "two").unwrap();
        let times = std::fs::metadata(&file).unwrap().modified().unwrap();
        let mut guest = Guest::new(&base, false);
        let node = guest.lookup(1, "file").unwrap();
        // (the handle, and whether the cache stays)
        let open = |guest: &mut Guest| {
            let out = guest.ask(OP_OPEN, node, &numbers(&[0, 0])).unwrap();
            (u64::from_le_bytes(out[..8].try_into().unwrap()), out[8] & 2 != 0)
        };
        assert!([open(&mut guest).1, open(&mut guest).1] == [false; 2], "just written: a change could still go unseen");
        let settle = || std::thread::sleep(std::time::Duration::from_millis(3100));
        settle();
        let (old, first) = open(&mut guest);
        assert!(!first);
        assert!([open(&mut guest).1, open(&mut guest).1] == [true; 2]);
        // changed in place, its size and mtime as they were
        std::fs::write(&file, "ONE").unwrap();
        File::options().write(true).open(&file).unwrap().set_modified(times).unwrap();
        assert!(!open(&mut guest).1);
        settle();
        assert!([open(&mut guest).1, open(&mut guest).1] == [false, true]);
        // another file under the name, while a handle of the one before still reads into the cache
        std::fs::rename(&other, &file).unwrap();
        settle();
        assert!([open(&mut guest).1, open(&mut guest).1] == [false; 2]);
        for fh in 1..=guest.0.next_handle {
            guest.ask(OP_RELEASE, node, &fh.to_le_bytes()).ok();
        }
        assert!(guest.0.handles.is_empty() && old != 0);
        assert!([open(&mut guest).1, open(&mut guest).1] == [false, true]);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// `cd a/outside; mv a b; ln -s .. a`: the node of a/outside is b/outside now, not ../outside.
    #[test]
    fn a_link_where_a_moved_folder_was_leads_nowhere() {
        let Some(base) = folders("moved") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let a = guest.mkdir(1, "a").unwrap();
        let inner = guest.mkdir(a, "outside").unwrap();
        guest.rename(1, "a", 1, "b").unwrap();
        guest.symlink(1, "a", "..").unwrap();
        assert_eq!(guest.lookup(inner, "victim"), Err(ENOENT));
        guest.create(inner, "planted").unwrap();
        assert!(base.join("share/b/outside/planted").is_file());
        assert_eq!(guest.lookup(1, "b"), Ok(a));
        assert_eq!(guest.lookup(a, "outside"), Ok(inner));
        untouched(base);
    }

    /// The same folder shared twice: one is not told what the other renames.
    #[test]
    fn a_link_put_by_another_mount_leads_nowhere() {
        let Some(base) = folders("twice") else { return };
        let mut one = Guest::new(&base.join("share"), false);
        let mut two = Guest::new(&base.join("share"), false);
        let d = one.mkdir(1, "d").unwrap();
        let inner = one.mkdir(d, "outside").unwrap();
        two.rename(1, "d", 1, "e").unwrap();
        two.symlink(1, "d", "..").unwrap();
        one.reaches_nothing(inner);
        two.ask(OP_UNLINK, 1, &text(&["d"])).unwrap();
        two.symlink(1, "d", if cfg!(windows) { r"..\outside" } else { "../outside" }).unwrap();
        one.reaches_nothing(d);
        untouched(base);
    }

    /// A link's node used as a folder or a file, which the guest's own kernel never does.
    #[test]
    fn a_links_node_is_only_a_link() {
        let Some(base) = folders("node") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let folder = guest.symlink(1, "d", if cfg!(windows) { r"..\outside" } else { "../outside" }).unwrap();
        guest.reaches_nothing(folder);
        let file = guest.symlink(1, "f", if cfg!(windows) { r"..\outside\victim" } else { "../outside/victim" }).unwrap();
        for flags in [0, 1, 2, 0o1001, 0o2001] {
            assert!(guest.ask(OP_OPEN, file, &numbers(&[flags, 0])).is_err());
        }
        assert!(guest.create(1, "f").is_err());
        assert!(guest.setattr(file, SETATTR_SIZE, 3, 0).is_err());
        let _ = guest.setattr(file, SETATTR_MODE, 0, 0o777);
        untouched(base);
    }

    /// A link renamed over a file that is open: the handle's file is what changes.
    #[test]
    fn an_open_file_replaced_by_a_link() {
        let Some(base) = folders("replaced") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let (file, fh) = guest.create(1, "f").unwrap();
        guest.symlink(1, "l", if cfg!(windows) { r"..\outside\victim" } else { "../outside/victim" }).unwrap();
        guest.rename(1, "l", 1, "f").unwrap();
        guest.setattr(file, SETATTR_SIZE, 3, 0).unwrap();
        guest.setattr(file, SETATTR_MODE, 0, 0o777).unwrap();
        assert!(guest.ask(OP_OPEN, file, &numbers(&[2, 0])).is_err());
        // the size it was given, in the file that is left (fuse_attr after fuse_attr_out's 16)
        assert_eq!(guest.ask(OP_GETATTR, file, &[0; 16]).unwrap()[24..32], 3u64.to_le_bytes());
        guest.ask(OP_RELEASE, file, &fh.to_le_bytes()).unwrap();
        assert_eq!(guest.ask(OP_GETATTR, file, &[0; 16]), Err(ENOENT));
        untouched(base);
    }

    #[test]
    fn which_links_stay_inside() {
        for (target, depth) in [("x", 0), ("x/y", 0), (".", 0), ("./x", 0), ("..", 1), ("../x", 1), ("../../x/y", 2), (".././../x", 2), ("...", 0), ("..x/y", 0)] {
            assert!(stays_inside(target, depth) || (cfg!(windows) && target == "..."), "{target} at {depth}");
        }
        for (target, depth) in [("/", 9), ("/etc/passwd", 9), ("..", 0), ("../x", 0), ("../../x", 1), (".././../x", 1), ("x/../y", 9), ("x/../../y", 9), ("../x/..", 9)] {
            assert!(!stays_inside(target, depth), "{target} at {depth}");
        }
    }

    /// Links that lead out are links to the guest, and nothing to follow for the host.
    #[test]
    fn links_out_are_marked_files() {
        let Some(base) = folders("out") else { return };
        let share = base.join("share");
        let mut guest = Guest::careful(&share);
        let is_link = |path: &str| std::fs::symlink_metadata(share.join(path)).unwrap().is_symlink();
        let a = guest.mkdir(1, "a").unwrap();
        let b = guest.mkdir(a, "b").unwrap();
        if let Err(error) = guest.symlink(1, "etc", "/etc") {
            assert_eq!(error, EACCES);
            eprintln!("no marks on this file system: not tested");
            return;
        }
        guest.symlink(1, "up", "../outside/victim").unwrap();
        guest.symlink(b, "in", "../../bait").unwrap();
        guest.symlink(b, "through", "x/../../..").unwrap();
        assert!(!is_link("etc") && !is_link("up") && !is_link("a/b/through"));
        assert!(is_link("a/b/in") || cfg!(windows));
        assert_eq!((guest.read_link(1, "etc"), guest.read_link(1, "up")), ("/etc".into(), "../outside/victim".into()));
        assert_eq!((guest.read_link(b, "in"), guest.read_link(b, "through")), ("../../bait".into(), "x/../../..".into()));

        // moved up, over a file: it would lead out from there
        guest.rename(b, "in", 1, "bait").unwrap();
        assert!(!is_link("bait"));
        assert_eq!(guest.read_link(1, "bait"), "../../bait");
        assert_eq!(guest.lookup(b, "in"), Err(ENOENT));
        // moved up as far as it may
        guest.symlink(b, "one", "../x").unwrap();
        guest.rename(b, "one", a, "one").unwrap();
        assert!(is_link("a/one") || cfg!(windows));

        // folders: refused only when a link in them would lead out
        let c = guest.mkdir(b, "c").unwrap();
        guest.symlink(c, "deep", "../../../bait").unwrap();
        guest.rename(b, "c", b, "d").unwrap();
        if is_link("a/b/d/deep") {
            assert_eq!(guest.rename(a, "b", 1, "b"), Err(EXDEV));
            assert_eq!(guest.rename(b, "d", a, "d"), Err(EXDEV));
        }
        guest.ask(OP_UNLINK, c, &text(&["deep"])).unwrap();
        guest.rename(a, "b", 1, "b").unwrap();
        assert_eq!(guest.read_link(b, "through"), "x/../../..");

        // no link of the host's leads out, and the guest can take its own away
        let left: Vec<_> = std::fs::read_dir(&share).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert!(!left.iter().any(|name| name.to_string_lossy().starts_with(".collabo-link")), "{left:?}");
        guest.ask(OP_UNLINK, 1, &text(&["etc"])).unwrap();
        assert!(!share.join("etc").exists());
        untouched(base);
    }

    #[test]
    fn names_that_are_no_name() {
        let Some(base) = folders("names") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        for name in ["", ".", "..", "../outside", "/etc", "a/b"] {
            assert!(guest.lookup(1, name).is_err() && guest.create(1, name).is_err() && guest.mkdir(1, name).is_err(), "{name:?}");
            assert!(guest.symlink(1, name, "x").is_err() && guest.rename(1, "bait", 1, name).is_err() && guest.rename(1, name, 1, "x").is_err());
        }
        if cfg!(windows) {
            assert!(guest.lookup(1, r"..\outside").is_err() && guest.create(1, "bait:stream").is_err() && guest.lookup(1, "C:").is_err());
        }
        untouched(base);
    }

    #[test]
    fn a_read_only_share_changes_nothing() {
        let Some(base) = folders("ro") else { return };
        let mut guest = Guest::new(&base.join("share"), true);
        let bait = guest.lookup(1, "bait").unwrap();
        for result in [
            guest.create(1, "x").map(|_| ()),
            guest.mkdir(1, "x").map(|_| ()),
            guest.symlink(1, "x", "y").map(|_| ()),
            guest.rename(1, "bait", 1, "x"),
            guest.ask(OP_UNLINK, 1, &text(&["bait"])).map(|_| ()),
            guest.ask(OP_OPEN, bait, &numbers(&[1, 0])).map(|_| ()),
            guest.ask(OP_OPEN, bait, &numbers(&[0o1000, 0])).map(|_| ()),
            guest.setattr(bait, SETATTR_SIZE, 0, 0).map(|_| ()),
            guest.setattr(bait, SETATTR_MODE, 0, 0o777).map(|_| ()),
        ] {
            assert_eq!(result, Err(EROFS));
        }
        untouched(base);
    }

    /// Set-id bits would let the host's other users run the guest's program as this one.
    #[cfg(unix)]
    #[test]
    fn no_set_id_files() {
        use std::os::unix::fs::PermissionsExt;
        let Some(base) = folders("setid") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let bait = guest.lookup(1, "bait").unwrap();
        guest.setattr(bait, SETATTR_MODE, 0, 0o6755).unwrap();
        assert_eq!(std::fs::metadata(base.join("share/bait")).unwrap().permissions().mode() & 0o7777, 0o755);
        untouched(base);
    }

    /// Nodes follow renames, over other nodes too, and none is left behind once forgotten.
    #[test]
    fn renames_keep_the_nodes_right() {
        let Some(base) = folders("nodes") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let a = guest.mkdir(1, "a").unwrap();
        let b = guest.mkdir(1, "b").unwrap();
        let (x, x_handle) = guest.create(a, "x").unwrap();
        let (y, y_handle) = guest.create(b, "y").unwrap();
        guest.rename(a, "x", b, "y").unwrap(); // y is gone
        // (closed first: Windows does not move a folder with an open file in it)
        for (node, handle) in [(x, x_handle), (y, y_handle)] {
            guest.ask(OP_RELEASE, node, &handle.to_le_bytes()).unwrap();
        }
        guest.rename(1, "b", a, "b").unwrap(); // a/b/y
        assert_eq!((guest.lookup(1, "a"), guest.lookup(a, "b"), guest.lookup(b, "y")), (Ok(a), Ok(b), Ok(x)));
        assert_eq!(guest.lookup(1, "b"), Err(ENOENT));
        assert!(guest.rename(1, "a", b, "a").is_err()); // into itself
        for node in [y, x, b, a] {
            guest.ask(OP_FORGET, node, &u64::MAX.to_le_bytes()).unwrap();
        }
        assert_eq!((guest.0.nodes.len(), guest.0.ids.len()), (1, 0));
        untouched(base);
    }

    /// What a link leads to is looked for in the share alone.
    #[test]
    fn a_links_target_is_not_asked_of_the_host() {
        let Some(base) = folders("target") else { return };
        let mut guest = Guest::new(&base.join("share"), false);
        let a = guest.mkdir(1, "a").unwrap();
        guest.mkdir(a, "b").unwrap();
        for (target, folder) in [("b", true), ("../a", true), ("..", true), ("../bait", false), ("../../outside", false), ("nowhere", false)] {
            assert_eq!(guest.0.leads_to_folder(a, target), folder, "{target}");
        }
        for target in ["/", "/etc", r"\\server\share", "//server/share", r"C:\Windows", "C:"] {
            assert!(!guest.0.leads_to_folder(a, target), "{target}");
        }
        untouched(base);
    }
}
