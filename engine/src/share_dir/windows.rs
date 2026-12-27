//! `Dir` with NtCreateFile, which opens a name relative to a folder's handle.
//!
//! The name is one component, and is opened as itself (FILE_OPEN_REPARSE_POINT): a symbolic link
//! or a junction gives its own handle, which says what it is, and is then refused where a folder
//! or a file is wanted. Reparse points of the other kinds (OneDrive, deduplicated and compressed
//! files) lead nowhere else: those are opened again, by their handle, for the driver they belong
//! to to serve.
use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::sync::Arc;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileRenameInformation, FileRenameInformationEx, NtCreateFile, NtSetInformationFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_INFORMATION,
    FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES,
    HANDLE, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateSymbolicLinkW, FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx, FileFullDirectoryInfo,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, SetFileInformationByHandle, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_SYSTEM,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_ATTRIBUTE_DIRECTORY, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FULL_DIR_INFO,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, SYMBOLIC_LINK_FLAG_DIRECTORY,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use super::{Kind, Open, SetTime, Stat, Version, ITSELF, LONGEST_TARGET};

/// A folder, open. (A `File`, for std to close it and to read its metadata.)
#[derive(Clone)]
pub struct Dir(Arc<File>);

const SHARED: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// A folder's rights: to pass through it and, if this user may, to list it.
const PASS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const LIST: u32 = PASS | FILE_LIST_DIRECTORY;

/// What NtCreateFile is asked for.
#[derive(Clone, Copy)]
struct How {
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    /// Of a file it creates.
    attributes: u32,
}

const EXISTING: How = How {
    access: FILE_READ_ATTRIBUTES | SYNCHRONIZE,
    share: SHARED,
    disposition: FILE_OPEN,
    options: FILE_OPEN_REPARSE_POINT,
    attributes: FILE_ATTRIBUTE_NORMAL,
};

/// The stream that makes a file a marked one: it holds the link's target. The file is a "system"
/// one too, by which `stat` knows where to look for it.
const MARK: &str = ":collabo.symlink";

pub(super) fn looks_marked(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_SYSTEM != 0
}

fn wide(name: &OsStr) -> Result<Vec<u16>> {
    let name: Vec<u16> = name.encode_wide().collect();
    // One plain name, whatever the caller checked: Windows would take these for more than that.
    // (UNICODE_STRING counts bytes in 16 bits.)
    let separates = |unit: &u16| [b'\\', b'/', b':', 0].iter().any(|byte| *byte as u16 == *unit);
    if name.iter().any(separates) || name.len() > 32_000 {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(name)
}

fn nt(status: i32) -> Result<()> {
    match status {
        0.. => Ok(()),
        // SAFETY: a lookup in a table.
        _ => Err(Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)),
    }
}

/// Opens `name` in the folder `dir`; with an empty name, what `dir` is (a file too) once more.
fn open_at(dir: &File, name: &[u16], how: How) -> Result<File> {
    let string = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle() as HANDLE,
        ObjectName: &string,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: the structures live through the call, which only reads the name; the handle it
    // gives is ours alone.
    unsafe {
        let mut status: IO_STATUS_BLOCK = std::mem::zeroed();
        nt(NtCreateFile(
            &mut handle,
            how.access,
            &attributes,
            &mut status,
            std::ptr::null(),
            how.attributes,
            how.share,
            how.disposition,
            how.options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT,
            std::ptr::null(),
            0,
        ))?;
        Ok(File::from_raw_handle(handle as _))
    }
}

/// `file`, opened as itself, as what is to be used: an error for a link or a junction, and
/// opened again for its driver when it is another reparse point.
fn no_link(file: File, access: u32) -> Result<File> {
    /// IsReparseTagNameSurrogate: it stands for another name.
    const SURROGATE: u32 = 0x2000_0000;
    // SAFETY: the structure is as large as it says.
    let info = unsafe {
        let mut info: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        let size = std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32;
        match GetFileInformationByHandleEx(file.as_raw_handle() as HANDLE, FileAttributeTagInfo, (&raw mut info).cast(), size) {
            0 => {
                // (a filesystem without reparse points does not answer; std looks elsewhere)
                let link = file.metadata()?.file_type().is_symlink();
                return if link { Err(ErrorKind::PermissionDenied.into()) } else { Ok(file) };
            }
            _ => info,
        }
    };
    if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(file);
    }
    if info.ReparseTag & SURROGATE != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    open_at(&file, &[], How { access, options: 0, ..EXISTING })
}

/// SetFileInformationByHandle has no way to say these: the file system or Windows is too old.
fn not_known(error: &Error) -> bool {
    let code = error.raw_os_error().unwrap_or(0) as u32;
    [ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_INVALID_FUNCTION].contains(&code)
}

impl Dir {
    /// The share's folder itself, the only one opened by a path.
    pub fn open_root(path: &Path) -> Result<Dir> {
        let open = |access| std::fs::OpenOptions::new().access_mode(access).share_mode(SHARED).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path);
        let folder = open(LIST).or_else(|_| open(PASS))?;
        match folder.metadata()?.is_dir() {
            true => Ok(Dir(Arc::new(folder))),
            false => Err(ErrorKind::NotADirectory.into()),
        }
    }

    /// What is at `name`, as itself.
    fn at(&self, name: impl AsRef<OsStr>, how: How) -> Result<File> {
        let name = name.as_ref();
        match name == ITSELF {
            true => open_at(&self.0, &[], how),
            false => open_at(&self.0, &wide(name)?, how),
        }
    }

    /// The mark of the file `name`.
    fn mark(&self, name: &OsStr, how: How) -> Result<File> {
        let mut name = wide(name)?;
        name.extend(MARK.encode_utf16());
        open_at(&self.0, &name, how)
    }

    /// The target a marked file stands for; None for anything else.
    pub(super) fn marked(&self, name: impl AsRef<OsStr>) -> Option<String> {
        use std::io::Read;
        let mark = self.mark(name.as_ref(), How { access: FILE_GENERIC_READ, ..EXISTING }).ok()?;
        let mut target = String::new();
        mark.take(LONGEST_TARGET as u64 + 1).read_to_string(&mut target).ok()?;
        (1..=LONGEST_TARGET).contains(&target.len()).then_some(target)
    }

    pub(super) fn make_marked(&self, target: &str, name: &OsStr) -> Result<()> {
        use std::io::Write;
        let how = How { access: FILE_GENERIC_WRITE, disposition: FILE_CREATE, ..EXISTING };
        // (its contents: for whoever looks at it on the host)
        self.at(name, How { attributes: FILE_ATTRIBUTE_SYSTEM, ..how })?.write_all(target.as_bytes())?;
        self.mark(name, how)?.write_all(target.as_bytes())
    }

    /// The folder `names` lead to from this one, each a folder and none a link.
    pub fn walk(&self, names: &[impl AsRef<OsStr>]) -> Result<Dir> {
        self.walk_each(names)
    }

    pub(super) fn walk_each(&self, names: &[impl AsRef<OsStr>]) -> Result<Dir> {
        let mut dir = self.clone();
        for name in names {
            let options = EXISTING.options | FILE_DIRECTORY_FILE;
            let open = |access| dir.at(name, How { access, options, ..EXISTING }).and_then(|folder| no_link(folder, access));
            let folder = match open(LIST) {
                Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => open(PASS)?,
                folder => folder?,
            };
            dir = Dir(Arc::new(folder));
        }
        Ok(dir)
    }

    pub fn stat_itself(&self, name: impl AsRef<OsStr>) -> Result<Stat> {
        Ok(Stat::of(&self.at(name, EXISTING)?.metadata()?))
    }

    /// Opens a regular file, and nothing else.
    pub fn open(&self, name: impl AsRef<OsStr>, how: &Open) -> Result<File> {
        let mut access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        if how.read {
            access |= FILE_GENERIC_READ;
        }
        if how.write {
            access |= FILE_GENERIC_WRITE;
        }
        if how.write && how.append {
            // (with the right to append alone, every write goes to the end)
            access = access & !FILE_WRITE_DATA | FILE_APPEND_DATA;
        }
        let disposition = match (how.create, how.exclusive) {
            (true, true) => FILE_CREATE,
            (true, false) => FILE_OPEN_IF,
            _ => FILE_OPEN,
        };
        let file = self.at(&name, How { access, disposition, ..EXISTING })?;
        let metadata = file.metadata()?;
        if metadata.is_dir() {
            return Err(ErrorKind::IsADirectory.into());
        }
        if looks_marked(&metadata) && self.marked(&name).is_some() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let file = no_link(file, access)?;
        if how.truncate {
            // Only now: what was there might have been a link. (Appending gives no right to.)
            let all = How { access: FILE_WRITE_DATA | SYNCHRONIZE, options: 0, ..EXISTING };
            open_at(&file, &[], all)?.set_len(0)?;
        }
        Ok(file)
    }

    pub fn mkdir(&self, name: impl AsRef<OsStr>, _mode: u32) -> Result<()> {
        let options = EXISTING.options | FILE_DIRECTORY_FILE;
        self.at(name, How { disposition: FILE_CREATE, options, ..EXISTING }).map(|_| ())
    }

    /// `folder`: whether it leads to one, which a link says here. Needs the right to make links
    /// (Developer Mode, or an administrator).
    ///
    /// Only CreateSymbolicLinkW makes one without the privilege, and it takes a path. So this
    /// folder is held meanwhile by a handle that does not share its deletion: neither it nor any
    /// folder above it can be renamed or replaced until that is closed, and its path, which the
    /// handle gives, stays its own.
    pub fn symlink(&self, target: &str, name: impl AsRef<OsStr>, folder: bool) -> Result<()> {
        let name = wide(name.as_ref())?;
        if target.contains('\0') {
            return Err(ErrorKind::InvalidInput.into());
        }
        let held = open_at(&self.0, &[], How { share: FILE_SHARE_READ | FILE_SHARE_WRITE, access: PASS, ..EXISTING })?;
        let mut path = vec![0u16; 1024];
        loop {
            // SAFETY: the buffer is as long as it says. (0: the \\?\ path with a drive's letter)
            let length = unsafe { GetFinalPathNameByHandleW(held.as_raw_handle() as HANDLE, path.as_mut_ptr(), path.len() as u32, 0) } as usize;
            if length == 0 {
                return Err(Error::last_os_error());
            }
            if length < path.len() {
                path.truncate(length);
                break;
            }
            path.resize(length + 1, 0);
        }
        if path.last() != Some(&(b'\\' as u16)) {
            path.push(b'\\' as u16);
        }
        path.extend(name);
        path.push(0);
        let target: Vec<u16> = target.encode_utf16().chain([0]).collect();
        let kind = if folder { SYMBOLIC_LINK_FLAG_DIRECTORY } else { 0 };
        // SAFETY: two NUL-terminated strings.
        let create = |flags| match unsafe { CreateSymbolicLinkW(path.as_ptr(), target.as_ptr(), flags) } {
            true => Ok(()),
            false => Err(Error::last_os_error()),
        };
        match create(kind | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) {
            // (Windows before 10 1703 does not know the flag)
            Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => create(kind),
            result => result,
        }
    }

    pub fn link_itself(&self, name: impl AsRef<OsStr>) -> Result<String> {
        const SYMLINK: u32 = 0xa000_000c;
        const MOUNT_POINT: u32 = 0xa000_0003;
        let link = self.at(name, EXISTING)?;
        let mut data = vec![0u8; 16 * 1024]; // MAXIMUM_REPARSE_DATA_BUFFER_SIZE
        let mut length = 0u32;
        // SAFETY: the buffer is as long as it says.
        let read = unsafe {
            let handle = link.as_raw_handle() as HANDLE;
            let (out, size) = (data.as_mut_ptr().cast(), data.len() as u32);
            DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, out, size, &mut length, std::ptr::null_mut())
        };
        if read == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        data.truncate(length as usize);
        // REPARSE_DATA_BUFFER: the tag, two lengths, then where the two names are in the buffer
        // that follows (after a symbolic link's flags)
        let short = |at: usize| data.get(at..at + 2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]) as usize);
        let names = match u32::from_le_bytes(data.get(..4).ok_or(ErrorKind::InvalidData)?.try_into().unwrap()) {
            SYMLINK => 20,
            MOUNT_POINT => 16,
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let text = |field: usize| {
            let at = names + short(field)?;
            let units = data.get(at..at + short(field + 2)?)?.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]]));
            Some(String::from_utf16_lossy(&units.collect::<Vec<u16>>()))
        };
        // the name to show, else the one used, which NT's own prefix may begin
        match (text(12), text(8)) {
            (Some(shown), _) if !shown.is_empty() => Ok(shown),
            (_, Some(used)) => Ok(used.strip_prefix(r"\??\").map(str::to_string).unwrap_or(used)),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    pub fn unlink(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let file = self.at(name, How { access: DELETE | EXISTING.access, ..EXISTING })?;
        match file.metadata()?.is_dir() {
            true => Err(ErrorKind::IsADirectory.into()),
            false => delete(&file),
        }
    }

    pub fn rmdir(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let folder = self.at(name, How { access: DELETE | EXISTING.access, ..EXISTING })?;
        match folder.metadata()?.is_dir() {
            true => delete(&folder),
            false => Err(ErrorKind::NotADirectory.into()),
        }
    }

    pub fn rename(&self, from: impl AsRef<OsStr>, to_dir: &Dir, to: impl AsRef<OsStr>) -> Result<()> {
        let file = self.at(from, How { access: DELETE | EXISTING.access, ..EXISTING })?;
        let to = wide(to.as_ref())?;
        // FILE_RENAME_INFORMATION and the name that goes on after it, aligned as it wants
        let at = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let size = std::mem::size_of::<FILE_RENAME_INFORMATION>().max(at + to.len() * 2);
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let info: *mut FILE_RENAME_INFORMATION = buffer.as_mut_ptr().cast();
        let rename = |class, how: u32| {
            // SAFETY: the buffer holds the structure and the whole name.
            unsafe {
                // (its first field is ReplaceIfExists, a byte, for the older class)
                (*info).Anonymous.Flags = how;
                (*info).RootDirectory = to_dir.0.as_raw_handle() as HANDLE;
                (*info).FileNameLength = (to.len() * 2) as u32;
                std::ptr::copy_nonoverlapping(to.as_ptr(), info.cast::<u8>().add(at).cast::<u16>(), to.len());
                let mut status: IO_STATUS_BLOCK = std::mem::zeroed();
                nt(NtSetInformationFile(file.as_raw_handle() as HANDLE, &mut status, info.cast(), size as u32, class))
            }
        };
        let posix = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        match rename(FileRenameInformationEx, posix) {
            Err(error) if not_known(&error) => rename(FileRenameInformation, 1),
            result => result,
        }
    }

    /// Windows has no such permissions: what `chmod` asks is let be.
    pub fn set_mode(&self, _name: impl AsRef<OsStr>, _mode: u32) -> Result<()> {
        Ok(())
    }

    pub fn set_times(&self, name: impl AsRef<OsStr>, atime: SetTime, mtime: SetTime) -> Result<()> {
        let mut times = std::fs::FileTimes::new();
        if let Some(time) = atime.time()? {
            times = times.set_accessed(time);
        }
        if let Some(time) = mtime.time()? {
            times = times.set_modified(time);
        }
        // (all that SetFileTime needs, a read-only file's too)
        self.at(name, How { access: FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, ..EXISTING })?.set_times(times)
    }

    /// What is in it, `.` and `..` aside.
    pub fn entries(&self) -> Result<Vec<(OsString, Kind)>> {
        // A handle of its own: where a listing is, the handle keeps.
        let folder = self.at(ITSELF, How { access: LIST, options: FILE_DIRECTORY_FILE, ..EXISTING })?;
        let mut buffer = vec![0u64; 8 * 1024];
        let bytes = buffer.len() * 8;
        let name_at = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
        let mut names = Vec::new();
        loop {
            // SAFETY: the buffer is as long as it says, and aligned for the structure.
            let more = unsafe {
                GetFileInformationByHandleEx(folder.as_raw_handle() as HANDLE, FileFullDirectoryInfo, buffer.as_mut_ptr().cast(), bytes as u32)
            };
            if more == 0 {
                let error = Error::last_os_error();
                return if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) { Ok(names) } else { Err(error) };
            }
            let mut at = 0;
            loop {
                // SAFETY: the kernel lays the entries out whole within the buffer, the next one
                // where NextEntryOffset says; the length is held to the buffer all the same.
                let (next, attributes, name) = unsafe {
                    let entry = buffer.as_ptr().cast::<u8>().add(at);
                    let info = std::ptr::read_unaligned(entry.cast::<FILE_FULL_DIR_INFO>());
                    let length = (info.FileNameLength as usize).min(bytes - at - name_at);
                    (info.NextEntryOffset as usize, info.FileAttributes, std::slice::from_raw_parts(entry.add(name_at).cast::<u16>(), length / 2))
                };
                let name = OsString::from_wide(name);
                if name != "." && name != ".." {
                    let kind = match attributes {
                        // (a link or a junction, or another reparse point: it says)
                        _ if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 => match self.stat_itself(&name) {
                            Ok(stat) if stat.is_symlink() => Kind::Link,
                            Ok(stat) if stat.is_dir() => Kind::Folder,
                            _ => Kind::Other,
                        },
                        _ if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 => Kind::Folder,
                        _ => Kind::Other,
                    };
                    names.push((name, kind));
                }
                at += next;
                if next == 0 || at + std::mem::size_of::<FILE_FULL_DIR_INFO>() > bytes {
                    break;
                }
            }
        }
    }
}

/// Deletes what the handle stands for: gone from its folder at once, as on Unix, where the file
/// system can, even while others have it open.
fn delete(file: &File) -> Result<()> {
    let set = |class, info: *const c_void, size: usize| {
        // SAFETY: a structure of the size it says, which the call reads.
        match unsafe { SetFileInformationByHandle(file.as_raw_handle() as HANDLE, class, info, size as u32) } {
            0 => Err(Error::last_os_error()),
            _ => Ok(()),
        }
    };
    let posix = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    match set(FileDispositionInfoEx, (&raw const posix).cast(), std::mem::size_of_val(&posix)) {
        Err(error) if not_known(&error) => {
            let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
            set(FileDispositionInfo, (&raw const plain).cast(), std::mem::size_of_val(&plain))
        }
        result => result,
    }
}

pub fn version(file: &File) -> Option<Version> {
    use windows_sys::Win32::Storage::FileSystem::{FileBasicInfo, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO};
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: both are plain numbers, which the calls fill for the handle of `file`.
    unsafe {
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut basic).cast(), size_of::<FILE_BASIC_INFO>() as u32) == 0
            || GetFileInformationByHandle(handle, &mut info) == 0
        {
            return None;
        }
        Some(Version {
            id: (u64::from(info.dwVolumeSerialNumber), u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow)),
            size: u64::from(info.nFileSizeHigh) << 32 | u64::from(info.nFileSizeLow),
            modified: i128::from(basic.LastWriteTime) * 100,
            changed: i128::from(basic.ChangeTime) * 100,
        })
    }
}

/// Now as file times have it: ns since 1601.
pub fn now() -> i128 {
    const TO_1970: i128 = 11_644_473_600;
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos() as i128 + TO_1970 * 1_000_000_000)
}
