//! Disk images shared with the guest: a file of this computer's as a virtio block device, whose
//! filesystem the guest's kernel reads (squashfs, erofs) or writes (ext4). The file is the disk
//! itself (raw), or a qcow2 (qcow2.rs) or a VHDX (vhdx.rs) holding one.
//!
//! What the guest wrote is in the file for good once it asked for that (FLUSH, which ext4's
//! journal does): only then are the tables of a qcow2 or VHDX that say where new data is written,
//! after the data itself, so a stop at any moment leaves an image that reads as of a flush.
#[cfg(test)]
mod against_qemu;
mod create;
mod ext4;
mod qcow2;
mod vhdx;

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

use anyhow::{bail, Context, Result};
use wasmtime::SharedMemory;

use crate::mount_spec::{Container, Filesystem};
use crate::virtio::{write_bytes, Device, Queue};

pub const SECTOR: u64 = 512;

impl Filesystem {
    /// As the guest's mount names it.
    pub fn name(self) -> &'static str {
        match self {
            Filesystem::Ext4 => "ext4",
            Filesystem::Squashfs => "squashfs",
            Filesystem::Erofs => "erofs",
        }
    }

    /// Whether the guest can write to it at all.
    pub fn writable(self) -> bool {
        self == Filesystem::Ext4
    }
}

/// A disk: reads and writes stay below `size`.
pub(crate) trait Disk: Send {
    fn size(&self) -> u64;
    /// The unit its partition table counts in.
    fn sector_size(&self) -> u64 {
        SECTOR
    }
    fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()>;
    fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()>;
    /// Everything written so far is on the host's disk when this returns.
    fn flush(&mut self) -> io::Result<()>;
}

fn broken(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

/// Reads at an offset; past the file's end there are zeros.
fn read_file(file: &File, buffer: &mut [u8], at: u64) -> io::Result<()> {
    let mut done = 0;
    while done < buffer.len() {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(file, &mut buffer[done..], at + done as u64);
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(file, &mut buffer[done..], at + done as u64);
        match read {
            Ok(0) => {
                buffer[done..].fill(0);
                break;
            }
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // (Windows says so instead of reading nothing)
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(38) => {
                buffer[done..].fill(0);
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_file(file: &File, bytes: &[u8], at: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::write_all_at(file, bytes, at);
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < bytes.len() {
            match std::os::windows::fs::FileExt::seek_write(file, &bytes[done..], at + done as u64)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                count => done += count,
            }
        }
        Ok(())
    }
}

/// Opens an image, held for as long as the machine runs: by one that writes to it alone, or by
/// any number that read it.
fn open_locked(path: &Path, read_only: bool) -> Result<File> {
    let file = OpenOptions::new().read(true).write(!read_only).open(path).with_context(|| match read_only {
        true => format!("opening {}", path.display()),
        false => format!("opening {} to write to it (:ro mounts it read-only)", path.display()),
    })?;
    let held = if read_only { file.try_lock_shared() } else { file.try_lock() };
    match held {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!(
            "{} is in use, by another sandbox or another mount of this one (several may share it only when all mount it :ro)",
            path.display()
        ),
        // a filesystem without locks (some network folders)
        Err(TryLockError::Error(error)) => {
            eprintln!("[collabo-core] {}: cannot be locked ({error}): do not use it in two sandboxes at once", path.display());
            Ok(file)
        }
    }
}

struct Raw {
    file: File,
    size: u64,
}

impl Raw {
    fn new(file: File) -> io::Result<Raw> {
        let size = file.metadata()?.len();
        Ok(Raw { file, size })
    }
}

impl Disk for Raw {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()> {
        read_file(&self.file, buffer, at)
    }
    fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        write_file(&self.file, bytes, at)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

/// A partition of a disk.
struct Slice {
    disk: Box<dyn Disk>,
    start: u64,
    size: u64,
}

impl Disk for Slice {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()> {
        self.disk.read_at(buffer, self.start + at)
    }
    fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.disk.write_at(bytes, self.start + at)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.disk.flush()
    }
}

/// Reads what there is of `length` bytes at `at`; the rest are zeros.
fn peek(disk: &mut dyn Disk, at: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    let there = disk.size().saturating_sub(at).min(length as u64) as usize;
    disk.read_at(&mut bytes[..there], at)?;
    Ok(bytes)
}

/// The filesystem at the start of a disk, or what else is known to be there.
fn look(disk: &mut dyn Disk) -> io::Result<std::result::Result<Filesystem, &'static str>> {
    let bytes = peek(disk, 0, 2048)?;
    let ext4 = bytes[1080..1082] == [0x53, 0xef];
    Ok(match &bytes {
        b if b.starts_with(b"hsqs") => Ok(Filesystem::Squashfs),
        b if b[1024..1028] == 0xE0F5_E1E2u32.to_le_bytes() => Ok(Filesystem::Erofs),
        _ if ext4 => Ok(Filesystem::Ext4),
        b if &b[3..11] == b"NTFS    " => Err("NTFS, which the guest's kernel does not have"),
        b if &b[3..11] == b"EXFAT   " => Err("exFAT, which the guest's kernel does not have"),
        b if &b[82..87] == b"FAT32" || &b[54..58] == b"FAT1" => Err("FAT, which the guest's kernel does not have"),
        b if b.starts_with(b"QFI\xfb") => Err("a qcow2 image"),
        b if b.starts_with(b"vhdxfile") => Err("a VHDX image"),
        b if b.starts_with(b"PK\x03\x04") => Err("a zip archive"),
        b if b.iter().all(|byte| *byte == 0) => Err("nothing: it is not formatted"),
        _ => Err("nothing known"),
    })
}

/// The partitions a disk's table lists (GPT, or MBR's four): number, start, size, in bytes.
fn partitions(disk: &mut dyn Disk) -> io::Result<Vec<(u32, u64, u64)>> {
    let (sector, size) = (disk.sector_size(), disk.size());
    let first = peek(disk, 0, 512)?;
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let mut found = Vec::new();
    let mut add = |number: u32, start: u64, count: u64| {
        if let (Some(start), Some(length)) = (start.checked_mul(sector), count.checked_mul(sector)) {
            if length > 0 && start > 0 && start.checked_add(length).is_some_and(|end| end <= size) {
                found.push((number, start, length));
            }
        }
    };
    if first[510..512] != [0x55, 0xaa] {
        return Ok(found);
    }
    let header = peek(disk, sector, 512)?;
    if header.starts_with(b"EFI PART") {
        let (at, count, length) = (u64_at(&header, 72), u32_at(&header, 80).min(1024), u32_at(&header, 84) as usize);
        if !(128..=4096).contains(&length) {
            return Err(broken("a broken GPT"));
        }
        let table = peek(disk, at.checked_mul(sector).ok_or_else(|| broken("a broken GPT"))?, count as usize * length)?;
        for (index, entry) in table.chunks_exact(length).enumerate() {
            if entry[..16] != [0; 16] {
                let (start, last) = (u64_at(entry, 32), u64_at(entry, 40));
                add(index as u32 + 1, start, last.saturating_add(1).saturating_sub(start));
            }
        }
    } else {
        for (index, entry) in first[446..510].chunks_exact(16).enumerate() {
            if entry[4] != 0 {
                add(index as u32 + 1, u32_at(entry, 8) as u64, u32_at(entry, 12) as u64);
            }
        }
    }
    Ok(found)
}

/// Opens the disk in an image file.
fn open_container(path: &Path, container: Container, read_only: bool) -> Result<Box<dyn Disk>> {
    let file = open_locked(path, read_only)?;
    let opened = (|| -> Result<Box<dyn Disk>> {
        Ok(match container {
            Container::Raw => Box::new(Raw::new(file)?),
            Container::Qcow2 => Box::new(qcow2::Qcow2::open(file, path, read_only)?),
            Container::Vhdx => Box::new(vhdx::Vhdx::open(file, read_only)?),
        })
    })();
    opened.with_context(|| path.display().to_string())
}

/// Opens an image and finds the filesystem to mount in it: the disk (or the partition) that
/// holds it, and which it is.
fn open(path: &Path, container: Container, wanted: Option<Filesystem>, partition: Option<u32>, read_only: bool) -> Result<(Box<dyn Disk>, Filesystem)> {
    // what can only be read needs no permission to write, and several may have it
    let read_only = read_only || wanted.is_some_and(|filesystem| !filesystem.writable());
    let mut disk = open_container(path, container, read_only)?;
    let name = path.display();
    let mut found = look(&mut *disk).with_context(|| name.to_string())?;
    if partition.is_some() || found.is_err() {
        let table = partitions(&mut *disk).with_context(|| name.to_string())?;
        let mut usable = Vec::new();
        for (number, start, size) in &table {
            let mut slice = Slice { disk, start: *start, size: *size };
            let there = look(&mut slice).with_context(|| name.to_string())?;
            disk = slice.disk;
            if partition.map_or(there.is_ok_and(|fs| wanted.is_none_or(|w| w == fs)), |p| p == *number) {
                usable.push((*number, *start, *size, there));
            }
        }
        match (usable.as_slice(), partition) {
            ([(_, start, size, there)], _) => {
                found = *there;
                disk = Box::new(Slice { disk, start: *start, size: *size });
            }
            ([], Some(number)) => bail!("{name}: no partition {number} (it has {})", numbers(table.iter().map(|p| p.0))),
            ([], None) if !table.is_empty() => {
                bail!("{name}: none of its partitions ({}) holds a filesystem to mount (ext4, squashfs, erofs)", numbers(table.iter().map(|p| p.0)))
            }
            ([], None) => {}
            (several, _) => bail!("{name}: partitions {} could be mounted: say which (p{})", numbers(several.iter().map(|p| p.0)), several[0].0),
        }
    }
    match (found, wanted) {
        (Ok(found), Some(wanted)) if found != wanted => bail!("{name}: the filesystem in it is {}, not {}", found.name(), wanted.name()),
        (Ok(found), _) => Ok((disk, found)),
        (Err(what), _) => bail!("{name}: no filesystem to mount in it (ext4, squashfs, erofs); found {what}"),
    }
}

/// Makes an image file that is not there: an empty ext4 on a disk of `size` bytes. A file that is
/// there, whatever it holds, is never touched.
pub fn make(path: &Path, container: Container, size: u64) -> Result<()> {
    let file = OpenOptions::new().read(true).write(true).create_new(true).open(path).with_context(|| format!("making {}", path.display()))?;
    let made = (|| -> Result<()> {
        // another sandbox started now finds it in use, not half made
        let _ = file.try_lock();
        create::disk(&file, container, size)?;
        let file = file.try_clone()?;
        let mut disk: Box<dyn Disk> = match container {
            Container::Raw => Box::new(Raw::new(file)?),
            Container::Qcow2 => Box::new(qcow2::Qcow2::open(file, path, false)?),
            Container::Vhdx => Box::new(vhdx::Vhdx::open(file, false)?),
        };
        ext4::format(&mut *disk)?;
        Ok(())
    })();
    drop(file);
    made.map_err(|error| {
        let _ = std::fs::remove_file(path);
        error.context(format!("making {}", path.display()))
    })
}

fn numbers(of: impl Iterator<Item = u32>) -> String {
    let text = of.map(|number| number.to_string()).collect::<Vec<_>>().join(", ");
    if text.is_empty() { "none".into() } else { text }
}

const REQUEST_IN: u32 = 0;
const REQUEST_OUT: u32 = 1;
const REQUEST_FLUSH: u32 = 4;
const REQUEST_GET_ID: u32 = 8;
const STATUS_OK: u8 = 0;
const STATUS_IOERR: u8 = 1;
const STATUS_UNSUPPORTED: u8 = 2;

/// The virtio block device of one image.
pub struct BlockDevice {
    disk: Box<dyn Disk>,
    /// What the guest finds it by (/sys/block/*/serial): at most 20 bytes.
    serial: String,
    name: String,
    pub filesystem: Filesystem,
    pub read_only: bool,
    failed: bool,
}

impl BlockDevice {
    pub fn open(path: &Path, serial: &str, container: Container, filesystem: Option<Filesystem>, partition: Option<u32>, read_only: bool) -> Result<BlockDevice> {
        let (disk, filesystem) = open(path, container, filesystem, partition, read_only)?;
        Ok(BlockDevice {
            disk,
            serial: serial.into(),
            name: path.display().to_string(),
            filesystem,
            read_only: read_only || !filesystem.writable(),
            failed: false,
        })
    }

    pub fn size(&self) -> u64 {
        self.disk.size()
    }

    /// The bytes of the kernel command line's `collabo.disk=`, which /etc/rc mounts by.
    pub fn argument(&self, guest_path: &str) -> String {
        format!("collabo.disk={}:{guest_path}:{}:{}", self.serial, self.filesystem.name(), if self.read_only { "ro" } else { "rw" })
    }

    /// Does one request: `data` came with it, `room` bytes may go back.
    fn request(&mut self, kind: u32, sector: u64, data: &[u8], room: usize) -> io::Result<Option<Vec<u8>>> {
        let outside = || io::Error::new(io::ErrorKind::InvalidInput, "a request past the end of the disk");
        let place = |length: usize| {
            let at = sector.checked_mul(SECTOR).ok_or_else(outside)?;
            let end = at.checked_add(length as u64).ok_or_else(outside)?;
            if end > self.disk.size() / SECTOR * SECTOR { Err(outside()) } else { Ok(at) }
        };
        match kind {
            REQUEST_IN => {
                let at = place(room)?;
                let mut buffer = vec![0u8; room];
                self.disk.read_at(&mut buffer, at)?;
                Ok(Some(buffer))
            }
            REQUEST_OUT if self.read_only => Err(io::ErrorKind::ReadOnlyFilesystem.into()),
            REQUEST_OUT => {
                let at = place(data.len())?;
                self.disk.write_at(data, at)?;
                Ok(Some(Vec::new()))
            }
            REQUEST_FLUSH => {
                if !self.read_only {
                    self.disk.flush()?;
                }
                Ok(Some(Vec::new()))
            }
            REQUEST_GET_ID => {
                let mut id = self.serial.clone().into_bytes();
                id.resize(room.min(20), 0);
                Ok(Some(id))
            }
            _ => Ok(None),
        }
    }
}

impl Device for BlockDevice {
    fn device_id(&self) -> u32 {
        2
    }

    fn features(&self) -> u64 {
        const SEG_MAX: u64 = 1 << 2;
        const READ_ONLY: u64 = 1 << 5;
        const BLOCK_SIZE: u64 = 1 << 6;
        const FLUSH: u64 = 1 << 9;
        SEG_MAX | BLOCK_SIZE | FLUSH | if self.read_only { READ_ONLY } else { 0 }
    }

    /// `struct virtio_blk_config`, up to `wce`.
    fn config(&self) -> Vec<u8> {
        let mut config = vec![0u8; 36];
        config[0..8].copy_from_slice(&(self.disk.size() / SECTOR).to_le_bytes());
        config[12..16].copy_from_slice(&126u32.to_le_bytes()); // seg_max
        config[20..24].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        config
    }

    fn notify(&mut self, _queue_index: u16, queue: &mut Queue, memory: &SharedMemory) -> Result<Vec<u32>> {
        let mut irqs = Vec::new();
        while let Some(chain) = queue.pop()? {
            let (mut request, mut targets, mut room) = (Vec::new(), Vec::new(), 0usize);
            for buffer in &chain.buffers {
                if buffer.writable {
                    room += buffer.length as usize;
                    targets.push((buffer.address, buffer.length as usize));
                } else {
                    match crate::machine::guest_bytes(memory, buffer.address as u32, buffer.length) {
                        Some(bytes) => request.extend_from_slice(&bytes),
                        None => bail!("virtio-blk request buffer outside guest memory"),
                    }
                }
            }
            if request.len() < 16 || room == 0 {
                bail!("malformed virtio-blk request");
            }
            let kind = u32::from_le_bytes(request[0..4].try_into().unwrap());
            let sector = u64::from_le_bytes(request[8..16].try_into().unwrap());
            // the last byte to write is the status
            let room = room - 1;
            let (answer, status) = match self.request(kind, sector, &request[16..], room) {
                Ok(Some(answer)) => (answer, STATUS_OK),
                Ok(None) => (Vec::new(), STATUS_UNSUPPORTED),
                Err(error) => {
                    // the guest only learns "I/O error"; once is enough to say here
                    if !std::mem::replace(&mut self.failed, true) {
                        crate::host_notice(format!("[collabo-core] {}: {error}", self.name));
                    }
                    (Vec::new(), STATUS_IOERR)
                }
            };
            let mut rest = answer.as_slice();
            for (address, length) in &targets {
                let (part, after) = rest.split_at((*length).min(rest.len()));
                write_bytes(memory, *address, part);
                rest = after;
            }
            if let Some((address, length)) = targets.iter().rev().find(|(_, length)| *length > 0) {
                write_bytes(memory, address + *length as u64 - 1, &[status]);
            }
            irqs.push(queue.release(chain, room as u32 + 1)?);
        }
        Ok(irqs)
    }
}

/// Whether what the guest wrote to its disk images may still be only in its memory: then its
/// kernel is asked to write it out before the machine stops ([`settle`]).
static WRITABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn mounted_writable() {
    WRITABLE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// What the guest runs then: its disk images unmounted, the last mounted first, or, where a
/// program is still in one, made read-only, which empties the journal as well.
const SETTLE: &str = r#"sync; cd /
while read -r dev path rest; do case $dev in /dev/vd*) echo "$path";; esac; done </proc/mounts | tac |
while read -r path; do umount "$path" 2>/dev/null || mount -o remount,ro "$path" 2>/dev/null; done
sync"#;

/// Before the machine is stopped from here (the guest's own shutdown does it itself): what the
/// guest wrote to its disk images is put in them.
pub fn settle(vsock: &crate::vsock::Vsock) {
    use std::time::Duration;
    if !WRITABLE.swap(false, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let command = crate::agent::Command { argv: ["sh", "-c", SETTLE].map(String::from).to_vec(), env: Vec::new(), cwd: None, stdin: Vec::new() };
    let done = crate::agent::connect(vsock, Duration::from_secs(5))
        .and_then(|stream| crate::agent::run(&stream, &command, Some(Duration::from_secs(60)), |_| {}, |_| {}));
    match done {
        Ok((status, false)) if status.status() == 0 => {}
        Ok(_) => eprintln!("[collabo-core] the guest did not finish writing to its disk images"),
        Err(error) => eprintln!("[collabo-core] the guest could not be asked to finish writing to its disk images: {error:#}"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A disk in memory.
    pub(crate) struct Memory(pub Vec<u8>);

    impl Disk for Memory {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()> {
            buffer.copy_from_slice(&self.0[at as usize..at as usize + buffer.len()]);
            Ok(())
        }
        fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
            self.0[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn partitions_are_found_within_the_disk() {
        let mut disk = Memory(vec![0; 1 << 20]);
        assert_eq!(partitions(&mut disk).unwrap(), []);
        disk.0[510..512].copy_from_slice(&[0x55, 0xaa]);
        let mut entry = |index: usize, start: u32, count: u32| {
            let at = 446 + 16 * index;
            disk.0[at + 4] = 0x83;
            disk.0[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
            disk.0[at + 12..at + 16].copy_from_slice(&count.to_le_bytes());
        };
        entry(0, 64, 100);
        entry(2, 200, 1 << 30); // past the end
        entry(3, 1000, 1048);
        assert_eq!(partitions(&mut disk).unwrap(), [(1, 64 * 512, 100 * 512), (4, 1000 * 512, 1048 * 512)]);
    }

    #[test]
    fn requests_stay_inside_the_disk() {
        let mut device = BlockDevice {
            disk: Box::new(Memory(vec![7; 4096])),
            serial: "mount0".into(),
            name: "t".into(),
            filesystem: Filesystem::Ext4,
            read_only: false,
            failed: false,
        };
        assert_eq!(device.request(REQUEST_IN, 7, &[], 512).unwrap().unwrap(), [7; 512]);
        assert!(device.request(REQUEST_IN, 7, &[], 1024).is_err());
        assert!(device.request(REQUEST_IN, u64::MAX / 256, &[], 512).is_err());
        assert!(device.request(REQUEST_OUT, 8, &[0; 512], 0).is_err());
        device.request(REQUEST_OUT, 1, &[1; 512], 0).unwrap();
        assert_eq!(device.request(REQUEST_IN, 1, &[], 512).unwrap().unwrap(), [1; 512]);
        assert_eq!(device.request(REQUEST_GET_ID, 0, &[], 20).unwrap().unwrap()[..7], *b"mount0\0");
        assert!(device.request(99, 0, &[], 0).unwrap().is_none());
        device.read_only = true;
        assert!(device.request(REQUEST_OUT, 1, &[1; 512], 0).is_err());
    }
}
