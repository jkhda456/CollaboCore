//! Zip archives mounted in the guest as read-only folders (`--mount FILE.zip:/path`,
//! image_fs.rs): their list of files, and the files' bytes.
//!
//! A stored file is read where it is in the archive. A deflated one cannot be read from the
//! middle, so it is inflated whole when first read, its size and CRC checked: a small one into
//! memory, where the ones read last are kept; a large one into a temporary file, which goes with
//! this process.
//!
//! Zip64 archives are read; encrypted files and other compression methods are not. Permissions
//! and symbolic links are those a Unix zip has; from other systems files are 0644, folders 0755.
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::share_dir::{S_IFDIR, S_IFLNK, S_IFREG};

const S_IFMT: u32 = 0o170000;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;

/// Up to this size a file is inflated into memory, of which so much is kept.
const SMALL: u64 = 8 << 20;
const KEPT: usize = 32 << 20;

/// Where a file is in the archive.
pub struct Zipped {
    header: u64,
    compressed: u64,
    method: u16,
    crc: u32,
}

pub struct Entry {
    pub name: String,
    /// With its type: a folder, a regular file or a symbolic link.
    pub mode: u32,
    pub mtime: u64,
    pub size: u64,
    pub data: Zipped,
    /// A symbolic link's target.
    pub link: Option<String>,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn damaged() -> String {
    "a damaged zip archive (its list of files)".into()
}

/// Where the central directory is: its entries, size and offset.
fn directory(file: &mut (impl Read + Seek)) -> Result<(u64, u64, u64), String> {
    let io = |e: io::Error| e.to_string();
    let length = file.seek(SeekFrom::End(0)).map_err(io)?;
    // the end record is 22 bytes and a comment of at most 65535; before it, zip64's locator
    let tail_length = length.min(22 + 65535 + 20);
    let mut tail = vec![0u8; tail_length as usize];
    file.seek(SeekFrom::Start(length - tail_length)).map_err(io)?;
    file.read_exact(&mut tail).map_err(io)?;
    let end = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&at| u32_at(&tail, at) == 0x0605_4b50 && at + 22 + u16_at(&tail, at + 20) as usize <= tail.len())
        .ok_or("not a zip archive")?;
    let (count, size, start) = (u16_at(&tail, end + 10), u32_at(&tail, end + 12), u32_at(&tail, end + 16));
    let (count, size, start) = match end.checked_sub(20).filter(|&at| u32_at(&tail, at) == 0x0706_4b50) {
        Some(locator) => {
            let mut record = [0u8; 56];
            file.seek(SeekFrom::Start(u64_at(&tail, locator + 8))).map_err(io)?;
            file.read_exact(&mut record).map_err(|_| damaged())?;
            if u32_at(&record, 0) != 0x0606_4b50 {
                return Err(damaged());
            }
            (u64_at(&record, 32), u64_at(&record, 40), u64_at(&record, 48))
        }
        None if count == u16::MAX || size == u32::MAX || start == u32::MAX => return Err(damaged()),
        None => (count as u64, size as u64, start as u64),
    };
    if start.checked_add(size).is_none_or(|end| end > length) {
        return Err(damaged());
    }
    Ok((count, size, start))
}

/// Days from 1970-01-01 to a date.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    year.div_euclid(400) * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
}

/// A DOS time, which has no zone: taken as UTC.
fn dos_time(date: u16, time: u16) -> u64 {
    let (date, time) = (date as i64, time as i64);
    let day = days(1980 + (date >> 9), (date >> 5 & 15).clamp(1, 12), (date & 31).max(1));
    (day * 86400 + (time >> 11) * 3600 + (time >> 5 & 63) * 60 + (time & 31) * 2) as u64
}

/// A name's bytes as text. One that is not UTF-8 (an old Windows zip, in that computer's own
/// code page, which the archive does not name) keeps its other bytes as %XX.
fn text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for byte in chunk.invalid() {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The archive's files, in its order.
pub fn entries(file: &mut File) -> Result<Vec<Entry>, String> {
    let (count, size, start) = directory(file)?;
    let mut list = vec![0u8; usize::try_from(size).map_err(|_| damaged())?];
    file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    file.read_exact(&mut list).map_err(|e| e.to_string())?;

    let mut entries = Vec::new();
    let mut rest = list.as_slice();
    for _ in 0..count {
        if rest.len() < 46 || u32_at(rest, 0) != 0x0201_4b50 {
            return Err(damaged());
        }
        let head = rest;
        let (name_length, extra_length, comment_length) = (u16_at(head, 28) as usize, u16_at(head, 30) as usize, u16_at(head, 32) as usize);
        let name = head.get(46..46 + name_length).ok_or_else(damaged)?;
        let mut extra = head.get(46 + name_length..46 + name_length + extra_length).ok_or_else(damaged)?;
        rest = head.get(46 + name_length + extra_length + comment_length..).ok_or_else(damaged)?;

        let (system, flags, method, crc) = (head[5], u16_at(head, 8), u16_at(head, 10), u32_at(head, 16));
        let (mut compressed, mut size, mut header) = (u32_at(head, 20) as u64, u32_at(head, 24) as u64, u32_at(head, 42) as u64);
        let mut mtime = dos_time(u16_at(head, 14), u16_at(head, 12));
        let mut name_text = text(name);
        while extra.len() >= 4 {
            let (kind, length) = (u16_at(extra, 0), u16_at(extra, 2) as usize);
            let Some(body) = extra.get(4..4 + length) else { break };
            match kind {
                // zip64: those of the three that did not fit, in this order
                0x0001 => {
                    let mut wide = body.chunks_exact(8).map(|b| u64_at(b, 0));
                    for field in [&mut size, &mut compressed, &mut header] {
                        if *field == u32::MAX as u64 {
                            *field = wide.next().ok_or_else(damaged)?;
                        }
                    }
                }
                0x5455 if length >= 5 && body[0] & 1 != 0 => mtime = u32_at(body, 1) as u64,
                // Info-ZIP's name in UTF-8, if it is still this name's
                0x7075 if length > 5 && body[0] == 1 && u32_at(body, 1) == crc32fast::hash(name) => name_text = text(&body[5..]),
                _ => {}
            }
            extra = &extra[4 + length..];
        }
        if system == 0 && !name_text.contains('/') {
            name_text = name_text.replace('\\', "/"); // some Windows programs' zips
        }

        // Unix (3) and macOS (19) keep the mode in the attributes' upper half
        let mode = if matches!(system, 3 | 19) { u32_at(head, 38) >> 16 } else { 0 };
        let permissions = |default| if mode & 0o7777 == 0 && mode & S_IFMT == 0 { default } else { mode & 0o7777 };
        let mode = match mode & S_IFMT {
            _ if name_text.ends_with('/') => S_IFDIR | permissions(0o755),
            S_IFDIR => S_IFDIR | permissions(0o755),
            S_IFLNK => S_IFLNK | 0o777,
            S_IFREG | 0 => S_IFREG | permissions(0o644),
            _ => continue, // a device, a fifo
        };
        if mode & S_IFMT != S_IFDIR {
            if flags & 1 != 0 {
                return Err(format!("{name_text} is encrypted (not supported)"));
            }
            if !matches!(method, STORED | DEFLATED) {
                return Err(format!("{name_text}: compression method {method} (stored and deflated are supported)"));
            }
            if method == STORED && size != compressed {
                return Err(damaged());
            }
        }
        let data = Zipped { header, compressed, method, crc };
        let link = match mode & S_IFMT {
            S_IFLNK if size > 4096 => return Err(damaged()),
            S_IFLNK => {
                let mut target = Vec::new();
                data.inflate(file, size, &mut target).map_err(|error| format!("{name_text}: {error}"))?;
                Some(text(&target))
            }
            _ => None,
        };
        entries.push(Entry { name: name_text, mode, mtime, size, data, link });
    }
    Ok(entries)
}

fn read_exact_at(file: &File, buffer: &mut [u8], at: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_exact_at(file, buffer, at);
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < buffer.len() {
            match std::os::windows::fs::FileExt::seek_read(file, &mut buffer[done..], at + done as u64)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                count => done += count,
            }
        }
        Ok(())
    }
}

/// Reads a stretch of a file, without moving the place others read it from.
struct Stretch<'a> {
    file: &'a File,
    at: u64,
    left: u64,
}

impl Read for Stretch<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.left.min(buffer.len() as u64) as usize;
        read_exact_at(self.file, &mut buffer[..count], self.at)?;
        self.at += count as u64;
        self.left -= count as u64;
        Ok(count)
    }
}

impl Zipped {
    /// Where the bytes start: after the file's own header, whose length only it says.
    fn start(&self, file: &File) -> io::Result<u64> {
        let mut local = [0u8; 30];
        read_exact_at(file, &mut local, self.header)?;
        if u32_at(&local, 0) != 0x0403_4b50 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a damaged zip archive (a file's header)"));
        }
        Ok(self.header + 30 + u16_at(&local, 26) as u64 + u16_at(&local, 28) as u64)
    }

    /// Writes the whole file to `out`, which must come out as the archive's list says.
    fn inflate(&self, file: &File, size: u64, out: &mut impl Write) -> io::Result<()> {
        let packed = Stretch { file, at: self.start(file)?, left: self.compressed };
        let mut reader: Box<dyn Read + '_> = match self.method {
            STORED => Box::new(packed),
            _ => Box::new(flate2::read::DeflateDecoder::new(io::BufReader::with_capacity(256 << 10, packed))),
        };
        let (mut buffer, mut crc, mut total) = (vec![0u8; 256 << 10], crc32fast::Hasher::new(), 0u64);
        loop {
            let count = reader.read(&mut buffer)?;
            total += count as u64;
            if count == 0 || total > size {
                break;
            }
            crc.update(&buffer[..count]);
            out.write_all(&buffer[..count])?;
        }
        if total != size || crc.finalize() != self.crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "its size or CRC does not match (a damaged zip archive)"));
        }
        Ok(())
    }
}

/// A temporary file that is gone when it is closed, however this process ends.
fn temporary() -> io::Result<File> {
    let path = std::env::temp_dir().join(format!("collabo-zip-{:032x}", rand::random::<u128>()));
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;
        options.custom_flags(FILE_FLAG_DELETE_ON_CLOSE).attributes(FILE_ATTRIBUTE_TEMPORARY).share_mode(0);
        options.open(&path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = options.mode(0o600).open(&path)?;
        std::fs::remove_file(&path)?;
        Ok(file)
    }
}

/// The deflated files read so far, by their node.
#[derive(Default)]
pub struct Inflated {
    small: HashMap<u64, (u64, Vec<u8>)>,
    large: HashMap<u64, File>,
    clock: u64,
}

impl Inflated {
    /// `want` bytes at `offset` of a file of `size` (all within it).
    pub fn read(&mut self, archive: &File, node: u64, zipped: &Zipped, size: u64, offset: u64, want: usize) -> io::Result<Vec<u8>> {
        if want == 0 {
            return Ok(Vec::new());
        }
        let mut buffer = vec![0u8; want];
        if zipped.method == STORED {
            read_exact_at(archive, &mut buffer, zipped.start(archive)? + offset)?;
            return Ok(buffer);
        }
        if size > SMALL {
            if !self.large.contains_key(&node) {
                let mut file = temporary()?;
                zipped.inflate(archive, size, &mut file)?;
                self.large.insert(node, file);
            }
            read_exact_at(&self.large[&node], &mut buffer, offset)?;
            return Ok(buffer);
        }
        self.clock += 1;
        if !self.small.contains_key(&node) {
            let mut data = Vec::with_capacity(size as usize);
            zipped.inflate(archive, size, &mut data)?;
            let mut kept: usize = self.small.values().map(|(_, data)| data.len()).sum();
            while kept + data.len() > KEPT {
                let Some(oldest) = self.small.iter().min_by_key(|(_, (used, _))| *used).map(|(node, _)| *node) else { break };
                kept -= self.small.remove(&oldest).map_or(0, |(_, data)| data.len());
            }
            self.small.insert(node, (0, data));
        }
        let (used, data) = self.small.get_mut(&node).expect("just put there");
        *used = self.clock;
        buffer.copy_from_slice(&data[offset as usize..offset as usize + want]);
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_names() {
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2000, 3, 1), 11017);
        // 2026-12-27 04:15:26
        assert_eq!(dos_time((46 << 9) | (12 << 5) | 27, (4 << 11) | (15 << 5) | 13), 1798344926);
        assert_eq!(text("한글.txt".as_bytes()), "한글.txt");
        assert_eq!(text(b"\xc7\xd1.txt"), "%C7%D1.txt"); // CP949
    }
}
