//! Microsoft's VHDX ([MS-VHDX]): fixed and dynamic disks, read and written; not differencing ones
//! (a disk with a parent).
//!
//! A log an unclean stop left behind is applied first (in memory only, for a read-only mount).
//! What is written here does not go through the log: a new block is the file's end, and only
//! once it is on the host's disk (at the guest's flush) is its entry in the block table written,
//! eight bytes that a disk's sector holds whole. A stop in between leaves a block unused.
use std::collections::BTreeMap;
use std::fs::File;
use std::io;

use anyhow::{bail, Context, Result};

use super::{broken, read_file, write_file, Disk};

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const PAGE: usize = 4096;

/// A GUID as the file has it (its first three fields little-endian).
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

pub(super) const REGION_BAT: [u8; 16] = guid(0x2DC27766, 0xF623, 0x4200, [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08]);
pub(super) const REGION_METADATA: [u8; 16] = guid(0x8B7CA206, 0x4790, 0x4B9A, [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E]);
pub(super) const FILE_PARAMETERS: [u8; 16] = guid(0xCAA16737, 0xFA36, 0x4D43, [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B]);
pub(super) const VIRTUAL_DISK_SIZE: [u8; 16] = guid(0x2FA54224, 0xCD1B, 0x4876, [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8]);
pub(super) const LOGICAL_SECTOR_SIZE: [u8; 16] = guid(0x8141BF1D, 0xA96F, 0x4709, [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F]);
// These two may be there and change nothing here.
pub(super) const PHYSICAL_SECTOR_SIZE: [u8; 16] = guid(0xCDA348C7, 0x445D, 0x4471, [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56]);
pub(super) const DISK_ID: [u8; 16] = guid(0xBECA12AB, 0xB2E6, 0x4523, [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46]);

const BLOCK_PRESENT: u64 = 6;
const BLOCK_PARTIAL: u64 = 7;
const BLOCK_OFFSET: u64 = !(MIB - 1);

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// CRC-32C of a structure whose own checksum, at 4..8, counts as zeros.
pub(super) fn checksum(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut index = 0;
        while index < 256 {
            let (mut crc, mut bit) = (index as u32, 0);
            while bit < 8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
        }
        table
    };
    let mut crc = !0u32;
    for (index, byte) in bytes.iter().enumerate() {
        let byte = if (4..8).contains(&index) { 0 } else { *byte };
        crc = (crc >> 8) ^ TABLE[((crc ^ byte as u32) & 0xff) as usize];
    }
    !crc
}

fn sealed(bytes: &[u8], signature: &[u8]) -> bool {
    bytes.starts_with(signature) && u32_at(bytes, 4) == checksum(bytes)
}

/// The file, with the pages a log would have changed laid over it when it cannot be written.
struct Pages {
    file: File,
    over: BTreeMap<u64, [u8; PAGE]>,
    length: u64,
}

impl Pages {
    fn read(&self, buffer: &mut [u8], at: u64) -> io::Result<()> {
        read_file(&self.file, buffer, at)?;
        if !self.over.is_empty() {
            let end = at + buffer.len() as u64;
            for (page_at, page) in self.over.range(at / PAGE as u64 * PAGE as u64..end) {
                let (from, to) = (at.max(*page_at), end.min(page_at + PAGE as u64));
                buffer[(from - at) as usize..(to - at) as usize]
                    .copy_from_slice(&page[(from - page_at) as usize..(to - page_at) as usize]);
            }
        }
        Ok(())
    }

    fn bytes(&self, at: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; length];
        self.read(&mut bytes, at)?;
        Ok(bytes)
    }
}

pub struct Vhdx {
    pages: Pages,
    size: u64,
    sector: u64,
    block: u64,
    /// Data blocks per chunk: after each chunk's entries comes a sector bitmap's.
    chunk: u64,
    bat_at: u64,
    bat: Vec<u64>,
    /// Table entries not in the file yet.
    dirty: Vec<usize>,
    /// The headers do not say yet that the file is being changed.
    header: Option<Header>,
    unflushed: bool,
}

struct Header {
    bytes: Vec<u8>,
    /// Which of the two places holds it.
    second: bool,
}

impl Vhdx {
    pub fn open(file: File, read_only: bool) -> Result<Vhdx> {
        let length = file.metadata()?.len();
        let mut pages = Pages { file, over: BTreeMap::new(), length };
        if pages.bytes(0, 8)? != b"vhdxfile" {
            bail!("not a VHDX image");
        }
        let mut header: Option<Header> = None;
        for second in [false, true] {
            let bytes = pages.bytes(if second { 128 * KIB } else { 64 * KIB }, PAGE)?;
            if sealed(&bytes, b"head") && header.as_ref().is_none_or(|h| u64_at(&bytes, 8) > u64_at(&h.bytes, 8)) {
                header = Some(Header { bytes, second });
            }
        }
        let header = header.context("the VHDX image is damaged: neither of its headers is valid")?;
        if u16_at(&header.bytes, 66) != 1 {
            bail!("a VHDX image of version {} (1 is supported)", u16_at(&header.bytes, 66));
        }
        let log_id: [u8; 16] = header.bytes[48..64].try_into().unwrap();
        if log_id != [0; 16] {
            let (log_length, log_at) = (u32_at(&header.bytes, 68) as u64, u64_at(&header.bytes, 72));
            if u16_at(&header.bytes, 64) != 0 || log_length == 0 || log_length % MIB != 0 || log_at % MIB != 0 || log_at < MIB || log_length > 1 << 30 {
                bail!("the VHDX image is damaged: its log's place");
            }
            replay(&mut pages, log_at, log_length as usize, &log_id, read_only).context("applying the log of the VHDX image")?;
        }

        let mut regions = None;
        for at in [192 * KIB, 256 * KIB] {
            let table = pages.bytes(at, 64 << 10)?;
            if sealed(&table, b"regi") {
                regions = Some(table);
                break;
            }
        }
        let regions = regions.context("the VHDX image is damaged: neither of its region tables is valid")?;
        let (mut bat_region, mut metadata) = (None, None);
        for entry in regions[16..].chunks_exact(32).take(u32_at(&regions, 8).min(2047) as usize) {
            let place = (u64_at(entry, 16), u32_at(entry, 24) as u64);
            match entry[..16].try_into().unwrap() {
                REGION_BAT => bat_region = Some(place),
                REGION_METADATA => metadata = Some(place.0),
                _ if u32_at(entry, 28) & 1 != 0 => bail!("a VHDX image with a region this engine does not know"),
                _ => {}
            }
        }
        let ((bat_at, bat_length), metadata) = bat_region.zip(metadata).context("the VHDX image is damaged: a region is missing")?;
        if bat_at < MIB || bat_at % MIB != 0 || metadata < MIB || metadata % MIB != 0 || metadata >= length || bat_at >= length {
            bail!("the VHDX image is damaged: where its regions are");
        }

        let table = pages.bytes(metadata, 64 << 10)?;
        if !table.starts_with(b"metadata") {
            bail!("the VHDX image is damaged: its metadata");
        }
        let (mut block, mut parent, mut size, mut sector) = (0, false, 0, 0);
        for entry in table[32..].chunks_exact(32).take(u16_at(&table, 10).min(2047) as usize) {
            let item = |length| pages.bytes(metadata + u32_at(entry, 16) as u64, length);
            match entry[..16].try_into().unwrap() {
                FILE_PARAMETERS => {
                    let item = item(8)?;
                    (block, parent) = (u32_at(&item, 0) as u64, u32_at(&item, 4) & 2 != 0);
                }
                VIRTUAL_DISK_SIZE => size = u64_at(&item(8)?, 0),
                LOGICAL_SECTOR_SIZE => sector = u32_at(&item(4)?, 0) as u64,
                PHYSICAL_SECTOR_SIZE | DISK_ID => {}
                _ if parent || u32_at(entry, 24) & 4 != 0 => {
                    if parent {
                        bail!("a differencing VHDX image, which has a parent (not supported: merge it, or qemu-img convert it)");
                    }
                    bail!("a VHDX image with metadata this engine does not know");
                }
                _ => {}
            }
        }
        if parent {
            bail!("a differencing VHDX image, which has a parent (not supported: merge it, or qemu-img convert it)");
        }
        if !block.is_power_of_two() || !(MIB..=256 * MIB).contains(&block) || !matches!(sector, 512 | 4096) || size == 0 || size > 64 << 40 {
            bail!("the VHDX image is damaged: its block, sector or disk size");
        }
        let chunk = (sector << 23) / block;
        let blocks = size.div_ceil(block);
        let entries = blocks + (blocks - 1) / chunk;
        if entries * 8 > bat_length {
            bail!("the VHDX image is damaged: its block table is too short");
        }
        let bat = pages.bytes(bat_at, entries as usize * 8)?.chunks_exact(8).map(|b| u64_at(b, 0)).collect();
        let mut disk = Vhdx { pages, size, sector, block, chunk, bat_at, bat, dirty: Vec::new(), header: Some(header), unflushed: false };
        if log_id != [0; 16] && !read_only {
            // applied: the headers say there is none any more, before anything else is written
            disk.prepare()?;
        }
        Ok(disk)
    }

    /// Where a block's data is in the file; `None`: it reads as zeros.
    fn place(&self, index: usize) -> io::Result<Option<u64>> {
        let entry = self.bat[index];
        match entry & 7 {
            BLOCK_PRESENT => {
                let at = entry & BLOCK_OFFSET;
                // not over the headers and the block table: the guest writes there
                let table_end = self.bat_at + self.bat.len() as u64 * 8;
                if at < MIB || (at < table_end && self.bat_at < at + self.block) {
                    return Err(broken(format!("the VHDX image is damaged: a block at {at:#x}")));
                }
                Ok(Some(at))
            }
            BLOCK_PARTIAL => Err(broken("the VHDX image is damaged: a block of a parent it does not have")),
            _ => Ok(None),
        }
    }

    /// The pieces of `at..at + length` in one block: the range, its table entry, where in it.
    fn pieces(&self, at: u64, length: usize) -> impl Iterator<Item = (std::ops::Range<usize>, usize, u64)> {
        let (block, chunk) = (self.block, self.chunk);
        let mut done = 0;
        std::iter::from_fn(move || {
            if done == length {
                return None;
            }
            let here = at + done as u64;
            let (number, within) = (here / block, here % block);
            let count = ((block - within) as usize).min(length - done);
            done += count;
            Some((done - count..done, (number + number / chunk) as usize, within))
        })
    }

    /// Before the first change: both headers say, with new ids, that the file is not what it was.
    fn prepare(&mut self) -> io::Result<()> {
        self.unflushed = true;
        let Some(Header { mut bytes, mut second }) = self.header.take() else { return Ok(()) };
        bytes[16..32].copy_from_slice(&rand::random::<[u8; 16]>()); // FileWriteGuid
        bytes[32..48].copy_from_slice(&rand::random::<[u8; 16]>()); // DataWriteGuid
        bytes[48..64].fill(0); // the log is empty
        for _ in 0..2 {
            second = !second;
            let sequence = u64_at(&bytes, 8) + 1;
            bytes[8..16].copy_from_slice(&sequence.to_le_bytes());
            let sum = checksum(&bytes);
            bytes[4..8].copy_from_slice(&sum.to_le_bytes());
            write_file(&self.pages.file, &bytes, if second { 128 * KIB } else { 64 * KIB })?;
            self.pages.file.sync_data()?;
        }
        Ok(())
    }
}

impl Disk for Vhdx {
    fn size(&self) -> u64 {
        self.size
    }

    fn sector_size(&self) -> u64 {
        self.sector
    }

    fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()> {
        for (range, index, within) in self.pieces(at, buffer.len()) {
            match self.place(index)? {
                Some(block) => self.pages.read(&mut buffer[range], block + within)?,
                None => buffer[range].fill(0),
            }
        }
        Ok(())
    }

    fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.prepare()?;
        for (range, index, within) in self.pieces(at, bytes.len()) {
            let block = match self.place(index)? {
                Some(block) => block,
                None => {
                    // zeros, as what the file grows by is
                    let block = self.pages.length.next_multiple_of(MIB);
                    self.pages.file.set_len(block + self.block)?;
                    self.pages.length = block + self.block;
                    self.bat[index] = block | BLOCK_PRESENT;
                    self.dirty.push(index);
                    block
                }
            };
            write_file(&self.pages.file, &bytes[range], block + within)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.unflushed {
            return Ok(());
        }
        // (all of it: a new length too)
        self.pages.file.sync_all()?;
        if !self.dirty.is_empty() {
            for index in &self.dirty {
                write_file(&self.pages.file, &self.bat[*index].to_le_bytes(), self.bat_at + *index as u64 * 8)?;
            }
            self.pages.file.sync_data()?;
            self.dirty.clear();
        }
        self.unflushed = false;
        Ok(())
    }
}

/// One entry of the log, checked.
struct LogEntry {
    /// Where in the log it starts, and how long it is.
    at: usize,
    length: usize,
    tail: usize,
    sequence: u64,
}

/// `length` bytes of the log, which goes round.
fn around(log: &[u8], at: usize, length: usize) -> Vec<u8> {
    let first = length.min(log.len() - at);
    [&log[at..at + first], &log[..length - first]].concat()
}

fn log_entry(log: &[u8], at: usize, id: &[u8; 16]) -> Option<LogEntry> {
    let head = &log[at..at + PAGE];
    let (length, tail, sequence) = (u32_at(head, 8) as usize, u32_at(head, 12) as usize, u64_at(head, 16));
    if !head.starts_with(b"loge") || head[32..48] != *id || sequence == 0 {
        return None;
    }
    if length == 0 || length % PAGE != 0 || length > log.len() || tail % PAGE != 0 || tail >= log.len() {
        return None;
    }
    sealed(&around(log, at, length), b"loge").then_some(LogEntry { at, length, tail, sequence })
}

/// Applies the newest complete run of log entries: into the file, or over it in memory.
fn replay(pages: &mut Pages, log_at: u64, log_length: usize, id: &[u8; 16], read_only: bool) -> Result<()> {
    let log = pages.bytes(log_at, log_length)?;
    let mut newest: Option<Vec<LogEntry>> = None;
    let mut start = 0;
    while start < log_length {
        // the entries that follow each other from here
        let (mut run, mut at, mut total) = (Vec::<LogEntry>::new(), start, 0);
        while let Some(entry) = log_entry(&log, at, id) {
            total += entry.length;
            if total > log_length || run.last().is_some_and(|last| entry.sequence != last.sequence + 1) {
                break;
            }
            at = (at + entry.length) % log_length;
            run.push(entry);
        }
        // the last one says where the run it belongs to starts
        let complete = run.last().map(|last| last.tail).and_then(|tail| run.iter().position(|entry| entry.at == tail));
        start += run.iter().map(|entry| entry.length).sum::<usize>().max(PAGE);
        if let Some(first) = complete {
            run.drain(..first);
            let head = |run: &[LogEntry]| run.last().map(|entry| entry.sequence);
            if newest.as_ref().is_none_or(|newest| head(&run) > head(newest)) {
                newest = Some(run);
            }
        }
    }
    let Some(run) = newest else { bail!("it is damaged: no complete entry in it") };

    let last = &log[run.last().expect("a run has entries").at..];
    let (flushed, end) = (u64_at(last, 48), u64_at(last, 56));
    if pages.length < flushed {
        bail!("the file is shorter than its log says: it was cut");
    }
    if !read_only && pages.length < end {
        pages.file.set_len(end)?;
    }
    pages.length = pages.length.max(end);

    let limit = pages.length;
    let mut apply = |at: u64, page: [u8; PAGE]| -> Result<()> {
        if at % PAGE as u64 != 0 || at >= pages.length || (at < log_at + log_length as u64 && log_at < at + PAGE as u64) {
            bail!("it is damaged: a page at {at:#x}");
        }
        match read_only {
            true => drop(pages.over.insert(at, page)),
            false => write_file(&pages.file, &page, at)?,
        }
        Ok(())
    };
    for entry in &run {
        let bytes = around(&log, entry.at, entry.length);
        let count = u32_at(&bytes, 24) as usize;
        let mut data_at = (64 + count * 32).next_multiple_of(PAGE);
        if data_at > bytes.len() {
            bail!("it is damaged: an entry's descriptors");
        }
        for descriptor in bytes[64..64 + count * 32].chunks_exact(32) {
            let at = u64_at(descriptor, 16);
            if u64_at(descriptor, 24) != entry.sequence {
                bail!("it is damaged: a descriptor");
            }
            match &descriptor[..4] {
                b"zero" => {
                    let length = u64_at(descriptor, 8);
                    if length % PAGE as u64 != 0 || at.checked_add(length).is_none_or(|end| end > limit) {
                        bail!("it is damaged: a descriptor of zeros");
                    }
                    for page in 0..length / PAGE as u64 {
                        apply(at + page * PAGE as u64, [0; PAGE])?;
                    }
                }
                b"desc" => {
                    let data = bytes.get(data_at..data_at + PAGE).context("it is damaged: an entry's data")?;
                    data_at += PAGE;
                    let sequence = (u32_at(data, 4) as u64) << 32 | u32_at(data, PAGE - 4) as u64;
                    if !data.starts_with(b"data") || sequence != entry.sequence {
                        bail!("it is damaged: an entry's data");
                    }
                    // the page's first 8 and last 4 bytes are in the descriptor
                    let mut page: [u8; PAGE] = data.try_into().unwrap();
                    page[..8].copy_from_slice(&descriptor[8..16]);
                    page[PAGE - 4..].copy_from_slice(&descriptor[4..8]);
                    apply(at, page)?;
                }
                _ => bail!("it is damaged: a descriptor"),
            }
        }
    }
    if !read_only {
        pages.file.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_of_the_standard_check() {
        // "123456789" has 0xE3069283; the checksum's own place here is bytes 4..8
        assert_eq!(checksum(b"1234\0\0\0\09"), checksum(b"1234\x01\x02\x03\x049"));
        let mut all = 0xffff_ffffu32;
        for byte in b"123456789" {
            all ^= *byte as u32;
            for _ in 0..8 {
                all = if all & 1 != 0 { (all >> 1) ^ 0x82F6_3B78 } else { all >> 1 };
            }
        }
        assert_eq!(!all, 0xE306_9283);
    }
}
