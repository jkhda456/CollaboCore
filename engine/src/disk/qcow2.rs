//! QEMU's qcow2 (docs/interop/qcow2.rst), versions 2 and 3: read, with backing files, internal
//! snapshots and deflated clusters; written in place where a cluster is the image's own, else to
//! a new one at the file's end.
//!
//! The order of writes keeps the image valid at any moment: a new cluster is counted (refcount)
//! and filled at once, but the tables that lead to it change in memory only, until the guest asks
//! for a flush. Then: what is there to the host's disk, the L2 tables, again to the disk, and
//! the L1 entries of new L2 tables. A stop in between leaks clusters (`qemu-img check` counts
//! them, `-r leaks` frees them) and loses nothing that was flushed.
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use anyhow::{bail, Context, Result};

use super::{broken, read_file, write_file, Disk};

const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
const ZERO: u64 = 1;
const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;

/// How many bytes of L2 tables are kept. (Few in the tests, for them to come and go.)
const L2_KEPT: usize = if cfg!(test) { 32 << 10 } else { 16 << 20 };
/// Backing files of backing files.
const DEEPEST: usize = 16;

struct Table {
    entries: Vec<u64>,
    /// Entries `dirty.0..dirty.1` are not in the file yet.
    dirty: Option<(usize, usize)>,
    used: u64,
}

pub struct Qcow2 {
    file: File,
    size: u64,
    version: u32,
    cluster_bits: u32,
    l1_at: u64,
    l1: Vec<u64>,
    /// L1 entries not in the file yet.
    l1_dirty: Vec<usize>,
    /// L2 tables by where they are in the file.
    l2: HashMap<u64, Table>,
    clock: u64,
    backing: Option<Box<dyn Disk>>,
    /// The deflated cluster read last (its L2 entry), as reads come in pieces of one.
    inflated: Option<(u64, Vec<u8>)>,

    refcount_bits: u32,
    refcount_table_at: u64,
    refcount_table: Vec<u64>,
    /// Where a new cluster may be: from the file's end on.
    next: u64,
    /// Clusters the new tables no longer use, given back once those are in the file.
    replaced: Vec<u64>,
    /// Data was written since the last flush.
    unflushed: bool,
    /// Header bits to clear before the first write.
    autoclear: bool,
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}

fn read_table(file: &File, at: u64, entries: usize) -> io::Result<Vec<u64>> {
    let mut bytes = vec![0u8; entries * 8];
    read_file(file, &mut bytes, at)?;
    Ok(bytes.chunks_exact(8).map(|b| u64::from_be_bytes(b.try_into().unwrap())).collect())
}

fn table_bytes(entries: &[u64]) -> Vec<u8> {
    entries.iter().flat_map(|entry| entry.to_be_bytes()).collect()
}

impl Qcow2 {
    pub fn open(file: File, path: &Path, read_only: bool) -> Result<Qcow2> {
        Qcow2::open_at_depth(file, path, read_only, 0)
    }

    fn open_at_depth(file: File, path: &Path, read_only: bool, depth: usize) -> Result<Qcow2> {
        let mut header = vec![0u8; 4096];
        read_file(&file, &mut header, 0)?;
        if &header[0..4] != b"QFI\xfb" {
            bail!("not a qcow2 image");
        }
        let version = be32(&header, 4);
        if !(2..=3).contains(&version) {
            bail!("a qcow2 image of version {version} (2 and 3 are supported)");
        }
        let (backing_at, backing_length) = (be64(&header, 8), be32(&header, 16) as usize);
        let (cluster_bits, size, encryption) = (be32(&header, 20), be64(&header, 24), be32(&header, 32));
        let (l1_size, l1_at) = (be32(&header, 36) as u64, be64(&header, 40));
        let (refcount_table_at, refcount_table_clusters) = (be64(&header, 48), be32(&header, 56) as u64);
        let (incompatible, autoclear, refcount_order, header_length) = match version {
            2 => (0, 0, 4, 72),
            _ => (be64(&header, 72), be64(&header, 88), be32(&header, 96), be32(&header, 100) as usize),
        };
        if !(9..=21).contains(&cluster_bits) || refcount_order > 6 || !(72..=4096).contains(&header_length) {
            bail!("a broken qcow2 header");
        }
        if encryption != 0 {
            bail!("an encrypted qcow2 image (not supported)");
        }
        const DIRTY: u64 = 1;
        const CORRUPT: u64 = 2;
        for (bit, what) in [(4, "with an external data file"), (8, "compressed with zstd"), (16, "with extended L2 entries")] {
            if incompatible & bit != 0 {
                bail!("a qcow2 image {what} (not supported: qemu-img convert -O qcow2 makes a plain one)");
            }
        }
        if incompatible & !(DIRTY | CORRUPT | 4 | 8 | 16) != 0 {
            bail!("a qcow2 image with features this engine does not know ({incompatible:#x})");
        }
        if incompatible & (DIRTY | CORRUPT) != 0 && !read_only {
            bail!("the qcow2 image was not closed properly or is damaged: qemu-img check -r all repairs it (:ro mounts it as it is)");
        }

        let cluster = 1u64 << cluster_bits;
        let covered = l1_size.saturating_mul(cluster / 8).saturating_mul(cluster);
        let aligned = |at: u64| at % cluster == 0 && at != 0;
        if (size > 0 && (covered < size || !aligned(l1_at))) || l1_size > (32 << 20) / 8 || !aligned(refcount_table_at) {
            bail!("a broken qcow2 header (its tables)");
        }
        let refcount_table_size = refcount_table_clusters * cluster / 8;
        if refcount_table_size > (8 << 20) / 8 {
            bail!("a broken qcow2 header (its refcount table)");
        }
        let l1 = read_table(&file, l1_at, l1_size as usize)?;
        let refcount_table = match read_only {
            true => Vec::new(),
            false => read_table(&file, refcount_table_at, refcount_table_size as usize)?,
        };
        let next = file.metadata()?.len().div_ceil(cluster);
        if !read_only {
            if refcount_order < 3 {
                bail!("a qcow2 image with {}-bit refcounts can only be mounted read-only (:ro)", 1 << refcount_order);
            }
            // what the refcount table can count, against the image written full: data, its
            // tables and refcounts, and the snapshots' part (all that is there now)
            let counted = refcount_table_size.saturating_mul(cluster * 8 >> refcount_order);
            let data = size.div_ceil(cluster);
            if counted < next + data + data / (cluster / 8) + data / (cluster * 8 >> refcount_order) + 16 {
                bail!("the qcow2 image's refcount table is too small for it to be written full (qemu-img convert -O qcow2 makes a new one)");
            }
        }

        let backing = match backing_at {
            0 => None,
            _ => {
                if backing_length > 1023 {
                    bail!("a broken qcow2 header (its backing file)");
                }
                let mut name = vec![0u8; backing_length];
                read_file(&file, &mut name, backing_at)?;
                let name = String::from_utf8(name).context("the backing file's name is not UTF-8")?;
                let format = backing_format(&file, header_length as u64, cluster)?;
                Some(open_backing(path, &name, format.as_deref(), depth).with_context(|| format!("its backing file {name}"))?)
            }
        };

        Ok(Qcow2 {
            file,
            size,
            version,
            cluster_bits,
            l1_at,
            l1,
            l1_dirty: Vec::new(),
            l2: HashMap::new(),
            clock: 0,
            backing,
            inflated: None,
            refcount_bits: 1 << refcount_order,
            refcount_table_at,
            refcount_table,
            next,
            replaced: Vec::new(),
            unflushed: false,
            autoclear: autoclear != 0,
        })
    }

    fn cluster(&self) -> u64 {
        1 << self.cluster_bits
    }

    /// Where in the L1 table and its L2 table the cluster of a disk offset is.
    fn index(&self, at: u64) -> (usize, usize) {
        let l2_bits = self.cluster_bits - 3;
        ((at >> (self.cluster_bits + l2_bits)) as usize, (at >> self.cluster_bits) as usize & ((1 << l2_bits) - 1))
    }

    /// An offset of a table or a cluster: aligned, and not where the image's own header and
    /// tables are (a broken or made-up image could have the guest write over those).
    fn placed(&self, at: u64) -> io::Result<u64> {
        let over = |start: u64, length: u64| at < start + length && start < at + self.cluster();
        if at % self.cluster() != 0
            || at < self.cluster()
            || over(self.l1_at, self.l1.len() as u64 * 8)
            || over(self.refcount_table_at, self.refcount_table.len() as u64 * 8)
        {
            return Err(broken(format!("the qcow2 image is damaged: a cluster at {at:#x}")));
        }
        Ok(at)
    }

    /// The L2 table at a file offset.
    fn table(&mut self, at: u64) -> io::Result<&mut Table> {
        self.clock += 1;
        if !self.l2.contains_key(&at) {
            if self.l2.len() * self.cluster() as usize >= L2_KEPT.max(4 * self.cluster() as usize) {
                if self.l2.values().any(|table| table.dirty.is_some()) {
                    self.commit()?;
                }
                let oldest = self.l2.iter().min_by_key(|(_, table)| table.used).map(|(at, _)| *at);
                self.l2.remove(&oldest.expect("a table to drop"));
            }
            let entries = read_table(&self.file, at, self.cluster() as usize / 8)?;
            self.l2.insert(at, Table { entries, dirty: None, used: 0 });
        }
        let table = self.l2.get_mut(&at).expect("just put there");
        table.used = self.clock;
        Ok(table)
    }

    /// The L2 entry of a disk offset; 0 where there is none.
    fn entry(&mut self, at: u64) -> io::Result<u64> {
        let (l1, l2) = self.index(at);
        match self.l1[l1] & OFFSET {
            0 => Ok(0),
            table => {
                let table = self.placed(table)?;
                Ok(self.table(table)?.entries[l2])
            }
        }
    }

    /// Where a deflated cluster is: its offset, and how many bytes to look at.
    fn deflated(&self, entry: u64) -> (u64, u64) {
        let bits = 62 - (self.cluster_bits - 8);
        let at = entry & ((1 << bits) - 1);
        let sectors = (entry & !(COPIED | COMPRESSED)) >> bits;
        (at, (sectors + 1) * 512 - at % 512)
    }

    /// Reads within one cluster, given its L2 entry.
    fn read_cluster(&mut self, entry: u64, buffer: &mut [u8], at: u64) -> io::Result<()> {
        let within = at & (self.cluster() - 1);
        if entry & COMPRESSED != 0 {
            if self.inflated.as_ref().is_none_or(|(which, _)| *which != entry) {
                let (start, length) = self.deflated(entry);
                let mut packed = vec![0u8; length as usize];
                read_file(&self.file, &mut packed, start)?;
                let mut data = vec![0u8; self.cluster() as usize];
                flate2::read::DeflateDecoder::new(packed.as_slice())
                    .read_exact(&mut data)
                    .map_err(|error| broken(format!("the qcow2 image is damaged: a deflated cluster at {start:#x} ({error})")))?;
                self.inflated = Some((entry, data));
            }
            let data = &self.inflated.as_ref().expect("just put there").1;
            buffer.copy_from_slice(&data[within as usize..within as usize + buffer.len()]);
            return Ok(());
        }
        if self.version >= 3 && entry & ZERO != 0 {
            buffer.fill(0);
            return Ok(());
        }
        match entry & OFFSET {
            0 => match &mut self.backing {
                // the backing file may be shorter
                Some(backing) => {
                    let there = backing.size().saturating_sub(at).min(buffer.len() as u64) as usize;
                    backing.read_at(&mut buffer[..there], at)?;
                    buffer[there..].fill(0);
                    Ok(())
                }
                None => {
                    buffer.fill(0);
                    Ok(())
                }
            },
            cluster => read_file(&self.file, buffer, self.placed(cluster)? + within),
        }
    }

    // --- refcounts

    fn per_block(&self) -> u64 {
        self.cluster() * 8 / self.refcount_bits as u64
    }

    fn refcount(&self, cluster: u64) -> io::Result<u64> {
        let block = self.refcount_table.get((cluster / self.per_block()) as usize).copied().unwrap_or(0) & OFFSET;
        if block == 0 {
            return Ok(0);
        }
        let width = self.refcount_bits as usize / 8;
        let mut bytes = [0u8; 8];
        read_file(&self.file, &mut bytes[8 - width..], self.placed(block)? + cluster % self.per_block() * width as u64)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn set_refcount(&self, cluster: u64, count: u64) -> io::Result<()> {
        let block = self.refcount_table[(cluster / self.per_block()) as usize] & OFFSET;
        let width = self.refcount_bits as usize / 8;
        write_file(&self.file, &count.to_be_bytes()[8 - width..], self.placed(block)? + cluster % self.per_block() * width as u64)
    }

    /// A new cluster, zeros, at the end of the file: its offset there.
    fn allocate(&mut self) -> io::Result<u64> {
        loop {
            let cluster = self.next;
            self.next += 1;
            let block = (cluster / self.per_block()) as usize;
            let at = cluster << self.cluster_bits;
            match self.refcount_table.get(block) {
                None => return Err(io::ErrorKind::StorageFull.into()),
                // the first cluster of a stretch not counted yet becomes its refcount block,
                // which counts itself; there for good before the table leads to it
                Some(entry) if entry & OFFSET == 0 => {
                    let width = self.refcount_bits as usize / 8;
                    let mut bytes = vec![0u8; self.cluster() as usize];
                    bytes[(cluster % self.per_block()) as usize * width + width - 1] = 1;
                    write_file(&self.file, &bytes, at)?;
                    self.file.sync_data()?;
                    write_file(&self.file, &at.to_be_bytes(), self.refcount_table_at + block as u64 * 8)?;
                    self.refcount_table[block] = at;
                }
                Some(_) if self.refcount(cluster)? != 0 => {}
                Some(_) => {
                    self.file.set_len(at + self.cluster())?;
                    self.set_refcount(cluster, 1)?;
                    return Ok(at);
                }
            }
        }
    }

    // --- writing

    fn prepare(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.autoclear) {
            // the features those bits stand for (dirty bitmaps) would not know of the writes
            write_file(&self.file, &[0; 8], 88)?;
            self.file.sync_data()?;
        }
        self.unflushed = true;
        Ok(())
    }

    /// The L2 table of an L1 entry, the image's own: made, or copied from a snapshot's.
    fn own_table(&mut self, l1: usize) -> io::Result<u64> {
        let old = self.l1[l1];
        if old & COPIED != 0 {
            return self.placed(old & OFFSET);
        }
        let entries = match old & OFFSET {
            0 => vec![0; self.cluster() as usize / 8],
            at => {
                let at = self.placed(at)?;
                self.table(at)?.entries.clone()
            }
        };
        let at = self.allocate()?;
        // makes room, as any table coming in
        let table = self.table(at)?;
        table.dirty = Some((0, entries.len()));
        table.entries = entries;
        self.l1[l1] = at | COPIED;
        self.l1_dirty.push(l1);
        // (only now: a commit on the way here would have given it back too early)
        if old & OFFSET != 0 {
            self.replaced.push((old & OFFSET) >> self.cluster_bits);
        }
        Ok(at)
    }

    /// Writes within one cluster.
    fn write_cluster(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        let within = at & (self.cluster() - 1);
        let entry = self.entry(at)?;
        let plain = entry & COMPRESSED == 0 && (self.version < 3 || entry & ZERO == 0);
        if plain && entry & COPIED != 0 {
            return write_file(&self.file, bytes, self.placed(entry & OFFSET)? + within);
        }

        let (l1, l2) = self.index(at);
        let table = self.own_table(l1)?;
        let new = self.allocate()?;
        // what the cluster held around the new bytes; a new one is zeros by itself
        let held = !plain || entry & OFFSET != 0 || self.backing.is_some();
        if held && bytes.len() < self.cluster() as usize {
            let mut whole = vec![0u8; self.cluster() as usize];
            self.read_cluster(entry, &mut whole, at - within)?;
            whole[within as usize..within as usize + bytes.len()].copy_from_slice(bytes);
            write_file(&self.file, &whole, new)?;
        } else {
            write_file(&self.file, bytes, new + within)?;
        }
        let table = self.table(table)?;
        table.entries[l2] = new | COPIED;
        table.dirty = Some(table.dirty.map_or((l2, l2 + 1), |(from, to)| (from.min(l2), to.max(l2 + 1))));
        if entry & COMPRESSED != 0 {
            let (start, length) = self.deflated(entry);
            self.replaced.extend(start >> self.cluster_bits..=(start + length - 1) >> self.cluster_bits);
        } else if entry & OFFSET != 0 {
            self.replaced.push((entry & OFFSET) >> self.cluster_bits);
        }
        Ok(())
    }

    /// Puts everything in the file for good, in the order that keeps it valid.
    fn commit(&mut self) -> io::Result<()> {
        self.file.sync_data()?;
        let mut any = false;
        for (at, table) in &mut self.l2 {
            if let Some((from, to)) = table.dirty {
                write_file(&self.file, &table_bytes(&table.entries[from..to]), at + from as u64 * 8)?;
                table.dirty = None;
                any = true;
            }
        }
        if any {
            self.file.sync_data()?;
        }
        if !self.l1_dirty.is_empty() {
            for l1 in &self.l1_dirty {
                write_file(&self.file, &self.l1[*l1].to_be_bytes(), self.l1_at + *l1 as u64 * 8)?;
            }
            self.file.sync_data()?;
            self.l1_dirty.clear();
        }
        for cluster in std::mem::take(&mut self.replaced) {
            let count = self.refcount(cluster)?;
            if count > 0 {
                self.set_refcount(cluster, count - 1)?;
            }
        }
        self.unflushed = false;
        Ok(())
    }

    /// Calls `each` with the pieces of `at..at + length` that lie in one cluster.
    fn pieces(&self, at: u64, length: usize) -> impl Iterator<Item = (std::ops::Range<usize>, u64)> {
        let cluster = self.cluster();
        let mut done = 0;
        std::iter::from_fn(move || {
            if done == length {
                return None;
            }
            let here = at + done as u64;
            let count = ((cluster - here % cluster) as usize).min(length - done);
            done += count;
            Some((done - count..done, here))
        })
    }
}

impl Disk for Qcow2 {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, buffer: &mut [u8], at: u64) -> io::Result<()> {
        for (range, at) in self.pieces(at, buffer.len()) {
            let entry = self.entry(at)?;
            self.read_cluster(entry, &mut buffer[range], at)?;
        }
        Ok(())
    }

    fn write_at(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.prepare()?;
        for (range, at) in self.pieces(at, bytes.len()) {
            self.write_cluster(&bytes[range], at)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.unflushed { self.commit() } else { Ok(()) }
    }
}

/// The backing file's format, from the header extension that names it.
fn backing_format(file: &File, header_length: u64, cluster: u64) -> io::Result<Option<String>> {
    let mut bytes = vec![0u8; cluster as usize];
    read_file(file, &mut bytes, 0)?;
    let mut at = header_length as usize;
    while at + 8 <= bytes.len() {
        let (kind, length) = (be32(&bytes, at), be32(&bytes, at + 4) as usize);
        match kind {
            0 => break,
            0xe279_2aca => return Ok(bytes.get(at + 8..at + 8 + length).map(|name| String::from_utf8_lossy(name).into_owned())),
            _ => at = at.saturating_add(8 + length.next_multiple_of(8)),
        }
    }
    Ok(None)
}

/// Opens a backing file, read-only. The image names it, and an image may come from anywhere: only
/// a file in the image's own folder is opened, so that no image gets the guest to read another
/// file of this computer; and what kind it is the image must say, as QEMU wants it too.
fn open_backing(image: &Path, name: &str, format: Option<&str>, depth: usize) -> Result<Box<dyn Disk>> {
    if depth >= DEEPEST {
        bail!("too many backing files");
    }
    let folder = image.canonicalize()?.parent().context("an image without a folder")?.to_path_buf();
    // (`json:` and `nbd:` names are QEMU's own)
    let path = folder.join(name).canonicalize().context("opening it")?;
    if path.parent() != Some(folder.as_path()) {
        bail!("is not in the image's own folder, the only place one is opened from");
    }
    let file = super::open_locked(&path, true)?;
    match format {
        Some("qcow2") => Ok(Box::new(Qcow2::open_at_depth(file, &path, true, depth + 1)?)),
        Some("raw") => Ok(Box::new(super::Raw::new(file)?)),
        Some("vhdx") => Ok(Box::new(super::vhdx::Vhdx::open(file, true)?)),
        Some(other) => bail!("its format {other} (qcow2, raw and vhdx are supported)"),
        None => bail!("the image does not say its format (qemu-img rebase -u -b FILE -F FORMAT IMAGE does)"),
    }
}
