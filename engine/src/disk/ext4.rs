//! Makes an empty ext4, with a journal, on a new disk (`size=` of a mount, create.rs): the layout
//! mke2fs gives one, in 4 KiB blocks. The disk reads as zeros, so only what is not zero is
//! written: some hundred KiB for a disk of 8 GiB. The superblock comes last.
//!
//! The guest cannot do this itself: BusyBox's mke2fs makes ext2, without a journal.
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use super::Disk;

const BLOCK: u64 = 4096;
const PER_GROUP: u64 = 32768;
/// Groups whose bitmaps and inode tables lie together, in the first of them.
const FLEX: u64 = 16;
const INODE: usize = 256;
const ROOT: usize = 2;
const JOURNAL: usize = 8;
const LOST_AND_FOUND: usize = 11;

const INODE_UNINIT: u16 = 1;
const BLOCK_UNINIT: u16 = 2;
const TABLE_ZEROED: u16 = 4;

fn put16(b: &mut [u8], at: usize, value: u16) {
    b[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, value: u32) {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn crc16(parts: &[&[u8]]) -> u16 {
    let mut crc = !0u16;
    for byte in parts.iter().copied().flatten() {
        crc ^= *byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}

/// Whether a group begins with a copy of the superblock and the group descriptors.
fn has_super(group: u64) -> bool {
    let power = |base: u64| std::iter::successors(Some(base), |n| Some(n * base)).take_while(|n| *n <= group).any(|n| n == group);
    group <= 1 || power(3) || power(5) || power(7)
}

/// The 60 bytes of an inode that say where its data is: one stretch of blocks.
fn extent(start: u64, length: u64) -> [u8; 60] {
    let mut b = [0u8; 60];
    put16(&mut b, 0, 0xF30A);
    put16(&mut b, 2, 1); // one extent
    put16(&mut b, 4, 4); // of at most four here
    put16(&mut b, 16, length as u16);
    put32(&mut b, 20, start as u32);
    b
}

fn inode(table: &mut [u8], number: usize, mode: u16, links: u16, start: u64, blocks: u64, now: u32) {
    let b = &mut table[(number - 1) * INODE..number * INODE];
    put16(b, 0, mode);
    put32(b, 4, (blocks * BLOCK) as u32);
    for at in [8, 12, 16, 144] {
        put32(b, at, now); // atime, ctime, mtime, crtime
    }
    put16(b, 26, links);
    put32(b, 28, (blocks * BLOCK / 512) as u32);
    put32(b, 32, 0x80000); // its data is found by extents
    b[40..100].copy_from_slice(&extent(start, blocks));
    put16(b, 128, 32); // i_extra_isize
}

/// A folder's only block: its entries (inode, name), all of them folders.
fn folder(entries: &[(usize, &str)]) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK as usize];
    let mut at = 0;
    for (index, (number, name)) in entries.iter().enumerate() {
        let length = if index + 1 == entries.len() { b.len() - at } else { (8 + name.len()).next_multiple_of(4) };
        put32(&mut b, at, *number as u32);
        put16(&mut b, at + 4, length as u16);
        (b[at + 6], b[at + 7]) = (name.len() as u8, 2);
        b[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
        at += length;
    }
    b
}

/// Formats a disk that reads as zeros, of 16 MiB to 8 TiB.
pub fn format(disk: &mut dyn Disk) -> io::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as u32;
    let uuid = {
        let mut uuid: [u8; 16] = rand::random();
        uuid[6] = uuid[6] & 0x0f | 0x40;
        uuid[8] = uuid[8] & 0x3f | 0x80;
        uuid
    };
    let mut blocks = disk.size() / BLOCK;
    if !(4096..1 << 32).contains(&blocks) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a size ext4 is not made in here"));
    }

    // an inode for every 16 KiB, in whole blocks of the table
    let inodes_per_group = (blocks.min(PER_GROUP) / 4).next_multiple_of(BLOCK / INODE as u64);
    let table = inodes_per_group * INODE as u64 / BLOCK;
    let descriptors = |groups: u64| (groups * 32).div_ceil(BLOCK);
    let mut groups = blocks.div_ceil(PER_GROUP);
    // a last group too short for what goes in it is left unused
    let last = groups - 1;
    let needed = 50
        + if has_super(last) { 1 + descriptors(groups) } else { 0 }
        + if last % FLEX == 0 { 2 + table } else { 0 };
    if last > 0 && blocks - last * PER_GROUP < needed {
        groups -= 1;
        blocks = groups * PER_GROUP;
    }
    let descriptor_blocks = descriptors(groups);
    let journal = match blocks {
        ..0x8000 => 1024,
        ..0x40000 => 4096,
        ..0x80000 => 8192,
        _ => 16384u64,
    };

    let head = |group: u64| if has_super(group) { 1 + descriptor_blocks } else { 0 };
    let in_flex = |first: u64| FLEX.min(groups - first);
    // where the bitmaps of the groups of a flex start: block bitmaps, inode bitmaps, tables
    let packed = |first: u64| first * PER_GROUP + head(first);
    let packed_length = |first: u64| in_flex(first) * (2 + table);
    let root_at = packed(0) + packed_length(0);
    let (lost_at, journal_at) = (root_at + 1, root_at + 2);

    let mut table_of_groups = vec![0u8; (descriptor_blocks * BLOCK) as usize];
    let mut free_blocks = 0;
    for group in 0..groups {
        let first = group / FLEX * FLEX;
        let (at, count, index) = (packed(first), in_flex(first), group - first);
        let length = PER_GROUP.min(blocks - group * PER_GROUP);
        // what is used lies at the group's start, in one stretch
        let mut used = head(group);
        if group == first {
            used += packed_length(first);
        }
        if group == 0 {
            used += 2 + journal;
        }
        free_blocks += length - used;

        // the kernel makes the bitmap itself where a group holds nothing but its own superblock
        let made_later = group != first && group + 1 != groups;
        if !made_later {
            let mut bitmap = vec![0u8; BLOCK as usize];
            for bit in (0..used).chain(length..PER_GROUP) {
                bitmap[bit as usize / 8] |= 1 << (bit % 8);
            }
            disk.write_at(&bitmap, (at + index) * BLOCK)?;
        }
        let used_inodes = if group == 0 { LOST_AND_FOUND as u64 } else { 0 };
        if group == 0 {
            let mut bitmap = vec![0u8; BLOCK as usize];
            for bit in (0..used_inodes).chain(inodes_per_group..BLOCK * 8) {
                bitmap[bit as usize / 8] |= 1 << (bit % 8);
            }
            disk.write_at(&bitmap, (at + count) * BLOCK)?;
        }
        let entry = &mut table_of_groups[group as usize * 32..][..32];
        put32(entry, 0, (at + index) as u32);
        put32(entry, 4, (at + count + index) as u32);
        put32(entry, 8, (at + 2 * count + index * table) as u32);
        put16(entry, 12, (length - used) as u16);
        put16(entry, 14, (inodes_per_group - used_inodes) as u16);
        put16(entry, 16, if group == 0 { 2 } else { 0 }); // folders
        put16(
            entry,
            18,
            TABLE_ZEROED | if group > 0 { INODE_UNINIT } else { 0 } | if made_later { BLOCK_UNINIT } else { 0 },
        );
        put16(entry, 28, (inodes_per_group - used_inodes) as u16); // of the table, never used
        let sum = crc16(&[&uuid, &(group as u32).to_le_bytes(), &entry[..30]]);
        put16(entry, 30, sum);
    }

    let mut inodes = vec![0u8; BLOCK as usize];
    inode(&mut inodes, ROOT, 0o040755, 3, root_at, 1, now);
    inode(&mut inodes, JOURNAL, 0o100600, 1, journal_at, journal, now);
    inode(&mut inodes, LOST_AND_FOUND, 0o040700, 2, lost_at, 1, now);
    disk.write_at(&inodes, (packed(0) + 2 * in_flex(0)) * BLOCK)?;
    disk.write_at(&folder(&[(ROOT, "."), (ROOT, ".."), (LOST_AND_FOUND, "lost+found")]), root_at * BLOCK)?;
    disk.write_at(&folder(&[(LOST_AND_FOUND, "."), (ROOT, "..")]), lost_at * BLOCK)?;

    // the journal's own superblock (big-endian): empty, from its second block on
    let mut start = vec![0u8; BLOCK as usize];
    for (at, value) in [(0, 0xC03B_3998), (4, 4), (12, BLOCK as u32), (16, journal as u32), (20, 1), (24, 1), (64, 1)] {
        start[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
    }
    disk.write_at(&start, journal_at * BLOCK)?;

    let mut s = vec![0u8; 1024];
    put32(&mut s, 0, (groups * inodes_per_group) as u32);
    put32(&mut s, 4, blocks as u32);
    put32(&mut s, 12, free_blocks as u32);
    put32(&mut s, 16, (groups * inodes_per_group) as u32 - LOST_AND_FOUND as u32);
    put32(&mut s, 24, 2); // blocks of 1024 << 2
    put32(&mut s, 28, 2);
    put32(&mut s, 32, PER_GROUP as u32);
    put32(&mut s, 36, PER_GROUP as u32);
    put32(&mut s, 40, inodes_per_group as u32);
    put32(&mut s, 48, now);
    put16(&mut s, 54, !0); // no check after so many mounts
    put16(&mut s, 56, 0xEF53);
    put16(&mut s, 58, 1); // clean
    put16(&mut s, 60, 1); // go on after errors
    put32(&mut s, 64, now);
    put32(&mut s, 76, 1); // the revision with what follows
    put32(&mut s, 84, LOST_AND_FOUND as u32); // the first inode not reserved
    put16(&mut s, 88, INODE as u16);
    put32(&mut s, 92, 0x4 | 0x8 | 0x20); // has_journal, ext_attr, dir_index
    put32(&mut s, 96, 0x2 | 0x40 | 0x200); // filetype, extents, flex_bg
    // sparse_super, large_file, huge_file, uninit_bg, dir_nlink, extra_isize
    put32(&mut s, 100, 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40);
    s[104..120].copy_from_slice(&uuid);
    put32(&mut s, 224, JOURNAL as u32);
    s[236..252].copy_from_slice(&rand::random::<[u8; 16]>()); // the seed of folders' hashes
    (s[252], s[253]) = (1, 1); // half MD4; the journal's inode is kept here too:
    put32(&mut s, 256, 0xC); // user_xattr, acl
    put32(&mut s, 264, now);
    s[268..328].copy_from_slice(&extent(journal_at, journal));
    put32(&mut s, 332, (journal * BLOCK) as u32);
    put16(&mut s, 348, 32);
    put16(&mut s, 350, 32);
    put32(&mut s, 352, 1); // hashes of signed characters
    s[372] = FLEX.ilog2() as u8;

    for group in (0..groups).rev().filter(|group| has_super(*group)) {
        let at = group * PER_GROUP;
        disk.write_at(&table_of_groups, (at + 1) * BLOCK)?;
        put16(&mut s, 90, group as u16);
        if group == 0 {
            disk.flush()?;
        }
        disk.write_at(&s, at * BLOCK + if group == 0 { 1024 } else { 0 })?;
    }
    disk.flush()
}
