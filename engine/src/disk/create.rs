//! New image files (`size=` of a mount whose file is not there): an empty disk as a raw file, a
//! qcow2 or a dynamic VHDX. What they do not hold takes no room.
use std::fs::File;
use std::io;

use super::{vhdx, write_file, SECTOR};
use crate::mount_spec::Container;

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;

pub fn disk(file: &File, container: Container, size: u64) -> io::Result<()> {
    match container {
        Container::Raw => raw(file, size),
        Container::Qcow2 => qcow2(file, size),
        Container::Vhdx => vhdx_dynamic(file, size),
    }
}

fn raw(file: &File, size: u64) -> io::Result<()> {
    #[cfg(windows)]
    {
        // NTFS gives a file all its room unless told that it is sparse; a filesystem that has no
        // such files (exFAT) says so, and the file is then as large as the disk
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::{Ioctl::FSCTL_SET_SPARSE, IO::DeviceIoControl};
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
    }
    file.set_len(size)
}

/// Version 3, in clusters of 64 KiB, as qemu-img makes one: the header, the refcount table (one
/// cluster counts 16 TiB), its first block, the L1 table.
fn qcow2(file: &File, size: u64) -> io::Result<()> {
    const CLUSTER: u64 = 64 * KIB;
    let l1_entries = size.div_ceil(CLUSTER * CLUSTER / 8);
    let used = 3 + (l1_entries * 8).div_ceil(CLUSTER);
    let mut header = vec![0u8; 112];
    let mut put = |at: usize, bytes: &[u8]| header[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"QFI\xfb");
    put(4, &3u32.to_be_bytes());
    put(20, &16u32.to_be_bytes()); // cluster_bits
    put(24, &size.to_be_bytes());
    put(36, &(l1_entries as u32).to_be_bytes());
    put(40, &(3 * CLUSTER).to_be_bytes());
    put(48, &CLUSTER.to_be_bytes());
    put(56, &1u32.to_be_bytes()); // refcount table clusters
    put(96, &4u32.to_be_bytes()); // refcounts of 16 bits
    put(100, &104u32.to_be_bytes()); // the header's length; then no extensions
    file.set_len(used * CLUSTER)?;
    write_file(file, &(2 * CLUSTER).to_be_bytes(), CLUSTER)?;
    write_file(file, &1u16.to_be_bytes().repeat(used as usize), 2 * CLUSTER)?;
    write_file(file, &header, 0)
}

/// Dynamic, with small blocks: ext4 spreads what it writes, and each block touched is a whole one.
fn vhdx_dynamic(file: &File, size: u64) -> io::Result<()> {
    use vhdx::*;
    let block = MIB;
    let chunk = (SECTOR << 23) / block;
    let blocks = size.div_ceil(block);
    let table_length = ((blocks + (blocks - 1) / chunk) * 8).next_multiple_of(MIB);
    let (log, metadata, table) = (MIB, 2 * MIB, 3 * MIB);
    file.set_len(table + table_length)?;

    let mut regions = vec![0u8; 64 * KIB as usize];
    regions[..4].copy_from_slice(b"regi");
    regions[8..12].copy_from_slice(&2u32.to_le_bytes());
    for (index, (id, at, length)) in [(REGION_BAT, table, table_length), (REGION_METADATA, metadata, MIB)].into_iter().enumerate() {
        let entry = &mut regions[16 + index * 32..][..32];
        entry[..16].copy_from_slice(&id);
        entry[16..24].copy_from_slice(&at.to_le_bytes());
        entry[24..28].copy_from_slice(&(length as u32).to_le_bytes());
        entry[28] = 1; // required
    }
    let sum = checksum(&regions);
    regions[4..8].copy_from_slice(&sum.to_le_bytes());
    write_file(file, &regions, 192 * KIB)?;
    write_file(file, &regions, 256 * KIB)?;

    const REQUIRED: u8 = 4;
    const OF_THE_DISK: u8 = 2;
    let items: [([u8; 16], Vec<u8>, u8); 5] = [
        (FILE_PARAMETERS, [(block as u32).to_le_bytes(), [0; 4]].concat(), REQUIRED),
        (VIRTUAL_DISK_SIZE, size.to_le_bytes().to_vec(), REQUIRED | OF_THE_DISK),
        (DISK_ID, rand::random::<[u8; 16]>().to_vec(), REQUIRED | OF_THE_DISK),
        (LOGICAL_SECTOR_SIZE, (SECTOR as u32).to_le_bytes().to_vec(), REQUIRED | OF_THE_DISK),
        (PHYSICAL_SECTOR_SIZE, 4096u32.to_le_bytes().to_vec(), REQUIRED | OF_THE_DISK),
    ];
    let mut list = vec![0u8; 65 * KIB as usize];
    list[..8].copy_from_slice(b"metadata");
    list[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut at = 64 * KIB as usize;
    for (index, (id, data, flags)) in items.iter().enumerate() {
        list[at..at + data.len()].copy_from_slice(data);
        let entry = &mut list[32 + index * 32..][..32];
        entry[..16].copy_from_slice(id);
        entry[16..20].copy_from_slice(&(at as u32).to_le_bytes());
        entry[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        entry[24] = *flags;
        at += data.len();
    }
    write_file(file, &list, metadata)?;

    let mut header = vec![0u8; 4096];
    header[..4].copy_from_slice(b"head");
    header[16..48].copy_from_slice(&[rand::random::<[u8; 16]>(), rand::random()].concat());
    header[66..68].copy_from_slice(&1u16.to_le_bytes()); // version
    header[68..72].copy_from_slice(&(MIB as u32).to_le_bytes());
    header[72..80].copy_from_slice(&log.to_le_bytes());
    for (sequence, at) in [(1u64, 64 * KIB), (2, 128 * KIB)] {
        header[8..16].copy_from_slice(&sequence.to_le_bytes());
        let sum = checksum(&header);
        header[4..8].copy_from_slice(&sum.to_le_bytes());
        write_file(file, &header, at)?;
    }
    write_file(file, b"vhdxfile", 0)
}
