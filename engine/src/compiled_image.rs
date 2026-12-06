//! Compiled programs kept inside the image they come from: the stamp at the end of an add-on's
//! cpio archive that `collabo-core-engine compile` (precompile.rs) writes, read by the engine at
//! boot (image_fs.rs, program_cache.rs) and by the launcher (`--addons list`).
//!
//! An archive with programs compiled into it is the archive as it was, unchanged, then each
//! compiled program (what wasmtime serializes, at a multiple of [`ALIGN`] in the file so that it
//! can be mapped where it is), then an index of them (JSON), then a footer of [`FOOTER`] bytes:
//!
//!   0  "collabo-compiled"    16 bytes
//!   16 format version        u32 (1)
//!   20 CRC-32 of the index   u32
//!   24 the archive's length  u64: where the cpio ends and the compiled programs start
//!   32 the index's offset    u64
//!   40 the index's length    u64 (the footer comes right after it)
//!
//! all little-endian. The footer is written last, into a new file that then replaces the
//! archive, so a file either has a whole stamp or none. Only the archive part is the guest's: the
//! engine serves and unpacks the first `archive_len` bytes, and cpio tools stop at the archive's
//! trailer as well. The compiled code is only good for the computer that compiled it (its CPU's
//! features), that engine (its wasmtime) and its compile settings (`--no-preempt`), which the
//! index names; it is never shipped. Downloading the add-on again (`launcher --addons get`)
//! replaces the whole file, the stamp with it.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub const MAGIC: &[u8; 16] = b"collabo-compiled";
const VERSION: u32 = 1;
pub const FOOTER: u64 = 48;
/// Where compiled programs start: a multiple of every host's page size and of Windows' 64 KiB
/// allocation granularity, which a file mapping's offset must be.
pub const ALIGN: u64 = 64 * 1024;
/// More index than this is not an index.
const INDEX_LIMIT: u64 = 16 << 20;

/// One compiled program in the file.
#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    /// Its path in the archive (for the record).
    pub path: String,
    /// The SHA-256 of the program's bytes, lowercase hex: what the engine looks it up by.
    pub sha256: String,
    pub offset: u64,
    pub length: u64,
}

/// What the stamp says.
#[derive(Debug, Clone, PartialEq)]
pub struct Stamp {
    /// The cpio archive's length: the part of the file that is the guest's.
    pub archive_len: u64,
    /// The engine that compiled them (its version).
    pub engine: String,
    /// The hash of its compile settings (program_cache::settings_name).
    pub settings: String,
    /// Whether they were compiled with preemption (without `--no-preempt`).
    pub preempt: bool,
    pub programs: Vec<Program>,
}

impl Stamp {
    /// The stamp at the end of `file`, when it has a whole one. The file's position is left
    /// where it was.
    pub fn read(file: &File) -> Option<Stamp> {
        let mut file = file;
        let position = file.stream_position().ok()?;
        let stamp = Self::read_from(file);
        file.seek(SeekFrom::Start(position)).ok()?;
        stamp
    }

    fn read_from(mut file: &File) -> Option<Stamp> {
        let len = file.metadata().ok()?.len();
        if len < FOOTER {
            return None;
        }
        let mut footer = [0u8; FOOTER as usize];
        file.seek(SeekFrom::Start(len - FOOTER)).ok()?;
        file.read_exact(&mut footer).ok()?;
        let (archive_len, index_offset, index_len, crc) = parse_footer(&footer)?;
        if index_offset.checked_add(index_len)?.checked_add(FOOTER)? != len || index_len > INDEX_LIMIT {
            return None;
        }
        let mut index = vec![0u8; index_len as usize];
        file.seek(SeekFrom::Start(index_offset)).ok()?;
        file.read_exact(&mut index).ok()?;
        if crc32fast::hash(&index) != crc {
            return None;
        }
        Self::from_index(&index, archive_len, index_offset)
    }

    fn from_index(index: &[u8], archive_len: u64, index_offset: u64) -> Option<Stamp> {
        if archive_len > index_offset {
            return None;
        }
        let json: serde_json::Value = serde_json::from_slice(index).ok()?;
        let text = |key: &str| json[key].as_str().map(str::to_string);
        let mut programs = Vec::new();
        for program in json["programs"].as_array()? {
            let program = Program {
                path: program["path"].as_str()?.to_string(),
                sha256: program["sha256"].as_str()?.to_string(),
                offset: program["offset"].as_u64()?,
                length: program["length"].as_u64()?,
            };
            let inside = program.offset >= archive_len && program.offset.checked_add(program.length)? <= index_offset;
            if !inside || program.offset % ALIGN != 0 || program.sha256.len() != 64 {
                return None;
            }
            programs.push(program);
        }
        Some(Stamp {
            archive_len,
            engine: text("engine")?,
            settings: text("settings")?,
            preempt: json["preempt"].as_bool()?,
            programs,
        })
    }

    /// The index and the footer, to write at `index_offset` (after the last program).
    pub fn encode(&self, index_offset: u64) -> Vec<u8> {
        let programs: Vec<serde_json::Value> = self
            .programs
            .iter()
            .map(|p| serde_json::json!({"path": p.path, "sha256": p.sha256, "offset": p.offset, "length": p.length}))
            .collect();
        let index = serde_json::json!({
            "engine": self.engine, "settings": self.settings, "preempt": self.preempt, "programs": programs,
        });
        let mut out = serde_json::to_vec_pretty(&index).expect("the index serializes");
        out.push(b'\n');
        let index_len = out.len() as u64;
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&self.archive_len.to_le_bytes());
        out.extend_from_slice(&index_offset.to_le_bytes());
        out.extend_from_slice(&index_len.to_le_bytes());
        out
    }

    /// The compiled programs' bytes in all.
    pub fn compiled_bytes(&self) -> u64 {
        self.programs.iter().map(|p| p.length).sum()
    }
}

/// (archive length, index offset, index length, CRC) from a footer that is one.
fn parse_footer(footer: &[u8; FOOTER as usize]) -> Option<(u64, u64, u64, u32)> {
    let u64_at = |at: usize| u64::from_le_bytes(footer[at..at + 8].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(footer[at..at + 4].try_into().unwrap());
    if &footer[..16] != MAGIC || u32_at(16) != VERSION {
        return None;
    }
    Some((u64_at(24), u64_at(32), u64_at(40), u32_at(20)))
}

/// `at` rounded up to [`ALIGN`].
pub fn aligned(at: u64) -> u64 {
    at.div_ceil(ALIGN) * ALIGN
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn stamp(archive_len: u64, programs: Vec<Program>) -> Stamp {
        Stamp { archive_len, engine: "0.2.22".into(), settings: "779d4f05e897e330".into(), preempt: true, programs }
    }

    fn file_with(parts: &[&[u8]]) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("compiled-image-{}-{}", std::process::id(), rand::random::<u32>()));
        let mut file = File::create(&path).unwrap();
        for part in parts {
            file.write_all(part).unwrap();
        }
        drop(file);
        (path.clone(), File::open(&path).unwrap())
    }

    #[test]
    fn a_stamp_reads_back_and_leaves_the_position() {
        let archive = vec![7u8; 1000];
        let program = vec![9u8; 300];
        let offset = aligned(archive.len() as u64);
        let index_offset = offset + program.len() as u64;
        let written = stamp(1000, vec![Program { path: "usr/bin/x".into(), sha256: "ab".repeat(32), offset, length: 300 }]);
        let padding = vec![0u8; (offset - 1000) as usize];
        let tail = written.encode(index_offset);
        let (path, mut file) = file_with(&[&archive, &padding, &program, &tail]);
        file.seek(SeekFrom::Start(5)).unwrap();
        assert_eq!(Stamp::read(&file), Some(written.clone()));
        assert_eq!(file.stream_position().unwrap(), 5);
        assert_eq!(written.compiled_bytes(), 300);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn no_stamp_or_a_broken_one_is_none() {
        let (path, file) = file_with(&[b"070701 just an archive"]);
        assert_eq!(Stamp::read(&file), None);
        std::fs::remove_file(path).unwrap();
        // an index that is not what its CRC says
        let mut tail = stamp(10, vec![]).encode(10);
        tail[3] ^= 1;
        let (path, file) = file_with(&[&[1u8; 10], &tail]);
        assert_eq!(Stamp::read(&file), None);
        std::fs::remove_file(path).unwrap();
        // a program outside the compiled part, or not aligned
        let outside = stamp(10, vec![Program { path: "x".into(), sha256: "0".repeat(64), offset: 0, length: 1 }]);
        assert_eq!(Stamp::from_index(&outside.encode(10)[..outside.encode(10).len() - FOOTER as usize], 10, 10), None);
    }

    #[test]
    fn aligned_rounds_up_to_64k() {
        assert_eq!(aligned(0), 0);
        assert_eq!(aligned(1), ALIGN);
        assert_eq!(aligned(ALIGN), ALIGN);
        assert_eq!(aligned(ALIGN + 1), 2 * ALIGN);
    }
}
