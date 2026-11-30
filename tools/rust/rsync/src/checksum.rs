//! checksum.c and lib/mdfour.c: the checksum choices, the rolling checksum, the block
//! checksum (checksum2), whole-file checksums and the sum_init/update/end accumulator.

use crate::core::*;
use crate::fileio::map_file;
use crate::rs::Rs;
use crate::{bail, bfmt};
use md5::Digest;

pub const CSUM_CHUNK: usize = 64;
pub const CSUM_GONE: i32 = -1;
pub const CSUM_NONE: i32 = 0;
pub const CSUM_MD4_ARCHAIC: i32 = 1;
pub const CSUM_MD4_BUSTED: i32 = 2;
pub const CSUM_MD4_OLD: i32 = 3;
pub const CSUM_MD4: i32 = 4;
pub const CSUM_MD5: i32 = 5;
pub const CSUM_XXH64: i32 = 6;
pub const CSUM_XXH3_64: i32 = 7;
pub const CSUM_XXH3_128: i32 = 8;
pub const CSUM_SHA1: i32 = 9;
pub const CSUM_SHA256: i32 = 10;
pub const CSUM_SHA512: i32 = 11;

/// A name_num_item.
#[derive(Clone, Debug)]
pub struct Nni {
    pub num: i32,
    pub name: &'static str,
    pub main: Option<usize>,
}

/// A name_num_obj.
#[derive(Clone, Debug)]
pub struct Nno {
    pub type_: &'static str,
    pub negotiated: Option<usize>,
    pub saw: Option<Vec<u8>>,
    pub saw_len: usize,
    pub list: Vec<Nni>,
}

impl Nno {
    fn new(type_: &'static str, items: &[(i32, &'static str)]) -> Nno {
        Nno {
            type_,
            negotiated: None,
            saw: None,
            saw_len: 0,
            list: items.iter().map(|&(num, name)| Nni { num, name, main: None }).collect(),
        }
    }

    pub fn by_name(&self, name: &[u8]) -> Option<usize> {
        self.list
            .iter()
            .position(|n| n.num != CSUM_GONE && name.eq_ignore_ascii_case(n.name.as_bytes()))
    }

    pub fn by_num(&self, num: i32) -> Option<usize> {
        self.list.iter().position(|n| n.num == num)
    }

    pub fn init_saw(&mut self, val: u8) {
        if self.saw_len == 0 {
            for n in &self.list {
                if n.num >= 0 && n.num as usize >= self.saw_len {
                    self.saw_len = n.num as usize + 1;
                }
            }
        }
        if self.saw.is_none() {
            let mut saw = vec![0u8; self.saw_len];
            for i in 0..self.list.len() {
                let num = self.list[i].num;
                if num == CSUM_GONE {
                    continue;
                }
                if saw[num as usize] != 0 {
                    self.list[i].main = Some(saw[num as usize] as usize - 1);
                } else {
                    saw[num as usize] = (i + 1) as u8;
                }
            }
            self.saw = Some(saw);
        }
        for s in self.saw.as_mut().unwrap().iter_mut() {
            *s = val;
        }
    }

    pub fn negotiated_num(&self) -> Option<i32> {
        self.negotiated.map(|i| self.list[i].num)
    }
}

pub fn valid_checksums() -> Nno {
    Nno::new(
        "checksum",
        &[
            (CSUM_XXH3_128, "xxh128"),
            (CSUM_XXH3_64, "xxh3"),
            (CSUM_XXH64, "xxh64"),
            (CSUM_XXH64, "xxhash"),
            (CSUM_MD5, "md5"),
            (CSUM_MD4, "md4"),
            (CSUM_SHA1, "sha1"),
            (CSUM_NONE, "none"),
        ],
    )
}

pub fn valid_auth_checksums() -> Nno {
    Nno::new(
        "daemon auth checksum",
        &[(CSUM_SHA512, "sha512"), (CSUM_SHA256, "sha256"), (CSUM_SHA1, "sha1"), (CSUM_MD5, "md5"), (CSUM_MD4, "md4")],
    )
}

pub fn valid_compressions() -> Nno {
    Nno::new(
        "compress",
        // zstd and lz4 are not built in (as the reference build's --disable-zstd --disable-lz4).
        &[(CPRES_ZLIBX, "zlibx"), (CPRES_ZLIB, "zlib"), (CPRES_NONE, "none")],
    )
}

pub fn auth_digest_rank(name: &[u8]) -> i32 {
    let v = valid_auth_checksums();
    v.list.iter().position(|n| name.eq_ignore_ascii_case(n.name.as_bytes())).map_or(-1, |p| p as i32)
}

pub fn canonical_checksum(t: i32) -> i32 {
    match t {
        CSUM_NONE | CSUM_MD4_ARCHAIC | CSUM_MD4_OLD | CSUM_MD4_BUSTED => 0,
        CSUM_MD4 | CSUM_MD5 | CSUM_SHA1 | CSUM_SHA256 | CSUM_SHA512 => -1,
        CSUM_XXH64 | CSUM_XXH3_64 | CSUM_XXH3_128 => 1,
        _ => 0,
    }
}

pub fn csum_len(cst: i32, flist_csum: bool) -> usize {
    match cst {
        CSUM_NONE => 1,
        CSUM_MD4_ARCHAIC => {
            if flist_csum {
                2
            } else {
                MD4_DIGEST_LEN
            }
        }
        CSUM_MD4 | CSUM_MD4_OLD | CSUM_MD4_BUSTED => MD4_DIGEST_LEN,
        CSUM_MD5 => MD5_DIGEST_LEN,
        CSUM_SHA1 => SHA1_DIGEST_LEN,
        CSUM_SHA256 => SHA256_DIGEST_LEN,
        CSUM_SHA512 => SHA512_DIGEST_LEN,
        CSUM_XXH64 | CSUM_XXH3_64 => 8,
        CSUM_XXH3_128 => 16,
        _ => 0,
    }
}

// ---- rsync's MD4 (lib/mdfour.c), with its pre-protocol-27 quirks ----

#[derive(Clone)]
pub struct Md4 {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    total_n: u32,
    total_n2: u32,
    pub buffer: [u8; CSUM_CHUNK],
    protocol_version: i32,
}

impl Md4 {
    pub fn new(protocol_version: i32) -> Md4 {
        Md4 { a: 0x67452301, b: 0xefcdab89, c: 0x98badcfe, d: 0x10325476, total_n: 0, total_n2: 0, buffer: [0; CSUM_CHUNK], protocol_version }
    }

    fn md64(&mut self, m: &[u32; 16]) {
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        let (mut a, mut b, mut c, mut d) = (self.a, self.b, self.c, self.d);
        let (aa, bb, cc, dd) = (a, b, c, d);
        macro_rules! r1 {
            ($a:ident,$b:ident,$c:ident,$d:ident,$k:expr,$s:expr) => {
                $a = $a.wrapping_add(f($b, $c, $d)).wrapping_add(m[$k]).rotate_left($s)
            };
        }
        macro_rules! r2 {
            ($a:ident,$b:ident,$c:ident,$d:ident,$k:expr,$s:expr) => {
                $a = $a.wrapping_add(g($b, $c, $d)).wrapping_add(m[$k]).wrapping_add(0x5A827999).rotate_left($s)
            };
        }
        macro_rules! r3 {
            ($a:ident,$b:ident,$c:ident,$d:ident,$k:expr,$s:expr) => {
                $a = $a.wrapping_add(h($b, $c, $d)).wrapping_add(m[$k]).wrapping_add(0x6ED9EBA1).rotate_left($s)
            };
        }
        r1!(a, b, c, d, 0, 3);
        r1!(d, a, b, c, 1, 7);
        r1!(c, d, a, b, 2, 11);
        r1!(b, c, d, a, 3, 19);
        r1!(a, b, c, d, 4, 3);
        r1!(d, a, b, c, 5, 7);
        r1!(c, d, a, b, 6, 11);
        r1!(b, c, d, a, 7, 19);
        r1!(a, b, c, d, 8, 3);
        r1!(d, a, b, c, 9, 7);
        r1!(c, d, a, b, 10, 11);
        r1!(b, c, d, a, 11, 19);
        r1!(a, b, c, d, 12, 3);
        r1!(d, a, b, c, 13, 7);
        r1!(c, d, a, b, 14, 11);
        r1!(b, c, d, a, 15, 19);
        r2!(a, b, c, d, 0, 3);
        r2!(d, a, b, c, 4, 5);
        r2!(c, d, a, b, 8, 9);
        r2!(b, c, d, a, 12, 13);
        r2!(a, b, c, d, 1, 3);
        r2!(d, a, b, c, 5, 5);
        r2!(c, d, a, b, 9, 9);
        r2!(b, c, d, a, 13, 13);
        r2!(a, b, c, d, 2, 3);
        r2!(d, a, b, c, 6, 5);
        r2!(c, d, a, b, 10, 9);
        r2!(b, c, d, a, 14, 13);
        r2!(a, b, c, d, 3, 3);
        r2!(d, a, b, c, 7, 5);
        r2!(c, d, a, b, 11, 9);
        r2!(b, c, d, a, 15, 13);
        r3!(a, b, c, d, 0, 3);
        r3!(d, a, b, c, 8, 9);
        r3!(c, d, a, b, 4, 11);
        r3!(b, c, d, a, 12, 15);
        r3!(a, b, c, d, 2, 3);
        r3!(d, a, b, c, 10, 9);
        r3!(c, d, a, b, 6, 11);
        r3!(b, c, d, a, 14, 15);
        r3!(a, b, c, d, 1, 3);
        r3!(d, a, b, c, 9, 9);
        r3!(c, d, a, b, 5, 11);
        r3!(b, c, d, a, 13, 15);
        r3!(a, b, c, d, 3, 3);
        r3!(d, a, b, c, 11, 9);
        r3!(c, d, a, b, 7, 11);
        r3!(b, c, d, a, 15, 15);
        self.a = a.wrapping_add(aa);
        self.b = b.wrapping_add(bb);
        self.c = c.wrapping_add(cc);
        self.d = d.wrapping_add(dd);
    }

    fn copy64(input: &[u8]) -> [u32; 16] {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([input[i * 4], input[i * 4 + 1], input[i * 4 + 2], input[i * 4 + 3]]);
        }
        m
    }

    fn tail(&mut self, input: &[u8]) {
        let length = input.len() as u32;
        let add = length << 3;
        self.total_n = self.total_n.wrapping_add(add);
        if self.total_n < add {
            self.total_n2 = self.total_n2.wrapping_add(1);
        }
        self.total_n2 = self.total_n2.wrapping_add(length >> 29);
        let mut buf = [0u8; 128];
        buf[..input.len()].copy_from_slice(input);
        buf[input.len()] = 0x80;
        if length <= 55 {
            buf[56..60].copy_from_slice(&self.total_n.to_le_bytes());
            if self.protocol_version >= 27 {
                buf[60..64].copy_from_slice(&self.total_n2.to_le_bytes());
            }
            let m = Self::copy64(&buf);
            self.md64(&m);
        } else {
            buf[120..124].copy_from_slice(&self.total_n.to_le_bytes());
            if self.protocol_version >= 27 {
                buf[124..128].copy_from_slice(&self.total_n2.to_le_bytes());
            }
            let m = Self::copy64(&buf);
            self.md64(&m);
            let m = Self::copy64(&buf[64..]);
            self.md64(&m);
        }
    }

    /// mdfour_update(): whole 64-byte blocks; a short (or empty) update is the tail.
    pub fn update(&mut self, input: &[u8]) {
        if input.is_empty() {
            self.tail(input);
        }
        let mut inp = input;
        while inp.len() >= 64 {
            let m = Self::copy64(inp);
            self.md64(&m);
            inp = &inp[64..];
            self.total_n = self.total_n.wrapping_add(64 << 3);
            if self.total_n < 64 << 3 {
                self.total_n2 = self.total_n2.wrapping_add(1);
            }
        }
        if !inp.is_empty() {
            self.tail(inp);
        }
    }

    pub fn result(&self) -> [u8; 16] {
        let mut d = [0u8; 16];
        d[0..4].copy_from_slice(&self.a.to_le_bytes());
        d[4..8].copy_from_slice(&self.b.to_le_bytes());
        d[8..12].copy_from_slice(&self.c.to_le_bytes());
        d[12..16].copy_from_slice(&self.d.to_le_bytes());
        d
    }
}

/// The running digest of sum_init()/sum_update()/sum_end().
#[derive(Clone)]
pub enum SumCtx {
    None,
    Md4 { m: Md4, residue: usize, num: i32 },
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Xxh64(twox_hash::XxHash64),
    Xxh3_64(Box<twox_hash::XxHash3_64>),
    Xxh3_128(Box<twox_hash::XxHash3_128>),
}

impl SumCtx {
    pub fn new(num: i32, seed: i32, pv: i32) -> SumCtx {
        match num {
            CSUM_XXH64 => SumCtx::Xxh64(twox_hash::XxHash64::with_seed(0)),
            CSUM_XXH3_64 => SumCtx::Xxh3_64(Box::new(twox_hash::XxHash3_64::with_seed(0))),
            CSUM_XXH3_128 => SumCtx::Xxh3_128(Box::new(twox_hash::XxHash3_128::with_seed(0))),
            CSUM_MD5 => SumCtx::Md5(md5::Md5::new()),
            CSUM_SHA1 => SumCtx::Sha1(sha1::Sha1::new()),
            CSUM_SHA256 => SumCtx::Sha256(sha2::Sha256::new()),
            CSUM_SHA512 => SumCtx::Sha512(sha2::Sha512::new()),
            CSUM_MD4 => SumCtx::Md4 { m: Md4::new(pv), residue: 0, num },
            CSUM_MD4_OLD | CSUM_MD4_BUSTED | CSUM_MD4_ARCHAIC => {
                let mut c = SumCtx::Md4 { m: Md4::new(pv), residue: 0, num };
                c.update(&seed.to_le_bytes());
                c
            }
            _ => SumCtx::None,
        }
    }

    pub fn update(&mut self, p: &[u8]) {
        use std::hash::Hasher;
        match self {
            SumCtx::None => {}
            SumCtx::Md5(c) => c.update(p),
            SumCtx::Sha1(c) => c.update(p),
            SumCtx::Sha256(c) => c.update(p),
            SumCtx::Sha512(c) => c.update(p),
            SumCtx::Xxh64(c) => c.write(p),
            SumCtx::Xxh3_64(c) => c.write(p),
            SumCtx::Xxh3_128(c) => c.write(p),
            SumCtx::Md4 { m, residue, .. } => {
                let mut p = p;
                if p.len() + *residue < CSUM_CHUNK {
                    m.buffer[*residue..*residue + p.len()].copy_from_slice(p);
                    *residue += p.len();
                    return;
                }
                if *residue != 0 {
                    let i = CSUM_CHUNK - *residue;
                    let r = *residue;
                    m.buffer[r..].copy_from_slice(&p[..i]);
                    let b = m.buffer;
                    m.update(&b);
                    p = &p[i..];
                }
                while p.len() >= CSUM_CHUNK {
                    m.update(&p[..CSUM_CHUNK]);
                    p = &p[CSUM_CHUNK..];
                }
                *residue = p.len();
                m.buffer[..p.len()].copy_from_slice(p);
            }
        }
    }

    pub fn finish(self) -> Bytes {
        use std::hash::Hasher;
        match self {
            SumCtx::None => vec![0u8],
            SumCtx::Md5(c) => c.finalize().to_vec(),
            SumCtx::Sha1(c) => c.finalize().to_vec(),
            SumCtx::Sha256(c) => c.finalize().to_vec(),
            SumCtx::Sha512(c) => c.finalize().to_vec(),
            SumCtx::Xxh64(c) => c.finish().to_le_bytes().to_vec(),
            SumCtx::Xxh3_64(c) => c.finish().to_le_bytes().to_vec(),
            SumCtx::Xxh3_128(c) => {
                let d = c.finish_128();
                let mut v = (d as u64).to_le_bytes().to_vec();
                v.extend_from_slice(&((d >> 64) as u64).to_le_bytes());
                v
            }
            SumCtx::Md4 { mut m, residue, num } => {
                if num == CSUM_MD4 || num == CSUM_MD4_OLD {
                    let b = m.buffer;
                    m.update(&b[..residue]);
                } else if residue != 0 {
                    let b = m.buffer;
                    m.update(&b[..residue]);
                }
                m.result().to_vec()
            }
        }
    }
}

#[derive(Clone)]
pub struct CsState {
    pub valid_checksums: Nno,
    pub valid_auth_checksums: Nno,
    pub valid_compressions: Nno,
    pub xfer_sum_num: i32,
    pub xfer_sum_name: &'static str,
    pub file_sum_num: i32,
    pub file_sum_name: &'static str,
    pub file_sum_len: usize,
    pub initialized_choices: bool,
    pub cur: Option<SumCtx>,
    pub cur_sum_len: usize,
    pub xattr_sum_num: i32,
    pub xattr_sum_len: usize,
}

impl Default for CsState {
    fn default() -> Self {
        CsState {
            valid_checksums: valid_checksums(),
            valid_auth_checksums: valid_auth_checksums(),
            valid_compressions: valid_compressions(),
            xfer_sum_num: CSUM_MD5,
            xfer_sum_name: "md5",
            file_sum_num: CSUM_MD5,
            file_sum_name: "md5",
            file_sum_len: 16,
            initialized_choices: false,
            cur: None,
            cur_sum_len: 0,
            xattr_sum_num: CSUM_MD5,
            xattr_sum_len: 16,
        }
    }
}

/// A sum_struct (the generator's block checksums of a basis file).
#[derive(Clone, Default)]
pub struct SumStruct {
    pub flength: i64,
    pub sums: Vec<SumBuf>,
    pub sum2_array: Vec<u8>,
    pub count: i32,
    pub blength: i32,
    pub remainder: i32,
    pub s2length: i32,
}

#[derive(Clone, Copy, Default)]
pub struct SumBuf {
    pub offset: i64,
    pub len: i32,
    pub sum1: u32,
    pub chain: i32,
    pub flags: i16,
}

/// get_checksum1(): the rolling checksum (signed chars, as rsync has always done).
pub fn get_checksum1(buf: &[u8]) -> u32 {
    let len = buf.len() as i32;
    let mut s1: u32 = 0;
    let mut s2: u32 = 0;
    let b = |i: i32| buf[i as usize] as i8 as i32 as u32;
    let mut i: i32 = 0;
    while i < len - 4 {
        s2 = s2
            .wrapping_add(4u32.wrapping_mul(s1.wrapping_add(b(i))))
            .wrapping_add(3u32.wrapping_mul(b(i + 1)))
            .wrapping_add(2u32.wrapping_mul(b(i + 2)))
            .wrapping_add(b(i + 3))
            .wrapping_add(10 * CHAR_OFFSET);
        s1 = s1.wrapping_add(b(i).wrapping_add(b(i + 1)).wrapping_add(b(i + 2)).wrapping_add(b(i + 3)).wrapping_add(4 * CHAR_OFFSET));
        i += 4;
    }
    while i < len {
        s1 = s1.wrapping_add(b(i).wrapping_add(CHAR_OFFSET));
        s2 = s2.wrapping_add(s1);
        i += 1;
    }
    (s1 & 0xffff).wrapping_add(s2 << 16)
}

impl Rs {
    pub fn csum_len_for_type(&self, cst: i32, flist_csum: bool) -> usize {
        csum_len(cst, flist_csum)
    }

    pub fn xfer_sum_type(&self) -> i32 {
        self.cs.xfer_sum_num
    }

    pub fn file_sum_type(&self) -> i32 {
        self.cs.file_sum_num
    }

    pub fn init_checksum_choices(&mut self) {
        // All the digests are built in here, so none are dropped.
        self.cs.initialized_choices = true;
    }

    /// parse_csum_name(): (num, name).
    pub fn parse_csum_name(&mut self, name: Option<&[u8]>) -> R<(i32, &'static str)> {
        self.init_checksum_choices();
        let name = match name {
            None => None,
            Some(n) if n.eq_ignore_ascii_case(b"auto") => None,
            Some(n) => Some(n),
        };
        match name {
            None => {
                if self.protocol_version >= 30 {
                    if !self.proper_seed_order() {
                        return Ok((CSUM_MD5, "md5"));
                    }
                    let i = self.cs.valid_checksums.by_name(b"md5").unwrap();
                    let n = &self.cs.valid_checksums.list[i];
                    Ok((n.num, n.name))
                } else {
                    let num = if self.protocol_version >= 27 {
                        CSUM_MD4_OLD
                    } else if self.protocol_version >= 21 {
                        CSUM_MD4_BUSTED
                    } else {
                        CSUM_MD4_ARCHAIC
                    };
                    Ok((num, "md4"))
                }
            }
            Some(n) => match self.cs.valid_checksums.by_name(n) {
                Some(i) => {
                    let x = &self.cs.valid_checksums.list[i];
                    Ok((x.num, x.name))
                }
                None => {
                    self.rprintf(FERROR, bfmt!("unknown checksum name: {}\n", Bs(n)));
                    bail!(RERR_UNSUPPORTED);
                }
            },
        }
    }

    pub fn parse_checksum_choice(&mut self, final_call: bool) -> R<()> {
        if let Some(ni) = self.cs.valid_checksums.negotiated {
            let n = self.cs.valid_checksums.list[ni].clone();
            self.cs.xfer_sum_num = n.num;
            self.cs.xfer_sum_name = n.name;
            self.cs.file_sum_num = n.num;
            self.cs.file_sum_name = n.name;
        } else {
            let cc = self.o.checksum_choice.clone();
            let comma = cc.as_ref().and_then(|c| c.iter().position(|&b| b == b','));
            if let (Some(c), Some(p)) = (&cc, comma) {
                let (xn, xs) = self.parse_csum_name(Some(&c[..p]))?;
                let (fnum, fs) = self.parse_csum_name(Some(&c[p + 1..]))?;
                self.cs.xfer_sum_num = xn;
                self.cs.xfer_sum_name = xs;
                self.cs.file_sum_num = fnum;
                self.cs.file_sum_name = fs;
            } else {
                let (n, s) = self.parse_csum_name(cc.as_deref())?;
                self.cs.xfer_sum_num = n;
                self.cs.xfer_sum_name = s;
                self.cs.file_sum_num = n;
                self.cs.file_sum_name = s;
            }
            if self.o.am_server != 0 && cc.is_some() {
                let (a, b) = (self.cs.xfer_sum_num, self.cs.file_sum_num);
                self.validate_choice_vs_env(NSTR_CHECKSUM, a, b)?;
            }
        }
        self.xfer_sum_len = csum_len(self.cs.xfer_sum_num, false);
        self.cs.file_sum_len = csum_len(self.cs.file_sum_num, false);
        if self.cs.xfer_sum_num == CSUM_NONE {
            self.o.whole_file = 1;
        }
        if let Some(ni) = self.cs.valid_checksums.negotiated {
            self.o.checksum_choice = Some(self.cs.valid_checksums.list[ni].name.as_bytes().to_vec());
        } else if self.o.checksum_choice.is_none() {
            self.o.checksum_choice = Some(self.cs.xfer_sum_name.as_bytes().to_vec());
        }
        let lvl = if self.o.am_server != 0 { 3 } else { 1 };
        if final_call && self.debug_gte(crate::options::DEBUG_NSTR, lvl) {
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            let neg = if self.cs.valid_checksums.negotiated.is_some() { " negotiated" } else { "" };
            let cc = self.o.checksum_choice.clone().unwrap_or_default();
            self.rprintf(FINFO, bfmt!("{}{} checksum: {}\n", who, neg, Bs(&cc)));
        }
        Ok(())
    }

    /// get_checksum2() into `sum` (MAX_DIGEST_LEN bytes).
    pub fn get_checksum2(&mut self, buf: &[u8], sum: &mut [u8]) -> R<()> {
        let seed = self.o.checksum_seed;
        match self.cs.xfer_sum_num {
            CSUM_XXH64 => sum[..8].copy_from_slice(&twox_hash::XxHash64::oneshot(seed_u64(seed), buf).to_le_bytes()),
            CSUM_XXH3_64 => sum[..8].copy_from_slice(&twox_hash::XxHash3_64::oneshot_with_seed(seed_u64(seed), buf).to_le_bytes()),
            CSUM_XXH3_128 => {
                let d = twox_hash::XxHash3_128::oneshot_with_seed(seed_u64(seed), buf);
                sum[..8].copy_from_slice(&(d as u64).to_le_bytes());
                sum[8..16].copy_from_slice(&((d >> 64) as u64).to_le_bytes());
            }
            CSUM_MD5 => {
                let mut m = md5::Md5::new();
                if self.proper_seed_order() {
                    if seed != 0 {
                        m.update(seed.to_le_bytes());
                    }
                    m.update(buf);
                } else {
                    m.update(buf);
                    if seed != 0 {
                        m.update(seed.to_le_bytes());
                    }
                }
                sum[..16].copy_from_slice(&m.finalize());
            }
            CSUM_SHA1 => {
                let mut m = sha1::Sha1::new();
                if seed != 0 {
                    m.update(seed.to_le_bytes());
                }
                m.update(buf);
                sum[..20].copy_from_slice(&m.finalize());
            }
            CSUM_MD4 | CSUM_MD4_OLD | CSUM_MD4_BUSTED | CSUM_MD4_ARCHAIC => {
                let mut m = Md4::new(self.protocol_version);
                let mut b1 = buf.to_vec();
                if seed != 0 {
                    b1.extend_from_slice(&seed.to_le_bytes());
                }
                let len = b1.len();
                let mut i = 0;
                while i + CSUM_CHUNK <= len {
                    m.update(&b1[i..i + CSUM_CHUNK]);
                    i += CSUM_CHUNK;
                }
                if len - i > 0 || self.cs.xfer_sum_num > CSUM_MD4_BUSTED {
                    m.update(&b1[i..]);
                }
                sum[..16].copy_from_slice(&m.result());
            }
            CSUM_NONE => {}
            _ => bail!(RERR_UNSUPPORTED),
        }
        Ok(())
    }

    /// file_checksum(): the --checksum sum of a file (zeros if it can't be opened).
    pub fn file_checksum(&mut self, fname: &[u8], size: i64) -> R<Bytes> {
        let fsl = self.cs.file_sum_len;
        let fd = self.do_open_checklinks(fname);
        if fd == -1 {
            return Ok(vec![0u8; fsl]);
        }
        let mut map = map_file(fd, size, MAX_MAP_SIZE, CHUNK_SIZE as i32);
        let num = self.cs.file_sum_num;
        let res = (|| -> R<Bytes> {
            if num == CSUM_MD4 || num == CSUM_MD4_OLD || num == CSUM_MD4_BUSTED || num == CSUM_MD4_ARCHAIC {
                let mut m = Md4::new(self.protocol_version);
                let mut i: i64 = 0;
                while i + CSUM_CHUNK as i64 <= size {
                    let p = self.map_ptr(&mut map, i, CSUM_CHUNK as i32)?;
                    m.update(&map.p[p..p + CSUM_CHUNK]);
                    i += CSUM_CHUNK as i64;
                }
                let rem = (size - i) as i32;
                if rem > 0 || num > CSUM_MD4_BUSTED {
                    if rem > 0 {
                        let p = self.map_ptr(&mut map, i, rem)?;
                        m.update(&map.p[p..p + rem as usize]);
                    } else {
                        m.update(&[]);
                    }
                }
                return Ok(m.result().to_vec());
            }
            if num == CSUM_NONE {
                self.rprintf(FERROR, bfmt!("Invalid checksum-choice for --checksum: {} ({})\n", self.cs.file_sum_name, num));
                bail!(RERR_UNSUPPORTED);
            }
            let mut ctx = SumCtx::new(num, 0, self.protocol_version);
            let mut i: i64 = 0;
            while i + CHUNK_SIZE as i64 <= size {
                let p = self.map_ptr(&mut map, i, CHUNK_SIZE as i32)?;
                ctx.update(&map.p[p..p + CHUNK_SIZE]);
                i += CHUNK_SIZE as i64;
            }
            let rem = (size - i) as i32;
            if rem > 0 {
                let p = self.map_ptr(&mut map, i, rem)?;
                ctx.update(&map.p[p..p + rem as usize]);
            }
            Ok(ctx.finish())
        })();
        unsafe { libc::close(fd) };
        res
    }

    /// sum_init(): returns the digest length.
    pub fn sum_init(&mut self, num: Option<i32>, seed: i32) -> R<usize> {
        let num = match num {
            Some(n) => n,
            None => self.parse_csum_name(None)?.0,
        };
        self.cs.cur_sum_len = csum_len(num, false);
        self.cs.cur = Some(SumCtx::new(num, seed, self.protocol_version));
        Ok(self.cs.cur_sum_len)
    }

    pub fn sum_update(&mut self, p: &[u8]) {
        if let Some(c) = self.cs.cur.as_mut() {
            c.update(p);
        }
    }

    pub fn sum_end(&mut self) -> Bytes {
        match self.cs.cur.take() {
            Some(c) => c.finish(),
            None => vec![0u8],
        }
    }

    pub fn cur_sum_len(&self) -> usize {
        self.cs.cur_sum_len
    }

    /// The default --version lists.
    pub fn nno_lists(&mut self) -> (String, String, String) {
        let c = get_default_nno_list(&mut self.cs.valid_checksums, b'(', true);
        let z = get_default_nno_list(&mut self.cs.valid_compressions, b'(', true);
        let a = get_default_nno_list(&mut self.cs.valid_auth_checksums, b'(', true);
        (c, z, a)
    }
}

fn seed_u64(seed: i32) -> u64 {
    // XXH64(buf, len, checksum_seed): the int is converted to unsigned long long.
    seed as i64 as u64
}

/// get_default_nno_list(): `am_server` (the 'none' rule) is folded into `keep_none`.
pub fn get_default_nno_list(nno: &mut Nno, dup_markup: u8, keep_none: bool) -> String {
    let post: u8 = match dup_markup {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        _ => 0,
    };
    nno.init_saw(0);
    let mut out = String::new();
    let mut cnt: u8 = 0;
    for i in 0..nno.list.len() {
        let n = nno.list[i].clone();
        if n.num == CSUM_GONE {
            continue;
        }
        let mut delim = 0u8;
        if let Some(m) = n.main {
            if dup_markup == 0 || nno.list[m].num == CSUM_GONE {
                continue;
            }
            delim = dup_markup;
        }
        if n.num == 0 && !keep_none && dup_markup == 0 {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if delim != 0 {
            out.push(delim as char);
        }
        out.push_str(n.name);
        if delim != 0 {
            out.push(post as char);
        }
        cnt += 1;
        nno.saw.as_mut().unwrap()[n.num as usize] = cnt;
    }
    out
}
