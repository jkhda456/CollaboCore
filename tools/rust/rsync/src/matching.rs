//! match.c: the sender's block search — find the generator's blocks in the source
//! file by rolling checksum and strong checksum, and send literal data and block tokens.

use crate::checksum::{get_checksum1, SumStruct};
use crate::core::*;
use crate::fileio::MapStruct;
use crate::options::*;
use crate::rs::Rs;
use crate::bfmt;

const TRADITIONAL_TABLESIZE: u32 = 1 << 16;
const MAX_CHAIN_LEN: i32 = 1024;
const CHUNK: i64 = CHUNK_SIZE as i64;

#[derive(Clone, Default)]
pub struct MatchState {
    false_alarms: i32,
    hash_hits: i32,
    matches: i32,
    data_transfer: i64,
    total_false_alarms: i32,
    total_hash_hits: i32,
    total_matches: i32,
    tablesize: u32,
    hash_table: Vec<i32>,
    last_match: i64,
    pub updating_basis_file: bool,
}

fn sum2hash2(s1: u32, s2: u32) -> u32 {
    (s1.wrapping_add(s2)) & 0xFFFF
}

fn sum2hash(sum: u32) -> u32 {
    sum2hash2(sum & 0xFFFF, sum >> 16)
}

fn sb(b: u8) -> u32 {
    b as i8 as i32 as u32
}

impl Rs {
    fn build_hash_table(&mut self, s: &mut SumStruct) {
        let mut ts = (s.count / 8) as u32 * 10 + 11;
        if ts < TRADITIONAL_TABLESIZE {
            ts = TRADITIONAL_TABLESIZE;
        }
        let m = &mut self.mat;
        m.tablesize = ts;
        m.hash_table.clear();
        m.hash_table.resize(ts as usize, -1);
        for i in 0..s.count as usize {
            let t = if ts == TRADITIONAL_TABLESIZE { sum2hash(s.sums[i].sum1) } else { s.sums[i].sum1 % ts } as usize;
            s.sums[i].chain = m.hash_table[t];
            m.hash_table[t] = i as i32;
        }
    }

    fn map_slice<'a>(&mut self, buf: &'a mut MapStruct, offset: i64, len: i32) -> R<&'a [u8]> {
        let ix = self.map_ptr(buf, offset, len)?;
        Ok(&buf.p[ix..ix + len.max(0) as usize])
    }

    /// matched(): send the literal data before offset, then block i (i < 0: none;
    /// -1 also sends the end token).
    fn matched(&mut self, f: i32, s: &SumStruct, mut buf: Option<&mut MapStruct>, offset: i64, i: i32) -> R<()> {
        let last_match = self.mat.last_match;
        let mut n = (offset - last_match) as i32;
        if self.debug_gte(DEBUG_DELTASUM, 2) && i >= 0 {
            let (a, b) = (self.big_num(offset), self.big_num(last_match));
            self.rprintf(FINFO, bfmt!("match at {} last_match={} j={} len={} n={}\n", a, b, i, s.sums[i as usize].len, n));
        }
        let toklen = if i < 0 { 0 } else { s.sums[i as usize].len };
        self.send_token(f, i, buf.as_deref_mut(), last_match, n, toklen)?;
        self.mat.data_transfer += n as i64;
        if i >= 0 {
            self.stats.matched_data += s.sums[i as usize].len as i64;
            n += s.sums[i as usize].len;
        }
        let mut j = 0;
        while j < n {
            let n1 = (CHUNK_SIZE as i32).min(n - j);
            if let Some(b) = buf.as_deref_mut() {
                let ix = self.map_ptr(b, last_match + j as i64, n1)?;
                let d = b.p[ix..ix + n1 as usize].to_vec();
                self.sum_update(&d);
            }
            j += CHUNK_SIZE as i32;
        }
        self.mat.last_match = if i >= 0 { offset + s.sums[i as usize].len as i64 } else { offset };
        if let Some(b) = buf {
            if self.info_gte(INFO_PROGRESS, 1) {
                let lm = self.mat.last_match;
                let fs = b.file_size;
                self.show_progress(lm, fs)?;
            }
        }
        Ok(())
    }

    fn hash_search(&mut self, f: i32, s: &mut SumStruct, buf: &mut MapStruct, len: i64) -> R<()> {
        let xl = self.xfer_sum_len;
        let s2l = s.s2length as usize;
        let sum2_at = |s: &SumStruct, i: usize| -> Vec<u8> { s.sum2_array[i * xl..i * xl + s2l].to_vec() };
        let mut sum2 = vec![0u8; MAX_DIGEST_LEN];
        let mut want_i: i32 = 0;
        let mut consecutive_false_offsets = 0;
        let mut last_false_flags: i16 = 0;
        if self.debug_gte(DEBUG_DELTASUM, 2) {
            let b = self.big_num(len);
            self.rprintf(FINFO, bfmt!("hash search b={} len={}\n", s.blength, b));
        }
        let mut k = len.min(s.blength as i64) as i32;
        let mut sum = get_checksum1(self.map_slice(buf, 0, k)?);
        let mut s1 = sum & 0xFFFF;
        let mut s2 = sum >> 16;
        if self.debug_gte(DEBUG_DELTASUM, 3) {
            self.rprintf(FINFO, bfmt!("sum={:08x} k={}\n", sum, k));
        }
        let mut offset: i64 = 0;
        let mut aligned_offset: i64 = 0;
        let mut aligned_i: i32 = 0;
        let end = len + 1 - s.sums[s.count as usize - 1].len as i64;
        if self.debug_gte(DEBUG_DELTASUM, 3) {
            let (a, b) = (self.big_num(len), self.big_num(s.count as i64));
            self.rprintf(FINFO, bfmt!("hash search s->blength={} len={} count={}\n", s.blength, a, b));
        }
        let ubf = self.mat.updating_basis_file;
        let ts = self.mat.tablesize;
        loop {
            let mut done_csum2 = false;
            let mut matched_block = false;
            let mut last_false_sum2: Option<Vec<u8>> = None;
            let mut chain_len = 0;
            if self.debug_gte(DEBUG_DELTASUM, 4) {
                let o = self.big_num(offset);
                self.rprintf(FINFO, bfmt!("offset={} sum={:04x}{:04x}\n", o, s2 & 0xFFFF, s1 & 0xFFFF));
            }
            let hash_entry;
            let mut null_hash = false;
            if ts == TRADITIONAL_TABLESIZE {
                hash_entry = sum2hash2(s1, s2) as usize;
                sum = (s1 & 0xffff) | (s2 << 16);
            } else {
                sum = (s1 & 0xffff) | (s2 << 16);
                hash_entry = (sum % ts) as usize;
            }
            let mut i = self.mat.hash_table[hash_entry];
            if i < 0 {
                consecutive_false_offsets = 0;
                null_hash = true;
            }
            if !null_hash {
                // prev: None = the hash_table slot, Some(j) = sums[j].chain.
                let mut prev: Option<usize> = None;
                self.mat.hash_hits += 1;
                loop {
                    let iu = i as usize;
                    let set_prev = |me: &mut Rs, s: &mut SumStruct, prev: Option<usize>, v: i32| match prev {
                        None => me.mat.hash_table[hash_entry] = v,
                        Some(p) => s.sums[p].chain = v,
                    };
                    let mut skip = false;
                    let l = (s.blength as i64).min(len - offset) as i32;
                    if ubf && s.sums[iu].offset < offset && s.sums[iu].flags & SUMFLG_SAME_OFFSET == 0 {
                        let c = s.sums[iu].chain;
                        set_prev(self, s, prev, c);
                        skip = true;
                    } else if sum != s.sums[iu].sum1 || l != s.sums[iu].len {
                        prev = Some(iu);
                        skip = true;
                    } else if let Some(lf) = &last_false_sum2 {
                        if (s.sums[iu].flags & SUMFLG_SAME_OFFSET == 0 || last_false_flags & SUMFLG_SAME_OFFSET != 0) && sum2_at(s, iu)[..] == lf[..s2l] {
                            let c = s.sums[iu].chain;
                            set_prev(self, s, prev, c);
                            skip = true;
                        }
                    }
                    if !skip {
                        prev = Some(iu);
                        chain_len += 1;
                        if chain_len > MAX_CHAIN_LEN {
                            break;
                        }
                        if self.debug_gte(DEBUG_DELTASUM, 3) {
                            let o = self.big_num(offset);
                            self.rprintf(FINFO, bfmt!("potential match at {} i={} sum={:08x}\n", o, i, sum));
                        }
                        if !done_csum2 {
                            let d = self.map_slice(buf, offset, l)?.to_vec();
                            self.get_checksum2(&d, &mut sum2)?;
                            done_csum2 = true;
                        }
                        if sum2[..s2l] != sum2_at(s, iu)[..] {
                            self.mat.false_alarms += 1;
                            last_false_sum2 = Some(sum2_at(s, iu));
                            last_false_flags = s.sums[iu].flags;
                        } else {
                            let mut i2 = i;
                            let mut goto_check_want_i = false;
                            if ubf {
                                while aligned_offset < offset && aligned_i < s.count {
                                    aligned_offset += s.blength as i64;
                                    aligned_i += 1;
                                }
                                if (offset == aligned_offset || (sum == 0 && l == s.blength && aligned_offset + l as i64 <= len)) && aligned_i < s.count {
                                    let ai = aligned_i as usize;
                                    if i2 != aligned_i {
                                        if sum != s.sums[ai].sum1 || l != s.sums[ai].len || sum2[..s2l] != sum2_at(s, ai)[..] {
                                            goto_check_want_i = true;
                                        } else {
                                            i2 = aligned_i;
                                        }
                                    }
                                    if !goto_check_want_i && offset != aligned_offset {
                                        let mut backup = (aligned_offset - self.mat.last_match) as i32;
                                        if backup < 0 {
                                            backup = 0;
                                        }
                                        let d = self.map_slice(buf, aligned_offset - backup as i64, l + backup)?[backup as usize..].to_vec();
                                        let sm = get_checksum1(&d);
                                        if sm != s.sums[i2 as usize].sum1 {
                                            goto_check_want_i = true;
                                        } else {
                                            self.get_checksum2(&d, &mut sum2)?;
                                            if sum2[..s2l] != sum2_at(s, i2 as usize)[..] {
                                                goto_check_want_i = true;
                                            } else {
                                                offset = aligned_offset;
                                            }
                                        }
                                        sum = sm;
                                    }
                                    if !goto_check_want_i {
                                        s.sums[i2 as usize].flags |= SUMFLG_SAME_OFFSET;
                                        want_i = i2;
                                    }
                                }
                            }
                            // check_want_i:
                            if i2 != want_i
                                && want_i < s.count
                                && (!ubf || s.sums[want_i as usize].offset >= offset || s.sums[want_i as usize].flags & SUMFLG_SAME_OFFSET != 0)
                                && sum == s.sums[want_i as usize].sum1
                                && l == s.sums[want_i as usize].len
                                && sum2[..s2l] == sum2_at(s, want_i as usize)[..]
                            {
                                i2 = want_i;
                            }
                            want_i = i2 + 1;
                            self.matched(f, s, Some(&mut *buf), offset, i2)?;
                            offset += s.sums[i2 as usize].len as i64 - 1;
                            k = (s.blength as i64).min(len - offset) as i32;
                            sum = get_checksum1(self.map_slice(buf, offset, k)?);
                            s1 = sum & 0xFFFF;
                            s2 = sum >> 16;
                            self.mat.matches += 1;
                            matched_block = true;
                            consecutive_false_offsets = 0;
                            break;
                        }
                    }
                    i = s.sums[iu].chain;
                    if i < 0 {
                        break;
                    }
                }
                if !matched_block && (done_csum2 || chain_len > MAX_CHAIN_LEN) {
                    consecutive_false_offsets += 1;
                    if consecutive_false_offsets >= 4 && k > 1 {
                        let skip = ((k - 1) as i64).min(end - 1 - offset);
                        if skip > 0 {
                            offset += skip;
                            k = (s.blength as i64).min(len - offset) as i32;
                            sum = get_checksum1(self.map_slice(buf, offset, k)?);
                            s1 = sum & 0xFFFF;
                            s2 = sum >> 16;
                        }
                        consecutive_false_offsets = 3;
                    }
                } else if !matched_block {
                    consecutive_false_offsets = 0;
                }
            }
            // null_hash:
            let mut backup = (offset - self.mat.last_match) as i32;
            if backup < 0 {
                backup = 0;
            }
            let more = offset + (k as i64) < len;
            let (b0, bk) = {
                let m = self.map_slice(buf, offset - backup as i64, k + more as i32 + backup)?;
                let m = &m[backup as usize..];
                (m[0], if more { m[k as usize] } else { 0 })
            };
            s1 = s1.wrapping_sub(sb(b0).wrapping_add(CHAR_OFFSET));
            s2 = s2.wrapping_sub((k as u32).wrapping_mul(sb(b0).wrapping_add(CHAR_OFFSET)));
            if more {
                s1 = s1.wrapping_add(sb(bk).wrapping_add(CHAR_OFFSET));
                s2 = s2.wrapping_add(s1);
            } else {
                k -= 1;
            }
            if backup as i64 >= s.blength as i64 + CHUNK && end - offset > CHUNK {
                self.matched(f, s, Some(&mut *buf), offset - s.blength as i64, -2)?;
            }
            offset += 1;
            if offset >= end {
                break;
            }
        }
        self.matched(f, s, Some(&mut *buf), len, -1)?;
        self.map_ptr(buf, len - 1, 1)?;
        Ok(())
    }

    /// match_sums(): send the file as literal data and matches of the generator's blocks,
    /// then the whole-file checksum.
    pub fn match_sums(&mut self, f: i32, s: &mut SumStruct, mut buf: Option<&mut MapStruct>, len: i64) -> R<()> {
        self.mat.last_match = 0;
        self.mat.false_alarms = 0;
        self.mat.hash_hits = 0;
        self.mat.matches = 0;
        self.mat.data_transfer = 0;
        let xn = self.cs.xfer_sum_num;
        let seed = self.o.checksum_seed;
        self.sum_init(Some(xn), seed)?;
        if self.o.append_mode > 0 {
            if s.flength > len {
                s.flength = len;
            }
            if self.o.append_mode == 2 {
                let mut j = CHUNK;
                while j < s.flength {
                    if let Some(b) = buf.as_deref_mut() {
                        if self.info_gte(INFO_PROGRESS, 1) {
                            let (lm, fs) = (self.mat.last_match, b.file_size);
                            self.show_progress(lm, fs)?;
                        }
                        let lm = self.mat.last_match;
                        let d = self.map_slice(b, lm, CHUNK_SIZE as i32)?.to_vec();
                        self.sum_update(&d);
                    }
                    self.mat.last_match = j;
                    j += CHUNK;
                }
                if self.mat.last_match < s.flength {
                    let lm = self.mat.last_match;
                    let n = (s.flength - lm) as i32;
                    if let Some(b) = buf.as_deref_mut() {
                        if self.info_gte(INFO_PROGRESS, 1) {
                            let fs = b.file_size;
                            self.show_progress(lm, fs)?;
                        }
                        let d = self.map_slice(b, lm, n)?.to_vec();
                        self.sum_update(&d);
                    }
                }
            }
            self.mat.last_match = s.flength;
            s.count = 0;
        }
        if len > 0 && s.count > 0 {
            self.build_hash_table(s);
            if self.debug_gte(DEBUG_DELTASUM, 2) {
                self.rprintf(FINFO, b"built hash table\n".to_vec());
            }
            self.hash_search(f, s, buf.as_deref_mut().unwrap(), len)?;
            if self.debug_gte(DEBUG_DELTASUM, 2) {
                self.rprintf(FINFO, b"done hash search\n".to_vec());
            }
        } else {
            let mut j = self.mat.last_match + CHUNK;
            while j < len {
                self.matched(f, s, buf.as_deref_mut(), j, -2)?;
                j += CHUNK;
            }
            self.matched(f, s, buf.as_deref_mut(), len, -1)?;
        }
        let mut fs = self.sum_end();
        let xl = self.xfer_sum_len;
        fs.resize(MAX_DIGEST_LEN.max(xl), 0);
        if let Some(b) = buf.as_deref() {
            if b.status != 0 {
                let mut i = 0;
                while i < xl && fs[i] == 0 {
                    i += 1;
                }
                for c in fs[..xl].iter_mut() {
                    *c = 0;
                }
                if i == xl && i > 0 {
                    fs[i - 1] = fs[i - 1].wrapping_add(1);
                }
            }
        }
        self.sender_file_sum[..xl].copy_from_slice(&fs[..xl]);
        if self.debug_gte(DEBUG_DELTASUM, 2) {
            self.rprintf(FINFO, b"sending file_sum\n".to_vec());
        }
        self.write_buf(f, &fs[..xl])?;
        if self.debug_gte(DEBUG_DELTASUM, 2) {
            let (a, b, c) = (self.mat.false_alarms, self.mat.hash_hits, self.mat.matches);
            self.rprintf(FINFO, bfmt!("false_alarms={} hash_hits={} matches={}\n", a, b, c));
        }
        self.mat.total_hash_hits += self.mat.hash_hits;
        self.mat.total_false_alarms += self.mat.false_alarms;
        self.mat.total_matches += self.mat.matches;
        self.stats.literal_data += self.mat.data_transfer;
        Ok(())
    }

    pub fn match_report(&mut self) {
        if !self.debug_gte(DEBUG_DELTASUM, 1) {
            return;
        }
        let ld = self.big_num(self.stats.literal_data);
        let (a, b, c) = (self.mat.total_matches, self.mat.total_hash_hits, self.mat.total_false_alarms);
        self.rprintf(FINFO, bfmt!("total: matches={}  hash_hits={}  false_alarms={} data={}\n", a, b, c, ld));
    }
}
