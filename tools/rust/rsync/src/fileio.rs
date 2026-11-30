//! fileio.c: write_file() with its sparse-file handling, the 4 KiB block-touch counter, and
//! map_file()/map_ptr(), the sliding read window over a file.

use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

const ALIGN_BOUNDARY: i64 = 1024;

fn aligned_overshoot(o: i64) -> i64 {
    o & (ALIGN_BOUNDARY - 1)
}

fn aligned_length(l: i64) -> i64 {
    ((l - 1) | (ALIGN_BOUNDARY - 1)) + 1
}

#[derive(Clone, Default)]
pub struct FioState {
    pub preallocated_len: i64,
    sparse_seek: i64,
    sparse_past_write: i64,
    last_tracked_fd: i32,
    last_touched_blk: i64,
    wf_buf: Vec<u8>,
    wf_cnt: usize,
}

pub struct MapStruct {
    pub file_size: i64,
    pub p_offset: i64,
    pub p_fd_offset: i64,
    pub p: Vec<u8>,
    pub p_len: i64,
    pub def_window_size: i64,
    pub fd: i32,
    pub status: i32,
}

pub fn map_file(fd: i32, len: i64, read_size: i32, blk_size: i32) -> MapStruct {
    let mut rs = read_size as i64;
    if blk_size != 0 && rs % blk_size as i64 != 0 {
        rs += blk_size as i64 - (rs % blk_size as i64);
    }
    MapStruct { file_size: len, p_offset: 0, p_fd_offset: 0, p: Vec::new(), p_len: 0, def_window_size: aligned_length(rs), fd, status: 0 }
}

fn sys_write(fd: i32, b: &[u8]) -> isize {
    unsafe { libc::write(fd, b.as_ptr() as *const libc::c_void, b.len()) }
}

impl Rs {
    pub fn sparse_end(&mut self, f: i32, size: i64, updating_basis_or_equiv: bool) -> i32 {
        let mut ret = 0;
        if updating_basis_or_equiv {
            let (sp, ss) = (self.rcv.fio.sparse_past_write, self.rcv.fio.sparse_seek);
            if ss != 0 && self.do_punch_hole(f, sp, ss) < 0 {
                ret = -1;
            } else {
                ret = self.do_ftruncate(f, size);
            }
        } else if self.rcv.fio.sparse_seek != 0 {
            ret = self.do_ftruncate(f, size);
        }
        self.rcv.fio.sparse_past_write = 0;
        self.rcv.fio.sparse_seek = 0;
        ret
    }

    fn flush_sparse_hole(&mut self, f: i32) -> i32 {
        let ss = self.rcv.fio.sparse_seek;
        if ss == 0 {
            return 0;
        }
        if self.rcv.fio.sparse_past_write >= self.rcv.fio.preallocated_len {
            if self.do_lseek(f, ss, libc::SEEK_CUR) < 0 {
                self.rcv.fio.sparse_seek = 0;
                return -1;
            }
        } else {
            let sp = self.rcv.fio.sparse_past_write;
            if self.do_punch_hole(f, sp, ss) < 0 {
                self.rcv.fio.sparse_seek = 0;
                return -1;
            }
        }
        self.rcv.fio.sparse_seek = 0;
        0
    }

    fn full_sparse_write(&mut self, f: i32, mut buf: &[u8]) -> i32 {
        while !buf.is_empty() {
            let r = sys_write(f, buf);
            if r <= 0 {
                if r < 0 && errno() == libc::EINTR {
                    continue;
                }
                self.rcv.fio.sparse_seek = 0;
                return -1;
            }
            buf = &buf[r as usize..];
        }
        0
    }

    fn emit_sparse_span(&mut self, f: i32, use_seek: bool, buf: &[u8]) -> i32 {
        if self.flush_sparse_hole(f) < 0 {
            return -1;
        }
        if use_seek {
            return if self.do_lseek(f, buf.len() as i64, libc::SEEK_CUR) < 0 { -1 } else { 0 };
        }
        self.full_sparse_write(f, buf)
    }

    fn write_sparse(&mut self, f: i32, use_seek: bool, offset: i64, buf: &[u8]) -> i32 {
        let len = buf.len();
        let l1 = buf.iter().take_while(|&&b| b == 0).count();
        let l2 = buf[l1..].iter().rev().take_while(|&&b| b == 0).count();
        self.rcv.fio.sparse_seek += l1 as i64;
        if l1 == len {
            return len as i32;
        }
        let mut start = l1;
        let end = len - l2;
        let mut i = l1;
        while i < end {
            if buf[i] != 0 {
                i += 1;
                continue;
            }
            let mut z = 1;
            while i + z < end && buf[i + z] == 0 {
                z += 1;
            }
            if z < SPARSE_WRITE_SIZE {
                i += z;
                continue;
            }
            if i > start {
                if !use_seek {
                    self.track_block_touches(f, offset + start as i64, (i - start) as i32);
                }
                if self.emit_sparse_span(f, use_seek, &buf[start..i]) < 0 {
                    return -1;
                }
                self.rcv.fio.sparse_past_write = offset + i as i64;
            }
            self.rcv.fio.sparse_seek += z as i64;
            i += z;
            start = i;
        }
        if end > start {
            if !use_seek {
                self.track_block_touches(f, offset + start as i64, (end - start) as i32);
            }
            if self.emit_sparse_span(f, use_seek, &buf[start..end]) < 0 {
                return -1;
            }
        }
        self.rcv.fio.sparse_seek = l2 as i64;
        self.rcv.fio.sparse_past_write = offset + (len - l2) as i64;
        len as i32
    }

    pub fn flush_write_file(&mut self, f: i32) -> i32 {
        let mut ret = 0;
        let mut off = 0usize;
        while self.rcv.fio.wf_cnt > 0 {
            let r = sys_write(f, &self.rcv.fio.wf_buf[off..off + self.rcv.fio.wf_cnt]);
            if r < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return r as i32;
            }
            self.rcv.fio.wf_cnt -= r as usize;
            off += r as usize;
            ret = r as i32;
        }
        ret
    }

    pub fn reset_block_tracker(&mut self) {
        self.rcv.fio.last_tracked_fd = -1;
        self.rcv.fio.last_touched_blk = -1;
    }

    pub fn track_block_touches(&mut self, f: i32, offset: i64, len: i32) {
        if len <= 0 {
            return;
        }
        let fio = &mut self.rcv.fio;
        if f != fio.last_tracked_fd {
            fio.last_tracked_fd = f;
            fio.last_touched_blk = -1;
        }
        let start_blk = offset / 4096;
        let end_blk = start_blk + ((offset % 4096) + len as i64 - 1) / 4096;
        let mut add = 0;
        if start_blk > fio.last_touched_blk {
            add = end_blk - start_blk + 1;
        } else if end_blk > fio.last_touched_blk {
            add = end_blk - fio.last_touched_blk;
        }
        if add > 0 {
            self.stats.touched_blocks_4k = self.stats.touched_blocks_4k.saturating_add(add);
        }
        if end_blk > fio.last_touched_blk {
            fio.last_touched_blk = end_blk;
        }
    }

    /// write_file(): all of buf, or -1.
    pub fn write_file(&mut self, f: i32, use_seek: bool, mut offset: i64, buf: &[u8]) -> i32 {
        let mut ret = 0i32;
        if !use_seek && self.o.sparse_files == 0 {
            self.track_block_touches(f, offset, buf.len() as i32);
        }
        let mut b = buf;
        while !b.is_empty() {
            let r1;
            if self.o.sparse_files > 0 {
                r1 = self.write_sparse(f, use_seek, offset, b);
                if r1 > 0 {
                    offset += r1 as i64;
                }
            } else {
                if self.rcv.fio.wf_buf.is_empty() {
                    self.rcv.fio.wf_buf = vec![0u8; WRITE_SIZE * 8];
                    self.rcv.fio.wf_cnt = 0;
                }
                let room = self.rcv.fio.wf_buf.len() - self.rcv.fio.wf_cnt;
                let n = b.len().min(room);
                if n > 0 {
                    let c = self.rcv.fio.wf_cnt;
                    self.rcv.fio.wf_buf[c..c + n].copy_from_slice(&b[..n]);
                    self.rcv.fio.wf_cnt += n;
                }
                r1 = n as i32;
                if self.rcv.fio.wf_cnt == self.rcv.fio.wf_buf.len() {
                    if self.flush_write_file(f) < 0 {
                        return -1;
                    }
                    if n == 0 {
                        continue;
                    }
                }
            }
            if r1 <= 0 {
                if ret > 0 {
                    return ret;
                }
                return r1;
            }
            b = &b[r1 as usize..];
            ret += r1;
        }
        ret
    }

    pub fn skip_matched(&mut self, fd: i32, offset: i64, buf: &[u8]) -> i32 {
        if self.o.sparse_files > 0 {
            if self.write_file(fd, true, offset, buf) != buf.len() as i32 {
                return -1;
            }
            return 0;
        }
        if self.flush_write_file(fd) < 0 {
            return -1;
        }
        let pos = self.do_lseek(fd, buf.len() as i64, libc::SEEK_CUR);
        if pos != offset + buf.len() as i64 {
            let e = errno();
            let (a, b) = (self.big_num(pos), self.big_num(offset));
            self.rsyserr(FERROR_XFER, e, &bfmt!("lseek returned {}, not {}", a, b));
            return -1;
        }
        0
    }

    /// map_ptr(): the window's bytes for [offset, offset+len), as an index into map.p.
    pub fn map_ptr(&mut self, map: &mut MapStruct, offset: i64, len: i32) -> R<usize> {
        if len == 0 {
            return Ok(0);
        }
        if len < 0 {
            self.rprintf(FERROR, bfmt!("invalid len passed to map_ptr: {}\n", len));
            bail!(RERR_FILEIO);
        }
        let len = len as i64;
        if offset >= map.p_offset && offset + len <= map.p_offset + map.p_len {
            return Ok((offset - map.p_offset) as usize);
        }
        let align_fudge = aligned_overshoot(offset);
        let window_start = offset - align_fudge;
        let mut window_size = map.def_window_size;
        if window_start + window_size > map.file_size {
            window_size = map.file_size - window_start;
        }
        if window_size < len + align_fudge {
            window_size = aligned_length(len + align_fudge);
        }
        if window_size as usize > map.p.len() {
            map.p.resize(window_size as usize, 0);
        }
        let (read_start, mut read_offset, mut read_size);
        if window_start >= map.p_offset && window_start < map.p_offset + map.p_len && window_start + window_size >= map.p_offset + map.p_len {
            read_start = map.p_offset + map.p_len;
            read_offset = read_start - window_start;
            read_size = window_size - read_offset;
            let from = (map.p_len - read_offset) as usize;
            map.p.copy_within(from..from + read_offset as usize, 0);
        } else {
            read_start = window_start;
            read_size = window_size;
            read_offset = 0;
        }
        if read_size <= 0 {
            self.rprintf(FERROR, bfmt!("invalid read_size of {} in map_ptr\n", read_size));
            bail!(RERR_FILEIO);
        }
        if map.p_fd_offset != read_start {
            let r = self.do_lseek(map.fd, read_start, libc::SEEK_SET);
            if r != read_start {
                let e = errno();
                let (a, b) = (self.big_num(r), self.big_num(read_start));
                self.rsyserr(FERROR, e, &bfmt!("lseek returned {}, not {}", a, b));
                bail!(RERR_FILEIO);
            }
            map.p_fd_offset = read_start;
        }
        map.p_offset = window_start;
        map.p_len = window_size;
        while read_size > 0 {
            let ro = read_offset as usize;
            let n = unsafe { libc::read(map.fd, map.p[ro..].as_mut_ptr() as *mut libc::c_void, read_size as usize) };
            if n <= 0 {
                if map.status == 0 {
                    map.status = if n != 0 { errno() } else { libc::ENODATA };
                }
                for b in map.p[ro..ro + read_size as usize].iter_mut() {
                    *b = 0;
                }
                break;
            }
            map.p_fd_offset += n as i64;
            read_offset += n as i64;
            read_size -= n as i64;
        }
        Ok(align_fudge as usize)
    }
}
