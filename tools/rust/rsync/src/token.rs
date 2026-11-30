//! token.c: sending the delta as literal data and block tokens — plain, or (-z) as a
//! raw-deflate stream ("zlibx", and "zlib" which also feeds matched blocks into the
//! compressor's history).  zstd and lz4 are not built in.
//!
//! zlib here is zlib-rs, which has no Z_INSERT_ONLY (rsync's bundled-zlib addition):
//! as rsync built against an external zlib, Z_SYNC_FLUSH stands in for it and its
//! output is discarded.

use crate::core::*;
use crate::fileio::MapStruct;
use crate::rs::Rs;
use crate::{bail, bfmt};
use libz_rs_sys as z;

const END_FLAG: u8 = 0;
const TOKEN_LONG: u8 = 0x20;
const TOKENRUN_LONG: u8 = 0x21;
const DEFLATED_DATA: u8 = 0x40;
const TOKEN_REL: u8 = 0x80;
const TOKENRUN_REL: u8 = 0xc0;
const MAX_DATA_COUNT: usize = 16383;
const CHUNK: usize = CHUNK_SIZE;
const fn avail_out_size(n: usize) -> usize {
    n * 1001 / 1000 + 16
}
const OBUF_SIZE: usize = if MAX_DATA_COUNT + 2 > avail_out_size(CHUNK) { MAX_DATA_COUNT + 2 } else { avail_out_size(CHUNK) };
const MAX_TOKEN_INDEX: i32 = 0x7ffffffe;
const Z_INSERT_ONLY: i32 = z::Z_SYNC_FLUSH;

#[derive(Clone, Copy, PartialEq)]
enum RecvSt {
    Init,
    Idle,
    Running,
    Inflating,
    Inflated,
}

pub struct TokState {
    skip_compression_level: i32,
    per_file_default_level: i32,
    match_list: Option<Vec<Bytes>>,
    // simple_recv_token()
    residue: i32,
    sbuf: Vec<u8>,
    // send_deflated_token()
    last_token: i32,
    run_start: i32,
    last_run_end: i32,
    tx: Option<Box<z::z_stream>>,
    tx_init_done: bool,
    flush_pending: bool,
    obuf: Vec<u8>,
    // recv_deflated_token()
    recv_state: RecvSt,
    rx: Option<Box<z::z_stream>>,
    rx_init_done: bool,
    saved_flag: i32,
    cbuf: Vec<u8>,
    dbuf: Vec<u8>,
    rx_token: i32,
    rx_run: i32,
}

// The z_streams are only ever used by the pseudo-process that owns this state.
unsafe impl Send for TokState {}

impl Default for TokState {
    fn default() -> Self {
        TokState {
            skip_compression_level: 0,
            per_file_default_level: 0,
            match_list: None,
            residue: 0,
            sbuf: Vec::new(),
            last_token: -1,
            run_start: 0,
            last_run_end: 0,
            tx: None,
            tx_init_done: false,
            flush_pending: false,
            obuf: Vec::new(),
            recv_state: RecvSt::Init,
            rx: None,
            rx_init_done: false,
            saved_flag: 0,
            cbuf: Vec::new(),
            dbuf: Vec::new(),
            rx_token: 0,
            rx_run: 0,
        }
    }
}

impl Clone for TokState {
    /// A forked pseudo-process starts with fresh streams (they are made on first use).
    fn clone(&self) -> Self {
        let mut t = TokState::default();
        t.skip_compression_level = self.skip_compression_level;
        t.per_file_default_level = self.per_file_default_level;
        t.match_list = self.match_list.clone();
        t
    }
}

impl Drop for TokState {
    fn drop(&mut self) {
        unsafe {
            if let Some(t) = self.tx.as_mut() {
                if self.tx_init_done {
                    z::deflateEnd(&mut **t);
                }
            }
            if let Some(r) = self.rx.as_mut() {
                if self.rx_init_done {
                    z::inflateEnd(&mut **r);
                }
            }
        }
    }
}

fn new_stream() -> Box<z::z_stream> {
    Box::new(z::z_stream::default())
}

impl Rs {
    pub fn init_compression_level(&mut self) -> R<()> {
        let (min_level, max_level, def_level, off_level);
        match self.o.do_compression {
            CPRES_NONE => return Ok(()),
            CPRES_ZLIB | CPRES_ZLIBX => {
                min_level = 1;
                max_level = z::Z_BEST_COMPRESSION;
                def_level = 6;
                off_level = z::Z_NO_COMPRESSION;
                self.tok.skip_compression_level = z::Z_NO_COMPRESSION;
                if self.o.do_compression_level == z::Z_DEFAULT_COMPRESSION {
                    self.o.do_compression_level = def_level;
                }
            }
            _ => {
                self.rprintf(FERROR, b"Unknown do_compression value\n".to_vec());
                bail!(RERR_UNSUPPORTED);
            }
        }
        if self.o.do_compression_level == CLVL_NOT_SPECIFIED {
            self.o.do_compression_level = def_level;
        } else if self.o.do_compression_level == off_level {
            self.o.do_compression = CPRES_NONE;
            return Ok(());
        }
        if self.o.do_compression_level < min_level {
            self.o.do_compression_level = min_level;
        } else if self.o.do_compression_level > max_level {
            self.o.do_compression_level = max_level;
        }
        Ok(())
    }

    /// init_set_compression(): the per-file level list.  No algorithm here can change
    /// the level mid-stream, so (as in rsync) only the default level is taken from it.
    fn init_set_compression(&mut self) {
        let f: Bytes = if self.o.skip_compress.is_some() && self.module_id < 0 {
            Vec::new()
        } else {
            self.lp_dont_compress(self.module_id)
        };
        self.tok.per_file_default_level = self.o.do_compression_level;
        let mut list = Vec::new();
        for w in f.split(|&c| c == b' ').filter(|w| !w.is_empty()) {
            let w = w.to_ascii_lowercase();
            if w == b"*" {
                list.clear();
                self.tok.per_file_default_level = self.tok.skip_compression_level;
                break;
            }
            if w.len() > 2 && w.starts_with(b"*.") && !w[2..].iter().any(|&c| c == b'.' || c == b'?' || c == b'*') {
                continue; // a suffix-tree entry in rsync
            }
            list.push(w);
        }
        self.tok.match_list = Some(list);
    }

    pub fn set_compression(&mut self, _fname: &[u8]) {
        if self.o.do_compression == 0 {
            return;
        }
        if self.tok.match_list.is_none() {
            self.init_set_compression();
        }
    }

    fn simple_recv_token(&mut self, f: i32) -> R<(i32, Option<Bytes>)> {
        if self.tok.residue == 0 {
            let i = self.read_int(f)?;
            if i <= 0 {
                return Ok((i, None));
            }
            self.tok.residue = i;
        }
        let n = (CHUNK as i32).min(self.tok.residue);
        self.tok.residue -= n;
        let d = self.read_vec(f, n as usize)?;
        Ok((n, Some(d)))
    }

    fn simple_send_token(&mut self, f: i32, token: i32, buf: Option<&mut MapStruct>, offset: i64, n: i32) -> R<()> {
        if n > 0 {
            let buf = buf.unwrap();
            let mut len = 0;
            while len < n {
                let n1 = (CHUNK as i32).min(n - len);
                self.write_int(f, n1)?;
                let ix = self.map_ptr(buf, offset + len as i64, n1)?;
                let d = buf.p[ix..ix + n1 as usize].to_vec();
                self.write_buf(f, &d)?;
                len += n1;
            }
        }
        if token != -2 {
            self.write_int(f, -(token + 1))?;
        }
        Ok(())
    }

    fn send_deflated_token(&mut self, f: i32, token: i32, mut buf: Option<&mut MapStruct>, mut offset: i64, mut nb: i32, mut toklen: i32) -> R<()> {
        if self.tok.last_token == -1 {
            if !self.tok.tx_init_done {
                let mut s = new_stream();
                let r = unsafe {
                    z::deflateInit2_(&mut *s, self.tok.per_file_default_level, z::Z_DEFLATED, -15, 8, z::Z_DEFAULT_STRATEGY, z::zlibVersion(), std::mem::size_of::<z::z_stream>() as i32)
                };
                if r != z::Z_OK {
                    self.rprintf(FERROR, b"compression init failed\n".to_vec());
                    bail!(RERR_PROTOCOL);
                }
                self.tok.tx = Some(s);
                self.tok.obuf = vec![0u8; OBUF_SIZE];
                self.tok.tx_init_done = true;
            } else {
                unsafe { z::deflateReset(&mut **self.tok.tx.as_mut().unwrap()) };
            }
            self.tok.last_run_end = 0;
            self.tok.run_start = token;
            self.tok.flush_pending = false;
        } else if self.tok.last_token == -2 {
            self.tok.run_start = token;
        } else if nb != 0 || token != self.tok.last_token + 1 || token >= self.tok.run_start + 65536 {
            let r = self.tok.run_start - self.tok.last_run_end;
            let n = self.tok.last_token - self.tok.run_start;
            if (0..=63).contains(&r) {
                self.write_byte(f, (if n == 0 { TOKEN_REL } else { TOKENRUN_REL }) + r as u8)?;
            } else {
                self.write_byte(f, if n == 0 { TOKEN_LONG } else { TOKENRUN_LONG })?;
                let rs = self.tok.run_start;
                self.write_int(f, rs)?;
            }
            if n != 0 {
                self.write_byte(f, n as u8)?;
                self.write_byte(f, (n >> 8) as u8)?;
            }
            self.tok.last_run_end = self.tok.last_token;
            self.tok.run_start = token;
        }
        self.tok.last_token = token;
        let mut inbuf: Vec<u8> = Vec::new();
        if nb != 0 || self.tok.flush_pending {
            let mut flush = z::Z_NO_FLUSH;
            {
                let tx = self.tok.tx.as_mut().unwrap();
                tx.avail_in = 0;
                tx.avail_out = 0;
            }
            loop {
                if self.tok.tx.as_ref().unwrap().avail_in == 0 && nb != 0 {
                    let n = nb.min(CHUNK as i32);
                    let b = buf.as_deref_mut().unwrap();
                    let ix = self.map_ptr(b, offset, n)?;
                    inbuf = b.p[ix..ix + n as usize].to_vec();
                    let tx = self.tok.tx.as_mut().unwrap();
                    tx.next_in = inbuf.as_ptr();
                    tx.avail_in = n as u32;
                    nb -= n;
                    offset += n as i64;
                }
                let obp = self.tok.obuf.as_mut_ptr();
                let tx = self.tok.tx.as_mut().unwrap();
                if tx.avail_out == 0 {
                    tx.next_out = unsafe { obp.add(2) };
                    tx.avail_out = MAX_DATA_COUNT as u32;
                    if flush != z::Z_NO_FLUSH {
                        unsafe {
                            std::ptr::copy(obp.add(MAX_DATA_COUNT - 2), tx.next_out, 4);
                            tx.next_out = tx.next_out.add(4);
                        }
                        tx.avail_out -= 4;
                    }
                }
                if nb == 0 && token != -2 {
                    flush = z::Z_SYNC_FLUSH;
                }
                let r = unsafe { z::deflate(&mut **tx, flush) };
                let avail_out = tx.avail_out;
                if r != z::Z_OK {
                    self.rprintf(FERROR, bfmt!("deflate returned {}\n", r));
                    bail!(RERR_STREAMIO);
                }
                if nb == 0 || avail_out == 0 {
                    let mut n = MAX_DATA_COUNT as i32 - avail_out as i32;
                    if flush != z::Z_NO_FLUSH {
                        n -= 4;
                    }
                    if n > 0 {
                        self.tok.obuf[0] = DEFLATED_DATA + (n >> 8) as u8;
                        self.tok.obuf[1] = n as u8;
                        let out = self.tok.obuf[..n as usize + 2].to_vec();
                        self.write_buf(f, &out)?;
                    }
                }
                if !(nb != 0 || avail_out == 0) {
                    break;
                }
            }
            self.tok.flush_pending = token == -2;
        }
        let _ = &inbuf;
        if token == -1 {
            self.write_byte(f, END_FLAG)?;
        } else if token != -2 && self.o.do_compression == CPRES_ZLIB {
            loop {
                let n1 = toklen.min(0xffff);
                toklen -= n1;
                let d: Vec<u8> = match buf.as_deref_mut() {
                    Some(b) if n1 > 0 => {
                        let ix = self.map_ptr(b, offset, n1)?;
                        b.p[ix..ix + n1 as usize].to_vec()
                    }
                    _ => Vec::new(),
                };
                if self.protocol_version >= 31 {
                    offset += n1 as i64;
                }
                {
                    let tx = self.tok.tx.as_mut().unwrap();
                    tx.next_in = d.as_ptr();
                    tx.avail_in = d.len() as u32;
                }
                loop {
                    let obp = self.tok.obuf.as_mut_ptr();
                    let tx = self.tok.tx.as_mut().unwrap();
                    tx.next_out = obp;
                    tx.avail_out = avail_out_size(CHUNK) as u32;
                    let r = unsafe { z::deflate(&mut **tx, Z_INSERT_ONLY) };
                    let (ai, ao) = (tx.avail_in, tx.avail_out);
                    if r != z::Z_OK {
                        self.rprintf(FERROR, bfmt!("deflate on token returned {} ({} bytes left)\n", r, ai));
                        bail!(RERR_STREAMIO);
                    }
                    if !(ai != 0 || ao == 0) {
                        break;
                    }
                }
                if toklen <= 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    fn invalid_compressed_token(&mut self) -> Exit {
        self.rprintf(FERROR, b"invalid token number in compressed stream\n".to_vec());
        crate::xc!(RERR_PROTOCOL)
    }

    fn recv_compressed_token_num(&mut self, f: i32, mut flag: i32) -> R<i32> {
        if flag & TOKEN_REL as i32 != 0 {
            let incr = flag & 0x3f;
            if self.tok.rx_token > MAX_TOKEN_INDEX - incr {
                return Err(self.invalid_compressed_token());
            }
            self.tok.rx_token += incr;
            flag >>= 6;
        } else {
            self.tok.rx_token = self.read_int(f)?;
            if self.tok.rx_token < 0 || self.tok.rx_token > MAX_TOKEN_INDEX {
                return Err(self.invalid_compressed_token());
            }
        }
        if flag & 1 != 0 {
            let a = self.read_byte(f)? as i32;
            let b = self.read_byte(f)? as i32;
            self.tok.rx_run = a + (b << 8);
            if self.tok.rx_run <= 0 || self.tok.rx_token > MAX_TOKEN_INDEX - self.tok.rx_run {
                return Err(self.invalid_compressed_token());
            }
            self.tok.recv_state = RecvSt::Running;
        }
        Ok(-1 - self.tok.rx_token)
    }

    fn recv_compressed_token_run(&mut self) -> R<i32> {
        if self.tok.rx_run <= 0 || self.tok.rx_token >= MAX_TOKEN_INDEX {
            return Err(self.invalid_compressed_token());
        }
        self.tok.rx_token += 1;
        self.tok.rx_run -= 1;
        if self.tok.rx_run == 0 {
            self.tok.recv_state = RecvSt::Idle;
        }
        Ok(-1 - self.tok.rx_token)
    }

    fn rx_inflate(&mut self, flush: i32) -> (i32, usize) {
        let dbp = self.tok.dbuf.as_mut_ptr();
        let rx = self.tok.rx.as_mut().unwrap();
        rx.next_out = dbp;
        rx.avail_out = avail_out_size(CHUNK) as u32;
        let r = unsafe { z::inflate(&mut **rx, flush) };
        (r, avail_out_size(CHUNK) - rx.avail_out as usize)
    }

    fn recv_deflated_token(&mut self, f: i32) -> R<(i32, Option<Bytes>)> {
        loop {
            match self.tok.recv_state {
                RecvSt::Init => {
                    if !self.tok.rx_init_done {
                        let mut s = new_stream();
                        let r = unsafe { z::inflateInit2_(&mut *s, -15, z::zlibVersion(), std::mem::size_of::<z::z_stream>() as i32) };
                        if r != z::Z_OK {
                            self.rprintf(FERROR, b"inflate init failed\n".to_vec());
                            bail!(RERR_PROTOCOL);
                        }
                        self.tok.rx = Some(s);
                        self.tok.cbuf = vec![0u8; MAX_DATA_COUNT];
                        self.tok.dbuf = vec![0u8; avail_out_size(CHUNK)];
                        self.tok.rx_init_done = true;
                    } else {
                        unsafe { z::inflateReset(&mut **self.tok.rx.as_mut().unwrap()) };
                    }
                    self.tok.recv_state = RecvSt::Idle;
                    self.tok.rx_token = 0;
                }
                RecvSt::Idle | RecvSt::Inflated => {
                    let flag: i32 = if self.tok.saved_flag != 0 {
                        let fl = self.tok.saved_flag & 0xff;
                        self.tok.saved_flag = 0;
                        fl
                    } else {
                        self.read_byte(f)? as i32
                    };
                    if (flag & 0xC0) == DEFLATED_DATA as i32 {
                        let n = (((flag & 0x3f) << 8) + self.read_byte(f)? as i32) as usize;
                        let d = self.read_vec(f, n)?;
                        self.tok.cbuf[..n].copy_from_slice(&d);
                        let cbp = self.tok.cbuf.as_ptr();
                        let rx = self.tok.rx.as_mut().unwrap();
                        rx.next_in = cbp;
                        rx.avail_in = n as u32;
                        self.tok.recv_state = RecvSt::Inflating;
                        continue;
                    }
                    if self.tok.recv_state == RecvSt::Inflated {
                        self.tok.rx.as_mut().unwrap().avail_in = 0;
                        let (r, n) = self.rx_inflate(z::Z_SYNC_FLUSH);
                        if r != z::Z_OK && r != z::Z_BUF_ERROR {
                            self.rprintf(FERROR, bfmt!("inflate flush returned {} ({} bytes)\n", r, n));
                            bail!(RERR_STREAMIO);
                        }
                        if n != 0 && r != z::Z_BUF_ERROR {
                            self.tok.saved_flag = flag + 0x10000;
                            return Ok((n as i32, Some(self.tok.dbuf[..n].to_vec())));
                        }
                        if unsafe { z::inflateSyncPoint(&mut **self.tok.rx.as_mut().unwrap()) } == 0 {
                            self.rprintf(FERROR, b"decompressor lost sync!\n".to_vec());
                            bail!(RERR_STREAMIO);
                        }
                        self.tok.cbuf[..4].copy_from_slice(&[0, 0, 0xff, 0xff]);
                        let cbp = self.tok.cbuf.as_ptr();
                        {
                            let rx = self.tok.rx.as_mut().unwrap();
                            rx.avail_in = 4;
                            rx.next_in = cbp;
                        }
                        self.rx_inflate(z::Z_SYNC_FLUSH);
                        self.tok.recv_state = RecvSt::Idle;
                    }
                    if flag == END_FLAG as i32 {
                        self.tok.recv_state = RecvSt::Init;
                        return Ok((0, None));
                    }
                    let t = self.recv_compressed_token_num(f, flag)?;
                    return Ok((t, None));
                }
                RecvSt::Inflating => {
                    let (r, n) = self.rx_inflate(z::Z_NO_FLUSH);
                    if r != z::Z_OK {
                        self.rprintf(FERROR, bfmt!("inflate returned {} ({} bytes)\n", r, n));
                        bail!(RERR_STREAMIO);
                    }
                    if self.tok.rx.as_ref().unwrap().avail_in == 0 {
                        self.tok.recv_state = RecvSt::Inflated;
                    }
                    if n != 0 {
                        return Ok((n as i32, Some(self.tok.dbuf[..n].to_vec())));
                    }
                }
                RecvSt::Running => {
                    let t = self.recv_compressed_token_run()?;
                    return Ok((t, None));
                }
            }
        }
    }

    /// see_deflate_token(): put a matched block into the decompressor's history.
    fn see_deflate_token(&mut self, data: &[u8]) -> R<()> {
        if self.tok.rx.is_none() {
            return Ok(());
        }
        let mut len = data.len();
        let mut pos = 0usize;
        let mut blklen = 0usize;
        let mut hdr = [0u8; 5];
        self.tok.rx.as_mut().unwrap().avail_in = 0;
        loop {
            if self.tok.rx.as_ref().unwrap().avail_in == 0 && len != 0 {
                let rx = self.tok.rx.as_mut().unwrap();
                if blklen == 0 {
                    blklen = len.min(0xffff);
                    hdr[0] = 0;
                    hdr[1] = blklen as u8;
                    hdr[2] = (blklen >> 8) as u8;
                    hdr[3] = !hdr[1];
                    hdr[4] = !hdr[2];
                    rx.next_in = hdr.as_ptr();
                    rx.avail_in = 5;
                } else {
                    rx.next_in = data[pos..].as_ptr();
                    rx.avail_in = blklen as u32;
                    if self.protocol_version >= 31 {
                        pos += blklen;
                    }
                    len -= blklen;
                    blklen = 0;
                }
            }
            let (r, _) = self.rx_inflate(z::Z_SYNC_FLUSH);
            if r != z::Z_OK && r != z::Z_BUF_ERROR {
                self.rprintf(FERROR, bfmt!("inflate (token) returned {}\n", r));
                bail!(RERR_STREAMIO);
            }
            let ao = self.tok.rx.as_ref().unwrap().avail_out;
            if !(len != 0 || ao == 0) {
                break;
            }
        }
        // The stream must not keep pointers into `hdr` or `data`.
        let rx = self.tok.rx.as_mut().unwrap();
        rx.next_in = std::ptr::null();
        rx.avail_in = 0;
        Ok(())
    }

    /// send_token(): literal data (n bytes at offset) followed by token (-1 = end,
    /// -2 = data only).
    pub fn send_token(&mut self, f: i32, token: i32, buf: Option<&mut MapStruct>, offset: i64, n: i32, toklen: i32) -> R<()> {
        match self.o.do_compression {
            CPRES_NONE => self.simple_send_token(f, token, buf, offset, n),
            CPRES_ZLIB | CPRES_ZLIBX => {
                let r = self.send_deflated_token(f, token, buf, offset, n, toklen);
                if let Some(tx) = self.tok.tx.as_mut() {
                    tx.next_in = std::ptr::null();
                    tx.avail_in = 0;
                }
                r
            }
            _ => {
                self.rprintf(FERROR, b"Unknown do_compression value\n".to_vec());
                bail!(RERR_UNSUPPORTED)
            }
        }
    }

    /// recv_token(): (n > 0, data) literal data, (-(i+1), None) block i, (0, None) end.
    pub fn recv_token(&mut self, f: i32) -> R<(i32, Option<Bytes>)> {
        match self.o.do_compression {
            CPRES_NONE => self.simple_recv_token(f),
            CPRES_ZLIB | CPRES_ZLIBX => self.recv_deflated_token(f),
            _ => {
                self.rprintf(FERROR, b"Unknown do_compression value\n".to_vec());
                bail!(RERR_UNSUPPORTED)
            }
        }
    }

    pub fn see_token(&mut self, data: &[u8]) -> R<()> {
        if self.o.do_compression == CPRES_ZLIB {
            self.see_deflate_token(data)?;
        }
        Ok(())
    }
}
