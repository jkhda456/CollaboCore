//! batch.c: --write-batch / --read-batch files — the stream-flags header and the
//! BATCH.sh replay script.

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

#[derive(Clone)]
pub struct BatchState {
    pub sh_fd: i32,
    pub stream_flags: i32,
}

impl Default for BatchState {
    fn default() -> Self {
        BatchState { sh_fd: -1, stream_flags: 0 }
    }
}

const FLAG_NAMES: [&str; 15] = [
    "--recurse (-r)",
    "--owner (-o)",
    "--group (-g)",
    "--links (-l)",
    "--devices (-D)",
    "--hard-links (-H)",
    "--checksum (-c)",
    "--dirs (-d)",
    "--compress (-z)",
    "--iconv",
    "--acls (-A)",
    "--xattrs (-X)",
    "--inplace",
    "--append",
    "--append-verify",
];

fn raw_write(fd: i32, b: &[u8]) -> bool {
    crate::util::full_write(fd, b) != b.len() as isize
}

impl Rs {
    /// The flag_ptr[] values: (value, the flags count for this protocol).
    fn batch_flag_values(&self) -> (Vec<i32>, usize) {
        let o = &self.o;
        let v = vec![
            o.recurse,
            o.preserve_uid,
            o.preserve_gid,
            o.preserve_links,
            o.preserve_devices,
            o.preserve_hard_links,
            o.always_checksum,
            o.xfer_dirs,
            o.do_compression,
            o.iconv_opt.is_some() as i32,
            o.preserve_acls,
            o.preserve_xattrs,
            o.inplace,
            (o.append_mode == 1) as i32,
            (o.append_mode == 2) as i32,
        ];
        (v, 15)
    }

    fn set_batch_flag(&mut self, i: usize, set: i32) {
        let o = &mut self.o;
        match i {
            0 => o.recurse = set,
            1 => o.preserve_uid = set,
            2 => o.preserve_gid = set,
            3 => o.preserve_links = set,
            4 => o.preserve_devices = set,
            5 => o.preserve_hard_links = set,
            6 => o.always_checksum = set,
            7 => o.xfer_dirs = set,
            8 => o.do_compression = set,
            10 => o.preserve_acls = set,
            11 => o.preserve_xattrs = set,
            12 => o.inplace = set,
            _ => {}
        }
    }

    pub fn write_stream_flags(&mut self, fd: i32) -> R<()> {
        let (v, n) = self.batch_flag_values();
        let mut flags = 0;
        for (i, x) in v.iter().take(n).enumerate() {
            if *x != 0 {
                flags |= 1 << i;
            }
        }
        self.write_int(fd, flags)
    }

    pub fn read_stream_flags(&mut self, fd: i32) -> R<()> {
        self.batch.stream_flags = self.read_int(fd)?;
        Ok(())
    }

    pub fn check_batch_flags(&mut self) -> R<()> {
        let (v, _) = self.batch_flag_values();
        let n = if self.protocol_version < 29 {
            7
        } else if self.protocol_version < 30 {
            9
        } else {
            15
        };
        let mut tweaked_append = v[13];
        let mut tweaked_append_verify = v[14];
        for i in 0..n {
            let set = (self.batch.stream_flags & (1 << i) != 0) as i32;
            let cur = match i {
                13 => tweaked_append,
                14 => tweaked_append_verify,
                _ => v[i],
            };
            if cur != set {
                if i == 9 {
                    self.rprintf(FERROR, bfmt!("{} specify the --iconv option to use this batch file.\n", if set != 0 { "Please" } else { "Do not" }));
                    bail!(RERR_SYNTAX);
                }
                if self.info_gte(INFO_MISC, 1) {
                    self.rprintf(FINFO, bfmt!("{}ing the {} option to match the batchfile.\n", if set != 0 { "Sett" } else { "Clear" }, FLAG_NAMES[i]));
                }
                match i {
                    13 => tweaked_append = set,
                    14 => tweaked_append_verify = set,
                    _ => self.set_batch_flag(i, set),
                }
            }
        }
        if self.protocol_version < 29 {
            if self.o.recurse != 0 {
                self.o.xfer_dirs |= 1;
            } else if self.o.xfer_dirs < 2 {
                self.o.xfer_dirs = 0;
            }
        }
        if tweaked_append != 0 {
            self.o.append_mode = 1;
        } else if tweaked_append_verify != 0 {
            self.o.append_mode = 2;
        }
        Ok(())
    }

    fn write_arg(&mut self, arg: &[u8]) -> bool {
        let fd = self.batch.sh_fd;
        let mut err = false;
        let mut arg = arg;
        if arg.first() == Some(&b'-') {
            if let Some(x) = arg.iter().position(|&c| c == b'=') {
                if arg[..x].iter().all(|&c| c == b'-' || c == b'_' || c.is_ascii_alphanumeric()) {
                    err |= raw_write(fd, &arg[..x + 1]);
                    arg = &arg[x + 1..];
                }
            }
        }
        err |= raw_write(fd, b"'");
        let mut s = arg;
        while let Some(x) = s.iter().position(|&c| c == b'\'') {
            err |= raw_write(fd, &s[..x]);
            err |= raw_write(fd, b"'\\''");
            s = &s[x + 1..];
        }
        err |= raw_write(fd, s);
        err |= raw_write(fd, b"'");
        err
    }

    fn write_opt(&mut self, opt: &[u8], arg: Option<&[u8]>) -> bool {
        let fd = self.batch.sh_fd;
        let mut err = raw_write(fd, b" ");
        err |= raw_write(fd, opt);
        if let Some(a) = arg {
            err |= raw_write(fd, b"=");
            err |= self.write_arg(a);
        }
        err
    }

    fn write_filter_rules(&mut self, fd: i32) -> R<()> {
        let mut out: Bytes = b" <<'#E#'\n".to_vec();
        for r in self.filter_rules(crate::exclude::FL_FILTER) {
            let (p, _) = self.get_rule_prefix(&r, b"- ", false).unwrap_or_default();
            if r.pattern.contains(&b'\n') {
                self.rprintf(FERROR, b"cannot write a filter rule containing a newline to the batch replay script\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            out.extend_from_slice(p.as_bytes());
            out.extend_from_slice(&r.pattern);
            if r.rflags & FILTRULE_DIRECTORY != 0 {
                out.push(b'/');
            }
            out.push(if self.o.eol_nulls != 0 { 0 } else { b'\n' });
        }
        if self.o.eol_nulls != 0 {
            out.extend_from_slice(b";\n");
        }
        out.extend_from_slice(b"#E#");
        raw_write(fd, &out);
        Ok(())
    }

    pub fn open_batch_files(&mut self) -> R<()> {
        let name = self.o.batch_name.clone().unwrap_or_default();
        if self.o.write_batch != 0 {
            let mut f = name.clone();
            f.extend_from_slice(b".sh");
            self.batch.sh_fd = self.open_no_attacker_symlinks(&f, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, S_IRUSR | S_IWUSR | S_IXUSR);
            if self.batch.sh_fd < 0 {
                let e = errno();
                let ff = self.full_fname(&f);
                self.rsyserr(FERROR, e, &bfmt!("Batch file {} open error", Bs(&ff)));
                bail!(RERR_FILESELECT);
            }
            self.batch_fd = self.open_no_attacker_symlinks(&name, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, S_IRUSR | S_IWUSR);
        } else if name == b"-" {
            self.batch_fd = 0;
        } else {
            self.batch_fd = self.open_no_attacker_symlinks(&name, libc::O_RDONLY, S_IRUSR | S_IWUSR);
        }
        if self.batch_fd < 0 {
            let e = errno();
            let ff = self.full_fname(&name);
            self.rsyserr(FERROR, e, &bfmt!("Batch file {} open error", Bs(&ff)));
            bail!(RERR_FILEIO);
        }
        if self.o.write_batch == 0 && self.batch_fd != 0 {
            let mut st = crate::syscall::zstat();
            if self.do_fstat(self.batch_fd, &mut st) == 0 && !s_isreg(st.st_mode as u32) && !s_isfifo(st.st_mode as u32) {
                let ff = self.full_fname(&name);
                self.rprintf(FERROR, bfmt!("Batch file {} is neither a regular file nor a FIFO\n", Bs(&ff)));
                bail!(RERR_FILEIO);
            }
        }
        Ok(())
    }

    pub fn write_batch_shell_file(&mut self) -> R<()> {
        let mut err = false;
        let mut raw: Vec<Option<Bytes>> = self.raw_argv.iter().cloned().map(Some).collect();
        let cooked = self.cooked_argv.clone();
        let r0 = raw[0].clone().unwrap_or_default();
        err |= self.write_arg(&r0);
        let have_filters = self.filter_list_active();
        if have_filters {
            if self.protocol_version >= 29 {
                err |= self.write_opt(b"--filter", Some(b"._-"));
            } else {
                err |= self.write_opt(b"--exclude-from", Some(b"-"));
            }
        }
        let (mut i, mut j) = (raw.len() as isize - 1, cooked.len() as isize - 1);
        while i > 0 && j >= 0 {
            if raw[i as usize].as_deref() == Some(&cooked[j as usize][..]) {
                raw[i as usize] = None;
                j -= 1;
            }
            i -= 1;
        }
        let mut i = 1;
        while i < raw.len() {
            let p = match raw[i].clone() {
                Some(p) => p,
                None => {
                    i += 1;
                    continue;
                }
            };
            if p.starts_with(b"--files-from") || p.starts_with(b"--filter") || p.starts_with(b"--include") || p.starts_with(b"--exclude") {
                if !p.contains(&b'=') {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if p == b"-f" {
                i += 2;
                continue;
            }
            let wb = if p.starts_with(b"--write-batch") {
                Some(13)
            } else if p.starts_with(b"--only-write-batch") {
                Some(18)
            } else {
                None
            };
            match wb {
                Some(len) => {
                    let a = if p.get(len) == Some(&b'=') { Some(p[len + 1..].to_vec()) } else { None };
                    err |= self.write_opt(b"--read-batch", a.as_deref());
                }
                None => {
                    let fd = self.batch.sh_fd;
                    err |= raw_write(fd, b" ");
                    err |= self.write_arg(&p);
                }
            }
            i += 1;
        }
        let last = cooked.last().cloned().unwrap_or_default();
        let mut port = 0;
        let p = match check_for_hostspec(&last, Some(&mut port)) {
            Some((_, path)) => path,
            None => last,
        };
        err |= self.write_opt(b"${1:-", None);
        err |= self.write_arg(&p);
        let fd = self.batch.sh_fd;
        err |= raw_write(fd, b"}");
        if have_filters {
            self.write_filter_rules(fd)?;
        }
        if raw_write(fd, b"\n") || unsafe { libc::close(fd) } < 0 || err {
            let e = errno();
            let n = self.o.batch_name.clone().unwrap_or_default();
            self.rsyserr(FERROR, e, &bfmt!("Batch file {}.sh write error", Bs(&n)));
            bail!(RERR_FILEIO);
        }
        self.batch.sh_fd = -1;
        Ok(())
    }
}
