//! rsync 3.5.2, rewritten in Rust (see PORTING.md).  This file is main.c (and util1.c's
//! change_dir()): the client/server start-up, the generator/receiver split, the final
//! statistics.

#![allow(clippy::too_many_arguments, clippy::collapsible_else_if, clippy::collapsible_if)]

pub mod core;
pub mod access;
pub mod acls;
pub mod authenticate;
pub mod backup;
pub mod batch;
pub mod checksum;
pub mod chmod;
pub mod cleanup;
pub mod clientname;
pub mod clientserver;
pub mod compat;
pub mod connection;
pub mod delete;
pub mod exclude;
pub mod fileio;
pub mod flist;
pub mod gen_main;
pub mod generator;
pub mod help;
pub mod hlink;
pub mod iconv;
pub mod io;
pub mod loadparm;
pub mod log;
pub mod matching;
pub mod niceness;
pub mod options;
pub mod opttable;
pub mod pipe;
pub mod progress;
pub mod receiver;
pub mod rs;
pub mod rsync;
pub mod sender;
pub mod socket;
pub mod syscall;
pub mod token;
pub mod uidlist;
pub mod util;
pub mod wildmatch;
pub mod xattrs;

use crate::core::*;
use crate::options::*;
use crate::pipe::ChildRef;
use crate::rs::Rs;
use crate::syscall::zstat;

const RSYNC_RSH_ENV: &str = "RSYNC_RSH";
const RSYNC_RSH: &[u8] = b"ssh";

impl Rs {
    pub fn write_del_stats(&mut self, f: i32) -> R<()> {
        if self.o.read_batch != 0 {
            self.write_int(f, NDX_DEL_STATS)?;
        } else {
            self.write_ndx(f, NDX_DEL_STATS)?;
        }
        let s = &self.stats;
        let v = [s.deleted_files - s.deleted_dirs - s.deleted_symlinks - s.deleted_devices - s.deleted_specials, s.deleted_dirs, s.deleted_symlinks, s.deleted_devices, s.deleted_specials];
        for x in v {
            self.write_varint(f, x)?;
        }
        Ok(())
    }

    pub fn read_del_stats(&mut self, f: i32) -> R<()> {
        let mut t = self.read_varint_bounded(f, 0, MAX_WIRE_DEL_STAT, "deleted_files")?;
        self.stats.deleted_dirs = self.read_varint_bounded(f, 0, MAX_WIRE_DEL_STAT, "deleted_dirs")?;
        t += self.stats.deleted_dirs;
        self.stats.deleted_symlinks = self.read_varint_bounded(f, 0, MAX_WIRE_DEL_STAT, "deleted_symlinks")?;
        t += self.stats.deleted_symlinks;
        self.stats.deleted_devices = self.read_varint_bounded(f, 0, MAX_WIRE_DEL_STAT, "deleted_devices")?;
        t += self.stats.deleted_devices;
        self.stats.deleted_specials = self.read_varint_bounded(f, 0, MAX_WIRE_DEL_STAT, "deleted_specials")?;
        t += self.stats.deleted_specials;
        self.stats.deleted_files = t;
        Ok(())
    }

    fn become_copy_as_user(&mut self) -> R<()> {
        let copy_as = match self.o.copy_as.clone() {
            Some(c) => c,
            None => return Ok(()),
        };
        if self.debug_gte(DEBUG_CMD, 2) {
            let w = self.who_am_i();
            self.rprintf(FINFO, bfmt!("[{}] copy_as={}\n", w, Bs(&copy_as)));
        }
        let (user, gname) = match copy_as.iter().position(|&c| c == b':') {
            Some(p) => (copy_as[..p].to_vec(), Some(copy_as[p + 1..].to_vec())),
            None => (copy_as.clone(), None),
        };
        let uid = match self.user_to_uid(&user, true)? {
            Some(u) => u,
            None => {
                self.rprintf(FERROR, bfmt!("Invalid copy-as user: {}\n", Bs(&user)));
                bail!(RERR_SYNTAX);
            }
        };
        let gid = match &gname {
            Some(g) => match self.group_to_gid(g, true)? {
                Some(g) => g,
                None => {
                    self.rprintf(FERROR, bfmt!("Invalid copy-as group: {}\n", Bs(g)));
                    bail!(RERR_SYNTAX);
                }
            },
            None => match crate::uidlist::pw_gid_of_uid(uid) {
                Some(g) => g,
                None => {
                    let e = errno();
                    self.rsyserr(FERROR, e, b"getpwuid failed");
                    bail!(RERR_SYNTAX);
                }
            },
        };
        if unsafe { libc::setgid(gid) } < 0 {
            let e = errno();
            self.rsyserr(FERROR, e, b"setgid failed");
            bail!(RERR_SYNTAX);
        }
        if unsafe { libc::setgroups(1, &gid) } != 0 {
            let e = errno();
            self.rsyserr(FERROR, e, b"setgroups failed");
            bail!(RERR_SYNTAX);
        }
        if gname.is_none() {
            let c = cstr(&user);
            if unsafe { libc::initgroups(c.as_ptr(), gid as _) } < 0 {
                let e = errno();
                self.rsyserr(FERROR, e, b"initgroups failed");
                bail!(RERR_SYNTAX);
            }
        }
        if unsafe { libc::setuid(uid) } < 0 || unsafe { libc::seteuid(uid) } < 0 {
            let e = errno();
            self.rsyserr(FERROR, e, b"setuid failed");
            bail!(RERR_SYNTAX);
        }
        self.our_uid = unsafe { libc::getuid() };
        self.our_gid = unsafe { libc::getgid() };
        self.o.am_root = (self.our_uid == 0) as i32;
        Ok(())
    }

    /// show_malloc_stats(): mallinfo2() where the C library has it (glibc); musl has no
    /// MEM_ALLOC_INFO, so the guest build prints nothing, as C rsync built there would.
    fn show_malloc_stats(&mut self) {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let mi = unsafe { libc::mallinfo2() };
            self.rprintf(FCLIENT, b"\n".to_vec());
            let (pid, srv, dmn, w) = (self.my_pid, if self.o.am_server != 0 { "server " } else { "" }, if self.o.am_daemon != 0 { "daemon " } else { "" }, self.who_am_i());
            self.rprintf(FINFO, bfmt!("{}[{}] ({}{}{}) heap statistics:\n", RSYNC_NAME, pid, srv, dmn, w));
            let rows: [(&str, &str, usize); 11] = [
                ("arena", "bytes from sbrk", mi.arena),
                ("ordblks", "chunks not in use", mi.ordblks),
                ("smblks", "free fastbin blocks", mi.smblks),
                ("hblks", "chunks from mmap", mi.hblks),
                ("hblkhd", "bytes from mmap", mi.hblkhd),
                ("allmem", "bytes from sbrk + mmap", mi.arena + mi.hblkhd),
                ("usmblks", "always 0", mi.usmblks),
                ("fsmblks", "bytes in freed fastbin blocks", mi.fsmblks),
                ("uordblks", "bytes used", mi.uordblks),
                ("fordblks", "bytes free", mi.fordblks),
                ("keepcost", "bytes in releasable chunk", mi.keepcost),
            ];
            for (title, descr, num) in rows {
                let t = format!("{}:", title);
                self.rprintf(FINFO, bfmt!("  {:<11}{:>10}   ({})\n", t, num, descr));
            }
        }
    }

    fn handle_stats(&mut self, f: i32) -> R<()> {
        self.endtime = crate::io::now();
        self.total_read = self.stats.total_read;
        self.total_written = self.stats.total_written;
        if self.info_gte(INFO_STATS, 3) {
            self.show_malloc_stats();
            self.show_flist_stats();
        }
        if self.am_generator {
            return Ok(());
        }
        if self.o.am_daemon != 0 && (f == -1 || self.o.am_sender == 0) {
            return Ok(());
        }
        if self.o.am_server != 0 {
            if self.o.am_sender != 0 {
                let (r, w, t) = (self.total_read, self.total_written, self.stats.total_size);
                self.write_varlong30(f, r, 3)?;
                self.write_varlong30(f, w, 3)?;
                self.write_varlong30(f, t, 3)?;
                if self.protocol_version >= 29 {
                    let (b, x) = (self.stats.flist_buildtime, self.stats.flist_xfertime);
                    self.write_varlong30(f, b, 3)?;
                    self.write_varlong30(f, x, 3)?;
                }
            }
            return Ok(());
        }
        if f < 0 && self.o.am_sender == 0 {
        } else if self.o.am_sender == 0 {
            self.total_written = self.read_varlong30(f, 3)?;
            self.total_read = self.read_varlong30(f, 3)?;
            self.stats.total_size = self.read_varlong30(f, 3)?;
            if self.protocol_version >= 29 {
                self.stats.flist_buildtime = self.read_varlong30(f, 3)?;
                self.stats.flist_xfertime = self.read_varlong30(f, 3)?;
            }
        } else if self.o.write_batch != 0 {
            let bf = self.batch_fd;
            let (r, w, t) = (self.total_read, self.total_written, self.stats.total_size);
            self.write_varlong30(bf, r, 3)?;
            self.write_varlong30(bf, w, 3)?;
            self.write_varlong30(bf, t, 3)?;
            if self.protocol_version >= 29 {
                let (b, x) = (self.stats.flist_buildtime, self.stats.flist_xfertime);
                self.write_varlong30(bf, b, 3)?;
                self.write_varlong30(bf, x, 3)?;
            }
        }
        Ok(())
    }

    fn output_itemized_counts(&mut self, prefix: &str, counts: [i32; 5]) {
        let labels = ["reg", "dir", "link", "dev", "special"];
        let mut counts = counts;
        let total = counts[0];
        let mut buf = String::new();
        if total != 0 {
            counts[0] -= counts[1] + counts[2] + counts[3] + counts[4];
            let mut pre = " (";
            for j in 0..5 {
                if counts[j] != 0 {
                    let n = self.comma_num(counts[j] as i64);
                    buf.push_str(&format!("{}{}: {}", pre, labels[j], n));
                    pre = ", ";
                }
            }
            buf.push(')');
        }
        let t = self.comma_num(total as i64);
        self.rprintf(FINFO, bfmt!("{}: {}{}\n", prefix, t, buf));
    }

    fn bytes_per_sec_human_dnum(&self) -> String {
        if self.starttime == -1 || self.endtime == -1 {
            return "UNKNOWN".into();
        }
        self.human_dnum((self.total_written + self.total_read) as f64 / (0.5 + (self.endtime - self.starttime) as f64), 2)
    }

    pub fn output_summary(&mut self) {
        let s = self.stats.clone();
        if self.info_gte(INFO_STATS, 2) {
            self.rprintf(FCLIENT, b"\n".to_vec());
            self.output_itemized_counts("Number of files", [s.num_files, s.num_dirs, s.num_symlinks, s.num_devices, s.num_specials]);
            if self.protocol_version >= 29 {
                self.output_itemized_counts("Number of created files", [s.created_files, s.created_dirs, s.created_symlinks, s.created_devices, s.created_specials]);
            }
            if self.protocol_version >= 31 {
                self.output_itemized_counts("Number of deleted files", [s.deleted_files, s.deleted_dirs, s.deleted_symlinks, s.deleted_devices, s.deleted_specials]);
            }
            let v = self.comma_num(s.xferred_files as i64);
            self.rprintf(FINFO, bfmt!("Number of regular files transferred: {}\n", v));
            let v = self.human_num(s.total_size);
            self.rprintf(FINFO, bfmt!("Total file size: {} bytes\n", v));
            let v = self.human_num(s.total_transferred_size);
            self.rprintf(FINFO, bfmt!("Total transferred file size: {} bytes\n", v));
            let v = self.human_num(s.literal_data);
            self.rprintf(FINFO, bfmt!("Literal data: {} bytes\n", v));
            if self.protocol_version >= 33 {
                let v = self.comma_num(s.touched_blocks_4k);
                self.rprintf(FINFO, bfmt!("Number of 4 KiB logical blocks touched: {}\n", v));
            }
            let v = self.human_num(s.matched_data);
            self.rprintf(FINFO, bfmt!("Matched data: {} bytes\n", v));
            let v = self.human_num(s.flist_size);
            self.rprintf(FINFO, bfmt!("File list size: {}\n", v));
            if s.flist_buildtime != 0 {
                let v = self.comma_dnum(s.flist_buildtime as f64 / 1000.0, 3);
                self.rprintf(FINFO, bfmt!("File list generation time: {} seconds\n", v));
                let v = self.comma_dnum(s.flist_xfertime as f64 / 1000.0, 3);
                self.rprintf(FINFO, bfmt!("File list transfer time: {} seconds\n", v));
            }
            let v = self.human_num(self.total_written);
            self.rprintf(FINFO, bfmt!("Total bytes sent: {}\n", v));
            let v = self.human_num(self.total_read);
            self.rprintf(FINFO, bfmt!("Total bytes received: {}\n", v));
        }
        if self.info_gte(INFO_STATS, 1) {
            self.rprintf(FCLIENT, b"\n".to_vec());
            let (w, r) = (self.human_num(self.total_written), self.human_num(self.total_read));
            let bps = self.bytes_per_sec_human_dnum();
            self.rprintf(FINFO, bfmt!("sent {} bytes  received {} bytes  {} bytes/sec\n", w, r, bps));
            let ts = self.human_num(s.total_size);
            let sp = self.comma_dnum(s.total_size as f64 / (self.total_written + self.total_read) as f64, 2);
            let tail = if self.o.write_batch < 0 {
                " (BATCH ONLY)"
            } else if self.o.dry_run != 0 {
                " (DRY RUN)"
            } else {
                ""
            };
            self.rprintf(FINFO, bfmt!("total size is {}  speedup is {}{}\n", ts, sp, tail));
        }
        self.flush_stdout();
    }

    /// do_cmd(): start the remote shell (or the local server, or the batch reader).
    fn do_cmd(&mut self, cmd: Option<Bytes>, machine: Option<Bytes>, user: Option<Bytes>, remote_argv: &[Bytes]) -> R<(ChildRef, i32, i32)> {
        let mut args: Vec<Option<Bytes>> = Vec::new();
        if self.o.read_batch == 0 && !self.local_server {
            let cmd: Bytes = match cmd.or_else(|| std::env::var_os(RSYNC_RSH_ENV).map(|v| {
                use std::os::unix::ffi::OsStrExt;
                v.as_bytes().to_vec()
            })) {
                Some(c) => c,
                None => RSYNC_RSH.to_vec(),
            };
            // Split the remote-shell command at spaces, honouring '' and "" quoting.
            let mut in_quote: u8 = 0;
            let mut f = 0usize;
            let at = |i: usize| -> u8 { if i < cmd.len() { cmd[i] } else { 0 } };
            while f < cmd.len() {
                if cmd[f] == b' ' {
                    f += 1;
                    continue;
                }
                if args.len() >= MAX_ARGS - MAX_SERVER_ARGS {
                    self.rprintf(FERROR, b"internal: args[] overflowed in do_cmd()\n".to_vec());
                    bail!(RERR_SYNTAX);
                }
                let mut t: Bytes = Vec::new();
                loop {
                    let c = at(f);
                    if c == b' ' && in_quote == 0 {
                        break;
                    }
                    if c == 0 {
                        if in_quote != 0 {
                            self.rprintf(FERROR, bfmt!("Missing trailing-{} in remote-shell command.\n", in_quote as char));
                            bail!(RERR_SYNTAX);
                        }
                        break;
                    }
                    if c == b'\'' || c == b'"' {
                        if in_quote == 0 {
                            in_quote = c;
                            f += 1;
                            continue;
                        }
                        if c == in_quote {
                            f += 1;
                            if at(f) != in_quote {
                                in_quote = 0;
                                continue;
                            }
                        }
                    }
                    t.push(at(f));
                    f += 1;
                }
                args.push(Some(t));
            }
            let first = args.first().cloned().flatten().unwrap_or_default();
            let tname: Bytes = crate::rsync::leaf_of(&first).to_vec();
            let mut dash_l_set = false;
            for i in 0..args.len().saturating_sub(1) {
                if args[i].as_deref() == Some(b"-l") && args[i + 1].as_ref().map_or(false, |a| a.first() != Some(&b'-')) {
                    dash_l_set = true;
                }
            }
            if let Some(u) = &user {
                if !(self.daemon_connection != 0 && dash_l_set) {
                    args.push(Some(b"-l".to_vec()));
                    args.push(Some(u.clone()));
                }
            }
            if self.o.default_af_hint == libc::AF_INET && tname == b"ssh" {
                args.push(Some(b"-4".to_vec()));
            }
            if self.o.default_af_hint == libc::AF_INET6 && tname == b"ssh" {
                args.push(Some(b"-6".to_vec()));
            }
            args.push(machine.clone());
            args.push(Some(self.o.rsync_path.clone()));
            if self.o.blocking_io < 0 && (tname == b"rsh" || tname == b"remsh") {
                self.o.blocking_io = 1;
            }
            if self.daemon_connection > 0 {
                args.push(Some(b"--server".to_vec()));
                args.push(Some(b"--daemon".to_vec()));
            } else {
                self.server_options(&mut args)?;
            }
            if args.len() >= MAX_ARGS - 2 {
                self.rprintf(FERROR, b"internal: args[] overflowed in do_cmd()\n".to_vec());
                bail!(RERR_SYNTAX);
            }
        }
        args.push(Some(b".".to_vec()));
        if self.daemon_connection == 0 {
            for a in remote_argv {
                if args.len() >= MAX_ARGS - 1 {
                    self.rprintf(FERROR, b"internal: args[] overflowed in do_cmd()\n".to_vec());
                    bail!(RERR_SYNTAX);
                }
                let s = self.safe_arg(SafeArgKind::File, a);
                args.push(Some(s));
            }
        }
        if self.debug_gte(DEBUG_CMD, 2) {
            let mut line = Vec::new();
            for (i, a) in args.iter().enumerate() {
                match a {
                    Some(a) => line.extend_from_slice(&bfmt!("cmd[{}]={} ", i, Bs(a))),
                    None => break,
                }
            }
            line.push(b'\n');
            self.rprintf(FCLIENT, line);
        }
        let split = args.iter().position(|a| a.is_none());
        let cmdv: Vec<Bytes> = args[..split.unwrap_or(args.len())].iter().map(|a| a.clone().unwrap()).collect();
        if self.o.read_batch != 0 {
            self.set_allow_inc_recurse();
            let p = match crate::util::fd_pair() {
                Some(p) => p,
                None => {
                    let e = errno();
                    self.rsyserr(FERROR, e, b"pipe");
                    bail!(RERR_IPC);
                }
            };
            self.batch_gen_fd = p[0];
            let f_in = self.batch_fd;
            self.setup_iconv()?;
            return Ok((ChildRef::None, f_in, p[1]));
        }
        if self.local_server {
            if self.o.whole_file < 0 && self.o.write_batch == 0 {
                self.o.whole_file = 1;
            }
            self.set_allow_inc_recurse();
            let (idx, f_in, f_out) = self.local_child(cmdv)?;
            self.setup_iconv()?;
            return Ok((ChildRef::Pseudo(idx), f_in, f_out));
        }
        let (pc, f_in, f_out) = self.piped_child(&cmdv)?;
        self.setup_iconv()?;
        if self.o.protect_args != 0 && self.daemon_connection == 0 {
            let mut pa: Vec<Bytes> = vec![b"rsync".to_vec()];
            if let Some(s) = split {
                for a in &args[s + 1..] {
                    pa.push(a.clone().unwrap_or_default());
                }
            }
            self.send_protected_args(f_out, &pa)?;
        }
        Ok((ChildRef::Real(pc.pid, pc.fake_status), f_in, f_out))
    }

    fn dot_dir_or_error(&mut self) -> R<Bytes> {
        if self.o.old_style_args != 0 || self.o.am_server != 0 {
            return Ok(b".".to_vec());
        }
        self.rprintf(FERROR, b"Empty destination arg specified (use \".\" or see --old-args).\n".to_vec());
        bail!(RERR_SYNTAX);
    }

    /// get_local_name(): the receiving mode — None to receive into the (entered)
    /// destination dir, or the single file's local name.
    fn get_local_name(&mut self, fl: usize, dest_path: Option<&[u8]>) -> R<Option<Bytes>> {
        if self.debug_gte(DEBUG_RECV, 1) {
            let t = self.file_total;
            let d = dest_path.map(|d| d.to_vec()).unwrap_or_else(|| b"<NULL>".to_vec());
            self.rprintf(FINFO, bfmt!("get_local_name count={} {}\n", t, Bs(&d)));
        }
        let mut dest_path: Bytes = match dest_path {
            None => return Ok(None),
            Some(_) if self.o.list_only != 0 => return Ok(None),
            Some(d) => d.to_vec(),
        };
        if dest_path.is_empty() {
            dest_path = self.dot_dir_or_error()?;
        }
        if self.daemon_filter_list_active() {
            let mut cleaned = self.sanitize_path(&dest_path, None, 0, SP_KEEP_DOT_DIRS).unwrap_or_else(|| dest_path.clone());
            if let Some(s) = cleaned.iter().rposition(|&c| c == b'/') {
                if s + 1 == cleaned.len() || (cleaned[s + 1] == b'.' && s + 2 == cleaned.len()) {
                    cleaned.truncate(s);
                }
            }
            if cleaned != b"." && (self.check_filter(crate::exclude::FL_DAEMON, FLOG, &cleaned, 0) < 0 || self.check_filter(crate::exclude::FL_DAEMON, FLOG, &cleaned, 1) < 0) {
                self.rprintf(FERROR, bfmt!("ERROR: daemon has excluded destination \"{}\"\n", Bs(&dest_path)));
                bail!(RERR_FILESELECT);
            }
        }
        let mut st = zstat();
        let mut statret = self.do_stat(&dest_path, &mut st);
        let mut st_errno = errno();
        let cp = dest_path.iter().rposition(|&c| c == b'/');
        let trailing_slash = cp.map_or(false, |c| c + 1 == dest_path.len());
        let ft = self.file_total;
        if self.o.mkpath_dest_arg != 0 && statret < 0 && (cp.is_some() || ft > 1) {
            let save_errno = st_errno;
            let ret = self.make_path(&dest_path, if ft > 1 && !trailing_slash { 0 } else { MKP_DROP_NAME });
            if ret < 0 {
                let e = errno();
                let ff = self.full_fname(&dest_path);
                self.rsyserr(FERROR, e, &bfmt!("mkdir {} failed", Bs(&ff)));
                bail!(RERR_FILEIO);
            }
            if ret != 0 && (self.info_gte(INFO_NAME, 1) || self.o.stdout_format_has_i != 0) {
                let shown: Bytes = match cp {
                    Some(c) if ft == 1 || trailing_slash => dest_path[..c].to_vec(),
                    _ => dest_path.clone(),
                };
                let n = self.comma_num(ret as i64);
                self.rprintf(FINFO, bfmt!("created {} director{} for {}\n", n, if ret == 1 { "y" } else { "ies" }, Bs(&shown)));
            }
            if ret != 0 {
                statret = self.do_stat(&dest_path, &mut st);
                st_errno = errno();
            } else {
                st_errno = save_errno;
            }
        }
        if statret == 0 {
            if s_isdir(st.st_mode as u32) {
                if !self.change_dir(Some(&dest_path), CD_NORMAL)? {
                    let e = errno();
                    let ff = self.full_fname(&dest_path);
                    self.rsyserr(FERROR, e, &bfmt!("change_dir#1 {} failed", Bs(&ff)));
                    bail!(RERR_FILESELECT);
                }
                self.filesystem_dev = st.st_dev as _;
                return Ok(None);
            }
            if ft > 1 {
                self.rprintf(FERROR, b"ERROR: destination must be a directory when copying more than 1 file\n".to_vec());
                bail!(RERR_FILESELECT);
            }
            if ft == 1 && s_isdir(self.file(self.flists[fl].files[0]).mode) {
                self.rprintf(FERROR, b"ERROR: cannot overwrite non-directory with a directory\n".to_vec());
                bail!(RERR_FILESELECT);
            }
        } else if st_errno != libc::ENOENT {
            let ff = self.full_fname(&dest_path);
            self.rsyserr(FERROR, st_errno, &bfmt!("ERROR: cannot stat destination {}", Bs(&ff)));
            bail!(RERR_FILESELECT);
        }
        if ft > 1 || trailing_slash {
            if trailing_slash {
                dest_path.truncate(cp.unwrap());
            }
            if statret == 0 {
                self.rprintf(FERROR, b"ERROR: destination path is not a directory\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            if self.do_mkdir(&dest_path, ACCESSPERMS) != 0 {
                let e = errno();
                let ff = self.full_fname(&dest_path);
                self.rsyserr(FERROR, e, &bfmt!("mkdir {} failed", Bs(&ff)));
                bail!(RERR_FILEIO);
            }
            let l = &self.flists[fl];
            if l.high >= l.low && self.file(l.files[l.low as usize]).basename == b"." {
                let f0 = l.files[0];
                self.file_mut(f0).flags |= FLAG_DIR_CREATED;
            }
            if self.info_gte(INFO_NAME, 1) || self.o.stdout_format_has_i != 0 {
                self.rprintf(FINFO, bfmt!("created directory {}\n", Bs(&dest_path)));
            }
            if self.o.dry_run != 0 {
                self.o.dry_run += 1;
            }
            let mode = if self.o.dry_run > 1 { CD_SKIP_CHDIR } else { CD_NORMAL };
            if !self.change_dir(Some(&dest_path), mode)? {
                let e = errno();
                let ff = self.full_fname(&dest_path);
                self.rsyserr(FERROR, e, &bfmt!("change_dir#2 {} failed", Bs(&ff)));
                bail!(RERR_FILESELECT);
            }
            return Ok(None);
        }
        let cp = match cp {
            None => return Ok(Some(dest_path)),
            Some(c) => c,
        };
        let dir: Bytes = if cp == 0 { b"/".to_vec() } else { dest_path[..cp].to_vec() };
        let mut st2 = zstat();
        if self.o.dry_run != 0 && self.o.mkpath_dest_arg != 0 && self.do_stat(&dir, &mut st2) < 0 {
            self.o.dry_run += 1;
            self.change_dir(Some(&dir), CD_SKIP_CHDIR)?;
        } else if !self.change_dir(Some(&dir), CD_NORMAL)? {
            let e = errno();
            let ff = self.full_fname(&dir);
            self.rsyserr(FERROR, e, &bfmt!("change_dir#3 {} failed", Bs(&ff)));
            bail!(RERR_FILESELECT);
        }
        Ok(Some(dest_path[cp + 1..].to_vec()))
    }

    fn check_alt_basis_dirs(&mut self) {
        let curr_dir = self.fs.curr_dir.clone();
        let slash = curr_dir.iter().rposition(|&c| c == b'/');
        for j in 0..self.o.basis_dir.len() {
            let mut bdir = self.o.basis_dir[j].clone();
            if bdir.len() > 1 && bdir.last() == Some(&b'/') {
                bdir.pop();
            }
            if bdir.first() != Some(&b'/') && (self.o.dry_run > 1 || !self.sanitize_paths) {
                bdir = if self.o.dry_run > 1 && slash.is_some() && bdir.starts_with(b"../") {
                    crate::util::pathjoin(&curr_dir[..slash.unwrap()], &bdir[3..])
                } else {
                    crate::util::pathjoin(&curr_dir, &bdir)
                };
            }
            self.o.basis_dir[j] = bdir.clone();
            let mut st = zstat();
            if self.do_stat(&bdir, &mut st) < 0 {
                let o = self.alt_dest_opt(0);
                self.rprintf(FWARNING, bfmt!("{} arg does not exist: {}\n", o, Bs(&bdir)));
            } else if !s_isdir(st.st_mode as u32) {
                let o = self.alt_dest_opt(0);
                self.rprintf(FWARNING, bfmt!("{} arg is not a dir: {}\n", o, Bs(&bdir)));
            }
        }
    }

    fn read_final_goodbye(&mut self, f_in: i32, f_out: i32) -> R<()> {
        self.shutting_down = true;
        let i;
        if self.protocol_version < 29 {
            i = self.read_int(f_in)?;
        } else {
            let mut na = self.read_ndx_and_attrs(f_in, f_out)?;
            if self.protocol_version >= 31 && na.ndx == NDX_DONE {
                if self.o.am_sender != 0 {
                    self.write_ndx(f_out, NDX_DONE)?;
                } else {
                    if self.batch_gen_fd >= 0 {
                        let bg = self.batch_gen_fd;
                        while self.read_int(bg)? != NDX_DEL_STATS {}
                        self.read_del_stats(bg)?;
                    }
                    self.write_int(f_out, NDX_DONE)?;
                }
                na = self.read_ndx_and_attrs(f_in, f_out)?;
            }
            i = na.ndx;
        }
        if i != NDX_DONE {
            let w = self.who_am_i();
            self.rprintf(FERROR, bfmt!("Invalid packet at end of run ({}) [{}]\n", i, w));
            bail!(RERR_PROTOCOL);
        }
        Ok(())
    }

    fn do_server_sender(&mut self, f_in: i32, f_out: i32, mut argv: Vec<Bytes>) -> R<()> {
        if self.debug_gte(DEBUG_SEND, 1) {
            let p = self.my_pid;
            self.rprintf(FINFO, bfmt!("server_sender starting pid={}\n", p));
        }
        if self.o.am_daemon != 0 && self.lp_write_only(self.module_id) {
            self.rprintf(FERROR, b"ERROR: module is write only\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        if self.o.am_daemon != 0 && self.read_only && self.o.remove_source_files != 0 {
            let w = if self.o.remove_source_files == 1 { "source" } else { "sent" };
            self.rprintf(FERROR, bfmt!("ERROR: --remove-{}-files cannot be used with a read-only module\n", w));
            bail!(RERR_SYNTAX);
        }
        if argv.is_empty() {
            self.rprintf(FERROR, b"ERROR: do_server_sender called without args\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        self.become_copy_as_user()?;
        let dir = argv.remove(0);
        if self.o.relative_paths == 0 && !self.change_dir(Some(&dir), CD_NORMAL)? {
            let e = errno();
            let ff = self.full_fname(&dir);
            self.rsyserr(FERROR, e, &bfmt!("change_dir#3 {} failed", Bs(&ff)));
            bail!(RERR_FILESELECT);
        }
        if argv.is_empty() && (self.o.recurse != 0 || self.o.xfer_dirs != 0 || self.o.list_only != 0) {
            argv.push(b".".to_vec());
        }
        let fl = self.send_file_list(f_out, &argv)?;
        if fl == usize::MAX || self.flists.get(fl).map_or(true, |l| l.used() == 0) {
            self.io_end_buffering_in(false);
            bail!(0);
        }
        self.io_start_buffering_in(f_in);
        self.send_files(f_in, f_out)?;
        self.io_flush(FULL_FLUSH)?;
        self.handle_stats(f_out)?;
        if self.protocol_version >= 24 {
            self.read_final_goodbye(f_in, f_out)?;
        }
        self.io_flush(FULL_FLUSH)?;
        bail!(0);
    }

    /// do_recv(): split into the receiver (a pseudo-process) and the generator (us).
    fn do_recv(&mut self, f_in: i32, f_out: i32, local_name: Option<Bytes>) -> R<i32> {
        self.o.copy_links = 0;
        self.o.copy_dirlinks = 0;
        self.o.copy_unsafe_links = 0;
        if self.o.preserve_hard_links != 0 && !self.inc_recurse && !self.flists.is_empty() {
            self.match_hard_links(0)?;
        }
        let error_pipe = match crate::util::fd_pair() {
            Some(p) => p,
            None => {
                let e = errno();
                self.rsyserr(FERROR, e, b"pipe failed in do_recv");
                bail!(RERR_IPC);
            }
        };
        if self.o.backup_dir.is_some() {
            let bl = self.o.backup_dir_len as usize;
            let mut b = self.o.backup_dir_buf[..bl.min(self.o.backup_dir_buf.len())].to_vec();
            if bl > 1 {
                b.truncate(bl - 1);
            }
            let mut st = zstat();
            let ret = self.do_stat(&b, &mut st);
            if ret != 0 || !s_isdir(st.st_mode as u32) {
                if ret == 0 {
                    self.rprintf(FERROR, bfmt!("The backup-dir is not a directory: {}\n", Bs(&b)));
                    bail!(RERR_SYNTAX);
                }
                let e = errno();
                if e != libc::ENOENT {
                    self.rprintf(FERROR, bfmt!("Failed to stat {}: {}\n", Bs(&b), strerror(e)));
                    bail!(RERR_FILEIO);
                }
                if self.info_gte(INFO_BACKUP, 1) {
                    self.rprintf(FINFO, bfmt!("(new) backup_dir is {}\n", Bs(&b)));
                }
            } else if self.info_gte(INFO_BACKUP, 1) {
                self.rprintf(FINFO, bfmt!("backup_dir is {}\n", Bs(&b)));
            }
        }
        if let Some(td) = self.o.tmpdir.clone() {
            let mut st = zstat();
            let ret = self.do_stat(&td, &mut st);
            if ret < 0 || !s_isdir(st.st_mode as u32) {
                if ret == 0 {
                    self.rprintf(FERROR, bfmt!("The temp-dir is not a directory: {}\n", Bs(&td)));
                    bail!(RERR_SYNTAX);
                }
                let e = errno();
                if e == libc::ENOENT {
                    self.rprintf(FERROR, bfmt!("The temp-dir does not exist: {}\n", Bs(&td)));
                    bail!(RERR_SYNTAX);
                }
                self.rprintf(FERROR, bfmt!("Failed to stat temp-dir {}: {}\n", Bs(&td), strerror(e)));
                bail!(RERR_FILEIO);
            }
        }
        self.io_flush(FULL_FLUSH)?;

        // The receiver: f_in and the error pipe's write end are its own.
        let mut child = self.fork_state();
        child.sig = crate::rs::ProcSig::new();
        let ln = local_name.clone();
        let owned = if f_in != f_out { vec![error_pipe[1], f_in] } else { vec![error_pipe[1]] };
        let ep1 = error_pipe[1];
        let idx = self.spawn_pseudo(child, owned, move |me: &mut Rs| {
            me.am_receiver = true;
            me.log.send_msgs_to_gen = me.o.am_server != 0;
            me.io_end_multiplex_out(MPLX_SWITCHING)?;
            me.io.sock_f_out = -1;
            let f_out = ep1;
            me.bwlimit_writemax = 0;
            if me.o.read_batch != 0 {
                me.io_start_buffering_in(f_in);
            }
            me.io_start_multiplex_out(f_out)?;
            me.recv_files(f_in, f_out, ln.as_deref())?;
            me.io_flush(FULL_FLUSH)?;
            me.handle_stats(f_in)?;
            if me.log.output_needs_newline != 0 {
                me.write_stdout(b"\n");
                me.log.output_needs_newline = 0;
            }
            me.write_int(f_out, NDX_DONE)?;
            let tr = me.stats.total_read.to_ne_bytes();
            me.send_msg(MSG_STATS, &tr, 0)?;
            if me.protocol_version >= 33 {
                let mut b = [0u8; 8];
                crate::io::sival64(&mut b, 0, me.stats.touched_blocks_4k);
                me.send_msg(MSG_BLOCK_STATS, &b, 0)?;
            }
            me.io_flush(FULL_FLUSH)?;
            if me.protocol_version >= 29 {
                me.io.kluge_around_eof = -1;
                me.read_final_goodbye(f_in, f_out)?;
                let w = me.who_am_i();
                me.rprintf(FERROR, bfmt!("Invalid packet at end of run [{}]\n", w));
                bail!(RERR_PROTOCOL);
            }
            loop {
                if me.sig.got_sigusr2() {
                    return Err(me.receive_sigusr2());
                }
                me.msleep(20);
            }
        })?;

        self.am_generator = true;
        self.clear_implied_filter_list();
        self.io.flist_receiving_enabled = true;
        self.io_end_multiplex_in(MPLX_SWITCHING);
        if self.o.write_batch != 0 && self.o.am_server == 0 {
            self.stop_write_batch();
        }
        // (f_in and the pipe's write end now belong to the receiver.)
        self.io.sock_f_in = -1;
        let f_in = error_pipe[0];
        self.owned_fds.push(error_pipe[0]);
        self.io_start_buffering_out(f_out);
        self.io_start_multiplex_in(f_in);
        if self.o.preserve_hard_links != 0 && self.inc_recurse {
            for i in 0..self.flists.len() {
                self.match_hard_links(i)?;
            }
        }
        self.generate_files(f_out, local_name.as_deref())?;
        self.handle_stats(-1)?;
        self.io_flush(FULL_FLUSH)?;
        self.shutting_down = true;
        if self.protocol_version >= 24 {
            self.write_ndx(f_out, NDX_DONE)?;
        }
        self.io_flush(FULL_FLUSH)?;
        self.children[idx].sig.send_usr2();
        self.wait_process_with_flush(&ChildRef::Pseudo(idx))
    }

    fn do_server_recv(&mut self, f_in: i32, f_out: i32, mut argv: Vec<Bytes>) -> R<()> {
        let negated_levels = if self.o.filesfrom_fd >= 0 && self.o.msgs2stderr != 1 && self.protocol_version < 31 {
            self.negate_output_levels();
            true
        } else {
            false
        };
        if self.debug_gte(DEBUG_RECV, 1) {
            let p = self.my_pid;
            self.rprintf(FINFO, bfmt!("server_recv({}) starting pid={}\n", argv.len(), p));
        }
        if self.o.am_daemon != 0 && self.read_only {
            self.rprintf(FERROR, b"ERROR: module is read only\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        self.become_copy_as_user()?;
        if !argv.is_empty() {
            let dir = argv.remove(0);
            if self.o.am_daemon == 0 && !self.change_dir(Some(&dir), CD_NORMAL)? {
                let e = errno();
                let ff = self.full_fname(&dir);
                self.rsyserr(FERROR, e, &bfmt!("change_dir#4 {} failed", Bs(&ff)));
                bail!(RERR_FILESELECT);
            }
        }
        if self.protocol_version >= 30 {
            self.io_start_multiplex_in(f_in);
        } else {
            self.io_start_buffering_in(f_in);
        }
        self.recv_filter_list(f_in)?;
        if self.o.filesfrom_fd >= 0 {
            let fd = self.o.filesfrom_fd;
            self.start_filesfrom_forwarding(fd)?;
            self.o.filesfrom_fd = -1;
        }
        let fl = self.recv_file_list(f_in, -1)?;
        if fl == usize::MAX {
            self.rprintf(FERROR, b"server_recv: recv_file_list error\n".to_vec());
            bail!(RERR_FILESELECT);
        }
        if self.inc_recurse && self.file_total == 1 {
            self.recv_additional_file_list(f_in)?;
        }
        if negated_levels {
            self.negate_output_levels();
        }
        let local_name = if !argv.is_empty() {
            let d = argv[0].clone();
            self.get_local_name(fl, Some(&d))?
        } else {
            None
        };
        if self.sanitize_paths {
            let depth = self.curr_dir_depth;
            for j in 0..self.o.basis_dir.len() {
                let d = self.o.basis_dir[j].clone();
                self.o.basis_dir[j] = self.sanitize_path(&d, None, depth, SP_DEFAULT).unwrap_or_default();
            }
            if let Some(p) = self.o.partial_dir.clone() {
                self.o.partial_dir = self.sanitize_path(&p, None, depth, SP_DEFAULT);
            }
        }
        self.check_alt_basis_dirs();
        if self.daemon_filter_list_active() {
            let mdl = self.module_dirlen;
            let mut rejected = false;
            let mut dirs = self.o.basis_dir.clone();
            if let Some(p) = &self.o.partial_dir {
                if p.first() == Some(&b'/') {
                    dirs.push(p.clone());
                }
            }
            for d in dirs {
                let clean = self.sanitize_path(&d, Some(b"/"), 0, SP_DEFAULT).unwrap_or(d);
                let off = if clean.first() == Some(&b'/') && mdl > 1 { mdl.min(clean.len()) } else { 0 };
                let dir = clean[off..].to_vec();
                if self.check_filter(crate::exclude::FL_DAEMON, FLOG, &dir, 1) < 0 {
                    rejected = true;
                    break;
                }
            }
            if rejected {
                self.rprintf(FERROR, b"Your options have been rejected by the server.\n".to_vec());
                bail!(RERR_SYNTAX);
            }
        }
        let exit_code = self.do_recv(f_in, f_out, local_name)?;
        bail!(exit_code);
    }

    /// start_server(): the server side, talking over f_in/f_out.
    pub fn start_server(&mut self, f_in: i32, f_out: i32, argv: Vec<Bytes>) -> R<()> {
        crate::util::set_nonblocking(f_in);
        crate::util::set_nonblocking(f_out);
        self.io_set_sock_fds(f_in, f_out);
        self.setup_protocol(f_out, f_in)?;
        if self.protocol_version >= 23 {
            self.io_start_multiplex_out(f_out)?;
        }
        self.niceness_apply();
        if self.o.am_daemon != 0 && self.o.io_timeout != 0 && self.protocol_version >= 31 {
            let t = self.o.io_timeout;
            self.send_msg_int(MSG_IO_TIMEOUT, t)?;
        }
        if self.o.am_sender != 0 {
            self.o.keep_dirlinks = 0;
            if self.o.always_checksum != 0 && (log_format_has(self.o.stdout_format.as_deref(), b'C') || log_format_has(self.o.logfile_format.as_deref(), b'C')) {
                self.sender_keeps_checksum = true;
            }
            if self.need_messages_from_generator {
                self.io_start_multiplex_in(f_in);
            } else {
                self.io_start_buffering_in(f_in);
            }
            self.recv_filter_list(f_in)?;
            self.do_server_sender(f_in, f_out, argv)?;
        } else {
            self.do_server_recv(f_in, f_out, argv)?;
        }
        bail!(0);
    }

    /// client_run(): the client once the connection is up.
    pub fn client_run(&mut self, f_in: i32, f_out: i32, child: ChildRef, argv: Vec<Bytes>) -> R<i32> {
        let mut exit_code = 0;
        let mut exit_code2 = 0;
        self.niceness_apply();
        if let ChildRef::Real(p, _) = child {
            self.cleanup_child_pid = p;
        }
        if self.o.read_batch == 0 {
            crate::util::set_nonblocking(f_in);
            crate::util::set_nonblocking(f_out);
        }
        self.io_set_sock_fds(f_in, f_out);
        self.setup_protocol(f_out, f_in)?;
        crate::util::set_blocking(2);
        if self.o.am_sender != 0 {
            self.o.keep_dirlinks = 0;
            if self.o.always_checksum != 0 && (log_format_has(self.o.stdout_format.as_deref(), b'C') || log_format_has(self.o.logfile_format.as_deref(), b'C')) {
                self.sender_keeps_checksum = true;
            }
            if self.protocol_version >= 30 {
                self.io_start_multiplex_out(f_out)?;
            } else {
                self.io_start_buffering_out(f_out);
            }
            if self.protocol_version >= 31 || (self.o.filesfrom_host.is_none() && self.protocol_version >= 23) {
                self.io_start_multiplex_in(f_in);
            } else {
                self.io_start_buffering_in(f_in);
            }
            self.send_filter_list(f_out)?;
            if self.o.filesfrom_host.is_some() {
                self.o.filesfrom_fd = f_in;
            }
            if self.o.write_batch != 0 && self.o.am_server == 0 {
                self.start_write_batch(f_out)?;
            }
            self.become_copy_as_user()?;
            self.send_file_list(f_out, &argv)?;
            if self.debug_gte(DEBUG_FLIST, 3) {
                self.rprintf(FINFO, b"file list sent\n".to_vec());
            }
            if self.protocol_version < 31 && self.o.filesfrom_host.is_some() && self.protocol_version >= 23 {
                self.io_start_multiplex_in(f_in);
            }
            self.io_flush(NORMAL_FLUSH)?;
            self.send_files(f_in, f_out)?;
            self.io_flush(FULL_FLUSH)?;
            self.handle_stats(-1)?;
            if self.protocol_version >= 24 {
                self.read_final_goodbye(f_in, f_out)?;
            }
            if !matches!(child, ChildRef::None) {
                if self.debug_gte(DEBUG_EXIT, 2) {
                    self.rprintf(FINFO, b"client_run waiting on child\n".to_vec());
                }
                self.io_flush(FULL_FLUSH)?;
                exit_code = self.wait_process_with_flush(&child)?;
            }
            self.output_summary();
            self.io_flush(FULL_FLUSH)?;
            bail!(exit_code);
        }
        if self.o.read_batch == 0 {
            if self.protocol_version >= 23 {
                self.io_start_multiplex_in(f_in);
            }
            if self.need_messages_from_generator {
                self.io_start_multiplex_out(f_out)?;
            } else {
                self.io_start_buffering_out(f_out);
            }
        }
        self.become_copy_as_user()?;
        let sf = if self.o.read_batch != 0 { -1 } else { f_out };
        self.send_filter_list(sf)?;
        if self.o.filesfrom_fd >= 0 {
            let fd = self.o.filesfrom_fd;
            self.start_filesfrom_forwarding(fd)?;
            self.o.filesfrom_fd = -1;
        }
        if self.o.write_batch != 0 && self.o.am_server == 0 {
            self.start_write_batch(f_in)?;
        }
        let fl = self.recv_file_list(f_in, -1)?;
        if self.inc_recurse && self.file_total == 1 {
            self.recv_additional_file_list(f_in)?;
        }
        if fl != usize::MAX && self.flists.get(fl).map_or(false, |l| l.used() > 0) {
            let d = argv.first().cloned();
            let local_name = self.get_local_name(fl, d.as_deref())?;
            self.check_alt_basis_dirs();
            exit_code2 = self.do_recv(f_in, f_out, local_name)?;
        } else {
            self.handle_stats(-1)?;
            self.output_summary();
        }
        if !matches!(child, ChildRef::None) {
            if self.debug_gte(DEBUG_RECV, 1) {
                self.rprintf(FINFO, b"client_run2 waiting on child\n".to_vec());
            }
            self.io_flush(FULL_FLUSH)?;
            exit_code = self.wait_process_with_flush(&child)?;
        }
        Ok(exit_code.max(exit_code2))
    }

    /// start_client(): work out the connection kind from the args and run it.
    fn start_client(&mut self, mut argv: Vec<Bytes>) -> R<i32> {
        let mut shell_machine: Option<Bytes> = None;
        let mut shell_user: Option<Bytes> = None;
        let mut remote_argv: Vec<Bytes>;
        let mut env_port = self.o.rsync_port;
        if self.o.read_batch == 0 {
            let mut port = self.o.rsync_port;
            let hs = check_for_hostspec(&argv[0], Some(&mut port));
            self.o.rsync_port = port;
            if let Some((host, path)) = hs {
                shell_machine = Some(host);
                argv[0] = path;
                remote_argv = argv.clone();
                let last = argv.last().unwrap().clone();
                if argv.len() == 1 || last.first() == Some(&b':') {
                    argv = Vec::new();
                } else {
                    let mut dp = 0;
                    if check_for_hostspec(&last, Some(&mut dp)).is_some() {
                        self.rprintf(FERROR, b"The source and destination cannot both be remote.\n".to_vec());
                        bail!(RERR_SYNTAX);
                    }
                    remote_argv.pop();
                    argv = vec![last];
                }
                if let Some(fh) = &self.o.filesfrom_host {
                    if !fh.is_empty() && Some(fh) != shell_machine.as_ref() {
                        self.rprintf(FERROR, b"--files-from hostname is not the same as the transfer hostname\n".to_vec());
                        bail!(RERR_SYNTAX);
                    }
                }
                self.o.am_sender = 0;
                if self.o.rsync_port != 0 {
                    self.daemon_connection = if self.o.shell_cmd.is_some() { 1 } else { -1 };
                }
            } else {
                self.o.am_sender = 1;
                let p: Bytes;
                if argv.len() > 1 {
                    let mut x = argv.pop().unwrap();
                    if x.is_empty() {
                        x = self.dot_dir_or_error()?;
                    }
                    p = x;
                } else {
                    p = b".".to_vec();
                }
                remote_argv = vec![p.clone()];
                let mut port = self.o.rsync_port;
                let hs = check_for_hostspec(&p, Some(&mut port));
                self.o.rsync_port = port;
                if let (Some((h, _)), Some(fh)) = (&hs, &self.o.filesfrom_host) {
                    if !fh.is_empty() && fh != h {
                        self.rprintf(FERROR, b"--files-from hostname is not the same as the transfer hostname\n".to_vec());
                        bail!(RERR_SYNTAX);
                    }
                }
                match hs {
                    None => {
                        self.local_server = true;
                        if self.o.filesfrom_host.is_some() {
                            self.rprintf(FERROR, b"--files-from cannot be remote when the transfer is local\n".to_vec());
                            bail!(RERR_SYNTAX);
                        }
                        shell_machine = None;
                        self.o.rsync_port = 0;
                    }
                    Some((h, path)) => {
                        shell_machine = Some(h);
                        remote_argv = vec![path];
                        if self.o.rsync_port != 0 {
                            self.daemon_connection = if self.o.shell_cmd.is_some() { 1 } else { -1 };
                        }
                    }
                }
            }
        } else {
            self.local_server = true;
            let mut port = self.o.rsync_port;
            if check_for_hostspec(argv.last().unwrap(), Some(&mut port)).is_some() {
                self.rprintf(FERROR, b"remote destination is not allowed with --read-batch\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            let last = argv.last().unwrap().clone();
            argv = vec![last.clone()];
            remote_argv = vec![last];
            self.o.rsync_port = 0;
        }
        if self.local_server {
            self.o.old_style_args = 2;
            self.trust_sender_args = true;
            self.trust_sender_filter = true;
        }
        if self.o.rsync_port == 0 && !remote_argv.is_empty() && remote_argv[0].is_empty() {
            remote_argv[0] = b".".to_vec();
        }
        if self.o.am_sender != 0 {
            for (i, a) in argv.iter().enumerate() {
                if a.is_empty() {
                    self.rprintf(FERROR, b"Empty source arg specified.\n".to_vec());
                    bail!(RERR_SYNTAX);
                }
                let mut dp = self.o.rsync_port;
                if i > 0 && check_for_hostspec(a, Some(&mut dp)).is_some() {
                    self.rprintf(FERROR, bfmt!("Unexpected remote arg: {}\n", Bs(a)));
                    bail!(RERR_SYNTAX);
                }
            }
        } else {
            let dc = self.daemon_connection;
            if self.o.filesfrom_fd < 0 {
                let a0 = remote_argv[0].clone();
                self.add_implied_include(&a0, dc)?;
            }
            for i in 1..remote_argv.len() {
                let mut dp = self.o.rsync_port;
                let ra = remote_argv[i].clone();
                match check_for_hostspec(&ra, Some(&mut dp)) {
                    None => {
                        self.rprintf(FERROR, bfmt!("Unexpected local arg: {}\n", Bs(&ra)));
                        self.rprintf(FERROR, b"If arg is a remote file/dir, prefix it with a colon (:).\n".to_vec());
                        bail!(RERR_SYNTAX);
                    }
                    Some((h, mut arg)) => {
                        if !h.is_empty() && Some(&h) != shell_machine.as_ref() {
                            self.rprintf(FERROR, b"All source args must come from the same machine.\n".to_vec());
                            bail!(RERR_SYNTAX);
                        }
                        if self.o.rsync_port != dp {
                            if self.o.rsync_port == 0 || dp == 0 {
                                self.rprintf(FERROR, b"All source args must use the same hostspec format.\n".to_vec());
                            } else {
                                self.rprintf(FERROR, b"All source args must use the same port number.\n".to_vec());
                            }
                            bail!(RERR_SYNTAX);
                        }
                        if self.o.rsync_port == 0 && arg.is_empty() {
                            arg = b".".to_vec();
                        }
                        remote_argv[i] = arg.clone();
                        self.add_implied_include(&arg, dc)?;
                    }
                }
            }
        }
        if self.o.rsync_port < 0 {
            self.o.rsync_port = RSYNC_PORT;
        } else {
            env_port = self.o.rsync_port;
        }
        if self.daemon_connection < 0 {
            let sm = shell_machine.clone().unwrap_or_default();
            return self.start_socket_client(&sm, remote_argv, argv);
        }
        if self.o.password_file.is_some() && self.daemon_connection == 0 {
            self.rprintf(FERROR, b"The --password-file option may only be used when accessing an rsync daemon.\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        if self.o.connect_timeout != 0 && self.daemon_connection == 0 {
            self.rprintf(FERROR, b"The --contimeout option may only be used when connecting to an rsync daemon.\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        if let Some(sm) = shell_machine.clone() {
            if let Some(p) = sm.iter().rposition(|&c| c == b'@') {
                shell_user = Some(sm[..p].to_vec());
                shell_machine = Some(sm[p + 1..].to_vec());
            }
            if shell_machine.as_ref().unwrap().first() == Some(&b'-') {
                self.rprintf(FERROR, b"Invalid remote host: hostnames may not start with '-'.\n".to_vec());
                bail!(RERR_SYNTAX);
            }
        }
        if self.debug_gte(DEBUG_CMD, 2) {
            let ns = |o: &Option<Bytes>| o.clone().unwrap_or_else(|| b"<NULL>".to_vec());
            let (c, m, u) = (ns(&self.o.shell_cmd), ns(&shell_machine), ns(&shell_user));
            let p = remote_argv.first().cloned().unwrap_or_else(|| b"<NULL>".to_vec());
            self.rprintf(FINFO, bfmt!("cmd={} machine={} user={} path={}\n", Bs(&c), Bs(&m), Bs(&u), Bs(&p)));
        }
        if self.daemon_connection != 0 {
            std::env::set_var("RSYNC_PORT", env_port.to_string());
        }
        if self.daemon_connection != 0 && self.o.connect_timeout > 0 {
            let t = self.o.connect_timeout;
            self.set_client_connect_timeout(t);
        }
        let sc = self.o.shell_cmd.clone();
        let (child, f_in, f_out) = self.do_cmd(sc, shell_machine, shell_user.clone(), &remote_argv)?;
        if self.daemon_connection != 0 {
            let r = self.start_inband_exchange(f_in, f_out, shell_user.as_deref(), &remote_argv)?;
            self.set_client_connect_timeout(0);
            if r < 0 {
                return Ok(r);
            }
        }
        let ret = self.client_run(f_in, f_out, child, argv)?;
        self.flush_stdout();
        Ok(ret)
    }

    /// change_dir() (util1.c): move our working directory (or, with CD_SKIP_CHDIR, only
    /// the path we track).  Our cwd is this pseudo-process's own directory fd.
    pub fn change_dir(&mut self, dir: Option<&[u8]>, set_path_only: i32) -> R<bool> {
        if !self.cd_initialised {
            self.cd_initialised = true;
            match self.physical_cwd() {
                Some(c) => self.fs.curr_dir = c,
                None => {
                    let e = errno();
                    self.rsyserr(FERROR, e, b"getcwd()");
                    bail!(RERR_FILESELECT);
                }
            }
        }
        let dir = match dir {
            None => return Ok(false),
            Some(d) => d,
        };
        let set_path_only = set_path_only != 0;
        if dir == b"." && (!self.cd_skipped_chdir || set_path_only) {
            return Ok(true);
        }
        if dir.first() == Some(&b'/') {
            if dir.len() >= MAXPATHLEN {
                set_errno(libc::ENAMETOOLONG);
                return Ok(false);
            }
            if !set_path_only {
                let ok = if self.o.am_daemon != 0 && !self.am_chrooted {
                    let dfd = self.open_no_attacker_symlinks_dirfd(dir);
                    self.set_cwd_fd(dfd)
                } else if !self.am_chrooted && self.o.am_sender == 0 && self.o.insecure_links == 0 {
                    let mut nf = dir.to_vec();
                    while nf.len() > 1 && nf.last() == Some(&b'/') {
                        nf.pop();
                    }
                    let dfd = self.open_no_attacker_symlinks_dirfd(&nf);
                    self.set_cwd_fd(dfd)
                } else {
                    self.chdir_path(dir)
                };
                if !ok {
                    return Ok(false);
                }
            }
            self.cd_skipped_chdir = set_path_only;
            self.fs.curr_dir = dir.to_vec();
        } else {
            let save = self.fs.curr_dir.clone();
            if save.len() + 1 + dir.len() >= MAXPATHLEN {
                set_errno(libc::ENAMETOOLONG);
                return Ok(false);
            }
            let mut cd = save.clone();
            if !(cd.last() == Some(&b'/')) {
                cd.push(b'/');
            }
            cd.extend_from_slice(dir);
            self.fs.curr_dir = cd.clone();
            if !set_path_only {
                let ok = if self.o.am_daemon != 0 && (!self.am_chrooted || self.module_dirlen != 0) && !self.symlink_optout_allowed() {
                    let basedir: Option<Bytes> = if self.cd_skipped_chdir { Some(save.clone()) } else { None };
                    let dfd = self.secure_relative_dirfd(basedir.as_deref(), dir);
                    let ok = self.set_cwd_fd_dup(dfd);
                    if dfd >= 0 {
                        unsafe { libc::close(dfd) };
                    }
                    ok
                } else if self.o.am_daemon != 0 && self.symlink_optout_allowed() {
                    self.chdir_path(&cd)
                } else if !self.am_chrooted && self.o.am_sender == 0 && self.o.insecure_links == 0 {
                    let dfd = self.open_no_attacker_symlinks_dirfd(&cd);
                    self.set_cwd_fd(dfd)
                } else {
                    self.chdir_path(&cd)
                };
                if !ok {
                    self.fs.curr_dir = save;
                    return Ok(false);
                }
            }
            self.cd_skipped_chdir = set_path_only;
        }
        self.fs.curr_dir = crate::util::clean_fname(&self.fs.curr_dir, CFN_COLLAPSE_DOT_DOT_DIRS | CFN_DROP_TRAILING_DOT_DIR).unwrap_or_else(|| self.fs.curr_dir.clone());
        if self.sanitize_paths {
            if self.module_dirlen > self.fs.curr_dir.len() {
                self.module_dirlen = self.fs.curr_dir.len();
            }
            self.curr_dir_depth = crate::util::count_dir_elements(&self.fs.curr_dir[self.module_dirlen..]);
        }
        if !set_path_only {
            self.reset_dir_fd_cache();
        }
        if self.debug_gte(DEBUG_CHDIR, 1) && !set_path_only {
            let w = self.who_am_i();
            let c = self.fs.curr_dir.clone();
            self.rprintf(FINFO, bfmt!("[{}] change_dir({})\n", w, Bs(&c)));
        }
        Ok(true)
    }

    /// fchdir(dfd): our cwd becomes the (owned) fd.
    fn set_cwd_fd(&mut self, dfd: i32) -> bool {
        if dfd < 0 {
            return false;
        }
        if self.fs.cwd_fd >= 0 {
            unsafe { libc::close(self.fs.cwd_fd) };
        }
        self.fs.cwd_fd = dfd;
        true
    }

    fn set_cwd_fd_dup(&mut self, dfd: i32) -> bool {
        if dfd < 0 {
            return false;
        }
        let d = unsafe { libc::fcntl(dfd, libc::F_DUPFD_CLOEXEC, 3) };
        self.set_cwd_fd(d)
    }

    /// chdir(path): relative paths resolve against our current cwd.
    fn chdir_path(&mut self, path: &[u8]) -> bool {
        let dfd = self.sys_openat(libc::AT_FDCWD, path, libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC, 0);
        self.set_cwd_fd(dfd)
    }

    /// main(), after the process set-up: parse the arguments and run the client,
    /// server or daemon.
    fn rsync_main(&mut self, raw: Vec<Bytes>) -> R<i32> {
        if std::env::var_os("SSH_ASKPASS").is_none() {
            std::env::remove_var("DISPLAY");
        }
        self.reset_daemon_vars();
        if raw.len() < 2 {
            self.usage(FERROR);
            bail!(RERR_SYNTAX);
        }
        unsafe {
            let u = libc::umask(0);
            libc::umask(u);
            self.orig_umask = u as u32;
            libc::setlocale(libc::LC_CTYPE, b"\0".as_ptr() as *const libc::c_char);
            libc::setlocale(libc::LC_NUMERIC, b"\0".as_ptr() as *const libc::c_char);
        }
        let mut argv = match self.parse_arguments(&raw)? {
            Some(a) => a,
            None => {
                self.option_error();
                bail!(RERR_SYNTAX);
            }
        };
        if self.o.write_batch != 0 {
            self.cooked_argv = argv.clone();
        }
        crate::rs::install_signal_handlers();
        self.change_dir(None, CD_NORMAL)?;
        if (self.o.write_batch != 0 || self.o.read_batch != 0) && self.o.am_server == 0 {
            self.open_batch_files()?;
            let bf = self.batch_fd;
            if self.o.read_batch != 0 {
                self.read_stream_flags(bf)?;
            } else {
                self.write_stream_flags(bf)?;
            }
        }
        if self.o.write_batch < 0 {
            self.o.dry_run = 1;
        }
        if self.o.am_server != 0 {
            self.setup_iconv()?;
        } else if self.o.am_daemon != 0 {
            let r = self.daemon_main()?;
            self.daemon_returned = true;
            return Ok(r);
        }
        if self.o.am_server != 0 && self.o.protect_args != 0 {
            self.o.protect_args = 2;
            let (a, _) = self.read_args(0, None, MAXPATHLEN, true, false, false)?;
            argv = match self.parse_arguments(&a)? {
                Some(a) => a,
                None => {
                    self.option_error();
                    bail!(RERR_SYNTAX);
                }
            };
        }
        if argv.is_empty() {
            self.usage(FERROR);
            bail!(RERR_SYNTAX);
        }
        if self.o.am_server != 0 {
            crate::util::set_nonblocking(0);
            crate::util::set_nonblocking(1);
            if self.o.am_daemon != 0 {
                let r = self.start_daemon(0, 1)?;
                self.daemon_returned = true;
                return Ok(r);
            }
            self.start_server(0, 1, argv.clone())?;
        }
        let ret = self.start_client(argv)?;
        if ret == -1 {
            bail!(RERR_STARTCLIENT);
        }
        Ok(ret)
    }
}

fn raise_fd_limit() {
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) < 0 {
            return;
        }
        let mut want: libc::rlim_t = 4096;
        if want > rl.rlim_max {
            want = rl.rlim_max;
        }
        if rl.rlim_cur < want {
            rl.rlim_cur = want;
            libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

fn main() {
    use std::os::unix::ffi::OsStringExt;
    let raw: Vec<Bytes> = std::env::args_os().map(|a| a.into_vec()).collect();
    // The processes that stand in for the daemon's fork()s (see clientserver.rs).
    if raw.len() == 3 && raw[1] == crate::clientserver::HELPER_PRE_EXEC {
        std::process::exit(crate::clientserver::pre_exec_helper(&raw[2]));
    }
    if raw.len() == 4 && raw[1] == crate::clientserver::HELPER_POST_XFER {
        std::process::exit(crate::clientserver::post_xfer_helper(raw[2] == b"1", &raw[3]));
    }
    raise_fd_limit();
    let mut rs = Rs::new();
    rs.raw_argv = raw.clone();
    rs.starttime = crate::io::now();
    rs.our_uid = unsafe { libc::getuid() };
    rs.our_gid = unsafe { libc::getgid() };
    rs.o.am_root = (rs.our_uid == 0) as i32;
    rs.my_pid = unsafe { libc::getpid() };
    let code = match rs.rsync_main(raw) {
        Ok(c) => {
            if rs.daemon_returned {
                rs.flush_stdout();
                c
            } else {
                rs.exit_cleanup(crate::xc!(c))
            }
        }
        Err(e) => rs.exit_cleanup(e),
    };
    crate::clientserver::postxfer_notify(code);
    std::process::exit(code);
}
