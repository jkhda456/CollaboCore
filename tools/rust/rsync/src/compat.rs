//! compat.c: protocol version negotiation, the compatibility flags, the checksum and
//! compression name negotiation, and the daemon greeting/auth digest choice.

use crate::checksum::*;
use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

pub const CF_INC_RECURSE: i32 = 1 << 0;
pub const CF_SYMLINK_TIMES: i32 = 1 << 1;
pub const CF_SYMLINK_ICONV: i32 = 1 << 2;
pub const CF_SAFE_FLIST: i32 = 1 << 3;
pub const CF_AVOID_XATTR_OPTIM: i32 = 1 << 4;
pub const CF_CHKSUM_SEED_FIX: i32 = 1 << 5;
pub const CF_INPLACE_PARTIAL_DIR: i32 = 1 << 6;
pub const CF_VARINT_FLIST_FLAGS: i32 = 1 << 7;
pub const CF_ID0_NAMES: i32 = 1 << 8;

const MAX_NSTR_STRLEN: usize = 256;

#[derive(Clone, Default)]
pub struct CompatState {
    pub remote_protocol: i32,
    pub use_safe_inc_flist: bool,
    pub want_xattr_optim: bool,
    pub proper_seed_order: bool,
    pub inplace_partial: bool,
    pub do_negotiated_strings: bool,
    pub xmit_id0_names: bool,
    pub xfer_flags_as_varint: bool,
    pub sender_symlink_iconv: bool,
    pub daemon_auth_choices: Option<Bytes>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum NnoKind {
    Checksum,
    Compress,
    Auth,
}

impl Rs {
    fn nno(&mut self, k: NnoKind) -> &mut Nno {
        match k {
            NnoKind::Checksum => &mut self.cs.valid_checksums,
            NnoKind::Compress => &mut self.cs.valid_compressions,
            NnoKind::Auth => &mut self.cs.valid_auth_checksums,
        }
    }

    pub fn proper_seed_order(&self) -> bool {
        self.compat.proper_seed_order
    }

    fn check_sub_protocol(&mut self) {
        let ci = self.client_info.clone();
        let their_protocol = atoi(&ci);
        let dot = ci.iter().position(|&c| c == b'.');
        let their_sub = dot.map_or(0, |d| atoi(&ci[d + 1..]));
        if their_protocol == 0 || dot.is_none() || their_sub == 0 {
            return;
        }
        if their_protocol < self.protocol_version {
            if their_sub != 0 {
                self.protocol_version = their_protocol - 1;
            }
            return;
        }
        let their_sub = if their_protocol > self.protocol_version { 0 } else { their_sub };
        if their_sub != 0 {
            self.protocol_version -= 1;
        }
    }

    pub fn parse_compress_choice(&mut self, final_call: bool) -> R<()> {
        if let Some(n) = self.cs.valid_compressions.negotiated_num() {
            self.o.do_compression = n;
        } else if let Some(cc) = self.o.compress_choice.clone() {
            match self.cs.valid_compressions.by_name(&cc) {
                None => {
                    self.rprintf(FERROR, bfmt!("unknown compress name: {}\n", Bs(&cc)));
                    bail!(RERR_UNSUPPORTED);
                }
                Some(i) => {
                    self.o.do_compression = self.cs.valid_compressions.list[i].num;
                    if self.o.am_server != 0 {
                        let d = self.o.do_compression;
                        self.validate_choice_vs_env(NSTR_COMPRESS, d, -1)?;
                    }
                }
            }
        } else if self.o.do_compression != 0 {
            self.o.do_compression = CPRES_ZLIB;
        } else {
            self.o.do_compression = CPRES_NONE;
        }
        if self.o.do_compression != CPRES_NONE && final_call {
            self.init_compression_level()?;
        }
        if self.o.do_compression == CPRES_NONE {
            self.o.compress_choice = None;
        }
        if let Some(i) = self.cs.valid_compressions.negotiated {
            self.o.compress_choice = Some(self.cs.valid_compressions.list[i].name.as_bytes().to_vec());
        } else if self.o.compress_choice.is_none() {
            let n = match self.cs.valid_compressions.by_num(self.o.do_compression) {
                Some(i) => self.cs.valid_compressions.list[i].name,
                None => "UNKNOWN",
            };
            self.o.compress_choice = Some(n.as_bytes().to_vec());
        }
        let lvl = if self.o.am_server != 0 { 3 } else { 1 };
        if final_call
            && self.debug_gte(crate::options::DEBUG_NSTR, lvl)
            && (self.o.do_compression != CPRES_NONE || self.o.do_compression_level != CLVL_NOT_SPECIFIED)
        {
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            let neg = if self.cs.valid_compressions.negotiated.is_some() { " negotiated" } else { "" };
            let cc = self.o.compress_choice.clone().unwrap_or_default();
            let lv = self.o.do_compression_level;
            self.rprintf(FINFO, bfmt!("{}{} compress: {} (level {})\n", who, neg, Bs(&cc), lv));
        }
        Ok(())
    }

    /// parse_nni_str(): the user's list cleaned up (up to any '&'); also sets the "saw"
    /// order of the names it keeps.
    fn parse_nni_str(nno: &mut Nno, from: &[u8]) -> String {
        let end = from.iter().position(|&c| c == b'&').unwrap_or(from.len());
        let mut out = String::new();
        let mut saw_tok = false;
        let mut cnt: u8 = 0;
        for tok in from[..end].split(|c| c.is_ascii_whitespace()).filter(|t| !t.is_empty()) {
            saw_tok = true;
            if let Some(i) = nno.by_name(tok) {
                let num = nno.list[i].num as usize;
                let saw = nno.saw.as_mut().unwrap();
                if saw[num] == 0 {
                    cnt += 1;
                    saw[num] = cnt;
                    let name = match nno.list[i].main {
                        Some(m) => nno.list[m].name,
                        None => nno.list[i].name,
                    };
                    if out.len() + 1 + name.len() >= MAX_NSTR_STRLEN {
                        break;
                    }
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(name);
                }
            }
        }
        if saw_tok && out.is_empty() {
            return "INVALID".into();
        }
        out
    }

    fn parse_negotiate_str(nno: &mut Nno, tmpbuf: &[u8]) -> bool {
        let mut best = nno.saw_len as u8 as usize;
        let mut ret: Option<usize> = None;
        for tok in tmpbuf.split(|&c| c == b' ').filter(|t| !t.is_empty()) {
            let i = match nno.by_name(tok) {
                Some(i) => i,
                None => continue,
            };
            let s = nno.saw.as_ref().unwrap()[nno.list[i].num as usize] as usize;
            if s == 0 || best <= s {
                continue;
            }
            ret = Some(i);
            best = s;
            if best == 1 {
                break;
            }
        }
        if let Some(i) = ret {
            nno.saw = None;
            nno.negotiated = Some(nno.list[i].main.unwrap_or(i));
            return true;
        }
        false
    }

    fn recv_negotiate_str(&mut self, f_in: i32, k: NnoKind, mut tmpbuf: Bytes, len: i32) -> R<()> {
        let mut len = len;
        if len < 0 {
            match self.read_vstring(f_in, MAX_NSTR_STRLEN)? {
                Some(s) => {
                    len = s.len() as i32;
                    tmpbuf = s;
                }
                None => {
                    len = -1;
                    tmpbuf.clear();
                }
            }
        }
        let typ = self.nno(k).type_;
        let lvl = if self.o.am_server != 0 { 3 } else { 2 };
        if self.debug_gte(crate::options::DEBUG_NSTR, lvl) {
            if self.o.am_server != 0 {
                self.rprintf(FINFO, bfmt!("Client {} list (on server): {}\n", typ, Bs(&tmpbuf)));
            } else {
                self.rprintf(FINFO, bfmt!("Server {} list (on client): {}\n", typ, Bs(&tmpbuf)));
            }
        }
        if len > 0 && Self::parse_negotiate_str(self.nno(k), &tmpbuf) {
            return Ok(());
        }
        if self.o.am_server == 0 || !self.compat.do_negotiated_strings {
            self.rprintf(FERROR, bfmt!("Failed to negotiate a {} choice.\n", typ));
            let who = if self.o.am_server != 0 { "Client" } else { "Server" };
            self.rprintf(FERROR, bfmt!("{} list: {}\n", who, Bs(&tmpbuf)));
            let nno = self.nno(k).clone();
            let mut ours = String::new();
            for j in 1..=nno.saw_len {
                for n in &nno.list {
                    if n.num >= 0 && nno.saw.as_ref().map_or(0, |s| s[n.num as usize]) as usize == j {
                        ours.push(' ');
                        ours.push_str(n.name);
                        break;
                    }
                }
            }
            if ours.is_empty() {
                ours.push_str(" INVALID");
            }
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            self.rprintf(FERROR, bfmt!("{} list:{}\n", who, ours));
        }
        bail!(RERR_UNSUPPORTED);
    }

    fn getenv_nstr(&self, ntype: i32) -> Option<String> {
        let mut env = std::env::var(if ntype == NSTR_COMPRESS { "RSYNC_COMPRESS_LIST" } else { "RSYNC_CHECKSUM_LIST" }).ok();
        if self.o.write_batch != 0 {
            env = Some(if ntype == NSTR_COMPRESS {
                "zlib".into()
            } else if self.protocol_version >= 30 {
                "md5".into()
            } else {
                "md4".into()
            });
        }
        if self.o.am_server != 0 {
            if let Some(e) = &env {
                if let Some(p) = e.find('&') {
                    env = Some(e[p + 1..].to_string());
                }
            }
        }
        env
    }

    pub fn validate_choice_vs_env(&mut self, ntype: i32, num1: i32, num2: i32) -> R<()> {
        let list = match self.getenv_nstr(ntype) {
            Some(l) => l,
            None => return Ok(()),
        };
        let l = list.trim_start();
        if l.is_empty() {
            return Ok(());
        }
        let k = if ntype == NSTR_COMPRESS { NnoKind::Compress } else { NnoKind::Checksum };
        let nno = self.nno(k);
        nno.init_saw(0);
        Self::parse_nni_str(nno, l.as_bytes());
        if ntype == NSTR_CHECKSUM {
            let saw = nno.saw.as_mut().unwrap();
            let v = saw[CSUM_MD4 as usize];
            saw[CSUM_MD4_ARCHAIC as usize] = v;
            saw[CSUM_MD4_BUSTED as usize] = v;
            saw[CSUM_MD4_OLD as usize] = v;
        }
        let saw = nno.saw.clone().unwrap();
        let bad = saw.get(num1 as usize).copied().unwrap_or(0) == 0 || (num2 >= 0 && saw.get(num2 as usize).copied().unwrap_or(0) == 0);
        nno.saw = None;
        if bad {
            let (w, c) = if ntype == NSTR_COMPRESS {
                ("compress", self.o.compress_choice.clone())
            } else {
                ("checksum", self.o.checksum_choice.clone())
            };
            self.rprintf(FERROR, bfmt!("Your --{}-choice value ({}) was refused by the server.\n", w, Bs(&c.unwrap_or_default())));
            bail!(RERR_UNSUPPORTED);
        }
        Ok(())
    }

    fn send_negotiate_str(&mut self, f_out: i32, k: NnoKind, ntype: i32) -> R<()> {
        let env = self.getenv_nstr(ntype);
        let am_server = self.o.am_server != 0;
        let mut list = String::new();
        if let Some(e) = env.filter(|e| !e.is_empty()) {
            let nno = self.nno(k);
            nno.init_saw(0);
            list = Self::parse_nni_str(nno, e.as_bytes());
        }
        if list.is_empty() {
            list = get_default_nno_list(self.nno(k), 0, am_server);
        }
        let typ = self.nno(k).type_;
        let lvl = if am_server { 3 } else { 2 };
        if self.debug_gte(crate::options::DEBUG_NSTR, lvl) {
            if am_server {
                self.rprintf(FINFO, bfmt!("Server {} list (on server): {}\n", typ, list));
            } else {
                self.rprintf(FINFO, bfmt!("Client {} list (on client): {}\n", typ, list));
            }
        }
        if self.compat.do_negotiated_strings {
            self.write_vstring(f_out, list.as_bytes())?;
        }
        Ok(())
    }

    fn negotiate_the_strings(&mut self, f_in: i32, f_out: i32) -> R<()> {
        self.init_checksum_choices();
        if self.o.checksum_choice.is_none() {
            self.send_negotiate_str(f_out, NnoKind::Checksum, NSTR_CHECKSUM)?;
        }
        if self.o.do_compression != 0 && self.o.compress_choice.is_none() {
            self.send_negotiate_str(f_out, NnoKind::Compress, NSTR_COMPRESS)?;
        }
        if self.cs.valid_checksums.saw.is_some() {
            let (buf, len) = if self.compat.do_negotiated_strings {
                (Vec::new(), -1)
            } else {
                let s: &[u8] = if self.protocol_version >= 30 { b"md5" } else { b"md4" };
                (s.to_vec(), s.len() as i32)
            };
            self.recv_negotiate_str(f_in, NnoKind::Checksum, buf, len)?;
        }
        if self.cs.valid_compressions.saw.is_some() {
            let (buf, len) = if self.compat.do_negotiated_strings { (Vec::new(), -1) } else { (b"zlib".to_vec(), 4) };
            self.recv_negotiate_str(f_in, NnoKind::Compress, buf, len)?;
        }
        if !self.compat.do_negotiated_strings {
            self.cs.valid_checksums.negotiated = None;
            self.cs.valid_compressions.negotiated = None;
        }
        Ok(())
    }

    pub fn setup_protocol(&mut self, f_out: i32, f_in: i32) -> R<()> {
        if self.o.am_server != 0 {
            self.set_allow_inc_recurse();
        }
        if self.compat.remote_protocol == 0 {
            if self.o.am_server != 0 && !self.local_server {
                self.check_sub_protocol();
            }
            if self.o.read_batch == 0 {
                let pv = self.protocol_version;
                self.write_int(f_out, pv)?;
            }
            self.compat.remote_protocol = self.read_int(f_in)?;
            if self.protocol_version > self.compat.remote_protocol {
                self.protocol_version = self.compat.remote_protocol;
            }
        }
        let rp = self.compat.remote_protocol;
        if self.o.read_batch != 0 && rp > self.protocol_version {
            let pv = self.protocol_version;
            self.rprintf(FERROR, bfmt!("The protocol version in the batch file is too new ({} > {}).\n", rp, pv));
            bail!(RERR_PROTOCOL);
        }
        if self.debug_gte(crate::options::DEBUG_PROTO, 1) {
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            let pv = self.protocol_version;
            self.rprintf(FINFO, bfmt!("({}) Protocol versions: remote={}, negotiated={}\n", who, rp, pv));
        }
        if rp < MIN_PROTOCOL_VERSION || rp > MAX_PROTOCOL_VERSION {
            self.rprintf(FERROR, b"protocol version mismatch -- is your shell clean?\n".to_vec());
            self.rprintf(FERROR, b"(see the rsync manpage for an explanation)\n".to_vec());
            bail!(RERR_PROTOCOL);
        }
        if rp < OLD_PROTOCOL_VERSION {
            let who = if self.o.am_server != 0 { "Client" } else { "Server" };
            self.rprintf(FINFO, bfmt!("{} is very old version of rsync, upgrade recommended.\n", who));
        }
        if self.protocol_version < MIN_PROTOCOL_VERSION {
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            self.rprintf(FERROR, bfmt!("--protocol must be at least {} on the {}.\n", MIN_PROTOCOL_VERSION, who));
            bail!(RERR_PROTOCOL);
        }
        if self.protocol_version > PROTOCOL_VERSION {
            let who = if self.o.am_server != 0 { "Server" } else { "Client" };
            self.rprintf(FERROR, bfmt!("--protocol must be no more than {} on the {}.\n", PROTOCOL_VERSION, who));
            bail!(RERR_PROTOCOL);
        }
        if self.o.read_batch != 0 {
            self.check_batch_flags()?;
        }
        self.uid_ndx = self.o.preserve_uid != 0;
        self.gid_ndx = self.o.preserve_gid != 0;
        if self.o.saw_stderr_opt == 0 && self.protocol_version <= 28 && self.o.am_server != 0 {
            self.o.msgs2stderr = 0;
        }
        let pv = self.protocol_version;
        if pv < 30 {
            if self.o.append_mode == 1 {
                self.o.append_mode = 2;
            }
            if self.o.preserve_acls != 0 && !self.local_server {
                self.rprintf(FERROR, bfmt!("--acls requires protocol 30 or higher (negotiated {}).\n", pv));
                bail!(RERR_PROTOCOL);
            }
            if self.o.preserve_xattrs != 0 && !self.local_server {
                self.rprintf(FERROR, bfmt!("--xattrs requires protocol 30 or higher (negotiated {}).\n", pv));
                bail!(RERR_PROTOCOL);
            }
        }
        if self.o.delete_mode != 0 && self.o.delete_before + self.o.delete_during + self.o.delete_after == 0 {
            if pv < 30 {
                self.o.delete_before = 1;
            } else {
                self.o.delete_during = 1;
            }
        }
        if pv < 29 {
            if self.o.fuzzy_basis != 0 {
                self.rprintf(FERROR, bfmt!("--fuzzy requires protocol 29 or higher (negotiated {}).\n", pv));
                bail!(RERR_PROTOCOL);
            }
            if !self.o.basis_dir.is_empty() && self.o.inplace != 0 {
                let a = self.alt_dest_opt(0);
                self.rprintf(FERROR, bfmt!("{} with --inplace requires protocol 29 or higher (negotiated {}).\n", a, pv));
                bail!(RERR_PROTOCOL);
            }
            if self.o.basis_dir.len() > 1 {
                let a = self.alt_dest_opt(0);
                self.rprintf(FERROR, bfmt!("Using more than one {} option requires protocol 29 or higher (negotiated {}).\n", a, pv));
                bail!(RERR_PROTOCOL);
            }
            if self.o.prune_empty_dirs != 0 {
                self.rprintf(FERROR, bfmt!("--prune-empty-dirs requires protocol 29 or higher (negotiated {}).\n", pv));
                bail!(RERR_PROTOCOL);
            }
            if self.o.delay_symlinks != 0 {
                self.rprintf(FERROR, bfmt!("--delay-symlinks requires protocol 29 or higher (negotiated {}).\n", pv));
                bail!(RERR_PROTOCOL);
            }
        } else if pv >= 30 {
            if self.o.am_server != 0 {
                let ci = self.client_info.clone();
                let mut cf = if self.o.allow_inc_recurse != 0 { CF_INC_RECURSE } else { 0 };
                cf |= CF_SYMLINK_TIMES;
                cf |= CF_SYMLINK_ICONV;
                if ci.contains(&b'f') {
                    cf |= CF_SAFE_FLIST;
                }
                if ci.contains(&b'x') {
                    cf |= CF_AVOID_XATTR_OPTIM;
                }
                if ci.contains(&b'C') {
                    cf |= CF_CHKSUM_SEED_FIX;
                }
                if ci.contains(&b'I') {
                    cf |= CF_INPLACE_PARTIAL_DIR;
                }
                if ci.contains(&b'u') {
                    cf |= CF_ID0_NAMES;
                }
                if ci.contains(&b'v') {
                    self.compat.do_negotiated_strings = true;
                    cf |= CF_VARINT_FLIST_FLAGS;
                }
                self.compat_flags = cf;
                if ci.contains(&b'V') {
                    if self.o.write_batch == 0 {
                        self.compat_flags |= CF_VARINT_FLIST_FLAGS;
                    }
                    let c = self.compat_flags as u8;
                    self.write_byte(f_out, c)?;
                } else {
                    let c = self.compat_flags;
                    self.write_varint(f_out, c)?;
                }
            } else {
                self.compat_flags = self.read_varint(f_in)?;
                if self.compat_flags & CF_VARINT_FLIST_FLAGS != 0 {
                    self.compat.do_negotiated_strings = true;
                }
            }
            let cf = self.compat_flags;
            self.inc_recurse = cf & CF_INC_RECURSE != 0;
            self.compat.want_xattr_optim = pv >= 31 && cf & CF_AVOID_XATTR_OPTIM == 0;
            self.compat.proper_seed_order = cf & CF_CHKSUM_SEED_FIX != 0;
            self.compat.xfer_flags_as_varint = cf & CF_VARINT_FLIST_FLAGS != 0;
            self.compat.xmit_id0_names = cf & CF_ID0_NAMES != 0;
            if !self.compat.xfer_flags_as_varint && self.o.preserve_crtimes != 0 {
                eprintln!("Both rsync versions must be at least 3.2.0 for --crtimes.");
                bail!(RERR_PROTOCOL);
            }
            if self.o.am_sender != 0 {
                self.receiver_symlink_times = if self.o.am_server != 0 {
                    self.client_info.contains(&b'L')
                } else {
                    cf & CF_SYMLINK_TIMES != 0
                };
            } else {
                self.receiver_symlink_times = true;
            }
            self.compat.sender_symlink_iconv = self.o.iconv_opt.is_some()
                && if self.o.am_server != 0 { self.client_info.contains(&b's') } else { cf & CF_SYMLINK_ICONV != 0 };
            if self.inc_recurse && self.o.allow_inc_recurse == 0 {
                let w = if self.o.read_batch != 0 { "batch file" } else { "connection" };
                eprintln!("Incompatible options specified for inc-recursive {}.", w);
                bail!(RERR_SYNTAX);
            }
            self.compat.use_safe_inc_flist = cf & CF_SAFE_FLIST != 0 || pv >= 31;
            self.need_messages_from_generator = true;
            self.o.need_messages_from_generator = 1;
            if cf & CF_INPLACE_PARTIAL_DIR != 0 {
                self.compat.inplace_partial = true;
            }
        } else if self.o.am_sender == 0 {
            self.receiver_symlink_times = true;
        }
        if self.o.read_batch != 0 {
            self.compat.do_negotiated_strings = false;
        }
        if let Some(pd) = self.o.partial_dir.clone() {
            if pd.first() != Some(&b'/') && (self.o.am_server == 0 || self.local_server) {
                let mut rflags = FILTRULE_NO_PREFIXES | FILTRULE_DIRECTORY;
                if self.o.am_sender == 0 || pv >= 30 {
                    rflags |= FILTRULE_PERISHABLE;
                }
                let t = self.rule_template(rflags);
                self.parse_filter_str_main(&pd, t, 0)?;
            }
        }
        if self.o.protect_args != 0 && self.o.files_from.is_some() {
            self.filesfrom_convert = if self.o.am_sender != 0 {
                self.o.filesfrom_host.is_some() && self.iconv.send_active()
            } else {
                self.o.filesfrom_host.is_none() && self.iconv.recv_active()
            };
        }
        self.negotiate_the_strings(f_in, f_out)?;
        if self.o.am_server != 0 {
            if self.o.checksum_seed == 0 {
                self.o.checksum_seed = (crate::io::now() as i32) ^ (unsafe { libc::getpid() } << 6);
            }
            let s = self.o.checksum_seed;
            self.write_int(f_out, s)?;
        } else {
            self.o.checksum_seed = self.read_int(f_in)?;
        }
        self.parse_checksum_choice(true)?;
        self.parse_compress_choice(true)?;
        let (xn, _) = self.parse_csum_name(None)?;
        self.cs.xattr_sum_num = xn;
        self.cs.xattr_sum_len = csum_len(xn, false);
        if self.o.write_batch != 0 && self.o.am_server == 0 {
            self.write_batch_shell_file()?;
        }
        self.init_flist();
        Ok(())
    }

    pub fn output_daemon_greeting(&mut self, f_out: i32, am_client: bool) -> R<()> {
        self.init_checksum_choices();
        let list = get_default_nno_list(&mut self.cs.valid_auth_checksums, 0, false);
        let pv = self.protocol_version;
        self.io_printf(f_out, &bfmt!("@RSYNCD: {}.{} {}\n", pv, 0, list))?;
        if am_client && self.debug_gte(crate::options::DEBUG_NSTR, 2) {
            let t = self.cs.valid_auth_checksums.type_;
            self.rprintf(FINFO, bfmt!("Client {} list (on client): {}\n", t, list));
        }
        Ok(())
    }

    /// negotiate_daemon_auth(): returns the chosen digest number (CSUM_MD4_OLD for the old md4).
    pub fn negotiate_daemon_auth(&mut self, f_out: i32, am_client: bool) -> R<i32> {
        let save = self.o.am_server;
        if !am_client {
            self.o.am_server = 1;
        }
        let mut md4_is_old = false;
        let tmpbuf: Bytes = match &self.compat.daemon_auth_choices {
            Some(c) => c.clone(),
            None => {
                md4_is_old = true;
                if self.protocol_version >= 30 { b"md5".to_vec() } else { b"md4".to_vec() }
            }
        };
        if am_client {
            let l = tmpbuf.len() as i32;
            let r = self.recv_negotiate_str(-1, NnoKind::Auth, tmpbuf, l);
            if let Err(e) = r {
                self.o.am_server = save;
                return Err(e);
            }
            if self.debug_gte(crate::options::DEBUG_NSTR, 1) {
                let i = self.cs.valid_auth_checksums.negotiated.unwrap();
                let (t, n) = (self.cs.valid_auth_checksums.type_, self.cs.valid_auth_checksums.list[i].name);
                self.rprintf(FINFO, bfmt!("Client negotiated {}: {}\n", t, n));
            }
        } else if !Self::parse_negotiate_str(&mut self.cs.valid_auth_checksums, &tmpbuf) {
            let list = get_default_nno_list(&mut self.cs.valid_auth_checksums, 0, true);
            self.io_printf(f_out, &bfmt!("@ERROR: your client does not support one of our daemon-auth checksums: {}\n", list))?;
            self.o.am_server = save;
            bail!(RERR_UNSUPPORTED);
        }
        self.o.am_server = save;
        let i = self.cs.valid_auth_checksums.negotiated.unwrap();
        let num = self.cs.valid_auth_checksums.list[i].num;
        if md4_is_old && num == CSUM_MD4 {
            return Ok(CSUM_MD4_OLD);
        }
        Ok(num)
    }

    /// The client's half of the daemon greeting: our list goes out, and the server's
    /// list (from its greeting) picks the digest.
    pub fn init_auth_nno_saw(&mut self) {
        let _ = get_default_nno_list(&mut self.cs.valid_auth_checksums, 0, false);
    }
}
