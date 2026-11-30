//! loadparm.c and params.c: rsyncd.conf — the parameter table (daemon-parm.txt), the
//! lazily %VAR%-expanded accessors, and the config-file parser.

use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt};
use std::cell::RefCell;

pub const DEFAULT_DONT_COMPRESS: &str = "*.3g2 *.3gp *.7z *.aac *.ace *.apk *.avi *.bz2 *.deb *.dmg *.ear *.f4v *.flac *.flv *.gpg *.gz *.iso *.jar *.jpeg *.jpg *.lrz *.lz *.lz4 *.lzma *.lzo *.m1a *.m1v *.m2a *.m2ts *.m2v *.m4a *.m4b *.m4p *.m4r *.m4v *.mka *.mkv *.mov *.mp1 *.mp2 *.mp3 *.mp4 *.mpa *.mpeg *.mpg *.mpv *.mts *.odb *.odf *.odg *.odi *.odm *.odp *.ods *.odt *.oga *.ogg *.ogm *.ogv *.ogx *.opus *.otg *.oth *.otp *.ots *.ott *.oxt *.png *.qt *.rar *.rpm *.rz *.rzip *.spx *.squashfs *.sxc *.sxd *.sxg *.sxm *.sxw *.sz *.tbz *.tbz2 *.tgz *.tlz *.ts *.txz *.tzo *.vob *.war *.webm *.webp *.xz *.z *.zip *.zst";
pub const DEFAULT_LOCK_FILE: &str = "/var/run/rsyncd.lock";
const GLOBAL_NAME: &[u8] = b"global";
const UNSET: i32 = -1;

#[derive(Clone, Copy, PartialEq)]
enum Pt {
    Bool,
    Bool3,
    Integer,
    Path,
    Str,
    Enum,
}

#[derive(Clone, Copy, PartialEq)]
enum Pc {
    Global,
    Local,
}

enum Def {
    S(Option<&'static str>),
    I(i32),
}

struct Parm {
    label: &'static str,
    t: Pt,
    c: Pc,
    def: Def,
}

macro_rules! parms {
    ($( $idx:ident = ($label:expr, $t:ident, $c:ident, $def:expr) ),* $(,)?) => {
        #[allow(non_camel_case_types, dead_code)]
        #[derive(Clone, Copy)]
        #[repr(usize)]
        enum P { $($idx),* }
        static PARM_TABLE: &[Parm] = &[ $( Parm { label: $label, t: Pt::$t, c: Pc::$c, def: $def } ),* ];
    };
}

parms! {
    bind_address = ("address", Str, Global, Def::S(None)),
    daemon_chroot = ("daemon chroot", Str, Global, Def::S(None)),
    daemon_gid = ("daemon gid", Str, Global, Def::S(None)),
    daemon_uid = ("daemon uid", Str, Global, Def::S(None)),
    motd_file = ("motd file", Str, Global, Def::S(None)),
    pid_file = ("pid file", Str, Global, Def::S(None)),
    proxy_protocol_hosts = ("proxy protocol hosts", Str, Global, Def::S(None)),
    socket_options = ("socket options", Str, Global, Def::S(None)),
    listen_backlog = ("listen backlog", Integer, Global, Def::I(5)),
    rsync_port = ("port", Integer, Global, Def::I(0)),
    proxy_protocol = ("proxy protocol", Bool, Global, Def::I(0)),
    auth_digest = ("auth digest", Str, Local, Def::S(None)),
    auth_users = ("auth users", Str, Local, Def::S(None)),
    charset = ("charset", Str, Local, Def::S(None)),
    comment = ("comment", Str, Local, Def::S(None)),
    dont_compress = ("dont compress", Str, Local, Def::S(Some(DEFAULT_DONT_COMPRESS))),
    early_exec = ("early exec", Str, Local, Def::S(None)),
    exclude = ("exclude", Str, Local, Def::S(None)),
    exclude_from = ("exclude from", Str, Local, Def::S(None)),
    filter = ("filter", Str, Local, Def::S(None)),
    gid = ("gid", Str, Local, Def::S(None)),
    hosts_allow = ("hosts allow", Str, Local, Def::S(None)),
    hosts_deny = ("hosts deny", Str, Local, Def::S(None)),
    include = ("include", Str, Local, Def::S(None)),
    include_from = ("include from", Str, Local, Def::S(None)),
    incoming_chmod = ("incoming chmod", Str, Local, Def::S(None)),
    lock_file = ("lock file", Str, Local, Def::S(Some(DEFAULT_LOCK_FILE))),
    log_file = ("log file", Str, Local, Def::S(None)),
    log_format = ("log format", Str, Local, Def::S(Some("%o %h [%a] %m (%u) %f %l"))),
    name = ("name", Str, Local, Def::S(None)),
    name_converter = ("name converter", Str, Local, Def::S(None)),
    outgoing_chmod = ("outgoing chmod", Str, Local, Def::S(None)),
    postxfer_exec = ("post-xfer exec", Str, Local, Def::S(None)),
    prexfer_exec = ("pre-xfer exec", Str, Local, Def::S(None)),
    refuse_options = ("refuse options", Str, Local, Def::S(None)),
    secrets_file = ("secrets file", Str, Local, Def::S(None)),
    syslog_tag = ("syslog tag", Str, Local, Def::S(Some("rsyncd"))),
    uid = ("uid", Str, Local, Def::S(None)),
    path = ("path", Path, Local, Def::S(None)),
    temp_dir = ("temp dir", Path, Local, Def::S(None)),
    max_connections = ("max connections", Integer, Local, Def::I(0)),
    max_verbosity = ("max verbosity", Integer, Local, Def::I(1)),
    timeout = ("timeout", Integer, Local, Def::I(0)),
    syslog_facility = ("syslog facility", Enum, Local, Def::I(libc::LOG_DAEMON)),
    fake_super = ("fake super", Bool, Local, Def::I(0)),
    forward_lookup = ("forward lookup", Bool, Local, Def::I(1)),
    ignore_errors = ("ignore errors", Bool, Local, Def::I(0)),
    ignore_nonreadable = ("ignore nonreadable", Bool, Local, Def::I(0)),
    insecure_links = ("insecure links", Bool, Local, Def::I(0)),
    list = ("list", Bool, Local, Def::I(1)),
    read_only = ("read only", Bool, Local, Def::I(1)),
    reverse_lookup = ("reverse lookup", Bool, Local, Def::I(1)),
    strict_modes = ("strict modes", Bool, Local, Def::I(1)),
    transfer_logging = ("transfer logging", Bool, Local, Def::I(0)),
    write_only = ("write only", Bool, Local, Def::I(0)),
    munge_symlinks = ("munge symlinks", Bool3, Local, Def::I(UNSET)),
    numeric_ids = ("numeric ids", Bool3, Local, Def::I(UNSET)),
    open_noatime = ("open noatime", Bool3, Local, Def::I(UNSET)),
    use_chroot = ("use chroot", Bool3, Local, Def::I(UNSET)),
}

const SYSLOG_FACILITIES: &[(i32, &str)] = &[
    (libc::LOG_AUTH, "auth"),
    (libc::LOG_AUTHPRIV, "authpriv"),
    (libc::LOG_CRON, "cron"),
    (libc::LOG_DAEMON, "daemon"),
    (libc::LOG_FTP, "ftp"),
    (libc::LOG_KERN, "kern"),
    (libc::LOG_LPR, "lpr"),
    (libc::LOG_MAIL, "mail"),
    (libc::LOG_NEWS, "news"),
    (libc::LOG_AUTH, "security"),
    (libc::LOG_SYSLOG, "syslog"),
    (libc::LOG_USER, "user"),
    (libc::LOG_UUCP, "uucp"),
    (libc::LOG_LOCAL0, "local0"),
    (libc::LOG_LOCAL1, "local1"),
    (libc::LOG_LOCAL2, "local2"),
    (libc::LOG_LOCAL3, "local3"),
    (libc::LOG_LOCAL4, "local4"),
    (libc::LOG_LOCAL5, "local5"),
    (libc::LOG_LOCAL6, "local6"),
    (libc::LOG_LOCAL7, "local7"),
];

/// A string value with its "already %VAR%-expanded" flag (the C `foo_EXP`).
#[derive(Clone, Debug)]
struct SVal {
    v: Option<Bytes>,
    exp: bool,
}

#[derive(Clone, Debug)]
enum Val {
    S(RefCell<SVal>),
    I(i32),
}

type Vars = Vec<Val>;

fn defaults() -> Vars {
    PARM_TABLE
        .iter()
        .map(|p| match p.def {
            Def::S(s) => Val::S(RefCell::new(SVal { v: s.map(|x| x.as_bytes().to_vec()), exp: false })),
            Def::I(i) => Val::I(i),
        })
        .collect()
}

#[derive(Clone)]
pub struct LpState {
    vars: Vars,
    vars_stack: Vec<Vars>,
    sections: Vec<Vars>,
    section_index: i32,
    in_global: bool,
}

impl Default for LpState {
    fn default() -> Self {
        LpState { vars: defaults(), vars_stack: Vec::new(), sections: Vec::new(), section_index: -1, in_global: true }
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// strwiEQ(): case-insensitive and blind to whitespace.
fn strwi_eq(a: &[u8], b: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && is_space(a[i]) {
            i += 1;
        }
        while j < b.len() && is_space(b[j]) {
            j += 1;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        if a[i].to_ascii_uppercase() != b[j].to_ascii_uppercase() {
            break;
        }
        i += 1;
        j += 1;
    }
    a.get(i) == b.get(j)
}

fn shell_unsafe_value(v: &[u8]) -> bool {
    v.iter().any(|&c| b"'\"`$\\;&|<>()*?[]# !~{}".contains(&c) || c < 0x20 || c == 0x7f)
}

const SHELL_UNQUOTED: i32 = 0;
const SHELL_SINGLE_QUOTED: i32 = 1;
const SHELL_DOUBLE_QUOTED: i32 = 2;

fn expand_vars_shell_escape(val: &[u8], qc: i32) -> Bytes {
    let mut r = Vec::with_capacity(val.len() + 8);
    if qc != SHELL_SINGLE_QUOTED {
        r.push(b'\'');
    }
    for &c in val {
        if qc == SHELL_DOUBLE_QUOTED && b"\\\"`$".contains(&c) {
            r.push(b'\\');
            r.push(c);
        } else if c == b'\'' {
            r.extend_from_slice(b"'\\''");
        } else {
            r.push(c);
        }
    }
    if qc != SHELL_SINGLE_QUOTED {
        r.push(b'\'');
    }
    r
}

pub enum ExpandErr {
    /// "refusing to run shell hook: %VAR% holds a shell metacharacter"
    Unsafe(Bytes),
    Overflow,
}

/// expand_vars(): %VAR% from the environment (RSYNC_* values shell-quoted for hooks).
pub fn expand_vars(s: &[u8], shell_escape: bool) -> Result<Bytes, ExpandErr> {
    if !s.contains(&b'%') {
        return Ok(s.to_vec());
    }
    let mut bufsize: isize = s.len() as isize + 2048;
    let mut out: Bytes = Vec::with_capacity(bufsize as usize);
    let mut qc = SHELL_UNQUOTED;
    let mut escaped_char = false;
    let mut f = 0usize;
    while bufsize > 0 && f < s.len() {
        if s[f] == b'%' && f + 1 < s.len() && s[f + 1].is_ascii_uppercase() {
            if let Some(p) = s[f + 1..].iter().position(|&c| c == b'%') {
                let percent = f + 1 + p;
                if ((percent - f) as isize) < bufsize {
                    let name = &s[f + 1..percent];
                    let val = std::env::var_os(std::ffi::OsStr::new(&*String::from_utf8_lossy(name)));
                    if let Some(val) = val {
                        use std::os::unix::ffi::OsStrExt;
                        let mut v = val.as_bytes().to_vec();
                        if shell_escape && name.starts_with(b"RSYNC_") {
                            if shell_unsafe_value(&v) {
                                return Err(ExpandErr::Unsafe(name.to_vec()));
                            }
                            v = expand_vars_shell_escape(&v, qc);
                        }
                        if v.len() as isize > bufsize {
                            out.extend_from_slice(&v[..bufsize as usize]);
                            break;
                        }
                        bufsize -= v.len() as isize;
                        out.extend_from_slice(&v);
                        f = percent + 1;
                        continue;
                    }
                }
            }
        }
        if shell_escape {
            let c = s[f];
            if qc == SHELL_SINGLE_QUOTED {
                if c == b'\'' {
                    qc = SHELL_UNQUOTED;
                }
            } else if escaped_char {
                escaped_char = false;
            } else if c == b'\\' {
                escaped_char = true;
            } else if qc == SHELL_DOUBLE_QUOTED {
                if c == b'"' {
                    qc = SHELL_UNQUOTED;
                }
            } else if c == b'\'' {
                qc = SHELL_SINGLE_QUOTED;
            } else if c == b'"' {
                qc = SHELL_DOUBLE_QUOTED;
            }
        }
        out.push(s[f]);
        f += 1;
        bufsize -= 1;
    }
    if f < s.len() {
        return Err(ExpandErr::Overflow);
    }
    Ok(out)
}

fn map_parameter_quiet(name: &[u8]) -> Option<usize> {
    if name.first() == Some(&b'-') {
        return None;
    }
    PARM_TABLE.iter().position(|p| strwi_eq(p.label.as_bytes(), name))
}

/// A config file read as a getc() stream (EOF and NUL both end it).
struct Stream {
    d: Bytes,
    p: usize,
}

impl Stream {
    fn getc(&mut self) -> i32 {
        if self.p >= self.d.len() {
            return -1;
        }
        let c = self.d[self.p];
        self.p += 1;
        c as i32
    }
    fn eat_whitespace(&mut self) -> i32 {
        loop {
            let c = self.getc();
            if !(c >= 0 && is_space(c as u8) && c != b'\n' as i32) {
                return c;
            }
        }
    }
    fn eat_comment(&mut self) -> i32 {
        loop {
            let c = self.getc();
            if !(c != b'\n' as i32 && c > 0) {
                return c;
            }
        }
    }
}

fn isspace_c(c: i32) -> bool {
    c >= 0 && is_space(c as u8)
}

fn continuation(line: &[u8], pos: usize) -> i32 {
    let mut p = pos as isize - 1;
    while p >= 0 && is_space(line[p as usize]) {
        p -= 1;
    }
    if p >= 0 && line[p as usize] == b'\\' {
        p as i32
    } else {
        -1
    }
}

/// Which function a section header goes to (C's sfunc; None stops at the first one).
#[derive(Clone, Copy, PartialEq)]
enum SFunc {
    None,
    DoSection,
}

impl Rs {
    // ---- accessors ----

    fn lp_val(&self, p: P, i: i32) -> &Val {
        let ix = p as usize;
        if PARM_TABLE[ix].c == Pc::Local && i >= 0 && (i as usize) < self.lp.sections.len() {
            let v = &self.lp.sections[i as usize][ix];
            if let Val::S(c) = v {
                if c.borrow().v.is_none() {
                    return &self.lp.vars[ix];
                }
            }
            return v;
        }
        &self.lp.vars[ix]
    }

    fn lp_str(&self, p: P, i: i32) -> Bytes {
        match self.lp_val(p, i) {
            Val::S(c) => {
                let mut s = c.borrow_mut();
                if !s.exp {
                    if let Some(v) = s.v.take() {
                        match expand_vars(&v, false) {
                            Ok(x) => s.v = Some(x),
                            Err(_) => {
                                // C prints "Overflowed buf in expand_vars()" and exits RERR_MALLOC.
                                eprintln!("Overflowed buf in expand_vars() trying to expand: {}", String::from_utf8_lossy(&v));
                                std::process::exit(RERR_MALLOC);
                            }
                        }
                    }
                    s.exp = true;
                }
                s.v.clone().unwrap_or_default()
            }
            Val::I(_) => Vec::new(),
        }
    }

    /// The FN_LOCAL_STRING_SHELL accessors (hook commands): RSYNC_* values are quoted.
    fn lp_str_shell(&mut self, p: P, i: i32) -> R<Bytes> {
        let r = match self.lp_val(p, i) {
            Val::S(c) => {
                let mut s = c.borrow_mut();
                if !s.exp {
                    if let Some(v) = s.v.take() {
                        match expand_vars(&v, true) {
                            Ok(x) => s.v = Some(x),
                            Err(e) => {
                                s.v = Some(v);
                                return Err(match e {
                                    ExpandErr::Unsafe(name) => {
                                        drop(s);
                                        self.rprintf(FLOG, bfmt!("refusing to run shell hook: %{}% holds a shell metacharacter\n", Bs(&name)));
                                        crate::xc!(RERR_UNSUPPORTED)
                                    }
                                    ExpandErr::Overflow => {
                                        drop(s);
                                        self.rprintf(FLOG, b"Overflowed buf in expand_vars()\n".to_vec());
                                        crate::xc!(RERR_MALLOC)
                                    }
                                });
                            }
                        }
                    }
                    s.exp = true;
                }
                s.v.clone().unwrap_or_default()
            }
            Val::I(_) => Vec::new(),
        };
        Ok(r)
    }

    fn lp_int(&self, p: P, i: i32) -> i32 {
        match self.lp_val(p, i) {
            Val::I(v) => *v,
            _ => 0,
        }
    }
}

macro_rules! lp_global_str { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&self) -> Bytes { self.lp_str(P::$p, -1) })* } }; }
macro_rules! lp_global_int { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&self) -> i32 { self.lp_int(P::$p, -1) })* } }; }
macro_rules! lp_local_str { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&self, i: i32) -> Bytes { self.lp_str(P::$p, i) })* } }; }
macro_rules! lp_local_shell { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&mut self, i: i32) -> R<Bytes> { self.lp_str_shell(P::$p, i) })* } }; }
macro_rules! lp_local_int { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&self, i: i32) -> i32 { self.lp_int(P::$p, i) })* } }; }
macro_rules! lp_local_bool { ($($f:ident => $p:ident),*) => { impl Rs { $(pub fn $f(&self, i: i32) -> bool { self.lp_int(P::$p, i) != 0 })* } }; }

lp_global_str!(lp_bind_address => bind_address, lp_daemon_chroot => daemon_chroot, lp_daemon_gid => daemon_gid,
    lp_daemon_uid => daemon_uid, lp_motd_file => motd_file, lp_pid_file => pid_file,
    lp_proxy_protocol_hosts => proxy_protocol_hosts, lp_socket_options => socket_options);
lp_global_int!(lp_listen_backlog => listen_backlog, lp_rsync_port => rsync_port);
lp_local_str!(lp_auth_digest => auth_digest, lp_auth_users => auth_users, lp_charset => charset, lp_comment => comment,
    lp_dont_compress => dont_compress, lp_exclude => exclude, lp_exclude_from => exclude_from, lp_filter => filter,
    lp_gid => gid, lp_hosts_allow => hosts_allow, lp_hosts_deny => hosts_deny, lp_include => include,
    lp_include_from => include_from, lp_incoming_chmod => incoming_chmod, lp_lock_file => lock_file,
    lp_log_file => log_file, lp_log_format => log_format, lp_name => name, lp_outgoing_chmod => outgoing_chmod,
    lp_refuse_options => refuse_options, lp_secrets_file => secrets_file, lp_syslog_tag => syslog_tag, lp_uid => uid,
    lp_path => path, lp_temp_dir => temp_dir);
lp_local_shell!(lp_early_exec => early_exec, lp_name_converter => name_converter, lp_postxfer_exec => postxfer_exec,
    lp_prexfer_exec => prexfer_exec);
lp_local_int!(lp_max_connections => max_connections, lp_max_verbosity => max_verbosity, lp_timeout => timeout,
    lp_syslog_facility => syslog_facility,
    // The BOOL3 ones: 1 yes, 0 no, -1 unset.
    lp_munge_symlinks => munge_symlinks, lp_numeric_ids => numeric_ids, lp_open_noatime => open_noatime,
    lp_use_chroot => use_chroot);
lp_local_bool!(lp_fake_super => fake_super, lp_forward_lookup => forward_lookup, lp_ignore_errors => ignore_errors,
    lp_ignore_nonreadable => ignore_nonreadable, lp_insecure_links => insecure_links, lp_list => list,
    lp_read_only => read_only, lp_reverse_lookup => reverse_lookup, lp_strict_modes => strict_modes,
    lp_transfer_logging => transfer_logging, lp_write_only => write_only);

impl Rs {
    pub fn lp_proxy_protocol(&self) -> bool {
        self.lp_int(P::proxy_protocol, -1) != 0
    }

    pub fn reset_daemon_vars(&mut self) {
        self.lp.vars = defaults();
    }

    fn map_parameter(&mut self, name: &[u8]) -> Option<usize> {
        let r = map_parameter_quiet(name);
        if r.is_none() && name.first() != Some(&b'-') {
            self.rprintf(FLOG, bfmt!("Unknown Parameter encountered: \"{}\"\n", Bs(name)));
        }
        r
    }

    fn set_boolean(&mut self, value: &[u8], allow_unset: bool) -> Option<i32> {
        if strwi_eq(value, b"yes") || strwi_eq(value, b"true") || strwi_eq(value, b"1") {
            Some(1)
        } else if strwi_eq(value, b"no") || strwi_eq(value, b"false") || strwi_eq(value, b"0") {
            Some(0)
        } else if allow_unset && (strwi_eq(value, b"unset") || strwi_eq(value, b"-1")) {
            Some(UNSET)
        } else {
            self.rprintf(FLOG, bfmt!("Badly formed boolean in configuration file: \"{}\".\n", Bs(value)));
            None
        }
    }

    fn do_parameter(&mut self, name: &[u8], value: &[u8]) -> R<bool> {
        let pn = match self.map_parameter(name) {
            Some(p) => p,
            None => {
                self.rprintf(FLOG, bfmt!("IGNORING unknown parameter \"{}\"\n", Bs(name)));
                return Ok(true);
            }
        };
        let parm = &PARM_TABLE[pn];
        if !self.lp.in_global && parm.c == Pc::Global {
            self.rprintf(FLOG, bfmt!("Global parameter {} found in module section!\n", Bs(name)));
            return Ok(true);
        }
        let t = parm.t;
        let value: Bytes = match t {
            Pt::Path | Pt::Str => value.to_vec(),
            _ => match expand_vars(value, false) {
                Ok(v) => v,
                Err(_) => {
                    self.rprintf(FLOG, bfmt!("Overflowed buf in expand_vars() trying to expand: {}\n", Bs(value)));
                    bail!(RERR_MALLOC);
                }
            },
        };
        let newv: Option<Val> = match t {
            Pt::Bool => self.set_boolean(&value, false).map(Val::I),
            Pt::Bool3 => self.set_boolean(&value, true).map(Val::I),
            Pt::Integer => Some(Val::I(atoi(&value))),
            Pt::Path => {
                let mut v = value.clone();
                while v.len() > 1 && v.last() == Some(&b'/') {
                    v.pop();
                }
                Some(Val::S(RefCell::new(SVal { v: Some(v), exp: false })))
            }
            Pt::Str => Some(Val::S(RefCell::new(SVal { v: Some(value.clone()), exp: false }))),
            Pt::Enum => match SYSLOG_FACILITIES.iter().find(|(_, n)| n.as_bytes().eq_ignore_ascii_case(&value)) {
                Some((v, _)) => Some(Val::I(*v)),
                None => {
                    let n = atoi(&value);
                    if n > 0 {
                        Some(Val::I(n))
                    } else {
                        None
                    }
                }
            },
        };
        if let Some(v) = newv {
            if self.lp.in_global {
                // The _EXP flag goes with the value: a string set here is not expanded yet.
                self.lp.vars[pn] = v;
            } else {
                let si = self.lp.section_index as usize;
                self.lp.sections[si][pn] = v;
            }
        }
        Ok(true)
    }

    fn getsectionbyname(&self, name: &[u8]) -> i32 {
        for i in (0..self.lp.sections.len()).rev() {
            let n = match &self.lp.sections[i][P::name as usize] {
                Val::S(c) => c.borrow().v.clone(),
                _ => None,
            };
            match n {
                Some(n) if strwi_eq(&n, name) => return i as i32,
                _ => {}
            }
        }
        -1
    }

    fn add_a_section(&mut self, name: &[u8]) -> i32 {
        let i = self.getsectionbyname(name);
        if i >= 0 {
            return i;
        }
        let mut s = self.lp.vars.clone();
        s[P::name as usize] = Val::S(RefCell::new(SVal { v: Some(name.to_vec()), exp: false }));
        self.lp.sections.push(s);
        (self.lp.sections.len() - 1) as i32
    }

    fn do_section(&mut self, name: &[u8]) -> R<bool> {
        if name.first() == Some(&b']') {
            self.lp.in_global = true;
            let d = &name[1..];
            if d == b"push" {
                self.lp.vars_stack.push(self.lp.vars.clone());
            } else if d == b"pop" || d == b"reset" {
                let v = match self.lp.vars_stack.last() {
                    Some(v) => v.clone(),
                    None => return Ok(false),
                };
                self.lp.vars = v;
                if d[0] == b'p' {
                    self.lp.vars_stack.pop();
                }
            } else {
                return Ok(false);
            }
            return Ok(true);
        }
        let isglobal = strwi_eq(name, GLOBAL_NAME);
        if self.lp.in_global && !isglobal && self.lp.sections.is_empty() {
            self.set_dparams(false);
        }
        self.lp.in_global = isglobal;
        if isglobal {
            return Ok(true);
        }
        if name.contains(&b'/') {
            self.rprintf(FLOG, bfmt!("Warning: invalid section name in configuration file: {}\n", Bs(name)));
            return Ok(false);
        }
        self.lp.section_index = self.add_a_section(name);
        Ok(true)
    }

    /// lp_load(): read the config file (only its global part when globals_only).
    pub fn lp_load(&mut self, fname: &[u8], globals_only: bool) -> R<i32> {
        self.lp.in_global = true;
        self.reset_daemon_vars();
        self.lp.section_index = -1;
        self.pm_process(fname, if globals_only { SFunc::None } else { SFunc::DoSection })
    }

    pub fn set_dparams(&mut self, syntax_check_only: bool) -> bool {
        let list = self.o.dparam_list.clone();
        for p in &list {
            let eq = match p.iter().position(|&c| c == b'=') {
                Some(e) => e,
                None => continue,
            };
            let name = &p[..eq];
            if syntax_check_only {
                if map_parameter_quiet(name).is_none() {
                    if name.first() != Some(&b'-') {
                        self.rprintf(FLOG, bfmt!("Unknown Parameter encountered: \"{}\"\n", Bs(name)));
                    }
                    self.rprintf(FERROR, bfmt!("Unknown parameter \"{}\"\n", Bs(name)));
                    return false;
                }
            } else {
                let mut v = &p[eq + 1..];
                while let Some(&c) = v.first() {
                    if !is_space(c) {
                        break;
                    }
                    v = &v[1..];
                }
                if let Err(e) = self.do_parameter(name, v) {
                    self.set_pending_exit(e);
                }
            }
        }
        true
    }

    pub fn lp_num_modules(&self) -> i32 {
        self.lp.sections.len() as i32
    }

    pub fn lp_number(&self, name: &[u8]) -> i32 {
        for i in (0..self.lp.sections.len() as i32).rev() {
            if self.lp_name(i) == name {
                return i;
            }
        }
        -1
    }

    // ---- params.c ----

    fn sfunc(&mut self, sf: SFunc, name: &[u8]) -> R<bool> {
        match sf {
            SFunc::DoSection => self.do_section(name),
            SFunc::None => Ok(true),
        }
    }

    fn pm_section(&mut self, inp: &mut Stream, sf: SFunc) -> R<bool> {
        let func = "params.c:Section() -";
        let mut buf: Bytes = Vec::new();
        let mut end = 0usize;
        let mut c = inp.eat_whitespace();
        while c > 0 {
            match c as u8 {
                b']' => {
                    buf.truncate(end);
                    if end == 0 {
                        self.rprintf(FLOG, bfmt!("{} Empty section name in config file.\n", func));
                        return Ok(false);
                    }
                    if !self.sfunc(sf, &buf)? {
                        return Ok(false);
                    }
                    inp.eat_comment();
                    return Ok(true);
                }
                b'\n' => {
                    let i = continuation(&buf, buf.len());
                    if i < 0 {
                        buf.truncate(end);
                        self.rprintf(FLOG, bfmt!("{} Badly formed line in config file: {}\n", func, Bs(&buf)));
                        return Ok(false);
                    }
                    let i = i as usize;
                    buf.truncate(i);
                    end = if i > 0 && buf[i - 1] == b' ' { i - 1 } else { i };
                    c = inp.getc();
                }
                _ => {
                    if isspace_c(c) {
                        buf.truncate(end);
                        buf.push(b' ');
                        c = inp.eat_whitespace();
                    } else {
                        buf.push(c as u8);
                        end = buf.len();
                        c = inp.getc();
                    }
                }
            }
        }
        buf.truncate(end.min(buf.len()));
        self.rprintf(FLOG, bfmt!("{} Unexpected EOF in the config file: {}\n", func, Bs(&buf)));
        Ok(false)
    }

    /// Parameter(): returns pfunc's result (directives: 0/1/2 as include_config()).
    fn pm_parameter(&mut self, inp: &mut Stream, sf: SFunc, directive: bool, mut c: i32) -> R<i32> {
        let func = "params.c:Parameter() -";
        let mut buf: Bytes = Vec::new();
        let mut end = 0usize;
        let mut vstart = 0usize;
        while vstart == 0 {
            match c {
                61 /* '=' */ => {
                    if end == 0 {
                        self.rprintf(FLOG, bfmt!("{} Invalid parameter name in config file.\n", func));
                        return Ok(0);
                    }
                    buf.truncate(end);
                    buf.push(0);
                    end += 1;
                    vstart = end;
                    c = inp.eat_whitespace();
                }
                10 /* '\n' */ => {
                    let i = continuation(&buf, buf.len());
                    if i < 0 {
                        buf.truncate(end);
                        self.rprintf(FLOG, bfmt!("{} Ignoring badly formed line in config file: {}\n", func, Bs(&buf)));
                        return Ok(1);
                    }
                    let i = i as usize;
                    buf.truncate(i);
                    end = if i > 0 && buf[i - 1] == b' ' { i - 1 } else { i };
                    c = inp.getc();
                }
                0 | -1 => {
                    self.rprintf(FLOG, bfmt!("{} Unexpected end-of-file at: {}\n", func, Bs(&buf)));
                    return Ok(1);
                }
                _ => {
                    if (c == b' ' as i32 || c == b'\t' as i32) && buf.first() == Some(&b'&') {
                        buf.truncate(end);
                        buf.push(0);
                        end += 1;
                        vstart = end;
                        c = inp.eat_whitespace();
                        if c == b'=' as i32 {
                            c = inp.eat_whitespace();
                        }
                        continue;
                    }
                    if isspace_c(c) {
                        buf.truncate(end);
                        buf.push(b' ');
                        c = inp.eat_whitespace();
                    } else {
                        buf.push(c as u8);
                        end = buf.len();
                        c = inp.getc();
                    }
                }
            }
        }
        while c > 0 {
            match c as u8 {
                b'\r' => c = inp.getc(),
                b'\n' => {
                    let i = continuation(&buf, buf.len());
                    if i < 0 {
                        c = 0;
                    } else {
                        let mut e = i as isize;
                        while e >= 0 && is_space(buf[e as usize]) {
                            e -= 1;
                        }
                        // C: end = that offset (the value then continues at the '\\').
                        end = e.max(0) as usize;
                        buf.truncate(i as usize);
                        c = inp.getc();
                    }
                }
                ch => {
                    buf.push(ch);
                    if !is_space(ch) {
                        end = buf.len();
                    }
                    c = inp.getc();
                }
            }
        }
        buf.truncate(end.max(vstart));
        let name = buf[..vstart - 1].to_vec();
        let value = buf[vstart..].to_vec();
        if directive {
            return self.parse_directives(&name, &value, sf);
        }
        Ok(if self.do_parameter(&name, &value)? { 1 } else { 0 })
    }

    fn include_config(&mut self, include: &[u8], manage_globals: bool, sf: SFunc) -> R<i32> {
        let mut sb = crate::syscall::zstat();
        if self.do_stat(include, &mut sb) < 0 {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("unable to stat config file \"{}\"", Bs(include)));
            return Ok(0);
        }
        let m = sb.st_mode as u32;
        let ret;
        let push = |me: &mut Rs, d: &[u8]| -> R<()> {
            if manage_globals && sf != SFunc::None {
                me.sfunc(sf, d)?;
            }
            Ok(())
        };
        if s_isreg(m) {
            push(self, b"]push")?;
            ret = self.pm_process(include, sf)?;
            push(self, b"]pop")?;
        } else if s_isdir(m) {
            let pat: &[u8] = if manage_globals { b"*.conf" } else { b"*.inc" };
            let rd = match std::fs::read_dir(std::ffi::OsStr::new(&*String::from_utf8_lossy(include))) {
                Ok(r) => r,
                Err(e) => {
                    self.rsyserr(FLOG, e.raw_os_error().unwrap_or(0), &bfmt!("unable to open config dir \"{}\"", Bs(include)));
                    return Ok(0);
                }
            };
            let mut list: Vec<Bytes> = Vec::new();
            for d in rd.flatten() {
                use std::os::unix::ffi::OsStrExt;
                let n = d.file_name().as_bytes().to_vec();
                if !crate::wildmatch::wildmatch(pat, &n) {
                    continue;
                }
                list.push(crate::util::pathjoin(include, &n));
            }
            if list.is_empty() {
                return Ok(1);
            }
            list.sort();
            let mut r = 1;
            for (j, f) in list.iter().enumerate() {
                push(self, if j == 0 { b"]push" } else { b"]reset" })?;
                r = self.pm_process(f, sf)?;
                if r != 1 {
                    break;
                }
            }
            push(self, b"]pop")?;
            ret = r;
        } else {
            ret = 0;
        }
        Ok(ret)
    }

    fn parse_directives(&mut self, name: &[u8], val: &[u8], sf: SFunc) -> R<i32> {
        if name.eq_ignore_ascii_case(b"&include") {
            return self.include_config(val, true, sf);
        }
        if name.eq_ignore_ascii_case(b"&merge") {
            return self.include_config(val, false, sf);
        }
        self.rprintf(FLOG, bfmt!("Unknown directive: {}.\n", Bs(name)));
        Ok(0)
    }

    fn pm_parse(&mut self, inp: &mut Stream, sf: SFunc) -> R<i32> {
        let mut c = inp.eat_whitespace();
        while c > 0 {
            match c as u8 {
                b'\n' => c = inp.eat_whitespace(),
                b';' | b'#' => c = inp.eat_comment(),
                b'[' => {
                    if sf == SFunc::None {
                        return Ok(2);
                    }
                    if !self.pm_section(inp, sf)? {
                        return Ok(0);
                    }
                    c = inp.eat_whitespace();
                }
                b'\\' => c = inp.eat_whitespace(),
                b'&' => {
                    let r = self.pm_parameter(inp, sf, true, c)?;
                    if r != 1 {
                        return Ok(r);
                    }
                    c = inp.eat_whitespace();
                }
                _ => {
                    if self.pm_parameter(inp, sf, false, c)? == 0 {
                        return Ok(0);
                    }
                    c = inp.eat_whitespace();
                }
            }
        }
        Ok(1)
    }

    fn pm_process(&mut self, fname: &[u8], sf: SFunc) -> R<i32> {
        if fname.is_empty() {
            self.rprintf(FLOG, b"params.c:OpenConfFile() - No config filename specified.\n".to_vec());
            return Ok(0);
        }
        let fd = self.open_no_attacker_symlinks(fname, libc::O_RDONLY, 0);
        if fd < 0 {
            let e = errno();
            self.rsyserr(FLOG, e, &bfmt!("unable to open config file \"{}\"", Bs(fname)));
            return Ok(0);
        }
        let mut d = Vec::new();
        {
            use std::io::Read;
            use std::os::unix::io::FromRawFd;
            let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
            let _ = f.read_to_end(&mut d);
        }
        let mut s = Stream { d, p: 0 };
        let r = self.pm_parse(&mut s, sf)?;
        if r == 0 {
            self.rprintf(FLOG, b"params.c:pm_process() - Failed.  Error returned from params.c:parse().\n".to_vec());
            return Ok(0);
        }
        Ok(r)
    }
}
