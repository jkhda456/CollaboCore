//! Shared definitions: rsync.h's constants, the error/exit type every fallible function returns,
//! and byte-string formatting (file names are bytes, not UTF-8).

use std::fmt;

pub type Bytes = Vec<u8>;

/// An exit in progress. rsync calls exit_cleanup() from deep inside its I/O; here the code
/// travels up as an `Err` to the top of the "process" (main, or a thread that stands in for a
/// forked child), which then runs the cleanup that exit_cleanup() would have run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub file: &'static str,
    pub line: u32,
    /// A negative line in rsync: the exit follows a MSG_ERROR_EXIT from the peer.
    pub quiet: bool,
    /// An _exit() that skips exit_cleanup() (the receiver's SIGUSR2 wrap-up).
    pub direct: bool,
}

pub type R<T> = Result<T, Exit>;

/// `xc!(code)` builds the Err of an exit_cleanup(code) at this place in the source.
#[macro_export]
macro_rules! xc {
    ($code:expr) => {
        $crate::core::Exit { code: $code, file: $crate::core::src_name(file!()), line: line!(), quiet: false, direct: false }
    };
}

/// `bail!(code)` returns from the current function with that exit.
#[macro_export]
macro_rules! bail {
    ($code:expr) => {
        return Err($crate::xc!($code))
    };
}

pub fn src_name(f: &'static str) -> &'static str {
    match f.rfind('/') {
        Some(i) => &f[i + 1..],
        None => f,
    }
}

// --- Byte strings inside format!: each byte becomes one char of a private-use block, so widths
// count bytes as C's printf does, and the bytes come back unchanged (see `fmt_bytes`).
const BYTE_BASE: u32 = 0x10FF00;

pub struct Bs<'a>(pub &'a [u8]);

impl fmt::Display for Bs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.width().is_none() && f.precision().is_none() {
            for &b in self.0 {
                fmt::Write::write_char(f, char::from_u32(BYTE_BASE + b as u32).unwrap())?;
            }
            return Ok(());
        }
        let mut s = String::with_capacity(self.0.len() * 4);
        let lim = f.precision().unwrap_or(usize::MAX);
        for &b in self.0.iter().take(lim) {
            s.push(char::from_u32(BYTE_BASE + b as u32).unwrap());
        }
        f.pad(&s)
    }
}

pub fn fmt_bytes(a: fmt::Arguments<'_>) -> Bytes {
    let s = match a.as_str() {
        Some(s) => return s.as_bytes().to_vec(),
        None => fmt::format(a),
    };
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        if (BYTE_BASE..=BYTE_BASE + 0xFF).contains(&u) {
            out.push((u - BYTE_BASE) as u8);
        } else {
            let mut b = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
        }
    }
    out
}

/// format! into bytes, with `Bs` arguments passed through raw.
#[macro_export]
macro_rules! bfmt {
    ($($arg:tt)*) => { $crate::core::fmt_bytes(format_args!($($arg)*)) };
}

pub fn strerror(e: i32) -> String {
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            return format!("Unknown error {}", e);
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_errno(e: i32) {
    unsafe { *libc::__errno_location() = e };
}

pub const MAXPATHLEN: usize = 4096;
pub const BIGPATHBUFLEN: usize = MAXPATHLEN + 1024;

pub const BLOCK_SIZE: i32 = 700;
pub const RSYNC_RSH_ENV: &str = "RSYNC_RSH";
pub const RSYNC_RSH_IO_ENV: &str = "RSYNC_RSH_IO";
pub const RSYNC_NAME: &str = "rsync";
pub const RSYNC_VERSION: &str = "3.5.2";
pub const LATEST_YEAR: &str = "2026";
pub const RSYNCD_SYSCONF: &str = "/etc/rsyncd.conf";
pub const RSYNCD_USERCONF: &str = "rsyncd.conf";
pub const RSYNC_PATH: &str = "rsync";
pub const RSYNC_RSH: &str = "ssh";
pub const NOBODY_USER: &str = "nobody";
pub const NOBODY_GROUP: &str = "nogroup";
pub const DEFAULT_LOCK_FILE: &str = "/var/run/rsyncd.lock";
pub const URL_PREFIX: &str = "rsync://";
pub const SYMLINK_PREFIX: &[u8] = b"/rsyncd-munged/";
pub const BACKUP_SUFFIX: &str = "~";
pub const CHAR_OFFSET: u32 = 0;

pub const XMIT_TOP_DIR: u32 = 1 << 0;
pub const XMIT_SAME_MODE: u32 = 1 << 1;
pub const XMIT_SAME_RDEV_PRE28: u32 = 1 << 2;
pub const XMIT_EXTENDED_FLAGS: u32 = 1 << 2;
pub const XMIT_SAME_UID: u32 = 1 << 3;
pub const XMIT_SAME_GID: u32 = 1 << 4;
pub const XMIT_SAME_NAME: u32 = 1 << 5;
pub const XMIT_LONG_NAME: u32 = 1 << 6;
pub const XMIT_SAME_TIME: u32 = 1 << 7;
pub const XMIT_SAME_RDEV_MAJOR: u32 = 1 << 8;
pub const XMIT_NO_CONTENT_DIR: u32 = 1 << 8;
pub const XMIT_HLINKED: u32 = 1 << 9;
pub const XMIT_SAME_DEV_PRE30: u32 = 1 << 10;
pub const XMIT_USER_NAME_FOLLOWS: u32 = 1 << 10;
pub const XMIT_RDEV_MINOR_8_PRE30: u32 = 1 << 11;
pub const XMIT_GROUP_NAME_FOLLOWS: u32 = 1 << 11;
pub const XMIT_HLINK_FIRST: u32 = 1 << 12;
pub const XMIT_IO_ERROR_ENDLIST: u32 = 1 << 12;
pub const XMIT_MOD_NSEC: u32 = 1 << 13;
pub const XMIT_SAME_ATIME: u32 = 1 << 14;
pub const XMIT_UNUSED_15: u32 = 1 << 15;
pub const XMIT_RESERVED_16: u32 = 1 << 16;
pub const XMIT_CRTIME_EQ_MTIME: u32 = 1 << 17;

pub const FLAG_TOP_DIR: u32 = 1 << 0;
pub const FLAG_OWNED_BY_US: u32 = 1 << 0;
pub const FLAG_FILE_SENT: u32 = 1 << 1;
pub const FLAG_DIR_CREATED: u32 = 1 << 1;
pub const FLAG_CONTENT_DIR: u32 = 1 << 2;
pub const FLAG_MOUNT_DIR: u32 = 1 << 3;
pub const FLAG_SKIP_HLINK: u32 = 1 << 3;
pub const FLAG_DUPLICATE: u32 = 1 << 4;
pub const FLAG_MISSING_DIR: u32 = 1 << 4;
pub const FLAG_HLINKED: u32 = 1 << 5;
pub const FLAG_HLINK_FIRST: u32 = 1 << 6;
pub const FLAG_IMPLIED_DIR: u32 = 1 << 6;
pub const FLAG_HLINK_LAST: u32 = 1 << 7;
pub const FLAG_HLINK_DONE: u32 = 1 << 8;
pub const FLAG_LENGTH64: u32 = 1 << 9;
pub const FLAG_SKIP_GROUP: u32 = 1 << 10;
pub const FLAG_TIME_FAILED: u32 = 1 << 11;
pub const FLAG_MOD_NSEC: u32 = 1 << 12;
pub const FLAG_GOT_DIR_FLIST: u32 = 1 << 13;
pub const FLAG_HLINK_WAIT: u32 = 1 << 14;
pub const FLAG_DIVERT_DIRS: u32 = 1 << 16;
pub const FLAG_PERHAPS_DIR: u32 = 1 << 17;

pub const GDL_IGNORE_FILTER_RULES: u32 = 1 << 0;
pub const GDL_PERHAPS_DIR: u32 = 1 << 1;

pub const PROTOCOL_VERSION: i32 = 33;
pub const SUBPROTOCOL_VERSION: i32 = 0;
pub const MIN_PROTOCOL_VERSION: i32 = 20;
pub const OLD_PROTOCOL_VERSION: i32 = 25;
pub const MAX_PROTOCOL_VERSION: i32 = 40;

pub const MIN_FILECNT_LOOKAHEAD: i32 = 1000;
pub const MAX_FILECNT_LOOKAHEAD: i32 = 10000;
pub const RSYNC_PORT: i32 = 873;

pub const SPARSE_WRITE_SIZE: usize = 1024;
pub const WRITE_SIZE: usize = 32 * 1024;
pub const CHUNK_SIZE: usize = 32 * 1024;
pub const MAX_MAP_SIZE: i32 = 256 * 1024;
pub const IO_BUFFER_SIZE: usize = 32 * 1024;
pub const MAX_BLOCK_SIZE: i32 = 1 << 17;
pub const OLD_MAX_BLOCK_SIZE: i32 = 1 << 29;

pub const MAX_WIRE_XATTR_COUNT: i32 = 65536;
pub const MAX_WIRE_XATTR_NAMELEN: i32 = 4096;
pub const MAX_WIRE_XATTR_DATALEN: i32 = 0x7fffffff;
pub const MAX_WIRE_ACL_COUNT: i32 = 65536;
pub const MAX_WIRE_NSEC: i32 = 999999999;
pub const MAX_WIRE_DEL_STAT: i32 = 1 << 28;

pub const IOERR_GENERAL: i32 = 1 << 0;
pub const IOERR_VANISHED: i32 = 1 << 1;
pub const IOERR_DEL_LIMIT: i32 = 1 << 2;
pub const IOERR_VALID_MASK: i32 = IOERR_GENERAL | IOERR_VANISHED | IOERR_DEL_LIMIT;

pub const MAX_ARGS: usize = 1000;
pub const MAX_BASIS_DIRS: usize = 20;
pub const MAX_SERVER_ARGS: usize = MAX_BASIS_DIRS * 2 + 100;

pub const COMPARE_DEST: i32 = 1;
pub const COPY_DEST: i32 = 2;
pub const LINK_DEST: i32 = 3;

pub const MPLEX_BASE: i32 = 7;

pub const NO_FILTERS: i32 = 0;
pub const SERVER_FILTERS: i32 = 1;
pub const ALL_FILTERS: i32 = 2;

pub const XFLG_FATAL_ERRORS: u32 = 1 << 0;
pub const XFLG_OLD_PREFIXES: u32 = 1 << 1;
pub const XFLG_ANCHORED2ABS: u32 = 1 << 2;
pub const XFLG_ABS_IF_SLASH: u32 = 1 << 3;
pub const XFLG_DIR2WILD3: u32 = 1 << 4;

pub const ATTRS_REPORT: i32 = 1 << 0;
pub const ATTRS_SKIP_MTIME: i32 = 1 << 1;
pub const ATTRS_ACCURATE_TIME: i32 = 1 << 2;
pub const ATTRS_SKIP_ATIME: i32 = 1 << 3;
pub const ATTRS_SKIP_CRTIME: i32 = 1 << 5;

pub const MSG_FLUSH: i32 = 2;
pub const FULL_FLUSH: i32 = 1;
pub const NORMAL_FLUSH: i32 = 0;

pub const PDIR_CREATE: i32 = 1;
pub const PDIR_DELETE: i32 = 0;

pub const FNAMECMP_BASIS_DIR_LOW: u8 = 0x00;
pub const FNAMECMP_BASIS_DIR_HIGH: u8 = 0x7F;
pub const FNAMECMP_FNAME: u8 = 0x80;
pub const FNAMECMP_PARTIAL_DIR: u8 = 0x81;
pub const FNAMECMP_BACKUP: u8 = 0x82;
pub const FNAMECMP_FUZZY: u8 = 0x83;

pub const ITEM_REPORT_ATIME: i32 = 1 << 0;
pub const ITEM_REPORT_CHANGE: i32 = 1 << 1;
pub const ITEM_REPORT_SIZE: i32 = 1 << 2;
pub const ITEM_REPORT_TIMEFAIL: i32 = 1 << 2;
pub const ITEM_REPORT_TIME: i32 = 1 << 3;
pub const ITEM_REPORT_PERMS: i32 = 1 << 4;
pub const ITEM_REPORT_OWNER: i32 = 1 << 5;
pub const ITEM_REPORT_GROUP: i32 = 1 << 6;
pub const ITEM_REPORT_ACL: i32 = 1 << 7;
pub const ITEM_REPORT_XATTR: i32 = 1 << 8;
pub const ITEM_REPORT_CRTIME: i32 = 1 << 10;
pub const ITEM_BASIS_TYPE_FOLLOWS: i32 = 1 << 11;
pub const ITEM_XNAME_FOLLOWS: i32 = 1 << 12;
pub const ITEM_IS_NEW: i32 = 1 << 13;
pub const ITEM_LOCAL_CHANGE: i32 = 1 << 14;
pub const ITEM_TRANSFER: i32 = 1 << 15;
pub const ITEM_MISSING_DATA: i32 = 1 << 16;
pub const ITEM_DELETED: i32 = 1 << 17;
pub const ITEM_MATCHED: i32 = 1 << 18;
pub const SIGNIFICANT_ITEM_FLAGS: i32 =
    !(ITEM_BASIS_TYPE_FOLLOWS | ITEM_XNAME_FOLLOWS | ITEM_LOCAL_CHANGE);

pub const CFN_KEEP_DOT_DIRS: i32 = 1 << 0;
pub const CFN_KEEP_TRAILING_SLASH: i32 = 1 << 1;
pub const CFN_DROP_TRAILING_DOT_DIR: i32 = 1 << 2;
pub const CFN_COLLAPSE_DOT_DOT_DIRS: i32 = 1 << 3;
pub const CFN_REFUSE_DOT_DOT_DIRS: i32 = 1 << 4;

pub const SP_DEFAULT: i32 = 0;
pub const SP_KEEP_DOT_DIRS: i32 = 1 << 0;

pub const CD_NORMAL: i32 = 0;
pub const CD_SKIP_CHDIR: i32 = 1;

// enum logcode
pub const FNONE: i32 = 0;
pub const FERROR_XFER: i32 = 1;
pub const FINFO: i32 = 2;
pub const FERROR: i32 = 3;
pub const FWARNING: i32 = 4;
pub const FERROR_SOCKET: i32 = 5;
pub const FLOG: i32 = 6;
pub const FERROR_UTF8: i32 = 8;
pub const FCLIENT: i32 = 7;

// enum msgcode
pub const MSG_DATA: i32 = 0;
pub const MSG_ERROR_XFER: i32 = FERROR_XFER;
pub const MSG_INFO: i32 = FINFO;
pub const MSG_ERROR: i32 = FERROR;
pub const MSG_WARNING: i32 = FWARNING;
pub const MSG_ERROR_SOCKET: i32 = FERROR_SOCKET;
pub const MSG_ERROR_UTF8: i32 = FERROR_UTF8;
pub const MSG_LOG: i32 = FLOG;
pub const MSG_CLIENT: i32 = FCLIENT;
pub const MSG_REDO: i32 = 9;
pub const MSG_STATS: i32 = 10;
pub const MSG_BLOCK_STATS: i32 = 11;
pub const MSG_IO_ERROR: i32 = 22;
pub const MSG_IO_TIMEOUT: i32 = 33;
pub const MSG_NOOP: i32 = 42;
pub const MSG_ERROR_EXIT: i32 = 86;
pub const MSG_SUCCESS: i32 = 100;
pub const MSG_DELETED: i32 = 101;
pub const MSG_NO_SEND: i32 = 102;

// enum filetype
pub const FT_UNSUPPORTED: i32 = 0;
pub const FT_REG: i32 = 1;
pub const FT_DIR: i32 = 2;
pub const FT_SYMLINK: i32 = 3;
pub const FT_SPECIAL: i32 = 4;
pub const FT_DEVICE: i32 = 5;

pub const NDX_DONE: i32 = -1;
pub const NDX_FLIST_EOF: i32 = -2;
pub const NDX_DEL_STATS: i32 = -3;
pub const NDX_FLIST_OFFSET: i32 = -101;

pub const DEL_NO_UID_WRITE: i32 = 1 << 0;
pub const DEL_RECURSE: i32 = 1 << 1;
pub const DEL_DIR_IS_EMPTY: i32 = 1 << 2;
pub const DEL_FOR_FILE: i32 = 1 << 3;
pub const DEL_FOR_DIR: i32 = 1 << 4;
pub const DEL_FOR_SYMLINK: i32 = 1 << 5;
pub const DEL_FOR_DEVICE: i32 = 1 << 6;
pub const DEL_FOR_SPECIAL: i32 = 1 << 7;
pub const DEL_FOR_BACKUP: i32 = 1 << 8;
pub const DEL_MAKE_ROOM: i32 =
    DEL_FOR_FILE | DEL_FOR_DIR | DEL_FOR_SYMLINK | DEL_FOR_DEVICE | DEL_FOR_SPECIAL;

pub const DR_SUCCESS: i32 = 0;
pub const DR_FAILURE: i32 = 1;
pub const DR_AT_LIMIT: i32 = 2;
pub const DR_NOT_EMPTY: i32 = 3;

pub const MKP_DROP_NAME: i32 = 1 << 0;
pub const MKP_SKIP_SLASH: i32 = 1 << 1;

pub const MSK_ALLOW_FLUSH: i32 = 1 << 0;
pub const MSK_ACTIVE_RECEIVER: i32 = 1 << 1;

pub const RERR_OK: i32 = 0;
pub const RERR_SYNTAX: i32 = 1;
pub const RERR_PROTOCOL: i32 = 2;
pub const RERR_FILESELECT: i32 = 3;
pub const RERR_UNSUPPORTED: i32 = 4;
pub const RERR_STARTCLIENT: i32 = 5;
pub const RERR_SOCKETIO: i32 = 10;
pub const RERR_FILEIO: i32 = 11;
pub const RERR_STREAMIO: i32 = 12;
pub const RERR_MESSAGEIO: i32 = 13;
pub const RERR_IPC: i32 = 14;
pub const RERR_CRASHED: i32 = 15;
pub const RERR_TERMINATED: i32 = 16;
pub const RERR_SIGNAL1: i32 = 19;
pub const RERR_SIGNAL: i32 = 20;
pub const RERR_WAITCHILD: i32 = 21;
pub const RERR_MALLOC: i32 = 22;
pub const RERR_PARTIAL: i32 = 23;
pub const RERR_VANISHED: i32 = 24;
pub const RERR_DEL_LIMIT: i32 = 25;
pub const RERR_TIMEOUT: i32 = 30;
pub const RERR_CONTIMEOUT: i32 = 35;
pub const RERR_CMD_FAILED: i32 = 124;
pub const RERR_CMD_KILLED: i32 = 125;
pub const RERR_CMD_RUN: i32 = 126;
pub const RERR_CMD_NOTFOUND: i32 = 127;

pub const CLVL_NOT_SPECIFIED: i32 = i32::MIN;
pub const CPRES_AUTO: i32 = -1;
pub const CPRES_NONE: i32 = 0;
pub const CPRES_ZLIB: i32 = 1;
pub const CPRES_ZLIBX: i32 = 2;
pub const CPRES_LZ4: i32 = 3;
pub const CPRES_ZSTD: i32 = 4;

pub const NSTR_CHECKSUM: i32 = 0;
pub const NSTR_COMPRESS: i32 = 1;

pub const ICB_EXPAND_OUT: i32 = 1 << 0;
pub const ICB_INCLUDE_BAD: i32 = 1 << 1;
pub const ICB_INCLUDE_INCOMPLETE: i32 = 1 << 2;
pub const ICB_CIRCULAR_OUT: i32 = 1 << 3;
pub const ICB_INIT: i32 = 1 << 4;

pub const IOBUF_KEEP_BUFS: i32 = 0;
pub const IOBUF_FREE_BUFS: i32 = 1;
pub const MPLX_SWITCHING: i32 = IOBUF_KEEP_BUFS;
pub const MPLX_ALL_DONE: i32 = IOBUF_FREE_BUFS;
pub const MPLX_TO_BUFFERED: i32 = 2;

pub const RL_EOL_NULLS: i32 = 1 << 0;
pub const RL_DUMP_COMMENTS: i32 = 1 << 1;
pub const RL_CONVERT: i32 = 1 << 2;

pub const NAME_IS_FILE: i32 = 0;
pub const NAME_IS_DIR: i32 = 1 << 0;
pub const NAME_IS_XATTR: i32 = 1 << 2;

pub const FILTRULE_WILD: u32 = 1 << 0;
pub const FILTRULE_WILD2: u32 = 1 << 1;
pub const FILTRULE_WILD2_PREFIX: u32 = 1 << 2;
pub const FILTRULE_WILD3_SUFFIX: u32 = 1 << 3;
pub const FILTRULE_ABS_PATH: u32 = 1 << 4;
pub const FILTRULE_INCLUDE: u32 = 1 << 5;
pub const FILTRULE_DIRECTORY: u32 = 1 << 6;
pub const FILTRULE_WORD_SPLIT: u32 = 1 << 7;
pub const FILTRULE_NO_INHERIT: u32 = 1 << 8;
pub const FILTRULE_NO_PREFIXES: u32 = 1 << 9;
pub const FILTRULE_MERGE_FILE: u32 = 1 << 10;
pub const FILTRULE_PERDIR_MERGE: u32 = 1 << 11;
pub const FILTRULE_EXCLUDE_SELF: u32 = 1 << 12;
pub const FILTRULE_FINISH_SETUP: u32 = 1 << 13;
pub const FILTRULE_NEGATE: u32 = 1 << 14;
pub const FILTRULE_CVS_IGNORE: u32 = 1 << 15;
pub const FILTRULE_SENDER_SIDE: u32 = 1 << 16;
pub const FILTRULE_RECEIVER_SIDE: u32 = 1 << 17;
pub const FILTRULE_CLEAR_LIST: u32 = 1 << 18;
pub const FILTRULE_PERISHABLE: u32 = 1 << 19;
pub const FILTRULE_XATTR: u32 = 1 << 20;
pub const FILTRULE_FROM_FILE: u32 = 1 << 21;
pub const FILTRULES_SIDES: u32 = FILTRULE_SENDER_SIDE | FILTRULE_RECEIVER_SIDE;

pub const SUMFLG_SAME_OFFSET: i16 = 1 << 0;

pub const ACCESSPERMS: u32 = 0o777;
pub const INITACCESSPERMS: u32 = 0o700;
pub const ALLPERMS: u32 = 0o7777;
pub const CHMOD_BITS: u32 = 0o7777;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
pub const S_IWUSR: u32 = 0o200;
pub const S_IRUSR: u32 = 0o400;
pub const S_IXUSR: u32 = 0o100;
pub const S_IWGRP: u32 = 0o020;
pub const S_IWOTH: u32 = 0o002;
pub const S_IRWXU: u32 = 0o700;

pub fn s_isdir(m: u32) -> bool { m & S_IFMT == S_IFDIR }
pub fn s_isreg(m: u32) -> bool { m & S_IFMT == S_IFREG }
pub fn s_islnk(m: u32) -> bool { m & S_IFMT == S_IFLNK }
pub fn s_isblk(m: u32) -> bool { m & S_IFMT == S_IFBLK }
pub fn s_ischr(m: u32) -> bool { m & S_IFMT == S_IFCHR }
pub fn s_issock(m: u32) -> bool { m & S_IFMT == S_IFSOCK }
pub fn s_isfifo(m: u32) -> bool { m & S_IFMT == S_IFIFO }
pub fn is_special(m: u32) -> bool { s_issock(m) || s_isfifo(m) }
pub fn is_device(m: u32) -> bool { s_ischr(m) || s_isblk(m) }

pub const MAX_DIGEST_LEN: usize = 64;
pub const MD4_DIGEST_LEN: usize = 16;
pub const MD5_DIGEST_LEN: usize = 16;
pub const SHA1_DIGEST_LEN: usize = 20;
pub const SHA256_DIGEST_LEN: usize = 32;
pub const SHA512_DIGEST_LEN: usize = 64;
pub const SUM_LENGTH: i32 = 16;
pub const SHORT_SUM_LENGTH: i32 = 2;
pub const BLOCKSUM_BIAS: i32 = 10;

#[inline]
pub fn bits_set(val: u32, bits: u32) -> bool { val & bits == bits }
#[inline]
pub fn bits_set_n_unset(val: u32, on: u32, off: u32) -> bool { val & (on | off) == on }

pub fn is_digit(c: u8) -> bool { c.is_ascii_digit() }

/// atoi(): leading space, optional sign, digits; garbage after is ignored.
pub fn atoi(s: &[u8]) -> i32 {
    atol(s) as i32
}

pub fn atol(s: &[u8]) -> i64 {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || (9..=13).contains(&s[i])) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.wrapping_mul(10).wrapping_add((s[i] - b'0') as i64);
        i += 1;
    }
    if neg { v.wrapping_neg() } else { v }
}

pub fn strncasecmp_eq(a: &[u8], b: &[u8], n: usize) -> bool {
    let a = &a[..a.len().min(n)];
    let b = &b[..b.len().min(n)];
    a.eq_ignore_ascii_case(b)
}

pub fn cstr(b: &[u8]) -> std::ffi::CString {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    std::ffi::CString::new(&b[..n]).unwrap()
}

/// The part of a C buffer up to its first NUL.
pub fn till_nul(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(n) => &b[..n],
        None => b,
    }
}
