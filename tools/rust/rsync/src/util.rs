//! util1.c, util2.c and lib/compat.c's number formatting.

use crate::core::*;
use crate::rs::Rs;
use crate::syscall::{zstat, Stat, AT_FDCWD};
use crate::{bail, bfmt};

/// get_number_separator(): ',' unless the locale's decimal point is a comma.
pub fn decimal_point() -> u8 {
    unsafe {
        let lc = libc::localeconv();
        if !lc.is_null() && !(*lc).decimal_point.is_null() {
            let c = *(*lc).decimal_point as u8;
            if c != 0 {
                return c;
            }
        }
    }
    b'.'
}

pub fn number_separator() -> u8 {
    if decimal_point() == b'.' { b',' } else { b'.' }
}

/// printf("%.*f") with the locale's decimal point.
pub fn fmt_f(v: f64, prec: usize) -> String {
    let s = format!("{:.*}", prec, v);
    let dp = decimal_point();
    if dp != b'.' {
        s.replace('.', &(dp as char).to_string())
    } else {
        s
    }
}

pub fn do_big_num(num: i64, human_flag: i32, fract: Option<&str>) -> String {
    let abs_num: u64 = if num < 0 { (num as u64).wrapping_neg() } else { num as u64 };
    if human_flag > 1 {
        let mult: u64 = if human_flag == 2 { 1000 } else { 1024 };
        let units = b"\0KMGTPE";
        let mut u = 0usize;
        let mut powi: u64 = 1;
        loop {
            if abs_num / mult < powi {
                break;
            }
            if u + 1 >= units.len() {
                break;
            }
            powi *= mult;
            u += 1;
        }
        if powi > 1 {
            let mut powj: u64 = 1;
            let mut precision = 2usize;
            while precision > 0 {
                powj *= 10;
                if abs_num / powi < powj {
                    break;
                }
                precision -= 1;
            }
            let unit = units[u] as char;
            let i = if mult == 1024 { "i" } else { "" };
            return format!("{}{}{}", fmt_f(num as f64 / powi as f64, precision), unit, i);
        }
    }
    let sep = number_separator() as char;
    let mut digits: Vec<char> = Vec::new();
    let mut n = abs_num;
    let mut len = 0;
    if n == 0 {
        digits.push('0');
    }
    while n > 0 {
        if human_flag != 0 {
            if len == 3 {
                digits.push(sep);
                len = 1;
            } else {
                len += 1;
            }
        }
        digits.push((b'0' + (n % 10) as u8) as char);
        n /= 10;
    }
    if num < 0 {
        digits.push('-');
    }
    let mut s: String = digits.into_iter().rev().collect();
    if let Some(f) = fract {
        s.push_str(f);
    }
    s
}

pub fn do_big_dnum(dnum: f64, human_flag: i32, decimal_digits: usize) -> String {
    let tmp = fmt_f(dnum, decimal_digits);
    if human_flag == 0 || (dnum < 1000.0 && dnum > -1000.0) {
        return tmp;
    }
    let b = tmp.as_bytes();
    let mut i = 1;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let fract = &tmp[i..];
    do_big_num(dnum as i64, human_flag, Some(fract))
}

pub fn permstring(mode: u32) -> [u8; 10] {
    let perm_map = b"rwxrwxrwx";
    let mut p = *b"----------";
    for i in 0..9 {
        if mode & (1 << i) != 0 {
            p[9 - i] = perm_map[8 - i];
        }
    }
    if mode & S_ISUID != 0 {
        p[3] = if mode & S_IXUSR != 0 { b's' } else { b'S' };
    }
    if mode & S_ISGID != 0 {
        p[6] = if mode & 0o010 != 0 { b's' } else { b'S' };
    }
    if mode & S_ISVTX != 0 {
        p[9] = if mode & 0o001 != 0 { b't' } else { b'T' };
    }
    if s_isdir(mode) {
        p[0] = b'd';
    } else if s_islnk(mode) {
        p[0] = b'l';
    } else if s_isblk(mode) {
        p[0] = b'b';
    } else if s_ischr(mode) {
        p[0] = b'c';
    } else if s_issock(mode) {
        p[0] = b's';
    } else if s_isfifo(mode) {
        p[0] = b'p';
    }
    p
}

pub fn set_nonblocking(fd: i32) {
    unsafe {
        let v = libc::fcntl(fd, libc::F_GETFL);
        if v != -1 && v & libc::O_NONBLOCK == 0 {
            libc::fcntl(fd, libc::F_SETFL, v | libc::O_NONBLOCK);
        }
    }
}

pub fn set_blocking(fd: i32) {
    unsafe {
        let v = libc::fcntl(fd, libc::F_GETFL);
        if v != -1 && v & libc::O_NONBLOCK != 0 {
            libc::fcntl(fd, libc::F_SETFL, v & !libc::O_NONBLOCK);
        }
    }
}

pub fn fd_pair() -> Option<[i32; 2]> {
    let mut fd = [0i32; 2];
    let r = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fd.as_mut_ptr()) };
    if r != 0 {
        return None;
    }
    set_nonblocking(fd[0]);
    set_nonblocking(fd[1]);
    Some(fd)
}

pub fn full_write(fd: i32, mut buf: &[u8]) -> isize {
    let mut total = 0isize;
    while !buf.is_empty() {
        let w = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if w < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return w;
        }
        total += w;
        buf = &buf[w as usize..];
    }
    total
}

fn safe_read_raw(fd: i32, buf: &mut [u8]) -> isize {
    if buf.is_empty() {
        return 0;
    }
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        return n;
    }
}

/// clean_fname(): returns the cleaned name.
pub fn clean_fname(name: &[u8], flags: i32) -> Option<Bytes> {
    let mut t: Vec<u8> = Vec::with_capacity(name.len() + 1);
    let f = name;
    let mut fi = 0usize;
    let mut limit = 0usize;
    let at = |i: usize| -> u8 { if i < f.len() { f[i] } else { 0 } };
    let dot_is_dot_dot = |i: usize| -> bool { at(i + 1) == b'.' && (at(i + 2) == b'/' || at(i + 2) == 0) };
    let anchored = at(0) == b'/';
    if anchored {
        t.push(b'/');
        fi = 1;
    } else if flags & CFN_KEEP_DOT_DIRS != 0 && at(0) == b'.' && at(1) == b'/' {
        t.extend_from_slice(b"./");
        fi = 2;
    } else if flags & CFN_REFUSE_DOT_DOT_DIRS != 0 && at(0) == b'.' && dot_is_dot_dot(0) {
        return None;
    }
    while at(fi) != 0 {
        if at(fi) == b'/' {
            fi += 1;
            continue;
        }
        if at(fi) == b'.' {
            if at(fi + 1) == b'/' && flags & CFN_KEEP_DOT_DIRS == 0 {
                fi += 2;
                continue;
            }
            if at(fi + 1) == 0 && flags & CFN_DROP_TRAILING_DOT_DIR != 0 {
                break;
            }
            if flags & (CFN_COLLAPSE_DOT_DOT_DIRS | CFN_REFUSE_DOT_DOT_DIRS) != 0 && dot_is_dot_dot(fi) {
                if flags & CFN_REFUSE_DOT_DOT_DIRS != 0 {
                    return None;
                }
                // s = t - 1
                let tl = t.len();
                if tl == 0 + 1 && anchored && tl >= 1 {
                    // s == name && anchored
                    fi += 2;
                    continue;
                }
                let mut s = tl as isize - 1;
                while s > limit as isize && t[(s - 1) as usize] != b'/' {
                    s -= 1;
                }
                if s != tl as isize - 1 && (s <= 0 || t[(s - 1) as usize] == b'/') {
                    let ns = if s <= 0 { 0 } else { s as usize };
                    t.truncate(ns);
                    fi += 2;
                    continue;
                }
                limit = tl + 2;
            }
        }
        while at(fi) != 0 {
            let c = at(fi);
            t.push(c);
            fi += 1;
            if c == b'/' {
                break;
            }
        }
    }
    let base = if anchored { 1 } else { 0 };
    if t.len() > base && *t.last().unwrap() == b'/' && flags & CFN_KEEP_TRAILING_SLASH == 0 {
        t.pop();
    }
    if t.is_empty() {
        t.push(b'.');
    }
    Some(t)
}

pub fn count_dir_elements(p: &[u8]) -> i32 {
    let mut cnt = 0;
    let mut new_component = true;
    let mut i = 0;
    let at = |i: usize| -> u8 { if i < p.len() { p[i] } else { 0 } };
    while i < p.len() {
        let c = p[i];
        i += 1;
        if c == b'/' {
            new_component = at(i) != b'.' || (at(i + 1) != b'/' && at(i + 1) != 0);
        } else if new_component {
            new_component = false;
            cnt += 1;
        }
    }
    cnt
}

pub fn pathjoin(p1: &[u8], p2: &[u8]) -> Bytes {
    let mut d = p1.to_vec();
    if d.is_empty() || *d.last().unwrap() != b'/' {
        d.push(b'/');
    }
    d.extend_from_slice(p2);
    d
}

pub fn strlower(s: &mut [u8]) {
    for c in s.iter_mut() {
        if *c & 0x80 == 0 && c.is_ascii_uppercase() {
            *c = c.to_ascii_lowercase();
        }
    }
}

pub fn unsafe_symlink(dest: &[u8], src: &[u8]) -> bool {
    if dest.is_empty() || dest[0] == b'/' {
        return true;
    }
    let mut d2 = dest;
    while d2.starts_with(b"../") {
        d2 = &d2[3..];
        while d2.first() == Some(&b'/') {
            d2 = &d2[1..];
        }
    }
    if d2.windows(4).any(|w| w == b"/../") {
        return true;
    }
    if dest.len() > 3 && dest.ends_with(b"/..") {
        return true;
    }
    let mut depth = 0i32;
    let comps = |s: &[u8]| -> (Vec<(usize, usize)>, usize) {
        let mut v = Vec::new();
        let mut start = 0usize;
        let mut i = 0usize;
        while i < s.len() {
            if s[i] == b'/' {
                v.push((start, i));
                while i + 1 < s.len() && s[i + 1] == b'/' {
                    i += 1;
                }
                start = i + 1;
            }
            i += 1;
        }
        (v, start)
    };
    let (sc, slast) = comps(src);
    for (a, _) in &sc {
        let name = &src[*a..];
        if name.first() == Some(&b'.') && (name.get(1) == Some(&b'/') || (name.get(1) == Some(&b'.') && name.get(2) == Some(&b'/'))) {
            if name.get(1) == Some(&b'.') {
                depth = 0;
            }
        } else {
            depth += 1;
        }
    }
    if &src[slast..] == b".." {
        depth = 0;
    }
    let (dc, dlast) = comps(dest);
    for (a, _) in &dc {
        let name = &dest[*a..];
        if name.first() == Some(&b'.') && (name.get(1) == Some(&b'/') || (name.get(1) == Some(&b'.') && name.get(2) == Some(&b'/'))) {
            if name.get(1) == Some(&b'.') {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
        } else {
            depth += 1;
        }
    }
    if &dest[dlast..] == b".." {
        depth -= 1;
    }
    depth < 0
}

pub fn timestring(t: i64) -> String {
    let tt = t as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::localtime_r(&tt, &mut tm) };
    if r.is_null() {
        return "(time out of range)".into();
    }
    format!(
        "{:4}/{:02}/{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

pub fn find_filename_suffix(fname: &[u8]) -> &[u8] {
    let mut fn_: &[u8] = fname;
    while !fn_.is_empty() && fn_[0] == b'.' {
        fn_ = &fn_[1..];
    }
    let mut fn_len = fn_.len();
    let had_tilde = if fn_len > 1 && fn_[fn_len - 1] == b'~' {
        fn_len -= 1;
        true
    } else {
        false
    };
    let mut suf: &[u8] = b"";
    let mut s = fn_len;
    while fn_len > 1 {
        loop {
            s -= 1;
            if fn_[s] == b'.' || s == 0 {
                break;
            }
        }
        if s == 0 {
            break;
        }
        let s_len = fn_len - s;
        fn_len = s;
        let ext = &fn_[s + 1..s + s_len];
        if s_len == 4 {
            if ext == b"bak" || ext == b"old" {
                continue;
            }
        } else if s_len == 5 {
            if ext == b"orig" {
                continue;
            }
        } else if s_len > 2 && had_tilde && fn_[s + 1] == b'~' && fn_[s + 2].is_ascii_digit() {
            continue;
        }
        suf = &fn_[s..s + s_len];
        if s_len == 1 {
            break;
        }
        if !fn_[s + 1..s + s_len].iter().all(|c| c.is_ascii_digit()) {
            return suf;
        }
        s = suf.as_ptr() as usize - fn_.as_ptr() as usize;
    }
    suf
}

const UNIT: u32 = 1 << 16;

pub fn fuzzy_distance(s1: &[u8], s2: &[u8], upperlimit: u32) -> u32 {
    let (len1, len2) = (s1.len() as u32, s2.len() as u32);
    let diff = if len1 > len2 { len1 - len2 } else { len2 - len1 };
    if diff as u64 * UNIT as u64 > upperlimit as u64 {
        return 0xFFFF * UNIT + 1;
    }
    if len1 == 0 || len2 == 0 {
        let s = if len1 == 0 { s2 } else { s1 };
        let cost: i32 = s.iter().map(|&c| c as i8 as i32).sum();
        return (s.len() as i32).wrapping_mul(UNIT as i32).wrapping_add(cost) as u32;
    }
    let mut a: Vec<u32> = (0..len2).map(|i| (i + 1) * UNIT).collect();
    for i1 in 0..len1 as usize {
        let mut diag = i1 as u32 * UNIT;
        let mut above = (i1 as u32 + 1) * UNIT;
        for i2 in 0..len2 as usize {
            let left = a[i2];
            let mut cost: i32 = s1[i1] as i32 - s2[i2] as i32;
            if cost != 0 {
                if cost < 0 {
                    cost = UNIT as i32 - cost;
                } else {
                    cost = UNIT as i32 + cost;
                }
            }
            let diag_inc = diag.wrapping_add(cost as u32);
            let left_inc = left + UNIT + s1[i1] as u32;
            let above_inc = above + UNIT + s2[i2] as u32;
            above = if left < above {
                if left_inc < diag_inc { left_inc } else { diag_inc }
            } else if above_inc < diag_inc {
                above_inc
            } else {
                diag_inc
            };
            a[i2] = above;
            diag = left;
        }
    }
    a[len2 as usize - 1]
}

/// bitbag: a growable bit set.
#[derive(Clone, Default)]
pub struct BitBag {
    bits: Vec<u64>,
}

impl BitBag {
    pub fn new(max: i32) -> Self {
        BitBag { bits: vec![0; (max.max(0) as usize + 63) / 64] }
    }
    pub fn set(&mut self, n: i32) {
        let n = n as usize;
        if n / 64 >= self.bits.len() {
            self.bits.resize(n / 64 + 1, 0);
        }
        self.bits[n / 64] |= 1 << (n % 64);
    }
    pub fn next_bit(&self, after: i32) -> i32 {
        let mut n = (after + 1) as usize;
        while n / 64 < self.bits.len() {
            let w = self.bits[n / 64] >> (n % 64);
            if w != 0 {
                return (n + w.trailing_zeros() as usize) as i32;
            }
            n = (n / 64 + 1) * 64;
        }
        -1
    }
}

/// conf_strtok(): split on whitespace & commas, or only commas if the string starts with one.
pub fn conf_tokens(s: &[u8]) -> Vec<Bytes> {
    let mut s = s;
    while s.first().map_or(false, |c| c.is_ascii_whitespace()) {
        s = &s[1..];
    }
    if s.first() == Some(&b',') {
        s = &s[1..];
        let mut out = Vec::new();
        for tok in s.split(|&c| c == b',') {
            let mut t = tok;
            while t.first().map_or(false, |c| c.is_ascii_whitespace()) {
                t = &t[1..];
            }
            while t.last().map_or(false, |c| c.is_ascii_whitespace()) {
                t = &t[..t.len() - 1];
            }
            if !t.is_empty() {
                out.push(t.to_vec());
            }
        }
        return out;
    }
    s.split(|&c| c == b' ' || c == b',' || c == b'\t' || c == b'\r' || c == b'\n')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_vec())
        .collect()
}

impl Rs {
    pub fn big_num(&self, n: i64) -> String {
        do_big_num(n, 0, None)
    }
    pub fn comma_num(&self, n: i64) -> String {
        do_big_num(n, (self.o.human_readable != 0) as i32, None)
    }
    pub fn human_num(&self, n: i64) -> String {
        do_big_num(n, self.o.human_readable, None)
    }
    pub fn comma_dnum(&self, d: f64, digits: usize) -> String {
        do_big_dnum(d, (self.o.human_readable != 0) as i32, digits)
    }
    pub fn human_dnum(&self, d: f64, digits: usize) -> String {
        do_big_dnum(d, self.o.human_readable, digits)
    }

    pub fn msleep(&mut self, t: i32) {
        std::thread::sleep(std::time::Duration::from_millis(t.max(0) as u64));
    }

    pub fn print_child_argv(&mut self, prefix: &str, cmd: &[Bytes]) {
        self.rprintf(FCLIENT, bfmt!("{} ", prefix));
        for a in cmd {
            let ok = a.iter().all(|&c| c.is_ascii_alphanumeric() || b",.-_=+@/".contains(&c));
            if !ok {
                self.rprintf(FCLIENT, bfmt!("\"{}\" ", Bs(a)));
            } else {
                self.rprintf(FCLIENT, bfmt!("{} ", Bs(a)));
            }
        }
        self.rprintf(FCLIENT, bfmt!(" ({} args)\n", cmd.len()));
    }

    /// set_times(): 0 success, 1 for a symlink whose time can't be set, -1 error.
    pub fn set_times(&mut self, fname: &[u8], st: &Stat) -> i32 {
        if self.debug_gte(crate::options::DEBUG_TIME, 1) {
            let (m, a) = (timestring(st.st_mtime as i64), timestring(st.st_atime as i64));
            self.rprintf(
                FINFO,
                bfmt!("set modtime, atime of {} to ({}) {}, ({}) {}\n", Bs(fname), st.st_mtime as i64, m, st.st_atime as i64, a),
            );
        }
        loop {
            match self.fs.times_step {
                0 => {
                    if self.do_utimensat_at(fname, st) == 0 {
                        return 0;
                    }
                    if errno() != libc::ENOSYS {
                        return -1;
                    }
                    self.fs.times_step += 1;
                }
                1 => {
                    self.fs.times_step += 1;
                    if self.o.omit_link_times == 0 {
                        self.o.omit_link_times = 1;
                        if s_islnk(st.st_mode as u32) {
                            return 1;
                        }
                    }
                }
                _ => {
                    if self.do_utimes(fname, st) == 0 {
                        return 0;
                    }
                    return -1;
                }
            }
        }
    }

    pub fn set_times_at(&mut self, dfd: i32, name: &[u8], st: &Stat) -> i32 {
        let r = self.do_utimensat_atfd(dfd, name, st);
        if r == 0 {
            return 0;
        }
        if errno() == libc::ENOSYS {
            return -2;
        }
        -1
    }

    /// make_path(): create the missing directories of fname.  Returns < 0 on error, or
    /// the number of directories created.
    pub fn make_path(&mut self, fname: &[u8], flags: i32) -> i32 {
        let mut f: &[u8] = fname;
        if flags & MKP_SKIP_SLASH != 0 {
            while f.first() == Some(&b'/') {
                f = &f[1..];
            }
        }
        while f.len() >= 2 && f[0] == b'.' && f[1] == b'/' {
            f = &f[2..];
        }
        let path: Bytes = if flags & MKP_DROP_NAME != 0 {
            match f.iter().rposition(|&b| b == b'/') {
                None | Some(0) => return 0,
                Some(e) => f[..e].to_vec(),
            }
        } else {
            f.to_vec()
        };
        let end = path.len();
        let mut ret = 0i32;
        // `p`: the length of the prefix being tried; None once a relative path ran out.
        let mut p: Option<usize> = Some(end);
        'outer: loop {
            let cur = p.unwrap();
            let made = if self.o.dry_run != 0 {
                let mut st = zstat();
                if self.do_stat(&path[..cur], &mut st) == 0 {
                    set_errno(if s_isdir(st.st_mode as u32) { libc::EEXIST } else { libc::ENOTDIR });
                }
                false
            } else {
                self.do_mkdir_at(&path[..cur], ACCESSPERMS) == 0
            };
            if made {
                ret += 1;
                break;
            }
            let e = errno();
            if e != libc::ENOENT {
                let mut st = zstat();
                if e != libc::EEXIST || (self.do_stat(&path[..cur], &mut st) == 0 && !s_isdir(st.st_mode as u32)) {
                    ret = -ret - 1;
                }
                break;
            }
            let mut q = cur;
            loop {
                if q == 0 {
                    p = None;
                    break 'outer;
                }
                q -= 1;
                if path[q] == b'/' {
                    p = Some(q);
                    if q == 0 {
                        break 'outer;
                    }
                    break;
                }
            }
        }
        while p != Some(end) {
            let start = match p {
                None => 0,
                Some(x) => x + 1,
            };
            let next = path[start.min(end)..].iter().position(|&b| b == b'/').map(|i| start + i).unwrap_or(end);
            p = Some(next);
            if ret < 0 {
                continue;
            }
            if self.do_mkdir_at(&path[..next], ACCESSPERMS) < 0 {
                ret = -ret - 1;
            } else {
                ret += 1;
            }
        }
        ret
    }

    fn unlink_and_reopen(&mut self, dest: &[u8], mut mode: u32) -> i32 {
        if self.robust_unlink(dest) != 0 && errno() != libc::ENOENT {
            let e = errno();
            let ff = self.full_fname(dest);
            self.rsyserr(FERROR_XFER, e, &bfmt!("unlink {}", Bs(&ff)));
            set_errno(e);
            return -1;
        }
        if self.o.preserve_xattrs != 0 {
            mode |= S_IWUSR;
        }
        mode &= 0o777;
        let fd = self.do_open_at(dest, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_EXCL, mode);
        if fd < 0 {
            let e = errno();
            let ff = self.full_fname(dest);
            self.rsyserr(FERROR_XFER, e, &bfmt!("open {}", Bs(&ff)));
            set_errno(e);
            return -1;
        }
        fd
    }

    /// copy_file(): 0 on success, -1 on error.
    pub fn copy_file(&mut self, source: &[u8], dest: &[u8], tmpfilefd: i32, mode: u32) -> i32 {
        let ifd;
        if self.secure_relpath_active() && !source.is_empty() && source[0] != b'/' {
            ifd = self.secure_relative_open(None, source, libc::O_RDONLY | libc::O_NOFOLLOW, 0);
        } else if self.secure_relpath_active() && source.first() == Some(&b'/') && !self.symlink_optout_allowed() {
            let save = self.fs.operator_path_resolve;
            self.fs.operator_path_resolve = true;
            let (dfd, leaf) = self.owner_walk_parent(source);
            self.fs.operator_path_resolve = save;
            if dfd < 0 {
                ifd = -1;
            } else {
                ifd = self.sys_openat(dfd, &leaf, libc::O_RDONLY | libc::O_NOFOLLOW, 0);
                let e = errno();
                unsafe { libc::close(dfd) };
                set_errno(e);
            }
        } else {
            ifd = self.do_open_nofollow(source, libc::O_RDONLY);
        }
        if ifd < 0 {
            let e = errno();
            let ff = self.full_fname(source);
            self.rsyserr(FERROR_XFER, e, &bfmt!("open {}", Bs(&ff)));
            set_errno(e);
            return -1;
        }
        let ofd = if tmpfilefd >= 0 {
            tmpfilefd
        } else {
            let o = self.unlink_and_reopen(dest, mode);
            if o < 0 {
                let e = errno();
                unsafe { libc::close(ifd) };
                set_errno(e);
                return -1;
            }
            o
        };
        let mut prealloc_len: i64 = 0;
        let mut offset: i64 = 0;
        if self.o.preallocate_files != 0 {
            let mut st = zstat();
            if self.do_fstat(ifd, &mut st) < 0 {
                let e = errno();
                let ff = self.full_fname(source);
                self.rsyserr(FWARNING, e, &bfmt!("fstat {}", Bs(&ff)));
            } else if st.st_size > 0 {
                prealloc_len = self.do_fallocate(ofd, 0, st.st_size as i64);
                if prealloc_len < 0 {
                    let e = errno();
                    let ff = self.full_fname(dest);
                    self.rsyserr(FWARNING, e, &bfmt!("do_fallocate {}", Bs(&ff)));
                }
            }
        }
        let mut buf = vec![0u8; 8 * 1024];
        let mut len;
        loop {
            len = safe_read_raw(ifd, &mut buf);
            if len <= 0 {
                break;
            }
            if full_write(ofd, &buf[..len as usize]) < 0 {
                let e = errno();
                let ff = self.full_fname(dest);
                self.rsyserr(FERROR_XFER, e, &bfmt!("write {}", Bs(&ff)));
                unsafe {
                    libc::close(ifd);
                    libc::close(ofd);
                }
                set_errno(e);
                return -1;
            }
            offset += len as i64;
        }
        if len < 0 {
            let e = errno();
            let ff = self.full_fname(source);
            self.rsyserr(FERROR_XFER, e, &bfmt!("read {}", Bs(&ff)));
            unsafe {
                libc::close(ifd);
                libc::close(ofd);
            }
            set_errno(e);
            return -1;
        }
        if offset < prealloc_len && self.do_ftruncate(ofd, offset) < 0 {
            let e = errno();
            let ff = self.full_fname(dest);
            self.rsyserr(FERROR_XFER, e, &bfmt!("ftruncate {}", Bs(&ff)));
        }
        if self.o.do_fsync != 0 && unsafe { libc::fsync(ofd) } < 0 {
            let e = errno();
            let ff = self.full_fname(dest);
            self.rsyserr(FERROR, e, &bfmt!("fsync failed on {}", Bs(&ff)));
            unsafe {
                libc::close(ofd);
                libc::close(ifd);
            }
            set_errno(e);
            return -1;
        }
        if self.o.preserve_xattrs != 0 {
            self.copy_xattrs(source, ifd, dest, ofd);
        }
        if unsafe { libc::close(ifd) } < 0 {
            let e = errno();
            let ff = self.full_fname(source);
            self.rsyserr(FWARNING, e, &bfmt!("close failed on {}", Bs(&ff)));
        }
        if unsafe { libc::close(ofd) } < 0 {
            let e = errno();
            let ff = self.full_fname(dest);
            self.rsyserr(FERROR_XFER, e, &bfmt!("close failed on {}", Bs(&ff)));
            set_errno(e);
            return -1;
        }
        0
    }

    pub fn robust_unlink(&mut self, fname: &[u8]) -> i32 {
        let rc = self.do_unlink_at(fname);
        if rc == 0 || errno() != libc::ETXTBSY {
            return rc;
        }
        let mut pos = fname.len().min(MAXPATHLEN - 1);
        while pos > 0 && fname[pos - 1] != b'/' {
            pos -= 1;
        }
        let mut path = fname[..pos].to_vec();
        path.extend_from_slice(b".rsync");
        if path.len() > MAXPATHLEN - 3 - 1 {
            set_errno(libc::ETXTBSY);
            return -1;
        }
        let start = self.robust_counter;
        let mut cand;
        loop {
            cand = path.clone();
            cand.extend_from_slice(format!("{:03}", self.robust_counter).as_bytes());
            self.robust_counter += 1;
            if self.robust_counter >= 1000 {
                self.robust_counter = 1;
            }
            let exists = self.sys_faccessat(AT_FDCWD, &cand, libc::F_OK, 0) == 0;
            if !exists || self.robust_counter == start {
                break;
            }
        }
        if self.info_gte(crate::options::INFO_MISC, 1) {
            self.rprintf(FWARNING, bfmt!("renaming {} to {} because of text busy\n", Bs(fname), Bs(&cand)));
        }
        if self.do_rename_at(fname, &cand) != 0 {
            set_errno(libc::ETXTBSY);
            return -1;
        }
        0
    }

    /// robust_rename(): 0 renamed, 1 copied across filesystems, -2 copy failed, -1 other errors.
    pub fn robust_rename(&mut self, from: &[u8], to: &[u8], partialptr: Option<&[u8]>, mode: u32, file_dirname: Option<Option<&[u8]>>) -> i32 {
        if std::ptr::eq(from, to) {
            return 0;
        }
        let mut to: Bytes = to.to_vec();
        let mut tries = 4;
        while tries > 0 {
            tries -= 1;
            let dn = file_dirname.unwrap_or(None);
            let ofd = if file_dirname.is_some() { self.held_dfd_for(from, dn) } else { -1 };
            let nfd = if file_dirname.is_some() { self.held_dfd_for(&to, dn) } else { -1 };
            let rr = if ofd >= 0 && nfd >= 0 {
                let os = from.iter().rposition(|&b| b == b'/').map_or(from, |s| &from[s + 1..]).to_vec();
                let ns = to.iter().rposition(|&b| b == b'/').map_or(&to[..], |s| &to[s + 1..]).to_vec();
                self.do_rename_atfd(ofd, &os, nfd, &ns)
            } else {
                self.do_rename_at(from, &to)
            };
            if rr == 0 {
                return 0;
            }
            match errno() {
                libc::ETXTBSY => {
                    if self.robust_unlink(&to) != 0 {
                        set_errno(libc::ETXTBSY);
                        return -1;
                    }
                    set_errno(libc::ETXTBSY);
                }
                libc::EXDEV => {
                    let save = self.fs.operator_path_resolve;
                    if let Some(pp) = partialptr {
                        if !self.handle_partial_dir(pp, PDIR_CREATE) {
                            return -2;
                        }
                        to = pp.to_vec();
                    }
                    if to.first() == Some(&b'/') {
                        self.fs.operator_path_resolve = true;
                    }
                    let rc = self.copy_file(from, &to, -1, mode);
                    self.fs.operator_path_resolve = save;
                    if rc != 0 {
                        return -2;
                    }
                    if from.first() == Some(&b'/') {
                        self.fs.operator_path_resolve = true;
                    }
                    self.do_unlink_at(from);
                    self.fs.operator_path_resolve = save;
                    return 1;
                }
                _ => return -1,
            }
        }
        -1
    }

    pub fn lock_range(&self, fd: i32, offset: i32, len: i32) -> bool {
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        lock.l_start = offset as _;
        lock.l_len = len as _;
        unsafe { libc::fcntl(fd, libc::F_SETLK, &lock) == 0 }
    }

    // ---- glob expansion (daemon & server args) ----
    fn glob_match(&mut self, arg: &[u8], ab: &mut Bytes, fb: &mut Option<Bytes>, out: &mut Vec<Bytes>) -> R<()> {
        let mut arg = arg;
        while arg.len() >= 2 && arg[0] == b'.' && arg[1] == b'/' {
            if fb.is_none() {
                *fb = Some(ab.clone());
            }
            ab.extend_from_slice(b"./");
            arg = &arg[2..];
        }
        let (comp, rest) = match arg.iter().position(|&b| b == b'/') {
            Some(s) => (&arg[..s], Some(&arg[s + 1..])),
            None => (arg, None),
        };
        if comp.iter().any(|&c| c == b'*' || c == b'?' || c == b'[') {
            let dir: Bytes = if ab.is_empty() { b".".to_vec() } else { ab.clone() };
            let names = match self.read_dir_names(&dir) {
                Some(n) => n,
                None => return Ok(()),
            };
            for dname in names {
                if dname == b"." || dname == b".." {
                    continue;
                }
                if !crate::wildmatch::wildmatch(comp, &dname) {
                    continue;
                }
                let (mut a2, mut f2) = (ab.clone(), fb.clone());
                self.call_glob_match(&dname, true, rest, &mut a2, &mut f2, out)?;
            }
        } else {
            let (mut a2, mut f2) = (ab.clone(), fb.clone());
            self.call_glob_match(comp, false, rest, &mut a2, &mut f2, out)?;
        }
        Ok(())
    }

    fn call_glob_match(&mut self, name: &[u8], from_glob: bool, arg: Option<&[u8]>, ab: &mut Bytes, fb: &mut Option<Bytes>, out: &mut Vec<Bytes>) -> R<()> {
        ab.extend_from_slice(name);
        if let Some(f) = fb.as_mut() {
            f.extend_from_slice(name);
        }
        if from_glob || arg.map_or(false, |_| !name.is_empty()) {
            let mut st = zstat();
            if self.do_stat(ab, &mut st) != 0 {
                return Ok(());
            }
            let is_dir = s_isdir(st.st_mode as u32);
            if arg.is_some() && !is_dir {
                return Ok(());
            }
            if self.daemon_filter_list_active() {
                let use_buf = fb.clone().unwrap_or_else(|| ab.clone());
                if self.check_daemon_filter(FLOG, &use_buf, is_dir) < 0 {
                    return Ok(());
                }
            }
        }
        if let Some(a) = arg {
            ab.push(b'/');
            if let Some(f) = fb.as_mut() {
                f.push(b'/');
            }
            self.glob_match(a, ab, fb, out)?;
        } else {
            out.push(ab.clone());
        }
        Ok(())
    }

    /// glob_expand(): appends the matches (or the arg itself) to argv.
    pub fn glob_expand(&mut self, arg: &[u8], argv: &mut Vec<Bytes>) -> R<bool> {
        let s = if self.sanitize_paths {
            self.sanitize_path(arg, Some(b""), 0, SP_KEEP_DOT_DIRS).unwrap_or_default()
        } else {
            clean_fname(arg, CFN_KEEP_DOT_DIRS | CFN_KEEP_TRAILING_SLASH | CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or_default()
        };
        let save = argv.len();
        let mut ab = Vec::new();
        let mut fb = None;
        let mut out = Vec::new();
        self.glob_match(&s, &mut ab, &mut fb, &mut out)?;
        argv.extend(out);
        if argv.len() == save {
            argv.push(s);
            return Ok(false);
        }
        Ok(true)
    }

    pub fn glob_expand_reset(&mut self) {}

    pub fn glob_expand_module(&mut self, base1: &[u8], arg: &[u8], argv: &mut Vec<Bytes>) -> R<()> {
        if arg.is_empty() {
            return Ok(());
        }
        let mut arg: &[u8] = arg;
        if arg.starts_with(base1) {
            arg = &arg[base1.len()..];
        }
        if self.o.protect_args != 0 {
            self.glob_expand(arg, argv)?;
            return Ok(());
        }
        let mut base = b" ".to_vec();
        base.extend_from_slice(base1);
        base.push(b'/');
        let mut s = arg;
        loop {
            match find_sub(s, &base) {
                Some(p) => {
                    self.glob_expand(&s[..p], argv)?;
                    s = &s[p + base.len()..];
                    if s.is_empty() {
                        break;
                    }
                }
                None => {
                    self.glob_expand(s, argv)?;
                    break;
                }
            }
        }
        Ok(())
    }

    /// The names in a directory (relative to our cwd), or None if it can't be opened.
    pub fn read_dir_names(&mut self, dir: &[u8]) -> Option<Vec<Bytes>> {
        let fd = self.sys_openat(AT_FDCWD, dir, libc::O_RDONLY | libc::O_DIRECTORY, 0);
        if fd < 0 {
            return None;
        }
        read_dir_fd(fd)
    }

    /// sanitize_path(): `rootdir` None means module_dir.
    pub fn sanitize_path(&self, p: &[u8], rootdir: Option<&[u8]>, depth: i32, flags: i32) -> Option<Bytes> {
        let mut depth = depth;
        let drop_dot_dirs = self.o.relative_paths == 0 || flags & SP_KEEP_DOT_DIRS == 0;
        let mut dest: Bytes = Vec::new();
        let mut p = p;
        if p.first() == Some(&b'/') {
            let rd: Bytes = match rootdir {
                Some(r) => r.to_vec(),
                None => self.module_dir.clone().unwrap_or_default(),
            };
            depth = 0;
            p = &p[1..];
            if !rd.is_empty() {
                dest.extend_from_slice(&rd);
                if rd.len() > 1 {
                    dest.push(b'/');
                }
            }
        }
        if dest.len() + p.len() + 2 >= MAXPATHLEN + 1 && false {
            return None;
        }
        let rlen = dest.len();
        if drop_dot_dirs {
            while p.len() >= 2 && p[0] == b'.' && p[1] == b'/' {
                p = &p[2..];
            }
        }
        let mut start = rlen;
        let at = |s: &[u8], i: usize| -> u8 { if i < s.len() { s[i] } else { 0 } };
        let mut i = 0usize;
        while i < p.len() {
            if p[i] == b'/' {
                i += 1;
                continue;
            }
            if drop_dot_dirs && p[i] == b'.' && (at(p, i + 1) == b'/' || at(p, i + 1) == 0) {
                i += 1;
                continue;
            }
            if p[i] == b'.' && at(p, i + 1) == b'.' && (at(p, i + 2) == b'/' || at(p, i + 2) == 0) {
                if depth <= 0 || dest.len() != start {
                    i += 2;
                    if dest.len() != start {
                        let mut sanp = dest.len() - 1;
                        while sanp > start && dest[sanp - 1] != b'/' {
                            sanp -= 1;
                        }
                        dest.truncate(sanp);
                    }
                    continue;
                }
                depth -= 1;
                start = dest.len() + 3;
            }
            while i < p.len() {
                let c = p[i];
                dest.push(c);
                i += 1;
                if c == b'/' {
                    break;
                }
            }
        }
        if dest.is_empty() {
            dest.push(b'.');
        }
        Some(dest)
    }

    pub fn normalize_path(&self, path: &[u8]) -> (Bytes, usize) {
        let full = if path.first() != Some(&b'/') {
            let mut c = self.fs.curr_dir.clone();
            c.push(b'/');
            c.extend_from_slice(path);
            c
        } else {
            path.to_vec()
        };
        let r = clean_fname(&full, CFN_COLLAPSE_DOT_DOT_DIRS | CFN_DROP_TRAILING_DOT_DIR).unwrap_or(full);
        let l = r.len();
        (r, l)
    }

    pub fn full_fname(&self, fname: &[u8]) -> Bytes {
        let (p1, p2): (Bytes, &[u8]) = if fname.first() == Some(&b'/') {
            (Vec::new(), b"")
        } else {
            let cd = &self.fs.curr_dir;
            let p1 = if self.module_dirlen <= cd.len() { cd[self.module_dirlen..].to_vec() } else { Vec::new() };
            let has = p1.iter().any(|&c| c != b'/');
            (p1, if has { b"/" } else { b"" })
        };
        let p1 = if p2.is_empty() && !p1.is_empty() && p1.iter().all(|&c| c == b'/') { p1 } else { p1 };
        let mut r = b"\"".to_vec();
        if !p2.is_empty() {
            r.extend_from_slice(&p1);
            r.extend_from_slice(p2);
        } else {
            r.extend_from_slice(&p1);
        }
        r.extend_from_slice(fname);
        r.push(b'"');
        if self.module_id >= 0 {
            r.extend_from_slice(b" (in ");
            r.extend_from_slice(&self.lp_name(self.module_id));
            r.push(b')');
        }
        r
    }

    pub fn partial_dir_fname(&mut self, fname: &[u8]) -> Option<Bytes> {
        let pd = self.o.partial_dir.clone()?;
        let mut t: Bytes = Vec::new();
        let fn_: &[u8] = match fname.iter().rposition(|&b| b == b'/') {
            Some(s) => {
                if pd.first() != Some(&b'/') {
                    t.extend_from_slice(&fname[..s + 1]);
                }
                &fname[s + 1..]
            }
            None => fname,
        };
        let j = pathjoin(&pd, fn_);
        if t.len() + j.len() >= MAXPATHLEN {
            return None;
        }
        t.extend_from_slice(&j);
        if self.daemon_filter_list_active() {
            let sl = t.iter().rposition(|&b| b == b'/').unwrap();
            if self.check_daemon_filter(FLOG, &t[..sl].to_vec(), true) < 0 {
                return None;
            }
            if self.check_daemon_filter(FLOG, &t.clone(), false) < 0 {
                return None;
            }
        }
        self.partial_fname = t.clone();
        Some(t)
    }

    /// handle_partial_dir(): only acts on the name partial_dir_fname() made.
    pub fn handle_partial_dir(&mut self, fname: &[u8], create: i32) -> bool {
        if fname != &self.partial_fname[..] || self.partial_fname.is_empty() {
            return true;
        }
        let pd_abs = self.o.partial_dir.as_ref().map_or(false, |p| p.first() == Some(&b'/'));
        if create == 0 && pd_abs {
            return true;
        }
        let pf = self.partial_fname.clone();
        let sl = match pf.iter().rposition(|&b| b == b'/') {
            Some(s) => s,
            None => return true,
        };
        let dir = pf[..sl].to_vec();
        self.fs.operator_path_resolve = true;
        let mut ok = true;
        if create != 0 {
            let mut st = zstat();
            let mut statret = self.do_lstat_at(&dir, &mut st);
            if statret == 0 && !s_isdir(st.st_mode as u32) {
                if self.do_unlink_at(&dir) < 0 {
                    ok = false;
                }
                statret = -1;
            }
            if ok && statret < 0 && self.do_mkdir_at(&dir, 0o700) < 0 {
                ok = false;
            }
        } else {
            self.do_rmdir_at(&dir);
        }
        self.fs.operator_path_resolve = false;
        ok
    }

    pub fn same_time(&self, f1_sec: i64, f1_nsec: u64, f2_sec: i64, f2_nsec: u64) -> bool {
        let mw = self.o.modify_window as i64;
        if mw == 0 {
            return f1_sec == f2_sec;
        }
        if mw < 0 {
            return f1_sec == f2_sec && f1_nsec == f2_nsec;
        }
        if f2_sec > f1_sec {
            return f2_sec - f1_sec <= mw;
        }
        f1_sec - f2_sec <= mw
    }

    pub fn sum_as_hex(&self, csum_type: i32, sum: &[u8], flist_csum: bool) -> Option<String> {
        let canonical = crate::checksum::canonical_checksum(csum_type);
        let sum_len = self.csum_len_for_type(csum_type, flist_csum);
        if canonical == 0 {
            return None;
        }
        let mut s = String::with_capacity(sum_len * 2);
        for k in 0..sum_len {
            let i = sum_len - 1 - k;
            let ndx = if canonical < 0 { sum_len - i - 1 } else { i };
            s.push_str(&format!("{:02x}", sum[ndx]));
        }
        Some(s)
    }

    /// my_alloc()'s --max-alloc check, for sizes that come from the peer.
    pub fn check_alloc(&mut self, num: usize, size: usize, file: &str, line: u32) -> R<()> {
        if size != 0 && num >= self.max_alloc / size {
            let w = self.who_am_i();
            let m = do_big_num(self.max_alloc as i64, 0, None);
            self.rprintf(
                FERROR,
                bfmt!("[{}] exceeded --max-alloc={} setting (file={}, line={})\n", w, m, file, line),
            );
            bail!(RERR_MALLOC);
        }
        Ok(())
    }
}

pub fn find_sub(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return if n.is_empty() { Some(0) } else { None };
    }
    h.windows(n.len()).position(|w| w == n)
}

/// All entry names of an open directory fd (closes it).
pub fn read_dir_fd(fd: i32) -> Option<Vec<Bytes>> {
    let d = unsafe { libc::fdopendir(fd) };
    if d.is_null() {
        unsafe { libc::close(fd) };
        return None;
    }
    let mut v = Vec::new();
    loop {
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) };
        v.push(name.to_bytes().to_vec());
    }
    unsafe { libc::closedir(d) };
    Some(v)
}
