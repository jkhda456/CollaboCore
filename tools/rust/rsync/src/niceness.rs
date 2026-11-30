//! niceness.c: --nice (CPU and I/O priority, for this side and the remote one).

use crate::core::*;
use crate::options::*;
use crate::rs::Rs;
use crate::bfmt;

const PRIORITY_UNSET: i32 = -100;
const DEFAULT_NICE: i32 = 19;

const IO_PRIORITY_NONE: i32 = 0;
const IO_PRIORITY_REALTIME: i32 = 1;
const IO_PRIORITY_BEST_EFFORT: i32 = 2;
const IO_PRIORITY_IDLE: i32 = 3;

#[derive(Clone, Copy)]
struct Setting {
    cpu: i32,
    io_class: i32,
    io_data: i32,
}

const UNSET: Setting = Setting { cpu: PRIORITY_UNSET, io_class: PRIORITY_UNSET, io_data: 0 };
const DEFAULT: Setting = Setting { cpu: DEFAULT_NICE, io_class: IO_PRIORITY_IDLE, io_data: 0 };

#[derive(Clone, Copy)]
pub struct NiceState {
    local: Setting,
    remote: Setting,
}

impl Default for NiceState {
    fn default() -> Self {
        NiceState { local: UNSET, remote: UNSET }
    }
}

fn token_equal(s: &[u8], word: &str) -> bool {
    s.len() == word.len() && s.iter().zip(word.bytes()).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

fn parse_io_priority(s: &[u8], set: &mut Setting) -> bool {
    if token_equal(s, "none") {
        set.io_class = IO_PRIORITY_NONE;
    } else if token_equal(s, "idle") {
        set.io_class = IO_PRIORITY_IDLE;
    } else if s.len() == 4 && s[2] == b'_' && (b'0'..=b'7').contains(&s[3]) && (token_equal(&s[..2], "rt") || token_equal(&s[..2], "be")) {
        set.io_class = if s[0].to_ascii_lowercase() == b'r' { IO_PRIORITY_REALTIME } else { IO_PRIORITY_BEST_EFFORT };
        set.io_data = (s[3] - b'0') as i32;
        return true;
    } else {
        return false;
    }
    set.io_data = 0;
    true
}

fn parse_priority(s: &[u8], set: &mut Setting) -> bool {
    *set = UNSET;
    if parse_io_priority(s, set) {
        return true;
    }
    let first = s.first().copied().unwrap_or(0);
    if !first.is_ascii_digit() && !((first == b'+' || first == b'-') && s.len() > 1 && s[1].is_ascii_digit()) {
        return false;
    }
    // strtol(): an optional sign and the digits.
    let mut i = if first == b'+' || first == b'-' { 1 } else { 0 };
    let ds = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == ds || i - ds > 18 {
        return false;
    }
    let mut v: i64 = std::str::from_utf8(&s[ds..i]).unwrap().parse().unwrap();
    if first == b'-' {
        v = -v;
    }
    if !(-20..=19).contains(&v) {
        return false;
    }
    set.cpu = v as i32;
    if i == s.len() {
        return true;
    }
    if s[i] != b'/' || i + 1 == s.len() {
        return false;
    }
    parse_io_priority(&s[i + 1..], set)
}

fn parse_target(s: &[u8]) -> Option<(bool, bool)> {
    if token_equal(s, "local") {
        Some((true, false))
    } else if token_equal(s, "remote") {
        Some((false, true))
    } else if token_equal(s, "all") {
        Some((true, true))
    } else {
        None
    }
}

fn merge(dest: &mut Setting, src: &Setting) {
    if src.cpu != PRIORITY_UNSET {
        dest.cpu = src.cpu;
    }
    if src.io_class != PRIORITY_UNSET {
        dest.io_class = src.io_class;
        dest.io_data = src.io_data;
    }
}

fn io_priority_name(class: i32, data: i32) -> String {
    match class {
        IO_PRIORITY_NONE => "none".into(),
        IO_PRIORITY_REALTIME => format!("rt_{}", data),
        IO_PRIORITY_BEST_EFFORT => format!("be_{}", data),
        IO_PRIORITY_IDLE => "idle".into(),
        _ => "unknown".into(),
    }
}

impl Rs {
    pub fn niceness_reset(&mut self) {
        self.nice = NiceState::default();
    }

    pub fn niceness_use_remote(&mut self) {
        self.nice.local = self.nice.remote;
        self.nice.remote = UNSET;
    }

    pub fn niceness_parse(&mut self, arg: &[u8]) -> bool {
        let mut parsed = self.nice;
        if arg.is_empty() {
            return false;
        }
        let mut s = 0usize;
        while s < arg.len() {
            let end = arg[s..].iter().position(|&c| c == b',').map_or(arg.len(), |p| s + p);
            if end == s {
                return false;
            }
            let part = &arg[s..end];
            let mut set = UNSET;
            let (local, remote);
            if let Some(c) = part.iter().position(|&ch| ch == b':') {
                match parse_target(&part[..c]) {
                    Some((l, r)) if parse_priority(&part[c + 1..], &mut set) => {
                        local = l;
                        remote = r;
                    }
                    _ => return false,
                }
            } else if let Some((l, r)) = parse_target(part) {
                local = l;
                remote = r;
                set = DEFAULT;
            } else if parse_priority(part, &mut set) {
                local = true;
                remote = true;
            } else {
                return false;
            }
            if local {
                merge(&mut parsed.local, &set);
            }
            if remote {
                merge(&mut parsed.remote, &set);
            }
            if end < arg.len() {
                s = end + 1;
                if s == arg.len() {
                    return false;
                }
            } else {
                s = end;
            }
        }
        self.nice = parsed;
        true
    }

    pub fn niceness_remote_option(&self) -> Option<Bytes> {
        let s = &self.nice.remote;
        if s.cpu == PRIORITY_UNSET && s.io_class == PRIORITY_UNSET {
            return None;
        }
        let io = io_priority_name(s.io_class, s.io_data);
        Some(
            if s.cpu != PRIORITY_UNSET && s.io_class != PRIORITY_UNSET {
                format!("--nice=local:{}/{}", s.cpu, io)
            } else if s.cpu != PRIORITY_UNSET {
                format!("--nice=local:{}", s.cpu)
            } else {
                format!("--nice=local:{}", io)
            }
            .into_bytes(),
        )
    }

    pub fn niceness_check_daemon_request(&self, err_buf: &mut Bytes) -> bool {
        let s = &self.nice.local;
        if s.cpu != PRIORITY_UNSET && s.cpu != DEFAULT_NICE {
            *err_buf = b"daemon clients may only request CPU nice 19\n".to_vec();
            return false;
        }
        if s.io_class != PRIORITY_UNSET && s.io_class != IO_PRIORITY_IDLE {
            *err_buf = b"daemon clients may only request idle I/O priority\n".to_vec();
            return false;
        }
        true
    }

    fn process_role(&self) -> &'static str {
        if self.o.am_daemon != 0 {
            "daemon"
        } else if self.o.am_server != 0 {
            "server"
        } else {
            "client"
        }
    }

    fn apply_cpu_priority(&mut self, prio: i32) -> bool {
        if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, prio) } < 0 {
            let e = errno();
            let r = self.process_role();
            self.rsyserr(FWARNING, e, &bfmt!("failed to set {} CPU priority to {}", r, prio));
            return false;
        }
        if self.debug_gte(DEBUG_CMD, 1) {
            let r = self.process_role();
            self.rprintf(FINFO, bfmt!("set {} CPU priority to {}\n", r, prio));
        }
        true
    }

    fn apply_io_priority(&mut self, class: i32, data: i32) {
        let name = io_priority_name(class, data);
        // linux/ioprio.h: IOPRIO_CLASS_{NONE,RT,BE,IDLE} = 0..3, IOPRIO_WHO_PROCESS = 1.
        let kclass: libc::c_long = match class {
            IO_PRIORITY_NONE => 0,
            IO_PRIORITY_REALTIME => 1,
            IO_PRIORITY_BEST_EFFORT => 2,
            IO_PRIORITY_IDLE => 3,
            _ => return,
        };
        let r = unsafe { libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_long, 0 as libc::c_long, (kclass << 13) | data as libc::c_long) };
        if r < 0 {
            let e = errno();
            let role = self.process_role();
            self.rsyserr(FWARNING, e, &bfmt!("failed to set {} I/O priority to {}", role, name));
        } else if self.debug_gte(DEBUG_CMD, 1) {
            let role = self.process_role();
            self.rprintf(FINFO, bfmt!("set {} I/O priority to {}\n", role, name));
        }
    }

    pub fn niceness_apply(&mut self) {
        let s = self.nice.local;
        self.nice.local = UNSET;
        let mut cpu_applied = true;
        if s.cpu != PRIORITY_UNSET {
            cpu_applied = self.apply_cpu_priority(s.cpu);
        }
        if s.io_class != PRIORITY_UNSET {
            if self.o.am_daemon != 0 && s.cpu != PRIORITY_UNSET && s.io_class == IO_PRIORITY_NONE && !cpu_applied {
                self.rprintf(FWARNING, b"not resetting daemon I/O priority because the CPU priority change failed\n".to_vec());
                return;
            }
            self.apply_io_priority(s.io_class, s.io_data);
        }
    }
}
