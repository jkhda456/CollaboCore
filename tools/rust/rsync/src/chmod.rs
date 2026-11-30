//! chmod.c: --chmod (and the daemon's "incoming/outgoing chmod") mode changes.

use crate::core::*;

const FLAG_X_KEEP: u8 = 1 << 0;
const FLAG_DIRS_ONLY: u8 = 1 << 1;
const FLAG_FILES_ONLY: u8 = 1 << 2;

const CHMOD_ADD: i32 = 1;
const CHMOD_SUB: i32 = 2;
const CHMOD_EQ: i32 = 3;
const CHMOD_SET: i32 = 4;

#[derive(Clone, Debug)]
pub struct ChmodMode {
    mode_and: i32,
    mode_or: i32,
    copy_src: i32,
    copy_dst: i32,
    copy_and: i32,
    op: i32,
    flags: u8,
}

pub type ChmodModes = Vec<ChmodMode>;

fn mode_dest_special_bits(w: i32) -> i32 {
    let mut b = 0;
    if w & 0o100 != 0 {
        b |= S_ISUID as i32;
    }
    if w & 0o010 != 0 {
        b |= S_ISGID as i32;
    }
    if w & 0o001 != 0 {
        b |= S_ISVTX as i32;
    }
    b
}

/// parse_chmod(): appends to `root`; returns the new items (None on a syntax error).
pub fn parse_chmod_umask(modestr: &[u8], root: &mut Option<ChmodModes>, umask: u32) -> Option<ChmodModes> {
    const ERR: i32 = 0;
    const FIRST: i32 = 1;
    const SECOND: i32 = 2;
    const OCT: i32 = 3;
    let cb = CHMOD_BITS as i32;
    let um = umask as i32;
    let mut state = FIRST;
    let (mut where_, mut what, mut op, mut topbits, mut topoct, mut flags, mut copybits) = (0i32, 0i32, 0i32, 0i32, 0i32, 0u8, 0i32);
    let mut out: ChmodModes = Vec::new();
    let mut i = 0usize;
    let at = |i: usize| -> u8 { if i < modestr.len() { modestr[i] } else { 0 } };
    while state != ERR {
        let c = at(i);
        if c == 0 || c == b',' {
            if op == 0 {
                state = ERR;
                break;
            }
            let where_specified = where_;
            let bits;
            if where_ != 0 {
                bits = where_ * what;
            } else {
                where_ = 0o111;
                bits = (where_ * what) & !um;
            }
            let copy_and = if where_specified != 0 { cb } else { !um };
            let m = match op {
                CHMOD_ADD => ChmodMode { mode_and: cb, mode_or: bits + topoct, copy_src: copybits, copy_dst: where_, copy_and, op, flags },
                CHMOD_SUB => ChmodMode { mode_and: cb - bits - topoct, mode_or: 0, copy_src: copybits, copy_dst: where_, copy_and, op, flags },
                CHMOD_EQ => ChmodMode {
                    mode_and: cb - (where_ * 7) - (if topoct != 0 { topbits } else { 0 }) - (if copybits != 0 { mode_dest_special_bits(where_) } else { 0 }),
                    mode_or: bits + topoct,
                    copy_src: copybits,
                    copy_dst: where_,
                    copy_and,
                    op,
                    flags,
                },
                _ => ChmodMode { mode_and: 0, mode_or: bits, copy_src: 0, copy_dst: 0, copy_and: cb, op, flags },
            };
            out.push(m);
            if c == 0 {
                break;
            }
            i += 1;
            state = FIRST;
            where_ = 0;
            what = 0;
            op = 0;
            topoct = 0;
            topbits = 0;
            flags = 0;
            copybits = 0;
        }
        let c = at(i);
        match state {
            FIRST => match c {
                b'D' => {
                    if flags & FLAG_FILES_ONLY != 0 {
                        state = ERR;
                    }
                    flags |= FLAG_DIRS_ONLY;
                }
                b'F' => {
                    if flags & FLAG_DIRS_ONLY != 0 {
                        state = ERR;
                    }
                    flags |= FLAG_FILES_ONLY;
                }
                b'u' => {
                    where_ |= 0o100;
                    topbits |= 0o4000;
                }
                b'g' => {
                    where_ |= 0o010;
                    topbits |= 0o2000;
                }
                b'o' => where_ |= 0o001,
                b'a' => {
                    where_ |= 0o111;
                    topbits |= 0o6000;
                }
                b'+' => {
                    op = CHMOD_ADD;
                    state = SECOND;
                }
                b'-' => {
                    op = CHMOD_SUB;
                    state = SECOND;
                }
                b'=' => {
                    op = CHMOD_EQ;
                    state = SECOND;
                }
                _ => {
                    if c.is_ascii_digit() && c < b'8' && where_ == 0 {
                        op = CHMOD_SET;
                        state = OCT;
                        where_ = 1;
                        what = (c - b'0') as i32;
                    } else {
                        state = ERR;
                    }
                }
            },
            SECOND => match c {
                b'r' => {
                    if copybits != 0 {
                        state = ERR;
                    }
                    what |= 4;
                }
                b'w' => {
                    if copybits != 0 {
                        state = ERR;
                    }
                    what |= 2;
                }
                b'X' | b'x' => {
                    if copybits != 0 {
                        state = ERR;
                    }
                    if c == b'X' {
                        flags |= FLAG_X_KEEP;
                    }
                    what |= 1;
                }
                b's' => {
                    if copybits != 0 {
                        state = ERR;
                    }
                    if topbits != 0 {
                        topoct |= topbits;
                    } else {
                        topoct = 0o4000;
                    }
                }
                b't' => {
                    if copybits != 0 {
                        state = ERR;
                    }
                    topoct |= 0o1000;
                }
                b'u' | b'g' | b'o' => {
                    if what != 0 || topoct != 0 || copybits != 0 {
                        state = ERR;
                    }
                    copybits = match c {
                        b'u' => 0o100,
                        b'g' => 0o010,
                        _ => 0o001,
                    };
                }
                _ => state = ERR,
            },
            OCT => {
                if c.is_ascii_digit() && c < b'8' {
                    what = what * 8 + (c - b'0') as i32;
                    if what > cb {
                        state = ERR;
                    }
                } else {
                    state = ERR;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if state == ERR {
        return None;
    }
    root.get_or_insert_with(Vec::new).extend(out.iter().cloned());
    Some(out)
}

/// parse_chmod() with the process umask (options.c's --chmod).
pub fn parse_chmod(modestr: &[u8], root: &mut Option<ChmodModes>) -> bool {
    let um = unsafe {
        let u = libc::umask(0);
        libc::umask(u);
        u as u32
    };
    parse_chmod_umask(modestr, root, um).is_some()
}

fn mode_copy_bits(mode: i32, src: i32, dst: i32, and: i32) -> i32 {
    let mut b = 0;
    if src & 0o100 != 0 {
        b |= (mode >> 6) & 7;
    }
    if src & 0o010 != 0 {
        b |= (mode >> 3) & 7;
    }
    if src & 0o001 != 0 {
        b |= mode & 7;
    }
    (dst * b) & and
}

pub fn tweak_mode(mode: u32, modes: &ChmodModes) -> u32 {
    let mut mode = mode as i32;
    let is_x = mode & 0o111;
    let non_perm = mode & !(CHMOD_BITS as i32);
    let is_dir = s_isdir(non_perm as u32);
    for m in modes {
        if m.flags & FLAG_DIRS_ONLY != 0 && !is_dir {
            continue;
        }
        if m.flags & FLAG_FILES_ONLY != 0 && is_dir {
            continue;
        }
        let copy = mode_copy_bits(mode, m.copy_src, m.copy_dst, m.copy_and);
        mode &= m.mode_and;
        if m.flags & FLAG_X_KEEP != 0 && is_x == 0 && !is_dir {
            mode |= m.mode_or & !0o111;
        } else {
            mode |= m.mode_or;
        }
        if m.op == CHMOD_SUB {
            mode &= CHMOD_BITS as i32 - copy;
        } else {
            mode |= copy;
        }
    }
    (mode | non_perm) as u32
}
