//! lib/wildmatch.c: shell-style matching with rsync's "**" and '/' rules.  The C code
//! matches against a "virtually joined" array of strings; here the strings are joined.

const ABORT_ALL: i32 = -1;
const ABORT_TO_STARSTAR: i32 = -2;
const TRUE: i32 = 1;
const FALSE: i32 = 0;

fn cc(class: &[u8], t: u8) -> Option<bool> {
    let c = t;
    Some(match class {
        b"alnum" => c.is_ascii_alphanumeric(),
        b"alpha" => c.is_ascii_alphabetic(),
        b"blank" => c == b' ' || c == b'\t',
        b"cntrl" => c.is_ascii_control(),
        b"digit" => c.is_ascii_digit(),
        b"graph" => c.is_ascii_graphic(),
        b"lower" => c.is_ascii_lowercase(),
        b"print" => (0x20..0x7f).contains(&c),
        b"punct" => c.is_ascii_punctuation(),
        b"space" => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
        b"upper" => c.is_ascii_uppercase(),
        b"xdigit" => c.is_ascii_hexdigit(),
        _ => return None,
    })
}

#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    if i < s.len() { s[i] } else { 0 }
}

fn dowild(p: &[u8], mut pi: usize, text: &[u8], mut ti: usize, fold: bool) -> i32 {
    loop {
        let mut p_ch = at(p, pi);
        if p_ch == 0 {
            break;
        }
        let mut t_ch = at(text, ti);
        if t_ch == 0 && p_ch != b'*' {
            return ABORT_ALL;
        }
        if fold && t_ch.is_ascii_uppercase() {
            t_ch = t_ch.to_ascii_lowercase();
        }
        match p_ch {
            b'?' => {
                if t_ch == b'/' {
                    return FALSE;
                }
            }
            b'*' => {
                let special;
                pi += 1;
                if at(p, pi) == b'*' {
                    while at(p, pi + 1) == b'*' {
                        pi += 1;
                    }
                    pi += 1;
                    special = true;
                } else {
                    special = false;
                }
                if at(p, pi) == 0 {
                    if !special && text[ti.min(text.len())..].contains(&b'/') {
                        return FALSE;
                    }
                    return TRUE;
                }
                loop {
                    if at(text, ti) == 0 {
                        break;
                    }
                    let m = dowild(p, pi, text, ti, fold);
                    if m != FALSE {
                        if !special || m != ABORT_TO_STARSTAR {
                            return m;
                        }
                    } else if !special && at(text, ti) == b'/' {
                        return ABORT_TO_STARSTAR;
                    }
                    ti += 1;
                }
                return ABORT_ALL;
            }
            b'[' => {
                pi += 1;
                p_ch = at(p, pi);
                if p_ch == b'^' {
                    p_ch = b'!';
                }
                let special = p_ch == b'!';
                if special {
                    pi += 1;
                    p_ch = at(p, pi);
                }
                let mut prev_ch: u8 = 0;
                let mut matched = false;
                loop {
                    if p_ch == 0 {
                        return ABORT_ALL;
                    }
                    if p_ch == b'\\' {
                        pi += 1;
                        p_ch = at(p, pi);
                        if p_ch == 0 {
                            return ABORT_ALL;
                        }
                        if fold && p_ch.is_ascii_uppercase() {
                            p_ch = p_ch.to_ascii_lowercase();
                        }
                        if t_ch == p_ch {
                            matched = true;
                        }
                    } else if p_ch == b'-' && prev_ch != 0 && at(p, pi + 1) != 0 && at(p, pi + 1) != b']' {
                        pi += 1;
                        p_ch = at(p, pi);
                        if p_ch == b'\\' {
                            pi += 1;
                            p_ch = at(p, pi);
                            if p_ch == 0 {
                                return ABORT_ALL;
                            }
                        }
                        if fold && p_ch.is_ascii_uppercase() {
                            p_ch = p_ch.to_ascii_lowercase();
                        }
                        if t_ch <= p_ch && t_ch >= prev_ch {
                            matched = true;
                        }
                        p_ch = 0;
                    } else if p_ch == b'[' && at(p, pi + 1) == b':' {
                        pi += 2;
                        let s = pi;
                        while at(p, pi) != 0 && at(p, pi) != b']' {
                            pi += 1;
                        }
                        p_ch = at(p, pi);
                        if p_ch == 0 {
                            return ABORT_ALL;
                        }
                        let i = pi as isize - s as isize - 1;
                        if i < 0 || at(p, pi - 1) != b':' {
                            pi = s - 2;
                            p_ch = b'[';
                            if t_ch == p_ch {
                                matched = true;
                            }
                            prev_ch = p_ch;
                            pi += 1;
                            p_ch = at(p, pi);
                            if p_ch == b']' {
                                break;
                            }
                            continue;
                        }
                        match cc(&p[s..s + i as usize], t_ch) {
                            Some(true) => matched = true,
                            Some(false) => {}
                            None => return ABORT_ALL,
                        }
                        p_ch = 0;
                    } else {
                        if fold && p_ch.is_ascii_uppercase() {
                            p_ch = p_ch.to_ascii_lowercase();
                        }
                        if t_ch == p_ch {
                            matched = true;
                        }
                    }
                    prev_ch = p_ch;
                    pi += 1;
                    p_ch = at(p, pi);
                    if p_ch == b']' {
                        break;
                    }
                }
                if matched == special || t_ch == b'/' {
                    return FALSE;
                }
            }
            _ => {
                if p_ch == b'\\' {
                    pi += 1;
                    p_ch = at(p, pi);
                }
                if fold && p_ch.is_ascii_uppercase() {
                    p_ch = p_ch.to_ascii_lowercase();
                }
                if t_ch != p_ch {
                    return FALSE;
                }
            }
        }
        ti += 1;
        pi += 1;
    }
    if at(text, ti) != 0 { FALSE } else { TRUE }
}

pub fn wildmatch(pattern: &[u8], text: &[u8]) -> bool {
    dowild(pattern, 0, text, 0, false) == TRUE
}

pub fn iwildmatch(pattern: &[u8], text: &[u8]) -> bool {
    dowild(pattern, 0, text, 0, true) == TRUE
}

fn trailing_n_elements(text: &[u8], count: i32) -> Option<usize> {
    let mut count = count;
    let mut i = text.len();
    while i > 0 {
        i -= 1;
        if text[i] == b'/' {
            count -= 1;
            if count == 0 {
                return Some(i + 1);
            }
        }
    }
    if count == 1 { Some(0) } else { None }
}

/// wildmatch_array() with the texts already joined.
pub fn wildmatch_array(pattern: &[u8], text: &[u8], where_: i32) -> bool {
    let start = if where_ > 0 {
        match trailing_n_elements(text, where_) {
            Some(s) => s,
            None => return false,
        }
    } else {
        0
    };
    let mut matched = dowild(pattern, 0, text, start, false);
    if matched != TRUE && where_ < 0 && matched != ABORT_ALL {
        let mut ti = start;
        loop {
            if ti >= text.len() {
                return false;
            }
            let c = text[ti];
            ti += 1;
            if c == b'/' {
                matched = dowild(pattern, 0, text, ti, false);
                if matched != FALSE && matched != ABORT_TO_STARSTAR {
                    break;
                }
            }
        }
    }
    matched == TRUE
}

pub fn litmatch_array(s: &[u8], text: &[u8], where_: i32) -> bool {
    let start = if where_ > 0 {
        match trailing_n_elements(text, where_) {
            Some(x) => x,
            None => return false,
        }
    } else {
        0
    };
    &text[start..] == s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basics() {
        assert!(wildmatch(b"foo", b"foo"));
        assert!(!wildmatch(b"foo", b"bar"));
        assert!(wildmatch(b"*", b"foo"));
        assert!(!wildmatch(b"*", b"foo/bar"));
        assert!(wildmatch(b"**", b"foo/bar"));
        assert!(wildmatch(b"f*/**", b"foo/bar/baz"));
        assert!(wildmatch(b"[a-c]x", b"bx"));
        assert!(!wildmatch(b"[!a-c]x", b"bx"));
        assert!(wildmatch(b"[[:digit:]]", b"5"));
        assert!(wildmatch(b"\\*", b"*"));
        assert!(wildmatch_array(b"bar", b"foo/bar", -1));
        assert!(wildmatch_array(b"b*", b"foo/bar", 1));
    }
}
