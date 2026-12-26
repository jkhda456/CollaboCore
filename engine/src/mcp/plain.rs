//! What a terminal's output says, as plain text: escape sequences taken out, and each line as it
//! ends up (a progress bar that goes back over itself reads as its last state). Also finds the
//! marks a session's shell prints (session.rs): `ESC ] 7717 ; NONCE ; WHAT BEL`.
//!
//! Lines, not a screen: a program that moves about the screen (vi, top) does not read well.

/// The longest line kept back while it may still change.
const LINE_LIMIT: usize = 64 * 1024;
/// The longest control string (a title, a mark) remembered; the rest of one is passed over.
const STRING_LIMIT: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Text(String),
    /// A command of ours begins here.
    Begin,
    /// It ended, with this status.
    End(i32),
    /// The shell waits for a command.
    Prompt,
}

enum State {
    Text,
    Escape,
    /// ESC and one of `( ) * + # %`: one more byte.
    Skip,
    Csi(Vec<u8>),
    /// OSC, DCS and the like, up to BEL or ESC \.
    String(Vec<u8>),
}

pub struct Plain {
    nonce: String,
    state: State,
    /// Bytes of a character not complete yet.
    partial: Vec<u8>,
    line: Vec<char>,
    column: usize,
}

/// Takes the second column of a wide character.
const FILLER: char = '\u{0}';

fn wide(c: char) -> bool {
    matches!(c as u32, 0x1100..=0x115f | 0x2e80..=0x303e | 0x3041..=0xa4cf | 0xac00..=0xd7a3 | 0xf900..=0xfaff
                     | 0xfe30..=0xfe6f | 0xff00..=0xff60 | 0xffe0..=0xffe6 | 0x1f300..=0x1faff | 0x20000..=0x3fffd)
}

impl Plain {
    pub fn new(nonce: &str) -> Plain {
        Plain { nonce: nonce.to_string(), state: State::Text, partial: Vec::new(), line: Vec::new(), column: 0 }
    }

    /// The line not ended yet, as it is now.
    pub fn unfinished(&self) -> String {
        self.line.iter().filter(|&&c| c != FILLER).collect()
    }

    /// Takes the line not ended yet; what comes after goes on without it.
    pub fn take_unfinished(&mut self) -> String {
        let text = self.unfinished();
        self.line.clear();
        self.column = 0;
        text
    }

    fn flush(&mut self, end: &str, out: &mut Vec<Item>) {
        let text = self.take_unfinished() + end;
        match out.last_mut() {
            _ if text.is_empty() => {}
            Some(Item::Text(before)) => before.push_str(&text),
            _ => out.push(Item::Text(text)),
        }
    }

    fn put(&mut self, c: char, out: &mut Vec<Item>) {
        let cells: &[char] = if wide(c) { &[c, FILLER] } else { &[c] };
        for &cell in cells {
            if self.line.len() < self.column {
                self.line.resize(self.column, ' ');
            }
            match self.line.get_mut(self.column) {
                Some(place) => *place = cell,
                None => self.line.push(cell),
            }
            self.column += 1;
        }
        if self.line.len() >= LINE_LIMIT {
            self.flush("", out);
        }
    }

    pub fn push(&mut self, bytes: &[u8], out: &mut Vec<Item>) {
        for &byte in bytes {
            self.byte(byte, out);
        }
    }

    fn byte(&mut self, byte: u8, out: &mut Vec<Item>) {
        match &mut self.state {
            State::Text => self.text(byte, out),
            State::Escape => {
                self.state = match byte {
                    b'[' => State::Csi(Vec::new()),
                    b']' | b'P' | b'X' | b'^' | b'_' => State::String(Vec::new()),
                    b'(' | b')' | b'*' | b'+' | b'#' | b'%' => State::Skip,
                    0x1b => State::Escape,
                    _ => State::Text,
                }
            }
            State::Skip => self.state = State::Text,
            State::Csi(parameters) => match byte {
                0x40..=0x7e => {
                    let parameters = std::mem::take(parameters);
                    self.state = State::Text;
                    self.control(byte, &parameters, out);
                }
                0x1b => self.state = State::Escape,
                _ if parameters.len() < STRING_LIMIT => parameters.push(byte),
                _ => {}
            },
            State::String(said) => match byte {
                0x07 => {
                    let said = std::mem::take(said);
                    self.state = State::Text;
                    self.mark(&said, out);
                }
                // (ESC \ ends it: the \ is then an escape sequence of its own, of no effect)
                0x1b => {
                    let said = std::mem::take(said);
                    self.state = State::Escape;
                    self.mark(&said, out);
                }
                _ if said.len() < STRING_LIMIT => said.push(byte),
                _ => {}
            },
        }
    }

    fn text(&mut self, byte: u8, out: &mut Vec<Item>) {
        if byte >= 0x80 {
            self.partial.push(byte);
            match std::str::from_utf8(&self.partial) {
                Ok(text) => {
                    let c = text.chars().next().unwrap();
                    self.partial.clear();
                    self.put(c, out);
                }
                // Not UTF-8, whatever follows: the last byte may begin a character.
                Err(error) if error.error_len().is_some() => {
                    let again = self.partial.len() > 1;
                    self.partial.clear();
                    self.put('\u{fffd}', out);
                    if again {
                        self.text(byte, out);
                    }
                }
                Err(_) => {}
            }
            return;
        }
        if !self.partial.is_empty() {
            self.partial.clear();
            self.put('\u{fffd}', out);
        }
        match byte {
            b'\n' => self.flush("\n", out),
            b'\r' => self.column = 0,
            0x08 => self.column = self.column.saturating_sub(1),
            0x1b => self.state = State::Escape,
            b'\t' | 0x20..=0x7e => self.put(byte as char, out),
            _ => {}
        }
    }

    /// The control sequences that change a line.
    fn control(&mut self, kind: u8, parameters: &[u8], out: &mut Vec<Item>) {
        let number: Option<usize> = std::str::from_utf8(parameters).ok().and_then(|text| text.split(';').next()?.parse().ok());
        // (no line is longer than this, whatever the sequence says)
        let count = number.unwrap_or(1).clamp(1, LINE_LIMIT / 2);
        let here = self.column.min(self.line.len());
        match kind {
            b'K' | b'J' => match number.unwrap_or(0) {
                0 => self.line.truncate(here),
                1 => self.line[..here].fill(' '),
                _ => self.line.clear(),
            },
            b'C' => self.column = (self.column + count).min(LINE_LIMIT / 2),
            b'D' => self.column = self.column.saturating_sub(count),
            b'G' => self.column = count - 1,
            b'P' => drop(self.line.drain(here..(here + count).min(self.line.len()))),
            b'@' => drop(self.line.splice(here..here, std::iter::repeat_n(' ', count.min(1024)))),
            // To another line.
            b'H' | b'f' | b'E' | b'F' if !self.line.is_empty() => self.flush("\n", out),
            _ => {}
        }
    }

    fn mark(&mut self, said: &[u8], out: &mut Vec<Item>) {
        let Ok(said) = std::str::from_utf8(said) else { return };
        let mut parts = said.splitn(3, ';');
        if parts.next() != Some("7717") || parts.next() != Some(&self.nonce) {
            return;
        }
        let item = match parts.next() {
            Some("B") => Item::Begin,
            Some("P") => Item::Prompt,
            Some(end) => match end.strip_prefix('E').and_then(|status| status.parse().ok()) {
                Some(status) => Item::End(status),
                None => return,
            },
            None => return,
        };
        self.flush("", out);
        out.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The items of `bytes`, however they are cut into pieces, and the line left.
    fn read(bytes: &[u8]) -> (Vec<Item>, String) {
        let whole = {
            let (mut plain, mut out) = (Plain::new("n1"), Vec::new());
            plain.push(bytes, &mut out);
            (out, plain.unfinished())
        };
        let (mut plain, mut out) = (Plain::new("n1"), Vec::new());
        bytes.iter().for_each(|&byte| plain.push(&[byte], &mut out));
        assert_eq!((out, plain.unfinished()), whole);
        whole
    }

    fn text(bytes: &[u8]) -> String {
        let (items, rest) = read(bytes);
        items.iter().map(|item| if let Item::Text(text) = item { text.as_str() } else { "|" }).collect::<String>() + &rest
    }

    #[test]
    fn lines_as_they_end_up() {
        assert_eq!(text(b"a\tb\r\n\r\nc"), "a\tb\n\nc");
        assert_eq!(text(b" 10%\r 50%\r100%\r\ndone"), "100%\ndone");
        assert_eq!(text(b"long line\rshort\x1b[K\n"), "short\n");
        assert_eq!(text(b"abc\x08\x08X\n"), "aXc\n");
        assert_eq!(text(b"abc\x1b[2D\x1b[P\x1b[@-\n"), "a-c\n");
        assert_eq!(text("한글\x08\x08  \x08\x08!\n".as_bytes()), "한!\n".replace('!', "! ").as_str());
        assert_eq!(text(b"\x1b[1;31mred\x1b[0m \x1b]0;title\x07\x1b(Bplain\x1b]2;t\x1b\\.\x07"), "red plain.");
        assert_eq!(text(b"one\x1b[5;1Htwo"), "one\ntwo");
    }

    #[test]
    fn what_is_not_utf8_is_shown_as_such() {
        assert_eq!(text(b"a\xff\xea\xb0b\xea\xb0\x80\n"), "a\u{fffd}\u{fffd}b\u{ac00}\n");
        assert_eq!(text(b"\xea\xea\xb0\x80"), "\u{fffd}\u{ac00}");
    }

    #[test]
    fn marks_of_this_session_only() {
        let (items, rest) = read(b"x\x1b]7717;n1;B\x07out\r\nend\x1b]7717;n1;E3\x07\x1b]7717;n1;P\x07\x1b]7717;n2;E0\x07\x1b]7717;n1;Ex\x07y");
        let line = |line: &str| Item::Text(line.into());
        assert_eq!(items, [line("x"), Item::Begin, line("out\nend"), Item::End(3), Item::Prompt]);
        assert_eq!(rest, "y");
    }

    #[test]
    fn nothing_grows_without_end() {
        let (mut plain, mut out) = (Plain::new("n1"), Vec::new());
        plain.push(&vec![b'x'; LINE_LIMIT * 2 + 5], &mut out);
        assert_eq!(plain.unfinished().len(), 5);
        plain.push(b"\x1b[999999999C.\x1b[999999999@", &mut out);
        plain.push(b"\x1b]", &mut out);
        plain.push(&vec![b'x'; 100_000], &mut out);
        assert!(plain.line.len() <= LINE_LIMIT);
        assert!(matches!(&plain.state, State::String(said) if said.len() == STRING_LIMIT));
    }
}
