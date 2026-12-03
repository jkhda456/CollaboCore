//! The terminal the setup wizard draws on: keys read raw (the arrows, Enter, Esc, Ctrl-C as a
//! key rather than a signal), frames drawn on the alternate screen with ANSI sequences. A Unix
//! terminal through termios; the Windows console in its VT modes, as the engine uses it. Dropping
//! the `Terminal` puts the screen and the modes back.
use std::io::{IsTerminal, Write};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Delete,
    /// Ctrl and a letter, the letter in lower case (Ctrl-C is `Ctrl('c')`).
    Ctrl(char),
    Char(char),
}

/// The keys in what the terminal sent. An Esc that starts no sequence is the Esc key; Alt and a
/// key (Esc then the key) is left out, as are sequences the wizard has no use for.
pub fn parse(input: &[u8]) -> Vec<Key> {
    let chars: Vec<char> = String::from_utf8_lossy(input).chars().collect();
    let mut keys = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '\x1b' => match chars.get(i) {
                Some('[') => {
                    // CSI: parameters, then a final byte in @..~
                    let start = i + 1;
                    let Some(end) = (start..chars.len()).find(|&j| ('\x40'..='\x7e').contains(&chars[j])) else {
                        i = chars.len();
                        continue;
                    };
                    let params: String = chars[start..end].iter().collect();
                    keys.extend(csi(&params, chars[end]));
                    i = end + 1;
                }
                Some('O') => {
                    if let Some(&last) = chars.get(i + 1) {
                        keys.extend(csi("", last));
                    }
                    i += 2;
                }
                Some(&next) if next != '\x1b' => i += 1,
                _ => keys.push(Key::Esc),
            },
            '\r' => {
                if chars.get(i) == Some(&'\n') {
                    i += 1;
                }
                keys.push(Key::Enter);
            }
            '\n' => keys.push(Key::Enter),
            '\t' => keys.push(Key::Tab),
            '\x7f' | '\x08' => keys.push(Key::Backspace),
            c if (c as u32) < 0x20 => keys.push(Key::Ctrl((c as u8 + b'`') as char)),
            c => keys.push(Key::Char(c)),
        }
    }
    keys
}

/// A CSI (or SS3) sequence's key; modifiers (`1;5C`) are not told apart.
fn csi(params: &str, last: char) -> Option<Key> {
    Some(match last {
        'A' => Key::Up,
        'B' => Key::Down,
        'C' => Key::Right,
        'D' => Key::Left,
        'H' => Key::Home,
        'F' => Key::End,
        'Z' => Key::BackTab,
        '~' => match params.split(';').next().unwrap_or("") {
            "1" | "7" => Key::Home,
            "4" | "8" => Key::End,
            "3" => Key::Delete,
            "5" => Key::PageUp,
            "6" => Key::PageDown,
            _ => return None,
        },
        _ => return None,
    })
}

/// Whether the bytes end inside an escape sequence (the rest is on its way).
#[cfg(any(unix, test))]
fn unfinished(bytes: &[u8]) -> bool {
    let Some(esc) = bytes.iter().rposition(|&b| b == 0x1b) else { return false };
    match &bytes[esc + 1..] {
        [] | [b'O'] => true,
        [b'[', rest @ ..] => !rest.iter().any(|b| (0x40..=0x7e).contains(b)),
        _ => false,
    }
}

/// A character's width in terminal cells: 2 for the wide East Asian ones and emoji, else 1.
pub fn width(c: char) -> usize {
    let c = c as u32;
    let wide = (0x1100..=0x115f).contains(&c)
        || (0x2e80..=0xa4cf).contains(&c)
        || (0xac00..=0xd7a3).contains(&c)
        || (0xf900..=0xfaff).contains(&c)
        || (0xfe30..=0xfe4f).contains(&c)
        || (0xff00..=0xff60).contains(&c)
        || (0xffe0..=0xffe6).contains(&c)
        || (0x1f300..=0x1faff).contains(&c)
        || (0x20000..=0x3fffd).contains(&c);
    if wide { 2 } else { 1 }
}

pub struct Terminal {
    #[cfg(unix)]
    saved: libc::termios,
    #[cfg(windows)]
    saved: windows::Saved,
}

impl Terminal {
    /// The terminal raw and on its alternate screen; an error when stdin or stdout is no terminal.
    pub fn open() -> Result<Terminal, String> {
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Err("the setup wizard needs a terminal".into());
        }
        #[cfg(unix)]
        let terminal = {
            // SAFETY: termios calls on fd 0 with a struct tcgetattr fills.
            let saved = unsafe {
                let mut saved: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut saved) != 0 {
                    return Err(format!("the terminal: {}", std::io::Error::last_os_error()));
                }
                let mut raw = saved;
                libc::cfmakeraw(&mut raw);
                // Output as it was (\n still goes to the start of the next line).
                raw.c_oflag = saved.c_oflag;
                if libc::tcsetattr(0, libc::TCSANOW, &raw) != 0 {
                    return Err(format!("the terminal: {}", std::io::Error::last_os_error()));
                }
                saved
            };
            Terminal { saved }
        };
        #[cfg(windows)]
        let terminal = Terminal { saved: windows::enter()? };
        #[cfg(not(any(unix, windows)))]
        let terminal: Terminal = return Err("the setup wizard needs a Unix terminal or the Windows console".into());
        // The alternate screen, the cursor hidden.
        print_now("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J");
        Ok(terminal)
    }

    /// (columns, rows), 80×24 when the terminal does not say.
    pub fn size(&self) -> (usize, usize) {
        #[cfg(unix)]
        // SAFETY: TIOCGWINSZ fills the winsize.
        unsafe {
            let mut size: libc::winsize = std::mem::zeroed();
            if libc::ioctl(1, libc::TIOCGWINSZ, &mut size) == 0 && size.ws_col > 0 && size.ws_row > 0 {
                return (size.ws_col as usize, size.ws_row as usize);
            }
        }
        #[cfg(windows)]
        if let Some(size) = windows::size() {
            return size;
        }
        (80, 24)
    }

    /// The keys typed: empty when none came within `timeout_ms` (Unix; the console waits for one).
    pub fn keys(&mut self, timeout_ms: i32) -> Result<Vec<Key>, String> {
        #[cfg(unix)]
        {
            let ready = |timeout: i32| {
                let mut poll = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
                // SAFETY: one pollfd.
                unsafe { libc::poll(&mut poll, 1, timeout) > 0 }
            };
            if !ready(timeout_ms) {
                return Ok(Vec::new());
            }
            let mut bytes = Vec::new();
            loop {
                let mut buffer = [0u8; 512];
                // SAFETY: reads into the buffer, at most its length.
                let n = unsafe { libc::read(0, buffer.as_mut_ptr().cast(), buffer.len()) };
                if n < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("the terminal: {error}"));
                }
                if n == 0 {
                    return Err("the terminal closed".into());
                }
                bytes.extend_from_slice(&buffer[..n as usize]);
                // A sequence cut in two (a slow connection): the rest follows at once.
                if !(unfinished(&bytes) && ready(50)) {
                    break;
                }
            }
            Ok(parse(&bytes))
        }
        #[cfg(windows)]
        {
            let _ = timeout_ms;
            Ok(parse(&windows::read()?))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = timeout_ms;
            Err("no terminal".into())
        }
    }

    /// Draws the lines from the top of the screen, each cleared to its end, and clears the rest.
    pub fn draw(&mut self, lines: &[String]) {
        let mut out = String::from("\x1b[H");
        for (i, line) in lines.iter().enumerate() {
            out.push_str(line);
            out.push_str("\x1b[0m\x1b[K");
            if i + 1 < lines.len() {
                out.push_str("\r\n");
            }
        }
        out.push_str("\x1b[0m\x1b[J");
        print_now(&out);
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        print_now("\x1b[0m\x1b[?25h\x1b[?1049l");
        #[cfg(unix)]
        // SAFETY: the settings tcgetattr gave.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.saved);
        }
        #[cfg(windows)]
        windows::restore(&self.saved);
    }
}

fn print_now(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

#[cfg(windows)]
mod windows {
    use windows_sys::Win32::System::Console::{
        GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle, ReadConsoleW,
        SetConsoleCP, SetConsoleMode, SetConsoleOutputCP, CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT,
        ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    /// The input mode, the output mode and the code pages to put back.
    pub struct Saved(CONSOLE_MODE, CONSOLE_MODE, u32, u32);

    /// The console raw (no line editing or echo, Ctrl-C a key), keys as VT sequences, VT output.
    pub fn enter() -> Result<Saved, String> {
        // SAFETY: console calls on this process's standard handles.
        unsafe {
            let (input, output) = (GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE));
            let (mut in_mode, mut out_mode): (CONSOLE_MODE, CONSOLE_MODE) = (0, 0);
            if GetConsoleMode(input, &mut in_mode) == 0 || GetConsoleMode(output, &mut out_mode) == 0 {
                return Err("the setup wizard needs a console".into());
            }
            let raw = (in_mode & !(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if SetConsoleMode(input, raw) == 0 {
                return Err(format!("the console: {}", std::io::Error::last_os_error()));
            }
            let saved = Saved(in_mode, out_mode, GetConsoleCP(), GetConsoleOutputCP());
            if SetConsoleMode(output, out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 {
                restore(&saved);
                return Err("this console does not take VT sequences (Windows 10 or later has them)".into());
            }
            SetConsoleCP(65001);
            SetConsoleOutputCP(65001);
            Ok(saved)
        }
    }

    pub fn restore(saved: &Saved) {
        // SAFETY: the settings the console gave.
        unsafe {
            SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), saved.0);
            SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), saved.1);
            SetConsoleCP(saved.2);
            SetConsoleOutputCP(saved.3);
        }
    }

    pub fn size() -> Option<(usize, usize)> {
        // SAFETY: the call fills the zeroed struct.
        unsafe {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
                return None;
            }
            let window = info.srWindow;
            let (columns, rows) = (window.Right - window.Left + 1, window.Bottom - window.Top + 1);
            (columns > 0 && rows > 0).then_some((columns as usize, rows as usize))
        }
    }

    /// What is typed, as UTF-8 (std's stdin would take a lone Ctrl-Z for the end of input).
    pub fn read() -> Result<Vec<u8>, String> {
        let mut units = [0u16; 512];
        let mut read = 0u32;
        // SAFETY: the buffer holds as many units as asked for.
        let ok = unsafe {
            ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), units.as_mut_ptr().cast(), units.len() as u32, &mut read, std::ptr::null())
        };
        if ok == 0 {
            return Err(format!("the console: {}", std::io::Error::last_os_error()));
        }
        let text: String = char::decode_utf16(units[..read as usize].iter().copied()).map(|c| c.unwrap_or('\u{fffd}')).collect();
        Ok(text.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_become_keys() {
        assert_eq!(parse(b"\x1b[A\x1b[B\x1bOC\x1b[1;5D"), [Key::Up, Key::Down, Key::Right, Key::Left]);
        assert_eq!(parse(b"\x1b[H\x1b[4~\x1b[3~\x1b[5~\x1b[6~\x1b[Z"), [Key::Home, Key::End, Key::Delete, Key::PageUp, Key::PageDown, Key::BackTab]);
        assert_eq!(parse(b"\x1b"), [Key::Esc]);
        assert_eq!(parse(b"\x1b\x1b"), [Key::Esc, Key::Esc]);
        assert_eq!(parse(b"a\r\nb\r"), [Key::Char('a'), Key::Enter, Key::Char('b'), Key::Enter]);
        assert_eq!(parse(b"\x03\x15\x13\x7f\t"), [Key::Ctrl('c'), Key::Ctrl('u'), Key::Ctrl('s'), Key::Backspace, Key::Tab]);
        assert_eq!(parse("가é".as_bytes()), [Key::Char('가'), Key::Char('é')]);
        // pasting's markers and Alt-x are left out
        assert_eq!(parse(b"\x1b[200~x\x1b[201~\x1bx"), [Key::Char('x')]);
    }

    #[test]
    fn a_sequence_cut_in_two_is_waited_for() {
        assert!(unfinished(b"\x1b") && unfinished(b"\x1b[") && unfinished(b"\x1b[1;5") && unfinished(b"\x1bO"));
        assert!(!unfinished(b"\x1b[A") && !unfinished(b"abc") && !unfinished(b"\x1bx"));
    }
}
