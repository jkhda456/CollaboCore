//! Shell sessions: a shell in the guest that stays between calls, on a terminal of its own, so
//! that its folder, variables and functions last, and programs that ask or go on (a REPL, a
//! debugger, a server) can be typed to and read from.
//!
//! The shell is an ordinary interactive one. What it prints is told apart by marks, escape
//! sequences with a number only this session knows (plain.rs): its prompt is one, and a command of
//! `run_command` is put in a file that prints one, then runs; the line typed prints another with
//! the exit status. So the output is exactly what lies between them, and a prompt with no status
//! before it is a command that was interrupted (Ctrl-C).
//!
//! A thread per session takes what comes, whether or not a call waits for it.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use super::plain::{Item, Plain};
use crate::agent;

pub const COLUMNS: u16 = 160;
pub const ROWS: u16 = 50;
/// Bytes of output kept for the next call that reads; the oldest go first, which it is told.
const UNREAD_LIMIT: usize = 1 << 20;
/// A program is taken to wait, or to be done, when it has printed nothing for this long.
const QUIET: Duration = Duration::from_millis(700);
/// How often a waiting call looks whether it was cancelled.
const LOOK: Duration = Duration::from_millis(100);
/// How long the shell may take to come to its prompt, or to take a line typed there.
const SHELL_TIMEOUT: Duration = Duration::from_secs(20);
/// How long closing waits to hear that all is gone.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// What runs in the shell, as far as is known.
#[derive(Clone, PartialEq)]
enum Doing {
    /// At its prompt.
    Waiting,
    /// A command of `run_command`, since then.
    Command(String, Instant),
    /// Something typed.
    Typed,
}

struct State {
    plain: Plain,
    unread: VecDeque<Item>,
    /// Bytes of text in `unread`, and those dropped from it since the last read.
    held: usize,
    lost: u64,
    doing: Doing,
    last_output: Instant,
    /// How it ended.
    ended: Option<String>,
}

pub struct Session {
    pub name: String,
    /// The folder in the guest that holds the command being run.
    pub folder: String,
    nonce: String,
    terminal: agent::Terminal,
    state: Mutex<State>,
    changed: Condvar,
    /// A call is reading it.
    reading: AtomicBool,
}

/// The one call reading a session.
pub struct Reading<'a>(&'a Session);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.reading.store(false, Ordering::SeqCst);
        self.0.changed.notify_all();
    }
}

/// Why a wait came to its end.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Stop {
    /// The shell is at its prompt.
    Prompt,
    /// A command of `run_command` ended; `None`: it was interrupted.
    Done(Option<i32>),
    Found,
    Quiet,
    Timeout,
    /// The reader has enough; there may be more.
    Full,
    Ended,
    Cancelled,
}

/// What ends a wait, besides the shell coming to its prompt.
pub enum Until<'a> {
    /// The command typed by `type_command`; nothing else but the time.
    Command,
    /// This text. `after_lines`: not in the first lines, the terminal's echo of what was typed;
    /// `prompt`: the shell's prompt ends the wait too (else only one it was not at already).
    Text { text: &'a str, after_lines: usize, prompt: bool },
    Quiet,
    /// Only what is there already.
    Now,
}

pub fn new_nonce() -> String {
    format!("{:016x}", rand::random::<u64>())
}

/// A word for the shell.
pub fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

impl Session {
    /// The command that starts a session's shell. The file it reads first (typed, as it is no
    /// login shell) sets the prompt, nothing but its mark (put back after each command: a virtual
    /// environment changes it), and the function that says how a command ended.
    pub fn command(folder: &str, nonce: &str, cwd: Option<String>) -> agent::Command {
        let mark = |what: &str| format!("\\033]7717;{nonce};{what}\\007");
        let first = format!(
            "unset HISTFILE\n\
             __mcp_ps1=\"$(printf '{prompt}')\"\n\
             PS1=\"$__mcp_ps1\"\n\
             PS2='> '\n\
             __mcp_end() {{\n\
             __mcp_status=$?\n\
             printf '{end}' \"$__mcp_status\"\n\
             PS1=\"$__mcp_ps1\"\n\
             return $__mcp_status\n\
             }}\n\
             __mcp_last() {{\n\
             return $__mcp_status\n\
             }}\n",
            prompt = mark("P"),
            end = mark("E%d"),
        );
        let start = "mkdir -p -m 700 \"$1\" && printf %s \"$2\" >\"$1/first\" && exec /bin/sh";
        agent::Command {
            argv: ["/bin/sh", "-c", start, "sh", folder, &first].map(str::to_string).into(),
            // Plain output, no pager waiting for a key, and no history file.
            env: [("TERM", "dumb"), ("PAGER", "cat"), ("GIT_PAGER", "cat"), ("HISTFILE", "/dev/null")]
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .into(),
            cwd,
            stdin: Vec::new(),
        }
    }

    /// `terminal` runs `command`. Waits until the shell is ready.
    pub fn start(name: &str, folder: String, nonce: String, terminal: agent::Terminal) -> Result<Arc<Session>> {
        let session = Arc::new(Session {
            name: name.to_string(),
            folder,
            terminal,
            state: Mutex::new(State {
                plain: Plain::new(&nonce),
                unread: VecDeque::new(),
                held: 0,
                lost: 0,
                doing: Doing::Typed,
                last_output: Instant::now(),
                ended: None,
            }),
            nonce,
            changed: Condvar::new(),
            reading: AtomicBool::new(false),
        });
        let reader = session.clone();
        crate::threads::patiently("session", None, move || reader.pump())?;
        session.terminal.write(format!(" . {}/first\r", session.folder).as_bytes())?;
        let deadline = Instant::now() + SHELL_TIMEOUT;
        let mut state = session.state.lock().unwrap();
        while state.doing != Doing::Waiting {
            if let Some(how) = &state.ended {
                bail!("the session's shell did not start: {how} {}", state.text().trim());
            }
            if Instant::now() >= deadline {
                let said = state.text();
                drop(state);
                session.close();
                bail!("the session's shell did not come to its prompt within {} s {}", SHELL_TIMEOUT.as_secs(), said.trim());
            }
            state = session.wait(state, LOOK);
        }
        // (its first prompt and the line typed)
        state.unread.clear();
        state.held = 0;
        drop(state);
        Ok(session)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>, time: Duration) -> MutexGuard<'a, State> {
        self.changed.wait_timeout(state, time).unwrap().0
    }

    /// Takes in what the terminal says until it ends.
    fn pump(&self) {
        loop {
            let next = self.terminal.next();
            let mut state = self.state.lock().unwrap();
            match next {
                Ok(agent::FromTerminal::Output(bytes)) => {
                    let mut items = Vec::new();
                    state.plain.push(&bytes, &mut items);
                    state.last_output = Instant::now();
                    for item in items {
                        state.take_in(item);
                    }
                    self.changed.notify_all();
                    // A call that reads gets all of it: the program waits for it.
                    while state.held > UNREAD_LIMIT && state.ended.is_none() {
                        if !self.reading.load(Ordering::SeqCst) {
                            state.drop_oldest();
                            break;
                        }
                        state = self.wait(state, LOOK);
                    }
                }
                Ok(agent::FromTerminal::Ended(exit)) => {
                    return self.end(state, match exit {
                        agent::Exit::Code(code) => format!("its shell ended, exit code {code}"),
                        agent::Exit::Signal(signal) => format!("its shell was killed by signal {signal}"),
                    });
                }
                Err(error) => return self.end(state, super::explained(&error)),
            }
        }
    }

    fn end(&self, mut state: MutexGuard<State>, how: String) {
        let rest = state.plain.take_unfinished();
        if !rest.is_empty() {
            state.take_in(Item::Text(rest));
        }
        state.ended.get_or_insert(how);
        self.changed.notify_all();
    }

    /// The right to read it; `None` while another call does.
    pub fn read(&self) -> Option<Reading<'_>> {
        // (made only when it is ours: dropping one gives the right back)
        (!self.reading.swap(true, Ordering::SeqCst)).then(|| Reading(self))
    }

    pub fn ended(&self) -> Option<String> {
        self.state.lock().unwrap().ended.clone()
    }

    /// What goes on in it, for the model.
    pub fn status(&self) -> String {
        let state = self.state.lock().unwrap();
        match (&state.ended, &state.doing) {
            (Some(how), _) => format!("ended: {how}"),
            (None, Doing::Waiting) => "the shell waits for a command".into(),
            (None, Doing::Command(command, since)) => format!("running for {} s: {}", since.elapsed().as_secs(), crate::log::shorten(command.trim(), 200)),
            (None, Doing::Typed) => "a program (or the shell, with a line not ended) has the terminal".into(),
        }
    }

    /// Bytes no call has read.
    pub fn unread(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.held + state.plain.unfinished().len()
    }

    /// Whether the shell is at its prompt; waits a moment for one that is about to be.
    pub fn is_waiting(&self) -> bool {
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut state = self.state.lock().unwrap();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if state.doing == Doing::Waiting || state.ended.is_some() || left.is_zero() {
                return state.doing == Doing::Waiting && state.ended.is_none();
            }
            state = self.wait(state, left);
        }
    }

    /// Types `bytes` as they are.
    pub fn type_in(&self, bytes: &[u8]) -> Result<()> {
        {
            // (before they go: the prompt that follows is after them)
            let mut state = self.state.lock().unwrap();
            if state.doing == Doing::Waiting {
                state.doing = Doing::Typed;
            }
            state.last_output = Instant::now();
        }
        self.terminal.write(bytes)
    }

    /// The file `type_command` has the shell read: `command`, in `cwd` and with `env` (both stay).
    pub fn script(&self, command: &str, cwd: Option<&str>, env: &[(String, String)]) -> String {
        let mut script = format!("printf '\\033]7717;{};B\\007'\n", self.nonce);
        if let Some(cwd) = cwd {
            // (CDPATH would have cd print the folder)
            script += &format!("CDPATH= cd -- {} || return 1\n", quote(cwd));
        }
        for (name, value) in env {
            script += &format!("export {name}={}\n", quote(value));
        }
        // ($? is the last command's, also one that was typed)
        script + "__mcp_last\n" + command + "\n"
    }

    fn command_line(&self) -> String {
        // (`.` begins with $? 0)
        format!(" __mcp_status=$?; . {}/run; __mcp_end", self.folder)
    }

    /// Has the shell, which is at its prompt, run the file with the script. What was printed
    /// before the command began comes back, `None` when there was nothing.
    pub fn type_command(&self, command: &str, cancelled: &AtomicBool) -> Result<Option<String>> {
        self.state.lock().unwrap().doing = Doing::Command(command.to_string(), Instant::now());
        // (Ctrl-U: a line left unfinished there goes)
        self.terminal.write(format!("\x15{}\r", self.command_line()).as_bytes())?;
        let deadline = Instant::now() + SHELL_TIMEOUT;
        let mut before = String::new();
        let mut state = self.state.lock().unwrap();
        loop {
            while let Some(item) = state.next_item() {
                match item {
                    Item::Text(text) => before += &text,
                    Item::Begin => {
                        if state.lost > 0 {
                            before = format!("[{} bytes before this were not kept]\n{before}", std::mem::take(&mut state.lost));
                        }
                        // The line typed, as the shell showed it.
                        let before = before.replacen(&self.command_line(), "", 1);
                        return Ok(Some(before.trim_matches('\n').to_string()).filter(|text| !text.trim().is_empty()));
                    }
                    Item::End(_) | Item::Prompt => {}
                }
            }
            if let Some(how) = &state.ended {
                bail!("the session ended ({how}) before the command began{}", said(&before));
            }
            if Instant::now() >= deadline || cancelled.load(Ordering::SeqCst) {
                bail!("the shell did not take the command within {} s: something else has the terminal{}", SHELL_TIMEOUT.as_secs(), said(&before));
            }
            state = self.wait(state, LOOK);
        }
    }

    /// Reads until `until`, or until `limit` bytes were read, handing the text to `take`.
    pub fn follow(&self, _alone: &Reading, until: Until, limit: usize, deadline: Instant, cancelled: &AtomicBool, mut take: impl FnMut(&str)) -> Stop {
        let mut room = limit;
        // For a text looked for: the end of what came before, in which it may begin.
        let mut seen = String::new();
        let mut to_skip = if let Until::Text { after_lines, .. } = until { after_lines } else { 0 };
        let mut any = false;
        let mut done = None;
        let mut state = self.state.lock().unwrap();
        let prompt_ends = !matches!(until, Until::Text { prompt: false, .. }) || state.doing != Doing::Waiting;
        loop {
            let lost = std::mem::take(&mut state.lost);
            if lost > 0 {
                take(&format!("[… {lost} bytes of output came here while nobody read, and were not kept …]\n"));
            }
            let mut full = false;
            while let Some(item) = state.next_item() {
                let mut text = match item {
                    Item::Text(text) => text,
                    Item::End(status) => {
                        done = Some(Some(status));
                        continue;
                    }
                    Item::Prompt if matches!(until, Until::Command) => {
                        done = done.or(Some(None));
                        continue;
                    }
                    Item::Begin | Item::Prompt => continue,
                };
                if text.len() > room {
                    // Up to a line's end, if there is one; else to a character's.
                    let end = (0..=room).rev().find(|&at| text.is_char_boundary(at)).unwrap_or(0);
                    let end = text[..end].rfind('\n').map_or(end, |at| at + 1);
                    let rest = text.split_off(end);
                    state.held += rest.len();
                    state.unread.push_front(Item::Text(rest));
                    full = true;
                }
                room -= text.len();
                any = true;
                if let Until::Text { .. } = until {
                    let mut new = text.as_str();
                    while to_skip > 0 {
                        let Some(at) = new.find('\n') else { break };
                        new = &new[at + 1..];
                        to_skip -= 1;
                    }
                    seen += if to_skip > 0 { "" } else { new };
                }
                // (not while holding up the thread that takes the output in)
                drop(state);
                take(&text);
                state = self.state.lock().unwrap();
                if full {
                    break;
                }
            }
            let found = |text: &str| {
                let unfinished = if to_skip > 0 || full { String::new() } else { state.plain.unfinished() };
                (seen.clone() + &unfinished).contains(text)
            };
            let stop = match &until {
                _ if cancelled.load(Ordering::SeqCst) => Some(Stop::Cancelled),
                Until::Text { text, .. } if found(text) => Some(Stop::Found),
                _ if full => Some(Stop::Full),
                _ if done.is_some() => done.map(Stop::Done),
                _ if state.ended.is_some() => Some(Stop::Ended),
                Until::Command => None,
                _ if state.doing == Doing::Waiting && prompt_ends => Some(Stop::Prompt),
                Until::Now => Some(Stop::Quiet),
                Until::Quiet if (any || !state.plain.unfinished().is_empty()) && state.last_output.elapsed() >= QUIET => Some(Stop::Quiet),
                _ => None,
            };
            if let Until::Text { text, .. } = &until {
                let keep = seen.len().saturating_sub(text.len());
                let keep = (keep..=seen.len()).find(|&at| seen.is_char_boundary(at)).unwrap_or(seen.len());
                seen.drain(..keep);
            }
            let stop = stop.or_else(|| (Instant::now() >= deadline).then_some(Stop::Timeout));
            if let Some(stop) = stop {
                // The line not ended yet: a question, a prompt.
                let rest = if full { String::new() } else { state.plain.take_unfinished() };
                drop(state);
                if !rest.is_empty() {
                    take(&rest);
                }
                return stop;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            state = self.wait(state, left.min(LOOK));
        }
    }

    /// Ends it: everything started in it is killed, and is gone when this returns.
    pub fn close(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap();
        if state.ended.is_none() {
            // On a thread: this waits when the program leaves a lot of what was typed unread. Then
            // closing the connection has the same effect, only not seen from here.
            let session = self.clone();
            let _ = crate::threads::spawn("session-kill", move || drop(session.terminal.kill()));
            let deadline = Instant::now() + CLOSE_TIMEOUT;
            while state.ended.is_none() && Instant::now() < deadline {
                state = self.wait(state, LOOK);
            }
            state.ended.get_or_insert("closed".into());
            self.changed.notify_all();
        }
        drop(state);
        self.terminal.close();
    }
}

fn said(before: &str) -> String {
    match before.trim() {
        "" => String::new(),
        before => format!("; it says: {}", crate::log::shorten(before, 400)),
    }
}

impl State {
    fn take_in(&mut self, item: Item) {
        match (&item, self.unread.back_mut()) {
            (Item::Prompt, _) => self.doing = Doing::Waiting,
            (Item::Text(text), Some(Item::Text(last))) => {
                self.held += text.len();
                // (pieces, for `drop_oldest` and a reader with a limit)
                if last.len() < 4096 {
                    last.push_str(text);
                    return;
                }
            }
            (Item::Text(text), _) => self.held += text.len(),
            _ => {}
        }
        // Prompts nobody reads (a shell typed to for days) are one.
        if item != Item::Prompt || self.unread.back() != Some(&Item::Prompt) {
            self.unread.push_back(item);
        }
    }

    fn next_item(&mut self) -> Option<Item> {
        let item = self.unread.pop_front()?;
        if let Item::Text(text) = &item {
            self.held -= text.len();
        }
        Some(item)
    }

    /// The oldest text goes, but not the marks: how a command ended is still told.
    fn drop_oldest(&mut self) {
        let mut marks = Vec::new();
        while self.held > UNREAD_LIMIT {
            match self.next_item() {
                Some(Item::Text(text)) => self.lost += text.len() as u64,
                Some(mark) => marks.push(mark),
                None => break,
            }
        }
        marks.into_iter().rev().for_each(|mark| self.unread.push_front(mark));
    }

    /// All the text there is, for an error.
    fn text(&self) -> String {
        let items: String = self.unread.iter().map(|item| if let Item::Text(text) = item { text.as_str() } else { "" }).collect();
        items + &self.plain.unfinished()
    }
}

/// What a key sends.
pub fn key(name: &str) -> Option<Vec<u8>> {
    let name = name.to_ascii_lowercase();
    if let Some(letter) = name.strip_prefix("ctrl-").or_else(|| name.strip_prefix("ctrl+")) {
        return match letter.as_bytes() {
            [c @ (b'a'..=b'z' | b'[' | b'\\' | b']' | b'^' | b'_')] => Some(vec![c & 0x1f]),
            _ => None,
        };
    }
    let bytes: &[u8] = match name.as_str() {
        "enter" => b"\r",
        "tab" => b"\t",
        "esc" | "escape" => b"\x1b",
        "backspace" => b"\x7f",
        "up" => b"\x1b[A",
        "down" => b"\x1b[B",
        "right" => b"\x1b[C",
        "left" => b"\x1b[D",
        "home" => b"\x1b[H",
        "end" => b"\x1b[F",
        "delete" => b"\x1b[3~",
        "page-up" => b"\x1b[5~",
        "page-down" => b"\x1b[6~",
        _ => return None,
    };
    Some(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State { plain: Plain::new("n"), unread: VecDeque::new(), held: 0, lost: 0, doing: Doing::Typed, last_output: Instant::now(), ended: None }
    }

    #[test]
    fn what_nobody_reads_is_bounded_and_counted() {
        let mut state = state();
        let line = "x".repeat(99) + "\n";
        state.take_in(Item::Text(line.clone()));
        state.take_in(Item::End(3));
        let lines = UNREAD_LIMIT / 100 * 2;
        for _ in 1..lines {
            state.take_in(Item::Text(line.clone()));
            if state.held > UNREAD_LIMIT {
                state.drop_oldest();
            }
        }
        assert!(state.held <= UNREAD_LIMIT && state.held > UNREAD_LIMIT - 8192);
        assert_eq!(state.held as u64 + state.lost, lines as u64 * 100);
        assert_eq!(state.text().len(), state.held);
        assert_eq!(state.next_item(), Some(Item::End(3)));
    }

    #[test]
    fn prompts_nobody_reads_are_one() {
        let mut state = state();
        (0..5).for_each(|_| state.take_in(Item::Prompt));
        assert!(state.unread.len() == 1 && state.doing == Doing::Waiting);
    }

    #[test]
    fn keys() {
        assert_eq!(key("ctrl-c"), Some(vec![3]));
        assert_eq!(key("Ctrl+D"), Some(vec![4]));
        assert_eq!(key("up"), Some(b"\x1b[A".to_vec()));
        assert!(key("ctrl-").is_none() && key("ctrl-cc").is_none() && key("f99").is_none());
    }

    #[test]
    fn words_for_the_shell() {
        assert_eq!(quote("a'b $c"), "'a'\\''b $c'");
    }
}
