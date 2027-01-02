//! The host side of `collabo-agentd`: runs one command in the guest over a vsock connection.
//!
//! One connection per command, frames of type (1 byte) + length (u32 little endian) + payload:
//!
//!   host -> guest   'A' argument, 'E' "NAME=value", 'C' working directory, 'S' start,
//!                   'T' columns, rows (u16 each): run it on a terminal (all output is '1')
//!                   'I' stdin bytes (an empty 'I' closes it), 'K' signal number (u32)
//!   guest -> host   '1' stdout, '2' stderr, 'X' exit status (i32, negative = killed by -n),
//!                   'F' the command could not be started
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::vsock::{Vsock, VsockStream};

pub const AGENT_PORT: u32 = 1024;

/// What one command asks for.
pub struct Command {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub stdin: Vec<u8>,
}

/// How it ended: an exit code, or the signal that killed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    /// The status a shell would report.
    pub fn status(self) -> i32 {
        match self {
            Exit::Code(code) => code,
            Exit::Signal(signal) => 128 + signal,
        }
    }
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(5 + payload.len());
    bytes.push(kind);
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Connects to the guest's agent, which only starts listening once the guest has booted.
pub fn connect(vsock: &Vsock, timeout: Duration) -> Result<VsockStream> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    while Instant::now() < deadline {
        match vsock.connect(AGENT_PORT, Duration::from_millis(500)) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                last = Some(error);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    match last {
        Some(error) => bail!("the guest agent did not answer on vsock port {AGENT_PORT}: {error}"),
        None => bail!("the guest agent did not answer on vsock port {AGENT_PORT}"),
    }
}

/// Runs one command to completion, handing its output to the callbacks as it arrives. When
/// `timeout` passes the command is killed and the result says so; its output up to then is
/// still delivered. The connection is closed when this returns.
///
/// Its stdin goes in while its output comes out, from a thread of its own when it is more than
/// the guest surely takes at once: a command that answers as it reads (`cat`) stops reading while
/// nobody takes its output, and one may read none of it, or end before it has.
pub fn run(
    stream: &VsockStream,
    command: &Command,
    timeout: Option<Duration>,
    mut on_stdout: impl FnMut(&[u8]),
    mut on_stderr: impl FnMut(&[u8]),
) -> Result<(Exit, bool)> {
    if command.argv.is_empty() {
        bail!("a command needs at least a program name");
    }
    stream.set_deadline(timeout.map(|timeout| Instant::now() + timeout));
    for argument in &command.argv {
        stream.write_all(&frame(b'A', argument.as_bytes()))?;
    }
    for (name, value) in &command.env {
        stream.write_all(&frame(b'E', format!("{name}={value}").as_bytes()))?;
    }
    if let Some(cwd) = &command.cwd {
        stream.write_all(&frame(b'C', cwd.as_bytes()))?;
    }
    stream.write_all(&frame(b'S', &[]))?;

    // Held while a frame is written: the kill must not land inside one of stdin's.
    let writing = Mutex::new(());
    let give_stdin = || -> Result<()> {
        for chunk in command.stdin.chunks(32 * 1024).chain([&[][..]]) { // (an empty one ends it)
            let _alone = writing.lock().unwrap();
            stream.write_all(&frame(b'I', chunk))?;
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        if command.stdin.len() <= 32 * 1024 {
            give_stdin()?;
        } else {
            // (when it fails the connection has ended, and what was read says how)
            std::thread::Builder::new().name("exec-stdin".into()).spawn_scoped(scope, || drop(give_stdin()))?;
        }
        let ended = until_exit(stream, &writing, &mut on_stdout, &mut on_stderr);
        stream.close(); // stdin that is still going in, to nobody
        ended
    })
}

/// Reads what the command says until it has ended; kills it when the stream's deadline passes.
fn until_exit(stream: &VsockStream, writing: &Mutex<()>, on_stdout: &mut impl FnMut(&[u8]), on_stderr: &mut impl FnMut(&[u8])) -> Result<(Exit, bool)> {
    // After the kill the agent still reports how the command ended, so reading continues.
    let mut killed = false;
    loop {
        let mut read = |length: usize| -> Result<Option<Vec<u8>>> {
            let mut bytes = Vec::with_capacity(length.min(64 * 1024));
            let mut chunk = vec![0u8; length.min(64 * 1024)];
            while bytes.len() < length {
                let want = chunk.len().min(length - bytes.len());
                match stream.read(&mut chunk[..want]) {
                    Ok(0) => break,
                    Ok(count) => bytes.extend_from_slice(&chunk[..count]),
                    Err(error) if error.downcast_ref::<crate::vsock::ReadTimeout>().is_some() && !killed => {
                        killed = true;
                        stream.set_deadline(Some(Instant::now() + Duration::from_secs(5)));
                        // With a megabyte of stdin waiting for a command that does not read it
                        // the agent takes no more frames, the kill included; the connection's
                        // end it sees, and kills the command.
                        match writing.try_lock() {
                            Ok(_alone) => stream.write_all(&frame(b'K', &9u32.to_le_bytes()))?,
                            Err(_) => return Ok(None),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(Some(bytes))
        };
        let Some(header) = read(5)? else { return Ok((Exit::Signal(9), true)) };
        if header.len() < 5 {
            bail!("the guest agent closed the connection before the command ended");
        }
        let length = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
        let Some(payload) = read(length)? else { return Ok((Exit::Signal(9), true)) };
        if payload.len() < length {
            bail!("the guest agent closed the connection mid-frame");
        }
        match header[0] {
            b'1' => on_stdout(&payload),
            b'2' => on_stderr(&payload),
            b'X' => {
                let status = i32::from_le_bytes(payload.get(..4).unwrap_or(&[0; 4]).try_into().unwrap());
                let exit = if status < 0 { Exit::Signal(-status) } else { Exit::Code(status) };
                return Ok((exit, killed));
            }
            b'F' => bail!("{}", String::from_utf8_lossy(&payload)),
            kind => bail!("unknown frame '{}' from the guest agent", kind as char),
        }
    }
}

/// A command whose stdin is written bit by bit (its output is not kept): `cat > FILE`, for output
/// saved in the guest as it comes. Dropping it unfinished ends the command.
pub struct Feed(VsockStream);

impl Feed {
    /// Starts `command` (its `stdin` is not used).
    pub fn start(stream: VsockStream, command: &Command) -> Result<Feed> {
        for argument in &command.argv {
            stream.write_all(&frame(b'A', argument.as_bytes()))?;
        }
        stream.write_all(&frame(b'S', &[]))?;
        Ok(Feed(stream))
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(32 * 1024) {
            self.0.write_all(&frame(b'I', chunk))?;
        }
        Ok(())
    }

    /// Ends its stdin and waits for it; an error when it failed.
    pub fn finish(self) -> Result<()> {
        // (one that ended early closed the connection: how it ended says more)
        let _ = self.0.write_all(&frame(b'I', &[]));
        self.0.set_deadline(Some(Instant::now() + Duration::from_secs(30)));
        let mut said = Vec::new();
        loop {
            let header = self.0.read_exact(5)?;
            if header.len() < 5 {
                bail!("the guest agent closed the connection before the command ended");
            }
            let payload = self.0.read_exact(u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize)?;
            match header[0] {
                b'X' if payload == [0; 4] => return Ok(()),
                b'X' if said.is_empty() => bail!("the command failed"),
                b'X' => bail!("{}", String::from_utf8_lossy(&said).trim()),
                b'F' => bail!("{}", String::from_utf8_lossy(&payload)),
                _ => said.extend_from_slice(&payload[..payload.len().min(4096usize.saturating_sub(said.len()))]),
            }
        }
    }
}

/// A command on a terminal of its own in the guest, for as long as it runs: what is typed goes in
/// while its output comes out. Closing it kills everything started from that terminal.
pub struct Terminal {
    stream: VsockStream,
    /// Held while a frame is written, so that two calls typing at once do not mix theirs.
    typing: Mutex<()>,
}

pub enum FromTerminal {
    Output(Vec<u8>),
    Ended(Exit),
}

impl Terminal {
    /// Starts `command` (its `stdin` is not used).
    pub fn start(stream: VsockStream, command: &Command, columns: u16, rows: u16) -> Result<Terminal> {
        for argument in &command.argv {
            stream.write_all(&frame(b'A', argument.as_bytes()))?;
        }
        for (name, value) in &command.env {
            stream.write_all(&frame(b'E', format!("{name}={value}").as_bytes()))?;
        }
        if let Some(cwd) = &command.cwd {
            stream.write_all(&frame(b'C', cwd.as_bytes()))?;
        }
        let size = [columns.to_le_bytes(), rows.to_le_bytes()].concat();
        stream.write_all(&frame(b'T', &size))?;
        stream.write_all(&frame(b'S', &[]))?;
        Ok(Terminal { stream, typing: Mutex::new(()) })
    }

    /// Types `bytes`. Waits while the program leaves a megabyte of what was typed unread.
    pub fn write(&self, bytes: &[u8]) -> Result<()> {
        let _alone = self.typing.lock().unwrap();
        bytes.chunks(32 * 1024).try_for_each(|chunk| self.stream.write_all(&frame(b'I', chunk)))
    }

    /// Waits for what comes next; for one reader.
    pub fn next(&self) -> Result<FromTerminal> {
        let header = self.stream.read_exact(5)?;
        if header.len() < 5 {
            bail!("the guest agent closed the connection");
        }
        let length = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize;
        let payload = self.stream.read_exact(length)?;
        if payload.len() < length {
            bail!("the guest agent closed the connection mid-frame");
        }
        match header[0] {
            b'1' | b'2' => Ok(FromTerminal::Output(payload)),
            b'X' => {
                let status = i32::from_le_bytes(payload.get(..4).unwrap_or(&[0; 4]).try_into().unwrap());
                Ok(FromTerminal::Ended(if status < 0 { Exit::Signal(-status) } else { Exit::Code(status) }))
            }
            b'F' => bail!("{}", String::from_utf8_lossy(&payload)),
            kind => bail!("unknown frame '{}' from the guest agent", kind as char),
        }
    }

    /// Kills everything started from the terminal; that it ended comes from `next`.
    pub fn kill(&self) -> Result<()> {
        let _alone = self.typing.lock().unwrap();
        self.stream.write_all(&frame(b'K', &9u32.to_le_bytes()))
    }

    pub fn close(&self) {
        self.stream.close();
    }
}

/// Sets the guest console's window size (the kernel then signals SIGWINCH to the program in
/// front): the virtio console's size is fixed at boot, the tty's is not.
pub fn resize_console(vsock: &crate::vsock::Vsock, columns: u16, rows: u16) -> Result<()> {
    let stream = connect(vsock, Duration::from_secs(10))?;
    let command = Command {
        argv: ["stty", "-F", "/dev/console", "cols", &columns.to_string(), "rows", &rows.to_string()].iter().map(|s| s.to_string()).collect(),
        env: Vec::new(),
        cwd: None,
        stdin: Vec::new(),
    };
    run(&stream, &command, Some(Duration::from_secs(10)), |_| {}, |_| {})?;
    Ok(())
}
