//! `--mcp`: this process is an MCP server on stdin/stdout, and its tools are the sandbox: an MCP
//! client (Claude Code, Claude Desktop, an IDE, an agent of one's own) starts the engine, or the
//! launcher, and its model works in the guest: `run_command`, `read_file`, `write_file`,
//! `edit_file`. The machine is the one the command line describes (mounts, network policy,
//! add-ons), as with `exec`; the client cannot change it.
//! With a `session`, `run_command` runs in a shell that stays (mcp/session.rs), and `write_session`,
//! `read_session`, `list_sessions` and `close_session` work with what runs there.
//!
//! One JSON-RPC message per line; stdout carries nothing else (notices go to stderr; the
//! guest's console only when the machine fails). Both eras of the protocol are served:
//!   - 2026-07-28: no handshake, every request names its version in `_meta`, `server/discover`;
//!   - 2025-11-25 and before: `initialize` first.
//!
//! The machine boots once and stays for the life of the process: files and background programs
//! last between calls. Calls run at the same time, each on a thread of its own, so a long command
//! holds up nothing; `notifications/cancelled` ends one (the guest's agent kills the command when
//! its connection closes). The end of stdin stops the machine.
//!
//! Nothing is left out silently: output past `OUTPUT_LIMIT` goes whole into a file in the guest,
//! which the result names, and a file read in part says where to go on.
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::{agent, log, platform, protocol, vsock};

mod plain;
mod session;

use session::{Session, Stop, Until};

/// The revisions whose requests carry their version themselves, newest first.
const MODERN: &[&str] = &["2026-07-28"];
/// The revisions that begin with `initialize`, newest first.
const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// Bytes of a command's output, or of a file, that one result holds.
const OUTPUT_LIMIT: usize = 48 * 1024;
/// Bytes of a command's output kept in the guest when there is more than that.
const SAVED_LIMIT: u64 = 64 << 20;
/// Lines `read_file` gives when not told how many.
const READ_LINES: u64 = 2000;
/// The largest image `read_file` gives, and the largest file `edit_file` changes.
const IMAGE_LIMIT: usize = 5 << 20;
const EDIT_LIMIT: usize = 16 << 20;
/// Seconds a command may take when the call does not say, and at most.
const TIMEOUT: u64 = 120;
const TIMEOUT_MAX: u64 = 24 * 3600;
/// How long the guest may take to boot, and one step of a file tool.
const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const FILE_TIMEOUT: Duration = Duration::from_secs(60);
/// Reading a folder says only "I/O error" on a shared one.
const NO_FOLDER: &str = "if [ -d \"$1\" ]; then echo \"$1 is a folder, not a file\" >&2; exit 1; fi;";
const PROGRESS_EVERY: Duration = Duration::from_secs(5);
/// Sessions at a time.
const SESSIONS: usize = 16;
/// Seconds `write_session` and `read_session` wait at most when the call does not say.
const SESSION_WAIT: u64 = 10;
/// Bytes `write_session` types at once, and in one line: a terminal's line holds no more
/// (N_TTY_BUF_SIZE), and the kernel drops the rest.
const TYPED_LIMIT: usize = 64 * 1024;
const TYPED_LINE: usize = 4095;

/// What the server says of the machine.
pub struct About {
    /// The folder commands start in and relative paths are in.
    pub cwd: Option<String>,
    /// The shared folders: the host's path, the guest's, read-only.
    pub mounts: Vec<(String, String, bool)>,
    /// What the network policy lets out, in words; `None`: no network.
    pub network: Option<String>,
    pub python: bool,
    pub tools: bool,
    pub addons: Vec<String>,
}

impl About {
    /// The `instructions` a client gives its model.
    fn instructions(&self) -> String {
        let mut text = String::from(
            "A Linux sandbox (a small virtual machine), separate from the computer you may otherwise be working on. \
             Its shell is BusyBox hush (POSIX sh, not bash), as root. ",
        );
        text += match (self.python, self.tools) {
            (true, true) => "Python 3, git, curl, ssh, perl, rg and jq are there. ",
            (true, false) => "Python 3 is there. ",
            (false, true) => "git, curl, ssh, perl, rg and jq are there. ",
            (false, false) => "",
        };
        text += "Programs are WebAssembly: native Linux binaries do not run in it. Files and background programs last \
                 between calls while this server runs; the working directory and variables of a command last only in a \
                 session (run_command's `session`), which is also where to run what asks for input or goes on. ";
        if self.mounts.is_empty() {
            text += "No folder of the host is shared: everything in the sandbox is gone when the server stops.";
        } else {
            text += "Folders of the host shared with it (only these outlast the server):";
            for (host, guest, read_only) in &self.mounts {
                text += &format!("\n- {guest} is the host's {host}{}", if *read_only { " (read-only)" } else { "" });
            }
        }
        if let Some(cwd) = &self.cwd {
            text += &format!("\nCommands start in {cwd}, and relative paths are relative to it.");
        }
        text += &match &self.network {
            None => "\nIt has no network.".to_string(),
            Some(policy) => format!("\nNetwork: {policy}."),
        };
        if !self.addons.is_empty() {
            text += &format!("\nAdd-ons: {} (each described in /etc/collabo/addon-info).", self.addons.join(", "));
        }
        text
    }

    fn tools(&self) -> Value {
        let path = "Path in the sandbox";
        let session = "The session's name";
        let wait_for = "Wait until this text appears in the output, not only until the output pauses";
        let wait = json!({"type": "integer", "minimum": 1, "maximum": TIMEOUT_MAX,
                          "description": format!("Wait at most this long (default {SESSION_WAIT}); what runs is not stopped")});
        json!([
            {
                "name": "run_command",
                "title": "Run a command in the sandbox",
                "description": format!(
                    "Runs a shell command (sh -c) in the Linux sandbox and returns its output, stdout and stderr together, and its \
                     exit code. It has no stdin or terminal. Output over {} KiB is shown by its beginning and end, and saved \
                     whole in a file in the sandbox that the result names. To leave a program running, send its output elsewhere: \
                     `server >/tmp/server.log 2>&1 &`. With `session`, it runs in the shell of that name, started at its first \
                     use, on a terminal: folder, variables and functions stay for the next command there; after timeout_seconds \
                     it is not killed but goes on, for read_session and write_session.",
                    OUTPUT_LIMIT / 1024
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "The command line, a whole script if need be"},
                        "session": {"type": "string", "description": "Name of the session to run it in (letters, digits, . _ -); without it, a shell of its own"},
                        "cwd": {"type": "string", "description": "Directory to run it in (a session stays there)"},
                        "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Environment variables to add (they stay in a session)"},
                        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": TIMEOUT_MAX,
                                            "description": format!("The command is killed after this long (default {TIMEOUT}); in a session, left running")},
                    },
                    "required": ["command"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": self.network.is_some()},
            },
            {
                "name": "read_file",
                "title": "Read a file in the sandbox",
                "description": format!(
                    "Reads a text file in the sandbox, up to {READ_LINES} lines or {} KiB at a time; a note after it says where to go \
                     on when there is more. A PNG, JPEG, GIF or WebP file comes back as an image.",
                    OUTPUT_LIMIT / 1024
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": path},
                        "offset": {"type": "integer", "minimum": 1, "description": "Line to start at (default 1, the first)"},
                        "limit": {"type": "integer", "minimum": 1, "description": format!("How many lines (default {READ_LINES})")},
                    },
                    "required": ["path"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": true, "openWorldHint": false},
            },
            {
                "name": "write_file",
                "title": "Write a file in the sandbox",
                "description": "Writes a text file in the sandbox, replacing what it held and making its folders.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": path},
                        "content": {"type": "string", "description": "The whole new content"},
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false},
            },
            {
                "name": "edit_file",
                "title": "Edit a file in the sandbox",
                "description": "Replaces text in a UTF-8 file in the sandbox. old_text must be in it exactly once, unless replace_all is true.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": path},
                        "old_text": {"type": "string", "description": "The exact text to replace, line breaks and indentation included"},
                        "new_text": {"type": "string", "description": "What to put in its place"},
                        "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)"},
                    },
                    "required": ["path", "old_text", "new_text"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false},
            },
            {
                "name": "write_session",
                "title": "Type in a session",
                "description": "Types into the terminal of a session: an answer to what a program asks, a line for a REPL or a debugger, \
                                or a key such as ctrl-c. Returns what is printed after it, once the output pauses, the shell is back at \
                                its prompt, or wait_for appears. Give text or key. Start the program first with run_command and a \
                                short timeout_seconds, or by typing its command line here.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": session},
                        "text": {"type": "string", "description": "Text to type; Enter is pressed after it"},
                        "enter": {"type": "boolean", "description": "false: do not press Enter after text"},
                        "key": {"type": "string", "description": "A key: ctrl-c, ctrl-d (and any ctrl- letter), enter, tab, esc, backspace, delete, \
                                                                  up, down, left, right, home, end, page-up, page-down"},
                        "wait_for": {"type": "string", "description": wait_for},
                        "timeout_seconds": wait,
                    },
                    "required": ["session"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": self.network.is_some()},
            },
            {
                "name": "read_session",
                "title": "Read a session's output",
                "description": format!(
                    "Returns what a session printed since it was last read, waiting for the output to pause, for the command to end, or \
                     for wait_for; and says what the session is doing. Up to {} KiB at a time: call it again for more.",
                    OUTPUT_LIMIT / 1024
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": {"type": "string", "description": session},
                        "wait_for": {"type": "string", "description": wait_for},
                        "timeout_seconds": wait,
                    },
                    "required": ["session"],
                    "additionalProperties": false,
                },
                // (what is read is not given again)
                "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
            },
            {
                "name": "list_sessions",
                "title": "List the sessions",
                "description": "Lists the sessions, what each is doing, and how much of its output has not been read.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
                "annotations": {"readOnlyHint": true, "openWorldHint": false},
            },
            {
                "name": "close_session",
                "title": "Close a session",
                "description": "Ends a session: its shell and everything started in it is killed, background programs too. Returns the output \
                                not read yet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"session": {"type": "string", "description": session}},
                    "required": ["session"],
                    "additionalProperties": false,
                },
                "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false},
            },
        ])
    }
}

/// A JSON-RPC error.
#[derive(Debug, PartialEq)]
struct Refusal {
    code: i64,
    message: String,
    data: Option<Value>,
}

fn refused<T>(code: i64, message: impl Into<String>) -> std::result::Result<T, Refusal> {
    Err(Refusal { code, message: message.into(), data: None })
}

/// What a tool gives back: content blocks, and whether it failed.
#[derive(Debug)]
struct Outcome {
    content: Vec<Value>,
    failed: bool,
}

fn text_block(text: impl Into<String>) -> Value {
    json!({"type": "text", "text": text.into()})
}

/// A call being answered. A cancelled one is never answered.
struct Call {
    era: Era,
    cancelled: AtomicBool,
    /// Its connection to the guest, closed to end what it runs there.
    stream: Mutex<Option<Arc<vsock::VsockStream>>>,
}

impl Call {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(stream) = self.stream.lock().unwrap().as_ref() {
            stream.close();
        }
    }
}

/// How the client speaks to us, for one request.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Era {
    Modern,
    Legacy,
}

pub struct Server {
    vsock: vsock::Vsock,
    about: About,
    /// The exec log's `[run]` lines (`--log-exec`).
    log: Option<log::Log>,
    /// `initialize` was answered.
    initialized: AtomicBool,
    /// The calls being answered, by their id as JSON text ("1" and 1 differ).
    calls: Mutex<HashMap<String, Arc<Call>>>,
    /// One writer at a time, whole lines.
    out: Mutex<Box<dyn Write + Send>>,
    /// Held while a file is changed, so that two edits at once do not lose one.
    writing: Mutex<()>,
    saved: AtomicU64,
    sessions: Mutex<BTreeMap<String, Arc<Session>>>,
    /// Held while a session starts, so that two calls do not start one name twice.
    starting: Mutex<()>,
}

impl Server {
    pub fn new(vsock: vsock::Vsock, about: About, log: Option<log::Log>) -> Arc<Server> {
        Server::writing_to(vsock, about, log, Box::new(std::io::stdout()))
    }

    fn writing_to(vsock: vsock::Vsock, about: About, log: Option<log::Log>, out: Box<dyn Write + Send>) -> Arc<Server> {
        Arc::new(Server {
            vsock,
            about,
            log,
            initialized: AtomicBool::new(false),
            calls: Mutex::new(HashMap::new()),
            out: Mutex::new(out),
            writing: Mutex::new(()),
            saved: AtomicU64::new(0),
            sessions: Mutex::new(BTreeMap::new()),
            starting: Mutex::new(()),
        })
    }

    /// Answers what comes in until it ends.
    pub fn serve(self: &Arc<Self>, mut input: impl BufRead) {
        let mut line = Vec::new();
        loop {
            line.clear();
            match input.read_until(b'\n', &mut line) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    eprintln!("collabo-core: --mcp: reading stdin: {error}");
                    return;
                }
            }
            if line.trim_ascii().is_empty() {
                continue;
            }
            match serde_json::from_slice(&line) {
                // (a batch, which 2025-03-26 had: each message is answered by itself)
                Ok(Value::Array(messages)) if !messages.is_empty() => messages.into_iter().for_each(|message| self.receive(message)),
                Ok(message) => self.receive(message),
                Err(error) => self.answer(&Value::Null, refused(PARSE_ERROR, format!("not valid JSON: {error}"))),
            }
        }
    }

    fn send(&self, message: Value) {
        let mut out = self.out.lock().unwrap();
        // (a client that is gone also ends stdin, which stops everything)
        let _ = writeln!(out, "{message}");
        let _ = out.flush();
    }

    fn answer(&self, id: &Value, answer: std::result::Result<Value, Refusal>) {
        self.send(match answer {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(refusal) => {
                let mut error = json!({"code": refusal.code, "message": refusal.message});
                if let Some(data) = refusal.data {
                    error["data"] = data;
                }
                json!({"jsonrpc": "2.0", "id": id, "error": error})
            }
        });
    }

    fn receive(self: &Arc<Self>, message: Value) {
        let id = message.get("id").cloned();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // An answer to a request: we make none.
            if message.get("result").is_none() && message.get("error").is_none() {
                self.answer(&Value::Null, refused(INVALID_REQUEST, "not a JSON-RPC request"));
            }
            return;
        };
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        let Some(id) = id else {
            if method == "notifications/cancelled" {
                self.cancel(&params);
            }
            return;
        };
        if !(id.is_string() || id.is_number()) {
            return self.answer(&Value::Null, refused(INVALID_REQUEST, "id must be a string or a number"));
        }
        let era = match self.era(method, &params) {
            Ok(era) => era,
            Err(refusal) => return self.answer(&id, Err(refusal)),
        };
        if method == "tools/call" {
            return self.call(id, params, era);
        }
        self.answer(&id, self.dispatch(method, &params, era));
    }

    /// Which era a request belongs to: a version in its `_meta` is 2026-07-28's way, anything else
    /// needs `initialize` first.
    fn era(&self, method: &str, params: &Value) -> std::result::Result<Era, Refusal> {
        let meta = params.get("_meta");
        match meta.and_then(|meta| meta.get(META_VERSION)) {
            Some(version) => {
                let Some(version) = version.as_str() else {
                    return refused(INVALID_PARAMS, format!("_meta[\"{META_VERSION}\"] must be a string"));
                };
                if !MODERN.contains(&version) {
                    return Err(Refusal {
                        code: UNSUPPORTED_VERSION,
                        message: "Unsupported protocol version".into(),
                        data: Some(json!({"supported": MODERN, "requested": version})),
                    });
                }
                if !meta.and_then(|meta| meta.get(META_CAPABILITIES)).is_some_and(Value::is_object) {
                    return refused(INVALID_PARAMS, format!("_meta needs \"{META_CAPABILITIES}\", an object"));
                }
                Ok(Era::Modern)
            }
            None if matches!(method, "initialize" | "ping") || self.initialized.load(Ordering::SeqCst) => Ok(Era::Legacy),
            None => refused(INVALID_PARAMS, format!("{method} needs \"{META_VERSION}\" in _meta, or initialize first")),
        }
    }

    fn dispatch(&self, method: &str, params: &Value, era: Era) -> std::result::Result<Value, Refusal> {
        match (method, era) {
            ("initialize", Era::Legacy) => {
                let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
                let version = LEGACY.iter().find(|version| **version == asked).unwrap_or(&LEGACY[0]);
                self.initialized.store(true, Ordering::SeqCst);
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": server_info(),
                    "instructions": self.about.instructions(),
                }))
            }
            ("ping", Era::Legacy) => Ok(json!({})),
            ("server/discover", Era::Modern) => Ok(cacheable(json!({
                "supportedVersions": MODERN,
                "capabilities": {"tools": {}},
                "instructions": self.about.instructions(),
            }))),
            ("tools/list", Era::Legacy) => Ok(json!({"tools": self.about.tools()})),
            ("tools/list", Era::Modern) => Ok(cacheable(json!({"tools": self.about.tools()}))),
            _ => refused(METHOD_NOT_FOUND, format!("no method {method}")),
        }
    }

    fn cancel(&self, params: &Value) {
        let Some(id) = params.get("requestId") else { return };
        // Taken out here, so that whoever finishes the call finds it gone and says nothing.
        if let Some(call) = self.calls.lock().unwrap().remove(&id.to_string()) {
            call.cancel();
        }
    }

    /// A tools/call, on a thread of its own.
    fn call(self: &Arc<Self>, id: Value, params: Value, era: Era) {
        let tool = match Tool::parse(&params) {
            Ok(tool) => tool,
            Err(refusal) => return self.answer(&id, Err(refusal)),
        };
        let call = Arc::new(Call { era, cancelled: AtomicBool::new(false), stream: Mutex::new(None) });
        {
            let mut calls = self.calls.lock().unwrap();
            if calls.contains_key(&id.to_string()) {
                drop(calls);
                return self.answer(&id, refused(INVALID_REQUEST, format!("a request with id {id} is still being answered")));
            }
            calls.insert(id.to_string(), call.clone());
        }
        let (server, about) = (self.clone(), id.clone());
        let started = crate::threads::patiently("tool-call", None, move || {
            let token = params.get("_meta").and_then(|meta| meta.get("progressToken")).filter(|t| t.is_string() || t.is_number()).cloned();
            let outcome = server.with_progress(token, &call, |seen| match tool {
                Ok(tool) => server.run_tool(tool, &call, seen).unwrap_or_else(|error| Outcome { content: vec![text_block(explained(&error))], failed: true }),
                // The arguments are wrong: said to the model, which can do better.
                Err(message) => Outcome { content: vec![text_block(message)], failed: true },
            });
            server.finish(&id, outcome);
        });
        if let Err(error) = started {
            self.finish(&about, Outcome { content: vec![text_block(format!("no thread for it on this computer: {error}"))], failed: true });
        }
    }

    /// Answers a call, unless it was cancelled (or answered) already.
    fn finish(&self, id: &Value, outcome: Outcome) {
        // (the lock is not held while writing to the client)
        let call = self.calls.lock().unwrap().remove(&id.to_string());
        if let Some(call) = call {
            let result = json!({"content": outcome.content, "isError": outcome.failed});
            self.answer(id, Ok(if call.era == Era::Modern { complete(result) } else { result }));
        }
    }

    /// The machine stopped by itself: what was running gets an answer before the process ends.
    pub fn machine_stopped(&self, why: &str) {
        let waiting: Vec<String> = self.calls.lock().unwrap().keys().cloned().collect();
        for id in waiting {
            let id = serde_json::from_str(&id).unwrap_or(Value::Null);
            self.finish(&id, Outcome { content: vec![text_block(why)], failed: true });
        }
    }

    /// Runs `work`, telling the client every few seconds that it goes on, when it asked to be
    /// told: clients give up on a silent request sooner than on one that shows progress.
    fn with_progress<T>(&self, token: Option<Value>, call: &Call, work: impl FnOnce(&AtomicU64) -> T) -> T {
        let seen = AtomicU64::new(0);
        let Some(token) = token else { return work(&seen) };
        std::thread::scope(|scope| {
            let (done, wait) = channel::<()>();
            let seen = &seen;
            scope.spawn(move || {
                let started = Instant::now();
                while let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(PROGRESS_EVERY) {
                    if call.cancelled.load(Ordering::SeqCst) {
                        return;
                    }
                    let seconds = started.elapsed().as_secs();
                    let message = format!("running for {seconds} s, {} bytes of output", seen.load(Ordering::Relaxed));
                    self.send(json!({"jsonrpc": "2.0", "method": "notifications/progress",
                                     "params": {"progressToken": token, "progress": seconds, "message": message}}));
                }
            });
            let result = work(seen);
            drop(done);
            result
        })
    }

    /// Runs one command in the guest for `call`; closing its connection ends it.
    fn guest(
        &self,
        call: &Call,
        command: &agent::Command,
        timeout: Duration,
        on_output: impl FnMut(&[u8]),
        on_error: impl FnMut(&[u8]),
    ) -> Result<(agent::Exit, bool)> {
        let stream = Arc::new(agent::connect(&self.vsock, BOOT_TIMEOUT)?);
        *call.stream.lock().unwrap() = Some(stream.clone());
        // Cancelled before there was a connection to close.
        if call.cancelled.load(Ordering::SeqCst) {
            bail!("cancelled");
        }
        agent::run(&stream, command, Some(timeout), on_output, on_error)
    }

    /// One step of a file tool: `argv` in the guest, its stdout (at most `limit` bytes; more is an
    /// error) or what it said on stderr.
    fn step(&self, call: &Call, argv: &[&str], stdin: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
        let command = self.command(argv, stdin);
        let (mut out, mut err, mut over) = (Vec::new(), Vec::new(), false);
        let ended = self.guest(
            call,
            &command,
            FILE_TIMEOUT,
            |bytes| {
                if over || out.len() + bytes.len() > limit {
                    over = true;
                    call.stream.lock().unwrap().iter().for_each(|stream| stream.close());
                } else {
                    out.extend_from_slice(bytes);
                }
            },
            |bytes| err.extend_from_slice(&bytes[..bytes.len().min(4096usize.saturating_sub(err.len()))]),
        );
        if over {
            bail!("the file is larger than {} MiB, the most this tool takes: use run_command", limit >> 20);
        }
        finished(ended?, &err)?;
        Ok(out)
    }

    fn command(&self, argv: &[&str], stdin: Vec<u8>) -> agent::Command {
        agent::Command { argv: argv.iter().map(|word| word.to_string()).collect(), env: Vec::new(), cwd: self.about.cwd.clone(), stdin }
    }

    fn run_tool(&self, tool: Tool, call: &Call, seen: &AtomicU64) -> Result<Outcome> {
        let started = Instant::now();
        let name = tool.log_line();
        if let Some(log) = &self.log {
            log(&format!("[run] {name}"));
        }
        let outcome = match tool {
            Tool::Run { session: Some(session), command, cwd, env, timeout } => self.run_in_session(call, &session, command, cwd, env, timeout, seen),
            Tool::Run { session: None, command, cwd, env, timeout } => self.run_command(call, command, cwd, env, timeout, seen),
            Tool::Type { session, typed, enter, wait_for, timeout } => self.write_session(call, &session, typed, enter, wait_for, timeout, seen),
            Tool::Listen { session, wait_for, timeout } => self.read_session(call, &session, wait_for, timeout, seen),
            Tool::Sessions => Ok(self.list_sessions()),
            Tool::Close { session } => self.close_session(call, &session),
            Tool::Read { path, offset, limit } => self.read_file(call, &path, offset, limit),
            Tool::Write { path, content } => self.write_file(call, &path, content),
            Tool::Edit { path, old, new, all } => self.edit_file(call, &path, &old, &new, all),
        };
        if let Some(log) = &self.log {
            let seconds = started.elapsed().as_secs_f64();
            let end = match &outcome {
                _ if call.cancelled.load(Ordering::SeqCst) => "cancelled".to_string(),
                Ok((_, status)) => status.clone(),
                Err(error) => format!("failed: {error:#}"),
            };
            // (calls overlap: the end says whose it is, by the start of its line)
            log(&format!("[run] {end} after {seconds:.1}s: {}", log::shorten(&name, 200)));
        }
        outcome.map(|(outcome, _)| outcome)
    }

    fn run_command(&self, call: &Call, command: String, cwd: Option<String>, env: Vec<(String, String)>, timeout: u64, seen: &AtomicU64) -> Result<(Outcome, String)> {
        // stderr into stdout from the start, so that the two come in the order they were written.
        let mut command = self.command(&["/bin/sh", "-c", "exec /bin/sh -c \"$1\" 2>&1", "sh", &command], Vec::new());
        command.env = env;
        if cwd.is_some() {
            command.cwd = cwd;
        }
        let mut output = Output::new(|| self.save());
        let output_cell = std::cell::RefCell::new(&mut output);
        let mut take = |bytes: &[u8]| {
            seen.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            output_cell.borrow_mut().push(bytes);
        };
        // (all of it is stdout but for what the outer shell itself could not do)
        let ended = self.guest(call, &command, Duration::from_secs(timeout), &mut take, |bytes| output_cell.borrow_mut().push(bytes));
        let (text, note) = output.finish();
        let (exit, timed_out) = match ended {
            Ok(ended) => ended,
            // What it printed before the connection failed is worth having.
            Err(error) if !text.is_empty() => {
                return Ok((Outcome { content: vec![text_block(text), text_block(format!("[{}]", explained(&error)))], failed: true }, format!("failed: {error:#}")));
            }
            Err(error) => return Err(error),
        };
        let how = match exit {
            _ if timed_out => format!("killed after {timeout} s, its timeout_seconds"),
            agent::Exit::Code(code) => format!("exit code {code}"),
            agent::Exit::Signal(signal) => format!("killed by signal {signal}"),
        };
        let mut content = Vec::new();
        if !text.is_empty() {
            content.push(text_block(text));
        }
        let note = note.map(|note| format!("[{note}]\n")).unwrap_or_default();
        content.push(text_block(format!("{note}[{how}]")));
        Ok((Outcome { content, failed: timed_out }, how))
    }

    /// A new file in the guest for output too long for a result.
    fn save(&self) -> (Result<agent::Feed>, String) {
        let path = format!("/tmp/mcp-output/{}.txt", self.saved.fetch_add(1, Ordering::Relaxed) + 1);
        (agent::connect(&self.vsock, BOOT_TIMEOUT).and_then(|stream| agent::Feed::start(stream, &save_command(&path))), path)
    }

    fn session(&self, name: &str) -> Result<Arc<Session>> {
        let sessions = self.sessions.lock().unwrap();
        sessions.get(name).cloned().with_context(|| match sessions.len() {
            0 => format!("there is no session {name}, nor any other: run_command with session starts one"),
            _ => format!("there is no session {name}; there are: {}", sessions.keys().cloned().collect::<Vec<_>>().join(", ")),
        })
    }

    /// The session of that name, started when there is none; whether it was.
    fn session_or_new(&self, name: &str, cwd: Option<String>) -> Result<(Arc<Session>, bool)> {
        let _alone = self.starting.lock().unwrap();
        {
            let sessions = self.sessions.lock().unwrap();
            if let Some(session) = sessions.get(name) {
                return Ok((session.clone(), false));
            }
            if sessions.len() >= SESSIONS {
                bail!("there are {SESSIONS} sessions already, the most there can be: close_session ends one ({})", sessions.keys().cloned().collect::<Vec<_>>().join(", "));
            }
        }
        let nonce = session::new_nonce();
        let folder = format!("/tmp/.mcp-session-{nonce}");
        let command = Session::command(&folder, &nonce, cwd.or_else(|| self.about.cwd.clone()));
        let terminal = agent::Terminal::start(agent::connect(&self.vsock, BOOT_TIMEOUT)?, &command, session::COLUMNS, session::ROWS)?;
        let session = Session::start(name, folder, nonce, terminal)?;
        self.sessions.lock().unwrap().insert(name.to_string(), session.clone());
        Ok((session, true))
    }

    /// Ends a session and forgets it.
    fn drop_session(&self, call: &Call, session: &Arc<Session>) {
        session.close();
        let mut sessions = self.sessions.lock().unwrap();
        // (not another one started under its name since)
        if sessions.get(&session.name).is_some_and(|there| Arc::ptr_eq(there, session)) {
            sessions.remove(&session.name);
        }
        drop(sessions);
        let _ = self.step(call, &["rm", "-rf", "--", &session.folder], Vec::new(), 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in_session(&self, call: &Call, name: &str, command: String, cwd: Option<String>, env: Vec<(String, String)>, timeout: u64, seen: &AtomicU64) -> Result<(Outcome, String)> {
        // (a new shell that begins in `cwd`: one that is not there is an error, as without a session)
        let (session, new) = self.session_or_new(name, cwd.clone())?;
        let Some(alone) = session.read() else { bail!("{}", in_use(name)) };
        if session.ended().is_some() {
            return self.tell_ended(call, &session, &alone, "; the command was not run: call again for a new session of that name");
        }
        if !session.is_waiting() {
            bail!(
                "session {name} is busy, and the command was not run: {}. read_session reads its output, write_session types to it \
                 (key ctrl-c stops a program), and another session name is another shell",
                session.status()
            );
        }
        let script = session.script(&command, cwd.as_deref().filter(|_| !new), &env);
        self.step(call, &["/bin/sh", "-c", "cat > \"$1\"", "sh", &format!("{}/run", session.folder)], script.into_bytes(), 0)?;
        let before = session.type_command(&command, &call.cancelled)?;
        let mut output = Output::new(|| self.save());
        let stop = session.follow(&alone, Until::Command, usize::MAX, Instant::now() + Duration::from_secs(timeout), &call.cancelled, |text| {
            seen.fetch_add(text.len() as u64, Ordering::Relaxed);
            output.push(text.as_bytes());
        });
        if stop == Stop::Cancelled {
            session.type_in(&[3])?;
            bail!("cancelled");
        }
        let (text, note) = output.finish();
        let how = match stop {
            Stop::Done(Some(code)) => format!("exit code {code}"),
            Stop::Done(None) => "interrupted".into(),
            Stop::Ended => format!("session {name} {}; it is gone, and what is started under its name next is a new one", session.status()),
            _ => format!("still running after {timeout} s: read_session reads on, write_session types to it (key ctrl-c stops it)"),
        };
        if stop == Stop::Ended {
            self.drop_session(call, &session);
        }
        let mut content = Vec::new();
        if let Some(before) = before {
            // (as long as any output: up to a megabyte may have waited)
            let mut output = Output::new(|| self.save());
            output.push(before.as_bytes());
            let (before, note) = output.finish();
            let note = note.map(|note| format!("[{note}]\n")).unwrap_or_default();
            content.push(text_block(format!("[printed in the session before this command:]\n{before}\n{note}[the command's output:]")));
        }
        if !text.is_empty() {
            content.push(text_block(text));
        }
        let mut notes: Vec<String> = new.then(|| format!("new session {name}")).into_iter().collect();
        notes.extend(note);
        notes.push(how.clone());
        content.push(text_block(notes.iter().map(|note| format!("[{note}]")).collect::<Vec<_>>().join("\n")));
        Ok((Outcome { content, failed: false }, how))
    }

    /// The rest of the output of a session that ended by itself, which is then forgotten.
    fn tell_ended(&self, call: &Call, session: &Arc<Session>, alone: &session::Reading, and: &str) -> Result<(Outcome, String)> {
        let mut text = String::new();
        let stop = session.follow(alone, Until::Now, OUTPUT_LIMIT, Instant::now(), &call.cancelled, |more| text += more);
        let mut how = format!("session {} {}{and}", session.name, session.status());
        if stop == Stop::Full {
            how += "; there is more of its output: read_session goes on";
        } else {
            self.drop_session(call, session);
        }
        let mut content = Vec::new();
        if !text.is_empty() {
            content.push(text_block(text));
        }
        content.push(text_block(format!("[{how}]")));
        Ok((Outcome { content, failed: true }, how))
    }

    #[allow(clippy::too_many_arguments)]
    fn write_session(&self, call: &Call, name: &str, typed: Vec<u8>, enter: bool, wait_for: Option<String>, timeout: u64, seen: &AtomicU64) -> Result<(Outcome, String)> {
        let session = self.session(name)?;
        let alone = session.read();
        if let (Some(alone), Some(_)) = (&alone, session.ended()) {
            return self.tell_ended(call, &session, alone, "; nothing was typed");
        }
        let lines = typed.iter().filter(|&&byte| byte == b'\r').count() * enter as usize;
        session.type_in(&typed)?;
        let Some(alone) = alone else {
            let how = "typed; another call is waiting for this session's output, and what comes goes to its result".to_string();
            return Ok((Outcome { content: vec![text_block(format!("[{how}]"))], failed: false }, how));
        };
        let until = match &wait_for {
            Some(text) => Until::Text { text, after_lines: lines, prompt: true },
            None => Until::Quiet,
        };
        self.listen(call, &session, &alone, until, wait_for.as_deref(), timeout, seen)
    }

    fn read_session(&self, call: &Call, name: &str, wait_for: Option<String>, timeout: u64, seen: &AtomicU64) -> Result<(Outcome, String)> {
        let session = self.session(name)?;
        let Some(alone) = session.read() else { bail!("{}", in_use(name)) };
        let until = match &wait_for {
            Some(text) => Until::Text { text, after_lines: 0, prompt: false },
            None => Until::Quiet,
        };
        self.listen(call, &session, &alone, until, wait_for.as_deref(), timeout, seen)
    }

    /// What a session prints until `until`, and what it is doing then.
    #[allow(clippy::too_many_arguments)]
    fn listen(&self, call: &Call, session: &Arc<Session>, alone: &session::Reading, until: Until, wait_for: Option<&str>, timeout: u64, seen: &AtomicU64) -> Result<(Outcome, String)> {
        let mut text = String::new();
        let stop = session.follow(alone, until, OUTPUT_LIMIT, Instant::now() + Duration::from_secs(timeout), &call.cancelled, |more| {
            seen.fetch_add(more.len() as u64, Ordering::Relaxed);
            text += more;
        });
        let mut notes = Vec::new();
        match (stop, wait_for) {
            (Stop::Cancelled, _) => bail!("cancelled"),
            (Stop::Found, _) => {}
            (Stop::Full, _) => notes.push("there is more output: read_session goes on".to_string()),
            (Stop::Timeout, Some(wait_for)) => notes.push(format!("{wait_for:?} did not appear within {timeout} s")),
            (_, Some(wait_for)) => notes.push(format!("{wait_for:?} did not appear")),
            (Stop::Timeout, None) if text.is_empty() => notes.push(format!("nothing printed within {timeout} s")),
            (Stop::Timeout, None) => notes.push(format!("still printing after {timeout} s")),
            _ if text.is_empty() => notes.push("nothing new was printed".into()),
            _ => {}
        }
        match stop {
            Stop::Done(Some(code)) => notes.push(format!("the command ended: exit code {code}")),
            Stop::Done(None) => notes.push("the command was interrupted".into()),
            _ => {}
        }
        if let Stop::Done(_) = stop {
            session.is_waiting(); // (its prompt comes right after)
        }
        notes.push(format!("session {}: {}", session.name, session.status()));
        if stop == Stop::Ended {
            self.drop_session(call, session);
            notes.push("it is gone, and what is started under its name next is a new one".into());
        }
        let how = notes.join("; ");
        let mut content = Vec::new();
        if !text.is_empty() {
            content.push(text_block(text));
        }
        content.push(text_block(format!("[{how}]")));
        Ok((Outcome { content, failed: false }, how))
    }

    fn list_sessions(&self) -> (Outcome, String) {
        let sessions: Vec<_> = self.sessions.lock().unwrap().values().cloned().collect();
        let lines: Vec<String> = sessions.iter().map(|session| format!("{}: {}; {} bytes not read", session.name, session.status(), session.unread())).collect();
        let text = if lines.is_empty() { "no sessions: run_command with session starts one".into() } else { lines.join("\n") };
        (Outcome { content: vec![text_block(text)], failed: false }, format!("{} sessions", lines.len()))
    }

    fn close_session(&self, call: &Call, name: &str) -> Result<(Outcome, String)> {
        let session = self.session(name)?;
        let mut content = Vec::new();
        let mut notes = Vec::new();
        // (a call that reads it now gets the rest, and hears of the end)
        if let Some(alone) = session.read() {
            let mut output = Output::new(|| self.save());
            session.follow(&alone, Until::Now, usize::MAX, Instant::now(), &call.cancelled, |more| output.push(more.as_bytes()));
            let (text, note) = output.finish();
            if !text.is_empty() {
                content.push(text_block(text));
            }
            notes.extend(note);
        }
        self.drop_session(call, &session);
        notes.push(format!("closed session {name}"));
        content.push(text_block(format!("[{}]", notes.join("; "))));
        Ok((Outcome { content, failed: false }, format!("closed session {name}")))
    }

    fn read_file(&self, call: &Call, path: &str, offset: u64, limit: u64) -> Result<(Outcome, String)> {
        let head = self.step(call, &["/bin/sh", "-c", &format!("{NO_FOLDER} exec head -c 8192 -- \"$1\""), "sh", path], Vec::new(), IMAGE_LIMIT)?;
        if let Some(mime) = image_type(&head) {
            let image = self.step(call, &["cat", "--", path], Vec::new(), IMAGE_LIMIT)?;
            let content = vec![json!({"type": "image", "data": protocol::base64(&image), "mimeType": mime})];
            return Ok((Outcome { content, failed: false }, format!("{} bytes, {mime}", image.len())));
        }
        if head.contains(&0) {
            bail!("{path} is a binary file: look at it with run_command (file, xxd, strings)");
        }
        let mut lines = Lines::new(limit);
        let mut err = Vec::new();
        let ended = self.guest(
            call,
            &self.command(&["tail", "-n", &format!("+{offset}"), "--", path], Vec::new()),
            FILE_TIMEOUT,
            |bytes| {
                if !lines.push(bytes) {
                    call.stream.lock().unwrap().iter().for_each(|stream| stream.close());
                }
            },
            |bytes| err.extend_from_slice(&bytes[..bytes.len().min(4096usize.saturating_sub(err.len()))]),
        );
        // Enough was read: the connection was closed on the rest.
        if !lines.more {
            finished(ended?, &err)?;
        }
        if call.cancelled.load(Ordering::SeqCst) {
            bail!("cancelled");
        }
        let (bytes, note) = lines.finish(offset);
        let mut notes: Vec<String> = note.into_iter().collect();
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                notes.push("not UTF-8: the bytes that are not are shown as \u{fffd}; do not write this back".into());
                String::from_utf8_lossy(error.as_bytes()).into_owned()
            }
        };
        if text.is_empty() && notes.is_empty() {
            notes.push(if head.is_empty() { "the file is empty".into() } else { format!("the file has fewer than {offset} lines") });
        }
        let read = format!("{} bytes", text.len());
        let mut content = Vec::new();
        if !text.is_empty() {
            content.push(text_block(text));
        }
        if !notes.is_empty() {
            content.push(text_block(format!("[{}]", notes.join("; "))));
        }
        Ok((Outcome { content, failed: false }, read))
    }

    /// Writes through `cat >`, which keeps the file's mode and follows a link.
    fn put(&self, call: &Call, path: &str, content: Vec<u8>) -> Result<()> {
        self.step(call, &["/bin/sh", "-c", "mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1\"", "sh", path], content, IMAGE_LIMIT)?;
        Ok(())
    }

    fn write_file(&self, call: &Call, path: &str, content: String) -> Result<(Outcome, String)> {
        let _alone = self.writing.lock().unwrap();
        let wrote = format!("wrote {} bytes to {path}", content.len());
        self.put(call, path, content.into_bytes())?;
        Ok((Outcome { content: vec![text_block(wrote.clone())], failed: false }, wrote))
    }

    fn edit_file(&self, call: &Call, path: &str, old: &str, new: &str, all: bool) -> Result<(Outcome, String)> {
        let _alone = self.writing.lock().unwrap();
        let before = self.step(call, &["/bin/sh", "-c", &format!("{NO_FOLDER} exec cat -- \"$1\""), "sh", path], Vec::new(), EDIT_LIMIT)?;
        let before = String::from_utf8(before).ok().with_context(|| format!("{path} is not UTF-8 text: change it with run_command"))?;
        let (after, count) = replace(&before, old, new, all).map_err(|why| anyhow::anyhow!("{path}: {why}"))?;
        self.put(call, path, after.into_bytes())?;
        let did = format!("replaced {count} occurrence{} in {path}", if count == 1 { "" } else { "s" });
        Ok((Outcome { content: vec![text_block(did.clone())], failed: false }, did))
    }
}

fn in_use(name: &str) -> String {
    format!("another call is waiting for session {name}'s output: write_session can type to it meanwhile, or cancel that call")
}

fn server_info() -> Value {
    json!({"name": "collabo-core", "title": "collaboCore sandbox", "version": platform::VERSION})
}

/// A result as 2026-07-28 has it.
fn complete(mut result: Value) -> Value {
    result["resultType"] = json!("complete");
    result["_meta"] = json!({META_SERVER: server_info()});
    result
}

/// `complete`, for what stays the same as long as this process: an hour. Private: it names folders
/// of this computer.
fn cacheable(result: Value) -> Value {
    let mut result = complete(result);
    result["ttlMs"] = json!(3_600_000);
    result["cacheScope"] = json!("private");
    result
}

/// An error for the model. The guest resets its vsock device as it shuts down, just before the
/// machine stops.
fn explained(error: &anyhow::Error) -> String {
    match format!("{error:#}") {
        said if said.contains("vsock device was reset") => "the sandbox was shut down; the server is stopping".into(),
        said => said,
    }
}

/// Whether a file tool's step went well; else what it said.
fn finished((exit, timed_out): (agent::Exit, bool), said: &[u8]) -> Result<()> {
    match exit {
        _ if timed_out => bail!("the file did not answer within {} s", FILE_TIMEOUT.as_secs()),
        agent::Exit::Code(0) => Ok(()),
        _ => match String::from_utf8_lossy(said).trim() {
            "" => bail!("failed with status {}", exit.status()),
            said => bail!("{said}"),
        },
    }
}

/// `text` with `old` replaced by `new`, and how many times.
fn replace(text: &str, old: &str, new: &str, all: bool) -> std::result::Result<(String, usize), String> {
    if old.is_empty() {
        return Err("old_text is empty: write_file writes a whole file".into());
    }
    if old == new {
        return Err("old_text and new_text are the same".into());
    }
    match text.matches(old).count() {
        0 => Err("old_text is not in it; nothing was changed".into()),
        1 => Ok((text.replacen(old, new, 1), 1)),
        count if all => Ok((text.replace(old, new), count)),
        count => Err(format!("old_text is in it {count} times; nothing was changed (give more of the text around it, or replace_all)")),
    }
}

/// The image types a model can look at, by their first bytes.
fn image_type(head: &[u8]) -> Option<&'static str> {
    match head {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        _ => None,
    }
}

/// A checked tools/call.
#[derive(Debug, PartialEq)]
enum Tool {
    Run { session: Option<String>, command: String, cwd: Option<String>, env: Vec<(String, String)>, timeout: u64 },
    Read { path: String, offset: u64, limit: u64 },
    Write { path: String, content: String },
    Edit { path: String, old: String, new: String, all: bool },
    Type { session: String, typed: Vec<u8>, enter: bool, wait_for: Option<String>, timeout: u64 },
    Listen { session: String, wait_for: Option<String>, timeout: u64 },
    Sessions,
    Close { session: String },
}

impl Tool {
    /// A call with no such tool is a protocol error; wrong arguments are the tool's (the inner
    /// error), which the model sees.
    fn parse(params: &Value) -> std::result::Result<std::result::Result<Tool, String>, Refusal> {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return refused(INVALID_PARAMS, "tools/call needs the tool's name");
        };
        let empty = Map::new();
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(arguments)) => arguments,
            Some(_) => return refused(INVALID_PARAMS, "arguments must be an object"),
        };
        match name {
            "run_command" | "read_file" | "write_file" | "edit_file" | "write_session" | "read_session" | "list_sessions" | "close_session" => Ok(Tool::arguments(name, arguments)),
            _ => refused(INVALID_PARAMS, format!("Unknown tool: {name}")),
        }
    }

    fn arguments(name: &str, arguments: &Map<String, Value>) -> std::result::Result<Tool, String> {
        let known: &[&str] = match name {
            "run_command" => &["command", "session", "cwd", "env", "timeout_seconds"],
            "read_file" => &["path", "offset", "limit"],
            "write_file" => &["path", "content"],
            "edit_file" => &["path", "old_text", "new_text", "replace_all"],
            "write_session" => &["session", "text", "enter", "key", "wait_for", "timeout_seconds"],
            "read_session" => &["session", "wait_for", "timeout_seconds"],
            "list_sessions" => &[],
            _ => &["session"],
        };
        // (an argument ignored would be a call that did something else than was asked)
        if let Some(unknown) = arguments.keys().find(|key| !known.contains(&key.as_str())) {
            let takes = if known.is_empty() { "none".into() } else { known.join(", ") };
            return Err(format!("{name} has no argument {unknown}: it takes {takes}"));
        }
        let given = |key: &str| arguments.get(key).filter(|value| !value.is_null());
        let optional = |key: &str| match given(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("{key} must be a string")),
        };
        let text = |key: &str| optional(key)?.ok_or_else(|| format!("{name} needs {key}"));
        // What becomes an argument or a variable of a program ends at a NUL.
        let word = |key: &str, text: String| match text.contains('\0') {
            true => Err(format!("{key} must not hold a NUL character")),
            false => Ok(text),
        };
        let path = || match word("path", text("path")?)? {
            path if path.is_empty() => Err("path is empty".to_string()),
            path => Ok(path),
        };
        // (some clients send 5.0 for 5)
        let number = |key: &str, default: u64, most: u64| match given(key) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .or_else(|| value.as_f64().filter(|n| n.fract() == 0.0 && *n >= 1.0 && *n < 9e15).map(|n| n as u64))
                .filter(|n| (1..=most).contains(n))
                .ok_or_else(|| match most {
                    u64::MAX => format!("{key} must be a whole number, 1 or more"),
                    _ => format!("{key} must be a whole number from 1 to {most}"),
                }),
        };
        let session = |given: String| match given.len() {
            1..=64 if given.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)) => Ok(given),
            _ => Err("session must be a name of 1 to 64 letters, digits, '.', '_' or '-'".to_string()),
        };
        let truth = |key: &str, default: bool| match given(key) {
            None => Ok(default),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(format!("{key} must be true or false")),
        };
        let wait_for = || optional("wait_for").map(|text| text.filter(|text| !text.is_empty()));
        Ok(match name {
            "run_command" => Tool::Run {
                session: optional("session")?.map(session).transpose()?,
                command: word("command", text("command")?)?,
                cwd: optional("cwd")?.map(|cwd| word("cwd", cwd)).transpose()?.filter(|cwd| !cwd.is_empty()),
                env: match given("env") {
                    None => Vec::new(),
                    Some(Value::Object(entries)) => entries
                        .iter()
                        .map(|(key, value)| match value.as_str() {
                            _ if key.is_empty() || key.contains(['=', '\0']) => Err(format!("env: {key:?} is not a variable's name")),
                            Some(value) => Ok((key.clone(), word("env", value.to_string())?)),
                            None => Err(format!("env: {key} must be a string")),
                        })
                        .collect::<std::result::Result<_, _>>()?,
                    Some(_) => return Err("env must be an object of strings".into()),
                },
                timeout: number("timeout_seconds", TIMEOUT, TIMEOUT_MAX)?,
            },
            "read_file" => Tool::Read { path: path()?, offset: number("offset", 1, u64::MAX)?, limit: number("limit", READ_LINES, u64::MAX)? },
            "write_file" => Tool::Write { path: path()?, content: text("content")? },
            "write_session" => {
                let (typed, enter) = match (optional("text")?, optional("key")?) {
                    (Some(text), None) => {
                        let enter = truth("enter", true)?;
                        // (Enter is a carriage return, in the text too; one at its end is that Enter)
                        let text = text.replace("\r\n", "\r").replace('\n', "\r");
                        let text = if enter { text.strip_suffix('\r').unwrap_or(&text).to_string() + "\r" } else { text };
                        if text.len() > TYPED_LIMIT {
                            return Err(format!("text is {} bytes, more than the {TYPED_LIMIT} that can be typed at once: write_file it, and have the program read the file", text.len()));
                        }
                        if text.split('\r').any(|line| line.len() > TYPED_LINE) {
                            return Err(format!("text has a line over {TYPED_LINE} bytes, more than a terminal takes: write_file it, and have the program read the file"));
                        }
                        (text.into_bytes(), true)
                    }
                    (None, Some(name)) => {
                        if given("enter").is_some() {
                            return Err("enter goes with text, not with key".into());
                        }
                        (session::key(&name).ok_or_else(|| format!("there is no key {name:?}: see write_session's description of key"))?, false)
                    }
                    _ => return Err("write_session needs text or key, one of them".into()),
                };
                Tool::Type { session: session(text("session")?)?, typed, enter, wait_for: wait_for()?, timeout: number("timeout_seconds", SESSION_WAIT, TIMEOUT_MAX)? }
            }
            "read_session" => Tool::Listen { session: session(text("session")?)?, wait_for: wait_for()?, timeout: number("timeout_seconds", SESSION_WAIT, TIMEOUT_MAX)? },
            "list_sessions" => Tool::Sessions,
            "close_session" => Tool::Close { session: session(text("session")?)? },
            _ => Tool::Edit {
                path: path()?,
                old: text("old_text")?,
                new: text("new_text")?,
                all: truth("replace_all", false)?,
            },
        })
    }

    /// The call as the exec log has it (never a variable's value, a file's content or what is typed).
    fn log_line(&self) -> String {
        match self {
            Tool::Run { session, command, cwd, .. } => {
                let session = session.as_deref().map(|session| format!(" session={session}")).unwrap_or_default();
                let cwd = cwd.as_deref().map(|cwd| format!(" cwd={}", log::quote(cwd))).unwrap_or_default();
                format!("run_command{session}{cwd}: {}", log::quote_all(&["sh", "-c", command]))
            }
            Tool::Read { path, .. } => format!("read_file: {}", log::quote(path)),
            Tool::Write { path, .. } => format!("write_file: {}", log::quote(path)),
            Tool::Edit { path, .. } => format!("edit_file: {}", log::quote(path)),
            // (it may be a password)
            Tool::Type { session, typed, .. } => format!("write_session: {session}, {} bytes", typed.len()),
            Tool::Listen { session, .. } => format!("read_session: {session}"),
            Tool::Sessions => "list_sessions".into(),
            Tool::Close { session } => format!("close_session: {session}"),
        }
    }
}

/// The part of a text file `read_file` gives: whole lines, up to a number of them and
/// `OUTPUT_LIMIT` bytes.
struct Lines {
    limit: u64,
    lines: u64,
    bytes: Vec<u8>,
    /// There is more than was taken.
    more: bool,
}

impl Lines {
    fn new(limit: u64) -> Lines {
        Lines { limit, lines: 0, bytes: Vec::new(), more: false }
    }

    /// Takes what fits; false when that is all it will take.
    fn push(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if self.more || self.lines == self.limit || self.bytes.len() == OUTPUT_LIMIT {
                self.more = true;
                return false;
            }
            self.bytes.push(byte);
            self.lines += (byte == b'\n') as u64;
        }
        true
    }

    /// The bytes, and what to know about them. `offset` is the first line's number.
    fn finish(mut self, offset: u64) -> (Vec<u8>, Option<String>) {
        if !self.more {
            return (self.bytes, None);
        }
        if self.lines == 0 {
            self.bytes.truncate(last_whole(&self.bytes));
            let shown = self.bytes.len();
            return (self.bytes, Some(format!("line {offset} is longer than this: only its first {shown} bytes are here; run_command can cut out the rest")));
        }
        // Back to the end of the last whole line.
        let end = self.bytes.iter().rposition(|&byte| byte == b'\n').map_or(0, |at| at + 1);
        self.bytes.truncate(end);
        let last = offset + self.lines - 1;
        (self.bytes, Some(format!("lines {offset}-{last}; there is more: go on with offset {}", last + 1)))
    }
}

fn save_command(path: &str) -> agent::Command {
    let script = "mkdir -p /tmp/mcp-output && cat > \"$1\"";
    agent::Command { argv: ["/bin/sh", "-c", script, "sh", path].map(str::to_string).into(), env: Vec::new(), cwd: None, stdin: Vec::new() }
}

/// A command's output: whole up to `OUTPUT_LIMIT`; beyond it the beginning and the end, with all
/// of it (up to `SAVED_LIMIT`) going to a file in the guest as it comes.
struct Output<O: FnMut() -> (Result<agent::Feed>, String)> {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: u64,
    /// Makes the file, once there is too much.
    open: O,
    file: Option<(Result<agent::Feed>, String)>,
}

impl<O: FnMut() -> (Result<agent::Feed>, String)> Output<O> {
    fn new(open: O) -> Self {
        Output { head: Vec::new(), tail: Default::default(), total: 0, open, file: None }
    }

    fn push(&mut self, bytes: &[u8]) {
        let before = self.total;
        self.total += bytes.len() as u64;
        if self.total > OUTPUT_LIMIT as u64 && self.file.is_none() {
            // Until now everything is in the head and the tail.
            let mut file = (self.open)();
            let (front, back) = self.tail.as_slices();
            for part in [&self.head[..], front, back] {
                feed(&mut file.0, part);
            }
            self.file = Some(file);
        }
        if let Some((file, _)) = &mut self.file {
            let room = SAVED_LIMIT.saturating_sub(before).min(bytes.len() as u64) as usize;
            feed(file, &bytes[..room]);
        }
        let half = OUTPUT_LIMIT / 2;
        let to_head = bytes.len().min(half - self.head.len());
        self.head.extend_from_slice(&bytes[..to_head]);
        self.tail.extend(&bytes[to_head..]);
        let extra = self.tail.len().saturating_sub(half);
        self.tail.drain(..extra);
    }

    /// The text to show, and what is to be said about it.
    fn finish(self) -> (String, Option<String>) {
        let Output { mut head, tail, total, file, .. } = self;
        let tail = Vec::from(tail);
        let Some((file, path)) = file else {
            head.extend_from_slice(&tail);
            return (String::from_utf8_lossy(&head).into_owned(), None);
        };
        head.truncate(last_whole(&head));
        let start = (0..tail.len().min(4)).find(|&i| tail[i] & 0xc0 != 0x80).unwrap_or(0);
        let tail = &tail[start..];
        let missing = total - (head.len() + tail.len()) as u64;
        let text = format!("{}\n[… {missing} bytes left out here …]\n{}", String::from_utf8_lossy(&head), String::from_utf8_lossy(tail));
        let note = match file.and_then(agent::Feed::finish) {
            Ok(()) if total > SAVED_LIMIT => format!("{total} bytes of output; the first {SAVED_LIMIT} are in {path}"),
            Ok(()) => format!("{total} bytes of output; all of it is in {path}"),
            Err(error) => format!("{total} bytes of output; it could not all be saved in {path}: {error:#}"),
        };
        (text, Some(note))
    }
}

/// Where the last whole UTF-8 character of `bytes` ends.
fn last_whole(bytes: &[u8]) -> usize {
    match std::str::from_utf8(&bytes[bytes.len().saturating_sub(4)..]) {
        Ok(_) => bytes.len(),
        Err(_) => (bytes.len().saturating_sub(4)..bytes.len())
            .rev()
            .find(|&i| bytes[i] & 0xc0 != 0x80)
            .map_or(bytes.len(), |i| {
                let length = match bytes[i] {
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => 1,
                };
                if i + length > bytes.len() { i } else { bytes.len() }
            }),
    }
}

/// More of the output into its file; the first failure stays, for `finish` to tell.
fn feed(file: &mut Result<agent::Feed>, bytes: &[u8]) {
    if let Ok(open) = file {
        if let Err(error) = open.write(bytes) {
            *file = Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the server wrote, kept.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The answers to `input` (no machine behind it: nothing here may reach the guest).
    fn talk(input: &str) -> Vec<Value> {
        let about = About {
            cwd: Some("/work".into()),
            mounts: vec![("/home/me/p".into(), "/work".into(), false)],
            network: None,
            python: true,
            tools: false,
            addons: Vec::new(),
        };
        let kept = Kept::default();
        Server::writing_to(vsock::Vsock::new(3), about, None, Box::new(kept.clone())).serve(input.as_bytes());
        let bytes = kept.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    fn modern(id: u32, method: &str, version: &str) -> String {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"_meta": {META_VERSION: version, META_CAPABILITIES: {}}}}).to_string() + "\n"
    }

    #[test]
    fn clients_with_a_handshake() {
        for (asked, given) in [("2025-06-18", "2025-06-18"), ("2024-11-05", "2024-11-05"), ("2099-01-01", "2025-11-25")] {
            let hello = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": asked}});
            let answers = talk(&format!(
                "{hello}\n{}\n\n{}\n{}\n",
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
            ));
            assert_eq!(answers.len(), 3);
            assert_eq!(answers[0]["result"]["protocolVersion"], given);
            assert!(answers[0]["result"]["instructions"].as_str().unwrap().contains("/work is the host's /home/me/p"));
            assert_eq!(answers[1]["id"], "a");
            assert_eq!(answers[1]["result"]["tools"].as_array().unwrap().len(), 8);
            assert!(answers[1]["result"].get("ttlMs").is_none());
            assert_eq!(answers[2]["error"]["code"], METHOD_NOT_FOUND);
        }
    }

    #[test]
    fn clients_without_one() {
        let answers = talk(&(modern(1, "server/discover", "2026-07-28") + &modern(2, "tools/list", "2026-07-28") + &modern(3, "tools/list", "1900-01-01") + &modern(4, "ping", "2026-07-28")));
        assert_eq!(answers[0]["result"]["supportedVersions"], json!(MODERN));
        assert_eq!(answers[0]["result"]["_meta"][META_SERVER]["name"], "collabo-core");
        assert_eq!((&answers[1]["result"]["resultType"], &answers[1]["result"]["cacheScope"]), (&json!("complete"), &json!("private")));
        assert_eq!((&answers[2]["error"]["code"], &answers[2]["error"]["data"]["requested"]), (&json!(UNSUPPORTED_VERSION), &json!("1900-01-01")));
        assert_eq!(answers[3]["error"]["code"], METHOD_NOT_FOUND);
    }

    #[test]
    fn what_is_not_a_request() {
        let answers = talk(concat!(
            "nonsense\n",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "\n", // neither a version nor initialize
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#, "\n",
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, "\n",
            r#"{"jsonrpc":"2.0","id":9,"result":{}}"#, "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":77}}"#, "\n",
            r#"[{"jsonrpc":"2.0","id":3,"method":"ping"},{"jsonrpc":"2.0","id":4,"method":"ping"}]"#, "\n",
        ));
        let codes: Vec<&Value> = answers.iter().map(|answer| &answer["error"]["code"]).collect();
        assert_eq!(codes, [&json!(PARSE_ERROR), &json!(INVALID_PARAMS), &json!(INVALID_PARAMS), &json!(INVALID_REQUEST), &Value::Null, &Value::Null]);
        assert_eq!((&answers[4]["id"], &answers[5]["id"]), (&json!(3), &json!(4)));
    }

    #[test]
    fn calls_are_checked() {
        let parse = |name: &str, arguments: Value| Tool::parse(&json!({"name": name, "arguments": arguments}));
        assert_eq!(parse("rm", json!({})).unwrap_err().code, INVALID_PARAMS);
        assert_eq!(
            parse("run_command", json!({"command": "ls", "env": {"A": "b"}, "timeout_seconds": 5.0})).unwrap(),
            Ok(Tool::Run { session: None, command: "ls".into(), cwd: None, env: vec![("A".into(), "b".into())], timeout: 5 })
        );
        assert_eq!(parse("read_file", json!({"path": "a", "limit": null})).unwrap(), Ok(Tool::Read { path: "a".into(), offset: 1, limit: READ_LINES }));
        let typed = |arguments: Value| match parse("write_session", arguments).unwrap().unwrap() {
            Tool::Type { typed, enter, .. } => (String::from_utf8(typed).unwrap(), enter),
            other => panic!("{other:?}"),
        };
        assert_eq!(typed(json!({"session": "a", "text": "x\ny"})), ("x\ry\r".into(), true));
        assert_eq!(typed(json!({"session": "a", "text": "x\n"})), ("x\r".into(), true));
        assert_eq!(typed(json!({"session": "a", "text": "x", "enter": false})), ("x".into(), true));
        assert_eq!(typed(json!({"session": "a", "key": "ctrl-c"})), ("\u{3}".into(), false));
        for (name, arguments, says) in [
            ("run_command", json!({}), "needs command"),
            ("run_command", json!({"command": "a\u{0}b"}), "NUL"),
            ("run_command", json!({"command": "ls", "timeout": 5}), "no argument timeout"),
            ("run_command", json!({"command": "ls", "timeout_seconds": 0}), "from 1 to"),
            ("run_command", json!({"command": "ls", "env": {"A=B": "c"}}), "not a variable's name"),
            ("read_file", json!({"path": ""}), "empty"),
            ("read_file", json!({"path": "a", "offset": -1}), "1 or more"),
            ("write_file", json!({"path": "a"}), "needs content"),
            ("edit_file", json!({"path": "a", "old_text": "b", "new_text": "c", "replace_all": "yes"}), "true or false"),
            ("run_command", json!({"command": "ls", "session": "a b"}), "must be a name"),
            ("write_session", json!({"session": "a"}), "text or key"),
            ("write_session", json!({"session": "a", "text": "b", "key": "enter"}), "one of them"),
            ("write_session", json!({"session": "a", "key": "f99"}), "no key"),
            ("write_session", json!({"session": "a", "text": "x".repeat(TYPED_LINE + 1)}), "a line over"),
            ("read_session", json!({}), "needs session"),
            ("list_sessions", json!({"session": "a"}), "takes none"),
        ] {
            let said = parse(name, arguments).unwrap().unwrap_err();
            assert!(said.contains(says), "{said}");
        }
    }

    #[test]
    fn edits() {
        assert_eq!(replace("a b a", "b", "c", false), Ok(("a c a".into(), 1)));
        assert_eq!(replace("a b a", "a", "c", true), Ok(("c b c".into(), 2)));
        assert!(replace("a b a", "a", "c", false).unwrap_err().contains("2 times"));
        assert!(replace("a", "x", "c", false).unwrap_err().contains("not in it"));
        assert!(replace("a", "", "c", true).is_err() && replace("a", "a", "a", true).is_err());
    }

    #[test]
    fn files_are_read_by_whole_lines() {
        let read = |text: &str, limit: u64, offset: u64| {
            let mut lines = Lines::new(limit);
            let _ = text.as_bytes().chunks(7).all(|chunk| lines.push(chunk));
            let (bytes, note) = lines.finish(offset);
            (String::from_utf8(bytes).unwrap(), note)
        };
        assert_eq!(read("a\nb\n", 2, 1), ("a\nb\n".into(), None));
        assert_eq!(read("a\nb", 9, 1), ("a\nb".into(), None));
        assert_eq!(read("a\nb\nc", 2, 11), ("a\nb\n".into(), Some("lines 11-12; there is more: go on with offset 13".into())));
        // Past the size: back to the last whole line; a line longer than it is cut at a character.
        let line = "x".repeat(OUTPUT_LIMIT / 2) + "\n";
        let (text, note) = read(&line.repeat(3), 9, 1);
        assert_eq!((text, note.unwrap()), (line, "lines 1-1; there is more: go on with offset 2".into()));
        let (text, note) = read(&("x".to_string() + &"한".repeat(OUTPUT_LIMIT)), 9, 4);
        assert!(text.ends_with('한') && text.len() > OUTPUT_LIMIT - 3 && note.unwrap().starts_with("line 4 is longer"));
    }

    #[test]
    fn long_output_keeps_both_ends_and_says_so() {
        let output = |bytes: &[u8]| {
            let mut output = Output::new(|| (Err(anyhow::anyhow!("no guest")), "/tmp/x".into()));
            bytes.chunks(1000).for_each(|chunk| output.push(chunk));
            output.finish()
        };
        let text = "가나다\n".repeat(OUTPUT_LIMIT / 10);
        assert_eq!(output(text.as_bytes()), (text, None));
        let text = "start ".to_string() + &"가".repeat(OUTPUT_LIMIT) + " end";
        let (shown, note) = output(text.as_bytes());
        assert!(shown.starts_with("start 가") && shown.ends_with("가 end") && !shown.contains('\u{fffd}'));
        let missing: usize = shown.split("[… ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        let marker = format!("\n[… {missing} bytes left out here …]\n");
        assert_eq!(shown.len() - marker.len() + missing, text.len());
        assert!(note.unwrap().contains("could not all be saved in /tmp/x: no guest"));
    }
}
