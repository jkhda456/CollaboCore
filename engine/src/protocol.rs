//! The control protocol between an app (the Flutter/Dart package) and this process:
//! newline-delimited JSON on stdin/stdout, stderr free-form. The same protocol the Node
//! runtime served (`runtime/src/protocol.mjs`), so the Dart package needs no change.
//!
//!   app -> engine   {"id": 1, "method": "exec", "params": {...}}
//!   engine -> app   {"id": 1, "result": {...}}  or  {"id": 1, "error": {"kind", "message"}}
//!   engine -> app   {"event": "console", ...}
//!
//! Methods: start, exec, readFile, writeFile, console.write, console.resize (the guest tty's size,
//! set through the agent), policy.update,
//! reply, exportZip, stop. Events: ready, console, network, execOutput, hostCall, permission,
//! sshAgent, serial, vpn ({status: "connecting"/"up"/"down", detail}), exit.
//!
//! start.config: cpus, preempt (false: no tick interrupting programs, machine.rs), sharedMemory
//! (false: no memory shared between guest processes, shared_map.rs), memory (the most the guest's
//! RAM and programs take together, bytes or "1G"; none: no limit, program_memory.rs), diskWriteTotal,
//! diskWriteRate (the most the guest writes to its mounted folders, in this run and per second, as
//! memory is written, from 1M; limits.rs), allowOutsideLinks (true: links
//! the guest makes in a mount that lead out of it are real links of the host's, fs.rs), python, tools,
//! gui {settings of the display in tools.cpio}, addons {name:
//! settings} (addons.rs), mounts [{hostPath, guestPath, readOnly, format: for an image file, as
//! --mount's options have it, "ext4", "qcow2+ext4,p1"; its extension may do}] (mounts.rs), network {allow,
//! deny, allowHostLoopback, secrets, extraAllowedHeaders, ask, skipTlsVerify, privateNetworks
//! ("allow"/"deny"/"only"), dataTotal, downloadRate, uploadRate (the most data it moves, in this run
//! and per second; limits.rs), presetFiles ([paths]: more of what "preset:NAME" in allow and deny
//! may name, presets.rs), vpn (a configuration file's path, or {file | config: its text, dns:
//! [IP...]}: the guest's network through that tunnel from the start, vpn.rs)}, hostExec, hostFunctions, permissionTimeoutMs, sshAgent ("off",
//! "ask", "allow"), sshAgentSocket, serial {mode: "off"/"ask"/"allow", devices: [path globs or
//! usb:VID:PID[:SERIAL]]} (serial.rs), quiet, consoleSize. policy.update takes network, hostExec,
//! hostFunctions, sshAgent, sshAgentSocket and serial.
//!
//! permission events (answered with reply {id, allow, remember?}): kind "exec" / "open" (hostExec:
//! ask), "network" (target "host:port" that network.ask leaves to the app), "ssh-agent" (target
//! "sign with <key>"), "serial" (target "open the serial port <device>"). remember (default true)
//! keeps a network, ssh-agent or serial answer for the session.
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Map, Value};

use crate::mounts::Mount;
use crate::{addons, agent, console, egress, hostfn, http, image_fs, intercept, machine, net, serial, sshagent, virtio, vpn, vsock, zip};
use crate::presets::Presets;

pub const PROTOCOL_VERSION: u64 = 1;

pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = chunk.iter().enumerate().fold(0u32, |value, (index, byte)| value | (*byte as u32) << (16 - 8 * index));
        for index in 0..4 {
            out.push(match index <= chunk.len() {
                true => ALPHABET[(triple >> (18 - 6 * index) & 0x3f) as usize] as char,
                false => '=',
            });
        }
    }
    out
}

fn unbase64(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(anyhow!("invalid base64")),
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

/// Where the engine finds what it boots.
pub struct Images {
    pub kernel: PathBuf,
    pub initramfs: Vec<PathBuf>,
    /// The CPython overlay, added unless the app asks for `python: false`.
    pub python: Option<PathBuf>,
    /// The tools overlay (curl, ssh, git, screen, gui), added unless the app asks for `tools: false`.
    pub tools: Option<PathBuf>,
    /// Where the add-on images are (`<name>.cpio` + `<name>.json`), added only when asked for.
    pub addon_dir: Option<PathBuf>,
}

/// A failure the app should see with a kind it can match on.
struct Failure {
    kind: &'static str,
    message: String,
}

fn failed<T>(kind: &'static str, message: impl Into<String>) -> std::result::Result<T, Failure> {
    Err(Failure { kind, message: message.into() })
}

type Answer = std::result::Result<Value, Failure>;

impl From<anyhow::Error> for Failure {
    fn from(error: anyhow::Error) -> Failure {
        Failure { kind: "failed", message: format!("{error:#}") }
    }
}

/// Writes one JSON message per line to the app, from any thread.
#[derive(Clone)]
struct Out(Arc<Mutex<()>>);

impl Out {
    fn send(&self, message: Value) {
        let _guard = self.0.lock().unwrap();
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{message}");
        let _ = stdout.flush();
    }

    fn event(&self, name: &str, mut fields: Map<String, Value>) {
        fields.insert("event".into(), json!(name));
        self.send(Value::Object(fields));
    }
}

/// The running sandbox, once `start` has booted it.
struct Running {
    vsock: vsock::Vsock,
    stopper: machine::Stopper,
    console: std::sync::mpsc::Sender<Vec<u8>>,
    mounts: Vec<Mount>,
    /// Both policies can be replaced while the guest runs (`policy.update`).
    network: Arc<RwLock<http::Policy>>,
    /// The app's answers to network questions, forgotten when the policy changes.
    network_answers: Arc<Mutex<HashMap<String, bool>>>,
    ssh_agent: Arc<RwLock<sshagent::Policy>>,
    ssh_answers: sshagent::Answers,
    serial: Arc<RwLock<serial::Policy>>,
    serial_answers: serial::Answers,
    host_policy: Arc<RwLock<hostfn::HostPolicy>>,
    host_functions: hostfn::HostFunctions,
}

pub struct Server {
    images: Images,
    out: Out,
    running: RwLock<Option<Arc<Running>>>,
}

impl Server {
    pub fn new(images: Images) -> Server {
        Server { images, out: Out(Arc::new(Mutex::new(()))), running: RwLock::new(None) }
    }

    /// Serves until stdin ends or `stop` arrives.
    ///
    /// Every request runs on its own thread: a command in the guest can take minutes, and
    /// while it runs the app still has to be able to answer the host calls it makes.
    pub fn serve(self) -> Result<()> {
        let server = Arc::new(self);
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let message: Value = match serde_json::from_str(&line) {
                Ok(message) => message,
                Err(_) => {
                    server.out.send(json!({"id": null, "error": {"kind": "bad-request", "message": "not valid JSON"}}));
                    continue;
                }
            };
            let id = message.get("id").cloned().unwrap_or(Value::Null);
            let method = message.get("method").and_then(Value::as_str).unwrap_or("").to_string();
            let params = message.get("params").cloned().unwrap_or_else(|| json!({}));

            let stop = method == "stop";
            let worker = server.clone();
            let about = id.clone();
            let answering = crate::threads::patiently("request", None, move || {
                let answer = worker.dispatch(&method, &params, &id);
                match answer {
                    Ok(result) => worker.out.send(json!({"id": id, "result": result})),
                    Err(failure) => {
                        worker.out.send(json!({"id": id, "error": {"kind": failure.kind, "message": failure.message}}))
                    }
                }
            });
            let answering = match answering {
                Ok(answering) => answering,
                Err(error) => {
                    let message = format!("no thread for it on this computer: {error}");
                    server.out.send(json!({"id": about, "error": {"kind": "failed", "message": message}}));
                    if stop {
                        break;
                    }
                    continue;
                }
            };
            if stop {
                let _ = answering.join();
                break;
            }
        }
        // The app went away, or asked to stop: do not leave a guest running without an owner.
        if let Some(running) = server.running.read().unwrap().as_ref() {
            running.host_functions.close();
            crate::disk::settle(&running.vsock);
            running.stopper.stop();
        }
        std::thread::sleep(Duration::from_millis(50));
        Ok(())
    }

    fn dispatch(&self, method: &str, params: &Value, id: &Value) -> Answer {
        match method {
            "start" => self.start(params),
            "exec" => self.exec_method(params, id),
            "readFile" => self.read_file(params),
            "writeFile" => self.write_file(params),
            "console.write" => self.console_write(params),
            "console.resize" => self.console_resize(params),
            "policy.update" => self.update_policy(params),
            "reply" => self.reply(params),
            "exportZip" => self.export_zip(params),
            "stop" => {
                if let Some(running) = self.running.read().unwrap().as_ref() {
                    crate::disk::settle(&running.vsock);
                    running.stopper.stop();
                }
                Ok(json!({}))
            }
            other => failed("unknown-method", format!("no method \"{other}\"")),
        }
    }

    fn running(&self) -> std::result::Result<Arc<Running>, Failure> {
        match self.running.read().unwrap().as_ref() {
            Some(running) => Ok(running.clone()),
            None => failed("not-started", "call start first"),
        }
    }

    fn start(&self, params: &Value) -> Answer {
        if self.running.read().unwrap().is_some() {
            return failed("already-started", "the sandbox is already running");
        }
        let config = params.get("config").cloned().unwrap_or_else(|| json!({}));
        let cpus = config.get("cpus").and_then(Value::as_u64).unwrap_or(2).clamp(1, 32) as u32;
        let preempt = config.get("preempt").and_then(Value::as_bool).unwrap_or(true);
        let share_memory = config.get("sharedMemory").and_then(Value::as_bool).unwrap_or(true);
        // A limit: bytes, or a text with K, M or G. Err: not one that `check` takes.
        let network_config = config.get("network").cloned().unwrap_or(Value::Null);
        let size_in = |config: &Value, name: &str, check: fn(u64) -> Result<u64>| match config.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(size)) => crate::log::parse_size(size).and_then(check).map(Some).map_err(|_| ()),
            Some(size) => size.as_u64().ok_or(()).and_then(|bytes| check(bytes).map(Some).map_err(|_| ())),
        };
        let size = |name: &str, check: fn(u64) -> Result<u64>| size_in(&config, name, check);
        let Ok(memory) = size("memory", crate::program_memory::check) else {
            return failed("bad-request", "memory: a size from 256M to 4G (bytes, or a text with K, M or G)");
        };
        let (Ok(disk_total), Ok(disk_rate)) =
            (size("diskWriteTotal", crate::limits::check), size("diskWriteRate", crate::limits::check))
        else {
            return failed("bad-request", "diskWriteTotal, diskWriteRate: a size from 1M (bytes, or a text with K, M or G)");
        };
        let disk_writes = crate::limits::DiskWrites::new(disk_total, disk_rate);
        let net_rate = |name: &str| size_in(&network_config, name, crate::limits::check_network_rate);
        let (Ok(net_total), Ok(download), Ok(upload)) =
            (size_in(&network_config, "dataTotal", crate::limits::check), net_rate("downloadRate"), net_rate("uploadRate"))
        else {
            return failed("bad-request", "network: dataTotal is a size from 1M, downloadRate and uploadRate from 10K (bytes, or a text with K, M or G)");
        };
        let net_limits = crate::limits::NetLimits::new(net_total, download, upload);
        let outside_links = config.get("allowOutsideLinks").and_then(Value::as_bool).unwrap_or(false);
        let python = config.get("python").and_then(Value::as_bool).unwrap_or(true);
        let tools = config.get("tools").and_then(Value::as_bool).unwrap_or(true);
        let gui_config = match config.get("gui") {
            None | Some(Value::Null) => None,
            Some(Value::Object(settings)) => Some(settings.clone()),
            Some(_) => return failed("bad-request", "gui: an object of settings (defaultSize, maxSize, capture, ...)"),
        };
        let quiet = config.get("quiet").and_then(Value::as_bool).unwrap_or(false);

        if let Some(mode) = config.get("hostExec").and_then(Value::as_str) {
            if !["deny", "ask", "allow"].contains(&mode) {
                return failed("bad-request", "hostExec must be one of deny, ask, allow");
            }
        }
        let ssh_agent = match ssh_agent_policy(&config, sshagent::Policy { mode: sshagent::Mode::Off, socket: None }) {
            Ok(policy) => policy,
            Err(message) => return failed("bad-request", message),
        };
        let serial_ports = match serial_policy(&config, serial::Policy::default()) {
            Ok(policy) => policy,
            Err(message) => return failed("bad-request", message),
        };

        // Mounts: a host folder each, mounted by the guest's /etc/rc from the command line.
        let mut mounts: Vec<Mount> = Vec::new();
        for (index, entry) in config.get("mounts").and_then(Value::as_array).cloned().unwrap_or_default().iter().enumerate() {
            let host_path = entry.get("hostPath").and_then(Value::as_str).unwrap_or("");
            let guest_path = entry.get("guestPath").and_then(Value::as_str).unwrap_or("").trim_end_matches('/').to_string();
            if host_path.is_empty() || guest_path.is_empty() {
                return failed("bad-request", format!("mounts[{index}] needs hostPath and guestPath"));
            }
            let host_path = std::path::PathBuf::from(host_path);
            // `format`: as --mount's options have it ("ext4", "qcow2+ext4,p1"), for an image file
            let options = match entry.get("format") {
                None | Some(Value::Null) => Ok(crate::mount_spec::Options::default()),
                Some(Value::String(format)) => crate::mount_spec::Options::parse(format),
                Some(_) => Err("format: a string".to_string()),
            };
            let mut options = match options {
                Ok(options) => options,
                Err(why) => return failed("bad-request", format!("mounts[{index}]: {why}")),
            };
            options.read_only |= entry.get("readOnly").and_then(Value::as_bool).unwrap_or(false);
            if !safe_guest_path(&guest_path) {
                return failed(
                    "bad-request",
                    format!(
                        "mounts[{index}]: guestPath \"{guest_path}\" must be an absolute path of letters, \
                         digits, . _ - / outside system directories"
                    ),
                );
            }
            if mounts.iter().any(|mount| mount.guest_path == guest_path) {
                return failed("bad-request", format!("two mounts at {guest_path}"));
            }
            let mount = match Mount::new(&host_path, &guest_path, &options, index) {
                Ok(mount) => mount,
                Err(why) => return failed("bad-request", format!("mounts[{index}]: {why}")),
            };
            if mount.is_folder() && !host_path.is_dir() {
                return failed("bad-request", format!("mounts[{index}]: {} is not a directory", host_path.display()));
            }
            mounts.push(mount);
        }

        let addons = match addons::resolve(self.images.addon_dir.as_deref(), config.get("addons")) {
            Ok(addons) => addons,
            Err(message) => return failed("bad-request", message),
        };
        let network = match network_policy(config.get("network")) {
            Ok(policy) => Arc::new(RwLock::new(policy)),
            Err(message) => return failed("bad-request", message),
        };
        {
            let mut policy = network.write().unwrap();
            policy.addon_headers = addons.headers.clone();
            policy.addon_secrets = addons.secrets.clone();
        }
        // The VPN, before anything of the guest's can go out.
        let networked = !matches!(config.get("network"), Some(Value::Bool(false)));
        let egress = match vpn_settings(config.get("network").and_then(|network| network.get("vpn"))) {
            Err(message) => return failed("bad-request", message),
            Ok(None) => egress::Egress::Host,
            Ok(Some(_)) if !networked => egress::Egress::Host,
            Ok(Some(settings)) => {
                let out = self.out.clone();
                let observer: vpn::Observer = Arc::new(move |event: vpn::Event| {
                    let vpn::Event::State { status, detail } = event;
                    let mut fields = Map::new();
                    fields.insert("status".into(), json!(status.name()));
                    fields.insert("detail".into(), json!(detail));
                    out.event("vpn", fields);
                });
                match vpn::Vpn::start(settings, Some(observer)) {
                    Ok(vpn) => egress::Egress::Vpn(vpn),
                    Err(error) => return failed("bad-request", format!("network.vpn: {error:#}")),
                }
            }
        };
        let vsock = vsock::Vsock::new(3);
        // Host functions: what the app answers itself, and whether it lets the guest run
        // programs on this computer.
        let host_policy = Arc::new(RwLock::new(hostfn::HostPolicy {
            host_exec: hostfn::HostExec::parse(config.get("hostExec").and_then(Value::as_str).unwrap_or("deny")),
            functions: config
                .get("hostFunctions")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default(),
            permission_timeout: Duration::from_millis(
                config.get("permissionTimeoutMs").and_then(Value::as_u64).unwrap_or(120_000),
            ),
            ..Default::default()
        }));
        let ask_out = self.out.clone();
        let host_functions = hostfn::HostFunctions::new(
            host_policy.clone(),
            Arc::new(move |asked: hostfn::Ask| {
                let mut fields = Map::new();
                match asked {
                    hostfn::Ask::Call { call_id, function, args } => {
                        fields.insert("callId".into(), json!(call_id));
                        fields.insert("fn".into(), json!(function));
                        fields.insert("args".into(), args);
                        ask_out.event("hostCall", fields);
                    }
                    hostfn::Ask::Permission { request_id, kind, argv, cwd, gui, target } => {
                        fields.insert("requestId".into(), json!(request_id));
                        fields.insert("kind".into(), json!(kind));
                        fields.insert("argv".into(), json!(argv));
                        fields.insert("cwd".into(), json!(cwd));
                        fields.insert("gui".into(), json!(gui));
                        if let Some(target) = target {
                            fields.insert("target".into(), json!(target));
                        }
                        ask_out.event("permission", fields);
                    }
                }
            }),
        );
        host_functions.serve(&vsock, hostfn::PORT)?;

        // The host's ssh-agent, when the app lends it: the guest's SSH_AUTH_SOCK comes here.
        let ssh_lent = ssh_agent.mode != sshagent::Mode::Off;
        let ssh_agent = Arc::new(RwLock::new(ssh_agent));
        let ssh_answers: sshagent::Answers = Arc::new(Mutex::new(HashMap::new()));
        {
            let (asker_functions, observer_out) = (host_functions.clone(), self.out.clone());
            sshagent::serve(
                &vsock,
                ssh_agent.clone(),
                ssh_answers.clone(),
                Arc::new(move |target: &str| asker_functions.ask_permission("ssh-agent", target)),
                Arc::new(move |event: sshagent::Event| {
                    let mut fields = Map::new();
                    fields.insert("op".into(), json!(event.op));
                    if let Some(key) = event.key {
                        fields.insert("key".into(), json!(key));
                    }
                    fields.insert("allowed".into(), json!(event.allowed));
                    if let Some(reason) = event.reason {
                        fields.insert("reason".into(), json!(reason));
                    }
                    observer_out.event("sshAgent", fields);
                }),
            )?;
        }

        // The host's serial ports, when the app shares them: c-sh's `serial:` targets come here.
        let serial_ports = Arc::new(RwLock::new(serial_ports));
        let serial_answers: serial::Answers = Arc::new(Mutex::new(HashMap::new()));
        {
            let (asker_functions, observer_out) = (host_functions.clone(), self.out.clone());
            serial::serve(
                &vsock,
                serial_ports.clone(),
                serial_answers.clone(),
                Arc::new(move |target: &str| asker_functions.ask_permission("serial", target)),
                Arc::new(move |event: serial::Event| {
                    let mut fields = Map::new();
                    fields.insert("op".into(), json!(event.op));
                    if !event.device.is_empty() {
                        fields.insert("device".into(), json!(event.device));
                    }
                    fields.insert("allowed".into(), json!(event.allowed));
                    if let Some(reason) = event.reason {
                        fields.insert("reason".into(), json!(reason));
                    }
                    observer_out.event("serial", fields);
                }),
            )?;
        }

        // Hosts the network policy does not name, under `ask`: one question per host:port,
        // remembered for the session unless the app answers with remember: false. policy.update
        // forgets the answers.
        let answers: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));
        let asker: http::Asker = {
            let (answers, host_functions) = (answers.clone(), host_functions.clone());
            Arc::new(move |_via: &'static str, target: &str| {
                if let Some(known) = answers.lock().unwrap().get(target) {
                    return *known;
                }
                let (allow, remember) = host_functions.ask_permission("network", target).unwrap_or((false, false));
                if remember {
                    answers.lock().unwrap().insert(target.to_string(), allow);
                }
                allow
            })
        };
        let out = self.out.clone();
        http::serve(
            &vsock,
            http::DEFAULT_PORT,
            network.clone(),
            Some(Arc::new(move |event: http::Event| {
                let mut fields = Map::new();
                fields.insert("via".into(), json!("api"));
                fields.insert("method".into(), json!(event.method));
                fields.insert("url".into(), json!(event.url));
                fields.insert("kind".into(), json!("request"));
                if event.blocked {
                    fields.insert("blocked".into(), json!(true));
                    fields.insert("errorKind".into(), json!("denied"));
                }
                if event.unverified {
                    fields.insert("tlsVerified".into(), json!(false));
                }
                match (event.status, event.error) {
                    (Some(status), _) => {
                        fields.insert("phase".into(), json!("response"));
                        fields.insert("status".into(), json!(status));
                    }
                    (None, Some(error)) => {
                        fields.insert("phase".into(), json!("failed"));
                        fields.insert("error".into(), json!(error.clone()));
                        fields.insert("reason".into(), json!(error));
                    }
                    _ => {}
                }
                out.event("network", fields);
            })),
            Some(asker.clone()),
            egress.clone(),
            net_limits.clone(),
        )?;


        // Packet level: a NIC whose gateway is this process, unless the app turned the
        // network off entirely.
        let mut args: Vec<String> = vec!["collabo.agent=1".into()];
        // The guest's own HTTPS clients get the app's secrets too: TLS to those hosts ends here
        // (intercept.rs), with a session CA the guest trusts.
        let interceptor = match networked {
            false => None,
            true => {
                let out = self.out.clone();
                Some(intercept::Interceptor::new(
                    network.clone(),
                    Some(Arc::new(move |event: intercept::Event| {
                        let mut fields = Map::new();
                        fields.insert("via".into(), json!("net"));
                        fields.insert("kind".into(), json!("request"));
                        fields.insert("method".into(), json!(event.method));
                        fields.insert("url".into(), json!(event.url));
                        fields.insert("secrets".into(), json!(event.secrets));
                        if event.blocked {
                            fields.insert("blocked".into(), json!(true));
                            fields.insert("errorKind".into(), json!("denied"));
                        }
                        match (event.status, event.error) {
                            (_, Some(error)) => {
                                fields.insert("phase".into(), json!("failed"));
                                fields.insert("reason".into(), json!(error));
                            }
                            (Some(status), None) => {
                                fields.insert("phase".into(), json!("response"));
                                fields.insert("status".into(), json!(status));
                            }
                            _ => {}
                        }
                        out.event("network", fields);
                    })),
                    Some(asker.clone()),
                    egress.clone(),
                )?)
            }
        };
        let session_ca = interceptor.as_ref().map(|interceptor| interceptor.ca_pem().to_string());
        let stack = networked.then(|| {
            let out = self.out.clone();
            net::Stack::new(
                network.clone(),
                Some(Arc::new(move |event: net::Event| {
                    let mut fields = Map::new();
                    fields.insert("via".into(), json!("net"));
                    match event {
                        net::Event::Dns { host, addresses, blocked, reason, record, server } => {
                            fields.insert("kind".into(), json!("dns"));
                            fields.insert("host".into(), json!(host));
                            if record != "A" {
                                fields.insert("type".into(), json!(record));
                            }
                            if let Some(server) = server {
                                fields.insert("server".into(), json!(server));
                            }
                            if !addresses.is_empty() {
                                fields.insert("addresses".into(), json!(addresses));
                            }
                            if blocked {
                                fields.insert("blocked".into(), json!(true));
                            }
                            if let Some(reason) = reason {
                                fields.insert("reason".into(), json!(reason));
                            }
                        }
                        net::Event::Ping { ip, rtt, blocked, reason } => {
                            fields.insert("kind".into(), json!("ping"));
                            fields.insert("ip".into(), json!(ip));
                            match rtt {
                                Some(rtt) => {
                                    fields.insert("phase".into(), json!("reply"));
                                    fields.insert("rttMs".into(), json!((rtt.as_secs_f64() * 1000.0 * 10.0).round() / 10.0));
                                }
                                None => {
                                    fields.insert("phase".into(), json!("failed"));
                                }
                            }
                            if blocked {
                                fields.insert("blocked".into(), json!(true));
                            }
                            if let Some(reason) = reason {
                                fields.insert("reason".into(), json!(reason));
                            }
                        }
                        net::Event::Connect { id, ip, port, phase, blocked, reason } => {
                            fields.insert("kind".into(), json!("connect"));
                            fields.insert("id".into(), json!(id));
                            fields.insert("ip".into(), json!(ip));
                            fields.insert("port".into(), json!(port));
                            fields.insert("phase".into(), json!(phase));
                            if blocked {
                                fields.insert("blocked".into(), json!(true));
                            }
                            if let Some(reason) = reason {
                                fields.insert("reason".into(), json!(reason));
                            }
                        }
                    }
                    out.event("network", fields);
                })),
                Some(asker.clone()),
                interceptor.clone(),
                egress.clone(),
                net_limits.clone(),
            )
        });
        if quiet {
            args.push("collabo.quiet=1".into());
        }
        if ssh_lent {
            args.push("collabo.sshagent=1".into());
        }
        let console_out = self.out.clone();
        let console = console::Console::new(
            config.get("consoleSize").and_then(|size| size.get("cols")).and_then(Value::as_u64).unwrap_or(100) as u16,
            config.get("consoleSize").and_then(|size| size.get("rows")).and_then(Value::as_u64).unwrap_or(30) as u16,
            Box::new(move |bytes| {
                let mut fields = Map::new();
                fields.insert("dataBase64".into(), json!(base64(bytes)));
                console_out.event("console", fields);
            }),
        );

        let mut devices: Vec<Box<dyn virtio::Device>> = vec![Box::new(console), vsock.device()];
        if let Some(stack) = &stack {
            devices.push(stack.device());
            args.extend(net::Stack::kernel_arguments());
        }
        for mount in &mut mounts {
            let (argument, device) = mount.device(outside_links, disk_writes.as_ref())?;
            args.push(argument);
            devices.push(device);
        }

        // The first initramfs (the one with /init) is unpacked into the guest's memory; the
        // archives over it are served from here when they can be (image_fs.rs).
        let mut initramfs = Vec::new();
        let mut layers = Vec::new();
        for (index, path) in self.images.initramfs.iter().enumerate() {
            match index {
                0 => initramfs = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
                _ => layers.push(image_fs::Layer::File(path.clone())),
            }
        }
        if python {
            match &self.images.python {
                Some(path) => layers.push(image_fs::Layer::File(path.clone())),
                None => return failed("bad-request", "this runtime has no Python image; start with python: false"),
            }
        }
        if tools {
            match &self.images.tools {
                Some(path) => layers.push(image_fs::Layer::File(path.clone())),
                None => return failed("bad-request", "this runtime has no tools image; start with tools: false"),
            }
        }
        layers.extend(addons.layers);
        if let Some(settings) = &gui_config {
            layers.push(image_fs::Layer::Bytes(gui_settings(settings)));
        }
        if let Some(pem) = &session_ca {
            layers.push(image_fs::Layer::Bytes(cpio_overlay(&[("etc", None), ("etc/ssl", None), ("etc/ssl/collabo-ca.pem", Some(pem.as_bytes()))])));
        }
        let (initcpio, images) = image_fs::arrange(initramfs, layers)?;
        // /init lays the images over the initramfs.
        if let Some(images) = images {
            args.push(format!("collabo.images={}", image_fs::TAG));
            devices.push(Box::new(images));
        }
        let kernel = std::fs::read(&self.images.kernel)
            .with_context(|| format!("reading {}", self.images.kernel.display()))?;

        let boot_out = self.out.clone();
        let mut machine = machine::Machine::boot(machine::BootOptions {
            kernel,
            devices,
            args,
            cpus,
            initcpio,
            boot_console: Box::new(move |bytes| {
                let mut fields = Map::new();
                fields.insert("dataBase64".into(), json!(base64(bytes)));
                boot_out.event("console", fields);
            }),
            exec_log: None,
            preempt,
            share_memory,
            memory,
        })
        .context("booting the kernel")?;

        let (stopper, console_input) = (machine.stopper(), machine.console_input());
        let exit_out = self.out.clone();
        std::thread::spawn(move || {
            let termination = machine.run();
            let mut fields = Map::new();
            match termination {
                Ok(machine::Termination::Clean) => {
                    fields.insert("reason".into(), json!("stopped"));
                }
                Ok(machine::Termination::PowerOff) => {
                    fields.insert("reason".into(), json!("poweroff"));
                }
                Ok(machine::Termination::Panic) => {
                    fields.insert("reason".into(), json!("panicked"));
                }
                Err(error) => {
                    fields.insert("reason".into(), json!("failed"));
                    fields.insert("message".into(), json!(format!("{error:#}")));
                }
            }
            exit_out.event("exit", fields);
            // The app has its answer; the process leaves with the guest.
            std::thread::sleep(Duration::from_millis(50));
            crate::vpn::stop_all();
            std::process::exit(0);
        });

        // The guest is ready when its agent answers.
        agent::connect(&vsock, Duration::from_secs(60)).map_err(Failure::from)?;

        let reported = json!({
            "cpus": cpus,
            "hostExec": config.get("hostExec").cloned().unwrap_or_else(|| json!("deny")),
            "hostFunctions": config.get("hostFunctions").cloned().unwrap_or_else(|| json!([])),
            "python": python,
            "tools": tools,
            "addons": addons.names,
            "sshAgent": config.get("sshAgent").cloned().unwrap_or_else(|| json!("off")),
            "serial": {
                "mode": format!("{:?}", serial_ports.read().unwrap().mode).to_lowercase(),
                "devices": serial_ports.read().unwrap().devices.clone(),
            },
            "quiet": quiet,
            "mounts": mounts.iter().map(|mount| json!({
                "hostPath": mount.host_path.to_string_lossy(),
                "guestPath": mount.guest_path,
                "readOnly": mount.read_only,
            })).collect::<Vec<_>>(),
            "network": redacted_network(config.get("network")),
        });
        *self.running.write().unwrap() =
            Some(Arc::new(Running {
                vsock,
                stopper,
                console: console_input,
                mounts,
                network,
                network_answers: answers,
                ssh_agent,
                ssh_answers,
                serial: serial_ports,
                serial_answers,
                host_policy,
                host_functions,
            }));
        self.out.event("ready", Map::new());
        Ok(json!({"version": PROTOCOL_VERSION, "config": reported}))
    }

    /// Runs one command in the guest and answers with its output.
    fn exec(&self, params: &Value, id: Option<&Value>) -> std::result::Result<ExecResult, Failure> {
        let running = self.running()?;
        let argv = match (params.get("argv").and_then(Value::as_array), params.get("command").and_then(Value::as_str)) {
            (_, Some(command)) => vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()],
            (Some(argv), None) => argv.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            (None, None) => return failed("bad-request", "exec needs argv or command"),
        };
        if argv.is_empty() {
            return failed("bad-request", "exec needs a command");
        }
        let stdin = match (params.get("stdinBase64").and_then(Value::as_str), params.get("stdin").and_then(Value::as_str)) {
            (Some(text), _) => unbase64(text).map_err(Failure::from)?,
            (None, Some(text)) => text.as_bytes().to_vec(),
            (None, None) => Vec::new(),
        };
        let env = params
            .get("env")
            .and_then(Value::as_object)
            .map(|env| env.iter().map(|(name, value)| (name.clone(), value.as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default();
        let timeout = params.get("timeoutMs").and_then(Value::as_u64).unwrap_or(120_000);
        let streaming = params.get("stream").and_then(Value::as_bool).unwrap_or(false);

        let command = agent::Command {
            argv,
            env,
            cwd: params.get("cwd").and_then(Value::as_str).map(str::to_string),
            stdin,
        };
        let stream = agent::connect(&running.vsock, Duration::from_secs(30)).map_err(Failure::from)?;
        let started = Instant::now();

        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let (out, execution) = (self.out.clone(), id.cloned());
        let emit = |name: &str, bytes: &[u8]| {
            if let (true, Some(id)) = (streaming, &execution) {
                let mut fields = Map::new();
                fields.insert("execId".into(), id.clone());
                fields.insert("stream".into(), json!(name));
                fields.insert("dataBase64".into(), json!(base64(bytes)));
                out.event("execOutput", fields);
            }
        };
        let (exit, timed_out) = agent::run(
            &stream,
            &command,
            (timeout > 0).then(|| Duration::from_millis(timeout)),
            |bytes| {
                stdout.extend_from_slice(bytes);
                emit("stdout", bytes);
            },
            |bytes| {
                stderr.extend_from_slice(bytes);
                emit("stderr", bytes);
            },
        )
        .map_err(Failure::from)?;

        Ok(ExecResult { exit, stdout, stderr, timed_out, duration: started.elapsed() })
    }

    fn exec_method(&self, params: &Value, id: &Value) -> Answer {
        let result = self.exec(params, Some(id))?;
        Ok(json!({
            "exitCode": match result.exit { agent::Exit::Code(code) => json!(code), _ => Value::Null },
            "signal": match result.exit { agent::Exit::Signal(signal) => json!(signal), _ => Value::Null },
            "timedOut": result.timed_out,
            "truncated": false,
            "durationMs": result.duration.as_millis() as u64,
            "stdoutBase64": base64(&result.stdout),
            "stderrBase64": base64(&result.stderr),
        }))
    }

    fn read_file(&self, params: &Value) -> Answer {
        let Some(path) = params.get("path").and_then(Value::as_str) else {
            return failed("bad-request", "path is required");
        };
        let result = self.exec(&json!({"argv": ["cat", "--", path]}), None)?;
        match result.exit {
            agent::Exit::Code(0) => Ok(json!({"dataBase64": base64(&result.stdout)})),
            _ => failed("failed", String::from_utf8_lossy(&result.stderr).trim().to_string()),
        }
    }

    fn write_file(&self, params: &Value) -> Answer {
        let Some(path) = params.get("path").and_then(Value::as_str) else {
            return failed("bad-request", "path is required");
        };
        let data = match (params.get("dataBase64").and_then(Value::as_str), params.get("data").and_then(Value::as_str)) {
            (Some(text), _) => text.to_string(),
            (None, Some(text)) => base64(text.as_bytes()),
            (None, None) => base64(b""),
        };
        let mode = match params.get("mode").and_then(Value::as_u64) {
            Some(mode) => format!("chmod {mode:o} \"$1\" && "),
            None => String::new(),
        };
        let script = format!("mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\" && {mode}true");
        let result = self.exec(
            &json!({"argv": ["/bin/sh", "-c", script, "sh", path], "stdinBase64": data}),
            None,
        )?;
        match result.exit {
            agent::Exit::Code(0) => Ok(json!({})),
            _ => failed("failed", String::from_utf8_lossy(&result.stderr).trim().to_string()),
        }
    }

    /// The app's terminal changed size: the guest's tty follows (in the background: the agent
    /// may be busy for a moment, and the app need not wait).
    fn console_resize(&self, params: &Value) -> Answer {
        let running = self.running()?;
        let size = |key: &str| params.get(key).and_then(Value::as_u64).map(|n| n.clamp(10, 1000) as u16);
        let (Some(columns), Some(rows)) = (size("cols"), size("rows")) else {
            return failed("bad-request", "console.resize needs cols and rows");
        };
        let vsock = running.vsock.clone();
        crate::threads::spawn("resize", move || {
            if let Err(error) = agent::resize_console(&vsock, columns, rows) {
                eprintln!("collabo-core: console.resize: {error:#}");
            }
        })
        .map_err(|error| Failure::from(anyhow::Error::from(error)))?;
        Ok(json!({}))
    }

    fn console_write(&self, params: &Value) -> Answer {
        let running = self.running()?;
        let bytes = match (params.get("dataBase64").and_then(Value::as_str), params.get("data").and_then(Value::as_str)) {
            (Some(text), _) => unbase64(text).map_err(Failure::from)?,
            (None, Some(text)) => text.as_bytes().to_vec(),
            (None, None) => Vec::new(),
        };
        let _ = running.console.send(bytes);
        Ok(json!({}))
    }

    /// Replaces the policies the app set at start. Requests already in flight keep the old one.
    fn update_policy(&self, params: &Value) -> Answer {
        let running = self.running()?;
        if let Some(network) = params.get("network") {
            if let Err(message) = apply_network_policy(&mut running.network.write().unwrap(), Some(network)) {
                return failed("bad-request", message);
            }
            running.network_answers.lock().unwrap().clear();
        }
        if params.get("sshAgent").is_some() || params.get("sshAgentSocket").is_some() {
            let current = running.ssh_agent.read().unwrap().clone();
            match ssh_agent_policy(params, current) {
                Ok(policy) => *running.ssh_agent.write().unwrap() = policy,
                Err(message) => return failed("bad-request", message),
            }
            running.ssh_answers.lock().unwrap().clear();
        }
        if params.get("serial").is_some() {
            let current = running.serial.read().unwrap().clone();
            match serial_policy(params, current) {
                Ok(policy) => *running.serial.write().unwrap() = policy,
                Err(message) => return failed("bad-request", message),
            }
            running.serial_answers.lock().unwrap().clear();
        }
        {
            let mut policy = running.host_policy.write().unwrap();
            if let Some(mode) = params.get("hostExec").and_then(Value::as_str) {
                policy.host_exec = hostfn::HostExec::parse(mode);
            }
            if let Some(functions) = params.get("hostFunctions").and_then(Value::as_array) {
                policy.functions = functions.iter().filter_map(Value::as_str).map(str::to_string).collect();
            }
        }
        Ok(json!({}))
    }

    /// The app's answer to a hostCall or a permission request.
    fn reply(&self, params: &Value) -> Answer {
        let running = self.running()?;
        let Some(id) = params.get("id").and_then(Value::as_u64) else {
            return failed("bad-request", "reply needs the id of the question");
        };
        let reply = match (params.get("error"), params.get("allow")) {
            (Some(error), _) => hostfn::Reply::Error {
                kind: error.get("kind").and_then(Value::as_str).unwrap_or("failed").to_string(),
                message: match error.get("message").and_then(Value::as_str) {
                    Some(message) => message.to_string(),
                    None => error.as_str().unwrap_or("the app refused").to_string(),
                },
            },
            (None, Some(allow)) => hostfn::Reply::Allow {
                allow: allow.as_bool().unwrap_or(false),
                remember: params.get("remember").and_then(Value::as_bool).unwrap_or(true),
            },
            (None, None) => hostfn::Reply::Result(params.get("result").cloned().unwrap_or(Value::Null)),
        };
        match running.host_functions.reply(id, reply) {
            true => Ok(json!({})),
            false => failed("unknown-id", format!("nothing is waiting for an answer with id {id}")),
        }
    }

    fn export_zip(&self, params: &Value) -> Answer {
        let running = self.running()?;
        let guest_path = params.get("guestPath").and_then(Value::as_str).unwrap_or("");
        let Some(mount) = running.mounts.iter().find(|mount| mount.guest_path == guest_path) else {
            let mounted: Vec<&str> = running.mounts.iter().map(|mount| mount.guest_path.as_str()).collect();
            return failed("bad-request", format!("{guest_path} is not a mounted folder ({})", mounted.join(", ")));
        };
        if !mount.is_folder() {
            return failed("bad-request", format!("{guest_path} is an image's: only a shared folder can be exported"));
        }
        let Some(out_file) = params.get("outFile").and_then(Value::as_str) else {
            return failed("bad-request", "outFile is required");
        };
        let (entries, bytes) = zip::write_folder(&mount.host_path, std::path::Path::new(out_file)).map_err(Failure::from)?;
        Ok(json!({"entries": entries, "bytes": bytes}))
    }
}

struct ExecResult {
    exit: agent::Exit,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    duration: Duration,
}

/// Where a mount may appear in the guest: an absolute path of plain characters, not the root
/// and not over the system directories the guest boots from.
fn safe_guest_path(path: &str) -> bool {
    const SYSTEM: [&str; 8] = ["proc", "sys", "dev", "bin", "sbin", "usr", "etc", "lib"];
    if !path.starts_with('/') || path == "/" || path.contains("//") || path.contains("..") {
        return false;
    }
    if !path.chars().all(|c| c.is_ascii_alphanumeric() || ".-_/".contains(c)) {
        return false;
    }
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    !SYSTEM.contains(&first)
}

/// The display's settings (the `gui` command in tools.cpio) as an overlay: /etc/collabo/gui.json.
pub fn gui_settings(settings: &Map<String, Value>) -> Vec<u8> {
    let text = serde_json::to_vec_pretty(&Value::Object(settings.clone())).expect("settings serialize");
    cpio_overlay(&[("etc", None), ("etc/collabo", None), ("etc/collabo/gui.json", Some(&text))])
}

/// A newc cpio archive of a few directories and files (root-owned, 755 / 644), to append after
/// the images: the kernel unpacks archives placed back to back.
pub fn cpio_overlay(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut add = |ino: usize, name: &str, mode: u32, data: &[u8]| {
        let header = format!(
            "070701{ino:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0, 0, 1, 0, data.len(), 0, 0, 0, 0, name.len() + 1, 0
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    };
    for (index, (name, data)) in entries.iter().enumerate() {
        match data {
            None => add(index + 1, name, 0o040755, &[]),
            Some(data) => add(index + 1, name, 0o100644, data),
        }
    }
    add(0, "TRAILER!!!", 0, &[]);
    out
}

/// `sshAgent` ("off", "ask", "allow") and `sshAgentSocket` from a start or policy.update request,
/// over what was there before.
fn ssh_agent_policy(fields: &Value, mut policy: sshagent::Policy) -> std::result::Result<sshagent::Policy, String> {
    if let Some(mode) = fields.get("sshAgent") {
        policy.mode = mode
            .as_str()
            .and_then(sshagent::Mode::parse)
            .ok_or_else(|| "sshAgent must be one of off, ask, allow".to_string())?;
    }
    match fields.get("sshAgentSocket") {
        Some(Value::String(path)) if !path.is_empty() => policy.socket = Some(PathBuf::from(path)),
        Some(Value::Null) | Some(Value::String(_)) => policy.socket = None,
        Some(_) => return Err("sshAgentSocket must be a path".into()),
        None => {}
    }
    Ok(policy)
}

/// `serial`: off/ask/allow as a string, or {mode, devices}, from a start or policy.update request,
/// over what was there before.
fn serial_policy(fields: &Value, mut policy: serial::Policy) -> std::result::Result<serial::Policy, String> {
    let bad = || "serial must be \"off\", \"ask\", \"allow\" or {mode, devices: [...]}".to_string();
    match fields.get("serial") {
        None | Some(Value::Null) => {}
        Some(Value::String(mode)) => policy.mode = serial::Mode::parse(mode).ok_or_else(bad)?,
        Some(Value::Object(object)) => {
            if let Some(mode) = object.get("mode") {
                policy.mode = mode.as_str().and_then(serial::Mode::parse).ok_or_else(bad)?;
            }
            if let Some(devices) = object.get("devices") {
                let list = devices.as_array().ok_or_else(bad)?;
                policy.devices = list.iter().map(|d| d.as_str().map(str::to_string).ok_or_else(bad)).collect::<std::result::Result<_, _>>()?;
            }
        }
        Some(_) => return Err(bad()),
    }
    Ok(policy)
}

/// The app's `network` field: `false`, or the policy object.
fn network_policy(value: Option<&Value>) -> std::result::Result<http::Policy, String> {
    let mut policy = http::Policy::default();
    apply_network_policy(&mut policy, value)?;
    Ok(policy)
}

/// Applies what the app sent onto a policy, leaving out what it did not mention. `policy.update`
/// is a change to the policy the sandbox started with, not a replacement for it. A value that
/// would loosen it by mistake (a string where a list belongs, an unknown `privateNetworks`, an
/// allow or deny rule that matches nothing) is refused, and nothing changes. null is as not said.
fn apply_network_policy(policy: &mut http::Policy, value: Option<&Value>) -> std::result::Result<(), String> {
    let fields = match value {
        Some(Value::Bool(false)) => {
            // No network at all: nothing is allowed, and the keys go with it.
            policy.allow.clear();
            policy.secrets.clear();
            return Ok(());
        }
        Some(Value::Object(fields)) => fields,
        None | Some(Value::Null | Value::Bool(true)) => return Ok(()),
        Some(other) => return Err(format!("network must be false or an object, not {other}")),
    };
    let private_networks = match fields.get("privateNetworks") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .and_then(http::PrivateNetworks::parse)
                .ok_or_else(|| format!("network.privateNetworks must be \"allow\", \"deny\" or \"only\", not {value}"))?,
        ),
    };
    let given = |name: &str| fields.get(name).filter(|value| !value.is_null());
    let list = |name: &str| -> std::result::Result<Option<Vec<String>>, String> {
        let Some(value) = given(name) else { return Ok(None) };
        let items: Option<Vec<String>> =
            value.as_array().and_then(|items| items.iter().map(|item| item.as_str().map(|text| text.trim().to_lowercase())).collect());
        items.map(Some).ok_or_else(|| format!("network.{name} must be a list of strings, not {value}"))
    };
    let truth = |name: &str| match given(name) {
        None => Ok(None),
        Some(value) => value.as_bool().map(Some).ok_or_else(|| format!("network.{name} must be true or false, not {value}")),
    };
    let presets = match fields.get("presetFiles") {
        None | Some(Value::Null) => policy.presets.clone(),
        Some(value) => {
            let files: Option<Vec<&str>> = value.as_array().and_then(|files| files.iter().map(Value::as_str).collect());
            let files = files.ok_or_else(|| format!("network.presetFiles must be a list of file paths, not {value}"))?;
            Presets::load(&files).map_err(|why| format!("network.presetFiles: {why}"))?
        }
    };
    // A rule written wrong (a CIDR block that is not one, a * inside a name) or a preset there
    // is not would match nothing: refused, before anything changes.
    let rules = |name: &str| list(name)?.map(|rules| presets.expand(&rules).map_err(|why| format!("network.{name}: {why}"))).transpose();
    let (allow, deny) = (rules("allow")?, rules("deny")?);
    let headers = list("extraAllowedHeaders")?;
    let (loopback, ask, skip) = (truth("allowHostLoopback")?, truth("ask")?, truth("skipTlsVerify")?);
    let secrets = given("secrets").map(network_secrets).transpose()?;
    policy.presets = presets;
    if let Some(private_networks) = private_networks {
        policy.private_networks = private_networks;
    }
    if let Some(allow) = allow {
        policy.allow = allow;
    }
    if let Some(deny) = deny {
        policy.deny = deny;
    }
    if let Some(headers) = headers {
        policy.extra_headers = headers;
    }
    if let Some(loopback) = loopback {
        policy.allow_loopback = loopback;
    }
    if let Some(ask) = ask {
        policy.ask = ask;
    }
    if let Some(skip) = skip {
        policy.skip_tls_verify = skip;
    }
    if let Some(secrets) = secrets {
        policy.secrets = secrets;
    }
    Ok(())
}

/// `network.secrets`: [{host, header, value}]. What is wrong with one never shows its value.
fn network_secrets(value: &Value) -> std::result::Result<Vec<http::Secret>, String> {
    let secrets = value.as_array().ok_or("network.secrets must be a list of {host, header, value}")?;
    let read = |(index, secret): (usize, &Value)| {
        let text = |name: &str| secret.get(name).and_then(Value::as_str).ok_or_else(|| format!("network.secrets[{index}] needs {name}, a string"));
        let (host, header, value) = (text("host")?.trim().to_lowercase(), text("header")?.trim().to_lowercase(), text("value")?.to_string());
        let token = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
        if header.is_empty() || !header.bytes().all(token) || value.contains(['\r', '\n', '\0']) {
            return Err(format!("network.secrets[{index}] is not a valid header"));
        }
        Ok(http::Secret { host, header, value, placeholder: None })
    };
    secrets.iter().enumerate().map(read).collect()
}

/// The policy echoed back to the app, without the secret values.
/// `network.vpn`: a configuration file's path, or {file | config, dns, username, password, psk},
/// or, instead of file and config, the settings one by one (vpn/fields.rs): {type, server, auth,
/// ca, cert, key, certPassword, remoteId, localId, group, privateKey, publicKey, address,
/// allowedIps, protocol, tlsAuth, tlsCrypt, tlsCryptV2, options: [...]}.
fn vpn_settings(value: Option<&Value>) -> std::result::Result<Option<vpn::Settings>, String> {
    let read = |path: &str| vpn::Settings::from_file(std::path::Path::new(path)).map_err(|error| format!("network.vpn: {error:#}"));
    let fields = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(path)) => return read(path).map(Some),
        Some(Value::Object(fields)) => fields,
        Some(other) => return Err(format!("network.vpn must be a file's path or an object, not {other}")),
    };
    let mut settings = match (fields.get("file").and_then(Value::as_str), fields.get("config").and_then(Value::as_str)) {
        (Some(path), None) => read(path)?,
        (None, Some(text)) => vpn::Settings { text: text.to_string(), ..vpn::Settings::default() },
        (None, None) if fields.contains_key("type") || fields.contains_key("server") => vpn::Settings::default(),
        _ => return Err("network.vpn needs one of file (a path), config (the configuration's text) and type (with server, ...)".into()),
    };
    if let Some(servers) = fields.get("dns") {
        let servers = servers.as_array().ok_or("network.vpn.dns must be a list of IP addresses")?;
        for server in servers {
            let text = server.as_str().unwrap_or_default();
            settings.dns.push(text.parse().map_err(|_| format!("network.vpn.dns: {server} is not an IP address"))?);
        }
    }
    settings.username = fields.get("username").and_then(Value::as_str).map(str::to_string);
    settings.password = fields.get("password").and_then(Value::as_str).map(str::to_string);
    settings.psk = fields.get("psk").and_then(Value::as_str).map(str::to_string);
    let given = vpn_fields(fields)?;
    if given.is_empty() {
        return Ok(Some(settings));
    }
    if fields.contains_key("file") || fields.contains_key("config") {
        return Err("network.vpn: file or config, or the settings one by one (type, server, ...), not both".into());
    }
    let common = vpn::fields::Common { username: settings.username, password: settings.password, psk: settings.psk, dns: settings.dns };
    given.settings(common).map(Some).map_err(|error| format!("network.vpn: {error}"))
}

/// The settings among `network.vpn`'s fields (remoteId is vpn-remote-id).
fn vpn_fields(fields: &serde_json::Map<String, Value>) -> std::result::Result<vpn::fields::Fields, String> {
    let mut given = vpn::fields::Fields::default();
    let mut set = |name: &str, value: &Value| {
        let text = value.as_str().ok_or_else(|| format!("network.vpn.{name} must be text"))?;
        given.set(name, text).map_err(|error| format!("network.vpn: {error}"))
    };
    for name in vpn::fields::NAMES {
        let mut key = String::new();
        for part in name.split('-') {
            let (first, rest) = part.split_at(1);
            key.push_str(&if key.is_empty() { first.to_string() } else { first.to_ascii_uppercase() });
            key.push_str(rest);
        }
        match fields.get(if *name == "option" { "options" } else { &key }) {
            None | Some(Value::Null) => {}
            Some(Value::Array(values)) if *name == "option" => values.iter().try_for_each(|value| set(name, value))?,
            Some(_) if *name == "option" => return Err("network.vpn.options must be a list".into()),
            Some(value) => set(name, value)?,
        }
    }
    Ok(given)
}

fn redacted_network(value: Option<&Value>) -> Value {
    match value {
        Some(Value::Object(fields)) => {
            let mut fields = fields.clone();
            // A VPN configuration holds its private key; a password is a password.
            if let Some(Value::Object(vpn)) = fields.get_mut("vpn") {
                if let Some(Value::String(text)) = vpn.get("config").cloned() {
                    vpn.insert("config".into(), json!(format!("({} bytes)", text.len())));
                }
                for secret in ["password", "psk", "privateKey", "certPassword"] {
                    if vpn.contains_key(secret) {
                        vpn.insert(secret.into(), json!("…"));
                    }
                }
            }
            if let Some(Value::Array(secrets)) = fields.get("secrets").cloned() {
                let stripped: Vec<Value> = secrets
                    .iter()
                    .map(|secret| json!({"host": secret.get("host"), "header": secret.get("header")}))
                    .collect();
                fields.insert("secrets".into(), Value::Array(stripped));
            }
            Value::Object(fields)
        }
        Some(other) => other.clone(),
        None => json!({}),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_field_of_another_type_is_refused() {
        let mut policy = network_policy(Some(&json!({"allow": ["example.com"]}))).unwrap();
        for wrong in [
            json!("example.com"), json!(["example.com"]), json!(1), json!({"allow": "example.com"}), json!({"allow": ["a.com", 5]}),
            json!({"deny": "example.com"}), json!({"deny": {"0": "example.com"}}), json!({"extraAllowedHeaders": "x-a"}),
            json!({"allowHostLoopback": "false"}), json!({"ask": 1}), json!({"skipTlsVerify": "no"}), json!({"secrets": {}}),
            json!({"secrets": [{"host": "a.com", "header": "x-key"}]}), json!({"secrets": [{"host": "a.com", "header": "x key", "value": "v"}]}),
            json!({"secrets": [{"host": "a.com", "header": "x-key", "value": "hidden\r\nhost: b"}]}),
        ] {
            let mut with = wrong.clone();
            if let (Some(fields), None) = (with.as_object_mut(), wrong.get("allow")) {
                fields.insert("allow".into(), json!(["*"])); // what is right beside it changes nothing either
            }
            let error = apply_network_policy(&mut policy, Some(&with)).unwrap_err();
            assert!(error.starts_with("network") && !error.contains("hidden"), "{error}");
            assert_eq!(policy.allow, ["example.com"], "{with}");
        }
        for same in [Value::Null, json!(true), json!({}), json!({"allow": null, "ask": null, "secrets": null})] {
            apply_network_policy(&mut policy, Some(&same)).unwrap();
            assert_eq!(policy.allow, ["example.com"]);
        }
    }

    #[test]
    fn the_app_turns_certificate_checks_off_and_on() {
        let mut policy = network_policy(Some(&json!({"allow": ["*"]}))).unwrap();
        assert!(!policy.skip_tls_verify);
        apply_network_policy(&mut policy, Some(&json!({"skipTlsVerify": true}))).unwrap();
        assert!(policy.skip_tls_verify);
        // A policy.update that does not mention it leaves it as it was.
        apply_network_policy(&mut policy, Some(&json!({"deny": ["example.com"]}))).unwrap();
        assert!(policy.skip_tls_verify);
        apply_network_policy(&mut policy, Some(&json!({"skipTlsVerify": false}))).unwrap();
        assert!(!policy.skip_tls_verify);
    }

    #[test]
    fn the_app_sets_the_private_networks_rule() {
        use http::PrivateNetworks;
        let mut policy = network_policy(Some(&json!({"allow": ["*"]}))).unwrap();
        assert_eq!(policy.private_networks, PrivateNetworks::Allow);
        assert_eq!(network_policy(Some(&json!({"privateNetworks": "deny"}))).unwrap().private_networks, PrivateNetworks::Deny);
        apply_network_policy(&mut policy, Some(&json!({"privateNetworks": "Only"}))).unwrap();
        assert_eq!(policy.private_networks, PrivateNetworks::Only);
        // An update that does not mention it leaves it; one that gets it wrong changes nothing.
        apply_network_policy(&mut policy, Some(&json!({"deny": ["example.com"]}))).unwrap();
        assert_eq!(policy.private_networks, PrivateNetworks::Only);
        let wrong = apply_network_policy(&mut policy, Some(&json!({"privateNetworks": "block", "allow": []})));
        assert!(wrong.unwrap_err().contains("\"allow\", \"deny\" or \"only\""));
        assert_eq!((policy.private_networks, policy.allow.as_slice()), (PrivateNetworks::Only, &["*".to_string()][..]));
        assert!(network_policy(Some(&json!({"privateNetworks": true}))).is_err());
    }

    #[test]
    fn the_app_names_presets_and_their_files() {
        let mut policy = network_policy(Some(&json!({"allow": ["Preset:PyPI", "example.com"]}))).unwrap();
        assert_eq!(policy.allow, ["pypi.org", "files.pythonhosted.org", "example.com"]);
        assert!(network_policy(Some(&json!({"allow": ["preset:none"]}))).err().unwrap().starts_with("network.allow: there is no network preset"));
        assert!(network_policy(Some(&json!({"presetFiles": "x.conf"}))).err().unwrap().contains("a list of file paths"));

        let file = std::env::temp_dir().join(format!("collabo-presets-{}.conf", std::process::id()));
        std::fs::write(&file, "[ours]\nmirror.test\n").unwrap();
        apply_network_policy(&mut policy, Some(&json!({"presetFiles": [file.to_str().unwrap()]}))).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert_eq!(policy.allow.len(), 3);
        // A later update still knows the file's presets; one that gets it wrong changes nothing.
        apply_network_policy(&mut policy, Some(&json!({"allow": ["preset:ours"], "deny": ["preset:github"]}))).unwrap();
        assert_eq!((policy.allow.as_slice(), policy.deny.len()), (&["mirror.test".to_string()][..], 3));
        assert!(apply_network_policy(&mut policy, Some(&json!({"presetFiles": ["/no/such.conf"], "allow": ["*"]}))).is_err());
        assert_eq!(policy.allow, ["mirror.test"]);
    }

    #[test]
    fn the_app_sets_cidr_rules_and_wrong_ones_change_nothing() {
        let mut policy = network_policy(Some(&json!({"allow": ["*", " 192.168.1.0/24 "], "deny": ["10.0.0.0/8", "FD00::/8"]}))).unwrap();
        assert_eq!(policy.allow, ["*", "192.168.1.0/24"]);
        assert_eq!(policy.deny, ["10.0.0.0/8", "fd00::/8"]);
        assert!(policy.refuses_host("10.1.2.3").is_some() && policy.refuses_host("192.168.1.9").is_none());
        // Bits past the prefix, a prefix too long, a * inside: refused, and nothing changes,
        // not even what the same update got right.
        for (wrong, says) in [
            (json!({"deny": ["10.1.2.3/8"]}), "network.deny: \"10.1.2.3/8\" has bits set past its /8 (the block is 10.0.0.0/8)"),
            (json!({"allow": ["10.0.0.0/33"], "privateNetworks": "deny"}), "network.allow: \"10.0.0.0/33\": the prefix length is 0 to 32"),
            (json!({"deny": ["10.*.0.1"], "allow": []}), "network.deny: \"10.*.0.1\": * stands for whole octets"),
            (json!({"deny": ["fd00::*"]}), "network.deny: \"fd00::*\": IPv6 takes no *"),
        ] {
            let error = apply_network_policy(&mut policy, Some(&wrong)).unwrap_err();
            assert!(error.starts_with(says), "{error}");
        }
        assert_eq!((policy.allow.len(), policy.deny.len(), policy.private_networks), (2, 2, http::PrivateNetworks::Allow));
        assert!(network_policy(Some(&json!({"allow": ["example.com/x"]}))).err().unwrap().contains("not a CIDR block"));
        assert_eq!(network_policy(Some(&json!({"deny": ["192.168.1.*"]}))).unwrap().deny, ["192.168.1.*"]);
    }
}
