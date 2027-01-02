//! The setup wizard: `launcher --wizard`, and `launcher` by itself when it starts in a terminal
//! with no arguments, no add-on on and no `command` (unless the conf says `launcher-wizard = no`).
//!
//! One screen, worked with the arrow keys: the network, the coding agent and its model connection
//! (the Anthropic API, OpenAI's, a server on this computer: Ollama, LM Studio, llama.cpp, or any
//! OpenAI-compatible one, with a check that asks the server for its models), the add-ons (those of
//! the add-on repository too, downloaded on saving, and compiled then when asked to;
//! [`RECOMMENDED`] first, and proposed on while nothing is set up yet), the machine. Saving writes only
//! what changed into the conf, as `--addons enable` does (switch.rs, confedit.rs), and only a conf
//! the launcher still reads; then the engine starts, or the launcher ends. A missing launcher.conf
//! starts as the runtime's own (the one this launcher was built with).
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use crate::addons::{Asset, Place};
use crate::folders::split_options;
use crate::term::{width, Key, Terminal};
use crate::{confedit, switch};

/// The add-ons the runtime does not come with that most want: first in the list, and proposed on
/// (downloaded on saving) while nothing is set up yet. With what they are, until they are here.
const RECOMMENDED: [(&str, &str); 3] = [
    ("c-docu", "office documents: Word, Excel, PowerPoint, Hangul and more"),
    ("wpe", "a web browser for agents: JavaScript, logins, forms"),
    ("python-extension", "compiled Python packages: numpy, Pillow, cryptography; Hermes Agent needs it"),
];

/// What a missing launcher.conf starts as.
const TEMPLATE: &str = include_str!("../../../launcher.conf");

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    /// By itself, at a start with no add-on on: leaving it starts the engine as it was.
    FirstRun,
    /// `launcher --wizard`: leaving it ends the launcher.
    Asked,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// Start the engine (with the conf as it is now).
    Start,
    /// End the launcher.
    Exit,
    /// Ctrl-C: end it, as an interrupted program.
    Quit,
}

// ----- What the conf says -----------------------------------------------------------------------

/// The agent's model connection, as its `addon-config` lines give it (None: not set).
#[derive(Clone, Debug, Default, PartialEq)]
struct AgentConf {
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
}

/// The settings the wizard shows, as the conf has them (values as written, `${NAME}` and all).
#[derive(Clone, Debug, PartialEq)]
struct Found {
    /// The add-ons on (`addon`, or an `addon-config` of theirs), by name, sorted.
    on: Vec<String>,
    agent: AgentConf,
    no_network: bool,
    allow: Vec<String>,
    loopback: bool,
    private: Option<String>,
    cpus: Option<String>,
    /// The host folder shared as /work.
    work: Option<String>,
    /// What is mounted as /root, the guest's home folder: `HOST[:OPTIONS]`.
    home: Option<String>,
    python: bool,
    tools: bool,
    /// `arg = quiet`, the kernel's own option: no boot messages of its.
    quiet: bool,
    /// launcher-wizard
    wizard: bool,
}

impl Found {
    /// The same, as far as the conf goes (the order of the add-ons and hosts aside).
    fn normal(&self) -> Found {
        let mut normal = self.clone();
        normal.on.sort();
        normal.on.dedup();
        normal.allow.sort();
        normal.allow.dedup();
        normal
    }
}

fn agent_setting(agent: &mut AgentConf, setting: &str) {
    let Some((key, value)) = setting.split_once('=') else { return };
    let value = Some(value.trim().to_string());
    match key.trim() {
        "provider" => agent.provider = value,
        "baseUrl" => agent.base_url = value,
        "model" => agent.model = value,
        "apiKey" => agent.api_key = value,
        _ => {}
    }
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|v| v == value) {
        list.push(value.to_string());
    }
}

/// The settings in a conf's text. Lines it cannot read are passed over (the launcher says what is
/// wrong with them); for an agent turned off with `--addons disable`, its settings are those
/// `--addons enable` would bring back.
fn read(text: &str) -> Found {
    let mut found = Found {
        on: Vec::new(),
        agent: AgentConf::default(),
        no_network: false,
        allow: Vec::new(),
        loopback: false,
        private: None,
        cpus: None,
        work: None,
        home: None,
        python: true,
        tools: true,
        quiet: false,
        wizard: true,
    };
    let mut put_away = AgentConf::default();
    for line in text.lines() {
        if let Some(setting) = switch::restored(line, "agent") {
            if let Some(rest) = switch::setting(&setting).and_then(|(_, value)| value.strip_prefix("agent:")) {
                agent_setting(&mut put_away, rest);
            }
            continue;
        }
        let Some((key, value)) = switch::setting(line) else { continue };
        let flag = |default: bool| crate::yes(value).unwrap_or(default);
        match key {
            "addon" => push_unique(&mut found.on, value),
            "addon-config" => {
                if let Some((name, rest)) = value.split_once(':') {
                    push_unique(&mut found.on, name);
                    if name == "agent" {
                        agent_setting(&mut found.agent, rest);
                    }
                }
            }
            "no-network" => found.no_network = flag(false),
            "allow" => push_unique(&mut found.allow, value),
            "allow-loopback" => found.loopback = flag(false),
            "private-networks" => found.private = Some(value.to_string()),
            "cpus" => found.cpus = Some(value.to_string()),
            "mount" if found.work.is_none() && confedit::guest_of(value) == Some("/work") => {
                found.work = crate::split_mount(value).map(|(host, _)| host.to_string());
            }
            "mount" if found.home.is_none() && confedit::guest_of(value) == Some("/root") => {
                found.home = crate::mount_spec::split(value).map(|spec| match spec.options {
                    "" => spec.host.to_string(),
                    options => format!("{}:{options}", spec.host),
                });
            }
            "python" => found.python = flag(true),
            "tools" => found.tools = flag(true),
            "arg" if value == "quiet" => found.quiet = true,
            "launcher-wizard" => found.wizard = flag(true),
            _ => {}
        }
    }
    if !found.on.iter().any(|name| name == "agent") && found.agent == AgentConf::default() {
        found.agent = put_away;
    }
    found.on.sort();
    found
}

// ----- The model servers ------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Need {
    Required,
    Optional,
}

struct Preset {
    label: &'static str,
    /// The agent's `provider`.
    provider: &'static str,
    /// The server's URL ("": the provider's own).
    base: &'static str,
    key: Need,
    /// Where a key for it usually is.
    env: Option<&'static str>,
    /// Its own URL must be given.
    custom: bool,
}

const PRESETS: &[Preset] = &[
    Preset { label: "Anthropic API", provider: "anthropic", base: "", key: Need::Required, env: Some("ANTHROPIC_API_KEY"), custom: false },
    Preset { label: "OpenAI API", provider: "openai", base: "", key: Need::Required, env: Some("OPENAI_API_KEY"), custom: false },
    Preset { label: "Ollama on this computer", provider: "openai", base: "http://localhost:11434/v1", key: Need::Optional, env: None, custom: false },
    Preset { label: "LM Studio on this computer", provider: "openai", base: "http://localhost:1234/v1", key: Need::Optional, env: None, custom: false },
    Preset { label: "llama.cpp server on this computer", provider: "openai", base: "http://localhost:8080/v1", key: Need::Optional, env: None, custom: false },
    Preset { label: "Another OpenAI-compatible server", provider: "openai", base: "", key: Need::Optional, env: None, custom: true },
];

fn default_base(provider: &str) -> &'static str {
    if provider == "anthropic" { "https://api.anthropic.com" } else { "https://api.openai.com/v1" }
}

/// A URL's host, without its port or brackets.
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("");
    }
    authority.split(':').next().unwrap_or("")
}

fn port_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let after = authority.rsplit_once(']').map_or(authority, |(_, rest)| rest);
    after.rsplit_once(':').map(|(_, port)| port)
}

/// This computer, as the host reaches it for the guest (allow-loopback).
fn is_local(url: &str) -> bool {
    let host = host_of(url).to_ascii_lowercase();
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// The preset a conf's provider and URL are.
fn preset_of(provider: Option<&str>, base: Option<&str>) -> usize {
    let base = base.unwrap_or("");
    match provider.unwrap_or("anthropic") {
        "anthropic" => 0,
        _ if base.is_empty() || host_of(base) == "api.openai.com" => 1,
        _ if is_local(base) => match port_of(base) {
            Some("11434") => 2,
            Some("1234") => 3,
            Some("8080") => 4,
            _ => 5,
        },
        _ => 5,
    }
}

fn env_set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

/// `${NAME}` alone: the name.
fn env_ref(value: &str) -> Option<&str> {
    value.strip_prefix("${")?.strip_suffix('}').filter(|name| !name.is_empty() && !name.contains(['$', '{', '}']))
}

/// The server's models (their ids), asked from this computer with the key.
fn models(provider: &str, base: &str, key: &str) -> Result<Vec<String>, String> {
    let base = base.trim_end_matches('/');
    let url = if provider == "anthropic" { format!("{base}/v1/models?limit=1000") } else { format!("{base}/models") };
    let key = if key.is_empty() { None } else { Some(crate::expand(key, &|name| std::env::var(name).ok())?) };
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .user_agent(concat!("collabo-core-launcher/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .build(),
    );
    let mut request = agent.get(&url).header("accept", "application/json");
    match (&key, provider) {
        (key, "anthropic") => {
            request = request.header("anthropic-version", "2023-06-01");
            if let Some(key) = key {
                request = request.header("x-api-key", key.as_str());
            }
        }
        (Some(key), _) => request = request.header("authorization", format!("Bearer {key}")),
        (None, _) => {}
    }
    let mut response = request.call().map_err(|e| format!("{url}: {e}"))?;
    let status = response.status();
    let text = response.body_mut().read_to_string().unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    if !status.is_success() {
        let said = json["error"]["message"].as_str().or(json["error"].as_str()).or(json["message"].as_str());
        let said = said.map(str::to_string).unwrap_or_else(|| text.chars().take(160).collect());
        let hint = match status.as_u16() {
            401 | 403 => " (the API key?)",
            404 => " (the server's URL?)",
            _ => "",
        };
        return Err(format!("{url}: {status}{hint}: {}", said.trim()));
    }
    let list = json["data"].as_array().ok_or_else(|| format!("{url}: no model list in the answer"))?;
    Ok(list.iter().filter_map(|model| model["id"].as_str().map(str::to_string)).collect())
}

/// The host path a `HOST[:OPTIONS]` of /root's is, and whether it is an image; None when it cannot
/// be read (saving says why).
fn home_on_host(home: &str, dir: &Path) -> Option<(PathBuf, bool)> {
    let (host, options) = split_options(home);
    let host = crate::resolve(&crate::expand(host, &|name| std::env::var(name).ok()).ok()?, dir);
    let options = if options.is_empty() { Default::default() } else { crate::mount_spec::Options::parse(options).ok()? };
    let image = crate::mount_spec::image(&host, &options).ok()?.is_some();
    Some((host, image))
}

/// An image the engine can make, by its name.
fn is_disk(path: &Path) -> bool {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    matches!(extension.as_str(), "qcow2" | "vhdx" | "ext4")
}

// ----- The screen -------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Field {
    Agent,
    Provider,
    ApiKey,
    BaseUrl,
    Model,
    Check,
    Addon(usize),
    More,
    Compile,
    Internet,
    Allowed,
    Loopback,
    Private,
    Cpus,
    Work,
    Home,
    Python,
    Tools,
    KernelLog,
    Show,
    Button(Action),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Action {
    SaveStart,
    Save,
    Leave,
}

/// The add-ons' title, which says how much there is to download.
const ADD_ONS: &str = "Add-ons";
const BUTTONS: [Action; 3] = [Action::SaveStart, Action::Save, Action::Leave];

enum Row {
    Title(&'static str),
    /// A line under a field, about its value.
    Note(Tone, String),
    Blank,
    Field(Field),
    /// The buttons side by side.
    Buttons,
    /// One button, where they do not fit side by side.
    Button(Action),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tone {
    Info,
    Good,
    Warn,
    Bad,
}

const PLAIN: &str = "";
const BOLD: &str = "1";
const DIM: &str = "2";
const GOOD: &str = "32";
const BAD: &str = "31";
const WARN: &str = "33";
const ACCENT: &str = "36";

fn tone_style(tone: Tone) -> &'static str {
    match tone {
        Tone::Info => ACCENT,
        Tone::Good => GOOD,
        Tone::Warn => WARN,
        Tone::Bad => BAD,
    }
}

/// A piece of a line and its SGR codes.
type Seg = (String, &'static str);

fn seg(text: impl Into<String>, style: &'static str) -> Seg {
    (text.into(), style)
}

/// One screen line: the pieces, cut at `columns`; a selected line is in reverse video to its end.
fn render(segs: &[Seg], selected: bool, columns: usize, color: bool) -> String {
    let codes = |style: &str, reverse: bool| {
        let mut codes = vec!["0"];
        if reverse {
            codes.push("7");
        }
        if !style.is_empty() && (color || !style.starts_with('3')) {
            codes.push(style);
        }
        format!("\x1b[{}m", codes.join(";"))
    };
    let mut out = String::new();
    let mut used = 0;
    'pieces: for (text, style) in segs {
        // A style "7" is a selected button inside a line.
        out.push_str(&codes(style, selected));
        for c in text.chars() {
            let w = width(c);
            if used + w > columns {
                break 'pieces;
            }
            out.push(c);
            used += w;
        }
    }
    if selected {
        out.push_str(&codes(PLAIN, true));
        out.push_str(&" ".repeat(columns.saturating_sub(used)));
    }
    out
}

fn text_width(text: &str) -> usize {
    text.chars().map(width).sum()
}

/// Words wrapped at `columns`, at most `rows` lines (the last cut with …).
fn wrap(text: &str, columns: usize, rows: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        if !line.is_empty() && text_width(&line) + 1 + text_width(word) > columns {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    if lines.len() > rows {
        lines.truncate(rows);
        if let Some(last) = lines.last_mut() {
            last.push('…');
        }
    }
    lines
}

fn choice(text: &str) -> String {
    format!("◀ {text} ▶")
}

fn on_off(on: bool) -> String {
    choice(if on { "on" } else { "off" })
}

/// A key as shown: `${NAME}` as it is, a key typed in with only its start and its end.
fn shown_key(key: &str) -> String {
    if env_ref(key).is_some() {
        return key.to_string();
    }
    let chars: Vec<char> = key.chars().collect();
    if chars.len() < 12 {
        return "•".repeat(chars.len());
    }
    let start = if key.starts_with("sk-ant-") { 7 } else { 3 };
    format!("{}…{}", chars[..start].iter().collect::<String>(), chars[chars.len() - 4..].iter().collect::<String>())
}

struct Addon {
    name: String,
    about: String,
    installed: bool,
    /// What it takes in the add-on folder (compiled programs too); one not there: its download's
    /// size, when the repository has it.
    size: Option<u64>,
    /// Not here, but to be downloaded: the repository has it (a recommended one: as far as is known).
    offered: bool,
    on: bool,
    /// On because the wizard proposes it, not because the conf or the user says so.
    proposed: bool,
}

impl Addon {
    fn downloads(&self) -> bool {
        self.on && !self.installed && self.offered
    }
}

/// The add-on repository's add-ons.
enum Repo {
    Unasked,
    Asking(Receiver<Result<Vec<Asset>, String>>),
    Answered(Result<Vec<Asset>, String>),
}

/// An add-on's description from its `<name>.json`, without the `name:` it starts with.
fn description(dir: &Path, name: &str) -> String {
    let text = std::fs::read_to_string(dir.join(format!("{name}.json"))).unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let about = json["description"].as_str().unwrap_or("");
    about.strip_prefix(&format!("{name}:")).unwrap_or(about).trim().to_string()
}

/// A text field being edited.
struct Edit {
    field: Field,
    text: Vec<char>,
    at: usize,
}

/// What a key did.
enum Step {
    Stay,
    Leave,
    Save(Outcome),
    Quit,
}

/// What each model server had in the key, URL and model fields, to come back to.
#[derive(Clone, Default)]
struct Entered {
    key: String,
    base: String,
    model: String,
}

struct Wizard<'a> {
    place: &'a Place,
    mode: Mode,
    /// The conf's text (the runtime's own when there is no file yet).
    text: String,
    exists: bool,
    found: Found,
    addons: Vec<Addon>,
    repo: Repo,
    /// The repository's add-ons are in the list.
    repo_listed: bool,
    /// The add-ons downloaded are to be compiled.
    compile: bool,
    preset: usize,
    entered: Vec<Entered>,
    key: String,
    base: String,
    model: String,
    models: Vec<String>,
    checked: Option<Result<usize, String>>,
    internet: usize,
    allowed: String,
    loopback: bool,
    private: usize,
    cpus: u32,
    work: String,
    home: String,
    python: bool,
    tools: bool,
    kernel_log: bool,
    show: bool,
    focus: Field,
    scroll: usize,
    /// The screen's width at the last frame.
    columns: usize,
    edit: Option<Edit>,
    status: Option<(Tone, String)>,
    /// An action that warned: done when asked for again at once.
    confirm: Option<Action>,
    color: bool,
}

const INTERNET: [&str; 3] = ["any host", "only the hosts listed", "none (no network)"];
const PRIVATE: [&str; 3] = ["allow", "deny (the internet only)", "only (local networks only)"];
/// What ◀ ▶ offer for /root: in memory, a disk image, a folder (both in the conf's folder).
/// The image is launcher.conf's commented example, which is then uncommented.
const HOMES: [&str; 3] = ["", "home.qcow2:size=20G", "home"];
/// The size of an image that is not there yet, when none is typed.
const HOME_SIZE: &str = "size=20G";
/// The add-ons that bring agents a skill in /root, which a mount there hides.
const WITH_SKILLS: [&str; 4] = ["c-docu", "go", "imagemagick", "typst"];
const SHOW: [&str; 2] = ["when no add-on is on", "only with --wizard"];

impl<'a> Wizard<'a> {
    fn new(place: &'a Place, mode: Mode, text: String, exists: bool) -> Wizard<'a> {
        let found = read(&text);
        let installed = crate::addons::installed(&place.dir);
        let mut addons: Vec<Addon> = installed
            .iter()
            .map(|name| Addon {
                name: name.clone(),
                about: description(&place.dir, name),
                installed: true,
                size: std::fs::metadata(place.dir.join(format!("{name}.cpio"))).ok().map(|meta| meta.len()),
                offered: false,
                on: found.on.contains(name),
                proposed: false,
            })
            .collect();
        for name in found.on.iter().filter(|name| !installed.contains(name)) {
            addons.push(Addon { name: name.clone(), about: String::new(), installed: false, size: None, offered: false, on: true, proposed: false });
        }
        // The recommended ones first, proposed while the conf says nothing of its own.
        let unset = mode == Mode::FirstRun || found.normal() == read(TEMPLATE).normal();
        for (k, (name, about)) in RECOMMENDED.iter().enumerate() {
            let addon = match addons.iter().position(|a| a.name == *name) {
                Some(i) if addons[i].installed => addons.remove(i),
                Some(i) => Addon { about: about.to_string(), offered: true, ..addons.remove(i) },
                None => Addon { name: name.to_string(), about: about.to_string(), installed: false, size: None, offered: true, on: false, proposed: false },
            };
            let proposed = unset && !addon.on;
            addons.insert(k, Addon { on: addon.on || proposed, proposed, ..addon });
        }
        let preset = preset_of(found.agent.provider.as_deref(), found.agent.base_url.as_deref());
        let mut entered: Vec<Entered> = PRESETS
            .iter()
            .map(|p| Entered {
                key: p.env.filter(|env| env_set(env)).map(|env| format!("${{{env}}}")).unwrap_or_default(),
                base: p.base.to_string(),
                model: String::new(),
            })
            .collect();
        let agent = &found.agent;
        if agent.provider.is_some() || agent.base_url.is_some() || agent.model.is_some() || agent.api_key.is_some() {
            entered[preset] = Entered {
                key: agent.api_key.clone().unwrap_or_default(),
                base: agent.base_url.clone().unwrap_or_default(),
                model: agent.model.clone().unwrap_or_default(),
            };
        }
        let mut wizard = Wizard {
            place,
            mode,
            exists,
            addons,
            repo: Repo::Unasked,
            repo_listed: false,
            compile: false,
            preset,
            key: entered[preset].key.clone(),
            base: entered[preset].base.clone(),
            model: entered[preset].model.clone(),
            entered,
            models: Vec::new(),
            checked: None,
            internet: if found.no_network { 2 } else if found.allow.is_empty() { 0 } else { 1 },
            allowed: found.allow.join(", "),
            loopback: found.loopback,
            private: match found.private.as_deref() {
                Some("deny") => 1,
                Some("only") => 2,
                _ => 0,
            },
            cpus: found.cpus.as_deref().and_then(|cpus| cpus.parse().ok()).unwrap_or(2),
            work: found.work.clone().unwrap_or_default(),
            home: found.home.clone().unwrap_or_default(),
            python: found.python,
            tools: found.tools,
            kernel_log: !found.quiet,
            show: found.wizard,
            focus: Field::Internet,
            scroll: 0,
            columns: 80,
            edit: None,
            status: None,
            confirm: None,
            color: std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()),
            text,
            found,
        };
        if mode == Mode::FirstRun {
            // What it is here for: the agent, on, with a key from the environment where there is one.
            if let Some(agent) = wizard.addons.iter_mut().find(|a| a.name == "agent") {
                agent.on = true;
            }
            wizard.local_model_server();
            if wizard.key.is_empty() && preset == 0 && !env_set("ANTHROPIC_API_KEY") && env_set("OPENAI_API_KEY") {
                wizard.choose(1);
            }
            if wizard.agent_on() && wizard.key.is_empty() && PRESETS[wizard.preset].key == Need::Required {
                wizard.focus = Field::ApiKey;
            } else {
                wizard.focus = Field::Button(Action::SaveStart);
            }
        }
        wizard
    }

    fn agent(&self) -> Option<&Addon> {
        self.addons.iter().find(|a| a.name == "agent")
    }

    fn agent_on(&self) -> bool {
        self.agent().is_some_and(|a| a.on)
    }

    fn base_or_default(&self) -> String {
        let preset = &PRESETS[self.preset];
        if self.base.trim().is_empty() { default_base(preset.provider).to_string() } else { self.base.trim().to_string() }
    }

    /// The hosts of the allow list as typed.
    fn hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for host in self.allowed.split([',', ' ', ';']).map(str::trim).filter(|h| !h.is_empty()) {
            push_unique(&mut hosts, host);
        }
        hosts
    }

    /// The model's host, when the allow list must have it and does not.
    fn missing_model_host(&self) -> Option<String> {
        let host = host_of(&self.base_or_default()).to_string();
        let hosts = self.hosts();
        (self.agent_on() && self.internet == 1 && !host.is_empty() && !hosts.iter().any(|h| *h == host || h == "*")).then_some(host)
    }

    /// The settings as the conf would have them; the add-ons in `skip` stay as they were.
    fn wanted(&self, skip: &[String]) -> Found {
        let found = &self.found;
        let mut on: Vec<String> = self
            .addons
            .iter()
            .filter(|a| if skip.contains(&a.name) { found.on.contains(&a.name) } else { a.on })
            .map(|a| a.name.clone())
            .collect();
        on.sort();
        let preset = &PRESETS[self.preset];
        let non_empty = |text: &str| Some(text.trim().to_string()).filter(|text| !text.is_empty());
        let agent = if on.iter().any(|name| name == "agent") {
            let anthropic = |p: &Option<String>| p.as_deref().is_none_or(|p| p == "anthropic");
            AgentConf {
                provider: match preset.provider {
                    "anthropic" if anthropic(&found.agent.provider) => found.agent.provider.clone(),
                    "anthropic" => None,
                    provider => Some(provider.to_string()),
                },
                base_url: non_empty(&self.base),
                model: non_empty(&self.model),
                api_key: non_empty(&self.key),
            }
        } else {
            found.agent.clone()
        };
        let allow = match self.internet {
            0 => Vec::new(),
            1 => {
                let mut hosts = self.hosts();
                hosts.extend(self.missing_model_host());
                hosts
            }
            _ => found.allow.clone(),
        };
        let private = match self.private {
            0 if found.private.as_deref() == Some("allow") => found.private.clone(),
            0 => None,
            choice => Some(["allow", "deny", "only"][choice].to_string()),
        };
        let found_cpus = found.cpus.as_deref().and_then(|cpus| cpus.parse::<u32>().ok()).unwrap_or(2);
        let cpus = if self.cpus == found_cpus {
            found.cpus.clone()
        } else if self.cpus == 2 {
            None
        } else {
            Some(self.cpus.to_string())
        };
        Found {
            on,
            agent,
            no_network: self.internet == 2,
            allow,
            loopback: self.loopback,
            private,
            cpus,
            work: non_empty(&self.work),
            home: non_empty(&self.home),
            python: self.python,
            tools: self.tools,
            quiet: !self.kernel_log,
            wizard: self.show,
        }
    }

    fn dirty(&self) -> bool {
        self.wanted(&[]).normal() != self.found.normal()
    }

    /// The conf with the changes, and what changed; an error when the launcher would not read it
    /// (`lenient`: an environment variable not set is no error).
    fn compose(&self, skip: &[String], lenient: bool) -> Result<(String, Vec<String>), String> {
        let (found, wanted) = (&self.found, self.wanted(skip));
        let mut text = self.text.clone();
        let mut report = Vec::new();
        macro_rules! step {
            ($edit:expr, $what:expr) => {{
                let (changed, done) = $edit;
                text = changed;
                if !done.is_empty() {
                    report.push($what);
                    report.extend(done.into_iter().map(|line| format!("  {line}")));
                }
            }};
        }
        let mut names: Vec<&String> = found.on.iter().chain(&wanted.on).collect();
        names.sort();
        names.dedup();
        for name in names {
            let (was, is) = (found.on.contains(name), wanted.on.contains(name));
            if was != is {
                let edit = if is { switch::turn_on(&text, name) } else { switch::turn_off(&text, name) };
                step!(edit, format!("add-on {name}: {}", if is { "on" } else { "off" }));
            }
        }
        if wanted.on.iter().any(|name| name == "agent") {
            let (a, b) = (&found.agent, &wanted.agent);
            for (key, old, new) in [
                ("provider", &a.provider, &b.provider),
                ("baseUrl", &a.base_url, &b.base_url),
                ("model", &a.model, &b.model),
                ("apiKey", &a.api_key, &b.api_key),
            ] {
                if old != new {
                    step!(confedit::set_addon_config(&text, "agent", key, new.as_deref()), format!("agent: {key}"));
                }
            }
        }
        let flag = |on: bool| on.then_some("yes");
        if found.no_network != wanted.no_network {
            step!(confedit::set(&text, "no-network", flag(wanted.no_network), "network"), "network: no-network".into());
        }
        if found.normal().allow != wanted.normal().allow {
            step!(confedit::set_list(&text, "allow", &wanted.allow, "network"), "network: allow".into());
        }
        if found.loopback != wanted.loopback {
            step!(confedit::set(&text, "allow-loopback", flag(wanted.loopback), "network"), "network: allow-loopback".into());
        }
        if found.private != wanted.private {
            step!(confedit::set(&text, "private-networks", wanted.private.as_deref(), "network"), "network: private-networks".into());
        }
        if found.cpus != wanted.cpus {
            step!(confedit::set(&text, "cpus", wanted.cpus.as_deref(), "machine"), "machine: cpus".into());
        }
        if found.work != wanted.work {
            step!(confedit::set_mount(&text, "/work", wanted.work.as_deref(), None), "machine: the /work folder".into());
        }
        if found.home != wanted.home {
            let (host, options) = wanted.home.as_deref().map(split_options).unzip();
            step!(confedit::set_mount(&text, "/root", host, options), "machine: the home folder, /root".into());
        }
        for (key, was, is) in [("python", found.python, wanted.python), ("tools", found.tools, wanted.tools)] {
            if was != is {
                step!(confedit::set(&text, key, (!is).then_some("off"), "machine"), format!("machine: {key}"));
            }
        }
        if found.quiet != wanted.quiet {
            // (`arg` may be there for other options too: their lines stay)
            let mut values: Vec<String> =
                text.lines().filter_map(switch::setting).filter(|(key, value)| *key == "arg" && *value != "quiet").map(|(_, value)| value.to_string()).collect();
            values.extend(wanted.quiet.then(|| "quiet".to_string()));
            step!(confedit::set_list(&text, "arg", &values, "machine"), "machine: kernel messages".into());
        }
        if found.wizard != wanted.wizard {
            step!(confedit::set(&text, "launcher-wizard", (!wanted.wizard).then_some("no"), "setup"), "launcher-wizard".into());
        }
        let dir = self.place.conf.parent().unwrap_or(Path::new("."));
        crate::parse_conf(&text, dir, &|name| std::env::var(name).ok().or_else(|| lenient.then(String::new)))
            .map_err(|e| format!("the launcher would not read the result: {e}"))?;
        Ok((text, report))
    }

    // ----- drawing -----

    fn rows(&self) -> Vec<Row> {
        use Field::*;
        let mut rows = vec![Row::Title("Network"), Row::Field(Internet)];
        if self.internet == 1 {
            rows.push(Row::Field(Allowed));
        }
        rows.extend([Row::Field(Loopback), Row::Field(Private)]);
        rows.extend([Row::Blank, Row::Title("Coding agent"), Row::Field(Agent)]);
        if self.agent_on() {
            rows.extend([Provider, ApiKey, BaseUrl, Model, Check].map(Row::Field));
        }
        rows.extend([Row::Blank, Row::Title(ADD_ONS)]);
        rows.extend((0..self.addons.len()).map(|i| Row::Field(Addon(i))));
        if !self.repo_listed {
            rows.push(Row::Field(More));
        }
        if self.addons.iter().any(|a| a.downloads()) {
            rows.push(Row::Field(Compile));
        }
        rows.extend([Row::Blank, Row::Title("Machine"), Row::Field(Cpus), Row::Field(Work), Row::Field(Home)]);
        rows.extend(self.home_notes().into_iter().map(|(tone, note)| Row::Note(tone, note)));
        rows.extend([Row::Field(Python), Row::Field(Tools), Row::Field(KernelLog)]);
        rows.extend([Row::Blank, Row::Title("Starting"), Row::Field(Show), Row::Blank]);
        let side_by_side: usize = BUTTONS.iter().map(|action| text_width(self.button_label(*action)) + 7).sum::<usize>() + 3;
        if side_by_side <= self.columns {
            rows.push(Row::Buttons);
        } else {
            rows.extend(BUTTONS.map(Row::Button));
        }
        rows
    }

    /// The folder the conf's relative paths are in.
    fn conf_dir(&self) -> &Path {
        self.place.conf.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."))
    }

    /// What the home folder's choice means, in lines that fit beside the labels of 80 columns.
    fn home_notes(&self) -> Vec<(Tone, String)> {
        if self.home.trim().is_empty() {
            return vec![(Tone::Warn, "too small for big installs: ◀ ▶ puts it on disk".into())];
        }
        let mut notes = Vec::new();
        let dir = self.conf_dir();
        if let Some((host, image)) = home_on_host(&self.home, dir) {
            // what the launcher or the engine makes: a folder in the conf's, an image in one that is there
            let there = if image { host.parent().is_some_and(Path::is_dir) } else { host.is_dir() || host.starts_with(dir) };
            if !there {
                notes.push((Tone::Bad, "its folder is not there: make it first".into()));
            }
            let what = if image { "lasts, grows as it fills; one sandbox at a time" } else { "lasts; a disk image is faster with many files" };
            notes.push((Tone::Info, what.into()));
        }
        let hidden: Vec<&str> = self.addons.iter().filter(|a| a.on && WITH_SKILLS.contains(&a.name.as_str())).map(|a| a.name.as_str()).collect();
        if !hidden.is_empty() {
            notes.push((Tone::Warn, format!("agents will not see the skill of {}", hidden.join(", "))));
        }
        notes
    }

    /// What saving downloads, all of it together.
    fn download_note(&self) -> Option<String> {
        let sizes: Vec<Option<u64>> = self.addons.iter().filter(|a| a.downloads()).map(|a| a.size).collect();
        if sizes.is_empty() {
            return None;
        }
        let total = crate::fetch::megabytes(sizes.iter().flatten().sum());
        let known = sizes.iter().flatten().count();
        Some(match known {
            _ if known == sizes.len() => format!("↓ {total} to download when you save"),
            0 if matches!(self.repo, Repo::Asking(_)) => format!("↓ {} to download when you save (asking how much…)", sizes.len()),
            0 => format!("↓ {} to download when you save", sizes.len()),
            _ => format!("↓ {total} and more to download when you save"),
        })
    }

    fn fields(&self) -> Vec<Field> {
        let mut fields = Vec::new();
        for row in self.rows() {
            match row {
                Row::Field(field) => fields.push(field),
                Row::Buttons => fields.extend(BUTTONS.map(Field::Button)),
                Row::Button(action) => fields.push(Field::Button(action)),
                _ => {}
            }
        }
        fields
    }

    fn button_label(&self, action: Action) -> &'static str {
        match (action, self.mode) {
            (Action::SaveStart, _) => "Save and start",
            (Action::Save, _) => "Save and exit",
            (Action::Leave, Mode::FirstRun) => "Start without saving",
            (Action::Leave, Mode::Asked) => "Exit without saving",
        }
    }

    /// The text being edited, with its cursor (the screen's own is hidden).
    fn edited(&self, edit: &Edit, columns: usize) -> Vec<Seg> {
        let masked = edit.field == Field::ApiKey && edit.text.first() != Some(&'$');
        let shown: Vec<char> = if masked {
            let keep = edit.text.len().saturating_sub(4);
            edit.text.iter().enumerate().map(|(i, c)| if i < keep { '•' } else { *c }).collect()
        } else {
            edit.text.clone()
        };
        let room = columns.saturating_sub(32).max(8);
        let start = edit.at.saturating_sub(room);
        let before: String = shown[start..edit.at].iter().collect();
        let under: String = shown.get(edit.at).map_or(" ".to_string(), |c| c.to_string());
        let after: String = shown.get(edit.at + 1..).map_or(String::new(), |rest| rest.iter().collect());
        vec![seg(before, BOLD), seg(under, "7"), seg(after, BOLD)]
    }

    /// A field's label, its value and what follows it.
    fn field_line(&self, field: Field, columns: usize) -> Vec<Seg> {
        let preset = &PRESETS[self.preset];
        let mut value: Vec<Seg> = match field {
            Field::Agent => match self.agent() {
                Some(agent) => {
                    let mut v = vec![seg(on_off(agent.on), PLAIN)];
                    if agent.on {
                        v.push(seg("  `agent` in the shell starts it", DIM));
                    }
                    v
                }
                None => vec![seg("not in this runtime: Enter looks in the add-on repository", WARN)],
            },
            Field::Provider => vec![seg(choice(preset.label), PLAIN)],
            Field::ApiKey if self.key.is_empty() => match preset.key {
                Need::Required => vec![seg("none yet: Enter to type or paste it", WARN)],
                Need::Optional => vec![seg("none (not needed)", DIM)],
            },
            Field::ApiKey => {
                let mut v = vec![seg(shown_key(&self.key), PLAIN)];
                match env_ref(&self.key) {
                    Some(name) if env_set(name) => v.push(seg("  set in the environment", GOOD)),
                    Some(_) => v.push(seg("  not set in this environment", BAD)),
                    None => v.push(seg("  written into the conf as it is", DIM)),
                }
                if self.base_or_default().starts_with("http://") {
                    v.push(seg("  (plain http: the guest gets it)", WARN));
                }
                v
            }
            Field::BaseUrl if self.base.trim().is_empty() && preset.custom => vec![seg("none yet: Enter to type it", WARN)],
            Field::BaseUrl if self.base.trim().is_empty() => vec![seg(format!("{} (its own)", default_base(preset.provider)), DIM)],
            Field::BaseUrl => vec![seg(self.base.clone(), PLAIN)],
            Field::Model => {
                let mut v = if self.model.is_empty() {
                    let default = if preset.provider == "anthropic" { "the agent's default" } else { "the server's first model" };
                    vec![seg(default, DIM)]
                } else {
                    vec![seg(self.model.clone(), PLAIN)]
                };
                if !self.models.is_empty() {
                    let at = self.models.iter().position(|m| *m == self.model).map_or(0, |i| i + 1);
                    v.push(seg(format!("  ◀ ▶ {at}/{} from the server", self.models.len()), DIM));
                } else {
                    v.push(seg("  ◀ ▶ lists the server's", DIM));
                }
                v
            }
            Field::Check => {
                let mut v = vec![seg("[ Check ]", PLAIN)];
                match &self.checked {
                    Some(Ok(n)) => v.push(seg(format!("  ✓ the server answers: {n} models"), GOOD)),
                    Some(Err(_)) => v.push(seg("  ✗ no (below)", BAD)),
                    None => v.push(seg("  asks the server for its models, from this computer", DIM)),
                }
                v
            }
            Field::Addon(i) => {
                let addon = &self.addons[i];
                let size = match addon.size {
                    Some(size) => crate::fetch::megabytes(size),
                    None if addon.offered && matches!(self.repo, Repo::Asking(_)) => "…".into(),
                    None => String::new(),
                };
                let mark = if addon.installed || !addon.offered { " " } else { "↓" };
                let about = if !addon.installed && !addon.offered {
                    seg(if matches!(self.repo, Repo::Answered(Ok(_))) { "not in the add-on repository" } else { "not in the add-on folder" }, WARN)
                } else if !addon.installed && addon.size.is_none() && matches!(self.repo, Repo::Answered(Err(_))) {
                    seg("the add-on repository did not answer", WARN)
                } else if !addon.about.is_empty() || addon.installed {
                    seg(addon.about.clone(), DIM)
                } else {
                    seg(if addon.on { "downloaded when you save" } else { "in the add-on repository" }, DIM)
                };
                vec![seg(format!("{mark} {size:>9}  "), if addon.downloads() { ACCENT } else { PLAIN }), about]
            }
            Field::More => vec![seg("Enter lists the add-on repository's", DIM)],
            Field::Compile => vec![seg("no wait at their first run; takes a while, and about 3× the disk space", DIM)],
            Field::Internet => vec![seg(choice(INTERNET[self.internet]), PLAIN)],
            Field::Allowed => {
                let mut v = if self.allowed.trim().is_empty() { vec![seg("none yet: Enter to type them", WARN)] } else { vec![seg(self.allowed.clone(), PLAIN)] };
                if let Some(host) = self.missing_model_host() {
                    v.push(seg(format!("  + {host} (the agent's model)"), DIM));
                }
                v
            }
            Field::Loopback => {
                let mut v = vec![seg(on_off(self.loopback), PLAIN)];
                if !self.loopback && self.agent_on() && is_local(&self.base_or_default()) {
                    v.push(seg("  the agent's model server is here: it needs this", WARN));
                }
                v
            }
            Field::Private => vec![seg(choice(PRIVATE[self.private]), PLAIN)],
            Field::Cpus => vec![seg(choice(&self.cpus.to_string()), PLAIN)],
            Field::Work if self.work.trim().is_empty() => vec![seg("none", DIM)],
            Field::Work => {
                let relative = !Path::new(self.work.trim()).is_absolute() && !self.work.starts_with('~') && !self.work.starts_with('$');
                let mut v = vec![seg(self.work.clone(), PLAIN)];
                if relative {
                    v.push(seg("  (in the conf's folder)", DIM));
                }
                v
            }
            Field::Home if self.home.trim().is_empty() => vec![seg(choice("in memory: 2 GB at most, lost at the end"), WARN)],
            Field::Home => vec![seg(choice(&self.home), PLAIN)],
            Field::Python => vec![seg(on_off(self.python), PLAIN)],
            Field::Tools => vec![seg(on_off(self.tools), PLAIN)],
            Field::KernelLog => vec![seg(on_off(self.kernel_log), PLAIN)],
            Field::Show => vec![seg(choice(SHOW[if self.show { 0 } else { 1 }]), PLAIN)],
            Field::Button(_) => Vec::new(),
        };
        if let Some(edit) = self.edit.as_ref().filter(|edit| edit.field == field) {
            value = self.edited(edit, columns);
        }
        let label = match field {
            Field::Agent => "Agent".to_string(),
            Field::Provider => "Model server".into(),
            Field::ApiKey => "API key".into(),
            Field::BaseUrl => "Server URL".into(),
            Field::Model => "Model".into(),
            Field::Check => "Connection".into(),
            Field::Addon(i) => format!("[{}] {}", if self.addons[i].on { "x" } else { " " }, self.addons[i].name),
            Field::More => "More add-ons…".into(),
            Field::Compile => format!("[{}] Compile the downloads", if self.compile { "x" } else { " " }),
            Field::Internet => "Internet".into(),
            Field::Allowed => "Hosts allowed".into(),
            Field::Loopback => "This computer (localhost)".into(),
            Field::Private => "Private networks".into(),
            Field::Cpus => "CPUs".into(),
            Field::Work => "Folder at /work".into(),
            Field::Home => "Home folder (/root)".into(),
            Field::Python => "Python".into(),
            Field::Tools => "curl, ssh, git (tools)".into(),
            Field::KernelLog => "Kernel messages".into(),
            Field::Show => "Show this wizard".into(),
            Field::Button(_) => String::new(),
        };
        let pad = 27usize.saturating_sub(text_width(&label)).max(1);
        let mut segs = vec![seg(format!("   {label}{}", " ".repeat(pad)), PLAIN)];
        segs.extend(value);
        segs
    }

    /// What the focused field is, for the line under the list.
    fn help(&self) -> String {
        let preset = &PRESETS[self.preset];
        match self.focus {
            Field::Agent => "The coding agent: `agent` in the guest's shell. It needs a model: the Anthropic API, OpenAI's, or a model server on this computer.".into(),
            Field::Provider => "Where the agent's model runs. ◀ ▶ to choose; each keeps what you typed for it.".into(),
            Field::ApiKey => format!(
                "For an https server the key stays on this computer (the host adds it; the guest never sees it). {} takes it from the environment; a key pasted here is written into the conf.",
                preset.env.map(|env| format!("${{{env}}}")).unwrap_or_else(|| "${NAME}".into())
            ),
            Field::BaseUrl => "The API's address. localhost is this computer: the host makes the requests (and needs \"This computer\" on).".into(),
            Field::Model => "Enter to type one, ◀ ▶ to pick from the server's list (asked the first time). Empty: the agent's default.".into(),
            Field::Check => "Asks the server for its models with this key, from this computer (the guest's network rules aside).".into(),
            Field::Addon(i) if !self.addons[i].installed => {
                let Addon { name, about, .. } = &self.addons[i];
                let what = if about.is_empty() { String::new() } else { format!(" {about}.") };
                format!("{name}:{what} ◀ ▶ or Space turns it on or off; on, it is downloaded when you save, from {}", self.place.repo)
            }
            Field::Addon(i) => format!("{}: ◀ ▶ or Space turns it on or off. {}", self.addons[i].name, self.addons[i].about),
            Field::More => format!("Lists the add-ons of the add-on repository ({}): those not here can be turned on and are downloaded when you save.", self.place.repo),
            Field::Compile => "Compiles the programs of the add-ons it downloads, once the conf is written. Otherwise each compiles in the guest the first time it runs (wpe's browser: about a minute).".into(),
            Field::Internet => "Which hosts the guest may reach: any, only those listed (allow lines), or none.".into(),
            Field::Allowed => "Hosts separated by commas: example.com, *.example.com, 10.0.0.0/8, preset:pypi (or crates-io, go, npm, github). The agent's model server is added.".into(),
            Field::Loopback => "Lets the guest reach this computer's own services (localhost, 127.x): a model server running here needs it.".into(),
            Field::Private => "The private networks (10/8, 192.168/16, ...): allow, deny (the internet only) or only (the local networks only).".into(),
            Field::Cpus => "How many virtual CPUs the guest gets.".into(),
            Field::Work => "The host folder shared with the guest as /work, where the agent works on your files (relative: to the conf's folder; empty: none).".into(),
            Field::Home => "Where programs you install, settings and sign-ins go. ◀ ▶: in memory, a disk image or a folder here; Enter types a path (x.qcow2:size=20G).".into(),
            Field::Python => "The CPython overlay; off boots smaller and faster.".into(),
            Field::Tools => "The tools image: curl, ssh, git and the other command-line tools.".into(),
            Field::KernelLog => "What the guest's kernel prints as it boots; off (arg = quiet) leaves its warnings and errors, and the first lines.".into(),
            Field::Show => "Whether `launcher` shows this wizard by itself when no add-on is on (launcher-wizard). `launcher --wizard` always does.".into(),
            Field::Button(Action::SaveStart) => format!("Writes the changes into {} and starts the guest.", self.place.conf.display()),
            Field::Button(Action::Save) => format!("Writes the changes into {} and ends the launcher.", self.place.conf.display()),
            Field::Button(Action::Leave) if self.mode == Mode::FirstRun => "Starts the guest as the conf is, changing nothing.".into(),
            Field::Button(Action::Leave) => "Ends the launcher, changing nothing.".into(),
        }
    }

    fn draw(&mut self, term: &mut Terminal) {
        let (columns, height) = term.size();
        let columns = columns.max(20);
        self.columns = columns;
        let mut out: Vec<String> = Vec::new();
        // The conf's path, its start cut off when it does not fit.
        let path = self.place.conf.display().to_string();
        let room = columns.saturating_sub(22);
        let path = if text_width(&path) > room {
            let tail: Vec<char> = path.chars().rev().take(room.saturating_sub(1)).collect();
            format!("…{}", tail.into_iter().rev().collect::<String>())
        } else {
            path
        };
        let title = vec![seg(" collaboCore setup", BOLD), seg(format!("   {path}"), DIM)];
        out.push(render(&title, false, columns, self.color));
        let intro = match self.mode {
            Mode::FirstRun => " No add-on is on yet: set up the coding agent here, or Esc to start as it is.",
            Mode::Asked => " Changes go into the conf when you save.",
        };
        out.push(render(&[seg(intro, DIM)], false, columns, self.color));
        out.push(String::new());

        let rows = self.rows();
        let footer = 4;
        let body = height.saturating_sub(out.len() + footer).max(3);
        let focused = rows
            .iter()
            .position(|row| match row {
                Row::Field(field) => *field == self.focus,
                Row::Buttons => matches!(self.focus, Field::Button(_)),
                Row::Button(action) => self.focus == Field::Button(*action),
                _ => false,
            })
            .unwrap_or(0);
        if focused < self.scroll {
            // with its section's title when there is room
            self.scroll = if focused > 0 && matches!(rows[focused - 1], Row::Title(_)) { focused - 1 } else { focused };
        } else if focused >= self.scroll + body {
            self.scroll = focused + 1 - body;
        }
        self.scroll = self.scroll.min(rows.len().saturating_sub(body));
        for row in rows.iter().skip(self.scroll).take(body) {
            let line = match row {
                Row::Title(title) => {
                    let mut segs = vec![seg(format!(" {title}"), BOLD)];
                    if let Some(note) = self.download_note().filter(|_| *title == ADD_ONS) {
                        segs.push(seg(format!("   {note}"), ACCENT));
                    }
                    render(&segs, false, columns, self.color)
                }
                Row::Note(tone, note) => {
                    let style = if *tone == Tone::Info { DIM } else { tone_style(*tone) };
                    render(&[seg(" ".repeat(30), PLAIN), seg(note.clone(), style)], false, columns, self.color)
                }
                Row::Blank => String::new(),
                Row::Field(field) => {
                    let selected = *field == self.focus && self.edit.is_none();
                    let mut segs = self.field_line(*field, columns);
                    if *field == self.focus {
                        segs[0].0.replace_range(0..3, " › ");
                    }
                    render(&segs, selected, columns, self.color)
                }
                Row::Buttons => {
                    let mut segs = vec![seg("   ", PLAIN)];
                    for action in BUTTONS {
                        let style = if self.focus == Field::Button(action) { "7" } else { BOLD };
                        segs.push(seg(format!("[ {} ]", self.button_label(action)), style));
                        segs.push(seg("   ", PLAIN));
                    }
                    render(&segs, false, columns, self.color)
                }
                Row::Button(action) => {
                    let style = if self.focus == Field::Button(*action) { "7" } else { BOLD };
                    render(&[seg("   ", PLAIN), seg(format!("[ {} ]", self.button_label(*action)), style)], false, columns, self.color)
                }
            };
            out.push(line);
        }
        while out.len() < height.saturating_sub(footer) {
            out.push(String::new());
        }
        let more = if self.scroll + body < rows.len() { " ↓ more " } else { "" };
        let rule = format!("{more}{}", "─".repeat(columns.saturating_sub(text_width(more))));
        out.push(render(&[seg(rule, DIM)], false, columns, self.color));
        let help = wrap(&self.help(), columns.saturating_sub(2), 2);
        for i in 0..2 {
            out.push(render(&[seg(format!(" {}", help.get(i).map_or("", String::as_str)), DIM)], false, columns, self.color));
        }
        let last = match (&self.status, &self.edit) {
            (Some((tone, message)), _) => vec![seg(format!(" {message}"), tone_style(*tone))],
            (None, Some(_)) if columns < 64 => vec![seg(" Enter done  Esc cancel  ^U clear", ACCENT)],
            (None, Some(_)) => vec![seg(" Enter done   Esc cancel   ◀ ▶ Home End move   Ctrl-U clear", ACCENT)],
            (None, None) => {
                let esc = if self.mode == Mode::FirstRun { "start as it is" } else { "leave" };
                let keys = if columns < 96 {
                    format!(" ↑↓ ◀ ▶ Space Enter   ^S save+start   Esc {esc}")
                } else {
                    format!(" ↑↓ move   ◀ ▶ Space change   Enter edit/press   Ctrl-S save and start   Esc {esc}")
                };
                vec![seg(keys, ACCENT)]
            }
        };
        out.push(render(&last, false, columns, self.color));
        out.truncate(height.max(1));
        term.draw(&out);
    }

    // ----- keys -----

    fn move_by(&mut self, by: isize) {
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0) as isize;
        let to = (at + by).clamp(0, fields.len() as isize - 1);
        self.focus = fields[to as usize];
    }

    fn key(&mut self, key: Key, term: &mut Terminal) -> Step {
        if self.edit.is_some() {
            return self.edit_key(key);
        }
        let confirm = self.confirm.take();
        self.status = None;
        // A field that went away (the agent turned off under it): the first one.
        if !self.fields().contains(&self.focus) {
            self.focus = Field::Internet;
        }
        match key {
            Key::Ctrl('c') => return Step::Quit,
            Key::Up | Key::BackTab => self.move_by(-1),
            Key::Down | Key::Tab => self.move_by(1),
            Key::PageUp => self.move_by(-8),
            Key::PageDown => self.move_by(8),
            Key::Home => self.move_by(-1000),
            Key::End => self.move_by(1000),
            Key::Ctrl('s') => return self.act(Action::SaveStart, confirm),
            Key::Esc => return self.act(Action::Leave, confirm),
            Key::Left => self.change(-1, term),
            Key::Right => self.change(1, term),
            Key::Enter | Key::Char(' ') => {
                if let Field::Button(action) = self.focus {
                    return self.act(action, confirm);
                }
                self.press(term);
            }
            // Typing on a text field starts it over with what is typed (a key pasted in).
            Key::Char(c) if self.is_text(self.focus) => {
                self.start_edit(String::new());
                self.edit_key(Key::Char(c));
            }
            _ => {}
        }
        Step::Stay
    }

    fn is_text(&self, field: Field) -> bool {
        matches!(field, Field::ApiKey | Field::BaseUrl | Field::Model | Field::Allowed | Field::Work | Field::Home)
    }

    fn value_of(&self, field: Field) -> String {
        match field {
            Field::ApiKey => self.key.clone(),
            Field::BaseUrl => self.base.clone(),
            Field::Model => self.model.clone(),
            Field::Allowed => self.allowed.clone(),
            Field::Work => self.work.clone(),
            Field::Home => self.home.clone(),
            _ => String::new(),
        }
    }

    fn start_edit(&mut self, text: String) {
        let text: Vec<char> = text.chars().collect();
        self.edit = Some(Edit { field: self.focus, at: text.len(), text });
    }

    fn press(&mut self, term: &mut Terminal) {
        match self.focus {
            Field::Agent if self.agent().is_none() => {
                self.list_repo(term);
                if let Some(agent) = self.addons.iter_mut().find(|a| a.name == "agent") {
                    agent.on = true;
                }
            }
            Field::Check => self.check(term),
            Field::More => self.list_repo(term),
            field if self.is_text(field) => self.start_edit(self.value_of(field)),
            _ => self.change(1, term),
        }
    }

    /// Turns an add-on on or off.
    fn toggle(&mut self, i: usize) {
        let addon = &mut self.addons[i];
        addon.proposed = false;
        if !addon.installed && !addon.offered && !addon.on {
            self.status = Some((Tone::Warn, format!("{} is neither here nor in the add-on repository", addon.name)));
            return;
        }
        addon.on = !addon.on;
        if addon.name == "agent" && addon.on {
            self.local_model_server();
        }
    }

    fn change(&mut self, by: isize, term: &mut Terminal) {
        let cycle = |at: usize, n: usize| (at as isize + by).rem_euclid(n as isize) as usize;
        match self.focus {
            Field::Agent => {
                if let Some(i) = self.addons.iter().position(|a| a.name == "agent") {
                    self.toggle(i);
                }
            }
            Field::Provider => self.choose(cycle(self.preset, PRESETS.len())),
            Field::Model => {
                if self.models.is_empty() {
                    self.check(term);
                }
                if !self.models.is_empty() {
                    let at = self.models.iter().position(|m| *m == self.model);
                    let next = match at {
                        Some(at) => cycle(at, self.models.len()),
                        None if by < 0 => self.models.len() - 1,
                        None => 0,
                    };
                    self.model = self.models[next].clone();
                }
            }
            Field::Addon(i) => self.toggle(i),
            Field::Compile => self.compile = !self.compile,
            Field::Internet => self.internet = cycle(self.internet, INTERNET.len()),
            Field::Loopback => self.loopback = !self.loopback,
            Field::Private => self.private = cycle(self.private, PRIVATE.len()),
            Field::Cpus => self.cpus = (self.cpus as isize + by).clamp(1, 64) as u32,
            Field::Home => {
                // the conf's own stays among them
                let mut homes = HOMES.to_vec();
                homes.extend(self.found.home.as_deref().filter(|home| !HOMES.contains(home)));
                let at = homes.iter().position(|home| *home == self.home);
                self.home = at.map_or("", |at| homes[cycle(at, homes.len())]).to_string();
            }
            Field::Python => self.python = !self.python,
            Field::Tools => self.tools = !self.tools,
            Field::KernelLog => self.kernel_log = !self.kernel_log,
            Field::Show => self.show = !self.show,
            Field::Button(action) => {
                let at = BUTTONS.iter().position(|a| *a == action).unwrap_or(0) as isize;
                self.focus = Field::Button(BUTTONS[(at + by).clamp(0, BUTTONS.len() as isize - 1) as usize]);
            }
            _ => {}
        }
    }

    /// Another model server: what was typed for it comes back.
    fn choose(&mut self, preset: usize) {
        self.entered[self.preset] = Entered { key: self.key.clone(), base: self.base.clone(), model: self.model.clone() };
        self.preset = preset;
        let entered = self.entered[preset].clone();
        (self.key, self.base, self.model) = (entered.key, entered.base, entered.model);
        self.models.clear();
        self.checked = None;
        self.local_model_server();
    }

    /// A model server on this computer needs the guest to reach it.
    fn local_model_server(&mut self) {
        if self.agent_on() && is_local(&self.base_or_default()) && !self.loopback {
            self.loopback = true;
            self.status = Some((Tone::Info, "\"This computer (localhost)\" turned on: the model server runs here.".into()));
        }
    }

    fn edit_key(&mut self, key: Key) -> Step {
        let Some(edit) = self.edit.as_mut() else { return Step::Stay };
        self.status = None;
        match key {
            Key::Ctrl('c') => return Step::Quit,
            Key::Ctrl('s') => {
                if self.commit() {
                    let confirm = self.confirm.take();
                    return self.act(Action::SaveStart, confirm);
                }
            }
            Key::Esc => self.edit = None,
            Key::Enter | Key::Up | Key::Down | Key::Tab | Key::BackTab => {
                if self.commit() {
                    match key {
                        Key::Up | Key::BackTab => self.move_by(-1),
                        Key::Down | Key::Tab => self.move_by(1),
                        _ => {}
                    }
                }
            }
            Key::Left => edit.at = edit.at.saturating_sub(1),
            Key::Right => edit.at = (edit.at + 1).min(edit.text.len()),
            Key::Home | Key::Ctrl('a') => edit.at = 0,
            Key::End | Key::Ctrl('e') => edit.at = edit.text.len(),
            Key::Backspace if edit.at > 0 => {
                edit.at -= 1;
                edit.text.remove(edit.at);
            }
            Key::Delete | Key::Ctrl('d') if edit.at < edit.text.len() => {
                edit.text.remove(edit.at);
            }
            Key::Ctrl('u') => {
                edit.text.drain(..edit.at);
                edit.at = 0;
            }
            Key::Ctrl('k') => edit.text.truncate(edit.at),
            Key::Char('#') => self.status = Some((Tone::Bad, "# starts a comment in the conf: a value cannot hold one".into())),
            Key::Char(c) => {
                edit.text.insert(edit.at, c);
                edit.at += 1;
            }
            _ => {}
        }
        Step::Stay
    }

    /// The edited text into its field; false (and still editing) when it cannot be.
    fn commit(&mut self) -> bool {
        let Some(edit) = self.edit.as_ref() else { return true };
        let value: String = edit.text.iter().collect::<String>().trim().to_string();
        match edit.field {
            Field::BaseUrl if !value.is_empty() && !value.starts_with("http://") && !value.starts_with("https://") => {
                self.status = Some((Tone::Bad, "a server's URL starts with http:// or https://".into()));
                return false;
            }
            _ => {}
        }
        match edit.field {
            Field::ApiKey => {
                self.key = value;
                self.checked = None;
            }
            Field::BaseUrl => {
                self.base = value;
                self.models.clear();
                self.checked = None;
            }
            Field::Model => self.model = value,
            Field::Allowed => self.allowed = value,
            Field::Work => self.work = value,
            Field::Home => {
                let dir = self.conf_dir();
                let made = matches!(home_on_host(&value, dir), Some((host, true)) if !host.exists() && is_disk(&host));
                self.home = if made && split_options(&value).1.is_empty() { format!("{value}:{HOME_SIZE}") } else { value };
            }
            _ => {}
        }
        let field = edit.field;
        self.edit = None;
        if field == Field::BaseUrl {
            self.local_model_server();
        }
        true
    }

    /// Asks the model server for its models.
    fn check(&mut self, term: &mut Terminal) {
        let preset = &PRESETS[self.preset];
        let base = self.base_or_default();
        if preset.custom && self.base.trim().is_empty() {
            self.status = Some((Tone::Bad, "the server's URL first".into()));
            return;
        }
        self.status = Some((Tone::Info, format!("Asking {base} for its models…")));
        self.draw(term);
        match models(preset.provider, &base, &self.key) {
            Ok(list) => {
                self.checked = Some(Ok(list.len()));
                let shown: Vec<&str> = list.iter().take(4).map(String::as_str).collect();
                let more = if list.len() > shown.len() { ", …" } else { "" };
                self.status = Some((Tone::Good, format!("{} models: {}{more}", list.len(), shown.join(", "))));
                self.models = list;
            }
            Err(error) => {
                self.checked = Some(Err(error.clone()));
                self.status = Some((Tone::Bad, error));
            }
        }
    }

    /// Asks the repository for its add-ons in the background, when one it may have is to be shown
    /// with its size: the screen does not wait for the answer.
    fn ask_repo(&mut self) {
        if self.addons.iter().all(|a| a.installed) {
            return;
        }
        let (answer, asked) = std::sync::mpsc::channel();
        let url = self.place.repo.clone();
        std::thread::spawn(move || {
            let _ = answer.send(crate::addons::release(&url));
        });
        self.repo = Repo::Asking(asked);
    }

    /// Takes the repository's answer when it has come: whether it has just now.
    fn repo_answered(&mut self) -> bool {
        let Repo::Asking(asked) = &self.repo else { return false };
        match asked.try_recv() {
            Ok(answer) => self.learn(answer),
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => self.repo = Repo::Unasked,
        }
        true
    }

    /// What the repository's answer says of the add-ons in the list: their downloads' sizes. A
    /// proposed one it does not have, or that it could not be asked about, is not to be on: the
    /// guest does not start with an add-on that is not here.
    fn learn(&mut self, answer: Result<Vec<Asset>, String>) {
        let mut left_off: Vec<&str> = Vec::new();
        for addon in self.addons.iter_mut().filter(|a| !a.installed) {
            let asset = answer.as_ref().ok().map(|assets| assets.iter().find(|asset| asset.name == addon.name));
            if let Some(asset) = asset {
                addon.size = asset.map(|asset| asset.size);
                addon.offered = asset.is_some();
            }
            if addon.proposed {
                addon.on = asset.flatten().is_some();
                if !addon.on {
                    left_off.push(&addon.name);
                }
            }
        }
        if !left_off.is_empty() {
            let why = match &answer {
                Ok(_) => "not in the add-on repository".to_string(),
                Err(error) => error.clone(),
            };
            self.status = Some((Tone::Warn, format!("{} left off: {why}", left_off.join(", "))));
        }
        self.repo = Repo::Answered(answer);
    }

    /// The add-ons of the repository join the list.
    fn list_repo(&mut self, term: &mut Terminal) {
        if !matches!(self.repo, Repo::Answered(Ok(_))) {
            self.status = Some((Tone::Info, format!("Asking {} for its add-ons…", self.place.repo)));
            self.draw(term);
            let asked = match std::mem::replace(&mut self.repo, Repo::Unasked) {
                Repo::Asking(asked) => asked.recv().ok(),
                _ => None,
            };
            let answer = asked.unwrap_or_else(|| crate::addons::release(&self.place.repo));
            self.status = None;
            self.learn(answer);
        }
        match &self.repo {
            Repo::Answered(Ok(assets)) => {
                let before = self.addons.len();
                for asset in assets {
                    if !self.addons.iter().any(|a| a.name == asset.name) {
                        self.addons.push(Addon {
                            name: asset.name.clone(),
                            about: String::new(),
                            installed: false,
                            size: Some(asset.size),
                            offered: true,
                            on: false,
                            proposed: false,
                        });
                    }
                }
                self.repo_listed = true;
                let new = self.addons.len() - before;
                if self.focus == Field::More {
                    self.focus = if new > 0 { Field::Addon(before) } else { Field::Cpus };
                }
                self.status.get_or_insert((Tone::Good, format!("{new} more in the repository; one turned on is downloaded when you save")));
            }
            Repo::Answered(Err(error)) => self.status = Some((Tone::Bad, error.clone())),
            _ => {}
        }
    }

    /// Save and start, save, or leave: what stands in the way first (a second press goes ahead
    /// where it is only a warning).
    fn act(&mut self, action: Action, confirm: Option<Action>) -> Step {
        let again = confirm == Some(action);
        let leave_word = if self.mode == Mode::FirstRun { "start" } else { "leave" };
        if action == Action::Leave {
            if self.dirty() && !again {
                self.confirm = Some(action);
                self.status = Some((Tone::Warn, format!("Nothing is saved: Esc again to {leave_word} without saving.")));
                return Step::Stay;
            }
            return Step::Leave;
        }
        // No allow line at all would be any host.
        if self.internet == 1 && self.wanted(&[]).allow.is_empty() {
            self.focus = Field::Allowed;
            self.status = Some((Tone::Bad, "List the hosts the guest may reach, or choose \"any host\".".into()));
            return Step::Stay;
        }
        let preset = &PRESETS[self.preset];
        if self.agent_on() {
            if preset.custom && self.base.trim().is_empty() {
                self.focus = Field::BaseUrl;
                self.status = Some((Tone::Bad, "The agent's model server needs its URL.".into()));
                return Step::Stay;
            }
            let warning = if self.key.is_empty() && preset.key == Need::Required {
                Some(format!("The {} needs an API key (`/config set apiKey` in the agent sets one later).", preset.label))
            } else if env_ref(&self.key).is_some_and(|name| !env_set(name)) {
                Some(format!("{} is not set here: the launcher will not start until it is.", self.key))
            } else if self.internet == 2 {
                Some("With no network the agent cannot reach its model.".into())
            } else {
                None
            };
            if let Some(warning) = warning.filter(|_| !again) {
                self.confirm = Some(action);
                let key = if action == Action::SaveStart && self.focus != Field::Button(action) { "Ctrl-S" } else { "Enter" };
                self.status = Some((Tone::Warn, format!("{warning} {key} again to save all the same.")));
                return Step::Stay;
            }
        }
        match self.compose(&[], false) {
            Ok(_) => Step::Save(if action == Action::SaveStart { Outcome::Start } else { Outcome::Exit }),
            // Only an environment variable not set, and asked twice: saved, but not started.
            Err(_) if again && self.compose(&[], true).is_ok() => Step::Save(Outcome::Exit),
            Err(error) => {
                self.status = Some((Tone::Bad, error));
                Step::Stay
            }
        }
    }

    /// Downloads the add-ons turned on that are not here, writes the conf, says what changed, and
    /// compiles what it downloaded when asked to (last: the conf is written however long that
    /// takes, or if it is stopped). An add-on that does not arrive stays off.
    fn save(&self, outcome: &Outcome) -> Result<(), String> {
        let wanted: Vec<String> = self.addons.iter().filter(|a| a.downloads()).map(|a| a.name.clone()).collect();
        let mut failed = Vec::new();
        for name in &wanted {
            if let Err(error) = crate::addons::get(std::slice::from_ref(name), self.place) {
                eprintln!("launcher: {error}");
                failed.push(name.clone());
            }
        }
        let conf = &self.place.conf;
        let mut unread = None;
        let (text, report) = match self.compose(&failed, false) {
            Ok(done) => done,
            // An environment variable not set (act let it through when asked twice): written all
            // the same, and the launcher not started.
            Err(error) if *outcome == Outcome::Exit => {
                unread = Some(error.replace("the launcher would not read the result: ", ""));
                self.compose(&failed, true)?
            }
            Err(error) => return Err(error),
        };
        if report.is_empty() && self.exists {
            println!("{}: nothing to change", conf.display());
        } else {
            std::fs::write(conf, &text).map_err(|e| format!("{}: {e}", conf.display()))?;
            println!("{}:", conf.display());
            for line in &report {
                println!("  {line}");
            }
            let typed_key = self.wanted(&failed).agent.api_key.filter(|key| env_ref(key).is_none());
            if typed_key.is_some() && self.found.agent.api_key != self.wanted(&failed).agent.api_key {
                restrict(conf);
            }
        }
        if !failed.is_empty() {
            println!("  left off, not downloaded: {}", failed.join(", "));
        }
        let arrived: Vec<String> = wanted.into_iter().filter(|name| !failed.contains(name)).collect();
        if self.compile && !arrived.is_empty() {
            if let Err(error) = crate::addons::compile_downloaded(&arrived, self.place) {
                eprintln!("launcher: not compiled: {error}");
            }
        }
        if let Some(why) = unread {
            eprintln!("launcher: saved, not started: {why}");
        }
        if self.wanted(&failed).on.iter().any(|name| name == "agent") && *outcome == Outcome::Start {
            println!("In the guest's shell, `agent` starts the coding agent.");
        }
        Ok(())
    }
}

/// A conf that holds a key typed in: readable by its owner only (Unix).
fn restrict(conf: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(conf) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 && std::fs::set_permissions(conf, std::fs::Permissions::from_mode(mode & 0o700)).is_ok() {
                println!("  (now readable by you only: it holds the API key)");
            }
        }
    }
    #[cfg(not(unix))]
    let _ = conf;
}

/// Runs the wizard on `place.conf`. `problem`: what is wrong with the conf as it is, shown first.
pub fn run(place: &Place, mode: Mode, problem: Option<String>) -> Result<Outcome, String> {
    let (text, exists) = match std::fs::read_to_string(&place.conf) {
        Ok(text) => (text, true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (TEMPLATE.to_string(), false),
        Err(e) => return Err(format!("{}: {e}", place.conf.display())),
    };
    let mut wizard = Wizard::new(place, mode, text, exists);
    if let Some(problem) = problem {
        wizard.status = Some((Tone::Bad, problem));
    }
    let mut term = Terminal::open()?;
    wizard.ask_repo();
    let mut drawn = None;
    let step = 'run: loop {
        if drawn != Some(term.size()) {
            wizard.draw(&mut term);
            drawn = Some(term.size());
        }
        let keys = term.keys(400)?;
        if wizard.repo_answered() {
            drawn = None;
        }
        for key in &keys {
            match wizard.key(*key, &mut term) {
                Step::Stay => {}
                step => break 'run step,
            }
        }
        if !keys.is_empty() {
            drawn = None;
        }
    };
    drop(term);
    match step {
        Step::Stay => unreachable!(),
        Step::Quit => Ok(Outcome::Quit),
        Step::Leave => Ok(if mode == Mode::FirstRun { Outcome::Start } else { Outcome::Exit }),
        Step::Save(outcome) => {
            wizard.save(&outcome)?;
            Ok(outcome)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An add-on folder with `names` in it, and a Place whose conf is beside it.
    fn place(test: &str, names: &[&str]) -> Place {
        let dir = std::env::temp_dir().join(format!("launcher-wizard-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("addons")).unwrap();
        for name in names {
            std::fs::write(dir.join(format!("addons/{name}.cpio")), b"070701").unwrap();
            std::fs::write(dir.join(format!("addons/{name}.json")), format!(r#"{{"description": "{name}: the {name} add-on"}}"#)).unwrap();
        }
        Place {
            repo: "https://example.invalid/latest".into(),
            dir: dir.join("addons"),
            licenses: dir.join("licenses"),
            conf: dir.join("launcher.conf"),
            compiler: None,
            on: Vec::new(),
        }
    }

    fn args(text: &str) -> Vec<String> {
        crate::parse_conf(text, Path::new("/rt"), &|_| Some("k".into())).unwrap().args
    }

    fn has(args: &[String], option: &str, value: &str) -> bool {
        args.windows(2).any(|pair| pair[0] == option && pair[1] == value)
    }

    #[test]
    fn the_first_run_turns_the_agent_on_and_takes_a_key() {
        let place = place("first", &["agent", "c-sh"]);
        let mut wizard = Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), false);
        assert!(wizard.agent_on() && !wizard.addons.iter().find(|a| a.name == "c-sh").unwrap().on);
        assert_eq!(addon(&wizard, "agent").about, "the agent add-on");
        wizard.preset = 0;
        wizard.key = "sk-ant-api03-abcdefghijklmnop".into();
        assert!(wizard.dirty());
        let (text, report) = wizard.compose(&[], false).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let at = lines.iter().position(|l| *l == "addon = agent").unwrap();
        assert_eq!(lines[at + 1], "addon-config = agent:apiKey=sk-ant-api03-abcdefghijklmnop");
        // its key, and the recommended add-ons
        assert_eq!(text.lines().count(), TEMPLATE.lines().count() + 1 + RECOMMENDED.len());
        assert!(report.iter().all(|line| !line.contains("abcdefgh")), "{report:?}");
        assert!(has(&args(&text), "--addon", "agent"));
        // and read back, nothing more to change
        let again = Wizard::new(&place, Mode::Asked, text.clone(), true);
        assert_eq!(again.key, "sk-ant-api03-abcdefghijklmnop");
        assert!(!again.dirty());
        assert_eq!(again.compose(&[], false).unwrap(), (text, vec![]));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    fn addon<'w>(wizard: &'w Wizard, name: &str) -> &'w Addon {
        wizard.addons.iter().find(|a| a.name == name).unwrap()
    }

    /// The add-on's line on the screen.
    fn line(wizard: &Wizard, name: &str) -> String {
        let i = wizard.addons.iter().position(|a| a.name == name).unwrap();
        wizard.field_line(Field::Addon(i), 100).into_iter().map(|(text, _)| text).collect()
    }

    fn names(wizard: &Wizard) -> Vec<String> {
        wizard.addons.iter().map(|a| a.name.clone()).collect()
    }

    #[test]
    fn add_ons_show_their_sizes() {
        let place = place("sizes", &["agent", "c-sh"]);
        std::fs::File::create(place.dir.join("c-sh.cpio")).unwrap().set_len(2_513_624).unwrap();
        let mut wizard = Wizard::new(&place, Mode::Asked, "addon = gone\n".into(), true);
        assert_eq!(names(&wizard), ["c-docu", "wpe", "python-extension", "agent", "c-sh", "gone"]);
        assert_eq!(line(&wizard, "agent"), "   [ ] agent                       0.0 MB  the agent add-on");
        assert_eq!(line(&wizard, "c-sh"), "   [ ] c-sh                        2.5 MB  the c-sh add-on");
        assert_eq!(line(&wizard, "wpe"), format!("   [ ] wpe                    ↓            {}", RECOMMENDED[1].1));
        assert_eq!(line(&wizard, "gone"), "   [x] gone                                not in the add-on folder");
        assert_eq!(wizard.download_note(), None);
        wizard.learn(Ok(vec![Asset::of("c-docu", 31_200_000), Asset::of("wpe", 62_049_000), Asset::of("agent", 900_000)]));
        assert_eq!(line(&wizard, "wpe"), format!("   [ ] wpe                    ↓   62.0 MB  {}", RECOMMENDED[1].1));
        assert_eq!(line(&wizard, "agent"), "   [ ] agent                       0.0 MB  the agent add-on");
        assert_eq!(line(&wizard, "gone"), "   [x] gone                                not in the add-on repository");
        for (name, note) in [("wpe", "↓ 62.0 MB to download when you save"), ("c-docu", "↓ 93.2 MB to download when you save")] {
            wizard.toggle(wizard.addons.iter().position(|a| a.name == name).unwrap());
            assert_eq!(wizard.download_note().as_deref(), Some(note));
        }
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_network_comes_first_and_compiling_is_asked_about_where_there_is_a_download() {
        let place = place("rows", &["agent", "c-sh"]);
        let titles = |wizard: &Wizard| wizard.rows().iter().filter_map(|row| if let Row::Title(title) = row { Some(*title) } else { None }).collect::<Vec<_>>();
        let mut wizard = Wizard::new(&place, Mode::Asked, "addon = agent\n".into(), true);
        assert_eq!(titles(&wizard), ["Network", "Coding agent", "Add-ons", "Machine", "Starting"]);
        assert_eq!((wizard.fields()[0], wizard.focus), (Field::Internet, Field::Internet));
        assert!(!wizard.fields().contains(&Field::Compile) && !wizard.compile);
        wizard.toggle(1);
        let fields = wizard.fields();
        let at = fields.iter().position(|f| *f == Field::Compile).unwrap();
        assert_eq!((fields[at - 1], fields[at + 1]), (Field::More, Field::Cpus));
        // The conf has nothing of it.
        let before = wizard.compose(&[], true).unwrap();
        wizard.compile = true;
        assert_eq!(wizard.compose(&[], true).unwrap(), before);
        // The cursor of a first run is still on what it needs.
        assert!(matches!(Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), false).focus, Field::ApiKey | Field::Button(_)));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_recommended_add_ons_are_proposed_while_nothing_is_set_up() {
        let place = place("proposed", &["agent", "c-sh"]);
        let on = |wizard: &Wizard| wizard.addons.iter().filter(|a| a.on).map(|a| a.name.clone()).collect::<Vec<_>>();
        // A first run, and --wizard with the conf the runtime came with.
        let first = Wizard::new(&place, Mode::FirstRun, "cpus = 4\n".into(), true);
        assert_eq!(on(&first), ["c-docu", "wpe", "python-extension", "agent"]);
        assert_eq!(first.download_note().as_deref(), Some("↓ 3 to download when you save"));
        let mut asked = Wizard::new(&place, Mode::Asked, TEMPLATE.into(), true);
        assert_eq!(on(&asked), ["c-docu", "wpe", "python-extension"]);
        // Set up: what is off stays off.
        for conf in ["addon = agent\n", "addon = c-sh\ncpus = 4\n", "cpus = 4\n"] {
            let wizard = Wizard::new(&place, Mode::Asked, conf.into(), true);
            assert!(wizard.download_note().is_none() && !wizard.dirty(), "{conf}");
        }
        // The repository does not answer: off, as the guest would not start with one that is not
        // here; on again once it does; what was turned off by hand stays off.
        asked.learn(Err("no network".into()));
        assert_eq!((on(&asked), asked.dirty()), (vec![], false));
        assert_eq!(asked.status.as_ref().map(|s| s.1.as_str()), Some("c-docu, wpe, python-extension left off: no network"));
        assert!(line(&asked, "wpe").ends_with("the add-on repository did not answer"));
        asked.learn(Ok(vec![Asset::of("c-docu", 31_200_000)]));
        assert_eq!(on(&asked), ["c-docu"]);
        assert_eq!(asked.status.as_ref().map(|s| s.1.as_str()), Some("wpe, python-extension left off: not in the add-on repository"));
        asked.toggle(0);
        asked.toggle(1);
        asked.toggle(2);
        asked.learn(Ok(vec![Asset::of("c-docu", 31_200_000), Asset::of("wpe", 62_049_000), Asset::of("python-extension", 111_000_000)]));
        assert!(on(&asked).is_empty());
        // In the conf though not here (an update took it away): downloaded on saving.
        let gone = Wizard::new(&place, Mode::Asked, "addon = wpe\n".into(), true);
        assert!(addon(&gone, "wpe").downloads() && !addon(&gone, "wpe").proposed && !addon(&gone, "c-docu").on);
        // Here already: as any other, but first.
        std::fs::write(place.dir.join("wpe.cpio"), b"070701").unwrap();
        let here = Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), true);
        assert_eq!((names(&here), on(&here)), (vec!["c-docu".into(), "wpe".into(), "python-extension".into(), "agent".into(), "c-sh".into()], vec!["c-docu".into(), "wpe".into(), "python-extension".into(), "agent".into()]));
        assert!(!addon(&here, "wpe").downloads() && addon(&here, "c-docu").downloads());
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_model_server_here_gets_the_loopback_and_no_key() {
        let place = place("ollama", &["agent"]);
        let mut wizard = Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), false);
        wizard.key = "sk-ant-api03-abcdefghijklmnop".into();
        wizard.choose(2);
        assert!(wizard.loopback && wizard.key.is_empty() && wizard.base == "http://localhost:11434/v1");
        wizard.model = "qwen3-coder".into();
        let (text, _) = wizard.compose(&[], false).unwrap();
        let args = args(&text);
        assert!(has(&args, "--addon-config", "agent:provider=openai"));
        assert!(has(&args, "--addon-config", "agent:baseUrl=http://localhost:11434/v1"));
        assert!(has(&args, "--addon-config", "agent:model=qwen3-coder"));
        assert!(args.iter().any(|a| a == "--allow-loopback"));
        assert!(!args.iter().any(|a| a.contains("apiKey")));
        // back to Anthropic: the key typed for it comes back
        wizard.choose(0);
        assert_eq!(wizard.key, "sk-ant-api03-abcdefghijklmnop");
        assert!(wizard.base.is_empty() && wizard.model.is_empty());
        let read = Wizard::new(&place, Mode::Asked, text, true);
        assert_eq!((read.preset, read.base.as_str(), read.model.as_str()), (2, "http://localhost:11434/v1", "qwen3-coder"));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn listed_hosts_get_the_model_host() {
        let place = place("listed", &["agent"]);
        let mut wizard = Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), false);
        wizard.key = "${ANTHROPIC_API_KEY}".into();
        wizard.internet = 1;
        wizard.allowed = "pypi.org, *.pythonhosted.org".into();
        assert_eq!(wizard.missing_model_host().as_deref(), Some("api.anthropic.com"));
        let (text, _) = wizard.compose(&[], true).unwrap();
        let args = args(&text);
        for host in ["pypi.org", "*.pythonhosted.org", "api.anthropic.com"] {
            assert!(has(&args, "--allow", host), "{host}");
        }
        // the example line is the one uncommented for the model's host
        assert!(text.lines().any(|l| l == "allow = api.anthropic.com"));
        assert!(!text.lines().any(|l| l == "# allow = api.anthropic.com"));
        // none: no-network, the list left as it was
        let mut none = Wizard::new(&place, Mode::Asked, text.clone(), true);
        assert_eq!(none.internet, 1);
        none.internet = 2;
        let (off, _) = none.compose(&[], true).unwrap();
        let args = super::tests::args(&off);
        assert!(args.iter().any(|a| a == "--no-network") && has(&args, "--allow", "pypi.org"));
        // any: the allow lines commented out
        none.internet = 0;
        let (any, _) = none.compose(&[], true).unwrap();
        assert!(!super::tests::args(&any).iter().any(|a| a == "--allow"));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_unset_variable_is_refused_unless_lenient() {
        let place = place("unset", &["agent"]);
        let mut wizard = Wizard::new(&place, Mode::FirstRun, TEMPLATE.into(), false);
        wizard.key = "${COLLABO_WIZARD_TEST_NOT_SET}".into();
        assert!(wizard.compose(&[], false).unwrap_err().contains("COLLABO_WIZARD_TEST_NOT_SET is not set"));
        assert!(wizard.compose(&[], true).is_ok());
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn machine_and_wizard_settings() {
        let place = place("machine", &[]);
        let mut wizard = Wizard::new(&place, Mode::Asked, TEMPLATE.into(), true);
        wizard.addons.iter_mut().for_each(|a| a.on = false);
        assert!(!wizard.dirty() && wizard.work == "work" && wizard.cpus == 2 && wizard.show);
        (wizard.cpus, wizard.work, wizard.python, wizard.show, wizard.private) = (4, "~/projects".into(), false, false, 1);
        let (text, _) = wizard.compose(&[], false).unwrap();
        let conf = crate::parse_conf(&text, Path::new("/rt"), &|name| (name == "HOME").then(|| "/home/me".into())).unwrap();
        assert!(has(&conf.args, "--cpus", "4") && has(&conf.args, "--mount", "/home/me/projects:/work"));
        assert!(has(&conf.args, "--private-networks", "deny"));
        assert!(!conf.python && !conf.wizard);
        assert!(text.lines().any(|l| l == "launcher-wizard = no"));
        // and back: the conf as it was
        let mut back = Wizard::new(&place, Mode::Asked, text, true);
        (back.cpus, back.work, back.python, back.show, back.private) = (2, "work".into(), true, true, 0);
        let (text, _) = back.compose(&[], false).unwrap();
        assert_eq!(args(&text), args(TEMPLATE));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_home_folder_goes_on_disk() {
        let place = place("home", &["c-docu"]);
        let notes = |wizard: &Wizard| wizard.home_notes().into_iter().map(|(_, note)| note).collect::<Vec<_>>().join("\n");
        let mut wizard = Wizard::new(&place, Mode::Asked, TEMPLATE.into(), true);
        wizard.addons.iter_mut().for_each(|a| a.on = false);
        assert!(!wizard.dirty() && wizard.home.is_empty() && notes(&wizard).contains("too small"));
        wizard.home = HOMES[1].into();
        assert!(notes(&wizard).contains("grows") && !notes(&wizard).contains("skill"));
        let (disk, _) = wizard.compose(&[], false).unwrap();
        // the template's example, uncommented; /work stays the first mount
        assert_eq!(disk, TEMPLATE.replace("\n# mount = home.qcow2:/root:size=20G\n", "\nmount = home.qcow2:/root:size=20G\n"));
        assert_ne!(disk, TEMPLATE);

        let mut back = Wizard::new(&place, Mode::Asked, disk, true);
        back.addons.iter_mut().for_each(|a| a.on = a.name == "c-docu");
        assert_eq!(back.home, HOMES[1]);
        assert!(notes(&back).contains("the skill of c-docu"));
        back.addons.iter_mut().for_each(|a| a.on = false);
        back.home = "home".into();
        assert!(has(&args(&back.compose(&[], false).unwrap().0), "--mount", "/rt/home:/root"));
        back.home = String::new();
        assert_eq!(back.compose(&[], false).unwrap().0, TEMPLATE);

        // typed: an image that is not there gets a size, a folder that is not there a warning
        let mut typed = |text: &str| {
            (back.focus, back.edit) = (Field::Home, None);
            back.start_edit(text.into());
            assert!(back.commit());
            (back.home.clone(), notes(&back))
        };
        assert_eq!(typed("mine.qcow2").0, "mine.qcow2:size=20G");
        assert_eq!(typed("mine.qcow2:size=8G").0, "mine.qcow2:size=8G");
        let (home, said) = typed("/none/such");
        assert!(home == "/none/such" && said.contains("make it first"), "{said}");
        assert!(typed("/none/such/h.qcow2").1.contains("make it first"));
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn kernel_messages_are_the_quiet_argument_and_other_arguments_stay() {
        let place = place("quiet", &[]);
        let turn = |text: &str, on: bool| {
            let mut wizard = Wizard::new(&place, Mode::Asked, text.into(), true);
            wizard.addons.iter_mut().for_each(|a| a.on = false);
            assert!(!wizard.dirty() && wizard.kernel_log != on);
            wizard.kernel_log = on;
            wizard.compose(&[], false).unwrap().0
        };
        // the template's example is uncommented, and commented again
        let quiet = turn(TEMPLATE, false);
        assert!(has(&args(&quiet), "--arg", "quiet"));
        assert_eq!(quiet, TEMPLATE.replace("\n# arg = quiet\n", "\narg = quiet\n"));
        assert_eq!(turn(&quiet, true), TEMPLATE);
        let both = turn("arg = foo=1\narg = bar\n", false);
        assert_eq!(both, "arg = foo=1\narg = bar\narg = quiet\n");
        assert_eq!(turn(&both, true), "arg = foo=1\narg = bar\n# arg = quiet\n");
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_agent_turned_off_keeps_its_settings_for_later() {
        let place = place("off", &["agent"]);
        let conf = "addon = agent\naddon-config = agent:apiKey=${KEY}\naddon-config = agent:model=claude-sonnet-5-5\n";
        let mut wizard = Wizard::new(&place, Mode::Asked, conf.into(), true);
        assert_eq!((wizard.key.as_str(), wizard.model.as_str()), ("${KEY}", "claude-sonnet-5-5"));
        let agent = wizard.addons.iter().position(|a| a.name == "agent").unwrap();
        wizard.addons[agent].on = false;
        let (off, _) = wizard.compose(&[], true).unwrap();
        assert!(!args(&off).iter().any(|a| a.starts_with("--addon")));
        // what --addons enable (or the wizard) would bring back
        let read = Wizard::new(&place, Mode::Asked, off.clone(), true);
        assert!(!read.agent_on());
        assert_eq!((read.key.as_str(), read.model.as_str()), ("${KEY}", "claude-sonnet-5-5"));
        let mut on = read;
        on.addons[agent].on = true;
        on.model = "claude-opus-5-5".into();
        let (text, _) = on.compose(&[], true).unwrap();
        assert_eq!(text, "addon = agent\naddon-config = agent:apiKey=${KEY}\naddon-config = agent:model=claude-opus-5-5\n");
        std::fs::remove_dir_all(place.dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn urls_and_presets() {
        assert_eq!(host_of("https://api.anthropic.com"), "api.anthropic.com");
        assert_eq!(host_of("http://user@[::1]:8080/v1"), "::1");
        assert_eq!(host_of("http://localhost:11434/v1"), "localhost");
        assert_eq!(port_of("http://localhost:11434/v1"), Some("11434"));
        assert_eq!(port_of("http://[::1]/v1"), None);
        assert!(is_local("http://127.0.0.1:1234/v1") && is_local("http://[::1]:8080") && !is_local("https://10.0.0.5/v1"));
        assert_eq!(preset_of(None, None), 0);
        assert_eq!(preset_of(Some("openai"), None), 1);
        assert_eq!(preset_of(Some("openai"), Some("http://127.0.0.1:11434/v1")), 2);
        assert_eq!(preset_of(Some("openai"), Some("http://localhost:1234/v1")), 3);
        assert_eq!(preset_of(Some("openai"), Some("http://localhost:8080/v1")), 4);
        assert_eq!(preset_of(Some("openai"), Some("https://llm.example.com/v1")), 5);
        assert_eq!(shown_key("${ANTHROPIC_API_KEY}"), "${ANTHROPIC_API_KEY}");
        assert_eq!(shown_key("sk-ant-api03-abcdefghijklmnop"), "sk-ant-…mnop");
        assert_eq!(shown_key("short"), "•••••");
        assert_eq!(env_ref("${A_B}"), Some("A_B"));
        assert_eq!(env_ref("x${A}"), None);
        assert_eq!(wrap("one two three four", 9, 2), ["one two", "three…"]);
    }
}
