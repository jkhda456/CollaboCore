//! launcher: starts the runtime folder's engine with no arguments needed.
//!
//! It sits beside `manifest.json` in a runtime folder (scripts/package-runtime.sh) and runs
//! `bin/collabo-core-engine` with the arguments the manifest's `entry` gives (the kernel, the
//! images, the add-on folder), then the options `launcher.conf` in the same folder sets, then its
//! own arguments. The engine runs in the runtime folder, so the manifest's relative paths hold.
//! An entry without `--addon-dir` (a runtime packaged with no add-ons) gets `app/images/addons`,
//! the folder add-ons are put in, so `launcher --addon NAME` works without naming it.
//!
//! launcher.conf: one `key = value` per line, `#` starts a comment. A key is an engine option
//! without its dashes (`mount = work:/work` is `--mount work:/work`); a flag takes yes/no.
//! Besides those: `python = off` / `tools = off` leave out that overlay, and `command = ...`
//! runs one command (`exec -- ...`) instead of the shell. In a value `~` is the home folder and
//! `${NAME}` an environment variable; relative host paths are relative to the runtime folder, and
//! a mount's host folder there is made when it is missing.
//!
//! `launcher --config FILE` reads FILE instead (it must exist); relative paths in it are then
//! relative to FILE's folder, and a missing mount folder is made only there. Two keys move the
//! runtime's parts: `bin = DIR` is where `collabo-core-engine` is (default `bin`), `app = DIR`
//! the folder the manifest's `app/...` paths (images, add-ons) are in (default `app`). The
//! manifest stays beside the launcher, and the engine still runs in the launcher's folder.
//!
//! `launcher --work DIR` and `--root DIR` share a host folder as the guest's /work or /root for
//! this run, in place of the conf's mount there (folders.rs).
//!
//! `launcher --addons list` lists the add-ons of the add-on repository's latest release (marking
//! those in the add-on folder, and naming those only there), `launcher --addons get NAME...`
//! downloads them into it again (addons.rs). `launcher --addons compile [NAME...]` compiles their
//! programs into their images with the engine (`collabo-core-engine compile`,
//! engine/src/precompile.rs), `--all` those of every add-on in the folder; `uncompile` takes them out
//! again; `get --compile NAME...` downloads and compiles. `addons-repo = URL` (or
//! `OWNER/REPO`) in launcher.conf names another repository. `launcher --addons enable|disable NAME...` turns add-ons on and off
//! in the conf it reads, uncommenting or commenting out their lines (switch.rs).
//!
//! `launcher --version` prints the version (the engine's: they are built together) and the
//! platform. `launcher --update` downloads this platform's archive of the latest collaboCore
//! release when it is newer; `--update --apply` puts it in place of this runtime (update.rs).
//! `update-repo` in launcher.conf names another release.
//!
//! `launcher --cpio -o OUT.cpio ...` makes an image: an add-on or another overlay, or the base
//! image (cpio.rs). It needs no runtime folder.
//!
//! `launcher --wizard` sets up the add-ons, the agent's model connection, the network and the
//! machine on one screen and writes them into the conf (wizard.rs); `launcher` alone shows it by
//! itself in a terminal when no add-on is on, unless the conf says `launcher-wizard = no`.

#[path = "launcher/addons.rs"]
mod addons;
#[path = "launcher/archive.rs"]
mod archive;
// (the launcher reads stamps; only the engine writes them)
#[allow(dead_code)]
#[path = "../compiled_image.rs"]
mod compiled_image;
#[path = "launcher/confedit.rs"]
mod confedit;
#[path = "launcher/cpio.rs"]
mod cpio;
#[path = "launcher/fetch.rs"]
mod fetch;
#[path = "launcher/folders.rs"]
mod folders;
#[path = "../mount_spec.rs"]
mod mount_spec;
#[path = "../platform.rs"]
mod platform;
#[path = "launcher/switch.rs"]
mod switch;
#[path = "launcher/term.rs"]
mod term;
#[path = "launcher/update.rs"]
mod update;
#[path = "launcher/wizard.rs"]
mod wizard;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Engine options that take a value, by the name launcher.conf uses.
const VALUE_KEYS: &[&str] = &[
    "kernel", "initramfs", "python-image", "tools-image", "addon-dir", "cpus", "memory", "disk-write-total", "disk-write-rate", "network-total", "network-download-rate", "network-upload-rate", "mount", "cwd",
    "arg", "allow", "deny", "network-presets", "private-networks", "secret", "allow-header", "addon", "addon-config", "mcpb", "mcpb-config", "gui-config", "log-network", "log-exec", "log-file",
    "log-exec-kinds", "log-max-size", "log-rotate", "serial", "vpn", "vpn-dns", "vpn-user",
    "vpn-password", "vpn-psk", "vpn-type", "vpn-server", "vpn-auth", "vpn-ca", "vpn-cert", "vpn-key", "vpn-cert-password", "vpn-remote-id",
    "vpn-local-id", "vpn-group", "vpn-private-key", "vpn-public-key", "vpn-address", "vpn-allowed-ips", "vpn-protocol", "vpn-tls-auth",
    "vpn-tls-crypt", "vpn-tls-crypt-v2", "vpn-option",
];
/// Engine options that are flags.
const FLAG_KEYS: &[&str] =
    &["no-network", "allow-loopback", "skip-tls-verify", "log-requests", "no-raw", "no-preempt", "no-shared-memory", "allow-outside-links"];
/// The keys whose value is a host path, relative to the runtime folder.
const PATH_KEYS: &[&str] =
    &["kernel", "initramfs", "python-image", "tools-image", "addon-dir", "log-network", "log-exec", "log-file", "vpn", "vpn-ca", "vpn-cert", "vpn-key", "vpn-tls-auth", "vpn-tls-crypt", "vpn-tls-crypt-v2", "mcpb", "network-presets"];
/// The add-on folder when the manifest names none, relative to the runtime folder.
const DEFAULT_ADDON_DIR: &str = "app/images/addons";
/// The config file beside the launcher, read when no --config names one.
const DEFAULT_CONF: &str = "launcher.conf";

const USAGE: &str = "\
launcher: starts this runtime's sandbox as launcher.conf describes

Usage:
  launcher [ENGINE OPTIONS] [-- CMD...]   the arguments go after launcher.conf's; with `--`
                                          they replace its `command`
  launcher --dry-run                      print the engine command line instead (secrets hidden)
  launcher --config FILE                  read FILE instead of launcher.conf (with --dry-run too;
                                          both go before the engine options)
  launcher --work DIR                     share DIR as the guest's /work, where the shell starts,
                                          for this run, in place of launcher.conf's mount there
  launcher --root DIR                     the same for /root, the guest's home folder: shell
                                          history, settings and sign-ins then stay in DIR (what
                                          add-ons put in /root, as skills, is hidden under it)
                                          Both: relative to the current folder; DIR:ro is
                                          read-only; an image file goes too, home.qcow2:size=8G;
                                          along with the other options and with --mcp
  launcher --mcp                          an MCP server on stdin/stdout whose tools work in this
                                          sandbox, for an MCP client to start (launcher.conf's
                                          `command` is not run); e.g. in Claude Code:
                                          claude mcp add sandbox -- /path/to/launcher --mcp
  launcher --addons [list]                the add-ons in the add-on repository (and which are here)
  launcher --addons get [--compile] NAME...
                                          download those add-ons (always the latest) into this runtime;
                                          --compile: and compile their programs as compile does
  launcher --addons compile [--all | NAME...]
                                          compile the add-ons' programs ahead (--all: of every
                                          add-on here; neither: the ones on in launcher.conf),
                                          into their own .cpio files: their first run then waits
                                          for no compiler. Only for this computer and engine; a
                                          download replaces it (get --compile for both), an
                                          --update needs it again
  launcher --addons uncompile --all | NAME...
                                          take the compiled programs out of those .cpio files
                                          again (the disk space back; they then compile at
                                          their first run)
  launcher --addons enable NAME...        turn add-ons on in launcher.conf (or --config's file):
                                          `# addon = NAME` uncommented, else `addon = NAME` added
                                          at the end of its `# --- Add-ons ---` block (or file)
  launcher --addons disable NAME...       turn them off: their addon and addon-config lines
                                          commented out (enable turns those settings back on)
  launcher --cpio -o OUT.cpio [--file DEST=SRC] [--tree DEST=SRC] [--link DEST=TARGET] ...
                                          make an image from files here: an add-on of your own,
                                          or a base image (launcher --cpio --help)
  launcher --update                       download this platform's archive of the latest release,
                                          when it is newer than this runtime, into the current folder
  launcher --update --check               only say whether there is a newer release
  launcher --update --apply [FILE]        put it in place of this runtime: the archive --update
                                          downloaded (here or in the runtime folder), else the
                                          release's now, or FILE; launcher.conf, work/ and what
                                          you added stay; the old files go to .update/ and are
                                          removed after
  launcher --update ... --force           the same when the release is not newer; --apply even
                                          with files that are not what manifest.json lists
                                          (another sha256: a warning names them)
  launcher --wizard                       set up the add-ons, the agent's model (Anthropic, OpenAI,
                                          Ollama, LM Studio, llama.cpp, any OpenAI-compatible
                                          server), the network and the machine on one screen
                                          (arrow keys) and save them into launcher.conf; `launcher`
                                          alone shows it in a terminal when no add-on is on
  launcher --version                      the version (the engine's) and the platform
  launcher --help                         this text; bin/collabo-core-engine --help has the options

launcher.conf (beside this program): `key = value` per line, `#` for comments.
  <option> = VALUE    an engine option without its dashes, e.g. mount = work:/work (repeatable)
  <flag> = yes|no     no-network, allow-loopback, skip-tls-verify, log-requests, no-raw, no-preempt,
                      no-shared-memory, allow-outside-links
  python = off        leave out the CPython overlay; tools = off: curl, ssh, git
  command = CMD...    run one command in the guest instead of the shell
  bin = DIR           the folder collabo-core-engine is in (default: bin beside this program)
  app = DIR           the folder images/ and the add-ons are in (default: app beside it)
  addons-repo = URL   the GitHub release --addons uses, its API URL or OWNER/REPO (default:
                      the latest release of jkhda456/CollaboAddons)
  update-repo = URL   the GitHub release --update uses, likewise (default: the latest release
                      of jkhda456/CollaboCore)
  launcher-wizard = no  never show the setup wizard by itself (--wizard still does)
  ~ is the home folder, ${NAME} an environment variable; relative host paths are relative to
  the config file's folder, and a mount's missing host folder there is made.
";

/// What launcher.conf says, as engine arguments.
#[derive(Debug, Default, PartialEq)]
struct Conf {
    args: Vec<String>,
    command: Vec<String>,
    python: bool,
    tools: bool,
    /// Host folders of the mounts, to make when missing.
    mount_dirs: Vec<PathBuf>,
    /// `app = DIR`: where the manifest's `app/...` paths are, when not beside the launcher.
    app: Option<PathBuf>,
    /// `bin = DIR`: where the engine is, when not in `bin` beside the launcher.
    bin: Option<PathBuf>,
    /// `addons-repo = URL`: the release `--addons` lists and fetches from.
    addons_repo: Option<String>,
    /// `update-repo = URL`: the release `--update` downloads.
    update_repo: Option<String>,
    /// `launcher-wizard`: whether `launcher` shows the setup wizard by itself (no add-on on).
    wizard: bool,
}

impl Conf {
    /// What no conf at all says.
    fn defaults() -> Conf {
        Conf { python: true, tools: true, wizard: true, ..Conf::default() }
    }

    /// Whether it turns an add-on on.
    fn has_addon(&self) -> bool {
        self.args.iter().any(|arg| arg == "--addon" || arg == "--addon-config" || arg == "--mcpb" || arg == "--mcpb-config")
    }

    /// The add-ons it turns on (`addon = NAME`, `addon-config = NAME:...`), each once.
    fn addons_on(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for pair in self.args.windows(2) {
            let name = match pair[0].as_str() {
                "--addon" => pair[1].as_str(),
                "--addon-config" => pair[1].split(':').next().unwrap_or(""),
                // MCP bundles are the agent's.
                "--mcpb" | "--mcpb-config" => "agent",
                _ => continue,
            };
            if !name.is_empty() && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
            }
        }
        names
    }
}

fn parse_conf(text: &str, base: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Conf, String> {
    let mut conf = Conf::defaults();
    for (index, line) in text.lines().enumerate() {
        let at = |message: String| format!("line {}: {message}", index + 1);
        let line = strip_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| at(format!("expected key = value: {line}")))?;
        let key = key.trim();
        // Quotes around a VPN setting keep a password's # and the spaces at its ends.
        let value = if key.starts_with("vpn") { unquote(value.trim()) } else { value.trim() };
        let value = expand(value, env).map_err(at)?;
        match key {
            "python" => conf.python = yes(&value).map_err(at)?,
            "tools" => conf.tools = yes(&value).map_err(at)?,
            "launcher-wizard" => conf.wizard = yes(&value).map_err(at)?,
            "command" => conf.command = split_words(&value).map_err(at)?,
            "app" => conf.app = Some(resolve(&value, base)),
            "bin" => conf.bin = Some(resolve(&value, base)),
            "addons-repo" => conf.addons_repo = Some(fetch::repo_url(&value)),
            "update-repo" => conf.update_repo = Some(fetch::repo_url(&value)),
            flag if FLAG_KEYS.contains(&flag) => {
                if yes(&value).map_err(at)? {
                    conf.args.push(format!("--{flag}"));
                }
            }
            "mount" => {
                let (host, rest) = split_mount(&value).ok_or_else(|| at(format!("expected HOST:GUEST[:OPTIONS]: {value}")))?;
                let host = resolve(host, base);
                // an image is a file: no folder to make for it
                let options = mount_spec::split(&value).map_or(Ok(Default::default()), |spec| spec.parsed_options()).map_err(at)?;
                if mount_spec::image(&host, &options).map_err(at)?.is_none() {
                    conf.mount_dirs.push(host.clone());
                }
                conf.args.extend(["--mount".into(), format!("{}:{rest}", host.display())]);
            }
            // A log's - is stderr, not a file here.
            log if log.starts_with("log-") && value == "-" => conf.args.extend([format!("--{log}"), value]),
            path if PATH_KEYS.contains(&path) => {
                conf.args.extend([format!("--{path}"), resolve(&value, base).display().to_string()]);
            }
            option if VALUE_KEYS.contains(&option) => conf.args.extend([format!("--{option}"), value]),
            other => return Err(at(format!("unknown key {other} (launcher --help)"))),
        }
    }
    Ok(conf)
}

/// A `#` starts a comment, except inside quotes (a command may hold one).
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match (c, quote) {
            ('"' | '\'', None) => quote = Some(c),
            (c, Some(q)) if c == q => quote = None,
            ('#', None) => return &line[..i],
            _ => {}
        }
    }
    line
}

fn yes(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "on" | "true" | "1" => Ok(true),
        "no" | "off" | "false" | "0" => Ok(false),
        _ => Err(format!("expected yes or no: {value}")),
    }
}

/// The value without the quotes around it.
fn unquote(value: &str) -> &str {
    let inside = |quote: char| value.strip_prefix(quote)?.strip_suffix(quote);
    inside('"').or_else(|| inside('\'')).unwrap_or(value)
}

/// `~` at the start is the home folder; `${NAME}` is that environment variable.
fn expand(value: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = value;
    if rest == "~" || rest.starts_with("~/") || rest.starts_with("~\\") {
        out.push_str(&env("HOME").or_else(|| env("USERPROFILE")).ok_or("no home folder for ~")?);
        rest = &rest[1..];
    }
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find('}').ok_or_else(|| format!("unclosed ${{ in {value}"))? + start;
        let name = &rest[start + 2..end];
        out.push_str(&env(name).ok_or_else(|| format!("environment variable {name} is not set"))?);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `HOST:GUEST[:OPTIONS]` → (HOST, `GUEST[:OPTIONS]`), as the engine reads it.
fn split_mount(spec: &str) -> Option<(&str, &str)> {
    let host = mount_spec::split(spec)?.host;
    Some((host, &spec[host.len() + 1..]))
}

fn resolve(path: &str, base: &Path) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() { path.to_path_buf() } else { base.join(path) }
}

/// Words split at spaces; '…' and "…" keep theirs.
fn split_words(text: &str) -> Result<Vec<String>, String> {
    let (mut words, mut word, mut quote, mut started) = (Vec::new(), String::new(), None, false);
    for c in text.chars() {
        match (c, quote) {
            (c, Some(q)) if c == q => quote = None,
            (c, Some(_)) => word.push(c),
            ('"' | '\'', None) => (quote, started) = (Some(c), true),
            (c, None) if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (c, None) => (word, started) = (word + &c.to_string(), true),
        }
    }
    if quote.is_some() {
        return Err(format!("unclosed quote in {text}"));
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

/// The manifest's `entry` without the program, less the overlays launcher.conf turns off, with
/// the default add-on folder when it names none (a later `--addon-dir` still wins). With `app`,
/// the paths in `app/` are in that folder instead.
fn entry_args(manifest: &str, python: bool, tools: bool, app: Option<&Path>) -> Result<Vec<String>, String> {
    let manifest: serde_json::Value = serde_json::from_str(manifest).map_err(|e| format!("manifest.json: {e}"))?;
    let entry: Vec<String> = manifest["entry"]
        .as_array()
        .ok_or("manifest.json has no entry")?
        .iter()
        .map(|word| word.as_str().map(str::to_string).ok_or("manifest.json: entry holds a non-string"))
        .collect::<Result<_, _>>()?;
    let mut args = Vec::new();
    let mut words = entry.into_iter().skip(1);
    while let Some(word) = words.next() {
        let drop = (word == "--python-image" && !python) || (word == "--tools-image" && !tools);
        if drop {
            words.next();
        } else {
            args.push(word);
        }
    }
    if !args.iter().any(|a| a == "--addon-dir") {
        args.extend(["--addon-dir".into(), DEFAULT_ADDON_DIR.into()]);
    }
    if let Some(app) = app {
        for i in 1..args.len() {
            let path_value = PATH_KEYS.iter().any(|key| args[i - 1].strip_prefix("--") == Some(key));
            if let Some(rest) = args[i].strip_prefix("app/").filter(|_| path_value) {
                args[i] = app.join(rest).display().to_string();
            }
        }
    }
    Ok(args)
}

/// The engine's arguments: the manifest's, launcher.conf's, then the launcher's own. Arguments
/// with a `--` bring their own command, and `--mcp` takes them from its client; otherwise
/// launcher.conf's `command` runs. Either command runs through exec, named or not: without it the
/// engine would start the shell.
fn engine_args(entry: Vec<String>, conf: &Conf, extra: &[String]) -> Vec<String> {
    let mut args = entry;
    args.extend(conf.args.iter().cloned());
    args.extend(extra.iter().cloned());
    // What follows the `--` is the command's own, whatever it looks like.
    let options = extra.iter().position(|a| a == "--").unwrap_or(extra.len());
    let own_command = options < extra.len();
    if extra[..options].iter().any(|a| a == "--mcp") || (!own_command && conf.command.is_empty()) {
        return args;
    }
    let before_command = args.len() - (extra.len() - options);
    if !args[..before_command].iter().any(|a| a == "exec") {
        args.insert(0, "exec".into());
    }
    if !own_command {
        args.push("--".into());
        args.extend(conf.command.iter().cloned());
    }
    args
}

/// The add-on folder the engine would get: the last `--addon-dir`, relative to the runtime folder.
fn addon_dir<'a>(args: impl Iterator<Item = &'a String>, base: &Path) -> PathBuf {
    let (mut dir, mut previous) = (DEFAULT_ADDON_DIR, "");
    for arg in args {
        if previous == "--addon-dir" {
            dir = arg;
        }
        previous = arg;
    }
    resolve(dir, base)
}

/// The engine program: `collabo-core-engine` in `bin = DIR`, else in bin beside the launcher.
fn engine_program(conf: &Conf, base: &Path) -> PathBuf {
    let bin = conf.bin.clone().unwrap_or_else(|| base.join("bin"));
    bin.join(if cfg!(windows) { "collabo-core-engine.exe" } else { "collabo-core-engine" })
}

/// Where `--addons` and the wizard find add-ons, put them, and compile them.
fn addon_place(conf: &Conf, entry: &[String], base: &Path, conf_path: &Path) -> addons::Place {
    addons::Place {
        repo: conf.addons_repo.clone().unwrap_or_else(|| addons::DEFAULT_REPO.into()),
        dir: addon_dir(entry.iter().chain(&conf.args), base),
        licenses: conf.app.clone().unwrap_or_else(|| base.join("app")).join("licenses"),
        conf: conf_path.to_path_buf(),
        compiler: Some(addons::Compiler {
            engine: engine_program(conf, base),
            preempt: !conf.args.iter().any(|arg| arg == "--no-preempt"),
        }),
        on: conf.addons_on(),
    }
}

/// For --dry-run: a --secret's value, and anything in `--addon-config NAME:apiKey=`, hidden.
fn shown(args: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    for arg in args {
        let secret = match out.last().map(String::as_str) {
            Some("--secret") => true,
            Some("--addon-config") => arg.to_ascii_lowercase().contains(":apikey="),
            _ => false,
        };
        let text = match arg.split_once('=') {
            _ if matches!(out.last().map(String::as_str), Some("--vpn-password" | "--vpn-psk" | "--vpn-private-key" | "--vpn-cert-password")) => "…".to_string(),
            Some((name, _)) if secret => format!("{name}=…"),
            _ => arg.clone(),
        };
        out.push(if text.contains(' ') { format!("\"{text}\"") } else { text });
    }
    out.join(" ")
}

/// The launcher's own options, which come first.
#[derive(Debug, PartialEq)]
struct Options<'a> {
    dry_run: bool,
    config: Option<PathBuf>,
    /// `--addons`, `--update` or `--cpio`: `rest` is its arguments rather than the engine's.
    command: Option<Own>,
    rest: &'a [String],
}

/// The launcher's own commands.
#[derive(Debug, PartialEq, Clone, Copy)]
enum Own {
    Addons,
    Update,
    Wizard,
    Cpio,
}

/// `--dry-run` and `--config FILE` (or `--config=FILE`), in either order, then `--addons`,
/// `--update`, `--cpio` or `--wizard` and its arguments, or the engine's.
fn launcher_options(mut args: &[String]) -> Result<Options<'_>, String> {
    let (mut dry_run, mut config) = (false, None);
    loop {
        match args.first().map(String::as_str) {
            Some("--dry-run") => (dry_run, args) = (true, &args[1..]),
            Some("--addons") => return Ok(Options { dry_run, config, command: Some(Own::Addons), rest: &args[1..] }),
            Some("--update") => return Ok(Options { dry_run, config, command: Some(Own::Update), rest: &args[1..] }),
            Some("--cpio") => return Ok(Options { dry_run, config, command: Some(Own::Cpio), rest: &args[1..] }),
            Some("--wizard") => return Ok(Options { dry_run, config, command: Some(Own::Wizard), rest: &args[1..] }),
            Some("--config") => {
                let file = args.get(1).ok_or("--config needs a file")?;
                (config, args) = (Some(PathBuf::from(file)), &args[2..]);
            }
            Some(arg) if arg.starts_with("--config=") => {
                (config, args) = (Some(PathBuf::from(&arg["--config=".len()..])), &args[1..]);
            }
            _ => return Ok(Options { dry_run, config, command: None, rest: args }),
        }
    }
}

fn run() -> Result<i32, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (folders, argv) = folders::Folders::take(argv)?;
    let Options { dry_run, config, command: own, rest: extra } = launcher_options(&argv)?;
    if !folders.is_empty() && !matches!(own, None | Some(Own::Wizard)) {
        return Err("--work and --root are for starting the sandbox, not for --addons, --update or --cpio".into());
    }
    if own.is_none() && matches!(extra.first().map(String::as_str), Some("-h" | "--help" | "help")) {
        print!("{USAGE}");
        return Ok(0);
    }
    if own.is_none() && extra.len() == 1 && extra[0] == "--version" {
        println!("{}", platform::version_line());
        return Ok(0);
    }
    if own == Some(Own::Cpio) {
        if dry_run || config.is_some() {
            return Err("--cpio goes without --dry-run and --config".into());
        }
        return cpio::command(extra);
    }

    let program = std::env::current_exe().map_err(|e| format!("where is this program: {e}"))?;
    let program = program.canonicalize().unwrap_or(program);
    let base = program.parent().ok_or("this program has no folder")?.to_path_buf();
    let manifest = std::fs::read_to_string(base.join("manifest.json"))
        .map_err(|e| format!("{}: {e} (the launcher belongs in a runtime folder)", base.join("manifest.json").display()))?;

    // launcher.conf beside this program may be missing; a file --config names may not (but
    // --wizard makes it).
    let named = config.is_some();
    let conf_path = config.unwrap_or_else(|| base.join(DEFAULT_CONF));
    let conf_path = conf_path.canonicalize().unwrap_or(conf_path);
    let conf_dir = conf_path.parent().unwrap_or(&base).to_path_buf();
    let load = || match std::fs::read_to_string(&conf_path) {
        Ok(text) => parse_conf(&text, &conf_dir, &|name| std::env::var(name).ok())
            .map_err(|e| format!("{} {e}", if named { conf_path.display().to_string() } else { DEFAULT_CONF.into() })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !named => Ok(Conf::defaults()),
        Err(e) => Err(format!("{}: {e}", conf_path.display())),
    };
    // --wizard opens a conf the launcher cannot read too, saying what is wrong with it.
    let (mut conf, problem) = match load() {
        Ok(conf) => (conf, None),
        Err(problem) if own == Some(Own::Wizard) => (Conf::defaults(), Some(problem)),
        Err(problem) => return Err(problem),
    };

    // The setup wizard: asked for, or by itself when `launcher` alone starts in a terminal with
    // no add-on on (and no command), unless launcher-wizard = no.
    let first_run = own.is_none()
        && !dry_run
        && extra.is_empty()
        && folders.is_empty()
        && conf.wizard
        && conf.command.is_empty()
        && !conf.has_addon()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    if own == Some(Own::Wizard) || first_run {
        if let Some(arg) = extra.first().filter(|_| own == Some(Own::Wizard)) {
            return Err(format!("--wizard takes no arguments, not {arg}"));
        }
        let entry = entry_args(&manifest, conf.python, conf.tools, conf.app.as_deref())?;
        let place = addon_place(&conf, &entry, &base, &conf_path);
        let mode = if first_run { wizard::Mode::FirstRun } else { wizard::Mode::Asked };
        match wizard::run(&place, mode, problem)? {
            wizard::Outcome::Start => conf = load()?,
            wizard::Outcome::Exit => return Ok(0),
            wizard::Outcome::Quit => return Ok(130),
        }
    }
    let extra: &[String] = if own == Some(Own::Wizard) { &[] } else { extra };
    let entry = entry_args(&manifest, conf.python, conf.tools, conf.app.as_deref())?;
    if own == Some(Own::Update) {
        let place = update::Place {
            repo: conf.update_repo.clone().unwrap_or_else(|| update::DEFAULT_REPO.into()),
            base: base.clone(),
            moved: conf.bin.is_some() || conf.app.is_some(),
        };
        return update::command(extra, &place);
    }
    if own == Some(Own::Addons) {
        return addons::command(extra, &addon_place(&conf, &entry, &base, &conf_path));
    }
    if !folders.is_empty() {
        let cwd = std::env::current_dir().map_err(|e| format!("the current folder: {e}"))?;
        folders.apply(&mut conf, &cwd, &|name| std::env::var(name).ok())?;
    }
    let args = engine_args(entry, &conf, extra);
    let engine = engine_program(&conf, &base);

    if dry_run {
        println!("{} {}", engine.display(), shown(&args));
        return Ok(0);
    }
    // A mount inside the runtime folder (work/) may not have survived an archive that drops
    // empty folders; with --config, inside that file's folder.
    for dir in &conf.mount_dirs {
        if dir.starts_with(&conf_dir) && !dir.exists() {
            std::fs::create_dir_all(dir).map_err(|e| format!("making {}: {e}", dir.display()))?;
        }
    }

    let mut command = Command::new(&engine);
    command.args(&args).current_dir(&base);
    #[cfg(unix)]
    {
        // The engine takes this process's place: the terminal, signals and exit status are its.
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        Err(format!("{}: {error}", engine.display()))
    }
    #[cfg(windows)]
    {
        // The engine shares this console. Ctrl-C there is a key the engine hands the guest (or,
        // with no-raw, what ends the engine); either way this process waits for the engine
        // rather than dying and leaving it behind. The console modes the engine changes are put
        // back even when it did not get to.
        let saved = console::save();
        console::ignore_ctrl_c();
        let status = command.status().map_err(|e| format!("{}: {e}", engine.display()));
        console::restore(saved);
        Ok(status?.code().unwrap_or(1))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let status = command.status().map_err(|e| format!("{}: {e}", engine.display()))?;
        Ok(status.code().unwrap_or(1))
    }
}

#[cfg(windows)]
mod console {
    use windows_sys::core::BOOL;
    use windows_sys::Win32::System::Console::{
        GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetStdHandle, SetConsoleCP, SetConsoleCtrlHandler,
        SetConsoleMode, SetConsoleOutputCP, CONSOLE_MODE, CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };

    /// The input mode, output mode and code pages, where there is a console.
    pub struct Saved(Option<CONSOLE_MODE>, Option<CONSOLE_MODE>, u32, u32);

    pub fn save() -> Saved {
        // SAFETY: console queries on this process's standard handles.
        unsafe {
            let mode = |handle| {
                let mut mode: CONSOLE_MODE = 0;
                (GetConsoleMode(handle, &mut mode) != 0).then_some(mode)
            };
            Saved(mode(GetStdHandle(STD_INPUT_HANDLE)), mode(GetStdHandle(STD_OUTPUT_HANDLE)), GetConsoleCP(), GetConsoleOutputCP())
        }
    }

    pub fn restore(saved: Saved) {
        // SAFETY: the settings save() read.
        unsafe {
            if let Some(mode) = saved.0 {
                SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode);
            }
            if let Some(mode) = saved.1 {
                SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mode);
            }
            if saved.2 != 0 {
                SetConsoleCP(saved.2);
                SetConsoleOutputCP(saved.3);
            }
        }
    }

    /// Handles Ctrl-C and Ctrl-Break by doing nothing. Unlike ignoring them outright, a handler
    /// is not inherited, so the engine still gets them.
    pub fn ignore_ctrl_c() {
        unsafe extern "system" fn handler(event: u32) -> BOOL {
            (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT) as BOOL
        }
        // SAFETY: the handler is a plain function that lives as long as the process.
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    }
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("launcher: {message}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "HOME" => Some("/home/me".into()),
            "KEY" => Some("sk-1".into()),
            _ => None,
        }
    }

    #[test]
    fn conf_lines_become_engine_options() {
        let conf = parse_conf(
            "# comment\n\
             mount = work:/work\n\
             mount = ~/proj:/proj:ro   # read-only\n\
             cpus = 4\n\
             no-network = yes\n\
             allow = preset:pypi\n\
             network-presets = my-presets.conf\n\
             private-networks = deny\n\
             skip-tls-verify = yes\n\
             log-requests = no\n\
             log-network = logs/network.log\n\
             log-exec = -\n\
             log-file = logs/all.log\n\
             log-max-size = 10M\n\
             allow-header = x-auth-token\n\
             vpn = vpn/wg0.conf\n\
             vpn-dns = 10.66.0.1\n\
             python = off\n\
             addon-config = agent:apiKey=${KEY}\n\
             command = sh -c 'echo # not a comment'\n",
            Path::new("/rt"),
            &env,
        )
        .unwrap();
        assert_eq!(
            conf.args,
            [
                "--mount", "/rt/work:/work", "--mount", "/home/me/proj:/proj:ro", "--cpus", "4",
                "--no-network", "--allow", "preset:pypi", "--network-presets", "/rt/my-presets.conf", "--private-networks", "deny", "--skip-tls-verify", "--log-network", "/rt/logs/network.log", "--log-exec", "-",
                "--log-file", "/rt/logs/all.log", "--log-max-size", "10M", "--allow-header", "x-auth-token", "--vpn",
                "/rt/vpn/wg0.conf", "--vpn-dns", "10.66.0.1", "--addon-config", "agent:apiKey=sk-1",
            ]
        );
        assert_eq!(conf.command, ["sh", "-c", "echo # not a comment"]);
        assert!(!conf.python && conf.tools);
        assert_eq!(conf.mount_dirs, [PathBuf::from("/rt/work"), PathBuf::from("/home/me/proj")]);
    }

    #[test]
    fn vpn_settings_one_by_one() {
        let conf = parse_conf(
            "vpn-type = ikev2\nvpn-server = vpn.example.com  # the office\nvpn-user = alice\nvpn-password = \"p #1 \"\nvpn-psk = '${KEY}'\nvpn-ca = vpn/ca.pem\nvpn-option = dpd_delay=10s\n",
            Path::new("/rt"),
            &env,
        )
        .unwrap();
        assert_eq!(
            conf.args,
            [
                "--vpn-type", "ikev2", "--vpn-server", "vpn.example.com", "--vpn-user", "alice", "--vpn-password", "p #1 ", "--vpn-psk", "sk-1", "--vpn-ca",
                "/rt/vpn/ca.pem", "--vpn-option", "dpd_delay=10s",
            ]
        );
        assert!(!shown(&conf.args).contains("sk-1") && !shown(&conf.args).contains("#1"));
        assert_eq!(shown(&["--vpn-private-key".into(), "k".into()]), "--vpn-private-key …");
    }

    #[test]
    fn mcp_takes_the_place_of_the_command() {
        let conf = parse_conf("command = ls -l\n", Path::new("/rt"), &env).unwrap();
        let args = |extra: &[&str]| engine_args(vec!["--kernel".into(), "k".into()], &conf, &extra.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(args(&["--mcp"]), ["--kernel", "k", "--mcp"]);
        assert_eq!(args(&[]), ["exec", "--kernel", "k", "--", "ls", "-l"]);
    }

    #[test]
    fn the_wizard_shows_by_itself_unless_the_conf_says_no() {
        let base = Path::new("/rt");
        let none = parse_conf("", base, &env).unwrap();
        assert!(none.wizard && !none.has_addon());
        assert!(!parse_conf("launcher-wizard = no\n", base, &env).unwrap().wizard);
        assert!(parse_conf("addon = agent\n", base, &env).unwrap().has_addon());
        assert!(parse_conf("addon-config = agent:model=m\n", base, &env).unwrap().has_addon());
        let on = parse_conf("addon = wpe\naddon-config = agent:model=m\naddon = agent\n", base, &env).unwrap();
        assert_eq!(on.addons_on(), ["wpe", "agent"]);
        // the runtime's own conf: no add-on on, the wizard not turned off
        let own = parse_conf(include_str!("../../launcher.conf"), base, &env).unwrap();
        assert!(own.wizard && !own.has_addon());
    }

    #[test]
    fn conf_mistakes_name_their_line() {
        let base = Path::new("/rt");
        assert!(parse_conf("x = 1\n", base, &env).unwrap_err().contains("line 1: unknown key x"));
        assert!(parse_conf("\nmount\n", base, &env).unwrap_err().contains("line 2: expected key = value"));
        assert!(parse_conf("no-raw = maybe\n", base, &env).unwrap_err().contains("expected yes or no"));
        assert!(parse_conf("secret = a:b=${NOPE}\n", base, &env).unwrap_err().contains("NOPE is not set"));
        assert!(parse_conf("mount = /work\n", base, &env).unwrap_err().contains("HOST:GUEST"));
    }

    #[test]
    fn entry_loses_the_overlays_turned_off() {
        let manifest = r#"{"entry": ["bin/e", "--kernel", "k", "--python-image", "p", "--tools-image", "t", "--addon-dir", "a"]}"#;
        assert_eq!(entry_args(manifest, true, true, None).unwrap(), ["--kernel", "k", "--python-image", "p", "--tools-image", "t", "--addon-dir", "a"]);
        assert_eq!(entry_args(manifest, false, false, None).unwrap(), ["--kernel", "k", "--addon-dir", "a"]);
    }

    #[test]
    fn entry_without_an_addon_dir_gets_the_default() {
        let manifest = r#"{"entry": ["bin/e", "--kernel", "k"]}"#;
        assert_eq!(entry_args(manifest, true, true, None).unwrap(), ["--kernel", "k", "--addon-dir", "app/images/addons"]);
    }

    #[test]
    fn app_moves_the_manifest_paths_in_app() {
        let manifest = r#"{"entry": ["bin/e", "--kernel", "app/images/k", "--initramfs", "/abs/i", "--tools-image", "app/images/t"]}"#;
        assert_eq!(
            entry_args(manifest, true, true, Some(Path::new("/opt/cc"))).unwrap(),
            ["--kernel", "/opt/cc/images/k", "--initramfs", "/abs/i", "--tools-image", "/opt/cc/images/t", "--addon-dir", "/opt/cc/images/addons"]
        );
    }

    #[test]
    fn mcp_bundles_are_host_paths_and_the_agents() {
        let conf = parse_conf("mcpb = ~/Downloads/blender-1.0.3.mcpb\nmcpb = b/x.mcpb\nmcpb-config = blender:BLENDER_MCP_HOST=192.0.2.1\n", Path::new("/rt"), &env).unwrap();
        assert_eq!(conf.args, ["--mcpb", "/home/me/Downloads/blender-1.0.3.mcpb", "--mcpb", "/rt/b/x.mcpb", "--mcpb-config", "blender:BLENDER_MCP_HOST=192.0.2.1"]);
        assert!(conf.has_addon());
        assert_eq!(conf.addons_on(), ["agent"]);
    }

    #[test]
    fn app_and_bin_are_folders_relative_to_the_conf() {
        let conf = parse_conf("app = shared/app\nbin = ~/cc/bin\n", Path::new("/etc/cc"), &env).unwrap();
        assert_eq!(conf.app, Some(PathBuf::from("/etc/cc/shared/app")));
        assert_eq!(conf.bin, Some(PathBuf::from("/home/me/cc/bin")));
        assert!(conf.args.is_empty());
        let none = parse_conf("cpus = 1\n", Path::new("/rt"), &env).unwrap();
        assert_eq!((none.app, none.bin), (None, None));
    }

    #[test]
    fn launcher_options_come_first() {
        let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let all = args(&["--config", "my.conf", "--dry-run", "--cpus", "1", "--config", "x"]);
        let options = launcher_options(&all).unwrap();
        assert!(options.dry_run && options.command.is_none());
        assert_eq!(options.config, Some(PathBuf::from("my.conf")));
        assert_eq!(options.rest, &all[3..]);
        let eq = args(&["--dry-run", "--config=/c/l.conf"]);
        let options = launcher_options(&eq).unwrap();
        assert_eq!((options.dry_run, options.config, options.rest), (true, Some(PathBuf::from("/c/l.conf")), &[][..]));
        let plain = args(&["--addon", "x"]);
        assert_eq!(launcher_options(&plain).unwrap(), Options { dry_run: false, config: None, command: None, rest: &plain[..] });
        let get = args(&["--config", "c", "--addons", "get", "nmap"]);
        let options = launcher_options(&get).unwrap();
        assert_eq!(options.command, Some(Own::Addons));
        assert_eq!((options.config, options.rest), (Some(PathBuf::from("c")), &get[3..]));
        let update = args(&["--dry-run", "--update", "--apply"]);
        let options = launcher_options(&update).unwrap();
        assert_eq!((options.command, options.rest), (Some(Own::Update), &update[2..]));
        let wizard = args(&["--config", "c", "--wizard"]);
        let options = launcher_options(&wizard).unwrap();
        assert_eq!((options.command, options.config, options.rest), (Some(Own::Wizard), Some(PathBuf::from("c")), &[][..]));
        let cpio = args(&["--cpio", "-o", "x"]);
        let options = launcher_options(&cpio).unwrap();
        assert_eq!((options.command, options.rest), (Some(Own::Cpio), &cpio[1..]));
        assert!(launcher_options(&args(&["--config"])).unwrap_err().contains("needs a file"));
    }

    #[test]
    fn addons_go_to_the_last_addon_dir() {
        let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let base = Path::new("/rt");
        assert_eq!(addon_dir(args(&["--kernel", "k"]).iter(), base), PathBuf::from("/rt/app/images/addons"));
        let both = args(&["--addon-dir", "app/images/addons", "--cpus", "1", "--addon-dir", "/my/addons"]);
        assert_eq!(addon_dir(both.iter(), base), PathBuf::from("/my/addons"));
        let conf = parse_conf("addons-repo = me/addons\nupdate-repo = http://127.0.0.1:1/latest\n", base, &env).unwrap();
        assert_eq!(conf.addons_repo.as_deref(), Some("https://api.github.com/repos/me/addons/releases/latest"));
        assert_eq!(conf.update_repo.as_deref(), Some("http://127.0.0.1:1/latest"));
        assert!(conf.args.is_empty());
    }

    #[test]
    fn a_command_runs_through_exec_unless_the_arguments_bring_one() {
        let conf = Conf { args: vec!["--cpus".into(), "1".into()], command: vec!["ls".into()], ..Conf::default() };
        let entry = || vec!["--kernel".to_string(), "k".into()];
        assert_eq!(engine_args(entry(), &conf, &[]), ["exec", "--kernel", "k", "--cpus", "1", "--", "ls"]);
        let own = ["exec".to_string(), "--".into(), "pwd".into()];
        assert_eq!(engine_args(entry(), &conf, &own), ["--kernel", "k", "--cpus", "1", "exec", "--", "pwd"]);
        // `launcher -- CMD`, as the help has it: exec is added, whatever words the command holds
        let own = ["--".to_string(), "exec".into(), "--mcp".into()];
        let expected = ["exec", "--kernel", "k", "--cpus", "1", "--", "exec", "--mcp"];
        assert_eq!(engine_args(entry(), &conf, &own), expected);
        let shell = Conf { command: vec![], ..conf };
        assert_eq!(engine_args(entry(), &shell, &own), expected);
        assert_eq!(engine_args(entry(), &shell, &[]), ["--kernel", "k", "--cpus", "1"]);
    }

    #[test]
    fn dry_run_hides_secrets() {
        let args: Vec<String> = ["--secret", "api.x:authorization=Bearer k", "--addon-config", "agent:apiKey=k", "--addon-config", "agent:model=m"]
            .map(String::from)
            .into();
        assert_eq!(shown(&args), "--secret api.x:authorization=… --addon-config agent:apiKey=… --addon-config agent:model=m");
        let args: Vec<String> = ["--vpn-user", "me", "--vpn-password", "pa ss=word", "--vpn-psk", "k"].map(String::from).into();
        assert_eq!(shown(&args), "--vpn-user me --vpn-password … --vpn-psk …");
    }

    #[test]
    fn mounts_keep_a_windows_drive_letter() {
        assert_eq!(split_mount(r"C:\data:/data:ro"), Some((r"C:\data", "/data:ro")));
        assert_eq!(split_mount("work:/work"), Some(("work", "/work")));
        assert_eq!(split_mount(r"C:\d.img:/d:ext4,ro"), Some((r"C:\d.img", "/d:ext4,ro")));
    }

    /// Every option the engine takes (engine/src/main.rs) has its launcher.conf key.
    #[test]
    fn every_engine_option_has_a_key() {
        for line in include_str!("../main.rs").lines().map(str::trim) {
            let Some(rest) = line.strip_prefix("\"--").filter(|_| line.contains("\" => ")) else { continue };
            let option = &rest[..rest.find('"').unwrap()];
            if option.is_empty() || ["stdio", "mcp"].contains(&option) {
                continue;
            }
            let takes_value = line.contains("argv.next()") || line.ends_with("=> {");
            let keys = if takes_value { VALUE_KEYS } else { FLAG_KEYS };
            assert!(keys.contains(&option), "--{option} has no launcher.conf key");
        }
    }
}
