//! `launcher --addons`: the add-ons of a GitHub release, listed and fetched into the add-on folder.
//!
//! The release (by default the latest of jkhda456/CollaboAddons, `addons-repo` in
//! launcher.conf for another) has one `<name>-wasm.zip` per add-on, holding `<name>.cpio`,
//! `<name>.json` and `licenses/*`. `get` always downloads the release's current zip again and
//! puts `<name>.*` in the add-on folder and each `licenses/FILE` in app/licenses as
//! `addon-<name>-FILE`, replacing what was there; there are no versions to choose from.
//!
//! With `--compile` it then compiles the add-on's programs into its cpio file, as `compile NAME...`
//! does: the engine's `compile` command (engine/src/precompile.rs) with the conf's preemption
//! setting, so that their first run in the guest does not wait for the compiler (a minute and more
//! for the wpe add-on's browser). The download replaced the file, and the compiled programs of the
//! version before went with it.
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::archive::{central_directory, extract};
use crate::fetch::megabytes;

/// The release `addons-repo` replaces.
pub const DEFAULT_REPO: &str = "https://api.github.com/repos/jkhda456/CollaboAddons/releases/latest";

/// Where add-ons come from and go.
pub struct Place {
    /// The release's API URL.
    pub repo: String,
    /// The add-on folder (`<name>.cpio`, `<name>.json`).
    pub dir: PathBuf,
    /// The runtime's licenses folder.
    pub licenses: PathBuf,
    /// The conf the launcher reads (launcher.conf or --config's), which enable and disable edit.
    pub conf: PathBuf,
    /// What compiles add-ons' programs ahead; none: they are not.
    pub compiler: Option<Compiler>,
    /// The add-ons the conf turns on, which `compile` alone compiles.
    pub on: Vec<String>,
}

/// The engine, run to compile an add-on's programs into its image.
pub struct Compiler {
    pub engine: PathBuf,
    /// As the conf has the machine run: compiled code is only used with the same setting.
    pub preempt: bool,
}

/// `launcher --addons [list | get [--compile] NAME... | compile [NAME...] | enable NAME... |
/// disable NAME...]`.
pub fn command(args: &[String], place: &Place) -> Result<i32, String> {
    match args.first().map(String::as_str) {
        None | Some("list") if args.len() <= 1 => list(place),
        Some("get") => {
            let (names, then_compile) = get_args(&args[1..])?;
            let names = get(&names, place)?;
            if then_compile { compile_downloaded(&names, place) } else { Ok(0) }
        }
        Some("compile") => compile_named(&args[1..], place),
        Some("enable") if args.len() > 1 => crate::switch::switch(&args[1..], true, place),
        Some("disable") if args.len() > 1 => crate::switch::switch(&args[1..], false, place),
        Some(sub @ ("enable" | "disable")) => Err(format!("--addons {sub} needs the name of an add-on (launcher --addons list)")),
        _ => Err(format!(
            "--addons takes list, get [--compile] NAME..., compile [NAME...], enable NAME... or disable NAME..., not {}",
            args.join(" ")
        )),
    }
}

/// What `get` is given: the add-ons, and whether to compile them too (`--compile`).
fn get_args(args: &[String]) -> Result<(Vec<String>, bool), String> {
    let names: Vec<String> = args.iter().filter(|a| *a != "--compile").cloned().collect();
    if names.is_empty() {
        return Err("--addons get needs the name of an add-on (launcher --addons list)".into());
    }
    if let Some(option) = names.iter().find(|name| name.starts_with('-')) {
        return Err(format!("--addons get takes --compile and names, not {option}"));
    }
    let compile = names.len() < args.len();
    Ok((names, compile))
}

/// One add-on of the release.
#[derive(Debug, PartialEq)]
pub(crate) struct Asset {
    pub(crate) name: String,
    pub(crate) size: u64,
    url: String,
}

#[cfg(test)]
impl Asset {
    pub(crate) fn of(name: &str, size: u64) -> Asset {
        Asset { name: name.into(), size, url: String::new() }
    }
}

/// An add-on's name from its zip's: `-wasm.zip` (or `.zip`) off.
fn addon_name(file: &str) -> Option<&str> {
    let stem = file.strip_suffix(".zip")?;
    Some(stem.strip_suffix("-wasm").unwrap_or(stem)).filter(|name| !name.is_empty())
}

/// The zips of a release (the GitHub API's JSON), by name.
fn assets(release: &serde_json::Value) -> Result<Vec<Asset>, String> {
    let list = release["assets"].as_array().ok_or("the release has no assets list")?;
    let mut assets: Vec<Asset> = list
        .iter()
        .filter_map(|asset| {
            Some(Asset {
                name: addon_name(asset["name"].as_str()?)?.to_string(),
                size: asset["size"].as_u64().unwrap_or(0),
                url: asset["browser_download_url"].as_str()?.to_string(),
            })
        })
        .collect();
    assets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(assets)
}

pub(crate) fn release(repo: &str) -> Result<Vec<Asset>, String> {
    assets(&crate::fetch::release(repo, "addons-repo")?).map_err(|e| format!("{repo}: {e}"))
}

/// The add-ons in the folder: its `<name>.cpio` files.
pub(crate) fn installed(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.strip_suffix(".cpio").map(str::to_string))
        .collect();
    names.sort();
    names
}

/// The release's add-ons, those in the folder marked (and whether their programs are compiled),
/// then those only in the folder.
fn listing(assets: &[Asset], installed: &[String], compiled: &dyn Fn(&str) -> Option<&'static str>) -> String {
    let width = assets.iter().map(|a| a.name.len()).chain(installed.iter().map(String::len)).max().unwrap_or(0);
    let state = |name: &str| compiled(name).map_or(String::new(), |state| format!(", {state}"));
    let mut out = String::new();
    for asset in assets {
        let mark = if installed.contains(&asset.name) { format!("  installed{}", state(&asset.name)) } else { String::new() };
        out += &format!("  {:width$}  {:>9}{mark}\n", asset.name, megabytes(asset.size));
    }
    let own: Vec<&String> = installed.iter().filter(|name| !assets.iter().any(|a| &a.name == *name)).collect();
    if !own.is_empty() {
        out += "\nOnly in this runtime (not in the repository):\n";
        for name in own {
            out += &match compiled(name) {
                Some(state) => format!("  {name:width$}  {:>9}  {state}\n", ""),
                None => format!("  {name}\n"),
            };
        }
    }
    out
}

/// Whether the add-on's programs are compiled into its image, for this runtime as the conf has it.
fn compiled_state(place: &Place, name: &str) -> Option<&'static str> {
    let file = File::open(place.dir.join(format!("{name}.cpio"))).ok()?;
    let stamp = crate::compiled_image::Stamp::read(&file)?;
    let preempt = place.compiler.as_ref().is_none_or(|c| c.preempt);
    Some(if stamp.engine != env!("CARGO_PKG_VERSION") {
        "compiled for another engine"
    } else if stamp.preempt != preempt {
        "compiled for the other no-preempt setting"
    } else {
        "compiled"
    })
}

fn list(place: &Place) -> Result<i32, String> {
    let assets = release(&place.repo)?;
    println!("Add-ons in {}", place.repo);
    println!("(installed: {}; launcher --addons get NAME downloads one)\n", place.dir.display());
    print!("{}", listing(&assets, &installed(&place.dir), &|name| compiled_state(place, name)));
    Ok(0)
}

/// `compile [NAME...]`: those add-ons' programs compiled into their images, or those of the ones
/// the conf turns on.
fn compile_named(names: &[String], place: &Place) -> Result<i32, String> {
    if let Some(option) = names.iter().find(|name| name.starts_with('-')) {
        return Err(format!("--addons compile takes names, not {option}"));
    }
    let names: Vec<String> = if names.is_empty() { place.on.clone() } else { names.to_vec() };
    if names.is_empty() {
        return Err(format!("no add-on is on in {}: name the ones to compile (launcher --addons compile NAME)", place.conf.display()));
    }
    let here = installed(&place.dir);
    for name in &names {
        if !here.contains(name) {
            let known = if here.is_empty() { "none".to_string() } else { here.join(", ") };
            return Err(format!("no add-on {name} in {} (there are: {known}; launcher --addons get {name} downloads it)", place.dir.display()));
        }
    }
    compile(&names, place)
}

/// Compiles the programs of add-ons just downloaded, and says so when not all of them did (they
/// compile at their first run then); the exit status.
pub(crate) fn compile_downloaded(names: &[String], place: &Place) -> Result<i32, String> {
    let status = compile(names, place)?;
    if status != 0 {
        eprintln!(
            "launcher: downloaded, but not all of it compiled; what did not compiles at its first run (launcher --addons compile {} tries again)",
            names.join(" ")
        );
    }
    Ok(status)
}

/// Runs the engine's `compile` on the add-ons' images; its exit status.
fn compile(names: &[String], place: &Place) -> Result<i32, String> {
    let compiler = place.compiler.as_ref().ok_or("this launcher has no engine to compile with")?;
    let mut command = Command::new(&compiler.engine);
    command.arg("compile");
    if !compiler.preempt {
        command.arg("--no-preempt");
    }
    command.args(names.iter().map(|name| place.dir.join(format!("{name}.cpio"))));
    let status = command.status().map_err(|e| format!("{}: {e}", compiler.engine.display()))?;
    Ok(status.code().unwrap_or(1))
}

/// Downloads and installs the add-ons; their names as the release has them.
pub(crate) fn get(names: &[String], place: &Place) -> Result<Vec<String>, String> {
    let assets = release(&place.repo)?;
    let mut wanted: Vec<&Asset> = Vec::new();
    for name in names {
        let name = name.strip_suffix(".zip").unwrap_or(name);
        let name = name.strip_suffix("-wasm").unwrap_or(name);
        let asset = assets.iter().find(|a| a.name == name).ok_or_else(|| {
            let known: Vec<&str> = assets.iter().map(|a| a.name.as_str()).collect();
            format!("no add-on {name} in {} (there are: {})", place.repo, known.join(", "))
        })?;
        if !wanted.contains(&asset) {
            wanted.push(asset);
        }
    }
    std::fs::create_dir_all(&place.dir).map_err(|e| format!("making {}: {e}", place.dir.display()))?;
    for asset in &wanted {
        let part = place.dir.join(format!(".{}-wasm.zip.part", asset.name));
        let result = download(asset, &part).and_then(|()| install(&part, &asset.name, place));
        let _ = std::fs::remove_file(&part);
        result?;
    }
    Ok(wanted.iter().map(|asset| asset.name.clone()).collect())
}

fn download(asset: &Asset, to: &Path) -> Result<(), String> {
    crate::fetch::download(&asset.url, &asset.name, asset.size, to)
}

/// Where a file of `<name>`'s zip goes.
#[derive(Debug, PartialEq)]
enum Target {
    /// In the add-on folder (only `<name>.*`, so a zip cannot replace another add-on).
    Addon(String),
    /// In the licenses folder, as `addon-<name>-FILE`.
    License(String),
}

fn target(entry: &str, name: &str) -> Option<Target> {
    let plain = |part: &str| !part.is_empty() && part != "." && part != ".." && !part.contains(['\\', ':']);
    let parts: Vec<&str> = entry.split('/').collect();
    match parts[..] {
        [file] if plain(file) && file.strip_prefix(name).is_some_and(|rest| rest.starts_with('.')) => {
            Some(Target::Addon(file.to_string()))
        }
        ["licenses", file] if plain(file) => {
            let prefix = format!("addon-{name}-");
            Some(Target::License(if file.starts_with(&prefix) { file.to_string() } else { format!("{prefix}{file}") }))
        }
        _ => None,
    }
}

/// Unpacks the zip: every file to a `.part` beside its place, then, all of them written, each into
/// its place, so a broken download replaces nothing.
fn install(zip: &Path, name: &str, place: &Place) -> Result<(), String> {
    let at = |e: String| format!("{}: {e}", zip.display());
    let mut file = File::open(zip).map_err(|e| at(e.to_string()))?;
    let entries = central_directory(&mut file).map_err(at)?;
    let mut planned = Vec::new();
    for entry in &entries {
        if entry.name.ends_with('/') {
            continue;
        }
        match target(&entry.name, name) {
            Some(Target::Addon(file)) => planned.push((entry, place.dir.join(file))),
            Some(Target::License(file)) => planned.push((entry, place.licenses.join(file))),
            None => eprintln!("{name}: left out {} (not {name}.* or licenses/*)", entry.name),
        }
    }
    let cpio = place.dir.join(format!("{name}.cpio"));
    if !planned.iter().any(|(_, path)| *path == cpio) {
        return Err(at(format!("no {name}.cpio in it")));
    }
    std::fs::create_dir_all(&place.licenses).map_err(|e| format!("making {}: {e}", place.licenses.display()))?;

    let part = |path: &Path| path.with_file_name(format!("{}.part", path.file_name().unwrap().to_string_lossy()));
    let mut written = Vec::new();
    let result = planned.iter().try_for_each(|(entry, path)| {
        written.push(part(path));
        extract(&mut file, entry, &part(path)).map_err(|e| at(format!("{}: {e}", entry.name)))
    });
    if let Err(error) = result {
        for path in written {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }

    // The licenses of the add-on's previous version go: the new ones replace them.
    let prefix = format!("addon-{name}-");
    for old in std::fs::read_dir(&place.licenses).into_iter().flatten().flatten() {
        let file_name = old.file_name().to_string_lossy().into_owned();
        if file_name.starts_with(&prefix) && !file_name.ends_with(".part") {
            let _ = std::fs::remove_file(old.path());
        }
    }
    for (_, path) in &planned {
        std::fs::rename(part(path), path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let licenses = planned.iter().filter(|(_, path)| path.starts_with(&place.licenses)).count();
    eprintln!("{name}: installed in {} ({licenses} license files); launcher --addon {name} boots with it", place.dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn release_assets_are_add_ons_by_name() {
        let release = serde_json::json!({"assets": [
            {"name": "tcpdump-wasm.zip", "size": 482379, "browser_download_url": "https://x/tcpdump-wasm.zip"},
            {"name": "agent-wasm.zip", "size": 666826, "browser_download_url": "https://x/agent-wasm.zip"},
            {"name": "c-sh-wasm.zip", "size": 873251, "browser_download_url": "https://x/c-sh-wasm.zip"},
            {"name": "SHA256SUMS", "size": 10, "browser_download_url": "https://x/SHA256SUMS"},
        ]});
        let assets = assets(&release).unwrap();
        assert_eq!(assets.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["agent", "c-sh", "tcpdump"]);
        assert_eq!(assets[2], Asset { name: "tcpdump".into(), size: 482379, url: "https://x/tcpdump-wasm.zip".into() });
        assert_eq!(addon_name("plain.zip"), Some("plain"));
        assert_eq!(addon_name("-wasm.zip"), None);
        assert!(super::assets(&serde_json::json!({"message": "Not Found"})).is_err());
    }

    #[test]
    fn get_compiles_only_when_asked() {
        let args = |line: &str| line.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        assert_eq!(get_args(&args("wpe node")), Ok((args("wpe node"), false)));
        for line in ["--compile wpe node", "wpe --compile node", "wpe node --compile"] {
            assert_eq!(get_args(&args(line)), Ok((args("wpe node"), true)), "{line}");
        }
        for line in ["", "--compile"] {
            assert!(get_args(&args(line)).unwrap_err().contains("needs the name"), "{line}");
        }
        for option in ["--no-compile", "--fast"] {
            assert!(get_args(&args(&format!("wpe {option}"))).unwrap_err().ends_with(&format!("not {option}")));
        }
    }

    #[test]
    fn listing_marks_installed_and_own_add_ons() {
        let asset = |name: &str| Asset { name: name.into(), size: 1_500_000, url: String::new() };
        let compiled = |name: &str| (name == "node" || name == "own").then_some("compiled");
        let text = listing(&[asset("nmap"), asset("node")], &["mine".into(), "node".into(), "own".into()], &compiled);
        assert_eq!(
            text,
            "  nmap     1.5 MB\n  node     1.5 MB  installed, compiled\n\nOnly in this runtime (not in the repository):\n  \
             mine\n  own              compiled\n"
        );
    }

    #[test]
    fn repo_takes_a_url_or_owner_and_repo() {
        use crate::fetch::repo_url;
        assert_eq!(repo_url("me/addons"), "https://api.github.com/repos/me/addons/releases/latest");
        assert_eq!(repo_url("https://h/api/releases/tags/v1"), "https://h/api/releases/tags/v1");
    }

    #[test]
    fn zip_files_go_to_their_add_on_only() {
        assert_eq!(target("nmap.cpio", "nmap"), Some(Target::Addon("nmap.cpio".into())));
        assert_eq!(target("nmap.json", "nmap"), Some(Target::Addon("nmap.json".into())));
        assert_eq!(target("licenses/nmap.txt", "nmap"), Some(Target::License("addon-nmap-nmap.txt".into())));
        assert_eq!(target("licenses/addon-nmap-x.txt", "nmap"), Some(Target::License("addon-nmap-x.txt".into())));
        for other in ["node.cpio", "nmapx.cpio", "nmap", "../nmap.cpio", "licenses/../x", "licenses/a/b", "x/nmap.cpio", "licenses/a\\b"] {
            assert_eq!(target(other, "nmap"), None, "{other}");
        }
    }

    #[test]
    fn a_stored_zip_unpacks() {
        let dir = std::env::temp_dir().join(format!("launcher-addons-{}", std::process::id()));
        let source = dir.join("src");
        std::fs::create_dir_all(source.join("licenses")).unwrap();
        std::fs::write(source.join("demo.cpio"), b"070701 cpio").unwrap();
        std::fs::write(source.join("demo.json"), b"{}").unwrap();
        std::fs::write(source.join("other.cpio"), b"not mine").unwrap();
        std::fs::write(source.join("licenses/demo.txt"), b"MIT").unwrap();
        let zip = dir.join("demo-wasm.zip");
        let mut command = Command::new("zip");
        if !command.args(["-qr", zip.to_str().unwrap(), "."]).current_dir(&source).status().is_ok_and(|s| s.success()) {
            eprintln!("no zip command; skipped");
            return;
        }
        let place = Place {
            repo: String::new(),
            dir: dir.join("addons"),
            licenses: dir.join("licenses"),
            conf: dir.join("launcher.conf"),
            compiler: None,
            on: Vec::new(),
        };
        std::fs::create_dir_all(&place.dir).unwrap();
        std::fs::create_dir_all(&place.licenses).unwrap();
        std::fs::write(place.licenses.join("addon-demo-stale.txt"), b"old").unwrap();
        install(&zip, "demo", &place).unwrap();
        assert_eq!(std::fs::read(place.dir.join("demo.cpio")).unwrap(), b"070701 cpio");
        assert_eq!(std::fs::read(place.dir.join("demo.json")).unwrap(), b"{}");
        assert!(!place.dir.join("other.cpio").exists());
        assert_eq!(std::fs::read(place.licenses.join("addon-demo-demo.txt")).unwrap(), b"MIT");
        assert!(!place.licenses.join("addon-demo-stale.txt").exists());
        assert!(install(&zip, "nothere", &place).unwrap_err().contains("no nothere.cpio"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
