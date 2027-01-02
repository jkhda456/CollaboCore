//! `launcher --work DIR` and `--root DIR`: a host folder (or an image file) as the guest's /work
//! or /root for this run, without a line in launcher.conf. Each takes the place of the conf's
//! mount at that path.
//!
//! DIR may end in a mount's options (`DIR:ro`). It is typed in a shell, so a relative one is
//! relative to the current folder, where `--mount` and launcher.conf's paths are not.
use std::path::{Component, Path};

use super::{expand, mount_spec, Conf, VALUE_KEYS};

/// What was given, as `HOST[:OPTIONS]`.
#[derive(Debug, Default, PartialEq)]
pub struct Folders {
    work: Option<String>,
    root: Option<String>,
}

impl Folders {
    /// Takes them out of the arguments, wherever they are before a `--` or one of the launcher's
    /// own commands (whose arguments are theirs).
    pub fn take(argv: Vec<String>) -> Result<(Folders, Vec<String>), String> {
        let (mut folders, mut rest) = (Folders::default(), Vec::new());
        let mut args = argv.into_iter();
        while let Some(arg) = args.next() {
            if matches!(arg.as_str(), "--" | "--addons" | "--update" | "--cpio" | "--wizard") {
                rest.push(arg);
                rest.extend(args);
                break;
            }
            let (name, joined) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let slot = match name {
                "--work" => &mut folders.work,
                "--root" => &mut folders.root,
                _ => {
                    // another option's value is not looked at
                    let takes_value = arg.strip_prefix("--").is_some_and(|key| key == "config" || VALUE_KEYS.contains(&key));
                    rest.push(arg);
                    rest.extend(takes_value.then(|| args.next()).flatten());
                    continue;
                }
            };
            let value = joined.or_else(|| args.next()).filter(|value| !value.is_empty() && !value.starts_with("--"));
            let value = value.ok_or_else(|| format!("{name} needs a folder"))?;
            if slot.replace(value).is_some() {
                return Err(format!("{name} goes once"));
            }
        }
        Ok((folders, rest))
    }

    pub fn is_empty(&self) -> bool {
        *self == Folders::default()
    }

    /// Puts them into what the conf says. `cwd` is the folder relative ones are in.
    pub fn apply(&self, conf: &mut Conf, cwd: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
        for (option, guest, value) in [("--root", "/root", &self.root), ("--work", "/work", &self.work)] {
            let Some(value) = value else { continue };
            let at = |why: String| format!("{option} {value}: {why}");
            let (host, options) = split_options(value);
            // The shell has read ~ already, but not in --work=~/x, and not on Windows.
            let host = if host.starts_with('~') { expand(host, env).map_err(at)? } else { host.to_string() };
            let host = std::path::absolute(cwd.join(host)).map_err(|e| at(e.to_string()))?;
            let parsed = if options.is_empty() { Ok(Default::default()) } else { mount_spec::Options::parse(options) };
            let image = mount_spec::image(&host, &parsed.map_err(at)?).map_err(at)?;

            remove_mount(conf, guest);
            // (a .. may lead out of the folder in which missing ones are made)
            if image.is_none() && !host.components().any(|part| part == Component::ParentDir) {
                conf.mount_dirs.push(host.clone());
            }
            let colon = if options.is_empty() { "" } else { ":" };
            let mount = ["--mount".to_string(), format!("{}:{guest}{colon}{options}", host.display())];
            let place = place_for(&conf.args, guest);
            conf.args.splice(place..place, mount);
        }
        Ok(())
    }
}

/// `HOST[:OPTIONS]`: what follows the last colon, when it reads as options (`C:\x` does not).
pub(super) fn split_options(value: &str) -> (&str, &str) {
    match value.rsplit_once(':') {
        Some((host, options)) if !host.is_empty() && mount_spec::Options::parse(options).is_ok() => (host, options),
        _ => (value, ""),
    }
}

/// Where the mounts are in `args`, and the guest path of each.
fn mounts(args: &[String]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i + 1 < args.len() {
        let value = args[i].strip_prefix("--").is_some_and(|key| VALUE_KEYS.contains(&key));
        if args[i] == "--mount" {
            if let Some(spec) = mount_spec::split(&args[i + 1]) {
                found.push((i, spec.guest.trim_end_matches('/').to_string()));
            }
        }
        i += if value { 2 } else { 1 };
    }
    found
}

fn remove_mount(conf: &mut Conf, guest: &str) {
    for (i, _) in mounts(&conf.args).into_iter().rev().filter(|(_, path)| path == guest) {
        let spec: Vec<String> = conf.args.drain(i..i + 2).collect();
        if let Some(host) = mount_spec::split(&spec[1]).map(|spec| Path::new(spec.host).to_path_buf()) {
            // once: another mount may share the same folder
            if let Some(at) = conf.mount_dirs.iter().position(|dir| *dir == host) {
                conf.mount_dirs.remove(at);
            }
        }
    }
}

/// /work goes first: the first mount is where `--mcp` runs commands. /root goes last, but before
/// a mount inside it, which it would cover.
fn place_for(args: &[String], guest: &str) -> usize {
    if guest == "/work" {
        return 0;
    }
    let inside = format!("{guest}/");
    mounts(args).into_iter().find(|(_, path)| path.starts_with(&inside)).map_or(args.len(), |(i, _)| i)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::parse_conf;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn env(name: &str) -> Option<String> {
        (name == "HOME").then(|| "/home/me".into())
    }

    fn applied(conf: &str, given: &[&str]) -> Result<Conf, String> {
        let mut conf = parse_conf(conf, Path::new("/rt"), &env).unwrap();
        Folders::take(words(given))?.0.apply(&mut conf, Path::new("/none/here"), &env)?;
        Ok(conf)
    }

    #[test]
    fn they_are_taken_from_among_the_options() {
        let (folders, rest) = Folders::take(words(&["--dry-run", "--work", ".", "--cpus", "4", "--root=h:ro", "--mcp"])).unwrap();
        assert_eq!(folders, Folders { work: Some(".".into()), root: Some("h:ro".into()) });
        assert_eq!(rest, ["--dry-run", "--cpus", "4", "--mcp"]);
        // not from a command, another option's value, or the launcher's own commands
        for left in [&["--", "x", "--work", "y"][..], &["--arg", "--work", "--mcp"], &["--cpio", "--root", "x"]] {
            let (folders, rest) = Folders::take(words(left)).unwrap();
            assert!(folders.is_empty());
            assert_eq!(rest, left);
        }
        for wrong in [&["--work"][..], &["--work="], &["--work", "--mcp"], &["--root", "--", "ls"]] {
            assert!(Folders::take(words(wrong)).unwrap_err().contains("needs a folder"), "{wrong:?}");
        }
        assert!(Folders::take(words(&["--work", "a", "--work=b"])).unwrap_err().contains("once"));
    }

    #[test]
    fn they_replace_the_confs_mount() {
        let text = "mount = ~/data:/data:ro\nmount = work:/work/\ncpus = 4\n";
        let conf = applied(text, &["--work", "."]).unwrap();
        assert_eq!(conf.args, ["--mount", "/none/here:/work", "--mount", "/home/me/data:/data:ro", "--cpus", "4"]);
        assert_eq!(conf.mount_dirs, [Path::new("/home/me/data"), Path::new("/none/here")]);

        let conf = applied(text, &["--root", "~/h:ro"]).unwrap();
        assert_eq!(conf.args[4..], ["--cpus", "4", "--mount", "/home/me/h:/root:ro"]);
        assert_eq!(conf.args[..4], ["--mount", "/home/me/data:/data:ro", "--mount", "/rt/work:/work/"]);

        let conf = applied("mount = k:/root/.ssh:ro\n", &["--root", "/h", "--work", "/w"]).unwrap();
        assert_eq!(conf.args, ["--mount", "/w:/work", "--mount", "/h:/root", "--mount", "/rt/k:/root/.ssh:ro"]);
    }

    #[test]
    fn what_folders_to_make_and_images() {
        let conf = applied("", &["--root", "home.qcow2:size=8G", "--work", "../w"]).unwrap();
        assert_eq!(conf.args, ["--mount", "/none/here/../w:/work", "--mount", "/none/here/home.qcow2:/root:size=8G"]);
        assert!(conf.mount_dirs.is_empty());
        // no option: part of the name
        assert_eq!(applied("", &["--work", "/a:b"]).unwrap().args, ["--mount", "/a:b:/work"]);
        assert!(applied("", &["--work", "x.squashfs:size=8G"]).unwrap_err().starts_with("--work x.squashfs:size=8G: "));
        assert_eq!(split_options(r"C:\src"), (r"C:\src", ""));
        assert_eq!(split_options(r"C:\src:ro"), (r"C:\src", "ro"));
    }
}
