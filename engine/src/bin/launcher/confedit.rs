//! Changing settings in a launcher.conf as the setup wizard does: as `--addons enable|disable`
//! (switch.rs) changes add-on lines, touching only the lines that must change and keeping every
//! other byte, the comments and line ends too.
//!
//! A key set: its first line takes the value (a comment after it stays) and later ones are
//! commented out; with none, the file's commented-out example of it (`# cpus = 2`) is uncommented
//! with the value, else a line goes at the end of its `# --- Block ---`, else at the end of the
//! file. A key unset (back to its default): its lines are commented out. A list (`allow`): lines
//! of values no longer in it are commented out, new values go after its last line. An add-on's
//! setting (`addon-config = NAME:KEY=VALUE`) goes after that add-on's other lines; the examples of
//! those are documentation and stay as they are.
use crate::switch::{block_end, commented, insert_line, joined, lines, setting, Line};

/// `key = value`, keeping what was around the old value: the indentation and a comment after it.
fn with_value(line: &str, value: &str) -> String {
    let eq = line.find('=').expect("a setting has an =");
    let body = crate::strip_comment(line).trim_end().len();
    format!("{} {value}{}", &line[..eq + 1], &line[body..])
}

fn comment_out(line: &mut Line) {
    line.text = format!("# {}", line.text);
}

/// Lines that set `key`, and what to.
fn set_lines<'a>(lines: &'a [Line], key: &'a str) -> impl Iterator<Item = (usize, &'a str)> + 'a {
    lines.iter().enumerate().filter_map(move |(i, line)| setting(&line.text).filter(|(k, _)| *k == key).map(|(_, v)| (i, v)))
}

/// What a value is shown as in a report: a key's or a token's is not.
fn shown(key: &str, value: &str) -> String {
    let key = key.to_ascii_lowercase();
    if key.contains("key") || key.contains("token") || key.contains("password") || key.contains("psk") {
        if value.starts_with("${") { value.to_string() } else { "(hidden)".into() }
    } else {
        value.to_string()
    }
}

/// Where a new line goes: after `after` when there is one, else at the end of the block, else at
/// the end of the file.
fn place(lines: &[Line], after: Option<usize>, block: &str) -> usize {
    after.map(|i| i + 1).or_else(|| block_end(lines, block)).unwrap_or(lines.len())
}

/// `key = value`, or the key back to its default (None). What changed, as report lines.
pub fn set(text: &str, key: &str, value: Option<&str>, block: &str) -> (String, Vec<String>) {
    let mut lines = lines(text);
    let mut done = Vec::new();
    let found: Vec<(usize, String)> = set_lines(&lines, key).map(|(i, v)| (i, v.to_string())).collect();
    match value {
        Some(value) => {
            if let Some((first, old)) = found.first() {
                if old != value {
                    lines[*first].text = with_value(&lines[*first].text, value);
                    done.push(format!("line {}: {key} = {}", first + 1, shown(key, value)));
                }
                for (i, _) in &found[1..] {
                    comment_out(&mut lines[*i]);
                    done.push(format!("line {}: commented out another {key} line", i + 1));
                }
            } else if let Some(i) =
                lines.iter().position(|line| commented(&line.text).and_then(setting).is_some_and(|(k, _)| k == key))
            {
                lines[i].text = format!("{key} = {value}");
                done.push(format!("line {}: uncommented {key} = {}", i + 1, shown(key, value)));
            } else {
                let at = place(&lines, None, block);
                insert_line(&mut lines, at, format!("{key} = {value}"));
                done.push(format!("line {}: added {key} = {}", at + 1, shown(key, value)));
            }
        }
        None => {
            for (i, _) in &found {
                comment_out(&mut lines[*i]);
                done.push(format!("line {}: commented out {key} (its default)", i + 1));
            }
        }
    }
    (joined(&lines), done)
}

/// The lines of a repeatable key (`allow`) set to these values, in any order.
pub fn set_list(text: &str, key: &str, values: &[String], block: &str) -> (String, Vec<String>) {
    let mut lines = lines(text);
    let mut done = Vec::new();
    let found: Vec<(usize, String)> = set_lines(&lines, key).map(|(i, v)| (i, v.to_string())).collect();
    for (i, value) in &found {
        if !values.contains(value) {
            comment_out(&mut lines[*i]);
            done.push(format!("line {}: commented out {key} = {value}", i + 1));
        }
    }
    for value in values {
        if found.iter().any(|(_, v)| v == value) {
            continue;
        }
        let example = lines.iter().position(|line| commented(&line.text).and_then(setting) == Some((key, value.as_str())));
        if let Some(i) = example {
            lines[i].text = format!("{key} = {value}");
            done.push(format!("line {}: uncommented {key} = {value}", i + 1));
        } else {
            let last = set_lines(&lines, key).map(|(i, _)| i).last();
            let at = place(&lines, last, block);
            insert_line(&mut lines, at, format!("{key} = {value}"));
            done.push(format!("line {}: added {key} = {value}", at + 1));
        }
    }
    (joined(&lines), done)
}

/// `addon-config = NAME:KEY=VALUE`, or that setting taken out (None).
pub fn set_addon_config(text: &str, name: &str, key: &str, value: Option<&str>) -> (String, Vec<String>) {
    let mut lines = lines(text);
    let mut done = Vec::new();
    let prefix = format!("{name}:{key}=");
    let found: Vec<(usize, String)> = set_lines(&lines, "addon-config")
        .filter_map(|(i, v)| v.strip_prefix(&prefix).map(|v| (i, v.to_string())))
        .collect();
    let what = format!("{name}:{key}");
    match value {
        Some(value) => {
            if let Some((first, old)) = found.first() {
                if old != value {
                    lines[*first].text = with_value(&lines[*first].text, &format!("{prefix}{value}"));
                    done.push(format!("line {}: addon-config = {what}={}", first + 1, shown(key, value)));
                }
                for (i, _) in &found[1..] {
                    comment_out(&mut lines[*i]);
                    done.push(format!("line {}: commented out another {what} line", i + 1));
                }
            } else {
                let own = |(k, v): (&str, &str)| {
                    (k == "addon" && v == name) || (k == "addon-config" && v.strip_prefix(name).is_some_and(|r| r.starts_with(':')))
                };
                let last = lines.iter().rposition(|line| setting(&line.text).is_some_and(own));
                let at = place(&lines, last, "add-ons");
                insert_line(&mut lines, at, format!("addon-config = {prefix}{value}"));
                done.push(format!("line {}: added addon-config = {what}={}", at + 1, shown(key, value)));
            }
        }
        None => {
            for (i, _) in &found {
                comment_out(&mut lines[*i]);
                done.push(format!("line {}: commented out addon-config = {what}", i + 1));
            }
        }
    }
    (joined(&lines), done)
}

/// The guest folder a `mount` value shares (its options off).
pub(crate) fn guest_of(value: &str) -> Option<&str> {
    crate::mount_spec::split(value).map(|spec| spec.guest)
}

/// The host folder (or image) mounted at `guest` (`mount = HOST:GUEST[:OPTIONS]`), or no mount
/// there (None). `options`: its options; None leaves those the line has.
pub fn set_mount(text: &str, guest: &str, host: Option<&str>, options: Option<&str>) -> (String, Vec<String>) {
    let mut lines = lines(text);
    let mut done = Vec::new();
    let found: Vec<(usize, String)> =
        set_lines(&lines, "mount").filter(|(_, v)| guest_of(v) == Some(guest)).map(|(i, v)| (i, v.to_string())).collect();
    let given = match options {
        Some(options) if !options.is_empty() => format!("{guest}:{options}"),
        _ => guest.to_string(),
    };
    match host {
        Some(host) => {
            if let Some((first, old)) = found.first() {
                let rest = match options {
                    None => crate::split_mount(old).map_or(guest, |(_, rest)| rest),
                    Some(_) => &given,
                };
                let value = format!("{host}:{rest}");
                if *old != value {
                    lines[*first].text = with_value(&lines[*first].text, &value);
                    done.push(format!("line {}: mount = {value}", first + 1));
                }
                for (i, _) in &found[1..] {
                    comment_out(&mut lines[*i]);
                    done.push(format!("line {}: commented out another mount at {guest}", i + 1));
                }
            } else {
                let value = format!("{host}:{given}");
                let example = lines.iter().position(|line| commented(&line.text).and_then(setting) == Some(("mount", value.as_str())));
                if let Some(i) = example {
                    lines[i].text = format!("mount = {value}");
                    done.push(format!("line {}: uncommented mount = {value}", i + 1));
                } else {
                    let last = set_lines(&lines, "mount").map(|(i, _)| i).last();
                    let at = place(&lines, last, "machine");
                    insert_line(&mut lines, at, format!("mount = {value}"));
                    done.push(format!("line {}: added mount = {value}", at + 1));
                }
            }
        }
        None => {
            for (i, _) in &found {
                comment_out(&mut lines[*i]);
                done.push(format!("line {}: commented out the mount at {guest}", i + 1));
            }
        }
    }
    (joined(&lines), done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: &str = include_str!("../../../launcher.conf");

    /// The lines that differ, the files having as many lines.
    fn changed(before: &str, after: &str) -> Vec<(String, String)> {
        assert_eq!(before.lines().count(), after.lines().count());
        before.lines().zip(after.lines()).filter(|(a, b)| a != b).map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn an_example_is_uncommented_and_commented_again() {
        let (on, done) = set(DEFAULT, "allow-loopback", Some("yes"), "network");
        assert_eq!(changed(DEFAULT, &on), [("# allow-loopback = yes".into(), "allow-loopback = yes".into())]);
        assert_eq!(done.len(), 1);
        assert_eq!(set(&on, "allow-loopback", Some("yes"), "network").1, Vec::<String>::new());
        let (off, _) = set(&on, "allow-loopback", None, "network");
        assert_eq!(off, DEFAULT);
        let (four, _) = set(DEFAULT, "cpus", Some("4"), "machine");
        assert_eq!(changed(DEFAULT, &four), [("# cpus = 2".into(), "cpus = 4".into())]);
    }

    #[test]
    fn a_value_keeps_its_comment_and_later_lines_go() {
        let conf = "cpus = 2   # mine\r\ncpus = 3\r\n";
        let (text, done) = set(conf, "cpus", Some("8"), "machine");
        assert_eq!(text, "cpus = 8   # mine\r\n# cpus = 3\r\n");
        assert_eq!(done.len(), 2);
    }

    #[test]
    fn a_key_without_an_example_goes_at_the_end_of_its_block() {
        let conf = "# --- Machine ---\ncpus = 2\n\n# --- Network ---\n# deny = x\n";
        assert_eq!(set(conf, "python", Some("off"), "machine").0, "# --- Machine ---\ncpus = 2\npython = off\n\n# --- Network ---\n# deny = x\n");
        assert_eq!(set("cpus = 2", "launcher-wizard", Some("no"), "setup").0, "cpus = 2\nlauncher-wizard = no\n");
    }

    #[test]
    fn an_allow_list_changes_line_by_line() {
        let (one, _) = set_list(DEFAULT, "allow", &["api.anthropic.com".into()], "network");
        assert_eq!(changed(DEFAULT, &one), [("# allow = api.anthropic.com".into(), "allow = api.anthropic.com".into())]);
        let (two, _) = set_list(&one, "allow", &["api.anthropic.com".into(), "pypi.org".into()], "network");
        let lines: Vec<&str> = two.lines().collect();
        let at = lines.iter().position(|l| *l == "allow = api.anthropic.com").unwrap();
        assert_eq!(lines[at + 1], "allow = pypi.org");
        let (none, _) = set_list(&two, "allow", &[], "network");
        assert!(crate::parse_conf(&none, std::path::Path::new("/rt"), &|_| None).unwrap().args.iter().all(|a| a != "--allow"));
    }

    #[test]
    fn add_on_settings_go_after_the_add_on() {
        let (on, _) = crate::switch::turn_on(DEFAULT, "agent");
        let (text, done) = set_addon_config(&on, "agent", "apiKey", Some("sk-secret"));
        assert!(done[0].contains("(hidden)") && !done[0].contains("sk-secret"), "{done:?}");
        let lines: Vec<&str> = text.lines().collect();
        let at = lines.iter().position(|l| *l == "addon = agent").unwrap();
        assert_eq!(lines[at + 1], "addon-config = agent:apiKey=sk-secret");
        let (model, _) = set_addon_config(&text, "agent", "model", Some("qwen3"));
        assert_eq!(model.lines().nth(at + 2), Some("addon-config = agent:model=qwen3"));
        let (changed_key, _) = set_addon_config(&model, "agent", "apiKey", Some("${KEY}"));
        assert_eq!(changed_key.lines().nth(at + 1), Some("addon-config = agent:apiKey=${KEY}"));
        let (gone, _) = set_addon_config(&changed_key, "agent", "model", None);
        assert_eq!(gone.lines().nth(at + 2), Some("# addon-config = agent:model=qwen3"));
        // the examples stay examples
        assert_eq!(gone.matches("# addon-config = agent:model=qwen3-coder").count(), 1);
        // without the add-on's lines or an Add-ons block: at the end
        assert_eq!(set_addon_config("cpus = 1\n", "agent", "model", Some("m")).0, "cpus = 1\naddon-config = agent:model=m\n");
    }

    #[test]
    fn the_work_mount_changes_its_host_folder() {
        let (text, _) = set_mount(DEFAULT, "/work", Some("~/projects"), None);
        assert_eq!(changed(DEFAULT, &text), [("mount = work:/work".into(), "mount = ~/projects:/work".into())]);
        let (ro, _) = set_mount("mount = a:/work:ro\n", "/work", Some(r"C:\src"), None);
        assert_eq!(ro, "mount = C:\\src:/work:ro\n");
        let (none, _) = set_mount(DEFAULT, "/work", None, None);
        assert_eq!(changed(DEFAULT, &none), [("mount = work:/work".into(), "# mount = work:/work".into())]);
        assert_eq!(set_mount(&none, "/work", Some("work"), None).0, DEFAULT);
        let (added, _) = set_mount(&none, "/work", Some("src"), None);
        let lines: Vec<&str> = added.lines().collect();
        let at = lines.iter().position(|l| *l == "mount = src:/work").unwrap();
        assert_eq!(lines[at + 1], "");
        assert!(lines[at - 1].starts_with("# arg = quiet"), "{}", lines[at - 1]);
    }

    #[test]
    fn the_home_mounts_options_change_with_it() {
        let (disk, _) = set_mount(DEFAULT, "/root", Some("home.qcow2"), Some("size=20G"));
        let example = "mount = home.qcow2:/root:size=20G";
        assert_eq!(changed(DEFAULT, &disk), [(format!("# {example}"), example.to_string())]);
        let (folder, _) = set_mount(&disk, "/root", Some("home"), Some(""));
        assert_eq!(changed(&disk, &folder), [(example.to_string(), "mount = home:/root".into())]);
        assert_eq!(set_mount(&disk, "/root", None, None).0, DEFAULT);
    }
}
