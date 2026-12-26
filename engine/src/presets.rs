//! Network presets: named lists of allow/deny rules, so that a policy can say `preset:pypi`
//! instead of the hosts pip needs. The rule `preset:NAME` stands for the preset's rules wherever
//! a list takes a rule (--allow, --deny, launcher.conf, the app's network.allow and
//! network.deny); it is replaced by them before the policy is made (`expand`), so http.rs and
//! net.rs only ever see hosts and addresses.
//!
//! The built-in ones are engine/network-presets.conf, which says what the format is and is
//! shipped as the example of it (app/network-presets.conf). Files the user names
//! (--network-presets, network.presetFiles) add to them; a name defined again is replaced.
use std::collections::BTreeMap;

use crate::http;

const BUILT_IN: &str = include_str!("../network-presets.conf");
const PREFIX: &str = "preset:";

/// Every preset by name, each already expanded to plain rules (never empty).
#[derive(Clone, Debug, PartialEq)]
pub struct Presets(BTreeMap<String, Vec<String>>);

impl Default for Presets {
    fn default() -> Presets {
        Presets::load(&[] as &[&str]).expect("the built-in presets are valid (tests)")
    }
}

impl Presets {
    /// The built-in presets with those of `files` over them, in order.
    pub fn load(files: &[impl AsRef<str>]) -> Result<Presets, String> {
        let mut raw = parse(BUILT_IN)?;
        for file in files {
            let file = file.as_ref();
            let text = std::fs::read_to_string(file).map_err(|error| format!("{file}: {error}"))?;
            raw.extend(parse(&text).map_err(|why| format!("{file} {why}"))?);
        }
        Presets::resolve(&raw)
    }

    fn resolve(raw: &BTreeMap<String, Vec<String>>) -> Result<Presets, String> {
        let mut resolved = BTreeMap::new();
        for name in raw.keys() {
            let mut rules = Vec::new();
            collect(raw, name, &mut Vec::new(), &mut rules)?;
            resolved.insert(name.clone(), rules);
        }
        Ok(Presets(resolved))
    }

    /// An allow or deny list (trimmed, lower case) with its presets replaced by their rules, and
    /// every rule checked: a mistake is refused rather than matching nothing.
    pub fn expand(&self, list: &[String]) -> Result<Vec<String>, String> {
        let mut rules = Vec::new();
        for rule in list {
            match rule.strip_prefix(PREFIX) {
                Some(name) => {
                    for rule in self.0.get(name.trim()).ok_or_else(|| unknown(name.trim(), self.0.keys()))? {
                        push_unique(&mut rules, rule);
                    }
                }
                None => {
                    http::check_rule(rule)?;
                    push_unique(&mut rules, rule);
                }
            }
        }
        Ok(rules)
    }
}

fn push_unique(rules: &mut Vec<String>, rule: &str) {
    if !rules.iter().any(|known| known == rule) {
        rules.push(rule.to_string());
    }
}

fn unknown<'a>(name: &str, known: impl Iterator<Item = &'a String>) -> String {
    let known: Vec<&str> = known.map(String::as_str).collect();
    format!("there is no network preset \"{name}\" (there are {})", known.join(", "))
}

/// The rules of `name`, those of the presets it refers to included; `path` is how it was reached.
fn collect(raw: &BTreeMap<String, Vec<String>>, name: &str, path: &mut Vec<String>, rules: &mut Vec<String>) -> Result<(), String> {
    if path.iter().any(|above| above == name) {
        return Err(format!("the network preset \"{name}\" refers to itself ({} > {name})", path.join(" > ")));
    }
    let own = raw.get(name).ok_or_else(|| match path.last() {
        Some(by) => format!("[{by}]: {}", unknown(name, raw.keys())),
        None => unknown(name, raw.keys()),
    })?;
    path.push(name.to_string());
    for rule in own {
        match rule.strip_prefix(PREFIX) {
            Some(other) => collect(raw, other, path, rules)?,
            None => push_unique(rules, rule),
        }
    }
    path.pop();
    Ok(())
}

/// One file's presets, `preset:` rules as they are written.
fn parse(text: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut presets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // The preset being read, and the line it starts at.
    let mut current: Option<(String, usize)> = None;
    let empty = |name: &str, line: usize| format!("line {line}: the preset [{name}] has no rules");
    for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let number = index + 1;
        let line = line.split('#').next().unwrap_or("").trim().to_lowercase();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').filter(|rest| rest.ends_with(']') && !rest.contains(':')) {
            let name = header.trim_end_matches(']').trim();
            if !is_name(name) {
                return Err(format!("line {number}: \"{name}\" is not a preset's name (a-z, 0-9, - and _)"));
            }
            if let Some((previous, at)) = current.take().filter(|(name, _)| presets[name].is_empty()) {
                return Err(empty(&previous, at));
            }
            if presets.insert(name.to_string(), Vec::new()).is_some() {
                return Err(format!("line {number}: the preset [{name}] is there twice"));
            }
            current = Some((name.to_string(), number));
            continue;
        }
        let Some((name, _)) = &current else {
            return Err(format!("line {number}: \"{line}\" comes before any [name]"));
        };
        match line.strip_prefix(PREFIX) {
            Some(other) if is_name(other) => {}
            Some(other) => return Err(format!("line {number}: \"{other}\" is not a preset's name (a-z, 0-9, - and _)")),
            // One rule and nothing else: `allow = x`, a URL or two hosts would match nothing.
            None if line.contains("//") || !line.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_*:/[]".contains(&b)) => {
                return Err(format!("line {number}: \"{line}\" is not one rule (a host, *.host, an address or preset:NAME)"));
            }
            None => http::check_rule(&line).map_err(|why| format!("line {number}: {why}"))?,
        }
        presets.get_mut(name).expect("the current preset is there").push(line);
    }
    match current.filter(|(name, _)| presets[name].is_empty()) {
        Some((name, at)) => Err(empty(&name, at)),
        None => Ok(presets),
    }
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(rules: &[&str]) -> Vec<String> {
        rules.iter().map(|rule| rule.to_string()).collect()
    }

    fn with(text: &str) -> Result<Presets, String> {
        let mut raw = parse(BUILT_IN)?;
        raw.extend(parse(text)?);
        Presets::resolve(&raw)
    }

    #[test]
    fn the_built_in_presets_open_their_registries() {
        let presets = Presets::default();
        assert_eq!(presets.expand(&list(&["preset:pypi"])).unwrap(), ["pypi.org", "files.pythonhosted.org"]);
        let policy = |rules: &[&str]| http::Policy { allow: presets.expand(&list(rules)).unwrap(), ..http::Policy::default() };
        for (preset, hosts) in [
            ("preset:crates-io", &["index.crates.io", "static.crates.io"][..]),
            ("preset:go", &["proxy.golang.org", "sum.golang.org"]),
            ("preset:github", &["github.com", "codeload.github.com", "release-assets.githubusercontent.com"]),
            ("preset:registries", &["pypi.org", "crates.io", "proxy.golang.org", "registry.npmjs.org"]),
        ] {
            for host in hosts {
                assert_eq!(policy(&[preset]).refuses_host(host), None, "{preset} {host}");
            }
            assert!(policy(&[preset]).refuses_host("example.com").is_some());
        }
        assert!(policy(&["preset:registries"]).refuses_host("github.com").is_some());
    }

    #[test]
    fn presets_mix_with_rules_and_repeat_nothing() {
        let presets = Presets::default();
        assert_eq!(
            presets.expand(&list(&["example.com", "pypi.org", "preset:pypi", "10.0.0.0/8"])).unwrap(),
            ["example.com", "pypi.org", "files.pythonhosted.org", "10.0.0.0/8"]
        );
        let error = presets.expand(&list(&["preset:pipy"])).unwrap_err();
        assert!(error.starts_with("there is no network preset \"pipy\" (there are crates-io, "), "{error}");
        assert!(presets.expand(&list(&["10.1.2.3/8"])).is_err());
    }

    #[test]
    fn a_file_adds_presets_and_replaces_by_name() {
        let presets = with("\u{feff}# ours\r\n[Mirror]\r\nPyPI.corp.test  # the mirror\r\n192.168.1.*\r\n[fd]\r\nfd00::/8\r\n[pypi]\r\npreset:mirror\r\n").unwrap();
        assert_eq!(presets.expand(&list(&["preset:pypi"])).unwrap(), ["pypi.corp.test", "192.168.1.*"]);
        assert_eq!(presets.expand(&list(&["preset:fd"])).unwrap(), ["fd00::/8"]);
        // the built-in one that refers to [pypi] has the new one's rules; the others stay
        let registries = presets.expand(&list(&["preset:registries"])).unwrap();
        assert!(registries.contains(&"pypi.corp.test".into()) && registries.contains(&"crates.io".into()));
        assert!(!registries.contains(&"pypi.org".into()));
    }

    #[test]
    fn mistakes_are_refused() {
        for (text, says) in [
            ("pypi.org\n", "line 1: \"pypi.org\" comes before any [name]"),
            ("[a]\n\n[b]\nx.test\n", "line 1: the preset [a] has no rules"),
            ("[a]\nx.test\n[b]\n# none\n", "line 3: the preset [b] has no rules"),
            ("[a]\nx.test\n[a]\ny.test\n", "line 3: the preset [a] is there twice"),
            ("[a b]\nx.test\n", "line 1: \"a b\" is not a preset's name"),
            ("[a]\nallow = x.test\n", "line 2: \"allow = x.test\" is not one rule"),
            ("[a]\nhttps://x.test\n", "line 2: \"https://x.test\" is not one rule"),
            ("[a]\n10.1.2.3/8\n", "line 2: \"10.1.2.3/8\" has bits set past its /8"),
            ("[a]\nx*.test\n", "line 2: \"x*.test\": a host is"),
            ("[a]\npreset:\n", "line 2: \"\" is not a preset's name"),
            ("[a]\npreset:none\n", "[a]: there is no network preset \"none\""),
            ("[a]\npreset:b\n[b]\npreset:a\n", "the network preset \"a\" refers to itself (a > b > a)"),
        ] {
            let error = with(text).unwrap_err();
            assert!(error.starts_with(says), "{text:?}: {error}");
        }
        assert!(Presets::load(&["/no/such/presets.conf"]).unwrap_err().starts_with("/no/such/presets.conf: "));
    }
}
