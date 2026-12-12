//! Add-ons: optional cpio overlays beside the base images, one per folder under `addons/` in the
//! source tree, packaged as `app/images/addons/<name>.cpio` with a `<name>.json` that describes
//! it. The app turns them on at start (`start.config.addons`, `--addon` on the command line); the
//! default is none.
//!
//!   addons: {"agent": {"provider": "openai", "baseUrl": "http://localhost:11434/v1", ...}}
//!
//! What the engine does for an add-on it turns on:
//!   * appends `<name>.cpio` to the initramfs, after the base, python and tools images
//!   * writes the add-on's settings to /etc/collabo/addons/<name>.json in the guest, less its
//!     `apiKey`, which becomes a network secret for the host of its `baseUrl` instead (https
//!     only: the host adds it to requests and the guest never sees it)
//!   * likewise for each setting its description names in `urlSecrets` (a key that goes in the
//!     URL, as a Telegram bot's token does): the guest's settings get a placeholder instead, and
//!     the host puts the key in its place in the URLs of https requests to that service's host
//!   * lets the guest set the request headers the description names (`extraAllowedHeaders`)
//!   * writes the description itself (`<name>.json` as it is, with its `name`) to
//!     /etc/collabo/addon-info/<name>.json, for the programs in the guest that tell what is on (the
//!     agent's system prompt); not beside the settings, where every file stands for an add-on's own
//!
//! `<name>.json`:
//!   {"name", "description", "extraAllowedHeaders": [...],
//!    "apiKey": {"selector": "provider", "default": "anthropic",
//!               "variants": {"anthropic": {"baseUrl", "header", "value": "... {key} ..."}, ...}},
//!    "urlSecrets": {"telegramBotToken": {"urlSetting": "telegramApiUrl", "default": "https://api.telegram.org"}}}
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::http;

/// The add-ons a sandbox boots with, resolved against the add-on folder.
#[derive(Default)]
pub struct Resolved {
    pub names: Vec<String>,
    /// The add-ons' images followed by one overlay with their settings.
    pub layers: Vec<crate::image_fs::Layer>,
    pub headers: Vec<String>,
    pub secrets: Vec<http::Secret>,
}

/// Which add-ons exist in `dir`: the names of its `<name>.cpio` files.
pub fn available(dir: Option<&Path>) -> Vec<String> {
    let Some(dir) = dir else { return Vec::new() };
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.strip_suffix(".cpio").map(str::to_string))
        .collect();
    names.sort();
    names
}

/// `requested` is the app's `addons` value: an object of name → settings (`true` or `{}` for
/// none), or a list of names.
pub fn resolve(dir: Option<&Path>, requested: Option<&Value>) -> Result<Resolved, String> {
    let requested: Vec<(String, Map<String, Value>)> = match requested {
        None | Some(Value::Null) => return Ok(Resolved::default()),
        Some(Value::Array(names)) => names
            .iter()
            .map(|name| name.as_str().map(|name| (name.to_string(), Map::new())).ok_or("addons: a list of names"))
            .collect::<Result<_, _>>()?,
        Some(Value::Object(entries)) => entries
            .iter()
            .filter(|(_, settings)| !matches!(settings, Value::Bool(false) | Value::Null))
            .map(|(name, settings)| match settings {
                Value::Bool(true) => Ok((name.clone(), Map::new())),
                Value::Object(fields) => Ok((name.clone(), fields.clone())),
                _ => Err(format!("addons.{name}: true or an object of settings")),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("addons: an object of name → settings, or a list of names".into()),
    };
    if requested.is_empty() {
        return Ok(Resolved::default());
    }
    let dir = dir.ok_or("this runtime has no add-ons (no --addon-dir)")?;

    let mut resolved = Resolved::default();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, mut settings) in requested {
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || name.is_empty() {
            return Err(format!("addons: \"{name}\" is not an add-on name"));
        }
        let image = dir.join(format!("{name}.cpio"));
        if !image.is_file() {
            let known = available(Some(dir));
            return Err(format!("no add-on \"{name}\" (this runtime has: {})", if known.is_empty() { "none".into() } else { known.join(", ") }));
        }
        let meta = read_meta(&dir.join(format!("{name}.json")))?;
        if let Some(headers) = meta.get("extraAllowedHeaders").and_then(Value::as_array) {
            resolved.headers.extend(headers.iter().filter_map(Value::as_str).map(str::to_lowercase));
        }
        if let Some(key) = settings.remove("apiKey") {
            let key = key.as_str().ok_or_else(|| format!("addons.{name}.apiKey: a string"))?.to_string();
            match api_key_secret(&name, &meta, &settings, &key)? {
                Some(secret) => resolved.secrets.push(secret),
                // A plain-http endpoint (a model server on this computer or the LAN): the host
                // adds secrets to https requests only, so the guest carries this one itself.
                None => {
                    settings.insert("apiKey".into(), json!(key));
                }
            }
        }
        resolved.secrets.extend(url_secrets(&name, &meta, &mut settings)?);
        resolved.layers.push(crate::image_fs::Layer::File(image));
        let text = serde_json::to_vec_pretty(&Value::Object(settings)).expect("settings serialize");
        files.push((format!("etc/collabo/addons/{name}.json"), text));
        let mut info = meta;
        info.entry("name").or_insert_with(|| json!(name));
        let text = serde_json::to_vec_pretty(&Value::Object(info)).expect("description serializes");
        files.push((format!("etc/collabo/addon-info/{name}.json"), text));
        resolved.names.push(name);
    }

    let mut entries: Vec<(&str, Option<&[u8]>)> =
        vec![("etc", None), ("etc/collabo", None), ("etc/collabo/addons", None), ("etc/collabo/addon-info", None)];
    entries.extend(files.iter().map(|(path, data)| (path.as_str(), Some(data.as_slice()))));
    resolved.layers.push(crate::image_fs::Layer::Bytes(crate::protocol::cpio_overlay(&entries)));
    Ok(resolved)
}

fn read_meta(path: &PathBuf) -> Result<Map<String, Value>, String> {
    match std::fs::read(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(error) => Err(format!("reading {}: {error}", path.display())),
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(Value::Object(meta)) => Ok(meta),
            _ => Err(format!("{} is not a JSON object", path.display())),
        },
    }
}

/// The network secret an add-on's `apiKey` becomes: the header its description names for the
/// selected variant, for the host of the settings' `baseUrl` (or the variant's default one).
/// None when that URL is plain http.
fn api_key_secret(name: &str, meta: &Map<String, Value>, settings: &Map<String, Value>, key: &str) -> Result<Option<http::Secret>, String> {
    let spec = meta.get("apiKey").ok_or_else(|| format!("addons.{name}: this add-on takes no apiKey"))?;
    let variant = match spec.get("selector").and_then(Value::as_str) {
        Some(selector) => settings
            .get(selector)
            .and_then(Value::as_str)
            .or_else(|| spec.get("default").and_then(Value::as_str))
            .unwrap_or_default(),
        None => spec.get("default").and_then(Value::as_str).unwrap_or_default(),
    };
    let variant_spec = spec
        .get("variants")
        .and_then(|variants| variants.get(variant))
        .ok_or_else(|| format!("addons.{name}: no API key rule for \"{variant}\""))?;
    let url = settings
        .get("baseUrl")
        .and_then(Value::as_str)
        .or_else(|| variant_spec.get("baseUrl").and_then(Value::as_str))
        .ok_or_else(|| format!("addons.{name}: apiKey needs a baseUrl"))?;
    let Some(host) = https_host(url).map_err(|e| format!("addons.{name}.baseUrl: {e}"))? else { return Ok(None) };
    let header = variant_spec.get("header").and_then(Value::as_str).unwrap_or("authorization");
    let value = variant_spec.get("value").and_then(Value::as_str).unwrap_or("Bearer {key}").replace("{key}", key);
    Ok(Some(http::Secret { host, header: header.to_lowercase(), value, placeholder: None }))
}

/// The host of an https URL, lowercased; None for plain http (the host adds secrets to https
/// requests only).
fn https_host(url: &str) -> Result<Option<String>, String> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| format!("not a URL: {url}"))?;
    if scheme.eq_ignore_ascii_case("http") {
        return Ok(None);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default().to_string(),
        None => authority.split(':').next().unwrap_or_default().to_string(),
    };
    if host.is_empty() {
        return Err(format!("no host in {url}"));
    }
    Ok(Some(host.to_lowercase()))
}

/// What stands for a URL secret in the guest's settings and URLs: letters, digits, `_` and `-`,
/// so it fits in a URL's path as it is.
fn placeholder(name: &str, key: &str) -> String {
    format!("COLLABO_SECRET_{name}_{key}")
}

/// The settings the description's `urlSecrets` names, taken out of `settings` and made URL
/// secrets for the host of the service's URL (the setting `urlSetting` names, else `default`); the
/// settings keep the placeholder. A plain-http URL keeps the value in the settings, as apiKey does.
fn url_secrets(name: &str, meta: &Map<String, Value>, settings: &mut Map<String, Value>) -> Result<Vec<http::Secret>, String> {
    let Some(specs) = meta.get("urlSecrets").and_then(Value::as_object) else { return Ok(Vec::new()) };
    let mut secrets = Vec::new();
    for (key, spec) in specs {
        let Some(value) = settings.get(key) else { continue };
        let value = value.as_str().ok_or_else(|| format!("addons.{name}.{key}: a string"))?.to_string();
        let url_setting = spec.get("urlSetting").and_then(Value::as_str);
        let url = url_setting
            .and_then(|setting| settings.get(setting))
            .and_then(Value::as_str)
            .or_else(|| spec.get("default").and_then(Value::as_str))
            .ok_or_else(|| format!("addons.{name}.{key}: the add-on names no URL for it"))?;
        let at = url_setting.unwrap_or(key);
        let Some(host) = https_host(url).map_err(|e| format!("addons.{name}.{at}: {e}"))? else { continue };
        let placeholder = placeholder(name, key);
        settings.insert(key.clone(), json!(placeholder));
        secrets.push(http::Secret { host, header: String::new(), value, placeholder: Some(placeholder) });
    }
    Ok(secrets)
}

/// Where the guest finds the MCP bundles `--mcpb` names (read-only, served from this computer).
pub const MCPB_DIR: &str = "etc/collabo/mcpb";

/// MCP bundles for the agent add-on (`--mcpb FILE`, `--mcpb-config NAME:KEY=VALUE`, launcher.conf's
/// `mcpb` and `mcpb-config`): each file shown to the guest at /etc/collabo/mcpb/<its name>, read
/// when read, and the agent's settings naming them (mcpBundles) with what to give them
/// (mcpbConfig: {"NAME": {"KEY": "VALUE"}}, a bundle's setting or else a variable of its
/// environment). The agent installs them at boot (its /etc/collabo/boot.d/agent) and as it
/// starts. Either turns the agent on.
pub fn mcp_bundles(files: &[String], configs: &[String], addons: &mut Map<String, Value>) -> Result<Vec<crate::image_fs::Layer>, String> {
    if files.is_empty() && configs.is_empty() {
        return Ok(Vec::new());
    }
    let settings = addons.entry("agent").or_insert_with(|| json!({}));
    if !settings.is_object() {
        *settings = json!({});
    }
    let settings = settings.as_object_mut().unwrap();
    let mut layers = Vec::new();
    let mut guest_paths: Vec<Value> = Vec::new();
    for file in files {
        let path = PathBuf::from(file);
        if !path.is_file() {
            return Err(format!("--mcpb {file}: no such file (an MCP bundle, .mcpb)"));
        }
        let name = path.file_name().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).ok_or_else(|| format!("--mcpb {file}: no file name"))?.to_string();
        let at = format!("{MCPB_DIR}/{name}");
        if guest_paths.iter().any(|p| p.as_str() == Some(&format!("/{at}"))) {
            return Err(format!("--mcpb {file}: two bundles named {name}"));
        }
        guest_paths.push(json!(format!("/{at}")));
        layers.push(crate::image_fs::Layer::HostFile { path, at });
    }
    if !guest_paths.is_empty() {
        settings.insert("mcpBundles".into(), Value::Array(guest_paths));
    }
    for spec in configs {
        let (name, assignment) = spec.split_once(':').ok_or("--mcpb-config needs NAME:KEY=VALUE")?;
        let (key, value) = assignment.split_once('=').ok_or("--mcpb-config needs NAME:KEY=VALUE")?;
        if name.trim().is_empty() || key.trim().is_empty() {
            return Err("--mcpb-config needs NAME:KEY=VALUE".into());
        }
        let all = settings.entry("mcpbConfig").or_insert_with(|| json!({}));
        let bundle = all.as_object_mut().ok_or("mcpbConfig: an object")?.entry(name.trim().to_string()).or_insert_with(|| json!({}));
        bundle.as_object_mut().ok_or("mcpbConfig: an object of objects")?.insert(key.trim().to_string(), json!(value));
    }
    Ok(layers)
}

/// Command-line settings: `NAME:KEY=VALUE` → addons.NAME.KEY. Numbers and true/false keep
/// their JSON type.
pub fn parse_setting(spec: &str, into: &mut Map<String, Value>) -> Result<(), String> {
    let (name, assignment) = spec.split_once(':').ok_or("--addon-config needs NAME:KEY=VALUE")?;
    let (key, value) = assignment.split_once('=').ok_or("--addon-config needs NAME:KEY=VALUE")?;
    let value = match serde_json::from_str::<Value>(value) {
        Ok(parsed @ (Value::Number(_) | Value::Bool(_))) => parsed,
        _ => json!(value),
    };
    let settings = into.entry(name.to_string()).or_insert_with(|| json!({}));
    if !settings.is_object() {
        *settings = json!({});
    }
    settings.as_object_mut().unwrap().insert(key.to_string(), value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Map<String, Value> {
        serde_json::from_value(json!({
            "apiKey": {"selector": "provider", "default": "anthropic", "variants": {
                "anthropic": {"baseUrl": "https://api.anthropic.com", "header": "x-api-key", "value": "{key}"},
                "openai": {"baseUrl": "https://api.openai.com/v1", "header": "authorization", "value": "Bearer {key}"}
            }}
        }))
        .unwrap()
    }

    #[test]
    fn api_key_becomes_a_secret_for_the_base_url_host() {
        let settings = Map::new();
        let secret = api_key_secret("x", &meta(), &settings, "k1").unwrap().unwrap();
        assert_eq!((secret.host.as_str(), secret.header.as_str(), secret.value.as_str()), ("api.anthropic.com", "x-api-key", "k1"));

        let settings: Map<String, Value> =
            serde_json::from_value(json!({"provider": "openai", "baseUrl": "https://llm.example.com:8443/v1"})).unwrap();
        let secret = api_key_secret("x", &meta(), &settings, "k2").unwrap().unwrap();
        assert_eq!((secret.host.as_str(), secret.header.as_str(), secret.value.as_str()), ("llm.example.com", "authorization", "Bearer k2"));
    }

    #[test]
    fn a_url_secret_leaves_a_placeholder_in_the_settings() {
        let meta = json!({"urlSecrets": {"telegramBotToken": {"urlSetting": "telegramApiUrl", "default": "https://api.telegram.org"}}});
        let meta = meta.as_object().unwrap();
        let mut settings = json!({"telegramBotToken": "123:abc", "model": "m"}).as_object().unwrap().clone();
        let secrets = url_secrets("agent", meta, &mut settings).unwrap();
        assert_eq!(secrets.len(), 1);
        let secret = &secrets[0];
        assert_eq!((secret.host.as_str(), secret.header.as_str(), secret.value.as_str()), ("api.telegram.org", "", "123:abc"));
        assert_eq!(secret.placeholder.as_deref(), Some("COLLABO_SECRET_agent_telegramBotToken"));
        assert_eq!(settings["telegramBotToken"], "COLLABO_SECRET_agent_telegramBotToken");
        assert_eq!(settings["model"], "m");
        // Another server named by the setting; plain http keeps the token in the guest.
        let mut own = json!({"telegramBotToken": "t", "telegramApiUrl": "https://Bot.Example:8081/x"}).as_object().unwrap().clone();
        assert_eq!(url_secrets("agent", meta, &mut own).unwrap()[0].host, "bot.example");
        let mut plain = json!({"telegramBotToken": "t", "telegramApiUrl": "http://localhost:8081"}).as_object().unwrap().clone();
        assert!(url_secrets("agent", meta, &mut plain).unwrap().is_empty());
        assert_eq!(plain["telegramBotToken"], "t");
        // Not given: nothing; not a string: an error.
        let mut none = Map::new();
        assert!(url_secrets("agent", meta, &mut none).unwrap().is_empty());
        let mut number = json!({"telegramBotToken": 5}).as_object().unwrap().clone();
        assert!(url_secrets("agent", meta, &mut number).is_err_and(|e| e.contains("a string")));
    }

    #[test]
    fn plain_http_keeps_the_key_in_the_guest() {
        let settings: Map<String, Value> =
            serde_json::from_value(json!({"provider": "openai", "baseUrl": "http://localhost:11434/v1"})).unwrap();
        assert!(api_key_secret("x", &meta(), &settings, "k").unwrap().is_none());
    }

    #[test]
    fn the_description_goes_to_the_guest_beside_the_settings() {
        let dir = std::env::temp_dir().join(format!("collabo-addons-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tool.cpio"), b"").unwrap();
        std::fs::write(dir.join("tool.json"), br#"{"description": "tool: does things"}"#).unwrap();
        std::fs::write(dir.join("bare.cpio"), b"").unwrap();
        let resolved = resolve(Some(&dir), Some(&json!({"tool": {"mode": "fast"}, "bare": true}))).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let Some(crate::image_fs::Layer::Bytes(overlay)) = resolved.layers.last() else { panic!("no settings overlay") };
        // The newc entries: name, then data, each padded to 4 bytes.
        let mut files = std::collections::BTreeMap::new();
        let mut at = 0;
        while at + 110 <= overlay.len() {
            let field = |i: usize| usize::from_str_radix(std::str::from_utf8(&overlay[at + 6 + i * 8..at + 14 + i * 8]).unwrap(), 16).unwrap();
            let (size, name_len) = (field(6), field(11));
            let name = std::str::from_utf8(&overlay[at + 110..at + 110 + name_len - 1]).unwrap().to_string();
            let data = (at + 110 + name_len + 3) & !3;
            files.insert(name, overlay[data..data + size].to_vec());
            at = (data + size + 3) & !3;
        }
        let read = |path: &str| serde_json::from_slice::<Value>(&files[path]).unwrap();
        assert_eq!(read("etc/collabo/addons/tool.json"), json!({"mode": "fast"}));
        assert_eq!(read("etc/collabo/addon-info/tool.json"), json!({"name": "tool", "description": "tool: does things"}));
        assert_eq!(read("etc/collabo/addon-info/bare.json"), json!({"name": "bare"}));
    }

    #[test]
    fn mcp_bundles_go_to_the_agent() {
        let dir = std::env::temp_dir().join(format!("collabo-mcpb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("blender-1.0.3.mcpb");
        std::fs::write(&file, b"PK").unwrap();
        let mut addons = Map::new();
        addons.insert("agent".into(), json!({"model": "m"}));
        let layers = mcp_bundles(&[file.display().to_string()], &["blender:BLENDER_MCP_HOST=192.0.2.1".into(), "blender:port=9876".into()], &mut addons).unwrap();
        assert_eq!(addons["agent"], json!({"model": "m", "mcpBundles": ["/etc/collabo/mcpb/blender-1.0.3.mcpb"],
            "mcpbConfig": {"blender": {"BLENDER_MCP_HOST": "192.0.2.1", "port": "9876"}}}));
        assert!(matches!(&layers[..], [crate::image_fs::Layer::HostFile { at, .. }] if at == "etc/collabo/mcpb/blender-1.0.3.mcpb"));
        // Turned on by it alone; a missing file, two of one name and a bad setting are refused.
        let mut alone = Map::new();
        mcp_bundles(&[file.display().to_string()], &[], &mut alone).unwrap();
        assert!(alone["agent"]["mcpBundles"].is_array());
        assert!(mcp_bundles(&["/nonexistent.mcpb".into()], &[], &mut Map::new()).err().unwrap().contains("no such file"));
        assert!(mcp_bundles(&[file.display().to_string(), file.display().to_string()], &[], &mut Map::new()).err().unwrap().contains("two bundles named"));
        assert!(mcp_bundles(&[], &["blender".into()], &mut Map::new()).err().unwrap().contains("NAME:KEY=VALUE"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn command_line_settings() {
        let mut map = Map::new();
        parse_setting("agent:provider=openai", &mut map).unwrap();
        parse_setting("agent:maxTokens=4096", &mut map).unwrap();
        parse_setting("agent:baseUrl=http://h:1/v1", &mut map).unwrap();
        assert_eq!(Value::Object(map), json!({"agent": {"provider": "openai", "maxTokens": 4096, "baseUrl": "http://h:1/v1"}}));
    }
}
