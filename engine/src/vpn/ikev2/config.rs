//! The IKEv2 client's configuration, from strongSwan's two formats:
//!
//!   swanctl.conf   connections { NAME { remote_addrs, vips, proposals, local { auth, id,
//!                  certs, eap_id }, remote { auth, id, cacerts }, children { NAME { remote_ts,
//!                  esp_proposals, ... } } } }, secrets { eap-*, ike-*, private-* },
//!                  authorities { NAME { cacert } }; files relative to the swanctl folder layout
//!                  (x509/, x509ca/, private/, rsa/, ecdsa/, pkcs8/) or to the file's folder, and
//!                  x509ca/'s CAs and private/'s keys taken without being named, as swanctl does
//!   ipsec.conf     conn NAME (with conn %default and also=), left/right (the side with a host is
//!                  the server), leftsourceip=%config, leftauth/rightauth or authby, leftcert,
//!                  rightid, rightsubnet, ike=, esp=, ...; its secrets in ipsec.secrets (or
//!                  NAME.secrets beside NAME.conf): PSK, EAP, RSA/ECDSA key files; certificates
//!                  in ipsec.d/certs, ipsec.d/cacerts, ipsec.d/private (or certs/, cacerts/,
//!                  private/)
//!
//! This end may authenticate in more than one round (swanctl's local-1, local-2 or `round`,
//! ipsec.conf's leftauth2; the profiles' certificate-then-EAP types). What acts on this computer
//! (updown scripts, local addresses and ports, routing) is reported and not done; what this
//! client cannot do (IKEv1, AH, transport mode, a server authenticating in several rounds,
//! encrypted keys, smart cards, EAP-SIM/AKA/TNC) stops it with the reason.
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::auth::{Identity, PrivateKey};
use super::crypto::{default_proposals, parse_proposals, Proposal, PROTO_ESP, PROTO_IKE};
use super::eap::{type_name, TYPE_MD5, TYPE_MSCHAPV2, TYPE_PEAP, TYPE_TLS, TYPE_TTLS};
use super::message::Selector;
use crate::vpn::{base64_decode, plist, x509, Cidr, Settings};

pub enum LocalAuth {
    Psk(Vec<u8>),
    Pubkey { chain: Vec<Vec<u8>>, key: Arc<PrivateKey> },
    Eap(EapAuth),
}

/// EAP: a user name and password (MSCHAPv2, MD5, and inside PEAP or TTLS), and/or a
/// certificate (EAP-TLS).
#[derive(Clone)]
pub struct EapAuth {
    /// The method the configuration names (None: whichever of ours the server asks for).
    pub method: Option<u8>,
    pub identity: Option<String>,
    pub password: Option<String>,
    /// This end's certificate chain and key, for EAP-TLS.
    pub certificate: Option<(Vec<Vec<u8>>, Arc<PrivateKey>)>,
    /// The identity the EAP server's certificate must hold (aaa_id; None: the IKE server's).
    pub aaa_id: Option<Identity>,
}

impl LocalAuth {
    pub fn describe(&self) -> String {
        match self {
            LocalAuth::Psk(_) => "a pre-shared key".into(),
            LocalAuth::Pubkey { .. } => "a certificate".into(),
            LocalAuth::Eap(EapAuth { method: Some(method), .. }) => type_name(*method),
            LocalAuth::Eap(EapAuth { certificate: Some(_), password: None, .. }) => "EAP-TLS".into(),
            LocalAuth::Eap(_) => "EAP".into(),
        }
    }
}

/// One authentication round of this end's (RFC 4739: more than one, in order).
pub struct Round {
    pub auth: LocalAuth,
    /// The identity it is done as (IDi; None: a certificate's subject, the EAP user name, or
    /// this end's address).
    pub id: Option<Identity>,
}

pub enum RemoteAuth {
    Pubkey,
    Psk(Vec<u8>),
}

#[derive(Clone)]
pub struct ChildConfig {
    pub name: String,
    /// Empty: "dynamic" (this end's virtual IP; the server's address).
    pub local_ts: Vec<Selector>,
    pub remote_ts: Vec<Selector>,
    pub esp_proposals: Vec<Proposal>,
    /// When to rekey it (0: never; the server may).
    pub rekey_time: Duration,
}

pub struct Config {
    /// The connection's name (swanctl's, ipsec.conf's conn, the profile's).
    pub name: String,
    pub remotes: Vec<String>,
    pub port: u16,
    pub ike_proposals: Vec<Proposal>,
    /// This end's authentication rounds (one, usually).
    pub rounds: Vec<Round>,
    pub remote_auth: RemoteAuth,
    /// The server's identity (None: the host it is reached at).
    pub remote_id: Option<Identity>,
    /// Name it in IKE_AUTH's IDr (ipsec.conf's rightid=%... does not).
    pub send_remote_id: bool,
    /// The CAs its certificate must lead to (none: this computer's web roots).
    pub cacerts: Vec<Vec<u8>>,
    /// Its certificate itself, when the configuration has it (then no CA is needed).
    pub remote_certs: Vec<Vec<u8>>,
    pub send_certreq: bool,
    pub send_cert: bool,
    /// The virtual IPs to ask for (0.0.0.0 / ::: any of the family).
    pub vips: Vec<IpAddr>,
    pub children: Vec<ChildConfig>,
    pub dpd_delay: Duration,
    /// IKE SA rekeying / reauthentication (0: never; the server may).
    pub rekey_time: Duration,
    pub reauth_time: Duration,
    pub fragmentation: bool,
    /// Offer MOBIKE (RFC 4555): this end's address may change under the IKE SA.
    pub mobike: bool,
    /// Options for this computer: reported, not done.
    pub ignored: Vec<String>,
    /// Options this client does not know: reported.
    pub unknown: Vec<String>,
    /// Algorithms in the proposals this client does not have: reported, left out.
    pub unsupported: Vec<String>,
    /// DNS servers the configuration names (instead of the server's), and the tunnel's MTU.
    pub dns: Vec<IpAddr>,
    pub mtu: Option<usize>,
}

impl Config {
    /// The remote host as the identity a server is expected to prove (a host name or address).
    pub fn expected_remote_id(&self, host: &str) -> Identity {
        self.remote_id.clone().unwrap_or_else(|| match host.parse::<IpAddr>() {
            Ok(ip) => Identity::from_ip(ip),
            Err(_) => Identity::Fqdn(host.to_string()),
        })
    }
}

// ---- strongSwan's settings syntax ----------------------------------------------------------

#[derive(Debug, Default)]
struct Section {
    name: String,
    values: Vec<(String, String, usize)>,
    sections: Vec<Section>,
}

impl Section {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.iter().rev().find(|(k, _, _)| k == key).map(|(_, v, _)| v.as_str())
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let mut out = String::new();
        let mut chars = value[1..value.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => {}
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    value.to_string()
}

/// The settings tree: `name { ... }` sections and `key = value` lines; # comments; quoted
/// values (which may hold braces, # and newlines).
fn parse_settings(text: &str) -> Result<Section, String> {
    // Braces on lines of their own, comments out, quotes kept whole.
    let mut lines: Vec<(String, usize)> = vec![(String::new(), 1)];
    let mut line_number = 1;
    let mut quoted = false;
    let mut comment = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let current = &mut lines.last_mut().unwrap().0;
        match c {
            '\n' => {
                line_number += 1;
                comment = false;
                if quoted {
                    current.push('\n');
                } else {
                    lines.push((String::new(), line_number));
                }
            }
            _ if comment => {}
            '\\' if quoted => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            '#' if !quoted => comment = true,
            '{' if !quoted => {
                current.push(c);
                lines.push((String::new(), line_number));
            }
            '}' if !quoted => {
                // On a line of its own: what came before it on the line is a line too.
                lines.push(("}".into(), line_number));
                lines.push((String::new(), line_number));
            }
            c => current.push(c),
        }
    }
    let mut stack = vec![Section::default()];
    for (line, number) in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "}" {
            if stack.len() == 1 {
                return Err(format!("line {number}: a '}}' with no section to close"));
            }
            let done = stack.pop().unwrap();
            stack.last_mut().unwrap().sections.push(done);
            continue;
        }
        if let Some(name) = line.strip_suffix('{') {
            // (name : template — the template's settings are not merged in.)
            let name = name.split(':').next().unwrap_or("").trim();
            if name.is_empty() {
                return Err(format!("line {number}: a section without a name"));
            }
            stack.push(Section { name: name.to_string(), ..Section::default() });
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            stack.last_mut().unwrap().values.push((key.trim().to_string(), unquote(value), number));
            continue;
        }
        if line.starts_with("include ") {
            return Err(format!("line {number}: include: put what it includes into this one file"));
        }
        return Err(format!("line {number}: \"{line}\" is neither \"key = value\" nor \"name {{\""));
    }
    if stack.len() != 1 {
        return Err(format!("section {} is not closed (a '}}' is missing)", stack.last().unwrap().name));
    }
    Ok(stack.pop().unwrap())
}

// ---- values --------------------------------------------------------------------------------

fn list(value: &str) -> Vec<String> {
    value.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect()
}

fn boolean(key: &str, value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "enabled" | "1" | "on" => Ok(true),
        "no" | "false" | "disabled" | "0" | "off" => Ok(false),
        _ => Err(format!("{key} = {value}: yes or no")),
    }
}

/// strongSwan's durations: 30, 30s, 10m, 2h, 1d.
fn duration(key: &str, value: &str) -> Result<Duration, String> {
    let value = value.trim();
    let (number, unit) = value.find(|c: char| !c.is_ascii_digit()).map(|at| value.split_at(at)).unwrap_or((value, ""));
    let number: u64 = number.parse().map_err(|_| format!("{key} = {value}: a time (30s, 10m, 4h, 1d)"))?;
    let seconds = match unit.trim() {
        "" | "s" => number,
        "m" => number * 60,
        "h" => number * 3600,
        "d" => number * 86400,
        _ => return Err(format!("{key} = {value}: a time (30s, 10m, 4h, 1d)")),
    };
    Ok(Duration::from_secs(seconds))
}

/// A secret as strongSwan writes one: text, 0x hex or 0s base64.
pub(crate) fn secret_bytes(value: &str) -> Vec<u8> {
    let value = unquote(value);
    if let Some(hex) = value.strip_prefix("0x") {
        if let Some(bytes) = (0..hex.len()).step_by(2).map(|i| hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<Vec<u8>>>() {
            return bytes;
        }
    }
    if let Some(b64) = value.strip_prefix("0s") {
        if let Some(bytes) = base64_decode(b64) {
            return bytes;
        }
    }
    value.into_bytes()
}

/// A traffic selector: a network, a range (a-b), an address, "dynamic", with an optional
/// [protocol/port].
fn selector(text: &str) -> Result<Option<Selector>, String> {
    let text = text.trim();
    let (addresses, rest) = match text.split_once('[') {
        Some((a, rest)) => (a.trim(), Some(rest.trim_end_matches(']'))),
        None => (text, None),
    };
    if addresses.eq_ignore_ascii_case("dynamic") || addresses == "%dynamic" {
        return Ok(None);
    }
    let mut selector = if let Some((start, end)) = addresses.split_once('-').filter(|(s, _)| s.parse::<IpAddr>().is_ok()) {
        let (start, end): (IpAddr, IpAddr) = (start.trim().parse().map_err(|_| format!("{text}: not a range"))?, end.trim().parse().map_err(|_| format!("{text}: not a range"))?);
        if start.is_ipv4() != end.is_ipv4() {
            return Err(format!("{text}: a range of two families"));
        }
        Selector { protocol: 0, ports: (0, 65535), start, end }
    } else {
        Selector::from_cidr(Cidr::parse(addresses).map_err(|e| format!("{text}: {e}"))?)
    };
    if let Some(rest) = rest {
        let (protocol, port) = rest.split_once('/').unwrap_or((rest, ""));
        selector.protocol = match protocol.trim().to_ascii_lowercase().as_str() {
            "" | "any" | "%any" => 0,
            "tcp" => 6,
            "udp" => 17,
            "icmp" => 1,
            "icmpv6" | "ipv6-icmp" => 58,
            number => number.parse().map_err(|_| format!("{text}: {protocol} is not a protocol"))?,
        };
        let port = port.trim();
        if !port.is_empty() && port != "%any" {
            let (low, high) = port.split_once('-').unwrap_or((port, port));
            selector.ports = (low.parse().map_err(|_| format!("{text}: {port} is not a port"))?, high.parse().map_err(|_| format!("{text}: {port} is not a port"))?);
        }
    }
    Ok(Some(selector))
}

fn selectors(value: &str) -> Result<Vec<Selector>, String> {
    let mut out = Vec::new();
    for part in list(value) {
        if let Some(selector) = selector(&part)? {
            out.push(selector);
        }
    }
    Ok(out)
}

// ---- files ---------------------------------------------------------------------------------

/// A file the configuration names: absolute, or in one of `folders` (relative to the
/// configuration's folder), or there itself; a missing absolute path is looked for by its name
/// there too (a configuration copied from /etc/swanctl or /etc/ipsec.d).
pub(crate) fn find_file(settings: &Settings, name: &str, folders: &[&str]) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if path.is_absolute() && path.exists() {
        return Ok(path.to_path_buf());
    }
    let base = settings.path.as_ref().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from("."));
    let file_name = path.file_name().map(PathBuf::from).unwrap_or_default();
    let mut tried = Vec::new();
    for folder in folders.iter().chain(&[""]) {
        for candidate in [if path.is_absolute() { None } else { Some(base.join(folder).join(path)) }, Some(base.join(folder).join(&file_name))].into_iter().flatten() {
            if candidate.is_file() {
                return Ok(candidate);
            }
            tried.push(candidate.display().to_string());
        }
    }
    tried.dedup();
    Err(format!("{name}: no such file (looked for {})", tried.join(", ")))
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The certificates in a PEM or DER file.
pub(crate) fn certificates(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let bytes = read(path)?;
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        let certificates: Vec<Vec<u8>> =
            CertificateDer::pem_slice_iter(&bytes).collect::<Result<Vec<_>, _>>().map_err(|e| format!("{}: {e}", path.display()))?.into_iter().map(|c| c.to_vec()).collect();
        if certificates.is_empty() {
            return Err(format!("{}: no certificate in it", path.display()));
        }
        return Ok(certificates);
    }
    x509::Certificate::read(&bytes).ok_or_else(|| format!("{}: not a certificate (PEM or DER)", path.display()))?;
    Ok(vec![bytes])
}

/// The private key in a PEM or DER file.
pub(crate) fn private_key(path: &Path) -> Result<PrivateKey, String> {
    let bytes = read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    if text.contains("ENCRYPTED") {
        return Err(format!("{}: an encrypted private key; the engine takes it unencrypted (openssl pkey -in KEY -out PLAIN)", path.display()));
    }
    let der = if text.contains("-----BEGIN ") {
        PrivateKeyDer::from_pem_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?
    } else {
        // DER: PKCS#8, else PKCS#1 (RSA), else SEC1 (EC).
        let attempts = [PrivateKeyDer::Pkcs8(bytes.clone().into()), PrivateKeyDer::Pkcs1(bytes.clone().into()), PrivateKeyDer::Sec1(bytes.clone().into())];
        return attempts.iter().find_map(|der| PrivateKey::load(der).ok()).ok_or_else(|| format!("{}: not a private key the engine reads (PEM, or DER PKCS#8/PKCS#1/SEC1)", path.display()));
    };
    PrivateKey::load(&der).map_err(|e| format!("{}: {e}", path.display()))
}

/// Every file in `folder` (beside the configuration) that `read` takes.
fn every_file<T>(settings: &Settings, folder: &str, read: impl Fn(&Path) -> Result<T, String>) -> Vec<T> {
    let Some(base) = settings.path.as_ref().and_then(|p| p.parent()) else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(base.join(folder)) else { return Vec::new() };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    paths.sort();
    paths.iter().filter_map(|p| read(p).ok()).collect()
}

/// The key of `certificate` among `keys`.
fn key_for(certificate: &[u8], keys: Vec<PrivateKey>) -> Option<PrivateKey> {
    let public = x509::Certificate::read(certificate)?.public_key.key;
    keys.into_iter().find(|key| key.public_key() == public)
}

/// A PKCS#12's credentials: this end's certificate chain (its own first, then the CAs that are
/// not roots), its key, and the CA certificates in it.
pub(crate) fn pkcs12_credentials(bytes: &[u8], password: &str, what: &str) -> Result<(Vec<Vec<u8>>, PrivateKey, Vec<Vec<u8>>), String> {
    let contents = crate::vpn::pkcs12::read(bytes, password).map_err(|e| {
        if password.is_empty() && e.contains("password is wrong") {
            format!("{what}: the PKCS#12 has a password: give it (--vpn-password, launcher.conf vpn-password)")
        } else {
            format!("{what}: {e}")
        }
    })?;
    let der = contents.key.ok_or_else(|| format!("{what}: the PKCS#12 has no private key"))?;
    let key = PrivateKey::load(&PrivateKeyDer::Pkcs8(der.into())).map_err(|e| format!("{what}: {e}"))?;
    let public = key.public_key();
    let read: Vec<(Vec<u8>, Option<x509::Certificate>)> = contents.certificates.into_iter().map(|c| { let parsed = x509::Certificate::read(&c); (c, parsed) }).collect();
    let own = read.iter().find(|(_, c)| c.as_ref().is_some_and(|c| c.public_key.key == public)).map(|(der, _)| der.clone()).ok_or_else(|| format!("{what}: the PKCS#12 has no certificate for its key"))?;
    let mut chain = vec![own.clone()];
    let mut cas = Vec::new();
    for (der, parsed) in &read {
        let Some(parsed) = parsed else { continue };
        if *der == own || !parsed.ca {
            continue;
        }
        cas.push(der.clone());
        if parsed.subject != parsed.issuer {
            chain.push(der.clone());
        }
    }
    Ok((chain, key, cas))
}

// ---- the configuration ---------------------------------------------------------------------

/// The pieces both formats come to before they are checked.
#[derive(Default)]
struct Draft {
    name: String,
    remotes: Vec<String>,
    port: Option<u16>,
    ike: Option<String>,
    ike_strict: bool,
    /// This end's authentication rounds.
    rounds: Vec<DraftRound>,
    remote_auth: String,
    remote_id: Option<String>,
    send_remote_id: bool,
    /// Certificates of this end's that came as bytes (a PKCS#12's), the first its own.
    local_chain: Vec<Vec<u8>>,
    local_key: Option<PrivateKey>,
    dns: Vec<IpAddr>,
    mtu: Option<usize>,
    remote_certs: Vec<Vec<u8>>,
    cacerts: Vec<Vec<u8>>,
    send_certreq: bool,
    send_cert: bool,
    vips: Vec<IpAddr>,
    children: Vec<ChildConfig>,
    dpd_delay: Option<Duration>,
    rekey_time: Option<Duration>,
    reauth_time: Option<Duration>,
    fragmentation: bool,
    mobike: bool,
    eap_secrets: Vec<(Vec<String>, Vec<u8>)>,
    /// CA certificates a PKCS#12 brought (trusted when nothing else names a CA).
    pkcs12_cas: Vec<Vec<u8>>,
    ike_secrets: Vec<(Vec<String>, Vec<u8>)>,
    keys: Vec<PrivateKey>,
    key_folders: Vec<&'static str>,
    ignored: Vec<String>,
    unknown: Vec<String>,
    unsupported: Vec<String>,
}

/// One round of this end's authentication as written.
#[derive(Default, Clone)]
struct DraftRound {
    auth: String,
    id: Option<String>,
    eap_id: Option<String>,
    aaa_id: Option<String>,
    certs: Vec<PathBuf>,
}

impl Draft {
    /// Round `index` (made when it is not there yet).
    fn round(&mut self, index: usize) -> &mut DraftRound {
        while self.rounds.len() <= index {
            self.rounds.push(DraftRound::default());
        }
        &mut self.rounds[index]
    }
}

/// The secret whose identities match `ids` best (all of its ids match one of ours; more
/// matches first; one without ids matches anything).
fn best_secret(secrets: &[(Vec<String>, Vec<u8>)], ids: &[String]) -> Option<Vec<u8>> {
    secrets
        .iter()
        .filter(|(owners, _)| owners.iter().all(|o| o == "%any" || ids.iter().any(|id| id.eq_ignore_ascii_case(o))))
        .max_by_key(|(owners, _)| owners.len())
        .map(|(_, secret)| secret.clone())
}

pub fn parse(text: &str, settings: &Settings) -> Result<Config, String> {
    let draft = if is_swanctl(text) {
        swanctl(text, settings)?
    } else if is_mobileconfig(text) {
        mobileconfig(text, settings)?
    } else if is_sswan(text) {
        sswan(text, settings)?
    } else {
        ipsec_conf(text, settings)?
    };
    finish(draft, settings)
}

/// Apple's configuration profile (XML, or signed with the XML inside).
pub fn is_mobileconfig(text: &str) -> bool {
    text.contains("<plist") && text.contains("PayloadContent")
}

/// strongSwan's Android app profile (JSON).
pub fn is_sswan(text: &str) -> bool {
    text.trim_start().starts_with('{') && text.contains("\"remote\"")
}

pub fn is_swanctl(text: &str) -> bool {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).any(|l| l.starts_with("connections") && l["connections".len()..].trim_start().starts_with('{') || l == "connections")
}

fn finish(mut draft: Draft, settings: &Settings) -> Result<Config, String> {
    if draft.remotes.is_empty() {
        return Err(format!("connection {}: no server to connect to (remote_addrs / right=)", draft.name));
    }
    let mut unsupported = std::mem::take(&mut draft.unsupported);
    let mut ike_proposals = match &draft.ike {
        Some(text) => parse_proposals(text, PROTO_IKE, &mut unsupported)?,
        None => default_proposals(PROTO_IKE),
    };
    if draft.ike.is_some() && !draft.ike_strict {
        ike_proposals.extend(default_proposals(PROTO_IKE));
    }
    let remote_id = draft.remote_id.as_deref().map(Identity::parse).transpose()?;
    if draft.rounds.is_empty() {
        return Err(format!("connection {}: no authentication for this end (local {{ auth = pubkey | psk | eap-mschapv2 }} / leftauth=)", draft.name));
    }
    // The identities secrets are looked up by.
    let mut ids: Vec<String> = Vec::new();
    ids.extend(draft.rounds.iter().filter_map(|r| r.id.clone()));
    ids.extend(draft.remote_id.clone());
    ids.extend(draft.remotes.iter().cloned());
    let mut rounds = Vec::new();
    for (number, round) in std::mem::take(&mut draft.rounds).into_iter().enumerate() {
        let id = round.id.as_deref().map(Identity::parse).transpose()?;
        let auth = local_auth(&mut draft, &round, number, &ids, settings)?;
        rounds.push(Round { auth, id });
    }
    let remote_auth = match draft.remote_auth.to_ascii_lowercase().as_str() {
        "psk" | "secret" => RemoteAuth::Psk(best_secret(&draft.ike_secrets, &ids).ok_or_else(|| format!("connection {}: the server authenticates with a pre-shared key, but there is none", draft.name))?),
        "" => RemoteAuth::Pubkey,
        pubkey if is_pubkey(pubkey) => RemoteAuth::Pubkey,
        other => return Err(format!("connection {}: remote auth = {other}: a server proves itself with a certificate (pubkey) or a pre-shared key (psk)", draft.name)),
    };
    if draft.children.is_empty() {
        draft.children.push(ChildConfig { name: draft.name.clone(), local_ts: Vec::new(), remote_ts: Vec::new(), esp_proposals: default_proposals(PROTO_ESP), rekey_time: Duration::from_secs(3600) });
    }
    if draft.vips.is_empty() {
        let single = draft.children[0].local_ts.first().filter(|ts| ts.start == ts.end).map(|ts| ts.start);
        if single.is_none() {
            return Err(format!(
                "connection {}: no virtual IP is asked for (vips = 0.0.0.0 / leftsourceip=%config), and local_ts names no single address of this end's: the tunnel would have no address",
                draft.name
            ));
        }
    }
    unsupported.dedup();
    Ok(Config {
        name: draft.name,
        remotes: draft.remotes,
        port: draft.port.unwrap_or(500),
        ike_proposals,
        rounds,
        remote_auth,
        remote_id,
        send_remote_id: draft.send_remote_id,
        cacerts: draft.cacerts,
        remote_certs: draft.remote_certs,
        send_certreq: draft.send_certreq,
        send_cert: draft.send_cert,
        vips: draft.vips,
        children: draft.children,
        dpd_delay: draft.dpd_delay.unwrap_or(Duration::from_secs(30)),
        rekey_time: draft.rekey_time.unwrap_or(Duration::from_secs(4 * 3600)),
        reauth_time: draft.reauth_time.unwrap_or(Duration::ZERO),
        fragmentation: draft.fragmentation,
        mobike: draft.mobike,
        ignored: draft.ignored,
        unknown: draft.unknown,
        unsupported,
        dns: draft.dns,
        mtu: draft.mtu,
    })
}

/// This end's certificate chain (the round's files, else a PKCS#12's) and its private key.
fn local_certificate(draft: &mut Draft, round: &DraftRound, settings: &Settings, auth: &str) -> Result<Option<(Vec<Vec<u8>>, Arc<PrivateKey>)>, String> {
    let (first, mut chain) = match round.certs.first() {
        Some(first) => (first.clone(), certificates(first)?),
        None if !draft.local_chain.is_empty() => (PathBuf::from("the PKCS#12"), std::mem::take(&mut draft.local_chain)),
        None => return Ok(None),
    };
    for more in round.certs.iter().skip(1) {
        chain.extend(certificates(more)?);
    }
    let key = match draft.local_key.take() {
        Some(key) => key,
        None => {
            let mut keys = draft.keys.drain(..).collect::<Vec<_>>();
            for folder in &draft.key_folders {
                keys.extend(every_file(settings, folder, private_key));
            }
            let found = key_for(&chain[0], keys);
            found.ok_or_else(|| {
                format!(
                    "connection {}: auth = {auth}: the private key of {} is not found (secrets {{ private-NAME {{ file = ... }} }}, ipsec.secrets : RSA FILE, or a key in {})",
                    draft.name,
                    first.display(),
                    draft.key_folders.join(", ")
                )
            })?
        }
    };
    let certificate = x509::Certificate::read(&chain[0]).ok_or_else(|| format!("{}: not a certificate", first.display()))?;
    if key.public_key() != certificate.public_key.key {
        return Err(format!("connection {}: the private key is not the key of {}", draft.name, first.display()));
    }
    Ok(Some((chain, Arc::new(key))))
}

/// A certificate's signature, as strongSwan writes it: pubkey, rsa, ecdsa, ed25519, with key
/// strengths and hashes after (rsa-2048-sha256, pubkey-sha384, ecdsa-384), ipsec.conf's
/// rsasig, ecdsasig, rsa/pss.
fn is_pubkey(auth: &str) -> bool {
    let first = auth.split(['-', '/']).next().unwrap_or("");
    matches!(first, "pubkey" | "rsa" | "ecdsa" | "ed25519" | "ed448" | "rsasig" | "ecdsasig")
}

/// Round `number`'s authentication as the engine does it.
fn local_auth(draft: &mut Draft, round: &DraftRound, number: usize, ids: &[String], settings: &Settings) -> Result<LocalAuth, String> {
    let auth = round.auth.to_ascii_lowercase();
    let name = draft.name.clone();
    let which = if number == 0 { String::new() } else { format!(" (round {})", number + 1) };
    Ok(match auth.as_str() {
        "psk" | "secret" => {
            let secret = best_secret(&draft.ike_secrets, ids).ok_or_else(|| format!("connection {name}{which}: auth = psk, but no pre-shared key (secrets {{ ike-NAME {{ secret = ... }} }} / ipsec.secrets : PSK \"...\")"))?;
            LocalAuth::Psk(secret)
        }
        pubkey if is_pubkey(pubkey) => {
            let (chain, key) = local_certificate(draft, round, settings, &auth)?.ok_or_else(|| format!("connection {name}{which}: auth = pubkey, but no certificate of this end's (certs = / leftcert=)"))?;
            LocalAuth::Pubkey { chain, key }
        }
        "eap" | "eap-mschapv2" | "eap-md5" | "eap-tls" | "eap-ttls" | "eap-peap" => {
            let method = match auth.as_str() {
                "eap-mschapv2" => Some(TYPE_MSCHAPV2),
                "eap-md5" => Some(TYPE_MD5),
                "eap-tls" => Some(TYPE_TLS),
                "eap-ttls" => Some(TYPE_TTLS),
                "eap-peap" => Some(TYPE_PEAP),
                _ => None,
            };
            let identity = settings.username.clone().or(round.eap_id.clone()).filter(|id| id != "%identity" && id != "%any");
            let mut eap_ids = ids.to_vec();
            eap_ids.extend(identity.clone());
            let password = settings.password.clone().or_else(|| best_secret(&draft.eap_secrets, &eap_ids).map(|s| String::from_utf8_lossy(&s).into_owned()));
            // EAP-TLS needs a certificate; any method may take one along (the server may ask
            // for it inside PEAP or TTLS too).
            let certificate = if method.is_none_or(|m| m == TYPE_TLS) { local_certificate(draft, round, settings, &auth)? } else { None };
            match method {
                Some(TYPE_TLS) if certificate.is_none() => return Err(format!("connection {name}{which}: auth = eap-tls needs a certificate of this end's (certs = / leftcert=, or a PKCS#12)")),
                Some(TYPE_TLS) => {}
                None if certificate.is_some() => {}
                _ if password.is_none() => {
                    return Err(format!(
                        "connection {name}{which}: auth = {auth} needs a password: secrets {{ eap-NAME {{ id = USER; secret = ... }} }} (ipsec.secrets: USER : EAP \"...\"), or --vpn-password (launcher.conf vpn-password)"
                    ))
                }
                _ if identity.is_none() && round.id.is_none() => {
                    return Err(format!("connection {name}{which}: auth = {auth} needs a user name: eap_id = USER (eap_identity=), or --vpn-user (launcher.conf vpn-user)"))
                }
                _ => {}
            }
            let aaa_id = round.aaa_id.as_deref().filter(|id| *id != "%any").map(Identity::parse).transpose()?;
            LocalAuth::Eap(EapAuth { method, identity, password, certificate, aaa_id })
        }
        "eap-sim" | "eap-aka" | "eap-aka'" | "eap-radius" | "eap-gtc" | "eap-dynamic" | "eap-tnc" => {
            return Err(format!("connection {name}{which}: auth = {auth}: the engine's IKEv2 client does EAP-MSCHAPv2, EAP-MD5, EAP-TLS, EAP-PEAP and EAP-TTLS (and certificates, pre-shared keys)"));
        }
        other if other.starts_with("xauth") => return Err(format!("connection {name}: auth = {other} is IKEv1's; the engine speaks IKEv2")),
        "" => return Err(format!("connection {name}{which}: no authentication for this end (local {{ auth = pubkey | psk | eap-mschapv2 }} / leftauth=)")),
        other => return Err(format!("connection {name}{which}: auth = {other} is not a method the engine knows (pubkey, psk, eap-mschapv2, eap-md5, eap-tls, eap-peap, eap-ttls)")),
    })
}

fn vip_list(value: &str) -> Result<Vec<IpAddr>, String> {
    list(value).iter().map(|v| v.parse::<IpAddr>().map_err(|_| format!("vips = {value}: {v} is not an address (0.0.0.0 or :: for any)"))).collect()
}

// ---- swanctl.conf --------------------------------------------------------------------------

fn swanctl(text: &str, settings: &Settings) -> Result<Draft, String> {
    let root = parse_settings(text)?;
    let connections = root.section("connections").ok_or("no connections { } section")?;
    // The connection that starts (a child with start_action = start), else the first.
    let starts = |c: &&Section| c.section("children").is_some_and(|ch| ch.sections.iter().any(|s| s.get("start_action").is_some_and(|a| a.contains("start"))));
    let connection = connections.sections.iter().find(starts).or(connections.sections.first()).ok_or("connections { } holds no connection")?;
    let mut draft = Draft { name: connection.name.clone(), send_certreq: true, send_cert: true, fragmentation: true, send_remote_id: true, mobike: true, ..Draft::default() };
    draft.key_folders = vec!["private", "rsa", "ecdsa", "pkcs8"];
    for other in connections.sections.iter().filter(|c| c.name != connection.name) {
        draft.ignored.push(format!("connection {} (only {} is made)", other.name, connection.name));
    }
    let ignored_here = |key: &str| format!("{key} ({} = ...)", key);
    for (key, value, line) in &connection.values {
        let at = |e: String| format!("line {line}: {e}");
        match key.as_str() {
            "version" => match value.as_str() {
                "0" | "2" => {}
                "1" => return Err(at("version = 1: IKEv1; the engine speaks IKEv2".into())),
                other => return Err(at(format!("version = {other}: 0 or 2"))),
            },
            "remote_addrs" => draft.remotes = list(value).into_iter().filter(|r| r != "%any" && r != "%any6").collect(),
            "remote_port" => draft.port = Some(value.parse().map_err(|_| at(format!("remote_port = {value}: a port")))?),
            "proposals" => draft.ike = Some(value.clone()),
            "vips" => draft.vips = vip_list(value).map_err(at)?,
            "dpd_delay" => draft.dpd_delay = Some(duration(key, value).map_err(at)?),
            "rekey_time" => draft.rekey_time = Some(duration(key, value).map_err(at)?),
            "reauth_time" => draft.reauth_time = Some(duration(key, value).map_err(at)?),
            "fragmentation" => draft.fragmentation = value != "no",
            "mobike" => draft.mobike = boolean(key, value).map_err(at)?,
            "send_certreq" => draft.send_certreq = boolean(key, value).map_err(at)?,
            "send_cert" => draft.send_cert = value != "never",
            "local_addrs" | "local_port" => draft.ignored.push(ignored_here(key)),
            "pools" => draft.ignored.push(format!("pools = {value} (a server's)")),
            "keyingtries" => draft.ignored.push("keyingtries (the engine keeps trying, waiting longer each time)".into()),
            "encap" | "unique" | "aggressive" | "pull" | "dscp" | "dpd_timeout" | "over_time" | "rand_time" | "childless" | "if_id_in" | "if_id_out" | "mediation" | "mediated_by"
            | "mediation_peer" | "ppk_id" | "ppk_required" | "split" | "close_action" | "keyingtries_timeout" => {}
            other => draft.unknown.push(format!("{other} (line {line})")),
        }
    }
    // The authentication rounds: local / local-NAME and remote / remote-NAME.
    let rounds = |prefix: &str| connection.sections.iter().filter(|s| s.name == prefix || s.name.starts_with(&format!("{prefix}-"))).collect::<Vec<_>>();
    let (mut locals, remotes) = (rounds("local"), rounds("remote"));
    if remotes.len() > 1 {
        return Err(format!("connection {}: the server authenticates in several rounds (remote-1, remote-2, ...): the engine checks one", connection.name));
    }
    // Rounds in the order of their round = N, else as written.
    let order = |s: &Section| s.get("round").and_then(|r| r.parse::<i64>().ok());
    let positions: Vec<i64> = locals.iter().enumerate().map(|(i, s)| order(*s).unwrap_or(i as i64)).collect();
    let mut indexed: Vec<(i64, &Section)> = positions.into_iter().zip(locals.drain(..)).collect();
    indexed.sort_by_key(|(position, _)| *position);
    let mut remote_cacerts = Vec::new();
    for (number, (_, local)) in indexed.into_iter().enumerate() {
        draft.round(number);
        for (key, value, line) in &local.values {
            match key.as_str() {
                "auth" => draft.round(number).auth = value.clone(),
                "id" => draft.round(number).id = Some(value.clone()),
                "eap_id" => draft.round(number).eap_id = Some(value.clone()),
                "aaa_id" => draft.round(number).aaa_id = Some(value.clone()),
                "certs" => {
                    for name in list(value) {
                        let path = find_file(settings, &name, &["x509"]).map_err(|e| format!("line {line}: certs: {e}"))?;
                        draft.round(number).certs.push(path);
                    }
                }
                "pubkeys" => return Err(format!("line {line}: pubkeys (raw public keys): the engine authenticates with certificates")),
                "xauth_id" | "groups" | "cert_policy" | "ca_id" | "round" => {}
                other => draft.unknown.push(format!("{}.{other} (line {line})", local.name)),
            }
        }
        for cert in local.sections.iter().filter(|s| s.name.starts_with("cert")) {
            match cert.get("file") {
                Some(file) => {
                    let path = find_file(settings, file, &["x509"])?;
                    draft.round(number).certs.push(path);
                }
                None => return Err(format!("{}.{}: only certificates in files (file = ...): no smart cards", local.name, cert.name)),
            }
        }
    }
    if let Some(remote) = remotes.first() {
        for (key, value, line) in &remote.values {
            match key.as_str() {
                "auth" => draft.remote_auth = value.clone(),
                // ipsec.conf's convention taken here too: a % before the identity, not sent as
                // IDr, only held by the server's certificate (the profiles convert.rs makes).
                "id" => match value.strip_prefix('%').filter(|rest| !rest.starts_with("any")) {
                    Some(rest) => {
                        draft.send_remote_id = false;
                        draft.remote_id = Some(rest.to_string());
                    }
                    None => draft.remote_id = Some(value.clone()),
                },
                "certs" => {
                    for name in list(value) {
                        draft.remote_certs.extend(certificates(&find_file(settings, &name, &["x509"]).map_err(|e| format!("line {line}: certs: {e}"))?)?);
                    }
                }
                "cacerts" => {
                    for name in list(value) {
                        remote_cacerts.extend(certificates(&find_file(settings, &name, &["x509ca"]).map_err(|e| format!("line {line}: cacerts: {e}"))?)?);
                    }
                }
                "revocation" | "cert_policy" | "ca_id" | "groups" | "eap_id" | "round" => {}
                other => draft.unknown.push(format!("remote.{other} (line {line})")),
            }
        }
    }
    if let Some(children) = connection.section("children") {
        for child in &children.sections {
            let mut config = ChildConfig { name: child.name.clone(), local_ts: Vec::new(), remote_ts: Vec::new(), esp_proposals: default_proposals(PROTO_ESP), rekey_time: Duration::from_secs(3600) };
            for (key, value, line) in &child.values {
                let at = |e: String| format!("line {line}: {e}");
                match key.as_str() {
                    "local_ts" => config.local_ts = selectors(value).map_err(at)?,
                    "remote_ts" => config.remote_ts = selectors(value).map_err(at)?,
                    "esp_proposals" => config.esp_proposals = parse_proposals(value, PROTO_ESP, &mut draft.unsupported).map_err(at)?,
                    "ah_proposals" => return Err(at("ah_proposals: AH (the engine's IPsec is ESP)".into())),
                    "rekey_time" => config.rekey_time = duration(key, value).map_err(at)?,
                    "mode" if value == "tunnel" => {}
                    "mode" => return Err(at(format!("mode = {value}: the engine's IPsec is tunnel mode"))),
                    "updown" => draft.ignored.push(format!("children.{}.updown (a script for this computer)", child.name)),
                    "hostaccess" | "policies" | "policies_fwd_out" | "set_mark_in" | "set_mark_out" | "mark_in" | "mark_out" | "if_id_in" | "if_id_out" | "interface" | "priority" | "hw_offload" => {
                        draft.ignored.push(format!("children.{}.{key} (this computer's IPsec)", child.name))
                    }
                    "start_action" | "close_action" | "dpd_action" | "life_time" | "rand_time" | "rekey_bytes" | "life_bytes" | "rand_bytes" | "rekey_packets" | "life_packets"
                    | "rand_packets" | "inactivity" | "reqid" | "ipcomp" | "tfc_padding" | "replay_window" | "copy_df" | "copy_ecn" | "copy_dscp" | "sha256_96" | "label"
                    | "label_mode" | "per_cpu_sas" => {}
                    other => draft.unknown.push(format!("children.{}.{other} (line {line})", child.name)),
                }
            }
            draft.children.push(config);
        }
    }
    // secrets { eap-* { id, secret }, ike-* { id, secret }, private-* { file } }
    if let Some(secrets) = root.section("secrets") {
        for secret in &secrets.sections {
            let ids: Vec<String> = secret.values.iter().filter(|(k, _, _)| k.starts_with("id")).map(|(_, v, _)| v.clone()).collect();
            let value = secret.get("secret").map(secret_bytes);
            let kind = secret.name.split('-').next().unwrap_or("");
            match kind {
                "eap" | "xauth" | "ntlm" => draft.eap_secrets.extend(value.map(|v| (ids, v))),
                "ike" => draft.ike_secrets.extend(value.map(|v| (ids, v))),
                "private" | "rsa" | "ecdsa" | "pkcs8" => {
                    let file = secret.get("file").ok_or_else(|| format!("secrets.{}: no file = ...", secret.name))?;
                    let folder = if kind == "private" { "private" } else { kind };
                    let path = find_file(settings, file, &[folder])?;
                    if secret.get("secret").is_some() {
                        return Err(format!("secrets.{}: an encrypted private key; the engine takes it unencrypted (openssl pkey -in KEY -out PLAIN)", secret.name));
                    }
                    draft.keys.push(private_key(&path)?);
                }
                "pkcs12" => {
                    let file = secret.get("file").ok_or_else(|| format!("secrets.{}: no file = ...", secret.name))?;
                    let path = find_file(settings, file, &["pkcs12"])?;
                    let password = secret.get("secret").map(|s| String::from_utf8_lossy(&secret_bytes(s)).into_owned()).or(settings.password.clone()).unwrap_or_default();
                    let (chain, key, cas) = pkcs12_credentials(&read(&path)?, &password, &path.display().to_string())?;
                    draft.local_chain = chain;
                    draft.local_key = Some(key);
                    draft.pkcs12_cas.extend(cas);
                }
                "token" => return Err(format!("secrets.{}: smart cards are not supported", secret.name)),
                _ => draft.unknown.push(format!("secrets.{}", secret.name)),
            }
        }
    }
    if let Some(authorities) = root.section("authorities") {
        for authority in &authorities.sections {
            if let Some(file) = authority.get("cacert").or(authority.get("file")) {
                remote_cacerts.extend(certificates(&find_file(settings, file, &["x509ca"])?)?);
            }
        }
    }
    if remote_cacerts.is_empty() {
        remote_cacerts = every_file(settings, "x509ca", certificates).into_iter().flatten().collect();
    }
    if remote_cacerts.is_empty() {
        remote_cacerts = std::mem::take(&mut draft.pkcs12_cas);
    }
    draft.cacerts = remote_cacerts;
    Ok(draft)
}

// ---- ipsec.conf ----------------------------------------------------------------------------

fn is_any(value: Option<&String>) -> bool {
    match value.map(|v| v.trim().to_ascii_lowercase()) {
        None => true,
        Some(v) => v.is_empty() || v.starts_with("%any") || v.starts_with("%defaultroute") || v == "%config" || v == "%opportunisticgroup",
    }
}

fn ipsec_conf(text: &str, settings: &Settings) -> Result<Draft, String> {
    type Params = Vec<(String, String, usize)>;
    let mut conns: Vec<(String, Params)> = Vec::new();
    let mut cas: Vec<(String, Params)> = Vec::new();
    let mut current: Option<(char, String, Params)> = None;
    let flush = |current: &mut Option<(char, String, Params)>, conns: &mut Vec<(String, Params)>, cas: &mut Vec<(String, Params)>| {
        if let Some((kind, name, params)) = current.take() {
            match kind {
                'c' => conns.push((name, params)),
                'a' => cas.push((name, params)),
                _ => {}
            }
        }
    };
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = match raw.find('#') {
            Some(at) if !raw[..at].contains('"') => &raw[..at],
            _ => raw,
        };
        if line.trim().is_empty() {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let trimmed = line.trim();
        if !indented {
            flush(&mut current, &mut conns, &mut cas);
            let mut words = trimmed.split_whitespace();
            match (words.next(), words.next()) {
                (Some("conn"), Some(name)) => current = Some(('c', name.to_string(), Vec::new())),
                (Some("ca"), Some(name)) => current = Some(('a', name.to_string(), Vec::new())),
                (Some("config"), Some("setup")) => current = Some(('s', String::new(), Vec::new())),
                (Some("version"), _) => {}
                (Some("include"), _) => return Err(format!("line {number}: include: put what it includes into this one file")),
                _ => return Err(format!("line {number}: \"{trimmed}\": not conn NAME, ca NAME or config setup")),
            }
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!("line {number}: \"{trimmed}\" is not key=value"));
        };
        match current.as_mut() {
            Some((_, _, params)) => params.push((key.trim().to_string(), unquote(value), number)),
            None => return Err(format!("line {number}: {key}= outside a conn section")),
        }
    }
    flush(&mut current, &mut conns, &mut cas);
    let default: Params = conns.iter().find(|(n, _)| n == "%default").map(|(_, p)| p.clone()).unwrap_or_default();
    let real: Vec<&(String, Params)> = conns.iter().filter(|(n, _)| n != "%default").collect();
    let starts = |(_, p): &&&(String, Params)| p.iter().any(|(k, v, _)| k == "auto" && (v == "start" || v == "route"));
    let chosen = real.iter().find(starts).or(real.first()).ok_or("no conn section")?;
    let name = chosen.0.clone();
    // conn %default, then also= (recursively), then the conn's own: later ones win.
    let mut params: Params = default.clone();
    fn with_also(name: &str, conns: &[(String, Vec<(String, String, usize)>)], out: &mut Vec<(String, String, usize)>, depth: usize) -> Result<(), String> {
        let Some((_, own)) = conns.iter().find(|(n, _)| n == name) else { return Err(format!("also={name}: no such conn")) };
        if depth > 16 {
            return Err("also= goes around in a circle".into());
        }
        for (_, target, _) in own.iter().filter(|(k, _, _)| k == "also") {
            with_also(target, conns, out, depth + 1)?;
        }
        out.extend(own.iter().filter(|(k, _, _)| k != "also").cloned());
        Ok(())
    }
    with_also(&name, &conns, &mut params, 0)?;
    let get = |key: &str| params.iter().rev().find(|(k, _, _)| k == key).map(|(_, v, _)| v.clone());
    let mut draft = Draft { name: name.clone(), send_certreq: true, send_cert: true, fragmentation: true, send_remote_id: true, mobike: true, ..Draft::default() };
    draft.key_folders = vec!["ipsec.d/private", "private"];
    for other in real.iter().filter(|(n, _)| *n != name) {
        draft.ignored.push(format!("conn {} (only {name} is made)", other.0));
    }
    if let Some(exchange) = get("keyexchange") {
        if exchange == "ikev1" {
            return Err(format!("conn {name}: keyexchange=ikev1: IKEv1, which the engine does not speak (it speaks IKEv2)"));
        }
    }
    // Which side is this end: the one without a host of its own.
    let (left, right) = (get("left"), get("right"));
    let (local, remote) = if is_any(right.as_ref()) && !is_any(left.as_ref()) { ("right", "left") } else { ("left", "right") };
    let side = |key: &str, of: &str| get(&format!("{of}{key}"));
    let remote_host = side("", remote).filter(|h| !is_any(Some(h))).ok_or_else(|| format!("conn {name}: {remote}= names no server"))?;
    draft.remotes = list(remote_host.trim_start_matches('%'));
    if let Some(port) = side("ikeport", remote) {
        draft.port = Some(port.parse().map_err(|_| format!("{remote}ikeport={port}: a port"))?);
    }
    if let Some(ike) = get("ike") {
        draft.ike_strict = ike.trim_end().ends_with('!');
        draft.ike = Some(ike);
    }
    // Authentication: leftauth/rightauth, or authby for both.
    let authby = get("authby").unwrap_or_default().to_ascii_lowercase();
    let both = match authby.as_str() {
        "secret" | "psk" => Some("psk"),
        "pubkey" | "rsasig" | "ecdsasig" | "rsa" | "ecdsa" => Some("pubkey"),
        "" => None,
        other if other.starts_with("xauth") => return Err(format!("conn {name}: authby={other} is IKEv1's; the engine speaks IKEv2")),
        "never" => return Err(format!("conn {name}: authby=never")),
        other => return Err(format!("conn {name}: authby={other}: secret or pubkey")),
    };
    draft.round(0).auth = side("auth", local).or(both.map(String::from)).unwrap_or_else(|| "pubkey".into());
    draft.remote_auth = side("auth", remote).or(both.map(String::from)).unwrap_or_else(|| "pubkey".into());
    draft.round(0).id = side("id", local).filter(|id| !id.is_empty());
    // A second round: leftauth2, leftid2, leftcert2 (RFC 4739).
    if let Some(auth) = side("auth2", local) {
        draft.round(1).auth = auth;
        draft.round(1).id = side("id2", local).filter(|id| !id.is_empty());
        if let Some(cert) = side("cert2", local) {
            let path = find_file(settings, &cert, &["ipsec.d/certs", "certs"])?;
            draft.round(1).certs.push(path);
        }
    }
    if side("auth2", remote).is_some() {
        return Err(format!("conn {name}: {remote}auth2=: the server authenticates in two rounds; the engine checks one"));
    }
    if let Some(id) = side("id", remote) {
        // A % before the identity: not sent as IDr (the server may have others).
        match id.strip_prefix('%').filter(|rest| !rest.starts_with("any")) {
            Some(rest) => {
                draft.send_remote_id = false;
                draft.remote_id = Some(rest.to_string());
            }
            None => draft.remote_id = Some(id),
        }
    }
    // eap_identity and aaa_identity: for the round that does EAP.
    let eap_round = draft.rounds.iter().position(|r| r.auth.to_ascii_lowercase().starts_with("eap")).unwrap_or(0);
    draft.round(eap_round).eap_id = get("eap_identity").filter(|id| id != "%identity");
    draft.round(eap_round).aaa_id = get("aaa_identity");
    if let Some(cert) = side("cert", local) {
        let path = find_file(settings, &cert, &["ipsec.d/certs", "certs"])?;
        draft.round(0).certs.push(path);
    }
    if let Some(cert) = side("cert", remote) {
        draft.remote_certs.extend(certificates(&find_file(settings, &cert, &["ipsec.d/certs", "certs"])?)?);
    }
    if let Some(source) = side("sourceip", local) {
        for value in list(&source) {
            match value.to_ascii_lowercase().as_str() {
                "%config" | "%config4" | "%cfg" | "%modeconfig" | "%modecfg" => draft.vips.push(IpAddr::from([0u8, 0, 0, 0])),
                "%config6" => draft.vips.push(IpAddr::from([0u16; 8])),
                other => draft.vips.push(other.parse().map_err(|_| format!("{local}sourceip={other}: %config or an address"))?),
            }
        }
    }
    let mut child = ChildConfig { name: name.clone(), local_ts: Vec::new(), remote_ts: Vec::new(), esp_proposals: default_proposals(PROTO_ESP), rekey_time: Duration::from_secs(3600) };
    if let Some(subnet) = side("subnet", local) {
        child.local_ts = selectors(&subnet)?;
    }
    if let Some(subnet) = side("subnet", remote) {
        child.remote_ts = selectors(&subnet)?;
    }
    if let Some(esp) = get("esp") {
        let strict = esp.trim_end().ends_with('!');
        child.esp_proposals = parse_proposals(&esp, PROTO_ESP, &mut draft.unsupported)?;
        if !strict {
            child.esp_proposals.extend(default_proposals(PROTO_ESP));
        }
    }
    if get("ah").is_some() {
        return Err(format!("conn {name}: ah=: AH (the engine's IPsec is ESP)"));
    }
    match get("type").as_deref() {
        None | Some("tunnel") => {}
        Some(other) => return Err(format!("conn {name}: type={other}: the engine's IPsec is tunnel mode")),
    }
    // Lifetimes: ikelifetime (3h) and lifetime (1h), each renewed margintime (9m) before; IKE
    // SAs reauthenticate (reauth=yes) unless reauth=no.
    let margin = get("margintime").or(get("rekeymargin")).map(|v| duration("margintime", &v)).transpose()?.unwrap_or(Duration::from_secs(540));
    let ike_life = get("ikelifetime").or(get("keylife")).map(|v| duration("ikelifetime", &v)).transpose()?.unwrap_or(Duration::from_secs(3 * 3600));
    let child_life = get("lifetime").or(get("keylife")).map(|v| duration("lifetime", &v)).transpose()?.unwrap_or(Duration::from_secs(3600));
    let rekey = get("rekey").map(|v| boolean("rekey", &v)).transpose()?.unwrap_or(true);
    let reauth = get("reauth").map(|v| boolean("reauth", &v)).transpose()?.unwrap_or(true);
    let renew = |life: Duration| if rekey { life.saturating_sub(margin) } else { Duration::ZERO };
    child.rekey_time = renew(child_life);
    if reauth {
        draft.reauth_time = Some(renew(ike_life));
        draft.rekey_time = Some(Duration::ZERO);
    } else {
        draft.rekey_time = Some(renew(ike_life));
    }
    draft.children.push(child);
    if let Some(delay) = get("dpddelay") {
        draft.dpd_delay = Some(duration("dpddelay", &delay)?);
    }
    if let Some(fragmentation) = get("fragmentation") {
        draft.fragmentation = fragmentation != "no";
    }
    if let Some(mobike) = get("mobike") {
        draft.mobike = boolean("mobike", &mobike)?;
    }
    for (key, _, line) in &params {
        let base = key.strip_prefix("left").or(key.strip_prefix("right")).unwrap_or(key);
        match base {
            "updown" | "firewall" | "hostaccess" | "nexthop" | "protoport" | "sourceip6" => draft.ignored.push(format!("{key} (this computer's networking)")),
            "" | "id" | "auth" | "auth2" | "cert" | "cert2" | "sourceip" | "subnet" | "ikeport" | "ca" | "ca2" | "id2" | "groups" | "sendcert" | "cert_policy" | "rsasigkey" | "dns" | "allowany" => {}
            "keyexchange" | "auto" | "ike" | "esp" | "authby" | "eap_identity" | "aaa_identity" | "type" | "margintime" | "rekeymargin" | "ikelifetime" | "keylife" | "lifetime" | "rekey"
            | "reauth" | "rekeyfuzz" | "dpddelay" | "dpdaction" | "dpdtimeout" | "fragmentation" | "forceencaps" | "mobike" | "keyingtries" | "compress" | "closeaction" | "inactivity"
            | "installpolicy" | "mark" | "mark_in" | "mark_out" | "reqid" | "replay_window" | "tfc" | "aggressive" | "ikedscp" | "xauth" | "xauth_identity" | "modeconfig"
            | "uniqueids" | "also" | "pfs" | "pfsgroup" | "keyingtries_timeout" | "if_id_in" | "if_id_out" | "sha256_96" => {}
            "ah" => {}
            _ => draft.unknown.push(format!("{key} (line {line})")),
        }
    }
    // ca sections, and ipsec.d/cacerts.
    let wanted_ca = side("ca", remote).filter(|ca| ca != "%same");
    for (_, ca) in &cas {
        if let Some((_, file, _)) = ca.iter().find(|(k, _, _)| k == "cacert") {
            draft.cacerts.extend(certificates(&find_file(settings, file, &["ipsec.d/cacerts", "cacerts"])?)?);
        }
    }
    if draft.cacerts.is_empty() {
        for folder in ["ipsec.d/cacerts", "cacerts"] {
            draft.cacerts.extend(every_file(settings, folder, certificates).into_iter().flatten());
        }
    }
    if let Some(ca) = wanted_ca {
        let pattern = x509::parse_dn(&ca).map_err(|e| format!("{remote}ca={ca}: {e}"))?;
        draft.cacerts.retain(|der| x509::Certificate::read(der).is_some_and(|c| x509::dn_matches(&c.subject, &pattern)));
        if draft.cacerts.is_empty() {
            return Err(format!("{remote}ca={ca}: no CA certificate of that name (ipsec.d/cacerts)"));
        }
    }
    secrets_file(settings, &mut draft)?;
    Ok(draft)
}

/// ipsec.secrets beside ipsec.conf (NAME.secrets beside NAME.conf first): [ids] : TYPE value.
fn secrets_file(settings: &Settings, draft: &mut Draft) -> Result<(), String> {
    let Some(path) = settings.path.as_ref() else { return Ok(()) };
    let candidates = [path.with_extension("secrets"), path.parent().unwrap_or(Path::new(".")).join("ipsec.secrets")];
    let Some(file) = candidates.iter().find(|p| p.is_file()) else { return Ok(()) };
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |e: &str| format!("{} line {}: {e}", file.display(), index + 1);
        let Some((ids, rest)) = line.split_once(':') else {
            if line.starts_with("include") {
                return Err(at("include: put what it includes into this one file"));
            }
            return Err(at("not [ids] : TYPE secret"));
        };
        let ids: Vec<String> = ids.split_whitespace().map(|s| s.trim_matches('"').to_string()).collect();
        let rest = rest.trim();
        let (kind, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let value = value.trim();
        match kind.to_ascii_uppercase().as_str() {
            "PSK" => draft.ike_secrets.push((ids, secret_bytes(value))),
            "EAP" | "XAUTH" | "NTLM" => draft.eap_secrets.push((ids, secret_bytes(value))),
            "RSA" | "ECDSA" | "PKCS8" | "BLISS" => {
                let mut words = value.split_whitespace();
                let file_name = unquote(words.next().unwrap_or(""));
                if words.next().is_some() {
                    return Err(at("an encrypted private key; the engine takes it unencrypted (openssl pkey -in KEY -out PLAIN)"));
                }
                let key_path = find_file(settings, &file_name, &["ipsec.d/private", "private"]).map_err(|e| at(&e))?;
                draft.local_key = Some(private_key(&key_path).map_err(|e| at(&e))?);
            }
            "P12" => {
                let mut words = value.splitn(2, char::is_whitespace);
                let file_name = unquote(words.next().unwrap_or(""));
                let password = words.next().map(|p| String::from_utf8_lossy(&secret_bytes(p.trim())).into_owned()).or(settings.password.clone()).unwrap_or_default();
                let path = find_file(settings, &file_name, &["ipsec.d/private", "private", "ipsec.d/certs"]).map_err(|e| at(&e))?;
                let (chain, key, cas) = pkcs12_credentials(&read(&path).map_err(|e| at(&e))?, &password, &path.display().to_string()).map_err(|e| at(&e))?;
                draft.local_chain = chain;
                draft.local_key = Some(key);
                if draft.cacerts.is_empty() {
                    draft.cacerts = cas;
                }
            }
            "PIN" => return Err(at("PIN: smart cards are not supported")),
            other => return Err(at(&format!("{other}: not PSK, EAP, RSA or ECDSA"))),
        }
    }
    Ok(())
}

// ---- profiles: strongSwan's Android app (.sswan), Apple's (.mobileconfig) ---------------------

/// The road warrior both kinds of profile describe: a virtual IPv4 and IPv6 address, everything
/// through the tunnel unless the profile names networks.
fn road_warrior(name: &str, remote: &str) -> Draft {
    Draft {
        name: name.to_string(),
        remotes: vec![remote.to_string()],
        send_certreq: true,
        send_cert: true,
        fragmentation: true,
        send_remote_id: true,
        mobike: true,
        vips: vec![IpAddr::from([0u8, 0, 0, 0]), IpAddr::from([0u16; 8])],
        ..Draft::default()
    }
}

fn whole_tunnel() -> Vec<Selector> {
    vec![Selector::any(false), Selector::any(true)]
}

/// A certificate as a profile carries it: DER, or PEM.
fn certificate_bytes(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        return CertificateDer::pem_slice_iter(bytes).filter_map(Result::ok).map(|c| c.to_vec()).collect();
    }
    vec![bytes.to_vec()]
}

/// strongSwan's Android app profile (docs.strongswan.org, "Android VPN Client Profiles"):
/// type, remote { addr, port, id, cert, certreq }, local { id, eap_id, p12 }, ike-proposal,
/// esp-proposal, dns-servers, mtu, split-tunneling { subnets }. Its PKCS#12's password (and an
/// EAP password) are not in it: --vpn-password.
fn sswan(text: &str, settings: &Settings) -> Result<Draft, String> {
    let profile: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not a .sswan profile (JSON): {e}"))?;
    let field = |path: &[&str]| path.iter().try_fold(&profile, |v, key| v.get(key)).and_then(|v| v.as_str()).map(str::to_string);
    let name = field(&["name"]).unwrap_or_else(|| "profile".into());
    let kind = field(&["type"]).unwrap_or_default();
    let remote = field(&["remote", "addr"]).ok_or("the profile has no remote.addr (the server)")?;
    let mut draft = road_warrior(&name, &remote);
    // The app's types: its rounds.
    let auths: &[&str] = match kind.as_str() {
        "ikev2-cert" => &["pubkey"],
        "ikev2-eap" => &["eap"],
        "ikev2-cert-eap" => &["pubkey", "eap"],
        "ikev2-eap-tls" => &["eap-tls"],
        "ikev2-byod-eap" => return Err(format!("type {kind}: EAP-TNC (a health check of this device), which the engine does not do")),
        other => return Err(format!("type {other}: not an IKEv2 profile type (ikev2-cert, ikev2-eap, ikev2-cert-eap, ikev2-eap-tls)")),
    };
    for (number, auth) in auths.iter().enumerate() {
        draft.round(number).auth = auth.to_string();
    }
    draft.remote_auth = "pubkey".into();
    if let Some(port) = profile.get("remote").and_then(|r| r.get("port")) {
        draft.port = Some(port.as_u64().or_else(|| port.as_str().and_then(|p| p.parse().ok())).filter(|p| *p > 0 && *p < 65536).ok_or("remote.port is not a port")? as u16);
    }
    draft.remote_id = field(&["remote", "id"]);
    if let Some(certreq) = profile.get("remote").and_then(|r| r.get("certreq")).and_then(|c| c.as_bool()) {
        draft.send_certreq = certreq;
    }
    if let Some(cert) = field(&["remote", "cert"]) {
        let bytes = base64_decode(&cert.replace(['\n', '\r', ' '], "")).ok_or("remote.cert is not base64")?;
        for der in certificate_bytes(&bytes) {
            let parsed = x509::Certificate::read(&der).ok_or("remote.cert is not a certificate")?;
            // A CA's is trusted; the server's own is the one it must have.
            if parsed.ca || parsed.subject == parsed.issuer { draft.cacerts.push(der) } else { draft.remote_certs.push(der) }
        }
    }
    for round in &mut draft.rounds {
        round.id = field(&["local", "id"]);
    }
    // The user name: for the EAP round (also EAP-TLS's identity); a second round (after the
    // certificate) is done as that user.
    if let Some(number) = draft.rounds.iter().position(|r| r.auth.starts_with("eap")) {
        draft.rounds[number].eap_id = field(&["local", "eap_id"]);
        if number > 0 {
            draft.rounds[number].id = None;
        }
    }
    if let Some(p12) = field(&["local", "p12"]) {
        let bytes = base64_decode(&p12.replace(['\n', '\r', ' '], "")).ok_or("local.p12 is not base64")?;
        let (chain, key, cas) = pkcs12_credentials(&bytes, settings.password.as_deref().unwrap_or(""), "local.p12")?;
        draft.local_chain = chain;
        draft.local_key = Some(key);
        if draft.cacerts.is_empty() && draft.remote_certs.is_empty() {
            draft.cacerts = cas;
        }
    }
    draft.ike = field(&["ike-proposal"]);
    draft.ike_strict = true;
    let mut child = ChildConfig { name: name.clone(), local_ts: Vec::new(), remote_ts: whole_tunnel(), esp_proposals: default_proposals(PROTO_ESP), rekey_time: Duration::from_secs(3600) };
    if let Some(esp) = field(&["esp-proposal"]) {
        child.esp_proposals = parse_proposals(&esp, PROTO_ESP, &mut draft.unsupported)?;
    }
    if let Some(subnets) = field(&["split-tunneling", "subnets"]) {
        child.remote_ts = selectors(&subnets.split_whitespace().collect::<Vec<_>>().join(","))?;
    }
    if field(&["split-tunneling", "excluded"]).is_some() {
        draft.ignored.push("split-tunneling.excluded (networks left out of the tunnel: the engine sends only the server's networks into it, and nothing around it)".into());
    }
    draft.children.push(child);
    if let Some(dns) = field(&["dns-servers"]) {
        draft.dns = dns.split_whitespace().map(|d| d.parse().map_err(|_| format!("dns-servers: {d} is not an address"))).collect::<Result<_, _>>()?;
    }
    draft.mtu = profile.get("mtu").and_then(|m| m.as_u64()).map(|m| m as usize);
    if let Some(object) = profile.as_object() {
        for key in object.keys() {
            match key.as_str() {
                "uuid" | "name" | "type" | "remote" | "local" | "ike-proposal" | "esp-proposal" | "dns-servers" | "mtu" | "split-tunneling" | "nat-keepalive" | "flags" => {}
                "proxy" | "apps" | "excluded-apps" | "selected-apps" | "selected-apps-list" => draft.ignored.push(format!("{key} (this phone's settings)")),
                other => draft.unknown.push(other.to_string()),
            }
        }
    }
    Ok(draft)
}

/// Apple's algorithm names as strongSwan's keywords.
fn apple_proposal(parameters: Option<&plist::Value>, ike: bool, pfs: bool) -> Result<String, String> {
    let get = |key: &str| parameters.and_then(|p| p.str(key)).map(str::to_string);
    let encryption = match get("EncryptionAlgorithm").as_deref().unwrap_or("AES-256") {
        "3DES" => "3des",
        "AES-128" => "aes128",
        "AES-256" => "aes256",
        "AES-128-GCM" => "aes128gcm16",
        "AES-256-GCM" => "aes256gcm16",
        "ChaCha20Poly1305" => "chacha20poly1305",
        other => return Err(format!("EncryptionAlgorithm {other}: not one the engine has (AES-128/256 and their GCM, ChaCha20Poly1305, 3DES)")),
    };
    let aead = encryption.contains("gcm") || encryption.starts_with("chacha");
    let integrity = match get("IntegrityAlgorithm").as_deref().unwrap_or("SHA2-256") {
        "SHA1-96" => "sha1",
        "SHA2-256" => "sha256",
        "SHA2-384" => "sha384",
        "SHA2-512" => "sha512",
        other => return Err(format!("IntegrityAlgorithm {other}: not one the engine has (SHA1-96, SHA2-256/384/512)")),
    };
    let group = parameters.and_then(|p| p.int("DiffieHellmanGroup")).unwrap_or(14);
    let group = match group {
        2 => "modp1024",
        5 => "modp1536",
        14 => "modp2048",
        15 => "modp3072",
        16 => "modp4096",
        17 => "modp6144",
        18 => "modp8192",
        19 => "ecp256",
        20 => "ecp384",
        31 => "curve25519",
        other => return Err(format!("DiffieHellmanGroup {other}: not one the engine has (2, 5, 14 to 20, 31)")),
    };
    Ok(match (ike, aead) {
        (true, _) => format!("{encryption}-{integrity}-{group}"),
        (false, true) if pfs => format!("{encryption}-{group}"),
        (false, true) => encryption.to_string(),
        (false, false) if pfs => format!("{encryption}-{integrity}-{group}"),
        (false, false) => format!("{encryption}-{integrity}"),
    })
}

/// Apple's configuration profile with a com.apple.vpn.managed payload of VPNType IKEv2:
/// RemoteAddress, RemoteIdentifier, LocalIdentifier, AuthenticationMethod (SharedSecret,
/// Certificate with PayloadCertificateUUID's PKCS#12, or None), ExtendedAuthEnabled (EAP with
/// AuthName, AuthPassword), the SA parameters, DeadPeerDetectionRate, EnablePFS; the profile's
/// root and PEM certificate payloads are the CAs.
fn mobileconfig(text: &str, settings: &Settings) -> Result<Draft, String> {
    let profile = crate::vpn::plist::parse(text).map_err(|e| format!("not a configuration profile Apple's way (a property list): {e}"))?;
    let payloads = profile.array("PayloadContent");
    let vpn = payloads.iter().find(|p| p.str("PayloadType") == Some("com.apple.vpn.managed") || p.get("IKEv2").is_some()).ok_or("the profile has no VPN payload (com.apple.vpn.managed)")?;
    match vpn.str("VPNType") {
        None | Some("IKEv2") => {}
        Some("IPSec") => return Err("VPNType IPSec: Cisco IPSec, IKEv1; the engine speaks IKEv2".into()),
        Some(other) => return Err(format!("VPNType {other}: the engine's profiles are IKEv2")),
    }
    let ike = vpn.get("IKEv2").ok_or("the VPN payload has no IKEv2 dictionary")?;
    let remote = ike.str("RemoteAddress").ok_or("IKEv2 has no RemoteAddress")?;
    let name = vpn.str("UserDefinedName").or(vpn.str("PayloadDisplayName")).unwrap_or("profile");
    let mut draft = road_warrior(name, remote);
    draft.remote_id = ike.str("RemoteIdentifier").map(str::to_string);
    draft.round(0).id = ike.str("LocalIdentifier").filter(|id| !id.is_empty()).map(str::to_string);
    let eap = ike.int("ExtendedAuthEnabled").unwrap_or(0) != 0;
    let method = ike.str("AuthenticationMethod").unwrap_or("None");
    let identity_certificate = |draft: &mut Draft| -> Result<(), String> {
        let uuid = ike.str("PayloadCertificateUUID").ok_or("AuthenticationMethod Certificate, but no PayloadCertificateUUID")?;
        let identity = payloads.iter().find(|p| p.str("PayloadUUID") == Some(uuid)).ok_or_else(|| format!("no payload {uuid} (the PayloadCertificateUUID)"))?;
        let bytes = identity.data("PayloadContent").ok_or("the certificate payload has no PayloadContent")?;
        let password = identity.str("Password").map(str::to_string).or(settings.password.clone()).unwrap_or_default();
        let (chain, key, cas) = pkcs12_credentials(bytes, &password, "the profile's identity certificate")?;
        draft.local_chain = chain;
        draft.local_key = Some(key);
        draft.pkcs12_cas = cas;
        Ok(())
    };
    match (method, eap) {
        ("SharedSecret", false) => {
            let secret = ike.str("SharedSecret").ok_or("AuthenticationMethod SharedSecret, but no SharedSecret")?;
            draft.round(0).auth = "psk".into();
            draft.remote_auth = "psk".into();
            draft.ike_secrets.push((Vec::new(), secret.as_bytes().to_vec()));
        }
        ("Certificate", false) => {
            identity_certificate(&mut draft)?;
            draft.round(0).auth = "pubkey".into();
            draft.remote_auth = "pubkey".into();
        }
        // Apple's EAP with the identity certificate: EAP-TLS.
        ("Certificate", true) => {
            identity_certificate(&mut draft)?;
            draft.round(0).auth = "eap-tls".into();
            draft.round(0).eap_id = ike.str("AuthName").map(str::to_string);
            draft.remote_auth = "pubkey".into();
        }
        ("None", true) => {
            draft.round(0).auth = "eap".into();
            draft.remote_auth = "pubkey".into();
            draft.round(0).eap_id = ike.str("AuthName").map(str::to_string);
            if let Some(password) = ike.str("AuthPassword") {
                draft.eap_secrets.push((Vec::new(), password.as_bytes().to_vec()));
            }
        }
        (_, true) => return Err(format!("AuthenticationMethod {method} with ExtendedAuthEnabled: Apple's EAP goes with Certificate (EAP-TLS) or None")),
        (other, false) => return Err(format!("AuthenticationMethod {other}: SharedSecret, Certificate, or None with ExtendedAuthEnabled")),
    }
    for payload in payloads {
        if let (Some(kind), Some(content)) = (payload.str("PayloadType"), payload.data("PayloadContent")) {
            if matches!(kind, "com.apple.security.root" | "com.apple.security.pem" | "com.apple.security.pkcs1") {
                draft.cacerts.extend(certificate_bytes(content));
            }
        }
    }
    if draft.cacerts.is_empty() {
        draft.cacerts = std::mem::take(&mut draft.pkcs12_cas);
    }
    let pfs = ike.int("EnablePFS").unwrap_or(0) != 0;
    draft.ike = Some(apple_proposal(ike.get("IKESecurityAssociationParameters"), true, false)?);
    draft.ike_strict = true;
    let child_parameters = ike.get("ChildSecurityAssociationParameters");
    let mut child = ChildConfig { name: name.to_string(), local_ts: Vec::new(), remote_ts: whole_tunnel(), esp_proposals: Vec::new(), rekey_time: Duration::from_secs(3600) };
    child.esp_proposals = parse_proposals(&apple_proposal(child_parameters, false, pfs)?, PROTO_ESP, &mut draft.unsupported)?;
    let minutes = |p: Option<&plist::Value>| p.and_then(|p| p.int("LifeTimeInMinutes")).map(|m| Duration::from_secs(m.max(1) as u64 * 60));
    // (Apple's lifetimes are the SAs' lives: rekeyed a tenth before.)
    if let Some(life) = minutes(ike.get("IKESecurityAssociationParameters")) {
        draft.rekey_time = Some(life.mul_f64(0.9));
    }
    child.rekey_time = minutes(child_parameters).unwrap_or(Duration::from_secs(1440 * 60)).mul_f64(0.9);
    draft.children.push(child);
    draft.dpd_delay = Some(match ike.str("DeadPeerDetectionRate").unwrap_or("Medium") {
        "None" => Duration::ZERO,
        "Low" => Duration::from_secs(30 * 60),
        "High" => Duration::from_secs(60),
        _ => Duration::from_secs(10 * 60),
    });
    if let Some(dns) = vpn.get("DNS") {
        for server in dns.array("ServerAddresses") {
            if let plist::Value::String(address) = server {
                draft.dns.push(address.parse().map_err(|_| format!("DNS ServerAddresses: {address} is not an address"))?);
            }
        }
    }
    if vpn.get("Proxies").is_some() {
        draft.ignored.push("Proxies (this device's settings)".into());
    }
    Ok(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::ikev2::crypto::{ENCR_AES_CBC, MODP_2048, TYPE_ENCR, TYPE_KE};

    fn settings_in(dir: &Path, name: &str, text: &str) -> Settings {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        Settings { text: text.into(), path: Some(path), ..Settings::default() }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("collabo-ikev2-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn swanctl_eap_road_warrior() {
        let dir = scratch("eap");
        let text = r#"
# a road warrior with a user name and password
connections {
    home {
        remote_addrs = vpn.example.com
        vips = 0.0.0.0, ::
        proposals = aes256-sha256-modp2048, curve448-aes128
        local {
            auth = eap-mschapv2
            eap_id = alice
        }
        remote {
            auth = pubkey
            id = @vpn.example.com
        }
        children {
            home {
                remote_ts = 0.0.0.0/0, ::/0
                esp_proposals = aes128gcm16
                updown = /usr/local/bin/updown.sh
                start_action = start
            }
        }
        local_port = 4501
    }
}
secrets {
    eap-alice {
        id = alice
        secret = "pass # word"
    }
}
"#;
        let config = parse(text, &settings_in(&dir, "swanctl.conf", text)).unwrap();
        assert_eq!(config.name, "home");
        assert_eq!(config.remotes, ["vpn.example.com"]);
        assert_eq!(config.port, 500);
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Eap(EapAuth { method: Some(TYPE_MSCHAPV2), identity: Some(id), password: Some(password), .. }) if id == "alice" && password == "pass # word"));
        assert_eq!(config.remote_id, Some(Identity::Fqdn("vpn.example.com".into())));
        assert_eq!(config.vips.len(), 2);
        assert_eq!(config.children[0].remote_ts.len(), 2);
        let first = &config.ike_proposals[0];
        assert_eq!(first.first(TYPE_ENCR).unwrap().id, ENCR_AES_CBC);
        assert_eq!(first.first(TYPE_KE).unwrap().id, MODP_2048);
        assert!(config.unsupported.iter().any(|u| u.contains("curve448")), "{:?}", config.unsupported);
        assert!(config.ignored.iter().any(|i| i.contains("updown")));
        assert!(config.ignored.iter().any(|i| i.contains("local_port")));
        // No password anywhere: the error says where one goes.
        let bare = text.replace("secret = \"pass # word\"", "");
        let error = parse(&bare, &settings_in(&dir, "swanctl.conf", &bare)).err().unwrap();
        assert!(error.contains("needs a password"), "{error}");
        // ...and the engine's option gives it.
        let mut settings = settings_in(&dir, "swanctl.conf", &bare);
        settings.password = Some("pw".into());
        assert!(parse(&bare, &settings).is_ok());
    }

    #[test]
    fn swanctl_rounds_and_eap_tls() {
        let dir = scratch("rounds");
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["client.example.com".to_string()]).unwrap().self_signed(&key).unwrap();
        std::fs::create_dir_all(dir.join("x509")).unwrap();
        std::fs::create_dir_all(dir.join("private")).unwrap();
        std::fs::write(dir.join("x509/client.pem"), certificate.pem()).unwrap();
        std::fs::write(dir.join("private/client.key"), key.serialize_pem()).unwrap();
        // Written second-round first: `round` puts them in order.
        let text = r#"
connections {
    office {
        remote_addrs = vpn.example.com
        vips = 0.0.0.0
        mobike = no
        local-user {
            round = 2
            auth = eap-peap
            eap_id = alice
            aaa_id = radius.example.com
        }
        local-machine {
            round = 1
            auth = rsa-2048-sha256
            certs = client.pem
        }
        remote {
            auth = pubkey-sha384
        }
    }
}
secrets {
    eap-alice {
        id = alice
        secret = pw
    }
}
"#;
        let config = parse(text, &settings_in(&dir, "swanctl.conf", text)).unwrap();
        assert!(!config.mobike);
        assert!(matches!(&config.remote_auth, RemoteAuth::Pubkey));
        assert!(matches!(&config.rounds[..], [Round { auth: LocalAuth::Pubkey { .. }, id: None }, Round { auth: LocalAuth::Eap(EapAuth { method: Some(TYPE_PEAP), certificate: None, .. }), .. }]));
        let LocalAuth::Eap(eap) = &config.rounds[1].auth else { unreachable!() };
        assert_eq!((eap.identity.as_deref(), eap.password.as_deref()), (Some("alice"), Some("pw")));
        assert_eq!(eap.aaa_id, Some(Identity::Fqdn("radius.example.com".into())));
        // EAP-TLS: the certificate goes into EAP; without one it cannot start.
        let tls = "connections {\n office {\n remote_addrs = vpn.example.com\n vips = 0.0.0.0\n local {\n auth = eap-tls\n certs = client.pem\n }\n }\n}\n";
        let config = parse(tls, &settings_in(&dir, "swanctl.conf", tls)).unwrap();
        assert!(matches!(&config.rounds[..], [Round { auth: LocalAuth::Eap(EapAuth { method: Some(TYPE_TLS), certificate: Some((chain, _)), password: None, .. }), .. }] if chain.len() == 1));
        assert_eq!(config.rounds[0].auth.describe(), "EAP-TLS");
        let bare = tls.replace(" certs = client.pem\n", "");
        let error = parse(&bare, &settings_in(&dir, "swanctl.conf", &bare)).err().unwrap();
        assert!(error.contains("eap-tls needs a certificate"), "{error}");
        // The server in several rounds, EAP-SIM: said.
        let two = text.replace("        remote {", "        remote-2 {\n            auth = eap-md5\n        }\n        remote {");
        assert!(parse(&two, &settings_in(&dir, "swanctl.conf", &two)).err().unwrap().contains("several rounds"));
        let sim = text.replace("auth = eap-peap", "auth = eap-sim");
        assert!(parse(&sim, &settings_in(&dir, "swanctl.conf", &sim)).err().unwrap().contains("eap-sim"));
    }

    #[test]
    fn ipsec_conf_with_secrets_and_psk() {
        let dir = scratch("ipsec");
        std::fs::write(dir.join("ipsec.secrets"), ": PSK \"shared secret\"\n").unwrap();
        let text = "config setup\n    uniqueids=no\n\nconn %default\n    keyexchange=ikev2\n    ike=aes256-sha256-modp2048!\n\nconn office\n    left=%defaultroute\n    leftsourceip=%config\n    leftauth=psk\n    right=203.0.113.5\n    rightid=%office.example.com\n    rightauth=psk\n    rightsubnet=10.1.0.0/16,10.2.0.0/16\n    auto=start\n    leftupdown=/bin/true\n";
        let config = parse(text, &settings_in(&dir, "ipsec.conf", text)).unwrap();
        assert_eq!(config.remotes, ["203.0.113.5"]);
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Psk(secret) if secret == b"shared secret"));
        assert!(matches!(&config.remote_auth, RemoteAuth::Psk(_)));
        assert_eq!(config.remote_id, Some(Identity::Fqdn("office.example.com".into())));
        assert!(!config.send_remote_id);
        assert_eq!(config.ike_proposals.len(), 1, "strict: no defaults after");
        assert_eq!(config.children[0].remote_ts.len(), 2);
        assert_eq!(config.reauth_time, Duration::from_secs(3 * 3600 - 540));
        assert!(config.ignored.iter().any(|i| i.contains("leftupdown")));
        let v1 = text.replace("keyexchange=ikev2", "keyexchange=ikev1");
        assert!(parse(&v1, &settings_in(&dir, "ipsec.conf", &v1)).err().unwrap().contains("IKEv1"));
    }

    #[test]
    fn selectors_and_values() {
        let ts = selector("10.0.0.0/8[tcp/80]").unwrap().unwrap();
        assert_eq!((ts.protocol, ts.ports), (6, (80, 80)));
        assert!(selector("dynamic").unwrap().is_none());
        let range = selector("10.0.0.1-10.0.0.9").unwrap().unwrap();
        assert_eq!(range.end, "10.0.0.9".parse::<IpAddr>().unwrap());
        assert_eq!(duration("x", "10m").unwrap(), Duration::from_secs(600));
        assert_eq!(secret_bytes("0x414243"), b"ABC");
        assert_eq!(secret_bytes("0sQUJD"), b"ABC");
        assert!(parse_settings("a {\n b = c\n").is_err());
        let tree = parse_settings("a { b = \"x { y } # z\" }\nc = d").unwrap();
        assert_eq!(tree.section("a").unwrap().get("b"), Some("x { y } # z"));
        assert_eq!(tree.get("c"), Some("d"));
    }

    #[test]
    fn sswan_profiles() {
        let ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut ca = ca;
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let text = format!(
            r#"{{"uuid": "x", "name": "Office", "type": "ikev2-eap", "remote": {{"addr": "vpn.example.com", "cert": "{}"}},
                "local": {{"eap_id": "alice"}}, "esp-proposal": "aes256gcm16", "split-tunneling": {{"subnets": "10.0.0.0/8 192.168.0.0/16"}},
                "dns-servers": "10.0.0.53", "mtu": 1300}}"#,
            crate::vpn::base64_encode(ca.der())
        );
        let settings = Settings { text: text.clone(), password: Some("pw".into()), ..Settings::default() };
        let config = parse(&text, &settings).unwrap();
        assert_eq!(config.remotes, ["vpn.example.com"]);
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Eap(EapAuth { method: None, identity: Some(id), password: Some(password), .. }) if id == "alice" && password == "pw"));
        assert_eq!(config.cacerts.len(), 1);
        assert!(config.remote_certs.is_empty());
        assert_eq!(config.children[0].remote_ts.len(), 2);
        assert_eq!(config.children[0].esp_proposals[0].describe(), "AES_GCM_16_256/NO_EXT_SEQ");
        assert_eq!(config.dns, vec!["10.0.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!((config.mtu, config.vips.len()), (Some(1300), 2));
        // A certificate profile: its PKCS#12, opened with --vpn-password.
        let p12 = crate::vpn::base64_encode(include_bytes!("../testdata/modern.p12"));
        let text = format!(r#"{{"type": "ikev2-cert", "remote": {{"addr": "203.0.113.9"}}, "local": {{"p12": "{p12}"}}}}"#);
        let mut settings = Settings { text: text.clone(), password: Some("p12 pass".into()), ..Settings::default() };
        let config = parse(&text, &settings).unwrap();
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Pubkey { chain, .. } if chain.len() == 1));
        assert_eq!(config.children[0].remote_ts, whole_tunnel());
        settings.password = None;
        assert!(parse(&text, &settings).err().unwrap().contains("has a password: give it"));
        // A certificate, then EAP as the user (two rounds, RFC 4739); EAP-TLS with the PKCS#12.
        let both = text.replace("ikev2-cert", "ikev2-cert-eap").replace(r#""local": {"#, r#""local": {"eap_id": "alice", "#);
        settings.password = Some("p12 pass".into());
        let config = parse(&both, &settings).unwrap();
        assert_eq!(config.rounds.len(), 2);
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Pubkey { .. }) && config.rounds[0].id.is_none());
        assert!(matches!(&config.rounds[1].auth, LocalAuth::Eap(EapAuth { method: None, identity: Some(id), certificate: None, .. }) if id == "alice"));
        let tls = text.replace("ikev2-cert", "ikev2-eap-tls");
        let config = parse(&tls, &settings).unwrap();
        assert!(matches!(&config.rounds[..], [Round { auth: LocalAuth::Eap(EapAuth { method: Some(TYPE_TLS), certificate: Some(_), .. }), .. }]));
        assert!(parse(&text.replace("ikev2-cert", "ikev2-byod-eap"), &settings).err().unwrap().contains("EAP-TNC"));
    }

    #[test]
    fn mobileconfig_profiles() {
        let p12 = crate::vpn::base64_encode(include_bytes!("../testdata/modern.p12"));
        let text = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>PayloadContent</key><array>
  <dict>
    <key>PayloadType</key><string>com.apple.vpn.managed</string>
    <key>VPNType</key><string>IKEv2</string>
    <key>UserDefinedName</key><string>Office</string>
    <key>IKEv2</key><dict>
      <key>RemoteAddress</key><string>vpn.example.com</string>
      <key>RemoteIdentifier</key><string>vpn.example.com</string>
      <key>LocalIdentifier</key><string>client.example.com</string>
      <key>AuthenticationMethod</key><string>Certificate</string>
      <key>ExtendedAuthEnabled</key><integer>0</integer>
      <key>PayloadCertificateUUID</key><string>ID-1</string>
      <key>IKESecurityAssociationParameters</key><dict>
        <key>EncryptionAlgorithm</key><string>AES-256-GCM</string><key>IntegrityAlgorithm</key><string>SHA2-384</string>
        <key>DiffieHellmanGroup</key><integer>20</integer><key>LifeTimeInMinutes</key><integer>60</integer></dict>
      <key>ChildSecurityAssociationParameters</key><dict>
        <key>EncryptionAlgorithm</key><string>AES-128-GCM</string><key>DiffieHellmanGroup</key><integer>19</integer></dict>
      <key>EnablePFS</key><integer>1</integer>
      <key>DeadPeerDetectionRate</key><string>High</string>
    </dict>
  </dict>
  <dict>
    <key>PayloadType</key><string>com.apple.security.pkcs12</string>
    <key>PayloadUUID</key><string>ID-1</string>
    <key>Password</key><string>p12 pass</string>
    <key>PayloadContent</key><data>{p12}</data>
  </dict>
</array></dict></plist>"#
        );
        let settings = Settings { text: text.clone(), ..Settings::default() };
        let config = parse(&text, &settings).unwrap();
        assert_eq!(config.name, "Office");
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Pubkey { .. }));
        assert_eq!(config.remote_id, Some(Identity::Fqdn("vpn.example.com".into())));
        assert_eq!(config.rounds[0].id, Some(Identity::Fqdn("client.example.com".into())));
        assert_eq!(config.ike_proposals.len(), 1);
        assert_eq!(config.ike_proposals[0].describe(), "AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384");
        assert_eq!(config.children[0].esp_proposals[0].describe(), "AES_GCM_16_128/ECP_256/NO_EXT_SEQ");
        assert_eq!(config.rekey_time, Duration::from_secs(54 * 60));
        assert_eq!(config.dpd_delay, Duration::from_secs(60));
        // EAP: no certificate of this end's, the name and password in the profile.
        let eap = text
            .replace("<key>AuthenticationMethod</key><string>Certificate</string>", "<key>AuthenticationMethod</key><string>None</string><key>AuthName</key><string>bob</string><key>AuthPassword</key><string>pw</string>")
            .replace("<key>ExtendedAuthEnabled</key><integer>0</integer>", "<key>ExtendedAuthEnabled</key><integer>1</integer>");
        let config = parse(&eap, &Settings { text: eap.clone(), ..Settings::default() }).unwrap();
        assert!(matches!(&config.rounds[0].auth, LocalAuth::Eap(EapAuth { identity: Some(id), password: Some(password), .. }) if id == "bob" && password == "pw"));
        let cisco = text.replace("<string>IKEv2</string>", "<string>IPSec</string>");
        assert!(parse(&cisco, &Settings::default()).err().unwrap().contains("IKEv1"));
    }
}
