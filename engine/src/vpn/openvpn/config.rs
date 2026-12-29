//! An OpenVPN client configuration (.ovpn) as openvpn(8) reads it (options.c): one directive a
//! line (`#` and `;` comments, "quotes" and \ escapes), files given inline as <ca>…</ca>, and
//! <connection> blocks as more remotes.
//!
//! The options that run programs or change this computer (up, down, route-up, script-security,
//! setenv, …) have no meaning for the engine's tunnel: they are listed back (`ignored`) and never
//! run. Options for this computer's own interface (persist-tun, dev-node, …) are accepted and have
//! nothing to do. A pkcs12 file (or inline <pkcs12>) gives the certificate, key and CAs, its
//! password from `askpass FILE`. What cannot be done here fails clearly: `dev tap` (layer 2),
//! `fragment`, PKCS#11, an encrypted PEM private key.
use std::net::IpAddr;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::crypto::{self, Cipher, Digest, Framing, Key2};
use crate::vpn::{Cidr, Settings};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Proto {
    Udp,
    Tcp,
}

#[derive(Clone, Debug)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub proto: Proto,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum NameCheck {
    /// The whole subject, as OpenVPN prints it ("C=US, O=Example, CN=server").
    Subject,
    /// The common name.
    Name,
    NamePrefix,
}

pub enum ControlWrap {
    None,
    Auth(Key2, Option<u8>),
    Crypt(Key2),
    /// tls-crypt-v2: the client key, and the wrapped key the server unwraps.
    CryptV2(Key2, Vec<u8>),
}

pub struct Config {
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    pub ca: Vec<CertificateDer<'static>>,
    pub cert: Vec<CertificateDer<'static>>,
    pub key: Option<PrivateKeyDer<'static>>,
    pub wrap: ControlWrap,
    pub auth: Digest,
    /// `cipher`: the one a server that does not negotiate uses.
    pub cipher: Option<Cipher>,
    /// `data-ciphers` (`ncp-ciphers`): what this end offers.
    pub data_ciphers: Vec<Cipher>,
    pub credentials: Option<(String, String)>,
    pub auth_user_pass: bool,
    pub remote_cert_tls: bool,
    pub verify_name: Option<(String, NameCheck)>,
    pub framing: Framing,
    /// comp-lzo or compress was given (the server may push its own).
    pub compression: bool,
    pub tun_mtu: usize,
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    pub reneg_sec: u32,
    pub hand_window: u32,
    pub connect_retry: u32,
    pub connect_retry_max: u32,
    pub pull: bool,
    pub route_nopull: bool,
    pub redirect_gateway: bool,
    pub routes: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    /// `ifconfig LOCAL NETMASK|REMOTE`, for a server that pushes no address.
    pub ifconfig: Option<Cidr>,
    pub explicit_exit_notify: bool,
    pub float: bool,
    pub ignored: Vec<String>,
    pub unknown: Vec<String>,
}

/// One line's words, OpenVPN's way: whitespace between, "…" and '…' kept whole, \ escaping.
pub fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') if quote != Some('\'') => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    started = true;
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (None, '#' | ';') if !started => break,
            (_, c) => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(current);
    }
    out
}

fn netmask_prefix(mask: &str) -> Option<u8> {
    let mask: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(mask);
    let prefix = bits.leading_ones();
    (bits.checked_shl(prefix).unwrap_or(0) == 0).then_some(prefix as u8)
}

/// `route NETWORK [NETMASK]`, or a pushed `route-ipv6 NET/BITS`.
pub fn route(network: &str, mask: Option<&str>) -> Option<Cidr> {
    if network.contains(':') || network.contains('/') {
        return Cidr::parse(network).ok().map(Cidr::network);
    }
    let address: IpAddr = network.parse().ok()?;
    let prefix = match mask {
        Some(mask) if mask != "default" => netmask_prefix(mask)?,
        _ => 32,
    };
    Some(Cidr { address, prefix }.network())
}

/// The options that act on this computer: never run.
const HOST_OPTIONS: &[&str] = &[
    "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify", "client-connect",
    "client-disconnect", "learn-address", "script-security", "setenv", "setenv-safe", "up-delay", "up-restart", "down-pre",
    "iproute", "ifconfig-noexec", "route-noexec", "plugin", "management", "management-hold", "management-query-passwords",
    "daemon", "log", "log-append", "status", "status-version", "writepid", "user", "group", "chroot", "cd", "syslog",
    "machine-readable-output", "pull-filter",
];

/// Options that only concern this computer's network interface or logging: nothing to do here.
const NOTHING_TO_DO: &[&str] = &[
    "client", "tls-client", "nobind", "persist-key", "persist-tun", "resolv-retry", "verb", "mute", "mute-replay-warnings",
    "dev-node", "dev-type", "lport", "bind", "auth-nocache", "auth-retry", "tun-ipv6", "topology", "block-outside-dns",
    "register-dns", "ip-win32", "route-delay", "route-method", "route-metric", "mssfix", "sndbuf", "rcvbuf", "txqueuelen",
    "fast-io", "tls-cipher", "tls-ciphersuites", "tls-groups", "tls-cert-profile", "tls-version-min", "tls-version-max",
    "ns-cert-type", "key-method", "push-peer-info", "replay-window", "server-poll-timeout", "connect-timeout", "allow-compression",
    "data-ciphers-fallback", "ncp-disable", "tran-window", "remote-cert-ku", "remote-cert-eku", "link-mtu", "tun-mtu-extra",
    "keysize", "comp-noadapt", "route-gateway", "inactive", "ping-exit", "ping-timer-rem", "single-session", "disable-dco",
    "auth-token-user", "max-routes", "ignore-unknown-option", "http-proxy-retry", "socks-proxy-retry", "mark", "redirect-private",
    "dhcp-release", "dhcp-renew", "tap-sleep", "show-net-up", "win-sys", "allow-pull-fqdn", "route-ipv6-gateway", "ifconfig-ipv6",
];

fn inline_or_file(settings: &Settings, inline: &std::collections::HashMap<String, String>, name: &str, argument: Option<&String>) -> Result<String, String> {
    match argument.map(String::as_str) {
        None | Some("[[INLINE]]") => inline.get(name).cloned().ok_or_else(|| format!("{name} names no file and has no <{name}> block")),
        Some(file) => {
            let path = settings.resolve(file);
            std::fs::read_to_string(&path).map_err(|e| format!("{name} {}: {e}", path.display()))
        }
    }
}

pub fn parse(text: &str, settings: &Settings) -> Result<Config, String> {
    // Inline blocks first: <tag> … </tag>; a <connection> block is a remote of its own.
    let mut inline = std::collections::HashMap::new();
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut connections: Vec<Vec<(usize, String)>> = Vec::new();
    let mut block: Option<(String, String, usize)> = None;
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if let Some((tag, body, _)) = block.as_mut() {
            if line.eq_ignore_ascii_case(&format!("</{tag}>")) {
                let (tag, body, start) = block.take().unwrap();
                if tag == "connection" {
                    connections.push(body.lines().enumerate().map(|(i, l)| (start + i + 1, l.to_string())).collect());
                } else {
                    // A block is its option, given inline (`<ca>` = `ca [[INLINE]]`).
                    lines.push((start, format!("{tag} [[INLINE]]")));
                    inline.insert(tag, body);
                }
            } else {
                body.push_str(raw);
                body.push('\n');
            }
            continue;
        }
        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            block = Some((line[1..line.len() - 1].to_ascii_lowercase(), String::new(), number));
            continue;
        }
        lines.push((number, raw.to_string()));
    }
    if let Some((tag, _, start)) = block {
        return Err(format!("line {start}: <{tag}> has no </{tag}>"));
    }

    let mut config = Config {
        remotes: Vec::new(),
        remote_random: false,
        ca: Vec::new(),
        cert: Vec::new(),
        key: None,
        wrap: ControlWrap::None,
        auth: Digest::Sha1,
        cipher: None,
        data_ciphers: vec![Cipher::Aes256Gcm, Cipher::Aes128Gcm, Cipher::ChaCha20Poly1305],
        credentials: None,
        auth_user_pass: false,
        remote_cert_tls: false,
        verify_name: None,
        framing: Framing::None,
        compression: false,
        tun_mtu: 1500,
        ping: None,
        ping_restart: None,
        reneg_sec: 3600,
        hand_window: 60,
        connect_retry: 5,
        connect_retry_max: 0,
        pull: false,
        route_nopull: false,
        redirect_gateway: false,
        routes: Vec::new(),
        dns: Vec::new(),
        search: Vec::new(),
        ifconfig: None,
        explicit_exit_notify: false,
        float: false,
        ignored: Vec::new(),
        unknown: Vec::new(),
    };
    let mut proto = Proto::Udp;
    let mut port = 1194u16;
    let mut pending_remotes: Vec<(String, Option<u16>, Option<Proto>)> = Vec::new();
    let mut key_direction: Option<u8> = None;
    let mut pkcs12: Option<Vec<u8>> = None;
    let mut askpass: Option<String> = None;
    let mut tls_auth: Option<(String, Option<u8>)> = None;
    let mut credentials_file: Option<Option<String>> = None;
    let mut dev_seen = false;

    let parse_proto = |text: &str| match text.to_ascii_lowercase().as_str() {
        "udp" | "udp4" | "udp6" => Some(Proto::Udp),
        "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => Some(Proto::Tcp),
        _ => None,
    };

    let all: Vec<(usize, String, bool)> =
        lines.into_iter().map(|(n, l)| (n, l, false)).chain(connections.iter().flatten().map(|(n, l)| (*n, l.clone(), true))).collect();
    let mut connection_remotes: Vec<(String, Option<u16>, Option<Proto>)> = Vec::new();
    for (number, raw, in_connection) in all {
        let at = |message: String| format!("line {number}: {message}");
        let words = words(&raw);
        let Some(name) = words.first().map(|w| w.trim_start_matches("--").to_ascii_lowercase()) else { continue };
        let arg = |i: usize| words.get(i);
        let need = |i: usize| words.get(i).cloned().ok_or_else(|| at(format!("{name} needs an argument")));
        let number_arg = |i: usize| -> Result<u32, String> { need(i)?.parse().map_err(|_| at(format!("{name}: {} is not a number", words[i]))) };
        match name.as_str() {
            "remote" => {
                let host = need(1)?;
                let port = match arg(2) {
                    Some(p) => Some(p.parse().map_err(|_| at(format!("remote: {p} is not a port")))?),
                    None => None,
                };
                let proto = match arg(3) {
                    Some(p) => Some(parse_proto(p).ok_or_else(|| at(format!("remote: {p} is not udp or tcp")))?),
                    None => None,
                };
                if in_connection {
                    connection_remotes.push((host, port, proto));
                } else {
                    pending_remotes.push((host, port, proto));
                }
            }
            "proto" => {
                let p = need(1)?;
                let parsed = parse_proto(&p).ok_or_else(|| at(format!("proto {p}: udp or tcp (tcp-client)")))?;
                if in_connection {
                    if let Some(last) = connection_remotes.last_mut() {
                        last.2.get_or_insert(parsed);
                    }
                } else {
                    proto = parsed;
                }
            }
            "port" | "rport" => port = number_arg(1)? as u16,
            "remote-random" => config.remote_random = true,
            "dev" => {
                let dev = need(1)?.to_ascii_lowercase();
                if dev.starts_with("tap") {
                    return Err(at("dev tap (an Ethernet bridge) is not supported: the engine's tunnel carries IP (dev tun)".into()));
                }
                dev_seen = true;
            }
            "pull" => config.pull = true,
            "tls-client" | "client" => {
                if name == "client" {
                    config.pull = true;
                }
            }
            "ca" => {
                let text = inline_or_file(settings, &inline, "ca", arg(1)).map_err(at)?;
                config.ca = CertificateDer::pem_slice_iter(text.as_bytes()).collect::<Result<_, _>>().map_err(|e| at(format!("ca: {e}")))?;
            }
            "extra-certs" => {
                let text = inline_or_file(settings, &inline, "extra-certs", arg(1)).map_err(at)?;
                let extra: Vec<CertificateDer> =
                    CertificateDer::pem_slice_iter(text.as_bytes()).collect::<Result<_, _>>().map_err(|e| at(format!("extra-certs: {e}")))?;
                config.cert.extend(extra);
            }
            "cert" => {
                let text = inline_or_file(settings, &inline, "cert", arg(1)).map_err(at)?;
                let mut chain: Vec<CertificateDer> =
                    CertificateDer::pem_slice_iter(text.as_bytes()).collect::<Result<_, _>>().map_err(|e| at(format!("cert: {e}")))?;
                chain.append(&mut config.cert);
                config.cert = chain;
            }
            "key" => {
                let text = inline_or_file(settings, &inline, "key", arg(1)).map_err(at)?;
                if text.contains("ENCRYPTED") {
                    return Err(at("key: an encrypted private key; decrypt it first (openssl pkey -in KEY -out PLAIN)".into()));
                }
                config.key = Some(PrivateKeyDer::from_pem_slice(text.as_bytes()).map_err(|e| at(format!("key: {e}")))?);
            }
            "pkcs12" => {
                // A file (DER), or an inline <pkcs12> block (base64), opened once askpass is known.
                pkcs12 = Some(match arg(1).map(String::as_str) {
                    None | Some("[[INLINE]]") => {
                        let text = inline.get("pkcs12").ok_or_else(|| at("pkcs12 names no file and has no <pkcs12> block".into()))?;
                        crate::vpn::base64_decode(&text.split_whitespace().collect::<String>()).ok_or_else(|| at("<pkcs12>: not base64".into()))?
                    }
                    Some(file) => std::fs::read(settings.resolve(file)).map_err(|e| at(format!("pkcs12 {file}: {e}")))?,
                });
            }
            "askpass" => match arg(1) {
                Some(file) if file == "[[INLINE]]" => askpass = inline.get("askpass").and_then(|text| text.lines().next()).map(str::to_string),
                Some(file) => {
                    let path = settings.resolve(file);
                    let text = std::fs::read_to_string(&path).map_err(|e| at(format!("askpass {}: {e}", path.display())))?;
                    askpass = Some(text.lines().next().unwrap_or("").to_string());
                }
                None => return Err(at("askpass without a file: the engine has no console to ask on (askpass FILE, the password on its first line)".into())),
            },
            "pkcs11-providers" | "pkcs11-id" | "cryptoapicert" | "management-external-key" => {
                return Err(at(format!("{name} is not supported: give the certificate and key as cert and key (PEM), or pkcs12")));
            }
            "tls-auth" => {
                let direction = match arg(2) {
                    Some(d) => Some(d.parse::<u8>().ok().filter(|d| *d <= 1).ok_or_else(|| at(format!("tls-auth: direction {d} is 0 or 1")))?),
                    None => None,
                };
                tls_auth = Some((inline_or_file(settings, &inline, "tls-auth", arg(1).filter(|a| a.as_str() != "0" && a.as_str() != "1")).map_err(at)?, direction));
            }
            "key-direction" => key_direction = Some(need(1)?.parse::<u8>().ok().filter(|d| *d <= 1).ok_or_else(|| at("key-direction is 0 or 1".into()))?),
            "tls-crypt" => {
                let text = inline_or_file(settings, &inline, "tls-crypt", arg(1)).map_err(at)?;
                config.wrap = ControlWrap::Crypt(crypto::parse_static_key(&text).map_err(|e| at(format!("tls-crypt: {e}")))?);
            }
            "tls-crypt-v2" => {
                let text = inline_or_file(settings, &inline, "tls-crypt-v2", arg(1)).map_err(at)?;
                let bytes = crypto::pem_block(&text, "OpenVPN tls-crypt-v2 client key").ok_or_else(|| at("tls-crypt-v2: not a client key (-----BEGIN OpenVPN tls-crypt-v2 client key-----)".into()))?;
                let key = Key2::from_bytes(&bytes).ok_or_else(|| at("tls-crypt-v2: the client key is too short".into()))?;
                config.wrap = ControlWrap::CryptV2(key, bytes[256..].to_vec());
            }
            "auth" => {
                let digest = need(1)?;
                config.auth = Digest::parse(&digest).ok_or_else(|| at(format!("auth {digest}: SHA1, SHA256, SHA384 or SHA512")))?;
            }
            "cipher" => {
                let name = need(1)?;
                match Cipher::parse(&name) {
                    Some(cipher) => config.cipher = Some(cipher),
                    // BF-CBC and the like: only for a server that negotiates something better.
                    None => config.unknown.push(format!("cipher {name} (line {number}; not supported, left to negotiation)")),
                }
            }
            "data-ciphers" | "ncp-ciphers" => {
                let list = need(1)?;
                let ciphers: Vec<Cipher> = list.split(':').filter_map(|c| Cipher::parse(c.trim_start_matches('?'))).collect();
                if ciphers.is_empty() {
                    return Err(at(format!("{name} {list}: none of AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305, AES-128/192/256-CBC")));
                }
                config.data_ciphers = ciphers;
            }
            "auth-user-pass" => {
                config.auth_user_pass = true;
                credentials_file = Some(arg(1).cloned());
            }
            "remote-cert-tls" => {
                if need(1)?.to_ascii_lowercase() != "server" {
                    return Err(at("remote-cert-tls: a client checks for server".into()));
                }
                config.remote_cert_tls = true;
            }
            "verify-x509-name" => {
                let kind = match arg(2).map(|k| k.to_ascii_lowercase()) {
                    None => NameCheck::Subject,
                    Some(k) if k == "subject" => NameCheck::Subject,
                    Some(k) if k == "name" => NameCheck::Name,
                    Some(k) if k == "name-prefix" => NameCheck::NamePrefix,
                    Some(k) => return Err(at(format!("verify-x509-name: {k} is subject, name or name-prefix"))),
                };
                config.verify_name = Some((need(1)?, kind));
            }
            "comp-lzo" => {
                config.compression = true;
                config.framing = Framing::Byte;
            }
            "compress" => {
                config.compression = true;
                config.framing = match arg(1).map(|a| a.to_ascii_lowercase()).as_deref() {
                    None | Some("stub") | Some("lz4") => Framing::Swap,
                    Some("lzo") => Framing::Byte,
                    Some("stub-v2") | Some("lz4-v2") => Framing::V2,
                    Some("migrate") => Framing::None,
                    Some(other) => return Err(at(format!("compress {other}: stub, stub-v2, lz4, lz4-v2 or lzo"))),
                };
            }
            "tun-mtu" => config.tun_mtu = number_arg(1)?.clamp(576, 65535) as usize,
            "fragment" => return Err(at("fragment is not supported (it needs the same on the server; use tun-mtu or mssfix)".into())),
            "ping" => config.ping = Some(number_arg(1)?),
            "ping-restart" => config.ping_restart = Some(number_arg(1)?),
            "keepalive" => {
                config.ping = Some(number_arg(1)?);
                config.ping_restart = Some(number_arg(2)?);
            }
            "reneg-sec" => config.reneg_sec = number_arg(1)?,
            "hand-window" => config.hand_window = number_arg(1)?,
            "connect-retry" => config.connect_retry = number_arg(1)?.max(1),
            "connect-retry-max" => config.connect_retry_max = number_arg(1)?,
            "route-nopull" => config.route_nopull = true,
            "redirect-gateway" | "redirect-private" => config.redirect_gateway = true,
            "route" => {
                let network = need(1)?;
                config.routes.push(route(&network, arg(2).map(String::as_str)).ok_or_else(|| at(format!("route {network}: not a network")))?);
            }
            "route-ipv6" => {
                let network = need(1)?;
                config.routes.push(route(&network, None).ok_or_else(|| at(format!("route-ipv6 {network}: not a network")))?);
            }
            "dhcp-option" => match need(1)?.to_ascii_uppercase().as_str() {
                "DNS" | "DNS6" => config.dns.push(need(2)?.parse().map_err(|_| at(format!("dhcp-option DNS {}: not an address", words[2])))?),
                "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX" => config.search.push(need(2)?.to_ascii_lowercase()),
                _ => {}
            },
            "ifconfig" => {
                let local: IpAddr = need(1)?.parse().map_err(|_| at("ifconfig: not an address".into()))?;
                let prefix = netmask_prefix(&need(2)?).unwrap_or(32);
                config.ifconfig = Some(Cidr { address: local, prefix });
            }
            "explicit-exit-notify" => config.explicit_exit_notify = true,
            "float" => config.float = true,
            "http-proxy" | "socks-proxy" => return Err(at(format!("{name} is not supported: the engine connects to the server itself"))),
            "secret" => return Err(at("secret (a static-key tunnel without TLS) is not supported".into())),
            "dev-type" | "persist-remote-ip" => {}
            other if HOST_OPTIONS.contains(&other) => config.ignored.push(format!("{other} (line {number})")),
            other if NOTHING_TO_DO.contains(&other) => {}
            other => config.unknown.push(format!("{other} (line {number})")),
        }
    }
    let _ = dev_seen;
    if let Some((text, direction)) = tls_auth {
        let key = crypto::parse_static_key(&text).map_err(|e| format!("tls-auth: {e}"))?;
        config.wrap = ControlWrap::Auth(key, direction.or(key_direction));
    }
    for (host, remote_port, remote_proto) in pending_remotes.into_iter().chain(connection_remotes) {
        config.remotes.push(Remote { host, port: remote_port.unwrap_or(port), proto: remote_proto.unwrap_or(proto) });
    }
    if config.remotes.is_empty() {
        return Err("no remote: the server's address (remote HOST [PORT] [udp|tcp])".into());
    }
    if let Some(bytes) = pkcs12 {
        // Its certificate (for its key) and the CAs in it; the CAs are the ca unless one is named.
        let password = askpass.unwrap_or_default();
        let contents = crate::vpn::pkcs12::read(&bytes, &password).map_err(|e| {
            if password.is_empty() && e.contains("password is wrong") { "pkcs12: it has a password: give it with askpass FILE (the password on its first line)".to_string() } else { format!("pkcs12: {e}") }
        })?;
        let key = contents.key.ok_or("pkcs12: it has no private key")?;
        let public = crate::vpn::ikev2::auth::PrivateKey::load(&PrivateKeyDer::Pkcs8(key.clone().into())).map(|k| k.public_key()).map_err(|e| format!("pkcs12: {e}"))?;
        let mut own = None;
        let mut cas = Vec::new();
        for der in contents.certificates {
            match crate::vpn::x509::Certificate::read(&der) {
                Some(c) if c.public_key.key == public => own = Some(der),
                Some(c) if c.ca => cas.push(CertificateDer::from(der)),
                _ => {}
            }
        }
        let own = own.ok_or("pkcs12: it has no certificate for its key")?;
        let mut chain = vec![CertificateDer::from(own)];
        chain.append(&mut config.cert);
        config.cert = chain;
        config.key = Some(PrivateKeyDer::Pkcs8(key.into()));
        if config.ca.is_empty() {
            config.ca = cas;
        }
    }
    if config.ca.is_empty() {
        return Err("no ca: the certificate authority the server's certificate must come from".into());
    }
    if config.cert.is_empty() != config.key.is_none() {
        return Err("cert and key go together".into());
    }
    if config.cert.is_empty() && !config.auth_user_pass {
        return Err("neither cert/key nor auth-user-pass: the server needs one of them".into());
    }
    if let Some(cipher) = config.cipher {
        if !config.data_ciphers.contains(&cipher) {
            config.data_ciphers.push(cipher);
        }
    }
    if config.auth_user_pass {
        config.credentials = match credentials_file.flatten() {
            Some(file) if file != "[[INLINE]]" => {
                let path = settings.resolve(&file);
                let text = std::fs::read_to_string(&path).map_err(|e| format!("auth-user-pass {}: {e}", path.display()))?;
                let mut lines = text.lines();
                Some((lines.next().unwrap_or("").to_string(), lines.next().unwrap_or("").to_string()))
            }
            _ => match (inline.get("auth-user-pass"), &settings.username) {
                (Some(text), _) => {
                    let mut lines = text.lines();
                    Some((lines.next().unwrap_or("").to_string(), lines.next().unwrap_or("").to_string()))
                }
                (None, Some(user)) => Some((user.clone(), settings.password.clone().unwrap_or_default())),
                (None, None) => {
                    return Err("auth-user-pass names no file: give the user name and password (--vpn-user, --vpn-password; launcher.conf vpn-user, vpn-password)".into())
                }
            },
        };
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_openvpn_s() {
        assert_eq!(words("remote vpn.example.com 1194 udp # comment"), ["remote", "vpn.example.com", "1194", "udp"]);
        assert_eq!(words(r#"verify-x509-name "C=US, CN=my server" subject"#), ["verify-x509-name", "C=US, CN=my server", "subject"]);
        assert_eq!(words(r"auth-user-pass C:\\vpn\\creds.txt"), ["auth-user-pass", r"C:\vpn\creds.txt"]);
        assert!(words("; all a comment").is_empty());
    }

    #[test]
    fn routes_and_masks() {
        assert_eq!(route("10.8.0.0", Some("255.255.255.0")).unwrap().to_string(), "10.8.0.0/24");
        assert_eq!(route("192.168.5.7", None).unwrap().to_string(), "192.168.5.7/32");
        assert_eq!(route("2001:db8::/32", None).unwrap().to_string(), "2001:db8::/32");
        assert!(route("10.0.0.0", Some("255.0.255.0")).is_none());
    }
}
