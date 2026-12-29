//! The profiles of other programs for the protocols that have a file of their own, turned into
//! that file, which the protocol's config.rs then reads as it reads any:
//!
//!   NetworkManager (.nmconnection)  type wireguard → wg-quick; the openvpn plugin's keys → a
//!                                   .ovpn; the strongswan plugin's (charon-nm's) → swanctl.conf
//!   Windows (rasphone.pbk entry with VpnStrategy 7, 8 or 14, or none; VPNv2 ProfileXML with
//!                                   NativeProtocolType Ikev2) → swanctl.conf: EAP-MSCHAPv2 or
//!                                   PEAP, or a pre-shared key (--vpn-psk); the server's
//!                                   certificate checked with the public roots for its name;
//!                                   Windows' proposals, or the profile's CryptographySuite
//!   Apple (.mobileconfig)           WireGuard's payload (VendorConfig WgQuickConfig) → wg-quick;
//!                                   OpenVPN Connect's (VendorConfig, its directives) → a .ovpn
//!   ChromeOS (.onc)                 OpenVPN, IPsec (IKEv2), L2TP-IPsec and WireGuard networks →
//!                                   a .ovpn, swanctl.conf, NetworkManager's l2tp profile, wg-quick
//!
//! Relative paths stay relative to the profile's folder; secrets the profile holds go into the
//! file made of it (inline), those it does not come from the launcher as for the others.
use super::plist;
use super::profiles::{NmConnection, Phonebook, ProfileXml, Section, AR_EAP, AR_IKEV2_CERTIFICATE, AR_IKEV2_PSK, AR_MSCHAPV2};
use super::Settings;

/// Windows' IKEv2 proposals (what its client offers, RRAS's DH group 2 included) after
/// strongSwan's defaults.
pub(super) const WINDOWS_IKE: &str = "default,aes256-sha256-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024";
pub(super) const WINDOWS_ESP: &str = "default,aes256-sha1,aes128-sha1,3des-sha1";

/// The profile as the protocol's own file, if it is one of these.
pub fn convert(text: &str, settings: &Settings) -> Result<Option<String>, String> {
    if let Some(nm) = NmConnection::parse(text) {
        return match (nm.kind().as_str(), nm.service().as_str()) {
            ("wireguard", _) => nm_wireguard(&nm).map(Some),
            ("vpn", "openvpn") => nm_openvpn(&nm, settings).map(Some),
            ("vpn", "strongswan") => nm_strongswan(&nm, settings).map(Some),
            _ => Ok(None),
        };
    }
    if let Some(profile) = ProfileXml::parse(text) {
        if matches!(profile.kind(), Ok(super::Kind::Ikev2)) {
            return windows_ikev2(&profile.servers(), WindowsAuth::from_xml(&profile), &crypto_suite(&profile), settings).map(Some);
        }
        return Ok(None);
    }
    if let Some(entry) = Phonebook::parse(text, None) {
        if matches!(entry.kind(), Ok(super::Kind::Ikev2)) {
            let server = entry.server().ok_or("the phonebook entry has no PhoneNumber (the server)")?;
            return windows_ikev2(&[server], WindowsAuth::from_phonebook(&entry), &(WINDOWS_IKE.into(), WINDOWS_ESP.into()), settings).map(Some);
        }
        return Ok(None);
    }
    if super::ikev2::config::is_mobileconfig(text) {
        return apple(text);
    }
    if text.trim_start().starts_with('{') && text.contains("NetworkConfigurations") {
        return onc(text, settings).map(Some);
    }
    Ok(None)
}

pub(super) fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

// ---- NetworkManager ----------------------------------------------------------------------------

/// A keyfile list ("a;b;"), its items.
fn nm_list(value: &str) -> Vec<String> {
    value.split([';', ',']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// [ipv4]/[ipv6] addressN=address/prefix[,gateway] in order.
fn nm_addresses(section: Option<&Section>) -> Vec<String> {
    let Some(section) = section else { return Vec::new() };
    let mut numbered: Vec<(u32, String)> = section
        .entries
        .iter()
        .filter_map(|(k, v)| {
            let n = k.strip_prefix("address")?;
            let n: u32 = if n.is_empty() { 0 } else { n.parse().ok()? };
            Some((n, v.split(',').next().unwrap_or("").trim().to_string()))
        })
        .collect();
    numbered.sort();
    let mut out: Vec<String> = numbered.into_iter().map(|(_, a)| a).collect();
    if let Some(list) = section.get("addresses") {
        out.extend(nm_list(list).into_iter().map(|a| a.split(',').next().unwrap_or("").to_string()));
    }
    out
}

fn nm_wireguard(nm: &NmConnection) -> Result<String, String> {
    let wg = nm.section("wireguard").ok_or("a NetworkManager WireGuard connection without [wireguard]")?;
    let key = wg.value("private-key").ok_or("[wireguard] has no private-key (nmcli keeps it as a secret: export it with --show-secrets)")?;
    let mut text = format!("[Interface]\nPrivateKey = {key}\n");
    if let Some(port) = wg.value("listen-port") {
        text.push_str(&format!("ListenPort = {port}\n"));
    }
    let mut addresses = nm_addresses(nm.section("ipv4"));
    addresses.extend(nm_addresses(nm.section("ipv6")));
    if !addresses.is_empty() {
        text.push_str(&format!("Address = {}\n", addresses.join(", ")));
    }
    let mut dns: Vec<String> = ["ipv4", "ipv6"].iter().filter_map(|s| nm.section(s)?.get("dns")).flat_map(nm_list).collect();
    dns.extend(["ipv4", "ipv6"].iter().filter_map(|s| nm.section(s)?.get("dns-search")).flat_map(nm_list).filter(|d| d != "~"));
    if !dns.is_empty() {
        text.push_str(&format!("DNS = {}\n", dns.join(", ")));
    }
    if let Some(mtu) = wg.value("mtu").filter(|m| *m != "0") {
        text.push_str(&format!("MTU = {mtu}\n"));
    }
    let mut peers = 0;
    for peer in nm.sections_starting("wireguard-peer.") {
        peers += 1;
        let public = &peer.name["wireguard-peer.".len()..];
        text.push_str(&format!("\n[Peer]\nPublicKey = {public}\n"));
        if let Some(psk) = peer.value("preshared-key") {
            text.push_str(&format!("PresharedKey = {psk}\n"));
        }
        if let Some(allowed) = peer.get("allowed-ips") {
            text.push_str(&format!("AllowedIPs = {}\n", nm_list(allowed).join(", ")));
        }
        if let Some(endpoint) = peer.value("endpoint") {
            text.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        if let Some(keepalive) = peer.value("persistent-keepalive").filter(|k| *k != "0") {
            text.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
    }
    if peers == 0 {
        return Err("a NetworkManager WireGuard connection without a [wireguard-peer.KEY]".into());
    }
    Ok(text)
}

/// "host[:port[:proto]]" (NetworkManager-openvpn's remote entries; "[v6]:port:proto" too).
fn nm_remote(entry: &str, port: &str, tcp: bool) -> String {
    let (host, rest) = match entry.strip_prefix('[') {
        Some(inner) => inner.split_once(']').map(|(h, r)| (h.to_string(), r.trim_start_matches(':').to_string())).unwrap_or((inner.to_string(), String::new())),
        None => match entry.split_once(':') {
            Some((h, r)) if !r.contains(':') || r.split(':').count() == 2 => (h.to_string(), r.to_string()),
            _ => (entry.to_string(), String::new()),
        },
    };
    let mut parts = rest.split(':').filter(|p| !p.is_empty());
    let port = parts.next().unwrap_or(port).to_string();
    let proto = match parts.next() {
        Some(p) if p.starts_with("tcp") => "tcp-client".to_string(),
        Some(p) => p.to_string(),
        None if tcp => "tcp-client".into(),
        None => "udp".into(),
    };
    format!("remote {host} {port} {proto}")
}

fn nm_openvpn(nm: &NmConnection, settings: &Settings) -> Result<String, String> {
    let mut text = String::from("client\n");
    text.push_str(&format!("dev {}\n", nm.vpn("dev-type").unwrap_or_else(|| "tun".into())));
    let port = nm.vpn("port").unwrap_or_else(|| "1194".into());
    let remotes = nm.vpn("remote").ok_or("no remote (the server)")?;
    for entry in remotes.split([' ', '\t', ',']).filter(|e| !e.is_empty()) {
        text.push_str(&nm_remote(entry, &port, nm.vpn_yes("proto-tcp")));
        text.push('\n');
    }
    if nm.vpn_yes("remote-random") {
        text.push_str("remote-random\n");
    }
    let kind = nm.vpn("connection-type").unwrap_or_else(|| "tls".into());
    let file = |key: &str| nm.vpn(key);
    if let Some(ca) = file("ca") {
        text.push_str(&format!("ca {}\n", quote(&ca)));
    }
    if kind == "tls" || kind == "password-tls" {
        if let Some(cert) = file("cert") {
            if cert.ends_with(".p12") || cert.ends_with(".pfx") {
                text.push_str(&format!("pkcs12 {}\n", quote(&cert)));
            } else {
                text.push_str(&format!("cert {}\n", quote(&cert)));
                if let Some(key) = file("key") {
                    text.push_str(&format!("key {}\n", quote(&key)));
                }
            }
        }
    }
    if kind == "password" || kind == "password-tls" {
        let user = settings.username.clone().or_else(|| nm.vpn("username")).ok_or("connection-type password: no username (or --vpn-user)")?;
        let password = settings.password.clone().or_else(|| nm.secret("password")).unwrap_or_default();
        text.push_str(&format!("<auth-user-pass>\n{user}\n{password}\n</auth-user-pass>\n"));
    }
    if kind == "static-key" {
        let key = file("static-key").ok_or("connection-type static-key: no static-key")?;
        let direction = nm.vpn("static-key-direction").map(|d| format!(" {d}")).unwrap_or_default();
        text.push_str(&format!("secret {}{direction}\n", quote(&key)));
        // The tunnel's addresses come from the profile in this mode.
        if let (Some(local), Some(remote)) = (nm.vpn("local-ip"), nm.vpn("remote-ip")) {
            text.push_str(&format!("ifconfig {local} {remote}\n"));
        }
    }
    if let Some(ta) = file("ta") {
        let direction = nm.vpn("ta-dir").map(|d| format!(" {d}")).unwrap_or_default();
        text.push_str(&format!("tls-auth {}{direction}\n", quote(&ta)));
    }
    if let Some(tc) = file("tls-crypt") {
        text.push_str(&format!("tls-crypt {}\n", quote(&tc)));
    }
    if let Some(tc) = file("tls-crypt-v2") {
        text.push_str(&format!("tls-crypt-v2 {}\n", quote(&tc)));
    }
    for (key, directive) in [
        ("cipher", "cipher"),
        ("data-ciphers", "data-ciphers"),
        ("data-ciphers-fallback", "data-ciphers-fallback"),
        ("auth", "auth"),
        ("remote-cert-tls", "remote-cert-tls"),
        ("ns-cert-type", "ns-cert-type"),
        ("tls-version-min", "tls-version-min"),
        ("tls-version-max", "tls-version-max"),
        ("reneg-seconds", "reneg-sec"),
        ("ping", "ping"),
        ("ping-exit", "ping-exit"),
        ("ping-restart", "ping-restart"),
        ("tunnel-mtu", "tun-mtu"),
        ("mssfix", "mssfix"),
        ("fragment-size", "fragment"),
        ("compress", "compress"),
        ("allow-compression", "allow-compression"),
    ] {
        if let Some(value) = nm.vpn(key) {
            text.push_str(&format!("{directive} {value}\n"));
        }
    }
    if let Some(lzo) = nm.vpn("comp-lzo").filter(|v| v != "no-by-default") {
        text.push_str(&format!("comp-lzo {lzo}\n"));
    }
    if nm.vpn_yes("float") {
        text.push_str("float\n");
    }
    // "TYPE:VALUE" (subject:, name:, name-prefix:) → verify-x509-name VALUE TYPE.
    if let Some(verify) = nm.vpn("verify-x509-name") {
        match verify.split_once(':') {
            Some((kind, value)) => text.push_str(&format!("verify-x509-name {} {kind}\n", quote(value))),
            None => text.push_str(&format!("verify-x509-name {}\n", quote(&verify))),
        }
    }
    if let Some(pass) = nm.secret("cert-pass") {
        if settings.password.is_none() {
            text.push_str(&format!("# cert-pass is used as the key's password\n<askpass>\n{pass}\n</askpass>\n"));
        }
    }
    Ok(text)
}

fn nm_strongswan(nm: &NmConnection, settings: &Settings) -> Result<String, String> {
    let address = nm.vpn("address").ok_or("no address (the server)")?;
    let method = nm.vpn("method").unwrap_or_else(|| "eap".into());
    let user = settings.username.clone().or_else(|| nm.vpn("user"));
    let password = settings.password.clone().or_else(|| nm.secret("password"));
    let mut local = String::new();
    let mut secrets = String::new();
    let local_id = nm.vpn("local-identity").or(user.clone());
    match method.as_str() {
        "eap" => {
            let user = user.ok_or("method eap: no user (or --vpn-user)")?;
            local.push_str(&format!("      auth = eap\n      eap_id = {}\n", quote(&user)));
            if let Some(id) = nm.vpn("local-identity") {
                local.push_str(&format!("      id = {}\n", quote(&id)));
            }
            secrets.push_str(&format!("  eap-nm {{\n    id = {}\n    secret = {}\n  }}\n", quote(&user), quote(&password.unwrap_or_default())));
        }
        "psk" => {
            let id = local_id.ok_or("method psk: no local-identity or user")?;
            local.push_str(&format!("      auth = psk\n      id = {}\n", quote(&id)));
            secrets.push_str(&format!("  ike-nm {{\n    id = {}\n    secret = {}\n  }}\n", quote(&id), quote(&password.unwrap_or_default())));
        }
        "key" | "cert" | "eap-tls" => {
            let cert = nm.vpn("usercert").ok_or_else(|| format!("method {method}: no usercert"))?;
            let auth = if method == "eap-tls" { "eap-tls" } else { "pubkey" };
            local.push_str(&format!("      auth = {auth}\n      certs = {}\n", quote(&cert)));
            if let Some(id) = nm.vpn("local-identity") {
                local.push_str(&format!("      id = {}\n", quote(&id)));
            }
            let key = nm.vpn("userkey").ok_or_else(|| format!("method {method}: no userkey"))?;
            secrets.push_str(&format!("  private-nm {{\n    file = {}\n", quote(&key)));
            if let Some(password) = password {
                secrets.push_str(&format!("    secret = {}\n", quote(&password)));
            }
            secrets.push_str("  }\n");
        }
        other => return Err(format!("method {other}: an ssh-agent's or a smart card's key, which the engine cannot use")),
    }
    let remote_auth = if method == "psk" { "psk" } else { "pubkey" };
    let mut remote = format!("      auth = {remote_auth}\n");
    if let Some(cert) = nm.vpn("certificate") {
        remote.push_str(&format!("      cacerts = {}\n", quote(&cert)));
    }
    // charon-nm: the remote-identity as it is; without one the address, loosely (not sent as
    // IDr, only held by the certificate).
    let remote_id = nm.vpn("remote-identity").unwrap_or_else(|| if method == "psk" { "%any".into() } else { format!("%{address}") });
    remote.push_str(&format!("      id = {}\n", quote(&remote_id)));
    let mut connection = format!("    remote_addrs = {address}\n");
    if let Some(port) = nm.vpn("server-port") {
        connection.push_str(&format!("    remote_port = {port}\n"));
    }
    if nm.vpn("virtual").is_none_or(|v| v == "yes") {
        connection.push_str("    vips = 0.0.0.0,::\n");
    }
    let custom = nm.vpn_yes("proposal");
    if custom {
        if let Some(ike) = nm.vpn("ike") {
            connection.push_str(&format!("    proposals = {ike}\n"));
        }
    }
    let mut child = format!("        remote_ts = {}\n", nm.vpn("remote-ts").unwrap_or_else(|| "0.0.0.0/0,::/0".into()));
    if let Some(local_ts) = nm.vpn("local-ts") {
        child.push_str(&format!("        local_ts = {local_ts}\n"));
    }
    if custom {
        if let Some(esp) = nm.vpn("esp") {
            child.push_str(&format!("        esp_proposals = {esp}\n"));
        }
    }
    Ok(format!(
        "connections {{\n  nm {{\n{connection}    local {{\n{local}    }}\n    remote {{\n{remote}    }}\n    children {{\n      nm {{\n{child}      }}\n    }}\n  }}\n}}\nsecrets {{\n{secrets}}}\n"
    ))
}

// ---- Windows -----------------------------------------------------------------------------------

/// How Windows authenticates the user to an IKEv2 server.
enum WindowsAuth {
    /// EAP of this type (26 MS-CHAPv2, 25 PEAP, 13 TLS).
    Eap(u8),
    Psk,
    MachineCertificate,
}

impl WindowsAuth {
    fn from_phonebook(entry: &Phonebook) -> WindowsAuth {
        match entry.auth() {
            Some(auth) if auth & AR_IKEV2_PSK != 0 && auth & AR_EAP == 0 && auth & AR_MSCHAPV2 == 0 => WindowsAuth::Psk,
            Some(auth) if auth & AR_IKEV2_CERTIFICATE != 0 && auth & AR_EAP == 0 && auth & AR_MSCHAPV2 == 0 => WindowsAuth::MachineCertificate,
            _ => WindowsAuth::Eap(entry.eap_type().unwrap_or(26)),
        }
    }

    fn from_xml(profile: &ProfileXml) -> WindowsAuth {
        match (profile.native("Authentication/MachineMethod").map(|m| m.to_ascii_lowercase()), profile.user_method()) {
            (Some(m), None) if m == "presharedkey" => WindowsAuth::Psk,
            (Some(m), None) if m == "certificate" => WindowsAuth::MachineCertificate,
            (_, Some(m)) if m == "eap" => WindowsAuth::Eap(profile.eap_type().unwrap_or(26)),
            _ => WindowsAuth::Eap(26),
        }
    }
}

/// A ProfileXML's CryptographySuite as strongSwan proposals (else Windows' own).
fn crypto_suite(profile: &ProfileXml) -> (String, String) {
    let get = |key: &str| profile.native(&format!("CryptographySuite/{key}")).map(|v| v.to_ascii_uppercase());
    let Some(encryption) = get("EncryptionMethod") else { return (WINDOWS_IKE.into(), WINDOWS_ESP.into()) };
    let encr = |v: &str| match v {
        "DES3" => "3des",
        "AES128" => "aes128",
        "AES192" => "aes192",
        "AES256" => "aes256",
        "AES_GCM_128" | "GCMAES128" => "aes128gcm16",
        "AES_GCM_256" | "GCMAES256" => "aes256gcm16",
        "GCMAES192" => "aes192gcm16",
        _ => "aes256",
    };
    let integ = |v: &str| match v {
        "MD5" | "MD596" => "md5",
        "SHA196" => "sha1",
        "SHA384" => "sha384",
        _ => "sha256",
    };
    let group = |v: &str| match v {
        "GROUP1" | "PFS1" => "modp768",
        "GROUP2" | "PFS2" => "modp1024",
        "GROUP14" | "PFS2048" => "modp2048",
        "ECP256" => "ecp256",
        "ECP384" => "ecp384",
        "GROUP24" | "PFS24" => "modp2048s256",
        _ => "",
    };
    let ike_group = group(&get("DHGroup").unwrap_or_else(|| "GROUP2".into()));
    let ike = format!("{}-{}-{ike_group}", encr(&encryption), integ(&get("IntegrityCheckMethod").unwrap_or_else(|| "SHA256".into())));
    let cipher = get("CipherTransformConstants").unwrap_or_else(|| "AES256".into());
    let auth = get("AuthenticationTransformConstants").unwrap_or_else(|| "SHA196".into());
    let mut esp = if cipher.contains("GCM") { encr(&cipher).to_string() } else { format!("{}-{}", encr(&cipher), integ(&auth)) };
    let pfs = group(&get("PfsGroup").unwrap_or_default());
    if !pfs.is_empty() {
        esp.push_str(&format!("-{pfs}"));
    }
    (ike, esp)
}

fn windows_ikev2(servers: &[String], auth: WindowsAuth, proposals: &(String, String), settings: &Settings) -> Result<String, String> {
    let server = servers.first().ok_or("no server")?;
    let (host, port) = super::profiles::host_port(server, 500)?;
    let (local, secrets) = match auth {
        WindowsAuth::Eap(13) => return Err("EAP-TLS: the certificate is in Windows' store, not the profile; export it and use a swanctl.conf or NetworkManager profile that names it".into()),
        WindowsAuth::MachineCertificate => return Err("a machine certificate: it is in Windows' store, not the profile; export it and use a swanctl.conf or NetworkManager profile that names it".into()),
        WindowsAuth::Eap(kind) => {
            let user = settings.username.clone().ok_or("Windows keeps the user name apart from the profile: give it (--vpn-user, launcher.conf vpn-user)")?;
            let password = settings.password.clone().ok_or("Windows keeps the password apart from the profile: give it (--vpn-password, launcher.conf vpn-password)")?;
            let method = if kind == 25 { "eap-peap" } else { "eap-mschapv2" };
            (format!("      auth = {method}\n      eap_id = {}\n", quote(&user)), format!("  eap-w {{\n    id = {}\n    secret = {}\n  }}\n", quote(&user), quote(&password)))
        }
        WindowsAuth::Psk => {
            let psk = settings.psk.clone().ok_or("Windows keeps the pre-shared key apart from the profile: give it (--vpn-psk, launcher.conf vpn-psk)")?;
            ("      auth = psk\n".to_string(), format!("  ike-w {{\n    secret = {}\n  }}\n", quote(&psk)))
        }
    };
    let remote_auth = if secrets.contains("ike-w") { "psk" } else { "pubkey" };
    // Windows sends no IDr and checks that the server's certificate is for the name it dialed.
    let remote_id = if remote_auth == "psk" { "%any".to_string() } else { format!("%{host}") };
    let port_line = if port != 500 { format!("    remote_port = {port}\n") } else { String::new() };
    Ok(format!(
        "connections {{\n  windows {{\n    remote_addrs = {host}\n{port_line}    vips = 0.0.0.0,::\n    proposals = {}\n    local {{\n{local}    }}\n    remote {{\n      auth = {remote_auth}\n      id = {}\n    }}\n\
         children {{\n      windows {{\n        remote_ts = 0.0.0.0/0,::/0\n        esp_proposals = {}\n      }}\n    }}\n  }}\n}}\nsecrets {{\n{secrets}}}\n",
        proposals.0,
        quote(&remote_id),
        proposals.1
    ))
}

// ---- Apple ---------------------------------------------------------------------------------------

fn apple(text: &str) -> Result<Option<String>, String> {
    let profile = plist::parse(text)?;
    for payload in profile.array("PayloadContent") {
        if payload.str("PayloadType") != Some("com.apple.vpn.managed") || payload.str("VPNType") != Some("VPN") {
            continue;
        }
        let subtype = payload.str("VPNSubType").unwrap_or("");
        let vendor = payload.get("VendorConfig");
        if subtype.starts_with("com.wireguard") {
            let config = vendor.and_then(|v| v.str("WgQuickConfig")).ok_or("WireGuard's payload has no VendorConfig WgQuickConfig")?;
            return Ok(Some(config.to_string()));
        }
        if subtype.starts_with("net.openvpn") {
            let vendor = vendor.ok_or("OpenVPN Connect's payload has no VendorConfig")?;
            let plist::Value::Dict(directives) = vendor else { return Err("OpenVPN Connect's VendorConfig is not a dictionary".into()) };
            let mut ovpn = String::new();
            for (key, value) in directives {
                // "remote.1": several of a directive.
                let key = key.split('.').next().unwrap_or(key);
                let plist::Value::String(value) = value else { continue };
                if value == "NOARGS" {
                    ovpn.push_str(&format!("{key}\n"));
                } else if value.contains("-----BEGIN") || matches!(key, "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "extra-certs") {
                    ovpn.push_str(&format!("<{key}>\n{}\n</{key}>\n", value.replace("\\n", "\n").trim()));
                } else {
                    ovpn.push_str(&format!("{key} {value}\n"));
                }
            }
            if !ovpn.contains("client") {
                ovpn.insert_str(0, "client\n");
            }
            return Ok(Some(ovpn));
        }
    }
    Ok(None)
}

// ---- ChromeOS ------------------------------------------------------------------------------------

fn onc(text: &str, settings: &Settings) -> Result<String, String> {
    let root: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not ONC JSON: {e}"))?;
    if root.get("Type").and_then(|t| t.as_str()) == Some("EncryptedConfiguration") {
        return Err("an encrypted ONC file: export it unencrypted".into());
    }
    let certificates = root.get("Certificates").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    let pem = |guid: &str| -> Option<String> {
        let cert = certificates.iter().find(|c| c.get("GUID").and_then(|g| g.as_str()) == Some(guid))?;
        let x509 = cert.get("X509")?.as_str()?;
        let body: String = x509.chars().filter(|c| !c.is_whitespace()).collect();
        let lines: Vec<String> = body.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        Some(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")))
    };
    let networks = root.get("NetworkConfigurations").and_then(|n| n.as_array()).ok_or("an ONC file without NetworkConfigurations")?;
    let vpn = networks.iter().filter_map(|n| n.get("VPN")).next().ok_or("an ONC file without a VPN network")?;
    let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let host = s(vpn, "Host").unwrap_or_default();
    let cas = |v: &serde_json::Value| -> String {
        let mut out: Vec<String> = v.get("ServerCARefs").and_then(|r| r.as_array()).map(|r| r.iter().filter_map(|g| g.as_str()).filter_map(pem).collect()).unwrap_or_default();
        out.extend(s(v, "ServerCARef").and_then(|g| pem(&g)));
        out.extend(v.get("ServerCAPEMs").and_then(|p| p.as_array()).map(|p| p.iter().filter_map(|x| x.as_str().map(|t| if t.contains("BEGIN") { t.to_string() } else { format!("-----BEGIN CERTIFICATE-----\n{t}\n-----END CERTIFICATE-----\n") })).collect::<Vec<_>>()).unwrap_or_default());
        out.concat()
    };
    match s(vpn, "Type").as_deref() {
        Some("OpenVPN") => {
            let o = vpn.get("OpenVPN").cloned().unwrap_or_default();
            let port = o.get("Port").and_then(|p| p.as_u64()).unwrap_or(1194);
            let proto = if s(&o, "Proto").is_some_and(|p| p.starts_with("tcp")) { "tcp-client" } else { "udp" };
            let mut ovpn = format!("client\ndev tun\nremote {host} {port} {proto}\n");
            for extra in o.get("ExtraHosts").and_then(|e| e.as_array()).into_iter().flatten().filter_map(|h| h.as_str()) {
                ovpn.push_str(&format!("remote {extra} {port} {proto}\n"));
            }
            let ca = cas(&o);
            if !ca.is_empty() {
                ovpn.push_str(&format!("<ca>\n{ca}</ca>\n"));
            }
            for (key, directive) in [("Cipher", "cipher"), ("Auth", "auth"), ("RemoteCertTLS", "remote-cert-tls"), ("CompLZO", "comp-lzo"), ("RenegSec", "reneg-sec"), ("TLSVersionMin", "tls-version-min")] {
                if let Some(value) = o.get(key).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())) {
                    ovpn.push_str(&format!("{directive} {value}\n"));
                }
            }
            if let Some(ta) = s(&o, "TLSAuthContents") {
                ovpn.push_str(&format!("<tls-auth>\n{}\n</tls-auth>\n", ta.trim()));
                if let Some(direction) = s(&o, "KeyDirection") {
                    ovpn.push_str(&format!("key-direction {direction}\n"));
                }
            }
            if let Some(verify) = o.get("VerifyX509") {
                if let Some(name) = s(verify, "Name") {
                    ovpn.push_str(&format!("verify-x509-name {} {}\n", quote(&name), s(verify, "Type").unwrap_or_else(|| "subject".into())));
                }
            }
            let user = settings.username.clone().or_else(|| s(&o, "Username"));
            if let Some(user) = user {
                let password = settings.password.clone().or_else(|| s(&o, "Password")).unwrap_or_default();
                ovpn.push_str(&format!("<auth-user-pass>\n{user}\n{password}\n</auth-user-pass>\n"));
            }
            if o.get("ClientCertType").and_then(|t| t.as_str()).is_some_and(|t| t != "None") {
                return Err("an ONC OpenVPN network with a client certificate from ChromeOS's store: export it into a .ovpn".into());
            }
            Ok(ovpn)
        }
        Some("L2TP-IPsec") => {
            let ipsec = vpn.get("IPsec").cloned().unwrap_or_default();
            let l2tp = vpn.get("L2TP").cloned().unwrap_or_default();
            if s(&ipsec, "AuthenticationType").is_some_and(|t| t != "PSK") {
                return Err("an ONC L2TP-IPsec network with certificates: the engine does a pre-shared key".into());
            }
            let user = settings.username.clone().or_else(|| s(&l2tp, "Username")).unwrap_or_default();
            let password = settings.password.clone().or_else(|| s(&l2tp, "Password")).unwrap_or_default();
            let psk = settings.psk.clone().or_else(|| s(&ipsec, "PSK")).ok_or("no IPsec PSK (or --vpn-psk)")?;
            Ok(format!(
                "[connection]\nid=onc\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.l2tp\ngateway={host}\nuser={user}\nipsec-enabled=yes\n\n[vpn-secrets]\npassword={password}\nipsec-psk={psk}\n"
            ))
        }
        Some("IPsec") => {
            let ipsec = vpn.get("IPsec").cloned().unwrap_or_default();
            if ipsec.get("IKEVersion").and_then(|v| v.as_u64()).unwrap_or(1) != 2 {
                return Err("an ONC IPsec network with IKEv1 (Cisco's XAUTH): the engine does IKEv2, and L2TP/IPsec".into());
            }
            let ca = cas(&ipsec);
            let mut text = String::from("connections {\n  onc {\n");
            text.push_str(&format!("    remote_addrs = {host}\n    vips = 0.0.0.0,::\n"));
            let (local, secret) = match s(&ipsec, "AuthenticationType").as_deref() {
                Some("PSK") => {
                    let psk = settings.psk.clone().or_else(|| s(&ipsec, "PSK")).ok_or("no IPsec PSK (or --vpn-psk)")?;
                    let id = s(&ipsec, "LocalIdentity").map(|i| format!("      id = {}\n", quote(&i))).unwrap_or_default();
                    (format!("      auth = psk\n{id}"), format!("  ike-onc {{\n    secret = {}\n  }}\n", quote(&psk)))
                }
                Some("EAP") => {
                    let eap = ipsec.get("EAP").cloned().unwrap_or_default();
                    let method = match s(&eap, "Outer").as_deref() {
                        Some("PEAP") => "eap-peap",
                        Some("EAP-TTLS") => "eap-ttls",
                        _ => "eap-mschapv2",
                    };
                    let user = settings.username.clone().or_else(|| s(&eap, "Identity")).ok_or("no EAP Identity (or --vpn-user)")?;
                    let password = settings.password.clone().or_else(|| s(&eap, "Password")).unwrap_or_default();
                    (format!("      auth = {method}\n      eap_id = {}\n", quote(&user)), format!("  eap-onc {{\n    id = {}\n    secret = {}\n  }}\n", quote(&user), quote(&password)))
                }
                other => return Err(format!("an ONC IKEv2 network authenticating with {}: a certificate in ChromeOS's store", other.unwrap_or("?"))),
            };
            text.push_str(&format!("    local {{\n{local}    }}\n"));
            let remote_auth = if local.contains("psk") { "psk" } else { "pubkey" };
            let remote_id = s(&ipsec, "RemoteIdentity").unwrap_or_else(|| if remote_auth == "psk" { "%any".into() } else { format!("%{host}") });
            text.push_str(&format!("    remote {{\n      auth = {remote_auth}\n      id = {}\n", quote(&remote_id)));
            if !ca.is_empty() {
                // swanctl.conf names CA files: the profile's own go into one of the engine's.
                let folder = std::env::temp_dir().join(format!("collabo-vpn-{}", std::process::id()));
                std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
                let file = folder.join("onc-ca.pem");
                std::fs::write(&file, ca).map_err(|e| format!("{}: {e}", file.display()))?;
                text.push_str(&format!("      cacerts = {}\n", quote(&file.to_string_lossy())));
            }
            text.push_str("    }\n    children {\n      onc {\n        remote_ts = 0.0.0.0/0,::/0\n      }\n    }\n  }\n}\n");
            text.push_str(&format!("secrets {{\n{secret}}}\n"));
            Ok(text)
        }
        Some("WireGuard") => {
            let wg = vpn.get("WireGuard").cloned().unwrap_or_default();
            let key = s(&wg, "PrivateKey").ok_or("WireGuard has no PrivateKey")?;
            let mut text = format!("[Interface]\nPrivateKey = {key}\n");
            let addresses: Vec<String> = wg.get("IPAddresses").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            if !addresses.is_empty() {
                text.push_str(&format!("Address = {}\n", addresses.join(", ")));
            }
            for peer in wg.get("Peers").and_then(|p| p.as_array()).into_iter().flatten() {
                text.push_str(&format!("\n[Peer]\nPublicKey = {}\n", s(peer, "PublicKey").unwrap_or_default()));
                if let Some(psk) = s(peer, "PresharedKey") {
                    text.push_str(&format!("PresharedKey = {psk}\n"));
                }
                if let Some(allowed) = s(peer, "AllowedIPs") {
                    text.push_str(&format!("AllowedIPs = {allowed}\n"));
                }
                if let Some(endpoint) = s(peer, "Endpoint") {
                    text.push_str(&format!("Endpoint = {endpoint}\n"));
                }
                if let Some(keepalive) = peer.get("PersistentKeepalive") {
                    text.push_str(&format!("PersistentKeepalive = {}\n", keepalive.as_str().map(str::to_string).unwrap_or_else(|| keepalive.to_string())));
                }
            }
            Ok(text)
        }
        Some(other) => Err(format!("an ONC VPN of type {other}, which the engine does not do")),
        None => Err("an ONC VPN without its Type".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networkmanager_wireguard_and_openvpn() {
        let wg = "[connection]\nid=wg0\ntype=wireguard\ninterface-name=wg0\n\n[wireguard]\nprivate-key=cHJpdmF0ZQ==\nmtu=1380\n\n\
            [wireguard-peer.cHVibGlj]\nendpoint=vpn.example.com:51820\npreshared-key=cHNr\npreshared-key-flags=0\nallowed-ips=10.0.0.0/8;192.168.5.0/24;\npersistent-keepalive=25\n\n\
            [ipv4]\naddress1=10.0.0.2/32\ndns=10.0.0.1;\ndns-search=corp.example;\nmethod=manual\n";
        let text = convert(wg, &Settings::default()).unwrap().unwrap();
        assert_eq!(
            text,
            "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1, corp.example\nMTU = 1380\n\n[Peer]\nPublicKey = cHVibGlj\nPresharedKey = cHNr\nAllowedIPs = 10.0.0.0/8, 192.168.5.0/24\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n"
        );
        let ovpn = "[connection]\nid=office\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nremote=vpn.example.com:1194:udp, backup.example.com\n\
            connection-type=password-tls\nca=/etc/ca.crt\ncert=/etc/me.crt\nkey=/etc/me.key\nta=/etc/ta.key\nta-dir=1\ncipher=AES-256-GCM\nusername=alice\n\
            verify-x509-name=name:vpn.example.com\nproto-tcp=yes\n\n[vpn-secrets]\npassword=pw\n";
        let text = convert(ovpn, &Settings::default()).unwrap().unwrap();
        for line in ["remote vpn.example.com 1194 udp", "remote backup.example.com 1194 tcp-client", "ca \"/etc/ca.crt\"", "tls-auth \"/etc/ta.key\" 1", "cipher AES-256-GCM", "<auth-user-pass>\nalice\npw\n</auth-user-pass>", "verify-x509-name \"vpn.example.com\" name"] {
            assert!(text.contains(line), "{line} in {text}");
        }
    }

    #[test]
    fn strongswan_and_windows() {
        let nm = "[connection]\nid=ss\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.strongswan\naddress=vpn.example.com\ncertificate=/etc/ca.pem\nmethod=eap\nuser=alice\nvirtual=yes\nencap=no\nipcomp=no\nproposal=no\n\n[vpn-secrets]\npassword=pw\n";
        let text = convert(nm, &Settings::default()).unwrap().unwrap();
        assert!(text.contains("remote_addrs = vpn.example.com") && text.contains("auth = eap\n      eap_id = \"alice\"") && text.contains("cacerts = \"/etc/ca.pem\"") && text.contains("secret = \"pw\""), "{text}");
        let pbk = "[Work]\r\nVpnStrategy=7\r\nAuthRestrictions=128\r\nCustomAuthKey=26\r\nMEDIA=rastapi\r\nPhoneNumber=vpn.example.com\r\n";
        assert!(convert(pbk, &Settings::default()).err().unwrap().contains("--vpn-user"));
        let given = Settings { username: Some("bob".into()), password: Some("pw".into()), ..Settings::default() };
        let text = convert(pbk, &given).unwrap().unwrap();
        assert!(text.contains("auth = eap-mschapv2") && text.contains("id = \"%vpn.example.com\"") && text.contains(WINDOWS_IKE), "{text}");
        let xml = "<VPNProfile><NativeProfile><Servers>vpn.example.com</Servers><NativeProtocolType>Ikev2</NativeProtocolType><Authentication><MachineMethod>PresharedKey</MachineMethod></Authentication>\
            <CryptographySuite><AuthenticationTransformConstants>SHA256128</AuthenticationTransformConstants><CipherTransformConstants>AES256</CipherTransformConstants>\
            <EncryptionMethod>AES256</EncryptionMethod><IntegrityCheckMethod>SHA256</IntegrityCheckMethod><DHGroup>Group14</DHGroup><PfsGroup>PFS2048</PfsGroup></CryptographySuite></NativeProfile></VPNProfile>";
        let given = Settings { psk: Some("k".into()), ..Settings::default() };
        let text = convert(xml, &given).unwrap().unwrap();
        assert!(text.contains("proposals = aes256-sha256-modp2048") && text.contains("esp_proposals = aes256-sha256-modp2048") && text.contains("auth = psk"), "{text}");
    }

    #[test]
    fn apple_and_chromeos() {
        let apple = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.vpn.managed</string>\
            <key>VPNType</key><string>VPN</string><key>VPNSubType</key><string>com.wireguard.ios</string><key>VendorConfig</key><dict><key>WgQuickConfig</key>\
            <string>[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\n</string></dict></dict></array></dict></plist>";
        assert_eq!(convert(apple, &Settings::default()).unwrap().unwrap(), "[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\n");
        let onc = r#"{"Type":"UnencryptedConfiguration","NetworkConfigurations":[{"GUID":"x","Name":"Work","Type":"VPN","VPN":{"Type":"L2TP-IPsec","Host":"vpn.example.com",
            "IPsec":{"AuthenticationType":"PSK","IKEVersion":1,"PSK":"key"},"L2TP":{"Username":"alice","Password":"pw"}}}]}"#;
        let text = convert(onc, &Settings::default()).unwrap().unwrap();
        assert!(text.contains("service-type=org.freedesktop.NetworkManager.l2tp") && text.contains("ipsec-psk=key"), "{text}");
        let onc = r#"{"NetworkConfigurations":[{"Type":"VPN","VPN":{"Type":"OpenVPN","Host":"vpn.example.com","OpenVPN":{"Port":443,"Proto":"tcp","Username":"u","Password":"p","RemoteCertTLS":"server"}}}]}"#;
        let text = convert(onc, &Settings::default()).unwrap().unwrap();
        assert!(text.contains("remote vpn.example.com 443 tcp-client") && text.contains("remote-cert-tls server"), "{text}");
    }
}
