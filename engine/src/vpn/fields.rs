//! A VPN given field by field, as macOS' and Windows' own VPN settings ask for it, instead of a
//! configuration file: launcher.conf's `vpn-type`, `vpn-server`, `vpn-user`, ... (the engine's
//! `--vpn-type` ..., the app's `network.vpn` {type, server, ...}).
//!
//! The fields are written as a file of the protocol's (wg-quick, .ovpn, swanctl.conf,
//! NetworkManager's profile for SSTP, L2TP and OpenConnect), which its config.rs reads as it
//! reads any. A field the type has no use for is an error rather than left out, and a value
//! never holds a line break, so that one field cannot bring in another.
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use super::convert::{quote, WINDOWS_ESP, WINDOWS_IKE};
use super::profiles::host_port;
use super::{base64_encode, Kind, Settings};

/// The fields, as `vpn-NAME` in launcher.conf. The user name, password, pre-shared key and DNS
/// servers are apart: a file may need them too.
pub const NAMES: &[&str] = &[
    "type", "server", "auth", "ca", "cert", "key", "cert-password", "remote-id", "local-id", "group", "private-key", "public-key", "address",
    "allowed-ips", "protocol", "tls-auth", "tls-crypt", "tls-crypt-v2", "option",
];

/// The fields that name a file of this computer.
const FILES: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"];

#[derive(Clone, Default)]
pub struct Fields {
    values: BTreeMap<&'static str, String>,
    /// `option`, repeatable: the protocol's own settings.
    options: Vec<String>,
}

/// What goes beside the fields, and beside a file.
#[derive(Clone, Default)]
pub struct Common {
    pub username: Option<String>,
    pub password: Option<String>,
    pub psk: Option<String>,
    pub dns: Vec<IpAddr>,
}

impl Fields {
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.options.is_empty()
    }

    /// Sets `name` (a later one replaces an earlier one, except `option`, which adds).
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        let name = NAMES.iter().find(|n| **n == name).ok_or_else(|| format!("vpn-{name} is not a VPN setting"))?;
        // (a password's spaces are its own)
        let value = if *name == "cert-password" { value } else { value.trim() };
        one_line(name, value)?;
        if *name == "option" {
            self.options.push(value.to_string());
        } else if value.is_empty() {
            self.values.remove(name);
        } else {
            self.values.insert(name, value.to_string());
        }
        Ok(())
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn need(&self, name: &str, what: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("vpn-{name} is missing: {what}"))
    }

    /// The certificate is a PKCS#12 (its key with it).
    fn pkcs12(&self) -> bool {
        self.get("cert").and_then(|c| Path::new(c).extension()).is_some_and(|e| e.eq_ignore_ascii_case("p12") || e.eq_ignore_ascii_case("pfx"))
    }

    /// The certificate and its key's file (the certificate's own when none is named).
    fn certificate(&self) -> Option<(&str, &str)> {
        self.get("cert").map(|cert| (cert, self.get("key").unwrap_or(cert)))
    }

    /// `KEY = VALUE` options (every type's but OpenVPN's).
    fn pairs(&self) -> Result<Vec<(&str, &str)>, String> {
        self.options
            .iter()
            .map(|o| o.split_once('=').map(|(k, v)| (k.trim(), v.trim())).filter(|(k, _)| !k.is_empty()).ok_or_else(|| format!("vpn-option {o}: expected NAME=VALUE")))
            .collect()
    }

    /// The fields as what starts the VPN.
    pub fn settings(&self, common: Common) -> Result<Settings, String> {
        let kind = kind(self.need("type", "wireguard, openvpn, ikev2, l2tp, sstp or openconnect")?)?;
        let server = self.need("server", "the server's name or address (HOST or HOST:PORT)")?;
        let strange = |c: char| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']') || (kind == Kind::OpenConnect && c == '/'));
        if server.contains(strange) {
            return Err(format!("vpn-server {server}: expected HOST or HOST:PORT, one server"));
        }
        self.check_used(kind, &common)?;
        for name in FILES {
            if let Some(file) = self.get(name) {
                if !Path::new(file).is_file() {
                    return Err(format!("vpn-{name} {file}: no such file"));
                }
            }
        }
        for (name, value) in [("user", &common.username), ("password", &common.password), ("psk", &common.psk)] {
            one_line(name, value.as_deref().unwrap_or(""))?;
        }
        if self.get("key").is_some() && self.get("cert").is_none() {
            return Err("vpn-key is given without vpn-cert, the certificate it is the key of".into());
        }
        if common.username.is_some() != common.password.is_some() && self.get("cert").is_none() {
            let missing = if common.username.is_some() { "vpn-password" } else { "vpn-user" };
            return Err(format!("{missing} is missing: the user name and password go together"));
        }
        let text = match kind {
            Kind::WireGuard => self.wireguard(server, &common)?,
            Kind::OpenVpn => self.openvpn(server, &common)?,
            Kind::Ikev2 => self.ikev2(server, &common)?,
            Kind::L2tp => self.l2tp(server, &common)?,
            Kind::Sstp => self.sstp(server, &common)?,
            Kind::OpenConnect => self.openconnect(server, &common)?,
        };
        // The key is in the text, byte for byte.
        Ok(Settings { text, name: Some(server.to_string()), username: common.username, password: common.password, dns: common.dns, ..Settings::default() })
    }

    /// Nothing given that the type would leave unused.
    fn check_used(&self, kind: Kind, common: &Common) -> Result<(), String> {
        let used: &[&str] = match kind {
            Kind::WireGuard => &["private-key", "public-key", "address", "allowed-ips", "psk"],
            Kind::OpenVpn => &["protocol", "ca", "cert", "key", "cert-password", "remote-id", "tls-auth", "tls-crypt", "tls-crypt-v2", "user", "password"],
            Kind::Ikev2 => &["auth", "ca", "cert", "key", "cert-password", "remote-id", "local-id", "user", "password", "psk"],
            Kind::L2tp => &["auth", "ca", "cert", "key", "cert-password", "remote-id", "group", "user", "password", "psk"],
            Kind::Sstp => &["auth", "ca", "cert", "key", "cert-password", "user", "password"],
            Kind::OpenConnect => &["group", "ca", "cert", "key", "cert-password", "user", "password"],
        };
        let shared = [("user", &common.username), ("password", &common.password), ("psk", &common.psk)];
        let given = self.values.keys().copied().chain(shared.iter().filter(|(_, v)| v.is_some()).map(|(n, _)| *n));
        for name in given {
            if !matches!(name, "type" | "server") && !used.contains(&name) {
                return Err(format!("vpn-{name} is not a setting of {} (it has {})", kind.name(), used.iter().map(|n| format!("vpn-{n}")).collect::<Vec<_>>().join(", ")));
            }
        }
        Ok(())
    }

    fn wireguard(&self, server: &str, common: &Common) -> Result<String, String> {
        let private = self.need("private-key", "this end's WireGuard private key (base64)")?;
        let public = self.need("public-key", "the server's WireGuard public key (base64)")?;
        let address = self.need("address", "this end's address in the tunnel (10.0.0.2/32)")?;
        let (host, port) = host_port(server, 51820)?;
        let (mut interface, mut peer) = (String::new(), String::new());
        for (key, value) in self.pairs()? {
            let line = format!("{key} = {value}\n");
            match key.to_ascii_lowercase().as_str() {
                "mtu" | "listenport" => interface.push_str(&line),
                "persistentkeepalive" => peer.push_str(&line),
                _ => return Err(format!("vpn-option {key}: WireGuard's are MTU, ListenPort and PersistentKeepalive")),
            }
        }
        if let Some(psk) = &common.psk {
            peer.push_str(&format!("PresharedKey = {psk}\n"));
        }
        let allowed = self.get("allowed-ips").unwrap_or("0.0.0.0/0, ::/0");
        Ok(format!(
            "[Interface]\nPrivateKey = {private}\nAddress = {address}\n{interface}\n[Peer]\nPublicKey = {public}\nAllowedIPs = {allowed}\nEndpoint = {}\n{peer}",
            authority(&host, port)
        ))
    }

    fn openvpn(&self, server: &str, common: &Common) -> Result<String, String> {
        let (host, port) = host_port(server, 1194)?;
        let proto = match self.get("protocol").map(str::to_ascii_lowercase).as_deref() {
            None | Some("udp") => "udp",
            Some("tcp") => "tcp-client",
            Some(other) => return Err(format!("vpn-protocol {other}: udp or tcp")),
        };
        if self.get("ca").is_none() && !self.pkcs12() {
            return Err("vpn-ca is missing: the CA certificate file the server's certificate must come from".into());
        }
        if self.get("cert").is_none() && common.username.is_none() {
            return Err("OpenVPN needs vpn-user and vpn-password, or vpn-cert and vpn-key (or both)".into());
        }
        let mut text = format!("client\ndev tun\nremote {host} {port} {proto}\n");
        for name in ["ca", "tls-auth", "tls-crypt", "tls-crypt-v2"] {
            if let Some(file) = self.get(name) {
                text.push_str(&format!("{name} {}\n", quote(file)));
            }
        }
        if let Some((cert, key)) = self.certificate() {
            if self.pkcs12() {
                text.push_str(&format!("pkcs12 {}\n", quote(cert)));
                if let Some(password) = self.get("cert-password").or(common.password.as_deref()) {
                    text.push_str(&format!("<askpass>\n{password}\n</askpass>\n"));
                }
            } else {
                text.push_str(&format!("cert {}\nkey {}\n", quote(cert), quote(key)));
            }
        }
        if common.username.is_some() {
            text.push_str("auth-user-pass\n");
        }
        // Another client's certificate of the same CA must not pass for the server's: held by
        // the name given, else by what the certificate is for.
        match self.get("remote-id") {
            Some(name) => text.push_str(&format!("verify-x509-name {} name\n", quote(name))),
            None => text.push_str("remote-cert-tls server\n"),
        }
        for option in &self.options {
            text.push_str(&format!("{option}\n"));
        }
        Ok(text)
    }

    fn ikev2(&self, server: &str, common: &Common) -> Result<String, String> {
        let (host, port) = host_port(server, 500)?;
        let auth = match (self.get("auth").map(str::to_ascii_lowercase).as_deref(), self.get("cert").is_some(), common.username.is_some()) {
            (Some("password"), ..) | (None, false, true) => "eap".to_string(),
            (Some("certificate"), ..) | (None, true, false) => "pubkey".into(),
            (None, true, true) => return Err("both vpn-cert and vpn-user: say which the server takes with vpn-auth = certificate, password, eap-tls, eap-peap or eap-ttls".into()),
            (None, false, false) if common.psk.is_none() => return Err("IKEv2 needs vpn-user and vpn-password, vpn-psk, or vpn-cert and vpn-key".into()),
            (None, false, false) => "psk".into(),
            (Some(auth @ ("psk" | "eap-mschapv2" | "eap-md5" | "eap-tls" | "eap-peap" | "eap-ttls")), ..) => auth.into(),
            (Some(other), ..) => return Err(format!("vpn-auth {other}: IKEv2's are password, certificate, psk, eap-mschapv2, eap-md5, eap-tls, eap-peap and eap-ttls")),
        };
        if matches!(auth.as_str(), "pubkey" | "eap-tls") && self.get("cert").is_none() {
            return Err("vpn-cert is missing: this end's certificate (with vpn-key, or a PKCS#12)".into());
        }
        if auth == "psk" && common.psk.is_none() {
            return Err("vpn-psk is missing: the pre-shared key".into());
        }
        if auth.starts_with("eap") && auth != "eap-tls" && common.username.is_none() {
            return Err("vpn-user and vpn-password are missing".into());
        }
        let mut local = format!("      auth = {auth}\n");
        if let Some(id) = self.get("local-id") {
            local.push_str(&format!("      id = {}\n", quote(id)));
        }
        let mut secrets = String::new();
        if let Some((cert, key)) = self.certificate().filter(|_| auth != "psk") {
            if self.pkcs12() {
                let password = self.get("cert-password").map(|p| format!("    secret = {}\n", exact(p))).unwrap_or_default();
                secrets.push_str(&format!("  pkcs12-own {{\n    file = {}\n{password}  }}\n", quote(cert)));
            } else {
                local.push_str(&format!("      cert {{\n        file = {}\n      }}\n", quote(cert)));
                secrets.push_str(&format!("  private-own {{\n    file = {}\n  }}\n", quote(key)));
            }
        }
        // With a key the server proves itself by it too, whoever the user is.
        if let Some(psk) = &common.psk {
            secrets.push_str(&format!("  ike-own {{\n    secret = {}\n  }}\n", exact(psk)));
        }
        let remote_auth = if common.psk.is_some() { "psk" } else { "pubkey" };
        // Without a name of its own the certificate must be for the server dialed, as Windows has it.
        let remote_id = self.get("remote-id").map(str::to_string).unwrap_or_else(|| if remote_auth == "psk" { "%any".into() } else { format!("%{host}") });
        let (mut connection, mut child) = (String::new(), String::new());
        for (key, value) in self.pairs()? {
            match key {
                "esp_proposals" | "local_ts" | "remote_ts" => child.push_str(&format!("        {key} = {}\n", quote(value))),
                _ => connection.push_str(&format!("    {key} = {}\n", quote(value))),
            }
        }
        if port != 500 {
            connection.push_str(&format!("    remote_port = {port}\n"));
        }
        let authorities = self.get("ca").map(|ca| format!("authorities {{\n  server {{\n    cacert = {}\n  }}\n}}\n", quote(ca))).unwrap_or_default();
        Ok(format!(
            "connections {{\n  vpn {{\n    remote_addrs = {host}\n    vips = 0.0.0.0,::\n    proposals = {WINDOWS_IKE}\n{connection}    local {{\n{local}    }}\n    remote {{\n      auth = {remote_auth}\n      id = {}\n    }}\n\
             children {{\n      vpn {{\n        remote_ts = 0.0.0.0/0,::/0\n        esp_proposals = {WINDOWS_ESP}\n{child}      }}\n    }}\n  }}\n}}\nsecrets {{\n{secrets}}}\n{authorities}",
            quote(&remote_id)
        ))
    }

    /// PPP's authentication (SSTP, L2TP) as NetworkManager's plugins have it. A password goes to
    /// the server in the clear (PAP) only when that is asked for.
    fn ppp(&self, common: &Common, nm: &mut Keyfile, tls: [&'static str; 6]) -> Result<(), String> {
        let auth = self.get("auth").map(str::to_ascii_lowercase);
        let refuse: &[&str] = match auth.as_deref() {
            None if self.get("cert").is_some() => &[],
            None | Some("password") => &["pap"],
            Some("mschapv2") => &["pap", "chap", "eap"],
            Some("chap") => &["pap", "mschapv2", "eap"],
            Some("pap") => &["chap", "mschapv2", "eap"],
            Some("eap-tls" | "certificate") => &[],
            Some(other) => return Err(format!("vpn-auth {other}: password, mschapv2, chap, pap or eap-tls")),
        };
        if !refuse.is_empty() {
            if common.username.is_none() {
                return Err("vpn-user and vpn-password are missing".into());
            }
            if self.get("cert").is_some() {
                return Err("vpn-cert is for vpn-auth = eap-tls".into());
            }
            for method in refuse {
                nm.data(&format!("refuse-{method}"), "yes");
            }
            return Ok(());
        }
        let (cert, key) = self.certificate().ok_or("vpn-cert is missing: this end's certificate (with vpn-key, or a PKCS#12)")?;
        nm.data(tls[0], tls[1]);
        nm.data(tls[2], cert);
        nm.data(tls[3], key);
        if let Some(password) = self.get("cert-password") {
            nm.secret(tls[4], password);
        }
        if let Some(ca) = self.get("ca") {
            nm.data(tls[5], ca);
        }
        Ok(())
    }

    fn l2tp(&self, server: &str, common: &Common) -> Result<String, String> {
        if host_port(server, 0)?.1 != 0 {
            return Err(format!("vpn-server {server}: L2TP/IPsec has no port of its own to give (IPsec's 500 and 4500)"));
        }
        let mut nm = self.keyfile("l2tp", server)?;
        let psk = common.psk.as_ref().ok_or("vpn-psk is missing: the pre-shared key (\"shared secret\") of L2TP/IPsec")?;
        nm.data("ipsec-enabled", "yes");
        nm.secret("ipsec-psk", &exact(psk));
        if let Some(id) = self.get("remote-id") {
            nm.data("ipsec-remote-id", id);
        }
        if let Some(group) = self.get("group") {
            nm.data("ipsec-group-name", group);
        }
        self.ppp(common, &mut nm, ["user-auth-type", "tls", "user-cert", "user-key", "user-certpass", "user-ca"])?;
        if self.get("ca").is_some() && self.get("cert").is_none() {
            return Err("vpn-ca is for vpn-auth = eap-tls: L2TP/IPsec's server is checked by the pre-shared key".into());
        }
        Ok(nm.text())
    }

    fn sstp(&self, server: &str, common: &Common) -> Result<String, String> {
        host_port(server, 443)?;
        let mut nm = self.keyfile("sstp", server)?;
        if let Some(ca) = self.get("ca") {
            nm.data("ca-cert", ca);
        }
        self.ppp(common, &mut nm, ["connection-type", "tls", "tls-user-cert", "tls-user-key", "tls-user-key-secret", "tls-ca-cert"])?;
        Ok(nm.text())
    }

    fn openconnect(&self, server: &str, common: &Common) -> Result<String, String> {
        host_port(server, 443)?;
        if self.get("cert").is_none() && common.username.is_none() {
            return Err("OpenConnect needs vpn-user and vpn-password, or vpn-cert and vpn-key (or both)".into());
        }
        let mut nm = self.keyfile("openconnect", server)?;
        if let Some(ca) = self.get("ca") {
            nm.data("cacert", ca);
        }
        if let Some(group) = self.get("group") {
            nm.data("authgroup", group);
        }
        if let Some((cert, key)) = self.certificate() {
            nm.data("usercert", cert);
            nm.data("userkey", key);
            if let Some(password) = self.get("cert-password") {
                nm.secret("key_pass", password);
            }
        }
        Ok(nm.text())
    }

    fn keyfile(&self, service: &str, gateway: &str) -> Result<Keyfile, String> {
        let mut nm = Keyfile { service: service.into(), data: Vec::new(), secrets: Vec::new() };
        // The first of a key counts: the options before what the fields say.
        for (key, value) in self.pairs()? {
            nm.data(key, value);
        }
        nm.data("gateway", gateway);
        Ok(nm)
    }
}

/// A NetworkManager profile being written.
struct Keyfile {
    service: String,
    data: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
}

impl Keyfile {
    fn data(&mut self, key: &str, value: &str) {
        self.data.push((key.into(), value.into()));
    }

    fn secret(&mut self, key: &str, value: &str) {
        self.secrets.push((key.into(), value.into()));
    }

    fn text(&self) -> String {
        // GKeyFile's escapes; the spaces at the ends would be trimmed.
        let lines = |entries: &[(String, String)]| -> String {
            entries.iter().map(|(k, v)| format!("{k}={}\n", v.replace('\\', "\\\\").replace(' ', "\\s").replace('\t', "\\t"))).collect()
        };
        format!(
            "[connection]\nid=vpn\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.{}\n{}\n[vpn-secrets]\n{}\n[ipv4]\nmethod=auto\n",
            self.service,
            lines(&self.data),
            lines(&self.secrets)
        )
    }
}

fn one_line(name: &str, value: &str) -> Result<(), String> {
    if value.contains(|c: char| c == '\n' || c == '\r' || c == '\0') {
        return Err(format!("vpn-{name}: one line only"));
    }
    Ok(())
}

/// A secret as strongSwan's files take any bytes (a key that starts with 0x or 0s is meant as typed).
fn exact(secret: &str) -> String {
    format!("0s{}", base64_encode(secret.as_bytes()))
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// The type by the names macOS, Windows and others give it.
fn kind(name: &str) -> Result<Kind, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "wireguard" => Kind::WireGuard,
        "openvpn" => Kind::OpenVpn,
        "ikev2" => Kind::Ikev2,
        "l2tp" | "l2tp/ipsec" | "l2tp-ipsec" => Kind::L2tp,
        "sstp" => Kind::Sstp,
        "openconnect" | "anyconnect" => Kind::OpenConnect,
        "pptp" => return Err("vpn-type pptp: PPTP needs GRE packets, which a program without administrator rights cannot send".into()),
        "ipsec" | "ikev1" | "cisco" | "cisco-ipsec" | "xauth" => {
            return Err(format!("vpn-type {name}: IPsec with IKEv1 and XAUTH (Cisco IPSec) is not one the engine does; ikev2 and l2tp are"))
        }
        _ => return Err(format!("vpn-type {name}: wireguard, openvpn, ikev2, l2tp, sstp or openconnect")),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ikev2, l2tp, openconnect, openvpn, ppp, sstp, wireguard};
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    fn fields(values: &[(&str, &str)]) -> Fields {
        let mut fields = Fields::default();
        for (name, value) in values {
            fields.set(name, value).unwrap();
        }
        fields
    }

    fn user() -> Common {
        Common { username: Some("CORP\\alice".into()), password: Some(" p\\a #\"s ".into()), ..Common::default() }
    }

    fn with_psk(psk: &str, common: Common) -> Common {
        Common { psk: Some(psk.into()), ..common }
    }

    fn error(values: &[(&str, &str)], common: Common) -> String {
        fields(values).settings(common).err().unwrap()
    }

    #[test]
    fn wireguard_fields() {
        let given = [("type", "WireGuard"), ("server", "vpn.example.com"), ("private-key", KEY), ("public-key", KEY), ("address", "10.0.0.2/32")];
        let mut set = fields(&given);
        set.set("option", "MTU = 1300").unwrap();
        set.set("option", "PersistentKeepalive=25").unwrap();
        let settings = set.settings(with_psk(KEY, Common::default())).unwrap();
        assert_eq!((Kind::detect(&settings.text), settings.label().as_str()), (Some(Kind::WireGuard), "vpn.example.com"));
        let config = wireguard::config::parse(&settings.text).unwrap();
        let peer = &config.peers[0];
        assert_eq!((config.mtu, peer.persistent_keepalive, peer.endpoint.as_deref()), (Some(1300), Some(25), Some("vpn.example.com:51820")));
        assert_eq!((peer.allowed_ips.len(), peer.preshared_key[31]), (2, 1));
        assert!(error(&given[..4], Common::default()).contains("vpn-address is missing"));
        assert!(error(&given, user()).contains("vpn-user is not a setting of WireGuard"));
    }

    #[test]
    fn ikev2_fields() {
        let given = [("type", "ikev2"), ("server", "vpn.example.com")];
        let read = |set: Fields, common: Common| {
            let settings = set.settings(common).unwrap();
            assert_eq!(Kind::detect(&settings.text), Some(Kind::Ikev2));
            ikev2::config::parse(&settings.text, &settings).unwrap()
        };
        let config = read(fields(&given), user());
        assert_eq!((config.port, config.send_remote_id, config.unknown.len()), (500, false, 0));
        match &config.rounds[0].auth {
            ikev2::config::LocalAuth::Eap(eap) => {
                assert_eq!((eap.method, eap.identity.as_deref(), eap.password.as_deref()), (None, Some("CORP\\alice"), Some(" p\\a #\"s ")))
            }
            _ => panic!("not EAP"),
        }
        // A key as typed, even one strongSwan would read as hex; both ends prove themselves with it.
        let config = read(fields(&[given[0], ("server", "vpn.example.com:4500"), ("remote-id", "gw"), ("local-id", "me")]), with_psk("0x3132", Common::default()));
        assert_eq!((config.port, config.send_remote_id), (4500, true));
        assert!(matches!(&config.rounds[0].auth, ikev2::config::LocalAuth::Psk(k) if k == b"0x3132"));
        assert!(matches!(&config.remote_auth, ikev2::config::RemoteAuth::Psk(k) if k == b"0x3132"));
        // A user and a key: the server's proof is the key.
        let config = read(fields(&given), with_psk("k", user()));
        assert!(matches!((&config.rounds[0].auth, &config.remote_auth), (ikev2::config::LocalAuth::Eap(_), ikev2::config::RemoteAuth::Psk(_))));
        assert!(error(&given, Common::default()).contains("IKEv2 needs"));
        assert!(error(&[given[0], given[1], ("auth", "certificate")], Common::default()).contains("vpn-cert is missing"));
        assert!(error(&[given[0], given[1], ("ca", "/no/such.pem")], user()).contains("vpn-ca /no/such.pem: no such file"));
    }

    #[test]
    fn ppp_fields() {
        let settings = fields(&[("type", "l2tp"), ("server", "vpn.example.com"), ("option", "ipsec-ike=3des-sha1-modp1024")]).settings(with_psk(" a\\b ", user())).unwrap();
        assert_eq!(Kind::detect(&settings.text), Some(Kind::L2tp));
        let config = l2tp::config::parse(&settings.text, &settings).unwrap();
        assert_eq!((config.server.as_str(), config.psk.as_deref(), config.ike.len()), ("vpn.example.com", Some(&b" a\\b "[..]), 1));
        assert_eq!((config.ppp.user.as_str(), config.ppp.password.as_deref()), ("CORP\\alice", Some(" p\\a #\"s ")));
        assert_eq!(config.ppp.refuse, ppp::Refuse { pap: true, chap: false, mschapv2: false, eap: false });
        assert!(error(&[("type", "l2tp"), ("server", "h")], user()).contains("vpn-psk is missing"));

        let settings = fields(&[("type", "sstp"), ("server", "vpn.example.com:4443"), ("auth", "mschapv2")]).settings(user()).unwrap();
        assert_eq!(Kind::detect(&settings.text), Some(Kind::Sstp));
        let config = sstp::config::parse(&settings.text, &settings).unwrap();
        assert_eq!((config.servers, config.verify), (vec![("vpn.example.com".to_string(), 4443)], true));
        assert_eq!(config.ppp.refuse, ppp::Refuse { pap: true, chap: true, mschapv2: false, eap: true });
    }

    #[test]
    fn openconnect_fields() {
        let settings = fields(&[("type", "anyconnect"), ("server", "https://vpn.example.com/office"), ("group", "Lab Users")]).settings(user()).unwrap();
        assert_eq!(Kind::detect(&settings.text), Some(Kind::OpenConnect));
        let config = openconnect::config::parse(&settings.text, &settings).unwrap();
        assert_eq!((config.host.as_str(), config.port, config.path.as_str(), config.group.as_deref()), ("vpn.example.com", 443, "/office", Some("Lab Users")));
        assert_eq!(config.user.as_deref(), Some("CORP\\alice"));
    }

    #[test]
    fn openvpn_fields() {
        let ca = std::env::temp_dir().join(format!("collabo-fields-{}.pem", std::process::id()));
        let key = rcgen::KeyPair::generate().unwrap();
        std::fs::write(&ca, rcgen::CertificateParams::new(Vec::new()).unwrap().self_signed(&key).unwrap().pem()).unwrap();
        let given = [("type", "openvpn"), ("server", "vpn.example.com"), ("protocol", "tcp"), ("ca", ca.to_str().unwrap()), ("option", "cipher AES-256-CBC")];
        let settings = fields(&given).settings(user()).unwrap();
        assert_eq!(Kind::detect(&settings.text), Some(Kind::OpenVpn));
        let config = openvpn::config::parse(&settings.text, &settings);
        std::fs::remove_file(&ca).unwrap();
        let config = config.unwrap();
        assert_eq!((config.remotes[0].host.as_str(), config.remotes[0].port), ("vpn.example.com", 1194));
        assert_eq!(config.credentials, Some(("CORP\\alice".to_string(), " p\\a #\"s ".to_string())));
        assert!(error(&given[..3], user()).contains("vpn-ca is missing"));
    }

    #[test]
    fn refusals() {
        assert!(Fields::default().set("server", "a\nup /bin/sh").is_err());
        assert!(error(&[("server", "h")], user()).contains("vpn-type is missing"));
        assert!(error(&[("type", "sstp")], user()).contains("vpn-server is missing"));
        assert!(error(&[("type", "pptp"), ("server", "h")], user()).contains("GRE"));
        assert!(error(&[("type", "sstp"), ("server", "a b")], user()).contains("one server"));
        assert!(error(&[("type", "sstp"), ("server", "h")], Common { username: Some("u".into()), ..Common::default() }).contains("vpn-password is missing"));
        assert!(error(&[("type", "sstp"), ("server", "h")], Common { password: Some("a\nb".into()), ..user() }).contains("one line"));
    }
}
