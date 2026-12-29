//! An OpenConnect (AnyConnect) connection, from the profiles that hold one:
//!
//!   .nmconnection     NetworkManager-openconnect: gateway (host[:port][/group path]),
//!                     protocol (anyconnect), cacert, usercert / userkey (PEM or PKCS#12),
//!                     useragent, mtu, prevent_invalid_cert; [vpn-secrets] gwcert (the pinned
//!                     server certificate), form:AUTHID:FIELD (the login's saved fields),
//!                     key_pass; [ipv4] dns, never-default and routes
//!   AnyConnect XML    Cisco's client profile (<AnyConnectProfile>: ServerList/HostEntry with
//!                     HostAddress or HostName, UserGroup) or its preferences (<AnyConnect
//!                     Preferences>: DefaultHostAddress / DefaultHostName, DefaultUser,
//!                     DefaultGroup); the credentials apart (--vpn-user, --vpn-password)
//!   .mobileconfig     Apple's VPN payload with VPNType VPN and VPNSubType com.cisco.anyconnect
//!                     (RemoteAddress, AuthName, AuthPassword)
use super::super::ikev2::auth::PrivateKey;
use super::super::ikev2::config::{certificates, find_file, pkcs12_credentials, private_key, read};
use super::super::plist;
use super::super::profiles::{self, Network, NmConnection};
use super::super::{xml, Settings};

pub const USERAGENT: &str = "Open AnyConnect VPN Agent v9.12";

pub struct Config {
    pub host: String,
    pub port: u16,
    /// The URL's path: "/" or a group's ("/office").
    pub path: String,
    pub user: Option<String>,
    pub password: Option<String>,
    pub group: Option<String>,
    /// The login's saved fields: (auth id or "*", field, value).
    pub form_values: Vec<(String, String, String)>,
    pub ca: Vec<Vec<u8>>,
    pub pins: Vec<String>,
    pub verify: bool,
    pub certificate: Option<(Vec<Vec<u8>>, PrivateKey)>,
    pub useragent: String,
    pub mtu: Option<u16>,
    pub network: Network,
    pub warnings: Vec<String>,
}

impl Config {
    fn new(gateway: &str) -> Result<Config, String> {
        let text = gateway.trim().trim_start_matches("https://");
        let (authority, path) = match text.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (text, "/".to_string()),
        };
        let (host, port) = profiles::host_port(authority, 443)?;
        let path = if path == "/" || path.is_empty() { "/".into() } else { path };
        Ok(Config {
            host,
            port,
            path,
            user: None,
            password: None,
            group: None,
            form_values: Vec::new(),
            ca: Vec::new(),
            pins: Vec::new(),
            verify: true,
            certificate: None,
            useragent: USERAGENT.into(),
            mtu: None,
            network: Network::default(),
            warnings: Vec::new(),
        })
    }

    #[cfg(test)]
    pub fn for_tests() -> Config {
        Config::new("vpn.example.com").unwrap()
    }
}

/// This end's certificate: PEM or DER with its key file, or a PKCS#12.
fn client_certificate(settings: &Settings, cert: &str, key: Option<&str>, password: Option<&str>) -> Result<(Vec<Vec<u8>>, PrivateKey), String> {
    let path = find_file(settings, cert, &["", "certs"])?;
    let bytes = read(&path)?;
    let is_pkcs12 = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("p12") || e.eq_ignore_ascii_case("pfx")) || (bytes.first() == Some(&0x30) && super::super::x509::Certificate::read(&bytes).is_none());
    if is_pkcs12 {
        let password = password.map(str::to_string).or(settings.password.clone()).unwrap_or_default();
        let (chain, key, _) = pkcs12_credentials(&bytes, &password, cert)?;
        return Ok((chain, key));
    }
    let chain = certificates(&path)?;
    let key_path = match key {
        Some(key) => find_file(settings, key, &["", "certs", "private"])?,
        None => path,
    };
    Ok((chain, private_key(&key_path)?))
}

pub fn parse(text: &str, settings: &Settings) -> Result<Config, String> {
    let mut config = if let Some(nm) = NmConnection::parse(text) {
        from_nm(&nm, settings)?
    } else if let Some(root) = anyconnect_xml(text) {
        from_anyconnect(&root)?
    } else if let Some(vpn) = mobileconfig_anyconnect(text)? {
        let remote = vpn.get("VPN").and_then(|v| v.str("RemoteAddress")).ok_or("the AnyConnect payload has no RemoteAddress")?;
        let mut config = Config::new(remote)?;
        let dict = vpn.get("VPN");
        config.user = dict.and_then(|v| v.str("AuthName")).map(str::to_string);
        config.password = dict.and_then(|v| v.str("AuthPassword")).map(str::to_string);
        config.group = vpn.get("VendorConfig").and_then(|v| v.str("Group")).map(str::to_string);
        if dict.and_then(|v| v.str("AuthenticationMethod")) == Some("Certificate") {
            config.warnings.push("AuthenticationMethod Certificate: the certificate is in Apple's keychain, not the profile; the password is used".into());
        }
        config
    } else {
        return Err("not an OpenConnect profile".into());
    };
    if settings.username.is_some() {
        config.user = settings.username.clone();
    }
    if settings.password.is_some() {
        config.password = settings.password.clone();
    }
    Ok(config)
}

fn from_nm(nm: &NmConnection, settings: &Settings) -> Result<Config, String> {
    let protocol = nm.vpn("protocol").unwrap_or_else(|| "anyconnect".into());
    if protocol != "anyconnect" {
        return Err(format!("protocol {protocol}: the engine speaks AnyConnect's (not GlobalProtect's, Juniper's, Pulse's, F5's, Fortinet's or Array's)"));
    }
    let gateway = nm.secret("gateway").or_else(|| nm.vpn("gateway")).ok_or("no gateway (the server)")?;
    // NetworkManager-openconnect's gateway may be a list ("name host, name host"): the first.
    let gateway = gateway.split([',', '\n']).next().unwrap_or("").split_whitespace().last().unwrap_or("").to_string();
    let mut config = Config::new(&gateway)?;
    if let Some(ca) = nm.vpn("cacert") {
        config.ca = certificates(&find_file(settings, &ca, &["", "certs"])?)?;
    }
    if let Some(pin) = nm.secret("gwcert").or_else(|| nm.vpn("gwcert")) {
        config.pins.push(pin);
    }
    if nm.vpn("prevent_invalid_cert").is_some_and(|v| v == "no") && config.pins.is_empty() {
        // NetworkManager asks the user about a certificate that does not check out; the
        // engine cannot ask, so it is taken as an answered yes only with a pin.
        config.warnings.push("prevent_invalid_cert=no: a certificate that does not check out is still refused (pin it with gwcert)".into());
    }
    if nm.vpn("authtype").is_some_and(|t| t == "cert") || nm.vpn("usercert").is_some() {
        if let Some(cert) = nm.vpn("usercert") {
            let pass = nm.secret("key_pass");
            config.certificate = Some(client_certificate(settings, &cert, nm.vpn("userkey").as_deref(), pass.as_deref())?);
        }
    }
    if let Some(agent) = nm.vpn("useragent") {
        config.useragent = agent;
    }
    // The login's group (openconnect's --authgroup; what fields.rs writes).
    config.group = nm.vpn("authgroup");
    config.mtu = nm.vpn_number("mtu").map(|m| m.clamp(576, 1500) as u16);
    if nm.vpn_yes("enable_csd_trojan") {
        config.warnings.push("enable_csd_trojan: the server's host scan (CSD) is not run".into());
    }
    if nm.vpn("stoken_source").is_some_and(|s| s != "disabled") {
        config.warnings.push("stoken_source: soft tokens are not made; a token field needs its value saved".into());
    }
    // form:AUTHID:FIELD, as the auth dialog saves them.
    if let Some(secrets) = nm.section("vpn-secrets") {
        for (key, value) in &secrets.entries {
            if let Some(rest) = key.strip_prefix("form:") {
                if let Some((id, field)) = rest.split_once(':') {
                    config.form_values.push((id.to_string(), field.to_string(), value.clone()));
                    if field == "username" && config.user.is_none() {
                        config.user = Some(value.clone());
                    }
                    if field == "password" && config.password.is_none() {
                        config.password = Some(value.clone());
                    }
                }
            }
        }
    }
    config.network = nm.network();
    Ok(config)
}

/// Cisco's AnyConnect client profile or preferences.
pub fn anyconnect_xml(text: &str) -> Option<xml::Element> {
    let start = text.find("<AnyConnectProfile").or_else(|| text.find("<AnyConnectPreferences"))?;
    xml::parse(&text[start..]).ok()
}

fn from_anyconnect(root: &xml::Element) -> Result<Config, String> {
    if root.local() == "AnyConnectPreferences" {
        let host = root.text_at("DefaultHostAddress").filter(|h| !h.is_empty()).or_else(|| root.text_at("DefaultHostName")).filter(|h| !h.is_empty()).ok_or("the preferences name no DefaultHostName")?;
        let mut config = Config::new(host)?;
        config.user = root.text_at("DefaultUser").filter(|u| !u.is_empty()).map(str::to_string);
        config.group = root.text_at("DefaultGroup").filter(|g| !g.is_empty()).map(str::to_string);
        return Ok(config);
    }
    let entry = root.find("ServerList").and_then(|l| l.child("HostEntry")).ok_or("the profile's ServerList has no HostEntry")?;
    let address = entry.text_at("HostAddress").filter(|a| !a.is_empty()).or_else(|| entry.text_at("HostName")).ok_or("the HostEntry has no HostAddress")?;
    let mut config = Config::new(address)?;
    if let Some(group) = entry.text_at("UserGroup").filter(|g| !g.is_empty()) {
        config.path = format!("/{}", group.trim_start_matches('/'));
    }
    Ok(config)
}

/// Apple's VPN payload for Cisco AnyConnect.
pub fn mobileconfig_anyconnect(text: &str) -> Result<Option<plist::Value>, String> {
    if !super::super::ikev2::config::is_mobileconfig(text) {
        return Ok(None);
    }
    let profile = plist::parse(text)?;
    Ok(profile
        .array("PayloadContent")
        .iter()
        .find(|p| p.str("PayloadType") == Some("com.apple.vpn.managed") && p.str("VPNType") == Some("VPN") && p.str("VPNSubType").is_some_and(|s| s.contains("anyconnect")))
        .cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles() {
        let nm = "[connection]\nid=office\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openconnect\nprotocol=anyconnect\n\
            gateway=vpn.example.com:8443/staff\nauthtype=password\nuseragent=AnyConnect Linux_64 4.10\nmtu=1300\n\n[vpn-secrets]\n\
            form:main:username=alice\nform:main:password=secret\nform:main:group_list=Staff\ngwcert=pin-sha256:AAAA\n";
        let config = parse(nm, &Settings::default()).unwrap();
        assert_eq!((config.host.as_str(), config.port, config.path.as_str()), ("vpn.example.com", 8443, "/staff"));
        assert_eq!((config.user.as_deref(), config.password.as_deref()), (Some("alice"), Some("secret")));
        assert_eq!(config.form_values.len(), 3);
        assert_eq!((config.pins.len(), config.useragent.as_str(), config.mtu), (1, "AnyConnect Linux_64 4.10", Some(1300)));
        assert!(parse(&nm.replace("protocol=anyconnect", "protocol=gp"), &Settings::default()).err().unwrap().contains("GlobalProtect"));

        let profile = "<?xml version=\"1.0\"?><AnyConnectProfile xmlns=\"http://schemas.xmlsoap.org/encoding/\"><ClientInitialization><UseStartBeforeLogon>false</UseStartBeforeLogon></ClientInitialization>\
            <ServerList><HostEntry><HostName>Office</HostName><HostAddress>vpn.example.com</HostAddress><UserGroup>staff</UserGroup></HostEntry></ServerList></AnyConnectProfile>";
        let given = Settings { username: Some("bob".into()), password: Some("pw".into()), ..Settings::default() };
        let config = parse(profile, &given).unwrap();
        assert_eq!((config.host.as_str(), config.path.as_str(), config.user.as_deref()), ("vpn.example.com", "/staff", Some("bob")));
        let preferences = "<AnyConnectPreferences><DefaultUser>carol</DefaultUser><DefaultGroup>Lab</DefaultGroup><DefaultHostName>vpn2.example.com</DefaultHostName></AnyConnectPreferences>";
        let config = parse(preferences, &Settings::default()).unwrap();
        assert_eq!((config.host.as_str(), config.user.as_deref(), config.group.as_deref()), ("vpn2.example.com", Some("carol"), Some("Lab")));
        let apple = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.vpn.managed</string>\
            <key>VPNType</key><string>VPN</string><key>VPNSubType</key><string>com.cisco.anyconnect</string><key>VPN</key><dict>\
            <key>RemoteAddress</key><string>vpn.example.com</string><key>AuthName</key><string>dave</string><key>AuthenticationMethod</key><string>Password</string></dict>\
            </dict></array><key>PayloadType</key><string>Configuration</string></dict></plist>";
        let config = parse(apple, &Settings::default()).unwrap();
        assert_eq!((config.host.as_str(), config.user.as_deref()), ("vpn.example.com", Some("dave")));
    }
}
