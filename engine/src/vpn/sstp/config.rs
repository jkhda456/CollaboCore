//! An SSTP connection, from the profiles that hold one:
//!
//!   .nmconnection   NetworkManager-sstp: gateway (host[:port]), user, domain, ca-cert,
//!                   ignore-cert-warn, proxy-*, refuse-*, mtu, lcp-echo-*, connection-type tls
//!                   with tls-user-cert / tls-user-key / tls-ca-cert; [vpn-secrets] password;
//!                   [ipv4] dns, never-default and routes
//!   rasphone.pbk    Windows' phonebook entry with VpnStrategy 5, 6 or 12 (PhoneNumber,
//!                   AuthRestrictions, CustomAuthKey); the user name and password apart
//!   ProfileXML      <VPNProfile> with NativeProtocolType Sstp (Servers, Authentication, Route,
//!                   DomainNameInformation)
//!   peers file      pppd's, whose pty runs sstpc (its --cert-warn, --ca-cert, --proxy, --user,
//!                   --password and server), with pppd's name, password, refuse-*, mtu, ...
use super::super::ikev2::config::{certificates, find_file};
use super::super::ppp;
use super::super::pppconfig;
use super::super::profiles::{self, Network, NmConnection, Phonebook, ProfileXml};
use super::super::Settings;

pub const DEFAULT_PORT: u16 = 443;

/// An HTTP proxy the TLS connection goes through (CONNECT).
#[derive(Clone, Debug, PartialEq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
}

pub struct Config {
    /// The servers, in turn.
    pub servers: Vec<(String, u16)>,
    /// The CAs the server's certificate is checked with (none: the public roots), and whether
    /// it is checked at all (sstpc --cert-warn, ignore-cert-warn: not).
    pub ca: Vec<Vec<u8>>,
    pub verify: bool,
    pub proxy: Option<Proxy>,
    pub ppp: ppp::Options,
    pub network: Network,
    /// What the profile asks that the engine does not do, to say so.
    pub warnings: Vec<String>,
}

pub fn parse(text: &str, settings: &Settings) -> Result<Config, String> {
    let mut warnings = Vec::new();
    let mut config = if let Some(nm) = NmConnection::parse(text) {
        from_nm(&nm, settings, &mut warnings)?
    } else if let Some(profile) = ProfileXml::parse(text) {
        let servers = profile.servers().iter().map(|s| profiles::host_port(s, DEFAULT_PORT)).collect::<Result<Vec<_>, _>>()?;
        let auth = match profile.user_method().as_deref() {
            Some("mschapv2") => Some(profiles::AR_MSCHAPV2),
            Some("eap") => Some(profiles::AR_EAP),
            Some("pap") => Some(profiles::AR_PAP),
            Some("chap") => Some(profiles::AR_CHAP),
            _ => None,
        };
        let ppp = pppconfig::from_windows(auth, profile.eap_type(), settings)?;
        Config { servers, ca: Vec::new(), verify: true, proxy: None, ppp, network: profile.network(), warnings: Vec::new() }
    } else if let Some(entry) = Phonebook::parse(text, None) {
        let server = entry.server().ok_or("the phonebook entry has no PhoneNumber (the server)")?;
        let ppp = pppconfig::from_windows(entry.auth(), entry.eap_type().filter(|_| entry.auth().is_none_or(|a| a & profiles::AR_EAP != 0)), settings)?;
        Config { servers: vec![profiles::host_port(&server, DEFAULT_PORT)?], ca: Vec::new(), verify: true, proxy: None, ppp, network: entry.network(), warnings: Vec::new() }
    } else if profiles::is_sstpc_peers(text) {
        from_peers(text, settings, &mut warnings)?
    } else {
        return Err("not an SSTP profile (a NetworkManager .nmconnection, a Windows .pbk or ProfileXML, a pppd peers file running sstpc)".into());
    };
    if config.servers.is_empty() {
        return Err("no server".into());
    }
    config.warnings.extend(warnings);
    Ok(config)
}

fn from_nm(nm: &NmConnection, settings: &Settings, warnings: &mut Vec<String>) -> Result<Config, String> {
    let gateway = nm.vpn("gateway").ok_or("no gateway (the server)")?;
    let ppp = pppconfig::from_nm(nm, settings, ["connection-type", "tls", "tls-user-cert", "tls-user-key", "tls-user-key-secret", "tls-ca-cert"], warnings)?;
    let ca = match nm.vpn("ca-cert") {
        Some(file) => certificates(&find_file(settings, &file, &["", "certs"])?)?,
        None => Vec::new(),
    };
    let proxy = match (nm.vpn("proxy-server"), nm.vpn_number("proxy-port")) {
        (Some(host), Some(port)) if port > 0 => Some(Proxy { host, port: port as u16, user: nm.vpn("proxy-user"), password: nm.secret("proxy-password") }),
        _ => None,
    };
    Ok(Config {
        servers: vec![profiles::host_port(&gateway, DEFAULT_PORT)?],
        ca,
        verify: !nm.vpn_yes("ignore-cert-warn"),
        proxy,
        ppp,
        network: nm.network(),
        warnings: Vec::new(),
    })
}

/// "http://user:password@host:port"
fn proxy_url(url: &str) -> Result<Proxy, String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| format!("--proxy {url}: only http:// proxies"))?;
    let rest = rest.trim_end_matches('/');
    let (credentials, address) = match rest.rsplit_once('@') {
        Some((c, a)) => (Some(c), a),
        None => (None, rest),
    };
    let (host, port) = profiles::host_port(address, 8080)?;
    let (user, password) = match credentials {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(c.to_string()), None),
        },
        None => (None, None),
    };
    Ok(Proxy { host, port, user, password })
}

fn from_peers(text: &str, settings: &Settings, warnings: &mut Vec<String>) -> Result<Config, String> {
    let words = profiles::words(text);
    let (mut ppp, rest) = pppconfig::from_pppd(&words, settings, warnings)?;
    let pty = rest.iter().find(|(w, _)| w == "pty").and_then(|(_, v)| v.clone()).ok_or("no pty")?;
    // sstpc [options] server [pppd options]
    let args = profiles::words(&pty);
    let mut server = None;
    let mut ca = Vec::new();
    let mut verify = true;
    let mut proxy = None;
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut value = || {
            i += 1;
            args.get(i).cloned().ok_or_else(|| format!("sstpc {arg} needs a value"))
        };
        match arg {
            "--cert-warn" => verify = false,
            "--ca-cert" => ca.extend(certificates(&find_file(settings, &value()?, &["", "certs"])?)?),
            "--proxy" => proxy = Some(proxy_url(&value()?)?),
            "--user" => {
                let user = value()?;
                if settings.username.is_none() {
                    ppp.user = user;
                }
            }
            "--password" => {
                let password = value()?;
                if settings.password.is_none() {
                    ppp.password = Some(password);
                }
            }
            "--ca-path" | "--ipparam" | "--log-level" | "--log-filter" | "--priv-user" | "--priv-group" | "--priv-dir" | "--uuid" | "--tls-max-version" | "--domain" => {
                value()?;
            }
            _ if arg.starts_with("--") => {}
            _ if server.is_none() => server = Some(arg.to_string()),
            // pppd's options after the server (sstpc passes them on).
            _ => {}
        }
        i += 1;
    }
    let server = server.ok_or("sstpc in the pty names no server")?;
    if ppp.user.is_empty() {
        return Err("no user name (pppd's name or user, sstpc --user, or --vpn-user)".into());
    }
    // Without usepeerdns pppd leaves resolv.conf alone; the tunnel still needs names, so the
    // server's are asked for anyway.
    ppp.peer_dns = true;
    Ok(Config { servers: vec![profiles::host_port(&server, DEFAULT_PORT)?], ca, verify, proxy, ppp, network: Network::default(), warnings: Vec::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings::default()
    }

    #[test]
    fn networkmanager() {
        let text = "[connection]\nid=Office\nuuid=0b8f\ntype=vpn\n\n[vpn]\ngateway=vpn.example.com:4443\nignore-cert-warn=yes\nlcp-echo-failure=5\nlcp-echo-interval=30\n\
            password-flags=0\nrefuse-eap=yes\nrefuse-pap=yes\nuser=alice\ndomain=CORP\nproxy-server=proxy.example.com\nproxy-port=3128\nproxy-user=p\n\
            service-type=org.freedesktop.NetworkManager.sstp\n\n[vpn-secrets]\npassword=secret\nproxy-password=pp\n\n[ipv4]\nmethod=auto\n";
        let config = parse(text, &settings()).unwrap();
        assert_eq!(config.servers, vec![("vpn.example.com".to_string(), 4443)]);
        assert!(!config.verify);
        assert_eq!(config.ppp.user, "CORP\\alice");
        assert_eq!(config.ppp.password.as_deref(), Some("secret"));
        assert_eq!((config.ppp.echo_interval, config.ppp.echo_failure, config.ppp.mtu), (30, 5, 1400));
        assert!(config.ppp.refuse.eap && config.ppp.refuse.pap && !config.ppp.refuse.mschapv2);
        assert_eq!(config.proxy, Some(Proxy { host: "proxy.example.com".into(), port: 3128, user: Some("p".into()), password: Some("pp".into()) }));
        // The password from the launcher instead, and none at all.
        let given = Settings { password: Some("other".into()), ..Settings::default() };
        assert_eq!(parse(text, &given).unwrap().ppp.password.as_deref(), Some("other"));
        assert!(parse(&text.replace("user=alice\n", ""), &settings()).err().unwrap().contains("no user name"));
    }

    #[test]
    fn windows() {
        let pbk = "[Office]\nEncoding=1\nVpnStrategy=6\nAuthRestrictions=512\nMEDIA=rastapi\nPort=VPN2-0\nDevice=WAN Miniport (SSTP)\nDEVICE=vpn\nPhoneNumber=vpn.example.com\n";
        assert!(parse(pbk, &settings()).err().unwrap().contains("--vpn-user"));
        let given = Settings { username: Some("alice".into()), password: Some("secret".into()), ..Settings::default() };
        let config = parse(pbk, &given).unwrap();
        assert_eq!(config.servers, vec![("vpn.example.com".to_string(), 443)]);
        assert_eq!(config.ppp.refuse, ppp::Refuse { pap: true, chap: true, mschapv2: false, eap: true });
        let xml = "<VPNProfile><NativeProfile><Servers>vpn.example.com;Office</Servers><NativeProtocolType>Sstp</NativeProtocolType>\
            <Authentication><UserMethod>Mschapv2</UserMethod></Authentication></NativeProfile></VPNProfile>";
        let config = parse(xml, &given).unwrap();
        assert_eq!(config.ppp.refuse, ppp::Refuse { pap: true, chap: true, mschapv2: false, eap: true });
    }

    #[test]
    fn pppd_peers() {
        let text = "remotename office\nlinkname office\nipparam office\n\
            pty \"sstpc --ipparam office --cert-warn --nolaunchpppd --proxy http://u:p@proxy:3128 vpn.example.com\"\n\
            name alice\npassword secret\nplugin sstp-pppd-plugin.so\nsstp-sock /var/run/sstpc/sstpc-office\nusepeerdns\nrequire-mppe\nrefuse-eap\nnoauth\nmtu 1300\n";
        let mut warnings = Vec::new();
        let config = from_peers(text, &settings(), &mut warnings).unwrap();
        assert_eq!(config.servers, vec![("vpn.example.com".to_string(), 443)]);
        assert!(!config.verify);
        assert_eq!(config.proxy.unwrap().port, 3128);
        assert_eq!((config.ppp.user.as_str(), config.ppp.password.as_deref(), config.ppp.mtu), ("alice", Some("secret"), 1300));
        assert!(config.ppp.refuse.eap);
        assert_eq!(warnings.len(), 1);
    }
}
