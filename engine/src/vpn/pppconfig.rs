//! PPP's options as the profiles of the PPP tunnels (SSTP, L2TP) give them: NetworkManager's
//! sstp and l2tp plugins (user, domain, refuse-*, mtu, mru, lcp-echo-*, their EAP-TLS keys),
//! pppd's options (a peers file), and Windows' (AuthRestrictions, the EAP type).
use std::sync::Arc;

use super::ikev2::auth::{Identity, PrivateKey, Trust};
use super::ikev2::config::{certificates, find_file, pkcs12_credentials, private_key, read};
use super::ikev2::eaptls::TlsSetup;
use super::ppp::{Options, Refuse};
use super::profiles::{self, NmConnection};
use super::Settings;

/// The credentials and CAs EAP-TLS (and PEAP, TTLS) start from.
#[derive(Default)]
pub struct TlsFiles {
    /// This end's certificate (PEM, DER or PKCS#12), its key, the key's (or PKCS#12's) password.
    pub cert: Option<String>,
    pub key: Option<String>,
    pub key_password: Option<String>,
    /// The CA the EAP server's certificate is checked with (none: the public roots).
    pub ca: Option<String>,
    /// The name the EAP server's certificate must hold (pppd's remotename with
    /// tls-verify-method; none: any name).
    pub server_name: Option<String>,
}

impl TlsFiles {
    pub fn setup(&self, settings: &Settings) -> Result<TlsSetup, String> {
        let file = |name: &str| find_file(settings, name, &["", "certs"]);
        let mut cas = match &self.ca {
            Some(ca) => certificates(&file(ca)?)?,
            None => Vec::new(),
        };
        let mut credentials: Option<(Vec<Vec<u8>>, PrivateKey)> = None;
        if let Some(cert) = &self.cert {
            let path = file(cert)?;
            let bytes = read(&path)?;
            let pkcs12 = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("p12") || e.eq_ignore_ascii_case("pfx")) || (bytes.first() == Some(&0x30) && x509_is_not_certificate(&bytes));
            if pkcs12 {
                let password = self.key_password.clone().or(settings.password.clone()).unwrap_or_default();
                let (chain, key, more) = pkcs12_credentials(&bytes, &password, cert)?;
                if self.ca.is_none() {
                    cas.extend(more);
                }
                credentials = Some((chain, key));
            } else {
                let chain = certificates(&path)?;
                let key_path = match &self.key {
                    Some(key) => file(key)?,
                    None => path.clone(),
                };
                let key = private_key(&key_path).map_err(|e| if self.key.is_none() { format!("{cert}: no private key beside the certificate (give its key file): {e}") } else { e })?;
                credentials = Some((chain, key));
            }
        }
        let trust = Arc::new(Trust::new(&cas)?);
        let expected = match &self.server_name {
            Some(name) => Identity::parse(name)?,
            None => Identity::Any,
        };
        TlsSetup::new(trust, expected, credentials.as_ref().map(|(chain, key)| (&chain[..], key)))
    }
}

fn x509_is_not_certificate(bytes: &[u8]) -> bool {
    super::x509::Certificate::read(bytes).is_none()
}

/// "DOMAIN\user", as NetworkManager's plugins pass it to pppd.
fn with_domain(user: String, domain: Option<String>) -> String {
    match domain {
        Some(domain) if !user.contains('\\') => format!("{domain}\\{user}"),
        _ => user,
    }
}

/// NetworkManager's sstp or l2tp plugin. `tls_keys`: its EAP-TLS keys (the type key and its
/// value for TLS; cert, key, key password, CA).
pub fn from_nm(nm: &NmConnection, settings: &Settings, tls_keys: [&str; 6], warnings: &mut Vec<String>) -> Result<Options, String> {
    let mut options = Options { mtu: 1400, mru: 1500, ..Options::default() };
    let tls = nm.vpn(tls_keys[0]).is_some_and(|v| v == tls_keys[1]);
    let user = settings.username.clone().or_else(|| nm.vpn("user")).or_else(|| nm.get("vpn", "user-name"));
    options.user = user.clone().map(|u| with_domain(u, nm.vpn("domain"))).unwrap_or_default();
    options.password = settings.password.clone().or_else(|| nm.secret("password"));
    options.refuse = Refuse { pap: nm.vpn_yes("refuse-pap"), chap: nm.vpn_yes("refuse-chap"), mschapv2: nm.vpn_yes("refuse-mschapv2"), eap: nm.vpn_yes("refuse-eap") };
    if let Some(mtu) = nm.vpn_number("mtu") {
        options.mtu = mtu.clamp(576, 1500) as u16;
    }
    if let Some(mru) = nm.vpn_number("mru") {
        options.mru = mru.clamp(128, 1500) as u16;
    }
    options.echo_interval = nm.vpn_number("lcp-echo-interval").unwrap_or(0);
    options.echo_failure = nm.vpn_number("lcp-echo-failure").unwrap_or(0);
    if nm.vpn_yes("require-mppe") || nm.vpn_yes("require-mppe-128") || nm.vpn_yes("require-mppe-40") {
        warnings.push("require-mppe: MPPE is not done (the tunnel itself is encrypted); left out".into());
    }
    if tls {
        let files = TlsFiles {
            cert: nm.vpn(tls_keys[2]),
            key: nm.vpn(tls_keys[3]),
            key_password: nm.secret(tls_keys[4]),
            ca: nm.vpn(tls_keys[5]),
            server_name: nm.vpn("tls-remotename").filter(|_| nm.vpn("tls-verify-method").is_some()),
        };
        if files.cert.is_none() {
            return Err(format!("{}={}: no certificate ({})", tls_keys[0], tls_keys[1], tls_keys[2]));
        }
        options.tls = Some(files.setup(settings)?);
        options.prefer_eap = true;
        // pppd's name: tls-identity, else the user name.
        if let Some(identity) = nm.vpn("tls-identity").or(user) {
            options.user = identity;
        }
        // need-peer-eap: only EAP.
        options.refuse = Refuse { pap: true, chap: true, mschapv2: true, eap: false };
    } else if options.user.is_empty() {
        return Err("no user name (the connection's user, or --vpn-user / launcher.conf vpn-user)".into());
    }
    Ok(options)
}

/// What pppd's options say: the PPP options, and the words it does not take (for the tunnel's
/// own: pty, plugin, ...). `file` includes are read.
pub fn from_pppd(words: &[String], settings: &Settings, warnings: &mut Vec<String>) -> Result<(Options, Vec<(String, Option<String>)>), String> {
    let mut options = Options { peer_dns: false, ..Options::default() };
    let mut rest = Vec::new();
    let mut files = TlsFiles::default();
    let mut remote_name = None;
    let mut verify_name = false;
    let mut words: Vec<String> = words.to_vec();
    let mut i = 0;
    let mut included = 0;
    while i < words.len() {
        let word = words[i].clone();
        let mut argument = || {
            i += 1;
            words.get(i).cloned().ok_or_else(|| format!("{word} needs a value"))
        };
        match word.as_str() {
            "user" | "name" => options.user = argument()?,
            "password" => options.password = Some(argument()?),
            "remotename" => remote_name = Some(argument()?),
            "mtu" => options.mtu = argument()?.parse::<u16>().map_err(|_| "mtu: not a number")?.clamp(576, 1500),
            "mru" => options.mru = argument()?.parse::<u16>().map_err(|_| "mru: not a number")?.clamp(128, 1500),
            "lcp-echo-interval" => options.echo_interval = argument()?.parse().map_err(|_| "lcp-echo-interval: not a number")?,
            "lcp-echo-failure" => options.echo_failure = argument()?.parse().map_err(|_| "lcp-echo-failure: not a number")?,
            "usepeerdns" => options.peer_dns = true,
            "refuse-pap" => options.refuse.pap = true,
            "refuse-chap" => options.refuse.chap = true,
            "refuse-mschap-v2" => options.refuse.mschapv2 = true,
            "refuse-eap" => options.refuse.eap = true,
            "ca" => files.ca = Some(argument()?),
            "cert" | "pkcs12" => files.cert = Some(argument()?),
            "key" => files.key = Some(argument()?),
            "tls-verify-method" => verify_name = argument()? != "none",
            "require-mppe" | "require-mppe-128" | "require-mppe-40" => warnings.push(format!("{word}: MPPE is not done (the tunnel itself is encrypted); left out")),
            "file" => {
                let name = argument()?;
                included += 1;
                if included > 8 {
                    return Err("file includes too deep".into());
                }
                let path = find_file(settings, &name, &["", "ppp", "peers"])?;
                let text = String::from_utf8_lossy(&read(&path)?).into_owned();
                let more = profiles::words(&text);
                words.splice(i + 1..i + 1, more);
            }
            // Options with a value that matter only to pppd on a computer of its own.
            "ipparam" | "linkname" | "unit" | "plugin" | "pty" | "connect" | "disconnect" | "idle" | "maxfail" | "holdoff" | "logfile" | "sstp-sock" | "ifname" | "asyncmap" | "mrru" | "lcp-max-configure" | "lcp-restart" | "ipcp-max-configure" | "lcp-max-failure" => {
                let value = argument()?;
                rest.push((word, Some(value)));
            }
            _ => rest.push((word, None)),
        }
        i += 1;
    }
    if options.password.is_none() {
        options.password = settings.password.clone().or_else(|| secrets_file(settings, &options.user, remote_name.as_deref()));
    }
    if let Some(user) = &settings.username {
        options.user = user.clone();
    }
    if files.cert.is_some() {
        files.server_name = remote_name.filter(|_| verify_name);
        options.tls = Some(files.setup(settings)?);
        options.prefer_eap = true;
    }
    Ok((options, rest))
}

/// The password in chap-secrets or pap-secrets beside the file ("client server secret [ip]").
fn secrets_file(settings: &Settings, user: &str, server: Option<&str>) -> Option<String> {
    for name in ["chap-secrets", "pap-secrets"] {
        let Ok(path) = find_file(settings, name, &["", ".."]) else { continue };
        let Ok(bytes) = read(&path) else { continue };
        for line in String::from_utf8_lossy(&bytes).lines() {
            let words = profiles::words(line);
            if words.len() >= 3 && words[0] == user && (words[1] == "*" || server.is_none_or(|s| s == words[1])) {
                return Some(words[2].clone());
            }
        }
    }
    None
}

/// Windows' choice of authentication (AuthRestrictions; the EAP type of CustomAuthKey or the
/// profile's EapHostConfig). The credentials are not in the file: --vpn-user, --vpn-password.
pub fn from_windows(auth: Option<u32>, eap_type: Option<u8>, settings: &Settings) -> Result<Options, String> {
    use super::profiles::{AR_CHAP, AR_EAP, AR_MSCHAPV2, AR_PAP};
    let mut options = Options { mtu: 1400, mru: 1400, ..Options::default() };
    options.user = settings.username.clone().ok_or("Windows keeps the user name apart from the profile: give it (--vpn-user, launcher.conf vpn-user)")?;
    options.password = settings.password.clone();
    if let Some(auth) = auth {
        options.refuse = Refuse { pap: auth & AR_PAP == 0, chap: auth & AR_CHAP == 0, mschapv2: auth & AR_MSCHAPV2 == 0, eap: auth & AR_EAP == 0 };
    }
    match eap_type {
        Some(13) if !options.refuse.eap => return Err("EAP-TLS (CustomAuthKey 13): the certificate is in Windows' store, not the profile; export it and use a NetworkManager or pppd profile that names it".into()),
        // PEAP or TTLS: the server's certificate checked with the public roots, as Windows does.
        Some(25 | 21) if !options.refuse.eap => options.tls = Some(TlsFiles::default().setup(settings)?),
        _ => {}
    }
    // The profile chose an EAP method: EAP is taken as the server asks.
    options.prefer_eap = eap_type.is_some() && !options.refuse.eap;
    if options.password.is_none() {
        return Err("Windows keeps the password apart from the profile: give it (--vpn-password, launcher.conf vpn-password)".into());
    }
    Ok(options)
}
