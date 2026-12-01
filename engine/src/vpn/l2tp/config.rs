//! An L2TP/IPsec connection, from the profiles that hold one:
//!
//!   .nmconnection   NetworkManager-l2tp: gateway, user, domain, refuse-*, mtu, mru, lcp-echo-*,
//!                   user-auth-type tls (user-cert, user-key, user-ca); ipsec-enabled with
//!                   ipsec-psk ([vpn-secrets], "0s" base64 too), ipsec-remote-id, ipsec-ike,
//!                   ipsec-esp, ipsec-ikelifetime, ipsec-salifetime; [vpn-secrets] password
//!   rasphone.pbk    Windows' phonebook entry with VpnStrategy 3, 4 or 13 (the key and the
//!                   credentials apart: --vpn-psk, --vpn-user, --vpn-password)
//!   ProfileXML      <VPNProfile> with NativeProtocolType L2tp and its L2tpPsk
//!   .mobileconfig   Apple's VPN payload with VPNType L2TP: PPP's CommRemoteAddress, AuthName,
//!                   AuthPassword, IPSec's SharedSecret
//!   xl2tpd.conf     a [lac NAME] with lns and pppoptfile (pppd's options), the IPsec part from
//!                   an ipsec.conf / ipsec.secrets beside it
//!   ipsec.conf      strongSwan's or Libreswan's transport conn for UDP 1701, its key in
//!                   ipsec.secrets, PPP's options from an xl2tpd.conf beside it
//!
//! Proposals not named are NetworkManager-l2tp's for strongSwan (phase 1:
//! aes256-sha2_256-modp2048 ... 3des-sha1-modp1024; phase 2: aes256-sha1, aes128-sha1, 3des-sha1),
//! lifetimes strongSwan's (3 h, 1 h).
use super::super::ikev2::config::{find_file, read, secret_bytes};
use super::super::ikev2::crypto as v2;
use super::super::plist;
use super::super::ppp;
use super::super::pppconfig;
use super::super::profiles::{self, Network, NmConnection, Phonebook, ProfileXml};
use super::super::Settings;
use super::ikev1::{self, EspTransform, IkeTransform};

pub const DEFAULT_IKE: &str = "aes256-sha2_256-modp2048,aes256-sha2_256-modp1536,aes256-sha2_256-modp1024,aes256-sha1-modp2048,aes256-sha1-modp1536,aes256-sha1-modp1024,aes256-sha1-ecp384,aes128-sha1-modp1024,aes128-sha1-ecp256,3des-sha1-modp2048,3des-sha1-modp1024";
pub const DEFAULT_ESP: &str = "aes256-sha1,aes128-sha1,3des-sha1";
const IKE_LIFETIME: u32 = 3 * 3600;
const SA_LIFETIME: u32 = 3600;

pub struct Config {
    pub server: String,
    /// The pre-shared key (None: L2TP without IPsec).
    pub psk: Option<Vec<u8>>,
    pub ike: Vec<IkeTransform>,
    pub esp: Vec<EspTransform>,
    /// This end's phase 1 ID payload body (None: its address), the server's expected ID.
    pub local_id: Option<Vec<u8>>,
    pub remote_id: Option<String>,
    /// L2TP's Host Name AVP, and the tunnel secret (xl2tpd's challenge).
    pub hostname: String,
    pub tunnel_secret: Option<Vec<u8>>,
    pub ppp: ppp::Options,
    pub network: Network,
    pub warnings: Vec<String>,
}

/// "3h", "60m", "3600s", "3600": seconds.
fn seconds(text: &str) -> Option<u32> {
    let text = text.trim();
    let (number, unit) = text.find(|c: char| !c.is_ascii_digit()).map(|i| text.split_at(i)).unwrap_or((text, ""));
    let n: u32 = number.parse().ok()?;
    Some(match unit.trim() {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        _ => return None,
    })
}

/// strongSwan's proposal text (ike= / esp=, NetworkManager-l2tp's ipsec-ike / ipsec-esp) as
/// IKEv1 transforms: every combination of each proposal's algorithms one transform.
pub fn ike_transforms(text: &str, lifetime: u32, warnings: &mut Vec<String>) -> Result<Vec<IkeTransform>, String> {
    let mut unsupported = Vec::new();
    // Libreswan writes modp groups after a ';'.
    let text = text.replace(';', "-").replace("modp_", "modp").replace("ecp_", "ecp");
    let proposals = v2::parse_proposals(&text, v2::PROTO_IKE, &mut unsupported)?;
    if !unsupported.is_empty() {
        warnings.push(format!("ike: {}: algorithms the engine does not have; left out", unsupported.join(", ")));
    }
    let mut out = Vec::new();
    for proposal in &proposals {
        for encr in proposal.of(v2::TYPE_ENCR) {
            let (id, bits) = match encr.id {
                v2::ENCR_AES_CBC => (ikev1::ENCR_AES_CBC, Some(encr.bits.unwrap_or(128))),
                v2::ENCR_3DES => (ikev1::ENCR_3DES, None),
                _ => {
                    warnings.push(format!("ike: {}: not an IKEv1 cipher; left out", v2::encr_name(encr.id, encr.bits)));
                    continue;
                }
            };
            let hashes: Vec<u16> = proposal
                .of(v2::TYPE_PRF)
                .map(|p| match p.id {
                    v2::PRF_HMAC_SHA2_256 => ikev1::HASH_SHA2_256,
                    v2::PRF_HMAC_SHA2_384 => ikev1::HASH_SHA2_384,
                    v2::PRF_HMAC_SHA2_512 => ikev1::HASH_SHA2_512,
                    _ => ikev1::HASH_SHA1,
                })
                .collect();
            for hash in hashes {
                for group in proposal.of(v2::TYPE_KE) {
                    let t = IkeTransform { encr: id, key_bits: bits, hash, group: group.id, auth: ikev1::AUTH_PSK, lifetime };
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err(format!("ike = {text}: no IKEv1 proposal the engine can make of it"));
    }
    Ok(out)
}

pub fn esp_transforms(text: &str, lifetime: u32, pfs: bool, warnings: &mut Vec<String>) -> Result<Vec<EspTransform>, String> {
    let mut unsupported = Vec::new();
    let text = text.replace(';', "-").replace("modp_", "modp").replace("ecp_", "ecp");
    let proposals = v2::parse_proposals(&text, v2::PROTO_ESP, &mut unsupported)?;
    if !unsupported.is_empty() {
        warnings.push(format!("esp: {}: algorithms the engine does not have; left out", unsupported.join(", ")));
    }
    let mut out = Vec::new();
    for proposal in &proposals {
        let groups: Vec<Option<u16>> = if pfs { proposal.of(v2::TYPE_KE).map(|g| Some(g.id)).collect() } else { Vec::new() };
        let groups = if groups.is_empty() { vec![None] } else { groups };
        for encr in proposal.of(v2::TYPE_ENCR) {
            let (id, bits) = match encr.id {
                v2::ENCR_AES_CBC => (ikev1::ESP_AES_CBC, Some(encr.bits.unwrap_or(128))),
                v2::ENCR_3DES => (ikev1::ESP_3DES, None),
                _ => {
                    warnings.push(format!("esp: {}: not one the engine does in IKEv1; left out", v2::encr_name(encr.id, encr.bits)));
                    continue;
                }
            };
            for integ in proposal.of(v2::TYPE_INTEG) {
                let auth = match integ.id {
                    v2::AUTH_HMAC_SHA1_96 => ikev1::ESP_AUTH_SHA1,
                    v2::AUTH_HMAC_SHA2_256_128 => ikev1::ESP_AUTH_SHA2_256,
                    v2::AUTH_HMAC_SHA2_384_192 => ikev1::ESP_AUTH_SHA2_384,
                    _ => ikev1::ESP_AUTH_SHA2_512,
                };
                for group in &groups {
                    let t = EspTransform { encr: id, key_bits: bits, auth, group: *group, lifetime, mode: ikev1::MODE_UDP_TRANSPORT };
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err(format!("esp = {text}: no ESP proposal the engine can make of it"));
    }
    Ok(out)
}

fn hostname() -> String {
    std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "collabo".into())
}

fn defaults(server: String, psk: Option<Vec<u8>>, ppp: ppp::Options, network: Network, warnings: &mut Vec<String>) -> Result<Config, String> {
    Ok(Config {
        server,
        psk,
        ike: ike_transforms(DEFAULT_IKE, IKE_LIFETIME, warnings)?,
        esp: esp_transforms(DEFAULT_ESP, SA_LIFETIME, false, warnings)?,
        local_id: None,
        remote_id: None,
        hostname: hostname(),
        tunnel_secret: None,
        ppp,
        network,
        warnings: Vec::new(),
    })
}

/// The key a Windows profile leaves out.
fn given_psk(settings: &Settings) -> Result<Vec<u8>, String> {
    settings.psk.as_ref().map(|k| k.as_bytes().to_vec()).ok_or_else(|| "Windows keeps L2TP's pre-shared key apart from the profile: give it (--vpn-psk, launcher.conf vpn-psk)".into())
}

/// A server name without the port Windows' and Apple's fields never have.
fn server_name(text: &str) -> String {
    text.trim().to_string()
}

pub fn parse(text: &str, settings: &Settings) -> Result<Config, String> {
    let mut warnings = Vec::new();
    let mut config = if let Some(nm) = NmConnection::parse(text) {
        from_nm(&nm, settings, &mut warnings)?
    } else if let Some(profile) = ProfileXml::parse(text) {
        let server = profile.servers().into_iter().next().ok_or("the ProfileXML names no server")?;
        let auth = match profile.user_method().as_deref() {
            Some("mschapv2") => Some(profiles::AR_MSCHAPV2),
            Some("eap") => Some(profiles::AR_EAP),
            Some("pap") => Some(profiles::AR_PAP),
            Some("chap") => Some(profiles::AR_CHAP),
            _ => None,
        };
        let ppp = pppconfig::from_windows(auth, profile.eap_type(), settings)?;
        let psk = match profile.native("L2tpPsk") {
            Some(psk) => psk.into_bytes(),
            None => given_psk(settings)?,
        };
        defaults(server_name(&server), Some(psk), ppp, profile.network(), &mut warnings)?
    } else if let Some(entry) = Phonebook::parse(text, None) {
        let server = entry.server().ok_or("the phonebook entry has no PhoneNumber (the server)")?;
        let ppp = pppconfig::from_windows(entry.auth(), entry.eap_type().filter(|_| entry.auth().is_none_or(|a| a & profiles::AR_EAP != 0)), settings)?;
        if entry.entry.get("UsePreSharedKey").map(str::trim) == Some("0") {
            return Err("the phonebook entry's L2TP uses a certificate (UsePreSharedKey=0), which the engine does not do".into());
        }
        defaults(server_name(&server), Some(given_psk(settings)?), ppp, entry.network(), &mut warnings)?
    } else if let Some(vpn) = mobileconfig_l2tp(text)? {
        from_mobileconfig(&vpn, settings, &mut warnings)?
    } else if is_xl2tpd(text) {
        from_xl2tpd(text, settings, &mut warnings)?
    } else if is_l2tp_ipsec_conf(text) {
        from_ipsec_conf(text, settings, None, &mut warnings)?
    } else {
        return Err("not an L2TP profile".into());
    };
    config.warnings.extend(warnings);
    Ok(config)
}

fn from_nm(nm: &NmConnection, settings: &Settings, warnings: &mut Vec<String>) -> Result<Config, String> {
    let gateway = nm.vpn("gateway").ok_or("no gateway (the server)")?;
    let mut ppp = pppconfig::from_nm(nm, settings, ["user-auth-type", "tls", "user-cert", "user-key", "user-certpass", "user-ca"], warnings)?;
    if nm.vpn("mru").is_none() {
        ppp.mru = 1400;
    }
    let ipsec = nm.vpn_yes("ipsec-enabled");
    if nm.vpn_yes("ipsec-ikev2") {
        return Err("ipsec-ikev2: L2TP over IKEv2 is not one the engine does (IKEv1, as Windows and NetworkManager-l2tp's default)".into());
    }
    if nm.vpn("machine-auth-type").is_some_and(|t| t == "tls") {
        return Err("machine-auth-type tls: IKEv1 with certificates is not one the engine does (a pre-shared key)".into());
    }
    let psk = if ipsec {
        let value = settings.psk.clone().or_else(|| nm.secret("ipsec-psk")).or_else(|| nm.vpn("ipsec-psk")).ok_or("ipsec-enabled, but no ipsec-psk ([vpn-secrets], or --vpn-psk)")?;
        // NetworkManager-l2tp keeps "0s" base64 as it is.
        Some(if value.starts_with("0s") { secret_bytes(&value) } else { value.into_bytes() })
    } else {
        warnings.push("ipsec-enabled is not yes: L2TP without IPsec, in the clear (PPP's own authentication only)".into());
        None
    };
    let ike_lifetime = nm.vpn("ipsec-ikelifetime").and_then(|v| seconds(&v)).unwrap_or(IKE_LIFETIME);
    let sa_lifetime = nm.vpn("ipsec-salifetime").and_then(|v| seconds(&v)).unwrap_or(SA_LIFETIME);
    let ike = ike_transforms(&nm.vpn("ipsec-ike").unwrap_or_else(|| DEFAULT_IKE.into()), ike_lifetime, warnings)?;
    let esp = esp_transforms(&nm.vpn("ipsec-esp").unwrap_or_else(|| DEFAULT_ESP.into()), sa_lifetime, nm.vpn_yes("ipsec-pfs"), warnings)?;
    let remote_id = nm.vpn("ipsec-remote-id").or_else(|| nm.vpn("ipsec-gateway-id"));
    let local_id = nm.vpn("ipsec-group-name").map(|name| ikev1::id_body(ikev1::ID_KEY_ID, 0, 0, name.trim_start_matches('@').trim_start_matches('#').as_bytes()));
    Ok(Config { server: gateway, psk, ike, esp, local_id, remote_id, hostname: hostname(), tunnel_secret: None, ppp, network: nm.network(), warnings: Vec::new() })
}

/// Apple's VPN payload with VPNType L2TP.
pub fn mobileconfig_l2tp(text: &str) -> Result<Option<plist::Value>, String> {
    if !super::super::ikev2::config::is_mobileconfig(text) {
        return Ok(None);
    }
    let profile = plist::parse(text)?;
    let payloads = profile.array("PayloadContent");
    Ok(payloads.iter().find(|p| p.str("PayloadType") == Some("com.apple.vpn.managed") && p.str("VPNType") == Some("L2TP")).cloned())
}

fn from_mobileconfig(vpn: &plist::Value, settings: &Settings, warnings: &mut Vec<String>) -> Result<Config, String> {
    let ppp_dict = vpn.get("PPP").ok_or("the L2TP payload has no PPP dictionary")?;
    let server = ppp_dict.str("CommRemoteAddress").ok_or("PPP has no CommRemoteAddress (the server)")?.to_string();
    let user = settings.username.clone().or_else(|| ppp_dict.str("AuthName").map(str::to_string)).ok_or("PPP has no AuthName (or --vpn-user)")?;
    let password = settings.password.clone().or_else(|| ppp_dict.str("AuthPassword").map(str::to_string));
    let ipsec = vpn.get("IPSec");
    let psk = match ipsec {
        Some(ipsec) => {
            if ipsec.str("AuthenticationMethod").is_some_and(|m| m != "SharedSecret") {
                return Err(format!("IPSec AuthenticationMethod {}: certificates are not done (a SharedSecret)", ipsec.str("AuthenticationMethod").unwrap_or("")));
            }
            let secret = ipsec.data("SharedSecret").map(<[u8]>::to_vec).or_else(|| ipsec.str("SharedSecret").map(|s| s.as_bytes().to_vec()));
            Some(secret.or_else(|| settings.psk.as_ref().map(|k| k.as_bytes().to_vec())).ok_or("IPSec has no SharedSecret (or --vpn-psk)")?)
        }
        None => None,
    };
    let local_id = ipsec.and_then(|i| i.str("LocalIdentifier")).map(|id| ikev1::id_body(ikev1::ID_KEY_ID, 0, 0, id.as_bytes()));
    let ppp = ppp::Options { user, password, mtu: 1400, mru: 1400, ..ppp::Options::default() };
    let mut config = defaults(server, psk, ppp, Network::default(), warnings)?;
    config.local_id = local_id;
    if vpn.get("PPP").and_then(|p| p.str("AuthEAPPlugins")).is_some() {
        warnings.push("PPP AuthEAPPlugins (RSA SecurID and the like) are not done; the password is used".into());
    }
    Ok(config)
}

/// An xl2tpd.conf with a [lac NAME].
pub fn is_xl2tpd(text: &str) -> bool {
    profiles::ini(text).iter().any(|s| s.name.to_ascii_lowercase().starts_with("lac ") || s.name.eq_ignore_ascii_case("lac default"))
}

/// An ipsec.conf with a transport conn for L2TP (UDP 1701).
pub fn is_l2tp_ipsec_conf(text: &str) -> bool {
    conns(text).iter().any(|(name, keys)| name != "%default" && is_l2tp_conn(keys))
}

fn is_l2tp_conn(keys: &[(String, String)]) -> bool {
    let get = |k: &str| keys.iter().find(|(key, _)| key == k).map(|(_, v)| v.to_ascii_lowercase());
    get("type").as_deref() == Some("transport")
        && [get("rightprotoport"), get("leftprotoport")].iter().flatten().any(|p| p.contains("1701") || p.contains("l2tp"))
        && get("auto").as_deref() != Some("ignore")
}

/// ipsec.conf's conns: name, its keys (%default's and also='s first).
fn conns(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut raw: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut current: Option<usize> = None;
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        let indented = line.starts_with(|c: char| c.is_whitespace());
        if !indented {
            current = None;
            if let Some(name) = trimmed.strip_prefix("conn ") {
                raw.push((name.trim().to_string(), Vec::new()));
                current = Some(raw.len() - 1);
            }
            continue;
        }
        if let (Some(index), Some((key, value))) = (current, trimmed.trim().split_once('=')) {
            raw[index].1.push((key.trim().to_ascii_lowercase(), value.trim().trim_matches('"').to_string()));
        }
    }
    let defaults: Vec<(String, String)> = raw.iter().find(|(n, _)| n == "%default").map(|(_, k)| k.clone()).unwrap_or_default();
    raw.iter()
        .map(|(name, keys)| {
            let mut all = defaults.clone();
            if let Some((_, also)) = keys.iter().find(|(k, _)| k == "also") {
                if let Some((_, included)) = raw.iter().find(|(n, _)| n == also) {
                    all.extend(included.clone());
                }
            }
            all.extend(keys.clone());
            // The last value of a key wins.
            let mut merged: Vec<(String, String)> = Vec::new();
            for (k, v) in all {
                merged.retain(|(key, _)| *key != k);
                merged.push((k, v));
            }
            (name.clone(), merged)
        })
        .collect()
}

/// The key ipsec.secrets has for the server (or any: ": PSK ...").
fn secrets_psk(settings: &Settings, server: &str) -> Option<Vec<u8>> {
    let path = find_file(settings, "ipsec.secrets", &["", ".."]).ok()?;
    let text = String::from_utf8_lossy(&read(&path).ok()?).into_owned();
    let mut fallback = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((ids, secret)) = line.split_once(':') else { continue };
        let secret = secret.trim();
        let Some(value) = secret.strip_prefix("PSK").map(str::trim) else { continue };
        let bytes = secret_bytes(value);
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if ids.iter().any(|id| *id == server || id.trim_start_matches('@') == server) {
            return Some(bytes);
        }
        // Else the first one (": PSK ...", "%any ..."), as the only key there usually is.
        if fallback.is_none() {
            fallback = Some(bytes);
        }
    }
    fallback
}

fn from_ipsec_conf(text: &str, settings: &Settings, ppp: Option<(ppp::Options, Option<Vec<u8>>, String)>, warnings: &mut Vec<String>) -> Result<Config, String> {
    let (name, keys) = conns(text).into_iter().find(|(name, keys)| name != "%default" && is_l2tp_conn(keys)).ok_or("no transport conn for L2TP (type=transport, rightprotoport=17/1701)")?;
    let get = |k: &str| keys.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    if get("keyexchange").is_some_and(|k| k.eq_ignore_ascii_case("ikev2")) || get("ikev2").is_some_and(|k| k.eq_ignore_ascii_case("insist")) {
        return Err(format!("conn {name}: L2TP over IKEv2 is not one the engine does"));
    }
    let authby = get("authby").unwrap_or_else(|| "secret".into()).to_ascii_lowercase();
    if !matches!(authby.as_str(), "secret" | "psk") {
        return Err(format!("conn {name}: authby={authby}: the engine does IKEv1 with a pre-shared key (authby=secret)"));
    }
    let server = get("right").filter(|r| !r.starts_with('%')).ok_or_else(|| format!("conn {name}: no right= (the server)"))?;
    let psk = match settings.psk.as_ref() {
        Some(psk) => psk.as_bytes().to_vec(),
        None => secrets_psk(settings, &server).ok_or_else(|| format!("conn {name}: no PSK for {server} in ipsec.secrets beside it (or --vpn-psk)"))?,
    };
    let ike_lifetime = get("ikelifetime").and_then(|v| seconds(&v)).unwrap_or(IKE_LIFETIME);
    let sa_lifetime = get("lifetime").or_else(|| get("salifetime")).or_else(|| get("keylife")).and_then(|v| seconds(&v)).unwrap_or(SA_LIFETIME);
    let ike = ike_transforms(&get("ike").unwrap_or_else(|| DEFAULT_IKE.into()), ike_lifetime, warnings)?;
    let pfs = get("pfs").is_some_and(|v| v == "yes");
    let esp = esp_transforms(&get("esp").or_else(|| get("phase2alg")).unwrap_or_else(|| DEFAULT_ESP.into()), sa_lifetime, pfs, warnings)?;
    let remote_id = get("rightid").filter(|r| !r.starts_with('%'));
    let local_id = get("leftid").filter(|l| !l.starts_with('%')).map(|id| {
        let id = id.trim_start_matches('@');
        if let Ok(std::net::IpAddr::V4(ip)) = id.parse() {
            ikev1::id_body(ikev1::ID_IPV4_ADDR, 0, 0, &ip.octets())
        } else if id.contains('@') {
            ikev1::id_body(ikev1::ID_USER_FQDN, 0, 0, id.as_bytes())
        } else {
            ikev1::id_body(ikev1::ID_FQDN, 0, 0, id.trim_start_matches('#').as_bytes())
        }
    });
    let (ppp, tunnel_secret, hostname) = match ppp {
        Some(found) => found,
        None => {
            // PPP's options from an xl2tpd.conf beside it, else the launcher's credentials.
            match find_file(settings, "xl2tpd.conf", &["", "xl2tpd"]).ok().and_then(|p| read(&p).ok()) {
                Some(bytes) => {
                    let xl2tpd = String::from_utf8_lossy(&bytes).into_owned();
                    lac_ppp(&xl2tpd, settings, warnings)?
                }
                None => {
                    let user = settings.username.clone().ok_or("no xl2tpd.conf beside the ipsec.conf for PPP's options, and no --vpn-user")?;
                    (ppp::Options { user, password: settings.password.clone(), mtu: 1400, mru: 1400, ..ppp::Options::default() }, None, hostname())
                }
            }
        }
    };
    Ok(Config { server, psk: Some(psk), ike, esp, local_id, remote_id, hostname, tunnel_secret, ppp, network: Network::default(), warnings: Vec::new() })
}

/// The [lac]'s PPP options (its pppoptfile read), its tunnel secret, its host name.
fn lac_ppp(text: &str, settings: &Settings, warnings: &mut Vec<String>) -> Result<(ppp::Options, Option<Vec<u8>>, String), String> {
    let sections = profiles::ini(text);
    let lac = sections.iter().find(|s| s.name.to_ascii_lowercase().starts_with("lac ")).ok_or("no [lac NAME] in xl2tpd.conf")?;
    let mut words = Vec::new();
    if let Some(file) = lac.value("pppoptfile") {
        let path = find_file(settings, file, &["", "ppp", "peers"])?;
        words = profiles::words(&String::from_utf8_lossy(&read(&path)?));
    }
    // xl2tpd's own PPP-related keys.
    if let Some(name) = lac.value("name") {
        words.extend(["name".to_string(), name.to_string()]);
    }
    for (key, option) in [("refuse pap", "refuse-pap"), ("refuse chap", "refuse-chap")] {
        if lac.yes(key) {
            words.push(option.to_string());
        }
    }
    let (mut ppp, _) = pppconfig::from_pppd(&words, settings, warnings)?;
    ppp.peer_dns = true;
    if ppp.mru == 1500 {
        ppp.mru = 1400;
    }
    if ppp.mtu == 1500 {
        ppp.mtu = 1400;
    }
    if ppp.user.is_empty() {
        return Err("no user name (pppd's name or user in the pppoptfile, xl2tpd's name, or --vpn-user)".into());
    }
    let hostname = lac.value("hostname").map(str::to_string).unwrap_or_else(hostname);
    // xl2tpd's challenge = yes: the tunnel secret of l2tp-secrets.
    let secret = l2tp_secret(settings, lac.value("lns").unwrap_or("")).filter(|_| lac.yes("challenge"));
    Ok((ppp, secret, hostname))
}

/// xl2tpd's l2tp-secrets: "them us secret".
fn l2tp_secret(settings: &Settings, server: &str) -> Option<Vec<u8>> {
    let path = find_file(settings, "l2tp-secrets", &["", ".."]).ok()?;
    let text = String::from_utf8_lossy(&read(&path).ok()?).into_owned();
    text.lines().map(profiles::words).find(|w| w.len() >= 3 && (w[0] == server || w[0] == "*")).map(|w| w[2].as_bytes().to_vec())
}

fn from_xl2tpd(text: &str, settings: &Settings, warnings: &mut Vec<String>) -> Result<Config, String> {
    let sections = profiles::ini(text);
    let lac = sections.iter().find(|s| s.name.to_ascii_lowercase().starts_with("lac ")).ok_or("no [lac NAME]")?;
    let server = lac.value("lns").ok_or("the [lac] has no lns (the server)")?.to_string();
    let found = lac_ppp(text, settings, warnings)?;
    // The IPsec part: an ipsec.conf beside it (strongSwan's, Libreswan's), else none.
    let ipsec = ["ipsec.conf", "ipsec.d/l2tp.conf"].iter().find_map(|name| find_file(settings, name, &["", "..", "ipsec.d"]).ok()).and_then(|p| read(&p).ok());
    match ipsec.map(|b| String::from_utf8_lossy(&b).into_owned()).filter(|t| is_l2tp_ipsec_conf(t)) {
        Some(conf) => {
            let mut config = from_ipsec_conf(&conf, settings, Some(found), warnings)?;
            config.server = server;
            Ok(config)
        }
        None => match settings.psk.as_ref() {
            Some(psk) => {
                let (ppp, secret, hostname) = found;
                let mut config = defaults(server, Some(psk.as_bytes().to_vec()), ppp, Network::default(), warnings)?;
                config.tunnel_secret = secret;
                config.hostname = hostname;
                Ok(config)
            }
            None => {
                warnings.push("no ipsec.conf beside xl2tpd.conf (nor --vpn-psk): L2TP without IPsec, in the clear".into());
                let (ppp, secret, hostname) = found;
                let mut config = defaults(server, None, ppp, Network::default(), warnings)?;
                config.tunnel_secret = secret;
                config.hostname = hostname;
                Ok(config)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings::default()
    }

    #[test]
    fn proposals_of_networkmanager() {
        let mut warnings = Vec::new();
        let ike = ike_transforms(DEFAULT_IKE, IKE_LIFETIME, &mut warnings).unwrap();
        assert_eq!(ike.len(), 11);
        assert_eq!(ike[0], IkeTransform { encr: ikev1::ENCR_AES_CBC, key_bits: Some(256), hash: ikev1::HASH_SHA2_256, group: 14, auth: ikev1::AUTH_PSK, lifetime: 10800 });
        assert_eq!(ike[10], IkeTransform { encr: ikev1::ENCR_3DES, key_bits: None, hash: ikev1::HASH_SHA1, group: 2, auth: ikev1::AUTH_PSK, lifetime: 10800 });
        let esp = esp_transforms(DEFAULT_ESP, SA_LIFETIME, false, &mut warnings).unwrap();
        assert_eq!(esp.iter().map(|e| e.describe()).collect::<Vec<_>>(), ["AES_CBC_256/HMAC_SHA1_96", "AES_CBC_128/HMAC_SHA1_96", "3DES_CBC/HMAC_SHA1_96"]);
        assert!(warnings.is_empty(), "{warnings:?}");
        // Libreswan's spelling.
        let ike = ike_transforms("aes256-sha1;modp2048,3des-sha1;modp1024", 3600, &mut warnings).unwrap();
        assert_eq!(ike.iter().map(|t| t.group).collect::<Vec<_>>(), [14, 2]);
    }

    #[test]
    fn networkmanager() {
        let text = "[connection]\nid=work\ntype=vpn\n\n[vpn]\ngateway=vpn.example.com\nipsec-enabled=yes\nipsec-remote-id=vpn.example.com\nuser=alice\npassword-flags=0\n\
            ipsec-psk-flags=0\nrefuse-pap=yes\nservice-type=org.freedesktop.NetworkManager.l2tp\n\n[vpn-secrets]\nipsec-psk=0sc2VjcmV0IGtleQ==\npassword=pw\n";
        let config = parse(text, &settings()).unwrap();
        assert_eq!((config.server.as_str(), config.psk.as_deref()), ("vpn.example.com", Some(&b"secret key"[..])));
        assert_eq!(config.remote_id.as_deref(), Some("vpn.example.com"));
        assert_eq!((config.ppp.user.as_str(), config.ppp.password.as_deref(), config.ppp.mru, config.ppp.mtu), ("alice", Some("pw"), 1400, 1400));
        assert!(config.ppp.refuse.pap);
        let plain = parse(&text.replace("ipsec-enabled=yes\n", ""), &settings()).unwrap();
        assert!(plain.psk.is_none() && plain.warnings.iter().any(|w| w.contains("without IPsec")));
    }

    #[test]
    fn windows_and_apple() {
        let pbk = "[Work]\r\nVpnStrategy=3\r\nAuthRestrictions=512\r\nMEDIA=rastapi\r\nDevice=WAN Miniport (L2TP)\r\nPhoneNumber=vpn.example.com\r\nUsePreSharedKey=1\r\n";
        let given = Settings { username: Some("alice".into()), password: Some("pw".into()), ..Settings::default() };
        assert!(parse(pbk, &given).err().unwrap().contains("--vpn-psk"));
        let given = Settings { psk: Some("k".into()), ..given };
        let config = parse(pbk, &given).unwrap();
        assert_eq!((config.server.as_str(), config.psk.as_deref()), ("vpn.example.com", Some(&b"k"[..])));
        let xml = "<VPNProfile><NativeProfile><Servers>vpn.example.com</Servers><NativeProtocolType>L2tp</NativeProtocolType><L2tpPsk>xml key</L2tpPsk>\
            <Authentication><UserMethod>Mschapv2</UserMethod></Authentication></NativeProfile></VPNProfile>";
        assert_eq!(parse(xml, &given).unwrap().psk.as_deref(), Some(&b"xml key"[..]));
        let apple = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict>\
            <key>PayloadType</key><string>com.apple.vpn.managed</string><key>VPNType</key><string>L2TP</string>\
            <key>PPP</key><dict><key>CommRemoteAddress</key><string>vpn.example.com</string><key>AuthName</key><string>bob</string>\
            <key>AuthPassword</key><string>bobpw</string></dict><key>IPSec</key><dict><key>AuthenticationMethod</key><string>SharedSecret</string>\
            <key>SharedSecret</key><data>YXBwbGUga2V5</data></dict></dict></array><key>PayloadType</key><string>Configuration</string></dict></plist>";
        let config = parse(apple, &settings()).unwrap();
        assert_eq!((config.server.as_str(), config.psk.as_deref(), config.ppp.user.as_str()), ("vpn.example.com", Some(&b"apple key"[..]), "bob"));
    }

    #[test]
    fn ipsec_conf_and_xl2tpd() {
        let dir = std::env::temp_dir().join(format!("collabo-l2tp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ipsec.secrets"), "%any vpn.example.com : PSK \"conf key\"\n").unwrap();
        std::fs::write(dir.join("options.l2tpd.client"), "ipcp-accept-local\nrefuse-eap\nname carol\npassword carolpw\nmtu 1410\nmru 1410\n").unwrap();
        let xl2tpd = "[lac work]\nlns = vpn.example.com\nppp debug = yes\npppoptfile = options.l2tpd.client\nlength bit = yes\n";
        std::fs::write(dir.join("xl2tpd.conf"), xl2tpd).unwrap();
        let conf = "config setup\n\nconn %default\n  ikelifetime=60m\n  keylife=20m\n\nconn work\n  keyexchange=ikev1\n  authby=secret\n  type=transport\n  left=%defaultroute\n  \
            leftprotoport=17/1701\n  right=vpn.example.com\n  rightprotoport=17/1701\n  ike=aes128-sha1-modp2048!\n  esp=aes128-sha1!\n  auto=add\n";
        std::fs::write(dir.join("ipsec.conf"), conf).unwrap();
        assert!(is_l2tp_ipsec_conf(conf) && is_xl2tpd(xl2tpd));
        let given = Settings { path: Some(dir.join("ipsec.conf")), ..Settings::default() };
        let config = parse(conf, &given).unwrap();
        assert_eq!((config.psk.as_deref(), config.ppp.user.as_str(), config.ppp.mtu), (Some(&b"conf key"[..]), "carol", 1410));
        assert_eq!((config.ike.len(), config.ike[0].lifetime, config.esp[0].lifetime), (1, 3600, 1200));
        let given = Settings { path: Some(dir.join("xl2tpd.conf")), ..Settings::default() };
        let config = parse(xl2tpd, &given).unwrap();
        assert_eq!((config.server.as_str(), config.psk.as_deref(), config.ppp.password.as_deref()), ("vpn.example.com", Some(&b"conf key"[..]), Some("carolpw")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
