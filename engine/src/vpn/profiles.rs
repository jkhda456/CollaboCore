//! The VPN profiles that name more than one protocol, read into their parts: NetworkManager's
//! keyfiles (.nmconnection: [connection], [vpn] with its service-type, [vpn-secrets], [ipv4]),
//! Windows' phonebook (rasphone.pbk: one [entry] per connection, VpnStrategy, PhoneNumber) and
//! its VPNv2 ProfileXML (<VPNProfile><NativeProfile>), pppd's options files (a peers file
//! whose pty runs sstpc), and (detected here, read by l2tp/ and openconnect/config.rs)
//! xl2tpd.conf, an ipsec.conf with L2TP's transport conn, Apple's L2TP and AnyConnect payloads,
//! Cisco's AnyConnect profiles. Each protocol's config.rs takes what it needs from them.
use std::net::IpAddr;

use super::{xml, Addressing, Cidr, Kind};

// ---- INI files (keyfiles, phonebooks) ------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Section {
    pub name: String,
    /// The keys in their order (a phonebook repeats some: PhoneNumber, DEVICE).
    pub entries: Vec<(String, String)>,
}

impl Section {
    /// The first value of `key` (case aside).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }

    /// Its value, unless empty.
    pub fn value(&self, key: &str) -> Option<&str> {
        self.get(key).map(str::trim).filter(|v| !v.is_empty())
    }

    pub fn yes(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1"))
    }
}

/// An INI file's sections ("" for keys before the first).
pub fn ini(text: &str) -> Vec<Section> {
    let mut sections = vec![Section::default()];
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            sections.push(Section { name: line[1..line.len() - 1].trim().to_string(), entries: Vec::new() });
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            sections.last_mut().unwrap().entries.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    sections
}

/// The text of a file that may be UTF-16 (a phonebook saved by Windows).
pub fn decode(bytes: &[u8]) -> String {
    let utf16 = |little: bool, body: &[u8]| {
        let units: Vec<u16> = body.chunks_exact(2).map(|c| if little { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(true, rest),
        [0xfe, 0xff, rest @ ..] => utf16(false, rest),
        // UTF-16 without a mark: every other byte zero.
        [a, 0, b, 0, ..] if *a != 0 && *b != 0 => utf16(true, bytes),
        _ => String::from_utf8(bytes.to_vec()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

// ---- NetworkManager keyfiles --------------------------------------------------------------------

/// A NetworkManager connection (/etc/NetworkManager/system-connections/NAME.nmconnection, or
/// `nmcli connection export` for the VPN plugins).
pub struct NmConnection {
    sections: Vec<Section>,
}

/// A keyfile value's escapes (GKeyFile: \s \t \n \r \\).
fn nm_unescape(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

impl NmConnection {
    pub fn parse(text: &str) -> Option<NmConnection> {
        let sections = ini(text);
        let connection = sections.iter().find(|s| s.name == "connection")?;
        connection.get("type")?;
        Some(NmConnection { sections })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn sections_starting(&self, prefix: &str) -> impl Iterator<Item = &Section> {
        let prefix = prefix.to_string();
        self.sections.iter().filter(move |s| s.name.starts_with(&prefix))
    }

    fn item(&self, section: &str, key: &str) -> Option<String> {
        self.section(section)?.get(key).map(nm_unescape).filter(|v| !v.is_empty())
    }

    /// `[connection] type`: vpn, wireguard, ...
    pub fn kind(&self) -> String {
        self.item("connection", "type").unwrap_or_default()
    }

    /// The VPN plugin's name, without "org.freedesktop.NetworkManager." (sstp, l2tp, openvpn,
    /// strongswan, openconnect, ...).
    pub fn service(&self) -> String {
        let service = self.item("vpn", "service-type").unwrap_or_default();
        service.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
    }

    /// One of the plugin's data items.
    pub fn vpn(&self, key: &str) -> Option<String> {
        self.item("vpn", key)
    }

    pub fn vpn_yes(&self, key: &str) -> bool {
        self.vpn(key).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1"))
    }

    pub fn vpn_number(&self, key: &str) -> Option<u32> {
        self.vpn(key).and_then(|v| v.trim().parse().ok())
    }

    /// One of its secrets ([vpn-secrets]; `nmcli connection export` leaves them out, and
    /// NetworkManager keeps only those whose *-flags are 0 here).
    pub fn secret(&self, key: &str) -> Option<String> {
        self.item("vpn-secrets", key)
    }

    /// Any section's item.
    pub fn get(&self, section: &str, key: &str) -> Option<String> {
        self.item(section, key)
    }

    /// What [ipv4] says about the tunnel's DNS and routes.
    pub fn network(&self) -> Network {
        let mut network = Network::default();
        let Some(ipv4) = self.section("ipv4") else { return network };
        let list = |key: &str| -> Vec<String> { ipv4.get(key).map(|v| v.split([';', ',']).map(|s| nm_unescape(s.trim())).filter(|s| !s.is_empty()).collect()).unwrap_or_default() };
        network.dns = list("dns").iter().filter_map(|d| d.parse().ok()).collect();
        network.search = list("dns-search").into_iter().filter(|s| s != "~").collect();
        network.ignore_auto_dns = ipv4.yes("ignore-auto-dns");
        if ipv4.yes("never-default") {
            // route1=10.0.0.0/8[,gateway[,metric]]
            let mut routes: Vec<(u32, Cidr)> = ipv4
                .entries
                .iter()
                .filter_map(|(k, v)| k.strip_prefix("route").and_then(|n| n.parse::<u32>().ok()).map(|n| (n, v)))
                .filter_map(|(n, v)| Cidr::parse(v.split(',').next().unwrap_or("").trim()).ok().map(|c| (n, c.network())))
                .collect();
            routes.sort_by_key(|(n, _)| *n);
            network.routes = Some(routes.into_iter().map(|(_, c)| c).collect());
        }
        network
    }
}

/// What a profile says about the network inside the tunnel, beside what the server gives.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    /// Only the profile's DNS servers, not the server's.
    pub ignore_auto_dns: bool,
    /// A split tunnel: only these (None: everything).
    pub routes: Option<Vec<Cidr>>,
}

impl Network {
    pub fn apply(&self, addressing: &mut Addressing) {
        if self.ignore_auto_dns {
            addressing.dns.clear();
        }
        for dns in &self.dns {
            if !addressing.dns.contains(dns) {
                addressing.dns.insert(0, *dns);
            }
        }
        addressing.search.extend(self.search.iter().cloned());
        if let Some(routes) = &self.routes {
            addressing.routes = routes.clone();
        }
    }
}

// ---- Windows' phonebook and ProfileXML ----------------------------------------------------------

/// AuthRestrictions' bits (MS-RRASM 2.2.2.2.58, as its sample's 544 = CHAP + MS-CHAPv2 has them).
pub const AR_PAP: u32 = 8;
pub const AR_CHAP: u32 = 32;
pub const AR_EAP: u32 = 128;
pub const AR_MSCHAPV2: u32 = 512;
pub const AR_IKEV2_CERTIFICATE: u32 = 2048;
pub const AR_IKEV2_PSK: u32 = 4096;

/// One phonebook entry ([Name] in rasphone.pbk) that is a VPN.
pub struct Phonebook {
    pub entry: Section,
}

impl Phonebook {
    /// The VPN entry named `name` (None: the first).
    pub fn parse(text: &str, name: Option<&str>) -> Option<Phonebook> {
        let sections = ini(text);
        let is_vpn = |s: &Section| s.get("VpnStrategy").is_some() || s.get("MEDIA").is_some_and(|m| m.eq_ignore_ascii_case("rastapi"));
        let entry = match name {
            Some(name) => sections.into_iter().find(|s| s.name.eq_ignore_ascii_case(name) && is_vpn(s)),
            None => sections.into_iter().find(is_vpn),
        }?;
        Some(Phonebook { entry })
    }

    /// The protocol it uses: VpnStrategy (ras.h's VS_*), else the device's name ("WAN Miniport
    /// (SSTP)"). PPTP (1, 2) is not one the engine can do; "first" falls back to the next only
    /// on Windows, the engine takes the first it can do.
    pub fn kind(&self) -> Result<Kind, String> {
        let strategy: u32 = self.entry.get("VpnStrategy").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        let device = self.entry.entries.iter().filter(|(k, _)| k == "Device").map(|(_, v)| v.to_ascii_lowercase()).collect::<Vec<_>>().join(" ");
        Ok(match strategy {
            3 | 4 | 13 => Kind::L2tp,
            5 | 6 | 12 => Kind::Sstp,
            7 | 8 | 14 => Kind::Ikev2,
            1 => return Err("VpnStrategy=1 is PPTP, which the engine cannot do (GRE needs a raw socket)".into()),
            // PPTP first, then L2TP (Windows' order).
            2 => Kind::L2tp,
            _ if device.contains("(sstp)") => Kind::Sstp,
            _ if device.contains("(l2tp)") => Kind::L2tp,
            _ if device.contains("(pptp)") => return Err("the entry's device is PPTP's, which the engine cannot do (GRE needs a raw socket)".into()),
            // Automatic: IKEv2 first, as Windows tries it.
            _ => Kind::Ikev2,
        })
    }

    /// The server: the first PhoneNumber.
    pub fn server(&self) -> Option<String> {
        self.entry.value("PhoneNumber").map(str::to_string)
    }

    /// AuthRestrictions, when it is there.
    pub fn auth(&self) -> Option<u32> {
        self.entry.get("AuthRestrictions").and_then(|v| v.trim().parse().ok())
    }

    /// The EAP method (CustomAuthKey: 13 EAP-TLS, 25 PEAP, 26 EAP-MSCHAPv2), when EAP is one.
    pub fn eap_type(&self) -> Option<u8> {
        self.entry.get("CustomAuthKey").and_then(|v| v.trim().parse().ok()).filter(|t| *t != 0)
    }

    /// Its DNS servers, when the entry names them (IpNameAssign=2: static).
    pub fn network(&self) -> Network {
        let mut network = Network::default();
        if self.entry.get("IpNameAssign").map(str::trim) == Some("2") {
            for key in ["IpDnsAddress", "IpDns2Address"] {
                if let Some(ip) = self.entry.get(key).and_then(|v| v.trim().parse::<IpAddr>().ok()).filter(|ip| !ip.is_unspecified()) {
                    network.dns.push(ip);
                }
            }
            network.ignore_auto_dns = !network.dns.is_empty();
        }
        if let Some(suffix) = self.entry.value("IpDnsSuffix") {
            network.search.push(suffix.to_string());
        }
        network
    }
}

/// A VPNv2 ProfileXML (Intune, the VPNv2 CSP, Add-VpnConnection's -ProfileXML) with a native
/// profile.
pub struct ProfileXml {
    pub root: xml::Element,
}

impl ProfileXml {
    pub fn parse(text: &str) -> Option<ProfileXml> {
        let start = text.find("<VPNProfile")?;
        let root = xml::parse(&text[start..]).ok()?;
        root.child("NativeProfile")?;
        Some(ProfileXml { root })
    }

    pub fn native(&self, path: &str) -> Option<String> {
        self.root.child("NativeProfile")?.text_at(path).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string)
    }

    /// NativeProtocolType (Automatic: the first of ProtocolList, else IKEv2 as Windows tries).
    pub fn kind(&self) -> Result<Kind, String> {
        let mut protocol = self.native("NativeProtocolType").unwrap_or_else(|| "Automatic".into()).to_ascii_lowercase();
        if protocol == "protocollist" || protocol == "automatic" {
            let listed = self.root.child("NativeProfile").and_then(|n| n.find("NativeProtocolList")).and_then(|l| l.child("Type")).map(|t| t.text.to_ascii_lowercase());
            protocol = listed.unwrap_or_else(|| "ikev2".into());
        }
        match protocol.as_str() {
            "sstp" => Ok(Kind::Sstp),
            "l2tp" => Ok(Kind::L2tp),
            "ikev2" => Ok(Kind::Ikev2),
            "pptp" => Err("NativeProtocolType Pptp: PPTP, which the engine cannot do (GRE needs a raw socket)".into()),
            other => Err(format!("NativeProtocolType {other}: not a protocol the engine knows")),
        }
    }

    /// Servers: "host;friendly name", several separated by commas.
    pub fn servers(&self) -> Vec<String> {
        self.native("Servers").map(|s| s.split(',').map(|e| e.split(';').next().unwrap_or("").trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
    }

    /// The user's method: Mschapv2, Eap (with its EapHostConfig's type), Pap/Chap.
    pub fn user_method(&self) -> Option<String> {
        self.native("Authentication/UserMethod").map(|m| m.to_ascii_lowercase())
    }

    /// The EAP type in the EapHostConfig (13 EAP-TLS, 25 PEAP, 26 EAP-MSCHAPv2).
    pub fn eap_type(&self) -> Option<u8> {
        let eap = self.root.child("NativeProfile")?.find("Eap")?;
        let method = eap.find("EapMethod").and_then(|m| m.child("Type")).map(|t| t.text.trim().to_string());
        method.or_else(|| {
            // The configuration may be inside as escaped text.
            let text = &eap.find("Configuration")?.text;
            let config = xml::parse(text).ok()?;
            config.find("EapMethod")?.child("Type").map(|t| t.text.trim().to_string())
        })?
        .parse()
        .ok()
    }

    /// Routes (a split tunnel) and DNS from <Route>, <DomainNameInformation>.
    pub fn network(&self) -> Network {
        let mut network = Network::default();
        let split = self.native("RoutingPolicyType").is_some_and(|r| r.eq_ignore_ascii_case("SplitTunnel"));
        if split {
            let routes: Vec<Cidr> = self
                .root
                .children_named("Route")
                .filter(|r| !r.text_at("ExclusionRoute").is_some_and(|e| e.eq_ignore_ascii_case("true")))
                .filter_map(|r| Cidr::parse(&format!("{}/{}", r.text_at("Address")?.trim(), r.text_at("PrefixSize")?.trim())).ok())
                .map(Cidr::network)
                .collect();
            network.routes = Some(routes);
        }
        for info in self.root.children_named("DomainNameInformation") {
            if let Some(servers) = info.text_at("DnsServers") {
                network.dns.extend(servers.split([',', ';']).filter_map(|s| s.trim().parse::<IpAddr>().ok()));
            }
        }
        if let Some(suffix) = self.root.text_at("DnsSuffix").map(str::trim).filter(|s| !s.is_empty()) {
            network.search.extend(suffix.split(',').map(|s| s.trim().to_string()));
        }
        network
    }
}

// ---- pppd's options -------------------------------------------------------------------------------

/// pppd's words: whitespace between them, '#' to the end of the line, quotes and backslashes
/// (options.c's getword); also a shell command line's.
pub fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else { break };
        if first == '#' {
            while chars.peek().is_some_and(|c| *c != '\n') {
                chars.next();
            }
            continue;
        }
        let mut word = String::new();
        let mut quote: Option<char> = None;
        while let Some(&c) = chars.peek() {
            match (quote, c) {
                (None, c) if c.is_whitespace() => break,
                (None, '"' | '\'') => {
                    quote = Some(c);
                    chars.next();
                }
                (Some(q), c) if c == q => {
                    quote = None;
                    chars.next();
                }
                (_, '\\') => {
                    chars.next();
                    match chars.next() {
                        Some('n') if quote.is_some() => word.push('\n'),
                        Some('\n') => {}
                        Some(other) => word.push(other),
                        None => {}
                    }
                }
                _ => {
                    word.push(c);
                    chars.next();
                }
            }
        }
        words.push(word);
    }
    words
}

/// A pppd peers file (/etc/ppp/peers/NAME) whose pty runs sstpc.
pub fn is_sstpc_peers(text: &str) -> bool {
    let words = words(text);
    words.windows(2).any(|w| w[0] == "pty" && w[1].split_whitespace().next().is_some_and(|program| program.rsplit('/').next() == Some("sstpc")))
}

/// "host", "host:port", "[v6]:port", "v6": the host and the port (default when none).
pub fn host_port(text: &str, default: u16) -> Result<(String, u16), String> {
    let text = text.trim();
    let text = text.strip_prefix("https://").unwrap_or(text);
    let text = text.split('/').next().unwrap_or(text);
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| format!("{text}: an IPv6 address without its ]"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().map_err(|_| format!("{text}: the port is not a number"))?,
            None => default,
        };
        return Ok((host.to_string(), port));
    }
    if text.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((text.to_string(), default));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => Ok((host.to_string(), port.parse().map_err(|_| format!("{text}: the port is not a number"))?)),
        None if text.is_empty() => Err("no server".into()),
        None => Ok((text.to_string(), default)),
    }
}

/// The protocol of a profile of these kinds, or why it is one the engine cannot do; None: not
/// one of them.
pub fn detect(text: &str) -> Option<Result<Kind, String>> {
    if let Some(nm) = NmConnection::parse(text) {
        let kind = nm.kind();
        return Some(match (kind.as_str(), nm.service().as_str()) {
            ("wireguard", _) => Ok(Kind::WireGuard),
            ("vpn", "sstp") => Ok(Kind::Sstp),
            ("vpn", "l2tp") => Ok(Kind::L2tp),
            ("vpn", "openvpn") => Ok(Kind::OpenVpn),
            ("vpn", "strongswan") => Ok(Kind::Ikev2),
            ("vpn", "openconnect") => Ok(Kind::OpenConnect),
            ("vpn", "pptp") => Err("a NetworkManager PPTP connection: PPTP is one the engine cannot do (GRE needs a raw socket)".into()),
            ("vpn", "") => Err("a NetworkManager VPN connection without its service-type".into()),
            ("vpn", other) => Err(format!("a NetworkManager connection for its {other} plugin, which the engine does not do (it does WireGuard, OpenVPN, strongSwan, SSTP, L2TP and OpenConnect)")),
            (other, _) => Err(format!("a NetworkManager connection of type {other}, not a VPN")),
        });
    }
    if let Some(profile) = ProfileXml::parse(text) {
        return Some(profile.kind());
    }
    if text.contains("<VPNProfile") {
        return Some(Err("a VPNv2 ProfileXML without a NativeProfile (a plug-in profile: the third-party client's own)".into()));
    }
    if let Some(phonebook) = Phonebook::parse(text, None) {
        return Some(phonebook.kind());
    }
    if is_sstpc_peers(text) {
        return Some(Ok(Kind::Sstp));
    }
    if super::l2tp::config::is_xl2tpd(text) || super::l2tp::config::is_l2tp_ipsec_conf(text) || super::l2tp::config::mobileconfig_l2tp(text).ok().flatten().is_some() {
        return Some(Ok(Kind::L2tp));
    }
    if super::openconnect::config::anyconnect_xml(text).is_some() || super::openconnect::config::mobileconfig_anyconnect(text).ok().flatten().is_some() {
        return Some(Ok(Kind::OpenConnect));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfiles_and_phonebooks() {
        let nm = NmConnection::parse(
            "[connection]\nid=Office\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.sstp\ngateway=vpn.example.com:4443\nuser=CORP\\\\alice\n\
             [vpn-secrets]\npassword=a\\sb\n\n[ipv4]\ndns=10.0.0.53;\ndns-search=corp.example;\nignore-auto-dns=true\nnever-default=true\nroute1=10.0.0.0/8,10.0.0.1,100\nroute2=192.168.50.0/24\nmethod=auto\n",
        )
        .unwrap();
        assert_eq!(nm.service(), "sstp");
        assert_eq!(nm.vpn("user").as_deref(), Some("CORP\\alice"));
        assert_eq!(nm.secret("password").as_deref(), Some("a b"));
        let network = nm.network();
        assert_eq!(network.dns, vec!["10.0.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(network.routes, Some(vec![Cidr::parse("10.0.0.0/8").unwrap(), Cidr::parse("192.168.50.0/24").unwrap()]));
        assert_eq!(detect("[connection]\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.l2tp\n").unwrap(), Ok(Kind::L2tp));
        assert!(detect("[connection]\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.pptp\n").unwrap().unwrap_err().contains("PPTP"));

        let pbk = "[Home]\r\nEncoding=1\r\nVpnStrategy=0\r\n[Office]\r\nEncoding=1\r\nType=2\r\nVpnStrategy=5\r\nAuthRestrictions=544\r\nIpNameAssign=2\r\nIpDnsAddress=10.0.0.53\r\nIpDns2Address=0.0.0.0\r\nMEDIA=rastapi\r\nDEVICE=vpn\r\nPhoneNumber=vpn.example.com\r\nPhoneNumber=backup.example.com\r\n";
        let entry = Phonebook::parse(pbk, Some("office")).unwrap();
        assert_eq!(entry.kind(), Ok(Kind::Sstp));
        assert_eq!(entry.server().as_deref(), Some("vpn.example.com"));
        assert_eq!(entry.auth(), Some(AR_CHAP | AR_MSCHAPV2));
        assert_eq!(entry.network().dns, vec!["10.0.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(Phonebook::parse(pbk, None).unwrap().kind(), Ok(Kind::Ikev2));
        let utf16: Vec<u8> = [0xff, 0xfe].into_iter().chain(pbk.encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
        assert_eq!(decode(&utf16), pbk);
        assert_eq!(detect(pbk).unwrap(), Ok(Kind::Ikev2));
    }

    #[test]
    fn profile_xml() {
        let text = "<VPNProfile><ProfileName>Office</ProfileName><NativeProfile><Servers>vpn.example.com;Office,vpn2.example.com</Servers>\
            <NativeProtocolType>Sstp</NativeProtocolType><Authentication><UserMethod>Eap</UserMethod><Eap><Configuration>\
            &lt;EapHostConfig xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\"&gt;&lt;EapMethod&gt;&lt;Type xmlns=\"http://www.microsoft.com/provisioning/EapCommon\"&gt;25&lt;/Type&gt;&lt;/EapMethod&gt;&lt;/EapHostConfig&gt;\
            </Configuration></Eap></Authentication><RoutingPolicyType>SplitTunnel</RoutingPolicyType></NativeProfile>\
            <Route><Address>10.0.0.0</Address><PrefixSize>8</PrefixSize></Route><Route><Address>10.9.0.0</Address><PrefixSize>16</PrefixSize><ExclusionRoute>true</ExclusionRoute></Route>\
            <DomainNameInformation><DomainName>.corp.example</DomainName><DnsServers>10.0.0.53,10.0.0.54</DnsServers></DomainNameInformation></VPNProfile>";
        let profile = ProfileXml::parse(text).unwrap();
        assert_eq!(profile.kind(), Ok(Kind::Sstp));
        assert_eq!(profile.servers(), vec!["vpn.example.com".to_string(), "vpn2.example.com".to_string()]);
        assert_eq!(profile.user_method().as_deref(), Some("eap"));
        assert_eq!(profile.eap_type(), Some(25));
        let network = profile.network();
        assert_eq!(network.routes, Some(vec![Cidr::parse("10.0.0.0/8").unwrap()]));
        assert_eq!(network.dns.len(), 2);
    }

    #[test]
    fn pppd_words_and_hosts() {
        let text = "# sstp\npty \"sstpc --cert-warn --nolaunchpppd vpn.example.com:4443\"\nname 'CORP\\\\alice' # me\nrequire-mschap-v2\n";
        assert_eq!(words(text), vec!["pty", "sstpc --cert-warn --nolaunchpppd vpn.example.com:4443", "name", "CORP\\alice", "require-mschap-v2"]);
        assert!(is_sstpc_peers(text));
        assert_eq!(host_port("vpn.example.com:4443", 443).unwrap(), ("vpn.example.com".into(), 4443));
        assert_eq!(host_port("[2001:db8::1]:8443", 443).unwrap(), ("2001:db8::1".into(), 8443));
        assert_eq!(host_port("2001:db8::1", 443).unwrap(), ("2001:db8::1".into(), 443));
        assert_eq!(host_port("https://vpn.example.com/", 443).unwrap(), ("vpn.example.com".into(), 443));
    }
}
