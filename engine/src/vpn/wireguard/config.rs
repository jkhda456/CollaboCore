//! A WireGuard configuration as wg-quick(8) reads it (wg0.conf, what VPN providers and
//! `wg-quick` users have): `[Interface]` with this end's key, addresses, DNS and MTU, and one
//! `[Peer]` per server, with the networks it carries (AllowedIPs).
//!
//! wg-quick's keys that run commands or change this computer's routing (PreUp, PostUp, PreDown,
//! PostDown, Table, FwMark, SaveConfig) have no meaning here: the tunnel is this process's, not
//! the host's. They are listed back (`ignored`) and never run.
use std::net::IpAddr;

use super::noise::Key;
use crate::vpn::{base64_decode, Cidr};

#[derive(Debug, Clone)]
pub struct Config {
    pub private_key: Key,
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    /// DNS = entries that are not addresses: search domains.
    pub search: Vec<String>,
    pub mtu: Option<usize>,
    pub listen_port: Option<u16>,
    pub peers: Vec<PeerConfig>,
    /// Keys of wg-quick's that act on the host: read and left alone.
    pub ignored: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub public_key: Key,
    pub preshared_key: Key,
    pub allowed_ips: Vec<Cidr>,
    /// HOST:PORT as written (a name is resolved when the tunnel starts, and again when
    /// handshakes keep failing).
    pub endpoint: Option<String>,
    pub persistent_keepalive: Option<u16>,
}

fn key(value: &str, what: &str) -> Result<Key, String> {
    let bytes = base64_decode(value).ok_or_else(|| format!("{what} is not base64"))?;
    bytes.try_into().map_err(|_| format!("{what} is not a 32-byte key (44 base64 characters)"))
}

/// HOST:PORT, [IPv6]:PORT: checked here, resolved later.
fn check_endpoint(value: &str) -> Result<(), String> {
    let (host, port) = match value.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once("]:").ok_or_else(|| format!("Endpoint {value}: expected [IPv6]:PORT"))?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| format!("Endpoint {value}: {host} is not an IPv6 address"))?;
            (host, port)
        }
        None => value.rsplit_once(':').ok_or_else(|| format!("Endpoint {value}: expected HOST:PORT"))?,
    };
    if host.is_empty() {
        return Err(format!("Endpoint {value}: no host"));
    }
    port.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| format!("Endpoint {value}: {port} is not a port"))?;
    Ok(())
}

pub fn parse(text: &str) -> Result<Config, String> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }
    let mut section = Section::None;
    let mut private_key = None;
    let mut config = Config {
        private_key: [0; 32],
        addresses: Vec::new(),
        dns: Vec::new(),
        search: Vec::new(),
        mtu: None,
        listen_port: None,
        peers: Vec::new(),
        ignored: Vec::new(),
    };
    let mut peer: Option<(PeerConfig, bool)> = None;
    let finish_peer = |peer: &mut Option<(PeerConfig, bool)>, peers: &mut Vec<PeerConfig>, line: usize| -> Result<(), String> {
        if let Some((done, has_key)) = peer.take() {
            if !has_key {
                return Err(format!("the [Peer] before line {line} has no PublicKey"));
            }
            peers.push(done);
        }
        Ok(())
    };
    let lines: Vec<&str> = text.lines().collect();
    for (index, raw) in lines.iter().enumerate() {
        let number = index + 1;
        let at = |message: String| format!("line {number}: {message}");
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            match line.to_ascii_lowercase().as_str() {
                "[interface]" => {
                    finish_peer(&mut peer, &mut config.peers, number)?;
                    section = Section::Interface;
                }
                "[peer]" => {
                    finish_peer(&mut peer, &mut config.peers, number)?;
                    section = Section::Peer;
                    peer = Some((
                        PeerConfig { public_key: [0; 32], preshared_key: [0; 32], allowed_ips: Vec::new(), endpoint: None, persistent_keepalive: None },
                        false,
                    ));
                }
                other => return Err(at(format!("unknown section {other}"))),
            }
            continue;
        }
        let (name, value) = line.split_once('=').ok_or_else(|| at(format!("expected Key = Value: {line}")))?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        let list = || value.split(',').map(str::trim).filter(|item| !item.is_empty());
        match (&section, name.as_str()) {
            (Section::None, _) => return Err(at("a key before [Interface] or [Peer]".into())),
            (Section::Interface, "privatekey") => private_key = Some(key(value, "PrivateKey").map_err(at)?),
            (Section::Interface, "address") => {
                for item in list() {
                    config.addresses.push(Cidr::parse_address(item).map_err(|e| at(format!("Address {item}: {e}")))?);
                }
            }
            (Section::Interface, "dns") => {
                for item in list() {
                    match item.parse::<IpAddr>() {
                        Ok(address) => config.dns.push(address),
                        Err(_) => config.search.push(item.trim_end_matches('.').to_ascii_lowercase()),
                    }
                }
            }
            (Section::Interface, "mtu") => {
                let mtu: usize = value.parse().map_err(|_| at(format!("MTU {value} is not a number")))?;
                if !(576..=65535).contains(&mtu) {
                    return Err(at(format!("MTU {mtu}: 576 to 65535")));
                }
                config.mtu = Some(mtu);
            }
            (Section::Interface, "listenport") => {
                config.listen_port = Some(value.parse().map_err(|_| at(format!("ListenPort {value} is not a port")))?)
            }
            (Section::Interface, "preup" | "postup" | "predown" | "postdown" | "table" | "fwmark" | "saveconfig") => {
                config.ignored.push(format!("{} (line {number})", name_as_written(raw)));
            }
            (Section::Peer, "publickey") => {
                let (peer, has_key) = peer.as_mut().unwrap();
                peer.public_key = key(value, "PublicKey").map_err(at)?;
                *has_key = true;
            }
            (Section::Peer, "presharedkey") => peer.as_mut().unwrap().0.preshared_key = key(value, "PresharedKey").map_err(at)?,
            (Section::Peer, "allowedips") => {
                for item in list() {
                    let cidr = Cidr::parse(item).map_err(|e| at(format!("AllowedIPs {item}: {e}")))?;
                    peer.as_mut().unwrap().0.allowed_ips.push(cidr.network());
                }
            }
            (Section::Peer, "endpoint") => {
                check_endpoint(value).map_err(at)?;
                peer.as_mut().unwrap().0.endpoint = Some(value.to_string());
            }
            (Section::Peer, "persistentkeepalive") => {
                peer.as_mut().unwrap().0.persistent_keepalive = match value.to_ascii_lowercase().as_str() {
                    "off" | "0" => None,
                    seconds => Some(seconds.parse().map_err(|_| at(format!("PersistentKeepalive {value}: seconds or off")))?),
                }
            }
            (_, other) => {
                let where_ = if section == Section::Interface { "[Interface]" } else { "[Peer]" };
                return Err(at(format!("unknown key {other} in {where_}")));
            }
        }
    }
    finish_peer(&mut peer, &mut config.peers, lines.len() + 1)?;
    config.private_key = private_key.ok_or("no PrivateKey in [Interface]")?;
    if config.addresses.is_empty() {
        return Err("no Address in [Interface]: the tunnel needs this end's address (wg-quick's Address = 10.0.0.2/32)".into());
    }
    if config.peers.is_empty() {
        return Err("no [Peer]".into());
    }
    if !config.peers.iter().any(|peer| peer.endpoint.is_some()) {
        return Err("no [Peer] has an Endpoint: nothing to connect to".into());
    }
    Ok(config)
}

fn name_as_written(line: &str) -> String {
    line.split('=').next().unwrap_or("").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# a provider's file
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.2/32, fd00:66::2/128
DNS = 10.66.0.1, corp.example
MTU = 1380
PostUp = iptables -A FORWARD -i %i -j ACCEPT

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25

[Peer]
PublicKey = TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=
AllowedIPs = 192.168.7.0/24
";

    #[test]
    fn reads_a_wg_quick_file() {
        let config = parse(SAMPLE).unwrap();
        assert_eq!(config.addresses.len(), 2);
        assert_eq!(config.addresses[0].to_string(), "10.66.0.2/32");
        assert_eq!(config.dns, vec!["10.66.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(config.search, vec!["corp.example".to_string()]);
        assert_eq!(config.mtu, Some(1380));
        assert_eq!(config.peers.len(), 2);
        assert_eq!(config.peers[0].endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(config.peers[0].persistent_keepalive, Some(25));
        assert_eq!(config.peers[0].allowed_ips.len(), 2);
        assert!(config.peers[1].endpoint.is_none());
        assert_eq!(config.peers[1].preshared_key, [0; 32]);
        assert_eq!(config.ignored, vec!["PostUp (line 7)".to_string()]);
    }

    #[test]
    fn mistakes_name_their_line() {
        let wrong = |from: &str, to: &str| parse(&SAMPLE.replace(from, to)).unwrap_err();
        assert!(wrong("PrivateKey = yAnz", "PrivateKey = yA!z").starts_with("line 3: PrivateKey is not base64"));
        assert!(wrong("Endpoint = vpn.example.com:51820", "Endpoint = vpn.example.com").starts_with("line 13: Endpoint"));
        assert!(wrong("MTU = 1380", "Mtu = 1380\nListen = 1").starts_with("line 7: unknown key listen"));
        assert!(wrong("AllowedIPs = 192.168.7.0/24", "AllowedIPs = 192.168.7.0/33").contains("AllowedIPs 192.168.7.0/33"));
        assert_eq!(wrong("Address = 10.66.0.2/32, fd00:66::2/128\n", ""), "no Address in [Interface]: the tunnel needs this end's address (wg-quick's Address = 10.0.0.2/32)");
        assert!(wrong("PublicKey = TrMv", "# PublicKey = TrMv").contains("has no PublicKey"));
    }
}
