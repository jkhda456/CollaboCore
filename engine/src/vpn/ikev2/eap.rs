//! EAP inside IKE_AUTH (RFC 7296 §2.16), the peer's side: Identity, Notification, Nak, and the
//! methods a road-warrior server asks for:
//!
//!   EAP-MSCHAPv2  RFC 2759's NT-Response and authenticator response (the server proves it knows
//!                 the password too), and the MSK of RFC 3079's keys as strongSwan and Windows
//!                 lay it out: MasterReceiveKey | MasterSendKey | 32 zero bytes
//!   EAP-MD5       RFC 3748's challenge (no MSK: AUTH then uses SK_pi / SK_pr)
//!   EAP-TLS, PEAP, EAP-TTLS   TLS in EAP (eaptls.rs), PEAP's and TTLS's phase 2 being the
//!                 two above
use md4::Digest;

use super::eaptls::{TlsMethod, TlsSetup};
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

pub const TYPE_IDENTITY: u8 = 1;
pub const TYPE_NOTIFICATION: u8 = 2;
pub const TYPE_NAK: u8 = 3;
pub const TYPE_MD5: u8 = 4;
pub const TYPE_TLS: u8 = 13;
pub const TYPE_TTLS: u8 = 21;
pub const TYPE_PEAP: u8 = 25;
pub const TYPE_MSCHAPV2: u8 = 26;

const MSCHAPV2_CHALLENGE: u8 = 1;
const MSCHAPV2_RESPONSE: u8 = 2;
const MSCHAPV2_SUCCESS: u8 = 3;
const MSCHAPV2_FAILURE: u8 = 4;

pub fn type_name(kind: u8) -> String {
    match kind {
        TYPE_IDENTITY => "Identity".into(),
        TYPE_MD5 => "EAP-MD5".into(),
        TYPE_MSCHAPV2 => "EAP-MSCHAPv2".into(),
        TYPE_TLS => "EAP-TLS".into(),
        18 => "EAP-SIM".into(),
        TYPE_TTLS => "EAP-TTLS".into(),
        23 => "EAP-AKA".into(),
        TYPE_PEAP => "PEAP".into(),
        other => format!("EAP type {other}"),
    }
}

/// What the peer does with a server's EAP message.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Send this EAP message back.
    Respond(Vec<u8>),
    /// EAP-Success: authentication is done.
    Success,
    /// The server refused (or this end cannot go on): why.
    Failure(String),
}

pub struct Peer {
    identity: Vec<u8>,
    password: Option<String>,
    /// The method the configuration names (None: whichever of ours the server asks for).
    method: Option<u8>,
    /// For the TLS methods (None: inside a tunnel, or no CA to check a server with).
    tls: Option<TlsSetup>,
    /// MS-CHAPv2's expected authenticator response, once a response is sent.
    authenticator: Option<[u8; 20]>,
    /// The MSK, once the server's authenticator response proved it (pending: before).
    msk: Option<Vec<u8>>,
    pending_msk: Option<Vec<u8>>,
    /// The TLS method under way.
    tunnel: Option<TlsMethod>,
    /// EAP-MD5 answered (its server checks; nothing to prove back).
    answered: bool,
    /// Why the method failed, when it did.
    failure: Option<String>,
    pub used: Option<u8>,
}

pub fn packet(code: u8, identifier: u8, kind: Option<u8>, data: &[u8]) -> Vec<u8> {
    let length = 4 + kind.map(|_| 1).unwrap_or(0) + data.len();
    let mut out = vec![code, identifier];
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend(kind);
    out.extend_from_slice(data);
    out
}

impl Peer {
    pub fn new(identity: &str, password: Option<&str>, method: Option<u8>, tls: Option<TlsSetup>) -> Peer {
        Peer {
            identity: identity.as_bytes().to_vec(),
            password: password.map(str::to_string),
            method,
            tls,
            authenticator: None,
            msk: None,
            pending_msk: None,
            tunnel: None,
            answered: false,
            failure: None,
            used: None,
        }
    }

    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub fn msk(&self) -> Option<&[u8]> {
        self.msk.as_deref()
    }

    /// The method used authenticates the server itself (its TLS certificate): EAP-only
    /// authentication (RFC 5998) is acceptable with it.
    pub fn mutual(&self) -> bool {
        matches!(self.used, Some(TYPE_TLS | TYPE_PEAP | TYPE_TTLS))
    }

    /// The method went through on this end (MS-CHAPv2: the server proved itself; MD5:
    /// answered): what PEAP's and TTLS's tunnels wait for.
    pub fn finished(&self) -> bool {
        match self.used {
            Some(TYPE_MSCHAPV2) => self.msk.is_some(),
            Some(TYPE_MD5) => self.answered,
            _ => false,
        }
    }

    pub fn outcome(&self) -> Option<String> {
        self.failure.clone()
    }

    pub fn used_name(&self) -> String {
        match (&self.tunnel, self.used) {
            (Some(tunnel), _) => tunnel.describe(),
            (None, Some(kind)) => type_name(kind),
            (None, None) => "EAP".into(),
        }
    }

    /// The methods this end can do (with the credentials and CAs it has), best first.
    fn available(&self) -> Vec<u8> {
        let mut methods = Vec::new();
        if let Some(tls) = &self.tls {
            if tls.has_certificate {
                methods.push(TYPE_TLS);
            }
            if self.password.is_some() {
                methods.extend([TYPE_PEAP, TYPE_TTLS]);
            }
        }
        if self.password.is_some() {
            methods.extend([TYPE_MSCHAPV2, TYPE_MD5]);
        }
        methods
    }

    pub fn process(&mut self, message: &[u8]) -> Step {
        let step = self.step(message);
        if let Step::Failure(why) = &step {
            self.failure = Some(why.clone());
        }
        step
    }

    fn step(&mut self, message: &[u8]) -> Step {
        if message.len() < 4 {
            return Step::Failure("a truncated EAP message".into());
        }
        let (code, identifier) = (message[0], message[1]);
        let length = (u16::from_be_bytes([message[2], message[3]]) as usize).min(message.len());
        let message = &message[..length];
        match code {
            SUCCESS => {
                if let Some(tunnel) = self.tunnel.as_mut() {
                    return match tunnel.finish() {
                        Ok(msk) => {
                            self.msk = Some(msk);
                            Step::Success
                        }
                        Err(why) => Step::Failure(why),
                    };
                }
                if self.used == Some(TYPE_MSCHAPV2) && self.msk.is_none() {
                    return Step::Failure("EAP-Success before the server proved it knows the password (MS-CHAPv2's authenticator response)".into());
                }
                return Step::Success;
            }
            FAILURE => {
                let method = self.used_name();
                let what = if self.used == Some(TYPE_TLS) { "this end's certificate" } else { "the user name or password" };
                return Step::Failure(format!("the server refused {what} ({method}: EAP-Failure)"));
            }
            REQUEST => {}
            _ => return Step::Failure(format!("an EAP message of code {code} where a request was expected")),
        }
        let Some(&kind) = message.get(4) else { return Step::Failure("an EAP request without a type".into()) };
        let data = &message[5..];
        let wanted = |m: u8| self.method.is_none_or(|configured| configured == m) && self.available().contains(&m);
        match kind {
            TYPE_IDENTITY => Step::Respond(packet(RESPONSE, identifier, Some(TYPE_IDENTITY), &self.identity)),
            TYPE_NOTIFICATION => Step::Respond(packet(RESPONSE, identifier, Some(TYPE_NOTIFICATION), &[])),
            _ if self.used.is_some_and(|used| used != kind) => Step::Failure(format!("the server asked for {} in the middle of {}", type_name(kind), self.used_name())),
            TYPE_MSCHAPV2 | TYPE_MD5 if wanted(kind) => {
                self.used = Some(kind);
                if kind == TYPE_MD5 {
                    self.md5(identifier, data)
                } else {
                    self.mschapv2(identifier, data)
                }
            }
            TYPE_TLS | TYPE_PEAP | TYPE_TTLS if wanted(kind) || self.tunnel.is_some() => {
                if self.tunnel.is_none() {
                    let inner = (kind != TYPE_TLS).then(|| Peer::new(&String::from_utf8_lossy(&self.identity), self.password.as_deref(), None, None));
                    match TlsMethod::new(kind, self.tls.as_ref().unwrap(), inner) {
                        Ok(tunnel) => self.tunnel = Some(tunnel),
                        Err(why) => return Step::Failure(why),
                    }
                    self.used = Some(kind);
                }
                self.tunnel.as_mut().unwrap().process(identifier, data)
            }
            other => {
                // Nak: the methods this end does take.
                let mut offer: Vec<u8> = self.available().into_iter().filter(|m| self.method.is_none_or(|c| c == *m)).collect();
                if offer.is_empty() {
                    return Step::Failure(match self.method {
                        Some(TYPE_TLS) => "EAP-TLS needs a certificate of this end's and the server's CA".into(),
                        Some(m) => format!("the server asked for {}; the configuration has {} and nothing it needs", type_name(other), type_name(m)),
                        None => format!("the server asked for {}, which the engine does not do (it has no other method with these credentials)", type_name(other)),
                    });
                }
                offer.truncate(8);
                Step::Respond(packet(RESPONSE, identifier, Some(TYPE_NAK), &offer))
            }
        }
    }

    fn md5(&mut self, identifier: u8, data: &[u8]) -> Step {
        let Some(&size) = data.first() else { return Step::Failure("a truncated EAP-MD5 challenge".into()) };
        let Some(challenge) = data.get(1..1 + size as usize) else { return Step::Failure("a truncated EAP-MD5 challenge".into()) };
        let mut hasher = md5::Md5::new();
        md5::Digest::update(&mut hasher, [identifier]);
        md5::Digest::update(&mut hasher, self.password.as_deref().unwrap_or("").as_bytes());
        self.answered = true;
        md5::Digest::update(&mut hasher, challenge);
        let mut value = vec![16u8];
        value.extend_from_slice(&md5::Digest::finalize(hasher));
        Step::Respond(packet(RESPONSE, identifier, Some(TYPE_MD5), &value))
    }

    fn mschapv2(&mut self, identifier: u8, data: &[u8]) -> Step {
        let Some(&opcode) = data.first() else { return Step::Failure("a truncated EAP-MSCHAPv2 message".into()) };
        match opcode {
            MSCHAPV2_CHALLENGE => {
                // OpCode, MS-CHAPv2-ID, MS-Length, Value-Size (16), Challenge, Name.
                if data.len() < 5 + 16 || data[4] != 16 {
                    return Step::Failure("a malformed EAP-MSCHAPv2 challenge".into());
                }
                let ms_id = data[1];
                let challenge: [u8; 16] = data[5..21].try_into().unwrap();
                let peer_challenge: [u8; 16] = rand::random();
                let keys = mschapv2_keys(self.password.as_deref().unwrap_or(""), &challenge, &peer_challenge, &self.identity);
                self.authenticator = Some(keys.authenticator);
                self.msk = None;
                self.pending_msk = Some(keys.msk.clone());
                // OpCode, MS-CHAPv2-ID, MS-Length, Value-Size (49): Peer-Challenge, 8 reserved
                // bytes, NT-Response, Flags; Name.
                let mut value = vec![MSCHAPV2_RESPONSE, ms_id, 0, 0, 49];
                value.extend_from_slice(&peer_challenge);
                value.extend_from_slice(&[0; 8]);
                value.extend_from_slice(&keys.nt_response);
                value.push(0);
                value.extend_from_slice(&self.identity);
                // MS-Length: the EAP message's length less its first 5 bytes (code, identifier,
                // length, type), i.e. all of this.
                let ms_length = value.len() as u16;
                value[2..4].copy_from_slice(&ms_length.to_be_bytes());
                Step::Respond(packet(RESPONSE, identifier, Some(TYPE_MSCHAPV2), &value))
            }
            MSCHAPV2_SUCCESS => {
                // OpCode, MS-CHAPv2-ID, MS-Length, "S=<40 hex digits> M=<message>".
                let text = String::from_utf8_lossy(data.get(4..).unwrap_or(&[])).into_owned();
                let Some(expected) = self.authenticator else { return Step::Failure("EAP-MSCHAPv2 success before a challenge".into()) };
                let expected: String = expected.iter().map(|b| format!("{b:02X}")).collect();
                let given = text.split_whitespace().find_map(|t| t.strip_prefix("S=")).unwrap_or("");
                if !given.eq_ignore_ascii_case(&expected) {
                    return Step::Failure("the server's EAP-MSCHAPv2 authenticator response is wrong: it does not know the password (not the server it should be)".into());
                }
                self.msk = self.pending_msk.take();
                Step::Respond(packet(RESPONSE, identifier, Some(TYPE_MSCHAPV2), &[MSCHAPV2_SUCCESS]))
            }
            MSCHAPV2_FAILURE => {
                // "E=691 R=0 C=... V=3 M=..."
                let text = String::from_utf8_lossy(data.get(4..).unwrap_or(&[])).into_owned();
                let error = text.split_whitespace().find_map(|t| t.strip_prefix("E=")).and_then(|e| e.parse::<u32>().ok());
                let message = text.split_once("M=").map(|(_, m)| m.trim().to_string()).unwrap_or_default();
                let reason = match error {
                    Some(646) => "restricted logon hours".into(),
                    Some(647) => "account disabled".into(),
                    Some(648) => "password expired".into(),
                    Some(649) => "no dial-in permission".into(),
                    Some(691) => "authentication failure".into(),
                    Some(709) => "changing the password failed".into(),
                    Some(other) => format!("error {other}"),
                    None => "no reason given".into(),
                };
                let detail = if message.is_empty() { reason } else { format!("{reason}: {message}") };
                Step::Failure(format!("the server refused the user name or password (EAP-MSCHAPv2: {detail})"))
            }
            other => Step::Failure(format!("an EAP-MSCHAPv2 message with OpCode {other}")),
        }
    }
}

/// What MS-CHAPv2 computes from the password and both challenges.
pub struct MschapKeys {
    pub nt_response: [u8; 24],
    pub authenticator: [u8; 20],
    pub msk: Vec<u8>,
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, &parts.concat()).as_ref().try_into().unwrap()
}

/// 7 key bytes as DES's 8 (each byte's 7 high bits).
fn des_key(seven: &[u8]) -> [u8; 8] {
    let mut key = [0u8; 8];
    let bits = seven.iter().fold(0u64, |acc, b| acc << 8 | *b as u64);
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = ((bits >> (49 - 7 * i)) as u8 & 0x7f) << 1;
    }
    key
}

fn des_encrypt(key: &[u8], block: &[u8; 8]) -> [u8; 8] {
    use des::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = des::Des::new_from_slice(&des_key(key)).unwrap();
    let mut b = des::cipher::Array::from(*block);
    cipher.encrypt_block(&mut b);
    b.into()
}

pub fn mschapv2_keys(password: &str, challenge: &[u8; 16], peer_challenge: &[u8; 16], identity: &[u8]) -> MschapKeys {
    // The user name without a "DOMAIN\" (strongSwan's extract_username).
    let username = match identity.iter().position(|b| *b == b'\\') {
        Some(at) => &identity[at + 1..],
        None => identity,
    };
    let unicode: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let password_hash: [u8; 16] = md4::Md4::digest(&unicode).into();
    let password_hash_hash: [u8; 16] = md4::Md4::digest(password_hash).into();
    let challenge_hash: [u8; 8] = sha1(&[peer_challenge, challenge, username])[..8].try_into().unwrap();
    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(&password_hash);
    let mut nt_response = [0u8; 24];
    for i in 0..3 {
        nt_response[i * 8..i * 8 + 8].copy_from_slice(&des_encrypt(&padded[i * 7..i * 7 + 7], &challenge_hash));
    }
    const MAGIC1: &[u8] = b"Magic server to client signing constant";
    const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
    let digest1 = sha1(&[&password_hash_hash, &nt_response, MAGIC1]);
    let authenticator = sha1(&[&digest1, &challenge_hash, MAGIC2]);
    // RFC 3079 §3.4: the master key and the 128-bit session keys.
    const MASTER: &[u8] = b"This is the MPPE Master Key";
    const SEND_CLIENT: &[u8] = b"On the client side, this is the send key; on the server side, it is the receive key.";
    const RECEIVE_CLIENT: &[u8] = b"On the client side, this is the receive key; on the server side, it is the send key.";
    let master = &sha1(&[&password_hash_hash, &nt_response, MASTER])[..16];
    let receive = sha1(&[master, &[0u8; 40], SEND_CLIENT, &[0xf2u8; 40]]);
    let send = sha1(&[master, &[0u8; 40], RECEIVE_CLIENT, &[0xf2u8; 40]]);
    let mut msk = receive[..16].to_vec();
    msk.extend_from_slice(&send[..16]);
    msk.extend_from_slice(&[0u8; 32]);
    MschapKeys { nt_response, authenticator, msk }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc2759_and_rfc3079_vectors() {
        // RFC 2759 §9.2: "User", "clientPass".
        let challenge: [u8; 16] = hex("5B5D7C7D7B3F2F3E3C2C602132262628").try_into().unwrap();
        let peer: [u8; 16] = hex("21402324255E262A28295F2B3A337C7E").try_into().unwrap();
        let keys = mschapv2_keys("clientPass", &challenge, &peer, b"User");
        assert_eq!(keys.nt_response.to_vec(), hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"));
        assert_eq!(keys.authenticator.to_vec(), hex("407A5589115FD0D6209F510FE9C04566932CDA56"));
        // RFC 3079 §3.5.3's sample (MasterKey FDECE371...): its 128-bit start key, made with
        // the "receive key" magic, is the MSK's second half (strongSwan's MasterSendKey); the
        // first half is the same with the "send key" magic.
        assert_eq!(keys.msk[16..32].to_vec(), hex("8B7CDC149B993A1BA118CB153F56DCCB"));
        assert_eq!(keys.msk[..16].to_vec(), hex("D5F0E9521E3EA9589645E86051C82226"));
        assert_eq!(keys.msk[32..], [0u8; 32]);
        assert_eq!(keys.msk.len(), 64);
        // A domain does not count in the challenge hash.
        assert_eq!(mschapv2_keys("clientPass", &challenge, &peer, b"DOMAIN\\User").nt_response, keys.nt_response);
    }

    #[test]
    fn a_whole_mschapv2_exchange() {
        let mut peer = Peer::new("User", Some("clientPass"), Some(TYPE_MSCHAPV2), None);
        // EAP-Identity.
        assert_eq!(peer.process(&packet(REQUEST, 1, Some(TYPE_IDENTITY), &[])), Step::Respond(packet(RESPONSE, 1, Some(TYPE_IDENTITY), b"User")));
        // A method we do not do: a Nak naming ours.
        assert_eq!(peer.process(&packet(REQUEST, 2, Some(13), &[0x20])), Step::Respond(packet(RESPONSE, 2, Some(TYPE_NAK), &[TYPE_MSCHAPV2])));
        let mut challenge = vec![MSCHAPV2_CHALLENGE, 7, 0, 0, 16];
        challenge.extend(hex("5B5D7C7D7B3F2F3E3C2C602132262628"));
        challenge.extend(b"srv");
        let Step::Respond(response) = peer.process(&packet(REQUEST, 3, Some(TYPE_MSCHAPV2), &challenge)) else { panic!() };
        assert_eq!(response.len(), 5 + 5 + 49 + 4);
        assert_eq!(u16::from_be_bytes([response[7], response[8]]) as usize, response.len() - 5);
        // The server's success with the right authenticator response (recomputed from the
        // peer challenge the response carries).
        let peer_challenge: [u8; 16] = response[10..26].try_into().unwrap();
        let keys = mschapv2_keys("clientPass", &hex("5B5D7C7D7B3F2F3E3C2C602132262628").try_into().unwrap(), &peer_challenge, b"User");
        assert_eq!(response[34..58], keys.nt_response);
        let mut success = vec![MSCHAPV2_SUCCESS, 7, 0, 0];
        success.extend(format!("S={} M=welcome", keys.authenticator.iter().map(|b| format!("{b:02X}")).collect::<String>()).bytes());
        assert_eq!(peer.process(&packet(REQUEST, 4, Some(TYPE_MSCHAPV2), &success)), Step::Respond(packet(RESPONSE, 4, Some(TYPE_MSCHAPV2), &[MSCHAPV2_SUCCESS])));
        assert_eq!(peer.process(&packet(SUCCESS, 4, None, &[])), Step::Success);
        assert_eq!(peer.msk(), Some(&keys.msk[..]));

        // A wrong authenticator response: the server does not know the password.
        let mut liar = Peer::new("User", Some("clientPass"), None, None);
        liar.process(&packet(REQUEST, 3, Some(TYPE_MSCHAPV2), &challenge));
        let mut bad = vec![MSCHAPV2_SUCCESS, 7, 0, 0];
        bad.extend(format!("S={} M=hi", "00".repeat(20)).bytes());
        assert!(matches!(liar.process(&packet(REQUEST, 4, Some(TYPE_MSCHAPV2), &bad)), Step::Failure(_)));
        let mut failure = vec![MSCHAPV2_FAILURE, 7, 0, 0];
        failure.extend(b"E=691 R=0 C=00000000000000000000000000000000 V=3 M=bad password");
        let Step::Failure(reason) = Peer::new("u", Some("p"), None, None).process(&packet(REQUEST, 5, Some(TYPE_MSCHAPV2), &failure)) else { panic!() };
        assert!(reason.contains("authentication failure: bad password"), "{reason}");
    }

    #[test]
    fn md5_challenge() {
        let mut peer = Peer::new("bob", Some("secret"), Some(TYPE_MD5), None);
        let mut challenge = vec![4u8, 1, 2, 3, 4];
        challenge.extend(b"server");
        let Step::Respond(response) = peer.process(&packet(REQUEST, 9, Some(TYPE_MD5), &challenge)) else { panic!() };
        let mut hasher = md5::Md5::new();
        md5::Digest::update(&mut hasher, [9u8]);
        md5::Digest::update(&mut hasher, b"secret");
        md5::Digest::update(&mut hasher, [1u8, 2, 3, 4]);
        assert_eq!(response[6..22], md5::Digest::finalize(hasher)[..]);
        assert_eq!(peer.process(&packet(SUCCESS, 9, None, &[])), Step::Success);
        assert!(peer.msk().is_none());
    }
}
