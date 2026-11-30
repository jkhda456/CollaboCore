//! WireGuard's cryptography and its Noise_IKpsk2 handshake, as wireguard-go has them
//! (device/noise-protocol.go, noise-helpers.go, cookie.go, tai64n): BLAKE2s for the hash, MAC
//! and HMAC-based KDF, X25519, ChaCha20-Poly1305 (ring's) and, for cookie replies,
//! XChaCha20-Poly1305 (HChaCha20 here, then ring's ChaCha20-Poly1305).
//!
//! The messages, little-endian like wireguard-go marshals them:
//!
//!   initiation (148)  type=1 sender ephemeral[32] static[32+16] timestamp[12+16] mac1 mac2
//!   response    (92)  type=2 sender receiver ephemeral[32] empty[0+16] mac1 mac2
//!   cookie      (64)  type=3 receiver nonce[24] cookie[16+16]
//!   transport  (16+)  type=4 receiver counter[8] packet+16
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const LABEL_COOKIE: &[u8] = b"cookie--";

pub const TYPE_INITIATION: u8 = 1;
pub const TYPE_RESPONSE: u8 = 2;
pub const TYPE_COOKIE_REPLY: u8 = 3;
pub const TYPE_TRANSPORT: u8 = 4;

pub const INITIATION_SIZE: usize = 148;
pub const RESPONSE_SIZE: usize = 92;
pub const COOKIE_REPLY_SIZE: usize = 64;
pub const TRANSPORT_HEADER_SIZE: usize = 16;
pub const TAG_SIZE: usize = 16;
pub const KEEPALIVE_SIZE: usize = TRANSPORT_HEADER_SIZE + TAG_SIZE;

/// device/constants.go
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_TIMER_HANDSHAKES: u32 = 90 / 5;
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 334;
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
pub const PADDING_MULTIPLE: usize = 16;

pub type Key = [u8; 32];

pub fn hash(parts: &[&[u8]]) -> Key {
    let mut state = blake2s_simd::State::new();
    for part in parts {
        state.update(part);
    }
    *state.finalize().as_array()
}

/// Keyed BLAKE2s with a 16-byte output: mac1, mac2 and the cookie itself.
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut state = blake2s_simd::Params::new().hash_length(16).key(key).to_state();
    for part in parts {
        state.update(part);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(state.finalize().as_bytes());
    out
}

/// HMAC over unkeyed BLAKE2s-256 (64-byte blocks), as Go's crypto/hmac builds it.
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&hash(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = blake2s_simd::State::new();
    inner.update(&block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finalize();
    let mut outer = blake2s_simd::State::new();
    outer.update(&block.map(|b| b ^ 0x5c));
    outer.update(inner.as_bytes());
    *outer.finalize().as_array()
}

pub fn kdf1(key: &[u8], input: &[u8]) -> Key {
    let prk = hmac(key, &[input]);
    hmac(&prk, &[&[1]])
}

pub fn kdf2(key: &[u8], input: &[u8]) -> (Key, Key) {
    let prk = hmac(key, &[input]);
    let t0 = hmac(&prk, &[&[1]]);
    let t1 = hmac(&prk, &[&t0, &[2]]);
    (t0, t1)
}

pub fn kdf3(key: &[u8], input: &[u8]) -> (Key, Key, Key) {
    let prk = hmac(key, &[input]);
    let t0 = hmac(&prk, &[&[1]]);
    let t1 = hmac(&prk, &[&t0, &[2]]);
    let t2 = hmac(&prk, &[&t1, &[3]]);
    (t0, t1, t2)
}

pub fn public_key(private: &Key) -> Key {
    x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// X25519, refusing the all-zero result a low-order point gives (errInvalidPublicKey).
pub fn shared_secret(private: &Key, public: &Key) -> Option<Key> {
    let shared = x25519_dalek::x25519(*private, *public);
    (!is_zero(&shared)).then_some(shared)
}

pub fn new_private_key() -> Key {
    let mut key: Key = rand::random();
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    key
}

pub fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, b| acc | b) == 0
}

fn cipher(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte key"))
}

fn nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

/// ChaCha20-Poly1305 with the handshake's zero nonce.
pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = plaintext.to_vec();
    cipher(key).seal_in_place_append_tag(nonce(0), Aad::from(aad), &mut out).expect("sealing");
    out
}

pub fn open(key: &Key, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let mut out = ciphertext.to_vec();
    let length = cipher(key).open_in_place(nonce(0), Aad::from(aad), &mut out).ok()?.len();
    out.truncate(length);
    Some(out)
}

/// A transport key: the AEAD for one direction of a keypair.
pub struct TransportKey(LessSafeKey);

impl TransportKey {
    pub fn new(key: &Key) -> TransportKey {
        TransportKey(cipher(key))
    }

    /// Encrypts `buffer` in place and appends the tag.
    pub fn seal(&self, counter: u64, buffer: &mut Vec<u8>) {
        self.0.seal_in_place_append_tag(nonce(counter), Aad::empty(), buffer).expect("sealing");
    }

    /// Decrypts `buffer` (with its tag) in place; the plaintext's length.
    pub fn open(&self, counter: u64, buffer: &mut [u8]) -> Option<usize> {
        self.0.open_in_place(nonce(counter), Aad::empty(), buffer).ok().map(|plain| plain.len())
    }
}

/// HChaCha20 (draft-irtf-cfrg-xchacha): the subkey XChaCha20 runs ChaCha20 with.
fn hchacha20(key: &Key, nonce: &[u8; 16]) -> Key {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    for _ in 0..10 {
        quarter(&mut state, 0, 4, 8, 12);
        quarter(&mut state, 1, 5, 9, 13);
        quarter(&mut state, 2, 6, 10, 14);
        quarter(&mut state, 3, 7, 11, 15);
        quarter(&mut state, 0, 5, 10, 15);
        quarter(&mut state, 1, 6, 11, 12);
        quarter(&mut state, 2, 7, 8, 13);
        quarter(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, word) in state[..4].iter().chain(&state[12..]).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// XChaCha20's key and nonce for ChaCha20: HChaCha20 of the first 16 nonce bytes, and the last 8.
fn xkey(key: &Key, nonce: &[u8; 24]) -> (LessSafeKey, Nonce) {
    let mut subnonce = [0u8; 12];
    subnonce[4..].copy_from_slice(&nonce[16..]);
    (cipher(&hchacha20(key, nonce[..16].try_into().unwrap())), Nonce::assume_unique_for_key(subnonce))
}

/// XChaCha20-Poly1305: the cookie reply's AEAD (the responder's side, for the tests).
#[cfg(test)]
pub fn xseal(key: &Key, nonce: &[u8; 24], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let (subkey, subnonce) = xkey(key, nonce);
    let mut out = plaintext.to_vec();
    subkey.seal_in_place_append_tag(subnonce, Aad::from(aad), &mut out).expect("sealing");
    out
}

pub fn xopen(key: &Key, nonce: &[u8; 24], ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let (subkey, subnonce) = xkey(key, nonce);
    let mut out = ciphertext.to_vec();
    let length = subkey.open_in_place(subnonce, Aad::from(aad), &mut out).ok()?.len();
    out.truncate(length);
    Some(out)
}

/// TAI64N of now, its nanoseconds rounded down to 2^24 ns (tai64n.go's whitener), so the
/// timestamp in an initiation says little about this computer's clock.
pub fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut stamp = [0u8; 12];
    stamp[..8].copy_from_slice(&(0x400000000000000a_u64 + now.as_secs()).to_be_bytes());
    stamp[8..].copy_from_slice(&(now.subsec_nanos() & !0xffffff).to_be_bytes());
    stamp
}

/// The local identity: what every handshake starts from.
pub struct Identity {
    pub private: Key,
    pub public: Key,
}

/// A peer's static part of the handshake: its key, the preshared key, and what precomputes.
pub struct Remote {
    pub public: Key,
    pub preshared: Key,
    /// DH(our static, its static): the same for every handshake.
    pub static_static: Option<Key>,
    /// HASH(LABEL_MAC1 || its public): mac1 on what we send to it.
    pub mac1_key: Key,
    /// HASH(LABEL_COOKIE || its public): opens the cookie replies it sends.
    pub cookie_key: Key,
}

impl Remote {
    pub fn new(identity: &Identity, public: Key, preshared: Key) -> Remote {
        Remote {
            public,
            preshared,
            static_static: shared_secret(&identity.private, &public),
            mac1_key: hash(&[LABEL_MAC1, &public]),
            cookie_key: hash(&[LABEL_COOKIE, &public]),
        }
    }
}

fn initial_chain_key() -> Key {
    hash(&[CONSTRUCTION])
}

fn initial_hash() -> Key {
    hash(&[&initial_chain_key(), IDENTIFIER])
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
    ResponseCreated,
    ResponseConsumed,
}

/// One peer's handshake in progress (noise-protocol.go's Handshake).
pub struct Handshake {
    pub state: State,
    pub hash: Key,
    pub chain_key: Key,
    pub local_ephemeral: Key,
    pub remote_ephemeral: Key,
    pub local_index: u32,
    pub remote_index: u32,
    /// The newest initiation timestamp taken from this peer (replays are older).
    pub last_timestamp: [u8; 12],
    pub last_initiation_consumption: Option<Instant>,
    pub last_sent_handshake: Option<Instant>,
}

impl Default for Handshake {
    fn default() -> Handshake {
        Handshake {
            state: State::Zeroed,
            hash: [0; 32],
            chain_key: [0; 32],
            local_ephemeral: [0; 32],
            remote_ephemeral: [0; 32],
            local_index: 0,
            remote_index: 0,
            last_timestamp: [0; 12],
            last_initiation_consumption: None,
            last_sent_handshake: None,
        }
    }
}

impl Handshake {
    pub fn clear(&mut self) {
        self.local_ephemeral = [0; 32];
        self.remote_ephemeral = [0; 32];
        self.chain_key = [0; 32];
        self.hash = [0; 32];
        self.local_index = 0;
        self.state = State::Zeroed;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    fn mix_key(&mut self, data: &[u8]) {
        self.chain_key = kdf1(&self.chain_key, data);
    }

    /// CreateMessageInitiation: the message without its macs (the cookie generator adds them).
    pub fn create_initiation(&mut self, identity: &Identity, remote: &Remote, sender: u32) -> Option<[u8; INITIATION_SIZE]> {
        let static_static = remote.static_static?;
        self.hash = initial_hash();
        self.chain_key = initial_chain_key();
        self.local_ephemeral = new_private_key();
        self.mix_hash(&remote.public);

        let mut message = [0u8; INITIATION_SIZE];
        message[0] = TYPE_INITIATION;
        message[4..8].copy_from_slice(&sender.to_le_bytes());
        let ephemeral = public_key(&self.local_ephemeral);
        message[8..40].copy_from_slice(&ephemeral);
        self.mix_key(&ephemeral);
        self.mix_hash(&ephemeral);

        let ss = shared_secret(&self.local_ephemeral, &remote.public)?;
        let (chain_key, key) = kdf2(&self.chain_key, &ss);
        self.chain_key = chain_key;
        let sealed_static = seal(&key, &identity.public, &self.hash);
        message[40..88].copy_from_slice(&sealed_static);
        self.mix_hash(&sealed_static);

        let (chain_key, key) = kdf2(&self.chain_key, &static_static);
        self.chain_key = chain_key;
        let timestamp = seal(&key, &tai64n_now(), &self.hash);
        message[88..116].copy_from_slice(&timestamp);
        self.local_index = sender;
        self.mix_hash(&timestamp);
        self.state = State::InitiationCreated;
        Some(message)
    }

    /// CreateMessageResponse, after an initiation was consumed.
    pub fn create_response(&mut self, remote: &Remote, sender: u32) -> Option<[u8; RESPONSE_SIZE]> {
        if self.state != State::InitiationConsumed {
            return None;
        }
        self.local_index = sender;
        let mut message = [0u8; RESPONSE_SIZE];
        message[0] = TYPE_RESPONSE;
        message[4..8].copy_from_slice(&sender.to_le_bytes());
        message[8..12].copy_from_slice(&self.remote_index.to_le_bytes());
        self.local_ephemeral = new_private_key();
        let ephemeral = public_key(&self.local_ephemeral);
        message[12..44].copy_from_slice(&ephemeral);
        self.mix_hash(&ephemeral);
        self.mix_key(&ephemeral);
        let ss = shared_secret(&self.local_ephemeral, &self.remote_ephemeral)?;
        self.mix_key(&ss);
        let ss = shared_secret(&self.local_ephemeral, &remote.public)?;
        self.mix_key(&ss);
        let (chain_key, tau, key) = kdf3(&self.chain_key, &remote.preshared);
        self.chain_key = chain_key;
        self.mix_hash(&tau);
        let empty = seal(&key, &[], &self.hash);
        message[44..60].copy_from_slice(&empty);
        self.mix_hash(&empty);
        self.state = State::ResponseCreated;
        Some(message)
    }

    /// ConsumeMessageResponse for the initiation this handshake sent.
    pub fn consume_response(&mut self, identity: &Identity, remote: &Remote, message: &[u8]) -> bool {
        if self.state != State::InitiationCreated || message.len() != RESPONSE_SIZE {
            return false;
        }
        let ephemeral: Key = message[12..44].try_into().unwrap();
        let mut hash_now = hash(&[&self.hash, &ephemeral]);
        let mut chain_key = kdf1(&self.chain_key, &ephemeral);
        let Some(ss) = shared_secret(&self.local_ephemeral, &ephemeral) else { return false };
        chain_key = kdf1(&chain_key, &ss);
        let Some(ss) = shared_secret(&identity.private, &ephemeral) else { return false };
        chain_key = kdf1(&chain_key, &ss);
        let (chain_key, tau, key) = kdf3(&chain_key, &remote.preshared);
        hash_now = hash(&[&hash_now, &tau]);
        if open(&key, &message[44..60], &hash_now).is_none() {
            return false;
        }
        hash_now = hash(&[&hash_now, &message[44..60]]);
        self.hash = hash_now;
        self.chain_key = chain_key;
        self.remote_index = u32::from_le_bytes(message[4..8].try_into().unwrap());
        self.state = State::ResponseConsumed;
        true
    }

    /// BeginSymmetricSession's keys: (send, receive, is_initiator), and the handshake zeroed.
    pub fn derive_keys(&mut self) -> Option<(Key, Key, bool)> {
        let (keys, initiator) = match self.state {
            State::ResponseConsumed => {
                let (send, receive) = kdf2(&self.chain_key, &[]);
                ((send, receive), true)
            }
            State::ResponseCreated => {
                let (receive, send) = kdf2(&self.chain_key, &[]);
                ((send, receive), false)
            }
            _ => return None,
        };
        self.chain_key = [0; 32];
        self.hash = [0; 32];
        self.local_ephemeral = [0; 32];
        self.state = State::Zeroed;
        Some((keys.0, keys.1, initiator))
    }
}

/// The first half of ConsumeMessageInitiation, which needs no peer yet: who sent it, and the
/// state the peer's handshake takes on if the rest checks out.
pub struct Initiation {
    pub peer_public: Key,
    pub sender: u32,
    pub ephemeral: Key,
    pub hash: Key,
    pub chain_key: Key,
    sealed_timestamp: [u8; 28],
}

pub fn open_initiation(identity: &Identity, message: &[u8]) -> Option<Initiation> {
    if message.len() != INITIATION_SIZE || message[0] != TYPE_INITIATION {
        return None;
    }
    let ephemeral: Key = message[8..40].try_into().unwrap();
    let mut hash_now = hash(&[&initial_hash(), &identity.public]);
    hash_now = hash(&[&hash_now, &ephemeral]);
    let chain_key = kdf1(&initial_chain_key(), &ephemeral);
    let ss = shared_secret(&identity.private, &ephemeral)?;
    let (chain_key, key) = kdf2(&chain_key, &ss);
    let peer_public: Key = open(&key, &message[40..88], &hash_now)?.try_into().ok()?;
    hash_now = hash(&[&hash_now, &message[40..88]]);
    Some(Initiation {
        peer_public,
        sender: u32::from_le_bytes(message[4..8].try_into().unwrap()),
        ephemeral,
        hash: hash_now,
        chain_key,
        sealed_timestamp: message[88..116].try_into().unwrap(),
    })
}

impl Initiation {
    /// The rest: the timestamp under DH(static, static), then the replay and flood checks.
    pub fn consume(self, remote: &Remote, handshake: &mut Handshake, now: Instant) -> bool {
        let Some(static_static) = remote.static_static else { return false };
        let (chain_key, key) = kdf2(&self.chain_key, &static_static);
        let Some(timestamp) = open(&key, &self.sealed_timestamp, &self.hash) else { return false };
        let timestamp: [u8; 12] = match timestamp.try_into() {
            Ok(timestamp) => timestamp,
            Err(_) => return false,
        };
        let hash_now = hash(&[&self.hash, &self.sealed_timestamp]);
        let replay = timestamp <= handshake.last_timestamp;
        let flood = handshake.last_initiation_consumption.is_some_and(|last| now.duration_since(last) <= HANDSHAKE_INITIATION_RATE);
        if replay || flood {
            return false;
        }
        handshake.hash = hash_now;
        handshake.chain_key = chain_key;
        handshake.remote_index = self.sender;
        handshake.remote_ephemeral = self.ephemeral;
        handshake.last_timestamp = timestamp;
        handshake.last_initiation_consumption = Some(now);
        handshake.state = State::InitiationConsumed;
        true
    }
}

/// cookie.go's CookieGenerator: the macs on what we send to one peer, and its cookie.
#[derive(Default)]
pub struct Cookies {
    last_mac1: Option<[u8; 16]>,
    cookie: Option<([u8; 16], Instant)>,
}

impl Cookies {
    /// AddMacs: mac1 always, mac2 while a cookie is fresh.
    pub fn add_macs(&mut self, remote: &Remote, message: &mut [u8]) {
        let size = message.len();
        let (mac1_at, mac2_at) = (size - 32, size - 16);
        let mac1 = mac(&remote.mac1_key, &[&message[..mac1_at]]);
        message[mac1_at..mac2_at].copy_from_slice(&mac1);
        self.last_mac1 = Some(mac1);
        if let Some((cookie, set)) = self.cookie {
            if set.elapsed() <= COOKIE_REFRESH_TIME {
                let mac2 = mac(&cookie, &[&message[..mac2_at]]);
                message[mac2_at..].copy_from_slice(&mac2);
            }
        }
    }

    /// ConsumeReply: the cookie a peer under load sent for our last message.
    pub fn consume_reply(&mut self, remote: &Remote, message: &[u8]) -> bool {
        let Some(last_mac1) = self.last_mac1 else { return false };
        if message.len() != COOKIE_REPLY_SIZE {
            return false;
        }
        let nonce: [u8; 24] = message[8..32].try_into().unwrap();
        let Some(cookie) = xopen(&remote.cookie_key, &nonce, &message[32..64], &last_mac1) else { return false };
        let Ok(cookie) = cookie.try_into() else { return false };
        self.cookie = Some((cookie, Instant::now()));
        true
    }
}

/// CookieChecker's mac1 check on a handshake message sent to us.
pub fn check_mac1(our_mac1_key: &Key, message: &[u8]) -> bool {
    let size = message.len();
    if size < 32 {
        return false;
    }
    let expected = mac(our_mac1_key, &[&message[..size - 32]]);
    expected.iter().zip(&message[size - 32..size - 16]).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// replay/replay.go: a sliding window of 2048 - 64 counters.
pub struct ReplayFilter {
    last: u64,
    ring: [u64; 128],
}

impl Default for ReplayFilter {
    fn default() -> ReplayFilter {
        ReplayFilter { last: 0, ring: [0; 128] }
    }
}

impl ReplayFilter {
    const WINDOW: u64 = (128 - 1) * 64;

    pub fn validate(&mut self, counter: u64, limit: u64) -> bool {
        if counter >= limit {
            return false;
        }
        let mut index_block = counter >> 6;
        if counter > self.last {
            let current = self.last >> 6;
            let diff = (index_block - current).min(128);
            for i in current + 1..=current + diff {
                self.ring[(i & 127) as usize] = 0;
            }
            self.last = counter;
        } else if self.last - counter > Self::WINDOW {
            return false;
        }
        index_block &= 127;
        let bit = 1u64 << (counter & 63);
        let old = self.ring[index_block as usize];
        self.ring[index_block as usize] = old | bit;
        old != old | bit
    }
}

/// calculatePaddingSize: plaintext padded to 16 bytes, but never past the MTU.
pub fn padding(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let padded = ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)).min(mtu);
    padded - last_unit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// device/kdf_test.go's vectors.
    #[test]
    fn kdf_matches_wireguard_go() {
        let tests = [
            (
                "746573742d6b6579",
                "746573742d696e707574",
                "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
            ),
            (
                "776972656775617264",
                "776972656775617264",
                "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
            ),
            (
                "",
                "",
                "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
            ),
        ];
        for (key, input, t0, t1, t2) in tests {
            let (a, b, c) = kdf3(&hex(key), &hex(input));
            assert_eq!((a.to_vec(), b.to_vec(), c.to_vec()), (hex(t0), hex(t1), hex(t2)));
            let (a, b) = kdf2(&hex(key), &hex(input));
            assert_eq!((a.to_vec(), b.to_vec()), (hex(t0), hex(t1)));
            assert_eq!(kdf1(&hex(key), &hex(input)).to_vec(), hex(t0));
        }
    }

    /// draft-irtf-cfrg-xchacha-03 2.2.1 (HChaCha20) and A.3.1 (XChaCha20-Poly1305).
    #[test]
    fn xchacha_matches_the_draft() {
        let key: Key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let nonce: [u8; 16] = hex("000000090000004a0000000031415927").try_into().unwrap();
        assert_eq!(hchacha20(&key, &nonce).to_vec(), hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"));

        let key: Key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657").try_into().unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = xseal(&key, &nonce, plaintext, &aad);
        let tag = &sealed[sealed.len() - 16..];
        assert_eq!(tag.to_vec(), hex("c0875924c1c7987947deafd8780acf49"));
        assert_eq!(sealed[..8].to_vec(), hex("bd6d179d3e83d43b"));
        assert_eq!(xopen(&key, &nonce, &sealed, &aad).unwrap(), plaintext.to_vec());
        assert!(xopen(&key, &nonce, &sealed, b"other").is_none());
    }

    fn pair() -> (Identity, Identity) {
        let a = new_private_key();
        let b = new_private_key();
        (Identity { private: a, public: public_key(&a) }, Identity { private: b, public: public_key(&b) })
    }

    /// noise_test.go's TestNoiseHandshake, between two of ours.
    #[test]
    fn handshake_between_two_peers() {
        let (alice, bob) = pair();
        let psk: Key = rand::random();
        let bob_seen_by_alice = Remote::new(&alice, bob.public, psk);
        let alice_seen_by_bob = Remote::new(&bob, alice.public, psk);

        let mut alice_handshake = Handshake::default();
        let mut bob_handshake = Handshake::default();
        let mut cookies = Cookies::default();
        let mut initiation = alice_handshake.create_initiation(&alice, &bob_seen_by_alice, 7).unwrap();
        cookies.add_macs(&bob_seen_by_alice, &mut initiation);
        assert!(check_mac1(&hash(&[LABEL_MAC1, &bob.public]), &initiation));

        let opened = open_initiation(&bob, &initiation).unwrap();
        assert_eq!(opened.peer_public, alice.public);
        assert!(opened.consume(&alice_seen_by_bob, &mut bob_handshake, Instant::now()));
        // The same initiation again is a replay.
        let again = open_initiation(&bob, &initiation).unwrap();
        let mut copy = Handshake { last_timestamp: bob_handshake.last_timestamp, ..Handshake::default() };
        assert!(!again.consume(&alice_seen_by_bob, &mut copy, Instant::now()));

        let response = bob_handshake.create_response(&alice_seen_by_bob, 9).unwrap();
        assert!(alice_handshake.consume_response(&alice, &bob_seen_by_alice, &response));
        let (a_send, a_receive, a_initiator) = alice_handshake.derive_keys().unwrap();
        let (b_send, b_receive, b_initiator) = bob_handshake.derive_keys().unwrap();
        assert!(a_initiator && !b_initiator);
        assert_eq!(a_send, b_receive);
        assert_eq!(a_receive, b_send);
        assert_eq!(alice_handshake.remote_index, 9);
        assert_eq!(bob_handshake.remote_index, 7);

        // A wrong preshared key fails the response.
        let mut alice2 = Handshake::default();
        let mut bob2 = Handshake::default();
        let initiation = alice2.create_initiation(&alice, &bob_seen_by_alice, 1).unwrap();
        assert!(open_initiation(&bob, &initiation).unwrap().consume(&Remote::new(&bob, alice.public, [1; 32]), &mut bob2, Instant::now()));
        let response = bob2.create_response(&Remote::new(&bob, alice.public, [1; 32]), 2).unwrap();
        assert!(!alice2.consume_response(&alice, &bob_seen_by_alice, &response));
    }

    #[test]
    fn transport_keys_and_replay() {
        let key: Key = rand::random();
        let (send, receive) = (TransportKey::new(&key), TransportKey::new(&key));
        let mut buffer = b"hello".to_vec();
        send.seal(3, &mut buffer);
        assert_eq!(buffer.len(), 5 + TAG_SIZE);
        assert!(receive.open(4, &mut buffer.clone()).is_none());
        assert_eq!(receive.open(3, &mut buffer), Some(5));
        assert_eq!(&buffer[..5], b"hello");

        let mut filter = ReplayFilter::default();
        assert!(filter.validate(0, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate(0, REJECT_AFTER_MESSAGES));
        assert!(filter.validate(5, REJECT_AFTER_MESSAGES));
        assert!(filter.validate(3, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate(5, REJECT_AFTER_MESSAGES));
        assert!(filter.validate(10_000, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate(10_000 - ReplayFilter::WINDOW - 1, REJECT_AFTER_MESSAGES));
        assert!(filter.validate(10_000 - 100, REJECT_AFTER_MESSAGES));
        assert!(!filter.validate(REJECT_AFTER_MESSAGES, REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn padding_is_send_go_s() {
        assert_eq!(padding(0, 1420), 0);
        assert_eq!(padding(1, 1420), 15);
        assert_eq!(padding(16, 1420), 0);
        assert_eq!(padding(1415, 1420), 5);
        assert_eq!(padding(1420, 1420), 0);
    }

    #[test]
    fn cookie_reply_sets_mac2() {
        let (alice, bob) = pair();
        let remote = Remote::new(&alice, bob.public, [0; 32]);
        let mut cookies = Cookies::default();
        let mut message = [0u8; INITIATION_SIZE];
        message[0] = 1;
        cookies.add_macs(&remote, &mut message);
        assert!(is_zero(&message[132..]));
        // What bob under load would send: its cookie, sealed with HASH(cookie-- || bob) over our mac1.
        let nonce: [u8; 24] = rand::random();
        let cookie: [u8; 16] = rand::random();
        let mut reply = vec![3, 0, 0, 0, 1, 0, 0, 0];
        reply.extend_from_slice(&nonce);
        reply.extend_from_slice(&xseal(&hash(&[LABEL_COOKIE, &bob.public]), &nonce, &cookie, &message[116..132]));
        assert!(cookies.consume_reply(&remote, &reply));
        cookies.add_macs(&remote, &mut message);
        assert_eq!(message[132..].to_vec(), mac(&cookie, &[&message[..132]]).to_vec());
    }
}
