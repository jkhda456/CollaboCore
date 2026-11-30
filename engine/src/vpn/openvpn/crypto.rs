//! OpenVPN's cryptography (crypto.c, tls_crypt.c, ssl.c, comp*.c, lzo/lz4), the client's side:
//!
//!   static keys    the 2048-bit key files of tls-auth, tls-crypt and tls-crypt-v2: two
//!                  {cipher[64], hmac[64]} halves, one per direction (key-direction)
//!   tls-auth       HMAC(packet id | time | opcode | session id | rest) after the session id
//!   tls-crypt      HMAC-SHA256 tag over the head and the plaintext, AES-256-CTR with the tag
//!                  as IV
//!   key method 2   the TLS 1.0 PRF (MD5 xor SHA-1) over the randoms both sides send, unless the
//!                  server says key-derivation tls-ekm (then TLS's exporter, see mod.rs)
//!   data channel   AES-128/256-GCM and ChaCha20-Poly1305 ([packet id][tag][ciphertext], the
//!                  nonce packet id || 8 bytes of the HMAC key, the opcode header and packet id
//!                  authenticated), or AES-CBC with an HMAC ([hmac][iv][ciphertext of packet id +
//!                  payload])
//!   compression    the framings (comp-lzo's byte, compress's swapped byte, v2's 0x50 escape)
//!                  and LZO1X / LZ4 decompression of what a server compresses; this end never
//!                  compresses (servers take uncompressed packets in every framing)
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::hmac;

/// One direction's half of a 2048-bit static key or of the data channel's key material.
#[derive(Clone)]
pub struct KeyHalf {
    pub cipher: [u8; 64],
    pub hmac: [u8; 64],
}

/// key2: two halves.
#[derive(Clone)]
pub struct Key2(pub [KeyHalf; 2]);

impl Key2 {
    pub fn from_bytes(bytes: &[u8]) -> Option<Key2> {
        if bytes.len() < 256 {
            return None;
        }
        let half = |at: usize| KeyHalf { cipher: bytes[at..at + 64].try_into().unwrap(), hmac: bytes[at + 64..at + 128].try_into().unwrap() };
        Some(Key2([half(0), half(128)]))
    }

    /// The halves this end sends and receives with: key-direction 0 (normal), 1 (inverse), or
    /// none (both directions the first half).
    pub fn directions(&self, direction: Option<u8>) -> (&KeyHalf, &KeyHalf) {
        match direction {
            Some(0) => (&self.0[0], &self.0[1]),
            Some(_) => (&self.0[1], &self.0[0]),
            None => (&self.0[0], &self.0[0]),
        }
    }
}

/// "-----BEGIN OpenVPN Static key V1-----", 256 bytes in hex.
pub fn parse_static_key(text: &str) -> Result<Key2, String> {
    let body: String = text
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("-----BEGIN OpenVPN Static key V1-----"))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .filter(|line| !line.starts_with('#'))
        .collect();
    if body.is_empty() {
        return Err("not an OpenVPN static key (-----BEGIN OpenVPN Static key V1-----)".into());
    }
    let bytes: Option<Vec<u8>> = (0..body.len()).step_by(2).map(|i| body.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect();
    let bytes = bytes.ok_or("the static key is not hex")?;
    Key2::from_bytes(&bytes).ok_or_else(|| format!("the static key has {} bytes, not 256", bytes.len()))
}

/// A PEM block's bytes, by its label.
pub fn pem_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let start = text.find(&begin)? + begin.len();
    let end = text[start..].find("-----END")? + start;
    crate::vpn::base64_decode(&text[start..end].split_whitespace().collect::<String>())
}

/// The digests `auth` names (tls-auth's HMAC, a CBC data channel's).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub fn parse(name: &str) -> Option<Digest> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Digest::Sha1),
            "SHA256" => Some(Digest::Sha256),
            "SHA384" => Some(Digest::Sha384),
            "SHA512" => Some(Digest::Sha512),
            _ => None,
        }
    }

    pub fn size(self) -> usize {
        match self {
            Digest::Sha1 => 20,
            Digest::Sha256 => 32,
            Digest::Sha384 => 48,
            Digest::Sha512 => 64,
        }
    }

    fn algorithm(self) -> hmac::Algorithm {
        match self {
            Digest::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => hmac::HMAC_SHA256,
            Digest::Sha384 => hmac::HMAC_SHA384,
            Digest::Sha512 => hmac::HMAC_SHA512,
        }
    }

    pub fn key(self, material: &[u8]) -> hmac::Key {
        hmac::Key::new(self.algorithm(), &material[..self.size()])
    }

    pub fn name(self) -> &'static str {
        match self {
            Digest::Sha1 => "SHA1",
            Digest::Sha256 => "SHA256",
            Digest::Sha384 => "SHA384",
            Digest::Sha512 => "SHA512",
        }
    }
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    use md5::Digest as _;
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5::Md5::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = md5::Md5::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finalize();
    let mut outer = md5::Md5::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

/// P_hash of RFC 2246 5.
fn p_hash(out: &mut [u8], mac: &dyn Fn(&[&[u8]]) -> Vec<u8>, seed: &[u8]) {
    let mut a = mac(&[seed]);
    let mut at = 0;
    while at < out.len() {
        let block = mac(&[&a, seed]);
        let take = block.len().min(out.len() - at);
        for (slot, byte) in out[at..at + take].iter_mut().zip(&block) {
            *slot ^= byte;
        }
        at += take;
        a = mac(&[&a]);
    }
}

/// The TLS 1.0 PRF (ssl_tls1_PRF): P_MD5 over the secret's first half xor P_SHA1 over its second.
pub fn tls1_prf(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    out.fill(0);
    let half = secret.len().div_ceil(2);
    let (s1, s2) = (&secret[..half], &secret[secret.len() - half..]);
    p_hash(out, &|parts| hmac_md5(s1, parts).to_vec(), seed);
    let sha1 = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, s2);
    p_hash(
        out,
        &|parts| {
            let mut context = hmac::Context::with_key(&sha1);
            for part in parts {
                context.update(part);
            }
            context.sign().as_ref().to_vec()
        },
        seed,
    );
}

fn sign(key: &hmac::Key, parts: &[&[u8]]) -> Vec<u8> {
    let mut context = hmac::Context::with_key(key);
    for part in parts {
        context.update(part);
    }
    context.sign().as_ref().to_vec()
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// AES of the three key sizes, one block at a time (the modes are below).
#[derive(Clone)]
pub enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl Aes {
    pub fn new(key: &[u8]) -> Aes {
        match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).unwrap()),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).unwrap()),
            _ => Aes::A256(aes::Aes256::new_from_slice(&key[..32]).unwrap()),
        }
    }

    pub fn encrypt(&self, block: &mut [u8; 16]) {
        let mut array = aes::Block::from(*block);
        match self {
            Aes::A128(aes) => aes.encrypt_block(&mut array),
            Aes::A192(aes) => aes.encrypt_block(&mut array),
            Aes::A256(aes) => aes.encrypt_block(&mut array),
        }
        block.copy_from_slice(array.as_slice());
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        let mut array = aes::Block::from(*block);
        match self {
            Aes::A128(aes) => aes.decrypt_block(&mut array),
            Aes::A192(aes) => aes.decrypt_block(&mut array),
            Aes::A256(aes) => aes.decrypt_block(&mut array),
        }
        block.copy_from_slice(array.as_slice());
    }

    /// CTR with a 128-bit big-endian counter (OpenSSL's), in place.
    pub fn ctr(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut counter = u128::from_be_bytes(*iv);
        for chunk in data.chunks_mut(16) {
            let mut stream = counter.to_be_bytes();
            self.encrypt(&mut stream);
            for (byte, key) in chunk.iter_mut().zip(stream) {
                *byte ^= key;
            }
            counter = counter.wrapping_add(1);
        }
    }

    /// CBC with PKCS#7 padding.
    pub fn cbc_encrypt(&self, iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let pad = 16 - plain.len() % 16;
        let mut data = plain.to_vec();
        data.extend(std::iter::repeat_n(pad as u8, pad));
        let mut previous = *iv;
        for chunk in data.chunks_mut(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            for (byte, prev) in block.iter_mut().zip(previous) {
                *byte ^= prev;
            }
            self.encrypt(&mut block);
            chunk.copy_from_slice(&block);
            previous = block;
        }
        data
    }

    pub fn cbc_decrypt(&self, iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
            return None;
        }
        let mut out = Vec::with_capacity(cipher.len());
        let mut previous = *iv;
        for chunk in cipher.chunks(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            self.decrypt(&mut block);
            for (byte, prev) in block.iter_mut().zip(previous) {
                *byte ^= prev;
            }
            out.extend_from_slice(&block);
            previous = chunk.try_into().unwrap();
        }
        let pad = *out.last()? as usize;
        if pad == 0 || pad > 16 || out[out.len() - pad..].iter().any(|b| *b as usize != pad) {
            return None;
        }
        out.truncate(out.len() - pad);
        Some(out)
    }
}

/// What wraps the control channel.
pub enum Wrap {
    None,
    /// tls-auth: an HMAC with the packet id and time (replay protection), the packet in clear.
    Auth { send: hmac::Key, receive: hmac::Key, size: usize },
    /// tls-crypt (and tls-crypt-v2's client key): authenticated and encrypted.
    Crypt { send: (Aes, hmac::Key), receive: (Aes, hmac::Key) },
}

impl Wrap {
    pub fn tls_auth(key: &Key2, direction: Option<u8>, digest: Digest) -> Wrap {
        let (send, receive) = key.directions(direction);
        Wrap::Auth { send: digest.key(&send.hmac), receive: digest.key(&receive.hmac), size: digest.size() }
    }

    /// tls-crypt: the client is always key-direction 1.
    pub fn tls_crypt(key: &Key2) -> Wrap {
        let (send, receive) = key.directions(Some(1));
        Wrap::Crypt {
            send: (Aes::new(&send.cipher[..32]), Digest::Sha256.key(&send.hmac)),
            receive: (Aes::new(&receive.cipher[..32]), Digest::Sha256.key(&receive.hmac)),
        }
    }

    /// A control packet on the wire: `head` is opcode | session id, `rest` what follows.
    pub fn wrap(&self, head: &[u8], packet_id: u32, time: u32, rest: &[u8]) -> Vec<u8> {
        let mut pid = packet_id.to_be_bytes().to_vec();
        pid.extend_from_slice(&time.to_be_bytes());
        match self {
            Wrap::None => [head, rest].concat(),
            Wrap::Auth { send, .. } => {
                let mac = sign(send, &[&pid, head, rest]);
                [head, &mac, &pid, rest].concat()
            }
            Wrap::Crypt { send: (aes, key), .. } => {
                let tag = sign(key, &[head, &pid, rest]);
                let mut encrypted = rest.to_vec();
                aes.ctr(tag[..16].try_into().unwrap(), &mut encrypted);
                [head, &pid, &tag, &encrypted].concat()
            }
        }
    }

    /// The inverse: (packet id, the rest in clear), or None if it does not check out.
    pub fn unwrap(&self, packet: &[u8]) -> Option<(u32, Vec<u8>)> {
        const HEAD: usize = 9;
        if packet.len() < HEAD {
            return None;
        }
        let head = &packet[..HEAD];
        match self {
            Wrap::None => Some((0, packet[HEAD..].to_vec())),
            Wrap::Auth { receive, size, .. } => {
                let mac = packet.get(HEAD..HEAD + size)?;
                let pid = packet.get(HEAD + size..HEAD + size + 8)?;
                let rest = &packet[HEAD + size + 8..];
                equal(&sign(receive, &[pid, head, rest]), mac).then(|| (u32::from_be_bytes(pid[..4].try_into().unwrap()), rest.to_vec()))
            }
            Wrap::Crypt { receive: (aes, key), .. } => {
                let pid = packet.get(HEAD..HEAD + 8)?;
                let tag = packet.get(HEAD + 8..HEAD + 40)?;
                let mut rest = packet[HEAD + 40..].to_vec();
                aes.ctr(tag[..16].try_into().unwrap(), &mut rest);
                equal(&sign(key, &[head, pid, &rest]), tag).then(|| (u32::from_be_bytes(pid[..4].try_into().unwrap()), rest))
            }
        }
    }
}

/// The data channel's ciphers.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
}

impl Cipher {
    pub fn parse(name: &str) -> Option<Cipher> {
        match name.to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Some(Cipher::Aes128Gcm),
            "AES-256-GCM" => Some(Cipher::Aes256Gcm),
            "CHACHA20-POLY1305" => Some(Cipher::ChaCha20Poly1305),
            "AES-128-CBC" => Some(Cipher::Aes128Cbc),
            "AES-192-CBC" => Some(Cipher::Aes192Cbc),
            "AES-256-CBC" => Some(Cipher::Aes256Cbc),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes128Gcm => "AES-128-GCM",
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::ChaCha20Poly1305 => "CHACHA20-POLY1305",
            Cipher::Aes128Cbc => "AES-128-CBC",
            Cipher::Aes192Cbc => "AES-192-CBC",
            Cipher::Aes256Cbc => "AES-256-CBC",
        }
    }

    pub fn is_aead(self) -> bool {
        matches!(self, Cipher::Aes128Gcm | Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305)
    }

    pub fn key_size(self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes128Cbc => 16,
            Cipher::Aes192Cbc => 24,
            _ => 32,
        }
    }
}

/// One direction of a data channel key.
pub enum DataKey {
    Aead { key: LessSafeKey, implicit_iv: [u8; 8] },
    Cbc { aes: Aes, hmac: hmac::Key, hmac_size: usize },
}

impl DataKey {
    pub fn new(cipher: Cipher, digest: Digest, half: &KeyHalf) -> DataKey {
        let algorithm = match cipher {
            Cipher::Aes128Gcm => Some(&AES_128_GCM),
            Cipher::Aes256Gcm => Some(&AES_256_GCM),
            Cipher::ChaCha20Poly1305 => Some(&CHACHA20_POLY1305),
            _ => None,
        };
        match algorithm {
            Some(algorithm) => DataKey::Aead {
                key: LessSafeKey::new(UnboundKey::new(algorithm, &half.cipher[..cipher.key_size()]).expect("key size")),
                implicit_iv: half.hmac[..8].try_into().unwrap(),
            },
            None => DataKey::Cbc { aes: Aes::new(&half.cipher[..cipher.key_size()]), hmac: digest.key(&half.hmac), hmac_size: digest.size() },
        }
    }

    /// The packet after `header` (opcode byte, with the peer id for P_DATA_V2).
    pub fn seal(&self, header: &[u8], packet_id: u32, payload: &[u8]) -> Vec<u8> {
        let pid = packet_id.to_be_bytes();
        match self {
            DataKey::Aead { key, implicit_iv } => {
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&pid);
                nonce[4..].copy_from_slice(implicit_iv);
                // P_DATA_V2's four header bytes are authenticated too; P_DATA_V1's one is not.
                let aad = if header.len() == 4 { [header, &pid].concat() } else { pid.to_vec() };
                let mut body = payload.to_vec();
                let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&aad), &mut body).expect("sealing");
                [header, &pid, tag.as_ref(), &body].concat()
            }
            DataKey::Cbc { aes, hmac, .. } => {
                let iv: [u8; 16] = rand::random();
                let encrypted = aes.cbc_encrypt(&iv, &[&pid[..], payload].concat());
                let mac = sign(hmac, &[&iv, &encrypted]);
                [header, &mac, &iv, &encrypted].concat()
            }
        }
    }

    /// The inverse: (packet id, payload).
    pub fn open(&self, header: &[u8], body: &[u8]) -> Option<(u32, Vec<u8>)> {
        match self {
            DataKey::Aead { key, implicit_iv } => {
                let pid: [u8; 4] = body.get(..4)?.try_into().ok()?;
                let tag = body.get(4..20)?;
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&pid);
                nonce[4..].copy_from_slice(implicit_iv);
                let aad = if header.len() == 4 { [header, &pid].concat() } else { pid.to_vec() };
                let mut data = [&body[20..], tag].concat();
                let length = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&aad), &mut data).ok()?.len();
                data.truncate(length);
                Some((u32::from_be_bytes(pid), data))
            }
            DataKey::Cbc { aes, hmac, hmac_size } => {
                let mac = body.get(..*hmac_size)?;
                let iv: [u8; 16] = body.get(*hmac_size..hmac_size + 16)?.try_into().ok()?;
                let encrypted = &body[hmac_size + 16..];
                if !equal(&sign(hmac, &[&iv, encrypted]), mac) {
                    return None;
                }
                let plain = aes.cbc_decrypt(&iv, encrypted)?;
                let pid = u32::from_be_bytes(plain.get(..4)?.try_into().ok()?);
                Some((pid, plain[4..].to_vec()))
            }
        }
    }
}

/// The compression framing both ends agreed on (comp-lzo, compress, or nothing).
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Framing {
    /// No compression byte at all.
    #[default]
    None,
    /// comp-lzo, compress lzo: one byte first (0xFA uncompressed, 0x66 LZO).
    Byte,
    /// compress stub, compress lz4: that byte first and the packet's first byte moved to its end
    /// (0xFB uncompressed, 0x69 LZ4).
    Swap,
    /// compress stub-v2, lz4-v2: nothing, unless the packet starts with 0x50 (then 0x50 and the
    /// algorithm: 0 none, 1 LZ4, 2 LZO).
    V2,
}

impl Framing {
    pub fn frame(self, packet: &[u8]) -> Vec<u8> {
        match self {
            Framing::None => packet.to_vec(),
            Framing::Byte => [&[0xFA], packet].concat(),
            Framing::Swap if packet.is_empty() => vec![0xFB],
            Framing::Swap => [&[0xFB], &packet[1..], &packet[..1]].concat(),
            Framing::V2 if packet.first() == Some(&0x50) => [&[0x50, 0], packet].concat(),
            Framing::V2 => packet.to_vec(),
        }
    }

    /// The IP packet in what arrived, decompressed; None if it cannot be read.
    pub fn unframe(self, data: Vec<u8>) -> Option<Vec<u8>> {
        match self {
            Framing::None => Some(data),
            Framing::Byte => match *data.first()? {
                0xFA => Some(data[1..].to_vec()),
                0x66 => lzo1x_decompress(&data[1..]),
                _ => None,
            },
            Framing::Swap => {
                let mut data = data;
                let head = *data.first()?;
                let last = data.pop()?;
                if !data.is_empty() {
                    data[0] = last;
                }
                match head {
                    0xFB => Some(data),
                    0x69 => lz4_decompress(&data),
                    0x66 => lzo1x_decompress(&data),
                    _ => None,
                }
            }
            Framing::V2 => match (data.first(), data.get(1)) {
                (Some(0x50), Some(0)) => Some(data[2..].to_vec()),
                (Some(0x50), Some(1)) => lz4_decompress(&data[2..]),
                (Some(0x50), Some(2)) => lzo1x_decompress(&data[2..]),
                (Some(0x50), _) => None,
                _ => Some(data),
            },
        }
    }
}

const MAX_DECOMPRESSED: usize = 65536;

/// An LZ4 block (lz4.c's LZ4_decompress_safe), bounded to a packet's size.
pub fn lz4_decompress(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len() * 2);
    let mut at = 0;
    loop {
        let token = *input.get(at)?;
        at += 1;
        let mut literals = (token >> 4) as usize;
        if literals == 15 {
            loop {
                let more = *input.get(at)? as usize;
                at += 1;
                literals += more;
                if more != 255 {
                    break;
                }
            }
        }
        out.extend_from_slice(input.get(at..at + literals)?);
        at += literals;
        if at == input.len() {
            return Some(out);
        }
        let offset = u16::from_le_bytes([*input.get(at)?, *input.get(at + 1)?]) as usize;
        at += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let mut length = (token & 15) as usize;
        if length == 15 {
            loop {
                let more = *input.get(at)? as usize;
                at += 1;
                length += more;
                if more != 255 {
                    break;
                }
            }
        }
        length += 4;
        if out.len() + length > MAX_DECOMPRESSED {
            return None;
        }
        let start = out.len() - offset;
        for i in 0..length {
            out.push(out[start + i]);
        }
    }
}

/// LZO1X (minilzo's lzo1x_decompress_safe), bounded to a packet's size.
pub fn lzo1x_decompress(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len() * 2);
    let mut ip = 0usize;
    let byte = |ip: usize| input.get(ip).copied();
    let copy_match = |out: &mut Vec<u8>, distance: usize, length: usize| -> Option<()> {
        if distance == 0 || distance > out.len() || out.len() + length > MAX_DECOMPRESSED {
            return None;
        }
        let start = out.len() - distance;
        for i in 0..length {
            out.push(out[start + i]);
        }
        Some(())
    };
    let literal_run = |ip: &mut usize, out: &mut Vec<u8>, length: usize| -> Option<()> {
        out.extend_from_slice(input.get(*ip..*ip + length)?);
        *ip += length;
        Some(())
    };
    // A zero-led length: 0 then bytes of 255, then the last.
    let long_length = |ip: &mut usize, base: usize| -> Option<usize> {
        let mut length = 0usize;
        while byte(*ip)? == 0 {
            length += 255;
            *ip += 1;
            if length > MAX_DECOMPRESSED {
                return None;
            }
        }
        let last = byte(*ip)? as usize;
        *ip += 1;
        Some(length + base + last)
    };

    let mut state; // how many literals followed the last match (0..3), or 4 after a run
    let first = byte(ip)? as usize;
    if first > 17 {
        ip += 1;
        literal_run(&mut ip, &mut out, first - 17)?;
        state = if first - 17 < 4 { first - 17 } else { 4 };
    } else {
        state = 0;
    }
    loop {
        let t = byte(ip)? as usize;
        ip += 1;
        if t < 16 {
            if state == 0 {
                // A literal run.
                let length = if t == 0 { long_length(&mut ip, 15)? + 3 } else { t + 3 };
                literal_run(&mut ip, &mut out, length)?;
                state = 4;
                continue;
            }
            if state == 4 {
                // M1 after a literal run: 3 bytes, distance 0x801 + ...
                let next = byte(ip)? as usize;
                ip += 1;
                let distance = 1 + 0x0800 + (t >> 2) + (next << 2);
                copy_match(&mut out, distance, 3)?;
                state = t & 3;
                literal_run(&mut ip, &mut out, state)?;
                continue;
            }
            // M1 after 1..3 literals: 2 bytes.
            let next = byte(ip)? as usize;
            ip += 1;
            let distance = 1 + (t >> 2) + (next << 2);
            copy_match(&mut out, distance, 2)?;
            state = t & 3;
            literal_run(&mut ip, &mut out, state)?;
            continue;
        }
        let (length, distance, next_state);
        if t >= 64 {
            // M2
            let next = byte(ip)? as usize;
            ip += 1;
            length = (t >> 5) + 1;
            distance = 1 + ((t >> 2) & 7) + (next << 3);
            next_state = t & 3;
        } else if t >= 32 {
            // M3
            let l = t & 31;
            let length_here = if l == 0 { long_length(&mut ip, 31)? + 2 } else { l + 2 };
            let low = byte(ip)? as usize;
            let high = byte(ip + 1)? as usize;
            ip += 2;
            length = length_here;
            distance = 1 + ((low | (high << 8)) >> 2);
            next_state = low & 3;
        } else {
            // M4 (16..31), or the end marker
            let l = t & 7;
            let length_here = if l == 0 { long_length(&mut ip, 7)? + 2 } else { l + 2 };
            let low = byte(ip)? as usize;
            let high = byte(ip + 1)? as usize;
            ip += 2;
            let mut d = (t & 8) << 11;
            d += (low | (high << 8)) >> 2;
            if d == 0 {
                // end of stream
                return (ip == input.len()).then_some(out);
            }
            length = length_here;
            distance = d + 0x4000;
            next_state = low & 3;
        }
        copy_match(&mut out, distance, length)?;
        state = next_state;
        literal_run(&mut ip, &mut out, state)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// Python: hmac/md5/sha1 TLS 1.0 PRF of b"secret" over b"label"+b"seed" (computed with the
    /// standard library, tls1_prf in tests below matches it).
    #[test]
    fn prf_is_tls_1_0_s() {
        let mut out = [0u8; 32];
        tls1_prf(b"0123456789abcdef", b"OpenVPN master secretseed", &mut out);
        // P_MD5 and P_SHA1 by hand from their definitions, as a second implementation.
        let md5 = |key: &[u8], data: &[u8]| hmac_md5(key, &[data]).to_vec();
        let sha1 = |key: &[u8], data: &[u8]| sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &[data]);
        let p = |f: &dyn Fn(&[u8], &[u8]) -> Vec<u8>, secret: &[u8], seed: &[u8], n: usize| {
            let (mut a, mut out) = (f(secret, seed), Vec::new());
            while out.len() < n {
                out.extend(f(secret, &[&a[..], seed].concat()));
                a = f(secret, &a);
            }
            out.truncate(n);
            out
        };
        let seed = b"OpenVPN master secretseed";
        let expected: Vec<u8> = p(&md5, b"01234567", seed, 32).iter().zip(p(&sha1, b"89abcdef", seed, 32)).map(|(a, b)| a ^ b).collect();
        assert_eq!(out.to_vec(), expected);
    }

    #[test]
    fn aes_modes_match_nist() {
        // SP 800-38A F.2.5 (CBC-AES256) and F.5.5 (CTR-AES256), first block.
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let aes = Aes::new(&key);
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(aes.cbc_encrypt(&iv, &plain)[..16].to_vec(), hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
        assert_eq!(aes.cbc_decrypt(&iv, &aes.cbc_encrypt(&iv, &plain)).unwrap(), plain);
        let counter: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
        let mut data = plain.clone();
        aes.ctr(&counter, &mut data);
        assert_eq!(data, hex("601ec313775789a5b7a7f504bbf3d228"));
    }

    #[test]
    fn wraps_round_trip_and_reject_changes() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        let key = Key2::from_bytes(&bytes).unwrap();
        for (ours, theirs) in [
            (Wrap::tls_auth(&key, Some(1), Digest::Sha256), Wrap::tls_auth(&key, Some(0), Digest::Sha256)),
            (Wrap::tls_auth(&key, None, Digest::Sha1), Wrap::tls_auth(&key, None, Digest::Sha1)),
        ] {
            let packet = ours.wrap(&[0x38, 1, 2, 3, 4, 5, 6, 7, 8], 7, 99, b"payload");
            assert_eq!(theirs.unwrap(&packet).unwrap(), (7, b"payload".to_vec()));
            let mut changed = packet.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(theirs.unwrap(&changed).is_none());
        }
        // tls-crypt: the server's side is key-direction 0.
        let client = Wrap::tls_crypt(&key);
        let (send, receive) = key.directions(Some(0));
        let server = Wrap::Crypt {
            send: (Aes::new(&send.cipher[..32]), Digest::Sha256.key(&send.hmac)),
            receive: (Aes::new(&receive.cipher[..32]), Digest::Sha256.key(&receive.hmac)),
        };
        let packet = client.wrap(&[0x38, 1, 2, 3, 4, 5, 6, 7, 8], 1, 2, b"secret control");
        assert!(!packet.windows(6).any(|w| w == b"secret"));
        assert_eq!(server.unwrap(&packet).unwrap(), (1, b"secret control".to_vec()));
        assert!(client.unwrap(&packet).is_none());
    }

    #[test]
    fn data_keys_round_trip() {
        let half = KeyHalf { cipher: [7; 64], hmac: [9; 64] };
        for cipher in [Cipher::Aes128Gcm, Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305, Cipher::Aes128Cbc, Cipher::Aes256Cbc] {
            let key = DataKey::new(cipher, Digest::Sha256, &half);
            for header in [&[0x48u8, 0, 0, 1][..], &[0x30][..]] {
                let sealed = key.seal(header, 42, b"an ip packet");
                assert_eq!(key.open(header, &sealed[header.len()..]).unwrap(), (42, b"an ip packet".to_vec()), "{cipher:?}");
                let mut changed = sealed.clone();
                *changed.last_mut().unwrap() ^= 1;
                assert!(key.open(header, &changed[header.len()..]).is_none());
            }
        }
    }

    #[test]
    fn framings_round_trip() {
        let packet = [0x45u8, 0, 0, 20, 1, 2];
        for framing in [Framing::None, Framing::Byte, Framing::Swap, Framing::V2] {
            assert_eq!(framing.unframe(framing.frame(&packet)).unwrap(), packet.to_vec());
        }
        assert_eq!(Framing::V2.unframe(Framing::V2.frame(&[0x50, 1])).unwrap(), vec![0x50, 1]);
        assert_eq!(Framing::Swap.frame(&packet)[0], 0xFB);
    }

    /// What liblzo2's lzo1x_1_compress and liblz4's LZ4_compress_default (the libraries OpenVPN
    /// links) make of the same 634 bytes.
    #[test]
    fn decompresses_what_the_libraries_compress() {
        let mut data = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n".repeat(6);
        data.extend(0..64u8);
        data.extend(std::iter::repeat_n(b'x', 300));
        let lzo = hex("0020474554202f696e6465782e68746d6c20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a474554202f20bbb0000031000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f78787820fb08000a78787878787878787878787878110000");
        assert_eq!(lzo1x_decompress(&lzo).unwrap(), data);
        let lz4 = hex("ff1e474554202f696e6465782e68746d6c20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a2d00ceff32000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f780100ff14507878787878");
        assert_eq!(lz4_decompress(&lz4).unwrap(), data);
        assert!(lzo1x_decompress(&lzo[..lzo.len() - 3]).is_none());
        assert!(lz4_decompress(&lz4[..20]).is_none());
    }
}
