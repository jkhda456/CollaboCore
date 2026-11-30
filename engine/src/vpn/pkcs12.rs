//! PKCS#12 (RFC 7292): the certificates and private key of a .p12 / .pfx, opened with its
//! password, as VPN profiles hand out a client's credentials (Apple's .mobileconfig, strongSwan's
//! .sswan and its pkcs12 secrets, ipsec.secrets' P12).
//!
//!   integrity   the MAC (HMAC with a key from RFC 7292's KDF, SHA-1 or SHA-2): a wrong password
//!               is said as such
//!   encryption  PBES2 (PBKDF2 with HMAC-SHA1/SHA-256/384/512, AES-128/192/256-CBC or
//!               3DES-CBC: OpenSSL 3's default), and the older PKCS#12 PBEs (SHA-1 and
//!               3DES-CBC, RC2-40-CBC or RC2-128-CBC: OpenSSL 1.x's, Windows', macOS's)
use ring::{digest, hmac, pbkdf2};

use super::openvpn::crypto::Aes;
use super::x509::{element, elements};

/// What a PKCS#12 holds.
#[derive(Debug, Default)]
pub struct Contents {
    /// The certificates (DER), in the file's order.
    pub certificates: Vec<Vec<u8>>,
    /// The private key, as PKCS#8 DER.
    pub key: Option<Vec<u8>>,
}

const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_KEY_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01];
const OID_SHROUDED_KEY_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02];
const OID_CERT_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03];
const OID_X509_CERTIFICATE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_PBE_SHA_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const OID_PBE_SHA_RC2_128: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05];
const OID_PBE_SHA_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

fn malformed(what: &str) -> String {
    format!("not a PKCS#12 file the engine reads ({what})")
}

/// A DER INTEGER's value (small ones).
fn integer(contents: &[u8]) -> Option<u64> {
    (contents.len() <= 8).then(|| contents.iter().fold(0u64, |n, b| n << 8 | *b as u64))
}

/// A ContentInfo's type and its [0] content (the element inside the explicit tag), from the
/// ContentInfo SEQUENCE's contents.
fn content_info(contents: &[u8]) -> Option<(&[u8], &[u8])> {
    let parts = elements(contents);
    let (0x06, oid) = *parts.first()? else { return None };
    let (0xa0, content) = *parts.get(1)? else { return None };
    Some((oid, content))
}

/// The hash a MAC or PKCS#12 KDF uses: (digest, HMAC, its block size).
fn hash(oid: &[u8]) -> Option<(&'static digest::Algorithm, hmac::Algorithm, usize)> {
    Some(match oid {
        OID_SHA1 => (&digest::SHA1_FOR_LEGACY_USE_ONLY, hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 64),
        OID_SHA256 => (&digest::SHA256, hmac::HMAC_SHA256, 64),
        OID_SHA384 => (&digest::SHA384, hmac::HMAC_SHA384, 128),
        OID_SHA512 => (&digest::SHA512, hmac::HMAC_SHA512, 128),
        _ => return None,
    })
}

/// The password as RFC 7292's KDF takes it: BMPString (UTF-16BE) with two zero bytes after.
fn bmp(password: &str) -> Vec<u8> {
    let mut out: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
    out.extend_from_slice(&[0, 0]);
    out
}

/// RFC 7292 Appendix B: `length` bytes of key material of kind `id` (1 key, 2 IV, 3 MAC key).
pub fn kdf(algorithm: &'static digest::Algorithm, block: usize, password: &[u8], salt: &[u8], iterations: u64, id: u8, length: usize) -> Vec<u8> {
    let fill = |source: &[u8]| -> Vec<u8> {
        if source.is_empty() {
            return Vec::new();
        }
        let size = block * source.len().div_ceil(block);
        source.iter().cycle().take(size).copied().collect()
    };
    let mut i = fill(salt);
    i.extend(fill(password));
    let d = vec![id; block];
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        let mut a = digest::digest(algorithm, &[d.as_slice(), &i].concat()).as_ref().to_vec();
        for _ in 1..iterations {
            a = digest::digest(algorithm, &a).as_ref().to_vec();
        }
        out.extend_from_slice(&a);
        if out.len() >= length {
            break;
        }
        // I_j = (I_j + B + 1) mod 2^(8 block), B being A repeated.
        let b: Vec<u8> = a.iter().cycle().take(block).copied().collect();
        for chunk in i.chunks_mut(block) {
            let mut carry = 1u16;
            for (x, y) in chunk.iter_mut().zip(&b).rev() {
                let sum = *x as u16 + *y as u16 + carry;
                *x = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(length);
    out
}

/// The block ciphers PKCS#12 files are encrypted with.
enum Block {
    Aes(Aes),
    TripleDes(Box<des::TdesEde3>),
    Rc2(Rc2),
}

impl Block {
    fn size(&self) -> usize {
        if matches!(self, Block::Aes(_)) { 16 } else { 8 }
    }

    fn decrypt(&self, block: &mut [u8]) {
        match self {
            Block::Aes(aes) => {
                let mut b: [u8; 16] = block.try_into().unwrap();
                aes.decrypt(&mut b);
                block.copy_from_slice(&b);
            }
            Block::TripleDes(des) => {
                use des::cipher::BlockCipherDecrypt;
                let mut b = des::cipher::Array::try_from(&*block).unwrap();
                des.decrypt_block(&mut b);
                block.copy_from_slice(&b);
            }
            Block::Rc2(rc2) => rc2.decrypt(block),
        }
    }
}

/// CBC with PKCS#7 padding, undone.
fn cbc_decrypt(cipher: &Block, iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let size = cipher.size();
    if data.is_empty() || !data.len().is_multiple_of(size) || iv.len() != size {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut previous = iv;
    for chunk in data.chunks(size) {
        let mut block = chunk.to_vec();
        cipher.decrypt(&mut block);
        out.extend(block.iter().zip(previous).map(|(a, b)| a ^ b));
        previous = chunk;
    }
    let pad = *out.last()? as usize;
    if pad == 0 || pad > size || out[out.len() - pad..].iter().any(|b| *b as usize != pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// Decrypts `data`, encrypted as the AlgorithmIdentifier `algorithm` (its DER contents) says.
fn decrypt(algorithm: &[u8], data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let parts = elements(algorithm);
    let Some(&(0x06, oid)) = parts.first() else { return Err(malformed("an encryption without its algorithm")) };
    let params = parts.get(1).map(|(_, p)| *p).unwrap_or(&[]);
    let wrong = || "the password is wrong (the PKCS#12 does not decrypt with it)".to_string();
    match oid {
        OID_PBES2 => {
            let inner = elements(params);
            let (Some((_, kdf_algorithm)), Some((_, scheme))) = (inner.first(), inner.get(1)) else { return Err(malformed("PBES2's parameters")) };
            let kdf_parts = elements(kdf_algorithm);
            if kdf_parts.first().map(|(_, o)| *o) != Some(OID_PBKDF2) {
                return Err(malformed("a PBES2 key derivation other than PBKDF2"));
            }
            let pbkdf2_params = elements(kdf_parts.get(1).map(|(_, p)| *p).unwrap_or(&[]));
            let salt = pbkdf2_params.first().filter(|(tag, _)| *tag == 0x04).map(|(_, s)| *s).ok_or_else(|| malformed("PBKDF2's salt"))?;
            let iterations = pbkdf2_params.get(1).and_then(|(_, n)| integer(n)).filter(|n| *n > 0 && *n <= u32::MAX as u64).ok_or_else(|| malformed("PBKDF2's iterations"))?;
            let prf = pbkdf2_params.iter().skip(2).find(|(tag, _)| *tag == 0x30).and_then(|(_, p)| elements(p).first().map(|(_, o)| o.to_vec()));
            let prf = match prf.as_deref() {
                None | Some(OID_HMAC_SHA1) => pbkdf2::PBKDF2_HMAC_SHA1,
                Some(OID_HMAC_SHA256) => pbkdf2::PBKDF2_HMAC_SHA256,
                Some(OID_HMAC_SHA384) => pbkdf2::PBKDF2_HMAC_SHA384,
                Some(OID_HMAC_SHA512) => pbkdf2::PBKDF2_HMAC_SHA512,
                Some(_) => return Err(malformed("a PBKDF2 PRF other than HMAC-SHA1/SHA-2")),
            };
            let scheme_parts = elements(scheme);
            let scheme_oid = scheme_parts.first().map(|(_, o)| *o).unwrap_or(&[]);
            let iv = scheme_parts.get(1).filter(|(tag, _)| *tag == 0x04).map(|(_, iv)| *iv).ok_or_else(|| malformed("the cipher's IV"))?;
            let key_size = match scheme_oid {
                OID_AES128_CBC => 16,
                OID_AES192_CBC => 24,
                OID_AES256_CBC => 32,
                OID_DES_EDE3_CBC => 24,
                _ => return Err(malformed("a PBES2 cipher other than AES-CBC or 3DES-CBC")),
            };
            let mut key = vec![0u8; key_size];
            pbkdf2::derive(prf, std::num::NonZeroU32::new(iterations as u32).unwrap(), salt, password.as_bytes(), &mut key);
            let cipher = if scheme_oid == OID_DES_EDE3_CBC {
                use des::cipher::KeyInit;
                Block::TripleDes(Box::new(des::TdesEde3::new_from_slice(&key).unwrap()))
            } else {
                Block::Aes(Aes::new(&key))
            };
            cbc_decrypt(&cipher, iv, data).ok_or_else(wrong)
        }
        OID_PBE_SHA_3DES | OID_PBE_SHA_RC2_40 | OID_PBE_SHA_RC2_128 => {
            let inner = elements(params);
            let salt = inner.first().filter(|(tag, _)| *tag == 0x04).map(|(_, s)| *s).ok_or_else(|| malformed("the PBE's salt"))?;
            let iterations = inner.get(1).and_then(|(_, n)| integer(n)).filter(|n| *n > 0).ok_or_else(|| malformed("the PBE's iterations"))?;
            let password = bmp(password);
            let sha1 = &digest::SHA1_FOR_LEGACY_USE_ONLY;
            let key_size = match oid {
                OID_PBE_SHA_3DES => 24,
                OID_PBE_SHA_RC2_40 => 5,
                _ => 16,
            };
            let key = kdf(sha1, 64, &password, salt, iterations, 1, key_size);
            let iv = kdf(sha1, 64, &password, salt, iterations, 2, 8);
            let cipher = match oid {
                OID_PBE_SHA_3DES => {
                    use des::cipher::KeyInit;
                    Block::TripleDes(Box::new(des::TdesEde3::new_from_slice(&key).unwrap()))
                }
                _ => Block::Rc2(Rc2::new(&key, key_size * 8)),
            };
            cbc_decrypt(&cipher, &iv, data).ok_or_else(wrong)
        }
        _ => Err(malformed("an encryption other than PBES2 or PKCS#12's 3DES and RC2")),
    }
}

/// Opens a PKCS#12 file (DER) with `password`.
pub fn read(der: &[u8], password: &str) -> Result<Contents, String> {
    let (_, pfx, _) = element(der).ok_or_else(|| malformed("no SEQUENCE"))?;
    let parts = elements(pfx);
    if parts.first().and_then(|(_, v)| integer(v)) != Some(3) {
        return Err(malformed("not version 3"));
    }
    let (_, auth_safe) = parts.get(1).ok_or_else(|| malformed("no authSafe"))?;
    let (oid, content) = content_info(auth_safe).ok_or_else(|| malformed("authSafe"))?;
    if oid != OID_DATA {
        return Err(malformed("a public-key protected authSafe (signed or enveloped)"));
    }
    let (0x04, safe_octets, _) = element(content).ok_or_else(|| malformed("authSafe's data"))? else { return Err(malformed("authSafe's data")) };
    // The MAC, when there is one: says a wrong password plainly.
    if let Some((_, mac_data)) = parts.get(2) {
        let mac_parts = elements(mac_data);
        let digest_info = mac_parts.first().map(|(_, d)| elements(d)).unwrap_or_default();
        let algorithm = digest_info.first().and_then(|(_, a)| elements(a).first().map(|(_, o)| o.to_vec())).unwrap_or_default();
        let expected = digest_info.get(1).map(|(_, d)| d.to_vec()).unwrap_or_default();
        let salt = mac_parts.get(1).map(|(_, s)| *s).unwrap_or(&[]);
        let iterations = mac_parts.get(2).and_then(|(_, n)| integer(n)).unwrap_or(1);
        if let Some((algorithm, hmac_algorithm, block)) = hash(&algorithm) {
            let key = kdf(algorithm, block, &bmp(password), salt, iterations, 3, algorithm.output_len());
            let tag = hmac::sign(&hmac::Key::new(hmac_algorithm, &key), safe_octets);
            if tag.as_ref() != expected.as_slice() {
                // (Some writers key the MAC with the empty password as no bytes at all.)
                let key = kdf(algorithm, block, &[], salt, iterations, 3, algorithm.output_len());
                let tag = hmac::sign(&hmac::Key::new(hmac_algorithm, &key), safe_octets);
                if !(password.is_empty() && tag.as_ref() == expected.as_slice()) {
                    return Err("the password is wrong (the PKCS#12's MAC does not match it)".into());
                }
            }
        }
    }
    let mut out = Contents::default();
    let (_, authenticated_safe, _) = element(safe_octets).ok_or_else(|| malformed("AuthenticatedSafe"))?;
    for (_, info) in elements(authenticated_safe) {
        let (oid, content) = content_info(info).ok_or_else(|| malformed("a ContentInfo"))?;
        let safe_contents = match oid {
            OID_DATA => {
                let (_, octets, _) = element(content).ok_or_else(|| malformed("data"))?;
                octets.to_vec()
            }
            OID_ENCRYPTED_DATA => {
                // EncryptedData { version, EncryptedContentInfo { type, algorithm, [0] content } }
                let (_, encrypted_data, _) = element(content).ok_or_else(|| malformed("EncryptedData"))?;
                let fields = elements(encrypted_data);
                let (_, info) = fields.get(1).ok_or_else(|| malformed("EncryptedContentInfo"))?;
                let info = elements(info);
                let (_, algorithm) = info.get(1).ok_or_else(|| malformed("its algorithm"))?;
                let encrypted = info.get(2).filter(|(tag, _)| *tag == 0x80 || *tag == 0xa0).ok_or_else(|| malformed("its content"))?;
                // [0] IMPLICIT OCTET STRING, or (constructed) OCTET STRING pieces.
                let data = if encrypted.0 == 0x80 { encrypted.1.to_vec() } else { elements(encrypted.1).into_iter().flat_map(|(_, piece)| piece.to_vec()).collect() };
                decrypt(algorithm, &data, password)?
            }
            _ => continue,
        };
        let (_, bags, _) = element(&safe_contents).ok_or_else(|| malformed("SafeContents"))?;
        for (_, bag) in elements(bags) {
            let fields = elements(bag);
            let (Some(&(0x06, kind)), Some(&(0xa0, value))) = (fields.first(), fields.get(1)) else { continue };
            match kind {
                OID_CERT_BAG => {
                    let (_, cert_bag, _) = element(value).ok_or_else(|| malformed("a certBag"))?;
                    let cert_fields = elements(cert_bag);
                    if cert_fields.first().map(|(_, o)| *o) != Some(OID_X509_CERTIFICATE) {
                        continue;
                    }
                    let (_, explicit) = cert_fields.get(1).ok_or_else(|| malformed("a certBag's value"))?;
                    let (_, certificate, _) = element(explicit).ok_or_else(|| malformed("a certBag's value"))?;
                    out.certificates.push(certificate.to_vec());
                }
                OID_KEY_BAG => {
                    let (_, _, key, _) = super::x509::element_full(value).ok_or_else(|| malformed("a keyBag"))?;
                    out.key.get_or_insert(key.to_vec());
                }
                OID_SHROUDED_KEY_BAG => {
                    // EncryptedPrivateKeyInfo { algorithm, OCTET STRING }
                    let (_, info, _) = element(value).ok_or_else(|| malformed("a shrouded key"))?;
                    let fields = elements(info);
                    let (Some((_, algorithm)), Some((0x04, data))) = (fields.first(), fields.get(1)) else { return Err(malformed("a shrouded key")) };
                    let key = decrypt(algorithm, data, password)?;
                    out.key.get_or_insert(key);
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

/// RC2 (RFC 2268), decryption only, with its effective key bits.
struct Rc2 {
    k: [u16; 64],
}

/// RFC 2268's PITABLE (from strongSwan's rc2_crypter.c).
const PITABLE: [u8; 256] = {
    const HEX: &[u8] = b"d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32bd8f40eb86b77b0bf09521225c6b4e8254d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb6266fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed708e8eade8052eef784aa72ac354d6a2a961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b255597312d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2ec5f3db47e5a59c770aa62068fe7fc1ad";
    const fn nibble(c: u8) -> u8 {
        if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
    }
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = nibble(HEX[2 * i]) << 4 | nibble(HEX[2 * i + 1]);
        i += 1;
    }
    table
};

impl Rc2 {
    fn new(key: &[u8], effective_bits: usize) -> Rc2 {
        let t = key.len();
        let mut l = [0u8; 128];
        l[..t].copy_from_slice(key);
        for i in t..128 {
            l[i] = PITABLE[l[i - 1].wrapping_add(l[i - t]) as usize];
        }
        let t8 = effective_bits.div_ceil(8);
        let tm = (0xffu32 >> (8 * t8 - effective_bits)) as u8;
        l[128 - t8] = PITABLE[(l[128 - t8] & tm) as usize];
        for i in (0..128 - t8).rev() {
            l[i] = PITABLE[(l[i + 1] ^ l[i + t8]) as usize];
        }
        let mut k = [0u16; 64];
        for (i, word) in k.iter_mut().enumerate() {
            *word = u16::from_le_bytes([l[2 * i], l[2 * i + 1]]);
        }
        Rc2 { k }
    }

    fn decrypt(&self, block: &mut [u8]) {
        let mut r = [0u16; 4];
        for (i, word) in r.iter_mut().enumerate() {
            *word = u16::from_le_bytes([block[2 * i], block[2 * i + 1]]);
        }
        let mut j = 63usize;
        let (mut rounds, mut mix) = (3, 5);
        loop {
            for (i, shift) in [(3usize, 5u32), (2, 3), (1, 2), (0, 1)] {
                r[i] = r[i].rotate_right(shift);
                r[i] = r[i].wrapping_sub(self.k[j]).wrapping_sub(r[(i + 3) % 4] & r[(i + 2) % 4]).wrapping_sub(!r[(i + 3) % 4] & r[(i + 1) % 4]);
                j = j.wrapping_sub(1);
            }
            mix -= 1;
            if mix == 0 {
                rounds -= 1;
                if rounds == 0 {
                    break;
                }
                mix = if rounds == 2 { 6 } else { 5 };
                for i in [3usize, 2, 1, 0] {
                    r[i] = r[i].wrapping_sub(self.k[(r[(i + 3) % 4] & 63) as usize]);
                }
            }
        }
        for (i, word) in r.iter().enumerate() {
            block[2 * i..2 * i + 2].copy_from_slice(&word.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rc2_rfc2268_vectors() {
        // RFC 2268 §5: (key, effective bits, plaintext, ciphertext).
        for (key, bits, plain, cipher) in [
            ("0000000000000000", 63, "0000000000000000", "ebb773f993278eff"),
            ("ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"),
            ("3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"),
            ("88", 64, "0000000000000000", "61a8a244adacccf0"),
            ("88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"),
            ("88bca90e90875a7f0f79c384627bafb2", 64, "0000000000000000", "1a807d272bbe5db1"),
            ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"),
        ] {
            let mut block = hex(cipher);
            Rc2::new(&hex(key), bits).decrypt(&mut block);
            assert_eq!(block, hex(plain), "key {key}");
        }
    }

    #[test]
    fn openssl_files_of_each_kind() {
        // openssl pkcs12 -export of one P-256 key and its certificate, password "p12 pass": its
        // default (PBES2 AES-256, SHA-256 MAC), -legacy (RC2-40 and 3DES, SHA-1 MAC), RC2-128,
        // and AES-128 with PBES2 3DES and a SHA-512 MAC.
        let sha256 = |bytes: &[u8]| digest::digest(&digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (name, file) in [
            ("modern", &include_bytes!("testdata/modern.p12")[..]),
            ("legacy", include_bytes!("testdata/legacy.p12")),
            ("rc2128", include_bytes!("testdata/rc2128.p12")),
            ("mixed", include_bytes!("testdata/mixed.p12")),
        ] {
            let contents = read(file, "p12 pass").unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(contents.certificates.len(), 1, "{name}");
            assert_eq!(sha256(&contents.certificates[0]), "f3bb9d000073d50973bcc1a33ed3c8e9c06d4ae1e5d3151598798235db87c4ad", "{name}");
            // The key: the certificate's (its public half the same).
            let key = crate::vpn::ikev2::auth::PrivateKey::load(&rustls::pki_types::PrivateKeyDer::Pkcs8(contents.key.clone().unwrap().into())).unwrap();
            assert_eq!(key.public_key(), crate::vpn::x509::Certificate::read(&contents.certificates[0]).unwrap().public_key.key, "{name}");
            assert!(read(file, "wrong").unwrap_err().contains("password is wrong"), "{name}");
        }
        assert!(read(b"not one", "x").is_err());
    }
}
