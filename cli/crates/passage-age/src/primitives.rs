use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{AgeError, Result};
use crate::header::Header;

pub const FILE_KEY_SIZE: usize = 16;
pub const TAG_SIZE: usize = 16;

type HmacSha256 = Hmac<Sha256>;

pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32 bytes is always a valid HKDF-SHA256 output length");
    okm
}

/// ChaCha20-Poly1305 with an all-zero 12-byte nonce, used to wrap file keys
/// under single-use wrapping keys.
pub fn aead_encrypt_zero_nonce(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::default();
    cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| AgeError::Header("AEAD encryption failed".into()))
}

/// Opens a wrapped file key. Wrong length is a malformed header; authentication failure
/// means the stanza is not addressed to this identity.
pub fn aead_decrypt_zero_nonce(
    key: &[u8; 32],
    expected_plaintext_len: usize,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() != expected_plaintext_len + TAG_SIZE {
        return Err(AgeError::Header(
            "encrypted file key has unexpected length".into(),
        ));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::default();
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| AgeError::IncorrectIdentity)
}

pub fn header_mac(file_key: &[u8], header: &Header) -> [u8; 32] {
    let key = hkdf_sha256_32(file_key, &[], b"header");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(&header.encoded_without_mac());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
