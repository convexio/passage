use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};

use crate::error::{AgeError, Result};
use crate::primitives::{hkdf_sha256_32, TAG_SIZE};

pub const PAYLOAD_NONCE_SIZE: usize = 16;
pub const CHUNK_SIZE: usize = 64 * 1024;
pub const ENCRYPTED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;

pub fn payload_key(file_key: &[u8], nonce: &[u8]) -> [u8; 32] {
    hkdf_sha256_32(file_key, nonce, b"payload")
}

fn chunk_nonce(counter: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = if last { 1 } else { 0 };
    *Nonce::from_slice(&n)
}

pub fn encrypt(plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut out =
        Vec::with_capacity(plaintext.len() + (plaintext.len() / CHUNK_SIZE + 1) * TAG_SIZE);
    let mut counter: u64 = 0;
    let mut start = 0usize;
    loop {
        let end = (start + CHUNK_SIZE).min(plaintext.len());
        let last = end == plaintext.len();
        let nonce = chunk_nonce(counter, last);
        let ct = cipher
            .encrypt(&nonce, &plaintext[start..end])
            .expect("ChaCha20-Poly1305 chunk encryption cannot fail");
        out.extend_from_slice(&ct);
        counter += 1;
        start = end;
        if start == plaintext.len() {
            break;
        }
    }
    out
}

/// Decrypts STREAM ciphertext, invoking `sink` for each authenticated chunk in order.
/// If this returns `Err(AgeError::Payload(_))`, chunks already passed to `sink` are authentic
/// but the stream is incomplete.
pub fn decrypt<F>(ciphertext: &[u8], key: &[u8; 32], mut sink: F) -> Result<()>
where
    F: FnMut(&[u8]),
{
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut counter: u64 = 0;
    let mut offset = 0usize;

    loop {
        let available = ciphertext.len() - offset;
        if available == 0 {
            return Err(AgeError::Payload("unexpected EOF".into()));
        }
        let n = available.min(ENCRYPTED_CHUNK_SIZE);
        let chunk = &ciphertext[offset..offset + n];
        offset += n;

        let mut last = n < ENCRYPTED_CHUNK_SIZE;
        if last && counter != 0 && n == TAG_SIZE {
            return Err(AgeError::Payload("last chunk is empty".into()));
        }
        if n < TAG_SIZE {
            return Err(AgeError::Payload("chunk too short".into()));
        }

        let mut plaintext = cipher.decrypt(&chunk_nonce(counter, last), chunk).ok();
        if plaintext.is_none() && !last {
            // A full 64 KiB chunk may also be the final chunk.
            last = true;
            plaintext = cipher.decrypt(&chunk_nonce(counter, true), chunk).ok();
        }
        let pt = plaintext.ok_or_else(|| {
            AgeError::Payload("failed to decrypt and authenticate payload chunk".into())
        })?;
        sink(&pt);
        counter += 1;

        if last {
            if offset != ciphertext.len() {
                return Err(AgeError::Payload(
                    "trailing data after end of encrypted file".into(),
                ));
            }
            return Ok(());
        }
    }
}
