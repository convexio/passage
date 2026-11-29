//! Minimal RFC 9180 HPKE implementation supporting single-shot Base (`0x00`) and PSK (`0x02`)
//! modes with KDF = HKDF-SHA256 (`0x0001`) and AEAD = ChaCha20Poly1305 (`0x0003`).
//!
//! Shared by `xwing` (`0x647a`), `p256tag` (`0x0010`), `mlkem768p256tag` (`0x0050`),
//! and `passage-protocol` (X-Wing + HPKE Mode PSK).

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AgeError, Result};

pub const KDF_HKDF_SHA256: u16 = 0x0001;
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

pub const MODE_BASE: u8 = 0x00;
pub const MODE_PSK: u8 = 0x02;

pub const KEM_DHKEM_P256_HKDF_SHA256: u16 = 0x0010;
pub const KEM_MLKEM768_P256: u16 = 0x0050;
pub const KEM_XWING: u16 = 0x647a;

/// Single-shot HPKE AEAD context (sequence number 0).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkeContext {
    key: [u8; 32],
    nonce: [u8; 12],
}

impl HpkeContext {
    /// Derives an HPKE Mode Base (`0x00`) context for the given KEM ID, shared secret, and info.
    pub fn key_schedule_base(kem_id: u16, shared_secret: &[u8], info: &[u8]) -> Self {
        Self::key_schedule_inner(kem_id, MODE_BASE, shared_secret, info, &[], &[])
    }

    /// Derives an HPKE Mode PSK (`0x02`, RFC 9180 §5.1.2) context.
    /// Returns an error if `psk` or `psk_id` is empty (RFC 9180 §5.1.2 VerifyPSKInputs).
    pub fn key_schedule_psk(
        kem_id: u16,
        shared_secret: &[u8],
        info: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<Self> {
        if psk.is_empty() || psk_id.is_empty() {
            return Err(AgeError::InvalidEncoding(
                "HPKE PSK mode requires non-empty psk and psk_id".into(),
            ));
        }
        Ok(Self::key_schedule_inner(
            kem_id,
            MODE_PSK,
            shared_secret,
            info,
            psk,
            psk_id,
        ))
    }

    fn key_schedule_inner(
        kem_id: u16,
        mode: u8,
        shared_secret: &[u8],
        info: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Self {
        let mut suite = [0u8; 10];
        suite[..4].copy_from_slice(b"HPKE");
        suite[4..6].copy_from_slice(&kem_id.to_be_bytes());
        suite[6..8].copy_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        suite[8..10].copy_from_slice(&AEAD_CHACHA20_POLY1305.to_be_bytes());

        let psk_id_hash = labeled_extract(&suite, &[], b"psk_id_hash", psk_id);
        let info_hash = labeled_extract(&suite, &[], b"info_hash", info);

        let mut ks_context = [0u8; 1 + 32 + 32];
        ks_context[0] = mode;
        ks_context[1..33].copy_from_slice(&psk_id_hash);
        ks_context[33..65].copy_from_slice(&info_hash);

        let mut secret = labeled_extract(&suite, shared_secret, b"secret", psk);
        let key_vec = labeled_expand(&suite, &secret, b"key", &ks_context, 32);
        let nonce_vec = labeled_expand(&suite, &secret, b"base_nonce", &ks_context, 12);
        secret.zeroize();

        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        Self { key, nonce }
    }

    /// Seals `plaintext` with `aad` at sequence number 0.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = Nonce::from_slice(&self.nonce);
        cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AgeError::InvalidEncoding("HPKE seal failed".into()))
    }

    /// Opens `ciphertext` with `aad` at sequence number 0.
    pub fn open(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = Nonce::from_slice(&self.nonce);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| AgeError::IncorrectIdentity)
    }
}

pub fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);

    let (prk, _) = Hkdf::<Sha256>::extract(
        if salt.is_empty() { None } else { Some(salt) },
        &labeled_ikm,
    );
    labeled_ikm.zeroize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

pub fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(length as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK is valid for HKDF-SHA256");
    let mut out = vec![0u8; length];
    hk.expand(&labeled_info, &mut out)
        .expect("valid HKDF-SHA256 expand length");
    out
}
