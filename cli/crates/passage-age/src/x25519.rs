use rand::rngs::OsRng;
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::base64_strict;
use crate::bech32_age;
use crate::error::{AgeError, Result};
use crate::header::Stanza;
use crate::primitives::{
    aead_decrypt_zero_nonce, aead_encrypt_zero_nonce, hkdf_sha256_32, FILE_KEY_SIZE,
};
use crate::{unwrap_first, AgeIdentity, AgeRecipient};

const X25519_LABEL: &[u8] = b"age-encryption.org/v1/X25519";

/// Classic age X25519 recipient (`age1...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X25519Recipient {
    public_key: [u8; 32],
}

impl X25519Recipient {
    pub fn from_bytes(public_key: [u8; 32]) -> Self {
        Self { public_key }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let (hrp, data) = bech32_age::decode(s)?;
        if hrp != "age" {
            return Err(AgeError::InvalidEncoding(format!(
                "malformed recipient: invalid type {hrp}"
            )));
        }
        if data.len() != 32 {
            return Err(AgeError::InvalidEncoding(
                "malformed recipient: invalid X25519 public key".into(),
            ));
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&data);
        Ok(Self { public_key: pk })
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }
}

impl AgeRecipient for X25519Recipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let mut eph_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut eph_bytes);
        let ephemeral = StaticSecret::from(eph_bytes);
        eph_bytes.zeroize();

        let share = PublicKey::from(&ephemeral);
        let their_pk = PublicKey::from(self.public_key);
        let shared = ephemeral.diffie_hellman(&their_pk);
        if !shared.was_contributory() {
            return Err(AgeError::InvalidEncoding(
                "invalid X25519 recipient (low-order point)".into(),
            ));
        }

        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(share.as_bytes());
        salt[32..].copy_from_slice(&self.public_key);
        let mut key = hkdf_sha256_32(shared.as_bytes(), &salt, X25519_LABEL);
        let body = aead_encrypt_zero_nonce(&key, file_key)?;
        key.zeroize();

        Ok(vec![Stanza::new(
            "X25519",
            vec![base64_strict::encode(share.as_bytes())],
            body,
        )])
    }

    fn encoded(&self) -> String {
        bech32_age::encode("age", &self.public_key).expect("valid age hrp")
    }
}

/// Classic age X25519 identity (`AGE-SECRET-KEY-1...`), zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519Identity {
    secret: [u8; 32],
    #[zeroize(skip)]
    public: [u8; 32],
}

impl X25519Identity {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        Self::from_bytes(secret)
    }

    pub fn from_bytes(secret: [u8; 32]) -> Self {
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk);
        Self {
            secret,
            public: pk.to_bytes(),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let (hrp, data) = bech32_age::decode(s)?;
        if hrp != "AGE-SECRET-KEY-" {
            return Err(AgeError::InvalidEncoding(format!(
                "malformed secret key: unknown type {hrp}"
            )));
        }
        if data.len() != 32 {
            return Err(AgeError::InvalidEncoding("malformed secret key".into()));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&data);
        Ok(Self::from_bytes(secret))
    }

    pub fn encoded(&self) -> String {
        bech32_age::encode("AGE-SECRET-KEY-", &self.secret).expect("valid hrp")
    }

    pub fn recipient(&self) -> X25519Recipient {
        X25519Recipient {
            public_key: self.public,
        }
    }

    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        if stanza.stanza_type != "X25519" {
            return Err(AgeError::IncorrectIdentity);
        }
        if stanza.args.len() != 1 {
            return Err(AgeError::Header("invalid X25519 recipient block".into()));
        }
        let share_vec = base64_strict::decode(&stanza.args[0])
            .filter(|b| b.len() == 32)
            .ok_or_else(|| AgeError::Header("invalid X25519 recipient block".into()))?;
        let mut share_arr = [0u8; 32];
        share_arr.copy_from_slice(&share_vec);

        let sk = StaticSecret::from(self.secret);
        let shared = sk.diffie_hellman(&PublicKey::from(share_arr));
        if !shared.was_contributory() {
            return Err(AgeError::Header("X25519 low order point".into()));
        }

        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(&share_arr);
        salt[32..].copy_from_slice(&self.public);
        let mut key = hkdf_sha256_32(shared.as_bytes(), &salt, X25519_LABEL);
        let res = aead_decrypt_zero_nonce(&key, FILE_KEY_SIZE, &stanza.body);
        key.zeroize();
        res
    }
}

impl AgeIdentity for X25519Identity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_first(stanzas, |s| self.unwrap_stanza(s))
    }
}
