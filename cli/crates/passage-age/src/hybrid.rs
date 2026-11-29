use std::collections::BTreeSet;

use crate::base64_strict;
use crate::bech32_age;
use crate::error::{AgeError, Result};
use crate::header::Stanza;
use crate::primitives::{FILE_KEY_SIZE, TAG_SIZE};
use crate::xwing::{self, ENCAPSULATED_KEY_SIZE, SEED_SIZE};
use crate::{unwrap_first, AgeIdentity, AgeRecipient};

const PQ_LABEL: &[u8] = b"age-encryption.org/mlkem768x25519";

/// Post-quantum hybrid recipient (`mlkem768x25519` / X-Wing), encoded as `age1pq1...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridRecipient {
    public_key: xwing::PublicKey,
}

impl HybridRecipient {
    pub fn new(public_key: xwing::PublicKey) -> Self {
        Self { public_key }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let (hrp, data) = bech32_age::decode(s)?;
        if hrp != "age1pq" {
            return Err(AgeError::InvalidEncoding(format!(
                "malformed recipient: invalid type {hrp}"
            )));
        }
        let pk = xwing::PublicKey::from_bytes(&data)?;
        Ok(Self { public_key: pk })
    }

    pub fn public_key(&self) -> &xwing::PublicKey {
        &self.public_key
    }
}

impl AgeRecipient for HybridRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let (enc, body) = xwing::hpke_seal_base(&self.public_key, PQ_LABEL, &[], file_key)?;
        Ok(vec![Stanza::new(
            "mlkem768x25519",
            vec![base64_strict::encode(&enc)],
            body,
        )])
    }

    fn labels(&self) -> BTreeSet<String> {
        BTreeSet::from(["postquantum".to_string()])
    }

    fn encoded(&self) -> String {
        bech32_age::encode("age1pq", self.public_key.as_bytes()).expect("valid hrp")
    }
}

/// Post-quantum hybrid identity (`AGE-SECRET-KEY-PQ-1...`, a 32-byte X-Wing seed).
pub struct HybridIdentity {
    secret_key: xwing::SecretKey,
}

impl HybridIdentity {
    pub fn generate() -> Self {
        Self {
            secret_key: xwing::SecretKey::generate(),
        }
    }

    pub fn from_seed(seed: [u8; SEED_SIZE]) -> Self {
        Self {
            secret_key: xwing::SecretKey::from_seed(seed),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let (hrp, data) = bech32_age::decode(s)?;
        if hrp != "AGE-SECRET-KEY-PQ-" {
            return Err(AgeError::InvalidEncoding(format!(
                "malformed secret key: unknown type {hrp}"
            )));
        }
        if data.len() != SEED_SIZE {
            return Err(AgeError::InvalidEncoding("malformed secret key".into()));
        }
        let mut seed = [0u8; SEED_SIZE];
        seed.copy_from_slice(&data);
        Ok(Self::from_seed(seed))
    }

    pub fn encoded(&self) -> String {
        bech32_age::encode("AGE-SECRET-KEY-PQ-", self.secret_key.seed()).expect("valid hrp")
    }

    pub fn recipient(&self) -> HybridRecipient {
        HybridRecipient::new(self.secret_key.public_key().clone())
    }

    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        if stanza.stanza_type != "mlkem768x25519" {
            return Err(AgeError::IncorrectIdentity);
        }
        if stanza.args.len() != 1 {
            return Err(AgeError::Header(
                "invalid mlkem768x25519 recipient block".into(),
            ));
        }
        let enc = base64_strict::decode(&stanza.args[0])
            .filter(|b| b.len() == ENCAPSULATED_KEY_SIZE)
            .ok_or_else(|| AgeError::Header("invalid mlkem768x25519 recipient block".into()))?;
        // Check body length before decrypting to avoid partitioning oracles.
        if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
            return Err(AgeError::Header(
                "encrypted file key has unexpected length".into(),
            ));
        }
        xwing::hpke_open_base(&self.secret_key, &enc, PQ_LABEL, &[], &stanza.body)
    }
}

impl AgeIdentity for HybridIdentity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_first(stanzas, |s| self.unwrap_stanza(s))
    }
}
