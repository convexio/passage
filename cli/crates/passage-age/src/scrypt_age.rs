use std::collections::BTreeSet;

use rand::rngs::OsRng;
use rand::RngCore;
use scrypt::{scrypt, Params};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::base64_strict;
use crate::error::{AgeError, Result};
use crate::header::Stanza;
use crate::primitives::{aead_decrypt_zero_nonce, aead_encrypt_zero_nonce, FILE_KEY_SIZE};
use crate::{AgeIdentity, AgeRecipient};

const SCRYPT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";
const SALT_SIZE: usize = 16;
pub const DEFAULT_WORK_FACTOR: u8 = 18;
pub const DEFAULT_MAX_WORK_FACTOR: u8 = 22;

/// Passphrase-based scrypt recipient. Must always be the sole recipient of an age file.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ScryptRecipient {
    passphrase: Vec<u8>,
    work_factor: u8,
}

impl ScryptRecipient {
    pub fn new(passphrase: impl AsRef<[u8]>) -> Self {
        Self {
            passphrase: passphrase.as_ref().to_vec(),
            work_factor: DEFAULT_WORK_FACTOR,
        }
    }

    pub fn with_work_factor(mut self, log_n: u8) -> Result<Self> {
        if !(1..=22).contains(&log_n) {
            return Err(AgeError::InvalidEncoding(format!(
                "invalid scrypt work factor: {log_n}"
            )));
        }
        self.work_factor = log_n;
        Ok(self)
    }
}

impl AgeRecipient for ScryptRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);

        let mut key = derive_scrypt_key(&self.passphrase, &salt, self.work_factor)?;
        let body = aead_encrypt_zero_nonce(&key, file_key)?;
        key.zeroize();

        Ok(vec![Stanza::new(
            "scrypt",
            vec![base64_strict::encode(&salt), self.work_factor.to_string()],
            body,
        )])
    }

    fn labels(&self) -> BTreeSet<String> {
        BTreeSet::from(["scrypt".to_string()])
    }

    fn is_sole_recipient(&self) -> bool {
        true
    }

    fn encoded(&self) -> String {
        "scrypt".to_string()
    }
}

/// Passphrase-based scrypt identity.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ScryptIdentity {
    passphrase: Vec<u8>,
    max_work_factor: u8,
}

impl ScryptIdentity {
    pub fn new(passphrase: impl AsRef<[u8]>) -> Self {
        Self {
            passphrase: passphrase.as_ref().to_vec(),
            max_work_factor: DEFAULT_MAX_WORK_FACTOR,
        }
    }

    pub fn with_max_work_factor(mut self, max_log_n: u8) -> Self {
        self.max_work_factor = max_log_n;
        self
    }
}

impl AgeIdentity for ScryptIdentity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        let Some(stanza) = stanzas.iter().find(|s| s.stanza_type == "scrypt") else {
            return Err(AgeError::IncorrectIdentity);
        };
        if stanzas.len() != 1 {
            return Err(AgeError::Header(
                "an scrypt recipient must be the only one".into(),
            ));
        }
        if stanza.args.len() != 2 {
            return Err(AgeError::Header("invalid scrypt recipient block".into()));
        }
        let salt = base64_strict::decode(&stanza.args[0])
            .filter(|s| s.len() == SALT_SIZE)
            .ok_or_else(|| AgeError::Header("invalid scrypt recipient block".into()))?;

        let w = &stanza.args[1];
        let w_bytes = w.as_bytes();
        if w_bytes.is_empty()
            || w_bytes[0] == b'0'
            || !w_bytes.iter().all(|b| b.is_ascii_digit())
        {
            return Err(AgeError::Header(
                "scrypt work factor encoding invalid".into(),
            ));
        }
        if w.len() > 2 {
            return Err(AgeError::Header("scrypt work factor too large".into()));
        }
        let log_n: u8 = w
            .parse()
            .map_err(|_| AgeError::Header("scrypt work factor too large".into()))?;
        if log_n > self.max_work_factor {
            return Err(AgeError::Header("scrypt work factor too large".into()));
        }

        let mut key = derive_scrypt_key(&self.passphrase, &salt, log_n)?;
        let res = aead_decrypt_zero_nonce(&key, FILE_KEY_SIZE, &stanza.body);
        key.zeroize();
        res
    }
}

fn derive_scrypt_key(passphrase: &[u8], salt: &[u8], log_n: u8) -> Result<[u8; 32]> {
    let mut full_salt = Vec::with_capacity(SCRYPT_LABEL.len() + salt.len());
    full_salt.extend_from_slice(SCRYPT_LABEL);
    full_salt.extend_from_slice(salt);

    let params = Params::new(log_n, 8, 1, 32)
        .map_err(|e| AgeError::Header(format!("invalid scrypt parameters: {e}")))?;
    let mut out = [0u8; 32];
    scrypt(passphrase, &full_salt, &params, &mut out)
        .map_err(|e| AgeError::Header(format!("scrypt derivation failed: {e}")))?;
    Ok(out)
}
