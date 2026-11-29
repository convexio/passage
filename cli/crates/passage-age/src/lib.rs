//! Pure-Rust implementation of age v1 + age 1.3 encryption and decryption:
//! - Classic X25519 (`age1...` / `AGE-SECRET-KEY-1...`)
//! - Post-quantum X-Wing `mlkem768x25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`)
//! - Native hardware tagged recipients (`age1tag1...`, `age1tagpq1...`, `age1se1...`, `age1yubikey1...`)
//! - SSH recipients & identities (`ssh-ed25519`, `ssh-rsa`)
//! - Passphrase `scrypt` encrypt & decrypt
//! - Strict ASCII armor
//! - Full C2SP `age-plugin` v1 stdio client (`recipient-v1` / `identity-v1`)

pub mod armor;
mod base64_strict;
pub mod bech32_age;
pub mod error;
pub mod header;
pub mod hpke;
pub mod hybrid;
pub mod parse;
pub mod payload;
pub mod plugin;
mod primitives;
pub mod scrypt_age;
pub mod ssh;
pub mod tag;
pub mod x25519;
pub mod xwing;

use std::collections::{BTreeSet, HashSet};

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

pub use error::{AgeError, Result};
pub use header::{Header, Stanza};
pub use hybrid::{HybridIdentity, HybridRecipient};
pub use parse::{
    parse_identities_file, parse_identity_line, parse_recipient, parse_recipients_file,
};
pub use plugin::{PluginIdentity, PluginRecipient, PluginUi, TerminalPluginUi};
pub use scrypt_age::{ScryptIdentity, ScryptRecipient};
pub use ssh::{
    parse_ssh_identity, SshEd25519Identity, SshEd25519Recipient, SshRsaIdentity, SshRsaRecipient,
};
pub use tag::{SoftwareTagKey, TagIdentity, TagPrivateKey, TagRecipient, TagRecipientKind};
pub use x25519::{X25519Identity, X25519Recipient};

use crate::primitives::{ct_eq, header_mac, FILE_KEY_SIZE};

/// Something a 16-byte age file key can be encrypted to.
pub trait AgeRecipient: Send + Sync {
    /// Wraps the 16-byte file key into one or more header stanzas.
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>>;

    /// Labels that must match across all recipients of a single file (age 1.3 rule:
    /// post-quantum recipients carry `"postquantum"` and cannot be mixed with classic recipients).
    fn labels(&self) -> BTreeSet<String> {
        BTreeSet::new()
    }

    /// True if this recipient must be the sole recipient in an age file (e.g. `scrypt`).
    fn is_sole_recipient(&self) -> bool {
        false
    }

    /// Canonical string encoding (`age1...`, `ssh-ed25519 ...`, etc.).
    fn encoded(&self) -> String;

    /// Downcast hook for batching plugin recipients by plugin name.
    fn as_plugin_recipient(&self) -> Option<&PluginRecipient> {
        None
    }
}

/// Something that can unwrap a 16-byte age file key from header stanzas.
pub trait AgeIdentity: Send + Sync {
    /// Returns the file key, `Err(AgeError::IncorrectIdentity)` if no stanza matches,
    /// or another error if a matching stanza is malformed.
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>>;

    /// Downcast hook for batching plugin identities by plugin name.
    fn as_plugin_identity(&self) -> Option<&PluginIdentity> {
        None
    }
}

impl AgeRecipient for Box<dyn AgeRecipient> {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        (**self).wrap(file_key)
    }

    fn labels(&self) -> BTreeSet<String> {
        (**self).labels()
    }

    fn is_sole_recipient(&self) -> bool {
        (**self).is_sole_recipient()
    }

    fn encoded(&self) -> String {
        (**self).encoded()
    }

    fn as_plugin_recipient(&self) -> Option<&PluginRecipient> {
        (**self).as_plugin_recipient()
    }
}

impl AgeIdentity for Box<dyn AgeIdentity> {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        (**self).unwrap(stanzas)
    }

    fn as_plugin_identity(&self) -> Option<&PluginIdentity> {
        (**self).as_plugin_identity()
    }
}

/// Helper for identities that inspect each stanza independently.
pub(crate) fn unwrap_first<F>(stanzas: &[Stanza], f: F) -> Result<Vec<u8>>
where
    F: Fn(&Stanza) -> Result<Vec<u8>>,
{
    for stanza in stanzas {
        match f(stanza) {
            Ok(fk) => return Ok(fk),
            Err(AgeError::IncorrectIdentity) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(AgeError::IncorrectIdentity)
}

/// Checks whether a set of recipients has consistent labels (e.g., no mixing PQ and classic,
/// and no combining `scrypt` with any other recipient).
pub fn check_recipients_compatibility(recipients: &[&dyn AgeRecipient]) -> Result<()> {
    if recipients.is_empty() {
        return Err(AgeError::NoRecipients);
    }
    if recipients.len() > 1 && recipients.iter().any(|r| r.is_sole_recipient()) {
        return Err(AgeError::IncompatibleRecipients(
            "scrypt recipient cannot be combined with any other recipient".into(),
        ));
    }
    let first_native = recipients.iter().find(|r| r.as_plugin_recipient().is_none());
    if let Some(first) = first_native {
        let expected = first.labels();
        for r in recipients.iter().filter(|r| r.as_plugin_recipient().is_none()) {
            check_label_match(&expected, &r.labels(), &first.encoded(), &r.encoded())?;
        }
    }
    Ok(())
}

fn check_label_match(
    expected: &BTreeSet<String>,
    actual: &BTreeSet<String>,
    first_desc: &str,
    other_desc: &str,
) -> Result<()> {
    if expected != actual {
        if expected.contains("postquantum") != actual.contains("postquantum") {
            return Err(AgeError::IncompatibleRecipients(
                "can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers".into(),
            ));
        }
        return Err(AgeError::IncompatibleRecipients(format!(
            "recipients {first_desc} and {other_desc} can't be mixed"
        )));
    }
    Ok(())
}

/// Encrypts `plaintext` to all `recipients`. Optionally ASCII-armors the output.
///
/// Enforces age 1.3 label consistency (post-quantum recipients cannot be mixed with classic ones)
/// and ensures `scrypt` is always the sole recipient.
pub fn encrypt(plaintext: &[u8], recipients: &[&dyn AgeRecipient], armor_output: bool) -> Result<Vec<u8>> {
    check_recipients_compatibility(recipients)?;

    let mut file_key = [0u8; FILE_KEY_SIZE];
    OsRng.fill_bytes(&mut file_key);

    let mut stanzas = Vec::new();
    let mut expected_labels: Option<(BTreeSet<String>, String)> = None;
    let mut handled_plugins: HashSet<String> = HashSet::new();

    let wrap_result: Result<()> = (|| {
        for r in recipients {
            if let Some(pr) = r.as_plugin_recipient() {
                if handled_plugins.contains(pr.plugin_name()) {
                    continue;
                }
                handled_plugins.insert(pr.plugin_name().to_string());
                // Batch all recipients belonging to this plugin in one invocation.
                let batch_encoded: Vec<String> = recipients
                    .iter()
                    .filter_map(|cand| cand.as_plugin_recipient())
                    .filter(|cand| cand.plugin_name() == pr.plugin_name())
                    .map(|cand| cand.encoded())
                    .collect();
                let (plugin_stanzas, plugin_labels) = plugin::wrap_plugin_recipients(
                    pr.plugin_name(),
                    &batch_encoded,
                    &file_key,
                    pr.ui(),
                    pr.resolver(),
                )?;
                if let Some((ref exp, ref first_desc)) = expected_labels {
                    check_label_match(exp, &plugin_labels, first_desc, &pr.encoded())?;
                } else {
                    expected_labels = Some((plugin_labels, pr.encoded()));
                }
                stanzas.extend(plugin_stanzas);
            } else {
                let lbls = r.labels();
                if let Some((ref exp, ref first_desc)) = expected_labels {
                    check_label_match(exp, &lbls, first_desc, &r.encoded())?;
                } else {
                    expected_labels = Some((lbls, r.encoded()));
                }
                stanzas.extend(r.wrap(&file_key)?);
            }
        }
        Ok(())
    })();

    if let Err(e) = wrap_result {
        file_key.zeroize();
        return Err(e);
    }

    let mut header = Header {
        stanzas,
        mac: [0u8; 32],
    };
    header.mac = header_mac(&file_key, &header);

    let mut payload_nonce = [0u8; payload::PAYLOAD_NONCE_SIZE];
    OsRng.fill_bytes(&mut payload_nonce);
    let mut stream_key = payload::payload_key(&file_key, &payload_nonce);
    file_key.zeroize();

    let mut out = header.encoded();
    out.extend_from_slice(&payload_nonce);
    out.extend_from_slice(&payload::encrypt(plaintext, &stream_key));
    stream_key.zeroize();

    if armor_output {
        Ok(armor::encode(&out))
    } else {
        Ok(out)
    }
}

/// Decrypts an age file (binary or ASCII-armored) using the first matching identity.
pub fn decrypt(ciphertext: &[u8], identities: &[&dyn AgeIdentity]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    decrypt_streaming(ciphertext, identities, |chunk| out.extend_from_slice(chunk))?;
    Ok(out)
}

/// Streaming decryption: `sink` receives authenticated plaintext chunks in order.
/// If this returns `Err(AgeError::Payload(_))`, chunks already passed to `sink` are authentic
/// but incomplete.
pub fn decrypt_streaming<F>(
    ciphertext: &[u8],
    identities: &[&dyn AgeIdentity],
    sink: F,
) -> Result<()>
where
    F: FnMut(&[u8]),
{
    let decoded_buf;
    let raw: &[u8] = if armor::is_armored(ciphertext) {
        decoded_buf = armor::decode(ciphertext)?;
        &decoded_buf
    } else {
        ciphertext
    };

    let (header, offset) = Header::parse(raw)?;
    let mut file_key = unwrap_file_key(&header, identities)?;

    let payload_data = &raw[offset..];
    if payload_data.len() < payload::PAYLOAD_NONCE_SIZE {
        file_key.zeroize();
        return Err(AgeError::Header("failed to read nonce".into()));
    }
    let nonce = &payload_data[..payload::PAYLOAD_NONCE_SIZE];
    let mut stream_key = payload::payload_key(&file_key, nonce);
    file_key.zeroize();

    let res = payload::decrypt(&payload_data[payload::PAYLOAD_NONCE_SIZE..], &stream_key, sink);
    stream_key.zeroize();
    res
}

/// Parses only the header of an age file (binary or ASCII-armored).
pub fn parse_header(ciphertext: &[u8]) -> Result<Header> {
    let decoded_buf;
    let raw: &[u8] = if armor::is_armored(ciphertext) {
        decoded_buf = armor::decode(ciphertext)?;
        &decoded_buf
    } else {
        ciphertext
    };
    Ok(Header::parse(raw)?.0)
}

fn unwrap_file_key(header: &Header, identities: &[&dyn AgeIdentity]) -> Result<Vec<u8>> {
    let mut handled_plugins: HashSet<String> = HashSet::new();

    for identity in identities {
        let fk_result = if let Some(pi) = identity.as_plugin_identity() {
            if handled_plugins.contains(pi.plugin_name()) {
                continue;
            }
            handled_plugins.insert(pi.plugin_name().to_string());
            let batch_encoded: Vec<String> = identities
                .iter()
                .filter_map(|cand| cand.as_plugin_identity())
                .filter(|cand| cand.plugin_name() == pi.plugin_name())
                .map(|cand| cand.encoded().to_string())
                .collect();
            plugin::unwrap_plugin_identities(
                pi.plugin_name(),
                &batch_encoded,
                &header.stanzas,
                pi.ui(),
                pi.resolver(),
            )
        } else {
            identity.unwrap(&header.stanzas)
        };

        let file_key = match fk_result {
            Ok(fk) => fk,
            Err(AgeError::IncorrectIdentity) => continue,
            Err(e) => return Err(e),
        };

        let expected_mac = header_mac(&file_key, header);
        if !ct_eq(&expected_mac, &header.mac) {
            return Err(AgeError::HeaderMac);
        }
        return Ok(file_key);
    }

    let stanza_types = header
        .stanzas
        .iter()
        .map(|s| s.stanza_type.clone())
        .collect();
    Err(AgeError::NoIdentityMatch(stanza_types))
}
