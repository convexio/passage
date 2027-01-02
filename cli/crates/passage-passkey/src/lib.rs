//! KeePassXC-compatible ES256 WebAuthn passkeys for Passage.
//!
//! Wire-compatible with `PassageKit/Sources/PassStore/Passkey.swift`:
//! - Stored as standard `pass`/`passage` entries encrypted with `age`
//! - KeePassXC field names (`KPEX_PASSKEY_*`)
//! - ES256 (P-256 / COSE alg `-7`), DER ECDSA signatures
//! - Passage AAGUID `5A64E0D8-8B2A-4B8C-9B6E-6E1C0F7A2F11`
//! - Synced passkey flags (`BE=1`, `BS=1`, `signCount=0`), `"none"` attestation

pub mod cbor;
pub mod index;

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Passage's authenticator AAGUID (`5A64E0D8-8B2A-4B8C-9B6E-6E1C0F7A2F11`), matching `Passkey.swift`.
pub const PASSAGE_AAGUID: [u8; 16] = [0x5A, 0x64, 0xE0, 0xD8, 0x8B, 0x2A, 0x4B, 0x8C, 0x9B, 0x6E, 0x6E, 0x1C, 0x0F, 0x7A, 0x2F, 0x11];

/// COSE algorithm identifier for ES256 (ECDSA w/ SHA-256 on P-256).
pub const COSE_ALG_ES256: i64 = -7;

pub mod field {
    pub const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
    pub const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
    pub const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
    pub const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
    pub const PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    pub const BACKUP_ELIGIBLE: &str = "KPEX_PASSKEY_FLAG_BE";
    pub const BACKED_UP: &str = "KPEX_PASSKEY_FLAG_BS";
}

pub mod flag {
    pub const USER_PRESENT: u8 = 0x01;
    pub const USER_VERIFIED: u8 = 0x04;
    pub const BACKUP_ELIGIBLE: u8 = 0x08;
    pub const BACKED_UP: u8 = 0x10;
    pub const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
}

#[derive(Debug, Error)]
pub enum PasskeyError {
    #[error("invalid passkey format: {0}")]
    InvalidFormat(String),

    #[error("invalid private key PEM: {0}")]
    InvalidKey(String),

    #[error("signing error: {0}")]
    Crypto(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A WebAuthn ES256 passkey stored in a Passage entry.
#[derive(Clone)]
pub struct Passkey {
    pub relying_party: String,
    pub user_name: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    private_key: SigningKey,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("relying_party", &self.relying_party)
            .field("user_name", &self.user_name)
            .field("credential_id", &b64url_encode(&self.credential_id))
            .field("user_handle", &b64url_encode(&self.user_handle))
            .field("private_key", &"<redacted>")
            .field("backup_eligible", &self.backup_eligible)
            .field("backed_up", &self.backed_up)
            .finish()
    }
}

impl PartialEq for Passkey {
    fn eq(&self, other: &Self) -> bool {
        self.relying_party == other.relying_party
            && self.user_name == other.user_name
            && self.credential_id == other.credential_id
            && self.user_handle == other.user_handle
            && self.private_key.to_bytes() == other.private_key.to_bytes()
            && self.backup_eligible == other.backup_eligible
            && self.backed_up == other.backed_up
    }
}

impl Eq for Passkey {}

impl Passkey {
    /// Generates a new ES256 passkey with a random 32-byte credential ID.
    pub fn create(relying_party: impl Into<String>, user_name: impl Into<String>, user_handle: Vec<u8>) -> Self {
        let mut credential_id = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut credential_id);
        let private_key = SigningKey::random(&mut rand::thread_rng());
        Self {
            relying_party: relying_party.into(),
            user_name: user_name.into(),
            credential_id,
            user_handle,
            private_key,
            backup_eligible: true,
            backed_up: true,
        }
    }

    /// Constructs a passkey from explicit fields and a PKCS#8 PEM private key.
    pub fn from_pem(
        relying_party: impl Into<String>,
        user_name: impl Into<String>,
        credential_id: Vec<u8>,
        user_handle: Vec<u8>,
        private_key_pem: &str,
        backup_eligible: bool,
        backed_up: bool,
    ) -> Result<Self, PasskeyError> {
        let private_key = SigningKey::from_pkcs8_pem(private_key_pem).map_err(|e| PasskeyError::InvalidKey(e.to_string()))?;
        Ok(Self { relying_party: relying_party.into(), user_name: user_name.into(), credential_id, user_handle, private_key, backup_eligible, backed_up })
    }

    /// Parses a decrypted Passage entry into a `Passkey`, returning `None` if it is not a valid passkey entry.
    pub fn from_entry_text(text: &str) -> Option<Self> {
        let fields = parse_entry_fields(text);
        let find = |name: &str| -> Option<&str> {
            fields.iter().find(|(k, _)| k.as_deref().is_some_and(|key| key.eq_ignore_ascii_case(name))).map(|(_, v)| v.as_str())
        };

        let relying_party = find(field::RELYING_PARTY)?.to_string();
        if relying_party.is_empty() {
            return None;
        }
        let credential_id = b64url_decode(find(field::CREDENTIAL_ID)?)?;
        let pem = find(field::PRIVATE_KEY_PEM)?;
        let private_key = SigningKey::from_pkcs8_pem(pem).ok()?;

        let user_name = find(field::USERNAME).or_else(|| find("username")).or_else(|| find("login")).or_else(|| find("user")).unwrap_or("").to_string();
        let user_handle = find(field::USER_HANDLE).and_then(b64url_decode).unwrap_or_default();
        let backup_eligible = find(field::BACKUP_ELIGIBLE).map(parse_flag_bool).unwrap_or(true);
        let backed_up = find(field::BACKED_UP).map(parse_flag_bool).unwrap_or(true);

        Some(Self { relying_party, user_name, credential_id, user_handle, private_key, backup_eligible, backed_up })
    }

    /// Renders this passkey as a Passage entry text matching `Passkey.swift`.
    pub fn to_entry_text(&self) -> Result<String, PasskeyError> {
        let pem: Zeroizing<String> = self.private_key.to_pkcs8_pem(LineEnding::LF).map_err(|e| PasskeyError::Crypto(e.to_string()))?;
        let mut out = String::new();
        // Empty first line (no password).
        out.push('\n');
        if !self.user_name.is_empty() {
            out.push_str("username: ");
            out.push_str(&sanitize_single_line(&self.user_name));
            out.push('\n');
        }
        out.push_str("url: https://");
        out.push_str(&sanitize_single_line(&self.relying_party));
        out.push('\n');
        out.push_str(field::RELYING_PARTY);
        out.push_str(": ");
        out.push_str(&sanitize_single_line(&self.relying_party));
        out.push('\n');
        out.push_str(field::USERNAME);
        out.push_str(": ");
        out.push_str(&sanitize_single_line(&self.user_name));
        out.push('\n');
        out.push_str(field::CREDENTIAL_ID);
        out.push_str(": ");
        out.push_str(&b64url_encode(&self.credential_id));
        out.push('\n');
        out.push_str(field::USER_HANDLE);
        out.push_str(": ");
        out.push_str(&b64url_encode(&self.user_handle));
        out.push('\n');
        out.push_str(field::PRIVATE_KEY_PEM);
        out.push_str(": |\n");
        for line in pem.trim().lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(field::BACKUP_ELIGIBLE);
        out.push_str(if self.backup_eligible { ": 1\n" } else { ": 0\n" });
        out.push_str(field::BACKED_UP);
        out.push_str(if self.backed_up { ": 1\n" } else { ": 0\n" });
        Ok(out)
    }

    /// Suggested store path matching `Passkey.swift`, e.g. `passkeys/github.com/alice`.
    pub fn suggested_path(&self) -> String {
        let rp = sanitize_path_segment(&self.relying_party);
        let rp = if rp.is_empty() { "unknown".to_string() } else { rp };
        let raw_user = if self.user_name.is_empty() {
            let prefix_len = self.credential_id.len().min(6);
            b64url_encode(&self.credential_id[..prefix_len])
        } else {
            self.user_name.clone()
        };
        let user = sanitize_path_segment(&raw_user);
        let user = if user.is_empty() { "passkey".to_string() } else { user };
        format!("passkeys/{rp}/{user}")
    }

    pub fn rp_id_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.relying_party.as_bytes());
        h.finalize().into()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        *self.private_key.verifying_key()
    }

    /// SubjectPublicKeyInfo (SPKI) DER bytes for WebAuthn Level 3 `response.publicKey`.
    pub fn spki_der_bytes(&self) -> Result<Vec<u8>, PasskeyError> {
        self.private_key.verifying_key().to_public_key_der().map(|doc| doc.as_bytes().to_vec()).map_err(|e| PasskeyError::Crypto(e.to_string()))
    }

    fn flags_byte(&self, user_present: bool, user_verified: bool) -> u8 {
        let mut f = 0u8;
        if user_present {
            f |= flag::USER_PRESENT;
        }
        if user_verified {
            f |= flag::USER_VERIFIED;
        }
        if self.backup_eligible {
            f |= flag::BACKUP_ELIGIBLE;
        }
        if self.backed_up {
            f |= flag::BACKED_UP;
        }
        f
    }

    /// COSE_Key for the public key: `{1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}`
    /// in CTAP2 canonical key order.
    pub fn cose_key_bytes(&self) -> Vec<u8> {
        let point = self.private_key.verifying_key().to_encoded_point(false);
        let bytes = point.as_bytes(); // 0x04 || x(32) || y(32)
        let x = &bytes[1..33];
        let y = &bytes[33..65];
        cbor::map(&[
            (cbor::int(1), cbor::int(2)),
            (cbor::int(3), cbor::int(COSE_ALG_ES256)),
            (cbor::int(-1), cbor::int(1)),
            (cbor::int(-2), cbor::bytes(x)),
            (cbor::int(-3), cbor::bytes(y)),
        ])
    }

    /// `authenticatorData` for registration (`MakeCredential`), with `AT` flag and Passage AAGUID.
    pub fn registration_auth_data(&self, user_verified: bool) -> Vec<u8> {
        let cose = self.cose_key_bytes();
        let mut auth_data = Vec::with_capacity(37 + 16 + 2 + self.credential_id.len() + cose.len());
        auth_data.extend_from_slice(&self.rp_id_hash());
        auth_data.push(self.flags_byte(true, user_verified) | flag::ATTESTED_CREDENTIAL_DATA);
        auth_data.extend_from_slice(&[0u8; 4]); // signCount = 0 (synced passkey)
        auth_data.extend_from_slice(&PASSAGE_AAGUID);
        let id_len = self.credential_id.len() as u16;
        auth_data.extend_from_slice(&id_len.to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose);
        auth_data
    }

    /// Full WebAuthn attestation object (`"none"` attestation) in CTAP2 canonical CBOR order.
    pub fn attestation_object(&self, user_verified: bool) -> Vec<u8> {
        let auth_data = self.registration_auth_data(user_verified);
        cbor::map(&[(cbor::text("fmt"), cbor::text("none")), (cbor::text("attStmt"), cbor::map(&[])), (cbor::text("authData"), cbor::bytes(&auth_data))])
    }

    /// `authenticatorData` for an assertion (`rpIdHash || flags || signCount=0`).
    pub fn assertion_auth_data(&self, user_present: bool, user_verified: bool) -> Vec<u8> {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&self.rp_id_hash());
        auth_data.push(self.flags_byte(user_present, user_verified));
        auth_data.extend_from_slice(&[0u8; 4]);
        auth_data
    }

    /// Signs `authenticatorData || clientDataHash` (ES256, ASN.1 DER signature).
    pub fn assertion(&self, client_data_hash: &[u8; 32], user_verified: bool) -> Result<(Vec<u8>, Vec<u8>), PasskeyError> {
        self.assertion_with_flags(client_data_hash, true, user_verified)
    }

    /// Signs `authenticatorData || clientDataHash` with explicit `user_present` and `user_verified` flags.
    pub fn assertion_with_flags(&self, client_data_hash: &[u8; 32], user_present: bool, user_verified: bool) -> Result<(Vec<u8>, Vec<u8>), PasskeyError> {
        let auth_data = self.assertion_auth_data(user_present, user_verified);
        let mut msg = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(client_data_hash);
        let sig: DerSignature = self.private_key.sign(&msg);
        Ok((auth_data, sig.as_bytes().to_vec()))
    }

    /// Verifies an assertion `(auth_data, der_sig)` against this passkey's public key.
    pub fn verify_assertion(&self, auth_data: &[u8], client_data_hash: &[u8; 32], der_sig: &[u8]) -> bool {
        let Ok(sig) = DerSignature::from_bytes(der_sig) else {
            return false;
        };
        let mut msg = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        msg.extend_from_slice(auth_data);
        msg.extend_from_slice(client_data_hash);
        self.verifying_key().verify(&msg, &sig).is_ok()
    }
}

/// Unpadded base64url encoder (RFC 4648 §5).
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Unpadded (or padded) base64url decoder.
pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed).ok()
}

fn parse_flag_bool(v: &str) -> bool {
    let s = v.trim();
    s == "1" || s.eq_ignore_ascii_case("true")
}

fn sanitize_single_line(s: &str) -> String {
    s.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// Sanitizes a path component so untrusted RP IDs / usernames cannot escape the store folder.
pub fn sanitize_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.trim().chars() {
        if c == '/' || c == '\\' || c == '\0' || c.is_control() {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    while out.contains("..") {
        out = out.replace("..", "_");
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c.is_whitespace());
    trimmed.to_string()
}

/// Parses `key: value` fields (including `|` and `>` indented multiline blocks) from a Passage entry,
/// matching `PassageKit/Sources/PassStore/Entry.swift`.
fn parse_entry_fields(text: &str) -> Vec<(Option<String>, String)> {
    let normalized = text.replace("\r\n", "\n");
    let mut all_lines = normalized.split('\n');
    let _first = all_lines.next();

    let rest: Vec<&str> = all_lines.filter(|l| !l.is_empty()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let line = rest[i];
        i += 1;
        if line.starts_with("otpauth://") {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(": ") else {
            out.push((None, line.to_string()));
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() {
            out.push((None, line.to_string()));
            continue;
        }
        let value = if val == "|" || val == ">" { collect_multiline(&rest, &mut i, val == "|") } else { val.to_string() };
        out.push((Some(key.to_string()), value));
    }
    out
}

fn collect_multiline(lines: &[&str], i: &mut usize, keep_line_breaks: bool) -> String {
    if *i >= lines.len() {
        return String::new();
    }
    let indent = lines[*i].bytes().take_while(|&b| b == b' ').count();
    if indent == 0 {
        return String::new();
    }
    let mut parts = Vec::new();
    while *i < lines.len() {
        let l = lines[*i];
        if l.len() >= indent && l.as_bytes()[..indent].iter().all(|&b| b == b' ') {
            parts.push(&l[indent..]);
            *i += 1;
        } else {
            break;
        }
    }
    let sep = if keep_line_breaks { "\n" } else { " " };
    parts.join(sep).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{PasskeyIndex, PasskeyIndexEntry};

    #[test]
    fn entry_round_trip_matches_swift_format() {
        let passkey = Passkey::create("github.com", "alice", b"user-123".to_vec());
        let text = passkey.to_entry_text().unwrap();
        assert!(text.starts_with("\nusername: alice\nurl: https://github.com\nKPEX_PASSKEY_RELYING_PARTY: github.com\n"));
        assert!(text.contains("KPEX_PASSKEY_PRIVATE_KEY_PEM: |\n  -----BEGIN PRIVATE KEY-----\n"));
        assert_eq!(Passkey::from_entry_text(&text), Some(passkey.clone()));
        assert_eq!(passkey.suggested_path(), "passkeys/github.com/alice");
        assert_eq!(Passkey::from_entry_text("pw\nusername: x\n"), None);
    }

    #[test]
    fn cbor_vectors_match_swift_tests() {
        assert_eq!(cbor::int(-7), vec![0x26]);
        assert_eq!(cbor::int(500), vec![0x19, 0x01, 0xF4]);
        assert_eq!(cbor::text("fmt"), vec![0x63, 0x66, 0x6D, 0x74]);
        assert_eq!(cbor::map(&[]), vec![0xA0]);
    }

    #[test]
    fn assertion_flags_and_signature_verify() {
        let passkey = Passkey::create("example.com", "bob", vec![1, 2, 3]);
        let client_data_hash: [u8; 32] = Sha256::digest(b"client data").into();

        let (auth_data_uv, sig_uv) = passkey.assertion(&client_data_hash, true).unwrap();
        assert_eq!(auth_data_uv.len(), 37);
        assert_eq!(auth_data_uv[32], 0x1D, "UP | UV | BE | BS");
        assert!(passkey.verify_assertion(&auth_data_uv, &client_data_hash, &sig_uv));

        let (auth_data_no_uv, sig_no_uv) = passkey.assertion(&client_data_hash, false).unwrap();
        assert_eq!(auth_data_no_uv[32], 0x19, "UP | BE | BS");
        assert!(passkey.verify_assertion(&auth_data_no_uv, &client_data_hash, &sig_no_uv));
    }

    #[test]
    fn registration_auth_data_contains_passage_aaguid_and_cose_key() {
        let passkey = Passkey::create("example.com", "alice", b"handle".to_vec());
        let auth_data = passkey.registration_auth_data(true);
        assert_eq!(&auth_data[0..32], &passkey.rp_id_hash());
        assert_eq!(auth_data[32], 0x5D, "UP | UV | BE | BS | AT");
        assert_eq!(&auth_data[33..37], &[0, 0, 0, 0]);
        assert_eq!(&auth_data[37..53], &PASSAGE_AAGUID);
        let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        assert_eq!(id_len, passkey.credential_id.len());
        assert_eq!(&auth_data[55..55 + id_len], passkey.credential_id.as_slice());
        assert_eq!(&auth_data[55 + id_len..], passkey.cose_key_bytes().as_slice());
    }

    #[test]
    fn path_sanitization_prevents_traversal() {
        let pk = Passkey::create("../evil", "../../bob\nurl: bad", vec![1]);
        let path = pk.suggested_path();
        assert!(!path.contains(".."));
        assert!(path.starts_with("passkeys/"));
    }

    #[test]
    fn index_lookup_and_exclusions() {
        let pk = Passkey::create("github.com", "alice", vec![7]);
        let mut idx = PasskeyIndex::new();
        idx.record_passkey(PasskeyIndexEntry::from_passkey(pk.suggested_path(), (100, 0), &pk));
        assert_eq!(idx.find_by_rp("GitHub.com", &[]).len(), 1);
        assert_eq!(idx.find_by_rp("github.com", std::slice::from_ref(&pk.credential_id)).len(), 1);
        assert!(idx.find_by_rp("github.com", &[vec![9, 9]]).is_empty());
        assert!(idx.find_by_rp("gist.github.com", &[]).is_empty());
        assert!(idx.matches_excluded("github.com", std::slice::from_ref(&pk.credential_id)));
    }
}
