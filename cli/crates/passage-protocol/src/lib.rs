//! Transport-agnostic PQ-E2EE wire protocol for Passage remote transfer (`ask` and `pair`),
//! implementing Section 2 of `PLAN-CLI.md` with exact Apple CryptoKit interoperability.

pub mod error;
pub mod qr;
pub mod types;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use passage_age::xwing;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use error::{ProtocolError, Result};
pub use qr::{
    Mode, QrPayload, CUSTOM_SCHEME_PREFIX, DEFAULT_RELAY_URL, FIXED_HEADER_SIZE, FLAG_HAS_FIELD,
    FLAG_HAS_QUERY, FLAG_HAS_RELAY, FLAG_WANT_OTP, MAX_FIELD_LEN, MAX_QUERY_LEN, MAX_RELAY_URL_LEN,
    PROTOCOL_VERSION, UNIVERSAL_LINK_PREFIX,
};
pub use types::{
    AskReply, CliMeta, PairAction, PairReply, SessionCreateRequest, SessionGetResponse,
    SessionReplyGet, SessionReplyPost,
};

pub const PSK_ID: &[u8] = b"passage-remote-v1";
const REPLY_INFO_PREFIX: &[u8] = b"passage-remote-v1-reply";
const META_KEY_INFO_PREFIX: &[u8] = b"passage-remote-v1-meta";
const META_NONCE_INFO_PREFIX: &[u8] = b"passage-remote-v1-meta-nonce";
const WRITE_TOKEN_INFO: &[u8] = b"passage-remote-v1-write-token";
const SAS_PREFIX: &[u8] = b"passage-remote-v1-sas";

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Options for creating a new CLI-side ephemeral session.
#[derive(Debug, Clone, Default)]
pub struct SessionOptions {
    pub want_otp: bool,
    pub relay: Option<String>,
    pub query: Option<String>,
    pub field: Option<String>,
}

/// Ephemeral CLI-side session holding the X-Wing private key, read/write auth tokens,
/// QR payload, and human verification code (SAS).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CliSession {
    secret_key: xwing::SecretKey,
    pub qr: QrPayload,
    wtok: [u8; 32],
    #[zeroize(skip)]
    wtok_hash: [u8; 32],
    rtok: [u8; 32],
    #[zeroize(skip)]
    rtok_hash: [u8; 32],
    #[zeroize(skip)]
    sas: String,
}

impl CliSession {
    /// Generates a fresh ephemeral X-Wing session using OS randomness.
    pub fn create(mode: Mode, options: SessionOptions) -> Self {
        let mut xwing_seed = [0u8; xwing::SEED_SIZE];
        let mut sid = [0u8; 16];
        let mut psk = [0u8; 16];
        let mut rtok = [0u8; 32];
        OsRng.fill_bytes(&mut xwing_seed);
        OsRng.fill_bytes(&mut sid);
        OsRng.fill_bytes(&mut psk);
        OsRng.fill_bytes(&mut rtok);
        let session = Self::from_deterministic_inputs(mode, xwing_seed, sid, psk, rtok, options);
        xwing_seed.zeroize();
        psk.zeroize();
        rtok.zeroize();
        session
    }

    /// Constructs a session from explicit random inputs (for deterministic test vectors).
    pub fn from_deterministic_inputs(
        mode: Mode,
        xwing_seed: [u8; xwing::SEED_SIZE],
        sid: [u8; 16],
        psk: [u8; 16],
        rtok: [u8; 32],
        options: SessionOptions,
    ) -> Self {
        let secret_key = xwing::SecretKey::from_seed(xwing_seed);
        let fp = public_key_fingerprint(secret_key.public_key().as_bytes());

        // Only embed relay in QR when it differs from the default relay URL.
        let relay = options
            .relay
            .map(|r| r.trim_end_matches('/').to_string())
            .filter(|r| r != DEFAULT_RELAY_URL);

        let qr = QrPayload {
            version: PROTOCOL_VERSION,
            mode,
            sid,
            fp,
            psk,
            want_otp: options.want_otp,
            relay,
            query: options.query,
            field: options.field,
        };

        let wtok = derive_write_token(&psk, &sid);
        let wtok_hash = sha256_32(&wtok);
        let rtok_hash = sha256_32(&rtok);
        let sas = compute_sas(&sid, &fp, &psk);

        Self {
            secret_key,
            qr,
            wtok,
            wtok_hash,
            rtok,
            rtok_hash,
            sas,
        }
    }

    pub fn pk_cli(&self) -> &[u8; xwing::PUBLIC_KEY_SIZE] {
        self.secret_key.public_key().as_bytes()
    }

    pub fn pk_cli_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pk_cli())
    }

    pub fn sid_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.qr.sid)
    }

    pub fn wtok(&self) -> &[u8; 32] {
        &self.wtok
    }

    pub fn wtok_hash(&self) -> &[u8; 32] {
        &self.wtok_hash
    }

    pub fn rtok(&self) -> &[u8; 32] {
        &self.rtok
    }

    pub fn rtok_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.rtok)
    }

    pub fn rtok_hash(&self) -> &[u8; 32] {
        &self.rtok_hash
    }

    pub fn sas(&self) -> &str {
        &self.sas
    }

    pub fn qr_url(&self) -> Result<String> {
        self.qr.to_url()
    }

    /// Builds the `POST /v1/sessions` request body, optionally encrypting `cli_meta`.
    pub fn build_create_request(&self, cli_meta: Option<&CliMeta>) -> Result<SessionCreateRequest> {
        let encrypted_meta = match cli_meta {
            Some(meta) => Some(URL_SAFE_NO_PAD.encode(encrypt_cli_meta(&self.qr, meta)?)),
            None => None,
        };
        Ok(SessionCreateRequest {
            sid: self.sid_b64u(),
            pk_cli: self.pk_cli_b64u(),
            wtok_hash: URL_SAFE_NO_PAD.encode(self.wtok_hash),
            rtok_hash: URL_SAFE_NO_PAD.encode(self.rtok_hash),
            cli_meta: encrypted_meta,
        })
    }

    /// Decrypts a raw HPKE Mode PSK reply blob (`enc[1120] || ciphertext`) from the app.
    pub fn open_reply_raw(&self, wire_blob: &[u8]) -> Result<Vec<u8>> {
        open_reply_bytes(&self.secret_key, &self.qr, wire_blob)
    }

    /// Decrypts and JSON-deserializes a reply blob (e.g. `AskReply` or `PairReply`).
    pub fn open_reply_json<T: DeserializeOwned>(&self, wire_blob: &[u8]) -> Result<T> {
        let plaintext = self.open_reply_raw(wire_blob)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }
}

/// Computes `fp = SHA256(pk_cli)`.
pub fn public_key_fingerprint(pk_cli: &[u8]) -> [u8; 32] {
    sha256_32(pk_cli)
}

/// Verifies `SHA256(pk_cli) == expected_fp` in constant time.
pub fn verify_public_key_fingerprint(pk_cli: &[u8], expected_fp: &[u8; 32]) -> Result<()> {
    let actual = public_key_fingerprint(pk_cli);
    if bool::from(actual.ct_eq(expected_fp)) {
        Ok(())
    } else {
        Err(ProtocolError::FingerprintMismatch)
    }
}

/// Derives `wtok = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-write-token")[0..32]`.
pub fn derive_write_token(psk: &[u8; 16], sid: &[u8; 16]) -> [u8; 32] {
    hkdf_sha256_32(psk, sid, WRITE_TOKEN_INFO)
}

/// Computes `wtok_hash = SHA256(wtok)` (also used for `rtok_hash = SHA256(rtok)`).
pub fn token_hash(token: &[u8; 32]) -> [u8; 32] {
    sha256_32(token)
}

/// Computes the 6-character Crockford Base32 SAS formatted as `XXX-XXX`:
/// `sas_bytes = SHA256("passage-remote-v1-sas" || sid[16] || fp[32] || psk[16])`,
/// taking the top 30 bits (MSB-first) as six 5-bit Crockford Base32 symbols.
pub fn compute_sas(sid: &[u8; 16], fp: &[u8; 32], psk: &[u8; 16]) -> String {
    let mut h = Sha256::new();
    h.update(SAS_PREFIX);
    h.update(sid);
    h.update(fp);
    h.update(psk);
    let digest = h.finalize();

    let top32 = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let mut out = String::with_capacity(7);
    for i in 0..6 {
        if i == 3 {
            out.push('-');
        }
        let shift = 27 - i * 5;
        let idx = ((top32 >> shift) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

/// Derives `(meta_key[32], meta_nonce[12])` from `(psk, sid, fp)`.
fn derive_meta_key_nonce(psk: &[u8; 16], sid: &[u8; 16], fp: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut key_info = Vec::with_capacity(META_KEY_INFO_PREFIX.len() + 32);
    key_info.extend_from_slice(META_KEY_INFO_PREFIX);
    key_info.extend_from_slice(fp);
    let key = hkdf_sha256_32(psk, sid, &key_info);

    let mut nonce_info = Vec::with_capacity(META_NONCE_INFO_PREFIX.len() + 32);
    nonce_info.extend_from_slice(META_NONCE_INFO_PREFIX);
    nonce_info.extend_from_slice(fp);
    let nonce = hkdf_sha256_12(psk, sid, &nonce_info);

    (key, nonce)
}

/// Encrypts raw `cli_meta` JSON bytes with ChaCha20Poly1305.
pub fn encrypt_cli_meta_bytes(qr: &QrPayload, plaintext: &[u8]) -> Result<Vec<u8>> {
    let (mut key, mut nonce_bytes) = derive_meta_key_nonce(&qr.psk, &qr.sid, &qr.fp);
    let aad = qr.aad();
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let res = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::Crypto("cli_meta AEAD encryption failed".into()));
    key.zeroize();
    nonce_bytes.zeroize();
    res
}

/// Decrypts raw `cli_meta` ciphertext bytes with ChaCha20Poly1305.
pub fn decrypt_cli_meta_bytes(qr: &QrPayload, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let (mut key, mut nonce_bytes) = derive_meta_key_nonce(&qr.psk, &qr.sid, &qr.fp);
    let aad = qr.aad();
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let res = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::Crypto("cli_meta AEAD decryption failed".into()));
    key.zeroize();
    nonce_bytes.zeroize();
    res
}

/// Encrypts a typed `CliMeta` as JSON inside the `cli_meta` AEAD envelope.
pub fn encrypt_cli_meta(qr: &QrPayload, meta: &CliMeta) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(meta)?;
    encrypt_cli_meta_bytes(qr, &json)
}

/// Decrypts and parses a typed `CliMeta` from the `cli_meta` AEAD envelope.
pub fn decrypt_cli_meta(qr: &QrPayload, ciphertext: &[u8]) -> Result<CliMeta> {
    let json = decrypt_cli_meta_bytes(qr, ciphertext)?;
    Ok(serde_json::from_slice(&json)?)
}

fn reply_info(sid: &[u8; 16], fp: &[u8; 32]) -> Vec<u8> {
    let mut info = Vec::with_capacity(REPLY_INFO_PREFIX.len() + 16 + 32);
    info.extend_from_slice(REPLY_INFO_PREFIX);
    info.extend_from_slice(sid);
    info.extend_from_slice(fp);
    info
}

/// Seals a reply (App -> CLI) using HPKE Mode PSK (`0x02`) with X-Wing (`0x647a`),
/// HKDF-SHA256, and ChaCha20Poly1305. Verifies `SHA256(pk_cli) == qr.fp` before encrypting.
/// Returns wire blob `enc[1120] || ciphertext`.
pub fn seal_reply_bytes(pk_cli_bytes: &[u8], qr: &QrPayload, plaintext: &[u8]) -> Result<Vec<u8>> {
    verify_public_key_fingerprint(pk_cli_bytes, &qr.fp)?;
    let pk_cli = xwing::PublicKey::from_bytes(pk_cli_bytes)
        .map_err(|e| ProtocolError::Crypto(e.to_string()))?;
    let info = reply_info(&qr.sid, &qr.fp);
    let aad = qr.aad();
    let (enc, ct) = xwing::hpke_seal_psk(&pk_cli, &info, &qr.psk, PSK_ID, &aad, plaintext)
        .map_err(|e| ProtocolError::Crypto(e.to_string()))?;

    let mut wire = Vec::with_capacity(xwing::ENCAPSULATED_KEY_SIZE + ct.len());
    wire.extend_from_slice(&enc);
    wire.extend_from_slice(&ct);
    Ok(wire)
}

/// Deterministic reply sealing using explicit 64-byte X-Wing `eseed` (for cross-language test vectors).
pub fn seal_reply_bytes_deterministic(
    pk_cli_bytes: &[u8],
    eseed: &[u8; 64],
    qr: &QrPayload,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    verify_public_key_fingerprint(pk_cli_bytes, &qr.fp)?;
    let pk_cli = xwing::PublicKey::from_bytes(pk_cli_bytes)
        .map_err(|e| ProtocolError::Crypto(e.to_string()))?;
    let info = reply_info(&qr.sid, &qr.fp);
    let aad = qr.aad();
    let (enc, ct) = xwing::hpke_seal_psk_deterministic(
        &pk_cli,
        eseed,
        &info,
        &qr.psk,
        PSK_ID,
        &aad,
        plaintext,
    )
    .map_err(|e| ProtocolError::Crypto(e.to_string()))?;

    let mut wire = Vec::with_capacity(xwing::ENCAPSULATED_KEY_SIZE + ct.len());
    wire.extend_from_slice(&enc);
    wire.extend_from_slice(&ct);
    Ok(wire)
}

/// Seals a typed JSON reply (`AskReply` or `PairReply`) into the HPKE Mode PSK wire blob.
pub fn seal_reply_json<T: Serialize>(
    pk_cli_bytes: &[u8],
    qr: &QrPayload,
    reply: &T,
) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(reply)?;
    seal_reply_bytes(pk_cli_bytes, qr, &json)
}

/// Opens a reply wire blob (`enc[1120] || ciphertext`) using the CLI's ephemeral X-Wing secret key
/// and the QR session parameters.
pub fn open_reply_bytes(
    sk_cli: &xwing::SecretKey,
    qr: &QrPayload,
    wire_blob: &[u8],
) -> Result<Vec<u8>> {
    if wire_blob.len() < xwing::ENCAPSULATED_KEY_SIZE + 16 {
        return Err(ProtocolError::Crypto("reply ciphertext too short".into()));
    }
    let enc = &wire_blob[..xwing::ENCAPSULATED_KEY_SIZE];
    let ct = &wire_blob[xwing::ENCAPSULATED_KEY_SIZE..];
    let info = reply_info(&qr.sid, &qr.fp);
    let aad = qr.aad();
    xwing::hpke_open_psk(sk_cli, enc, &info, &qr.psk, PSK_ID, &aad, ct)
        .map_err(|e| ProtocolError::Crypto(e.to_string()))
}

fn sha256_32(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32 bytes is valid HKDF-SHA256 output length");
    out
}

fn hkdf_sha256_12(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 12] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 12];
    hk.expand(info, &mut out)
        .expect("12 bytes is valid HKDF-SHA256 output length");
    out
}
