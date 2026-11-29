//! SSH recipients and identities (`ssh-ed25519` and `ssh-rsa`) matching `filippo.io/age/agessh`.

use base64::Engine;
use curve25519_dalek::edwards::CompressedEdwardsY;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::base64_strict;
use crate::error::{AgeError, Result};
use crate::header::Stanza;
use crate::primitives::{
    aead_decrypt_zero_nonce, aead_encrypt_zero_nonce, ct_eq, hkdf_sha256_32, FILE_KEY_SIZE,
};
use crate::{unwrap_first, AgeIdentity, AgeRecipient};

const ED25519_LABEL: &[u8] = b"age-encryption.org/v1/ssh-ed25519";
const RSA_LABEL: &str = "age-encryption.org/v1/ssh-rsa";
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";

/// `ssh-ed25519 AAAA... [comment]` recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshEd25519Recipient {
    wire: Vec<u8>,
    montgomery: [u8; 32],
}

impl SshEd25519Recipient {
    pub fn parse(line: &str) -> Result<Self> {
        let (key_type, wire) = parse_ssh_pub_line(line)?;
        if key_type != "ssh-ed25519" {
            return Err(AgeError::InvalidEncoding(
                "not an ssh-ed25519 public key".into(),
            ));
        }
        Self::from_wire(wire)
    }

    pub(crate) fn from_wire(wire: Vec<u8>) -> Result<Self> {
        let mut r = SshWireReader::new(&wire);
        let kt = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("malformed ssh-ed25519 key".into()))?;
        let key = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("malformed ssh-ed25519 key".into()))?;
        if kt != b"ssh-ed25519" || key.len() != 32 || !r.at_end() {
            return Err(AgeError::InvalidEncoding(
                "malformed ssh-ed25519 key".into(),
            ));
        }
        let montgomery = ed25519_to_montgomery(key)?;
        Ok(Self { wire, montgomery })
    }
}

impl AgeRecipient for SshEd25519Recipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let mut eph_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut eph_bytes);
        let ephemeral = X25519StaticSecret::from(eph_bytes);
        eph_bytes.zeroize();

        let share = X25519PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(&X25519PublicKey::from(self.montgomery));
        if !shared.was_contributory() {
            return Err(AgeError::InvalidEncoding(
                "invalid ssh-ed25519 recipient".into(),
            ));
        }

        let mut tweak = hkdf_sha256_32(&[], &self.wire, ED25519_LABEL);
        let tweaked = X25519StaticSecret::from(tweak)
            .diffie_hellman(&X25519PublicKey::from(*shared.as_bytes()));
        tweak.zeroize();

        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(share.as_bytes());
        salt[32..].copy_from_slice(&self.montgomery);
        let mut key = hkdf_sha256_32(tweaked.as_bytes(), &salt, ED25519_LABEL);
        let body = aead_encrypt_zero_nonce(&key, file_key)?;
        key.zeroize();

        Ok(vec![Stanza::new(
            "ssh-ed25519",
            vec![ssh_tag(&self.wire), base64_strict::encode(share.as_bytes())],
            body,
        )])
    }

    fn encoded(&self) -> String {
        format!(
            "ssh-ed25519 {}",
            base64::engine::general_purpose::STANDARD.encode(&self.wire)
        )
    }
}

/// `ssh-rsa AAAA... [comment]` recipient (minimum 2048-bit modulus).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshRsaRecipient {
    wire: Vec<u8>,
    public_key: RsaPublicKey,
}

impl SshRsaRecipient {
    pub fn parse(line: &str) -> Result<Self> {
        let (key_type, wire) = parse_ssh_pub_line(line)?;
        if key_type != "ssh-rsa" {
            return Err(AgeError::InvalidEncoding(
                "not an ssh-rsa public key".into(),
            ));
        }
        Self::from_wire(wire)
    }

    pub(crate) fn from_wire(wire: Vec<u8>) -> Result<Self> {
        let mut r = SshWireReader::new(&wire);
        let kt = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("malformed ssh-rsa key".into()))?;
        let e_bytes = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("malformed ssh-rsa key".into()))?;
        let n_bytes = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("malformed ssh-rsa key".into()))?;
        if kt != b"ssh-rsa" || !r.at_end() {
            return Err(AgeError::InvalidEncoding("malformed ssh-rsa key".into()));
        }

        let n_stripped = strip_leading_zeros(n_bytes);
        if n_stripped.len() * 8 < 2048 {
            return Err(AgeError::InvalidEncoding("RSA key size is too small".into()));
        }
        // Like age: odd public exponent >= 3 and <= 32 bits.
        let e_stripped = strip_leading_zeros(e_bytes);
        let Some(&last) = e_stripped.last() else {
            return Err(AgeError::InvalidEncoding(
                "invalid RSA public exponent".into(),
            ));
        };
        if (last & 1) == 0 || (e_stripped.len() == 1 && last < 3) || e_stripped.len() > 4 {
            return Err(AgeError::InvalidEncoding(
                "invalid RSA public exponent".into(),
            ));
        }

        let n = BigUint::from_bytes_be(n_stripped);
        let e = BigUint::from_bytes_be(e_stripped);
        let public_key = RsaPublicKey::new(n, e)
            .map_err(|err| AgeError::InvalidEncoding(format!("invalid RSA public key: {err}")))?;
        Ok(Self { wire, public_key })
    }
}

impl AgeRecipient for SshRsaRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let padding = Oaep::new_with_label::<Sha256, _>(RSA_LABEL);
        let ct = self
            .public_key
            .encrypt(&mut OsRng, padding, file_key)
            .map_err(|err| AgeError::InvalidEncoding(format!("RSA encryption failed: {err}")))?;
        Ok(vec![Stanza::new(
            "ssh-rsa",
            vec![ssh_tag(&self.wire)],
            ct,
        )])
    }

    fn encoded(&self) -> String {
        format!(
            "ssh-rsa {}",
            base64::engine::general_purpose::STANDARD.encode(&self.wire)
        )
    }
}

/// Unencrypted OpenSSH `ssh-ed25519` private key identity.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SshEd25519Identity {
    x25519_scalar: [u8; 32],
    #[zeroize(skip)]
    wire: Vec<u8>,
    #[zeroize(skip)]
    montgomery: [u8; 32],
    #[zeroize(skip)]
    tag: [u8; 4],
}

impl SshEd25519Identity {
    pub fn from_seed_and_pub(seed: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<Self> {
        let wire = encode_ssh_ed25519_wire(pub_bytes);
        let montgomery = ed25519_to_montgomery(pub_bytes)?;
        let mut hash = Sha512::digest(seed);
        let mut x25519_scalar = [0u8; 32];
        x25519_scalar.copy_from_slice(&hash[..32]);
        hash.zeroize();
        let tag = ssh_tag_bytes(&wire);
        Ok(Self {
            x25519_scalar,
            wire,
            montgomery,
            tag,
        })
    }

    pub fn recipient(&self) -> SshEd25519Recipient {
        SshEd25519Recipient {
            wire: self.wire.clone(),
            montgomery: self.montgomery,
        }
    }

    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        if stanza.stanza_type != "ssh-ed25519" {
            return Err(AgeError::IncorrectIdentity);
        }
        if stanza.args.len() != 2 {
            return Err(AgeError::Header("invalid ssh-ed25519 recipient block".into()));
        }
        let tag = base64_strict::decode(&stanza.args[0])
            .filter(|t| t.len() == 4)
            .ok_or_else(|| AgeError::Header("invalid ssh-ed25519 recipient block".into()))?;
        let share_vec = base64_strict::decode(&stanza.args[1])
            .filter(|s| s.len() == 32)
            .ok_or_else(|| AgeError::Header("invalid ssh-ed25519 recipient block".into()))?;

        if !ct_eq(&tag, &self.tag) {
            return Err(AgeError::IncorrectIdentity);
        }

        let mut share_arr = [0u8; 32];
        share_arr.copy_from_slice(&share_vec);
        let sk = X25519StaticSecret::from(self.x25519_scalar);
        let shared = sk.diffie_hellman(&X25519PublicKey::from(share_arr));
        if !shared.was_contributory() {
            return Err(AgeError::Header("ssh-ed25519 low order share".into()));
        }

        let mut tweak = hkdf_sha256_32(&[], &self.wire, ED25519_LABEL);
        let tweaked = X25519StaticSecret::from(tweak)
            .diffie_hellman(&X25519PublicKey::from(*shared.as_bytes()));
        tweak.zeroize();

        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(&share_arr);
        salt[32..].copy_from_slice(&self.montgomery);
        let mut wrap_key = hkdf_sha256_32(tweaked.as_bytes(), &salt, ED25519_LABEL);
        let res = aead_decrypt_zero_nonce(&wrap_key, FILE_KEY_SIZE, &stanza.body);
        wrap_key.zeroize();
        res
    }
}

impl AgeIdentity for SshEd25519Identity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_first(stanzas, |s| self.unwrap_stanza(s))
    }
}

/// Unencrypted SSH `ssh-rsa` private key identity.
pub struct SshRsaIdentity {
    private_key: RsaPrivateKey,
    wire: Vec<u8>,
    tag: [u8; 4],
}

impl SshRsaIdentity {
    pub fn from_rsa_private_key(private_key: RsaPrivateKey) -> Result<Self> {
        let pub_key = private_key.to_public_key();
        let wire = encode_ssh_rsa_wire(pub_key.e(), pub_key.n());
        let tag = ssh_tag_bytes(&wire);
        Ok(Self {
            private_key,
            wire,
            tag,
        })
    }

    pub fn recipient(&self) -> Result<SshRsaRecipient> {
        SshRsaRecipient::from_wire(self.wire.clone())
    }

    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        if stanza.stanza_type != "ssh-rsa" {
            return Err(AgeError::IncorrectIdentity);
        }
        if stanza.args.len() != 1 {
            return Err(AgeError::Header("invalid ssh-rsa recipient block".into()));
        }
        let tag = base64_strict::decode(&stanza.args[0])
            .filter(|t| t.len() == 4)
            .ok_or_else(|| AgeError::Header("invalid ssh-rsa recipient block".into()))?;
        if !ct_eq(&tag, &self.tag) {
            return Err(AgeError::IncorrectIdentity);
        }
        let padding = Oaep::new_with_label::<Sha256, _>(RSA_LABEL);
        let pt = self
            .private_key
            .decrypt(padding, &stanza.body)
            .map_err(|_| AgeError::IncorrectIdentity)?;
        if pt.len() != FILE_KEY_SIZE {
            return Err(AgeError::Header(
                "decrypted ssh-rsa file key has unexpected length".into(),
            ));
        }
        Ok(pt)
    }
}

impl AgeIdentity for SshRsaIdentity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_first(stanzas, |s| self.unwrap_stanza(s))
    }
}

/// Parses an unencrypted SSH private key (OpenSSH format `-----BEGIN OPENSSH PRIVATE KEY-----`,
/// PKCS#1 `-----BEGIN RSA PRIVATE KEY-----`, or PKCS#8 `-----BEGIN PRIVATE KEY-----`).
pub fn parse_ssh_identity(pem: &str) -> Result<Box<dyn AgeIdentity>> {
    let trimmed = pem.trim();
    if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        return parse_openssh_private_key(trimmed);
    }
    if trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
        let key = RsaPrivateKey::from_pkcs1_pem(trimmed).map_err(|e| {
            AgeError::InvalidEncoding(format!("failed to parse PKCS#1 RSA private key: {e}"))
        })?;
        return Ok(Box::new(SshRsaIdentity::from_rsa_private_key(key)?));
    }
    if trimmed.starts_with("-----BEGIN PRIVATE KEY-----") {
        let key = RsaPrivateKey::from_pkcs8_pem(trimmed).map_err(|e| {
            AgeError::InvalidEncoding(format!("failed to parse PKCS#8 RSA private key: {e}"))
        })?;
        return Ok(Box::new(SshRsaIdentity::from_rsa_private_key(key)?));
    }
    Err(AgeError::InvalidEncoding(
        "unsupported or unrecognized SSH private key format".into(),
    ))
}

fn parse_openssh_private_key(pem: &str) -> Result<Box<dyn AgeIdentity>> {
    let mut b64 = String::new();
    let mut in_body = false;
    let mut saw_end = false;
    for line in pem.lines() {
        let l = line.trim();
        if l == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            in_body = true;
            continue;
        }
        if l == "-----END OPENSSH PRIVATE KEY-----" {
            saw_end = true;
            break;
        }
        if in_body {
            b64.push_str(l);
        }
    }
    if !in_body || !saw_end {
        return Err(AgeError::InvalidEncoding(
            "malformed OpenSSH private key PEM framing".into(),
        ));
    }
    let mut blob = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| AgeError::InvalidEncoding(format!("invalid OpenSSH key base64: {e}")))?;

    let result = (|| -> Result<Box<dyn AgeIdentity>> {
        if !blob.starts_with(OPENSSH_MAGIC) {
            return Err(AgeError::InvalidEncoding(
                "invalid OpenSSH private key magic".into(),
            ));
        }
        let mut r = SshWireReader::new(&blob[OPENSSH_MAGIC.len()..]);
        let cipher = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH key".into()))?;
        let kdf = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH key".into()))?;
        let _kdf_opts = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH key".into()))?;
        let nkeys = r
            .read_u32()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH key".into()))?;

        if cipher != b"none" || kdf != b"none" {
            return Err(AgeError::IdentityUnavailable(
                "passphrase-encrypted SSH private keys are not supported".into(),
            ));
        }
        if nkeys != 1 {
            return Err(AgeError::InvalidEncoding(
                "expected exactly 1 key in OpenSSH private key file".into(),
            ));
        }
        let _pub_blob = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH public key".into()))?;
        let priv_blob = r
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH private block".into()))?;

        let mut pr = SshWireReader::new(priv_blob);
        let check1 = pr
            .read_u32()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH private section".into()))?;
        let check2 = pr
            .read_u32()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH private section".into()))?;
        if check1 != check2 {
            return Err(AgeError::InvalidEncoding(
                "OpenSSH private key checkint mismatch".into(),
            ));
        }
        let key_type = pr
            .read_bytes()
            .ok_or_else(|| AgeError::InvalidEncoding("truncated OpenSSH key type".into()))?;
        match key_type {
            b"ssh-ed25519" => {
                let pk = pr.read_bytes().ok_or_else(|| {
                    AgeError::InvalidEncoding("truncated ssh-ed25519 public key".into())
                })?;
                let sk = pr.read_bytes().ok_or_else(|| {
                    AgeError::InvalidEncoding("truncated ssh-ed25519 private key".into())
                })?;
                if pk.len() != 32 || sk.len() != 64 || &sk[32..64] != pk {
                    return Err(AgeError::InvalidEncoding(
                        "malformed ssh-ed25519 private key".into(),
                    ));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&sk[..32]);
                let mut pub_arr = [0u8; 32];
                pub_arr.copy_from_slice(pk);
                let id = SshEd25519Identity::from_seed_and_pub(&seed, &pub_arr);
                seed.zeroize();
                Ok(Box::new(id?))
            }
            b"ssh-rsa" => {
                let n = BigUint::from_bytes_be(strip_leading_zeros(
                    pr.read_bytes()
                        .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa n".into()))?,
                ));
                let e = BigUint::from_bytes_be(strip_leading_zeros(
                    pr.read_bytes()
                        .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa e".into()))?,
                ));
                let d = BigUint::from_bytes_be(strip_leading_zeros(
                    pr.read_bytes()
                        .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa d".into()))?,
                ));
                let _iqmp = pr
                    .read_bytes()
                    .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa iqmp".into()))?;
                let p = BigUint::from_bytes_be(strip_leading_zeros(
                    pr.read_bytes()
                        .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa p".into()))?,
                ));
                let q = BigUint::from_bytes_be(strip_leading_zeros(
                    pr.read_bytes()
                        .ok_or_else(|| AgeError::InvalidEncoding("truncated rsa q".into()))?,
                ));
                let rsa_key = RsaPrivateKey::from_components(n, e, d, vec![p, q]).map_err(
                    |err| {
                        AgeError::InvalidEncoding(format!("invalid OpenSSH RSA private key: {err}"))
                    },
                )?;
                Ok(Box::new(SshRsaIdentity::from_rsa_private_key(rsa_key)?))
            }
            other => Err(AgeError::InvalidEncoding(format!(
                "unsupported OpenSSH key type: {}",
                String::from_utf8_lossy(other)
            ))),
        }
    })();

    blob.zeroize();
    result
}

/// Converts a 32-byte compressed Ed25519 Edwards point into its 32-byte X25519 Montgomery u-coordinate.
/// Enforces canonical y < p, on-curve point, non-identity (y != 1), and canonical x = 0 sign bit.
pub(crate) fn ed25519_to_montgomery(edwards_bytes: &[u8]) -> Result<[u8; 32]> {
    if edwards_bytes.len() != 32 {
        return Err(AgeError::InvalidEncoding(
            "invalid Ed25519 public key length".into(),
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(edwards_bytes);

    // Reject identity point y = 1 (and negative identity) where (1 - y) == 0.
    let mut y_only = arr;
    y_only[31] &= 0x7f;
    let mut one = [0u8; 32];
    one[0] = 1;
    if y_only == one {
        return Err(AgeError::InvalidEncoding(
            "invalid Ed25519 public key (identity point)".into(),
        ));
    }

    let compressed = CompressedEdwardsY(arr);
    let point = compressed
        .decompress()
        .ok_or_else(|| AgeError::InvalidEncoding("invalid Ed25519 public key".into()))?;
    // Re-compressing enforces canonical y < p and rejects x == 0 with negative sign bit.
    if point.compress().to_bytes() != arr {
        return Err(AgeError::InvalidEncoding(
            "non-canonical Ed25519 public key".into(),
        ));
    }
    Ok(point.to_montgomery().to_bytes())
}

fn ssh_tag_bytes(wire: &[u8]) -> [u8; 4] {
    let h = Sha256::digest(wire);
    [h[0], h[1], h[2], h[3]]
}

fn ssh_tag(wire: &[u8]) -> String {
    base64_strict::encode(&ssh_tag_bytes(wire))
}

fn parse_ssh_pub_line(line: &str) -> Result<(&str, Vec<u8>)> {
    let mut parts = line.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| AgeError::InvalidEncoding("malformed SSH public key".into()))?;
    let b64 = parts
        .next()
        .ok_or_else(|| AgeError::InvalidEncoding("malformed SSH public key".into()))?;
    let wire = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| AgeError::InvalidEncoding("malformed SSH public key".into()))?;
    Ok((key_type, wire))
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

fn encode_ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn encode_ssh_mpint(out: &mut Vec<u8>, v: &BigUint) {
    let raw = v.to_bytes_be();
    let stripped = strip_leading_zeros(&raw);
    if stripped.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
        return;
    }
    let needs_pad = (stripped[0] & 0x80) != 0;
    let len = stripped.len() + usize::from(needs_pad);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
}

fn encode_ssh_ed25519_wire(pk: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 11 + 4 + 32);
    encode_ssh_string(&mut out, b"ssh-ed25519");
    encode_ssh_string(&mut out, pk);
    out
}

fn encode_ssh_rsa_wire(e: &BigUint, n: &BigUint) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    encode_ssh_string(&mut out, b"ssh-rsa");
    encode_ssh_mpint(&mut out, e);
    encode_ssh_mpint(&mut out, n);
    out
}

struct SshWireReader<'a> {
    data: &'a [u8],
}

impl<'a> SshWireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn at_end(&self) -> bool {
        self.data.is_empty()
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.data.len() < 4 {
            return None;
        }
        let v = u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]);
        self.data = &self.data[4..];
        Some(v)
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if self.data.len() < len {
            return None;
        }
        let s = &self.data[..len];
        self.data = &self.data[len..];
        Some(s)
    }
}
