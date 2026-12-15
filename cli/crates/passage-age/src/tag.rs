//! Native tagged hardware recipients (`p256tag`, `p256tagv2`, `mlkem768p256tag`, `mlkem768p256tagv2`, `piv-p256`):
//! - `age1tag1...` (`p256tag` / `p256tagv2`)
//! - `age1tagpq1...` (`mlkem768p256tag` / `mlkem768p256tagv2`)
//! - `age1se1...` / `age1yubikey1...` (`piv-p256`)
//!
//! Supports zero-plugin encryption, public tag matching (`is_addressed` / `can_decrypt`),
//! and software decryption (`SoftwareTagKey` / `TagIdentity`) for testing and interop.

use std::collections::BTreeSet;

use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::rngs::OsRng;
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroize;

use crate::base64_strict;
use crate::bech32_age;
use crate::error::{AgeError, Result};
use crate::header::{Header, Stanza};
use crate::hpke::{
    labeled_expand, labeled_extract, HpkeContext, KEM_DHKEM_P256_HKDF_SHA256, KEM_MLKEM768_P256,
};
use crate::primitives::{
    aead_decrypt_zero_nonce, aead_encrypt_zero_nonce, ct_eq, hkdf_sha256_32, FILE_KEY_SIZE,
    TAG_SIZE,
};
use crate::xwing::{validate_mlkem768_ek, MLKEM_CIPHERTEXT_SIZE, MLKEM_PUBLIC_KEY_SIZE};
use crate::{unwrap_first, AgeIdentity, AgeRecipient};

const P256TAG_LABEL: &[u8] = b"age-encryption.org/p256tag";
const P256TAGV2_LABEL: &[u8] = b"age-encryption.org/p256tagv2";
const MLKEM768P256TAG_LABEL: &[u8] = b"age-encryption.org/mlkem768p256tag";
const MLKEM768P256TAGV2_LABEL: &[u8] = b"age-encryption.org/mlkem768p256tagv2";
const COMPRESSED_POINT_SIZE: usize = 33;
const UNCOMPRESSED_POINT_SIZE: usize = 65;

/// Variant of a hardware tagged recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagRecipientKind {
    P256Tag,
    MlKem768P256Tag,
    /// Legacy plugin recipient with the given HRP (`age1se`, `age1yubikey`).
    PivP256 {
        hrp: String,
    },
}

/// Hardware tagged recipient (`age1tag1...`, `age1tagpq1...`, `age1se1...`, `age1yubikey1...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagRecipient {
    pub kind: TagRecipientKind,
    p256_public: P256PublicKey,
    mlkem_public: Option<[u8; MLKEM_PUBLIC_KEY_SIZE]>,
}

impl TagRecipient {
    pub fn new(
        kind: TagRecipientKind,
        p256_public: P256PublicKey,
        mlkem_public: Option<[u8; MLKEM_PUBLIC_KEY_SIZE]>,
    ) -> Result<Self> {
        if (kind == TagRecipientKind::MlKem768P256Tag) != mlkem_public.is_some() {
            return Err(AgeError::InvalidEncoding(
                "mlkem_public must be provided iff kind is MlKem768P256Tag".into(),
            ));
        }
        if let Some(ref ek) = mlkem_public {
            validate_mlkem768_ek(ek)?;
        }
        Ok(Self {
            kind,
            p256_public,
            mlkem_public,
        })
    }

    pub fn parse(s: &str) -> Result<Self> {
        let (hrp, data) = bech32_age::decode(s)?;
        match hrp.as_str() {
            "age1tag" | "age1se" | "age1yubikey" => {
                let p256_public = parse_p256_compressed(&data)?;
                let kind = if hrp == "age1tag" {
                    TagRecipientKind::P256Tag
                } else {
                    TagRecipientKind::PivP256 { hrp }
                };
                Ok(Self {
                    kind,
                    p256_public,
                    mlkem_public: None,
                })
            }
            "age1tagpq" => {
                if data.len() != MLKEM_PUBLIC_KEY_SIZE + UNCOMPRESSED_POINT_SIZE {
                    return Err(AgeError::InvalidEncoding(
                        "malformed recipient: invalid tagpq public key".into(),
                    ));
                }
                validate_mlkem768_ek(&data[..MLKEM_PUBLIC_KEY_SIZE])?;
                let mut mlkem_arr = [0u8; MLKEM_PUBLIC_KEY_SIZE];
                mlkem_arr.copy_from_slice(&data[..MLKEM_PUBLIC_KEY_SIZE]);
                let p256_public = parse_p256_uncompressed(&data[MLKEM_PUBLIC_KEY_SIZE..])?;
                Ok(Self {
                    kind: TagRecipientKind::MlKem768P256Tag,
                    p256_public,
                    mlkem_public: Some(mlkem_arr),
                })
            }
            _ => Err(AgeError::InvalidEncoding(format!(
                "malformed recipient: invalid type {hrp}"
            ))),
        }
    }

    pub fn p256_compressed(&self) -> [u8; COMPRESSED_POINT_SIZE] {
        p256_compressed(&self.p256_public)
    }

    pub fn p256_uncompressed(&self) -> [u8; UNCOMPRESSED_POINT_SIZE] {
        p256_uncompressed(&self.p256_public)
    }

    /// True if `stanza` is addressed to this key based solely on public data (the 4-byte tag).
    /// Works across `p256tag`, `p256tagv2`, `mlkem768p256tag`, `mlkem768p256tagv2`, and `piv-p256`
    /// without touching private key material.
    pub fn is_addressed(&self, stanza: &Stanza) -> bool {
        if stanza.args.len() != 2 {
            return false;
        }
        let Some(tag) = base64_strict::decode(&stanza.args[0]).filter(|t| t.len() == 4) else {
            return false;
        };
        let Some(enc) = base64_strict::decode(&stanza.args[1]) else {
            return false;
        };
        match stanza.stanza_type.as_str() {
            "p256tag" => ct_eq(&tag, &hpke_tag(&enc, &self.p256_public, false)),
            "p256tagv2" => ct_eq(&tag, &hpke_tag_v2_p256(&enc, &self.p256_public)),
            "mlkem768p256tag" => ct_eq(&tag, &hpke_tag(&enc, &self.p256_public, true)),
            "mlkem768p256tagv2" => self
                .mlkem_public
                .as_ref()
                .is_some_and(|ek| ct_eq(&tag, &hpke_tag_v2_mlkem(&enc, ek, &self.p256_public))),
            "piv-p256" => ct_eq(&tag, &piv_tag(&self.p256_public)),
            _ => false,
        }
    }

    /// True if any stanza in `header` is addressed to this key.
    pub fn can_decrypt(&self, header: &Header) -> bool {
        header.stanzas.iter().any(|s| self.is_addressed(s))
    }
}

impl AgeRecipient for TagRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let ephemeral = P256SecretKey::random(&mut OsRng);
        let shared = diffie_hellman(ephemeral.to_nonzero_scalar(), self.p256_public.as_affine());
        let mut ss_t = [0u8; 32];
        ss_t.copy_from_slice(shared.raw_secret_bytes());
        let eph_pk = ephemeral.public_key();

        let res = match &self.kind {
            TagRecipientKind::PivP256 { .. } => {
                let share = p256_compressed(&eph_pk);
                let recip_comp = p256_compressed(&self.p256_public);
                let mut salt = [0u8; COMPRESSED_POINT_SIZE * 2];
                salt[..COMPRESSED_POINT_SIZE].copy_from_slice(&share);
                salt[COMPRESSED_POINT_SIZE..].copy_from_slice(&recip_comp);
                let mut key = hkdf_sha256_32(&ss_t, &salt, b"piv-p256");
                let body = aead_encrypt_zero_nonce(&key, file_key)?;
                key.zeroize();
                let tag = piv_tag(&self.p256_public);
                Ok(vec![Stanza::new(
                    "piv-p256",
                    vec![base64_strict::encode(&tag), base64_strict::encode(&share)],
                    body,
                )])
            }
            TagRecipientKind::P256Tag => {
                let enc = p256_uncompressed(&eph_pk);
                let mut ss = dhkem_p256_shared_secret(&ss_t, &enc, &self.p256_public);
                let ctx =
                    HpkeContext::key_schedule_base(KEM_DHKEM_P256_HKDF_SHA256, &ss, P256TAG_LABEL);
                ss.zeroize();
                let body = ctx.seal(&[], file_key)?;
                let tag = hpke_tag(&enc, &self.p256_public, false);
                Ok(vec![Stanza::new(
                    "p256tag",
                    vec![base64_strict::encode(&tag), base64_strict::encode(&enc)],
                    body,
                )])
            }
            TagRecipientKind::MlKem768P256Tag => {
                let ek_bytes = self
                    .mlkem_public
                    .as_ref()
                    .expect("MlKem768P256Tag always has mlkem_public");
                let ek_enc: &Encoded<EncapsulationKey<MlKem768Params>> =
                    ek_bytes.as_slice().try_into().expect("1184 bytes");
                let ek = EncapsulationKey::<MlKem768Params>::from_bytes(ek_enc);
                let (ct_pq, ss_pq) = ek
                    .encapsulate(&mut OsRng)
                    .map_err(|_| AgeError::InvalidEncoding("ML-KEM encapsulation failed".into()))?;

                let enc_t = p256_uncompressed(&eph_pk);
                let mut ss =
                    mlkem768_p256_shared_secret(ss_pq.as_slice(), &ss_t, &enc_t, &self.p256_public);
                let mut enc = Vec::with_capacity(MLKEM_CIPHERTEXT_SIZE + UNCOMPRESSED_POINT_SIZE);
                enc.extend_from_slice(ct_pq.as_slice());
                enc.extend_from_slice(&enc_t);

                let ctx =
                    HpkeContext::key_schedule_base(KEM_MLKEM768_P256, &ss, MLKEM768P256TAG_LABEL);
                ss.zeroize();
                let body = ctx.seal(&[], file_key)?;
                let tag = hpke_tag(&enc, &self.p256_public, true);
                Ok(vec![Stanza::new(
                    "mlkem768p256tag",
                    vec![base64_strict::encode(&tag), base64_strict::encode(&enc)],
                    body,
                )])
            }
        };
        ss_t.zeroize();
        res
    }

    fn labels(&self) -> BTreeSet<String> {
        if self.kind == TagRecipientKind::MlKem768P256Tag {
            BTreeSet::from(["postquantum".to_string()])
        } else {
            BTreeSet::new()
        }
    }

    fn encoded(&self) -> String {
        match &self.kind {
            TagRecipientKind::P256Tag => {
                bech32_age::encode("age1tag", &p256_compressed(&self.p256_public))
                    .expect("valid hrp")
            }
            TagRecipientKind::MlKem768P256Tag => {
                let mut data = Vec::with_capacity(MLKEM_PUBLIC_KEY_SIZE + UNCOMPRESSED_POINT_SIZE);
                data.extend_from_slice(self.mlkem_public.as_ref().expect("mlkem_public"));
                data.extend_from_slice(&p256_uncompressed(&self.p256_public));
                bech32_age::encode("age1tagpq", &data).expect("valid hrp")
            }
            TagRecipientKind::PivP256 { hrp } => {
                bech32_age::encode(hrp, &p256_compressed(&self.p256_public)).expect("valid hrp")
            }
        }
    }
}

/// A P-256 (and optionally ML-KEM-768) private key capable of tagged stanza agreement.
pub trait TagPrivateKey: Send + Sync {
    fn p256_public_key(&self) -> P256PublicKey;
    fn mlkem_public_key(&self) -> Option<[u8; MLKEM_PUBLIC_KEY_SIZE]>;
    fn p256_shared_secret(&self, share: &P256PublicKey) -> Result<[u8; 32]>;
    fn mlkem_decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]>;
}

/// Software-backed P-256 (+ optional ML-KEM-768) key, primarily for tests and interop.
pub struct SoftwareTagKey {
    p256: P256SecretKey,
    mlkem: Option<(
        DecapsulationKey<MlKem768Params>,
        [u8; MLKEM_PUBLIC_KEY_SIZE],
    )>,
}

impl SoftwareTagKey {
    pub fn generate(post_quantum: bool) -> Self {
        let p256 = P256SecretKey::random(&mut OsRng);
        let mlkem = if post_quantum {
            let (dk, ek) = MlKem768::generate(&mut OsRng);
            let mut ek_arr = [0u8; MLKEM_PUBLIC_KEY_SIZE];
            ek_arr.copy_from_slice(ek.as_bytes().as_slice());
            Some((dk, ek_arr))
        } else {
            None
        };
        Self { p256, mlkem }
    }
}

impl TagPrivateKey for SoftwareTagKey {
    fn p256_public_key(&self) -> P256PublicKey {
        self.p256.public_key()
    }

    fn mlkem_public_key(&self) -> Option<[u8; MLKEM_PUBLIC_KEY_SIZE]> {
        self.mlkem.as_ref().map(|(_, ek)| *ek)
    }

    fn p256_shared_secret(&self, share: &P256PublicKey) -> Result<[u8; 32]> {
        let shared = diffie_hellman(self.p256.to_nonzero_scalar(), share.as_affine());
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }

    fn mlkem_decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        let Some((dk, _)) = &self.mlkem else {
            return Err(AgeError::IncorrectIdentity);
        };
        let ct: &Ciphertext<MlKem768> = ciphertext
            .try_into()
            .map_err(|_| AgeError::Header("invalid ML-KEM ciphertext length".into()))?;
        let ss = dk
            .decapsulate(ct)
            .map_err(|_| AgeError::Header("ML-KEM decapsulation failed".into()))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// An identity backed by a `TagPrivateKey` (unwraps `p256tag`, `p256tagv2`, `mlkem768p256tag`, `mlkem768p256tagv2`, `piv-p256`).
pub struct TagIdentity<K: TagPrivateKey> {
    pub key: K,
}

impl<K: TagPrivateKey> TagIdentity<K> {
    pub fn new(key: K) -> Self {
        Self { key }
    }

    pub fn classic_recipient(&self) -> TagRecipient {
        TagRecipient {
            kind: TagRecipientKind::P256Tag,
            p256_public: self.key.p256_public_key(),
            mlkem_public: None,
        }
    }

    pub fn post_quantum_recipient(&self) -> Option<TagRecipient> {
        self.key.mlkem_public_key().map(|ek| TagRecipient {
            kind: TagRecipientKind::MlKem768P256Tag,
            p256_public: self.key.p256_public_key(),
            mlkem_public: Some(ek),
        })
    }

    pub fn piv_recipient(&self, hrp: &str) -> TagRecipient {
        TagRecipient {
            kind: TagRecipientKind::PivP256 {
                hrp: hrp.to_string(),
            },
            p256_public: self.key.p256_public_key(),
            mlkem_public: None,
        }
    }

    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        let (hybrid, v2) = match stanza.stanza_type.as_str() {
            "p256tag" => (false, false),
            "p256tagv2" => (false, true),
            "mlkem768p256tag" => {
                if self.key.mlkem_public_key().is_none() {
                    return Err(AgeError::IncorrectIdentity);
                }
                (true, false)
            }
            "mlkem768p256tagv2" => {
                if self.key.mlkem_public_key().is_none() {
                    return Err(AgeError::IncorrectIdentity);
                }
                (true, true)
            }
            "piv-p256" => return self.unwrap_piv(stanza),
            _ => return Err(AgeError::IncorrectIdentity),
        };

        let expected_enc_len = if hybrid {
            MLKEM_CIPHERTEXT_SIZE + UNCOMPRESSED_POINT_SIZE
        } else {
            UNCOMPRESSED_POINT_SIZE
        };
        if stanza.args.len() != 2 {
            return Err(AgeError::Header(format!(
                "invalid {} recipient block",
                stanza.stanza_type
            )));
        }
        let tag = base64_strict::decode(&stanza.args[0])
            .filter(|t| t.len() == 4)
            .ok_or_else(|| {
                AgeError::Header(format!("invalid {} recipient block", stanza.stanza_type))
            })?;
        let enc = base64_strict::decode(&stanza.args[1])
            .filter(|e| e.len() == expected_enc_len)
            .ok_or_else(|| {
                AgeError::Header(format!("invalid {} recipient block", stanza.stanza_type))
            })?;
        if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
            return Err(AgeError::Header(
                "encrypted file key has unexpected length".into(),
            ));
        }

        let pk = self.key.p256_public_key();
        let expected_tag = match (hybrid, v2) {
            (false, false) => hpke_tag(&enc, &pk, false),
            (false, true) => hpke_tag_v2_p256(&enc, &pk),
            (true, false) => hpke_tag(&enc, &pk, true),
            (true, true) => {
                let ek = self
                    .key
                    .mlkem_public_key()
                    .ok_or(AgeError::IncorrectIdentity)?;
                hpke_tag_v2_mlkem(&enc, &ek, &pk)
            }
        };
        if !ct_eq(&tag, &expected_tag) {
            return Err(AgeError::IncorrectIdentity);
        }

        let enc_t = &enc[enc.len() - UNCOMPRESSED_POINT_SIZE..];
        let share = parse_p256_uncompressed(enc_t)
            .map_err(|_| AgeError::Header(format!("invalid {} share", stanza.stanza_type)))?;
        let mut ss_t = self.key.p256_shared_secret(&share)?;

        let ctx = if hybrid {
            let label = if v2 {
                MLKEM768P256TAGV2_LABEL
            } else {
                MLKEM768P256TAG_LABEL
            };
            let mut ss_pq = self.key.mlkem_decapsulate(&enc[..MLKEM_CIPHERTEXT_SIZE])?;
            let mut ss = mlkem768_p256_shared_secret(&ss_pq, &ss_t, enc_t, &pk);
            ss_pq.zeroize();
            let c = HpkeContext::key_schedule_base(KEM_MLKEM768_P256, &ss, label);
            ss.zeroize();
            c
        } else {
            let label = if v2 { P256TAGV2_LABEL } else { P256TAG_LABEL };
            let mut ss = dhkem_p256_shared_secret(&ss_t, &enc, &pk);
            let c = HpkeContext::key_schedule_base(KEM_DHKEM_P256_HKDF_SHA256, &ss, label);
            ss.zeroize();
            c
        };
        ss_t.zeroize();
        ctx.open(&[], &stanza.body)
    }

    fn unwrap_piv(&self, stanza: &Stanza) -> Result<Vec<u8>> {
        if stanza.args.len() != 2 {
            return Err(AgeError::Header("invalid piv-p256 recipient block".into()));
        }
        let tag = base64_strict::decode(&stanza.args[0])
            .filter(|t| t.len() == 4)
            .ok_or_else(|| AgeError::Header("invalid piv-p256 recipient block".into()))?;
        let share = base64_strict::decode(&stanza.args[1])
            .filter(|s| s.len() == COMPRESSED_POINT_SIZE)
            .ok_or_else(|| AgeError::Header("invalid piv-p256 recipient block".into()))?;
        if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
            return Err(AgeError::Header(
                "encrypted file key has unexpected length".into(),
            ));
        }
        let pk = self.key.p256_public_key();
        if !ct_eq(&tag, &piv_tag(&pk)) {
            return Err(AgeError::IncorrectIdentity);
        }
        let share_point = parse_p256_compressed(&share)
            .map_err(|_| AgeError::Header("invalid piv-p256 share".into()))?;
        let mut ss = self.key.p256_shared_secret(&share_point)?;

        let mut salt = [0u8; COMPRESSED_POINT_SIZE * 2];
        salt[..COMPRESSED_POINT_SIZE].copy_from_slice(&share);
        salt[COMPRESSED_POINT_SIZE..].copy_from_slice(&p256_compressed(&pk));
        let mut wrap_key = hkdf_sha256_32(&ss, &salt, b"piv-p256");
        ss.zeroize();
        let res = aead_decrypt_zero_nonce(&wrap_key, FILE_KEY_SIZE, &stanza.body);
        wrap_key.zeroize();
        res
    }
}

impl<K: TagPrivateKey> AgeIdentity for TagIdentity<K> {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_first(stanzas, |s| self.unwrap_stanza(s))
    }
}

fn parse_p256_compressed(bytes: &[u8]) -> Result<P256PublicKey> {
    if bytes.len() != COMPRESSED_POINT_SIZE || (bytes[0] != 0x02 && bytes[0] != 0x03) {
        return Err(AgeError::InvalidEncoding(
            "malformed recipient: invalid compressed P-256 public key".into(),
        ));
    }
    P256PublicKey::from_sec1_bytes(bytes).map_err(|_| {
        AgeError::InvalidEncoding("malformed recipient: invalid P-256 public key".into())
    })
}

fn parse_p256_uncompressed(bytes: &[u8]) -> Result<P256PublicKey> {
    if bytes.len() != UNCOMPRESSED_POINT_SIZE || bytes[0] != 0x04 {
        return Err(AgeError::InvalidEncoding(
            "malformed recipient: invalid uncompressed P-256 public key".into(),
        ));
    }
    P256PublicKey::from_sec1_bytes(bytes).map_err(|_| {
        AgeError::InvalidEncoding("malformed recipient: invalid P-256 public key".into())
    })
}

fn p256_compressed(pk: &P256PublicKey) -> [u8; COMPRESSED_POINT_SIZE] {
    let ep = pk.to_encoded_point(true);
    let mut out = [0u8; COMPRESSED_POINT_SIZE];
    out.copy_from_slice(ep.as_bytes());
    out
}

fn p256_uncompressed(pk: &P256PublicKey) -> [u8; UNCOMPRESSED_POINT_SIZE] {
    let ep = pk.to_encoded_point(false);
    let mut out = [0u8; UNCOMPRESSED_POINT_SIZE];
    out.copy_from_slice(ep.as_bytes());
    out
}

fn piv_tag(pk: &P256PublicKey) -> [u8; 4] {
    let hash = Sha256::digest(p256_compressed(pk));
    [hash[0], hash[1], hash[2], hash[3]]
}

fn hpke_tag(enc: &[u8], recipient: &P256PublicKey, hybrid: bool) -> [u8; 4] {
    let r_hash = if hybrid {
        Sha256::digest(p256_uncompressed(recipient))
    } else {
        Sha256::digest(p256_compressed(recipient))
    };
    let label = if hybrid {
        MLKEM768P256TAG_LABEL
    } else {
        P256TAG_LABEL
    };
    let mut ikm = Vec::with_capacity(enc.len() + 4);
    ikm.extend_from_slice(enc);
    ikm.extend_from_slice(&r_hash[..4]);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(label), &ikm);
    [prk[0], prk[1], prk[2], prk[3]]
}

fn hpke_tag_v2_p256(enc: &[u8], recipient: &P256PublicKey) -> [u8; 4] {
    let r_hash = Sha256::digest(p256_compressed(recipient));
    let mut ikm = Vec::with_capacity(enc.len() + 32);
    ikm.extend_from_slice(enc);
    ikm.extend_from_slice(&r_hash);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(P256TAGV2_LABEL), &ikm);
    [prk[0], prk[1], prk[2], prk[3]]
}

fn hpke_tag_v2_mlkem(
    enc: &[u8],
    mlkem_public: &[u8; MLKEM_PUBLIC_KEY_SIZE],
    recipient: &P256PublicKey,
) -> [u8; 4] {
    let mut h = Sha256::new();
    Sha2Digest::update(&mut h, mlkem_public);
    Sha2Digest::update(&mut h, p256_uncompressed(recipient));
    let r_hash = h.finalize();
    let mut ikm = Vec::with_capacity(enc.len() + 32);
    ikm.extend_from_slice(enc);
    ikm.extend_from_slice(&r_hash);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(MLKEM768P256TAGV2_LABEL), &ikm);
    [prk[0], prk[1], prk[2], prk[3]]
}

fn dhkem_p256_shared_secret(dh: &[u8; 32], enc: &[u8], recipient: &P256PublicKey) -> [u8; 32] {
    let mut suite = [0u8; 5];
    suite[..3].copy_from_slice(b"KEM");
    suite[3..5].copy_from_slice(&KEM_DHKEM_P256_HKDF_SHA256.to_be_bytes());

    let mut prk = labeled_extract(&suite, &[], b"eae_prk", dh);
    let mut kem_context = Vec::with_capacity(enc.len() + UNCOMPRESSED_POINT_SIZE);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(&p256_uncompressed(recipient));
    let ss_vec = labeled_expand(&suite, &prk, b"shared_secret", &kem_context, 32);
    prk.zeroize();

    let mut ss = [0u8; 32];
    ss.copy_from_slice(&ss_vec);
    ss
}

fn mlkem768_p256_shared_secret(
    ss_pq: &[u8],
    ss_t: &[u8],
    enc_t: &[u8],
    recipient: &P256PublicKey,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Sha2Digest::update(&mut h, ss_pq);
    Sha2Digest::update(&mut h, ss_t);
    Sha2Digest::update(&mut h, enc_t);
    Sha2Digest::update(&mut h, p256_uncompressed(recipient));
    Sha2Digest::update(&mut h, b"MLKEM768-P256");
    let out = h.finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&out);
    ss
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decrypt, encrypt, parse_header};

    struct V2TestRecipient {
        inner: TagRecipient,
    }

    impl AgeRecipient for V2TestRecipient {
        fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
            let ephemeral = P256SecretKey::random(&mut OsRng);
            let shared = diffie_hellman(
                ephemeral.to_nonzero_scalar(),
                self.inner.p256_public.as_affine(),
            );
            let mut ss_t = [0u8; 32];
            ss_t.copy_from_slice(shared.raw_secret_bytes());
            let eph_pk = ephemeral.public_key();

            match &self.inner.kind {
                TagRecipientKind::P256Tag => {
                    let enc = p256_uncompressed(&eph_pk);
                    let ss = dhkem_p256_shared_secret(&ss_t, &enc, &self.inner.p256_public);
                    let ctx = HpkeContext::key_schedule_base(
                        KEM_DHKEM_P256_HKDF_SHA256,
                        &ss,
                        P256TAGV2_LABEL,
                    );
                    let body = ctx.seal(&[], file_key)?;
                    let tag = hpke_tag_v2_p256(&enc, &self.inner.p256_public);
                    Ok(vec![Stanza::new(
                        "p256tagv2",
                        vec![base64_strict::encode(&tag), base64_strict::encode(&enc)],
                        body,
                    )])
                }
                TagRecipientKind::MlKem768P256Tag => {
                    let ek_bytes = self.inner.mlkem_public.as_ref().unwrap();
                    let ek_enc: &Encoded<EncapsulationKey<MlKem768Params>> =
                        ek_bytes.as_slice().try_into().unwrap();
                    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(ek_enc);
                    let (ct_pq, ss_pq) = ek.encapsulate(&mut OsRng).unwrap();
                    let enc_t = p256_uncompressed(&eph_pk);
                    let ss = mlkem768_p256_shared_secret(
                        ss_pq.as_slice(),
                        &ss_t,
                        &enc_t,
                        &self.inner.p256_public,
                    );
                    let mut enc =
                        Vec::with_capacity(MLKEM_CIPHERTEXT_SIZE + UNCOMPRESSED_POINT_SIZE);
                    enc.extend_from_slice(ct_pq.as_slice());
                    enc.extend_from_slice(&enc_t);
                    let ctx = HpkeContext::key_schedule_base(
                        KEM_MLKEM768_P256,
                        &ss,
                        MLKEM768P256TAGV2_LABEL,
                    );
                    let body = ctx.seal(&[], file_key)?;
                    let tag = hpke_tag_v2_mlkem(&enc, ek_bytes, &self.inner.p256_public);
                    Ok(vec![Stanza::new(
                        "mlkem768p256tagv2",
                        vec![base64_strict::encode(&tag), base64_strict::encode(&enc)],
                        body,
                    )])
                }
                TagRecipientKind::PivP256 { .. } => unreachable!(),
            }
        }

        fn labels(&self) -> BTreeSet<String> {
            self.inner.labels()
        }

        fn encoded(&self) -> String {
            self.inner.encoded()
        }
    }

    #[test]
    fn decrypts_and_matches_p256tagv2_and_mlkem768p256tagv2() {
        let message = b"tagged v2 secret\n";
        let mine = TagIdentity::new(SoftwareTagKey::generate(true));
        let other = TagIdentity::new(SoftwareTagKey::generate(true));

        // Classic p256tagv2
        let classic_v2 = V2TestRecipient {
            inner: mine.classic_recipient(),
        };
        let ct_classic = encrypt(message, &[&classic_v2], false).unwrap();
        let hdr_classic = parse_header(&ct_classic).unwrap();
        assert_eq!(hdr_classic.stanzas[0].stanza_type, "p256tagv2");
        assert!(mine.classic_recipient().can_decrypt(&hdr_classic));
        assert!(mine
            .post_quantum_recipient()
            .unwrap()
            .can_decrypt(&hdr_classic));
        assert!(!other.classic_recipient().can_decrypt(&hdr_classic));
        assert_eq!(decrypt(&ct_classic, &[&mine]).unwrap(), message);
        assert!(matches!(
            decrypt(&ct_classic, &[&other]),
            Err(AgeError::NoIdentityMatch(_))
        ));

        // Hybrid mlkem768p256tagv2
        let pq_v2 = V2TestRecipient {
            inner: mine.post_quantum_recipient().unwrap(),
        };
        let ct_pq = encrypt(message, &[&pq_v2], false).unwrap();
        let hdr_pq = parse_header(&ct_pq).unwrap();
        assert_eq!(hdr_pq.stanzas[0].stanza_type, "mlkem768p256tagv2");
        assert!(mine.post_quantum_recipient().unwrap().can_decrypt(&hdr_pq));
        // Classic-only TagRecipient lacks the ML-KEM public key needed to compute v2 hybrid tags.
        assert!(!mine.classic_recipient().can_decrypt(&hdr_pq));
        assert!(!other.post_quantum_recipient().unwrap().can_decrypt(&hdr_pq));
        assert_eq!(decrypt(&ct_pq, &[&mine]).unwrap(), message);
        assert!(matches!(
            decrypt(&ct_pq, &[&other]),
            Err(AgeError::NoIdentityMatch(_))
        ));
    }
}
