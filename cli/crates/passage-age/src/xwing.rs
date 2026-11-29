//! Post-quantum hybrid KEM **X-Wing** (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem`
//! / HPKE KEM ID `0x647a`) plus RFC 9180 HPKE Base (`0x00`) and PSK (`0x02`) single-shot APIs.
//!
//! Interoperates byte-for-byte with Go `filippo.io/age` (v1.3+), Apple CryptoKit
//! `XWingMLKEM768X25519` / `HPKE`, and `passage-protocol`.

use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{
    Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768,
    MlKem768Params, B32,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AgeError, Result};
use crate::hpke::{HpkeContext, KEM_XWING};

pub const SEED_SIZE: usize = 32;
pub const MLKEM_PUBLIC_KEY_SIZE: usize = 1184;
pub const MLKEM_CIPHERTEXT_SIZE: usize = 1088;
pub const X25519_KEY_SIZE: usize = 32;
pub const PUBLIC_KEY_SIZE: usize = MLKEM_PUBLIC_KEY_SIZE + X25519_KEY_SIZE; // 1216
pub const ENCAPSULATED_KEY_SIZE: usize = MLKEM_CIPHERTEXT_SIZE + X25519_KEY_SIZE; // 1120
pub const SHARED_SECRET_SIZE: usize = 32;

/// X-Wing domain separator label: `\.//^\` (6 bytes: `5c 2e 2f 2f 5e 5c`).
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

/// Validates FIPS 203 §7.2 ML-KEM-768 encapsulation key encoding:
/// all 3 * 256 = 768 12-bit coefficients in the first 1152 bytes must be < q = 3329.
pub(crate) fn validate_mlkem768_ek(bytes: &[u8]) -> Result<()> {
    if bytes.len() != MLKEM_PUBLIC_KEY_SIZE {
        return Err(AgeError::InvalidEncoding(
            "invalid ML-KEM-768 public key length".into(),
        ));
    }
    for chunk in bytes[..1152].chunks_exact(3) {
        let d1 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0f) << 8);
        let d2 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if d1 >= 3329 || d2 >= 3329 {
            return Err(AgeError::InvalidEncoding(
                "invalid ML-KEM-768 public key coefficient >= 3329".into(),
            ));
        }
    }
    Ok(())
}

/// X-Wing public key: `ek_M[1184] || pk_X[32]` (1,216 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    raw: [u8; PUBLIC_KEY_SIZE],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XWingPublicKey")
            .field("len", &self.raw.len())
            .finish()
    }
}

impl PublicKey {
    /// Parses and validates a 1,216-byte raw X-Wing public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(AgeError::InvalidEncoding(
                "malformed X-Wing public key: expected 1216 bytes".into(),
            ));
        }
        validate_mlkem768_ek(&bytes[..MLKEM_PUBLIC_KEY_SIZE])?;
        let mut raw = [0u8; PUBLIC_KEY_SIZE];
        raw.copy_from_slice(bytes);
        Ok(Self { raw })
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.raw
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.raw
    }

    fn mlkem_ek(&self) -> EncapsulationKey<MlKem768Params> {
        let enc: &Encoded<EncapsulationKey<MlKem768Params>> = self.raw[..MLKEM_PUBLIC_KEY_SIZE]
            .try_into()
            .expect("1184 bytes");
        EncapsulationKey::<MlKem768Params>::from_bytes(enc)
    }

    fn x25519_pk(&self) -> X25519PublicKey {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&self.raw[MLKEM_PUBLIC_KEY_SIZE..]);
        X25519PublicKey::from(arr)
    }

    /// Encapsulates a fresh 32-byte shared secret using OS randomness.
    /// Returns `(encapsulated_key[1120], shared_secret[32])`.
    pub fn encapsulate(&self) -> Result<([u8; ENCAPSULATED_KEY_SIZE], [u8; SHARED_SECRET_SIZE])> {
        let ek_m = self.mlkem_ek();
        let (ct_m, ss_m) = ek_m
            .encapsulate(&mut OsRng)
            .map_err(|_| AgeError::InvalidEncoding("ML-KEM encapsulation failed".into()))?;

        let mut sk_x_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut sk_x_bytes);
        let sk_x = X25519StaticSecret::from(sk_x_bytes);
        sk_x_bytes.zeroize();

        let pk_x = self.x25519_pk();
        let ct_x = X25519PublicKey::from(&sk_x);
        let ss_x = sk_x.diffie_hellman(&pk_x);
        if !ss_x.was_contributory() {
            return Err(AgeError::InvalidEncoding(
                "X-Wing X25519 low-order public key".into(),
            ));
        }

        let ss = combiner(ss_m.as_slice(), ss_x.as_bytes(), ct_x.as_bytes(), pk_x.as_bytes());

        let mut enc = [0u8; ENCAPSULATED_KEY_SIZE];
        enc[..MLKEM_CIPHERTEXT_SIZE].copy_from_slice(ct_m.as_slice());
        enc[MLKEM_CIPHERTEXT_SIZE..].copy_from_slice(ct_x.as_bytes());
        Ok((enc, ss))
    }

    /// Deterministic encapsulation using a 64-byte `eseed = m[32] || ek_x_priv[32]`,
    /// per `draft-connolly-cfrg-xwing-kem` `EncapsulateDerand`.
    /// Intended for deterministic test vectors.
    pub fn encapsulate_deterministic(
        &self,
        eseed: &[u8; 64],
    ) -> Result<([u8; ENCAPSULATED_KEY_SIZE], [u8; SHARED_SECRET_SIZE])> {
        let ek_m = self.mlkem_ek();
        let m: B32 = eseed[..32].try_into().expect("32 bytes");
        let (ct_m, ss_m) = ek_m
            .encapsulate_deterministic(&m)
            .map_err(|_| AgeError::InvalidEncoding("ML-KEM deterministic encap failed".into()))?;

        let mut sk_x_bytes = [0u8; 32];
        sk_x_bytes.copy_from_slice(&eseed[32..64]);
        let sk_x = X25519StaticSecret::from(sk_x_bytes);
        sk_x_bytes.zeroize();

        let pk_x = self.x25519_pk();
        let ct_x = X25519PublicKey::from(&sk_x);
        let ss_x = sk_x.diffie_hellman(&pk_x);
        if !ss_x.was_contributory() {
            return Err(AgeError::InvalidEncoding(
                "X-Wing X25519 low-order public key".into(),
            ));
        }

        let ss = combiner(ss_m.as_slice(), ss_x.as_bytes(), ct_x.as_bytes(), pk_x.as_bytes());

        let mut enc = [0u8; ENCAPSULATED_KEY_SIZE];
        enc[..MLKEM_CIPHERTEXT_SIZE].copy_from_slice(ct_m.as_slice());
        enc[MLKEM_CIPHERTEXT_SIZE..].copy_from_slice(ct_x.as_bytes());
        Ok((enc, ss))
    }
}

/// X-Wing private key, stored as a 32-byte seed and zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    seed: [u8; SEED_SIZE],
    #[zeroize(skip)]
    public_key: PublicKey,
}

impl SecretKey {
    /// Generates a fresh random X-Wing keypair.
    pub fn generate() -> Self {
        let mut seed = [0u8; SEED_SIZE];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// Derives an X-Wing keypair deterministically from a 32-byte seed.
    pub fn from_seed(seed: [u8; SEED_SIZE]) -> Self {
        let (_dk_m, ek_m, _sk_x, pk_x) = expand_seed(&seed);
        let mut raw = [0u8; PUBLIC_KEY_SIZE];
        raw[..MLKEM_PUBLIC_KEY_SIZE].copy_from_slice(ek_m.as_bytes().as_slice());
        raw[MLKEM_PUBLIC_KEY_SIZE..].copy_from_slice(pk_x.as_bytes());
        Self {
            seed,
            public_key: PublicKey { raw },
        }
    }

    pub fn seed(&self) -> &[u8; SEED_SIZE] {
        &self.seed
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Decapsulates a 1,120-byte X-Wing encapsulated key into a 32-byte shared secret.
    /// Rejects low-order X25519 shares (all-zero shared secret), matching age 1.3 and C2SP CCTV.
    pub fn decapsulate(&self, enc: &[u8]) -> Result<[u8; SHARED_SECRET_SIZE]> {
        if enc.len() != ENCAPSULATED_KEY_SIZE {
            return Err(AgeError::Header(
                "invalid X-Wing encapsulated key length".into(),
            ));
        }
        let (dk_m, _ek_m, sk_x, pk_x) = expand_seed(&self.seed);

        let ct_m: &Ciphertext<MlKem768> = enc[..MLKEM_CIPHERTEXT_SIZE]
            .try_into()
            .expect("1088 bytes");
        let ss_m = dk_m
            .decapsulate(ct_m)
            .map_err(|_| AgeError::Header("ML-KEM decapsulation failed".into()))?;

        let mut ct_x_bytes = [0u8; 32];
        ct_x_bytes.copy_from_slice(&enc[MLKEM_CIPHERTEXT_SIZE..]);
        let ct_x = X25519PublicKey::from(ct_x_bytes);
        let ss_x = sk_x.diffie_hellman(&ct_x);
        if !ss_x.was_contributory() {
            return Err(AgeError::Header("X-Wing X25519 low-order share".into()));
        }

        let ss = combiner(ss_m.as_slice(), ss_x.as_bytes(), ct_x.as_bytes(), pk_x.as_bytes());
        Ok(ss)
    }
}

fn expand_seed(
    seed: &[u8; SEED_SIZE],
) -> (
    DecapsulationKey<MlKem768Params>,
    EncapsulationKey<MlKem768Params>,
    X25519StaticSecret,
    X25519PublicKey,
) {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut expanded = [0u8; 96];
    reader.read(&mut expanded);

    let d: B32 = expanded[0..32].try_into().expect("32 bytes");
    let z: B32 = expanded[32..64].try_into().expect("32 bytes");
    let mut sk_x_bytes = [0u8; 32];
    sk_x_bytes.copy_from_slice(&expanded[64..96]);
    expanded.zeroize();

    let (dk_m, ek_m) = MlKem768::generate_deterministic(&d, &z);
    let sk_x = X25519StaticSecret::from(sk_x_bytes);
    sk_x_bytes.zeroize();
    let pk_x = X25519PublicKey::from(&sk_x);
    (dk_m, ek_m, sk_x, pk_x)
}

fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, XWING_LABEL);
    let out = h.finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&out);
    ss
}

/// Single-shot HPKE Mode Base (`0x00`) seal using X-Wing (`0x647a`) + HKDF-SHA256 + ChaCha20Poly1305.
/// Returns `(enc[1120], ciphertext)`.
pub fn hpke_seal_base(
    recipient_pk: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ENCAPSULATED_KEY_SIZE], Vec<u8>)> {
    let (enc, mut ss) = recipient_pk.encapsulate()?;
    let ctx = HpkeContext::key_schedule_base(KEM_XWING, &ss, info);
    ss.zeroize();
    let ct = ctx.seal(aad, plaintext)?;
    Ok((enc, ct))
}

/// Single-shot HPKE Mode Base (`0x00`) open using X-Wing (`0x647a`) + HKDF-SHA256 + ChaCha20Poly1305.
pub fn hpke_open_base(
    sk: &SecretKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let mut ss = sk.decapsulate(enc)?;
    let ctx = HpkeContext::key_schedule_base(KEM_XWING, &ss, info);
    ss.zeroize();
    ctx.open(aad, ciphertext)
}

/// Single-shot HPKE Mode PSK (`0x02`, RFC 9180 §5.1.2) seal using X-Wing (`0x647a`)
/// + HKDF-SHA256 + ChaCha20Poly1305. Returns `(enc[1120], ciphertext)`.
pub fn hpke_seal_psk(
    recipient_pk: &PublicKey,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ENCAPSULATED_KEY_SIZE], Vec<u8>)> {
    let (enc, mut ss) = recipient_pk.encapsulate()?;
    let ctx = HpkeContext::key_schedule_psk(KEM_XWING, &ss, info, psk, psk_id)?;
    ss.zeroize();
    let ct = ctx.seal(aad, plaintext)?;
    Ok((enc, ct))
}

/// Deterministic HPKE Mode PSK (`0x02`) seal using a 64-byte `eseed` (for test vectors).
pub fn hpke_seal_psk_deterministic(
    recipient_pk: &PublicKey,
    eseed: &[u8; 64],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ENCAPSULATED_KEY_SIZE], Vec<u8>)> {
    let (enc, mut ss) = recipient_pk.encapsulate_deterministic(eseed)?;
    let ctx = HpkeContext::key_schedule_psk(KEM_XWING, &ss, info, psk, psk_id)?;
    ss.zeroize();
    let ct = ctx.seal(aad, plaintext)?;
    Ok((enc, ct))
}

/// Single-shot HPKE Mode PSK (`0x02`, RFC 9180 §5.1.2) open using X-Wing (`0x647a`)
/// + HKDF-SHA256 + ChaCha20Poly1305.
pub fn hpke_open_psk(
    sk: &SecretKey,
    enc: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let mut ss = sk.decapsulate(enc)?;
    let ctx = HpkeContext::key_schedule_psk(KEM_XWING, &ss, info, psk, psk_id)?;
    ss.zeroize();
    ctx.open(aad, ciphertext)
}
