use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Checksum, Hrp};

use crate::error::{AgeError, Result};

/// BIP-173 Bech32 without the 90-character length cap (needed for age PQ recipients).
struct AgeBech32;

impl Checksum for AgeBech32 {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32::TARGET_RESIDUE;
}

/// Encodes `data` with the given human-readable part.
/// If `hrp` is uppercase (contains uppercase letters and no lowercase letters),
/// the entire encoded string is uppercase (matching age secret key / plugin identity format).
pub fn encode(hrp: &str, data: &[u8]) -> Result<String> {
    let parsed_hrp = Hrp::parse(hrp)
        .map_err(|e| AgeError::InvalidEncoding(format!("bech32 invalid hrp: {e}")))?;
    let is_upper = hrp == hrp.to_ascii_uppercase() && hrp != hrp.to_ascii_lowercase();
    let encoded = if is_upper {
        bech32::encode_upper::<AgeBech32>(parsed_hrp, data)
    } else {
        bech32::encode_lower::<AgeBech32>(parsed_hrp, data)
    }
    .map_err(|e| AgeError::InvalidEncoding(format!("bech32 encode error: {e}")))?;
    Ok(encoded)
}

/// Decodes a Bech32 string without the 90-character limit.
/// Preserves the original case of the HRP so callers can distinguish
/// lowercase `age1...` recipients from uppercase `AGE-SECRET-KEY-1...` identities.
pub fn decode(s: &str) -> Result<(String, Vec<u8>)> {
    let bytes = s.as_bytes();
    if !bytes.iter().all(|&b| (33..=126).contains(&b)) {
        return Err(AgeError::InvalidEncoding(
            "bech32: invalid character".into(),
        ));
    }
    let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
    let has_upper = bytes.iter().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(AgeError::InvalidEncoding("bech32: mixed case".into()));
    }

    let checked = CheckedHrpstring::new::<AgeBech32>(s)
        .map_err(|e| AgeError::InvalidEncoding(format!("bech32: {e}")))?;

    // Strict 5-to-8 bit conversion rejecting non-zero padding or >= 5 leftover bits.
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for fe in checked.fe32_iter::<std::vec::IntoIter<u8>>() {
        acc = (acc << 5) | u32::from(fe.to_u8());
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) {
        return Err(AgeError::InvalidEncoding(
            "bech32: invalid data padding".into(),
        ));
    }

    let sep = s
        .rfind('1')
        .ok_or_else(|| AgeError::InvalidEncoding("bech32: missing separator".into()))?;
    let hrp_original_case = s[..sep].to_string();
    Ok((hrp_original_case, out))
}
