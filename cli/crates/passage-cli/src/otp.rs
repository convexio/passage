//! One-Time Password generator (RFC 4226 HOTP, RFC 6238 TOTP, and Steam Guard),
//! matching `PassageKit/Sources/PassStore/OTP.swift`.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpKind {
    Totp { period: u64 },
    Hotp { counter: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Otp {
    pub kind: OtpKind,
    pub secret: Vec<u8>,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub steam: bool,
}

impl Otp {
    pub fn new(
        kind: OtpKind,
        secret: Vec<u8>,
        algorithm: OtpAlgorithm,
        digits: u32,
        steam: bool,
    ) -> Self {
        let kind = match kind {
            OtpKind::Totp { period } if !(1..=86_400).contains(&period) => {
                OtpKind::Totp { period: 30 }
            }
            other => other,
        };
        let digits = if (1..=10).contains(&digits) {
            digits
        } else {
            6
        };
        Self {
            kind,
            secret,
            algorithm,
            digits,
            steam,
        }
    }

    /// Parses an `otpauth://` URI (totp, hotp, steam).
    pub fn from_uri(uri: &str) -> Option<Self> {
        let parsed = Url::parse(uri.trim()).ok()?;
        if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
            return None;
        }
        let otp_type = parsed.host_str()?.to_ascii_lowercase();
        let mut q: HashMap<String, String> = HashMap::new();
        for (k, v) in parsed.query_pairs() {
            q.insert(k.to_ascii_lowercase(), v.into_owned());
        }
        let secret = decode_base32(q.get("secret")?)?;
        if secret.is_empty() {
            return None;
        }

        let steam = otp_type == "steam"
            || q.get("encoder")
                .map(|v| v.eq_ignore_ascii_case("steam"))
                .unwrap_or(false);

        let kind = match otp_type.as_str() {
            "totp" | "steam" => {
                let period = q
                    .get("period")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(30);
                OtpKind::Totp { period }
            }
            "hotp" => {
                let counter = q.get("counter")?.parse::<u64>().ok()?;
                OtpKind::Hotp { counter }
            }
            _ => return None,
        };

        let algorithm = q
            .get("algorithm")
            .and_then(|v| OtpAlgorithm::parse(v))
            .unwrap_or(OtpAlgorithm::Sha1);
        let digits = if steam {
            5
        } else {
            q.get("digits")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(6)
        };

        Some(Self::new(kind, secret, algorithm, digits, steam))
    }

    /// Parses passforios-style `otp_*` key-value fields (lowercased keys).
    pub fn from_fields(fields: &HashMap<String, String>) -> Option<Self> {
        let secret = decode_base32(fields.get("otp_secret")?)?;
        if secret.is_empty() {
            return None;
        }
        let otp_type = fields
            .get("otp_type")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "totp".to_string());
        let kind = match otp_type.as_str() {
            "totp" => {
                let period = fields
                    .get("otp_period")
                    .and_then(|v| v.parse::<f64>().ok())
                    .filter(|&p| p.is_finite() && (1.0..=86_400.0).contains(&p))
                    .map(|p| p as u64)
                    .unwrap_or(30);
                OtpKind::Totp { period }
            }
            "hotp" => {
                let counter = fields.get("otp_counter")?.parse::<u64>().ok()?;
                OtpKind::Hotp { counter }
            }
            _ => return None,
        };
        let steam = fields
            .get("otp_representation")
            .map(|v| v.eq_ignore_ascii_case("steamguard"))
            .unwrap_or(false);
        let algorithm = fields
            .get("otp_algorithm")
            .and_then(|v| OtpAlgorithm::parse(v))
            .unwrap_or(OtpAlgorithm::Sha1);
        let digits = if steam {
            5
        } else {
            fields
                .get("otp_digits")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(6)
        };
        Some(Self::new(kind, secret, algorithm, digits, steam))
    }

    /// Extracts an OTP generator from a decrypted password entry (prefers `otpauth://` URI,
    /// then falls back to `otp_secret:` key-value fields).
    pub fn parse_entry(entry_text: &str) -> Option<Self> {
        let mut fields: HashMap<String, String> = HashMap::new();
        for line in entry_text.lines() {
            let trimmed = line.trim();
            if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
                if let Some(otp) = Self::from_uri(trimmed) {
                    return Some(otp);
                }
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if val.to_ascii_lowercase().starts_with("otpauth://") {
                    if let Some(otp) = Self::from_uri(val) {
                        return Some(otp);
                    }
                }
                if key.starts_with("otp_") {
                    fields.insert(key, val.to_string());
                }
            }
        }
        Self::from_fields(&fields)
    }

    /// Generates the current code for `SystemTime::now()`.
    pub fn code_now(&self) -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.code_at_unix(secs)
    }

    /// Generates the code at Unix timestamp `unix_secs`.
    pub fn code_at_unix(&self, unix_secs: u64) -> String {
        match self.kind {
            OtpKind::Totp { period } => self.code_for_counter(unix_secs / period.max(1)),
            OtpKind::Hotp { counter } => self.code_for_counter(counter),
        }
    }

    /// Generates the RFC 4226 / Steam Guard code for an explicit counter value.
    pub fn code_for_counter(&self, counter: u64) -> String {
        let msg = counter.to_be_bytes();
        let mac: Vec<u8> = match self.algorithm {
            OtpAlgorithm::Sha1 => {
                let mut m = Hmac::<Sha1>::new_from_slice(&self.secret).expect("valid hmac key");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            OtpAlgorithm::Sha256 => {
                let mut m = Hmac::<Sha256>::new_from_slice(&self.secret).expect("valid hmac key");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            OtpAlgorithm::Sha512 => {
                let mut m = Hmac::<Sha512>::new_from_slice(&self.secret).expect("valid hmac key");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
        };

        let offset = (mac[mac.len() - 1] & 0x0f) as usize;
        let mut value = ((u32::from(mac[offset] & 0x7f)) << 24)
            | (u32::from(mac[offset + 1]) << 16)
            | (u32::from(mac[offset + 2]) << 8)
            | u32::from(mac[offset + 3]);

        if self.steam {
            let mut out = String::with_capacity(5);
            for _ in 0..5 {
                let idx = (value % 26) as usize;
                out.push(STEAM_ALPHABET[idx] as char);
                value /= 26;
            }
            return out;
        }

        let mut modulus: u64 = 1;
        for _ in 0..self.digits.min(9) {
            modulus *= 10;
        }
        let num = u64::from(value) % modulus;
        format!("{num:0width$}", width = self.digits as usize)
    }
}

/// Lenient RFC 4648 Base32 decoder (ignores case, spaces, dashes, and `=` padding).
fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for b in input.bytes() {
        if matches!(b, b' ' | b'-' | b'=' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u64::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u64::from(b - b'2' + 26),
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1u64 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vector() {
        // RFC 6238 test secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let uri = "otpauth://totp/Test:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";
        let otp = Otp::from_uri(uri).unwrap();
        assert_eq!(otp.code_at_unix(59), "94287082");
        assert_eq!(otp.code_at_unix(1111111109), "07081804");
        assert_eq!(otp.code_at_unix(1234567890), "89005924");
    }

    #[test]
    fn parses_otp_fields_and_uri_in_entry() {
        let entry = "super-secret\nusername: alice\notp_secret: JBSWY3DPEHPK3PXP\notp_digits: 6\n";
        let otp = Otp::parse_entry(entry).unwrap();
        assert_eq!(otp.code_at_unix(0).len(), 6);

        let entry2 = "pw\notpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP\n";
        let otp2 = Otp::parse_entry(entry2).unwrap();
        assert_eq!(
            otp.code_at_unix(1_700_000_000),
            otp2.code_at_unix(1_700_000_000)
        );
    }
}
