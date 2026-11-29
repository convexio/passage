//! Binary QR payload and URL encoding/decoding (`https://passage.convexio.de/r#<b64u>`
//! and `passage://r#<b64u>`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ProtocolError, Result};

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const DEFAULT_RELAY_URL: &str = "https://passage.convexio.de";
pub const UNIVERSAL_LINK_PREFIX: &str = "https://passage.convexio.de/r#";
pub const CUSTOM_SCHEME_PREFIX: &str = "passage://r#";

pub const FIXED_HEADER_SIZE: usize = 67;
pub const MAX_RELAY_URL_LEN: usize = 512;
pub const MAX_QUERY_LEN: usize = 128;
pub const MAX_FIELD_LEN: usize = 64;

pub const FLAG_HAS_RELAY: u8 = 1 << 0;
pub const FLAG_HAS_QUERY: u8 = 1 << 1;
pub const FLAG_WANT_OTP: u8 = 1 << 2;
pub const FLAG_HAS_FIELD: u8 = 1 << 3;
const KNOWN_FLAGS_MASK: u8 = FLAG_HAS_RELAY | FLAG_HAS_QUERY | FLAG_WANT_OTP | FLAG_HAS_FIELD;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Ask = 0x01,
    Pair = 0x02,
}

impl Mode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::Ask),
            0x02 => Ok(Self::Pair),
            other => Err(ProtocolError::InvalidMode(other)),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded binary QR payload carried exclusively in the URL `#fragment`.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QrPayload {
    #[zeroize(skip)]
    pub version: u8,
    #[zeroize(skip)]
    pub mode: Mode,
    #[zeroize(skip)]
    pub sid: [u8; 16],
    #[zeroize(skip)]
    pub fp: [u8; 32],
    pub psk: [u8; 16],
    #[zeroize(skip)]
    pub want_otp: bool,
    #[zeroize(skip)]
    pub relay: Option<String>,
    #[zeroize(skip)]
    pub query: Option<String>,
    #[zeroize(skip)]
    pub field: Option<String>,
}

impl QrPayload {
    /// Effective relay base URL (defaults to `https://passage.convexio.de`).
    pub fn effective_relay_url(&self) -> &str {
        self.relay.as_deref().unwrap_or(DEFAULT_RELAY_URL)
    }

    /// Computes the flags byte for this payload.
    pub fn flags(&self) -> u8 {
        let mut f = 0u8;
        if self.relay.is_some() {
            f |= FLAG_HAS_RELAY;
        }
        if self.query.is_some() {
            f |= FLAG_HAS_QUERY;
        }
        if self.want_otp {
            f |= FLAG_WANT_OTP;
        }
        if self.field.is_some() {
            f |= FLAG_HAS_FIELD;
        }
        f
    }

    /// Encodes the binary QR payload (67-byte fixed header + optional length-prefixed UTF-8 TLVs).
    pub fn encode_binary(&self) -> Result<Vec<u8>> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if let Some(ref relay) = self.relay {
            if relay.is_empty() || relay.len() > MAX_RELAY_URL_LEN {
                return Err(ProtocolError::InvalidPayload(format!(
                    "relay URL length must be 1..={MAX_RELAY_URL_LEN}"
                )));
            }
        }
        if let Some(ref query) = self.query {
            if query.len() > MAX_QUERY_LEN {
                return Err(ProtocolError::InvalidPayload(format!(
                    "query exceeds {MAX_QUERY_LEN} bytes"
                )));
            }
        }
        if let Some(ref field) = self.field {
            if field.len() > MAX_FIELD_LEN {
                return Err(ProtocolError::InvalidPayload(format!(
                    "field exceeds {MAX_FIELD_LEN} bytes"
                )));
            }
        }

        let mut out = Vec::with_capacity(FIXED_HEADER_SIZE);
        out.push(self.version);
        out.push(self.mode.as_u8());
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&self.fp);
        out.extend_from_slice(&self.psk);
        out.push(self.flags());

        if let Some(ref relay) = self.relay {
            write_tlv_str(&mut out, relay);
        }
        if let Some(ref query) = self.query {
            write_tlv_str(&mut out, query);
        }
        if let Some(ref field) = self.field {
            write_tlv_str(&mut out, field);
        }
        Ok(out)
    }

    /// Decodes a binary QR payload.
    pub fn decode_binary(data: &[u8]) -> Result<Self> {
        if data.len() < FIXED_HEADER_SIZE {
            return Err(ProtocolError::InvalidPayload(format!(
                "payload too short: {} < {FIXED_HEADER_SIZE}",
                data.len()
            )));
        }
        let version = data[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let mode = Mode::from_u8(data[1])?;

        let mut sid = [0u8; 16];
        sid.copy_from_slice(&data[2..18]);
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&data[18..50]);
        let mut psk = [0u8; 16];
        psk.copy_from_slice(&data[50..66]);
        let flags = data[66];
        if (flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(ProtocolError::InvalidPayload(format!(
                "unknown reserved flag bits: 0x{flags:02x}"
            )));
        }

        let mut offset = FIXED_HEADER_SIZE;
        let relay = if (flags & FLAG_HAS_RELAY) != 0 {
            let s = read_tlv_str(data, &mut offset, MAX_RELAY_URL_LEN, "relay")?;
            if s.is_empty() {
                return Err(ProtocolError::InvalidPayload("empty relay URL".into()));
            }
            Some(s)
        } else {
            None
        };
        let query = if (flags & FLAG_HAS_QUERY) != 0 {
            Some(read_tlv_str(data, &mut offset, MAX_QUERY_LEN, "query")?)
        } else {
            None
        };
        let field = if (flags & FLAG_HAS_FIELD) != 0 {
            Some(read_tlv_str(data, &mut offset, MAX_FIELD_LEN, "field")?)
        } else {
            None
        };
        if offset != data.len() {
            return Err(ProtocolError::InvalidPayload(format!(
                "unexpected trailing bytes: {}",
                data.len() - offset
            )));
        }

        Ok(Self {
            version,
            mode,
            sid,
            fp,
            psk,
            want_otp: (flags & FLAG_WANT_OTP) != 0,
            relay,
            query,
            field,
        })
    }

    /// Formats the QR URL:
    /// - `https://passage.convexio.de/r#<b64u>` when using the default relay (`relay == None`)
    /// - `passage://r#<b64u>` when using a custom relay override (`relay == Some(...)`)
    pub fn to_url(&self) -> Result<String> {
        let bin = self.encode_binary()?;
        let b64 = URL_SAFE_NO_PAD.encode(&bin);
        let prefix = if self.relay.is_some() {
            CUSTOM_SCHEME_PREFIX
        } else {
            UNIVERSAL_LINK_PREFIX
        };
        Ok(format!("{prefix}{b64}"))
    }

    /// Parses either `https://passage.convexio.de/r#<b64u>` or `passage://r#<b64u>`.
    pub fn from_url(url: &str) -> Result<Self> {
        let trimmed = url.trim();
        let fragment = trimmed
            .strip_prefix(UNIVERSAL_LINK_PREFIX)
            .or_else(|| trimmed.strip_prefix(CUSTOM_SCHEME_PREFIX))
            .ok_or_else(|| {
                ProtocolError::InvalidUrl(
                    "URL must start with https://passage.convexio.de/r# or passage://r#".into(),
                )
            })?;
        if fragment.is_empty() {
            return Err(ProtocolError::InvalidUrl("empty URL fragment".into()));
        }
        let bin = URL_SAFE_NO_PAD
            .decode(fragment)
            .map_err(|e| ProtocolError::InvalidUrl(format!("invalid base64url fragment: {e}")))?;
        Self::decode_binary(&bin)
    }

    /// Computes AAD = `[version, mode] || sid[16] || fp[32]` (50 bytes).
    pub fn aad(&self) -> [u8; 50] {
        let mut aad = [0u8; 50];
        aad[0] = self.version;
        aad[1] = self.mode.as_u8();
        aad[2..18].copy_from_slice(&self.sid);
        aad[18..50].copy_from_slice(&self.fp);
        aad
    }
}

fn write_tlv_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_tlv_str(data: &[u8], offset: &mut usize, max_len: usize, name: &str) -> Result<String> {
    if *offset + 2 > data.len() {
        return Err(ProtocolError::InvalidPayload(format!(
            "truncated {name} length"
        )));
    }
    let len = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as usize;
    *offset += 2;
    if len > max_len {
        return Err(ProtocolError::InvalidPayload(format!(
            "{name} length {len} exceeds maximum {max_len}"
        )));
    }
    if *offset + len > data.len() {
        return Err(ProtocolError::InvalidPayload(format!(
            "truncated {name} value"
        )));
    }
    let s = std::str::from_utf8(&data[*offset..*offset + len])
        .map_err(|_| ProtocolError::InvalidPayload(format!("{name} is not valid UTF-8")))?
        .to_string();
    *offset += len;
    Ok(s)
}
