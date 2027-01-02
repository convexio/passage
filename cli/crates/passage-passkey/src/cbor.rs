//! Minimal RFC 8949 / CTAP2 canonical CBOR encoder.
//!
//! Callers pass map entries already in CTAP2 canonical key order (or use [`canonical_map`],
//! which sorts encoded keys lexicographically by length then bytes per CTAP2 §6).

/// Encodes a CBOR major-type header (`major` in `0..=7`) with an unsigned integer argument.
pub fn head(major: u8, value: u64) -> Vec<u8> {
    let m = major << 5;
    if value < 24 {
        vec![m | (value as u8)]
    } else if value < 0x100 {
        vec![m | 24, value as u8]
    } else if value < 0x10000 {
        vec![m | 25, (value >> 8) as u8, value as u8]
    } else if value < 0x1_0000_0000 {
        let b = (value as u32).to_be_bytes();
        vec![m | 26, b[0], b[1], b[2], b[3]]
    } else {
        let b = value.to_be_bytes();
        vec![m | 27, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
    }
}

pub fn uint(v: u64) -> Vec<u8> {
    head(0, v)
}

pub fn int(v: i64) -> Vec<u8> {
    if v >= 0 { head(0, v as u64) } else { head(1, (-1_i128 - i128::from(v)) as u64) }
}

pub fn bytes(data: &[u8]) -> Vec<u8> {
    let mut out = head(2, data.len() as u64);
    out.extend_from_slice(data);
    out
}

pub fn text(s: &str) -> Vec<u8> {
    let mut out = head(3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

pub fn bool_val(v: bool) -> Vec<u8> {
    vec![if v { 0xF5 } else { 0xF4 }]
}

pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = head(4, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Encodes a CBOR map preserving caller-provided entry order.
pub fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

/// Encodes a CBOR map sorted in CTAP2 canonical key order:
/// 1. Major type ascending (encoded byte 0 high 3 bits),
/// 2. Shorter encoded key first,
/// 3. Lexicographical byte order for equal lengths.
pub fn canonical_map(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by(|(a, _), (b, _)| {
        let major_a = a.first().map(|x| x >> 5).unwrap_or(0);
        let major_b = b.first().map(|x| x >> 5).unwrap_or(0);
        major_a.cmp(&major_b).then_with(|| a.len().cmp(&b.len())).then_with(|| a.cmp(b))
    });
    map(&entries)
}
