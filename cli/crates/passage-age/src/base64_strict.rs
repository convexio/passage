use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine,
};

/// Canonical unpadded standard RFC 4648 base64 (rejects padding and non-zero trailing bits).
const UNPADDED: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(false),
);

/// Canonical padded standard RFC 4648 base64 (requires canonical padding and rejects non-zero trailing bits).
const PADDED: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(false),
);

pub fn encode(data: &[u8]) -> String {
    UNPADDED.encode(data)
}

pub fn decode(input: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    UNPADDED.decode(input.as_ref()).ok()
}

pub fn encode_padded(data: &[u8]) -> String {
    PADDED.encode(data)
}

pub fn decode_padded(input: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let bytes = input.as_ref();
    if bytes.len() % 4 != 0 {
        return None;
    }
    PADDED.decode(bytes).ok()
}
