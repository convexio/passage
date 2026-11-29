use crate::base64_strict;
use crate::error::{AgeError, Result};
use crate::header::{LineReader, BYTES_PER_LINE, COLUMNS_PER_LINE};

pub const HEADER_LINE: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
pub const FOOTER_LINE: &str = "-----END AGE ENCRYPTED FILE-----";
const MAX_WHITESPACE: usize = 1024;

fn is_armor_whitespace(b: u8) -> bool {
    matches!(b, 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D)
}

/// Encodes binary age data into strict PEM ASCII armor.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let b64 = base64_strict::encode_padded(data);
    let mut out = String::with_capacity(
        HEADER_LINE.len() + FOOTER_LINE.len() + b64.len() + b64.len() / COLUMNS_PER_LINE + 4,
    );
    out.push_str(HEADER_LINE);
    out.push('\n');
    let mut i = 0;
    while i < b64.len() {
        let end = (i + COLUMNS_PER_LINE).min(b64.len());
        out.push_str(&b64[i..end]);
        out.push('\n');
        i = end;
    }
    out.push_str(FOOTER_LINE);
    out.push('\n');
    out.into_bytes()
}

/// Returns true if `data` appears to be an ASCII-armored age file (allowing leading whitespace).
pub fn is_armored(data: &[u8]) -> bool {
    let prefix_len = data.len().min(MAX_WHITESPACE + HEADER_LINE.len());
    let prefix = &data[..prefix_len];
    let start = prefix
        .iter()
        .position(|&b| !is_armor_whitespace(b))
        .unwrap_or(prefix.len());
    prefix[start..].starts_with(HEADER_LINE.as_bytes())
}

/// Decodes strict PEM ASCII armor per https://c2sp.org/age#ascii-armor.
pub fn decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = LineReader::new(data);

    let next_line = |r: &mut LineReader<'_>| -> Result<Vec<u8>> {
        let mut line = if let Some(l) = r.read_line() {
            l[..l.len() - 1].to_vec()
        } else if r.remaining() > 0 {
            r.consume_all().to_vec()
        } else {
            return Err(AgeError::Armor("unexpected EOF".into()));
        };
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(line)
    };

    let check_trailing = |r: &LineReader<'_>| -> Result<()> {
        let rest = r.peek(r.remaining());
        if !rest.iter().all(|&b| is_armor_whitespace(b)) {
            return Err(AgeError::Armor("trailing data after armored file".into()));
        }
        if rest.len() >= MAX_WHITESPACE {
            return Err(AgeError::Armor("too much trailing whitespace".into()));
        }
        Ok(())
    };

    let mut skipped = 0usize;
    loop {
        let line = next_line(&mut reader)?;
        if line.iter().all(|&b| is_armor_whitespace(b)) {
            skipped += line.len() + 1;
            if skipped > MAX_WHITESPACE {
                return Err(AgeError::Armor("too much leading whitespace".into()));
            }
            continue;
        }
        if line != HEADER_LINE.as_bytes() {
            return Err(AgeError::Armor("invalid first line".into()));
        }
        break;
    }

    let mut out = Vec::new();
    loop {
        let line = next_line(&mut reader)?;
        if line == FOOTER_LINE.as_bytes() {
            check_trailing(&reader)?;
            return Ok(out);
        }
        if line.is_empty() {
            return Err(AgeError::Armor("empty line in armored data".into()));
        }
        if line.len() > COLUMNS_PER_LINE {
            return Err(AgeError::Armor("column limit exceeded".into()));
        }
        let chunk = base64_strict::decode_padded(&line)
            .ok_or_else(|| AgeError::Armor("invalid base64".into()))?;
        let chunk_len = chunk.len();
        out.extend_from_slice(&chunk);
        if chunk_len < BYTES_PER_LINE {
            let closing = next_line(&mut reader)?;
            if closing != FOOTER_LINE.as_bytes() {
                return Err(AgeError::Armor("invalid closing line".into()));
            }
            check_trailing(&reader)?;
            return Ok(out);
        }
    }
}
