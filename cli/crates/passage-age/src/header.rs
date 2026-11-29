use crate::base64_strict;
use crate::error::{AgeError, Result};

pub const INTRO: &[u8] = b"age-encryption.org/v1\n";
pub const COLUMNS_PER_LINE: usize = 64;
pub const BYTES_PER_LINE: usize = COLUMNS_PER_LINE / 4 * 3; // 48
pub const MAX_HEADER_BYTES: usize = 2 << 20;
pub const MAX_STANZAS: usize = 1024;
pub const MAX_STANZA_ARGS: usize = 128;

/// A recipient stanza: `-> type args...` followed by a canonical unpadded base64 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stanza {
    pub stanza_type: String,
    pub args: Vec<String>,
    pub body: Vec<u8>,
}

impl Stanza {
    pub fn new(stanza_type: impl Into<String>, args: Vec<String>, body: Vec<u8>) -> Self {
        Self {
            stanza_type: stanza_type.into(),
            args,
            body,
        }
    }

    /// Encodes this stanza in age wire format (used by both file headers and `age-plugin` stdio).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(self.stanza_type.as_bytes());
        for arg in &self.args {
            out.push(b' ');
            out.extend_from_slice(arg.as_bytes());
        }
        out.push(b'\n');

        let b64 = base64_strict::encode(&self.body);
        let b64_bytes = b64.as_bytes();
        let mut i = 0;
        // A stanza body ALWAYS ends with a line shorter than 64 columns (possibly empty).
        loop {
            let end = (i + COLUMNS_PER_LINE).min(b64_bytes.len());
            out.extend_from_slice(&b64_bytes[i..end]);
            out.push(b'\n');
            if end - i < COLUMNS_PER_LINE {
                break;
            }
            i = end;
        }
    }
}

/// The age v1 header. See https://c2sp.org/age#header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub stanzas: Vec<Stanza>,
    pub mac: [u8; 32],
}

impl Header {
    /// Encodes the header up to and including `---`, over which the header MAC is computed.
    pub fn encoded_without_mac(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(INTRO);
        for s in &self.stanzas {
            s.encode_into(&mut out);
        }
        out.extend_from_slice(b"---");
        out
    }

    /// Encodes the full header including the MAC line.
    pub fn encoded(&self) -> Vec<u8> {
        let mut out = self.encoded_without_mac();
        out.push(b' ');
        out.extend_from_slice(base64_strict::encode(&self.mac).as_bytes());
        out.push(b'\n');
        out
    }

    /// Parses a header from the start of `data`, returning `(header, payload_offset)`.
    pub fn parse(data: &[u8]) -> Result<(Header, usize)> {
        let limit = data.len().min(MAX_HEADER_BYTES + 1);
        let mut reader = LineReader::new(&data[..limit]);

        let intro = reader.read_line().ok_or_else(|| {
            AgeError::Header(if data.is_empty() {
                "file is empty".into()
            } else {
                "unexpected EOF reading intro".into()
            })
        })?;
        if intro != INTRO {
            return Err(AgeError::Header("unexpected intro".into()));
        }

        let mut stanzas = Vec::new();
        loop {
            if reader.remaining() < 3 {
                return Err(AgeError::Header("unexpected EOF".into()));
            }
            if reader.peek(3) == b"---" {
                let line = reader
                    .read_line()
                    .ok_or_else(|| AgeError::Header("unexpected EOF in closing line".into()))?;
                let (prefix, args) = split_args(line);
                let args = match (prefix, args) {
                    ("---", Some(a)) if a.len() == 1 => a,
                    _ => return Err(AgeError::Header("malformed closing line".into())),
                };
                let mac_bytes = base64_strict::decode(&args[0])
                    .filter(|b| b.len() == 32)
                    .ok_or_else(|| AgeError::Header("malformed MAC".into()))?;
                if stanzas.is_empty() {
                    return Err(AgeError::Header("no recipient stanzas".into()));
                }
                if reader.offset() > MAX_HEADER_BYTES {
                    return Err(AgeError::Header("header exceeds 2 MiB".into()));
                }
                let mut mac = [0u8; 32];
                mac.copy_from_slice(&mac_bytes);
                return Ok((Header { stanzas, mac }, reader.offset()));
            }
            if stanzas.len() >= MAX_STANZAS {
                return Err(AgeError::Header("too many recipient stanzas".into()));
            }
            stanzas.push(parse_stanza(&mut reader)?);
        }
    }
}

pub(crate) fn parse_stanza(reader: &mut LineReader<'_>) -> Result<Stanza> {
    let line = reader
        .read_line()
        .ok_or_else(|| AgeError::Header("unexpected EOF in stanza".into()))?;
    let (prefix, args) = split_args(line);
    let mut args = match (prefix, args) {
        ("->", Some(a)) if !a.is_empty() => a,
        _ => return Err(AgeError::Header("malformed stanza opening line".into())),
    };
    let stanza_type = args.remove(0);

    let mut body = Vec::new();
    loop {
        let line = reader
            .read_line()
            .ok_or_else(|| AgeError::Header("unexpected EOF in stanza body".into()))?;
        let line_no_nl = &line[..line.len() - 1];
        let chunk = base64_strict::decode(line_no_nl)
            .ok_or_else(|| AgeError::Header("malformed stanza body line".into()))?;
        if chunk.len() > BYTES_PER_LINE {
            return Err(AgeError::Header("stanza body line too long".into()));
        }
        let chunk_len = chunk.len();
        body.extend_from_slice(&chunk);
        if chunk_len < BYTES_PER_LINE {
            return Ok(Stanza {
                stanza_type,
                args,
                body,
            });
        }
    }
}

/// Splits `prefix arg arg...\n`. Returns `None` for args if any argument is empty,
/// contains bytes outside VCHAR (33..=126), or exceeds `MAX_STANZA_ARGS + 1`.
pub(crate) fn split_args(line: &[u8]) -> (&str, Option<Vec<String>>) {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    let Some(space) = l.iter().position(|&b| b == b' ') else {
        let prefix = std::str::from_utf8(l).unwrap_or("");
        return (prefix, None);
    };
    let prefix = match std::str::from_utf8(&l[..space]) {
        Ok(p) => p,
        Err(_) => return ("", None),
    };
    let parts: Vec<&[u8]> = l[space + 1..].split(|&b| b == b' ').collect();
    if parts.len() > MAX_STANZA_ARGS + 1 || !parts.iter().all(|p| is_valid_arg(p)) {
        return (prefix, None);
    }
    let args = parts
        .into_iter()
        .map(|p| String::from_utf8(p.to_vec()).expect("VCHAR is valid ASCII/UTF-8"))
        .collect();
    (prefix, Some(args))
}

pub fn is_valid_arg(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| (33..=126).contains(&b))
}

pub(crate) struct LineReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> LineReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    pub fn peek(&self, n: usize) -> &'a [u8] {
        let end = (self.offset + n).min(self.bytes.len());
        &self.bytes[self.offset..end]
    }

    pub fn consume_all(&mut self) -> &'a [u8] {
        let rest = &self.bytes[self.offset..];
        self.offset = self.bytes.len();
        rest
    }

    /// Returns the next line including its trailing `\n`, or `None` if no `\n` remains.
    pub fn read_line(&mut self) -> Option<&'a [u8]> {
        let rest = &self.bytes[self.offset..];
        let nl = rest.iter().position(|&b| b == b'\n')?;
        let line = &rest[..=nl];
        self.offset += nl + 1;
        Some(line)
    }
}
