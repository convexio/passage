//! Runs all 147 vendored C2SP/CCTV age test vectors from
//! `PassageKit/Tests/AgeCryptoTests/testkit/`.

use std::fs;
use std::io::Read;
use std::path::PathBuf;

use flate2::read::ZlibDecoder;
use passage_age::{
    armor, decrypt_streaming, payload, AgeError, AgeIdentity, Header, HybridIdentity,
    ScryptIdentity, X25519Identity,
};
use sha2::{Digest, Sha256};

struct Vector {
    name: String,
    expect: String,
    payload_hash: Option<Vec<u8>>,
    file_key: Option<Vec<u8>>,
    identities: Vec<String>,
    passphrases: Vec<String>,
    armored: bool,
    file: Vec<u8>,
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn load_vectors() -> Vec<Vector> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../PassageKit/Tests/AgeCryptoTests/testkit");
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read testkit dir {}: {e}", dir.display()))
        .map(|e| e.unwrap())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            !name.ends_with(".txt") && e.file_type().unwrap().is_file()
        })
        .collect();
    entries.sort_by_key(|e| e.file_name());

    entries
        .into_iter()
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let contents = fs::read(entry.path()).unwrap();
            parse_vector(name, &contents)
        })
        .collect()
}

fn parse_vector(name: String, contents: &[u8]) -> Vector {
    let mut pos = 0usize;
    let mut expect = String::new();
    let mut payload_hash = None;
    let mut file_key = None;
    let mut identities = Vec::new();
    let mut passphrases = Vec::new();
    let mut armored = false;
    let mut compressed = false;

    loop {
        let nl = contents[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or_else(|| panic!("{name}: missing newline in metadata header"));
        let line = std::str::from_utf8(&contents[pos..pos + nl]).unwrap();
        pos += nl + 1;
        if line.is_empty() {
            break;
        }
        let (k, v) = match line.split_once(": ") {
            Some((k, v)) => (k, v),
            None => (line, ""),
        };
        match k {
            "expect" => expect = v.to_string(),
            "payload" => payload_hash = Some(hex_decode(v)),
            "file key" => file_key = Some(hex_decode(v)),
            "identity" => identities.push(v.to_string()),
            "passphrase" => passphrases.push(v.to_string()),
            "armored" => armored = true,
            "compressed" => compressed = true,
            "comment" => {}
            other => panic!("{name}: unknown vector key {other}"),
        }
    }

    let mut file = contents[pos..].to_vec();
    if compressed {
        let mut decoder = ZlibDecoder::new(&file[..]);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        file = out;
    }

    Vector {
        name,
        expect,
        payload_hash,
        file_key,
        identities,
        passphrases,
        armored,
        file,
    }
}

fn build_identities(v: &Vector) -> Vec<Box<dyn AgeIdentity>> {
    let mut ids: Vec<Box<dyn AgeIdentity>> = Vec::new();
    for s in &v.identities {
        if s.starts_with("AGE-SECRET-KEY-PQ-") {
            ids.push(Box::new(HybridIdentity::parse(s).unwrap()));
        } else {
            ids.push(Box::new(X25519Identity::parse(s).unwrap()));
        }
    }
    for p in &v.passphrases {
        ids.push(Box::new(ScryptIdentity::new(p).with_max_work_factor(20)));
    }
    ids
}

#[test]
fn all_147_cctv_test_vectors() {
    let vectors = load_vectors();
    assert_eq!(vectors.len(), 147, "expected all 147 CCTV test vectors");

    for v in &vectors {
        let ids = build_identities(v);
        let id_refs: Vec<&dyn AgeIdentity> = ids.iter().map(|b| b.as_ref()).collect();
        let mut out = Vec::new();

        let res: Result<(), AgeError> = (|| {
            let decoded_armor;
            let input: &[u8] = if v.armored {
                decoded_armor = armor::decode(&v.file)?;
                &decoded_armor
            } else {
                &v.file
            };
            decrypt_streaming(input, &id_refs, |chunk| out.extend_from_slice(chunk))
        })();

        let outcome = match res {
            Ok(()) => "success",
            Err(AgeError::Armor(_)) => "armor failure",
            Err(AgeError::HeaderMac) => "HMAC failure",
            Err(AgeError::NoIdentityMatch(_)) => "no match",
            Err(AgeError::Payload(_)) => "payload failure",
            Err(_) => "header failure",
        };
        assert_eq!(
            outcome, v.expect,
            "vector {}: expected '{}', got '{}' ({:?})",
            v.name, v.expect, outcome, res
        );

        if (outcome == "success" || outcome == "payload failure") && v.payload_hash.is_some() {
            let actual_hash = Sha256::digest(&out);
            assert_eq!(
                actual_hash.as_slice(),
                v.payload_hash.as_deref().unwrap(),
                "vector {}: payload hash mismatch",
                v.name
            );
        }
    }
}

#[test]
fn cctv_header_and_stream_round_trips() {
    let vectors = load_vectors();
    for v in vectors
        .iter()
        .filter(|v| !v.armored && v.expect != "header failure")
    {
        let (header, offset) = Header::parse(&v.file)
            .unwrap_or_else(|e| panic!("vector {}: header parse failed: {e}", v.name));
        let mut rebuilt = header.encoded();
        rebuilt.extend_from_slice(&v.file[offset..]);
        assert_eq!(rebuilt, v.file, "vector {}: header round-trip mismatch", v.name);

        if v.expect == "success" {
            if let Some(ref fk) = v.file_key {
                let payload_bytes = &v.file[offset..];
                let nonce = &payload_bytes[..16];
                let key = payload::payload_key(fk, nonce);
                let mut pt = Vec::new();
                payload::decrypt(&payload_bytes[16..], &key, |c| pt.extend_from_slice(c)).unwrap();
                assert_eq!(
                    payload::encrypt(&pt, &key),
                    &payload_bytes[16..],
                    "vector {}: STREAM round-trip mismatch",
                    v.name
                );
            }
        }
    }
}

#[test]
fn cctv_armor_round_trips() {
    let vectors = load_vectors();
    for v in vectors
        .iter()
        .filter(|v| v.armored && v.expect != "armor failure")
    {
        let payload_bytes = armor::decode(&v.file).unwrap();
        let normalized = String::from_utf8_lossy(&v.file)
            .replace("\r\n", "\n")
            .trim()
            .to_string()
            + "\n";
        let reencoded = String::from_utf8(armor::encode(&payload_bytes)).unwrap();
        assert_eq!(
            reencoded, normalized,
            "vector {}: armor round-trip mismatch",
            v.name
        );
    }
}
