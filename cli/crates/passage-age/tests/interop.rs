//! Unit & live interoperability tests against `age` (v1.3+), `age-keygen`, and `ssh-keygen`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use passage_age::{
    decrypt, encrypt, parse_header, parse_identities_file, parse_recipient, parse_recipients_file,
    AgeError, AgeIdentity, AgeRecipient, HybridIdentity, ScryptIdentity, ScryptRecipient,
    SoftwareTagKey, TagIdentity, TagRecipient, TagRecipientKind, X25519Identity,
};

fn has_bin(bin: &str, arg: &str) -> bool {
    Command::new(bin)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn run_cmd(bin: &str, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {bin}: {e}"));
    let mut stdin = child.stdin.take().unwrap();
    let input_owned = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input_owned);
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        out.status.success(),
        "{bin} {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "passage-age-test-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn interop_x25519_and_pq_with_age_cli() {
    if !has_bin("age", "--version") || !has_bin("age-keygen", "--version") {
        eprintln!("skipping age CLI interop test: `age`/`age-keygen` not found on PATH");
        return;
    }
    let message = b"hunter2\nurl: https://example.com\n";

    for post_quantum in [false, true] {
        let dir = temp_dir(if post_quantum { "pq" } else { "x25519" });
        let key_path = dir.join("key.txt");
        let key_str = key_path.to_str().unwrap();

        // 1. age-keygen -> age -e -> passage-age decrypt (binary + armored)
        if post_quantum {
            run_cmd("age-keygen", &["-pq", "-o", key_str], &[]);
        } else {
            run_cmd("age-keygen", &["-o", key_str], &[]);
        }
        let key_contents = fs::read_to_string(&key_path).unwrap();
        let identities = parse_identities_file(&key_contents).unwrap();
        let id_refs: Vec<&dyn AgeIdentity> = identities.iter().map(|b| b.as_ref()).collect();

        for armor_flag in [false, true] {
            let mut args = vec!["-e", "-i", key_str];
            if armor_flag {
                args.push("-a");
            }
            let ct = run_cmd("age", &args, message);
            let pt = decrypt(&ct, &id_refs).unwrap();
            assert_eq!(pt, message);
        }

        // 2. passage-age keygen + encrypt -> age -d (binary + armored)
        let rust_key_path = dir.join("rust-key.txt");
        let rust_key_str = rust_key_path.to_str().unwrap();
        let (encoded_id, recipient): (String, Box<dyn AgeRecipient>) = if post_quantum {
            let id = HybridIdentity::generate();
            (id.encoded(), Box::new(id.recipient()))
        } else {
            let id = X25519Identity::generate();
            (id.encoded(), Box::new(id.recipient()))
        };
        fs::write(&rust_key_path, format!("{encoded_id}\n")).unwrap();

        for armor_flag in [false, true] {
            let ct = encrypt(message, &[recipient.as_ref()], armor_flag).unwrap();
            let pt = run_cmd("age", &["-d", "-i", rust_key_str], &ct);
            assert_eq!(pt, message);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn interop_large_multichunk_stream() {
    if !has_bin("age", "--version") || !has_bin("age-keygen", "--version") {
        eprintln!("skipping age CLI interop test: `age`/`age-keygen` not found on PATH");
        return;
    }
    let dir = temp_dir("large");
    let key_path = dir.join("key.txt");
    let key_str = key_path.to_str().unwrap();
    run_cmd("age-keygen", &["-o", key_str], &[]);
    let key_contents = fs::read_to_string(&key_path).unwrap();
    let identities = parse_identities_file(&key_contents).unwrap();
    let id_refs: Vec<&dyn AgeIdentity> = identities.iter().map(|b| b.as_ref()).collect();

    let pub_out = run_cmd("age-keygen", &["-y", key_str], &[]);
    let recipient = parse_recipient(std::str::from_utf8(&pub_out).unwrap()).unwrap();

    let plaintext: Vec<u8> = (0..(5 * 65536 + 123)).map(|i| (i % 251) as u8).collect();
    let ct = encrypt(&plaintext, &[recipient.as_ref()], false).unwrap();
    assert_eq!(run_cmd("age", &["-d", "-i", key_str], &ct), plaintext);

    let ct2 = run_cmd("age", &["-e", "-i", key_str], &plaintext);
    assert_eq!(decrypt(&ct2, &id_refs).unwrap(), plaintext);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interop_tagged_recipients_with_age_cli() {
    let message = b"hardware tagged secret\n";
    let has_age = has_bin("age", "--version");

    // age v1.3.2 encrypts natively to age1tag1... and age1tagpq1...
    for post_quantum in [false, true] {
        let id = TagIdentity::new(SoftwareTagKey::generate(post_quantum));
        let recipient = if post_quantum {
            id.post_quantum_recipient().unwrap()
        } else {
            id.classic_recipient()
        };
        let parsed = TagRecipient::parse(&recipient.encoded()).unwrap();
        assert_eq!(parsed.encoded(), recipient.encoded());

        // age -e -> passage-age decrypt & tag matching (when `age` 1.3+ is available)
        if has_age {
            let ct_from_age = run_cmd("age", &["-e", "-r", &recipient.encoded()], message);
            let hdr = parse_header(&ct_from_age).unwrap();
            assert!(parsed.can_decrypt(&hdr));
            assert_eq!(decrypt(&ct_from_age, &[&id]).unwrap(), message);
        }

        // passage-age encrypt -> tag matching & decrypt
        let ct_from_rust = encrypt(message, &[&parsed], false).unwrap();
        let hdr2 = parse_header(&ct_from_rust).unwrap();
        assert_eq!(
            hdr2.stanzas[0].stanza_type,
            if post_quantum {
                "mlkem768p256tag"
            } else {
                "p256tag"
            }
        );
        assert!(parsed.can_decrypt(&hdr2));
        assert_eq!(decrypt(&ct_from_rust, &[&id]).unwrap(), message);
    }

    // piv-p256 (age1se1... and age1yubikey1...)
    for hrp in ["age1se", "age1yubikey"] {
        let id = TagIdentity::new(SoftwareTagKey::generate(false));
        let recipient = id.piv_recipient(hrp);
        let parsed = TagRecipient::parse(&recipient.encoded()).unwrap();
        assert_eq!(
            parsed.kind,
            TagRecipientKind::PivP256 {
                hrp: hrp.to_string()
            }
        );
        let ct = encrypt(message, &[&parsed], false).unwrap();
        let hdr = parse_header(&ct).unwrap();
        assert_eq!(hdr.stanzas[0].stanza_type, "piv-p256");
        assert!(id.classic_recipient().can_decrypt(&hdr));
        assert_eq!(decrypt(&ct, &[&id]).unwrap(), message);
    }
}

#[test]
fn interop_ssh_ed25519_and_rsa_both_directions() {
    if !has_bin("age", "--version") || !has_bin("ssh-keygen", "-V") {
        eprintln!("skipping SSH interop test: `age` or `ssh-keygen` not found on PATH");
        return;
    }
    let message = b"encrypted over ssh keys\n";

    for (tag, keygen_args) in [
        ("ed25519", vec!["-t", "ed25519"]),
        ("rsa", vec!["-t", "rsa", "-b", "3072"]),
    ] {
        let dir = temp_dir(&format!("ssh-{tag}"));
        let priv_path = dir.join("id");
        let pub_path = dir.join("id.pub");

        let mut args = keygen_args;
        args.extend(["-N", "", "-q", "-f", priv_path.to_str().unwrap(), "-C", "test@passage"]);
        run_cmd("ssh-keygen", &args, &[]);

        let pub_line = fs::read_to_string(&pub_path).unwrap();
        let priv_pem = fs::read_to_string(&priv_path).unwrap();

        // 1. passage-age encrypt -> age -d -i <ssh_priv>
        let recipient = parse_recipient(&pub_line).unwrap();
        let ct = encrypt(message, &[recipient.as_ref()], false).unwrap();
        let pt_from_age = run_cmd("age", &["-d", "-i", priv_path.to_str().unwrap()], &ct);
        assert_eq!(pt_from_age, message);

        // 2. age -e -R <ssh_pub> -> passage-age decrypt
        let ct_from_age = run_cmd("age", &["-e", "-R", pub_path.to_str().unwrap()], message);
        let identities = parse_identities_file(&priv_pem).unwrap();
        let id_refs: Vec<&dyn AgeIdentity> = identities.iter().map(|b| b.as_ref()).collect();
        assert_eq!(decrypt(&ct_from_age, &id_refs).unwrap(), message);

        // 3. passage-age encrypt -> passage-age decrypt
        assert_eq!(decrypt(&ct, &id_refs).unwrap(), message);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn scrypt_round_trip_and_sole_recipient_rule() {
    let message = b"passphrase protected secret\n";
    let recip = ScryptRecipient::new("correct-horse").with_work_factor(10).unwrap();
    let ct = encrypt(message, &[&recip], true).unwrap();

    let id = ScryptIdentity::new("correct-horse");
    assert_eq!(decrypt(&ct, &[&id]).unwrap(), message);

    let wrong = ScryptIdentity::new("wrong-horse");
    assert!(matches!(
        decrypt(&ct, &[&wrong]),
        Err(AgeError::NoIdentityMatch(_))
    ));

    // Scrypt cannot be combined with any other recipient!
    let x = X25519Identity::generate().recipient();
    assert!(matches!(
        encrypt(message, &[&recip, &x], false),
        Err(AgeError::IncompatibleRecipients(_))
    ));
}

#[test]
fn recipients_file_and_pq_classic_mixing_rules() {
    let classic = X25519Identity::generate();
    let pq = HybridIdentity::generate();
    let tag_classic = TagIdentity::new(SoftwareTagKey::generate(false));
    let tag_pq = TagIdentity::new(SoftwareTagKey::generate(true));

    // Parsing .age-recipients ignores comments and blank lines.
    let contents = format!(
        "# desktop\n{}\n\n  {}\n",
        classic.recipient().encoded(),
        tag_classic.classic_recipient().encoded()
    );
    let parsed = parse_recipients_file(&contents).unwrap();
    assert_eq!(parsed.len(), 2);

    // Classic + classic works
    let refs: Vec<&dyn AgeRecipient> = parsed.iter().map(|b| b.as_ref()).collect();
    let ct = encrypt(b"multi-classic", &refs, false).unwrap();
    assert_eq!(decrypt(&ct, &[&classic]).unwrap(), b"multi-classic");
    assert_eq!(decrypt(&ct, &[&tag_classic]).unwrap(), b"multi-classic");

    // PQ + PQ works (age1pq1... + age1tagpq1...)
    let pq_recip = pq.recipient();
    let tag_pq_recip = tag_pq.post_quantum_recipient().unwrap();
    let ct_pq = encrypt(b"multi-pq", &[&pq_recip, &tag_pq_recip], false).unwrap();
    assert_eq!(decrypt(&ct_pq, &[&pq]).unwrap(), b"multi-pq");
    assert_eq!(decrypt(&ct_pq, &[&tag_pq]).unwrap(), b"multi-pq");

    // Mixing PQ and classic fails
    assert!(matches!(
        encrypt(b"mixed", &[&classic.recipient(), &pq_recip], false),
        Err(AgeError::IncompatibleRecipients(_))
    ));
    assert!(matches!(
        encrypt(
            b"mixed-tag",
            &[&tag_classic.classic_recipient(), &tag_pq_recip],
            false
        ),
        Err(AgeError::IncompatibleRecipients(_))
    ));
}
