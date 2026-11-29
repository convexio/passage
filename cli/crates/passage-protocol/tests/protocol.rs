use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passage_age::xwing;
use passage_protocol::{
    compute_sas, decrypt_cli_meta, decrypt_cli_meta_bytes, derive_write_token, encrypt_cli_meta,
    encrypt_cli_meta_bytes, open_reply_bytes, public_key_fingerprint, seal_reply_bytes,
    seal_reply_bytes_deterministic, seal_reply_json, token_hash, AskReply, CliMeta, CliSession,
    Mode, PairAction, PairReply, ProtocolError, QrPayload, SessionOptions, CUSTOM_SCHEME_PREFIX,
    DEFAULT_RELAY_URL, FIXED_HEADER_SIZE, PROTOCOL_VERSION, UNIVERSAL_LINK_PREFIX,
};
use serde::{Deserialize, Serialize};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn qr_binary_and_url_round_trips() {
    // 1. Minimal ask payload (default relay -> https://passage.convexio.de/r#...)
    let minimal = QrPayload {
        version: PROTOCOL_VERSION,
        mode: Mode::Ask,
        sid: [0x11; 16],
        fp: [0x22; 32],
        psk: [0x33; 16],
        want_otp: false,
        relay: None,
        query: None,
        field: None,
    };
    let bin = minimal.encode_binary().unwrap();
    assert_eq!(bin.len(), FIXED_HEADER_SIZE);
    let url = minimal.to_url().unwrap();
    assert!(url.starts_with(UNIVERSAL_LINK_PREFIX));
    assert_eq!(QrPayload::from_url(&url).unwrap(), minimal);
    assert_eq!(minimal.effective_relay_url(), DEFAULT_RELAY_URL);

    // 2. Full ask payload with custom relay -> passage://r#...
    let full = QrPayload {
        version: PROTOCOL_VERSION,
        mode: Mode::Ask,
        sid: [0xaa; 16],
        fp: [0xbb; 32],
        psk: [0xcc; 16],
        want_otp: true,
        relay: Some("https://relay.internal.example".to_string()),
        query: Some("github/token".to_string()),
        field: Some("api_key".to_string()),
    };
    let full_url = full.to_url().unwrap();
    assert!(full_url.starts_with(CUSTOM_SCHEME_PREFIX));
    let decoded = QrPayload::from_url(&full_url).unwrap();
    assert_eq!(decoded, full);
    assert_eq!(decoded.effective_relay_url(), "https://relay.internal.example");

    // 3. Error validation
    let mut bad_ver = bin.clone();
    bad_ver[0] = 2;
    assert!(matches!(
        QrPayload::decode_binary(&bad_ver),
        Err(ProtocolError::UnsupportedVersion(2))
    ));

    let mut bad_mode = bin.clone();
    bad_mode[1] = 0x99;
    assert!(matches!(
        QrPayload::decode_binary(&bad_mode),
        Err(ProtocolError::InvalidMode(0x99))
    ));

    let mut bad_flags = bin.clone();
    bad_flags[66] = 0x80;
    assert!(matches!(
        QrPayload::decode_binary(&bad_flags),
        Err(ProtocolError::InvalidPayload(_))
    ));

    let mut trailing = bin.clone();
    trailing.push(0x00);
    assert!(matches!(
        QrPayload::decode_binary(&trailing),
        Err(ProtocolError::InvalidPayload(_))
    ));
}

#[test]
fn full_ask_and_pair_e2ee_round_trips() {
    // --- ASK flow ---
    let session = CliSession::create(
        Mode::Ask,
        SessionOptions {
            want_otp: false,
            relay: None,
            query: Some("github/personal".to_string()),
            field: None,
        },
    );
    assert_eq!(session.sas().len(), 7);
    assert_eq!(&session.sas()[3..4], "-");

    let qr_url = session.qr_url().unwrap();
    let app_qr = QrPayload::from_url(&qr_url).unwrap();
    assert_eq!(
        compute_sas(&app_qr.sid, &app_qr.fp, &app_qr.psk),
        session.sas()
    );
    assert_eq!(
        token_hash(&derive_write_token(&app_qr.psk, &app_qr.sid)),
        *session.wtok_hash()
    );

    let reply = AskReply::Ok {
        secret: "s3cr3t-pass!".to_string(),
        kind: "password".to_string(),
        entry: "github/personal".to_string(),
    };
    let wire = seal_reply_json(session.pk_cli(), &app_qr, &reply).unwrap();
    let opened: AskReply = session.open_reply_json(&wire).unwrap();
    assert_eq!(opened, reply);

    // Cancelled ask reply
    let cancel_wire = seal_reply_json(session.pk_cli(), &app_qr, &AskReply::Cancelled).unwrap();
    let opened_cancel: AskReply = session.open_reply_json(&cancel_wire).unwrap();
    assert_eq!(opened_cancel, AskReply::Cancelled);

    // --- PAIR flow (with cli_meta + Flow A & Flow B) ---
    let pair_session = CliSession::create(Mode::Pair, SessionOptions::default());
    let meta = CliMeta {
        hostname: "macbook-pro".to_string(),
        has_store: true,
        store_mode: Some("pq".to_string()),
        git_remote: Some("git@github.com:user/passwords.git".to_string()),
        candidate_pq: Some("age1pq1example".to_string()),
        candidate_classic: Some("age1example".to_string()),
    };
    let req = pair_session.build_create_request(Some(&meta)).unwrap();
    let ct_meta = URL_SAFE_NO_PAD
        .decode(req.cli_meta.as_ref().unwrap())
        .unwrap();
    let app_pair_qr = QrPayload::from_url(&pair_session.qr_url().unwrap()).unwrap();
    assert_eq!(decrypt_cli_meta(&app_pair_qr, &ct_meta).unwrap(), meta);

    let flow_a = PairReply::Ok(PairAction::AddPhoneRecipient {
        device_name: "Gordon's iPhone".to_string(),
        recipient: "age1tagpq1abc".to_string(),
        recipient_pq: Some("age1tagpq1abc".to_string()),
        recipient_classic: Some("age1tag1def".to_string()),
    });
    let flow_a_json = serde_json::to_string(&flow_a).unwrap();
    assert!(flow_a_json.contains(r#""status":"ok""#));
    assert!(flow_a_json.contains(r#""action":"add_phone_recipient""#));
    let wire_a = seal_reply_json(pair_session.pk_cli(), &app_pair_qr, &flow_a).unwrap();
    let opened_a: PairReply = pair_session.open_reply_json(&wire_a).unwrap();
    assert_eq!(opened_a, flow_a);

    let flow_b = PairReply::Ok(PairAction::AddedToPhoneStore {
        device_name: "Gordon's iPhone".to_string(),
        store_mode: "pq".to_string(),
        git_remote: "git@github.com:user/passwords.git".to_string(),
        branch: "main".to_string(),
        reencrypted: 42,
    });
    let wire_b = seal_reply_json(pair_session.pk_cli(), &app_pair_qr, &flow_b).unwrap();
    let opened_b: PairReply = pair_session.open_reply_json(&wire_b).unwrap();
    assert_eq!(opened_b, flow_b);
}

#[test]
fn mitm_fingerprint_and_tamper_detection() {
    let session = CliSession::create(Mode::Ask, SessionOptions::default());
    let app_qr = QrPayload::from_url(&session.qr_url().unwrap()).unwrap();

    // Attacker swaps pk_cli on relay
    let attacker = xwing::SecretKey::generate();
    assert!(matches!(
        seal_reply_bytes(attacker.public_key().as_bytes(), &app_qr, b"secret"),
        Err(ProtocolError::FingerprintMismatch)
    ));

    // Tampered reply ciphertext fails AEAD
    let mut wire = seal_reply_bytes(session.pk_cli(), &app_qr, b"secret").unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 0x01;
    assert!(session.open_reply_raw(&wire).is_err());

    // Tampered cli_meta ciphertext fails AEAD
    let meta = CliMeta {
        hostname: "host".to_string(),
        has_store: false,
        store_mode: None,
        git_remote: None,
        candidate_pq: None,
        candidate_classic: None,
    };
    let mut ct = encrypt_cli_meta(&app_qr, &meta).unwrap();
    ct[0] ^= 0x01;
    assert!(decrypt_cli_meta(&app_qr, &ct).is_err());
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestVectorFixture {
    description: String,
    vectors: Vec<ProtocolTestVector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ProtocolTestVector {
    name: String,
    version: u8,
    mode: u8,
    xwing_seed_hex: String,
    eseed_hex: String,
    sid_hex: String,
    psk_hex: String,
    rtok_hex: String,
    want_otp: bool,
    relay: Option<String>,
    query: Option<String>,
    field: Option<String>,
    pk_cli_b64u: String,
    fp_hex: String,
    wtok_hex: String,
    wtok_hash_hex: String,
    rtok_hash_hex: String,
    sas: String,
    qr_binary_hex: String,
    qr_url: String,
    aad_hex: String,
    cli_meta_json: Option<String>,
    cli_meta_ct_b64u: Option<String>,
    reply_json: String,
    reply_wire_b64u: String,
}

fn generate_fixture() -> TestVectorFixture {
    // Vector 1: `ask` mode (default relay, query + want_otp=false)
    let v1 = build_vector(
        "ask_v1",
        Mode::Ask,
        [0x01; 32],
        [0x02; 64],
        [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
            0x2e, 0x2f,
        ],
        [0x30; 32],
        SessionOptions {
            want_otp: false,
            relay: None,
            query: Some("github/token".to_string()),
            field: None,
        },
        None,
        r#"{"status":"ok","secret":"hunter2","kind":"password","entry":"github/token"}"#,
    );

    // Vector 2: `pair` mode (custom relay, cli_meta + Flow A reply)
    let v2 = build_vector(
        "pair_v1_custom_relay",
        Mode::Pair,
        [0x41; 32],
        [0x42; 64],
        [
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d,
            0x5e, 0x5f,
        ],
        [
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f,
        ],
        [0x70; 32],
        SessionOptions {
            want_otp: false,
            relay: Some("https://relay.example.com".to_string()),
            query: None,
            field: None,
        },
        Some(
            r#"{"hostname":"macbook-pro","has_store":true,"store_mode":"pq","git_remote":"git@github.com:user/passwords.git","candidate_pq":"age1pq1example","candidate_classic":"age1example"}"#,
        ),
        r#"{"status":"ok","action":"add_phone_recipient","device_name":"Gordon's iPhone","recipient":"age1tagpq1example","recipient_pq":"age1tagpq1example","recipient_classic":"age1tag1example"}"#,
    );

    // Vector 3: `ask` mode with `want_otp = true` and `field = "totp"`
    let v3 = build_vector(
        "ask_v1_otp_field",
        Mode::Ask,
        [0x81; 32],
        [0x82; 64],
        [0x90; 16],
        [0xa0; 16],
        [0xb0; 32],
        SessionOptions {
            want_otp: true,
            relay: None,
            query: Some("aws/prod".to_string()),
            field: Some("totp".to_string()),
        },
        Some(r#"{"hostname":"linux-dev","has_store":false}"#),
        r#"{"status":"ok","secret":"482910","kind":"otp","entry":"aws/prod"}"#,
    );

    TestVectorFixture {
        description: "Deterministic cross-language test vectors for Passage Remote Transfer v1 (Rust passage-protocol <-> Swift PassageKit/RemoteTransfer)".to_string(),
        vectors: vec![v1, v2, v3],
    }
}

#[allow(clippy::too_many_arguments)]
fn build_vector(
    name: &str,
    mode: Mode,
    xwing_seed: [u8; 32],
    eseed: [u8; 64],
    sid: [u8; 16],
    psk: [u8; 16],
    rtok: [u8; 32],
    options: SessionOptions,
    cli_meta_json: Option<&str>,
    reply_json: &str,
) -> ProtocolTestVector {
    let session = CliSession::from_deterministic_inputs(
        mode,
        xwing_seed,
        sid,
        psk,
        rtok,
        options.clone(),
    );
    let qr_binary = session.qr.encode_binary().unwrap();
    let qr_url = session.qr.to_url().unwrap();
    let aad = session.qr.aad();

    let cli_meta_ct_b64u = cli_meta_json.map(|json| {
        let ct = encrypt_cli_meta_bytes(&session.qr, json.as_bytes()).unwrap();
        URL_SAFE_NO_PAD.encode(&ct)
    });

    let reply_wire = seal_reply_bytes_deterministic(
        session.pk_cli(),
        &eseed,
        &session.qr,
        reply_json.as_bytes(),
    )
    .unwrap();

    ProtocolTestVector {
        name: name.to_string(),
        version: session.qr.version,
        mode: session.qr.mode.as_u8(),
        xwing_seed_hex: hex_encode(&xwing_seed),
        eseed_hex: hex_encode(&eseed),
        sid_hex: hex_encode(&sid),
        psk_hex: hex_encode(&psk),
        rtok_hex: hex_encode(&rtok),
        want_otp: session.qr.want_otp,
        relay: session.qr.relay.clone(),
        query: session.qr.query.clone(),
        field: session.qr.field.clone(),
        pk_cli_b64u: session.pk_cli_b64u(),
        fp_hex: hex_encode(&session.qr.fp),
        wtok_hex: hex_encode(session.wtok()),
        wtok_hash_hex: hex_encode(session.wtok_hash()),
        rtok_hash_hex: hex_encode(session.rtok_hash()),
        sas: session.sas().to_string(),
        qr_binary_hex: hex_encode(&qr_binary),
        qr_url,
        aad_hex: hex_encode(&aad),
        cli_meta_json: cli_meta_json.map(str::to_string),
        cli_meta_ct_b64u,
        reply_json: reply_json.to_string(),
        reply_wire_b64u: URL_SAFE_NO_PAD.encode(&reply_wire),
    }
}

#[test]
fn deterministic_v1_test_vector_fixture() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("test-vectors/v1.json");
    let expected = generate_fixture();

    if std::env::var_os("UPDATE_VECTORS").is_some() || !fixture_path.exists() {
        fs::create_dir_all(fixture_path.parent().unwrap()).unwrap();
        let json = serde_json::to_string_pretty(&expected).unwrap() + "\n";
        fs::write(&fixture_path, json).unwrap();
    }

    let on_disk_str = fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    let on_disk: TestVectorFixture = serde_json::from_str(&on_disk_str).unwrap();
    assert_eq!(
        on_disk, expected,
        "test-vectors/v1.json diverged from deterministic generator!"
    );

    // Independently verify every vector in the fixture from scratch (decoding QR URL,
    // checking fp, wtok, sas, decrypting cli_meta, decrypting HPKE PSK reply).
    for v in &on_disk.vectors {
        let qr = QrPayload::from_url(&v.qr_url).unwrap();
        assert_eq!(qr.version, v.version);
        assert_eq!(qr.mode.as_u8(), v.mode);
        assert_eq!(hex_encode(&qr.sid), v.sid_hex);
        assert_eq!(hex_encode(&qr.fp), v.fp_hex);
        assert_eq!(hex_encode(&qr.psk), v.psk_hex);
        assert_eq!(qr.want_otp, v.want_otp);
        assert_eq!(qr.relay, v.relay);
        assert_eq!(qr.query, v.query);
        assert_eq!(qr.field, v.field);
        assert_eq!(hex_encode(&qr.aad()), v.aad_hex);
        assert_eq!(hex_encode(&qr.encode_binary().unwrap()), v.qr_binary_hex);

        let pk_cli = URL_SAFE_NO_PAD.decode(&v.pk_cli_b64u).unwrap();
        assert_eq!(pk_cli.len(), xwing::PUBLIC_KEY_SIZE);
        assert_eq!(hex_encode(&public_key_fingerprint(&pk_cli)), v.fp_hex);

        let wtok = derive_write_token(&qr.psk, &qr.sid);
        assert_eq!(hex_encode(&wtok), v.wtok_hex);
        assert_eq!(hex_encode(&token_hash(&wtok)), v.wtok_hash_hex);
        assert_eq!(compute_sas(&qr.sid, &qr.fp, &qr.psk), v.sas);

        if let (Some(ref expected_json), Some(ref ct_b64u)) =
            (&v.cli_meta_json, &v.cli_meta_ct_b64u)
        {
            let ct = URL_SAFE_NO_PAD.decode(ct_b64u).unwrap();
            let pt = decrypt_cli_meta_bytes(&qr, &ct).unwrap();
            assert_eq!(std::str::from_utf8(&pt).unwrap(), expected_json);
        }

        let seed_vec = hex_decode(&v.xwing_seed_hex);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_vec);
        let sk = xwing::SecretKey::from_seed(seed);
        assert_eq!(sk.public_key().as_bytes().as_slice(), pk_cli.as_slice());

        let reply_wire = URL_SAFE_NO_PAD.decode(&v.reply_wire_b64u).unwrap();
        let reply_pt = open_reply_bytes(&sk, &qr, &reply_wire).unwrap();
        assert_eq!(std::str::from_utf8(&reply_pt).unwrap(), v.reply_json);
    }
}
