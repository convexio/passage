use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passage_age::{
    decrypt, encrypt, parse_recipient, AgeIdentity, AgeRecipient, HybridIdentity, SoftwareTagKey,
    TagIdentity,
};
use passage_protocol::types::{
    AskReply, PairAction, PairReply, SessionGetResponse, SessionReplyPost,
};
use passage_protocol::{
    compute_sas, decrypt_cli_meta, derive_write_token, seal_reply_json, QrPayload,
};
use passage_relay::Config as RelayConfig;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn passage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_passage"))
}

async fn spawn_relay() -> String {
    let cfg = RelayConfig {
        rate_limit_per_min: 0,
        ..RelayConfig::default()
    };
    let app = passage_relay::router(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

/// Reads lines from child's stderr until `URL: ...` is seen, capturing SAS and URL,
/// while continuing to drain remaining stderr on a background thread.
fn read_qr_url_and_sas(
    stderr: std::process::ChildStderr,
) -> (String, String, std::thread::JoinHandle<String>) {
    let mut reader = BufReader::new(stderr);
    let mut all_lines = String::new();
    let mut found_sas = None;
    let mut found_url = None;

    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        all_lines.push_str(&line);
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Verification code (SAS): ") {
            found_sas = Some(rest.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("URL: ") {
            found_url = Some(rest.trim().to_string());
            break;
        }
        line.clear();
    }

    let url = found_url.unwrap_or_else(|| panic!("CLI did not print URL line on stderr:\n{all_lines}"));
    let sas = found_sas.unwrap_or_else(|| panic!("CLI did not print SAS line on stderr:\n{all_lines}"));

    let drain_handle = std::thread::spawn(move || {
        let mut tail = String::new();
        let mut buf = String::new();
        while reader.read_line(&mut buf).unwrap_or(0) > 0 {
            tail.push_str(&buf);
            buf.clear();
        }
        format!("{all_lines}{tail}")
    });

    (url, sas, drain_handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_passage_ask_delivers_secret_to_stdout_and_qr_to_stderr() {
    let relay = spawn_relay().await;
    let tmp = TempDir::new().unwrap();
    let empty_home = tmp.path().join("unconfigured-home");
    fs::create_dir_all(&empty_home).unwrap();

    // Completely unconfigured host (no identities, no store!)
    let mut child = Command::new(passage_bin())
        .args([
            "ask",
            "github/token",
            "--relay",
            &relay,
            "--qr-ascii",
            "--print-url",
            "--timeout",
            "15",
        ])
        .env("HOME", &empty_home)
        .env("PASSAGE_DIR", empty_home.join(".passage/store"))
        .env("PASSAGE_IDENTITIES_FILE", empty_home.join(".passage/identities"))
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let (qr_url, cli_sas, stderr_join) = read_qr_url_and_sas(stderr);

    // Simulated iOS app scans QR URL
    let qr = QrPayload::from_url(&qr_url).unwrap();
    assert_eq!(qr.query.as_deref(), Some("github/token"));
    assert_eq!(qr.effective_relay_url(), relay);
    let phone_sas = compute_sas(&qr.sid, &qr.fp, &qr.psk);
    assert_eq!(phone_sas, cli_sas);

    let client = reqwest::Client::new();
    let sid_b64 = URL_SAFE_NO_PAD.encode(qr.sid);
    let sess: SessionGetResponse = client
        .get(format!("{relay}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk_cli = URL_SAFE_NO_PAD.decode(&sess.pk_cli).unwrap();

    // App seals secret with HPKE Mode PSK and uploads with wtok
    let wtok = derive_write_token(&qr.psk, &qr.sid);
    let wire_reply = seal_reply_json(
        &pk_cli,
        &qr,
        &AskReply::Ok {
            secret: "ghp_superSecretPQToken999!".into(),
            kind: "password".into(),
            entry: "github/token".into(),
        },
    )
    .unwrap();
    let resp = client
        .post(format!("{relay}/v1/sessions/{sid_b64}/reply"))
        .bearer_auth(URL_SAFE_NO_PAD.encode(wtok))
        .json(&SessionReplyPost {
            reply: URL_SAFE_NO_PAD.encode(&wire_reply),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    let output = child.wait_with_output().unwrap();
    let stderr_all = stderr_join.join().unwrap();
    assert!(output.status.success(), "stderr: {stderr_all}");
    // Piped stdout has exact raw secret with NO trailing newline and NO QR clutter!
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "ghp_superSecretPQToken999!"
    );
    assert!(stderr_all.contains("##"));
    assert!(stderr_all.contains(&cli_sas));
    // Verify nothing was written to local disk on unconfigured host
    assert!(!empty_home.join(".passage").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_passage_ask_cancelled_exits_with_code_2() {
    let relay = spawn_relay().await;
    let tmp = TempDir::new().unwrap();

    let mut child = Command::new(passage_bin())
        .args(["ask", "--relay", &relay, "--qr-ascii", "--print-url", "--timeout", "15"])
        .env("HOME", tmp.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let (qr_url, _sas, stderr_join) = read_qr_url_and_sas(stderr);
    let qr = QrPayload::from_url(&qr_url).unwrap();

    let client = reqwest::Client::new();
    let sid_b64 = URL_SAFE_NO_PAD.encode(qr.sid);
    let sess: SessionGetResponse = client
        .get(format!("{relay}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk_cli = URL_SAFE_NO_PAD.decode(&sess.pk_cli).unwrap();
    let wtok = derive_write_token(&qr.psk, &qr.sid);
    let wire_reply = seal_reply_json(&pk_cli, &qr, &AskReply::Cancelled).unwrap();
    client
        .post(format!("{relay}/v1/sessions/{sid_b64}/reply"))
        .bearer_auth(URL_SAFE_NO_PAD.encode(wtok))
        .json(&SessionReplyPost {
            reply: URL_SAFE_NO_PAD.encode(&wire_reply),
        })
        .send()
        .await
        .unwrap();

    let output = child.wait_with_output().unwrap();
    let stderr_all = stderr_join.join().unwrap();
    assert_eq!(output.status.code(), Some(2), "stderr: {stderr_all}");
    assert!(output.stdout.is_empty());
    assert!(stderr_all.contains("cancelled"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_passage_pair_flow_a_desktop_has_store_phone_sends_tag_pq() {
    let relay = spawn_relay().await;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("desktop");
    let store_dir = home.join(".passage/store");
    let id_file = home.join(".passage/identities");
    let bare_remote = tmp.path().join("origin.git");
    fs::create_dir_all(&home).unwrap();

    // Initialize bare remote
    assert!(Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare_remote)
        .status()
        .unwrap()
        .success());

    // Initialize desktop PQ store and insert a secret
    let run_desktop = |args: &[&str]| {
        Command::new(passage_bin())
            .args(args)
            .env("HOME", &home)
            .env("PASSAGE_DIR", &store_dir)
            .env("PASSAGE_IDENTITIES_FILE", &id_file)
            .env("GIT_AUTHOR_NAME", "Desktop")
            .env("GIT_AUTHOR_EMAIL", "desktop@example.com")
            .env("GIT_COMMITTER_NAME", "Desktop")
            .env("GIT_COMMITTER_EMAIL", "desktop@example.com")
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    };

    assert!(run_desktop(&["init"]).status.success());
    let mut ins = Command::new(passage_bin())
        .args(["insert", "-e", "corp/vpn"])
        .env("HOME", &home)
        .env("PASSAGE_DIR", &store_dir)
        .env("PASSAGE_IDENTITIES_FILE", &id_file)
        .env("GIT_AUTHOR_NAME", "Desktop")
        .env("GIT_AUTHOR_EMAIL", "desktop@example.com")
        .env("GIT_COMMITTER_NAME", "Desktop")
        .env("GIT_COMMITTER_EMAIL", "desktop@example.com")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    ins.stdin.as_mut().unwrap().write_all(b"vpn-pass-42\n").unwrap();
    assert!(ins.wait().unwrap().success());

    // Attach bare remote and push initial branch
    assert!(run_desktop(&["git", "remote", "add", "origin", bare_remote.to_str().unwrap()])
        .status
        .success());
    let branch_out = run_desktop(&["git", "rev-parse", "--abbrev-ref", "HEAD"]);
    let branch = String::from_utf8(branch_out.stdout).unwrap().trim().to_string();
    assert!(run_desktop(&["git", "push", "-u", "origin", &branch]).status.success());

    // Start `passage pair --yes` (Flow A)
    let mut child = Command::new(passage_bin())
        .args([
            "pair",
            "--yes",
            "--relay",
            &relay,
            "--qr-ascii",
            "--print-url",
            "--timeout",
            "15",
        ])
        .env("HOME", &home)
        .env("PASSAGE_DIR", &store_dir)
        .env("PASSAGE_IDENTITIES_FILE", &id_file)
        .env("GIT_AUTHOR_NAME", "Desktop")
        .env("GIT_AUTHOR_EMAIL", "desktop@example.com")
        .env("GIT_COMMITTER_NAME", "Desktop")
        .env("GIT_COMMITTER_EMAIL", "desktop@example.com")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let (qr_url, cli_sas, stderr_join) = read_qr_url_and_sas(stderr);
    let qr = QrPayload::from_url(&qr_url).unwrap();
    assert_eq!(compute_sas(&qr.sid, &qr.fp, &qr.psk), cli_sas);

    // Simulated iPhone fetches session & decrypts cli_meta
    let client = reqwest::Client::new();
    let sid_b64 = URL_SAFE_NO_PAD.encode(qr.sid);
    let sess: SessionGetResponse = client
        .get(format!("{relay}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk_cli = URL_SAFE_NO_PAD.decode(&sess.pk_cli).unwrap();
    let meta_bytes = URL_SAFE_NO_PAD
        .decode(sess.cli_meta.as_ref().unwrap())
        .unwrap();
    let meta = decrypt_cli_meta(&qr, &meta_bytes).unwrap();
    assert!(meta.has_store);
    assert_eq!(meta.store_mode.as_deref(), Some("pq"));
    assert_eq!(
        meta.git_remote.as_deref(),
        Some(bare_remote.to_str().unwrap())
    );

    // Phone generates Secure Enclave PQ key (age1tagpq1...) and sends it back
    let phone_id = TagIdentity::new(SoftwareTagKey::generate(true));
    let phone_recip = phone_id.post_quantum_recipient().unwrap().encoded();
    assert!(phone_recip.starts_with("age1tagpq1"));

    let reply = PairReply::Ok(PairAction::AddPhoneRecipient {
        device_name: "Gordon's iPhone".into(),
        recipient: phone_recip.clone(),
        recipient_pq: Some(phone_recip.clone()),
        recipient_classic: None,
    });
    let wtok = derive_write_token(&qr.psk, &qr.sid);
    let wire_reply = seal_reply_json(&pk_cli, &qr, &reply).unwrap();
    let resp = client
        .post(format!("{relay}/v1/sessions/{sid_b64}/reply"))
        .bearer_auth(URL_SAFE_NO_PAD.encode(wtok))
        .json(&SessionReplyPost {
            reply: URL_SAFE_NO_PAD.encode(&wire_reply),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    let output = child.wait_with_output().unwrap();
    let stderr_all = stderr_join.join().unwrap();
    assert!(output.status.success(), "Flow A failed:\n{stderr_all}");

    // Verify .age-recipients now contains phone's age1tagpq1... with comment
    let recips_text = fs::read_to_string(store_dir.join(".age-recipients")).unwrap();
    assert!(recips_text.contains("Gordon's iPhone (Passage,"));
    assert!(recips_text.contains(&phone_recip));

    // Verify phone's TagIdentity can decrypt corp/vpn.age directly!
    let ct = fs::read(store_dir.join("corp/vpn.age")).unwrap();
    let pt = decrypt(&ct, &[&phone_id as &dyn AgeIdentity]).unwrap();
    assert_eq!(pt, b"vpn-pass-42\n");

    // Verify commit was pushed to bare remote
    let remote_log = Command::new("git")
        .args([
            "--git-dir",
            bare_remote.to_str().unwrap(),
            "log",
            "--all",
            "--oneline",
        ])
        .output()
        .unwrap();
    let log_str = String::from_utf8(remote_log.stdout).unwrap();
    assert!(
        log_str.contains("Pair device 'Gordon's iPhone'"),
        "unexpected remote log: {log_str}\nstderr: {}",
        String::from_utf8_lossy(&remote_log.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_passage_pair_flow_b_unconfigured_desktop_onboards_from_phone() {
    let relay = spawn_relay().await;
    let tmp = TempDir::new().unwrap();

    // Prepare Phone's store + bare git remote
    let bare_remote = tmp.path().join("phone-origin.git");
    let phone_work = tmp.path().join("phone-store");
    assert!(Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare_remote)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["clone"])
        .arg(&bare_remote)
        .arg(&phone_work)
        .status()
        .unwrap()
        .success());

    let phone_id = HybridIdentity::generate();
    let phone_pub = phone_id.recipient().encoded();
    fs::write(phone_work.join(".age-recipients"), format!("{phone_pub}\n")).unwrap();
    fs::create_dir_all(phone_work.join("bank")).unwrap();
    let initial_ct = encrypt(b"pin-9876\n", &[&phone_id.recipient() as &dyn AgeRecipient], false).unwrap();
    fs::write(phone_work.join("bank/pin.age"), initial_ct).unwrap();

    let git_phone = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&phone_work)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Phone")
            .env("GIT_AUTHOR_EMAIL", "phone@example.com")
            .env("GIT_COMMITTER_NAME", "Phone")
            .env("GIT_COMMITTER_EMAIL", "phone@example.com")
            .output()
            .unwrap()
    };
    assert!(git_phone(&["add", "."]).status.success());
    assert!(git_phone(&["commit", "-m", "Initial phone store"]).status.success());
    let branch_out = git_phone(&["rev-parse", "--abbrev-ref", "HEAD"]);
    let branch = String::from_utf8(branch_out.stdout).unwrap().trim().to_string();
    assert!(git_phone(&["push", "-u", "origin", &branch]).status.success());

    // Start `passage pair --yes` on a completely unconfigured Desktop!
    let desktop_home = tmp.path().join("new-desktop");
    fs::create_dir_all(&desktop_home).unwrap();
    let desktop_store = desktop_home.join(".passage/store");
    let desktop_id_file = desktop_home.join(".passage/identities");

    let mut child = Command::new(passage_bin())
        .args([
            "pair",
            "--yes",
            "--relay",
            &relay,
            "--qr-ascii",
            "--print-url",
            "--timeout",
            "15",
        ])
        .env("HOME", &desktop_home)
        .env("PASSAGE_DIR", &desktop_store)
        .env("PASSAGE_IDENTITIES_FILE", &desktop_id_file)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let (qr_url, cli_sas, stderr_join) = read_qr_url_and_sas(stderr);
    let qr = QrPayload::from_url(&qr_url).unwrap();
    assert_eq!(compute_sas(&qr.sid, &qr.fp, &qr.psk), cli_sas);

    // Simulated iPhone fetches session, reads candidate_pq from encrypted cli_meta
    let client = reqwest::Client::new();
    let sid_b64 = URL_SAFE_NO_PAD.encode(qr.sid);
    let sess: SessionGetResponse = client
        .get(format!("{relay}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pk_cli = URL_SAFE_NO_PAD.decode(&sess.pk_cli).unwrap();
    let meta_bytes = URL_SAFE_NO_PAD
        .decode(sess.cli_meta.as_ref().unwrap())
        .unwrap();
    let meta = decrypt_cli_meta(&qr, &meta_bytes).unwrap();
    assert!(!meta.has_store);
    let desktop_pq_pub = meta.candidate_pq.expect("expected candidate_pq in Flow B");
    assert!(desktop_pq_pub.starts_with("age1pq1"));

    // Phone adds Desktop's PQ recipient, re-encrypts bank/pin.age, commits & pushes to bare remote
    fs::write(
        phone_work.join(".age-recipients"),
        format!("{phone_pub}\n# new-desktop\n{desktop_pq_pub}\n"),
    )
    .unwrap();
    let desktop_recip = parse_recipient(&desktop_pq_pub).unwrap();
    let reenc_ct = encrypt(
        b"pin-9876\n",
        &[
            &phone_id.recipient() as &dyn AgeRecipient,
            desktop_recip.as_ref(),
        ],
        false,
    )
    .unwrap();
    fs::write(phone_work.join("bank/pin.age"), reenc_ct).unwrap();
    assert!(git_phone(&["add", "."]).status.success());
    assert!(git_phone(&["commit", "-m", "Add desktop recipient"]).status.success());
    assert!(git_phone(&["push"]).status.success());

    // Phone sends Flow B reply
    let reply = PairReply::Ok(PairAction::AddedToPhoneStore {
        device_name: "Gordon's iPhone".into(),
        store_mode: "pq".into(),
        git_remote: bare_remote.to_str().unwrap().to_string(),
        branch: branch.clone(),
        reencrypted: 1,
    });
    let wtok = derive_write_token(&qr.psk, &qr.sid);
    let wire_reply = seal_reply_json(&pk_cli, &qr, &reply).unwrap();
    let resp = client
        .post(format!("{relay}/v1/sessions/{sid_b64}/reply"))
        .bearer_auth(URL_SAFE_NO_PAD.encode(wtok))
        .json(&SessionReplyPost {
            reply: URL_SAFE_NO_PAD.encode(&wire_reply),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    let output = child.wait_with_output().unwrap();
    let stderr_all = stderr_join.join().unwrap();
    assert!(output.status.success(), "Flow B failed:\n{stderr_all}");

    // Verify Desktop saved PQ identity with 0600 and cloned the store!
    assert!(desktop_id_file.is_file());
    let id_contents = fs::read_to_string(&desktop_id_file).unwrap();
    assert!(id_contents.contains("AGE-SECRET-KEY-PQ-1"));
    assert!(!id_contents.contains("AGE-SECRET-KEY-1")); // unused classic key NOT written!

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&desktop_id_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Desktop can now decrypt bank/pin directly with `passage show`!
    let show_out = Command::new(passage_bin())
        .args(["show", "bank/pin"])
        .env("HOME", &desktop_home)
        .env("PASSAGE_DIR", &desktop_store)
        .env("PASSAGE_IDENTITIES_FILE", &desktop_id_file)
        .output()
        .unwrap();
    assert!(
        show_out.status.success(),
        "show after Flow B failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    assert_eq!(String::from_utf8(show_out.stdout).unwrap(), "pin-9876\n");
}
