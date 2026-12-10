use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::Router;
use passage_cli::audit::{sha1_hex_upper, AuditReport, FindingKind, Severity};
use tempfile::{NamedTempFile, TempDir};
use tokio::net::TcpListener;

fn passage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_passage"))
}

struct TestEnv {
    _tmp: TempDir,
    home: PathBuf,
    store_dir: PathBuf,
    identities_file: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let store_dir = home.join(".passage/store");
        let identities_file = home.join(".passage/identities");
        Self {
            _tmp: tmp,
            home,
            store_dir,
            identities_file,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(passage_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("PASSAGE_DIR", &self.store_dir)
            .env("PASSAGE_IDENTITIES_FILE", &self.identities_file)
            .env("NO_COLOR", "1")
            .env_remove("PASSAGE_AGE")
            .env_remove("PASSAGE_RECIPIENTS")
            .env_remove("PASSAGE_RECIPIENTS_FILE")
            .env_remove("PASSAGE_HIBP_URL");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "passage {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn insert_multiline(&self, entry: &str, content: &str) {
        let mut child = self
            .cmd(&["insert", "-m", "-f", entry])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "insert {entry} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn audit_local_hygiene_and_json_report() {
    let env = TestEnv::new();
    env.run_ok(&["init", "--no-git"]);

    // 1. Strong 5-word EFF passphrase + TOTP -> zero findings
    env.insert_multiline(
        "strong/service.example",
        "copper-lantern-velvet-orbit-mango\nusername: alice\notpauth://totp/Service:alice?secret=JBSWY3DPEHPK3PXP\n",
    );

    // 2. Very weak common password
    env.insert_multiline(
        "legacy/weak.example",
        "password\nusername: legacy\nurl: https://weak.example\n",
    );

    // 3. Reused strong password across two entries (one covered by a passkey!)
    let reused_pw = "R9!xK4#mP7$qW2@nL6%v";
    env.insert_multiline(
        "github.com/alice",
        &format!("{reused_pw}\nusername: alice\nurl: https://github.com\n"),
    );
    env.insert_multiline(
        "work/gitlab.example",
        &format!("{reused_pw}\nusername: alice\nurl: https://gitlab.example\n"),
    );

    // 4. Passkey entry for github.com (skipped as password, covers github.com for 2FA)
    env.insert_multiline(
        "passkeys/github.com/alice",
        "passkey\nKPEX_PASSKEY_RELYING_PARTY: github.com\nKPEX_PASSKEY_USERNAME: alice\nKPEX_PASSKEY_CREDENTIAL_ID: abc123\n",
    );

    // 5. OTP-only entry (skipped as password)
    env.insert_multiline(
        "otp/bank",
        "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP\n",
    );

    let json_out = env.run_ok(&["audit", "--json"]);
    // Plaintext passwords must never leak into output
    assert!(!json_out.contains("copper-lantern-velvet-orbit-mango"));
    assert!(!json_out.contains(reused_pw));

    let report: AuditReport = serde_json::from_str(&json_out).unwrap();
    assert_eq!(report.summary.entries_scanned, 6);
    assert_eq!(report.summary.passwords_audited, 4);
    assert_eq!(report.summary.passkeys_skipped, 1);
    assert_eq!(report.summary.otp_only_skipped, 1);
    assert_eq!(report.summary.breach_check_mode, "off");

    // Very weak password flagged as High
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::VeryWeakPassword
            && f.severity == Severity::High
            && f.target == "legacy/weak.example"
    }));

    // Reused cluster flagged once with both entries
    let reuse = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::ReusedPassword)
        .expect("expected reuse finding");
    assert_eq!(reuse.severity, Severity::Medium);
    assert_eq!(
        reuse.related_entries,
        vec![
            "github.com/alice".to_string(),
            "work/gitlab.example".to_string()
        ]
    );

    // github.com/alice is covered by passkeys/github.com/alice -> no missing-2FA finding
    assert!(!report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::MissingSecondFactor && f.target == "github.com/alice"));
    // work/gitlab.example has no OTP/passkey -> Info finding
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::MissingSecondFactor && f.target == "work/gitlab.example"));

    // Single recipient in root `.age-recipients` -> Medium finding
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::SingleRecipient && f.target == "."));

    // `--skip-2fa` suppresses all MissingSecondFactor findings
    let skipped_out = env.run_ok(&["audit", "--json", "--skip-2fa"]);
    let skipped_report: AuditReport = serde_json::from_str(&skipped_out).unwrap();
    assert!(!skipped_report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::MissingSecondFactor));

    // `--fail-on high` fails (exit 1), `--fail-on critical` succeeds (exit 0)
    let fail_high = env.run(&["audit", "--fail-on", "high"]);
    assert!(!fail_high.status.success());
    let ok_critical = env.run(&["audit", "--fail-on", "critical"]);
    assert!(ok_critical.status.success());
}

#[derive(Clone, Default)]
struct MockHibpState {
    seen_prefixes: Arc<Mutex<Vec<String>>>,
    missing_padding_header: Arc<Mutex<bool>>,
    breached_sha1: String,
    breached_count: u64,
}

async fn mock_hibp_range(
    State(state): State<MockHibpState>,
    AxumPath(prefix): AxumPath<String>,
    headers: HeaderMap,
) -> String {
    let has_padding = headers
        .get("add-padding")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !has_padding {
        *state.missing_padding_header.lock().unwrap() = true;
    }
    let upper = prefix.to_ascii_uppercase();
    state.seen_prefixes.lock().unwrap().push(upper.clone());

    let mut body = String::new();
    if upper == state.breached_sha1[..5] {
        body.push_str(&format!(
            "{}:{}\r\n",
            &state.breached_sha1[5..],
            state.breached_count
        ));
    }
    // Always append zero-count padded dummy suffixes that must be ignored
    body.push_str("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n");
    body.push_str("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:0\r\n");
    body
}

#[test]
fn audit_online_hibp_k_anonymity_and_padding() {
    let env = TestEnv::new();
    env.run_ok(&["init", "--no-git", "--recovery"]);

    let breached_pw = "Tr0ub4dor&3-MockLeaked!";
    let clean_pw = "velvet-copper-orbit-lantern-mango";
    let breached_sha1 = sha1_hex_upper(breached_pw);

    // Two entries share the exact same breached password -> prefix must be deduplicated
    env.insert_multiline("app/one", &format!("{breached_pw}\n"));
    env.insert_multiline("app/two", &format!("{breached_pw}\n"));
    env.insert_multiline("app/clean", &format!("{clean_pw}\n"));

    let state = MockHibpState {
        seen_prefixes: Arc::new(Mutex::new(Vec::new())),
        missing_padding_header: Arc::new(Mutex::new(false)),
        breached_sha1: breached_sha1.clone(),
        breached_count: 42_137,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (addr, server_handle) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/range/{prefix}", get(mock_hibp_range))
            .with_state(state.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    });

    let base_url = format!("http://{addr}");
    // Run CLI from a separate OS thread while runtime serves requests
    let out = std::thread::scope(|s| {
        let cli_handle = s.spawn(|| {
            env.run(&[
                "audit",
                "--breach",
                "--hibp-url",
                &base_url,
                "--json",
                "--fail-on",
                "critical",
            ])
        });
        rt.block_on(async {
            while !cli_handle.is_finished() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
        cli_handle.join().unwrap()
    });
    server_handle.abort();

    // `--fail-on critical` triggers non-zero exit
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(breached_pw));
    assert!(!stdout.contains(clean_pw));

    let report: AuditReport = serde_json::from_str(&stdout).unwrap();
    let breached: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::BreachedPassword)
        .collect();
    assert_eq!(breached.len(), 2);
    assert!(breached
        .iter()
        .all(|f| f.severity == Severity::Critical && f.breach_count == Some(42_137)));

    // Verify Add-Padding header was sent on every request
    assert!(!*state.missing_padding_header.lock().unwrap());

    // Verify deduplication + minimum dummy batch padding (>= 4 unique prefixes)
    let seen = state.seen_prefixes.lock().unwrap();
    let unique: HashSet<_> = seen.iter().cloned().collect();
    assert_eq!(
        seen.len(),
        unique.len(),
        "prefixes should be deduplicated before querying"
    );
    assert!(
        seen.len() >= 4,
        "small prefix batches should be padded with dummy prefixes"
    );
}

#[test]
fn audit_offline_hibp_dump_zero_network() {
    let env = TestEnv::new();
    env.run_ok(&["init", "--no-git", "--recovery"]);

    let leaked_pw = "OfflineLeaked#2026!";
    let safe_pw = "cobalt-meadow-quartz-harbor-pine";
    env.insert_multiline("corp/vpn", &format!("{leaked_pw}\n"));
    env.insert_multiline("corp/ssh", &format!("{safe_pw}\n"));

    let mut dump = NamedTempFile::new().unwrap();
    let mut rows = vec![
        (sha1_hex_upper("filler-aaa"), 5u64),
        (sha1_hex_upper(leaked_pw), 777u64),
        (sha1_hex_upper("filler-zzz"), 99u64),
    ];
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    for (h, c) in &rows {
        writeln!(dump, "{h}:{c}").unwrap();
    }
    dump.flush().unwrap();

    let out = env.run_ok(&[
        "audit",
        "--offline",
        dump.path().to_str().unwrap(),
        "--json",
    ]);
    let report: AuditReport = serde_json::from_str(&out).unwrap();
    assert!(report.summary.breach_check_mode.starts_with("offline:"));
    let breached: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::BreachedPassword)
        .collect();
    assert_eq!(breached.len(), 1);
    assert_eq!(breached[0].target, "corp/vpn");
    assert_eq!(breached[0].breach_count, Some(777));
}

#[test]
fn audit_subfolder_and_single_entry_scope() {
    let env = TestEnv::new();
    env.run_ok(&["init", "--no-git", "--recovery"]);

    env.insert_multiline("work/db", "password\n");
    env.insert_multiline("personal/notes", "password\n");

    let sub_json = env.run_ok(&["audit", "work", "--json"]);
    let sub_report: AuditReport = serde_json::from_str(&sub_json).unwrap();
    assert_eq!(sub_report.summary.entries_scanned, 1);
    assert_eq!(sub_report.findings[0].target, "work/db");

    let single_json = env.run_ok(&["audit", "personal/notes", "--json"]);
    let single_report: AuditReport = serde_json::from_str(&single_json).unwrap();
    assert_eq!(single_report.summary.entries_scanned, 1);
    assert_eq!(single_report.findings[0].target, "personal/notes");
}
