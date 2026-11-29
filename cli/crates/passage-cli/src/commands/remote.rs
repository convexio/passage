use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passage_age::{
    check_recipients_compatibility, parse_recipient, parse_recipients_file, AgeRecipient,
    HybridIdentity, X25519Identity,
};
use passage_protocol::types::{
    AskReply, CliMeta, PairAction, PairReply, SessionCreateRequest, SessionReplyGet,
};
use passage_protocol::{CliSession, Mode, SessionOptions};
use reqwest::StatusCode;
use zeroize::Zeroize;

use crate::cli::{AskArgs, PairArgs};
use crate::clipboard::copy_to_clipboard;
use crate::commands::store::reencrypt_path;
use crate::config::{local_hostname, today_iso, use_color, yesno, CliError, Config, Result};
use crate::crypto::{atomic_write, detect_store_mode};
use crate::git::{git_add_and_commit, git_clone_store, git_push, git_remote_origin};
use crate::qr_render::render_qr;

/// Runs `passage ask`: unauthenticated PQ-E2EE remote secret transfer.
/// Works on completely unconfigured hosts with no `~/.passage/identities` or store.
pub fn cmd_ask(config: &Config, args: AskArgs) -> Result<()> {
    let session = CliSession::create(
        Mode::Ask,
        SessionOptions {
            want_otp: args.otp,
            relay: args.relay.clone(),
            query: args.query.clone(),
            field: args.field.clone(),
        },
    );

    let meta = CliMeta {
        hostname: local_hostname(),
        has_store: false,
        store_mode: None,
        git_remote: None,
        candidate_pq: None,
        candidate_classic: None,
    };

    let relay_base = session.qr.effective_relay_url().to_string();
    let create_req = session.build_create_request(Some(&meta))?;
    let qr_url = session.qr_url()?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let reply_wire = rt.block_on(async {
        let client = build_http_client()?;
        post_session(&client, &relay_base, &create_req).await?;

        print_qr_banner(
            &qr_url,
            session.sas(),
            args.qr_ascii,
            args.print_url,
            "Scan with Passage app to send secret",
        )?;

        poll_for_reply(
            &client,
            &relay_base,
            &session.sid_b64u(),
            &session.rtok_b64u(),
            Duration::from_secs(args.timeout),
        )
        .await
    })?;

    let reply: AskReply = session.open_reply_json(&reply_wire)?;
    match reply {
        AskReply::Cancelled => Err(CliError::Cancelled),
        AskReply::Ok {
            mut secret,
            kind,
            entry,
        } => {
            eprintln!("Received {kind} for '{entry}'.");
            let res = if args.clip {
                copy_to_clipboard(config, &secret, &entry)
            } else {
                let mut stdout = io::stdout().lock();
                stdout.write_all(secret.as_bytes())?;
                if !args.no_newline && io::stdout().is_terminal() {
                    stdout.write_all(b"\n")?;
                }
                stdout.flush()?;
                Ok(())
            };
            secret.zeroize();
            res
        }
    }
}

/// Runs `passage pair`: two-way QR device pairing (Flow A when local store exists,
/// Flow B when this machine has no local store yet).
pub fn cmd_pair(config: &Config, args: PairArgs) -> Result<()> {
    let has_store = config.store_dir.is_dir()
        && (config.store_dir.join(".age-recipients").is_file() || config.identities_file.is_file());

    // Candidate identities for Flow B live strictly in memory until Phone replies.
    let mut cand_pq: Option<HybridIdentity> = None;
    let mut cand_classic: Option<X25519Identity> = None;

    let (store_mode, git_remote, meta) = if has_store {
        let mode = detect_store_mode(config)?;
        let remote = git_remote_origin(config);
        let meta = CliMeta {
            hostname: local_hostname(),
            has_store: true,
            store_mode: Some(mode.clone()),
            git_remote: remote.clone(),
            candidate_pq: None,
            candidate_classic: None,
        };
        (Some(mode), remote, meta)
    } else {
        let pq_pub = if !args.classic {
            let id = HybridIdentity::generate();
            let pub_str = id.recipient().encoded();
            cand_pq = Some(id);
            Some(pub_str)
        } else {
            None
        };
        let classic_id = X25519Identity::generate();
        let classic_pub = classic_id.recipient().encoded();
        cand_classic = Some(classic_id);

        let meta = CliMeta {
            hostname: local_hostname(),
            has_store: false,
            store_mode: None,
            git_remote: None,
            candidate_pq: pq_pub,
            candidate_classic: Some(classic_pub),
        };
        (None, None, meta)
    };

    let session = CliSession::create(
        Mode::Pair,
        SessionOptions {
            relay: args.relay.clone(),
            ..Default::default()
        },
    );

    let relay_base = session.qr.effective_relay_url().to_string();
    let create_req = session.build_create_request(Some(&meta))?;
    let qr_url = session.qr_url()?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let reply_wire = rt.block_on(async {
        let client = build_http_client()?;
        post_session(&client, &relay_base, &create_req).await?;

        let prompt_msg = if has_store {
            "Scan with Passage app to pair device with this store"
        } else {
            "Scan with Passage app to onboard this machine"
        };
        print_qr_banner(
            &qr_url,
            session.sas(),
            args.qr_ascii,
            args.print_url,
            prompt_msg,
        )?;

        poll_for_reply(
            &client,
            &relay_base,
            &session.sid_b64u(),
            &session.rtok_b64u(),
            Duration::from_secs(args.timeout),
        )
        .await
    })?;

    let reply: PairReply = session.open_reply_json(&reply_wire)?;
    match reply {
        PairReply::Cancelled => Err(CliError::Cancelled),
        PairReply::Ok(PairAction::AddPhoneRecipient {
            device_name,
            recipient,
            recipient_pq,
            recipient_classic,
        }) => {
            if !has_store {
                return Err(CliError::msg(
                    "Error: phone sent a recipient for Flow A, but no local store exists.",
                ));
            }
            let mode = store_mode.as_deref().unwrap_or("pq");
            let chosen = if mode == "pq" {
                recipient_pq.as_deref().unwrap_or(&recipient)
            } else {
                recipient_classic.as_deref().unwrap_or(&recipient)
            }
            .trim();

            let parsed_new = parse_recipient(chosen)?;

            eprintln!(
                "Device '{}' (SAS {}) wants to be added to this {} store:",
                device_name,
                session.sas(),
                mode
            );
            eprintln!("  Recipient: {chosen}");

            if !args.yes && !yesno("Add this device recipient to .age-recipients?")? {
                return Err(CliError::msg("Pairing aborted."));
            }

            let rf = config.store_dir.join(".age-recipients");
            let mut existing = if rf.is_file() {
                fs::read_to_string(&rf)?
            } else {
                String::new()
            };

            if !existing.trim().is_empty() {
                let mut all = parse_recipients_file(&existing)?;
                all.push(parsed_new);
                let refs: Vec<&dyn AgeRecipient> = all.iter().map(|r| r.as_ref()).collect();
                check_recipients_compatibility(&refs)?;
            }

            let today = today_iso();
            if !existing.lines().any(|l| l.trim() == chosen) {
                if !existing.is_empty() && !existing.ends_with('\n') {
                    existing.push('\n');
                }
                existing.push_str(&format!("# {device_name} (Passage, {today})\n{chosen}\n"));
                atomic_write(&rf, existing.as_bytes())?;
            }

            let reencrypted = if !args.no_reencrypt {
                reencrypt_path(config, &config.store_dir)?
            } else {
                0
            };

            git_add_and_commit(
                config,
                &config.store_dir,
                &format!("Pair device '{device_name}' and update recipients."),
            )?;

            eprintln!(
                "Paired '{device_name}' (re-encrypted {reencrypted} entr{}).",
                if reencrypted == 1 { "y" } else { "ies" }
            );

            if !args.no_push && git_remote.is_some() {
                let do_push = if args.yes || !io::stdin().is_terminal() {
                    true
                } else {
                    yesno("Push updated store to origin?")?
                };
                if do_push {
                    git_push(config)?;
                    eprintln!("Pushed changes to origin.");
                }
            }
            Ok(())
        }
        PairReply::Ok(PairAction::AddedToPhoneStore {
            device_name,
            store_mode,
            git_remote,
            branch,
            reencrypted,
        }) => {
            if has_store {
                return Err(CliError::msg(
                    "Error: phone completed Flow B onboarding, but a local store already exists.",
                ));
            }
            if config.identities_file.exists() {
                return Err(CliError::msg(format!(
                    "Error: identity file {} already exists.",
                    config.identities_file.display()
                )));
            }

            let (secret_str, public_str) = if store_mode.eq_ignore_ascii_case("pq") {
                let id = cand_pq.take().ok_or_else(|| {
                    CliError::msg(
                        "Error: phone store uses post-quantum mode, but no PQ key was offered (remove --classic).",
                    )
                })?;
                (id.encoded(), id.recipient().encoded())
            } else {
                let id = cand_classic.take().ok_or_else(|| {
                    CliError::msg("Error: classic candidate identity unavailable.")
                })?;
                (id.encoded(), id.recipient().encoded())
            };
            // Drop any unused candidate identity immediately.
            drop(cand_pq);
            drop(cand_classic);

            let today = today_iso();
            if let Some(parent) = config.identities_file.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut id_file_content = format!(
                "# created: {today} (paired with {device_name})\n# public key: {public_str}\n{secret_str}\n"
            );
            atomic_write(&config.identities_file, id_file_content.as_bytes())?;
            id_file_content.zeroize();

            eprintln!(
                "Paired with '{device_name}' (SAS {}, mode: {store_mode}, re-encrypted: {reencrypted}).",
                session.sas()
            );
            eprintln!("Saved identity to {}", config.identities_file.display());

            if !git_remote.trim().is_empty() {
                let do_clone = if args.yes || !io::stdin().is_terminal() {
                    true
                } else {
                    yesno(&format!(
                        "Clone password store from {git_remote} into {}?",
                        config.store_dir.display()
                    ))?
                };
                if do_clone {
                    let branch_opt = if branch.trim().is_empty() {
                        None
                    } else {
                        Some(branch.as_str())
                    };
                    git_clone_store(config, &git_remote, branch_opt)?;
                    eprintln!("Cloned password store to {}", config.store_dir.display());
                }
            } else {
                eprintln!(
                    "Note: no git remote was provided by '{device_name}'. Clone your store into {} manually.",
                    config.store_dir.display()
                );
            }
            Ok(())
        }
    }
}

fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(40))
        .build()
        .map_err(|e| CliError::msg(format!("Error: failed to initialize HTTP client: {e}")))
}

async fn post_session(
    client: &reqwest::Client,
    relay_base: &str,
    req: &SessionCreateRequest,
) -> Result<()> {
    let url = format!("{}/v1/sessions", relay_base.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .json(req)
        .send()
        .await
        .map_err(|e| CliError::msg(format!("Error: failed to contact relay {relay_base}: {e}")))?;

    if resp.status() != StatusCode::CREATED {
        return Err(CliError::msg(format!(
            "Error: relay rejected session creation with HTTP {}.",
            resp.status().as_u16()
        )));
    }
    Ok(())
}

async fn poll_for_reply(
    client: &reqwest::Client,
    relay_base: &str,
    sid_b64: &str,
    rtok_b64: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let base = relay_base.trim_end_matches('/');

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(CliError::msg(
                "Error: timed out waiting for response from Passage app.",
            ));
        }
        let remaining_secs = deadline
            .saturating_duration_since(now)
            .as_secs()
            .clamp(1, 25);
        let url = format!("{base}/v1/sessions/{sid_b64}/reply?wait={remaining_secs}");

        let resp = match client.get(&url).bearer_auth(rtok_b64).send().await {
            Ok(r) => r,
            Err(_) => {
                // Transient network error: short backoff and retry until deadline.
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        match resp.status() {
            StatusCode::OK => {
                let body: SessionReplyGet = resp.json().await.map_err(|e| {
                    CliError::msg(format!("Error: invalid reply JSON from relay: {e}"))
                })?;
                let bytes = URL_SAFE_NO_PAD.decode(&body.reply).map_err(|e| {
                    CliError::msg(format!("Error: invalid base64url reply from relay: {e}"))
                })?;
                return Ok(bytes);
            }
            StatusCode::NO_CONTENT => {
                // Long-poll interval elapsed with no reply yet; immediately re-poll.
                continue;
            }
            StatusCode::NOT_FOUND => {
                return Err(CliError::msg(
                    "Error: relay session expired before a reply was received.",
                ));
            }
            StatusCode::UNAUTHORIZED => {
                return Err(CliError::msg(
                    "Error: relay rejected session authentication token.",
                ));
            }
            other => {
                if other.is_server_error() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                return Err(CliError::msg(format!(
                    "Error: relay returned unexpected HTTP {}.",
                    other.as_u16()
                )));
            }
        }
    }
}

fn print_qr_banner(
    qr_url: &str,
    sas: &str,
    force_ascii: bool,
    print_url: bool,
    heading: &str,
) -> Result<()> {
    let ascii = force_ascii || std::env::var_os("NO_COLOR").is_some();
    let qr = render_qr(qr_url, ascii)?;
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{heading}:")?;
    write!(stderr, "{qr}")?;
    if use_color(io::stderr().is_terminal()) {
        writeln!(stderr, "Verification code (SAS): \x1b[1;36m{sas}\x1b[0m")?;
    } else {
        writeln!(stderr, "Verification code (SAS): {sas}")?;
    }
    if print_url {
        writeln!(stderr, "URL: {qr_url}")?;
    }
    writeln!(stderr, "Waiting for approval on device...")?;
    stderr.flush()?;
    Ok(())
}

// Keep unused Path import clean if needed
#[allow(dead_code)]
fn _path_check(_p: &Path) {}
