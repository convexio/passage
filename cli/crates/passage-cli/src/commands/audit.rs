use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use passage_age::{check_recipients_compatibility, parse_recipients_file, AgeRecipient};
use rayon::prelude::*;
use walkdir::WalkDir;
use zeroize::Zeroize;

use crate::audit::{
    check_hibp_offline, check_hibp_online, parse_entry_metadata, run_local_audit, sha1_hex_upper,
    AuditFinding, AuditReport, EntryMetadata, FindingKind, Severity, DEFAULT_HIBP_URL,
};
use crate::cli::AuditArgs;
use crate::config::{check_sneaky_path, use_color, CliError, Config, Result};
use crate::crypto::{
    decrypt_file_with, find_recipients_file, has_plugin_identity, load_identities,
};

pub fn cmd_audit(config: &Config, args: AuditArgs) -> Result<()> {
    if !config.store_dir.is_dir() {
        return Err(CliError::msg("Error: password store is empty."));
    }

    let sub = args.path.as_deref().unwrap_or("").trim_matches('/');
    check_sneaky_path(sub)?;

    let (files, scope_dir) = resolve_audit_targets(config, sub)?;

    let identities = if config.age_bin.is_none() {
        Some(load_identities(config)?)
    } else {
        None
    };

    let sequential = identities
        .as_deref()
        .map(has_plugin_identity)
        .unwrap_or(false);

    if sequential && files.len() > 10 && !args.json {
        eprintln!(
            "Note: store uses a hardware/plugin identity; auditing {} entries sequentially.",
            files.len()
        );
    }

    let decrypt_one = |path: &PathBuf| -> std::result::Result<EntryMetadata, String> {
        let rel = path
            .strip_prefix(&config.store_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let entry_path = rel.strip_suffix(".age").unwrap_or(&rel).to_string();

        match decrypt_file_with(config, path, identities.as_deref()) {
            Ok(mut plain) => {
                let text = String::from_utf8_lossy(&plain);
                let meta = parse_entry_metadata(&entry_path, &text);
                plain.zeroize();
                Ok(meta)
            }
            Err(_) => Err(entry_path),
        }
    };

    let results: Vec<std::result::Result<EntryMetadata, String>> = if sequential {
        files.iter().map(decrypt_one).collect()
    } else {
        files.par_iter().map(decrypt_one).collect()
    };

    let mut entries = Vec::with_capacity(results.len());
    let mut unreadable = Vec::new();
    for res in results {
        match res {
            Ok(meta) => entries.push(meta),
            Err(path) => unreadable.push(path),
        }
    }

    let recipient_findings = audit_recipients(config, &scope_dir);

    let (breach_counts, breach_mode) = if let Some(ref dump_path) = args.offline {
        let sha1_set = collect_password_sha1s(&entries);
        let counts = check_hibp_offline(&sha1_set, dump_path)?;
        (counts, format!("offline:{}", dump_path.display()))
    } else if args.breach || args.hibp_url.is_some() {
        let base_url = args.hibp_url.as_deref().unwrap_or(DEFAULT_HIBP_URL);
        let sha1_set = collect_password_sha1s(&entries);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let counts = rt.block_on(check_hibp_online(&sha1_set, base_url))?;
        (counts, format!("hibp:{base_url}"))
    } else {
        (HashMap::new(), "off".to_string())
    };

    let report = run_local_audit(
        &entries,
        &unreadable,
        recipient_findings,
        &breach_counts,
        &breach_mode,
        args.skip_2fa,
    );

    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| CliError::msg(format!("Error: failed to serialize report: {e}")))?;
        println!("{json}");
    } else {
        print_human_report(&report, use_color(io::stdout().is_terminal()));
    }

    if let Some(threshold) = args.fail_on {
        if report.has_at_least(threshold.into()) {
            return Err(CliError::msg(format!(
                "Audit failed: findings at or above '{}' severity.",
                Severity::from(threshold).as_str()
            )));
        }
    }

    Ok(())
}

fn resolve_audit_targets(config: &Config, sub: &str) -> Result<(Vec<PathBuf>, PathBuf)> {
    if sub.is_empty() {
        let files = collect_age_files(&config.store_dir);
        return Ok((files, config.store_dir.clone()));
    }

    let single_file = config.entry_file(sub);
    if single_file.is_file() {
        let dir = single_file
            .parent()
            .unwrap_or(&config.store_dir)
            .to_path_buf();
        return Ok((vec![single_file], dir));
    }

    let target_dir = config.entry_path(sub);
    if target_dir.is_dir() {
        let files = collect_age_files(&target_dir);
        return Ok((files, target_dir));
    }

    Err(CliError::msg(format!(
        "Error: {sub} is not in the password store."
    )))
}

fn collect_age_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkDir::new(root).follow_links(true).into_iter();
    for entry in walker.filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        name != ".git" && name != ".extensions"
    }) {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if entry.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("age"))
                .unwrap_or(false)
        {
            out.push(path.to_path_buf());
        }
    }
    out.sort();
    out
}

fn collect_password_sha1s(entries: &[EntryMetadata]) -> BTreeSet<String> {
    entries
        .iter()
        .filter_map(|e| e.password.as_deref())
        .map(sha1_hex_upper)
        .collect()
}

fn audit_recipients(config: &Config, scope_dir: &Path) -> Vec<AuditFinding> {
    let mut recipient_files: BTreeSet<PathBuf> = BTreeSet::new();

    // Include governing `.age-recipients` inherited by `scope_dir`.
    let rel_scope = scope_dir
        .strip_prefix(&config.store_dir)
        .unwrap_or(Path::new(""));
    if let Some(inherited) = find_recipients_file(&config.store_dir, rel_scope) {
        recipient_files.insert(inherited);
    }

    // Include any nested `.age-recipients` under `scope_dir`.
    let walker = WalkDir::new(scope_dir).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        name != ".git" && name != ".extensions"
    }) {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file() && entry.file_name() == ".age-recipients" {
            recipient_files.insert(entry.path().to_path_buf());
        }
    }

    let mut findings = Vec::new();
    for rf in recipient_files {
        let folder = rf
            .parent()
            .and_then(|p| p.strip_prefix(&config.store_dir).ok())
            .map(|p| {
                let s = p.to_string_lossy().replace('\\', "/");
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s
                }
            })
            .unwrap_or_else(|| ".".to_string());

        let contents = match fs::read_to_string(&rf) {
            Ok(c) => c,
            Err(e) => {
                findings.push(AuditFinding {
                    severity: Severity::High,
                    kind: FindingKind::InvalidRecipients,
                    target: folder,
                    message: format!("Could not read .age-recipients: {e}"),
                    breach_count: None,
                    related_entries: Vec::new(),
                });
                continue;
            }
        };

        let recips = match parse_recipients_file(&contents) {
            Ok(r) => r,
            Err(e) => {
                findings.push(AuditFinding {
                    severity: Severity::High,
                    kind: FindingKind::InvalidRecipients,
                    target: folder,
                    message: format!("Invalid .age-recipients: {e}"),
                    breach_count: None,
                    related_entries: Vec::new(),
                });
                continue;
            }
        };

        let refs: Vec<&dyn AgeRecipient> = recips.iter().map(|r| r.as_ref()).collect();
        if let Err(e) = check_recipients_compatibility(&refs) {
            findings.push(AuditFinding {
                severity: Severity::High,
                kind: FindingKind::IncompatibleRecipients,
                target: folder.clone(),
                message: format!("Incompatible recipients in .age-recipients: {e}"),
                breach_count: None,
                related_entries: Vec::new(),
            });
        }

        if recips.len() == 1 {
            findings.push(AuditFinding {
                severity: Severity::Medium,
                kind: FindingKind::SingleRecipient,
                target: folder,
                message: "Folder has only 1 recipient in .age-recipients (add a recovery key)."
                    .to_string(),
                breach_count: None,
                related_entries: Vec::new(),
            });
        }
    }

    findings
}

fn print_human_report(report: &AuditReport, color: bool) {
    let s = &report.summary;
    println!(
        "Passage Audit — {} entries scanned ({} passwords, {} passkeys, {} OTP-only, {} unreadable; breach check: {})",
        s.entries_scanned,
        s.passwords_audited,
        s.passkeys_skipped,
        s.otp_only_skipped,
        s.unreadable_entries,
        s.breach_check_mode
    );

    if report.findings.is_empty() {
        if color {
            println!("\x1b[32mNo issues found.\x1b[0m");
        } else {
            println!("No issues found.");
        }
        return;
    }

    println!();
    for f in &report.findings {
        let badge = format_severity(f.severity, color);
        println!("  [{badge}] {}: {}", f.target, f.message);
        if f.related_entries.len() > 1 {
            println!("           entries: {}", f.related_entries.join(", "));
        }
    }

    println!();
    println!(
        "Summary: {} critical, {} high, {} medium, {} low, {} info",
        s.critical, s.high, s.medium, s.low, s.info
    );
    if s.breach_check_mode == "off" {
        println!("Tip: re-run with --breach (or --offline <hibp-sha1.txt>) to check for leaked passwords.");
    }
}

fn format_severity(severity: Severity, color: bool) -> String {
    let label = severity.label();
    if !color {
        return label.to_string();
    }
    let code = match severity {
        Severity::Critical => "1;31",
        Severity::High => "31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "90",
    };
    format!("\x1b[{code}m{label}\x1b[0m")
}
