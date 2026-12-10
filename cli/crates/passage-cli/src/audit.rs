use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rand::seq::SliceRandom;
use rand::Rng;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use tokio::sync::Semaphore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::{CliError, Result};
use crate::otp::Otp;

pub const DEFAULT_HIBP_URL: &str = "https://api.pwnedpasswords.com";
const MAX_HIBP_CONCURRENCY: usize = 6;
const MIN_BATCH_PREFIXES: usize = 4;

/// Severity level for an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Password strength classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordStrength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
}

/// Deterministic strength assessment shared with PassageKit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrengthAssessment {
    pub strength: PasswordStrength,
    pub entropy_bits: f64,
    pub reasons: Vec<String>,
}

/// Category of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    BreachedPassword,
    VeryWeakPassword,
    WeakPassword,
    ReusedPassword,
    MissingSecondFactor,
    UnreadableEntry,
    InvalidRecipients,
    IncompatibleRecipients,
    SingleRecipient,
}

/// One actionable finding produced by `passage audit`. Never contains plaintext passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub kind: FindingKind,
    /// Entry path (e.g. `github.com/alice`) or folder path (e.g. `.` or `work`).
    pub target: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breach_count: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub related_entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub entries_scanned: usize,
    pub passwords_audited: usize,
    pub passkeys_skipped: usize,
    pub otp_only_skipped: usize,
    pub unreadable_entries: usize,
    pub breach_check_mode: String,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    pub fn has_at_least(&self, min_severity: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= min_severity)
    }
}

/// Metadata extracted from a single decrypted entry (plaintext password is zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EntryMetadata {
    #[zeroize(skip)]
    pub entry_path: String,
    pub password: Option<String>,
    #[zeroize(skip)]
    pub is_passkey: bool,
    #[zeroize(skip)]
    pub is_otp_only: bool,
    #[zeroize(skip)]
    pub has_otp: bool,
    #[zeroize(skip)]
    pub has_login_metadata: bool,
    #[zeroize(skip)]
    pub domain: Option<String>,
    #[zeroize(skip)]
    pub passkey_rp: Option<String>,
}

/// Parses a decrypted `pass`/`passage` entry into audit metadata without retaining unrelated fields.
pub fn parse_entry_metadata(entry_path: &str, text: &str) -> EntryMetadata {
    let normalized = text.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    let first = lines.next().unwrap_or("");

    let mut is_passkey = entry_path.starts_with("passkeys/");
    let mut passkey_rp: Option<String> = None;
    let mut has_username = false;
    let mut url_domain: Option<String> = None;

    for raw in lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(": ") {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key_lower.as_str() {
                "kpex_passkey_relying_party" => {
                    is_passkey = true;
                    if !val.is_empty() {
                        passkey_rp = Some(val.to_ascii_lowercase());
                    }
                }
                "kpex_passkey_credential_id" | "kpex_passkey_user_handle" => {
                    is_passkey = true;
                }
                "username" | "login" | "user" => {
                    if !val.is_empty() {
                        has_username = true;
                    }
                }
                "url" => {
                    if let Some(host) = extract_host(val) {
                        url_domain = Some(host);
                    }
                }
                _ => {}
            }
        }
    }

    let first_lower = first.trim().to_ascii_lowercase();
    let is_otp_only = first_lower.starts_with("otpauth://");
    let has_otp = Otp::parse_entry(&normalized).is_some();

    let password = if is_passkey || is_otp_only || first.is_empty() {
        None
    } else {
        Some(first.to_string())
    };

    let guessed_domain = url_domain.or_else(|| guess_domain_from_path(entry_path));
    if is_passkey && passkey_rp.is_none() {
        passkey_rp = guessed_domain.clone();
    }

    let has_login_metadata = has_username || guessed_domain.is_some();

    EntryMetadata {
        entry_path: entry_path.to_string(),
        password,
        is_passkey,
        is_otp_only,
        has_otp,
        has_login_metadata,
        domain: guessed_domain,
        passkey_rp,
    }
}

fn extract_host(raw: &str) -> Option<String> {
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.contains('.') {
        Some(host.trim_start_matches("www.").to_string())
    } else {
        None
    }
}

fn guess_domain_from_path(entry_path: &str) -> Option<String> {
    for segment in entry_path.split('/') {
        let lower = segment.to_ascii_lowercase();
        if looks_like_domain(&lower) {
            return Some(lower.trim_start_matches("www.").to_string());
        }
    }
    None
}

fn looks_like_domain(s: &str) -> bool {
    if !s.contains('.') || s.starts_with('.') || s.ends_with('.') || s.contains(' ') {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let tld = parts.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// Computes uppercase 40-char SHA-1 hex digest (used for HIBP k-anonymity).
pub fn sha1_hex_upper(password: &str) -> String {
    let digest = Sha1::digest(password.as_bytes());
    hex_upper(&digest)
}

/// Computes lowercase 64-char SHA-256 hex digest (used in-memory for reuse grouping).
pub fn sha256_hex(password: &str) -> String {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Top leaked/default passwords (English + German + common keyboard walks).
/// Checked case-insensitively both verbatim and after stripping trailing digits/symbols.
const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "passwort",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "0123456789",
    "987654321",
    "111111",
    "000000",
    "123123",
    "1234",
    "12345",
    "qwerty",
    "qwertyuiop",
    "qwertz",
    "qwertzuiop",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "yxcvbnm",
    "1q2w3e4r",
    "1q2w3e4r5t",
    "1qaz2wsx",
    "qaywsx",
    "admin",
    "administrator",
    "root",
    "toor",
    "letmein",
    "welcome",
    "willkommen",
    "geheim",
    "secret",
    "hallo",
    "hello",
    "test",
    "testing",
    "guest",
    "default",
    "changeme",
    "changeit",
    "iloveyou",
    "ichliebedich",
    "sunshine",
    "princess",
    "monkey",
    "dragon",
    "football",
    "fussball",
    "baseball",
    "soccer",
    "shadow",
    "master",
    "superman",
    "batman",
    "trustno1",
    "starwars",
    "pokemon",
    "michael",
    "jennifer",
    "jessica",
    "daniel",
    "thomas",
    "stefan",
    "andreas",
    "markus",
    "christian",
    "alexander",
    "schatz",
    "schatzi",
    "sommer",
    "winter",
    "fruehling",
    "herbst",
    "summer",
    "spring",
    "autumn",
    "berlin",
    "hamburg",
    "muenchen",
    "deutschland",
    "germany",
    "abc123",
    "abcdef",
    "abcdefg",
    "abcdefgh",
    "abcd1234",
    "p@ssw0rd",
    "p@ssword",
    "passw0rd",
    "pa$$word",
    "p4ssw0rd",
    "access",
    "login",
    "server",
    "service",
    "backup",
    "office",
    "company",
    "internet",
    "computer",
    "security",
    "monitor",
    "network",
    "database",
    "postgres",
    "oracle",
    "ubuntu",
    "debian",
    "linux",
    "windows",
    "apple",
    "iphone",
    "google",
    "amazon",
    "facebook",
    "hunter2",
    "correcthorsebatterystaple",
    "myvoiceismypassport",
    "zaq12wsx",
    "xsw21qaz",
    "qazwsx",
    "qazwsxedc",
    "rfvtgb",
    "tgbnhy",
    "654321",
    "666666",
    "888888",
    "999999",
    "112233",
    "121212",
    "7777777",
    "1q2w3e",
    "a1b2c3",
    "qwerty123",
    "qwertz123",
    "password1",
    "password123",
    "passwort1",
    "passwort123",
    "admin123",
    "welcome1",
    "letmein1",
    "iloveyou1",
    "start123",
    "initial",
    "temp",
    "temporary",
    "demo",
    "sample",
    "example",
];

const KEYBOARD_ROWS: &[&str] = &[
    "qwertyuiop",
    "qwertzuiop",
    "asdfghjkl",
    "zxcvbnm",
    "yxcvbnm",
    "1234567890",
    "0987654321",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
];

/// Deterministic password strength estimator (mirrored 1-for-1 in PassageKit `PasswordStrength.swift`).
pub fn assess_password_strength(password: &str) -> StrengthAssessment {
    let chars: Vec<char> = password.chars().collect();
    let len = chars.len();
    let mut reasons = Vec::new();

    if len == 0 {
        return StrengthAssessment {
            strength: PasswordStrength::VeryWeak,
            entropy_bits: 0.0,
            reasons: vec!["empty password".to_string()],
        };
    }

    let lower = password.to_ascii_lowercase();
    let stripped_base = strip_common_affixes(&lower);
    let leet_base = deleet(&stripped_base);

    let is_common_exact = COMMON_PASSWORDS.contains(&lower.as_str());
    let is_common_base = !stripped_base.is_empty()
        && (COMMON_PASSWORDS.contains(&stripped_base.as_str())
            || COMMON_PASSWORDS.contains(&leet_base.as_str()));

    if is_common_exact {
        return StrengthAssessment {
            strength: PasswordStrength::VeryWeak,
            entropy_bits: 8.0,
            reasons: vec!["common breached password".to_string()],
        };
    }

    // Check diceware-style passphrase (e.g. `correct-horse-battery-staple-mango` from `passage generate --words 5`).
    if let Some(passphrase_bits) = detect_passphrase_entropy(&chars, password) {
        if !is_common_base {
            let strength = classify_bits(passphrase_bits, len);
            if passphrase_bits < 60.0 {
                reasons.push("short passphrase".to_string());
            }
            return StrengthAssessment {
                strength,
                entropy_bits: round1(passphrase_bits),
                reasons,
            };
        }
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_unicode = false;
    let mut unique_chars = HashSet::with_capacity(len);

    for &c in &chars {
        unique_chars.insert(c);
        if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if c.is_ascii() {
            has_symbol = true;
        } else {
            has_unicode = true;
        }
    }

    let mut pool: usize = 0;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    if has_unicode {
        pool += 64;
    }
    let pool = pool.max(1);

    let mut effective_len = len as f64;

    // Penalize consecutive identical characters (e.g. `aaaa`).
    let mut repeat_excess = 0usize;
    for w in chars.windows(2) {
        if w[0] == w[1] {
            repeat_excess += 1;
        }
    }
    if repeat_excess > 0 {
        effective_len -= repeat_excess as f64 * 0.75;
        if repeat_excess >= 3 {
            reasons.push("repeated characters".to_string());
        }
    }

    // Penalize sequential/keyboard runs of length >= 4.
    let seq_penalty = keyboard_and_sequence_penalty(&lower);
    if seq_penalty > 0.0 {
        effective_len -= seq_penalty;
        reasons.push("keyboard or sequential pattern".to_string());
    }

    // Penalize repeated halves / chunks (e.g. `abc123abc123`).
    if len >= 6 {
        let half = len / 2;
        if chars[..half] == chars[len - half..] {
            effective_len = (effective_len * 0.55).min(half as f64 + 1.0);
            reasons.push("repeated pattern".to_string());
        }
    }

    // Cap effective length when unique character count is tiny.
    if unique_chars.len() <= 3 {
        effective_len = effective_len.min(unique_chars.len() as f64 + 1.0);
        if !reasons.iter().any(|r| r.contains("repeated")) {
            reasons.push("very few unique characters".to_string());
        }
    }

    effective_len = effective_len.max(1.0);
    let mut bits = effective_len * (pool as f64).log2();

    // Common base word with simple digits/symbols appended (e.g. `Passwort2025!`).
    if is_common_base {
        let extra = len.saturating_sub(stripped_base.len());
        bits = bits.min(18.0 + (extra as f64) * 3.5);
        reasons.push("based on a common password".to_string());
    }

    if len < 8 {
        reasons.push("shorter than 8 characters".to_string());
    } else if len < 10 && bits < 60.0 {
        reasons.push("shorter than 10 characters".to_string());
    }

    let mut strength = classify_bits(bits, len);
    if is_common_base && strength > PasswordStrength::Weak {
        strength = PasswordStrength::Weak;
    }

    StrengthAssessment {
        strength,
        entropy_bits: round1(bits),
        reasons,
    }
}

fn classify_bits(bits: f64, len: usize) -> PasswordStrength {
    if len < 8 || bits < 36.0 {
        PasswordStrength::VeryWeak
    } else if len < 10 || bits < 48.0 {
        PasswordStrength::Weak
    } else if bits < 60.0 {
        PasswordStrength::Fair
    } else {
        PasswordStrength::Strong
    }
}

fn detect_passphrase_entropy(chars: &[char], password: &str) -> Option<f64> {
    if chars.len() < 16 {
        return None;
    }
    let sep = ['-', '_', ' ', '.']
        .into_iter()
        .find(|&s| password.matches(s).count() >= 3)?;
    let words: Vec<&str> = password.split(sep).filter(|w| !w.is_empty()).collect();
    if words.len() < 4 {
        return None;
    }
    let mut distinct = HashSet::new();
    for w in &words {
        let trimmed = w.trim_end_matches(|c: char| c.is_ascii_digit());
        if trimmed.len() < 3 || !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        distinct.insert(trimmed.to_ascii_lowercase());
    }
    if distinct.len() < 3 {
        return None;
    }
    // Conservative ~12.9 bits per distinct EFF-sized word (log2(7776) ≈ 12.92),
    // discounted slightly if words are very short (< 4 chars).
    let avg_len = words.iter().map(|w| w.len()).sum::<usize>() as f64 / (words.len() as f64);
    let bits_per_word = if avg_len >= 4.0 { 12.9 } else { 10.5 };
    Some((distinct.len() as f64) * bits_per_word)
}

fn strip_common_affixes(lower: &str) -> String {
    lower
        .trim_matches(|c: char| c.is_ascii_digit() || c.is_ascii_punctuation() || c.is_whitespace())
        .to_string()
}

fn deleet(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '3' => 'e',
            '1' | '!' => 'i',
            '0' => 'o',
            '$' | '5' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

fn keyboard_and_sequence_penalty(lower: &str) -> f64 {
    let bytes = lower.as_bytes();
    if bytes.len() < 4 {
        return 0.0;
    }
    let mut matched = vec![false; bytes.len()];
    for row in KEYBOARD_ROWS {
        let row_bytes = row.as_bytes();
        let mut i = 0;
        while i + 4 <= bytes.len() {
            let slice = &bytes[i..i + 4];
            if row_bytes.windows(4).any(|w| w == slice) {
                for m in &mut matched[i..i + 4] {
                    *m = true;
                }
            }
            i += 1;
        }
    }
    let count = matched.into_iter().filter(|&m| m).count();
    if count >= 4 {
        (count - 2) as f64 * 0.75
    } else {
        0.0
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Runs local hygiene checks over already-decrypted `EntryMetadata` items plus recipient findings.
pub fn run_local_audit(
    entries: &[EntryMetadata],
    unreadable_paths: &[String],
    recipient_findings: Vec<AuditFinding>,
    breach_counts: &HashMap<String, u64>,
    breach_check_mode: &str,
    skip_2fa: bool,
) -> AuditReport {
    let mut findings = recipient_findings;

    let mut passwords_audited = 0usize;
    let mut passkeys_skipped = 0usize;
    let mut otp_only_skipped = 0usize;

    // Track passkey relying parties so password entries covered by a passkey don't trigger missing-2FA.
    let passkey_rps: HashSet<String> = entries
        .iter()
        .filter(|e| e.is_passkey)
        .filter_map(|e| e.passkey_rp.clone())
        .collect();

    // Group identical passwords by in-memory SHA-256 hash.
    let mut reuse_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for entry in entries {
        if entry.is_passkey {
            passkeys_skipped += 1;
            continue;
        }
        if entry.is_otp_only {
            otp_only_skipped += 1;
            continue;
        }
        let Some(ref pw) = entry.password else {
            continue;
        };
        passwords_audited += 1;

        // 1. Breach findings (if breach check ran)
        let sha1 = sha1_hex_upper(pw);
        if let Some(&count) = breach_counts.get(&sha1) {
            if count > 0 {
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    kind: FindingKind::BreachedPassword,
                    target: entry.entry_path.clone(),
                    message: format!(
                        "Password appeared in {count} known data breach{}.",
                        if count == 1 { "" } else { "es" }
                    ),
                    breach_count: Some(count),
                    related_entries: Vec::new(),
                });
            }
        }

        // 2. Password strength
        let assessment = assess_password_strength(pw);
        match assessment.strength {
            PasswordStrength::VeryWeak => {
                let detail = if assessment.reasons.is_empty() {
                    format!("~{:.0} bits", assessment.entropy_bits)
                } else {
                    assessment.reasons.join(", ")
                };
                findings.push(AuditFinding {
                    severity: Severity::High,
                    kind: FindingKind::VeryWeakPassword,
                    target: entry.entry_path.clone(),
                    message: format!("Very weak password ({detail})."),
                    breach_count: None,
                    related_entries: Vec::new(),
                });
            }
            PasswordStrength::Weak => {
                let detail = if assessment.reasons.is_empty() {
                    format!("~{:.0} bits", assessment.entropy_bits)
                } else {
                    assessment.reasons.join(", ")
                };
                findings.push(AuditFinding {
                    severity: Severity::Medium,
                    kind: FindingKind::WeakPassword,
                    target: entry.entry_path.clone(),
                    message: format!("Weak password ({detail})."),
                    breach_count: None,
                    related_entries: Vec::new(),
                });
            }
            PasswordStrength::Fair | PasswordStrength::Strong => {}
        }

        // 3. Reuse grouping
        let digest = sha256_hex(pw);
        reuse_groups
            .entry(digest)
            .or_default()
            .push(entry.entry_path.clone());

        // 4. Missing 2FA / passkey hint (informational)
        if !skip_2fa && entry.has_login_metadata && !entry.has_otp {
            let covered_by_passkey = entry
                .domain
                .as_ref()
                .map(|d| passkey_rps.contains(d))
                .unwrap_or(false);
            if !covered_by_passkey {
                findings.push(AuditFinding {
                    severity: Severity::Info,
                    kind: FindingKind::MissingSecondFactor,
                    target: entry.entry_path.clone(),
                    message: "Login entry has no OTP or passkey configured.".to_string(),
                    breach_count: None,
                    related_entries: Vec::new(),
                });
            }
        }
    }

    // Emit reuse clusters (one finding per shared cluster so output stays clean & actionable).
    for mut paths in reuse_groups.into_values() {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let primary = paths[0].clone();
        let count = paths.len();
        findings.push(AuditFinding {
            severity: Severity::Medium,
            kind: FindingKind::ReusedPassword,
            target: primary,
            message: format!("Password is reused across {count} entries."),
            breach_count: None,
            related_entries: paths,
        });
    }

    // Emit unreadable entries.
    for path in unreadable_paths {
        findings.push(AuditFinding {
            severity: Severity::High,
            kind: FindingKind::UnreadableEntry,
            target: path.clone(),
            message: "Entry could not be decrypted with current identities.".to_string(),
            breach_count: None,
            related_entries: Vec::new(),
        });
    }

    // Sort highest severity first, then kind, then target path.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.target.cmp(&b.target))
    });

    let mut summary = AuditSummary {
        entries_scanned: entries.len() + unreadable_paths.len(),
        passwords_audited,
        passkeys_skipped,
        otp_only_skipped,
        unreadable_entries: unreadable_paths.len(),
        breach_check_mode: breach_check_mode.to_string(),
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };

    for f in &findings {
        match f.severity {
            Severity::Critical => summary.critical += 1,
            Severity::High => summary.high += 1,
            Severity::Medium => summary.medium += 1,
            Severity::Low => summary.low += 1,
            Severity::Info => summary.info += 1,
        }
    }

    AuditReport { summary, findings }
}

/// Parses an HIBP `/range/{prefix}` response body into `(full_40_char_upper_sha1 -> count)`.
/// Entries with count 0 (added by `Add-Padding: true`) are ignored.
pub fn parse_hibp_range_response(prefix: &str, body: &str) -> HashMap<String, u64> {
    let prefix_upper = prefix.to_ascii_uppercase();
    let mut out = HashMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let Some((suffix, count_str)) = trimmed.split_once(':') else {
            continue;
        };
        let suffix_clean = suffix.trim();
        if suffix_clean.len() != 35 || !suffix_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(count) = count_str.trim().parse::<u64>() else {
            continue;
        };
        if count == 0 {
            continue;
        }
        out.insert(
            format!("{prefix_upper}{}", suffix_clean.to_ascii_uppercase()),
            count,
        );
    }
    out
}

/// Queries an HIBP-compatible `/range/{5-hex}` API using k-anonymity with:
/// - `Add-Padding: true` header
/// - deduplicated prefixes
/// - random dummy prefixes when querying small sets (< 4 unique prefixes)
/// - shuffled request order and bounded concurrency
pub async fn check_hibp_online(
    sha1_hashes: &BTreeSet<String>,
    base_url: &str,
) -> Result<HashMap<String, u64>> {
    if sha1_hashes.is_empty() {
        return Ok(HashMap::new());
    }

    let mut prefixes_set: HashSet<String> = sha1_hashes
        .iter()
        .filter(|h| h.len() == 40)
        .map(|h| h[..5].to_ascii_uppercase())
        .collect();

    // Pad tiny batches with random dummy prefixes so single-entry lookups don't stand out.
    let mut rng = rand::thread_rng();
    while prefixes_set.len() < MIN_BATCH_PREFIXES {
        let dummy: u32 = rng.gen_range(0..=0xFFFFF);
        prefixes_set.insert(format!("{dummy:05X}"));
    }

    let mut prefixes: Vec<String> = prefixes_set.into_iter().collect();
    prefixes.shuffle(&mut rng);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("passage-cli/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| CliError::msg(format!("Error: could not create HTTP client: {e}")))?;

    let base = base_url.trim_end_matches('/').to_string();
    let sem = Arc::new(Semaphore::new(MAX_HIBP_CONCURRENCY));
    let mut handles = Vec::with_capacity(prefixes.len());

    for prefix in prefixes {
        let client = client.clone();
        let base = base.clone();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|e| CliError::msg(format!("Error: semaphore closed: {e}")))?;
            fetch_hibp_prefix(&client, &base, &prefix).await
        }));
    }

    let mut matches = HashMap::new();
    for handle in handles {
        let range_map = handle
            .await
            .map_err(|e| CliError::msg(format!("Error: breach-check task failed: {e}")))??;
        for (full_hash, count) in range_map {
            if sha1_hashes.contains(&full_hash) {
                matches.insert(full_hash, count);
            }
        }
    }

    Ok(matches)
}

async fn fetch_hibp_prefix(
    client: &reqwest::Client,
    base_url: &str,
    prefix: &str,
) -> Result<HashMap<String, u64>> {
    let url = format!("{base_url}/range/{prefix}");
    let mut attempt = 0u32;
    loop {
        let resp = client
            .get(&url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|e| CliError::msg(format!("Error: HIBP request failed for {url}: {e}")))?;

        let status = resp.status();
        if status.is_success() {
            let body = resp
                .text()
                .await
                .map_err(|e| CliError::msg(format!("Error: failed reading HIBP response: {e}")))?;
            return Ok(parse_hibp_range_response(prefix, &body));
        }

        if (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()) && attempt < 2 {
            attempt += 1;
            let delay_secs = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(u64::from(attempt))
                .min(5);
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            continue;
        }

        return Err(CliError::msg(format!(
            "Error: HIBP endpoint {url} returned HTTP {status}."
        )));
    }
}

/// Checks SHA-1 hashes against a local sorted HIBP SHA-1 dump (`HASH:COUNT` lines) via O(log N)
/// binary search on disk — works on multi-GB dumps with near-zero RAM.
pub fn check_hibp_offline(
    sha1_hashes: &BTreeSet<String>,
    dump_path: &Path,
) -> Result<HashMap<String, u64>> {
    let file = File::open(dump_path).map_err(|e| {
        CliError::msg(format!(
            "Error: could not open offline HIBP dump {}: {e}",
            dump_path.display()
        ))
    })?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Err(CliError::msg(format!(
            "Error: offline HIBP dump {} is empty.",
            dump_path.display()
        )));
    }

    let mut reader = BufReader::new(file);
    let mut matches = HashMap::new();

    for target in sha1_hashes {
        if target.len() != 40 {
            continue;
        }
        if let Some(count) = binary_search_hibp_file(&mut reader, file_len, target)? {
            if count > 0 {
                matches.insert(target.clone(), count);
            }
        }
    }

    Ok(matches)
}

fn binary_search_hibp_file(
    reader: &mut BufReader<File>,
    file_len: u64,
    target_upper: &str,
) -> Result<Option<u64>> {
    let mut low: u64 = 0;
    let mut high: u64 = file_len;
    let mut line = String::new();

    while low < high {
        let mid = low + (high - low) / 2;
        reader.seek(SeekFrom::Start(mid))?;

        if mid > 0 {
            line.clear();
            let skipped = reader.read_line(&mut line)?;
            if skipped == 0 {
                high = mid;
                continue;
            }
        }

        let line_start = reader.stream_position()?;
        if line_start >= high {
            // Line at `mid` starts past `high`; scan linearly in [low, high) as base case.
            return linear_scan_hibp_range(reader, low, high, target_upper);
        }

        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            high = mid;
            continue;
        }

        let trimmed = line.trim();
        let Some((hash_part, count_part)) = trimmed.split_once(':') else {
            return Err(CliError::msg(
                "Error: offline HIBP dump has invalid line format (expected 40-char SHA1:COUNT).",
            ));
        };
        let hash_upper = hash_part.trim().to_ascii_uppercase();
        match hash_upper.as_str().cmp(target_upper) {
            std::cmp::Ordering::Equal => {
                let count = count_part.trim().parse::<u64>().unwrap_or(0);
                return Ok(Some(count));
            }
            std::cmp::Ordering::Less => {
                low = reader.stream_position()?;
            }
            std::cmp::Ordering::Greater => {
                high = line_start;
            }
        }
    }

    Ok(None)
}

fn linear_scan_hibp_range(
    reader: &mut BufReader<File>,
    low: u64,
    high: u64,
    target_upper: &str,
) -> Result<Option<u64>> {
    reader.seek(SeekFrom::Start(low))?;
    let mut line = String::new();
    while reader.stream_position()? < high {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if let Some((hash_part, count_part)) = trimmed.split_once(':') {
            let hash_upper = hash_part.trim().to_ascii_uppercase();
            match hash_upper.as_str().cmp(target_upper) {
                std::cmp::Ordering::Equal => {
                    return Ok(Some(count_part.trim().parse::<u64>().unwrap_or(0)));
                }
                std::cmp::Ordering::Greater => return Ok(None),
                std::cmp::Ordering::Less => {}
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn strength_classifier_handles_common_weak_and_passphrases() {
        assert_eq!(
            assess_password_strength("password").strength,
            PasswordStrength::VeryWeak
        );
        assert_eq!(
            assess_password_strength("Passwort2025!").strength,
            PasswordStrength::VeryWeak
        );
        assert_eq!(
            assess_password_strength("k8m3p9x2z").strength,
            PasswordStrength::Weak
        );
        assert_eq!(
            assess_password_strength("12345678").strength,
            PasswordStrength::VeryWeak
        );
        assert_eq!(
            assess_password_strength("qwerty123").strength,
            PasswordStrength::VeryWeak
        );
        assert_eq!(
            assess_password_strength("short1!").strength,
            PasswordStrength::VeryWeak
        );
        // Passage default 5-word EFF diceware passphrase must score Strong
        assert_eq!(
            assess_password_strength("copper-lantern-velvet-orbit-mango").strength,
            PasswordStrength::Strong
        );
        // 4-word EFF passphrase scores Fair
        assert_eq!(
            assess_password_strength("copper-lantern-velvet-orbit").strength,
            PasswordStrength::Fair
        );
        // 20-char random password scores Strong
        assert_eq!(
            assess_password_strength("K9#mP2$vL8@nQ4!xR7%w").strength,
            PasswordStrength::Strong
        );
    }

    #[test]
    fn hibp_range_parser_ignores_zero_padding() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let sha1 = sha1_hex_upper("password");
        assert_eq!(sha1, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");

        let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n\
                    00000000000000000000000000000000000:0\r\n";
        let parsed = parse_hibp_range_response("5BAA6", body);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.get(&sha1), Some(&9_545_824));
    }

    #[test]
    fn offline_binary_search_finds_first_middle_last_and_misses() {
        let mut f = NamedTempFile::new().unwrap();
        let h1 = sha1_hex_upper("alpha-test-pw");
        let h2 = sha1_hex_upper("password");
        let h3 = sha1_hex_upper("omega-test-pw");
        let miss = sha1_hex_upper("definitely-not-present-xyz");

        let mut rows = vec![
            (h1.clone(), 12u64),
            (h2.clone(), 9_545_824u64),
            (h3.clone(), 1u64),
        ];
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (h, c) in &rows {
            writeln!(f, "{h}:{c}").unwrap();
        }
        f.flush().unwrap();

        let queries: BTreeSet<String> = [h1.clone(), h2.clone(), h3.clone(), miss.clone()]
            .into_iter()
            .collect();
        let found = check_hibp_offline(&queries, f.path()).unwrap();
        assert_eq!(found.get(&h1), Some(&12));
        assert_eq!(found.get(&h2), Some(&9_545_824));
        assert_eq!(found.get(&h3), Some(&1));
        assert!(!found.contains_key(&miss));
    }
}
