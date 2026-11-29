//! Parsing helpers for recipients (`.age-recipients`, `-r`, `-R`) and identities (`-i`, `identities`).

use crate::error::{AgeError, Result};
use crate::hybrid::{HybridIdentity, HybridRecipient};
use crate::plugin::{identity_plugin_name, recipient_plugin_name, PluginIdentity, PluginRecipient};
use crate::ssh::{parse_ssh_identity, SshEd25519Recipient, SshRsaRecipient};
use crate::tag::TagRecipient;
use crate::x25519::{X25519Identity, X25519Recipient};
use crate::{AgeIdentity, AgeRecipient};

/// Parses a single recipient string:
/// - `age1pq1...` -> `HybridRecipient` (native X-Wing)
/// - `age1tag1...` / `age1tagpq1...` / `age1se1...` / `age1yubikey1...` -> `TagRecipient` (native!)
/// - `age1<plugin>1...` -> `PluginRecipient` (`age-plugin-<plugin> --age-plugin=recipient-v1`)
/// - `age1...` -> `X25519Recipient`
/// - `ssh-ed25519 ...` -> `SshEd25519Recipient`
/// - `ssh-rsa ...` -> `SshRsaRecipient`
pub fn parse_recipient(s: &str) -> Result<Box<dyn AgeRecipient>> {
    let s = s.trim();
    if s.starts_with("age1pq1") {
        return Ok(Box::new(HybridRecipient::parse(s)?));
    }
    if s.starts_with("age1tag1")
        || s.starts_with("age1tagpq1")
        || s.starts_with("age1se1")
        || s.starts_with("age1yubikey1")
    {
        return Ok(Box::new(TagRecipient::parse(s)?));
    }
    if s.starts_with("age1") {
        if recipient_plugin_name(s).is_some() {
            return Ok(Box::new(PluginRecipient::parse(s)?));
        }
        return Ok(Box::new(X25519Recipient::parse(s)?));
    }
    if s.starts_with("ssh-ed25519 ") {
        return Ok(Box::new(SshEd25519Recipient::parse(s)?));
    }
    if s.starts_with("ssh-rsa ") {
        return Ok(Box::new(SshRsaRecipient::parse(s)?));
    }
    if s.starts_with("ssh-") {
        return Err(AgeError::InvalidEncoding(
            "only ssh-ed25519 and ssh-rsa SSH keys can be used as recipients".into(),
        ));
    }
    Err(AgeError::InvalidEncoding(format!(
        "unknown recipient type: {s}"
    )))
}

/// Parses a recipients file (`.age-recipients` / `-R`): one recipient per line,
/// ignoring blank lines and `#` comments.
pub fn parse_recipients_file(contents: &str) -> Result<Vec<Box<dyn AgeRecipient>>> {
    let mut out = Vec::new();
    for (idx, line) in contents.split('\n').enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let r = parse_recipient(l)
            .map_err(|e| AgeError::InvalidEncoding(format!("line {}: {e}", idx + 1)))?;
        out.push(r);
    }
    if out.is_empty() {
        return Err(AgeError::NoRecipients);
    }
    Ok(out)
}

/// Parses a single identity line (`AGE-SECRET-KEY-1...`, `AGE-SECRET-KEY-PQ-1...`,
/// or `AGE-PLUGIN-<NAME>-1...`).
pub fn parse_identity_line(s: &str) -> Result<Box<dyn AgeIdentity>> {
    let l = s.trim();
    if l.starts_with("AGE-SECRET-KEY-PQ-1") {
        return Ok(Box::new(HybridIdentity::parse(l)?));
    }
    if l.starts_with("AGE-SECRET-KEY-1") {
        return Ok(Box::new(X25519Identity::parse(l)?));
    }
    if l.starts_with("AGE-PLUGIN-") && identity_plugin_name(l).is_some() {
        return Ok(Box::new(PluginIdentity::parse(l)?));
    }
    Err(AgeError::InvalidEncoding(format!(
        "unknown identity type: {l}"
    )))
}

/// Parses an identity file (age native identities, `AGE-PLUGIN-*` identities,
/// or an unencrypted OpenSSH / RSA PEM private key file).
pub fn parse_identities_file(contents: &str) -> Result<Vec<Box<dyn AgeIdentity>>> {
    let trimmed = contents.trim();
    if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        || trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----")
        || trimmed.starts_with("-----BEGIN PRIVATE KEY-----")
    {
        return Ok(vec![parse_ssh_identity(trimmed)?]);
    }

    let mut out = Vec::new();
    for (idx, line) in contents.split('\n').enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let id = parse_identity_line(l)
            .map_err(|e| AgeError::InvalidEncoding(format!("line {}: {e}", idx + 1)))?;
        out.push(id);
    }
    if out.is_empty() {
        return Err(AgeError::InvalidEncoding("no identities found".into()));
    }
    Ok(out)
}
