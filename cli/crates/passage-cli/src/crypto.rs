use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use passage_age::{
    parse_identities_file, parse_recipient, parse_recipients_file, AgeIdentity, AgeRecipient,
    HybridIdentity, X25519Identity,
};
use tempfile::NamedTempFile;
use zeroize::Zeroize;

use crate::config::{set_mode_600, set_mode_700, CliError, Config, Result};

/// How recipients were resolved for an encryption target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientSource {
    RecipientsFile(PathBuf),
    RecipientsEnv(String),
    IdentitiesFile(PathBuf),
}

/// Finds the nearest `.age-recipients` walking up from `store_dir/rel_dir` to `store_dir`.
pub fn find_recipients_file(store_dir: &Path, rel_dir: &Path) -> Option<PathBuf> {
    let mut current = if rel_dir.as_os_str().is_empty() || rel_dir == Path::new(".") {
        store_dir.to_path_buf()
    } else {
        store_dir.join(rel_dir)
    };

    loop {
        let candidate = current.join(".age-recipients");
        if candidate.is_file() {
            return Some(candidate);
        }
        if current == store_dir || !current.starts_with(store_dir) {
            return None;
        }
        current = current.parent()?.to_path_buf();
    }
}

/// Resolves the recipient source for a relative directory inside the store.
pub fn resolve_recipient_source(config: &Config, rel_dir: &Path) -> RecipientSource {
    if let Some(ref rf) = config.recipients_file {
        return RecipientSource::RecipientsFile(rf.clone());
    }
    if let Some(ref env_recips) = config.recipients_env {
        return RecipientSource::RecipientsEnv(env_recips.clone());
    }
    if let Some(found) = find_recipients_file(&config.store_dir, rel_dir) {
        return RecipientSource::RecipientsFile(found);
    }
    RecipientSource::IdentitiesFile(config.identities_file.clone())
}

/// Loads `AgeRecipient` objects from the resolved recipient source.
pub fn load_recipients(config: &Config, rel_dir: &Path) -> Result<Vec<Box<dyn AgeRecipient>>> {
    match resolve_recipient_source(config, rel_dir) {
        RecipientSource::RecipientsFile(path) => {
            let contents = fs::read_to_string(&path).map_err(|e| {
                CliError::msg(format!(
                    "Error: could not read recipients file {}: {e}",
                    path.display()
                ))
            })?;
            Ok(parse_recipients_file(&contents)?)
        }
        RecipientSource::RecipientsEnv(spec) => {
            let mut out = Vec::new();
            for token in spec.split_whitespace() {
                out.push(parse_recipient(token)?);
            }
            if out.is_empty() {
                return Err(CliError::msg("Error: PASSAGE_RECIPIENTS is empty."));
            }
            Ok(out)
        }
        RecipientSource::IdentitiesFile(path) => recipients_from_identities_file(&path),
    }
}

/// Derives public recipients from a native age identities file (fallback when no `.age-recipients`).
pub fn recipients_from_identities_file(path: &Path) -> Result<Vec<Box<dyn AgeRecipient>>> {
    if !path.is_file() {
        return Err(missing_identity_error(path));
    }
    let mut contents = fs::read_to_string(path)?;
    let mut out: Vec<Box<dyn AgeRecipient>> = Vec::new();
    for line in contents.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.starts_with("AGE-SECRET-KEY-PQ-1") {
            let id = HybridIdentity::parse(l)?;
            out.push(Box::new(id.recipient()));
        } else if l.starts_with("AGE-SECRET-KEY-1") {
            let id = X25519Identity::parse(l)?;
            out.push(Box::new(id.recipient()));
        } else if l.starts_with("AGE-PLUGIN-") {
            contents.zeroize();
            return Err(CliError::msg(format!(
                "Error: cannot derive recipient directly from plugin identity in {}. Create a .age-recipients file in your store.",
                path.display()
            )));
        }
    }
    contents.zeroize();
    if out.is_empty() {
        return Err(CliError::msg(format!(
            "Error: no native age identities found in {} to derive recipients from.",
            path.display()
        )));
    }
    Ok(out)
}

/// Loads all decryption identities from `config.identities_file`.
pub fn load_identities(config: &Config) -> Result<Vec<Box<dyn AgeIdentity>>> {
    if !config.identities_file.is_file() {
        return Err(missing_identity_error(&config.identities_file));
    }
    let mut contents = fs::read_to_string(&config.identities_file)?;
    let res = parse_identities_file(&contents);
    contents.zeroize();
    Ok(res?)
}

/// Returns true if any identity in `identities` is an external `age-plugin-*` identity.
pub fn has_plugin_identity(identities: &[Box<dyn AgeIdentity>]) -> bool {
    identities.iter().any(|i| i.as_plugin_identity().is_some())
}

pub fn missing_identity_error(path: &Path) -> CliError {
    CliError::msg(format!(
        "Error: You must place an age identity at {}:\n    passage init\nor pair with an existing device:\n    passage pair\nbefore you may use the local password store.",
        path.display()
    ))
}

/// Encrypts `plaintext` for `rel_dir` and writes atomically to `dest_file` (`0o600`).
pub fn encrypt_to_file(
    config: &Config,
    rel_dir: &Path,
    dest_file: &Path,
    plaintext: &[u8],
) -> Result<()> {
    if let Some(ref age_bin) = config.age_bin {
        return external_age_encrypt(config, age_bin, rel_dir, dest_file, plaintext);
    }
    let recipients = load_recipients(config, rel_dir)?;
    let refs: Vec<&dyn AgeRecipient> = recipients.iter().map(|r| r.as_ref()).collect();
    let ciphertext = passage_age::encrypt(plaintext, &refs, false)?;
    atomic_write(dest_file, &ciphertext)
}

/// Decrypts an `.age` file using preloaded identities (or external `PASSAGE_AGE` if configured).
pub fn decrypt_file_with(
    config: &Config,
    src_file: &Path,
    identities: Option<&[Box<dyn AgeIdentity>]>,
) -> Result<Vec<u8>> {
    if let Some(ref age_bin) = config.age_bin {
        return external_age_decrypt(config, age_bin, src_file);
    }
    let ciphertext = fs::read(src_file)?;
    match identities {
        Some(ids) => {
            let refs: Vec<&dyn AgeIdentity> = ids.iter().map(|i| i.as_ref()).collect();
            Ok(passage_age::decrypt(&ciphertext, &refs)?)
        }
        None => {
            let ids = load_identities(config)?;
            let refs: Vec<&dyn AgeIdentity> = ids.iter().map(|i| i.as_ref()).collect();
            Ok(passage_age::decrypt(&ciphertext, &refs)?)
        }
    }
}

/// Atomically writes `data` to `dest` via a `0o600` temp file in the same directory.
pub fn atomic_write(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    set_mode_600(tmp.path())?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|e| {
        CliError::msg(format!(
            "Error: failed to persist {}: {}",
            dest.display(),
            e.error
        ))
    })?;
    set_mode_600(dest)?;
    Ok(())
}

/// Determines store mode (`"pq"` or `"classic"`) from `.age-recipients` or `identities_file`.
pub fn detect_store_mode(config: &Config) -> Result<String> {
    let recips = load_recipients(config, Path::new(""))?;
    let refs: Vec<&dyn AgeRecipient> = recips.iter().map(|r| r.as_ref()).collect();
    passage_age::check_recipients_compatibility(&refs)?;
    let is_pq = recips.iter().any(|r| r.labels().contains("postquantum"));
    Ok(if is_pq { "pq" } else { "classic" }.to_string())
}

/// Secure temporary directory that prefers `/dev/shm` on Linux and zero-overwrites all files on drop.
pub struct SecureTempDir {
    path: PathBuf,
    in_shm: bool,
}

impl SecureTempDir {
    pub fn new() -> Result<Self> {
        let (base, in_shm) = Self::choose_base();
        let dir = tempfile::Builder::new()
            .prefix("passage.")
            .tempdir_in(&base)?;
        let path = dir.keep();
        set_mode_700(&path)?;
        Ok(Self { path, in_shm })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn in_shm(&self) -> bool {
        self.in_shm
    }

    #[cfg(target_os = "linux")]
    fn choose_base() -> (PathBuf, bool) {
        let shm = Path::new("/dev/shm");
        if shm.is_dir() {
            if let Ok(test) = tempfile::Builder::new()
                .prefix(".passage-probe.")
                .tempfile_in(shm)
            {
                drop(test);
                return (shm.to_path_buf(), true);
            }
        }
        (std::env::temp_dir(), false)
    }

    #[cfg(not(target_os = "linux"))]
    fn choose_base() -> (PathBuf, bool) {
        (std::env::temp_dir(), false)
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Ok(meta) = fs::metadata(&p) {
                        let len = meta.len() as usize;
                        if len > 0 {
                            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&p) {
                                let zeros = vec![0u8; len.min(65536)];
                                let mut remaining = len;
                                while remaining > 0 {
                                    let n = remaining.min(zeros.len());
                                    let _ = f.write_all(&zeros[..n]);
                                    remaining -= n;
                                }
                                let _ = f.sync_all();
                            }
                        }
                    }
                    let _ = fs::remove_file(&p);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn external_age_encrypt(
    config: &Config,
    age_bin: &str,
    rel_dir: &Path,
    dest_file: &Path,
    plaintext: &[u8],
) -> Result<()> {
    let parent = dest_file.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = NamedTempFile::new_in(parent)?;
    set_mode_600(tmp.path())?;

    let mut cmd = Command::new(age_bin);
    cmd.arg("-e");
    match resolve_recipient_source(config, rel_dir) {
        RecipientSource::RecipientsFile(rf) => {
            cmd.arg("-R").arg(rf);
        }
        RecipientSource::RecipientsEnv(spec) => {
            for r in spec.split_whitespace() {
                cmd.arg("-r").arg(r);
            }
        }
        RecipientSource::IdentitiesFile(id) => {
            if !id.is_file() {
                return Err(missing_identity_error(&id));
            }
            cmd.arg("-i").arg(id);
        }
    }
    cmd.arg("-o")
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::msg(format!("Error: failed to invoke {age_bin}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(plaintext)?;
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(CliError::msg("Password encryption aborted."));
    }
    tmp.persist(dest_file).map_err(|e| {
        CliError::msg(format!(
            "Error: failed to save {}: {}",
            dest_file.display(),
            e.error
        ))
    })?;
    set_mode_600(dest_file)?;
    Ok(())
}

fn external_age_decrypt(config: &Config, age_bin: &str, src_file: &Path) -> Result<Vec<u8>> {
    if !config.identities_file.is_file() {
        return Err(missing_identity_error(&config.identities_file));
    }
    let output = Command::new(age_bin)
        .arg("-d")
        .arg("-i")
        .arg(&config.identities_file)
        .arg(src_file)
        .output()
        .map_err(|e| CliError::msg(format!("Error: failed to invoke {age_bin}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::msg(format!(
            "Error: {age_bin} decryption failed: {}",
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}
