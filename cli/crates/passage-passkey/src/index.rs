//! Local public-metadata index for passkey entries.
//!
//! Mirrors `PassageKit`'s `AutoFillIndex`: stores only public passkey identifiers (`rpId`,
//! `userName`, `credentialId`, `userHandle`) alongside each entry path and file mtime so
//! `passage-fido` can answer CTAP2 lookups without decrypting the entire store on every request.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Passkey, PasskeyError};

/// Public metadata cached for one passkey entry. Contains no private keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyIndexEntry {
    /// Entry path relative to the store root without `.age` suffix (e.g. `passkeys/github.com/alice`).
    pub entry_path: String,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub relying_party: String,
    pub user_name: String,
    /// Raw credential ID bytes encoded as unpadded base64url.
    pub credential_id_b64: String,
    /// Raw user handle bytes encoded as unpadded base64url.
    pub user_handle_b64: String,
}

impl PasskeyIndexEntry {
    pub fn from_passkey(entry_path: String, mtime: (u64, u32), passkey: &Passkey) -> Self {
        Self {
            entry_path,
            mtime_secs: mtime.0,
            mtime_nanos: mtime.1,
            relying_party: passkey.relying_party.clone(),
            user_name: passkey.user_name.clone(),
            credential_id_b64: crate::b64url_encode(&passkey.credential_id),
            user_handle_b64: crate::b64url_encode(&passkey.user_handle),
        }
    }

    pub fn credential_id(&self) -> Option<Vec<u8>> {
        crate::b64url_decode(&self.credential_id_b64)
    }

    pub fn user_handle(&self) -> Option<Vec<u8>> {
        crate::b64url_decode(&self.user_handle_b64)
    }

    pub fn rp_id_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.relying_party.as_bytes());
        h.finalize().into()
    }
}

/// Persisted per-store index file (`0o600` JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyIndex {
    pub version: u32,
    /// Map of `entry_path` -> cached metadata. Entries that are NOT passkeys are recorded in
    /// `non_passkeys` with their mtime so incremental scans skip re-decrypting them.
    pub passkeys: BTreeMap<String, PasskeyIndexEntry>,
    #[serde(default)]
    pub non_passkeys: BTreeMap<String, (u64, u32)>,
}

impl PasskeyIndex {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn new() -> Self {
        Self { version: Self::CURRENT_VERSION, passkeys: BTreeMap::new(), non_passkeys: BTreeMap::new() }
    }

    pub fn load(path: &Path) -> Result<Self, PasskeyError> {
        if !path.is_file() {
            return Ok(Self::new());
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => return Ok(Self::new()),
        };
        if parsed.version != Self::CURRENT_VERSION {
            return Ok(Self::new());
        }
        Ok(parsed)
    }

    pub fn save(&self, path: &Path) -> Result<(), PasskeyError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            set_mode_700(parent)?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| PasskeyError::InvalidFormat(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        let mut f = fs::OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;
        set_mode_600(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        set_mode_600(path)?;
        Ok(())
    }

    /// Returns whether `entry_path` with `mtime` is already up to date in this index.
    pub fn is_fresh(&self, entry_path: &str, mtime: (u64, u32)) -> bool {
        if let Some(p) = self.passkeys.get(entry_path) {
            return (p.mtime_secs, p.mtime_nanos) == mtime;
        }
        if let Some(&m) = self.non_passkeys.get(entry_path) {
            return m == mtime;
        }
        false
    }

    pub fn record_passkey(&mut self, entry: PasskeyIndexEntry) {
        self.non_passkeys.remove(&entry.entry_path);
        self.passkeys.insert(entry.entry_path.clone(), entry);
    }

    pub fn record_non_passkey(&mut self, entry_path: String, mtime: (u64, u32)) {
        self.passkeys.remove(&entry_path);
        self.non_passkeys.insert(entry_path, mtime);
    }

    /// Drops cached entries whose paths no longer exist in `live_paths`.
    pub fn retain_paths(&mut self, live_paths: &std::collections::HashSet<String>) {
        self.passkeys.retain(|k, _| live_paths.contains(k));
        self.non_passkeys.retain(|k, _| live_paths.contains(k));
    }

    /// Finds passkeys matching an exact `relying_party` (case-insensitive) and optional `allow_list`.
    pub fn find_by_rp(&self, relying_party: &str, allow_list: &[Vec<u8>]) -> Vec<&PasskeyIndexEntry> {
        let rp_lower = relying_party.to_ascii_lowercase();
        self.passkeys
            .values()
            .filter(|entry| {
                if entry.relying_party.to_ascii_lowercase() != rp_lower {
                    return false;
                }
                if allow_list.is_empty() {
                    return true;
                }
                entry.credential_id().is_some_and(|cid| allow_list.iter().any(|allowed| allowed == &cid))
            })
            .collect()
    }

    /// Checks whether any indexed passkey for `relying_party` matches `exclude_list`.
    pub fn matches_excluded(&self, relying_party: &str, exclude_list: &[Vec<u8>]) -> bool {
        if exclude_list.is_empty() {
            return false;
        }
        !self.find_by_rp(relying_party, exclude_list).is_empty()
    }
}

/// Default cache path for a store's passkey index under `$XDG_CACHE_HOME/passage/`.
pub fn default_index_path(store_dir: &Path) -> PathBuf {
    let cache_base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    let mut hasher = Sha256::new();
    hasher.update(store_dir.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    cache_base.join("passage").join(format!("passkey-index-{hex}.json"))
}

#[cfg(unix)]
fn set_mode_600(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_mode_600(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_mode_700(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_mode_700(_path: &Path) -> std::io::Result<()> {
    Ok(())
}
