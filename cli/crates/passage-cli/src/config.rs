use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_CLIP_TIME_SECS: u64 = 45;
pub const DEFAULT_GENERATED_LENGTH: usize = 25;
pub const DEFAULT_CHARACTER_SET: &str = "[:punct:][:alnum:]";
pub const DEFAULT_CHARACTER_SET_NO_SYMBOLS: &str = "[:alnum:]";

#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Message(String),

    #[error("Request cancelled on device.")]
    Cancelled,

    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    Age(#[from] passage_age::AgeError),

    #[error(transparent)]
    Protocol(#[from] passage_protocol::ProtocolError),
}

pub type Result<T> = std::result::Result<T, CliError>;

impl CliError {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Message(s.into())
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Cancelled => 2,
            _ => 1,
        }
    }
}

/// Named store entry in `$XDG_CONFIG_HOME/passage/stores.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreProfile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<String>,
}

/// Multi-store configuration file (`stores.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoresFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub stores: BTreeMap<String, StoreProfile>,
}

impl StoresFile {
    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = toml::from_str(&raw)
            .map_err(|e| CliError::msg(format!("Invalid store config {}: {e}", path.display())))?;
        Ok(Some(parsed))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let _ = set_mode_700(parent);
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| CliError::msg(format!("Failed to serialize store config: {e}")))?;
        fs::write(path, body)?;
        let _ = set_mode_600(path);
        Ok(())
    }
}

/// Path to `stores.toml`: `PASSAGE_CONFIG_FILE`, `$XDG_CONFIG_HOME/passage/stores.toml`,
/// or `$HOME/.config/passage/stores.toml`.
pub fn stores_config_path() -> PathBuf {
    if let Some(p) = env_path("PASSAGE_CONFIG_FILE") {
        return p;
    }
    if let Some(xdg) = env_path("XDG_CONFIG_HOME") {
        return xdg.join("passage/stores.toml");
    }
    home_dir().join(".config/passage/stores.toml")
}

/// Expands a leading `~` or `~/` against `home`.
pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Validates a named store identifier for `stores.toml`.
pub fn validate_store_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(CliError::msg(format!(
            "Invalid store name '{name}'. Use letters, digits, '-', '_', or '.'."
        )));
    }
    Ok(())
}

/// Runtime configuration derived from `FiloSottile/passage`, `password-store` environment variables,
/// and optional named store profiles in `stores.toml`.
#[derive(Debug, Clone)]
pub struct Config {
    pub store_name: Option<String>,
    pub store_dir: PathBuf,
    pub identities_file: PathBuf,
    pub recipients_file: Option<PathBuf>,
    pub recipients_env: Option<String>,
    pub extensions_dir: PathBuf,
    pub enable_extensions: bool,
    pub age_bin: Option<String>,
    pub clip_time: u64,
    pub generated_length: usize,
    pub character_set: String,
    pub character_set_no_symbols: String,
    pub x_selection: String,
    pub umask: u32,
}

impl Config {
    pub fn from_env() -> Self {
        Self::resolve(None).unwrap_or_else(|_| Self::from_env_direct())
    }

    /// Resolves configuration with precedence:
    /// 1. Explicit `-s/--store <name>` flag (from `stores.toml`)
    /// 2. `PASSAGE_DIR` environment variable (backward-compatible script override)
    /// 3. `PASSAGE_STORE` environment variable (from `stores.toml`)
    /// 4. `default` entry in `stores.toml` (when present)
    /// 5. Fallback `~/.passage/store`
    pub fn resolve(store_flag: Option<&str>) -> Result<Self> {
        let home = home_dir();
        let env_store_dir = env_path("PASSAGE_DIR");
        let env_store_name = env_nonempty("PASSAGE_STORE");
        let cfg_path = stores_config_path();

        let (store_name, profile) = if let Some(name) = store_flag {
            let file = StoresFile::load(&cfg_path)?.ok_or_else(|| {
                CliError::msg(format!(
                    "Store '{name}' not found: {} does not exist. Add one with `passage stores add {name} <path>`.",
                    cfg_path.display()
                ))
            })?;
            let prof = lookup_store(&file, name, &cfg_path)?;
            (Some(name.to_string()), Some(prof))
        } else if env_store_dir.is_some() {
            (None, None)
        } else if let Some(name) = env_store_name {
            let file = StoresFile::load(&cfg_path)?.ok_or_else(|| {
                CliError::msg(format!(
                    "PASSAGE_STORE='{name}' not found: {} does not exist.",
                    cfg_path.display()
                ))
            })?;
            let prof = lookup_store(&file, &name, &cfg_path)?;
            (Some(name), Some(prof))
        } else if let Some(file) = StoresFile::load(&cfg_path)? {
            if let Some(default_name) = file.default.as_deref() {
                let prof = lookup_store(&file, default_name, &cfg_path)?;
                (Some(default_name.to_string()), Some(prof))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let store_dir = if let Some(ref p) = profile {
            expand_tilde(&p.path, &home)
        } else {
            env_store_dir.unwrap_or_else(|| home.join(".passage/store"))
        };

        let identities_file = env_path("PASSAGE_IDENTITIES_FILE")
            .or_else(|| {
                profile
                    .as_ref()
                    .and_then(|p| p.identities_file.as_deref())
                    .map(|s| expand_tilde(s, &home))
            })
            .unwrap_or_else(|| home.join(".passage/identities"));

        let recipients_file = env_path("PASSAGE_RECIPIENTS_FILE").or_else(|| {
            profile
                .as_ref()
                .and_then(|p| p.recipients_file.as_deref())
                .map(|s| expand_tilde(s, &home))
        });

        let recipients_env = env_nonempty("PASSAGE_RECIPIENTS")
            .or_else(|| profile.as_ref().and_then(|p| p.recipients.clone()));

        Ok(Self::build(
            &home,
            store_name,
            store_dir,
            identities_file,
            recipients_file,
            recipients_env,
        ))
    }

    fn from_env_direct() -> Self {
        let home = home_dir();
        let store_dir = env_path("PASSAGE_DIR").unwrap_or_else(|| home.join(".passage/store"));
        let identities_file =
            env_path("PASSAGE_IDENTITIES_FILE").unwrap_or_else(|| home.join(".passage/identities"));
        let recipients_file = env_path("PASSAGE_RECIPIENTS_FILE");
        let recipients_env = env_nonempty("PASSAGE_RECIPIENTS");
        Self::build(
            &home,
            None,
            store_dir,
            identities_file,
            recipients_file,
            recipients_env,
        )
    }

    fn build(
        home: &Path,
        store_name: Option<String>,
        store_dir: PathBuf,
        identities_file: PathBuf,
        recipients_file: Option<PathBuf>,
        recipients_env: Option<String>,
    ) -> Self {
        let extensions_dir =
            env_path("PASSAGE_EXTENSIONS_DIR").unwrap_or_else(|| home.join(".passage/extensions"));
        let enable_extensions = env::var("PASSWORD_STORE_ENABLE_EXTENSIONS")
            .map(|v| v == "true")
            .unwrap_or(false);
        let age_bin = env_nonempty("PASSAGE_AGE");
        let clip_time = env::var("PASSWORD_STORE_CLIP_TIME")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_CLIP_TIME_SECS);
        let generated_length = env::var("PASSWORD_STORE_GENERATED_LENGTH")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_GENERATED_LENGTH);
        let character_set = env_nonempty("PASSWORD_STORE_CHARACTER_SET")
            .unwrap_or_else(|| DEFAULT_CHARACTER_SET.to_string());
        let character_set_no_symbols = env_nonempty("PASSWORD_STORE_CHARACTER_SET_NO_SYMBOLS")
            .unwrap_or_else(|| DEFAULT_CHARACTER_SET_NO_SYMBOLS.to_string());
        let x_selection =
            env_nonempty("PASSWORD_STORE_X_SELECTION").unwrap_or_else(|| "clipboard".to_string());
        let umask = env::var("PASSWORD_STORE_UMASK")
            .ok()
            .and_then(|v| u32::from_str_radix(v.trim().trim_start_matches('0'), 8).ok())
            .unwrap_or(0o077);

        Self {
            store_name,
            store_dir,
            identities_file,
            recipients_file,
            recipients_env,
            extensions_dir,
            enable_extensions,
            age_bin,
            clip_time,
            generated_length,
            character_set,
            character_set_no_symbols,
            x_selection,
            umask,
        }
    }

    pub fn entry_file(&self, pass_name: &str) -> PathBuf {
        let trimmed = pass_name.trim_start_matches('/').trim_end_matches('/');
        self.store_dir.join(format!("{trimmed}.age"))
    }

    pub fn entry_path(&self, rel: &str) -> PathBuf {
        let trimmed = rel.trim_start_matches('/');
        if trimmed.is_empty() {
            self.store_dir.clone()
        } else {
            self.store_dir.join(trimmed)
        }
    }
}

fn lookup_store(file: &StoresFile, name: &str, cfg_path: &Path) -> Result<StoreProfile> {
    if let Some(prof) = file.stores.get(name) {
        return Ok(prof.clone());
    }
    let available = if file.stores.is_empty() {
        "(none configured)".to_string()
    } else {
        file.stores.keys().cloned().collect::<Vec<_>>().join(", ")
    };
    Err(CliError::msg(format!(
        "Store '{name}' not found in {}. Configured stores: {available}",
        cfg_path.display()
    )))
}

pub(crate) fn home_dir() -> PathBuf {
    if let Some(h) = env_path("HOME") {
        return h;
    }
    if let Some(h) = env_path("USERPROFILE") {
        return h;
    }
    PathBuf::from(".")
}

fn env_nonempty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_path(key: &str) -> Option<PathBuf> {
    env_nonempty(key).map(PathBuf::from)
}

/// Rejects path traversal components (`..`) and NUL bytes, matching `password-store.sh`.
pub fn check_sneaky_path(path: &str) -> Result<()> {
    if path.contains('\0') {
        return Err(CliError::msg(
            "Error: You've attempted to pass a sneaky path to passage. Go home.",
        ));
    }
    for segment in path.split(['/', '\\']) {
        if segment == ".." {
            return Err(CliError::msg(
                "Error: You've attempted to pass a sneaky path to passage. Go home.",
            ));
        }
    }
    Ok(())
}

/// Returns whether ANSI colors should be emitted for a stream.
pub fn use_color(is_tty: bool) -> bool {
    if !is_tty {
        return false;
    }
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var("TERM").map(|t| t == "dumb").unwrap_or(false) {
        return false;
    }
    true
}

/// Returns today's local date as `YYYY-MM-DD`.
pub fn today_iso() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// Returns the local machine hostname (sanitized to single line).
pub fn local_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|os| os.into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "desktop".to_string())
}

/// Prompts `[y/N]` when stdin is a TTY. Returns `Ok(true)` automatically when non-interactive,
/// matching `FiloSottile/passage`'s `yesno()`.
pub fn yesno(prompt: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Ok(true);
    }
    let mut stderr = io::stderr();
    write!(stderr, "{prompt} [y/N] ")?;
    stderr.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    Ok(trimmed.eq_ignore_ascii_case("y"))
}

/// Sets restrictive `0o600` permissions on a file on Unix.
#[cfg(unix)]
pub fn set_mode_600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub fn set_mode_600(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Sets restrictive `0o700` permissions on a directory on Unix.
#[cfg(unix)]
pub fn set_mode_700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn set_mode_700(_path: &Path) -> io::Result<()> {
    Ok(())
}
