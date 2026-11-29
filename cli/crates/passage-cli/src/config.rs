use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use chrono::Local;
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

/// Runtime configuration derived from `FiloSottile/passage` and `password-store` environment variables.
#[derive(Debug, Clone)]
pub struct Config {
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
        let home = home_dir();
        let store_dir = env_path("PASSAGE_DIR").unwrap_or_else(|| home.join(".passage/store"));
        let identities_file = env_path("PASSAGE_IDENTITIES_FILE")
            .unwrap_or_else(|| home.join(".passage/identities"));
        let recipients_file = env_path("PASSAGE_RECIPIENTS_FILE");
        let recipients_env = env_nonempty("PASSAGE_RECIPIENTS");
        let extensions_dir = env_path("PASSAGE_EXTENSIONS_DIR")
            .unwrap_or_else(|| home.join(".passage/extensions"));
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
        let x_selection = env_nonempty("PASSWORD_STORE_X_SELECTION")
            .unwrap_or_else(|| "clipboard".to_string());
        let umask = env::var("PASSWORD_STORE_UMASK")
            .ok()
            .and_then(|v| u32::from_str_radix(v.trim().trim_start_matches('0'), 8).ok())
            .unwrap_or(0o077);

        Self {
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

fn home_dir() -> PathBuf {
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
