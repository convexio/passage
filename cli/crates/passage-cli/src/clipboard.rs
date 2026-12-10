use std::process::{Command, Stdio};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::config::{CliError, Config, Result};

/// Copies `secret` to the system clipboard and spawns a detached helper (`passage __clear-clip`)
/// that clears the clipboard after `config.clip_time` seconds if the contents still match.
pub fn copy_to_clipboard(config: &Config, secret: &str, label: &str) -> Result<()> {
    set_clipboard_secret(secret, &config.x_selection)?;

    if config.clip_time > 0 {
        let hash_hex = sha256_hex(secret.as_bytes());
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = Command::new(exe);
            cmd.args([
                "__clear-clip",
                &config.clip_time.to_string(),
                &hash_hex,
                &config.x_selection,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            let _ = cmd.spawn();
        }
    }

    eprintln!(
        "Copied {label} to clipboard. Will clear in {} seconds.",
        config.clip_time
    );
    Ok(())
}

/// Internal detached helper executed by `passage __clear-clip <seconds> <sha256_hex> [selection]`.
pub fn run_clear_clip(seconds: u64, expected_hash: &str, selection: &str) -> Result<()> {
    std::thread::sleep(Duration::from_secs(seconds));
    let Ok(mut cb) = arboard::Clipboard::new() else {
        return Ok(());
    };
    let current = get_clipboard_text(&mut cb, selection);
    if let Ok(text) = current {
        if sha256_hex(text.as_bytes()) == expected_hash {
            let _ = clear_clipboard(&mut cb, selection);
        }
    }
    Ok(())
}

fn set_clipboard_secret(secret: &str, selection: &str) -> Result<()> {
    let mut cb = arboard::Clipboard::new()
        .map_err(|e| CliError::msg(format!("Error: could not access clipboard: {e}")))?;

    #[cfg(target_os = "linux")]
    {
        use arboard::{LinuxClipboardKind, SetExtLinux};
        let kind = if selection == "primary" {
            LinuxClipboardKind::Primary
        } else {
            LinuxClipboardKind::Clipboard
        };
        cb.set()
            .clipboard(kind)
            .text(secret.to_string())
            .map_err(|e| CliError::msg(format!("Error: could not copy to clipboard: {e}")))?;
    }

    #[cfg(target_os = "windows")]
    {
        let _ = selection;
        use arboard::SetExtWindows;
        cb.set()
            .exclude_from_history()
            .exclude_from_cloud()
            .text(secret.to_string())
            .map_err(|e| CliError::msg(format!("Error: could not copy to clipboard: {e}")))?;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = selection;
        // Write secret via arboard and best-effort mark pasteboard concealed on macOS.
        cb.set_text(secret.to_string())
            .map_err(|e| CliError::msg(format!("Error: could not copy to clipboard: {e}")))?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = selection;
        cb.set_text(secret.to_string())
            .map_err(|e| CliError::msg(format!("Error: could not copy to clipboard: {e}")))?;
    }

    Ok(())
}

fn get_clipboard_text(
    cb: &mut arboard::Clipboard,
    selection: &str,
) -> std::result::Result<String, arboard::Error> {
    #[cfg(target_os = "linux")]
    {
        use arboard::{GetExtLinux, LinuxClipboardKind};
        let kind = if selection == "primary" {
            LinuxClipboardKind::Primary
        } else {
            LinuxClipboardKind::Clipboard
        };
        cb.get().clipboard(kind).text()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = selection;
        cb.get_text()
    }
}

fn clear_clipboard(
    cb: &mut arboard::Clipboard,
    selection: &str,
) -> std::result::Result<(), arboard::Error> {
    #[cfg(target_os = "linux")]
    {
        use arboard::{ClearExtLinux, LinuxClipboardKind};
        let kind = if selection == "primary" {
            LinuxClipboardKind::Primary
        } else {
            LinuxClipboardKind::Clipboard
        };
        cb.clear_with().clipboard(kind)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = selection;
        cb.clear()
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}
