//! Full C2SP `age-plugin` v1 stdio protocol client (`--age-plugin=recipient-v1` and
//! `--age-plugin=identity-v1`), supporting `age-plugin-se`, `age-plugin-tpm`,
//! `age-plugin-yubikey`, and any third-party `age-plugin-<name>` binary on `PATH`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use crate::base64_strict;
use crate::bech32_age;
use crate::error::{AgeError, Result};
use crate::header::{split_args, Stanza, BYTES_PER_LINE};
use crate::primitives::FILE_KEY_SIZE;
use crate::{AgeIdentity, AgeRecipient};

/// User interaction callbacks for `age-plugin` v1 bidirectional Phase 2 commands.
pub trait PluginUi: Send + Sync {
    /// Displays an informational message from the plugin (`-> msg`).
    fn display_message(&self, message: &str) -> Result<()>;

    /// Asks the user a yes/no confirmation (`-> confirm`).
    /// Returns `Ok(true)` for yes, `Ok(false)` for no, or `Err` if prompting is unavailable.
    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Result<bool>;

    /// Prompts the user for a secret/hidden input (`-> request-secret`).
    fn request_secret(&self, prompt: &str) -> Result<String>;

    /// Prompts the user for a visible/public input (`-> request-public`).
    fn request_public(&self, prompt: &str) -> Result<String>;
}

/// Default terminal UI that interacts with `/dev/tty` (falling back to stderr/stdin).
#[derive(Debug, Default, Clone, Copy)]
pub struct TerminalPluginUi;

impl TerminalPluginUi {
    fn open_tty_read() -> Result<Box<dyn BufRead>> {
        #[cfg(unix)]
        if let Ok(file) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
            return Ok(Box::new(BufReader::new(file)));
        }
        Ok(Box::new(BufReader::new(std::io::stdin())))
    }

    fn write_tty(text: &str) -> Result<()> {
        #[cfg(unix)]
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
            file.write_all(text.as_bytes())?;
            file.flush()?;
            return Ok(());
        }
        let mut stderr = std::io::stderr();
        stderr.write_all(text.as_bytes())?;
        stderr.flush()?;
        Ok(())
    }
}

impl PluginUi for TerminalPluginUi {
    fn display_message(&self, message: &str) -> Result<()> {
        Self::write_tty(&format!("{message}\n"))
    }

    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Result<bool> {
        let prompt = match no {
            Some(n) => format!("{message} [{yes}/{n}]: "),
            None => format!("{message} [{yes}]: "),
        };
        Self::write_tty(&prompt)?;
        let mut reader = Self::open_tty_read()?;
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(AgeError::IdentityUnavailable("EOF on confirmation prompt".into()));
        }
        let ans = line.trim().to_ascii_lowercase();
        let yes_l = yes.to_ascii_lowercase();
        if ans.is_empty() && no.is_none() {
            return Ok(true);
        }
        Ok(ans == yes_l || ans == "y" || ans == "yes")
    }

    fn request_secret(&self, prompt: &str) -> Result<String> {
        Self::write_tty(&format!("{prompt}: "))?;

        #[cfg(unix)]
        let tty_disabled_echo = std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .ok()
            .and_then(|tty| {
                Command::new("stty")
                    .arg("-echo")
                    .stdin(Stdio::from(tty))
                    .status()
                    .ok()
                    .filter(|s| s.success())
            })
            .is_some();

        let mut reader = Self::open_tty_read()?;
        let mut line = String::new();
        let read_res = reader.read_line(&mut line);

        #[cfg(unix)]
        if tty_disabled_echo {
            if let Ok(tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
                let _ = Command::new("stty")
                    .arg("echo")
                    .stdin(Stdio::from(tty))
                    .status();
            }
            let _ = Self::write_tty("\n");
        }

        let n = read_res?;
        if n == 0 {
            return Err(AgeError::IdentityUnavailable("EOF reading secret".into()));
        }
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    }

    fn request_public(&self, prompt: &str) -> Result<String> {
        Self::write_tty(&format!("{prompt}: "))?;
        let mut reader = Self::open_tty_read()?;
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(AgeError::IdentityUnavailable(
                "EOF reading public value".into(),
            ));
        }
        Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    }
}

/// Resolves `age-plugin-<name>` executable path (defaults to searching `PATH`).
pub type BinaryResolver = Arc<dyn Fn(&str) -> PathBuf + Send + Sync>;

fn default_binary_resolver() -> BinaryResolver {
    Arc::new(|name: &str| PathBuf::from(format!("age-plugin-{name}")))
}

fn validate_plugin_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(AgeError::InvalidEncoding(format!(
            "invalid age plugin name: {name}"
        )));
    }
    Ok(())
}

/// Extracts the plugin name from an `age1<name>1...` recipient string, if it is a plugin recipient.
pub fn recipient_plugin_name(s: &str) -> Option<String> {
    if !s.starts_with("age1") {
        return None;
    }
    let sep = s.rfind('1')?;
    if sep <= 3 {
        return None;
    }
    Some(s[4..sep].to_string())
}

/// Extracts the lowercase plugin name from an `AGE-PLUGIN-<NAME>-1...` identity string.
pub fn identity_plugin_name(s: &str) -> Option<String> {
    let rest = s.strip_prefix("AGE-PLUGIN-")?;
    let sep = rest.rfind('1')?;
    let hrp_tail = &rest[..sep];
    let name = hrp_tail.strip_suffix('-')?;
    if name.is_empty() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// External `age-plugin` recipient (`age1<name>1...`).
#[derive(Clone)]
pub struct PluginRecipient {
    plugin_name: String,
    encoded: String,
    ui: Arc<dyn PluginUi>,
    resolver: BinaryResolver,
}

impl std::fmt::Debug for PluginRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginRecipient")
            .field("plugin_name", &self.plugin_name)
            .field("encoded", &self.encoded)
            .finish()
    }
}

impl PluginRecipient {
    pub fn parse(s: &str) -> Result<Self> {
        Self::parse_with(s, Arc::new(TerminalPluginUi), default_binary_resolver())
    }

    pub fn parse_with(
        s: &str,
        ui: Arc<dyn PluginUi>,
        resolver: BinaryResolver,
    ) -> Result<Self> {
        let (hrp, _data) = bech32_age::decode(s)?;
        let Some(name) = hrp.strip_prefix("age1") else {
            return Err(AgeError::InvalidEncoding(format!(
                "not a plugin recipient: {s}"
            )));
        };
        validate_plugin_name(name)?;
        if name != name.to_ascii_lowercase() {
            return Err(AgeError::InvalidEncoding(
                "plugin recipient HRP must be lowercase".into(),
            ));
        }
        Ok(Self {
            plugin_name: name.to_string(),
            encoded: s.to_string(),
            ui,
            resolver,
        })
    }

    pub fn plugin_name(&self) -> &str {
        &self.plugin_name
    }

    pub fn with_ui(mut self, ui: Arc<dyn PluginUi>) -> Self {
        self.ui = ui;
        self
    }

    pub fn with_resolver(mut self, resolver: BinaryResolver) -> Self {
        self.resolver = resolver;
        self
    }

    pub(crate) fn ui(&self) -> &dyn PluginUi {
        self.ui.as_ref()
    }

    pub(crate) fn resolver(&self) -> &(dyn Fn(&str) -> PathBuf + Send + Sync) {
        self.resolver.as_ref()
    }

    /// Runs `recipient-v1` and returns `(stanzas, labels)`.
    pub fn wrap_with_labels(&self, file_key: &[u8]) -> Result<(Vec<Stanza>, BTreeSet<String>)> {
        wrap_plugin_recipients(
            &self.plugin_name,
            std::slice::from_ref(&self.encoded),
            file_key,
            self.ui.as_ref(),
            self.resolver.as_ref(),
        )
    }
}

impl AgeRecipient for PluginRecipient {
    fn wrap(&self, file_key: &[u8]) -> Result<Vec<Stanza>> {
        let (stanzas, _labels) = self.wrap_with_labels(file_key)?;
        Ok(stanzas)
    }

    fn encoded(&self) -> String {
        self.encoded.clone()
    }

    fn as_plugin_recipient(&self) -> Option<&PluginRecipient> {
        Some(self)
    }
}

/// External `age-plugin` identity (`AGE-PLUGIN-<NAME>-1...`).
#[derive(Clone)]
pub struct PluginIdentity {
    plugin_name: String,
    encoded: String,
    ui: Arc<dyn PluginUi>,
    resolver: BinaryResolver,
}

impl std::fmt::Debug for PluginIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginIdentity")
            .field("plugin_name", &self.plugin_name)
            .field("encoded", &self.encoded)
            .finish()
    }
}

impl PluginIdentity {
    pub fn parse(s: &str) -> Result<Self> {
        Self::parse_with(s, Arc::new(TerminalPluginUi), default_binary_resolver())
    }

    pub fn parse_with(
        s: &str,
        ui: Arc<dyn PluginUi>,
        resolver: BinaryResolver,
    ) -> Result<Self> {
        let (hrp, _data) = bech32_age::decode(s)?;
        let Some(tail) = hrp.strip_prefix("AGE-PLUGIN-") else {
            return Err(AgeError::InvalidEncoding(format!(
                "not a plugin identity: {s}"
            )));
        };
        let Some(raw_name) = tail.strip_suffix('-') else {
            return Err(AgeError::InvalidEncoding(format!(
                "malformed plugin identity HRP: {hrp}"
            )));
        };
        let plugin_name = raw_name.to_ascii_lowercase();
        validate_plugin_name(&plugin_name)?;
        Ok(Self {
            plugin_name,
            encoded: s.to_string(),
            ui,
            resolver,
        })
    }

    pub fn plugin_name(&self) -> &str {
        &self.plugin_name
    }

    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    pub fn with_ui(mut self, ui: Arc<dyn PluginUi>) -> Self {
        self.ui = ui;
        self
    }

    pub fn with_resolver(mut self, resolver: BinaryResolver) -> Self {
        self.resolver = resolver;
        self
    }

    pub(crate) fn ui(&self) -> &dyn PluginUi {
        self.ui.as_ref()
    }

    pub(crate) fn resolver(&self) -> &(dyn Fn(&str) -> PathBuf + Send + Sync) {
        self.resolver.as_ref()
    }
}

impl AgeIdentity for PluginIdentity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<Vec<u8>> {
        unwrap_plugin_identities(
            &self.plugin_name,
            std::slice::from_ref(&self.encoded),
            stanzas,
            self.ui.as_ref(),
            self.resolver.as_ref(),
        )
    }

    fn as_plugin_identity(&self) -> Option<&PluginIdentity> {
        Some(self)
    }
}

/// Batched `recipient-v1` invocation for one or more recipients sharing the same plugin name.
pub(crate) fn wrap_plugin_recipients(
    plugin_name: &str,
    recipients: &[String],
    file_key: &[u8],
    ui: &dyn PluginUi,
    resolver: &(dyn Fn(&str) -> PathBuf + Send + Sync),
) -> Result<(Vec<Stanza>, BTreeSet<String>)> {
    let bin = resolver(plugin_name);
    let mut child = Command::new(&bin)
        .arg("--age-plugin=recipient-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            AgeError::Plugin(format!(
                "failed to launch {} (is it installed on PATH?): {e}",
                bin.display()
            ))
        })?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AgeError::Plugin("plugin stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgeError::Plugin("plugin stdout unavailable".into()))?;
    let mut reader = BufReader::new(stdout);

    // Phase 1: send recipients, wrap-file-key, extension-labels, done.
    for r in recipients {
        write_stanza(&mut stdin, &Stanza::new("add-recipient", vec![r.clone()], vec![]))?;
    }
    write_stanza(&mut stdin, &Stanza::new("extension-labels", vec![], vec![]))?;
    write_stanza(
        &mut stdin,
        &Stanza::new("wrap-file-key", vec![], file_key.to_vec()),
    )?;
    write_stanza(&mut stdin, &Stanza::new("done", vec![], vec![]))?;
    stdin.flush()?;

    // Phase 2: bidirectional command loop.
    let mut stanzas = Vec::new();
    let mut labels = BTreeSet::new();
    let mut errors = Vec::new();

    loop {
        let cmd = read_stanza(&mut reader)?;
        match cmd.stanza_type.as_str() {
            "done" => break,
            "recipient-stanza" => {
                if cmd.args.len() < 2 || cmd.args[0] != "0" {
                    write_stanza(&mut stdin, &Stanza::new("fail", vec![], vec![]))?;
                    stdin.flush()?;
                    return Err(AgeError::Plugin(
                        "invalid recipient-stanza from plugin".into(),
                    ));
                }
                let st_type = cmd.args[1].clone();
                let st_args = cmd.args[2..].to_vec();
                stanzas.push(Stanza::new(st_type, st_args, cmd.body));
                write_stanza(&mut stdin, &Stanza::new("ok", vec![], vec![]))?;
                stdin.flush()?;
            }
            "labels" => {
                for l in cmd.args {
                    labels.insert(l);
                }
                write_stanza(&mut stdin, &Stanza::new("ok", vec![], vec![]))?;
                stdin.flush()?;
            }
            "error" => {
                let msg = String::from_utf8_lossy(&cmd.body).into_owned();
                errors.push(format!("{} {}", cmd.args.join(" "), msg).trim().to_string());
                write_stanza(&mut stdin, &Stanza::new("ok", vec![], vec![]))?;
                stdin.flush()?;
            }
            _ => handle_common_plugin_command(&cmd, ui, &mut stdin)?,
        }
    }

    drop(stdin);
    let status = child.wait()?;
    if !errors.is_empty() {
        return Err(AgeError::Plugin(errors.join("; ")));
    }
    if !status.success() {
        return Err(AgeError::Plugin(format!(
            "plugin age-plugin-{plugin_name} exited with {status}"
        )));
    }
    if stanzas.is_empty() {
        return Err(AgeError::Plugin(format!(
            "plugin age-plugin-{plugin_name} returned no stanzas"
        )));
    }
    Ok((stanzas, labels))
}

/// Batched `identity-v1` invocation for one or more identities sharing the same plugin name.
pub(crate) fn unwrap_plugin_identities(
    plugin_name: &str,
    identities: &[String],
    stanzas: &[Stanza],
    ui: &dyn PluginUi,
    resolver: &(dyn Fn(&str) -> PathBuf + Send + Sync),
) -> Result<Vec<u8>> {
    let bin = resolver(plugin_name);
    let mut child = Command::new(&bin)
        .arg("--age-plugin=identity-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            AgeError::Plugin(format!(
                "failed to launch {} (is it installed on PATH?): {e}",
                bin.display()
            ))
        })?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AgeError::Plugin("plugin stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgeError::Plugin("plugin stdout unavailable".into()))?;
    let mut reader = BufReader::new(stdout);

    // Phase 1: send all identities for this plugin, then all header stanzas, then done.
    for id in identities {
        write_stanza(
            &mut stdin,
            &Stanza::new("add-identity", vec![id.clone()], vec![]),
        )?;
    }
    for s in stanzas {
        let mut args = Vec::with_capacity(2 + s.args.len());
        args.push("0".to_string());
        args.push(s.stanza_type.clone());
        args.extend(s.args.iter().cloned());
        write_stanza(&mut stdin, &Stanza::new("recipient-stanza", args, s.body.clone()))?;
    }
    write_stanza(&mut stdin, &Stanza::new("done", vec![], vec![]))?;
    stdin.flush()?;

    // Phase 2: bidirectional command loop.
    let mut file_key: Option<Vec<u8>> = None;
    let mut errors = Vec::new();

    loop {
        let cmd = read_stanza(&mut reader)?;
        match cmd.stanza_type.as_str() {
            "done" => break,
            "file-key" => {
                if cmd.args.len() != 1 || cmd.args[0] != "0" || cmd.body.len() != FILE_KEY_SIZE {
                    write_stanza(&mut stdin, &Stanza::new("fail", vec![], vec![]))?;
                    stdin.flush()?;
                    return Err(AgeError::Plugin(
                        "plugin returned malformed file-key stanza".into(),
                    ));
                }
                if file_key.is_none() {
                    file_key = Some(cmd.body);
                }
                write_stanza(&mut stdin, &Stanza::new("ok", vec![], vec![]))?;
                stdin.flush()?;
            }
            "error" => {
                let msg = String::from_utf8_lossy(&cmd.body).into_owned();
                errors.push(format!("{} {}", cmd.args.join(" "), msg).trim().to_string());
                write_stanza(&mut stdin, &Stanza::new("ok", vec![], vec![]))?;
                stdin.flush()?;
            }
            _ => handle_common_plugin_command(&cmd, ui, &mut stdin)?,
        }
    }

    drop(stdin);
    let status = child.wait()?;

    if let Some(fk) = file_key {
        return Ok(fk);
    }
    if !errors.is_empty() {
        return Err(AgeError::Plugin(errors.join("; ")));
    }
    if !status.success() {
        return Err(AgeError::Plugin(format!(
            "plugin age-plugin-{plugin_name} exited with {status}"
        )));
    }
    Err(AgeError::IncorrectIdentity)
}

fn handle_common_plugin_command(
    cmd: &Stanza,
    ui: &dyn PluginUi,
    stdin: &mut impl Write,
) -> Result<()> {
    match cmd.stanza_type.as_str() {
        "msg" => {
            let msg = String::from_utf8_lossy(&cmd.body);
            match ui.display_message(&msg) {
                Ok(()) => write_stanza(stdin, &Stanza::new("ok", vec![], vec![]))?,
                Err(_) => write_stanza(stdin, &Stanza::new("fail", vec![], vec![]))?,
            }
        }
        "confirm" => {
            let prompt = String::from_utf8_lossy(&cmd.body);
            let yes_str = cmd
                .args
                .first()
                .and_then(base64_strict::decode)
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| "yes".to_string());
            let no_str = cmd
                .args
                .get(1)
                .and_then(base64_strict::decode)
                .and_then(|b| String::from_utf8(b).ok());
            match ui.confirm(&prompt, &yes_str, no_str.as_deref()) {
                Ok(true) => write_stanza(stdin, &Stanza::new("ok", vec![], b"yes".to_vec()))?,
                Ok(false) => write_stanza(stdin, &Stanza::new("ok", vec![], b"no".to_vec()))?,
                Err(_) => write_stanza(stdin, &Stanza::new("fail", vec![], vec![]))?,
            }
        }
        "request-secret" => {
            let prompt = String::from_utf8_lossy(&cmd.body);
            match ui.request_secret(&prompt) {
                Ok(secret) => {
                    write_stanza(stdin, &Stanza::new("ok", vec![], secret.into_bytes()))?
                }
                Err(_) => write_stanza(stdin, &Stanza::new("fail", vec![], vec![]))?,
            }
        }
        "request-public" => {
            let prompt = String::from_utf8_lossy(&cmd.body);
            match ui.request_public(&prompt) {
                Ok(val) => write_stanza(stdin, &Stanza::new("ok", vec![], val.into_bytes()))?,
                Err(_) => write_stanza(stdin, &Stanza::new("fail", vec![], vec![]))?,
            }
        }
        // Unknown / GREASE commands get `unsupported` per C2SP age-plugin v1.
        _ => {
            write_stanza(stdin, &Stanza::new("unsupported", vec![], vec![]))?;
        }
    }
    stdin.flush()?;
    Ok(())
}

fn write_stanza(w: &mut impl Write, stanza: &Stanza) -> Result<()> {
    w.write_all(&stanza.encode())?;
    Ok(())
}

fn read_stanza(r: &mut impl BufRead) -> Result<Stanza> {
    let mut header_line = Vec::new();
    let n = r.read_until(b'\n', &mut header_line)?;
    if n == 0 || !header_line.ends_with(b"\n") {
        return Err(AgeError::Plugin(
            "unexpected EOF reading stanza from plugin".into(),
        ));
    }
    let (prefix, args) = split_args(&header_line);
    let mut args = match (prefix, args) {
        ("->", Some(a)) if !a.is_empty() => a,
        _ => {
            return Err(AgeError::Plugin(format!(
                "malformed stanza header from plugin: {:?}",
                String::from_utf8_lossy(&header_line)
            )))
        }
    };
    let stanza_type = args.remove(0);

    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r.read_until(b'\n', &mut line)?;
        if n == 0 || !line.ends_with(b"\n") {
            return Err(AgeError::Plugin(
                "unexpected EOF reading stanza body from plugin".into(),
            ));
        }
        line.pop(); // trailing '\n'
        let chunk = base64_strict::decode(&line)
            .ok_or_else(|| AgeError::Plugin("malformed base64 in plugin stanza body".into()))?;
        if chunk.len() > BYTES_PER_LINE {
            return Err(AgeError::Plugin("plugin stanza body line too long".into()));
        }
        let chunk_len = chunk.len();
        body.extend_from_slice(&chunk);
        if chunk_len < BYTES_PER_LINE {
            return Ok(Stanza {
                stanza_type,
                args,
                body,
            });
        }
    }
}
