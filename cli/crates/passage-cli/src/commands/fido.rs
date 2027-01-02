//! `passage passkey` and `passage fido` subcommands backed by `passage-passkey` and `passage-fido`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use passage_fido::FidoError;
use passage_fido::ctap2::{Ctap2Authenticator, PasskeyBackend};
use passage_fido::uv::{AutoApproveVerifier, CommandVerifier, PolkitVerifier, UserVerifier, VerificationOutcome, VerificationRequest};
use passage_fido::webauthn::{WebAuthnError, WebAuthnService, WebAuthnStore};
use passage_passkey::Passkey;
use passage_passkey::index::{PasskeyIndex, PasskeyIndexEntry, default_index_path};
use walkdir::WalkDir;
use zeroize::Zeroize;

use crate::cli::{AgentArgs, BrowserCommand, BrowserInstallArgs, FidoCommand, FidoDaemonArgs, FidoInstallArgs, FidoUvMode, PasskeyCommand};
use crate::config::{CliError, Config, Result, home_dir, set_mode_700};
use crate::crypto::{decrypt_file_with, encrypt_to_file, has_plugin_identity, load_identities};
use crate::git;

/// Passage store backend for `passage-fido` (`PasskeyBackend`).
pub struct StorePasskeyBackend {
    config: Config,
    index_path: PathBuf,
    index: PasskeyIndex,
    auto_push: bool,
    scan_all_with_plugins: bool,
}

impl StorePasskeyBackend {
    pub fn open(config: Config, index_path: Option<PathBuf>, auto_push: bool, scan_all_with_plugins: bool) -> Result<Self> {
        let index_path = index_path.unwrap_or_else(|| default_index_path(&config.store_dir));
        let index = PasskeyIndex::load(&index_path).map_err(|e| CliError::msg(e.to_string()))?;
        Ok(Self { config, index_path, index, auto_push, scan_all_with_plugins })
    }

    pub fn index(&self) -> &PasskeyIndex {
        &self.index
    }

    /// Incrementally refreshes the local public-metadata passkey index from `.age` files on disk.
    pub fn refresh_index(&mut self) -> Result<usize> {
        if !self.config.store_dir.is_dir() {
            return Ok(0);
        }

        let identities = if self.config.age_bin.is_none() { Some(load_identities(&self.config)?) } else { None };
        let plugin_mode = identities.as_deref().is_some_and(has_plugin_identity);

        let mut live_paths = HashSet::new();
        let mut updated = 0usize;

        for entry in WalkDir::new(&self.config.store_dir).follow_links(false).into_iter().filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            e.depth() == 0 || !name.starts_with('.')
        }) {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("age") {
                continue;
            }
            let Ok(rel) = path.strip_prefix(&self.config.store_dir) else { continue };
            let rel_str = rel.with_extension("").to_string_lossy().replace('\\', "/");
            live_paths.insert(rel_str.clone());

            // When hardware plugin identities are configured (e.g. YubiKey/TPM), avoid decrypting
            // non-passkey entries unless explicitly requested with `--all`.
            if plugin_mode && !self.scan_all_with_plugins && !rel_str.starts_with("passkeys/") && !self.index.passkeys.contains_key(&rel_str) {
                continue;
            }

            let mtime = file_mtime(path);
            if self.index.is_fresh(&rel_str, mtime) {
                continue;
            }

            if let Ok(mut plaintext) = decrypt_file_with(&self.config, path, identities.as_deref()) {
                let text = String::from_utf8_lossy(&plaintext);
                if let Some(passkey) = Passkey::from_entry_text(&text) {
                    self.index.record_passkey(PasskeyIndexEntry::from_passkey(rel_str, mtime, &passkey));
                } else {
                    self.index.record_non_passkey(rel_str, mtime);
                }
                plaintext.zeroize();
                updated += 1;
            }
        }

        let prev_count = self.index.passkeys.len() + self.index.non_passkeys.len();
        self.index.retain_paths(&live_paths);
        let new_count = self.index.passkeys.len() + self.index.non_passkeys.len();

        if updated > 0 || prev_count != new_count || !self.index_path.is_file() {
            self.index.save(&self.index_path).map_err(|e| CliError::msg(e.to_string()))?;
        }
        Ok(updated)
    }
}

impl PasskeyBackend for StorePasskeyBackend {
    fn has_matching(&mut self, rp_id: &str, list: &[Vec<u8>]) -> std::result::Result<bool, FidoError> {
        self.refresh_index().map_err(|e| FidoError::Backend(e.to_string()))?;
        Ok(!self.index.find_by_rp(rp_id, list).is_empty())
    }

    fn load_matching(&mut self, rp_id: &str, allow_list: &[Vec<u8>]) -> std::result::Result<Vec<Passkey>, FidoError> {
        self.refresh_index().map_err(|e| FidoError::Backend(e.to_string()))?;
        let paths: Vec<String> = self.index.find_by_rp(rp_id, allow_list).into_iter().map(|e| e.entry_path.clone()).collect();
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let identities = if self.config.age_bin.is_none() { Some(load_identities(&self.config).map_err(|e| FidoError::Backend(e.to_string()))?) } else { None };

        let mut out = Vec::new();
        for entry_path in paths {
            let file = self.config.entry_file(&entry_path);
            let mut plaintext = decrypt_file_with(&self.config, &file, identities.as_deref()).map_err(|e| FidoError::Backend(e.to_string()))?;
            let text = String::from_utf8_lossy(&plaintext);
            if let Some(pk) = Passkey::from_entry_text(&text)
                && pk.relying_party.eq_ignore_ascii_case(rp_id)
                && (allow_list.is_empty() || allow_list.contains(&pk.credential_id))
            {
                out.push(pk);
            }
            plaintext.zeroize();
        }
        Ok(out)
    }

    fn save_passkey(&mut self, passkey: &Passkey) -> std::result::Result<(), FidoError> {
        let base_path = passkey.suggested_path();
        let mut chosen_path = base_path.clone();
        let mut suffix = 2u32;
        while self.config.entry_file(&chosen_path).exists() {
            chosen_path = format!("{base_path}-{suffix}");
            suffix += 1;
        }

        let dest_file = self.config.entry_file(&chosen_path);
        let rel_dir = Path::new(&chosen_path).parent().unwrap_or_else(|| Path::new(""));
        let mut text = passkey.to_entry_text()?;
        encrypt_to_file(&self.config, rel_dir, &dest_file, text.as_bytes()).map_err(|e| FidoError::Backend(e.to_string()))?;
        text.zeroize();

        let mtime = file_mtime(&dest_file);
        self.index.record_passkey(PasskeyIndexEntry::from_passkey(chosen_path.clone(), mtime, passkey));
        self.index.save(&self.index_path)?;

        let label = if passkey.user_name.is_empty() { &passkey.relying_party } else { &passkey.user_name };
        let msg = format!("Add passkey for {label} at {}.", passkey.relying_party);
        let _ = git::git_add_and_commit(&self.config, &dest_file, &msg);
        if self.auto_push {
            let _ = git::git_push(&self.config);
        }
        Ok(())
    }
}

impl WebAuthnStore for StorePasskeyBackend {
    fn list_public(&mut self, rp_id: &str) -> std::result::Result<Vec<PasskeyIndexEntry>, WebAuthnError> {
        self.refresh_index().map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        Ok(self.index.find_by_rp(rp_id, &[]).into_iter().cloned().collect())
    }

    fn total_passkeys(&mut self) -> std::result::Result<usize, WebAuthnError> {
        self.refresh_index().map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        Ok(self.index.passkeys.values().filter(|e| !self.index.is_stale(&e.credential_id_b64)).count())
    }

    fn signal_unknown(&mut self, rp_id: &str, credential_id: &[u8]) -> std::result::Result<(), WebAuthnError> {
        let _ = self.refresh_index();
        if self.index.mark_unknown(rp_id, credential_id) {
            self.index.save(&self.index_path).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        }
        Ok(())
    }

    fn signal_all_accepted(&mut self, rp_id: &str, user_handle: &[u8], accepted: &[Vec<u8>]) -> std::result::Result<(), WebAuthnError> {
        let _ = self.refresh_index();
        if self.index.mark_accepted(rp_id, user_handle, accepted) {
            self.index.save(&self.index_path).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        }
        Ok(())
    }

    fn signal_current_user_details(&mut self, rp_id: &str, user_handle: &[u8], new_name: &str) -> std::result::Result<(), WebAuthnError> {
        let _ = self.refresh_index();
        if self.index.rename_user(rp_id, user_handle, new_name) {
            self.index.save(&self.index_path).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        }
        Ok(())
    }
}

enum RuntimeVerifier {
    Polkit(PolkitVerifier),
    Command(CommandVerifier),
    Auto(AutoApproveVerifier),
}

impl UserVerifier for RuntimeVerifier {
    fn verify(&self, req: &VerificationRequest) -> VerificationOutcome {
        match self {
            Self::Polkit(v) => v.verify(req),
            Self::Command(v) => v.verify(req),
            Self::Auto(v) => v.verify(req),
        }
    }
}

pub fn cmd_passkey(config: &Config, action: Option<PasskeyCommand>) -> Result<()> {
    match action.unwrap_or(PasskeyCommand::Ls { json: false }) {
        PasskeyCommand::Ls { json } => {
            let mut backend = StorePasskeyBackend::open(config.clone(), None, false, false)?;
            backend.refresh_index()?;
            let entries: Vec<&PasskeyIndexEntry> = backend.index().passkeys.values().collect();
            if json {
                let body = serde_json::to_string_pretty(&entries).map_err(|e| CliError::msg(e.to_string()))?;
                println!("{body}");
            } else if entries.is_empty() {
                println!("No passkeys found in {}.", config.store_dir.display());
            } else {
                for entry in entries {
                    let user = if entry.user_name.is_empty() { "-" } else { entry.user_name.as_str() };
                    println!("{}\t{}\t{}\t{}", entry.relying_party, user, entry.credential_id_b64, entry.entry_path);
                }
            }
            Ok(())
        }
        PasskeyCommand::Index { all } => {
            let mut backend = StorePasskeyBackend::open(config.clone(), None, false, all)?;
            let updated = backend.refresh_index()?;
            println!("Indexed {} passkey(s) ({updated} file(s) scanned) at {}.", backend.index().passkeys.len(), backend.index_path.display());
            Ok(())
        }
    }
}

pub fn cmd_fido(config: &Config, action: FidoCommand) -> Result<()> {
    match action {
        FidoCommand::Daemon(args) => cmd_fido_daemon(config, args),
        FidoCommand::Install(args) => cmd_fido_install(args),
    }
}

pub fn cmd_agent(config: &Config, args: AgentArgs) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (config, args);
        return Err(CliError::msg("Error: `passage agent` is only supported on Unix systems."));
    }

    #[cfg(unix)]
    {
        use std::sync::{Arc, Mutex};

        if args.no_socket && !args.dbus {
            return Err(CliError::msg("Error: at least one listener (Unix socket or --dbus) must be enabled."));
        }

        let mut backend = StorePasskeyBackend::open(config.clone(), args.index_file, args.auto_push, false)?;
        let _ = backend.refresh_index();
        let verifier = build_verifier(args.uv, args.polkit_action, args.no_notify, args.uv_cmd)?;
        let service = Arc::new(Mutex::new(WebAuthnService::new(backend, verifier)));

        let socket_path = args.socket.unwrap_or_else(passage_fido::agent_socket::default_agent_socket_path);

        if args.dbus {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| CliError::msg(format!("Error: failed to start async runtime: {e}")))?;

            let sock_handle = if !args.no_socket {
                let svc_c = Arc::clone(&service);
                let sp = socket_path.clone();
                Some(std::thread::spawn(move || {
                    if let Err(e) = passage_fido::agent_socket::serve_agent_socket(&sp, svc_c) {
                        eprintln!("passage agent socket error: {e}");
                    }
                }))
            } else {
                None
            };

            rt.block_on(async move {
                let _conn = passage_fido::portal::start_portal_service(&args.dbus_name, service)
                    .await
                    .map_err(|e| CliError::msg(format!("Error: failed to start D-Bus credentials portal '{}': {e}", args.dbus_name)))?;
                eprintln!("passage agent D-Bus portal active on {}", args.dbus_name);
                if !args.no_socket {
                    eprintln!("passage agent Unix socket listening on {}", socket_path.display());
                }
                let _ = tokio::signal::ctrl_c().await;
                Ok::<(), CliError>(())
            })?;
            drop(sock_handle);
            return Ok(());
        }

        eprintln!("passage agent Unix socket listening on {}", socket_path.display());
        passage_fido::agent_socket::serve_agent_socket(&socket_path, service)?;
        Ok(())
    }
}

pub fn cmd_browser(action: BrowserCommand) -> Result<()> {
    match action {
        BrowserCommand::Install(args) => cmd_browser_install(args),
    }
}

fn cmd_browser_install(args: BrowserInstallArgs) -> Result<()> {
    let any_target = args.trivalent || args.chrome || args.chromium || args.flatpak;
    let install_trivalent = args.trivalent || !any_target;
    let home = home_dir();

    let src_nmh = args.nmh_bin.or_else(|| std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("passage-nmh"))).filter(|p| p.is_file()));

    // Install into `~/.local/share/passage/passage-nmh` (`data_home_t`), which Trivalent's SELinux
    // policy (`trivalent_exec_flatpaks=true` default) already permits executing!
    let data_home = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".local/share"));
    let nmh_dir = data_home.join("passage");
    fs::create_dir_all(&nmh_dir)?;
    let _ = set_mode_700(&nmh_dir);
    let installed_nmh = nmh_dir.join("passage-nmh");

    if let Some(src) = src_nmh {
        fs::copy(&src, &installed_nmh)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&installed_nmh, fs::Permissions::from_mode(0o755))?;
        }
        println!("Installed Native Messaging bridge: {}", installed_nmh.display());
    } else {
        println!("Note: `passage-nmh` binary not found next to `passage`; copy it to {} before using the extension.", installed_nmh.display());
    }

    let allowed_origins: Vec<String> = args
        .extension_ids
        .iter()
        .map(|id| {
            let trimmed = id.trim().trim_end_matches('/');
            if trimmed.starts_with("chrome-extension://") { format!("{trimmed}/") } else { format!("chrome-extension://{trimmed}/") }
        })
        .collect();

    let write_manifest = |dir: PathBuf, binary_path: &Path| -> Result<()> {
        fs::create_dir_all(&dir)?;
        let manifest_path = dir.join("de.convexio.passage.json");
        let manifest = serde_json::json!({
            "name": "de.convexio.passage",
            "description": "Passage WebAuthn Passkey Native Messaging Bridge",
            "path": binary_path.to_string_lossy(),
            "type": "stdio",
            "allowed_origins": allowed_origins,
        });
        let body = serde_json::to_string_pretty(&manifest).map_err(|e| CliError::msg(e.to_string()))?;
        fs::write(&manifest_path, format!("{body}\n"))?;
        println!("Wrote Native Messaging manifest: {}", manifest_path.display());
        Ok(())
    };

    let cfg_home = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".config"));

    if install_trivalent {
        write_manifest(cfg_home.join("trivalent/NativeMessagingHosts"), &installed_nmh)?;
    }
    if args.chrome {
        write_manifest(cfg_home.join("google-chrome/NativeMessagingHosts"), &installed_nmh)?;
    }
    if args.chromium {
        write_manifest(cfg_home.join("chromium/NativeMessagingHosts"), &installed_nmh)?;
    }
    if args.flatpak {
        let fp_bin_dir = home.join(".var/app/com.google.Chrome/data/bin");
        fs::create_dir_all(&fp_bin_dir)?;
        let fp_nmh = fp_bin_dir.join("passage-nmh");
        if installed_nmh.is_file() {
            fs::copy(&installed_nmh, &fp_nmh)?;
        }
        write_manifest(home.join(".var/app/com.google.Chrome/config/google-chrome/NativeMessagingHosts"), &fp_nmh)?;
        println!("For Flatpak Chrome, grant narrow socket access only:");
        println!("  flatpak override --user --filesystem=xdg-run/passage:rw com.google.Chrome");
    }

    let passage_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/passage"));
    let unit_dir = cfg_home.join("systemd/user");
    fs::create_dir_all(&unit_dir)?;
    let _ = set_mode_700(&unit_dir);
    let unit_path = unit_dir.join("passage-agent.service");
    let unit_body = format!(
        "[Unit]\n\
Description=Passage Passkey Agent (Native Messaging + XDG Credentials Portal)\n\
After=graphical-session.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={} agent --dbus\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n",
        passage_bin.display()
    );
    fs::write(&unit_path, unit_body)?;
    println!("Wrote user unit: {}", unit_path.display());
    println!("Enable with:");
    println!("  systemctl --user daemon-reload && systemctl --user enable --now passage-agent.service");
    Ok(())
}

fn build_verifier(uv: FidoUvMode, polkit_action: String, no_notify: bool, uv_cmd: Option<String>) -> Result<RuntimeVerifier> {
    match uv {
        FidoUvMode::Polkit => Ok(RuntimeVerifier::Polkit(PolkitVerifier { action_id: polkit_action, notify_context: !no_notify })),
        FidoUvMode::Command => {
            let raw = uv_cmd.ok_or_else(|| CliError::msg("Error: --uv command requires --uv-cmd <PROGRAM>"))?;
            let mut parts = raw.split_whitespace();
            let program = parts.next().ok_or_else(|| CliError::msg("Error: --uv-cmd cannot be empty"))?.to_string();
            let cmd_args = parts.map(ToString::to_string).collect();
            Ok(RuntimeVerifier::Command(CommandVerifier { program, args: cmd_args, grants_uv: true }))
        }
        FidoUvMode::Auto => {
            eprintln!("warning: running passage passkey daemon with --uv auto (for automated testing only)");
            Ok(RuntimeVerifier::Auto(AutoApproveVerifier { user_verified: true }))
        }
    }
}

fn cmd_fido_daemon(config: &Config, args: FidoDaemonArgs) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (config, args);
        return Err(CliError::msg("Error: `passage fido daemon` is only supported on Linux."));
    }

    #[cfg(unix)]
    {
        let mut backend = StorePasskeyBackend::open(config.clone(), args.index_file, args.auto_push, false)?;
        let _ = backend.refresh_index();

        let verifier = build_verifier(args.uv, args.polkit_action, args.no_notify, args.uv_cmd)?;

        let mut auth = Ctap2Authenticator::new(backend, verifier);
        if args.direct_uhid {
            #[cfg(target_os = "linux")]
            {
                passage_fido::broker::run_direct_uhid(&args.uhid_path, &mut auth)?;
                return Ok(());
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(CliError::msg("Error: --direct-uhid is only supported on Linux."));
            }
        }

        passage_fido::broker::run_over_broker(&args.broker_socket, &mut auth)?;
        Ok(())
    }
}

fn cmd_fido_install(args: FidoInstallArgs) -> Result<()> {
    let passage_bin = args.passage_bin.or_else(|| std::env::current_exe().ok()).unwrap_or_else(|| PathBuf::from("/usr/local/bin/passage"));

    let user_unit = format!(
        "[Unit]\n\
Description=Passage Virtual FIDO2/CTAP2 Passkey Authenticator\n\
After=graphical-session.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={} fido daemon\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n",
        passage_bin.display()
    );

    if !args.print_system {
        let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home_dir().join(".config"));
        let unit_dir = xdg_cfg.join("systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let _ = set_mode_700(&unit_dir);
        let unit_path = unit_dir.join("passage-fido.service");
        fs::write(&unit_path, &user_unit)?;
        println!("Wrote user unit: {}", unit_path.display());
        println!("Enable after starting passage-uhid-broker.service:");
        println!("  systemctl --user daemon-reload && systemctl --user enable --now passage-fido.service\n");
    }

    println!("# === Fedora Atomic / secureblue host setup ===");
    println!("# 1. Load uhid on boot: /etc/modules-load.d/passage-uhid.conf");
    println!("uhid\n");
    println!("# 2. Install hardened FIDO-only broker binary to /usr/local/bin/passage-uhid-broker");
    println!("#    and systemd service to /etc/systemd/system/passage-uhid-broker.service");
    println!("#    (see cli/packaging/linux/passage-uhid-broker.service)");
    println!("# 3. Install Polkit policy to /etc/polkit-1/actions/de.convexio.passage.policy");
    println!("#    (see cli/packaging/linux/de.convexio.passage.policy)");
    println!("# 4. Enable broker (via run0 on secureblue):");
    println!("#    run0 modprobe uhid && run0 systemctl daemon-reload && run0 systemctl enable --now passage-uhid-broker.service");
    Ok(())
}

fn file_mtime(path: &Path) -> (u64, u32) {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0))
}
