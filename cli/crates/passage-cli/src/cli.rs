use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::audit::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "passage",
    version,
    about = "Age-backed password manager with post-quantum support, remote secret transfer, and QR device pairing",
    disable_help_subcommand = false
)]
pub struct Cli {
    /// Select a named password store from stores.toml
    #[arg(short = 's', long = "store", global = true, value_name = "NAME")]
    pub store: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List passwords or show an existing password
    #[command(visible_aliases = ["ls", "list"])]
    Show(ShowArgs),

    /// Search for password names matching terms
    #[command(visible_alias = "search")]
    Find {
        /// Search terms (case-insensitive)
        #[arg(required = true)]
        terms: Vec<String>,
    },

    /// Search decrypted password files for a pattern
    Grep {
        /// Grep flags and pattern (e.g. -i, -E, -F, -n, -v, -l, -c, -e <pattern>, <pattern>)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Insert a new password into the store
    #[command(visible_alias = "add")]
    Insert(InsertArgs),

    /// Insert or edit a password using $VISUAL / $EDITOR
    Edit {
        /// Entry path inside the password store
        pass_name: String,
    },

    /// Generate a new random password or diceware passphrase
    Generate(GenerateArgs),

    /// Re-encrypt password files according to current .age-recipients
    Reencrypt {
        /// Optional subfolder to re-encrypt
        #[arg(short = 'p', long = "path")]
        path: Option<String>,
    },

    /// Remove a password or directory from the store
    #[command(visible_aliases = ["delete", "remove"])]
    Rm {
        /// Delete directory recursively
        #[arg(short = 'r', long = "recursive")]
        recursive: bool,
        /// Do not prompt before deleting
        #[arg(short = 'f', long = "force")]
        force: bool,
        /// Entry or directory path
        pass_name: String,
    },

    /// Rename or move a password or directory
    #[command(visible_alias = "rename")]
    Mv {
        /// Overwrite destination without prompting
        #[arg(short = 'f', long = "force")]
        force: bool,
        /// Source path
        old_path: String,
        /// Destination path
        new_path: String,
    },

    /// Copy a password or directory
    #[command(visible_alias = "copy")]
    Cp {
        /// Overwrite destination without prompting
        #[arg(short = 'f', long = "force")]
        force: bool,
        /// Source path
        old_path: String,
        /// Destination path
        new_path: String,
    },

    /// Run a git command inside the password store
    Git {
        /// Arguments passed directly to git
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Generate a TOTP/HOTP one-time password for an entry
    Otp {
        /// Copy the OTP code to the clipboard
        #[arg(short = 'c', long = "clip")]
        clip: bool,
        /// Display the OTP code as a QR code
        #[arg(short = 'q', long = "qrcode")]
        qrcode: bool,
        /// Entry path inside the password store
        pass_name: String,
    },

    /// Inspect and manage .age-recipients files
    Recipients {
        #[command(subcommand)]
        action: Option<RecipientsCommand>,
    },

    /// Manage named password stores in stores.toml
    #[command(visible_alias = "store")]
    Stores {
        #[command(subcommand)]
        action: Option<StoresCommand>,
    },

    /// Audit password store hygiene (reused/weak passwords, recipients, and opt-in breach checks)
    Audit(AuditArgs),

    /// Initialize a new local age identity and password store
    Init {
        /// Generate a classic X25519 identity (age1...) instead of post-quantum (age1pq1...)
        #[arg(long = "classic")]
        classic: bool,
        /// Skip git repository initialization
        #[arg(long = "no-git")]
        no_git: bool,
        /// Also generate an offline recovery keypair and add its recipient
        #[arg(long = "recovery")]
        recovery: bool,
    },

    /// Request a one-time secret from the Passage app over PQ-E2EE relay (works without local keys)
    Ask(AskArgs),

    /// Pair this machine with the Passage app via two-way QR key exchange
    Pair(PairArgs),

    /// Inspect and index WebAuthn passkeys stored in the password store
    Passkey {
        #[command(subcommand)]
        action: Option<PasskeyCommand>,
    },

    /// Virtual FIDO2/CTAP2 passkey authenticator daemon for Linux (Trivalent / Chrome via /dev/uhid)
    Fido {
        #[command(subcommand)]
        action: FidoCommand,
    },

    /// Unified passkey agent daemon (Native Messaging socket + XDG Credentials Portal D-Bus)
    Agent(AgentArgs),

    /// Install Native Messaging host (`passage-nmh`) and manifests for Trivalent / Chrome / Chromium
    Browser {
        #[command(subcommand)]
        action: BrowserCommand,
    },

    /// Generate shell completions
    Completions {
        /// Target shell
        shell: Shell,
    },

    /// Print version information
    Version,

    /// Generate man pages into a directory (for release packaging)
    #[command(hide = true)]
    Mangen {
        /// Output directory for generated man pages
        dir: std::path::PathBuf,
    },

    /// Internal detached clipboard clear helper
    #[command(name = "__clear-clip", hide = true)]
    ClearClip {
        seconds: u64,
        hash: String,
        #[arg(default_value = "clipboard")]
        selection: String,
    },

    /// Internal dynamic shell completion helper
    #[command(name = "__complete", hide = true)]
    Complete {
        /// What to complete
        #[arg(value_enum)]
        kind: CompleteKind,
        /// Include tab-separated descriptions (for Fish)
        #[arg(long = "describe")]
        describe: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompleteKind {
    /// Password entries only (.age files without suffix)
    Entries,
    /// Password directories only (with trailing /)
    Dirs,
    /// Password entries and directories
    Paths,
    /// Configured named stores from stores.toml
    Stores,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Copy password (or specific 1-based line) to clipboard
    #[arg(
        short = 'c',
        long = "clip",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "1",
        conflicts_with = "qrcode"
    )]
    pub clip: Option<usize>,

    /// Render password (or specific 1-based line) as QR code
    #[arg(
        short = 'q',
        long = "qrcode",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "1",
        conflicts_with = "clip"
    )]
    pub qrcode: Option<usize>,

    /// Optional entry or subfolder path
    pub pass_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct InsertArgs {
    /// Echo password to console during entry
    #[arg(short = 'e', long = "echo", conflicts_with = "multiline")]
    pub echo: bool,

    /// Read multiline entry until EOF (Ctrl+D)
    #[arg(short = 'm', long = "multiline", conflicts_with = "echo")]
    pub multiline: bool,

    /// Overwrite existing entry without prompting
    #[arg(short = 'f', long = "force")]
    pub force: bool,

    /// Entry path inside the password store
    pub pass_name: String,
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Do not include punctuation symbols
    #[arg(short = 'n', long = "no-symbols")]
    pub no_symbols: bool,

    /// Copy generated password to clipboard
    #[arg(short = 'c', long = "clip", conflicts_with = "qrcode")]
    pub clip: bool,

    /// Display generated password as QR code
    #[arg(short = 'q', long = "qrcode", conflicts_with = "clip")]
    pub qrcode: bool,

    /// Replace only the first line of an existing entry
    #[arg(short = 'i', long = "in-place", conflicts_with = "force")]
    pub in_place: bool,

    /// Overwrite existing entry without prompting
    #[arg(short = 'f', long = "force", conflicts_with = "in_place")]
    pub force: bool,

    /// Generate a hyphen-separated diceware passphrase of N words
    #[arg(long = "words")]
    pub words: Option<usize>,

    /// Entry path inside the password store
    pub pass_name: String,

    /// Password length (defaults to PASSWORD_STORE_GENERATED_LENGTH or 25)
    pub length: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum RecipientsCommand {
    /// List configured recipients and their types
    #[command(visible_alias = "list")]
    Ls {
        /// Optional subfolder
        #[arg(short = 'p', long = "path")]
        path: Option<String>,
    },
    /// Validate .age-recipients (syntax and PQ/classic label consistency)
    Check {
        /// Optional subfolder
        #[arg(short = 'p', long = "path")]
        path: Option<String>,
    },
    /// Add a recipient to .age-recipients
    Add {
        /// Optional comment line placed above the recipient
        #[arg(long = "comment")]
        comment: Option<String>,
        /// Re-encrypt store after adding the recipient
        #[arg(long = "reencrypt")]
        reencrypt: bool,
        /// Optional subfolder
        #[arg(short = 'p', long = "path")]
        path: Option<String>,
        /// Recipient string (age1..., age1pq1..., age1tagpq1..., ssh-ed25519 ..., etc.)
        recipient: String,
    },
    /// Remove a recipient from .age-recipients
    #[command(visible_aliases = ["delete", "remove"])]
    Rm {
        /// Re-encrypt store after removing the recipient
        #[arg(long = "reencrypt")]
        reencrypt: bool,
        /// Optional subfolder
        #[arg(short = 'p', long = "path")]
        path: Option<String>,
        /// Exact recipient string or unique substring to remove
        recipient: String,
    },
    /// Offboard/revoke a recipient across all .age-recipients files, re-encrypt affected entries,
    /// and output the rotation manifest of credentials the key could access
    Revoke {
        /// Preview affected folders and entries to rotate without modifying files
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Remove the recipient from .age-recipients without re-encrypting entries
        #[arg(long = "no-reencrypt")]
        no_reencrypt: bool,
        /// Output machine-readable JSON revocation and rotation manifest
        #[arg(long = "json")]
        json: bool,
        /// Exact recipient string or unique substring to revoke across the store
        recipient: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum StoresCommand {
    /// List configured named stores
    #[command(visible_alias = "list")]
    Ls,
    /// Add or update a named store in stores.toml
    Add {
        /// Store name (e.g. personal, convexio)
        name: String,
        /// Directory path of the password store (supports ~/...)
        path: String,
        /// Optional identities file override for this store
        #[arg(long = "identities")]
        identities_file: Option<String>,
        /// Optional recipients file override for this store
        #[arg(long = "recipients-file")]
        recipients_file: Option<String>,
        /// Mark this store as the default
        #[arg(long = "default")]
        default: bool,
    },
    /// Remove a named store from stores.toml (leaves files on disk untouched)
    #[command(visible_aliases = ["delete", "remove"])]
    Rm {
        /// Store name to remove
        name: String,
    },
    /// Set the default store in stores.toml
    Default {
        /// Store name to set as default
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct AskArgs {
    /// Optional search query hint sent in QR payload
    pub query: Option<String>,

    /// Request a TOTP/OTP code instead of a password
    #[arg(long = "otp")]
    pub otp: bool,

    /// Request a specific named field from the entry
    #[arg(short = 'f', long = "field")]
    pub field: Option<String>,

    /// Copy received secret to clipboard instead of printing to stdout
    #[arg(short = 'c', long = "clip")]
    pub clip: bool,

    /// Print received secret directly to stdout
    #[arg(short = 'p', long = "print")]
    pub print: bool,

    /// Omit trailing newline on stdout even when attached to a TTY
    #[arg(short = 'n', long = "no-newline")]
    pub no_newline: bool,

    /// Render QR code using pure ASCII characters instead of UTF-8 half-blocks
    #[arg(long = "qr-ascii")]
    pub qr_ascii: bool,

    /// Also print the raw pairing/transfer URL to stderr
    #[arg(long = "print-url")]
    pub print_url: bool,

    /// Custom relay base URL (defaults to https://passage.convexio.de)
    #[arg(long = "relay", env = "PASSAGE_RELAY_URL")]
    pub relay: Option<String>,

    /// Timeout in seconds to wait for approval on device
    #[arg(long = "timeout", default_value_t = 120)]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct PairArgs {
    /// Only offer a classic X25519 candidate key in Flow B (unconfigured desktop)
    #[arg(long = "classic")]
    pub classic: bool,

    /// Do not automatically re-encrypt store after adding phone recipient (Flow A)
    #[arg(long = "no-reencrypt")]
    pub no_reencrypt: bool,

    /// Do not prompt or push to git remote after pairing (Flow A)
    #[arg(long = "no-push")]
    pub no_push: bool,

    /// Skip interactive confirmation prompts
    #[arg(short = 'y', long = "yes")]
    pub yes: bool,

    /// Render QR code using pure ASCII characters instead of UTF-8 half-blocks
    #[arg(long = "qr-ascii")]
    pub qr_ascii: bool,

    /// Also print the raw pairing URL to stderr
    #[arg(long = "print-url")]
    pub print_url: bool,

    /// Custom relay base URL (defaults to https://passage.convexio.de)
    #[arg(long = "relay", env = "PASSAGE_RELAY_URL")]
    pub relay: Option<String>,

    /// Timeout in seconds to wait for pairing approval on device
    #[arg(long = "timeout", default_value_t = 120)]
    pub timeout: u64,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AuditSeverityArg {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl From<AuditSeverityArg> for Severity {
    fn from(v: AuditSeverityArg) -> Self {
        match v {
            AuditSeverityArg::Critical => Severity::Critical,
            AuditSeverityArg::High => Severity::High,
            AuditSeverityArg::Medium => Severity::Medium,
            AuditSeverityArg::Low => Severity::Low,
            AuditSeverityArg::Info => Severity::Info,
        }
    }
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Optional subfolder or single entry path to audit
    pub path: Option<String>,

    /// Opt-in online breach check via Have I Been Pwned k-anonymity API (padded 5-char SHA-1 prefixes)
    #[arg(short = 'b', long = "breach")]
    pub breach: bool,

    /// Custom HIBP-compatible range API base URL (implies --breach)
    #[arg(long = "hibp-url", env = "PASSAGE_HIBP_URL", conflicts_with = "offline")]
    pub hibp_url: Option<String>,

    /// Check passwords locally against a sorted HIBP SHA-1 dump file (zero network)
    #[arg(long = "offline", value_name = "PATH", conflicts_with = "hibp_url")]
    pub offline: Option<std::path::PathBuf>,

    /// Omit informational missing-2FA / passkey hints
    #[arg(long = "skip-2fa")]
    pub skip_2fa: bool,

    /// Output machine-readable JSON audit report
    #[arg(long = "json")]
    pub json: bool,

    /// Exit with non-zero status if any finding meets or exceeds this severity
    #[arg(long = "fail-on", value_enum)]
    pub fail_on: Option<AuditSeverityArg>,
}

#[derive(Debug, Subcommand)]
pub enum PasskeyCommand {
    /// List passkeys stored in the password store
    #[command(visible_alias = "list")]
    Ls {
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json: bool,
    },
    /// Rebuild the local public-metadata passkey index cache
    Index {
        /// Scan every entry in the store even when hardware plugin identities are configured
        #[arg(long = "all")]
        all: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FidoUvMode {
    /// Native GNOME Polkit authentication prompt (`fprintd` fingerprint or password)
    Polkit,
    /// Custom external verification command (`--uv-cmd`)
    Command,
    /// Automatically approve requests (for automated E2E testing only)
    Auto,
}

#[derive(Debug, Subcommand)]
pub enum FidoCommand {
    /// Run the virtual CTAP2 passkey authenticator daemon
    Daemon(FidoDaemonArgs),
    /// Install the systemd --user unit and print Fedora Atomic / secureblue host setup instructions
    Install(FidoInstallArgs),
}

#[derive(Debug, Args)]
pub struct FidoDaemonArgs {
    /// Path to the hardened `passage-uhid-broker` Unix socket
    #[arg(long = "broker-socket", default_value = "/run/passage-uhid/broker.sock")]
    pub broker_socket: std::path::PathBuf,

    /// Open `/dev/uhid` directly instead of connecting to `passage-uhid-broker`
    #[arg(long = "direct-uhid")]
    pub direct_uhid: bool,

    /// Linux `/dev/uhid` device path (used with `--direct-uhid`)
    #[arg(long = "uhid-path", default_value = "/dev/uhid")]
    pub uhid_path: std::path::PathBuf,

    /// User verification mode
    #[arg(long = "uv", value_enum, default_value_t = FidoUvMode::Polkit)]
    pub uv: FidoUvMode,

    /// Polkit action ID for `--uv polkit`
    #[arg(long = "polkit-action", default_value = "de.convexio.passage.passkey.use")]
    pub polkit_action: String,

    /// Disable desktop context notifications (`notify-send`) before Polkit prompts
    #[arg(long = "no-notify")]
    pub no_notify: bool,

    /// External command executed for `--uv command` (receives PASSAGE_FIDO_* env vars)
    #[arg(long = "uv-cmd")]
    pub uv_cmd: Option<String>,

    /// Automatically run `git push` after saving a newly registered passkey
    #[arg(long = "auto-push")]
    pub auto_push: bool,

    /// Custom passkey metadata index file path
    #[arg(long = "index-file")]
    pub index_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct FidoInstallArgs {
    /// Print system files (`/etc/modules-load.d`, systemd service, Polkit policy) without writing user unit
    #[arg(long = "print-system")]
    pub print_system: bool,

    /// Path to the `passage` binary embedded in the user systemd unit (defaults to current executable)
    #[arg(long = "passage-bin")]
    pub passage_bin: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct AgentArgs {
    /// Path to the Unix stream socket for `passage-nmh` (defaults to `$XDG_RUNTIME_DIR/passage/agent.sock`)
    #[arg(long = "socket")]
    pub socket: Option<std::path::PathBuf>,

    /// Disable the Native Messaging Unix socket listener (run D-Bus portal only)
    #[arg(long = "no-socket")]
    pub no_socket: bool,

    /// Also serve `org.freedesktop.handler.portal.experimental.Credential` and
    /// `org.freedesktop.portal.experimental.Credential` on the session D-Bus
    #[arg(long = "dbus")]
    pub dbus: bool,

    /// D-Bus well-known bus name to claim when `--dbus` is enabled
    #[arg(long = "dbus-name", default_value = "de.convexio.Passage.Credentials")]
    pub dbus_name: String,

    /// User verification mode
    #[arg(long = "uv", value_enum, default_value_t = FidoUvMode::Polkit)]
    pub uv: FidoUvMode,

    /// Polkit action ID for `--uv polkit`
    #[arg(long = "polkit-action", default_value = "de.convexio.passage.passkey.use")]
    pub polkit_action: String,

    /// Disable desktop context notifications (`notify-send`) before Polkit prompts
    #[arg(long = "no-notify")]
    pub no_notify: bool,

    /// External command executed for `--uv command`
    #[arg(long = "uv-cmd")]
    pub uv_cmd: Option<String>,

    /// Automatically run `git push` after saving a newly registered passkey
    #[arg(long = "auto-push")]
    pub auto_push: bool,

    /// Custom passkey metadata index file path
    #[arg(long = "index-file")]
    pub index_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum BrowserCommand {
    /// Install `passage-nmh` and Native Messaging host manifests for Trivalent / Chrome / Chromium
    Install(BrowserInstallArgs),
}

#[derive(Debug, Args)]
pub struct BrowserInstallArgs {
    /// Install Native Messaging manifest for Trivalent (`~/.config/trivalent/NativeMessagingHosts`)
    #[arg(long = "trivalent")]
    pub trivalent: bool,

    /// Install Native Messaging manifest for Google Chrome (`~/.config/google-chrome/NativeMessagingHosts`)
    #[arg(long = "chrome")]
    pub chrome: bool,

    /// Install Native Messaging manifest for Chromium (`~/.config/chromium/NativeMessagingHosts`)
    #[arg(long = "chromium")]
    pub chromium: bool,

    /// Install Native Messaging manifest + static bridge for Flatpak Google Chrome (`com.google.Chrome`)
    #[arg(long = "flatpak")]
    pub flatpak: bool,

    /// Allowed Chrome/Trivalent extension ID(s) placed in `allowed_origins` (repeatable)
    #[arg(long = "extension-id", required = true)]
    pub extension_ids: Vec<String>,

    /// Path to compiled `passage-nmh` binary to copy (defaults to sibling of current `passage` executable)
    #[arg(long = "nmh-bin")]
    pub nmh_bin: Option<std::path::PathBuf>,
}

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "show",
    "ls",
    "list",
    "find",
    "search",
    "grep",
    "insert",
    "add",
    "edit",
    "generate",
    "reencrypt",
    "rm",
    "delete",
    "remove",
    "mv",
    "rename",
    "cp",
    "copy",
    "git",
    "otp",
    "recipients",
    "stores",
    "store",
    "audit",
    "init",
    "ask",
    "pair",
    "passkey",
    "fido",
    "agent",
    "browser",
    "completions",
    "version",
    "help",
    "mangen",
    "__clear-clip",
    "__complete",
    "-h",
    "--help",
    "-V",
    "--version",
];

pub fn is_known_subcommand(arg: &str) -> bool {
    KNOWN_SUBCOMMANDS.contains(&arg)
}

/// Extracts a leading global `-s <name>`, `--store <name>`, or `--store=<name>` option
/// before the subcommand, returning `(store_name, consumed_arg_count_starting_at_index_1)`.
pub fn extract_leading_store_flag(raw: &[String]) -> (Option<String>, usize) {
    if raw.len() < 2 {
        return (None, 0);
    }
    let first = raw[1].as_str();
    if first == "-s" || first == "--store" {
        if raw.len() >= 3 {
            return (Some(raw[2].clone()), 2);
        }
        return (None, 0);
    }
    if let Some(val) = first.strip_prefix("--store=") {
        return (Some(val.to_string()), 1);
    }
    if let Some(val) = first.strip_prefix("-s")
        && !val.is_empty()
    {
        return (Some(val.to_string()), 1);
    }
    (None, 0)
}

/// Normalizes `show` / `ls` / `list` short optional-value flags (`-c2` -> `-c=2`, `-q2` -> `-q=2`)
/// and prepends `show` when no subcommand is given, preserving full `password-store.sh` compatibility
/// while allowing leading `-s`/`--store` global flags.
pub fn preprocess_args(raw: Vec<String>) -> Vec<String> {
    if raw.is_empty() {
        return raw;
    }
    let (_, leading_store_args) = extract_leading_store_flag(&raw);
    let cmd_idx = 1 + leading_store_args;

    let mut args = Vec::with_capacity(raw.len() + 1);
    args.push(raw[0].clone());
    args.extend(raw[1..cmd_idx].iter().cloned());

    let is_show_cmd;
    if raw.len() <= cmd_idx {
        args.push("show".to_string());
        is_show_cmd = true;
    } else if is_known_subcommand(&raw[cmd_idx]) {
        is_show_cmd = matches!(raw[cmd_idx].as_str(), "show" | "ls" | "list");
        args.extend(raw.into_iter().skip(cmd_idx));
    } else {
        args.push("show".to_string());
        is_show_cmd = true;
        args.extend(raw.into_iter().skip(cmd_idx));
    }

    if is_show_cmd {
        let show_args_start = cmd_idx + 1;
        let mut normalized = Vec::with_capacity(args.len());
        let mut after_ddash = false;
        for (idx, a) in args.into_iter().enumerate() {
            if idx < show_args_start || after_ddash {
                normalized.push(a);
                continue;
            }
            if a == "--" {
                after_ddash = true;
                normalized.push(a);
                continue;
            }
            if let Some(rest) = a.strip_prefix("-c")
                && !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_digit())
            {
                normalized.push(format!("-c={rest}"));
                continue;
            }
            if let Some(rest) = a.strip_prefix("-q")
                && !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_digit())
            {
                normalized.push(format!("-q={rest}"));
                continue;
            }
            normalized.push(a);
        }
        return normalized;
    }

    args
}
