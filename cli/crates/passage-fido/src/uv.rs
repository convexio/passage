//! User Verification (UP/UV) providers for `passage-fido`.
//!
//! On GNOME desktop (Fedora Atomic / secureblue), [`PolkitVerifier`] delegates verification to
//! the native GNOME Shell authentication modal (supporting `fprintd` fingerprint and password).

use std::process::Command;

/// Action being authorized by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationAction {
    MakeCredential,
    GetAssertion,
    Selection,
}

impl VerificationAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MakeCredential => "make_credential",
            Self::GetAssertion => "get_assertion",
            Self::Selection => "selection",
        }
    }
}

/// Context presented to the user before signing or registering a passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationRequest {
    pub action: VerificationAction,
    pub rp_id: String,
    pub user_name: Option<String>,
    pub require_uv: bool,
}

/// Result of a user presence / user verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    Approved { user_verified: bool },
    Denied,
    Timeout,
}

/// Trait implemented by desktop/CLI/test user-verification backends.
pub trait UserVerifier: Send + Sync {
    fn verify(&self, req: &VerificationRequest) -> VerificationOutcome;
}

/// Polkit-backed GNOME user verifier (`pkcheck`), optionally showing a GNOME notification/dialog
/// with the exact relying party and username.
#[derive(Debug, Clone)]
pub struct PolkitVerifier {
    pub action_id: String,
    pub notify_context: bool,
}

impl Default for PolkitVerifier {
    fn default() -> Self {
        Self { action_id: "de.convexio.passage.passkey.use".to_string(), notify_context: true }
    }
}

impl PolkitVerifier {
    fn send_context_notification(&self, req: &VerificationRequest) {
        if !self.notify_context {
            return;
        }
        let summary = match req.action {
            VerificationAction::MakeCredential => format!("Passage: Create passkey for {}", req.rp_id),
            VerificationAction::GetAssertion => format!("Passage: Sign in to {}", req.rp_id),
            VerificationAction::Selection => "Passage: Confirm security key selection".to_string(),
        };
        let body = match &req.user_name {
            Some(user) if !user.is_empty() => format!("Account: {user}"),
            _ => format!("Relying party: {}", req.rp_id),
        };
        let _ = Command::new("notify-send").args(["--app-name=Passage", "--transient", "--expire-time=15000", &summary, &body]).status();
    }
}

impl UserVerifier for PolkitVerifier {
    fn verify(&self, req: &VerificationRequest) -> VerificationOutcome {
        self.send_context_notification(req);
        let pid = std::process::id().to_string();
        let output = Command::new("pkcheck").args(["--action-id", &self.action_id, "--process", &pid, "--allow-user-interaction"]).output();
        match output {
            Ok(out) if out.status.success() => VerificationOutcome::Approved { user_verified: true },
            Ok(_) => VerificationOutcome::Denied,
            Err(_) => VerificationOutcome::Denied,
        }
    }
}

/// Custom external command verifier (e.g. `zenity`, `pinentry-gnome3`, or a custom wrapper).
///
/// The command receives `PASSAGE_FIDO_ACTION`, `PASSAGE_FIDO_RP_ID`, `PASSAGE_FIDO_USER_NAME`,
/// and `PASSAGE_FIDO_REQUIRE_UV` in its environment. Exit code 0 approves with `user_verified`.
#[derive(Debug, Clone)]
pub struct CommandVerifier {
    pub program: String,
    pub args: Vec<String>,
    pub grants_uv: bool,
}

impl UserVerifier for CommandVerifier {
    fn verify(&self, req: &VerificationRequest) -> VerificationOutcome {
        let status = Command::new(&self.program)
            .args(&self.args)
            .env("PASSAGE_FIDO_ACTION", req.action.as_str())
            .env("PASSAGE_FIDO_RP_ID", &req.rp_id)
            .env("PASSAGE_FIDO_USER_NAME", req.user_name.as_deref().unwrap_or(""))
            .env("PASSAGE_FIDO_REQUIRE_UV", if req.require_uv { "1" } else { "0" })
            .status();
        match status {
            Ok(st) if st.success() => VerificationOutcome::Approved { user_verified: self.grants_uv },
            _ => VerificationOutcome::Denied,
        }
    }
}

/// Automatic approval verifier intended strictly for automated E2E and unit tests.
#[derive(Debug, Clone, Copy)]
pub struct AutoApproveVerifier {
    pub user_verified: bool,
}

impl UserVerifier for AutoApproveVerifier {
    fn verify(&self, _req: &VerificationRequest) -> VerificationOutcome {
        VerificationOutcome::Approved { user_verified: self.user_verified }
    }
}
