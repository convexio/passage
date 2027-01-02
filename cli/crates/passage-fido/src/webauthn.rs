//! WebAuthn Level 3 JSON ceremony service shared by:
//! - Option 2: `passage-agent` Unix socket + `passage-nmh` Native Messaging + Trivalent/Chrome MV3 extension
//! - Option 3: `credentialsd` / `org.freedesktop.portal.experimental.Credential` D-Bus portal backend
//!
//! Enforces strict origin & RP-ID validation (WebAuthn §5.4.3), computes `clientDataJSON` inside
//! trusted Rust code, delegates UP/UV to [`UserVerifier`], and persists `KPEX_PASSKEY_*` entries
//! through [`PasskeyBackend`].

use std::fmt;

use passage_passkey::index::PasskeyIndexEntry;
use passage_passkey::{COSE_ALG_ES256, Passkey, b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::ctap2::PasskeyBackend;
use crate::uv::{UserVerifier, VerificationAction, VerificationOutcome, VerificationRequest};

/// Multi-label public suffixes and shared hosting domains that must never be accepted as RP IDs
/// (aligned with `PassageKit/Sources/PassStore/AutoFillIndex.swift`).
const PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "ltd.uk",
    "plc.uk",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.nz",
    "org.nz",
    "net.nz",
    "com.br",
    "net.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "com.hk",
    "com.sg",
    "com.my",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "org.za",
    "com.mx",
    "com.ar",
    "com.tr",
    "co.kr",
    "or.kr",
    "co.il",
    "org.il",
    "co.id",
    "com.ua",
    "com.pl",
    "co.at",
    "or.at",
    "com.es",
    "com.pt",
    "com.co",
    "com.pe",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "blogspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "fly.dev",
    "onrender.com",
    "glitch.me",
    "repl.co",
    "ngrok.io",
    "ngrok-free.app",
    "duckdns.org",
    "dyndns.org",
    "no-ip.org",
    "wordpress.com",
    "tumblr.com",
    "neocities.org",
    "surge.sh",
    "translate.goog",
];

/// DOMException-aligned WebAuthn errors (matching `credentialsd` error names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAuthnError {
    AbortError(String),
    ConstraintError(String),
    InvalidStateError(String),
    NotSupportedError(String),
    SecurityError(String),
    NotAllowedError(String),
    TypeError(String),
}

impl WebAuthnError {
    /// Standard WebAuthn / DOMException name.
    pub fn dom_name(&self) -> &'static str {
        match self {
            Self::AbortError(_) => "AbortError",
            Self::ConstraintError(_) => "ConstraintError",
            Self::InvalidStateError(_) => "InvalidStateError",
            Self::NotSupportedError(_) => "NotSupportedError",
            Self::SecurityError(_) => "SecurityError",
            Self::NotAllowedError(_) => "NotAllowedError",
            Self::TypeError(_) => "TypeError",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::AbortError(m)
            | Self::ConstraintError(m)
            | Self::InvalidStateError(m)
            | Self::NotSupportedError(m)
            | Self::SecurityError(m)
            | Self::NotAllowedError(m)
            | Self::TypeError(m) => m,
        }
    }

    /// Formats the error string expected by `credentialsd` portal clients:
    /// `xyz.iinuwa.credentialsd.<DomName>: <message>`.
    pub fn portal_error_string(&self) -> String {
        format!("xyz.iinuwa.credentialsd.{}: {}", self.dom_name(), self.message())
    }
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.dom_name(), self.message())
    }
}

impl std::error::Error for WebAuthnError {}

/// Optional Signal API & listing hooks on top of [`PasskeyBackend`].
pub trait WebAuthnStore: PasskeyBackend {
    /// Lists public passkey metadata matching `rp_id` without decrypting private keys.
    fn list_public(&mut self, rp_id: &str) -> Result<Vec<PasskeyIndexEntry>, WebAuthnError>;

    /// Total indexed passkeys (for extension status popup).
    fn total_passkeys(&mut self) -> Result<usize, WebAuthnError>;

    /// Signal API: site reported credential ID unknown.
    fn signal_unknown(&mut self, _rp_id: &str, _credential_id: &[u8]) -> Result<(), WebAuthnError> {
        Ok(())
    }

    /// Signal API: site reported complete list of accepted credential IDs for user handle.
    fn signal_all_accepted(&mut self, _rp_id: &str, _user_handle: &[u8], _accepted: &[Vec<u8>]) -> Result<(), WebAuthnError> {
        Ok(())
    }

    /// Signal API: site reported renamed username/displayName.
    fn signal_current_user_details(&mut self, _rp_id: &str, _user_handle: &[u8], _new_name: &str) -> Result<(), WebAuthnError> {
        Ok(())
    }
}

/// Capabilities reported by `getClientCapabilities()` and `org.freedesktop.portal.experimental.Credential`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientCapabilities {
    pub conditional_create: bool,
    pub conditional_get: bool,
    pub hybrid_transport: bool,
    pub passkey_platform_authenticator: bool,
    pub user_verifying_platform_authenticator: bool,
    pub related_origins: bool,
    pub signal_all_accepted_credentials: bool,
    pub signal_current_user_details: bool,
    pub signal_unknown_credential: bool,
}

impl Default for ClientCapabilities {
    fn default() -> Self {
        Self {
            conditional_create: true,
            conditional_get: true,
            hybrid_transport: false,
            passkey_platform_authenticator: true,
            user_verifying_platform_authenticator: true,
            related_origins: false,
            signal_all_accepted_credentials: true,
            signal_current_user_details: true,
            signal_unknown_credential: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCreationOptionsJson {
    pub challenge: String,
    pub rp: RpEntityJson,
    pub user: UserEntityJson,
    pub pub_key_cred_params: Vec<PubKeyCredParamJson>,
    #[serde(default)]
    pub exclude_credentials: Vec<CredentialDescriptorJson>,
    #[serde(default)]
    pub authenticator_selection: Option<AuthenticatorSelectionJson>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpEntityJson {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntityJson {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PubKeyCredParamJson {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CredentialDescriptorJson {
    pub id: String,
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionJson {
    #[serde(default)]
    pub user_verification: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRequestOptionsJson {
    pub challenge: String,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub allow_credentials: Vec<CredentialDescriptorJson>,
    #[serde(default)]
    pub user_verification: Option<String>,
}

/// Public summary of a passkey returned for Conditional UI / account selection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicPasskeySummary {
    pub rp_id: String,
    pub user_name: String,
    pub credential_id: String,
    pub user_handle: String,
}

/// Validated WebAuthn origin (`https://<registrable-domain>[:port]` or `http://localhost[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOrigin {
    pub serialized: String,
    pub host: String,
}

/// Parses and validates a WebAuthn origin string per WebAuthn §5.4.3 & `credentialsd` rules.
pub fn validate_origin(raw: &str) -> Result<ValidatedOrigin, WebAuthnError> {
    if raw.is_empty() || raw.ends_with('/') || raw.chars().any(|c| !c.is_ascii() || c.is_ascii_control()) {
        return Err(WebAuthnError::SecurityError(format!("invalid WebAuthn origin: {raw}")));
    }
    let parsed = Url::parse(raw).map_err(|_| WebAuthnError::SecurityError(format!("malformed origin: {raw}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(WebAuthnError::SecurityError(format!("origin must not contain credentials/query/fragment: {raw}")));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(WebAuthnError::SecurityError(format!("origin must not contain a path: {raw}")));
    }

    let Some(host) = parsed.host_str() else {
        return Err(WebAuthnError::SecurityError(format!("origin missing host: {raw}")));
    };
    let host_lower = host.to_ascii_lowercase();

    match parsed.scheme() {
        "http" => {
            if host_lower != "localhost" {
                return Err(WebAuthnError::SecurityError(format!("http origin only permitted for localhost, got: {raw}")));
            }
        }
        "https" => {
            if !is_valid_rp_domain(&host_lower) {
                return Err(WebAuthnError::SecurityError(format!("https origin host is not a valid registrable domain: {host_lower}")));
            }
        }
        other => {
            return Err(WebAuthnError::SecurityError(format!("unsupported origin scheme '{other}'")));
        }
    }

    let serialized = match parsed.port() {
        Some(p) => format!("{}://{}:{}", parsed.scheme(), host_lower, p),
        None => format!("{}://{}", parsed.scheme(), host_lower),
    };
    Ok(ValidatedOrigin { serialized, host: host_lower })
}

/// Validates and resolves `rp_id` against `origin.host` (exact match or valid registrable suffix).
pub fn resolve_and_validate_rp_id(origin: &ValidatedOrigin, requested_rp_id: Option<&str>) -> Result<String, WebAuthnError> {
    let rp_id = match requested_rp_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rp) => rp.to_ascii_lowercase(),
        None => return Ok(origin.host.clone()),
    };

    if origin.host == "localhost" {
        if rp_id == "localhost" {
            return Ok(rp_id);
        }
        return Err(WebAuthnError::SecurityError(format!("rpId '{rp_id}' does not match localhost origin")));
    }

    if !is_valid_rp_domain(&rp_id) {
        return Err(WebAuthnError::SecurityError(format!("rpId '{rp_id}' is not a valid registrable domain")));
    }

    if origin.host == rp_id || origin.host.ends_with(&format!(".{rp_id}")) {
        Ok(rp_id)
    } else {
        Err(WebAuthnError::SecurityError(format!("rpId '{rp_id}' is not a valid suffix of origin '{}'", origin.host)))
    }
}

fn is_valid_rp_domain(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    // Reject IP literals and public suffixes.
    if host.parse::<std::net::IpAddr>().is_ok() || PUBLIC_SUFFIXES.contains(&host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if !labels.iter().all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
        return false;
    }
    let tld = labels.last().copied().unwrap_or("");
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
}

/// Builds canonical WebAuthn `clientDataJSON` bytes and its SHA-256 hash.
pub fn build_client_data(kind: &str, challenge_b64: &str, origin: &str, cross_origin: bool) -> Result<(Vec<u8>, [u8; 32]), WebAuthnError> {
    let payload = CollectedClientData { kind, challenge: challenge_b64, origin, cross_origin };
    let json = serde_json::to_vec(&payload).map_err(|e| WebAuthnError::TypeError(e.to_string()))?;
    let hash: [u8; 32] = Sha256::digest(&json).into();
    Ok((json, hash))
}

/// High-level WebAuthn JSON ceremony service shared by Option 2 (Native Messaging) and Option 3 (XDG Portal).
pub struct WebAuthnService<S: WebAuthnStore, V: UserVerifier> {
    store: S,
    verifier: V,
}

impl<S: WebAuthnStore, V: UserVerifier> WebAuthnService<S, V> {
    pub fn new(store: S, verifier: V) -> Self {
        Self { store, verifier }
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn capabilities(&self) -> ClientCapabilities {
        ClientCapabilities::default()
    }

    pub fn total_passkeys(&mut self) -> Result<usize, WebAuthnError> {
        self.store.total_passkeys()
    }

    /// Lists non-stale passkeys matching `origin` / `rp_id` without decrypting private keys.
    pub fn list(&mut self, origin: &str, rp_id: Option<&str>) -> Result<Vec<PublicPasskeySummary>, WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let rp = resolve_and_validate_rp_id(&origin_v, rp_id)?;
        let entries = self.store.list_public(&rp)?;
        Ok(entries
            .into_iter()
            .map(|e| PublicPasskeySummary {
                rp_id: e.relying_party,
                user_name: e.user_name,
                credential_id: e.credential_id_b64,
                user_handle: e.user_handle_b64,
            })
            .collect())
    }

    /// Executes `navigator.credentials.create({ publicKey })` and returns WebAuthn Level 3 JSON.
    pub fn create(&mut self, origin: &str, top_origin: Option<&str>, public_key_json: &str) -> Result<serde_json::Value, WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let cross_origin = match top_origin.filter(|s| !s.is_empty()) {
            Some(top) => {
                let top_v = validate_origin(top)?;
                top_v.serialized != origin_v.serialized
            }
            None => false,
        };
        if cross_origin {
            return Err(WebAuthnError::SecurityError("cross-origin passkey creation is not allowed".into()));
        }

        let opts: PublicKeyCredentialCreationOptionsJson =
            serde_json::from_str(public_key_json).map_err(|e| WebAuthnError::TypeError(format!("invalid creation options JSON: {e}")))?;

        let challenge_bytes = b64url_decode(&opts.challenge).ok_or_else(|| WebAuthnError::TypeError("invalid base64url challenge".into()))?;
        if challenge_bytes.is_empty() {
            return Err(WebAuthnError::TypeError("challenge must not be empty".into()));
        }
        let user_id = b64url_decode(&opts.user.id).ok_or_else(|| WebAuthnError::TypeError("invalid base64url user.id".into()))?;
        if user_id.is_empty() || user_id.len() > 64 {
            return Err(WebAuthnError::TypeError("user.id must be between 1 and 64 bytes".into()));
        }

        let rp_id = resolve_and_validate_rp_id(&origin_v, opts.rp.id.as_deref())?;

        let supports_es256 = opts.pub_key_cred_params.iter().any(|p| p.kind == "public-key" && p.alg == COSE_ALG_ES256);
        if !supports_es256 {
            return Err(WebAuthnError::NotSupportedError("ES256 (-7) not present in pubKeyCredParams".into()));
        }

        let exclude_ids: Vec<Vec<u8>> = opts.exclude_credentials.iter().filter_map(|c| b64url_decode(&c.id)).collect();
        let excluded = !exclude_ids.is_empty() && self.store.has_matching(&rp_id, &exclude_ids).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;

        let require_uv = opts.authenticator_selection.as_ref().and_then(|s| s.user_verification.as_deref()).map(|v| v != "discouraged").unwrap_or(true);

        let user_name = if !opts.user.name.is_empty() { opts.user.name.clone() } else { opts.user.display_name.clone() };
        let req = VerificationRequest {
            action: VerificationAction::MakeCredential,
            rp_id: rp_id.clone(),
            user_name: if user_name.is_empty() { None } else { Some(user_name.clone()) },
            require_uv,
        };
        let user_verified = match self.verifier.verify(&req) {
            VerificationOutcome::Approved { user_verified } => {
                if require_uv && !user_verified {
                    return Err(WebAuthnError::ConstraintError("user verification required but not completed".into()));
                }
                user_verified
            }
            VerificationOutcome::Denied | VerificationOutcome::Timeout => {
                return Err(WebAuthnError::NotAllowedError("user declined or timed out".into()));
            }
        };

        if excluded {
            return Err(WebAuthnError::InvalidStateError("matching credential already present in excludeCredentials".into()));
        }

        let (client_data_json, _cdh) = build_client_data("webauthn.create", &b64url_encode(&challenge_bytes), &origin_v.serialized, false)?;
        let passkey = Passkey::create(rp_id, user_name, user_id);
        self.store.save_passkey(&passkey).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;

        let auth_data = passkey.registration_auth_data(user_verified);
        let attestation = passkey.attestation_object(user_verified);
        let spki = passkey.spki_der_bytes().map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        let cred_id_b64 = b64url_encode(&passkey.credential_id);

        Ok(serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": b64url_encode(&client_data_json),
                "attestationObject": b64url_encode(&attestation),
                "authenticatorData": b64url_encode(&auth_data),
                "publicKey": b64url_encode(&spki),
                "publicKeyAlgorithm": COSE_ALG_ES256,
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        }))
    }

    /// Executes `navigator.credentials.get({ publicKey })` and returns WebAuthn Level 3 JSON.
    pub fn get(
        &mut self,
        origin: &str,
        top_origin: Option<&str>,
        public_key_json: &str,
        selected_credential_id: Option<&str>,
    ) -> Result<serde_json::Value, WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let cross_origin = match top_origin.filter(|s| !s.is_empty()) {
            Some(top) => {
                let top_v = validate_origin(top)?;
                top_v.serialized != origin_v.serialized
            }
            None => false,
        };

        let opts: PublicKeyCredentialRequestOptionsJson =
            serde_json::from_str(public_key_json).map_err(|e| WebAuthnError::TypeError(format!("invalid request options JSON: {e}")))?;

        let challenge_bytes = b64url_decode(&opts.challenge).ok_or_else(|| WebAuthnError::TypeError("invalid base64url challenge".into()))?;
        if challenge_bytes.is_empty() {
            return Err(WebAuthnError::TypeError("challenge must not be empty".into()));
        }

        let rp_id = resolve_and_validate_rp_id(&origin_v, opts.rp_id.as_deref())?;
        let mut allow_ids: Vec<Vec<u8>> = opts.allow_credentials.iter().filter_map(|c| b64url_decode(&c.id)).collect();
        if let Some(sel) = selected_credential_id.and_then(b64url_decode) {
            if !allow_ids.is_empty() && !allow_ids.contains(&sel) {
                return Err(WebAuthnError::NotAllowedError("selected credential is not in allowCredentials".into()));
            }
            allow_ids = vec![sel];
        }

        let matching = self.store.load_matching(&rp_id, &allow_ids).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        let Some(chosen) = matching.into_iter().next() else {
            return Err(WebAuthnError::NotAllowedError("no matching passkey found in Passage".into()));
        };

        let require_uv = opts.user_verification.as_deref() == Some("required");
        let req = VerificationRequest {
            action: VerificationAction::GetAssertion,
            rp_id: rp_id.clone(),
            user_name: if chosen.user_name.is_empty() { None } else { Some(chosen.user_name.clone()) },
            require_uv,
        };
        let user_verified = match self.verifier.verify(&req) {
            VerificationOutcome::Approved { user_verified } => {
                if require_uv && !user_verified {
                    return Err(WebAuthnError::ConstraintError("user verification required but not completed".into()));
                }
                user_verified
            }
            VerificationOutcome::Denied | VerificationOutcome::Timeout => {
                return Err(WebAuthnError::NotAllowedError("user declined or timed out".into()));
            }
        };

        let (client_data_json, cdh) = build_client_data("webauthn.get", &b64url_encode(&challenge_bytes), &origin_v.serialized, cross_origin)?;
        let (auth_data, signature) = chosen.assertion(&cdh, user_verified).map_err(|e| WebAuthnError::NotAllowedError(e.to_string()))?;
        let cred_id_b64 = b64url_encode(&chosen.credential_id);

        Ok(serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": b64url_encode(&client_data_json),
                "authenticatorData": b64url_encode(&auth_data),
                "signature": b64url_encode(&signature),
                "userHandle": b64url_encode(&chosen.user_handle),
            },
            "clientExtensionResults": {},
        }))
    }

    pub fn signal_unknown(&mut self, origin: &str, rp_id: &str, credential_id_b64: &str) -> Result<(), WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let rp = resolve_and_validate_rp_id(&origin_v, Some(rp_id))?;
        let cid = b64url_decode(credential_id_b64).ok_or_else(|| WebAuthnError::TypeError("invalid credentialId".into()))?;
        self.store.signal_unknown(&rp, &cid)
    }

    pub fn signal_all_accepted(&mut self, origin: &str, rp_id: &str, user_id_b64: &str, accepted_b64: &[String]) -> Result<(), WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let rp = resolve_and_validate_rp_id(&origin_v, Some(rp_id))?;
        let uid = b64url_decode(user_id_b64).ok_or_else(|| WebAuthnError::TypeError("invalid userId".into()))?;
        let accepted: Vec<Vec<u8>> = accepted_b64.iter().filter_map(|s| b64url_decode(s)).collect();
        self.store.signal_all_accepted(&rp, &uid, &accepted)
    }

    pub fn signal_current_user_details(&mut self, origin: &str, rp_id: &str, user_id_b64: &str, new_name: &str) -> Result<(), WebAuthnError> {
        let origin_v = validate_origin(origin)?;
        let rp = resolve_and_validate_rp_id(&origin_v, Some(rp_id))?;
        let uid = b64url_decode(user_id_b64).ok_or_else(|| WebAuthnError::TypeError("invalid userId".into()))?;
        self.store.signal_current_user_details(&rp, &uid, new_name)
    }
}
