//! `credentialsd` / `org.freedesktop.portal.experimental.Credential` D-Bus portal backend.
//!
//! Exports both upstream interfaces on `/org/freedesktop/portal/desktop`:
//! 1. `org.freedesktop.handler.portal.experimental.Credential` (handler interface called by
//!    `xdg-desktop-portal` / `credentialsd`)
//! 2. `org.freedesktop.portal.experimental.Credential` (portal frontend interface with async
//!    `org.freedesktop.portal.Request::Response(u, a{sv})` signals and all 9 WebAuthn client
//!    capability properties)

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rand::RngCore;
use zbus::message::Header;
use zbus::names::{BusName, UniqueName};
use zbus::object_server::SignalEmitter;
use zbus::wire::{OwnedObjectPath, OwnedVariant, Variant};
use zbus::{Connection, fdo, interface};

use crate::uv::UserVerifier;
use crate::webauthn::{ClientCapabilities, WebAuthnError, WebAuthnService, WebAuthnStore};

pub const DEFAULT_PORTAL_DBUS_NAME: &str = "de.convexio.Passage.Credentials";
pub const PORTAL_OBJECT_PATH: &str = "/org/freedesktop/portal/desktop";

const RESPONSE_SUCCESS: u32 = 0;
const RESPONSE_CANCELLED: u32 = 1;
const RESPONSE_OTHER: u32 = 2;

/// Starts serving both `org.freedesktop.handler.portal.experimental.Credential` and
/// `org.freedesktop.portal.experimental.Credential` on the session D-Bus at `bus_name`.
pub async fn start_portal_service<S, V>(bus_name: &str, service: Arc<Mutex<WebAuthnService<S, V>>>) -> zbus::Result<Connection>
where
    S: WebAuthnStore + 'static,
    V: UserVerifier + 'static,
{
    let caps = {
        let guard = service.lock().unwrap_or_else(|e| e.into_inner());
        guard.capabilities()
    };
    let handler = CredentialPortalHandler { service: Arc::clone(&service) };
    let frontend = CredentialPortalFrontend { service, caps };

    let conn = zbus::connection::Builder::session().name(bus_name).serve_at(PORTAL_OBJECT_PATH, handler).serve_at(PORTAL_OBJECT_PATH, frontend).build().await?;

    tracing::info!(bus_name, path = PORTAL_OBJECT_PATH, "passage credentials portal D-Bus service active");
    Ok(conn)
}

/// Implements `org.freedesktop.handler.portal.experimental.Credential` (exact `credentialsd` signature).
struct CredentialPortalHandler<S: WebAuthnStore + 'static, V: UserVerifier + 'static> {
    service: Arc<Mutex<WebAuthnService<S, V>>>,
}

#[interface(name = "org.freedesktop.handler.portal.experimental.Credential")]
impl<S: WebAuthnStore + 'static, V: UserVerifier + 'static> CredentialPortalHandler<S, V> {
    #[zbus(out_args("response", "results"))]
    async fn create_credential(
        &self,
        _parent_window: String,
        origin: String,
        cred_type: String,
        options: HashMap<String, OwnedVariant>,
        _claimed_app_id: String,
    ) -> (u32, HashMap<String, OwnedVariant>) {
        let service = Arc::clone(&self.service);
        tokio::task::spawn_blocking(move || execute_create(&service, &origin, &cred_type, &options))
            .await
            .unwrap_or_else(|e| error_result(WebAuthnError::NotAllowedError(e.to_string())))
    }

    #[zbus(out_args("response", "results"))]
    async fn get_credential(
        &self,
        _parent_window: String,
        origin: String,
        options: HashMap<String, OwnedVariant>,
        _claimed_app_id: String,
    ) -> (u32, HashMap<String, OwnedVariant>) {
        let service = Arc::clone(&self.service);
        tokio::task::spawn_blocking(move || execute_get(&service, &origin, &options))
            .await
            .unwrap_or_else(|e| error_result(WebAuthnError::NotAllowedError(e.to_string())))
    }
}

/// Minimal `org.freedesktop.portal.Request` object exported while an async portal request runs.
struct PortalRequestObject;

#[interface(name = "org.freedesktop.portal.Request")]
impl PortalRequestObject {
    async fn close(&self) -> fdo::Result<()> {
        Ok(())
    }

    #[zbus(signal)]
    async fn response(emitter: &SignalEmitter<'_>, response: u32, results: HashMap<String, OwnedVariant>) -> zbus::Result<()>;
}

/// Implements `org.freedesktop.portal.experimental.Credential` (frontend portal interface).
struct CredentialPortalFrontend<S: WebAuthnStore + 'static, V: UserVerifier + 'static> {
    service: Arc<Mutex<WebAuthnService<S, V>>>,
    caps: ClientCapabilities,
}

#[interface(name = "org.freedesktop.portal.experimental.Credential")]
impl<S: WebAuthnStore + 'static, V: UserVerifier + 'static> CredentialPortalFrontend<S, V> {
    async fn create_credential(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        _parent_window: String,
        origin: String,
        cred_type: String,
        options: HashMap<String, OwnedVariant>,
    ) -> fdo::Result<OwnedObjectPath> {
        let sender = header.sender().ok_or_else(|| fdo::Error::Failed("missing D-Bus sender".into()))?.to_owned();
        let handle = build_request_handle_path(&sender, extract_string(&options, "handle_token").as_deref())?;
        let conn = connection.clone();
        let service = Arc::clone(&self.service);
        let handle_out = handle.clone();

        let _ = conn.object_server().at(handle.as_ref(), PortalRequestObject).await;
        tokio::spawn(async move {
            let (code, results) = tokio::task::spawn_blocking(move || execute_create(&service, &origin, &cred_type, &options))
                .await
                .unwrap_or_else(|e| error_result(WebAuthnError::NotAllowedError(e.to_string())));
            emit_portal_response(&conn, &handle, &sender, code, results).await;
            let _ = conn.object_server().remove::<PortalRequestObject, _>(handle.as_ref()).await;
        });
        Ok(handle_out)
    }

    async fn get_credential(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        _parent_window: String,
        origin: String,
        options: HashMap<String, OwnedVariant>,
    ) -> fdo::Result<OwnedObjectPath> {
        let sender = header.sender().ok_or_else(|| fdo::Error::Failed("missing D-Bus sender".into()))?.to_owned();
        let handle = build_request_handle_path(&sender, extract_string(&options, "handle_token").as_deref())?;
        let conn = connection.clone();
        let service = Arc::clone(&self.service);
        let handle_out = handle.clone();

        let _ = conn.object_server().at(handle.as_ref(), PortalRequestObject).await;
        tokio::spawn(async move {
            let (code, results) = tokio::task::spawn_blocking(move || execute_get(&service, &origin, &options))
                .await
                .unwrap_or_else(|e| error_result(WebAuthnError::NotAllowedError(e.to_string())));
            emit_portal_response(&conn, &handle, &sender, code, results).await;
            let _ = conn.object_server().remove::<PortalRequestObject, _>(handle.as_ref()).await;
        });
        Ok(handle_out)
    }

    #[zbus(property, name = "ConditionalCreate")]
    async fn conditional_create(&self) -> bool {
        self.caps.conditional_create
    }

    #[zbus(property, name = "ConditionalGet")]
    async fn conditional_get(&self) -> bool {
        self.caps.conditional_get
    }

    #[zbus(property, name = "HybridTransport")]
    async fn hybrid_transport(&self) -> bool {
        self.caps.hybrid_transport
    }

    #[zbus(property, name = "PasskeyPlatformAuthenticator")]
    async fn passkey_platform_authenticator(&self) -> bool {
        self.caps.passkey_platform_authenticator
    }

    #[zbus(property, name = "UserVerifyingPlatformAuthenticator")]
    async fn user_verifying_platform_authenticator(&self) -> bool {
        self.caps.user_verifying_platform_authenticator
    }

    #[zbus(property, name = "RelatedOrigins")]
    async fn related_origins(&self) -> bool {
        self.caps.related_origins
    }

    #[zbus(property, name = "SignalAllAcceptedCredentials")]
    async fn signal_all_accepted_credentials(&self) -> bool {
        self.caps.signal_all_accepted_credentials
    }

    #[zbus(property, name = "SignalCurrentUserDetails")]
    async fn signal_current_user_details(&self) -> bool {
        self.caps.signal_current_user_details
    }

    #[zbus(property, name = "SignalUnknownCredential")]
    async fn signal_unknown_credential(&self) -> bool {
        self.caps.signal_unknown_credential
    }
}

async fn emit_portal_response(conn: &Connection, handle: &OwnedObjectPath, destination: &UniqueName<'_>, code: u32, results: HashMap<String, OwnedVariant>) {
    if let Ok(emitter) = SignalEmitter::new(conn, handle.as_ref()) {
        let emitter = emitter.set_destination(BusName::Unique(destination.clone()));
        let _ = PortalRequestObject::response(&emitter, code, results).await;
    }
}

fn build_request_handle_path(sender: &UniqueName<'_>, token: Option<&str>) -> fdo::Result<OwnedObjectPath> {
    let sender_sanitized = sender.as_str().trim_start_matches(':').replace('.', "_");
    let tok = match token.filter(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        Some(t) => t.to_string(),
        None => {
            let mut rnd = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut rnd);
            rnd.iter().map(|b| format!("{b:02x}")).collect()
        }
    };
    let path_str = format!("/org/freedesktop/portal/desktop/request/{sender_sanitized}/{tok}");
    OwnedObjectPath::try_from(path_str).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))
}

fn extract_string(options: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    let val = options.get(key)?;
    <&str>::try_from(val).ok().map(ToString::to_string)
}

fn execute_create<S: WebAuthnStore, V: UserVerifier>(
    service: &Arc<Mutex<WebAuthnService<S, V>>>,
    origin: &str,
    cred_type: &str,
    options: &HashMap<String, OwnedVariant>,
) -> (u32, HashMap<String, OwnedVariant>) {
    if cred_type != "publicKey" {
        return error_result(WebAuthnError::TypeError(format!("unsupported credential type '{cred_type}'")));
    }
    let Some(public_key_json) = extract_string(options, "public_key") else {
        return error_result(WebAuthnError::TypeError("missing options.public_key".into()));
    };
    let top_origin = extract_string(options, "top_origin");

    let mut guard = service.lock().unwrap_or_else(|e| e.into_inner());
    match guard.create(origin, top_origin.as_deref(), &public_key_json) {
        Ok(val) => {
            let reg_json = val.to_string();
            let mut pk_dict: HashMap<String, Variant<'_>> = HashMap::new();
            pk_dict.insert("registration_response_json".to_string(), Variant::from(reg_json));

            let mut results: HashMap<String, OwnedVariant> = HashMap::new();
            if let (Ok(t_val), Ok(pk_val)) = (OwnedVariant::try_from(Variant::from("public-key")), OwnedVariant::try_from(Variant::from(pk_dict))) {
                results.insert("type".to_string(), t_val);
                results.insert("public_key".to_string(), pk_val);
            }
            (RESPONSE_SUCCESS, results)
        }
        Err(WebAuthnError::AbortError(_)) => (RESPONSE_CANCELLED, HashMap::new()),
        Err(err) => error_result(err),
    }
}

fn execute_get<S: WebAuthnStore, V: UserVerifier>(
    service: &Arc<Mutex<WebAuthnService<S, V>>>,
    origin: &str,
    options: &HashMap<String, OwnedVariant>,
) -> (u32, HashMap<String, OwnedVariant>) {
    let Some(public_key_json) = extract_string(options, "public_key") else {
        return error_result(WebAuthnError::TypeError("missing options.public_key".into()));
    };
    let top_origin = extract_string(options, "top_origin");

    let mut guard = service.lock().unwrap_or_else(|e| e.into_inner());
    match guard.get(origin, top_origin.as_deref(), &public_key_json, None) {
        Ok(val) => {
            let auth_json = val.to_string();
            let mut pk_dict: HashMap<String, Variant<'_>> = HashMap::new();
            pk_dict.insert("authentication_response_json".to_string(), Variant::from(auth_json));

            let mut results: HashMap<String, OwnedVariant> = HashMap::new();
            if let (Ok(t_val), Ok(pk_val)) = (OwnedVariant::try_from(Variant::from("public-key")), OwnedVariant::try_from(Variant::from(pk_dict))) {
                results.insert("type".to_string(), t_val);
                results.insert("public_key".to_string(), pk_val);
            }
            (RESPONSE_SUCCESS, results)
        }
        Err(WebAuthnError::AbortError(_)) => (RESPONSE_CANCELLED, HashMap::new()),
        Err(err) => error_result(err),
    }
}

fn error_result(err: WebAuthnError) -> (u32, HashMap<String, OwnedVariant>) {
    let mut results = HashMap::new();
    if let Ok(v) = OwnedVariant::try_from(Variant::from(err.portal_error_string())) {
        results.insert("error".to_string(), v);
    }
    (RESPONSE_OTHER, results)
}
