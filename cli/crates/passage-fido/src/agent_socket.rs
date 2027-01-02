//! Privilege-separated Unix stream socket server for Option 2 (Trivalent / Chrome Native Messaging).
//!
//! Uses `$XDG_RUNTIME_DIR/passage/agent.sock` (`0600` in a `0700` dir), which is explicitly
//! allowed from Trivalent's SELinux domain (`<role>_trivalent_t`) to the user's session domain
//! (`$3:unix_stream_socket { connectto rw_socket_perms }`) without any custom SELinux policy.
//!
//! Wire framing: identical to Chrome Native Messaging (4-byte little-endian length prefix + UTF-8 JSON)
//! so `passage-nmh` is a stateless ~90-line relay with zero crypto or vault access.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::uv::UserVerifier;
use crate::webauthn::{WebAuthnError, WebAuthnService, WebAuthnStore};

/// Maximum Native Messaging frame size (1 MiB, matching Chromium's limit).
pub const MAX_NMH_FRAME_BYTES: usize = 1024 * 1024;

/// Default agent socket path: `$XDG_RUNTIME_DIR/passage/agent.sock`.
pub fn default_agent_socket_path() -> PathBuf {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    runtime_dir.join("passage").join("agent.sock")
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase")]
pub enum AgentRequest {
    Ping,
    GetClientCapabilities,
    List {
        origin: String,
        #[serde(default, rename = "rpId")]
        rp_id: Option<String>,
    },
    Create {
        origin: String,
        #[serde(default, rename = "topOrigin")]
        top_origin: Option<String>,
        #[serde(rename = "publicKey")]
        public_key: serde_json::Value,
    },
    Get {
        origin: String,
        #[serde(default, rename = "topOrigin")]
        top_origin: Option<String>,
        #[serde(rename = "publicKey")]
        public_key: serde_json::Value,
        #[serde(default, rename = "credentialId")]
        credential_id: Option<String>,
    },
    SignalUnknownCredential {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(rename = "credentialId")]
        credential_id: String,
    },
    SignalAllAcceptedCredentials {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(rename = "userId")]
        user_id: String,
        #[serde(rename = "allAcceptedCredentialIds")]
        all_accepted_credential_ids: Vec<String>,
    },
    SignalCurrentUserDetails {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(rename = "userId")]
        user_id: String,
        name: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "requestId")]
    pub request_id: Option<String>,
    #[serde(flatten)]
    pub body: AgentResponseBody,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentResponseBody {
    Ok { ok: bool, data: serde_json::Value },
    Err { ok: bool, error: AgentErrorPayload },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentErrorPayload {
    pub name: String,
    pub message: String,
}

impl AgentEnvelope {
    pub fn ok(request_id: Option<String>, data: serde_json::Value) -> Self {
        Self { request_id, body: AgentResponseBody::Ok { ok: true, data } }
    }

    pub fn err(request_id: Option<String>, err: WebAuthnError) -> Self {
        Self {
            request_id,
            body: AgentResponseBody::Err { ok: false, error: AgentErrorPayload { name: err.dom_name().to_string(), message: err.message().to_string() } },
        }
    }
}

/// Reads one 4-byte LE length-prefixed JSON frame. Returns `Ok(None)` on clean EOF.
pub fn read_nmh_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NMH_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid native messaging frame length: {len}")));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Writes one 4-byte LE length-prefixed JSON frame.
pub fn write_nmh_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_NMH_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "response exceeds native messaging frame limit"));
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Dispatches one raw JSON request frame against [`WebAuthnService`] and returns the JSON response.
pub fn dispatch_json_frame<S: WebAuthnStore, V: UserVerifier>(service: &mut WebAuthnService<S, V>, raw: &[u8]) -> Vec<u8> {
    let parsed_value: serde_json::Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::to_vec(&AgentEnvelope::err(None, WebAuthnError::TypeError(format!("invalid JSON: {e}")))).unwrap_or_else(|_| b"{}".to_vec());
        }
    };
    let request_id = parsed_value.get("requestId").and_then(|v| v.as_str()).map(ToString::to_string);

    let req: AgentRequest = match serde_json::from_value(parsed_value) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_vec(&AgentEnvelope::err(request_id, WebAuthnError::TypeError(format!("invalid request: {e}"))))
                .unwrap_or_else(|_| b"{}".to_vec());
        }
    };

    let result: Result<serde_json::Value, WebAuthnError> = match req {
        AgentRequest::Ping => service.total_passkeys().map(|count| {
            serde_json::json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "passkeys": count,
            })
        }),
        AgentRequest::GetClientCapabilities => serde_json::to_value(service.capabilities()).map_err(|e| WebAuthnError::NotAllowedError(e.to_string())),
        AgentRequest::List { origin, rp_id } => {
            service.list(&origin, rp_id.as_deref()).and_then(|items| serde_json::to_value(items).map_err(|e| WebAuthnError::NotAllowedError(e.to_string())))
        }
        AgentRequest::Create { origin, top_origin, public_key } => {
            let pk_json = match public_key {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            service.create(&origin, top_origin.as_deref(), &pk_json)
        }
        AgentRequest::Get { origin, top_origin, public_key, credential_id } => {
            let pk_json = match public_key {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            service.get(&origin, top_origin.as_deref(), &pk_json, credential_id.as_deref())
        }
        AgentRequest::SignalUnknownCredential { origin, rp_id, credential_id } => {
            service.signal_unknown(&origin, &rp_id, &credential_id).map(|()| serde_json::json!({ "ok": true }))
        }
        AgentRequest::SignalAllAcceptedCredentials { origin, rp_id, user_id, all_accepted_credential_ids } => {
            service.signal_all_accepted(&origin, &rp_id, &user_id, &all_accepted_credential_ids).map(|()| serde_json::json!({ "ok": true }))
        }
        AgentRequest::SignalCurrentUserDetails { origin, rp_id, user_id, name } => {
            service.signal_current_user_details(&origin, &rp_id, &user_id, &name).map(|()| serde_json::json!({ "ok": true }))
        }
    };

    let env = match result {
        Ok(data) => AgentEnvelope::ok(request_id, data),
        Err(err) => AgentEnvelope::err(request_id, err),
    };
    serde_json::to_vec(&env).unwrap_or_else(|_| b"{}".to_vec())
}

/// Binds `socket_path` (`0600` in a `0700` dir) and serves incoming `passage-nmh` connections.
pub fn serve_agent_socket<S, V>(socket_path: &Path, service: Arc<Mutex<WebAuthnService<S, V>>>) -> io::Result<()>
where
    S: WebAuthnStore + 'static,
    V: UserVerifier + 'static,
{
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    tracing::info!(socket = %socket_path.display(), "passage agent socket listening");

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let svc = Arc::clone(&service);
                std::thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &svc) {
                        tracing::debug!(error = %e, "agent socket client ended");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "agent socket accept error");
            }
        }
    }
    Ok(())
}

fn handle_connection<S: WebAuthnStore, V: UserVerifier>(mut stream: UnixStream, service: &Arc<Mutex<WebAuthnService<S, V>>>) -> io::Result<()> {
    while let Some(frame) = read_nmh_frame(&mut stream)? {
        let resp = {
            let mut guard = service.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_json_frame(&mut guard, &frame)
        };
        write_nmh_frame(&mut stream, &resp)?;
    }
    Ok(())
}
