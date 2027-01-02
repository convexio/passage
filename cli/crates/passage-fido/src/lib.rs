//! CTAP2.1 + CTAPHID virtual FIDO2 authenticator, hardened Linux `/dev/uhid` broker,
//! privilege-separated Native Messaging agent socket, and `credentialsd` /
//! `org.freedesktop.portal.experimental.Credential` D-Bus portal backend.

pub mod ctap2;
pub mod ctaphid;
pub mod uv;
pub mod webauthn;

#[cfg(unix)]
pub mod agent_socket;

#[cfg(unix)]
pub mod broker;

#[cfg(unix)]
pub mod portal;

#[cfg(target_os = "linux")]
pub mod uhid;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FidoError {
    #[error("passkey error: {0}")]
    Passkey(#[from] passage_passkey::PasskeyError),

    #[error("backend error: {0}")]
    Backend(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}
