//! CTAP2.1 + CTAPHID virtual FIDO2 authenticator and hardened Linux `/dev/uhid` broker.

pub mod ctap2;
pub mod ctaphid;
pub mod uv;

#[cfg(unix)]
pub mod broker;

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
