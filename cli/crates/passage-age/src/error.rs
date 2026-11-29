use thiserror::Error;

/// Errors returned by `passage-age` operations.
#[derive(Debug, Error)]
pub enum AgeError {
    /// The ASCII armor is malformed.
    #[error("invalid armor: {0}")]
    Armor(String),

    /// The header could not be parsed, or a stanza addressed to an identity is malformed.
    #[error("invalid age header: {0}")]
    Header(String),

    /// None of the supplied identities could unwrap any recipient stanza.
    #[error("no identity matched any of the recipients ({})", .0.join(", "))]
    NoIdentityMatch(Vec<String>),

    /// A file key was unwrapped, but the header MAC does not match.
    #[error("bad header MAC: the file was modified or corrupted")]
    HeaderMac,

    /// The encrypted payload is truncated, corrupted, or tampered with.
    #[error("invalid payload: {0}")]
    Payload(String),

    /// A recipient, identity, or encoded string could not be parsed.
    #[error("{0}")]
    InvalidEncoding(String),

    /// Recipients cannot be combined in a single file (e.g. post-quantum and classic, or scrypt with others).
    #[error("{0}")]
    IncompatibleRecipients(String),

    /// No recipients were provided to encrypt to.
    #[error("no recipients specified")]
    NoRecipients,

    /// A hardware or user-mediated identity operation failed (cancelled, missing key, etc.).
    #[error("{0}")]
    IdentityUnavailable(String),

    /// An external `age-plugin-*` binary failed or violated the plugin protocol.
    #[error("plugin error: {0}")]
    Plugin(String),

    /// Internal sentinel indicating a stanza is not addressed to an identity.
    /// Never returned directly from top-level `decrypt`.
    #[error("identity did not match")]
    IncorrectIdentity,

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AgeError>;
