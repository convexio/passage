use serde::{Deserialize, Serialize};

/// Encrypted CLI -> App metadata envelope (used in `pair` and optional hint in `ask`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliMeta {
    pub hostname: String,
    pub has_store: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_remote: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_pq: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_classic: Option<String>,
}

/// Encrypted App -> CLI reply payload for `passage ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AskReply {
    Ok {
        secret: String,
        kind: String,
        entry: String,
    },
    Cancelled,
}

/// Action payload inside an approved `PairReply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PairAction {
    /// Flow A: Desktop has store -> Phone sends its recipient(s) to be added on Desktop.
    AddPhoneRecipient {
        device_name: String,
        recipient: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        recipient_pq: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        recipient_classic: Option<String>,
    },
    /// Flow B: Phone has store -> Phone added Desktop, re-encrypted, and pushed.
    AddedToPhoneStore {
        device_name: String,
        store_mode: String,
        git_remote: String,
        branch: String,
        reencrypted: u64,
    },
}

/// Encrypted App -> CLI reply payload for `passage pair`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PairReply {
    Ok(PairAction),
    Cancelled,
}

/// `POST /v1/sessions` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCreateRequest {
    pub sid: String,
    pub pk_cli: String,
    pub wtok_hash: String,
    pub rtok_hash: String,
    pub cli_meta: Option<String>,
}

/// `GET /v1/sessions/{sid}` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGetResponse {
    pub pk_cli: String,
    pub cli_meta: Option<String>,
}

/// `POST /v1/sessions/{sid}/reply` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReplyPost {
    pub reply: String,
}

/// `GET /v1/sessions/{sid}/reply` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReplyGet {
    pub reply: String,
}
