//! CTAP2.0 / CTAP2.1 authenticator command handler backed by Passage passkeys.

use std::time::{Duration, Instant};

use ciborium::Value;
use passage_passkey::{COSE_ALG_ES256, PASSAGE_AAGUID, Passkey, cbor};

use crate::FidoError;
use crate::uv::{UserVerifier, VerificationAction, VerificationOutcome, VerificationRequest};

// CTAP2 command bytes.
pub const CTAP2_MAKE_CREDENTIAL: u8 = 0x01;
pub const CTAP2_GET_ASSERTION: u8 = 0x02;
pub const CTAP2_GET_INFO: u8 = 0x04;
pub const CTAP2_GET_NEXT_ASSERTION: u8 = 0x08;
pub const CTAP2_SELECTION: u8 = 0x0B;

// CTAP2 status codes.
pub const CTAP2_OK: u8 = 0x00;
pub const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
pub const CTAP1_ERR_INVALID_PARAMETER: u8 = 0x02;
pub const CTAP2_ERR_CBOR_UNEXPECTED_TYPE: u8 = 0x11;
pub const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
pub const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x14;
pub const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;
pub const CTAP2_ERR_UNSUPPORTED_OPTION: u8 = 0x2B;
pub const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
pub const CTAP2_ERR_USER_ACTION_TIMEOUT: u8 = 0x2F;
pub const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;

const MULTI_ASSERTION_TTL: Duration = Duration::from_secs(30);

/// Storage backend trait implemented by the Passage CLI store layer (and in-memory test mocks).
pub trait PasskeyBackend: Send {
    /// Checks whether any passkey for `rp_id` matches `list` (or exists if `list` is empty).
    fn has_matching(&mut self, rp_id: &str, list: &[Vec<u8>]) -> Result<bool, FidoError>;

    /// Loads and decrypts all passkeys matching `rp_id` and optional `allow_list`.
    fn load_matching(&mut self, rp_id: &str, allow_list: &[Vec<u8>]) -> Result<Vec<Passkey>, FidoError>;

    /// Persists a newly created passkey into the Passage store (encrypt + index + git commit).
    fn save_passkey(&mut self, passkey: &Passkey) -> Result<(), FidoError>;
}

#[derive(Debug, Clone)]
struct CachedAssertion {
    credential_id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Vec<u8>,
    user_name: String,
    include_user: bool,
}

#[derive(Debug)]
struct PendingAssertions {
    created_at: Instant,
    remaining: Vec<CachedAssertion>,
}

/// Stateful CTAP2 authenticator wrapping a [`PasskeyBackend`] and [`UserVerifier`].
pub struct Ctap2Authenticator<B: PasskeyBackend, V: UserVerifier> {
    backend: B,
    verifier: V,
    pending_assertions: Option<PendingAssertions>,
}

impl<B: PasskeyBackend, V: UserVerifier> Ctap2Authenticator<B, V> {
    pub fn new(backend: B, verifier: V) -> Self {
        Self { backend, verifier, pending_assertions: None }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Handles a raw `CTAPHID_CBOR` payload (`[cmd_byte, cbor_params...]`) and returns
    /// `[status_byte, optional_cbor_response...]`.
    pub fn handle_cbor(&mut self, payload: &[u8]) -> Vec<u8> {
        let Some((&cmd, params)) = payload.split_first() else {
            return vec![CTAP1_ERR_INVALID_COMMAND];
        };
        if cmd != CTAP2_GET_NEXT_ASSERTION {
            self.pending_assertions = None;
        }
        match cmd {
            CTAP2_GET_INFO => self.handle_get_info(),
            CTAP2_MAKE_CREDENTIAL => self.handle_make_credential(params),
            CTAP2_GET_ASSERTION => self.handle_get_assertion(params),
            CTAP2_GET_NEXT_ASSERTION => self.handle_get_next_assertion(),
            CTAP2_SELECTION => self.handle_selection(),
            _ => vec![CTAP1_ERR_INVALID_COMMAND],
        }
    }

    fn handle_get_info(&self) -> Vec<u8> {
        let versions = cbor::array(&[cbor::text("FIDO_2_0"), cbor::text("FIDO_2_1")]);
        // Omit `clientPin` (not supported) and advertise built-in `uv: true` + `rk: true` + `up: true`.
        let options = cbor::canonical_map(vec![
            (cbor::text("rk"), cbor::bool_val(true)),
            (cbor::text("up"), cbor::bool_val(true)),
            (cbor::text("uv"), cbor::bool_val(true)),
        ]);
        let transports = cbor::array(&[cbor::text("usb")]);
        let es256 = cbor::canonical_map(vec![(cbor::text("alg"), cbor::int(COSE_ALG_ES256)), (cbor::text("type"), cbor::text("public-key"))]);
        let algorithms = cbor::array(&[es256]);

        let body = cbor::map(&[
            (cbor::uint(1), versions),
            (cbor::uint(3), cbor::bytes(&PASSAGE_AAGUID)),
            (cbor::uint(4), options),
            (cbor::uint(5), cbor::uint(2048)), // maxMsgSize
            (cbor::uint(7), cbor::uint(32)),   // maxCredentialCountInList
            (cbor::uint(8), cbor::uint(256)),  // maxCredentialIdLength
            (cbor::uint(9), transports),
            (cbor::uint(10), algorithms),
        ]);
        ok_response(body)
    }

    fn handle_make_credential(&mut self, params: &[u8]) -> Vec<u8> {
        let map = match decode_int_map(params) {
            Ok(m) => m,
            Err(code) => return vec![code],
        };

        // 1: clientDataHash (32 bytes)
        let Some(client_data_hash) = map_bytes(&map, 1) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        if client_data_hash.len() != 32 {
            return vec![CTAP1_ERR_INVALID_PARAMETER];
        }

        // 2: rp { "id": String, ... }
        let Some(rp_val) = map_get(&map, 2) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        let Some(rp_id) = str_map_text(rp_val, "id").filter(|s| !s.is_empty()) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };

        // 3: user { "id": Bytes, "name"?: String, "displayName"?: String }
        let Some(user_val) = map_get(&map, 3) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        let Some(user_id) = str_map_bytes(user_val, "id") else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        let user_name = str_map_text(user_val, "name").or_else(|| str_map_text(user_val, "displayName")).unwrap_or_default();

        // 4: pubKeyCredParams: must include ES256 (-7)
        let Some(params_val) = map_get(&map, 4) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        if !supports_es256(params_val) {
            return vec![CTAP2_ERR_UNSUPPORTED_ALGORITHM];
        }

        // 5: excludeList (optional)
        let exclude_list = map_get(&map, 5).map(parse_descriptor_list).unwrap_or_default();

        // 7: options (optional): { "rk"?: bool, "uv"?: bool, "up"?: bool }
        let mut require_uv = true;
        if let Some(opts) = map_get(&map, 7) {
            if let Some(up) = str_map_bool(opts, "up")
                && !up
            {
                return vec![CTAP2_ERR_UNSUPPORTED_OPTION];
            }
            if let Some(uv) = str_map_bool(opts, "uv") {
                require_uv = uv;
            }
        }

        let excluded = match self.backend.has_matching(&rp_id, &exclude_list) {
            Ok(v) => !exclude_list.is_empty() && v,
            Err(_) => return vec![CTAP2_ERR_OPERATION_DENIED],
        };

        let req = VerificationRequest {
            action: VerificationAction::MakeCredential,
            rp_id: rp_id.clone(),
            user_name: if user_name.is_empty() { None } else { Some(user_name.clone()) },
            require_uv,
        };
        let user_verified = match self.verifier.verify(&req) {
            VerificationOutcome::Approved { user_verified } => {
                if require_uv && !user_verified {
                    return vec![CTAP2_ERR_OPERATION_DENIED];
                }
                user_verified
            }
            VerificationOutcome::Denied => return vec![CTAP2_ERR_OPERATION_DENIED],
            VerificationOutcome::Timeout => return vec![CTAP2_ERR_USER_ACTION_TIMEOUT],
        };

        if excluded {
            return vec![CTAP2_ERR_CREDENTIAL_EXCLUDED];
        }

        let passkey = Passkey::create(rp_id, user_name, user_id);
        if self.backend.save_passkey(&passkey).is_err() {
            return vec![CTAP2_ERR_OPERATION_DENIED];
        }

        let auth_data = passkey.registration_auth_data(user_verified);
        let body = cbor::map(&[(cbor::uint(1), cbor::text("none")), (cbor::uint(2), cbor::bytes(&auth_data)), (cbor::uint(3), cbor::map(&[]))]);
        ok_response(body)
    }

    fn handle_get_assertion(&mut self, params: &[u8]) -> Vec<u8> {
        let map = match decode_int_map(params) {
            Ok(m) => m,
            Err(code) => return vec![code],
        };

        let Some(rp_id) = map_text(&map, 1).filter(|s| !s.is_empty()) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        let Some(cdh_vec) = map_bytes(&map, 2) else {
            return vec![CTAP2_ERR_MISSING_PARAMETER];
        };
        let Ok(client_data_hash): Result<[u8; 32], _> = cdh_vec.try_into() else {
            return vec![CTAP1_ERR_INVALID_PARAMETER];
        };
        let allow_list = map_get(&map, 3).map(parse_descriptor_list).unwrap_or_default();

        let mut user_present = true;
        let mut require_uv = false;
        if let Some(opts) = map_get(&map, 5) {
            if let Some(up) = str_map_bool(opts, "up") {
                user_present = up;
            }
            if let Some(uv) = str_map_bool(opts, "uv") {
                require_uv = uv;
            }
        }

        // Silent pre-flight (`up: false`): Chrome uses this to probe allowList without prompting.
        if !user_present {
            if require_uv {
                return vec![CTAP2_ERR_UNSUPPORTED_OPTION];
            }
            let matching = match self.backend.load_matching(&rp_id, &allow_list) {
                Ok(m) => m,
                Err(_) => return vec![CTAP2_ERR_OPERATION_DENIED],
            };
            let Some(first) = matching.first() else {
                return vec![CTAP2_ERR_NO_CREDENTIALS];
            };
            let Ok((auth_data, signature)) = first.assertion_with_flags(&client_data_hash, false, false) else {
                return vec![CTAP2_ERR_OPERATION_DENIED];
            };
            let cred = encode_credential_descriptor(&first.credential_id);
            let body = cbor::map(&[(cbor::uint(1), cred), (cbor::uint(2), cbor::bytes(&auth_data)), (cbor::uint(3), cbor::bytes(&signature))]);
            return ok_response(body);
        }

        // Check existence via index before prompting the user.
        match self.backend.has_matching(&rp_id, &allow_list) {
            Ok(true) => {}
            Ok(false) => return vec![CTAP2_ERR_NO_CREDENTIALS],
            Err(_) => return vec![CTAP2_ERR_OPERATION_DENIED],
        }

        let matching = match self.backend.load_matching(&rp_id, &allow_list) {
            Ok(m) => m,
            Err(_) => return vec![CTAP2_ERR_OPERATION_DENIED],
        };
        if matching.is_empty() {
            return vec![CTAP2_ERR_NO_CREDENTIALS];
        }

        let display_user = if matching.len() == 1 && !matching[0].user_name.is_empty() {
            Some(matching[0].user_name.clone())
        } else if matching.len() > 1 {
            Some(format!("{} accounts", matching.len()))
        } else {
            None
        };

        let req = VerificationRequest { action: VerificationAction::GetAssertion, rp_id, user_name: display_user, require_uv };
        let user_verified = match self.verifier.verify(&req) {
            VerificationOutcome::Approved { user_verified } => {
                if require_uv && !user_verified {
                    return vec![CTAP2_ERR_OPERATION_DENIED];
                }
                user_verified
            }
            VerificationOutcome::Denied => return vec![CTAP2_ERR_OPERATION_DENIED],
            VerificationOutcome::Timeout => return vec![CTAP2_ERR_USER_ACTION_TIMEOUT],
        };

        let include_user = allow_list.is_empty() || matching.len() > 1;
        let mut signed = Vec::with_capacity(matching.len());
        for pk in matching {
            let Ok((auth_data, signature)) = pk.assertion(&client_data_hash, user_verified) else {
                return vec![CTAP2_ERR_OPERATION_DENIED];
            };
            signed.push(CachedAssertion {
                credential_id: pk.credential_id,
                auth_data,
                signature,
                user_handle: pk.user_handle,
                user_name: pk.user_name,
                include_user,
            });
        }

        let total = signed.len();
        let first = signed.remove(0);
        if !signed.is_empty() {
            self.pending_assertions = Some(PendingAssertions { created_at: Instant::now(), remaining: signed });
        }

        ok_response(encode_assertion_response(&first, if total > 1 { Some(total as u64) } else { None }))
    }

    fn handle_get_next_assertion(&mut self) -> Vec<u8> {
        let Some(ref mut pending) = self.pending_assertions else {
            return vec![CTAP2_ERR_NOT_ALLOWED];
        };
        if pending.created_at.elapsed() > MULTI_ASSERTION_TTL || pending.remaining.is_empty() {
            self.pending_assertions = None;
            return vec![CTAP2_ERR_NOT_ALLOWED];
        }
        let next = pending.remaining.remove(0);
        if pending.remaining.is_empty() {
            self.pending_assertions = None;
        }
        ok_response(encode_assertion_response(&next, None))
    }

    fn handle_selection(&mut self) -> Vec<u8> {
        let req = VerificationRequest { action: VerificationAction::Selection, rp_id: "passage".to_string(), user_name: None, require_uv: false };
        match self.verifier.verify(&req) {
            VerificationOutcome::Approved { .. } => vec![CTAP2_OK],
            VerificationOutcome::Denied => vec![CTAP2_ERR_OPERATION_DENIED],
            VerificationOutcome::Timeout => vec![CTAP2_ERR_USER_ACTION_TIMEOUT],
        }
    }
}

fn ok_response(mut cbor_body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + cbor_body.len());
    out.push(CTAP2_OK);
    out.append(&mut cbor_body);
    out
}

fn encode_credential_descriptor(cred_id: &[u8]) -> Vec<u8> {
    cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(cred_id)), (cbor::text("type"), cbor::text("public-key"))])
}

fn encode_assertion_response(a: &CachedAssertion, total_credentials: Option<u64>) -> Vec<u8> {
    let mut entries = vec![
        (cbor::uint(1), encode_credential_descriptor(&a.credential_id)),
        (cbor::uint(2), cbor::bytes(&a.auth_data)),
        (cbor::uint(3), cbor::bytes(&a.signature)),
    ];
    if a.include_user && !a.user_handle.is_empty() {
        let mut user_fields = vec![(cbor::text("id"), cbor::bytes(&a.user_handle))];
        if !a.user_name.is_empty() {
            user_fields.push((cbor::text("name"), cbor::text(&a.user_name)));
        }
        entries.push((cbor::uint(4), cbor::canonical_map(user_fields)));
    }
    if let Some(count) = total_credentials {
        entries.push((cbor::uint(5), cbor::uint(count)));
    }
    cbor::map(&entries)
}

fn decode_int_map(bytes: &[u8]) -> Result<Vec<(i64, Value)>, u8> {
    let val: Value = ciborium::de::from_reader(bytes).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
    let Value::Map(entries) = val else {
        return Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
    };
    let mut out = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let Value::Integer(n) = k else {
            return Err(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        };
        let key_i64: i64 = n.try_into().map_err(|_| CTAP1_ERR_INVALID_PARAMETER)?;
        out.push((key_i64, v));
    }
    Ok(out)
}

fn map_get(map: &[(i64, Value)], key: i64) -> Option<&Value> {
    map.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn map_bytes(map: &[(i64, Value)], key: i64) -> Option<Vec<u8>> {
    match map_get(map, key)? {
        Value::Bytes(b) => Some(b.clone()),
        _ => None,
    }
}

fn map_text(map: &[(i64, Value)], key: i64) -> Option<String> {
    match map_get(map, key)? {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn str_map_get<'a>(val: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Map(entries) = val else {
        return None;
    };
    entries.iter().find(|(k, _)| matches!(k, Value::Text(s) if s == key)).map(|(_, v)| v)
}

fn str_map_text(val: &Value, key: &str) -> Option<String> {
    match str_map_get(val, key)? {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn str_map_bytes(val: &Value, key: &str) -> Option<Vec<u8>> {
    match str_map_get(val, key)? {
        Value::Bytes(b) => Some(b.clone()),
        _ => None,
    }
}

fn str_map_bool(val: &Value, key: &str) -> Option<bool> {
    match str_map_get(val, key)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

fn supports_es256(val: &Value) -> bool {
    let Value::Array(items) = val else {
        return false;
    };
    items.iter().any(|item| {
        let alg_ok = matches!(
            str_map_get(item, "alg"),
            Some(Value::Integer(n)) if i64::try_from(*n).ok() == Some(COSE_ALG_ES256)
        );
        let type_ok = str_map_text(item, "type").as_deref() == Some("public-key");
        alg_ok && type_ok
    })
}

fn parse_descriptor_list(val: &Value) -> Vec<Vec<u8>> {
    let Value::Array(items) = val else {
        return Vec::new();
    };
    items.iter().filter_map(|item| str_map_bytes(item, "id")).collect()
}
