use passage_fido::FidoError;
use passage_fido::ctap2::PasskeyBackend;
use passage_fido::uv::AutoApproveVerifier;
use passage_fido::webauthn::{WebAuthnError, WebAuthnService, WebAuthnStore, resolve_and_validate_rp_id, validate_origin};
use passage_passkey::index::{PasskeyIndex, PasskeyIndexEntry};
use passage_passkey::{Passkey, b64url_decode, b64url_encode};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct InMemoryWebAuthnStore {
    passkeys: Vec<Passkey>,
    index: PasskeyIndex,
}

impl PasskeyBackend for InMemoryWebAuthnStore {
    fn has_matching(&mut self, rp_id: &str, list: &[Vec<u8>]) -> Result<bool, FidoError> {
        Ok(!self.index.find_by_rp(rp_id, list).is_empty())
    }

    fn load_matching(&mut self, rp_id: &str, allow_list: &[Vec<u8>]) -> Result<Vec<Passkey>, FidoError> {
        let allowed_ids: Vec<Vec<u8>> = self.index.find_by_rp(rp_id, allow_list).into_iter().filter_map(|e| e.credential_id()).collect();
        Ok(self.passkeys.iter().filter(|pk| pk.relying_party.eq_ignore_ascii_case(rp_id) && allowed_ids.contains(&pk.credential_id)).cloned().collect())
    }

    fn save_passkey(&mut self, passkey: &Passkey) -> Result<(), FidoError> {
        self.index.record_passkey(PasskeyIndexEntry::from_passkey(passkey.suggested_path(), (1, 0), passkey));
        self.passkeys.push(passkey.clone());
        Ok(())
    }
}

impl WebAuthnStore for InMemoryWebAuthnStore {
    fn list_public(&mut self, rp_id: &str) -> Result<Vec<PasskeyIndexEntry>, WebAuthnError> {
        Ok(self.index.find_by_rp(rp_id, &[]).into_iter().cloned().collect())
    }

    fn total_passkeys(&mut self) -> Result<usize, WebAuthnError> {
        Ok(self.index.passkeys.values().filter(|e| !self.index.is_stale(&e.credential_id_b64)).count())
    }

    fn signal_unknown(&mut self, rp_id: &str, credential_id: &[u8]) -> Result<(), WebAuthnError> {
        self.index.mark_unknown(rp_id, credential_id);
        Ok(())
    }

    fn signal_all_accepted(&mut self, rp_id: &str, user_handle: &[u8], accepted: &[Vec<u8>]) -> Result<(), WebAuthnError> {
        self.index.mark_accepted(rp_id, user_handle, accepted);
        Ok(())
    }

    fn signal_current_user_details(&mut self, rp_id: &str, user_handle: &[u8], new_name: &str) -> Result<(), WebAuthnError> {
        self.index.rename_user(rp_id, user_handle, new_name);
        Ok(())
    }
}

#[test]
fn origin_and_rp_id_validation_blocks_spoofing_and_public_suffixes() {
    let gh = validate_origin("https://gist.github.com").unwrap();
    assert_eq!(resolve_and_validate_rp_id(&gh, Some("github.com")).unwrap(), "github.com");
    assert_eq!(resolve_and_validate_rp_id(&gh, None).unwrap(), "gist.github.com");

    // Cross-domain spoof rejected
    assert!(matches!(resolve_and_validate_rp_id(&gh, Some("evil.com")), Err(WebAuthnError::SecurityError(_))));
    // Public suffix rejected
    let uk = validate_origin("https://shop.co.uk").unwrap();
    assert!(matches!(resolve_and_validate_rp_id(&uk, Some("co.uk")), Err(WebAuthnError::SecurityError(_))));
    // Non-localhost http rejected
    assert!(matches!(validate_origin("http://example.com"), Err(WebAuthnError::SecurityError(_))));
    // Localhost http permitted
    let loc = validate_origin("http://localhost:8443").unwrap();
    assert_eq!(resolve_and_validate_rp_id(&loc, Some("localhost")).unwrap(), "localhost");
}

#[test]
fn webauthn_create_get_exclude_and_signal_lifecycle() {
    let mut svc = WebAuthnService::new(InMemoryWebAuthnStore::default(), AutoApproveVerifier { user_verified: true });
    let reg_opts = serde_json::json!({
        "challenge": b64url_encode(b"reg-challenge-123"),
        "rp": { "id": "example.com", "name": "Example" },
        "user": { "id": b64url_encode(b"user-42"), "name": "alice", "displayName": "Alice" },
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
    })
    .to_string();

    let created = svc.create("https://app.example.com", None, &reg_opts).unwrap();
    let cred_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["authenticatorAttachment"], "platform");
    assert_eq!(created["response"]["publicKeyAlgorithm"], -7);
    assert!(!created["response"]["publicKey"].as_str().unwrap().is_empty());

    // Cross-origin creation blocked
    assert!(matches!(svc.create("https://app.example.com", Some("https://other.example"), &reg_opts), Err(WebAuthnError::SecurityError(_))));

    // Duplicate registration rejected via excludeCredentials
    let dup_opts = serde_json::json!({
        "challenge": b64url_encode(b"reg-challenge-2"),
        "rp": { "id": "example.com", "name": "Example" },
        "user": { "id": b64url_encode(b"user-42"), "name": "alice" },
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "excludeCredentials": [{ "type": "public-key", "id": cred_id }],
    })
    .to_string();
    assert!(matches!(svc.create("https://example.com", None, &dup_opts), Err(WebAuthnError::InvalidStateError(_))));

    // Get assertion and cryptographically verify ES256 signature
    let get_opts = serde_json::json!({
        "challenge": b64url_encode(b"auth-challenge-999"),
        "rpId": "example.com",
        "userVerification": "required",
    })
    .to_string();
    let asserted = svc.get("https://login.example.com", None, &get_opts, None).unwrap();
    let client_data_json = b64url_decode(asserted["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let cdh: [u8; 32] = Sha256::digest(&client_data_json).into();
    let auth_data = b64url_decode(asserted["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    let sig = b64url_decode(asserted["response"]["signature"].as_str().unwrap()).unwrap();
    assert!(svc.store_mut().passkeys[0].verify_assertion(&auth_data, &cdh, &sig));

    // Signal API hides unknown credential from list & get
    assert_eq!(svc.list("https://example.com", Some("example.com")).unwrap().len(), 1);
    svc.signal_unknown("https://example.com", "example.com", &cred_id).unwrap();
    assert!(svc.list("https://example.com", Some("example.com")).unwrap().is_empty());
}
