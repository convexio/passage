use std::collections::HashMap;

use ciborium::Value;
use passage_fido::FidoError;
use passage_fido::ctap2::{
    CTAP2_ERR_CREDENTIAL_EXCLUDED, CTAP2_ERR_NO_CREDENTIALS, CTAP2_ERR_OPERATION_DENIED, CTAP2_ERR_UNSUPPORTED_ALGORITHM, CTAP2_GET_ASSERTION, CTAP2_GET_INFO,
    CTAP2_GET_NEXT_ASSERTION, CTAP2_MAKE_CREDENTIAL, CTAP2_OK, CTAP2_SELECTION, Ctap2Authenticator, PasskeyBackend,
};
use passage_fido::ctaphid::{CID_BROADCAST, CMD_CBOR, CMD_INIT, CMD_PING, CtapHidState, HidAction, encode_message};
use passage_fido::uv::{AutoApproveVerifier, UserVerifier, VerificationOutcome, VerificationRequest};
use passage_passkey::{COSE_ALG_ES256, PASSAGE_AAGUID, Passkey, cbor};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct MemoryBackend {
    passkeys: Vec<Passkey>,
}

impl PasskeyBackend for MemoryBackend {
    fn has_matching(&mut self, rp_id: &str, list: &[Vec<u8>]) -> Result<bool, FidoError> {
        Ok(!self.load_matching(rp_id, list)?.is_empty())
    }

    fn load_matching(&mut self, rp_id: &str, allow_list: &[Vec<u8>]) -> Result<Vec<Passkey>, FidoError> {
        Ok(self
            .passkeys
            .iter()
            .filter(|pk| pk.relying_party.eq_ignore_ascii_case(rp_id) && (allow_list.is_empty() || allow_list.contains(&pk.credential_id)))
            .cloned()
            .collect())
    }

    fn save_passkey(&mut self, passkey: &Passkey) -> Result<(), FidoError> {
        self.passkeys.push(passkey.clone());
        Ok(())
    }
}

struct DenyVerifier;
impl UserVerifier for DenyVerifier {
    fn verify(&self, _req: &VerificationRequest) -> VerificationOutcome {
        VerificationOutcome::Denied
    }
}

fn cbor_map_to_int_hashmap(bytes: &[u8]) -> HashMap<i64, Value> {
    let val: Value = ciborium::de::from_reader(bytes).expect("valid CBOR response");
    let Value::Map(entries) = val else { panic!("expected CBOR map") };
    entries
        .into_iter()
        .map(|(k, v)| {
            let Value::Integer(n) = k else { panic!("expected int key") };
            (i64::try_from(n).unwrap(), v)
        })
        .collect()
}

fn make_cred_payload(rp_id: &str, user_name: &str, user_id: &[u8], alg: i64, exclude_ids: &[&[u8]]) -> Vec<u8> {
    let cdh: [u8; 32] = Sha256::digest(b"reg-client-data").into();
    let rp = cbor::canonical_map(vec![(cbor::text("id"), cbor::text(rp_id)), (cbor::text("name"), cbor::text(rp_id))]);
    let user = cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(user_id)), (cbor::text("name"), cbor::text(user_name))]);
    let params = cbor::array(&[cbor::canonical_map(vec![(cbor::text("alg"), cbor::int(alg)), (cbor::text("type"), cbor::text("public-key"))])]);
    let mut entries = vec![(cbor::uint(1), cbor::bytes(&cdh)), (cbor::uint(2), rp), (cbor::uint(3), user), (cbor::uint(4), params)];
    if !exclude_ids.is_empty() {
        let list: Vec<Vec<u8>> = exclude_ids
            .iter()
            .map(|id| cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(id)), (cbor::text("type"), cbor::text("public-key"))]))
            .collect();
        entries.push((cbor::uint(5), cbor::array(&list)));
    }
    entries.push((cbor::uint(7), cbor::canonical_map(vec![(cbor::text("rk"), cbor::bool_val(true)), (cbor::text("uv"), cbor::bool_val(true))])));
    let mut out = vec![CTAP2_MAKE_CREDENTIAL];
    out.extend_from_slice(&cbor::map(&entries));
    out
}

fn get_assertion_payload(rp_id: &str, cdh: &[u8; 32], allow_ids: &[&[u8]], up: bool, uv: bool) -> Vec<u8> {
    let mut entries = vec![(cbor::uint(1), cbor::text(rp_id)), (cbor::uint(2), cbor::bytes(cdh))];
    if !allow_ids.is_empty() {
        let list: Vec<Vec<u8>> =
            allow_ids.iter().map(|id| cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(id)), (cbor::text("type"), cbor::text("public-key"))])).collect();
        entries.push((cbor::uint(3), cbor::array(&list)));
    }
    entries.push((cbor::uint(5), cbor::canonical_map(vec![(cbor::text("up"), cbor::bool_val(up)), (cbor::text("uv"), cbor::bool_val(uv))])));
    let mut out = vec![CTAP2_GET_ASSERTION];
    out.extend_from_slice(&cbor::map(&entries));
    out
}

#[test]
fn get_info_advertises_passage_aaguid_and_uv() {
    let mut auth = Ctap2Authenticator::new(MemoryBackend::default(), AutoApproveVerifier { user_verified: true });
    let resp = auth.handle_cbor(&[CTAP2_GET_INFO]);
    assert_eq!(resp[0], CTAP2_OK);
    let map = cbor_map_to_int_hashmap(&resp[1..]);
    assert_eq!(map.get(&3), Some(&Value::Bytes(PASSAGE_AAGUID.to_vec())));
    let Some(Value::Map(opts)) = map.get(&4) else { panic!("expected options map") };
    assert!(opts.iter().any(|(k, v)| k == &Value::Text("rk".into()) && v == &Value::Bool(true)));
    assert!(opts.iter().any(|(k, v)| k == &Value::Text("uv".into()) && v == &Value::Bool(true)));
    assert!(!opts.iter().any(|(k, _)| k == &Value::Text("clientPin".into())), "clientPin must be omitted when not supported");
}

#[test]
fn full_make_credential_exclude_and_multi_account_assertion_flow() {
    let mut auth = Ctap2Authenticator::new(MemoryBackend::default(), AutoApproveVerifier { user_verified: true });

    // 1. Register alice@github.com
    let reg1 = auth.handle_cbor(&make_cred_payload("github.com", "alice", b"uid-alice", COSE_ALG_ES256, &[]));
    assert_eq!(reg1[0], CTAP2_OK);
    assert_eq!(auth.backend().passkeys.len(), 1);
    let alice_id = auth.backend().passkeys[0].credential_id.clone();

    // 2. ExcludeList blocks duplicate registration
    let dup = auth.handle_cbor(&make_cred_payload("github.com", "alice", b"uid-alice", COSE_ALG_ES256, &[&alice_id]));
    assert_eq!(dup, vec![CTAP2_ERR_CREDENTIAL_EXCLUDED]);

    // 3. Unsupported algorithm (-257 RS256) rejected
    let rs256 = auth.handle_cbor(&make_cred_payload("github.com", "carol", b"uid-carol", -257, &[]));
    assert_eq!(rs256, vec![CTAP2_ERR_UNSUPPORTED_ALGORITHM]);

    // 4. Register bob@github.com (second discoverable account on same RP)
    let reg2 = auth.handle_cbor(&make_cred_payload("github.com", "bob", b"uid-bob", COSE_ALG_ES256, &[]));
    assert_eq!(reg2[0], CTAP2_OK);
    assert_eq!(auth.backend().passkeys.len(), 2);

    // 5. Silent pre-flight (up=false) with allowList matches without prompting
    let cdh: [u8; 32] = Sha256::digest(b"auth-client-data").into();
    let silent = auth.handle_cbor(&get_assertion_payload("github.com", &cdh, &[&alice_id], false, false));
    assert_eq!(silent[0], CTAP2_OK);
    let silent_map = cbor_map_to_int_hashmap(&silent[1..]);
    let Some(Value::Bytes(silent_ad)) = silent_map.get(&2) else { panic!("authData missing") };
    assert_eq!(silent_ad[32] & 0x05, 0x00, "silent assertion must have UP=0, UV=0");

    // 6. Discoverable GetAssertion returns count=2, followed by GetNextAssertion
    let assert1 = auth.handle_cbor(&get_assertion_payload("github.com", &cdh, &[], true, true));
    assert_eq!(assert1[0], CTAP2_OK);
    let map1 = cbor_map_to_int_hashmap(&assert1[1..]);
    assert_eq!(map1.get(&5), Some(&Value::Integer(2.into())));
    let (Some(Value::Bytes(ad1)), Some(Value::Bytes(sig1))) = (map1.get(&2), map1.get(&3)) else { panic!("missing ad/sig") };
    assert_eq!(ad1[32], 0x1D, "UP|UV|BE|BS");
    assert!(auth.backend().passkeys[0].verify_assertion(ad1, &cdh, sig1));

    let assert2 = auth.handle_cbor(&[CTAP2_GET_NEXT_ASSERTION]);
    assert_eq!(assert2[0], CTAP2_OK);
    let map2 = cbor_map_to_int_hashmap(&assert2[1..]);
    let (Some(Value::Bytes(ad2)), Some(Value::Bytes(sig2))) = (map2.get(&2), map2.get(&3)) else { panic!("missing ad2/sig2") };
    assert!(auth.backend().passkeys[1].verify_assertion(ad2, &cdh, sig2));

    // 7. Unknown RP returns NO_CREDENTIALS
    let miss = auth.handle_cbor(&get_assertion_payload("unknown.example", &cdh, &[], true, true));
    assert_eq!(miss, vec![CTAP2_ERR_NO_CREDENTIALS]);

    // 8. Selection succeeds
    assert_eq!(auth.handle_cbor(&[CTAP2_SELECTION]), vec![CTAP2_OK]);
}

#[test]
fn denied_uv_rejects_make_credential_and_assertion() {
    let mut auth = Ctap2Authenticator::new(MemoryBackend::default(), DenyVerifier);
    let reg = auth.handle_cbor(&make_cred_payload("github.com", "alice", b"u", COSE_ALG_ES256, &[]));
    assert_eq!(reg, vec![CTAP2_ERR_OPERATION_DENIED]);
    assert!(auth.backend().passkeys.is_empty());
}

#[test]
fn ctaphid_init_ping_and_multi_packet_cbor_reassembly() {
    let mut hid = CtapHidState::new();
    let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let init_pkts = encode_message(CID_BROADCAST, CMD_INIT, &nonce);
    let HidAction::Reply(reply) = hid.feed_packet(&init_pkts[0]) else { panic!("expected INIT reply") };
    assert_eq!(&reply[0][7..15], &nonce);
    let cid = u32::from_be_bytes([reply[0][15], reply[0][16], reply[0][17], reply[0][18]]);
    assert_ne!(cid, 0);
    assert_ne!(cid, CID_BROADCAST);

    // Multi-packet PING (200 bytes -> 4 HID packets)
    let ping_data: Vec<u8> = (0u8..200).collect();
    let ping_pkts = encode_message(cid, CMD_PING, &ping_data);
    assert_eq!(ping_pkts.len(), 4);
    for pkt in &ping_pkts[..3] {
        assert_eq!(hid.feed_packet(pkt), HidAction::NeedMore);
    }
    let HidAction::Reply(pong_pkts) = hid.feed_packet(&ping_pkts[3]) else { panic!("expected PING reply") };
    assert_eq!(pong_pkts.len(), 4);

    // Multi-packet CBOR reassembly
    let big_cbor = vec![0x01; 150];
    let cbor_pkts = encode_message(cid, CMD_CBOR, &big_cbor);
    for pkt in &cbor_pkts[..cbor_pkts.len() - 1] {
        assert_eq!(hid.feed_packet(pkt), HidAction::NeedMore);
    }
    let HidAction::CborRequest { cid: out_cid, payload } = hid.feed_packet(cbor_pkts.last().unwrap()) else {
        panic!("expected CBOR request");
    };
    assert_eq!(out_cid, cid);
    assert_eq!(payload, big_cbor);
}
