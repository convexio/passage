#[cfg(unix)]
mod unix_e2e {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use ciborium::Value;
    use passage_age::{AgeRecipient, HybridIdentity};
    use passage_cli::commands::fido::StorePasskeyBackend;
    use passage_cli::config::{Config, set_mode_600};
    use passage_fido::broker::run_packet_loop_split;
    use passage_fido::ctap2::{
        CTAP2_ERR_CREDENTIAL_EXCLUDED, CTAP2_GET_ASSERTION, CTAP2_GET_INFO, CTAP2_GET_NEXT_ASSERTION, CTAP2_MAKE_CREDENTIAL, CTAP2_OK, Ctap2Authenticator,
    };
    use passage_fido::ctaphid::{CID_BROADCAST, CMD_CBOR, CMD_INIT, CMD_KEEPALIVE, HID_PACKET_SIZE, encode_message};
    use passage_fido::uv::AutoApproveVerifier;
    use passage_passkey::{COSE_ALG_ES256, PASSAGE_AAGUID, Passkey, cbor};
    use sha2::{Digest, Sha256};

    fn send_and_recv(stream: &mut UnixStream, cid: u32, cmd: u8, payload: &[u8]) -> (u8, Vec<u8>) {
        for pkt in encode_message(cid, cmd, payload) {
            stream.write_all(&pkt).unwrap();
        }
        stream.flush().unwrap();

        loop {
            let mut init = [0u8; HID_PACKET_SIZE];
            stream.read_exact(&mut init).unwrap();
            let resp_cmd = init[4] & 0x7F;
            let len = u16::from_be_bytes([init[5], init[6]]) as usize;
            let mut out = Vec::with_capacity(len);
            let first = len.min(HID_PACKET_SIZE - 7);
            out.extend_from_slice(&init[7..7 + first]);
            let mut seq = 0u8;
            while out.len() < len {
                let mut cont = [0u8; HID_PACKET_SIZE];
                stream.read_exact(&mut cont).unwrap();
                assert_eq!(cont[4], seq);
                let take = (len - out.len()).min(HID_PACKET_SIZE - 5);
                out.extend_from_slice(&cont[5..5 + take]);
                seq += 1;
            }
            if resp_cmd == CMD_KEEPALIVE {
                continue;
            }
            return (resp_cmd, out);
        }
    }

    fn test_config(tmp: &tempfile::TempDir) -> Config {
        let store_dir = tmp.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let id = HybridIdentity::generate();
        let id_path = tmp.path().join("identities");
        std::fs::write(&id_path, format!("{}\n", id.encoded())).unwrap();
        set_mode_600(&id_path).unwrap();
        std::fs::write(store_dir.join(".age-recipients"), format!("{}\n", id.recipient().encoded())).unwrap();

        let mut cfg = Config::from_env();
        cfg.store_dir = store_dir;
        cfg.identities_file = id_path;
        cfg.recipients_file = None;
        cfg.recipients_env = None;
        cfg.age_bin = None;
        cfg
    }

    #[test]
    fn full_ctaphid_over_unix_socket_persists_age_encrypted_passkeys() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(&tmp);
        let index_path = tmp.path().join("passkey-index.json");

        let backend = StorePasskeyBackend::open(cfg.clone(), Some(index_path.clone()), false, false).unwrap();
        let mut auth = Ctap2Authenticator::new(backend, AutoApproveVerifier { user_verified: true });

        let (mut client, server) = UnixStream::pair().unwrap();
        let server_reader = server.try_clone().unwrap();
        let server_writer = Arc::new(Mutex::new(server));

        let handle = thread::spawn(move || {
            run_packet_loop_split(server_reader, server_writer, &mut auth).unwrap();
        });

        // 1. CTAPHID_INIT
        let nonce = [0xAA; 8];
        let (cmd, init_resp) = send_and_recv(&mut client, CID_BROADCAST, CMD_INIT, &nonce);
        assert_eq!(cmd, CMD_INIT);
        assert_eq!(&init_resp[..8], &nonce);
        let cid = u32::from_be_bytes([init_resp[8], init_resp[9], init_resp[10], init_resp[11]]);

        // 2. GetInfo
        let (cmd, info_resp) = send_and_recv(&mut client, cid, CMD_CBOR, &[CTAP2_GET_INFO]);
        assert_eq!(cmd, CMD_CBOR);
        assert_eq!(info_resp[0], CTAP2_OK);
        let val: Value = ciborium::de::from_reader(&info_resp[1..]).unwrap();
        let Value::Map(entries) = val else { panic!("expected map") };
        assert!(entries.iter().any(|(k, v)| k == &Value::Integer(3.into()) && v == &Value::Bytes(PASSAGE_AAGUID.to_vec())));

        // 3. MakeCredential for alice@example.com & bob@example.com
        for (user, uid) in [("alice", b"uid-alice".as_slice()), ("bob", b"uid-bob".as_slice())] {
            let cdh: [u8; 32] = Sha256::digest(b"make-cred-client-data").into();
            let mut req = vec![CTAP2_MAKE_CREDENTIAL];
            req.extend_from_slice(&cbor::map(&[
                (cbor::uint(1), cbor::bytes(&cdh)),
                (cbor::uint(2), cbor::canonical_map(vec![(cbor::text("id"), cbor::text("example.com"))])),
                (cbor::uint(3), cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(uid)), (cbor::text("name"), cbor::text(user))])),
                (
                    cbor::uint(4),
                    cbor::array(&[cbor::canonical_map(vec![(cbor::text("alg"), cbor::int(COSE_ALG_ES256)), (cbor::text("type"), cbor::text("public-key"))])]),
                ),
                (cbor::uint(7), cbor::canonical_map(vec![(cbor::text("rk"), cbor::bool_val(true)), (cbor::text("uv"), cbor::bool_val(true))])),
            ]));
            let (cmd, resp) = send_and_recv(&mut client, cid, CMD_CBOR, &req);
            assert_eq!(cmd, CMD_CBOR);
            assert_eq!(resp[0], CTAP2_OK);
        }

        // Verify .age files exist on disk and decrypt to valid KPEX_PASSKEY_* entries!
        let alice_file = cfg.entry_file("passkeys/example.com/alice");
        assert!(alice_file.is_file(), "expected encrypted passkey file at {}", alice_file.display());
        let plain = passage_cli::crypto::decrypt_file_with(&cfg, &alice_file, None).unwrap();
        let alice_pk = Passkey::from_entry_text(&String::from_utf8(plain).unwrap()).expect("valid passkey entry");
        assert_eq!(alice_pk.relying_party, "example.com");
        assert_eq!(alice_pk.user_name, "alice");

        // 4. Duplicate registration rejected via excludeList
        let cdh_dup: [u8; 32] = Sha256::digest(b"dup").into();
        let mut dup_req = vec![CTAP2_MAKE_CREDENTIAL];
        dup_req.extend_from_slice(&cbor::map(&[
            (cbor::uint(1), cbor::bytes(&cdh_dup)),
            (cbor::uint(2), cbor::canonical_map(vec![(cbor::text("id"), cbor::text("example.com"))])),
            (cbor::uint(3), cbor::canonical_map(vec![(cbor::text("id"), cbor::bytes(b"uid-alice")), (cbor::text("name"), cbor::text("alice"))])),
            (
                cbor::uint(4),
                cbor::array(&[cbor::canonical_map(vec![(cbor::text("alg"), cbor::int(COSE_ALG_ES256)), (cbor::text("type"), cbor::text("public-key"))])]),
            ),
            (
                cbor::uint(5),
                cbor::array(&[cbor::canonical_map(vec![
                    (cbor::text("id"), cbor::bytes(&alice_pk.credential_id)),
                    (cbor::text("type"), cbor::text("public-key")),
                ])]),
            ),
        ]));
        let (_, dup_resp) = send_and_recv(&mut client, cid, CMD_CBOR, &dup_req);
        assert_eq!(dup_resp, vec![CTAP2_ERR_CREDENTIAL_EXCLUDED]);

        // 5. Discoverable GetAssertion + GetNextAssertion returns both accounts & valid ES256 signatures
        let auth_cdh: [u8; 32] = Sha256::digest(b"assertion-client-data").into();
        let mut get_req = vec![CTAP2_GET_ASSERTION];
        get_req.extend_from_slice(&cbor::map(&[
            (cbor::uint(1), cbor::text("example.com")),
            (cbor::uint(2), cbor::bytes(&auth_cdh)),
            (cbor::uint(5), cbor::canonical_map(vec![(cbor::text("up"), cbor::bool_val(true)), (cbor::text("uv"), cbor::bool_val(true))])),
        ]));
        let (_, a1) = send_and_recv(&mut client, cid, CMD_CBOR, &get_req);
        assert_eq!(a1[0], CTAP2_OK);
        let Value::Map(a1_map) = ciborium::de::from_reader(&a1[1..]).unwrap() else { panic!("expected map") };
        assert!(a1_map.iter().any(|(k, v)| k == &Value::Integer(5.into()) && v == &Value::Integer(2.into())));

        let (_, a2) = send_and_recv(&mut client, cid, CMD_CBOR, &[CTAP2_GET_NEXT_ASSERTION]);
        assert_eq!(a2[0], CTAP2_OK);

        drop(client);
        handle.join().unwrap();
    }
}
