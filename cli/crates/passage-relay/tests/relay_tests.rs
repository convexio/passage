use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passage_protocol::types::{
    AskReply, CliMeta, SessionCreateRequest, SessionGetResponse, SessionReplyGet, SessionReplyPost,
};
use passage_protocol::{
    decrypt_cli_meta, derive_write_token, seal_reply_json, CliSession, Mode, QrPayload,
    SessionOptions,
};
use passage_relay::Config;
use reqwest::StatusCode;
use tokio::net::TcpListener;

async fn spawn_relay(config: Config) -> String {
    let app = passage_relay::router(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

fn test_config() -> Config {
    Config {
        rate_limit_per_min: 0, // disable rate limit by default in functional tests
        ..Config::default()
    }
}

#[tokio::test]
async fn healthz_aasa_and_landing_page() {
    let base = spawn_relay(test_config()).await;
    let client = reqwest::Client::new();

    // /healthz
    let resp = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "ok");

    // /.well-known/apple-app-site-association
    let resp = client
        .get(format!("{base}/.well-known/apple-app-site-association"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "public, max-age=3600"
    );
    let aasa: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        aasa["applinks"]["details"][0]["appIDs"][0],
        "D7DW22G9T5.de.nerdworks.passage"
    );
    assert_eq!(aasa["applinks"]["details"][0]["components"][0]["/"], "/r");

    // /r landing page
    let resp = client.get(format!("{base}/r")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/html"));
    let html = resp.text().await.unwrap();
    assert!(html.contains("Passage"));
    assert!(html.contains("https://github.com/convexio/passage"));
    assert!(!html.contains("<script"));
}

#[tokio::test]
async fn full_session_lifecycle_with_long_poll_wakeup_and_single_read() {
    let base = spawn_relay(test_config()).await;
    let client = reqwest::Client::new();

    let session = CliSession::create(
        Mode::Ask,
        SessionOptions {
            query: Some("github".into()),
            ..Default::default()
        },
    );
    let meta = CliMeta {
        hostname: "devbox".into(),
        has_store: false,
        store_mode: None,
        git_remote: None,
        candidate_pq: None,
        candidate_classic: None,
    };
    let req_body = session.build_create_request(Some(&meta)).unwrap();

    // 1. Create session
    let resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Duplicate sid rejected with 409
    let dup = client
        .post(format!("{base}/v1/sessions"))
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 2. Start CLI long-poll in background before app posts reply
    let poll_client = client.clone();
    let poll_url = format!("{base}/v1/sessions/{}/reply?wait=10", session.sid_b64u());
    let rtok_b64 = session.rtok_b64u();
    let poll_task = tokio::spawn(async move {
        poll_client
            .get(poll_url)
            .bearer_auth(rtok_b64)
            .send()
            .await
            .unwrap()
    });

    // Give poll a moment to park on Notify
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. Simulated iOS app parses QR URL, fetches pk_cli + cli_meta
    let qr_url = session.qr_url().unwrap();
    let qr = QrPayload::from_url(&qr_url).unwrap();
    let sid_b64 = URL_SAFE_NO_PAD.encode(qr.sid);

    let get_resp = client
        .get(format!("{base}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let sess_data: SessionGetResponse = get_resp.json().await.unwrap();
    let pk_bytes = URL_SAFE_NO_PAD.decode(&sess_data.pk_cli).unwrap();
    let meta_bytes = URL_SAFE_NO_PAD
        .decode(sess_data.cli_meta.as_ref().unwrap())
        .unwrap();
    let dec_meta = decrypt_cli_meta(&qr, &meta_bytes).unwrap();
    assert_eq!(dec_meta, meta);

    // 4. App seals reply and posts with wtok
    let wtok = derive_write_token(&qr.psk, &qr.sid);
    let reply = AskReply::Ok {
        secret: "s3cr3t-pass!".into(),
        kind: "password".into(),
        entry: "github/token".into(),
    };
    let wire_reply = seal_reply_json(&pk_bytes, &qr, &reply).unwrap();
    let post_resp = client
        .post(format!("{base}/v1/sessions/{sid_b64}/reply"))
        .bearer_auth(URL_SAFE_NO_PAD.encode(wtok))
        .json(&SessionReplyPost {
            reply: URL_SAFE_NO_PAD.encode(&wire_reply),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::NO_CONTENT);

    // 5. CLI long-poll wakes immediately and receives reply
    let poll_resp = tokio::time::timeout(Duration::from_secs(2), poll_task)
        .await
        .expect("long-poll should wake promptly")
        .unwrap();
    assert_eq!(poll_resp.status(), StatusCode::OK);
    let reply_get: SessionReplyGet = poll_resp.json().await.unwrap();
    let received_wire = URL_SAFE_NO_PAD.decode(&reply_get.reply).unwrap();
    let opened: AskReply = session.open_reply_json(&received_wire).unwrap();
    assert_eq!(opened, reply);

    // 6. Session is deleted after read -> subsequent GET returns 404
    let after = client
        .get(format!("{base}/v1/sessions/{sid_b64}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_rejection_and_duplicate_reply_conflict() {
    let base = spawn_relay(test_config()).await;
    let client = reqwest::Client::new();

    let session = CliSession::create(Mode::Ask, SessionOptions::default());
    let req_body = session.build_create_request(None).unwrap();
    let sid = session.sid_b64u();

    let resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let wrong_tok = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
    let reply_body = SessionReplyPost {
        reply: URL_SAFE_NO_PAD.encode(b"opaque-ciphertext"),
    };

    // Missing auth on POST reply -> 401
    let r = client
        .post(format!("{base}/v1/sessions/{sid}/reply"))
        .json(&reply_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Wrong wtok -> 401
    let r = client
        .post(format!("{base}/v1/sessions/{sid}/reply"))
        .bearer_auth(&wrong_tok)
        .json(&reply_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Wrong rtok on GET reply -> 401
    let r = client
        .get(format!("{base}/v1/sessions/{sid}/reply?wait=0"))
        .bearer_auth(&wrong_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Correct rtok with no reply yet -> 204
    let r = client
        .get(format!("{base}/v1/sessions/{sid}/reply?wait=0"))
        .bearer_auth(session.rtok_b64u())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Correct wtok -> 204
    let wtok_b64 = URL_SAFE_NO_PAD.encode(session.wtok());
    let r = client
        .post(format!("{base}/v1/sessions/{sid}/reply"))
        .bearer_auth(&wtok_b64)
        .json(&reply_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Second reply -> 409 Conflict
    let r = client
        .post(format!("{base}/v1/sessions/{sid}/reply"))
        .bearer_auth(&wtok_b64)
        .json(&reply_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // GET /v1/sessions/{sid} after reply -> 409 Conflict
    let r = client
        .get(format!("{base}/v1/sessions/{sid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn expiry_and_session_cap_and_rate_limit() {
    // Expiry + reaper + max_sessions = 2
    let cfg = Config {
        ttl: Duration::from_millis(250),
        max_sessions: 2,
        reaper_interval: Duration::from_millis(80),
        rate_limit_per_min: 0,
        ..Config::default()
    };
    let base = spawn_relay(cfg).await;
    let client = reqwest::Client::new();

    let s1 = CliSession::create(Mode::Ask, SessionOptions::default());
    let s2 = CliSession::create(Mode::Ask, SessionOptions::default());
    let s3 = CliSession::create(Mode::Ask, SessionOptions::default());

    assert_eq!(
        client
            .post(format!("{base}/v1/sessions"))
            .json(&s1.build_create_request(None).unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/sessions"))
            .json(&s2.build_create_request(None).unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    // 3rd session exceeds max_sessions=2 -> 503
    assert_eq!(
        client
            .post(format!("{base}/v1/sessions"))
            .json(&s3.build_create_request(None).unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Wait for TTL expiry
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(
        client
            .get(format!("{base}/v1/sessions/{}", s1.sid_b64u()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    // Now s3 succeeds after expired entries swept
    assert_eq!(
        client
            .post(format!("{base}/v1/sessions"))
            .json(&s3.build_create_request(None).unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Per-IP rate limiting
    let rl_cfg = Config {
        rate_limit_per_min: 1,
        rate_limit_burst: 2,
        ..Config::default()
    };
    let rl_base = spawn_relay(rl_cfg).await;
    for i in 0..3 {
        let s = CliSession::create(Mode::Ask, SessionOptions::default());
        let resp = client
            .post(format!("{rl_base}/v1/sessions"))
            .header("x-forwarded-for", "203.0.113.10")
            .json(&s.build_create_request(None).unwrap())
            .send()
            .await
            .unwrap();
        if i < 2 {
            assert_eq!(resp.status(), StatusCode::CREATED);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }
    // Different IP is still allowed
    let s_other = CliSession::create(Mode::Ask, SessionOptions::default());
    let resp = client
        .post(format!("{rl_base}/v1/sessions"))
        .header("x-forwarded-for", "203.0.113.11")
        .json(&s_other.build_create_request(None).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn validation_rejects_bad_lengths_and_oversized_body() {
    let cfg = Config {
        max_body_bytes: 4096,
        rate_limit_per_min: 0,
        ..Config::default()
    };
    let base = spawn_relay(cfg).await;
    let client = reqwest::Client::new();

    let bad_req = SessionCreateRequest {
        sid: URL_SAFE_NO_PAD.encode([1u8; 8]), // wrong length (expected 16)
        pk_cli: URL_SAFE_NO_PAD.encode([2u8; 1216]),
        wtok_hash: URL_SAFE_NO_PAD.encode([3u8; 32]),
        rtok_hash: URL_SAFE_NO_PAD.encode([4u8; 32]),
        cli_meta: None,
    };
    let resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&bad_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Oversized body (> 4096 bytes)
    let huge = SessionCreateRequest {
        sid: URL_SAFE_NO_PAD.encode([1u8; 16]),
        pk_cli: URL_SAFE_NO_PAD.encode([2u8; 1216]),
        wtok_hash: URL_SAFE_NO_PAD.encode([3u8; 32]),
        rtok_hash: URL_SAFE_NO_PAD.encode([4u8; 32]),
        cli_meta: Some(URL_SAFE_NO_PAD.encode(vec![0u8; 5000])),
    };
    let resp = client
        .post(format!("{base}/v1/sessions"))
        .json(&huge)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
