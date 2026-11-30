//! Stateless PQ-E2EE HTTPS relay for Passage remote transfer (`ask`) and device pairing (`pair`).
//!
//! Security properties:
//! - Sessions live exclusively in memory and expire after a short TTL (default 120s).
//! - Session payloads, auth tokens, and request bodies are never logged.
//! - Stored session bytes are zeroized on removal, expiry, and process shutdown.
//! - Write and read tokens are compared in constant time via `SHA-256` digests.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use passage_protocol::types::{
    SessionCreateRequest, SessionGetResponse, SessionReplyGet, SessionReplyPost,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use zeroize::Zeroize;

pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
pub const DEFAULT_TTL_SECS: u64 = 120;
pub const DEFAULT_MAX_SESSIONS: usize = 4096;
pub const DEFAULT_MAX_BODY_BYTES: usize = 16384;
pub const DEFAULT_APPLE_APP_ID: &str = "D7DW22G9T5.de.nerdworks.passage";
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 20;
pub const DEFAULT_RATE_LIMIT_BURST: u32 = 10;
pub const MAX_LONG_POLL_SECS: u64 = 25;
pub const REAPER_INTERVAL_SECS: u64 = 15;

const SID_LEN: usize = 16;
const PK_CLI_LEN: usize = 1216;
const TOKEN_LEN: usize = 32;
const TOKEN_HASH_LEN: usize = 32;

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passage Remote Transfer</title>
<style>
:root { color-scheme: light dark; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  max-width: 36rem;
  margin: 4rem auto;
  padding: 0 1.25rem;
  line-height: 1.6;
}
h1 { font-size: 1.5rem; margin-bottom: 0.5rem; }
p { opacity: 0.9; }
a { color: inherit; font-weight: 600; }
.card {
  border: 1px solid color-mix(in srgb, currentColor 18%, transparent);
  border-radius: 12px;
  padding: 1.25rem 1.5rem;
  margin-top: 1.5rem;
}
</style>
</head>
<body>
<h1>Passage</h1>
<p>This link is a one-time, post-quantum end-to-end encrypted transfer or device-pairing code for <strong>Passage</strong> on iOS and macOS.</p>
<div class="card">
  <p>Scan this QR code with a device that has the Passage app installed to approve the request. Everything after <code>#</code> in the link stays on your device and is never sent to this server.</p>
  <p><a href="https://github.com/convexio/passage" rel="noopener noreferrer">Learn more on GitHub &rarr;</a></p>
</div>
</body>
</html>
"#;

/// Relay runtime configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub ttl: Duration,
    pub max_sessions: usize,
    pub max_body_bytes: usize,
    pub apple_app_id: String,
    /// Sustained `POST /v1/sessions` requests per minute per IP (`0` disables rate limiting).
    pub rate_limit_per_min: u32,
    /// Burst capacity for per-IP rate limiting.
    pub rate_limit_burst: u32,
    /// Interval between background reaper sweeps.
    pub reaper_interval: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.to_string(),
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            apple_app_id: DEFAULT_APPLE_APP_ID.to_string(),
            rate_limit_per_min: DEFAULT_RATE_LIMIT_PER_MIN,
            rate_limit_burst: DEFAULT_RATE_LIMIT_BURST,
            reaper_interval: Duration::from_secs(REAPER_INTERVAL_SECS),
        }
    }
}

impl Config {
    /// Loads configuration from `PASSAGE_RELAY_*` environment variables with safe defaults.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("PASSAGE_RELAY_LISTEN") {
            if !v.trim().is_empty() {
                cfg.listen = v;
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_TTL_SECS") {
            if let Ok(secs) = v.parse::<u64>() {
                if secs > 0 {
                    cfg.ttl = Duration::from_secs(secs);
                }
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_MAX_SESSIONS") {
            if let Ok(max) = v.parse::<usize>() {
                if max > 0 {
                    cfg.max_sessions = max;
                }
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_MAX_BODY_BYTES") {
            if let Ok(max) = v.parse::<usize>() {
                if max > 0 {
                    cfg.max_body_bytes = max;
                }
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_APPLE_APP_ID") {
            if !v.trim().is_empty() {
                cfg.apple_app_id = v;
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_RATE_LIMIT_PER_MIN") {
            if let Ok(rate) = v.parse::<u32>() {
                cfg.rate_limit_per_min = rate;
            }
        }
        if let Ok(v) = std::env::var("PASSAGE_RELAY_RATE_LIMIT_BURST") {
            if let Ok(burst) = v.parse::<u32>() {
                if burst > 0 {
                    cfg.rate_limit_burst = burst;
                }
            }
        }
        cfg
    }
}

struct SessionEntry {
    pk_cli: Vec<u8>,
    cli_meta: Option<Vec<u8>>,
    wtok_hash: [u8; TOKEN_HASH_LEN],
    rtok_hash: [u8; TOKEN_HASH_LEN],
    reply: Option<Vec<u8>>,
    expires_at: Instant,
    notify: Arc<Notify>,
}

impl Drop for SessionEntry {
    fn drop(&mut self) {
        self.pk_cli.zeroize();
        if let Some(ref mut meta) = self.cli_meta {
            meta.zeroize();
        }
        self.wtok_hash.zeroize();
        self.rtok_hash.zeroize();
        if let Some(ref mut reply) = self.reply {
            reply.zeroize();
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: HashMap<IpAddr, TokenBucket>,
}

impl RateLimiter {
    fn new(rate_per_min: u32, burst: u32) -> Self {
        Self {
            rate_per_sec: f64::from(rate_per_min) / 60.0,
            burst: f64::from(burst.max(1)),
            buckets: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.rate_per_sec <= 0.0 {
            return true;
        }
        if self.buckets.len() > 8192 {
            let stale_cutoff = Duration::from_secs(300);
            self.buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill) < stale_cutoff);
        }
        let bucket = self.buckets.entry(ip).or_insert(TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn sweep(&mut self, now: Instant) {
        let stale_cutoff = Duration::from_secs(300);
        self.buckets
            .retain(|_, b| now.saturating_duration_since(b.last_refill) < stale_cutoff);
    }
}

struct AppState {
    config: Config,
    sessions: Mutex<HashMap<[u8; SID_LEN], SessionEntry>>,
    rate_limiter: Mutex<RateLimiter>,
    aasa_json: String,
}

impl AppState {
    fn new(config: Config) -> Self {
        let aasa = serde_json::json!({
            "applinks": {
                "details": [
                    {
                        "appIDs": [&config.apple_app_id],
                        "components": [
                            { "/": "/r", "comment": "Passage remote transfer and pairing" }
                        ]
                    }
                ]
            }
        });
        let rate_limiter = RateLimiter::new(config.rate_limit_per_min, config.rate_limit_burst);
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
            rate_limiter: Mutex::new(rate_limiter),
            aasa_json: aasa.to_string(),
        }
    }

    fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let mut removed = 0usize;
        if let Ok(mut map) = self.sessions.lock() {
            let before = map.len();
            map.retain(|_, entry| entry.expires_at > now);
            removed = before - map.len();
        }
        if let Ok(mut rl) = self.rate_limiter.lock() {
            rl.sweep(now);
        }
        removed
    }
}

/// Builds the Axum router for `passage-relay`.
///
/// If called inside a Tokio runtime, also spawns a background reaper task tied via a `Weak`
/// reference to the router's state so expired sessions are automatically removed and zeroized.
pub fn router(config: Config) -> Router {
    let max_body = config.max_body_bytes;
    let reaper_interval = config.reaper_interval;
    let state = Arc::new(AppState::new(config));

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        spawn_reaper(&handle, Arc::downgrade(&state), reaper_interval);
    }

    Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/apple-app-site-association", get(aasa))
        .route("/r", get(landing_page))
        .route("/v1/sessions", post(create_session))
        .route("/v1/sessions/{sid}", get(get_session))
        .route(
            "/v1/sessions/{sid}/reply",
            post(post_reply).get(get_reply),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

fn spawn_reaper(handle: &tokio::runtime::Handle, weak: Weak<AppState>, interval: Duration) {
    let interval = interval.max(Duration::from_millis(50));
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // skip immediate first tick
        loop {
            ticker.tick().await;
            let Some(state) = weak.upgrade() else {
                break;
            };
            let _ = state.reap_expired();
        }
    });
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        "ok",
    )
}

async fn aasa(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
        ],
        state.aasa_json.clone(),
    )
}

async fn landing_page() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
            ),
        ],
        Html(LANDING_HTML),
    )
}

fn client_ip(headers: &HeaderMap, peer: Option<Extension<ConnectInfo<SocketAddr>>>) -> IpAddr {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            if let Ok(ip) = first.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            return ip;
        }
    }
    peer.map(|Extension(ConnectInfo(addr))| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn decode_fixed<const N: usize>(b64: &str) -> Result<[u8; N], StatusCode> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if bytes.len() != N {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_bearer_token(headers: &HeaderMap) -> Result<[u8; TOKEN_LEN], StatusCode> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let token_b64 = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(token_b64.trim())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if bytes.len() != TOKEN_LEN {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut out = [0u8; TOKEN_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn sha256_token(token: &[u8; TOKEN_LEN]) -> [u8; TOKEN_HASH_LEN] {
    let digest = Sha256::digest(token);
    let mut out = [0u8; TOKEN_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(req): Json<SessionCreateRequest>,
) -> StatusCode {
    let now = Instant::now();
    let ip = client_ip(&headers, peer);
    {
        let mut rl = match state.rate_limiter.lock() {
            Ok(g) => g,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
        };
        if !rl.allow(ip, now) {
            return StatusCode::TOO_MANY_REQUESTS;
        }
    }

    let Ok(sid) = decode_fixed::<SID_LEN>(&req.sid) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(pk_cli) = URL_SAFE_NO_PAD.decode(&req.pk_cli) else {
        return StatusCode::BAD_REQUEST;
    };
    if pk_cli.len() != PK_CLI_LEN {
        return StatusCode::BAD_REQUEST;
    }
    let Ok(wtok_hash) = decode_fixed::<TOKEN_HASH_LEN>(&req.wtok_hash) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(rtok_hash) = decode_fixed::<TOKEN_HASH_LEN>(&req.rtok_hash) else {
        return StatusCode::BAD_REQUEST;
    };
    let cli_meta = match req.cli_meta {
        Some(ref meta_b64) => {
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(meta_b64) else {
                return StatusCode::BAD_REQUEST;
            };
            if bytes.len() > state.config.max_body_bytes {
                return StatusCode::PAYLOAD_TOO_LARGE;
            }
            Some(bytes)
        }
        None => None,
    };

    let mut sessions = match state.sessions.lock() {
        Ok(g) => g,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    };

    if let Some(existing) = sessions.get(&sid) {
        if existing.expires_at > now {
            return StatusCode::CONFLICT;
        }
        sessions.remove(&sid);
    }

    if sessions.len() >= state.config.max_sessions {
        sessions.retain(|_, entry| entry.expires_at > now);
        if sessions.len() >= state.config.max_sessions {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
    }

    sessions.insert(
        sid,
        SessionEntry {
            pk_cli,
            cli_meta,
            wtok_hash,
            rtok_hash,
            reply: None,
            expires_at: now + state.config.ttl,
            notify: Arc::new(Notify::new()),
        },
    );

    StatusCode::CREATED
}

async fn get_session(
    State(state): State<Arc<AppState>>,
    Path(sid_b64): Path<String>,
) -> Response {
    let Ok(sid) = decode_fixed::<SID_LEN>(&sid_b64) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let now = Instant::now();
    let mut sessions = match state.sessions.lock() {
        Ok(g) => g,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some(entry) = sessions.get(&sid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if entry.expires_at <= now {
        sessions.remove(&sid);
        return StatusCode::NOT_FOUND.into_response();
    }
    if entry.reply.is_some() {
        return StatusCode::CONFLICT.into_response();
    }

    let resp = SessionGetResponse {
        pk_cli: URL_SAFE_NO_PAD.encode(&entry.pk_cli),
        cli_meta: entry
            .cli_meta
            .as_ref()
            .map(|m| URL_SAFE_NO_PAD.encode(m)),
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(resp),
    )
        .into_response()
}

async fn post_reply(
    State(state): State<Arc<AppState>>,
    Path(sid_b64): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SessionReplyPost>,
) -> StatusCode {
    let Ok(sid) = decode_fixed::<SID_LEN>(&sid_b64) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(mut wtok) = decode_bearer_token(&headers) else {
        return StatusCode::UNAUTHORIZED;
    };
    let presented_hash = sha256_token(&wtok);
    wtok.zeroize();

    let Ok(reply_bytes) = URL_SAFE_NO_PAD.decode(&body.reply) else {
        return StatusCode::BAD_REQUEST;
    };
    if reply_bytes.is_empty() || reply_bytes.len() > state.config.max_body_bytes {
        return StatusCode::BAD_REQUEST;
    }

    let now = Instant::now();
    let mut sessions = match state.sessions.lock() {
        Ok(g) => g,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    };
    let Some(entry) = sessions.get_mut(&sid) else {
        return StatusCode::NOT_FOUND;
    };
    if entry.expires_at <= now {
        sessions.remove(&sid);
        return StatusCode::NOT_FOUND;
    }
    if !bool::from(presented_hash.ct_eq(&entry.wtok_hash)) {
        return StatusCode::UNAUTHORIZED;
    }
    if entry.reply.is_some() {
        return StatusCode::CONFLICT;
    }
    entry.reply = Some(reply_bytes);
    entry.notify.notify_waiters();
    StatusCode::NO_CONTENT
}

#[derive(Debug, Deserialize)]
struct WaitQuery {
    wait: Option<u64>,
}

async fn get_reply(
    State(state): State<Arc<AppState>>,
    Path(sid_b64): Path<String>,
    Query(query): Query<WaitQuery>,
    headers: HeaderMap,
) -> Response {
    let Ok(sid) = decode_fixed::<SID_LEN>(&sid_b64) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(mut rtok) = decode_bearer_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let presented_hash = sha256_token(&rtok);
    rtok.zeroize();

    let wait_secs = query.wait.unwrap_or(0).min(MAX_LONG_POLL_SECS);
    let poll_deadline = Instant::now() + Duration::from_secs(wait_secs);

    loop {
        let (notified, wait_until) = {
            let now = Instant::now();
            let mut sessions = match state.sessions.lock() {
                Ok(g) => g,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            let Some(entry) = sessions.get(&sid) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if entry.expires_at <= now {
                sessions.remove(&sid);
                return StatusCode::NOT_FOUND.into_response();
            }
            if !bool::from(presented_hash.ct_eq(&entry.rtok_hash)) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            if entry.reply.is_some() {
                let mut removed = sessions.remove(&sid).expect("checked present");
                let reply_bytes = removed.reply.take().expect("checked present");
                let reply_b64 = URL_SAFE_NO_PAD.encode(&reply_bytes);
                drop(removed);
                let mut reply_bytes = reply_bytes;
                reply_bytes.zeroize();
                return (
                    StatusCode::OK,
                    [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Json(SessionReplyGet { reply: reply_b64 }),
                )
                    .into_response();
            }

            if wait_secs == 0 || now >= poll_deadline {
                return StatusCode::NO_CONTENT.into_response();
            }

            let notified = entry.notify.clone().notified_owned();
            let target = poll_deadline.min(entry.expires_at);
            (notified, target)
        };

        let sleep_dur = wait_until.saturating_duration_since(Instant::now());
        tokio::select! {
            () = notified => {
                // Reply arrived or session state changed; re-check immediately.
                continue;
            }
            () = tokio::time::sleep(sleep_dur) => {
                // Re-check once after timeout to handle expiry or last-millisecond arrival.
                let now = Instant::now();
                let mut sessions = match state.sessions.lock() {
                    Ok(g) => g,
                    Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                };
                let Some(entry) = sessions.get(&sid) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if entry.reply.is_some() {
                    if !bool::from(presented_hash.ct_eq(&entry.rtok_hash)) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let mut removed = sessions.remove(&sid).expect("checked present");
                    let mut reply_bytes = removed.reply.take().expect("checked present");
                    let reply_b64 = URL_SAFE_NO_PAD.encode(&reply_bytes);
                    reply_bytes.zeroize();
                    drop(removed);
                    return (
                        StatusCode::OK,
                        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                        Json(SessionReplyGet { reply: reply_b64 }),
                    )
                        .into_response();
                }
                if entry.expires_at <= now {
                    sessions.remove(&sid);
                    return StatusCode::NOT_FOUND.into_response();
                }
                return StatusCode::NO_CONTENT.into_response();
            }
        }
    }
}
