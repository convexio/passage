# Passage CLI, PQ-E2EE Relay, and Device Pairing — Implementation Plan

This document specifies the design and implementation of:
1. A native, cross-platform Rust **`passage`** CLI (`linux` / `macos` / `windows`) that is a drop-in replacement for [FiloSottile/passage](https://github.com/FiloSottile/passage) with full **age 1.3** support (including post-quantum `age1pq1…`, Secure Enclave `age1tag1…`/`age1tagpq1…`, `age1se1…`, `age1yubikey1…`, and `age-plugin-*` stdio support for YubiKey, Secure Enclave, and TPM 2.0 agents).
2. An **unauthenticated one-time remote secret transfer** command (`passage ask`) that delivers a single Face ID–approved password or OTP from the Passage iOS/macOS app to an untrusted/unconfigured host over a post-quantum end-to-end encrypted channel immune to active TLS interception.
3. **Two-way QR device pairing & key exchange** (`passage pair`) for onboarding either Desktop → Phone or Phone → Desktop (including automatic recipient addition and store re-encryption without touching recovery keys).
4. A tiny stateless HTTPS relay (`passage-relay`) hosted at `https://passage.convexio.de` (also self-hostable) serving Universal Links (`/.well-known/apple-app-site-association`), fallback landing page (`/r`), and ephemeral E2EE mailboxes (`/v1/sessions`).
5. Automated cross-platform releases and the `github.com/convexio/homebrew-tap` Homebrew tap (`brew install convexio/tap/passage`).

---

## 1. Workspace Layout

```text
convexio/passage/
├── PassageKit/
│   ├── Sources/AgeCrypto/          # Existing Swift age 1.3 implementation
│   ├── Sources/RemoteTransfer/     # New SwiftPM library: QR URI + X-Wing/PSK E2EE + relay client
│   └── Tests/RemoteTransferTests/  # Interop test vectors shared with Rust `passage-protocol`
├── App/
│   ├── Remote/                     # RemoteSendView, PairDeviceView, RemoteTransferSheet
│   └── ...                         # Universal Link (.onOpenURL) & QR scanner integration
├── cli/                            # Rust Cargo workspace
│   ├── Cargo.toml
│   └── crates/
│       ├── passage-age/            # Pure-Rust age v1 + 1.3 + age-plugin v1 stdio client
│       ├── passage-protocol/       # Transport-agnostic PQ-E2EE wire protocol (`ask` + `pair`)
│       ├── passage-cli/            # `passage` binary (drop-in replacement + init/ask/pair/otp)
│       └── passage-relay/          # Stateless Axum HTTPS relay + AASA + /r landing page
├── Dockerfile.relay                # Multi-stage distroless/scratch image for `passage-relay`
└── PLAN-CLI.md
```

---

## 2. Cryptographic & Wire Protocol (`passage-protocol` ↔ `RemoteTransfer`)

### Threat Model
- **Untrusted network & active TLS interception:** Corporate MITM proxies may terminate and inspect TLS on the CLI side, the iPhone side, or both. Outer TLS is treated strictly as proxy-traversal transport.
- **Honest-but-curious or actively malicious relay:** The relay sees only opaque bytes, never plaintext secrets, entry queries, hostnames, git URLs, or public key swaps.
- **Untrusted host blast-radius isolation:** No `.age` private key, git credentials, or store listing ever touches the host during `passage ask`. Only one explicitly approved secret (password or TOTP) is released after Face ID + tap.
- **Post-quantum confidentiality:** X-Wing (`ML-KEM-768 + X25519`, identical to CryptoKit `.XWingMLKEM768X25519` and age 1.3 `mlkem768x25519`) prevents harvest-now-decrypt-later attacks.

### Primitives (Exact Interop Between Rust and Apple CryptoKit)
- **KEM:** X-Wing (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem` / HPKE KEM ID `0x647a`):
  - Public key `pk_cli`: 1,216 bytes (`pk_M || pk_X`)
  - Encapsulated key `enc`: 1,120 bytes (`ct_M || ct_X`)
  - Seed: 32 bytes → `SHAKE256(seed)` → `(d[32], z[32], sk_X[32])`
- **HPKE Ciphersuite:** `DHKEM/KEM = X-Wing (0x647a)`, `KDF = HKDF-SHA256 (0x0001)`, `AEAD = ChaCha20Poly1305 (0x0003)`
- **App → CLI Envelope:** **HPKE Mode PSK (`mode_psk = 0x02`, RFC 9180 §5.1.2)**:
  - `recipient_pk = pk_cli` (1,216 B, fetched from relay and verified against `fp = SHA256(pk_cli)` from QR!)
  - `psk = qr.psk` (16 B random secret from QR `#fragment`, never sent over network!)
  - `psk_id = "passage-remote-v1"` (UTF-8 bytes)
  - `info = "passage-remote-v1-reply" || sid[16] || fp[32]`
  - `aad = [version(1)] || [mode(1)] || sid[16] || fp[32]`
  - Output wire blob: `enc[1120] || ciphertext`
- **CLI → App Metadata Envelope (`cli_meta`, optional, used for `pair` and optional hint in `ask`):**
  - Derived key: `meta_key = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-meta" || fp)[0..32]`
  - Nonce: `meta_nonce = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-meta-nonce" || fp)[0..12]`
  - AEAD: `ChaCha20Poly1305(meta_key, meta_nonce, plaintext: cli_meta_json, aad: [version, mode] || sid || fp)`
- **Relay Authentication Tokens (derived from `psk` and random `rtok`):**
  - `wtok = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-write-token")[0..32]`
  - `wtok_hash = SHA256(wtok)` (CLI registers `wtok_hash`; relay never learns `psk` or `wtok` until single-use upload!)
  - `rtok = 32 random bytes` (CLI registers `rtok_hash = SHA256(rtok)`, sends `Authorization: Bearer <base64url(rtok)>` when polling)
- **Human Verification Code (SAS):**
  - `sas_bytes = SHA256("passage-remote-v1-sas" || sid || fp || psk)`
  - Formatted as 6 Crockford Base32 characters split as `XXX-XXX` (30 bits of visual confirmation), displayed on both CLI terminal and iPhone sheet.

### QR Code URL Format
```text
https://passage.convexio.de/r#<base64url_nopad(binary_payload)>
```
Custom relay override (when `--relay` != default):
```text
passage://r#<base64url_nopad(binary_payload)>
```
*(In both cases, all sensitive material lives exclusively in `#fragment`, which is never sent in HTTP requests per RFC 3986.)*

#### Binary QR Payload Layout
| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 B | `version` | `0x01` |
| 1 | 1 B | `mode` | `0x01` = `ask`, `0x02` = `pair` |
| 2 | 16 B | `sid` | Random 128-bit session ID |
| 18 | 32 B | `fp` | `SHA256(pk_cli)` (pins X-Wing public key) |
| 50 | 16 B | `psk` | Random 128-bit pre-shared key |
| 66 | 1 B | `flags` | Bit 0: `has_relay`, Bit 1: `has_query`, Bit 2: `want_otp`, Bit 3: `has_field` |
| 67+ | var | Optional TLV fields | If `has_relay`: `u16_be len` + UTF-8 URL; if `has_query`: `u16_be len` + UTF-8 query (≤ 128 B); if `has_field`: `u16_be len` + UTF-8 field name (≤ 64 B) |

Fixed overhead = **67 bytes** (90 base64url chars) → full URL ~120 chars → **QR Version 6 (41×41 modules)**, rendered in 23 terminal lines with UTF-8 half-blocks (`▀▄█ `) + ANSI black-on-white quiet zone.

### Stateless Relay HTTP API (`/v1/sessions`)
- `GET /healthz` → `200 OK` (`ok`)
- `GET /.well-known/apple-app-site-association` → `200 OK` (`application/json`, `applinks` for `D7DW22G9T5.de.nerdworks.passage`, path `/r`)
- `GET /r` → `200 OK` (`text/html`, minimal landing page explaining Passage for iPhone / macOS; never sees `#fragment`)
- `POST /v1/sessions` (max body 16 KiB):
  - Request JSON: `{ "sid": "<b64u>", "pk_cli": "<b64u>", "wtok_hash": "<b64u>", "rtok_hash": "<b64u>", "cli_meta": "<b64u|null>" }`
  - Stores in-memory with `TTL = 120s`, strict session cap (default 4,096 sessions), per-IP token-bucket rate limiting.
  - Returns `201 Created`.
- `GET /v1/sessions/{sid}` (public read of public key + encrypted meta, keyed by unguessable 128-bit `sid`):
  - Returns `200 OK`: `{ "pk_cli": "<b64u>", "cli_meta": "<b64u|null>" }` (or `404` if expired/unknown, `409` if already replied).
- `POST /v1/sessions/{sid}/reply` (`Authorization: Bearer <b64u(wtok)>`, max body 16 KiB):
  - Verifies `SHA256(wtok) == wtok_hash` in constant time, rejects duplicate writes (`409 Conflict`).
  - Stores `reply` blob, notifies waiting CLI long-poll immediately.
  - Returns `204 No Content`.
- `GET /v1/sessions/{sid}/reply?wait=25` (`Authorization: Bearer <b64u(rtok)>`):
  - Verifies `SHA256(rtok) == rtok_hash` in constant time.
  - Long-polls up to `min(wait, 25)` seconds (returns `204 No Content` on poll timeout so CLI re-polls — works cleanly through buffering proxies that kill WebSockets!).
  - Once reply is available: returns `200 OK` `{ "reply": "<b64u>" }` and **immediately deletes and zeroes** the session from memory.

### Encrypted Payloads (JSON inside AEAD)
- **`cli_meta` (for `pair`):**
  ```json
  {
    "hostname": "macbook-pro",
    "has_store": true,
    "store_mode": "pq",
    "git_remote": "git@github.com:user/passwords.git",
    "candidate_pq": "age1pq1...",
    "candidate_classic": "age1..."
  }
  ```
- **`reply` (for `ask`):**
  ```json
  { "status": "ok", "secret": "...", "kind": "password", "entry": "github/token" }
  ```
  or `{ "status": "cancelled" }`
- **`reply` (for `pair`):**
  - Flow A (Desktop has store → Phone sends its recipient):
    ```json
    {
      "status": "ok",
      "action": "add_phone_recipient",
      "device_name": "Gordon's iPhone",
      "recipient": "age1tagpq1...",
      "recipient_pq": "age1tagpq1...",
      "recipient_classic": "age1tag1..."
    }
    ```
  - Flow B (Phone has store → Phone added Desktop, reencrypted & pushed):
    ```json
    {
      "status": "ok",
      "action": "added_to_phone_store",
      "device_name": "Gordon's iPhone",
      "store_mode": "pq",
      "git_remote": "git@github.com:user/passwords.git",
      "branch": "main",
      "reencrypted": 42
    }
    ```

---

## 3. `passage-age` & Plugin Compatibility

- **Native decrypt & encrypt:** `X25519` (`age1…` / `AGE-SECRET-KEY-1…`), `mlkem768x25519` (`age1pq1…` / `AGE-SECRET-KEY-PQ-1…`), `scrypt` (decrypt + encrypt), `ssh-ed25519` & `ssh-rsa` (encrypt + decrypt), ASCII armor (`-----BEGIN AGE ENCRYPTED FILE-----`).
- **Native encrypt for hardware recipients (zero plugin needed to encrypt!):**
  - `age1tag1…` (`p256tag`), `age1tagpq1…` (`mlkem768p256tag`), `age1se1…` & `age1yubikey1…` (`piv-p256`).
- **Full C2SP `age-plugin` v1 stdio protocol (`--age-plugin=recipient-v1` / `--age-plugin=identity-v1`):**
  - Supports `AGE-PLUGIN-SE-1…` (including `elohmeier/age-plugin-se` unlock agent + `p256tag`/`mlkem768p256tag`), `AGE-PLUGIN-TPM-1…` (including `elohmeier/age-plugin-tpm` unlock agent + multi-recipient decrypt fix), `AGE-PLUGIN-YUBIKEY-1…`, and any third-party `age-plugin-<name>`.
  - Handles all plugin callbacks (`msg`, `confirm`, `request-secret`, `request-public`, `fail`, `ok`, `done`, grease) with `/dev/tty` / Windows console prompting and proper multi-identity / multi-stanza batching.
- **Validation:** Every single one of the 147 vendored C2SP/CCTV test vectors + live `age v1.3.2` round-trip tests.

---

## 4. `passage-cli` UX & Commands

- Drop-in replacement for every `FiloSottile/passage` command and env var.
- `passage init [--classic] [--no-git] [--recovery]`
- `passage ask [query] [--otp] [-f|--field <name>] [-c|--clip] [-p|--print] [--qr-ascii] [--relay <url>] [--timeout <sec>]`
  - QR + SAS + status always printed to `stderr`; secret printed to `stdout` (no trailing newline when piped; TTY warning / clip option when interactive).
- `passage pair [--classic] [--no-reencrypt] [--no-push] [--relay <url>]`
  - Auto-detects Flow A (local store exists) vs Flow B (unconfigured desktop).
- `passage otp <entry>` & `passage recipients [ls|add|rm|check]` & `passage completions <shell>`.

---

## 5. Apple App (`PassageKit` + `App/`)

- **`PassageKit/Sources/RemoteTransfer/`:** Swift 6 strict-concurrency library implementing QR URI parsing, `SHA256(pk_cli)` verification, `CryptoKit.HPKE` `mode_psk` with `.XWingMLKEM768X25519`, `cli_meta` ChaCha20Poly1305 decryption, and `URLSession` relay client.
- **`StoreModel.reencryptAll(using:)` & `addExternalRecipient(_:comment:)`:** Decrypts and re-encrypts all readable `.age` entries in a single Face ID unlock session, self-approves the newly paired recipient, commits, and syncs.
- **Universal Links + UI:**
  - `applinks:passage.convexio.de` in `Passage.entitlements` and `Passage-macOS.entitlements`; `passage://` URL scheme in `Passage-Info.plist`.
  - `.onOpenURL` in `PassageApp.swift` + scan support in `QRScannerView.swift`.
  - `RemoteSendView` (for `ask`: shows SAS, pre-filtered entry picker, field/OTP selector, explicit Face ID + Send, Cancel notification).
  - `PairDeviceView` (for `pair`: handles both Flow A and Flow B cleanly with SAS verification and progress indicator).
  - Update `docs/privacy.md` to document opt-in E2EE relay behavior transparently.

---

## 6. Infrastructure & Release Pipeline (`convexio/homebrew-tap`)

- **Relay hosting (`passage.convexio.de`):**
  - DNS `passage.convexio.de` (A/AAAA) + TLS certificate + Gateway route with long-poll timeout support.
  - Stateless `passage-relay` container image built from `Dockerfile.relay` and published to a private OCI registry, running non-root (`65532:65532`), read-only rootfs, dropped capabilities, `25m` CPU / `64Mi` RAM.
- **CI & Distribution:**
  - CI pipelines for Swift (`PassageKit` + iOS/macOS builds), Rust (`clippy` + workspace tests), and OCI relay publishing.
  - GitHub Actions release workflow on `cli-v*` tags building static binaries for Linux (`x86_64`/`aarch64` musl), macOS (`arm64`/`x86_64`), and Windows (`x86_64`/`aarch64`), publishing GitHub Releases + `SHA256SUMS`, and auto-updating `github.com/convexio/homebrew-tap/Formula/passage.rb`.
