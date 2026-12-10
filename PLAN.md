# Passage — Design, Protocol & Roadmap

A native iOS, iPadOS, and macOS client — plus a cross-platform Rust CLI (`linux` / `macos` / `windows`) and stateless post-quantum E2EE relay — for [passage](https://github.com/FiloSottile/passage), the [pass](https://www.passwordstore.org/) layout with [age](https://age-encryption.org) encryption.

This document is the single source of truth for Passage's Apple app architecture, Rust CLI, remote transfer & pairing protocol, credential hygiene & leakage checking, distribution, and product roadmap.

---

## 1. Strategic Positioning & Scope

Passage is developed and published by **Convexio GmbH** as a **free, MIT-licensed open-source** CLI/relay and free App Store app (`de.convexio.passage`).

### Role in Convexio's Portfolio
1. **Cryptographic & Engineering Credibility:** Demonstrates Convexio's sovereign, post-quantum cryptography engineering (pure-Swift & pure-Rust `age 1.3` with `ML-KEM-768` + `X25519` / X-Wing, 147/147 C2SP/CCTV vectors, Secure Enclave & YubiKey hardware keys, zero-telemetry design) for regulated German/EU enterprise customers (DORA, NIS2, KRITIS, ISO/IEC 27001).
2. **Reusable Human-in-the-Loop Approval Primitive:** `passage ask` (`passage-protocol` ↔ `RemoteTransfer`) implements Face ID–approved, MITM-immune, PQ-E2EE one-time secret delivery from an engineer's phone to an untrusted host. This directly serves as the foundation for **Obsigio**'s planned mobile approval workflow (`obsigio broker` human-in-the-loop approvals) and pairs cleanly with **Seponio** for zero-disk passphrase / recovery-key custody.
3. **Internal & Enterprise Credential Hygiene:** Local + air-gap-capable auditing (`passage audit`, recipient reviews, key revocation) supports **ISO/IEC 27001 Annex A.5.17 (Authentication Information)** and **A.5.18 (Access Rights)** without introducing any SaaS backend or telemetry.

### Explicit Non-Goals
- **No Convexio-hosted password sync SaaS, user accounts, or paid B2C consumer tier** — git/Files storage with zero developer servers is Passage's differentiator and keeps operational/GDPR/DORA scope minimal.
- **No custom breach-intelligence backend or PSI/OPRF server** — opt-in HIBP k-anonymity + optional offline/self-hosted datasets provide the security value with zero recurring infrastructure cost.
- **No Android app** unless enterprise mobile approvals for Obsigio later create concrete customer demand.

---

## 2. Repository Layout & Lessons from `passforios`

### Workspace Layout

```text
convexio/passage/
├── PassageKit/                     # SwiftPM package (all Apple non-UI logic; `swift test` on macOS)
│   ├── Sources/
│   │   ├── AgeCrypto/              # age v1/1.3 in pure Swift on CryptoKit (X25519, X-Wing, scrypt, tag, piv-p256)
│   │   ├── KeyStore/               # Secure Enclave/keychain identities, SecAccessControl, unlock sessions
│   │   ├── PassStore/              # Store tree, .age-recipients resolution, entry parser, OTP, passkeys, generator, Files backend
│   │   ├── GitSync/                # libgit2 v1.9.2 actor + swift-nio-ssh transport: clone/fetch/merge/commit/push, conflicts
│   │   ├── GitHubKit/              # GitHub App device flow, repo picker, per-store SE deploy keys
│   │   └── RemoteTransfer/         # QR URI + X-Wing/PSK E2EE + relay client (interop with `passage-protocol`)
│   ├── Tests/                      # Unit tests, 147 C2SP/CCTV vectors, py_webauthn, shared Rust interop vectors
│   └── Vendor/libgit2/             # Vendored upstream libgit2 v1.9.2 submodule
├── App/                            # SwiftUI app (iOS, iPadOS, macOS), GitHub connect, YubiKey, RemoteTransferSheet
├── AutoFill/                       # ASCredentialProviderViewController extension (passwords, OTP, passkeys, text insertion)
├── Controls/                       # WidgetKit Control Center extension (`de.convexio.passage.controls`)
├── Shared/                         # AppModel, AutoFillStore, CredentialPickerView, App Intents, SecurePasteboard
├── cli/                            # Rust Cargo workspace (Rust 1.80+)
│   └── crates/
│       ├── passage-age/            # Pure-Rust age v1 + 1.3 + C2SP age-plugin v1 stdio client
│       ├── passage-protocol/       # Transport-agnostic PQ-E2EE wire protocol (`ask` + `pair`)
│       ├── passage-cli/            # `passage` drop-in CLI (`init`, `ask`, `pair`, `otp`, `recipients`, `audit`)
│       └── passage-relay/          # Stateless Axum HTTPS relay + AASA + `/r` landing page
├── Dockerfile.relay                # Multi-stage distroless/scratch container image for `passage-relay`
├── .forgejo/workflows/             # CI (`check.yaml`), relay OCI (`relay.yaml`), headless TestFlight (`testflight.yaml`)
├── docs/                           # GitHub Pages site (`privacy.md`, `support.md`)
└── PLAN.md                         # This document
```

### Platform & Tooling
- **Apple targets:** Minimum **iOS 26 / macOS 26 SDK** (Xcode 27), required for CryptoKit ML-KEM-768, X-Wing, and Secure Enclave ML-KEM keys. Swift 6 strict concurrency, SwiftUI only (Liquid Glass), `@Observable`, async/await.
- **Rust CLI & relay:** Rust 1.80+, static cross-platform builds for Linux (`x86_64`/`aarch64` musl), macOS (`arm64`/`x86_64`), and Windows (`x86_64`/`aarch64`).
- **Minimal dependencies:** On Apple, libgit2 v1.9.2 (vendored submodule), `swift-nio-ssh`, and `yubikit-swift` 1.4.0; age, Bech32, scrypt, TOTP, entry parser, and EFF wordlists are first-party.

### Lessons from `passforios`

The Apple reference baseline was [mssun/passforios](https://github.com/mssun/passforios) (commit `cb836aa`). Passage preserves its file-format compatibility while replacing its architecture and security model:

| Area | `passforios` | Passage |
| --- | --- | --- |
| Crypto | `gopenpgp` via gomobile + ObjectivePGP fallback | Pure-Swift age v1/1.3 on CryptoKit (and pure-Rust `passage-age` in CLI) |
| Keys | Armored private keys & passphrases as plain keychain strings; "remember forever" | Default key generated in Secure Enclave (`biometryCurrentSet`); imported keys wrapped with SE + time-limited unlock sessions |
| Recipients | Single `.gpg-id` with fallback to loaded key | Full `.age-recipients` semantics: nearest file walking up the tree, multiple mixed recipients |
| Git | Unmaintained ObjectiveGit; no conflict UI (hard reset only) | Vendored libgit2 v1.9.2 behind a Swift actor + `swift-nio-ssh`; non-destructive conflict handling |
| UI | UIKit storyboards, singletons, semaphore prompts | SwiftUI, Swift 6 strict concurrency, `@Observable`, async/await |
| Index | Core Data rebuilt on pull (`fatalError` on load failure) | Cheap in-memory tree snapshot from filesystem; no persistent secret store |
| AutoFill | Passwords only, lazy single-entry registration, substring match | Bulk `ASCredentialIdentityStore` registration, domain-label matching, OTP, passkeys, text insertion |
| App lock | Plaintext passcode compared with `==` | OS-enforced Keychain `SecAccessControl` |
| Clipboard | Background task with `endBackgroundTask(.invalid)` bug | `UIPasteboard` `.localOnly` + `.expirationDate` + `org.nspasteboard.ConcealedType` |
| Shortcuts | Legacy SiriKit intent | App Intents + Control Center `ControlWidget` |

---

## 3. Cryptography (`AgeCrypto` & `passage-age`)

Both `PassageKit/Sources/AgeCrypto` (pure Swift on CryptoKit) and `cli/crates/passage-age` (pure Rust) implement [C2SP age](https://github.com/C2SP/C2SP/blob/main/age.md) v1 and v1.3.

### Format & Spec Rules
- **Header:** Version line, stanzas wrapped at 64 columns, HMAC-SHA256 header MAC with HKDF-derived key.
- **Payload:** 16-byte nonce, HKDF payload key, STREAM construction with ChaCha20-Poly1305 over 64 KiB chunks with final-chunk flag.
- **Armor:** ASCII armor (`-----BEGIN AGE ENCRYPTED FILE-----`) accepted on read; binary on write (matching `passage`).
- **Mandatory spec checks:** Verify body length before decrypting (prevents partitioning oracles); `scrypt` stanza must be the sole stanza; never mix post-quantum and classic recipients in one file (warn and match store mode).
- **HPKE:** CryptoKit HPKE covers DHKEM(P-256) and X-Wing; the hybrid ML-KEM-768+P-256 combiner adapts `HPKE.swift` and `Bech32.swift` from [age-plugin-se](https://github.com/remko/age-plugin-se) (MIT) with attribution.

### Supported Recipient & Identity Types

| Type | Encoding | Apple App (R/W) | Rust CLI (R/W) | Notes |
| --- | --- | --- | --- | --- |
| X25519 | `age1…` / `AGE-SECRET-KEY-1…` | ✓ / ✓ | ✓ / ✓ | Classic desktop key |
| X-Wing (PQ) | `age1pq1…` / `AGE-SECRET-KEY-PQ-1…` | ✓ / ✓ | ✓ / ✓ | HPKE `MLKEM768-X25519` (default for new stores) |
| `p256tag` | `age1tag1…` | ✓ (SE) / ✓ | plugin / ✓ native | Hardware recipient; zero plugin needed to encrypt |
| `mlkem768p256tag` | `age1tagpq1…` | ✓ (SE) / ✓ | plugin / ✓ native | Post-quantum Secure Enclave recipient (Apple default) |
| `piv-p256` | `age1yubikey1…`, `age1se1…` | ✓ (YubiKey) / ✓ | plugin / ✓ native | `age-plugin-yubikey` & `age-plugin-se` compatible |
| `ssh-ed25519` / `ssh-rsa` | `ssh-…` lines | — / ✓ | ✓ / ✓ | Native encrypt on Apple; full R/W in CLI |
| `scrypt` | passphrase | ✓ (import) / — | ✓ / ✓ | Passphrase-protected identities file import on Apple |
| Other `age-plugin-*` | `age1<name>1…` | ✗ (read-only) | ✓ / ✓ (stdio v1) | CLI implements full C2SP `age-plugin` v1 stdio protocol (`se`, `tpm`, `yubikey`, custom plugins, unlock agents, `/dev/tty` / Windows console callbacks) |

### Verification
- All **147 test vectors** from [C2SP/CCTV/age/testdata](https://github.com/C2SP/CCTV/tree/main/age) pass in both Swift (`swift test`) and Rust (`cargo test`).
- Bidirectional live interop with upstream `age` 1.3+ (`-pq`, `-r age1tag…`, `-r age1tagpq…`, SSH keys) and multi-recipient fixtures.

---

## 4. Identities, Device Security & Hardening (`KeyStore`)

- **Default Apple identity (Secure Enclave):** Generates both a P-256 and an ML-KEM-768 Secure Enclave key (`age1tagpq1…` default, `age1tag1…` fallback for classic stores). Private keys never leave the Secure Enclave.
  - Access control: `[.privateKeyUsage, .biometryCurrentSet]` (with `.userPresence` option), stored as `dataRepresentation` in the shared keychain access group with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. Enrolling a new Face ID/Touch ID appearance invalidates the key.
  - **Mandatory recovery:** Onboarding requires at least one recipient besides the device key, and a recipient health check flags any folder where this device is the sole recipient.
- **Imported software identities:** Paste, file, or VisionKit QR scan (`AGE-SECRET-KEY-1…`, `AGE-SECRET-KEY-PQ-1…`, `identities`, or scrypt-encrypted identities). Stored in keychain with biometric access control (`ThisDeviceOnly`) and wrapped with the Secure Enclave key (ECIES).
- **YubiKey (NFC / USB-C):** Uses `yubikit-swift` 1.4.0 to read P-256 keys from retired PIV slots (82–95, matching `age-plugin-yubikey`), storing serial, slot, public key, and PIN policy. Prompts for PIN before the NFC sheet, performs PIN + ECDH in one tap, and only activates when no Face ID key can decrypt the entry. (Not available in AutoFill: CoreNFC is disallowed in extensions.)
- **Unlock sessions:** `LAContext` with configurable reuse window ("Every Time", 1 min, 5 min, until locked); invalidated immediately on backgrounding or device lock. Plaintext and unwrapped file keys are never cached to disk and are zeroed best-effort in memory.
- **OS hardening:**
  - App Group files use `NSFileProtectionComplete`; git working tree uses `completeUntilFirstUserAuthentication` for background fetch (files are ciphertext).
  - Privacy cover in app switcher; `.privacySensitive()` and blur on `sceneCaptureState` recording/mirroring.
  - Clipboard writes use `.localOnly: true`, `.expirationDate` (default 30 s), and `org.nspasteboard.ConcealedType`.
  - No Spotlight indexing, no `NSUserActivity` with entry names, no lock-screen secret widgets, no analytics, no favicon fetching, no third-party telemetry SDKs (`PrivacyInfo.xcprivacy`).

---

## 5. Store Model, Git Sync & GitHub Integration (`PassStore`, `GitSync`, `GitHubKit`)

### Store & Entry Format (`PassStore`)
- Follows `passage` conventions: `**/*.age` entries and `.age-recipients` in any directory (`#` comments and blank lines allowed); nearest `.age-recipients` walking up the tree governs writes.
- Entry parser (`Entry.swift`, pass-compatible): line 1 is the password (or `otpauth://` for OTP-only entries); remaining lines are `key: value` fields including `|`/`>` multiline blocks, `username`/`login`/`user`, `url`, and `otpauth://` / `otp_*` fields.
- TOTP/HOTP implemented directly on CryptoKit HMAC (HOTP counter increment re-encrypts and commits).
- Writes encrypt atomically to all resolved recipients and commit with pass-style messages; moving/renaming across differing `.age-recipients` re-encrypts automatically.
- **Dual storage backends (`StoreBackend`):**
  1. **Git:** Cloned into the App Group container via `GitSync`.
  2. **Files folder:** Security-scoped bookmark in the App Group (iCloud Drive, Working Copy, Syncthing, etc.), watched with `NSFilePresenter`/`NSFileCoordinator` with on-demand `.icloud` placeholder downloads.

### Git Sync (`GitSync`)
- Swift `actor` wrapping vendored **libgit2 v1.9.2** (Secure Transport HTTPS, `sha1dc`, bundled zlib/pcre, no OpenSSL/libssh2).
- **SSH transport:** Custom libgit2 smart subtransport over Apple's **`swift-nio-ssh`** supporting Ed25519 and Secure Enclave P-256 client keys, with TOFU `known_hosts` verification and an editable Known Hosts list.
- **Conflict safety:** Never forces a hard reset or loses data. On merge conflict, remote keeps the original path while local becomes `name (conflict YYYY-MM-DD HHmm).age` with a clear alert; `.age-recipients` conflicts always require explicit review.
- **Sync triggers:** Pull-to-refresh, foreground auto-sync, `BGAppRefreshTask` (cheap remote-head check via `git ls-remote` before fetching), and App Intents / Control Center.

### Effortless GitHub Setup (`GitHubKit`)
- Uses the public GitHub App **`passage-for-ios`** with OAuth **Device Flow** (`ASWebAuthenticationSession`, ephemeral cache-less `URLSession`, no client secret).
- Short-lived setup token is kept strictly in memory and dropped immediately after setup:
  1. Lists installation repositories, probes for `.age-recipients`, and warns prominently on public repos.
  2. Generates a per-store Secure Enclave SSH key (`ecdsa-sha2-nistp256`) and registers it as a single-repo deploy key (`"Passage on <device>"`).
  3. Clones over SSH with pinned GitHub host keys and drops the OAuth token. ("Close Store" can optionally remove the deploy key on re-auth.)
- **Adding the device / starting from phone:**
  - Existing store: commits the matching device recipient (`age1tag…` or `age1tagpq…`) to `.age-recipients`, shows live readability progress (`"12 of 40 entries readable"`) by checking stanza tags without Face ID, and guides `git pull && passage reencrypt && git push` (or one-step `passage pair`).
  - Empty store ("Set Up This Store"): generates a software recovery identity (PQ default), displays it once (QR, text, copy with expiry, Save to Files, Print), requires confirming the last 6 characters, writes `.age-recipients` (device + recovery) + README, commits, and pushes without storing the recovery key.

---

## 6. Apple App UI, AutoFill, Passkeys & System Integration

- **SwiftUI App (`App/`):** `NavigationSplitView` sidebar/detail layout, `.searchable` fuzzy search with scopes, masked tap-to-reveal password + long-press copy, live `TimelineView` TOTP countdown ring, generator presets (random + EFF passphrases), strength meter, "Encrypted to" recipient chips, recipient health checks, Dynamic Type, VoiceOver, and string catalogs.
- **AutoFill (`de.convexio.passage.autofill`):**
  - Bulk-populates `ASCredentialIdentityStore` from `AutoFillIndex` (contains paths, domains, usernames, `hasOTP`, and public passkey identifiers — **never passwords**). Guessed from paths, refined on decrypt, or populated in one Face ID via *Settings › Prepare AutoFill*.
  - `provideCredentialWithoutUserInteraction` always returns `userInteractionRequired` so every decrypt requires biometrics.
  - Supports passwords, one-time codes (iOS 18+), label-boundary domain matching, and arbitrary text insertion.
- **App Intents & Controls (`de.convexio.passage.controls`):**
  - App Intents: Sync Passwords (background), Copy Password / Copy One-Time Code (foreground, `.requiresLocalDeviceAuthentication`), Open Password, Search Passwords (`PasswordEntity`), and App Shortcuts.
  - Control Center `ControlWidget` buttons for Sync and Search.
- **Passkeys:**
  - Stored as standard age-encrypted entries under `passkeys/<rp id>/<user>` using KeePassXC-compatible attributes (`KPEX_PASSKEY_*` + PKCS#8 ES256 PEM in `key: |`) for cross-platform portability with Linux and KeePassXC.
  - Sign-in and registration (commit + push directly from AutoFill extension, serialized across app & extensions via `flock` on `.git/passage.lock` in `ProcessLock`).
  - Hybrid cross-device QR (`FIDO:/…`) delegates to iOS Camera app; verified against `py_webauthn` in `swift test` and live on `webauthn.io`.

---

## 7. Rust CLI (`passage-cli`)

Native, cross-platform drop-in replacement for [FiloSottile/passage](https://github.com/FiloSottile/passage) supporting all standard commands and environment variables, plus:

- `passage init [--classic] [--no-git] [--recovery]` — initializes `~/.passage/store` with post-quantum `age1pq1…` by default.
- `passage ask [query] [--otp] [-f|--field <name>] [-c|--clip] [-p|--print] [--qr-ascii] [--relay <url>] [--timeout <sec>]` — requests a single Face ID–approved secret or TOTP from Passage on iPhone/Mac onto an unconfigured or untrusted host. QR, SAS, and status always print to `stderr`; secret prints to `stdout` (no trailing newline when piped).
- `passage pair [--classic] [--no-reencrypt] [--no-push] [--relay <url>]` — two-way QR onboarding (auto-detects Flow A: desktop has store → add phone recipient; Flow B: unconfigured desktop → phone adds desktop, re-encrypts, and pushes).
- `passage otp <entry>` — generates TOTP/HOTP codes natively.
- `passage recipients [ls|add|rm|check|revoke]` — inspect, manage, health-check, and revoke `.age-recipients` across the store with an automatic rotation manifest for offboarding.
- `passage audit [...]` — local + opt-in breach/hygiene audit (§9).
- `passage completions <shell>` — shell completions.

Distribution via GitHub Releases (`cli-v*` tags, static binaries + `SHA256SUMS`) and `brew install convexio/tap/passage` (`github.com/convexio/homebrew-tap`).

---

## 8. Remote Transfer & Pairing Protocol (`passage-protocol` ↔ `RemoteTransfer` & `passage-relay`)

### Threat Model
- **Active TLS interception:** Corporate MITM proxies may inspect outer TLS on either end; outer TLS is strictly proxy-traversal transport.
- **Untrusted / malicious relay:** Sees only opaque bytes — never plaintext secrets, entry queries, hostnames, git URLs, or key swaps.
- **Untrusted host isolation (`ask`):** No `.age` private key, git credential, or store listing ever touches the host; only one explicitly approved secret is released after Face ID + tap.
- **Post-quantum confidentiality:** X-Wing (`ML-KEM-768 + X25519`) prevents harvest-now-decrypt-later attacks.

### Cryptographic Primitives (Exact Interop: Rust `passage-protocol` ↔ Apple CryptoKit `RemoteTransfer`)
- **KEM:** X-Wing (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem`, HPKE KEM ID `0x647a`): `pk_cli` = 1,216 B, `enc` = 1,120 B, 32 B seed → `SHAKE256(seed)` → `(d[32], z[32], sk_X[32])`.
- **HPKE Ciphersuite:** `KEM = X-Wing (0x647a)`, `KDF = HKDF-SHA256 (0x0001)`, `AEAD = ChaCha20Poly1305 (0x0003)`.
- **App → CLI Envelope (`HPKE Mode PSK`, `mode_psk = 0x02`, RFC 9180 §5.1.2):**
  - `recipient_pk = pk_cli` (verified against `fp = SHA256(pk_cli)` from QR!)
  - `psk = qr.psk` (16 B random secret carried exclusively in QR `#fragment`, never sent to relay)
  - `psk_id = "passage-remote-v1"`
  - `info = "passage-remote-v1-reply" || sid[16] || fp[32]`
  - `aad = [version(1)] || [mode(1)] || sid[16] || fp[32]`
  - Wire blob: `enc[1120] || ciphertext`
- **CLI → App Metadata Envelope (`cli_meta`, optional):**
  - `meta_key = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-meta" || fp)[0..32]`
  - `meta_nonce = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-meta-nonce" || fp)[0..12]`
  - AEAD: `ChaCha20Poly1305(meta_key, meta_nonce, cli_meta_json, aad: [version, mode] || sid || fp)`
- **Relay Auth Tokens:**
  - `wtok = HKDF-SHA256(ikm: psk, salt: sid, info: "passage-remote-v1-write-token")[0..32]`, CLI registers `wtok_hash = SHA256(wtok)` (single-use write auth)
  - `rtok = 32 random bytes`, CLI registers `rtok_hash = SHA256(rtok)` (`Authorization: Bearer <b64u(rtok)>` for polling)
- **Human Verification Code (SAS):**
  - `SHA256("passage-remote-v1-sas" || sid || fp || psk)` → 6 Crockford Base32 chars (`XXX-XXX`, 30 bits), displayed on both CLI and Apple sheet.

### QR Code URL & Binary Payload
- Default relay: `https://passage.convexio.de/r#<base64url_nopad(binary_payload)>`
- Custom `--relay`: `passage://r#<base64url_nopad(binary_payload)>`
- All sensitive material lives exclusively in `#fragment` (never sent over HTTP per RFC 3986).

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 B | `version` | `0x01` |
| 1 | 1 B | `mode` | `0x01` = `ask`, `0x02` = `pair` |
| 2 | 16 B | `sid` | Random 128-bit session ID |
| 18 | 32 B | `fp` | `SHA256(pk_cli)` (pins X-Wing public key) |
| 50 | 16 B | `psk` | Random 128-bit pre-shared key |
| 66 | 1 B | `flags` | Bit 0: `has_relay`, Bit 1: `has_query`, Bit 2: `want_otp`, Bit 3: `has_field` |
| 67+ | var | TLV fields | `has_relay`: `u16_be len` + URL; `has_query`: `u16_be len` + query (≤ 128 B); `has_field`: `u16_be len` + field (≤ 64 B) |

Fixed overhead = 67 B (90 base64url chars) → ~120 chars → QR Version 6 (41×41), rendered in 23 terminal lines with UTF-8 half-blocks (`▀▄█ `).

### Stateless Relay HTTP API (`passage-relay`)
- `GET /healthz` → `200 OK` (`ok`)
- `GET /.well-known/apple-app-site-association` → `200 OK` (`applinks` for `Q28WZY8P75.de.convexio.passage`, path `/r`)
- `GET /r` → `200 OK` (minimal fallback landing page; never sees `#fragment`)
- `POST /v1/sessions` (≤ 16 KiB): registers `{ sid, pk_cli, wtok_hash, rtok_hash, cli_meta }` in memory with `TTL = 120s`, strict session cap (default 4,096), per-IP token-bucket rate limit → `201 Created`.
- `GET /v1/sessions/{sid}` → `200 OK` `{ pk_cli, cli_meta }` (`404` unknown/expired, `409` already replied).
- `POST /v1/sessions/{sid}/reply` (`Bearer <wtok>`, ≤ 16 KiB): constant-time `SHA256(wtok) == wtok_hash`, rejects duplicate writes (`409`), wakes long-poll → `204 No Content`.
- `GET /v1/sessions/{sid}/reply?wait=25` (`Bearer <rtok>`): constant-time `SHA256(rtok) == rtok_hash`, long-polls up to 25 s (proxy-safe; `204` on poll timeout), returns `200 OK` `{ reply }` and **immediately deletes and zeroes** the session from memory.

### Encrypted JSON Payloads
- **`cli_meta` (`pair`):** `{ hostname, has_store, store_mode, git_remote, candidate_pq, candidate_classic }`
- **`reply` (`ask`):** `{ status: "ok", secret, kind, entry }` or `{ status: "cancelled" }`
- **`reply` (`pair`):**
  - Flow A (`add_phone_recipient`): `{ status: "ok", action: "add_phone_recipient", device_name, recipient, recipient_pq, recipient_classic }`
  - Flow B (`added_to_phone_store`): `{ status: "ok", action: "added_to_phone_store", device_name, store_mode, git_remote, branch, reencrypted }`

### Relay Hosting (`passage.convexio.de`)
- Built from `Dockerfile.relay` as a static distroless image, non-root (`65532:65532`), read-only rootfs, dropped capabilities, `25m` CPU / `64Mi` RAM, completely stateless, self-hostable via `--relay`.

---

## 9. Security Audit & Credential Leakage Checking (v1.1 Design)

To preserve Passage's zero-telemetry, zero-account, air-gap-capable posture, credential auditing uses a **tiered, strictly opt-in** design shared conceptually between `passage-cli` and `PassageKit`:

### Tier 1 — Local Hygiene Audit (Default, 100% Offline)
Runs entirely on-device / locally in memory with **zero network traffic**:
- **Reused passwords:** Computes `SHA-256(entry.password)` in memory across decrypted entries and flags shared clusters. Password hashes are **never** written to `AutoFillIndex` or disk.
- **Weak passwords:** Local strength estimation (`zxcvbn`-style scoring + small bundled top-10k common-password list).
- **Missing 2FA / passkey hints:** Flags password entries with `otp == nil` and no corresponding passkey entry.
- **Recipient & key hygiene:** Flags single-recipient folders (no recovery key), mixed classic/PQ recipient sets, and entries unreadable by current identities.

### Tier 2 — Opt-In Breach Checking (HIBP k-Anonymity & Offline Datasets)
Never runs automatically in the background; triggered only by explicit user action:
- **Online k-Anonymity (`api.pwnedpasswords.com/range/{5-hex}`):**
  - Computes `SHA-1(entry.password)` locally (Apple `CryptoKit.Insecure.SHA1` / Rust `sha1`).
  - Sends **only the first 5 hex characters** (20 bits) and matches the returned suffixes + breach counts locally.
  - **Privacy hardening:**
    - Always sends `Add-Padding: true` to normalize response sizes against traffic analysis.
    - Deduplicates prefixes across the store before querying (hides password reuse multiplicity) and shuffles request order.
    - For single-entry checks, mixes in a small batch of random dummy prefixes in parallel.
    - Skips entries where `password == nil` (OTP-only entries, passkeys, raw keys).
- **Self-hosted & Air-Gapped Modes (CLI + optional setting):**
  - `--hibp-url <url>`: point queries at an internal/self-hosted HIBP range mirror (paralleling `--relay`).
  - `--offline <path>`: check locally against a downloaded HIBP SHA-1 hash dump or Bloom/Xor filter with zero network calls.

### Passage-Specific UX Constraints
- **Per-file `.age` decryption:** Unlike SQLite-vault managers, Passage decrypts one `.age` file per entry.
  - **Single-entry check** in `EntryView` / `EntryEditorView` is essentially free (the entry is already decrypted in memory).
  - **Full-store audit** runs inside a single unlock session for Secure Enclave / software identities; if entries require a **touch-required YubiKey**, the UI/CLI warns up front and allows skipping hardware-touch entries rather than demanding hundreds of taps.
- **CLI interface:** `passage audit [--breach] [--hibp-url <url>] [--offline <path>] [--json]` — human-readable report by default, structured JSON for automated ISO 27001 / CI hygiene checks.
- **Privacy policy update:** Document in `docs/privacy.md` that `api.pwnedpasswords.com` is only contacted when the user explicitly initiates a breach check and receives only padded 5-character SHA-1 prefixes.

---

## 10. Distribution, Apple Identity & Release Infrastructure

- **Apple Developer Organization:** **Convexio GmbH**, Team ID **`Q28WZY8P75`**.
  - Bundle ID: `de.convexio.passage` (extensions: `de.convexio.passage.autofill`, `de.convexio.passage.controls`).
  - App Group: `group.de.convexio.passage`.
  - Keychain Access Group: `Q28WZY8P75.de.convexio.passage.shared`.
  - Associated Domains: `applinks:passage.convexio.de` + `passage://` custom URL scheme.
- **Release Signing & TestFlight:**
  - Local: `just testflight` / `just upload` using App Store Connect Admin API key `3A599XK56K` (`.p8` outside repo in `~/Sync/iOS`) and Apple Distribution certificate.
  - Headless CI: `.forgejo/workflows/testflight.yaml` (manual `workflow_dispatch` for `ios`, `macos`, or `both` on `macos-arm64`), installing provisioning profiles via `scripts/asc_profiles.py` and archiving via `just testflight-ci` / `just testflight-mac-ci`.
- **App Store Compliance:**
  - Export compliance: uses only standard algorithms (`ITSAppUsesNonExemptEncryption = NO`).
  - Reviewability: onboarding ships a "Try with demo store" option generating a local store + identity so reviewers don't need git or a desktop key.
  - App Privacy label: **Data Not Collected**.
  - Licensing acknowledgements: `age-plugin-se` (MIT), C2SP/CCTV test vectors (CC0), EFF wordlist (CC BY 3.0 US), libgit2 (GPLv2 with linking exception), `swift-nio-ssh` (Apache 2.0), `yubikit-swift` (Apache 2.0).
- **CLI & Relay CI:**
  - `.forgejo/workflows/check.yaml`: scoped Swift (`just test`, `just build`, `just build-mac`) and Rust (`cargo deny`, `cargo clippy`, `cargo test` with `sccache`), plus `ops/ci-kit` secrets scanning and verified-tree reuse.
  - `.forgejo/workflows/relay.yaml`: publishes `passage-relay` OCI image.
  - GitHub Actions release workflow on `cli-v*` tags: cross-compiled binaries + `SHA256SUMS` + automated PR/update to `convexio/homebrew-tap`.

---

## 11. Consolidated Roadmap & Status

### Phase 1 — v1.0 Ship & Stabilize *(Current Priority)*

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Repo skeleton, `PassageKit` package, `justfile`, CI | ✅ Done |
| M1 | `AgeCrypto`: X25519, X-Wing, scrypt, armor, STREAM, `tag`, `piv-p256` + 147 CCTV vectors | ✅ Done |
| M2 | `KeyStore`: SE tagged keys (`p256tag`, `mlkem768p256tag`), imported keys, unlock sessions | 🟡 Code done; final on-device checklist below |
| M3 | Files folder backend (`NSFilePresenter`/`NSFileCoordinator`), tree, search, entry view, copy, TOTP | 🟡 Code done; final on-device checklist below |
| M4 | `GitSync`: vendored libgit2 v1.9.2, HTTPS + `swift-nio-ssh` (SE P-256 & Ed25519), TOFU `known_hosts` | ✅ Done |
| M5 | Writes: create/edit/move/delete, multi-recipient encryption, conflict copies, re-encrypt | ✅ Done |
| G1–G5 | `GitHubKit`: `passage-for-ios` device flow, per-store SE deploy keys, recipient commit, new store + recovery kit, `BGAppRefreshTask` | ✅ Done |
| M6 | AutoFill extension (`de.convexio.passage.autofill`): passwords, OTP, passkeys, text insertion | 🟡 Core verified on device; OTP/Files-folder checks remaining |
| M7 | SSH recipients, App Intents, Shortcuts, Control Center `Controls` extension (`de.convexio.passage.controls`) | ✅ Done |
| M8 | YubiKey via `yubikit-swift` 1.4.0 (NFC & USB-C, `piv-p256`) | 🟡 Built; awaiting physical YubiKey verification |
| CLI & Relay | `passage-age`, `passage-protocol`, `passage-cli` (`init`/`ask`/`pair`/`otp`/`recipients`), `passage-relay`, `RemoteTransfer` + `RemoteTransferSheet` | ✅ Implemented; awaiting first `cli-v1.0.0` release & live `passage.convexio.de` deploy |
| Identity & CI | Migrated Apple Developer identity to Convexio GmbH (`Q28WZY8P75` / `de.convexio.passage`) + headless TestFlight workflow | ✅ Done |
| M9 | Final on-device checklist, hardening review, App Store submission, `cli-v1.0.0` + Homebrew tap + `convexio.de` listing | ⏳ Next |

#### Remaining On-Device Verification Checklist (for M9)
Verified on earlier TestFlight builds: device key + QR, `NSFilePresenter` live refresh, single Face ID on open, AutoFill in Safari & QuickType, Control Center Sync & Search, Passkey registration & sign-in on `webauthn.io` (including push to GitHub & KeePassXC interop), Connect GitHub.

Remaining items to verify on a Convexio-signed TestFlight build (`de.convexio.passage`):
- [ ] `age -r <age1tag…>` / `age -r <age1tagpq…>` opened via "Decrypt a File" (single Face ID).
- [ ] Unlock policy ("Every Time" vs "After 1 Minute") and immediate lock on backgrounding.
- [ ] Unreadable file fails without Face ID prompt; cancelling Face ID shows clean message.
- [ ] Import `AGE-SECRET-KEY-1…` and decrypt with SE-wrapped key; verify `biometryCurrentSet` invalidation on Face ID change.
- [ ] Keys survive an app update under `Q28WZY8P75.de.convexio.passage.shared`; app switcher privacy cover active.
- [ ] Files-folder store (iCloud Drive + Working Copy), evicted `.icloud` download, and AutoFill with a Files-folder store.
- [ ] Clipboard expiry + `.localOnly` (does not leak via Universal Clipboard).
- [ ] TOTP parity with `oathtool`; AutoFill OTP + text insertion; Shortcuts intents.
- [ ] GitHub SSH clone with SE deploy key + non-GitHub SSH TOFU prompt + Known Hosts list.
- [ ] YubiKey 5 over NFC and USB-C (PIN prompt, single tap, retry count, cached PIN until lock).
- [ ] Offline passkey creation ("Saved on this iPhone" → pushed on next sync) and hybrid cross-device passkey QR via Camera app.
- [ ] End-to-end `passage ask` and `passage pair` via live `https://passage.convexio.de`.

### Phase 2 — v1.1: Security Audit & Credential Hygiene *(✅ Done)*
- ✅ Implemented `passage audit` in `cli/crates/passage-cli` (local reused/weak/2FA/recipient checks + opt-in `--breach` HIBP k-anonymity with padding/dedup/shuffle + `--hibp-url` + `--offline` + `--json` + `--fail-on`).
- ✅ Implemented matching audit engine in `PassageKit` (`PasswordStrength`, `BreachChecker`, `StoreAudit` + `StoreAuditTests`), SwiftUI `SecurityAuditView` (reusing single-Face-ID unlock; skips YubiKey-only entries cleanly), and single-entry breach check in `EntryView`.
- ✅ Updated `docs/privacy.md` to document opt-in HIBP prefix queries.

### Phase 3 — v1.2+: Portfolio Synergy & Team Governance *(In Progress / Demand-Driven)*
- ✅ **Team Offboarding & Key Rotation (`passage recipients revoke <key>`):** Removes a departing team member's key across all `.age-recipients` files, re-encrypts only affected entries, supports `--dry-run` / `--no-reencrypt` / `--json`, and emits the exact manifest of previously accessible entries requiring credential rotation (ISO 27001 A.5.18 / DORA evidence).
- **Obsigio Mobile Approval Bridge:** Extend `passage-protocol` / `RemoteTransfer` so Passage iOS/macOS acts as a Secure Enclave–backed mobile approval device for `obsigio broker` (Face ID + SAS approval for agent secret injection, Cedar escalations, and break-glass sessions).
- **Ecosystem Polish:** Bidirectional Credential Exchange (Apple Passwords / KeePassXC import & export), Passkey PRF extension, iOS 26 Signal API polish, and documented integration guides for **Seponio** and **Strataplane**.

---

## 12. Key Technical Constraints & Resolved Notes

- **Mixed PQ and classic recipients:** `age` forbids encrypting one file to both PQ and classic recipients. Passage's Secure Enclave identity holds both P-256 and ML-KEM keys so it can decrypt either, and onboarding/pairing automatically selects `age1tag` or `age1tagpq` to match the store's existing `.age-recipients`.
- **CryptoKit X-Wing interop (resolved):** `CryptoKit.XWingMLKEM768X25519` with `seedRepresentation` matches `age -pq` and Rust `passage-age` across all hybrid CCTV vectors.
- **libgit2 on iOS (resolved):** Vendored upstream `v1.9.2` built via SwiftPM with a custom `swift-nio-ssh` subtransport; avoids unmaintained third-party forks and OpenSSL/libssh2.
- **Non-built-in `age` plugins on iOS:** Third-party desktop plugins (other than `se`, `tag`, `yubikey`) cannot run on iOS; folders requiring them remain read-only with a clear explanation.
- **YubiKey in AutoFill:** CoreNFC is unavailable in iOS app extensions; YubiKey decryption is supported in the main app (NFC & USB-C), while AutoFill uses Face ID / Secure Enclave keys.
