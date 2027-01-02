# Changelog

All notable changes to the Passage CLI, Linux passkey services, and packages are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and CLI releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) under `cli-vX.Y.Z` tags.

## [0.4.0] - 2027-01-02

### Added
- **Linux desktop passkeys (GNOME, Trivalent, Chrome, `secureblue` / Fedora Atomic)** synced through the same `age`-encrypted git store as Passage on iPhone, iPad, and Mac (`passkeys/<rp>/<user>.age`, KeePassXC-compatible `KPEX_PASSKEY_*` ES256 format, AAGUID `5a64e0d8-8b2a-4b8c-9b6e-6e1c0f7a2f11`):
  - **Virtual FIDO2/CTAP2 over `/dev/uhid` (`passage fido daemon` + `passage-uhid-broker`):** Works out of the box with **extensionless Trivalent** (`Block Extensions = ON`), Chrome, Firefox, and `ssh -sk` under SELinux Enforcing. Splits privilege into a locked-down root broker that hardcodes only the 34-byte FIDO Alliance (`0xF1D0`) HID descriptor and an unprivileged user daemon with GNOME Polkit (`fprintd` / password) user verification.
  - **Native Messaging + pure-JS MV3 extension (`passage agent`, `passage-nmh`, `browser-ext/`, `passage browser install`):** Provides `authenticatorAttachment: "platform"`, Conditional UI, and WebAuthn Signal APIs (`signalUnknownCredential`, `signalAllAcceptedCredentials`, `signalCurrentUserDetails`) with zero WASM/JIT.
  - **`credentialsd` / XDG Credentials Portal D-Bus backend (`passage agent --dbus`):** Exports `org.freedesktop.handler.portal.experimental.Credential` and `org.freedesktop.portal.experimental.Credential` on `/org/freedesktop/portal/desktop`.
  - **Passkey CLI subcommands:** `passage passkey ls`, `passage passkey index`, `passage fido daemon`, `passage fido install`, `passage agent [--dbus]`, and `passage browser install --trivalent|--chrome|--chromium|--flatpak`.
- **Zero-dependency native Linux packages (`.rpm`, `.deb`, `.pkg.tar.zst`):** Built with `nfpm` for `x86_64` and `aarch64` alongside the `.tar.xz` archives, bundling `passage`, `passage-uhid-broker`, `passage-nmh`, `modules-load.d/passage-uhid.conf`, systemd system/user units, `80-passage.preset`, GNOME Polkit policy, D-Bus/portal descriptors, `browser-ext/`, shell completions, and manpages — ready for `run0 rpm-ostree install` on `secureblue` / Fedora Atomic.
- **Linux passkeys documentation & layering:** Added the [Linux Passkeys Guide](https://convexio.github.io/passage/linux-passkeys/) (`docs/linux-passkeys.md`) and an example bootc `Containerfile` at `cli/packaging/linux/Containerfile.secureblue`.

## [0.3.1] - 2026-12-25

### Added
- Dynamic shell completions for store profiles and encrypted entry paths (`bash`, `zsh`, `fish`).

### Changed
- Aligned Rust workspace with Rust 2024 edition (`rust-version = 1.100`).

## [0.3.0] - 2026-12-15

### Added
- Multi-store profile support (`passage stores`) with per-store `identities_file` resolution.
- Post-quantum TLS (`X25519MLKEM768`) preference in `reqwest` / `rustls` for relay traffic.

## [0.2.0] - 2026-12-10

### Added
- `passage audit` for offline password hygiene checks (reused/weak passwords, missing 2FA, `.age-recipients` health) plus opt-in padded Have I Been Pwned k-anonymity breach checks (`--breach` / `--offline`).
- `passage recipients revoke <key>` to offboard a key, re-encrypt affected entries, and list secrets to rotate.

## [0.1.0] - 2026-11-29

### Added
- Initial cross-platform Rust `passage` CLI (`linux` / `macos` / `windows`) with native `age` 1.3 post-quantum & hardware-key support (`age1pq1…`, `age1tag1…`, `age1tagpq1…`, `age-plugin-yubikey`, `age-plugin-se`, `age-plugin-tpm`).
- Unauthenticated one-time QR secret transfer (`passage ask`) and two-way post-quantum QR device pairing (`passage pair`) with Passage on iPhone, iPad, and Mac.
- Self-hostable `passage-relay` binary and distroless container image.
