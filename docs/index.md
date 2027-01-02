---
title: Passage
---

# Passage

Passage brings your [passage](https://github.com/FiloSottile/passage) password and passkey store to **iPhone, iPad, Mac, and Linux desktops**, paired with a native cross-platform Rust CLI (`linux` / `macos` / `windows`). Every entry is a file encrypted with [age](https://age-encryption.org), and the store lives where you choose: a private GitHub repository, any git server, or a folder in Files or iCloud Drive. No accounts, no tracking, no lock-in.

- **Hardware-backed keys:** Secure Enclave keys unlocked with Face ID / Touch ID; YubiKeys (NFC/USB-C), TPM 2.0 (`age-plugin-tpm`), and imported age keys supported too
- **Post-quantum by default:** `age` 1.3 (`ML-KEM-768` + `X25519` / `age1tagpq1…`)
- **Cross-platform passkeys:** AutoFill on iOS/macOS plus a Linux FIDO2/WebAuthn passkey authenticator for GNOME, Trivalent, Chrome, Firefox, and `secureblue` / Fedora Atomic (including extensionless `/dev/uhid`, pure-JS MV3 Native Messaging, and XDG Credentials Portal D-Bus)
- **Native Linux packages:** Zero-dependency static `.rpm` (`rpm-ostree install` / `dnf`), `.deb`, and `.pkg.tar.zst` packages on [GitHub Releases](https://github.com/convexio/passage/releases)
- **Security Audit:** offline checks for reused/weak passwords, missing 2FA, and `.age-recipients` health, plus opt-in padded Have I Been Pwned k-anonymity breach checks
- **Terminal QR transfer & pairing:** send a single Face ID–approved secret to an untrusted host (`passage ask`) or pair a new computer (`passage pair`) over post-quantum E2EE
- **Open source (MIT):** [github.com/convexio/passage](https://github.com/convexio/passage) · `brew install convexio/tap/passage`

[Linux Passkeys](linux-passkeys/) · [Support](support/) · [Privacy Policy](privacy/)
