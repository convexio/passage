---
title: Passage
---

# Passage

Passage brings your [passage](https://github.com/FiloSottile/passage) password store to **iPhone, iPad, and Mac**, paired with a native cross-platform Rust CLI (`linux` / `macos` / `windows`). Every entry is a file encrypted with [age](https://age-encryption.org), and the store lives where you choose: a private GitHub repository, any git server, or a folder in Files or iCloud Drive. No accounts, no tracking, no lock-in.

- **Hardware-backed keys:** Secure Enclave keys unlocked with Face ID / Touch ID; YubiKeys (NFC/USB-C) and imported age keys supported too
- **Post-quantum by default:** `age 1.3` (`ML-KEM-768` + `X25519` / `age1tagpq1…`)
- **AutoFill everywhere:** passwords, one-time codes (TOTP/HOTP), and portable passkeys
- **Security Audit:** offline checks for reused/weak passwords, missing 2FA, and `.age-recipients` health, plus opt-in padded Have I Been Pwned k-anonymity breach checks
- **Terminal QR transfer & pairing:** send a single Face ID–approved secret to an untrusted host (`passage ask`) or pair a new computer (`passage pair`) over post-quantum E2EE
- **Open source (MIT):** [github.com/convexio/passage](https://github.com/convexio/passage) · `brew install convexio/tap/passage`

[Support](support/) · [Privacy Policy](privacy/)
