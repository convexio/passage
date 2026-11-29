---
title: Privacy Policy
permalink: /privacy/
---

# Passage — Privacy Policy

*Last updated: November 29, 2026*

Passage is a password manager for [passage](https://github.com/FiloSottile/passage) stores. It is built so that its developer never receives your data.

## What Passage collects

Nothing. Passage has no accounts, no analytics, no crash reporting, no advertising and no third-party SDKs.

## Where your data goes

- **Your passwords** stay in your password store: a folder you choose in the Files app, or a git repository you clone. Entries are encrypted with [age](https://age-encryption.org) before they're written. Passage only talks to the git server you configure (for example GitHub), to sync the encrypted files.
- **Your keys** are created in this device's Secure Enclave or stored encrypted in its keychain, and are never synced to iCloud. Imported keys are encrypted to a Secure Enclave key. YubiKey keys never leave the YubiKey.
- **Terminal QR transfer and device pairing** (optional) lets you send a single Face ID–approved secret (`passage ask`) or exchange public keys (`passage pair`) with the `passage` CLI by scanning a QR code. This feature is completely opt-in and **the relay (`passage.convexio.de`) is never contacted unless you explicitly scan or open a terminal QR code**. All payloads are end-to-end encrypted with post-quantum hybrid encryption (X-Wing ML-KEM-768 + X25519 HPKE with a pre-shared key carried only in the QR code's URL `#fragment`, which is never sent to the server). The relay is stateless, keeps encrypted mailboxes only briefly in memory (up to 120 seconds, deleted and zeroed immediately on pickup), writes nothing to disk, and logs no request bodies or user identifiers. You can also point the CLI and app at your own self-hosted relay with `--relay`.
- **GitHub sign-in** (optional) is only used during setup to add a deploy key to the repository you pick. Passage doesn't keep the sign-in token.
- **AutoFill** keeps an index of entry names, websites and usernames on this device so it can suggest logins. It contains no passwords.

## Permissions

- **Face ID / Touch ID** unlocks your keys. Biometric data never leaves the Secure Enclave and Passage never sees it.
- **Camera** (optional) scans QR codes for one-time codes, keys, repository addresses and terminal transfer/pairing codes. Images are not stored or sent anywhere.
- **NFC** (optional) talks to your YubiKey.

## Contact

Questions: open an issue at <https://github.com/convexio/passage/issues>.
