# Notes for App Review

Passage is a native iOS, iPadOS, and macOS client for "passage" password stores (age-encrypted files in a git repository or a Files folder). It requires no account, no subscription, and no server to review.

To review without setup:
1. On the welcome screen, tap "Try Demo Store".
2. Passage creates a key for this device (Face ID/Touch ID/passcode prompt) and a sample store with 16 entries (passwords, one-time codes, and a passkey), encrypted to it.
3. Open an entry (e.g. social/mastodon) to view the password and live one-time code, or open the "More" menu to run "Check for Breach", copy, edit, or create entries.
4. Open the "More" menu in the main toolbar and choose "Security Audit" → "Run Security Audit" to test the on-device hygiene audit (finds weak passwords, missing 2FA hints, and single-recipient folders completely offline, with an optional toggle for Have I Been Pwned k-anonymity prefix checks).

AutoFill: Settings ▸ General ▸ AutoFill & Passwords ▸ enable Passage, then open a login page (for example https://mail.example.com is in the demo store) in Safari.

Optional features that require the reviewer's own infrastructure and can be skipped:
- Connect GitHub: signs in with the GitHub device flow to add a single-repo deploy key to a repository of the user's choice.
- Scan Terminal QR (`passage ask` / `passage pair`): optional post-quantum end-to-end encrypted transfer with the open-source `passage` CLI via a stateless relay (`passage.convexio.de`, never contacted unless the user explicitly scans a terminal QR code).
- YubiKey (NFC / USB-C): only used for decrypting entries encrypted to a YubiKey PIV slot.
- Breach Check (opt-in): only contacts `api.pwnedpasswords.com` when the user explicitly toggles or taps breach checking, sending only padded 5-character SHA-1 prefixes (never passwords or full hashes).

Encryption: the app uses standard encryption (age: X25519, ML-KEM-768, ChaCha20-Poly1305, via Apple CryptoKit) strictly to protect the user's own data; it qualifies for the exemption under Category 5 Part 2 (`ITSAppUsesNonExemptEncryption = NO`).

Camera: only used for scanning QR codes (one-time code setup, age keys, repository addresses, and optional terminal transfer/pairing codes).
