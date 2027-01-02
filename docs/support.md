---
title: Support
permalink: /support/
---

# Passage — Support

Passage is a native iOS, iPadOS, and macOS app — plus a cross-platform Rust CLI — for [passage](https://github.com/FiloSottile/passage) password stores encrypted with [age](https://age-encryption.org).

## Getting started

1. **Try it:** on the welcome screen, choose *Try Demo Store*.
2. **Use your store:** connect a GitHub repository, clone any git repository (HTTPS or SSH), or open a folder in Files or iCloud Drive.
3. **Pair a computer or add this device:** run `passage pair` in your terminal and scan the QR code, or tap *Add This Device as Recipient* and re-encrypt on your computer:

   ```sh
   cd ~/.passage/store && git pull && passage reencrypt && git push
   ```

4. **Start fresh:** connect an empty repository and choose *Set Up This Store*. Keep the recovery key it shows; it's the only way back in if you lose this device.

## CLI & Linux Passkeys (`passage`)

Install on macOS/Linux via Homebrew, or install zero-dependency native Linux packages (`.rpm` for `secureblue` / Fedora Atomic `rpm-ostree install` and `dnf`, `.deb`, `.pkg.tar.zst`) and static archives from [GitHub Releases](https://github.com/convexio/passage/releases):

```sh
brew install convexio/tap/passage
passage init                 # create a post-quantum store in ~/.passage/store
passage pair                 # two-way QR pairing with Passage on iPhone/Mac
passage ask prod/db          # Face ID–approved one-time secret transfer via QR
passage audit                # offline hygiene check (add --breach or --offline <file>)
passage recipients revoke …  # offboard a key, re-encrypt, and list entries to rotate
passage passkey ls           # list synced ES256 passkeys in your store
```

For GNOME, Trivalent, Chrome, and `secureblue` / Fedora Atomic passkey setup (extensionless `/dev/uhid`, Native Messaging + MV3 extension, and `credentialsd` / XDG Credentials Portal D-Bus), see the [Linux Passkeys Guide](/passage/linux-passkeys/).

## AutoFill

Enable Passage in **Settings ▸ General ▸ AutoFill & Passwords** (iOS/iPadOS) or **System Settings ▸ General ▸ AutoFill & Passwords** (macOS). Passwords, one-time codes, and passkeys are offered in Safari and apps.

## Security Audit & Breach Checking

Open **More ▸ Security Audit** to check for reused passwords, weak passwords, missing 2FA/passkeys, and single-recipient folders completely on-device. Breach checking against Have I Been Pwned is strictly opt-in and sends only padded 5-character SHA-1 hash prefixes; your passwords never leave your device.

## Common questions

- **"This device isn't a recipient yet"**: entries are only readable on devices they're encrypted to. Use `passage pair` or see step 3 above.
- **Recipients changed**: someone (or another of your devices) changed `.age-recipients`. Approve it only if you recognize the new recipients.
- **Post-quantum keys** require `passage` CLI or upstream `age` 1.3+ on your other devices.

## Contact

Open an issue at <https://github.com/convexio/passage/issues>. Please never include passwords, keys, or other secrets in an issue.
