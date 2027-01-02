# Passage

A native **iOS, iPadOS, and macOS** password & passkey manager — paired with a cross-platform **Rust CLI** (`linux` / `macos` / `windows`) and **Linux desktop passkey authenticator** (GNOME, Trivalent, Chrome, `secureblue` / Fedora Atomic) — built on [passage](https://github.com/FiloSottile/passage), the [pass](https://www.passwordstore.org/) directory layout with [age](https://age-encryption.org) encryption.

On Apple devices keys live in the Secure Enclave and sync through git or a local/iCloud folder. The Rust CLI is a drop-in replacement for `FiloSottile/passage` with native `age` 1.3 post-quantum & hardware-key support (`age1pq1…`, `age1tag1…`, `age1tagpq1…`, `age-plugin-yubikey`, `age-plugin-se`, `age-plugin-tpm`), portable WebAuthn ES256 passkeys synced between Apple AutoFill and Linux browsers, unauthenticated one-time QR secret transfer (`passage ask`), and two-way QR device pairing (`passage pair`).

## Installing (CLI & Linux Passkeys)

### `secureblue` / Fedora Atomic (GPG-signed RPM repo — automatic updates)

```sh
run0 curl -fsSL https://dl.passage.convexio.de/passage.repo -o /etc/yum.repos.d/convexio-passage.repo
run0 rpm-ostree install passage
systemctl reboot

# After reboot (uhid and passage-uhid-broker.service start automatically via preset):
systemctl --user enable --now passage-fido.service
```

### Fedora / RHEL, Debian / Ubuntu, Arch Linux

GPG-signed RPM & APT repositories live at `https://dl.passage.convexio.de/` (public key: `passage-packages.asc`), and standalone packages (`.rpm`, `.deb`, `.pkg.tar.zst`) & archives (`.tar.xz`, `.zip`) for `x86_64` and `aarch64` are mirrored on [GitHub Releases](https://github.com/convexio/passage/releases):

```sh
# Fedora / RHEL:
sudo curl -fsSL https://dl.passage.convexio.de/passage.repo -o /etc/yum.repos.d/convexio-passage.repo
sudo dnf install -y passage

# Debian / Ubuntu:
curl -fsSL https://dl.passage.convexio.de/passage-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/convexio-passage.gpg
echo "deb [signed-by=/usr/share/keyrings/convexio-passage.gpg] https://dl.passage.convexio.de/apt stable main" | sudo tee /etc/apt/sources.list.d/convexio-passage.list
sudo apt-get update && sudo apt-get install -y passage

# Arch Linux:
sudo pacman -U ./passage-0.4.0-1-x86_64.pkg.tar.zst
```

### macOS & Linux (Homebrew)

```sh
brew install convexio/tap/passage
```

## Linux Passkeys (GNOME, Trivalent, Chrome, `secureblue`)

Passkeys are stored as standard `age`-encrypted entries (`passkeys/<rp>/<user>.age`, KeePassXC-compatible `KPEX_PASSKEY_*` ES256 format) so credentials created on iPhone/Mac and Linux sync through the same git repository. On Linux, Passage provides three interoperable frontends with GNOME Polkit (`fprintd` / password) user verification:

1. **Extensionless browsers via hardened `/dev/uhid` (`passage fido daemon` + `passage-uhid-broker`):** Virtual FIDO2/CTAP2 authenticator that works out of the box with **Trivalent** (`Block Extensions = ON`), Chrome, Firefox, and `ssh -sk` under SELinux Enforcing. The locked-down root broker hardcodes only the 34-byte FIDO (`0xF1D0`) HID descriptor and has zero access to `$HOME` or secrets.
2. **Native Messaging + pure-JS MV3 extension (`passage agent` + `passage-nmh` + `browser-ext/`):** Adds `authenticatorAttachment: "platform"`, Conditional UI, and WebAuthn Signal APIs with zero WASM/JIT.
3. **`credentialsd` / XDG Credentials Portal D-Bus (`passage agent --dbus`):** Exports `org.freedesktop.handler.portal.experimental.Credential` and `org.freedesktop.portal.experimental.Credential`.

See the full setup, security model, and troubleshooting guide in [docs/linux-passkeys.md](docs/linux-passkeys.md) (also published at [convexio.github.io/passage/linux-passkeys/](https://convexio.github.io/passage/linux-passkeys/)).

### Quick Start

```sh
passage init                       # create a new post-quantum store in ~/.passage/store
passage pair                       # pair this machine with Passage on iPhone/Mac via QR
passage ask prod/db                # fetch a one-time secret on an unconfigured host via QR
passage ask --otp github           # fetch a one-time TOTP code via QR
passage audit                      # offline hygiene audit (add --breach or --offline <hibp.txt>)
passage recipients revoke <key>    # offboard a key, re-encrypt affected entries & list rotations
passage passkey ls                 # list ES256 passkeys stored in the store
passage fido daemon                # virtual FIDO2/CTAP2 authenticator for Linux (Trivalent/Chrome via /dev/uhid)
passage agent --dbus               # passkey agent (Native Messaging socket + XDG Credentials Portal D-Bus)
passage browser install --trivalent --extension-id <id>
```

## Layout

- `PassageKit/`: Swift package holding all Apple non-UI logic, testable with `swift test` on macOS.
  - `AgeCrypto`: age v1/1.3 in pure Swift on CryptoKit (`X25519`, `MLKEM768-X25519`, `scrypt`, `p256tag`, `mlkem768p256tag`, `piv-p256`, ASCII armor). Tested against all [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/age) vectors and the `age` CLI.
  - `KeyStore`: Secure Enclave identities, imported keys, unlock sessions.
  - `PassStore`: entry parser, OTP, passkeys, store scanning and search, Files-folder access.
  - `GitSync`: libgit2 (vendored upstream, built with SwiftPM): clone, fetch, fast-forward pull.
  - `RemoteTransfer`: post-quantum X-Wing + QR-PSK end-to-end encrypted remote secret transfer and pairing client.
- `App/`, `AutoFill/`, `Controls/`, `Shared/`: the SwiftUI app and its extensions.
- `browser-ext/`: pure-JS MV3 Trivalent/Chrome passkey extension (zero WASM/JIT) talking to `passage-nmh`.
- `cli/`: Rust workspace (`passage-age`, `passage-passkey`, `passage-fido` + `passage-uhid-broker` + `passage-nmh`, `passage-protocol`, `passage-cli`, `passage-relay`) and Linux packaging (`cli/packaging/linux/`).
- `Dockerfile.relay`: static distroless container image for self-hosting `passage-relay`.
- `docs/`: GitHub Pages site (`index.md`, [Linux passkeys guide](docs/linux-passkeys.md), support, privacy policy).
- `CHANGELOG.md`: release history for CLI and Linux passkey releases.
- `AppStore/`: App Store metadata and review notes.

## Development

Apple targets require Xcode 27 (iOS 26 / macOS 26 SDK or later). The Rust CLI, Linux passkey daemons, and relay build on Linux, macOS, and Windows with Rust 1.100+. `age` 1.3+ on `PATH` enables the interop tests.
libgit2 is a submodule pinned to upstream v1.9.2: clone with `--recursive` or run
`git submodule update --init`.

    just test       # Swift PassageKit tests
    just test-cli   # Rust clippy + workspace tests (incl. 147 C2SP/CCTV vectors)
    just build      # iOS app, simulator, unsigned
    just build-mac  # macOS app, unsigned
    just build-cli  # Release Rust binaries (passage, passage-relay, passage-uhid-broker, passage-nmh)

## License

MIT, see [LICENSE](LICENSE). libgit2 is GPLv2 with a linking exception.

## Acknowledgements

- The HPKE and tag code in `AgeCrypto/Tag.swift` follows
  [age-plugin-se](https://github.com/remko/age-plugin-se) (MIT, © Remko Tronçon).
- Test vectors from [C2SP/CCTV](https://github.com/C2SP/CCTV).
- Passphrase words from the [EFF large wordlist](https://www.eff.org/dice) (CC BY 3.0 US).
