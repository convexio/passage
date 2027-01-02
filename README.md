# Passage

A native iOS, iPadOS, and macOS client — plus a cross-platform Rust CLI (`linux` / `macos` / `windows`) — for [passage](https://github.com/FiloSottile/passage), the
[pass](https://www.passwordstore.org/) layout with [age](https://age-encryption.org) encryption.
On Apple devices keys live in the Secure Enclave and sync through git or a local/iCloud folder. The Rust CLI is a drop-in replacement for `FiloSottile/passage` with native age 1.3 post-quantum & hardware-key support (`age1pq1…`, `age1tag1…`, `age1tagpq1…`, `age-plugin-yubikey`, `age-plugin-se`, `age-plugin-tpm`), unauthenticated one-time QR secret transfer (`passage ask`), and two-way QR device pairing (`passage pair`).

## Installing the CLI

```sh
brew install convexio/tap/passage
```

Prebuilt static binaries (`.tar.xz`, `.zip`) and native zero-dependency Linux packages (`.rpm` for `rpm-ostree install` / `dnf`, `.deb`, `.pkg.tar.zst`) are also published on [GitHub Releases](https://github.com/convexio/passage/releases). See [docs/linux-passkeys.md](docs/linux-passkeys.md) for `secureblue` / Fedora Atomic setup.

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
  - `PassStore`: entry parser, OTP, store scanning and search, Files-folder access.
  - `GitSync`: libgit2 (vendored upstream, built with SwiftPM): clone, fetch, fast-forward pull.
  - `RemoteTransfer`: post-quantum X-Wing + QR-PSK end-to-end encrypted remote secret transfer and pairing client.
- `App/`, `AutoFill/`, `Controls/`, `Shared/`: the SwiftUI app and its extensions.
- `browser-ext/`: pure-JS MV3 Trivalent/Chrome passkey extension (zero WASM/JIT) talking to `passage-nmh`.
- `cli/`: Rust workspace (`passage-age`, `passage-passkey`, `passage-fido` + `passage-uhid-broker` + `passage-nmh`, `passage-protocol`, `passage-cli`, `passage-relay`).
- `Dockerfile.relay`: static distroless container image for self-hosting `passage-relay`.
- `docs/`: the website (GitHub Pages) and [Linux passkeys guide](docs/linux-passkeys.md).
- `AppStore/`: App Store metadata and review notes.

## Development

Apple targets require Xcode 27 (iOS 26 / macOS 26 SDK or later). The Rust CLI & relay build on Linux, macOS, and Windows with Rust 1.80+. `age` 1.3+ on `PATH` enables the interop tests.
libgit2 is a submodule pinned to upstream v1.9.2: clone with `--recursive` or run
`git submodule update --init`.

    just test       # Swift PassageKit tests
    just test-cli   # Rust clippy + workspace tests (incl. 147 C2SP/CCTV vectors)
    just build      # iOS app, simulator, unsigned
    just build-mac  # macOS app, unsigned
    just build-cli  # Release Rust CLI & relay binaries

## License

MIT, see [LICENSE](LICENSE). libgit2 is GPLv2 with a linking exception.

## Acknowledgements

- The HPKE and tag code in `AgeCrypto/Tag.swift` follows
  [age-plugin-se](https://github.com/remko/age-plugin-se) (MIT, © Remko Tronçon).
- Test vectors from [C2SP/CCTV](https://github.com/C2SP/CCTV).
- Passphrase words from the [EFF large wordlist](https://www.eff.org/dice) (CC BY 3.0 US).
