---
title: Linux Passkeys
permalink: /linux-passkeys/
---

# Linux Passkeys (GNOME, Trivalent, Chrome, secureblue / Fedora Atomic)

Passage stores WebAuthn ES256 passkeys as standard `age`-encrypted entries (`passkeys/<rp>/<user>.age`) using KeePassXC-compatible `KPEX_PASSKEY_*` fields, so passkeys created on iOS/macOS and Linux sync seamlessly through the same git repository.

**Which mode should I pick?**
- **Running `secureblue` with Trivalent's default `Block Extensions = ON` (or Firefox / `ssh -sk`)?** Use **Mode 1** (`rpm-ostree install` + `systemctl --user enable --now passage-fido.service`). Zero browser extensions required.
- **Want `authenticatorAttachment: "platform"`, Conditional UI, or WebAuthn Signal APIs with zero root setup?** Use **Mode 2** (`passage browser install` + `browser-ext/` + `passage-agent.service`).
- **Testing native `credentialsd` / XDG Credentials Portal integration?** Run `passage agent --dbus` (**Mode 3**). All three modes share the exact same passkey store and can be used side by side.

On Linux desktop (including hardened **secureblue** and **Fedora Atomic** with SELinux enforcing), Passage provides three interoperable frontends backed by the same Rust passkey engine (`passage-passkey` + `passage-fido`):

| Mode | Best For | Browser Extension Needed | Platform Passkeys & Conditional UI | Root / `/etc` Setup |
| --- | --- | --- | --- | --- |
| **1. Virtual FIDO2/CTAP2 over `/dev/uhid`** (`passage fido daemon` + `passage-uhid-broker`) | **Extensionless Trivalent** (`Block Extensions = ON`), Firefox, `ssh -sk` | None | Roaming FIDO2 security key | Yes (one-time `uhid` + broker service) |
| **2. Native Messaging + MV3 Extension** (`passage agent` + `passage-nmh` + `browser-ext/`) | Full `authenticatorAttachment: "platform"`, Conditional UI, Signal API | Yes (pure JS, zero WASM/JIT) | Yes | None (100% user-space) |
| **3. XDG Credentials Portal D-Bus** (`passage agent --dbus`) | Future native browser/portal integration (`credentialsd` / `org.freedesktop.portal.experimental.Credential`) | None once browser supports portal | Yes | Optional D-Bus/portal unit |

All three frontends share the exact same encrypted store and metadata index (`$XDG_CACHE_HOME/passage/passkey-index-*.json`, mode `0600`) and delegate User Verification (UP/UV) on GNOME to **Polkit** (`de.convexio.passage.passkey.use` -> native GNOME Shell modal supporting `fprintd` fingerprint and password).

> **Hardening tip for secureblue:** Because `trivalent_domain` can read `user_home_t` files, back your Linux age identity with `age-plugin-tpm` (TPM 2.0) or `age-plugin-yubikey` rather than an unencrypted `~/.passage/identities` key.

---

## Mode 1: Extensionless Trivalent via Hardened `/dev/uhid` Broker

Instead of exposing raw `/dev/uhid` to the user session (which would allow injecting virtual keyboards/mice), Passage splits the privilege boundary:

- **`passage-uhid-broker`** (locked-down root systemd service with `ProtectHome=yes`, `PrivateNetwork=yes`, `CapabilityBoundingSet=`, `DevicePolicy=closed`, `DeviceAllow=/dev/uhid rw`): hardcodes **only** the 34-byte FIDO Alliance (`0xF1D0`) HID report descriptor, creates the virtual HID device lazily when `passage fido daemon` connects to `/run/passage-uhid/broker.sock`, and destroys it on disconnect.
- **`passage fido daemon`** (unprivileged `systemd --user` service): holds no `/dev/uhid` access; runs CTAP2.1/CTAPHID, GNOME Polkit UV, and `age` decryption.
- **`systemd-udevd` (`fido_id`)** automatically tags the resulting `/dev/hidrawX` node (`usb_device_t`) with `ID_SECURITY_TOKEN=1` and `uaccess` — already permitted by Trivalent's `trivalent.te` SELinux policy with zero custom udev or SELinux rules.

### Setup on secureblue / Fedora Atomic

#### Recommended: GPG-Signed RPM Repo (`dl.passage.convexio.de` + `rpm-ostree install`)

Every CLI release publishes static, zero-dependency, GPG-signed `.rpm` and `.deb` packages to `https://dl.passage.convexio.de/` (with `gpgcheck=1` and `repo_gpgcheck=1`, key fingerprint `D392 65DB D066 01B9 7924 DC42 E036 7D92 DF58 D774`), containing `/usr/bin/{passage,passage-uhid-broker,passage-nmh}`, `/usr/lib/modules-load.d/passage-uhid.conf`, `/usr/lib/systemd/system/passage-uhid-broker.service`, `/usr/lib/systemd/system-preset/80-passage.preset`, `/usr/lib/systemd/user/{passage-fido,passage-agent}.service`, `/usr/share/polkit-1/actions/de.convexio.passage.policy`, `/usr/share/passage/browser-ext/`, shell completions, and manpages:

```sh
# 1. Add the GPG-signed RPM repo and layer passage onto secureblue / Fedora Atomic
run0 curl -fsSL https://dl.passage.convexio.de/passage.repo -o /etc/yum.repos.d/convexio-passage.repo
run0 rpm-ostree install passage
systemctl reboot

# 2. After reboot (uhid and passage-uhid-broker.service are enabled automatically via preset):
systemctl --user enable --now passage-fido.service
```

Future Passage releases are pulled automatically by `ujust update` / `rpm-ostree upgrade` with full OpenPGP package and repository metadata verification. To remove cleanly, run `run0 rpm-ostree uninstall passage`.

On classic Fedora/RHEL, Debian/Ubuntu, or Arch Linux:

```sh
# Fedora / RHEL
sudo curl -fsSL https://dl.passage.convexio.de/passage.repo -o /etc/yum.repos.d/convexio-passage.repo
sudo dnf install -y passage
sudo modprobe uhid && sudo systemctl enable --now passage-uhid-broker.service

# Debian / Ubuntu
curl -fsSL https://dl.passage.convexio.de/passage-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/convexio-passage.gpg
echo "deb [signed-by=/usr/share/keyrings/convexio-passage.gpg] https://dl.passage.convexio.de/apt stable main" | sudo tee /etc/apt/sources.list.d/convexio-passage.list
sudo apt-get update && sudo apt-get install -y passage
sudo modprobe uhid && sudo systemctl enable --now passage-uhid-broker.service

# Arch Linux (download .pkg.tar.zst from GitHub Releases)
sudo pacman -U ./passage-*.pkg.tar.zst
```

#### Manual Setup (Tarball / Source Build)

```sh
# 1. Install binaries & host config (via run0 on secureblue)
run0 install -m 0755 -D passage /usr/local/bin/passage
run0 install -m 0755 -D passage-uhid-broker /usr/local/bin/passage-uhid-broker
run0 install -m 0644 -D cli/packaging/linux/passage-uhid.conf /etc/modules-load.d/passage-uhid.conf
run0 install -m 0644 -D cli/packaging/linux/passage-uhid-broker.service /etc/systemd/system/passage-uhid-broker.service
run0 install -m 0644 -D cli/packaging/linux/de.convexio.passage.policy /etc/polkit-1/actions/de.convexio.passage.policy
run0 restorecon -Fv /usr/local/bin/passage /usr/local/bin/passage-uhid-broker /etc/systemd/system/passage-uhid-broker.service

# 2. Load uhid (not blacklisted in secureblue.conf) and start the broker
run0 modprobe uhid
run0 systemctl daemon-reload
run0 systemctl enable --now passage-uhid-broker.service

# 3. Install and enable the unprivileged user FIDO daemon
passage fido install --passage-bin /usr/local/bin/passage
systemctl --user daemon-reload
systemctl --user enable --now passage-fido.service
```

For declarative bootc / BlueBuild images, see `cli/packaging/linux/Containerfile.secureblue`.

---

## Mode 2: Native Messaging + Pure-JS MV3 Extension (Trivalent / Chrome)

If you want `authenticatorAttachment: "platform"`, Conditional UI, and Signal API updates with zero root changes:

1. In Trivalent, disable `Block Extensions` under `chrome://settings/security` and restart (per-profile).
2. Load `browser-ext/` (unpacked in Developer Mode with site access granted, or from Chrome Web Store to satisfy Trivalent's `ENFORCE_STRICT` verification). No JS JIT or WASM is required.
3. Install the stateless `passage-nmh` bridge (`~/.local/share/passage/passage-nmh`, `data_home_t`, executable by Trivalent under default `trivalent_exec_flatpaks=true`) and manifest (`~/.config/trivalent/NativeMessagingHosts/de.convexio.passage.json`):

```sh
passage browser install --trivalent --extension-id <your-extension-id>
systemctl --user daemon-reload
systemctl --user enable --now passage-agent.service
```

`passage-nmh` relays 4-byte-LE length-prefixed JSON frames to `$XDG_RUNTIME_DIR/passage/agent.sock` (mode `0600`), which Trivalent's SELinux policy already permits connecting to without custom rules. All origin and `rpId` validation runs in trusted Rust code inside `passage agent`.

For Flatpak Google Chrome (`com.google.Chrome`), pass `--flatpak` and grant only the single runtime socket path:

```sh
flatpak override --user --filesystem=xdg-run/passage:rw com.google.Chrome
```

---

## Mode 3: `credentialsd` / XDG Credentials Portal D-Bus Backend

Running `passage agent --dbus` exports both upstream D-Bus interfaces on `/org/freedesktop/portal/desktop` (default bus name `de.convexio.Passage.Credentials`, configurable via `--dbus-name`):

- `org.freedesktop.handler.portal.experimental.Credential` (`CreateCredential`, `GetCredential`)
- `org.freedesktop.portal.experimental.Credential` (`CreateCredential`, `GetCredential` with async `org.freedesktop.portal.Request::Response` signals, plus all 9 WebAuthn client capability properties)

---

## Verification & Troubleshooting

After installing the RPM and enabling `passage-fido.service`, verify the stack:

```sh
# 1. Confirm uhid kernel module is loaded and broker is active
lsmod | grep -w uhid
systemctl status passage-uhid-broker.service
ls -la /run/passage-uhid/broker.sock

# 2. Confirm user daemon is active and virtual FIDO2 hidraw device is tagged for your desktop session
systemctl --user status passage-fido.service
for d in /dev/hidraw*; do
  udevadm info --query=property --name="$d" 2>/dev/null | grep -q ID_SECURITY_TOKEN=1 && echo "FIDO2 hidraw: $d"
done

# 3. Inspect synced passkeys in your store
passage passkey ls
```

- **Broker active, but browser does not prompt for a security key:** Check `journalctl --user -u passage-fido.service` and confirm `/dev/hidraw*` has `ID_SECURITY_TOKEN=1` and a `uaccess` ACL for your logged-in graphical seat (`getfacl /dev/hidraw*`).
- **Polkit prompt does not appear on GNOME:** Confirm `/usr/share/polkit-1/actions/de.convexio.passage.policy` (or `/etc/polkit-1/actions/de.convexio.passage.policy`) is present and `polkit.service` is running.
- **Trivalent extension mode (Mode 2) cannot reach the agent:** Verify `systemctl --user status passage-agent.service`, `~/.config/trivalent/NativeMessagingHosts/de.convexio.passage.json` has the exact extension ID shown in `chrome://extensions`, and `~/.local/share/passage/passage-nmh` is executable (`data_home_t`).

---

## End-to-End VM Test Suites

- `./hack/e2e/run-lima-e2e.sh` — Fedora Lima VM test for Option 1 (`/dev/uhid` + `python3-fido2`).
- `./hack/e2e/run-secureblue-e2e.sh` — Real secureblue QEMU/KVM VM test (SELinux Enforcing, `run0`, zero AVC denials).
- `./hack/e2e/run-lima-agent-portal-e2e.sh` — Fedora Lima VM test for Option 2 (`passage-nmh`), Option 3 (XDG Credentials Portal D-Bus), and 3-way cross-frontend interop.
- `./hack/e2e/run-lima-trivalent-e2e.sh` — Real **Trivalent** browser WebAuthn E2E inside the Fedora Lima VM (both extensionless via `/dev/uhid` and with `browser-ext/` via `passage-nmh`).
