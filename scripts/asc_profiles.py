#!/usr/bin/env python3
"""Download Passage App Store provisioning profiles from App Store Connect.

Uses only the Python standard library and `openssl` (no third-party packages) so
headless macOS CI runners can install the iOS and macOS App Store distribution
profiles without needing any registered development devices.
"""

import base64
import json
import os
import pathlib
import subprocess
import time
import urllib.parse
import urllib.request

BASE = "https://api.appstoreconnect.apple.com"
EXPECTED_PROFILES = {
    "de.convexio.passage AppStore iOS": ".mobileprovision",
    "de.convexio.passage.autofill AppStore iOS": ".mobileprovision",
    "de.convexio.passage.controls AppStore iOS": ".mobileprovision",
    "de.convexio.passage AppStore macOS": ".provisionprofile",
    "de.convexio.passage.autofill AppStore macOS": ".provisionprofile",
    "de.convexio.passage.controls AppStore macOS": ".provisionprofile",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_ecdsa_to_raw(der: bytes, size: int = 32) -> bytes:
    # ASN.1 SEQUENCE { INTEGER r, INTEGER s } -> raw r || s
    if der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA signature")
    idx = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    parts = []
    for _ in range(2):
        if der[idx] != 0x02:
            raise ValueError("Expected ASN.1 INTEGER in ECDSA signature")
        length = der[idx + 1]
        val = der[idx + 2 : idx + 2 + length].lstrip(b"\x00")
        parts.append(val.rjust(size, b"\x00"))
        idx += 2 + length
    return parts[0] + parts[1]


def make_jwt(key_id: str, issuer: str, key_path: str) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(
        json.dumps(
            {"iss": issuer, "iat": now, "exp": now + 1200, "aud": "appstoreconnect-v1"},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    der_sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input,
    )
    return f"{header}.{payload}.{b64url(der_ecdsa_to_raw(der_sig))}"


def main() -> None:
    key_id = os.environ["ASC_KEY_ID"]
    issuer = os.environ["ASC_ISSUER_ID"]
    key_path = os.environ["ASC_KEY_PATH"]
    token = make_jwt(key_id, issuer, key_path)

    url = f"{BASE}/v1/profiles?" + urllib.parse.urlencode({"limit": "200"})
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        profiles = json.load(resp)["data"]

    target_dirs = [
        pathlib.Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles",
        pathlib.Path.home() / "Library/MobileDevice/Provisioning Profiles",
    ]
    if "PROFILES_OUT_DIR" in os.environ:
        target_dirs = [pathlib.Path(os.environ["PROFILES_OUT_DIR"])]

    for d in target_dirs:
        d.mkdir(parents=True, exist_ok=True)

    installed = set()
    for profile in profiles:
        attrs = profile["attributes"]
        name = attrs["name"]
        if name not in EXPECTED_PROFILES:
            continue
        if attrs.get("profileState") != "ACTIVE":
            raise SystemExit(f"Provisioning profile '{name}' is not ACTIVE (state={attrs.get('profileState')})")
        uuid = attrs["uuid"]
        raw = base64.b64decode(attrs["profileContent"])
        ext = EXPECTED_PROFILES[name]
        for d in target_dirs:
            dest = d / f"{uuid}{ext}"
            dest.write_bytes(raw)
            os.chmod(dest, 0o600)
        installed.add(name)
        print(f"Installed profile: {name} ({uuid}{ext})")

    missing = sorted(set(EXPECTED_PROFILES) - installed)
    if missing:
        raise SystemExit(f"Missing required App Store provisioning profiles: {', '.join(missing)}")


if __name__ == "__main__":
    main()
