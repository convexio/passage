#!/usr/bin/env -S uv run -q --script
# /// script
# dependencies = ["pyjwt", "cryptography", "requests"]
# ///
"""Minimal App Store Connect API client: `asc.py GET /v1/apps` or import and use `api()`.

Auth: the API key from ASC_KEY_PATH (default ~/Sync/iOS/AuthKey_<id>.p8). The key file is
read, never printed.
"""
import json, os, sys, time
import jwt, requests

KEY_ID = os.environ.get("ASC_KEY_ID", "HMVYBQ5S6S")
ISSUER = os.environ.get("ASC_ISSUER_ID", "2aa57469-108d-4a05-a985-2e8965478c99")
KEY_PATH = os.environ.get("ASC_KEY_PATH", os.path.expanduser(f"~/Sync/iOS/AuthKey_{KEY_ID}.p8"))
BASE = "https://api.appstoreconnect.apple.com"


def token():
    with open(KEY_PATH) as f:
        key = f.read()
    now = int(time.time())
    return jwt.encode({"iss": ISSUER, "iat": now, "exp": now + 1200, "aud": "appstoreconnect-v1"}, key,
                      algorithm="ES256", headers={"kid": KEY_ID, "typ": "JWT"})


def api(method, path, body=None, params=None):
    url = path if path.startswith("http") else BASE + path
    r = requests.request(method, url, params=params, json=body,
                         headers={"Authorization": f"Bearer {token()}", "Content-Type": "application/json"})
    if r.status_code >= 400:
        raise SystemExit(f"{method} {path} -> {r.status_code}\n{r.text}")
    return r.json() if r.text else {}


if __name__ == "__main__":
    method, path = sys.argv[1], sys.argv[2]
    params = dict(p.split("=", 1) for p in sys.argv[3:]) if len(sys.argv) > 3 else None
    print(json.dumps(api(method, path, params=params), indent=1))
