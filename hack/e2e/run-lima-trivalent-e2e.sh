#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside a Fedora Lima VM running the REAL Trivalent browser
# (`https://repo.secureblue.dev`) against a local `http://localhost` WebAuthn Relying Party:
#   - Test A (Extensionless Trivalent + Option 1 `/dev/uhid` CTAP2):
#       Trivalent runs with default `Block Extensions = ON` (zero extensions).
#       `navigator.credentials.create()` and `.get()` travel through Trivalent's native C++
#       `device/fido` -> `/dev/hidrawX` -> `passage-uhid-broker` -> `passage fido daemon` ->
#       PQ `age`-encrypted `passkeys/localhost/*.age`.
#   - Test B (Trivalent + `browser-ext/` MV3 extension + Option 2 `passage-nmh` -> `agent.sock`):
#       Trivalent loads `browser-ext/` (pure JS, zero WASM/JIT) and communicates via Native
#       Messaging (`~/.config/trivalent/NativeMessagingHosts/de.convexio.passage.json` ->
#       `~/.local/share/passage/passage-nmh`) -> `$XDG_RUNTIME_DIR/passage/agent.sock` -> `passage agent`.

VM_NAME="${VM_NAME:-passage-fedora-fido-e2e}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "==> Building passage, passage-uhid-broker, and passage-nmh release binaries..."
cargo build --manifest-path "$REPO_ROOT/cli/Cargo.toml" --locked --release -p passage-cli -p passage-fido

PASSAGE_BIN="$REPO_ROOT/cli/target/release/passage"
BROKER_BIN="$REPO_ROOT/cli/target/release/passage-uhid-broker"
NMH_BIN="$REPO_ROOT/cli/target/release/passage-nmh"

if ! grep -qx "$VM_NAME" < <(limactl list -q); then
  echo "==> Creating Fedora Lima VM ($VM_NAME)..."
  limactl start --name="$VM_NAME" --tty=false "$REPO_ROOT/hack/e2e/lima-fedora.yaml"
elif [ "$(limactl list -f '{{.Status}}' "$VM_NAME")" != "Running" ]; then
  echo "==> Starting Fedora Lima VM ($VM_NAME)..."
  limactl start "$VM_NAME"
fi

echo "==> Copying binaries, units, and browser-ext into $VM_NAME..."
limactl copy "$PASSAGE_BIN" "$BROKER_BIN" "$NMH_BIN" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid-broker.service" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid.conf" \
  "$REPO_ROOT/cli/packaging/linux/de.convexio.passage.policy" \
  "$VM_NAME:/tmp/"
limactl copy -r "$REPO_ROOT/browser-ext" "$VM_NAME:/tmp/"

limactl shell "$VM_NAME" -- sudo bash -euo pipefail <<'SETUP_EOF'
install -m 0755 -D /tmp/passage /usr/local/bin/passage
install -m 0755 -D /tmp/passage-uhid-broker /usr/local/bin/passage-uhid-broker
install -m 0755 -D /tmp/passage-nmh /usr/local/bin/passage-nmh
install -m 0644 -D /tmp/passage-uhid.conf /etc/modules-load.d/passage-uhid.conf
install -m 0644 -D /tmp/passage-uhid-broker.service /etc/systemd/system/passage-uhid-broker.service
install -m 0644 -D /tmp/de.convexio.passage.policy /etc/polkit-1/actions/de.convexio.passage.policy
rm -f /tmp/passage /tmp/passage-uhid-broker /tmp/passage-nmh /tmp/passage-uhid.conf /tmp/passage-uhid-broker.service /tmp/de.convexio.passage.policy
restorecon -Fv /usr/local/bin/passage /usr/local/bin/passage-uhid-broker /usr/local/bin/passage-nmh /etc/systemd/system/passage-uhid-broker.service 2>/dev/null || true

if ! command -v trivalent >/dev/null 2>&1; then
  cat >/etc/yum.repos.d/secureblue-trivalent.repo <<'REPO'
[secureblue]
name=secureblue
baseurl=https://repo.secureblue.dev
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://repo.secureblue.dev/secureblue.gpg
includepkgs=trivalent*
REPO
  dnf install -y -q trivalent xorg-x11-server-Xvfb python3-fido2 python3-cryptography dbus-daemon git
elif ! command -v xvfb-run >/dev/null 2>&1; then
  dnf install -y -q xorg-x11-server-Xvfb python3-fido2 python3-cryptography dbus-daemon git
fi

mkdir -p /etc/trivalent/trivalent.conf.d
cat >/etc/trivalent/trivalent.conf.d/99-passage-e2e.conf <<'CONF'
ALLOW_UNSAFE_FLAGS="true"
CONF

modprobe uhid
systemctl daemon-reload
systemctl restart passage-uhid-broker.service
for _ in $(seq 1 30); do [ -S /run/passage-uhid/broker.sock ] && break; sleep 0.1; done
echo "Trivalent RPM: $(rpm -q trivalent)"
echo "SELinux mode: $(getenforce)"
SETUP_EOF

echo "==> Running real Trivalent WebAuthn E2E (Test A: extensionless /dev/uhid; Test B: MV3 browser-ext + passage-nmh)..."
limactl shell "$VM_NAME" -- xvfb-run -a --server-args="-screen 0 1280x800x24" dbus-run-session -- bash -euo pipefail <<'REMOTE_EOF'
TEST_DIR="$(mktemp -d /tmp/passage-trivalent-e2e.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  sudo rm -f /etc/trivalent/trivalent.conf.d/99-passage-e2e.conf || true
  rm -rf "$TEST_DIR" /tmp/browser-ext
}
trap cleanup EXIT

cp -r /tmp/browser-ext "$TEST_DIR/browser-ext"

export PASSAGE_DIR="$TEST_DIR/store"
export PASSAGE_IDENTITIES_FILE="$TEST_DIR/identities"
export XDG_CACHE_HOME="$TEST_DIR/cache"
export XDG_RUNTIME_DIR="$TEST_DIR/runtime"
mkdir -p "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"

git config --global user.name "Passage E2E" || true
git config --global user.email "e2e@passage.test" || true
/usr/local/bin/passage init

# Start local WebAuthn test page server on http://localhost:18443
cat >"$TEST_DIR/index.html" <<'HTML'
<!doctype html>
<html>
<head><meta charset="utf-8"><title>Passage Trivalent WebAuthn E2E</title></head>
<body>
<h1>Passage Trivalent WebAuthn E2E</h1>
<script>
window._b64e = (buf) => {
  const bytes = new Uint8Array(buf.buffer || buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
window._b64d = (s) => {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
window.doRegister = async (userName, userIdStr, challengeB64, attachment) => {
  const sel = { residentKey: "required", userVerification: "required" };
  if (attachment) sel.authenticatorAttachment = attachment;
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: window._b64d(challengeB64),
      rp: { id: "localhost", name: "Passage Trivalent E2E" },
      user: { id: new TextEncoder().encode(userIdStr), name: userName, displayName: userName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: sel,
      timeout: 30000,
    },
  });
  return {
    id: cred.id,
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || null,
    clientDataJSON: window._b64e(cred.response.clientDataJSON),
    attestationObject: window._b64e(cred.response.attestationObject),
  };
};
window.doAssert = async (challengeB64, allowId) => {
  const pk = {
    challenge: window._b64d(challengeB64),
    rpId: "localhost",
    userVerification: "required",
    timeout: 30000,
  };
  if (allowId) pk.allowCredentials = [{ type: "public-key", id: window._b64d(allowId) }];
  const cred = await navigator.credentials.get({ publicKey: pk });
  return {
    id: cred.id,
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || null,
    clientDataJSON: window._b64e(cred.response.clientDataJSON),
    authenticatorData: window._b64e(cred.response.authenticatorData),
    signature: window._b64e(cred.response.signature),
    userHandle: cred.response.userHandle ? window._b64e(cred.response.userHandle) : null,
  };
};
</script>
</body>
</html>
HTML

python3 -m http.server 18443 --bind 127.0.0.1 --directory "$TEST_DIR" >"$TEST_DIR/http.log" 2>&1 &
PIDS+=($!)

# Start Option 1 virtual FIDO2 daemon
/usr/local/bin/passage fido daemon --uv auto >"$TEST_DIR/fido.log" 2>&1 &
PIDS+=($!)

HIDRAW=""
for _ in $(seq 1 30); do
  for dev in /dev/hidraw*; do
    [ -e "$dev" ] || continue
    if udevadm info --query=property --name="$dev" 2>/dev/null | grep -q "ID_SECURITY_TOKEN=1"; then
      HIDRAW="$dev"
      break
    fi
  done
  [ -n "$HIDRAW" ] && break
  sleep 0.2
done
test -n "$HIDRAW"
if [ ! -r "$HIDRAW" ] || [ ! -w "$HIDRAW" ]; then
  sudo chown "$(id -un)" "$HIDRAW"
fi
echo "Virtual FIDO2 device ready for Trivalent: $HIDRAW"

# Shared minimal stdlib CDP WebSocket helper
cat >"$TEST_DIR/cdp_test.py" <<'PY'
import base64, hashlib, json, os, socket, struct, sys, time, urllib.request
from fido2.webauthn import AttestationObject
from fido2.cose import CoseKey

port = int(sys.argv[1])
mode = sys.argv[2]

def wait_target():
    for _ in range(80):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=1) as r:
                targets = json.loads(r.read().decode())
                for t in targets:
                    if t.get("type") == "page" and "localhost:18443" in t.get("url", ""):
                        return t["webSocketDebuggerUrl"]
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"Trivalent CDP page target on :{port} did not appear")

class CdpClient:
    def __init__(self, ws_url):
        assert ws_url.startswith("ws://")
        host_port, path = ws_url[5:].split("/", 1)
        host, p = host_port.split(":")
        self.sock = socket.create_connection((host, int(p)), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        assert buf.startswith(b"HTTP/1.1 101 "), buf
        self.buf = buf.split(b"\r\n\r\n", 1)[1]
        self.next_id = 1

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send_text(self, text):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        ln = len(data)
        if ln < 126:
            hdr.append(0x80 | ln)
        elif ln < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", ln))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", ln))
        hdr.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(hdr) + masked)

    def _recv_frame(self):
        while True:
            b1, b2 = self._read_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            payload = self._read_exact(length)
            if opcode == 0x01:
                return payload.decode("utf-8")

    def eval_js(self, expr):
        cid = self.next_id
        self.next_id += 1
        self._send_text(json.dumps({
            "id": cid,
            "method": "Runtime.evaluate",
            "params": {
                "expression": expr,
                "awaitPromise": True,
                "returnByValue": True,
                "userGesture": True,
            },
        }))
        while True:
            msg = json.loads(self._recv_frame())
            if msg.get("id") == cid:
                if "error" in msg:
                    raise RuntimeError(f"CDP error: {msg}")
                res = msg["result"]
                if "exceptionDetails" in res:
                    raise RuntimeError(f"JS exception: {res}")
                return res["result"].get("value")

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))

def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

ws = wait_target()
cdp = CdpClient(ws)
for _ in range(40):
    if cdp.eval_js("typeof window.doRegister === 'function'"):
        break
    time.sleep(0.1)

expected_aaguid = bytes.fromhex("5a64e0d88b2a4b8c9b6e6e1c0f7a2f11")

if mode == "fido":
    reg_challenge = b64e(os.urandom(32))
    reg = cdp.eval_js(f'window.doRegister("trivalent-fido", "uid-triv-1", "{reg_challenge}", "cross-platform")')
    assert reg and reg["type"] == "public-key", reg
    cd = json.loads(b64d(reg["clientDataJSON"]).decode())
    assert cd["type"] == "webauthn.create" and cd["origin"] == "http://localhost:18443", cd
    att = AttestationObject(b64d(reg["attestationObject"]))
    # Chromium's device/fido zeroes AAGUID on attestation="none" per WebAuthn §14.4.1;
    # we additionally cross-check the exact credential ID against `passage show` below.
    got_aaguid = bytes(att.auth_data.credential_data.aaguid)
    assert got_aaguid in (expected_aaguid, bytes(16)), f"unexpected aaguid: {got_aaguid.hex()}"
    pub_key = CoseKey.parse(att.auth_data.credential_data.public_key)
    with open(sys.argv[3], "w") as f:
        f.write(reg["id"])
    print(f"TRIVALENT TEST A PROOF 1 PASSED: Real extensionless Trivalent registered passkey (id={reg['id'][:16]}..., aaguid={got_aaguid.hex()}) via /dev/hidraw0 -> passage-uhid-broker -> passage fido daemon!")

    auth_challenge = b64e(os.urandom(32))
    assertion = cdp.eval_js(f'window.doAssert("{auth_challenge}", "{reg["id"]}")')
    assert assertion and assertion["id"] == reg["id"], assertion
    auth_cd_raw = b64d(assertion["clientDataJSON"])
    auth_cd = json.loads(auth_cd_raw.decode())
    assert auth_cd["type"] == "webauthn.get" and auth_cd["origin"] == "http://localhost:18443"
    pub_key.verify(b64d(assertion["authenticatorData"]) + hashlib.sha256(auth_cd_raw).digest(), b64d(assertion["signature"]))
    print("TRIVALENT TEST A PROOF 2 PASSED: Real extensionless Trivalent authenticated via /dev/hidraw0 & ES256 signature verified!")
elif mode == "ext":
    uvpa = cdp.eval_js("PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()")
    if uvpa is not True:
        ping_res = cdp.eval_js("""new Promise(r => {
            window.addEventListener('__passage_webauthn_resp__', e => r(e.detail), {once: true});
            window.dispatchEvent(new CustomEvent('__passage_webauthn_req__', {detail: {requestId: 'dbg', payload: {cmd: 'ping'}}}));
        })""")
        print("Direct ping resp:", ping_res, file=sys.stderr)
        raise AssertionError(f"expected UVPA=True from Passage extension, got {uvpa}")
    reg_challenge = b64e(os.urandom(32))
    reg = cdp.eval_js(f'window.doRegister("trivalent-ext", "uid-triv-2", "{reg_challenge}", "platform")')
    assert reg and reg["authenticatorAttachment"] == "platform", reg
    att = AttestationObject(b64d(reg["attestationObject"]))
    assert bytes(att.auth_data.credential_data.aaguid) == expected_aaguid
    pub_key = CoseKey.parse(att.auth_data.credential_data.public_key)
    with open(sys.argv[3], "w") as f:
        f.write(reg["id"])
    print(f"TRIVALENT TEST B PROOF 1 PASSED: Real Trivalent + browser-ext MV3 + passage-nmh created platform passkey (id={reg['id'][:16]}...)!")

    auth_challenge = b64e(os.urandom(32))
    assertion = cdp.eval_js(f'window.doAssert("{auth_challenge}", "{reg["id"]}")')
    assert assertion and assertion["authenticatorAttachment"] == "platform", assertion
    auth_cd_raw = b64d(assertion["clientDataJSON"])
    pub_key.verify(b64d(assertion["authenticatorData"]) + hashlib.sha256(auth_cd_raw).digest(), b64d(assertion["signature"]))
    print("TRIVALENT TEST B PROOF 2 PASSED: Real Trivalent + browser-ext MV3 + passage-nmh authenticated & ES256 verified!")
PY

# Launch REAL extensionless Trivalent under Xvfb
trivalent \
  --user-data-dir="$TEST_DIR/profile-fido" \
  --remote-debugging-port=19222 \
  --no-first-run \
  --no-default-browser-check \
  --disable-gpu \
  --ozone-platform=x11 \
  "http://localhost:18443/" >"$TEST_DIR/trivalent-fido.log" 2>&1 &
TRIV_A_PID=$!
PIDS+=($TRIV_A_PID)

if ! python3 "$TEST_DIR/cdp_test.py" 19222 fido "$TEST_DIR/cred-id-a"; then
  echo "--- trivalent-fido.log ---" >&2
  cat "$TEST_DIR/trivalent-fido.log" >&2 || true
  echo "--- fido.log ---" >&2
  cat "$TEST_DIR/fido.log" >&2 || true
  exit 1
fi

kill "$TRIV_A_PID" 2>/dev/null || true
wait "$TRIV_A_PID" 2>/dev/null || true

CRED_ID_A="$(cat "$TEST_DIR/cred-id-a")"
/usr/local/bin/passage passkey ls
/usr/local/bin/passage show passkeys/localhost/trivalent-fido | grep -q "KPEX_PASSKEY_RELYING_PARTY: localhost"
/usr/local/bin/passage show passkeys/localhost/trivalent-fido | grep -q "KPEX_PASSKEY_CREDENTIAL_ID: $CRED_ID_A"
echo "TRIVALENT TEST A PROOF 3 PASSED: Encrypted passkeys/localhost/trivalent-fido.age persisted with exact credential ID ($CRED_ID_A)!"

# === TEST B: REAL Trivalent + browser-ext MV3 extension + passage-nmh -> agent.sock ===
EXT_ID="$(python3 - "$TEST_DIR/browser-ext" <<'PY'
import hashlib, os, sys
h = hashlib.sha256(os.path.realpath(sys.argv[1]).encode()).digest()[:16]
out = []
for b in h:
    out.append(chr(ord("a") + (b >> 4)))
    out.append(chr(ord("a") + (b & 0x0F)))
print("".join(out))
PY
)"
echo "Computed unpacked extension ID for Trivalent: $EXT_ID"

/usr/local/bin/passage browser install --trivalent --extension-id "$EXT_ID" --nmh-bin /usr/local/bin/passage-nmh
ls -laZ "$HOME/.local/share/passage/passage-nmh" "$HOME/.config/trivalent/NativeMessagingHosts/de.convexio.passage.json"

/usr/local/bin/passage agent --uv auto >"$TEST_DIR/agent.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 40); do
  [ -S "$XDG_RUNTIME_DIR/passage/agent.sock" ] && break
  sleep 0.1
done
test -S "$XDG_RUNTIME_DIR/passage/agent.sock"

mkdir -p "$TEST_DIR/profile-ext/Default"
# Chromium resolves DIR_USER_NATIVE_MESSAGING relative to --user-data-dir (normally ~/.config/trivalent).
ln -s "$HOME/.config/trivalent/NativeMessagingHosts" "$TEST_DIR/profile-ext/NativeMessagingHosts"
cat >"$TEST_DIR/profile-ext/Default/Preferences" <<PREFS
{
  "extensions": {
    "disabled": false,
    "settings": {
      "${EXT_ID}": {
        "withholding_permissions": false
      }
    }
  }
}
PREFS

trivalent \
  --user-data-dir="$TEST_DIR/profile-ext" \
  --load-extension="$TEST_DIR/browser-ext" \
  --disable-features=DisableLoadExtensionCommandLineSwitch,ExtensionInstallSiteAccessOptions \
  --remote-debugging-port=19223 \
  --no-first-run \
  --no-default-browser-check \
  --disable-gpu \
  --ozone-platform=x11 \
  "http://localhost:18443/" >"$TEST_DIR/trivalent-ext.log" 2>&1 &
TRIV_B_PID=$!
PIDS+=($TRIV_B_PID)

if ! python3 "$TEST_DIR/cdp_test.py" 19223 ext "$TEST_DIR/cred-id-b"; then
  echo "--- trivalent-ext.log ---" >&2
  cat "$TEST_DIR/trivalent-ext.log" >&2 || true
  echo "--- agent.log ---" >&2
  cat "$TEST_DIR/agent.log" >&2 || true
  exit 1
fi

kill "$TRIV_B_PID" 2>/dev/null || true
wait "$TRIV_B_PID" 2>/dev/null || true

CRED_ID_B="$(cat "$TEST_DIR/cred-id-b")"
/usr/local/bin/passage passkey ls
/usr/local/bin/passage show passkeys/localhost/trivalent-ext | grep -q "KPEX_PASSKEY_CREDENTIAL_ID: $CRED_ID_B"
echo "TRIVALENT TEST B PROOF 3 PASSED: Encrypted passkeys/localhost/trivalent-ext.age persisted with exact credential ID ($CRED_ID_B)!"
rm -f "$HOME/.config/trivalent/NativeMessagingHosts/de.convexio.passage.json" "$HOME/.local/share/passage/passage-nmh"
echo "=== REAL TRIVALENT BROWSER WEBAUTHN E2E (OPTION 1 & OPTION 2) PASSED ==="
REMOTE_EOF
