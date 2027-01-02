#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside the Fedora Lima VM testing BOTH:
#   1. Option 2: `passage browser install --trivalent` + `passage-nmh` (data_home_t) ->
#      `$XDG_RUNTIME_DIR/passage/agent.sock` -> `passage agent` (create, excludeCredentials,
#      origin/RP-ID spoof rejection, get + ES256 SPKI verification, Signal API)
#   2. Option 3: `credentialsd` / `org.freedesktop.handler.portal.experimental.Credential` AND
#      `org.freedesktop.portal.experimental.Credential` (+ async `Request::Response` signal &
#      9 capability properties) over a real user D-Bus session
#   3. Cross-frontend interop: register via Option 1 (`/dev/uhid` CTAP2), authenticate via
#      Option 2 (`passage-nmh`), and authenticate via Option 3 (XDG Credentials Portal D-Bus)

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

echo "==> Copying binaries and units into $VM_NAME..."
limactl copy "$PASSAGE_BIN" "$BROKER_BIN" "$NMH_BIN" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid-broker.service" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid.conf" \
  "$REPO_ROOT/cli/packaging/linux/de.convexio.passage.policy" \
  "$VM_NAME:/tmp/"

limactl shell "$VM_NAME" -- sudo bash -euo pipefail -c '
install -m 0755 -D /tmp/passage /usr/local/bin/passage
install -m 0755 -D /tmp/passage-uhid-broker /usr/local/bin/passage-uhid-broker
install -m 0755 -D /tmp/passage-nmh /usr/local/bin/passage-nmh
install -m 0644 -D /tmp/passage-uhid.conf /etc/modules-load.d/passage-uhid.conf
install -m 0644 -D /tmp/passage-uhid-broker.service /etc/systemd/system/passage-uhid-broker.service
install -m 0644 -D /tmp/de.convexio.passage.policy /etc/polkit-1/actions/de.convexio.passage.policy
rm -f /tmp/passage /tmp/passage-uhid-broker /tmp/passage-nmh /tmp/passage-uhid.conf /tmp/passage-uhid-broker.service /tmp/de.convexio.passage.policy
restorecon -Fv /usr/local/bin/passage /usr/local/bin/passage-uhid-broker /usr/local/bin/passage-nmh /etc/systemd/system/passage-uhid-broker.service 2>/dev/null || true

if ! python3 -c "import fido2, cryptography" 2>/dev/null || ! command -v dbus-run-session >/dev/null 2>&1 || ! python3 -c "import gi; from gi.repository import Gio" 2>/dev/null; then
  dnf install -y -q python3-fido2 python3-cryptography python3-gobject dbus-daemon git
fi

modprobe uhid
systemctl daemon-reload
systemctl restart passage-uhid-broker.service
for _ in $(seq 1 30); do [ -S /run/passage-uhid/broker.sock ] && break; sleep 0.1; done
echo "SELinux mode: $(getenforce)"
'

echo "==> Running Option 2 (passage-nmh + Trivalent manifest) + Option 3 (XDG Credentials Portal D-Bus) + Cross-Frontend Interop E2E..."
limactl shell "$VM_NAME" -- dbus-run-session -- bash -euo pipefail -c '
TEST_DIR="$(mktemp -d /tmp/passage-agent-portal-e2e.XXXXXX)"
AGENT_PID=""
FIDO_PID=""
cleanup() {
  for p in "$AGENT_PID" "$FIDO_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT

export PASSAGE_DIR="$TEST_DIR/store"
export PASSAGE_IDENTITIES_FILE="$TEST_DIR/identities"
export XDG_CACHE_HOME="$TEST_DIR/cache"
export XDG_CONFIG_HOME="$TEST_DIR/config"
export XDG_DATA_HOME="$TEST_DIR/data"
export XDG_RUNTIME_DIR="$TEST_DIR/runtime"
mkdir -p "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"

git config --global user.name "Passage E2E" || true
git config --global user.email "e2e@passage.test" || true

/usr/local/bin/passage init

# 1. Install Native Messaging bridge & Trivalent manifest into user dirs
/usr/local/bin/passage browser install --trivalent --extension-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --nmh-bin /usr/local/bin/passage-nmh
test -x "$XDG_DATA_HOME/passage/passage-nmh"
test -f "$XDG_CONFIG_HOME/trivalent/NativeMessagingHosts/de.convexio.passage.json"
echo "Trivalent Native Messaging manifest:"
cat "$XDG_CONFIG_HOME/trivalent/NativeMessagingHosts/de.convexio.passage.json"
ls -laZ "$XDG_DATA_HOME/passage/passage-nmh"

# 2. Start unified passage agent (Option 2 Unix socket + Option 3 XDG Credentials Portal D-Bus)
/usr/local/bin/passage agent --dbus --uv auto >"$TEST_DIR/agent.log" 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 40); do
  [ -S "$XDG_RUNTIME_DIR/passage/agent.sock" ] && break
  sleep 0.1
done
test -S "$XDG_RUNTIME_DIR/passage/agent.sock"
ls -la "$XDG_RUNTIME_DIR/passage/agent.sock"

# 3. Also start Option 1 (virtual /dev/uhid FIDO2 daemon) for the 3-way cross-frontend interop proof!
/usr/local/bin/passage fido daemon --uv auto >"$TEST_DIR/fido.log" 2>&1 &
FIDO_PID=$!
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

# 4. Run Python E2E proving Option 2 (Native Messaging), Option 3 (XDG Portal D-Bus), and 3-way Interop!
python3 - "$XDG_DATA_HOME/passage/passage-nmh" "$HIDRAW" <<'"'"'PY'"'"'
import base64, hashlib, json, os, struct, subprocess, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2
from fido2.cose import CoseKey
import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

nmh_bin, hidraw = sys.argv[1], sys.argv[2]

def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))

def call_nmh(msg: dict) -> dict:
    raw = json.dumps(msg).encode("utf-8")
    frame = struct.pack("<I", len(raw)) + raw
    proc = subprocess.run([nmh_bin], input=frame, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    assert len(proc.stdout) >= 4, f"empty nmh reply; stderr={proc.stderr.decode()}"
    (n,) = struct.unpack("<I", proc.stdout[:4])
    return json.loads(proc.stdout[4:4+n].decode("utf-8"))

# === OPTION 2 PROOFS (Trivalent Native Messaging -> passage-nmh -> agent.sock) ===
ping = call_nmh({"requestId": "r1", "cmd": "ping"})
assert ping["ok"] is True and ping["data"]["status"] == "ok", ping
caps = call_nmh({"requestId": "r2", "cmd": "getClientCapabilities"})
assert caps["ok"] is True and caps["data"]["passkeyPlatformAuthenticator"] is True
print("OPTION 2 PROOF 1 PASSED: passage-nmh ping & getClientCapabilities over $XDG_RUNTIME_DIR/passage/agent.sock")

# Create platform passkey via Native Messaging
reg_resp = call_nmh({
    "requestId": "r3",
    "cmd": "create",
    "origin": "https://app.nmh.example",
    "publicKey": {
        "challenge": b64e(b"nmh-reg-challenge"),
        "rp": {"id": "nmh.example", "name": "NMH Example"},
        "user": {"id": b64e(b"nmh-user-1"), "name": "alice"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
    },
})
assert reg_resp["ok"] is True, reg_resp
reg_data = reg_resp["data"]
assert reg_data["authenticatorAttachment"] == "platform"
assert reg_data["response"]["publicKeyAlgorithm"] == -7
spki_key = serialization.load_der_public_key(b64d(reg_data["response"]["publicKey"]))
print("OPTION 2 PROOF 2 PASSED: Native Messaging CreateCredential returned platform passkey + valid SPKI ES256 key")

# Spoofed rpId from wrong origin rejected with SecurityError
spoof = call_nmh({
    "requestId": "r4",
    "cmd": "get",
    "origin": "https://evil.example",
    "publicKey": {"challenge": b64e(b"c"), "rpId": "nmh.example"},
})
assert spoof["ok"] is False and spoof["error"]["name"] == "SecurityError", spoof
# Duplicate excludeCredentials rejected with InvalidStateError
dup = call_nmh({
    "requestId": "r5",
    "cmd": "create",
    "origin": "https://nmh.example",
    "publicKey": {
        "challenge": b64e(b"c2"),
        "rp": {"id": "nmh.example", "name": "NMH Example"},
        "user": {"id": b64e(b"nmh-user-1"), "name": "alice"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "excludeCredentials": [{"type": "public-key", "id": reg_data["id"]}],
    },
})
assert dup["ok"] is False and dup["error"]["name"] == "InvalidStateError", dup
print("OPTION 2 PROOF 3 PASSED: Origin/RP-ID spoofing -> SecurityError; excludeCredentials -> InvalidStateError")

# Authenticate via Native Messaging and verify ES256 signature with SPKI public key
auth_resp = call_nmh({
    "requestId": "r6",
    "cmd": "get",
    "origin": "https://login.nmh.example",
    "publicKey": {"challenge": b64e(b"nmh-auth-challenge"), "rpId": "nmh.example", "userVerification": "required"},
})
assert auth_resp["ok"] is True, auth_resp
cd_json = b64d(auth_resp["data"]["response"]["clientDataJSON"])
assert json.loads(cd_json)["origin"] == "https://login.nmh.example"
ad = b64d(auth_resp["data"]["response"]["authenticatorData"])
sig = b64d(auth_resp["data"]["response"]["signature"])
spki_key.verify(sig, ad + hashlib.sha256(cd_json).digest(), ec.ECDSA(hashes.SHA256()))
print("OPTION 2 PROOF 4 PASSED: Native Messaging GetAssertion verified cryptographically with ES256 SPKI key")

# Signal API hides unknown credential
assert len(call_nmh({"cmd": "list", "origin": "https://nmh.example", "rpId": "nmh.example"})["data"]) == 1
call_nmh({"cmd": "signalUnknownCredential", "origin": "https://nmh.example", "rpId": "nmh.example", "credentialId": reg_data["id"]})
assert len(call_nmh({"cmd": "list", "origin": "https://nmh.example", "rpId": "nmh.example"})["data"]) == 0
print("OPTION 2 PROOF 5 PASSED: WebAuthn Signal API (signalUnknownCredential) updated passkey index")

# === OPTION 3 PROOFS (credentialsd / org.freedesktop.portal.experimental.Credential D-Bus) ===
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
bus_name = "de.convexio.Passage.Credentials"
obj_path = "/org/freedesktop/portal/desktop"

# 3a. Handler interface: org.freedesktop.handler.portal.experimental.Credential
handler_proxy = Gio.DBusProxy.new_sync(
    bus, Gio.DBusProxyFlags.NONE, None, bus_name, obj_path,
    "org.freedesktop.handler.portal.experimental.Credential", None
)
portal_reg_opts = json.dumps({
    "challenge": b64e(b"portal-reg-challenge"),
    "rp": {"id": "portal.example", "name": "Portal Example"},
    "user": {"id": b64e(b"portal-u1"), "name": "bob"},
    "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
})
res_create = handler_proxy.call_sync(
    "CreateCredential",
    GLib.Variant("(sssa{sv}s)", (
        "", "https://portal.example", "publicKey",
        {"public_key": GLib.Variant("s", portal_reg_opts)},
        "trivalent",
    )),
    Gio.DBusCallFlags.NONE, 10000, None
).unpack()
code, results = res_create
assert code == 0 and results["type"] == "public-key", res_create
reg_obj = json.loads(results["public_key"]["registration_response_json"])
portal_pub = serialization.load_der_public_key(b64d(reg_obj["response"]["publicKey"]))
print("OPTION 3 PROOF 1 PASSED: org.freedesktop.handler.portal.experimental.Credential.CreateCredential succeeded")

# Handler security check: wrong origin -> response=2 + xyz.iinuwa.credentialsd.SecurityError
bad_res = handler_proxy.call_sync(
    "GetCredential",
    GLib.Variant("(ssa{sv}s)", (
        "", "https://attacker.example",
        {"public_key": GLib.Variant("s", json.dumps({"challenge": b64e(b"x"), "rpId": "portal.example"}))},
        "trivalent",
    )),
    Gio.DBusCallFlags.NONE, 10000, None
).unpack()
assert bad_res[0] == 2 and "xyz.iinuwa.credentialsd.SecurityError" in bad_res[1]["error"], bad_res
print("OPTION 3 PROOF 2 PASSED: Handler rejected spoofed rpId with xyz.iinuwa.credentialsd.SecurityError")

# 3b. Frontend interface: org.freedesktop.portal.experimental.Credential (+ async Request::Response signal & properties)
frontend_proxy = Gio.DBusProxy.new_sync(
    bus, Gio.DBusProxyFlags.NONE, None, bus_name, obj_path,
    "org.freedesktop.portal.experimental.Credential", None
)
props_proxy = Gio.DBusProxy.new_sync(
    bus, Gio.DBusProxyFlags.NONE, None, bus_name, obj_path,
    "org.freedesktop.DBus.Properties", None
)
all_props = props_proxy.call_sync(
    "GetAll", GLib.Variant("(s)", ("org.freedesktop.portal.experimental.Credential",)),
    Gio.DBusCallFlags.NONE, 5000, None
).unpack()[0]
assert all_props["PasskeyPlatformAuthenticator"] is True
assert all_props["UserVerifyingPlatformAuthenticator"] is True
assert all_props["ConditionalGet"] is True
assert all_props["SignalUnknownCredential"] is True

loop = GLib.MainLoop()
portal_signal_result = []
token = "passage_e2e_tok_1"
sender_clean = bus.get_unique_name().lstrip(":").replace(".", "_")
expected_handle = f"/org/freedesktop/portal/desktop/request/{sender_clean}/{token}"

def on_response(_conn, _sender, path, _iface, _sig, params):
    if path == expected_handle:
        portal_signal_result.append(params.unpack())
        loop.quit()

sub_id = bus.signal_subscribe(
    bus_name, "org.freedesktop.portal.Request", "Response", expected_handle, None,
    Gio.DBusSignalFlags.NONE, on_response
)
GLib.timeout_add_seconds(5, loop.quit)
handle_ret = frontend_proxy.call_sync(
    "GetCredential",
    GLib.Variant("(ssa{sv})", (
        "", "https://portal.example",
        {
            "handle_token": GLib.Variant("s", token),
            "public_key": GLib.Variant("s", json.dumps({"challenge": b64e(b"portal-auth-c"), "rpId": "portal.example"})),
        },
    )),
    Gio.DBusCallFlags.NONE, 10000, None
).unpack()[0]
assert handle_ret == expected_handle, f"{handle_ret} != {expected_handle}"
loop.run()
bus.signal_unsubscribe(sub_id)
assert portal_signal_result, "did not receive org.freedesktop.portal.Request::Response signal"
p_code, p_res = portal_signal_result[0]
assert p_code == 0 and p_res["type"] == "public-key", portal_signal_result
auth_obj = json.loads(p_res["public_key"]["authentication_response_json"])
p_cd = b64d(auth_obj["response"]["clientDataJSON"])
p_ad = b64d(auth_obj["response"]["authenticatorData"])
p_sig = b64d(auth_obj["response"]["signature"])
portal_pub.verify(p_sig, p_ad + hashlib.sha256(p_cd).digest(), ec.ECDSA(hashes.SHA256()))
print("OPTION 3 PROOF 3 PASSED: org.freedesktop.portal.experimental.Credential async Request::Response + properties + ES256 verified")

# === CROSS-FRONTEND INTEROP PROOF (Option 1 /dev/uhid -> Option 2 NMH -> Option 3 Portal D-Bus) ===
devs = [d for d in CtapHidDevice.list_devices() if getattr(d, "descriptor", None) and d.descriptor.path == hidraw]
assert devs, "virtual hidraw device not found"
ctap = Ctap2(devs[0])
att = ctap.make_credential(
    hashlib.sha256(b"interop-reg").digest(),
    {"id": "interop.example", "name": "Interop"},
    {"id": b"interop-uid", "name": "carol"},
    [{"type": "public-key", "alg": -7}],
    options={"rk": True, "uv": True},
)
cose_pub = CoseKey.parse(att.auth_data.credential_data.public_key)

# Authenticate the Option-1-created passkey via Option 2 (passage-nmh)
nmh_interop = call_nmh({
    "cmd": "get",
    "origin": "https://interop.example",
    "publicKey": {"challenge": b64e(b"interop-nmh-auth"), "rpId": "interop.example"},
})
assert nmh_interop["ok"] is True, nmh_interop
cose_pub.verify(
    b64d(nmh_interop["data"]["response"]["authenticatorData"]) + hashlib.sha256(b64d(nmh_interop["data"]["response"]["clientDataJSON"])).digest(),
    b64d(nmh_interop["data"]["response"]["signature"]),
)

# Authenticate the exact same passkey via Option 3 (XDG Credentials Portal handler D-Bus)
dbus_interop = handler_proxy.call_sync(
    "GetCredential",
    GLib.Variant("(ssa{sv}s)", (
        "", "https://interop.example",
        {"public_key": GLib.Variant("s", json.dumps({"challenge": b64e(b"interop-portal-auth"), "rpId": "interop.example"}))},
        "trivalent",
    )),
    Gio.DBusCallFlags.NONE, 10000, None
).unpack()
assert dbus_interop[0] == 0, dbus_interop
d_obj = json.loads(dbus_interop[1]["public_key"]["authentication_response_json"])
cose_pub.verify(
    b64d(d_obj["response"]["authenticatorData"]) + hashlib.sha256(b64d(d_obj["response"]["clientDataJSON"])).digest(),
    b64d(d_obj["response"]["signature"]),
)
print("CROSS-FRONTEND INTEROP PASSED: Option 1 (/dev/uhid) -> Option 2 (passage-nmh) -> Option 3 (XDG Portal D-Bus) all share the same encrypted passkey!")
PY

/usr/local/bin/passage passkey ls
echo "=== LIMA OPTION 2 + XDG CREDENTIALS PORTAL + 3-WAY INTEROP E2E PASSED ==="
'
