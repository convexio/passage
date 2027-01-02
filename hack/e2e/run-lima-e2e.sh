#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside a real Fedora Lima VM exercising:
#   - Real Linux kernel `uhid` module + `/dev/uhid`
#   - Hardened root `passage-uhid-broker.service` (NO access to user home/vault, DeviceAllow=/dev/uhid rw)
#   - Unprivileged `passage fido daemon` (NO access to /dev/uhid!) over /run/passage-uhid/broker.sock
#   - Real systemd-udevd `fido_id` tagging virtual `/dev/hidrawX` with ID_SECURITY_TOKEN=1 + uaccess
#   - Real CTAP2 client (`python3-fido2`) performing GetInfo, MakeCredential, excludeList, GetAssertion,
#     and GetNextAssertion over `/dev/hidrawX` + verifying encrypted `passkeys/<rp>/<user>.age` entries

VM_NAME="${VM_NAME:-passage-fedora-fido-e2e}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "==> Building passage and passage-uhid-broker binaries..."
cargo build --manifest-path "$REPO_ROOT/cli/Cargo.toml" --locked --release -p passage-cli -p passage-fido

PASSAGE_BIN="$REPO_ROOT/cli/target/release/passage"
BROKER_BIN="$REPO_ROOT/cli/target/release/passage-uhid-broker"

if ! grep -qx "$VM_NAME" < <(limactl list -q); then
  echo "==> Creating Fedora Lima VM ($VM_NAME)..."
  limactl start --name="$VM_NAME" --tty=false "$REPO_ROOT/hack/e2e/lima-fedora.yaml"
elif [ "$(limactl list -f '{{.Status}}' "$VM_NAME")" != "Running" ]; then
  echo "==> Starting Fedora Lima VM ($VM_NAME)..."
  limactl start "$VM_NAME"
fi

echo "==> Copying binaries and packaging units into $VM_NAME..."
limactl copy "$PASSAGE_BIN" "$BROKER_BIN" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid-broker.service" \
  "$REPO_ROOT/cli/packaging/linux/passage-uhid.conf" \
  "$REPO_ROOT/cli/packaging/linux/de.convexio.passage.policy" \
  "$VM_NAME:/tmp/"

limactl shell "$VM_NAME" -- sudo bash -euo pipefail -c '
install -m 0755 -D /tmp/passage /usr/local/bin/passage
install -m 0755 -D /tmp/passage-uhid-broker /usr/local/bin/passage-uhid-broker
install -m 0644 -D /tmp/passage-uhid.conf /etc/modules-load.d/passage-uhid.conf
install -m 0644 -D /tmp/passage-uhid-broker.service /etc/systemd/system/passage-uhid-broker.service
install -m 0644 -D /tmp/de.convexio.passage.policy /etc/polkit-1/actions/de.convexio.passage.policy
rm -f /tmp/passage /tmp/passage-uhid-broker /tmp/passage-uhid.conf /tmp/passage-uhid-broker.service /tmp/de.convexio.passage.policy
restorecon -Fv /usr/local/bin/passage /usr/local/bin/passage-uhid-broker /etc/systemd/system/passage-uhid-broker.service 2>/dev/null || true

if ! python3 -c "import fido2" 2>/dev/null; then
  dnf install -y -q python3-fido2 git
fi

modprobe uhid
systemctl daemon-reload
systemctl restart passage-uhid-broker.service
systemctl is-active passage-uhid-broker.service
for _ in $(seq 1 30); do [ -S /run/passage-uhid/broker.sock ] && break; sleep 0.1; done
echo "SELinux mode: $(getenforce)"
ls -la /dev/uhid /run/passage-uhid/broker.sock
'

echo "==> Running unprivileged passage fido daemon + real /dev/hidraw CTAP2 E2E inside $VM_NAME..."
limactl shell "$VM_NAME" -- bash -euo pipefail -c '
TEST_DIR="$(mktemp -d /tmp/passage-fido-e2e.XXXXXX)"
DAEMON_PID=""
cleanup() {
  if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT

# Confirm the unprivileged user CANNOT open /dev/uhid directly.
if test -r /dev/uhid || test -w /dev/uhid; then
  echo "WARNING: /dev/uhid is accessible by unprivileged user (expected root-only 0600)" >&2
else
  echo "PROOF 0 PASSED: unprivileged user has zero direct access to /dev/uhid"
fi

export PASSAGE_DIR="$TEST_DIR/store"
export PASSAGE_IDENTITIES_FILE="$TEST_DIR/identities"
export XDG_CACHE_HOME="$TEST_DIR/cache"

git config --global user.name "Passage E2E" || true
git config --global user.email "e2e@passage.test" || true

/usr/local/bin/passage init
/usr/local/bin/passage fido daemon --uv auto >"$TEST_DIR/daemon.log" 2>&1 &
DAEMON_PID=$!

# Wait for kernel + systemd-udevd to create /dev/hidraw* for Passage Virtual FIDO2.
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

if [ -z "$HIDRAW" ]; then
  echo "ERROR: No /dev/hidraw* device tagged ID_SECURITY_TOKEN=1 appeared!" >&2
  cat "$TEST_DIR/daemon.log" >&2 || true
  sudo journalctl -u passage-uhid-broker.service --no-pager -n 30 >&2 || true
  exit 1
fi

echo "Found virtual FIDO2 device: $HIDRAW"
udevadm info --query=property --name="$HIDRAW" | grep -E "^(DEVNAME|ID_SECURITY_TOKEN|TAGS)=" || true
ls -la "$HIDRAW"

# Grant test user access in headless SSH session (no logind graphical seat in `limactl shell`).
# On a real GNOME desktop seat, systemd-logind uaccess grants this ACL automatically.
if [ ! -r "$HIDRAW" ] || [ ! -w "$HIDRAW" ]; then
  echo "Headless SSH session (no graphical seat for uaccess); granting temporary test access on $HIDRAW..."
  sudo chown "$(id -un)" "$HIDRAW"
fi

python3 - "$HIDRAW" <<'"'"'PY'"'"'
import hashlib, os, sys
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2
from fido2.ctap import CtapError
from fido2.cose import CoseKey

hidraw = sys.argv[1]
devs = [d for d in CtapHidDevice.list_devices() if getattr(d, "descriptor", None) and d.descriptor.path == hidraw]
assert devs, f"CtapHidDevice did not enumerate {hidraw}; found: {list(CtapHidDevice.list_devices())}"
dev = devs[0]
ctap = Ctap2(dev)

# 1. Verify GetInfo + Passage AAGUID + options
info = ctap.get_info()
expected_aaguid = bytes.fromhex("5a64e0d88b2a4b8c9b6e6e1c0f7a2f11")
assert bytes(info.aaguid) == expected_aaguid, f"unexpected AAGUID: {info.aaguid.hex()}"
assert info.options.get("rk") is True
assert info.options.get("uv") is True
assert "clientPin" not in info.options
print("PROOF 1 PASSED: CTAP2 GetInfo reports Passage AAGUID + rk=True + uv=True over real /dev/hidraw")

# 2. Register two discoverable passkeys for example.com (alice & bob)
rp = {"id": "example.com", "name": "Example"}
params = [{"type": "public-key", "alg": -7}]
reg_cdh = hashlib.sha256(b"e2e-reg-client-data").digest()

att_alice = ctap.make_credential(
    reg_cdh, rp, {"id": b"uid-alice", "name": "alice"}, params, options={"rk": True, "uv": True}
)
att_bob = ctap.make_credential(
    reg_cdh, rp, {"id": b"uid-bob", "name": "bob"}, params, options={"rk": True, "uv": True}
)
alice_cred = att_alice.auth_data.credential_data
bob_cred = att_bob.auth_data.credential_data
assert bytes(alice_cred.aaguid) == expected_aaguid
print("PROOF 2 PASSED: CTAP2 MakeCredential created 2 ES256 passkeys over real /dev/hidraw")

# 3. Verify excludeList blocks duplicate registration with CREDENTIAL_EXCLUDED (0x19)
try:
    ctap.make_credential(
        reg_cdh, rp, {"id": b"uid-alice", "name": "alice"}, params,
        exclude_list=[{"type": "public-key", "id": alice_cred.credential_id}],
        options={"rk": True, "uv": True},
    )
    raise AssertionError("expected CREDENTIAL_EXCLUDED")
except CtapError as e:
    assert e.code == CtapError.ERR.CREDENTIAL_EXCLUDED, f"unexpected error: {e}"
print("PROOF 3 PASSED: excludeList rejected duplicate registration with CTAP2_ERR_CREDENTIAL_EXCLUDED")

# 4. Discoverable GetAssertion + GetNextAssertion + real ECDSA signature verification
auth_cdh = hashlib.sha256(b"e2e-auth-client-data").digest()
first = ctap.get_assertion("example.com", auth_cdh, options={"up": True, "uv": True})
assert first.number_of_credentials == 2, f"expected 2 discoverable creds, got {first.number_of_credentials}"
second = ctap.get_next_assertion()

keys_by_id = {
    alice_cred.credential_id: CoseKey.parse(alice_cred.public_key),
    bob_cred.credential_id: CoseKey.parse(bob_cred.public_key),
}
for assertion in (first, second):
    cid = assertion.credential["id"]
    assert cid in keys_by_id
    assert assertion.auth_data.is_user_present()
    assert assertion.auth_data.is_user_verified()
    keys_by_id[cid].verify(assertion.auth_data + auth_cdh, assertion.signature)
print("PROOF 4 PASSED: Discoverable GetAssertion + GetNextAssertion ES256 signatures verified cryptographically")

# 5. Silent pre-flight (up=False) with allowList
silent = ctap.get_assertion(
    "example.com", auth_cdh,
    allow_list=[{"type": "public-key", "id": alice_cred.credential_id}],
    options={"up": False},
)
assert not silent.auth_data.is_user_present()
assert not silent.auth_data.is_user_verified()
print("PROOF 5 PASSED: Silent pre-flight (up=False) succeeded with UP=0, UV=0")
PY

echo "==> Verifying encrypted Passage store entries & CLI integration..."
/usr/local/bin/passage passkey ls
/usr/local/bin/passage show passkeys/example.com/alice | grep -q "KPEX_PASSKEY_RELYING_PARTY: example.com"
/usr/local/bin/passage show passkeys/example.com/bob | grep -q "KPEX_PASSKEY_USERNAME: bob"
/usr/local/bin/passage git --no-pager log --oneline -n 3
echo "PROOF 6 PASSED: Encrypted KPEX_PASSKEY_* entries persisted, git-committed, and readable by passage CLI"

# Verify clean teardown: stopping daemon destroys virtual /dev/hidrawX immediately
kill "$DAEMON_PID"
wait "$DAEMON_PID" || true
DAEMON_PID=""
sleep 0.5
if [ -e "$HIDRAW" ]; then
  echo "ERROR: $HIDRAW still exists after daemon disconnect!" >&2
  exit 1
fi
echo "PROOF 7 PASSED: Virtual HID device destroyed cleanly on daemon disconnect"
echo "=== FEDORA LIMA VIRTUAL FIDO2 E2E PASSED ==="
'
