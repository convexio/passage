#!/usr/bin/env bash
# Generates iPhone 6.9" and iPad 13" App Store screenshots via iOS Simulator (`xcrun simctl`).
# Works both locally on a Mac and headlessly on macos-ci.
set -euo pipefail

cd "$(dirname "$0")/.."

IPHONE_OUT="${1:-AppStore/Screenshots/iPhone-6.9}"
IPAD_OUT="${2:-AppStore/Screenshots/iPad-13}"
DERIVED=".build/xcode-ios-shots"
APP_BUNDLE="${DERIVED}/Build/Products/Debug-iphonesimulator/Passage.app"

mkdir -p "$IPHONE_OUT" "$IPAD_OUT"

pick_or_create_sim() {
    local kind="$1"
    python3 - "$kind" <<'PY'
import json, subprocess, sys

kind = sys.argv[1]
devices_json = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "-j"]))
runtimes_json = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "runtimes", "-j"]))
devicetypes_json = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devicetypes", "-j"]))

ios_runtimes = [
    r for r in runtimes_json.get("runtimes", [])
    if r.get("isAvailable") and r.get("platform") == "iOS"
]
ios_runtimes.sort(key=lambda r: tuple(int(x) for x in r["version"].split(".")), reverse=True)
if not ios_runtimes:
    raise SystemExit("No available iOS Simulator runtime found.")

if kind == "iphone":
    preferred = [
        "iPhone 17 Pro Max",
        "iPhone 16 Pro Max",
        "iPhone 15 Pro Max",
    ]
    fallback_sub = "Pro Max"
else:
    preferred = [
        "iPad Pro 13-inch (M5)",
        "iPad Pro 13-inch (M4)",
        "iPad Pro (12.9-inch) (6th generation)",
    ]
    fallback_sub = "iPad Pro 13-inch"

# 1. Look for an already-created available simulator on the newest iOS runtime first.
for rt in ios_runtimes:
    devs = devices_json.get("devices", {}).get(rt["identifier"], [])
    for target in preferred:
        for d in devs:
            if d.get("isAvailable") and d.get("name") == target:
                print(d["udid"])
                raise SystemExit(0)
    for d in devs:
        if d.get("isAvailable") and fallback_sub in d.get("name", ""):
            print(d["udid"])
            raise SystemExit(0)

# 2. Otherwise create one from available device types on the newest iOS runtime.
rt_id = ios_runtimes[0]["identifier"]
dts = devicetypes_json.get("devicetypes", [])
chosen_dt = None
for target in preferred:
    for dt in dts:
        if dt.get("name") == target:
            chosen_dt = dt
            break
    if chosen_dt:
        break
if not chosen_dt:
    for dt in dts:
        if fallback_sub in dt.get("name", ""):
            chosen_dt = dt
            break
if not chosen_dt:
    raise SystemExit(f"No matching simulator device type found for {kind}")

udid = subprocess.check_output(
    ["xcrun", "simctl", "create", f"Passage-CI-{kind}", chosen_dt["identifier"], rt_id],
    text=True,
).strip()
print(udid)
PY
}

IPHONE_UDID="$(pick_or_create_sim iphone)"
IPAD_UDID="$(pick_or_create_sim ipad)"
echo "Selected simulators: iPhone=${IPHONE_UDID} iPad=${IPAD_UDID}"

boot_sim() {
    local udid="$1"
    xcrun simctl boot "$udid" 2>/dev/null || true
    xcrun simctl bootstatus "$udid" -b
    xcrun simctl ui "$udid" appearance light || true
    xcrun simctl status_bar "$udid" override \
        --time "9:41" \
        --batteryState charged \
        --batteryLevel 100 \
        --wifiBars 3 \
        --cellularMode active \
        --cellularBars 4 \
        --operatorName "" || true
}

boot_sim "$IPHONE_UDID"
boot_sim "$IPAD_UDID"

echo "Building Debug iOS Simulator Passage.app..."
xcodebuild -project Passage.xcodeproj -scheme Passage \
    -configuration Debug \
    -destination "id=${IPHONE_UDID}" \
    -derivedDataPath "$DERIVED" \
    CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="-" CODE_SIGN_STYLE=Manual PROVISIONING_PROFILE_SPECIFIER="" \
    build -quiet

xcrun simctl install "$IPHONE_UDID" "$APP_BUNDLE"
xcrun simctl install "$IPAD_UDID" "$APP_BUNDLE"

capture_sim() {
    local udid="$1"
    local out_path="$2"
    shift 2
    echo "Capturing ${out_path} ($*)"
    xcrun simctl terminate "$udid" de.convexio.passage 2>/dev/null || true
    xcrun simctl launch "$udid" de.convexio.passage -PassageDemo YES "$@" >/dev/null
    sleep "${WAIT:-4}"
    xcrun simctl io "$udid" screenshot --type=png "$out_path" >/dev/null
}

# Warm up first launch on each freshly booted simulator so cold start doesn't catch the PrivacyCover.
xcrun simctl launch "$IPHONE_UDID" de.convexio.passage -PassageDemo YES >/dev/null
sleep 6
xcrun simctl terminate "$IPHONE_UDID" de.convexio.passage 2>/dev/null || true

# iPhone 6.9" set
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/1-store.png"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/2-entry.png"    -PassageRoute "entry:social/mastodon"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/3-search.png"   -PassageRoute "search:mail"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/4-autofill.png" -PassageRoute "autofill:https://mail.example.com"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/5-passkey.png"  -PassageRoute "autofillpasskey:example.com"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/6-new.png"      -PassageRoute "new:"
capture_sim "$IPHONE_UDID" "${IPHONE_OUT}/7-audit.png"    -PassageRoute "audit"

# iPad 13" set
capture_sim "$IPAD_UDID" "${IPAD_OUT}/1-entry.png"    -PassageRoute "entry:social/mastodon"
capture_sim "$IPAD_UDID" "${IPAD_OUT}/2-folders.png"  -PassageRoute "folder:finance"
capture_sim "$IPAD_UDID" "${IPAD_OUT}/3-autofill.png" -PassageRoute "autofill:https://mail.example.com"
capture_sim "$IPAD_UDID" "${IPAD_OUT}/4-audit.png"    -PassageRoute "audit"

python3 - "$IPHONE_OUT" "$IPAD_OUT" <<'PY'
import pathlib, struct, sys
for arg in sys.argv[1:]:
    for p in sorted(pathlib.Path(arg).glob("*.png")):
        data = p.read_bytes()
        w, h = struct.unpack(">II", data[16:24])
        print(f"verified {p}: {w}x{h} ({len(data)} bytes)")
PY
