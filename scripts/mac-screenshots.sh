#!/usr/bin/env bash
# Generates macOS App Store screenshots (2560x1600 opaque RGB PNG) in AppStore/Screenshots/macOS/.
# Works both locally on a Mac and headlessly on macos-ci (Aqua LaunchAgent session) with zero TCC prompts.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT_DIR="${1:-AppStore/Screenshots/macOS}"
DERIVED=".build/xcode-mac-shots"
APP_BIN="${DERIVED}/Build/Products/Debug/Passage.app/Contents/MacOS/Passage"

mkdir -p "$OUT_DIR"

echo "Building Debug macOS Passage.app..."
xcodebuild -project Passage.xcodeproj -scheme Passage \
    -configuration Debug \
    -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
    build -quiet

# Ad-hoc sign without restricted entitlements so arm64 macOS executes the binary with no provisioning profile.
codesign --force --deep --sign - "${DERIVED}/Build/Products/Debug/Passage.app"

if [ ! -x "$APP_BIN" ]; then
    echo "error: expected binary at $APP_BIN" >&2
    exit 1
fi

capture() {
    local name="$1"
    shift
    local out_path
    out_path="$(pwd)/${OUT_DIR}/${name}.png"
    rm -f "$out_path"
    echo "Capturing macOS screenshot: ${OUT_DIR}/${name}.png ($*)"

    # Launch directly and enforce a hard timeout so CI never hangs if AppKit stalls.
    "$APP_BIN" -PassageDemo YES -PassageAppearance light -PassageSnapshot "$out_path" -PassageSnapshotDelay 3.0 "$@" &
    local pid=$!

    local waited=0
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$waited" -ge 30 ]; then
            echo "error: timed out waiting for snapshot ${name}" >&2
            kill -9 "$pid" 2>/dev/null || true
            exit 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
    wait "$pid" || true

    if [ ! -s "$out_path" ]; then
        echo "error: snapshot was not written to ${out_path}" >&2
        exit 1
    fi
}

capture "1-entry"  -PassageRoute "entry:social/mastodon"
capture "2-audit"  -PassageRoute "audit"
capture "3-search" -PassageRoute "search:example"
capture "4-keys"   -PassageRoute "keys"

python3 - "$OUT_DIR" <<'PY'
import pathlib, struct, sys
out = pathlib.Path(sys.argv[1])
for p in sorted(out.glob("*.png")):
    data = p.read_bytes()
    w, h = struct.unpack(">II", data[16:24])
    color_type = data[25]
    print(f"verified {p}: {w}x{h} color_type={color_type} ({len(data)} bytes)")
    assert (w, h) == (2560, 1600), f"unexpected dimensions {(w, h)} for {p}"
    assert color_type == 2, f"expected opaque RGB PNG (color_type=2), got {color_type} for {p}"
PY
