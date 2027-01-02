# List recipes
default:
    @just --list

# Run the PassageKit tests on macOS (interop tests need `age` 1.3+ on PATH)
test:
    cd PassageKit && swift test

# Run the Rust CLI & relay test suite (including all 147 C2SP/CCTV age vectors)
test-cli:
    cd cli && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

# Build release Rust binaries (`passage`, `passage-relay`, `passage-uhid-broker`, `passage-nmh`)
build-cli:
    cd cli && cargo build --release -p passage-cli -p passage-relay -p passage-fido

# Build the iOS app for the simulator, without signing
build:
    xcodebuild -project Passage.xcodeproj -scheme Passage \
        -destination 'generic/platform=iOS Simulator' \
        -derivedDataPath .build/xcode build CODE_SIGNING_ALLOWED=NO -quiet

# Build the macOS app, without signing
build-mac:
    xcodebuild -project Passage.xcodeproj -scheme Passage \
        -destination 'generic/platform=macOS' \
        -derivedDataPath .build/xcode-mac build CODE_SIGNING_ALLOWED=NO -quiet

# Refresh the vendored C2SP/CCTV age test vectors from a local checkout
update-testkit cctv="~/repos/github.com/C2SP/CCTV":
    rsync -a --delete --exclude SOURCE.txt {{cctv}}/age/testdata/ PassageKit/Tests/AgeCryptoTests/testkit/
    printf 'Test vectors from https://github.com/C2SP/CCTV/tree/%s/age/testdata\nThe CCTV license allows vendoring without attribution.\n' \
        "$(git -C {{cctv}} rev-parse HEAD)" > PassageKit/Tests/AgeCryptoTests/testkit/SOURCE.txt

# Build, install and launch in the booted Simulator, then screenshot to .build/shots/<name>.png.
# Debug launch args: -PassageDemo YES, -PassageRoute entry:<path>|folder:<path>|search:<q>|keys|identity|settings|audit
screenshot name *args:
    scripts/sim-screenshot.sh {{name}} {{args}}

# Generate all macOS App Store screenshots (2560x1600) into AppStore/Screenshots/macOS/
screenshots-mac:
    scripts/mac-screenshots.sh

# Generate all iPhone 6.9" and iPad 13" App Store screenshots via iOS Simulator
screenshots-ios:
    scripts/ios-screenshots.sh

# Generate all App Store screenshots (macOS + iOS/iPadOS)
screenshots: screenshots-mac screenshots-ios

# App Store Connect API key for uploads (not secret: key ID and issuer; the .p8 stays outside the repo)
asc_key_path := env("ASC_KEY_PATH", env("HOME") / "Sync/iOS/AuthKey_3A599XK56K.p8")
asc_key_id := env("ASC_KEY_ID", "3A599XK56K")
asc_issuer_id := env("ASC_ISSUER_ID", "d0b42cf4-c835-4b8d-9dcf-6d73d02d3ef5")
asc_auth := "-authenticationKeyPath '" + asc_key_path + "' -authenticationKeyID " + asc_key_id + " -authenticationKeyIssuerID " + asc_issuer_id

# Archive a Release build and upload it to App Store Connect / TestFlight. Needs an Apple
# Distribution certificate in the login keychain; signing and upload use the API key.
testflight:
    mkdir -p .build
    rm -rf .build/Passage.xcarchive .build/export
    xcodebuild -project Passage.xcodeproj -scheme Passage -configuration Release -destination 'generic/platform=iOS' \
        -archivePath .build/Passage.xcarchive -derivedDataPath .build/xcode-archive archive -allowProvisioningUpdates {{asc_auth}} > .build/archive.log 2>&1 \
        || (grep -E ": error: " .build/archive.log | sort -u; exit 1)
    # System PATH: Xcode's export breaks with Homebrew's rsync 3.x ("Copy failed").
    env PATH=/usr/bin:/bin:/usr/sbin:/sbin xcodebuild -exportArchive -archivePath .build/Passage.xcarchive -exportPath .build/export \
        -exportOptionsPlist Config/ExportOptions.plist -allowProvisioningUpdates {{asc_auth}}

# Archive a macOS Release build and upload it to App Store Connect / TestFlight.
testflight-mac:
    mkdir -p .build
    rm -rf .build/Passage-macOS.xcarchive .build/export-mac
    xcodebuild -project Passage.xcodeproj -scheme Passage -configuration Release -destination 'generic/platform=macOS' \
        -archivePath .build/Passage-macOS.xcarchive -derivedDataPath .build/xcode-archive-mac archive -allowProvisioningUpdates {{asc_auth}} > .build/archive-mac.log 2>&1 \
        || (grep -E ": error: " .build/archive-mac.log | sort -u; exit 1)
    env PATH=/usr/bin:/bin:/usr/sbin:/sbin xcodebuild -exportArchive -archivePath .build/Passage-macOS.xcarchive -exportPath .build/export-mac \
        -exportOptionsPlist Config/ExportOptions.plist -allowProvisioningUpdates {{asc_auth}}

# Archive a Release build and upload it to App Store Connect / TestFlight (headless CI, manual App Store profiles).
testflight-ci:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p .build
    rm -rf .build/Passage.xcarchive .build/export
    extra_args=()
    if [ -n "${KEYCHAIN_PATH:-}" ]; then
        extra_args+=("OTHER_CODE_SIGN_FLAGS=--keychain ${KEYCHAIN_PATH}")
    fi
    xcodebuild -project Passage.xcodeproj -scheme Passage -configuration Release -destination 'generic/platform=iOS' \
        -xcconfig Config/Release-CI.xcconfig ${extra_args[@]+"${extra_args[@]}"} \
        -archivePath .build/Passage.xcarchive -derivedDataPath .build/xcode-archive archive \
        -authenticationKeyPath "{{asc_key_path}}" -authenticationKeyID "{{asc_key_id}}" -authenticationKeyIssuerID "{{asc_issuer_id}}" \
        > .build/archive.log 2>&1 \
        || { grep -E "(^| )error:|FAILED|errSec|CodeSign|codesign|Provisioning" .build/archive.log | tail -n 80; echo "--- tail of .build/archive.log ---"; tail -n 40 .build/archive.log; exit 1; }
    env PATH=/usr/bin:/bin:/usr/sbin:/sbin xcodebuild -exportArchive -archivePath .build/Passage.xcarchive -exportPath .build/export \
        -exportOptionsPlist Config/ExportOptions-iOS-CI.plist \
        -authenticationKeyPath "{{asc_key_path}}" -authenticationKeyID "{{asc_key_id}}" -authenticationKeyIssuerID "{{asc_issuer_id}}"

# Archive a macOS Release build and upload it to App Store Connect / TestFlight (headless CI, manual App Store profiles).
testflight-mac-ci:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p .build
    rm -rf .build/Passage-macOS.xcarchive .build/export-mac
    extra_args=()
    if [ -n "${KEYCHAIN_PATH:-}" ]; then
        extra_args+=("OTHER_CODE_SIGN_FLAGS=--keychain ${KEYCHAIN_PATH}")
    fi
    xcodebuild -project Passage.xcodeproj -scheme Passage -configuration Release -destination 'generic/platform=macOS' \
        -xcconfig Config/Release-CI.xcconfig ${extra_args[@]+"${extra_args[@]}"} \
        -archivePath .build/Passage-macOS.xcarchive -derivedDataPath .build/xcode-archive-mac archive \
        -authenticationKeyPath "{{asc_key_path}}" -authenticationKeyID "{{asc_key_id}}" -authenticationKeyIssuerID "{{asc_issuer_id}}" \
        > .build/archive-mac.log 2>&1 \
        || { grep -E "(^| )error:|FAILED|errSec|CodeSign|codesign|Provisioning" .build/archive-mac.log | tail -n 80; echo "--- tail of .build/archive-mac.log ---"; tail -n 40 .build/archive-mac.log; exit 1; }
    env PATH=/usr/bin:/bin:/usr/sbin:/sbin xcodebuild -exportArchive -archivePath .build/Passage-macOS.xcarchive -exportPath .build/export-mac \
        -exportOptionsPlist Config/ExportOptions-macOS-CI.plist \
        -authenticationKeyPath "{{asc_key_path}}" -authenticationKeyID "{{asc_key_id}}" -authenticationKeyIssuerID "{{asc_issuer_id}}"

# Upload the existing archive (.build/Passage.xcarchive) without rebuilding. Run in a GUI
# Terminal the first time, so macOS can ask to let codesign use the distribution key.
upload:
    rm -rf .build/export
    env PATH=/usr/bin:/bin:/usr/sbin:/sbin xcodebuild -exportArchive -archivePath .build/Passage.xcarchive -exportPath .build/export \
        -exportOptionsPlist Config/ExportOptions.plist -allowProvisioningUpdates
