#!/usr/bin/env bash
# Build an isolated iPhone app against the actual Swift bridge. Never run
# these Keychain tests on a developer's existing device or simulator.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${TMPDIR:-/tmp}/bsig-simulator.XXXXXXXX")
device=
cleanup() {
    if [[ -n "$device" ]]; then
        xcrun simctl shutdown "$device" >/dev/null 2>&1 || true
        xcrun simctl delete "$device"
    fi
    find "$work" -depth -delete
}
trap cleanup EXIT

app="$work/BiometricTests.app"
bundle=dev.biometric.signature.tests
mkdir -p "$app"
# The simulator reads application-identifier from __TEXT,__entitlements.
# Use an app-local identifier so the tests have their own Keychain namespace.
cat > "$work/entitlements.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>application-identifier</key><string>BSIGTEST01.$bundle</string>
</dict></plist>
PLIST
xcrun --sdk iphonesimulator swiftc -target "$(uname -m)-apple-ios26.0-simulator" \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$work/entitlements.plist" \
    ios/Core/*.swift ios/*.swift scripts/apple/simulator_tests.swift -o "$app/BiometricTests"
cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleIdentifier</key><string>$bundle</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleExecutable</key><string>BiometricTests</string>
    <key>CFBundleName</key><string>BiometricTests</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>MinimumOSVersion</key><string>26.0</string>
    <key>NSFaceIDUsageDescription</key><string>Test biometric signatures.</string>
</dict></plist>
PLIST
codesign --force --sign - "$app"

pair=$(xcrun simctl list runtimes -j | python3 -c '
import json, sys
runtimes = [r for r in json.load(sys.stdin)["runtimes"] if r["isAvailable"] and r["platform"] == "iOS"]
for runtime in sorted(runtimes, key=lambda r: tuple(map(int, r["version"].split("."))), reverse=True):
    if int(runtime["version"].split(".")[0]) < 26: break
    for model in runtime["supportedDeviceTypes"]:
        if model["productFamily"] == "iPhone" and model["name"].endswith(" Pro"):
            print(runtime["identifier"], model["identifier"])
            sys.exit()
sys.exit("Install an iOS 26+ iPhone simulator runtime to run this suite.")
')
read -r runtime model <<< "$pair"
device=$(xcrun simctl create "BiometricTests-$$" "$model" "$runtime")
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$app"
xcrun simctl launch --console "$device" "$bundle" | tee "$work/result"
grep -Fq 'Simulator Keychain checks passed' "$work/result"

# A successful link can still leave the development client unable to launch
# (for example, when the SDK requires a scene delegate). Use the same isolated
# simulator and sign a disposable copy of the unsigned simulator build.
if [[ $# -gt 0 ]]; then
    explorer="$work/BiometricSignatureExample.app"
    ditto "$1" "$explorer"
    codesign --force --sign - "$explorer"
    xcrun simctl install "$device" "$explorer"
    pid=$(xcrun simctl launch "$device" biometricsignature.example | awk '{print $NF}')
    [[ "$pid" =~ ^[0-9]+$ ]]
    sleep 6
    ps -p "$pid" -o comm= | grep -q '/BiometricSignatureExample$'
    echo 'Expo iOS development client launched'
fi
