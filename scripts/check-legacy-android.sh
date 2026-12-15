#!/usr/bin/env bash
# Run from the package root after npm run build, or pass a packed .tgz.
# Requirements: Node 24, Java 17 and the Android SDK for React Native 0.76.9.
set -euo pipefail
work="$(mktemp -d "${TMPDIR:-/tmp}/rnbs-legacy.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
if [ "$#" -gt 0 ]; then
  cp "$1" "$work/library.tgz"
else
  name="$(npm pack --silent --ignore-scripts --pack-destination "$work")"
  mv "$work/$name" "$work/library.tgz"
fi
cd "$work"
template="$(npm pack --silent @react-native-community/template@0.76.9)"
tar -xzf "$template"
cd package/template
npm install --ignore-scripts --no-audit --no-fund "$work/library.tgz"
echo "import { supportedKeyTypes } from 'react-native-biometric-signature'; export default supportedKeyTypes;" > LegacyCheck.js
./node_modules/.bin/react-native bundle --dev false --platform android \
  --max-workers 2 --entry-file LegacyCheck.js --bundle-output "$work/index.android.bundle"
cd android
./gradlew --no-daemon --max-workers=2 -PnewArchEnabled=false \
  -PreactNativeArchitectures=arm64-v8a :app:assembleDebug
grep -r -q 'IS_NEW_ARCHITECTURE_ENABLED = false' app/build/generated/source/buildConfig
grep -r -q 'new BiometricSignaturePackage()' app/build/generated/autolinking
