#!/usr/bin/env bash
# Run from a checkout with an Expo Android prebuild. Optionally specify
# an emulator serial to run real Keystore and React Native bridge tests.
set -euo pipefail
cd "$(dirname "$0")/.."
module=react-native-biometric-signature
aar="android/build/outputs/aar/$module-release.aar"
apk="android/build/outputs/apk/androidTest/debug/$module-debug-androidTest.apk"
gradle=(example/android/gradlew -p example/android --max-workers=3)
if [[ $# -gt 0 ]]; then
  [[ "$1" =~ ^emulator-[0-9]+$ ]] || { echo "Expected an emulator serial" >&2; exit 2; }
  device=(adb -s "$1")
  [[ "$("${device[@]}" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
fi
"${gradle[@]}" ":$module:testDebugUnitTest"
for enabled in false true; do
  tasks=(":$module:assembleRelease")
  if [[ $# -gt 0 ]]; then tasks+=(":$module:assembleDebugAndroidTest"); fi
  "${gradle[@]}" "-PbiometricSignature.xwing=$enabled" "${tasks[@]}"
  entries=$(unzip -Z1 "$aar")
  if [[ "$enabled" == true ]]; then
    for abi in arm64-v8a armeabi-v7a x86 x86_64; do
      grep -Fx "jni/$abi/libbiometric_signature_xwing.so" <<< "$entries"
    done
  elif grep -Fq 'libbiometric_signature_xwing.so' <<< "$entries"; then
    echo "Found X-Wing in disabled build" >&2
    exit 1
  fi
  if [[ $# -gt 0 ]]; then
    "${device[@]}" install -r -t "$apk"
    result=$("${device[@]}" shell am instrument -w -e xwing "$enabled" \
      com.biometricsignature.test/androidx.test.runner.AndroidJUnitRunner)
    echo "$result"
    grep -Eq '^OK \([1-9][0-9]* tests?\)' <<< "$result"
  fi
done
