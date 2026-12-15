#!/usr/bin/env bash
# Requires macOS 26+ and Xcode 26+ to exercise CryptoKit. No app build,
# Keychain access, signing entitlement or network connection is needed.
set -euo pipefail

cd "$(dirname "$0")/../.."
swift=ios/Core
core=native/xwing
fixtures=fixtures/xwing
build=$(mktemp -d "${TMPDIR:-/tmp}/bsig-xwing.XXXXXXXX")
trap 'find "$build" -depth -delete' EXIT
export CLANG_MODULE_CACHE_PATH="$build/modules"

xcrun --sdk macosx swiftc "$swift/AppleKeyLifecycle.swift" \
    scripts/apple/apple_key_lifecycle_tests.swift -o "$build/lifecycle"
"$build/lifecycle"

xcrun --sdk macosx swiftc "$swift/AppleKeyLifecycle.swift" "$swift/XWingEngine.swift" \
    "$swift/XWingSupport.swift" "$swift/MLDSASupport.swift" scripts/apple/apple_mldsa_tests.swift -o "$build/mldsa"
"$build/mldsa"

xcrun --sdk macosx swiftc "$swift"/*.swift scripts/apple/apple_engine_tests.swift -o "$build/engine"
"$build/engine"

xcrun --sdk macosx swiftc "$swift"/*.swift ios/*.swift scripts/apple/apple_bridge_tests.swift -o "$build/bridge"
"$build/bridge"

engine=(-DDEBUG "$swift/XWingEngine.swift" scripts/apple/check_xwing_apple.swift)
echo 'Checking the CryptoKit-only build'
xcrun --sdk macosx swiftc "${engine[@]}" -o "$build/platform"
BSIG_XWING_FORCE_CORE=0 "$build/platform" CryptoKit "$fixtures"

echo 'Checking the portable build with each engine'
xcrun --sdk macosx clang -O2 -std=c99 -I "$core/mlkem_native" \
    -c "$core/bsig_xwing.c" -o "$build/core.o"
xcrun --sdk macosx swiftc "${engine[@]}" -DBSIG_XWING_PORTABLE \
    -import-objc-header "$core/include/bsig_xwing.h" "$build/core.o" -o "$build/portable"
BSIG_XWING_FORCE_CORE=0 "$build/portable" CryptoKit "$fixtures"
BSIG_XWING_FORCE_CORE=1 "$build/portable" core "$fixtures"
