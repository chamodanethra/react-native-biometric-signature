# Changelog

## 2.0.0

### BREAKING CHANGES

Reworked the on-device storage layout (AndroidKeyStore alias scheme and iOS
Keychain tag/service shape) to be **byte-compatible with the Flutter
`biometric_signature` plugin**. Any keys created by previous versions of
this plugin are no longer readable after upgrade — callers must call
`createKeys` again on first launch to re-enroll.

- Default alias on both platforms is now `"biometric_key"` (previously
  `"com.visionflutter.biometric_signature.default_key"`).
- A user-supplied alias `"foo"` now maps to the storage entry
  `"biometric_key_foo"` (previously `"foo"` passed through verbatim).
- iOS Secure-Enclave EC key tag is now
  `"com.visionflutter.eckey"` (default) or
  `"com.visionflutter.eckey_<alias>"`. The same SE EC key is reused for
  both EC-only signing and RSA-hybrid wrapping — matching Flutter's
  single-key-two-purposes layout.
- iOS wrapped RSA private-key blob is now stored as a
  `kSecClassGenericPassword` item with
  `kSecAttrService == kSecAttrAccount == "biometric_key[_<alias>]"`,
  no longer under the `react_native_biometric_signature.metadata` service.
- iOS UserDefaults `KeyMetadata` cache is now optional — when a Keychain
  entry exists without a cache (e.g. created by a sibling Flutter app),
  the plugin synthesizes defaults and derives the public key on demand.

### Cross-plugin compatibility

Apps built with `react-native-biometric-signature` and apps built with the
Flutter `biometric_signature` plugin now produce **byte-identical RSA
signatures** for the same payload + same alias when they share:

- Android: the same `applicationID` AND the same APK signing certificate.
- iOS: the same Apple Team ID AND the same Bundle ID (so they fall into
  the same default Keychain access group `teamid.bundle.id`).

EC-mode signatures will not be byte-identical run-to-run (ECDSA is
non-deterministic), but the public keys and Keychain/KeyStore entries are
shared.

## 1.0.0

- Initial npm release of `react-native-biometric-signature`.
- Added mirrored Flutter-style API methods for biometric availability, key creation, signing, decryption, key deletion, key metadata, prompt-only authentication, and device lock checks.
- Added React Native convenience aliases and hooks.
- Added iOS Keychain/Secure Enclave and Android Keystore implementations with Legacy Architecture and TurboModule support.
- Added Expo config plugin for `NSFaceIDUsageDescription` and Android `USE_BIOMETRIC` / `USE_FINGERPRINT` permission injection.
- Added example app, Jest tests, TypeScript declarations, and builder-bob package outputs.
- Hardening before publish:
  - Documented platform-specific behaviour on the `BiometricError` union (`lockedOutPermanent` cross-platform, `securityUpdateRequired` Android-only).
  - Expanded Jest coverage to `deleteKeys`, `deleteAllKeys`, `getKeyInfo`, `simplePrompt` success path, `isDeviceLockSet`, `useBiometricAvailability` refresh-on-mount, and `useBiometricSignature` error-state propagation.
