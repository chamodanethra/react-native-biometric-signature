# Changelog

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
