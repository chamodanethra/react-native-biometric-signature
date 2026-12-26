# Changelog

## 3.1.0

This release ports the Android and iOS changes from Flutter `biometric_signature` 14.2.0. It adds a custom fallback button to biometric prompts. It fixes a way to lose a P-256 key on Android and failing bulk deletion on iOS, and it reports more precise error codes. Some codes change for every app, so read the upgrade notes first.

### Upgrade notes

- **Rebuild the app** so that the JS and native code match. Existing keys keep working.
- **`BiometricError` has a new value**, `userFallback`. An exhaustive `switch` needs the new case or a default. More values may follow in minor releases. `normalizeBiometricError` now maps `LAErrorUserFallback` to it.
- **Android error codes:** a prompt that the system cancels returns `systemCanceled` instead of `userCanceled`. Sending the app to the background usually still returns `userCanceled`. Insufficient storage returns `unknown` instead of `systemCanceled`. A sensor that becomes unavailable while the prompt is open returns `notAvailable` instead of `unknown`.
- **iOS error codes:** when its prompt fails, `createKeys` with `enforceBiometric` returns the cause, such as `lockedOut`, `notEnrolled`, `passcodeNotSet` or `notAvailable`. It used to return `userCanceled` every time. P-256 decryption and RSA operations can return `userCanceled`, `lockedOut` or `authenticationFailed` where they returned `unknown`.
- **`attestationErrorCode` is also set when `createKeys` fails** because the key cannot be attested. It then has the same value as `code`, and `attestationError` has the details. If your code takes these fields to mean that an unattested key was created, check `code` as well.

### Added

- `fallbackButtonText` on creation, signing, decryption and `simplePrompt`. On prompts that accept only biometrics it labels a button for another way to continue, such as "Use password". Tapping it returns `userFallback`. Android shows it in place of Cancel. iOS keeps Cancel and adds the button when the system offers a fallback. See [Prompt buttons](./README.md#prompt-buttons) for when the label is ignored.

### Fixed

- **Android:** cancelling the prompt while replacing a P-256 key that decrypts with `classical` no longer loses the old key. Creating such a key now prompts before anything is deleted, and only once. With `enforceBiometric` it used to prompt twice. The AES key that protects the decryption key is now made in app memory and imported into the Keystore, where it can only decrypt. `useStrongBox: true` still requires StrongBox for it.
- **iOS:** `listKeyAliases` and `deleteAllKeys` work when the app's Keychain holds an item that needs the user, such as an X-Wing key with `requireAuthentication` (the default), or a password or key that another library keeps behind Face ID. Such an item made `listKeyAliases` reject with `notAvailable` and `deleteAllKeys` return `false` without deleting anything.
- **iOS:** the `createKeys` prompt offers the passcode when `useDeviceCredentials` is true. Its passcode button was always hidden.
- A blank `promptMessage` shows the default text instead of rejecting with a `TypeError`, and a blank `cancelButtonText` shows the default label.

## 3.0.0

This release ports the Android and iOS changes from Flutter `biometric_signature` 12.0.1 through 14.1.0. **Read the [migration guide](./MIGRATION.md) before upgrading**, especially if version 2.0.1 created Android decryption keys.

### Breaking changes

- Replace `signatureType` and `enableDecryption` with ordered `keyTypes` and `decryptionAlgorithms`. Results expose `keyType` and `decryptionAlgorithm` in place of the old algorithm and size fields.
- Key creation defaults to RSA-2048 and Base64 public keys. Creation replaces an existing key unless `failIfExists` is set. Use a fresh alias when rotating keys.
- The default alias is `null`. Strings, including names beginning with `biometric_key_`, are literal aliases. New names must be 1–128 UTF-8 bytes and cannot contain NUL.
- Only Flutter-compatible storage layouts are supported. Recover Android 2.x RSA and EC decryption data with a 2.x build before upgrading. Version 3 leaves those separate records untouched.
- Metadata lookups and enumeration can reject on temporary storage failures. Rebuild the app to deploy the new JS and native contracts together.

### Added

- RSA-3072, ECDSA P-384 and ML-DSA-65/87 on supporting devices, alongside RSA-2048 and ECDSA P-256. Discover support with `supportedKeyTypes` and `supportedDecryptionAlgorithms`.
- `createSignatureFromBytes`, `decryptBytes` and `listKeyAliases`. Byte inputs accept `Uint8Array` and numeric arrays. Byte results remain numeric arrays.
- Preview X-Wing HPKE decryption with optional `info`, CryptoKit and an opt-in portable provider shared by Android and iOS. Expo projects can enable it with `xwing: true`.
- Authentication policy reporting, optional unattended keys, signing-key security levels and Android attestation modes with leaf-first DER certificate chains. Strict StrongBox opt-in remains available.
- An Expo API explorer, a Go sender and a Node.js signature verifier. Native tests, cryptographic vectors and package-install checks now run in CI.

### Fixed

- Android reports `biometricHardware` independently of enrollment. `simplePrompt` uses the requested strength for both availability and authentication. The Device tab refreshes when strength changes and displays hardware separately.
- The Expo example adopts the scene lifecycle required to launch with the iOS 27 SDK.
- Key lifecycle handling now distinguishes absent, invalidated and temporarily inaccessible records. Android cleanup limits file deletion to managed record names. Apple migration authenticates before retiring legacy material.
- RSA decryption restricts legacy padding fallback. Incomplete X-Wing records retain their alias and cannot silently fall back to classical decryption.
- Updated the locked `cross-spawn` and `shell-quote` build dependencies within their existing ranges.

## 2.0.1

### Fixed

- **`allowDeviceCredentials` on `createSignature` / `decrypt` is now honored
  on Android.** The TypeScript `CreateSignatureConfig` and `DecryptConfig`
  have always declared `allowDeviceCredentials?: boolean`, but the Android
  native module hardcoded the prompt authenticators to `BIOMETRIC_STRONG`
  and passed `allowDeviceCredentials = false` into the `BiometricPrompt`
  builder regardless of the config. As a result, callers who created their
  key with `useDeviceCredentials: true` and then passed
  `allowDeviceCredentials: true` to sign/decrypt could not fall back to
  PIN/pattern/passcode. The flag is now threaded through both code paths
  (hybrid-EC and RSA decrypt + the signature path).
- **Release-build biometric type detection on Android.** Added
  `android/proguard-rules.pro` (wired via `consumerProguardFiles`) keeping
  `androidx.biometric.BiometricManager#getStrings(int)` and
  `BiometricManager$Strings#getButtonLabel()` / `getPromptMessage()` /
  `getSettingButtonLabel()`. These are invoked via reflection by
  `BiometricSignatureModule#resolveBiometricTypes` to disambiguate
  face/fingerprint/iris on devices that advertise multiple BIOMETRIC_STRONG
  modalities. Without these rules, R8 would rename or strip the methods in
  consumer release builds and the label-matching path would silently fall
  back to feature-flag-only detection. The rules are now shipped to
  consumers automatically.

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
