# react-native-biometric-signature

Biometric key creation, signing, authentication prompts, and decryption for React Native on iOS and Android.

This package mirrors the public platform API concepts of Flutter's `biometric_signature` package as closely as practical, while keeping the React Native API idiomatic with TypeScript types, convenience aliases, and hooks. It has its own npm release line starting at `1.0.0`.

Private keys never leave Keychain/Secure Enclave or Android Keystore. Expo Go is not supported because this package includes custom native code.

## Installation

```sh
npm install react-native-biometric-signature
```

## React Native Compatibility

- Minimum supported React Native version: `0.74`.
- Recommended React Native version: `0.83.6`.
- Supported peer range: `>=0.74 <1.0`.

The minimum is the package's peer dependency floor. The recommended version is the version used by this repository's bare-library validation tooling and Expo SDK `55.0.24` example app.

### Bare React Native

React Native autolinking handles Android and iOS.

```sh
cd ios
pod install
```

Add a Face ID usage string to `ios/*/Info.plist`:

```xml
<key>NSFaceIDUsageDescription</key>
<string>Use Face ID to create biometric signatures.</string>
```

### Expo Development Builds

This package works with Expo development builds and EAS Build. It does not work in Expo Go.

Add the config plugin:

```json
{
  "expo": {
    "plugins": [
      [
        "react-native-biometric-signature",
        {
          "faceIDUsageDescription": "Use Face ID to create biometric signatures."
        }
      ]
    ]
  }
}
```

Then prebuild or build with EAS:

```sh
npx expo prebuild
eas build --platform ios
eas build --platform android
```

The plugin writes `NSFaceIDUsageDescription` into the generated iOS Info.plist.

## Platform Setup

### iOS

- Uses Keychain and Secure Enclave for ECDSA keys.
- Secure Enclave is required for ECDSA keys.
- Uses a hybrid RSA structure for `signatureType: 'rsa'`: a software RSA private key is encrypted by a Secure Enclave EC wrapping key and unwrapped only after biometric authentication.
- Supports biometric enrollment invalidation with `setInvalidatedByBiometricEnrollment`.
- Requires `NSFaceIDUsageDescription` for Face ID.
- Expected outcomes such as cancellation, lockout, no enrollment, key invalidation, and missing passcode are normalized into result objects.

### Android

- Uses Android Keystore and AndroidX Biometric.
- Uses `BiometricPrompt` for key operations and prompt-only auth.
- Strong biometrics are used for key-bound signing/decryption.
- `simplePrompt` can use weak biometrics with `biometricStrength: 'weak'`.
- Optional device credential fallback is supported where platform cryptographic prompts allow it.
- `useStrongBox: true` requests StrongBox-backed key material on Android 9.0+ and returns `notAvailable` if StrongBox cannot satisfy the request.
- Key management and post-auth cryptographic work are dispatched with Kotlin coroutines; file, KeyStore, and crypto operations run on `Dispatchers.IO`, while biometric prompts remain on the main thread.
- Key creation mirrors the Flutter package's platform modes:
  - `signatureType: 'rsa'`, `enableDecryption: false`: Android Keystore RSA signing key.
  - `signatureType: 'rsa'`, `enableDecryption: true`: Android Keystore RSA signing key plus RSA OAEP decrypting key.
  - `signatureType: 'ecdsa'`, `enableDecryption: false`: Android Keystore EC signing key.
  - `signatureType: 'ecdsa'`, `enableDecryption: true`: hybrid EC mode with an Android Keystore EC signing key and wrapped software ECIES decrypting key.

### Architecture Support

The package includes a TypeScript TurboModule spec and Codegen configuration for the New Architecture. It also exports the same native module through the Legacy Architecture NativeModules path for apps with `newArchEnabled=false`.

## Usage

### Imperative API

```ts
import {
  biometricAuthAvailable,
  createKeys,
  createSignature,
  getKeyInfo,
} from 'react-native-biometric-signature';

const availability = await biometricAuthAvailable();

if (availability.canAuthenticate) {
  const keys = await createKeys('login-key', {
    signatureType: 'ecdsa',
    setInvalidatedByBiometricEnrollment: true,
  });

  const keyInfo = await getKeyInfo('login-key', true);

  const signature = await createSignature(
    'server-issued-challenge',
    'login-key',
    { allowDeviceCredentials: false },
    'base64',
    'pem',
    'Sign in'
  );
}
```

### Hook API

Hooks never show biometric prompts on mount. Prompting methods must be called explicitly, usually from a button press.

```tsx
import { Button, Text } from 'react-native';
import { useBiometricSignature } from 'react-native-biometric-signature';

export function LoginScreen() {
  const biometrics = useBiometricSignature({ keyAlias: 'login-key' });

  return (
    <>
      <Text>{biometrics.lastSignature?.signature}</Text>
      <Button
        title="Sign challenge"
        onPress={() => {
          void biometrics.createSignature('server-issued-challenge');
        }}
      />
    </>
  );
}
```

## API Reference

### `biometricAuthAvailable(): Promise<BiometricAvailability>`

Checks whether biometric authentication is available and enrolled.

### `createKeys(keyAlias?, config?, keyFormat?, promptMessage?): Promise<KeyCreationResult>`

Creates a biometric signing key. Defaults:

- `keyAlias`: `com.visionflutter.biometric_signature.default_key`
- `keyFormat`: `pem`
- `signatureType`: `ecdsa`

Use `signatureType: 'rsa'` for compatibility with server verification stacks that expect RSA signatures. Use `enableDecryption: true` to create an additional RSA decrypting key.

On Android, pass `useStrongBox: true` to require StrongBox-backed Keystore material:

```ts
await createKeys('login-key', {
  signatureType: 'ecdsa',
  enableDecryption: true,
  useStrongBox: true,
});
```

On iOS, ECDSA keys and RSA wrapping keys are Secure Enclave-backed. RSA mode is hybrid: the RSA private key is generated in software, encrypted by a Secure Enclave EC key, and unwrapped only after authentication.

### `createSignature(payload, keyAlias?, config?, signatureFormat?, keyFormat?, promptMessage?): Promise<SignatureResult>`

Prompts the user and signs the exact UTF-8 bytes of `payload`. Defaults:

- `signatureFormat`: `base64`
- `keyFormat`: `pem`

### `decrypt(payload, keyAlias?, payloadFormat?, config?, promptMessage?): Promise<DecryptResult>`

Prompts the user and decrypts data using the decrypting key created by `createKeys(..., { enableDecryption: true })`. Defaults to `payloadFormat: 'base64'`.

### `deleteKeys(keyAlias?): Promise<boolean>`

Deletes the signing key and paired decrypting key for one alias.

### `deleteAllKeys(): Promise<boolean>`

Deletes keys created and tracked by this package.

### `getKeyInfo(keyAlias?, checkValidity?, keyFormat?): Promise<KeyInfo>`

Returns existence, validity, algorithm, key size, public key, and hybrid-mode metadata.

### `simplePrompt(promptMessage, config?): Promise<SimplePromptResult>`

Shows an authentication-only biometric prompt. This does not create a signature.

### `isDeviceLockSet(): Promise<boolean>`

Checks whether the device has a passcode, PIN, pattern, or other secure lock configured.

Android uses `KeyguardManager.isDeviceSecure()`. iOS uses `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication, ...)`, matching the Flutter package behavior; on Apple platforms, `true` means the device-owner authentication policy can be evaluated, while `BiometricError.passcodeNotSet` is the stronger signal returned by protected operations when no passcode is configured.

### Convenience Aliases

- `isSensorAvailable()` calls `biometricAuthAvailable()`.
- `biometricKeyExists({ keyAlias, checkValidity, keyFormat })` calls `getKeyInfo(...)`.
- `createBiometricSignature(...)` calls `createSignature(...)`.

## Types

```ts
type AuthenticationType = 'credential' | 'biometric' | 'unknown';
type BiometricType = 'face' | 'fingerprint' | 'iris' | 'multiple' | 'unavailable';
type BiometricStrength = 'strong' | 'weak';
type SignatureType = 'rsa' | 'ecdsa';
type KeyFormat = 'base64' | 'pem' | 'hex' | 'raw';
type SignatureFormat = 'base64' | 'hex' | 'raw';
type PayloadFormat = 'base64' | 'hex' | 'raw';

type BiometricError =
  | 'success'
  | 'userCanceled'
  | 'notAvailable'
  | 'notEnrolled'
  | 'lockedOut'
  | 'lockedOutPermanent'
  | 'keyNotFound'
  | 'keyInvalidated'
  | 'unknown'
  | 'invalidInput'
  | 'securityUpdateRequired'
  | 'notSupported'
  | 'systemCanceled'
  | 'promptError'
  | 'keyAlreadyExists'
  | 'passcodeNotSet';
```

Result and config interfaces are exported from the package:

- `BiometricAvailability`
- `KeyCreationResult`
- `SignatureResult`
- `DecryptResult`
- `KeyInfo`
- `CreateKeysConfig`
- `CreateSignatureConfig`
- `DecryptConfig`
- `SimplePromptConfig`
- `SimplePromptResult`
- `UseBiometricAvailabilityOptions`
- `UseBiometricAvailabilityResult`
- `UseBiometricSignatureOptions`
- `UseBiometricSignatureResult`

## Key And Signature Formats

Public keys:

- `pem`: PEM encoded SubjectPublicKeyInfo
- `base64`: Base64 DER
- `hex`: Hex DER
- `raw`: bytes in `publicKeyBytes`

Signatures:

- `base64`: Base64 signature string
- `hex`: Hex signature string
- `raw`: bytes in `signatureBytes`

No private key export API exists.

## Backend Verification Notes

Use a challenge-response flow:

1. Server issues a single-use challenge or nonce.
2. App signs that challenge with `createSignature`.
3. App sends the signature, key alias/user id, and challenge id to the server.
4. Server verifies the signature with the registered public key.

Do not sign static strings. Challenges should expire quickly and be single use.

## Decryption Notes

Decryption requires keys created with:

```ts
await createKeys('login-key', { enableDecryption: true });
```

The decrypting public key can be sent to a backend. The backend encrypts data for the app, and the app calls `decrypt` with a Base64, Hex, or raw payload.

Platform behavior:

- iOS ECDSA uses Secure Enclave ECIES decryption with the same EC key when decryption is enabled.
- iOS RSA uses the hybrid RSA structure: the RSA private key is software-generated, Secure Enclave-wrapped, and used for RSA OAEP decryption after authentication.
- Android RSA uses a paired Android Keystore RSA OAEP decrypting key.
- Android ECDSA uses hybrid EC mode: the signing key stays in Android Keystore, while a software ECIES decrypting key is wrapped by Android Keystore or StrongBox material.

## Error Handling

Expected biometric outcomes are returned as result objects with `code` and `error` where applicable. Programmer errors still throw, including invalid argument types, missing payloads, unsupported format values, and missing native module initialization.

## Troubleshooting

- `The package does not seem to be linked`: rebuild the native app, run `pod install`, and make sure you are using an Expo development build rather than Expo Go.
- Face ID prompt does not appear on iOS: confirm `NSFaceIDUsageDescription` is present.
- Android prompt fails with no enrollment: enroll a biometric or enable device credentials if the operation supports fallback.
- Android example opens to `NoRouteToHostException`: launch the example with `npm run example:android`; the script forces `REACT_NATIVE_PACKAGER_HOSTNAME=127.0.0.1` so Expo dev-client uses the `adb reverse` connection instead of an unreachable LAN address.
- Key invalidated after biometric changes: recreate keys or set `setInvalidatedByBiometricEnrollment: false` if your threat model allows it.
- Decryption returns `keyNotFound`: create keys with `enableDecryption: true` before using `decrypt`.

## Migration From Flutter `biometric_signature`

The mirrored method names are intentionally stable:

- `biometricAuthAvailable`
- `createKeys`
- `createSignature`
- `decrypt`
- `deleteKeys`
- `deleteAllKeys`
- `getKeyInfo`
- `simplePrompt`
- `isDeviceLockSet`

React Native-specific additions are wrappers and hooks only; they do not replace the mirrored API.

## Example

```sh
npm install
npm run example
npm run example:ios
npm run example:android
```

The example app uses React Native `0.83.6` and targets Expo SDK `55.0.24`.

## License

MIT
