# react-native-biometric-signature

Sign a server challenge, decrypt a message or show a local authentication prompt on Android and iOS. The library uses Android Keystore and Apple's Keychain and Secure Enclave. JavaScript receives public keys and operation results. Private keys stay in native code.

Version 3 follows the key selection, wire formats and storage conventions of [Flutter biometric_signature 14.2.0](https://github.com/chamodanethra/biometric_signature/tree/e4dae2fb3ef306e0cff4cbdc7c568ede567cf9ba). It supports both TurboModules and the legacy React Native bridge.

> **Upgrading from 2.0.1?** Read the [migration guide](./MIGRATION.md) before changing the binary. Android 2.x decryption records need a migration while 2.x can still read them. Calling `createKeys` on an occupied alias replaces the key by default.

## Install

```sh
npm install react-native-biometric-signature@3
```

To test a local checkout before publication, run `npm ci` and `npm pack` in the library, then install the resulting `react-native-biometric-signature-3.1.0.tgz` in your app. Rebuild both native targets after changing the library or provider configuration.

### Expo

Use a development build. Expo Go lacks the native module. Add the plugin to `app.json`, run `npx expo prebuild` and rebuild with `npx expo run:android` or `npx expo run:ios`.

```json
{
  "expo": {
    "plugins": [
      [
        "react-native-biometric-signature",
        {
          "faceIDUsageDescription": "Use Face ID to approve sign-in.",
          "xwing": true
        }
      ]
    ]
  }
}
```

The optional `xwing` boolean enables the portable provider. Omit it for a standard build. The plugin configures the Android biometric permissions and the iOS Face ID usage description.

### Bare React Native

The package declares React Native 0.74 or later in the 0.x series and React 18.2 or later as peers. Use the minimum OS versions required by your React Native release.

- **Android** uses JDK 17 and defaults to minSdk 24. The library manifest contributes `USE_BIOMETRIC` and `USE_FINGERPRINT`. Prompts need a foreground `FragmentActivity`, such as the standard React Activity.
- **iOS** uses the host React Native deployment target. Set `NSFaceIDUsageDescription` in the app's `Info.plist` and run `cd ios && pod install`.

Older Objective-C apps may need a Swift file in the **app target** to link the Swift runtime. If the linker reports `__swift_FORCE_LOAD_$_swiftCompatibility56`, add a Swift file with `import Foundation` to that target and rebuild.

For portable X-Wing, set `biometricSignature.xwing=true` in `android/gradle.properties` and install the NDK and CMake. On iOS put `ENV['BIOMETRIC_SIGNATURE_XWING'] = 'true'` near the top of the Podfile before installing pods. iOS 26+ can use CryptoKit without the portable code when built with the corresponding SDK and Swift 6.2+. Check support at runtime.

## Enroll once and sign a challenge

Create a key during authenticated enrollment. Store its public key and selected type against the account on the server. Keep the key between launches.

```ts
import {
  createKeys,
  createSignatureFromBytes,
  getKeyInfo,
} from 'react-native-biometric-signature';

const alias = 'login';

export async function enroll() {
  const key = await createKeys(alias, {
    keyTypes: ['ecdsaP256', 'rsa2048'],
    failIfExists: true,
    enforceBiometric: true,
  });
  if (key.code === 'keyAlreadyExists') {
    // Reconcile this key with the existing registration before proceeding.
    return { existing: await getKeyInfo(alias, true) };
  }
  if (key.code !== 'success' || !key.publicKey || !key.keyType) {
    throw new Error(key.code ?? 'Key creation failed');
  }
  return { publicKey: key.publicKey, keyType: key.keyType };
}

export async function signChallenge(challenge: Uint8Array) {
  const proof = await createSignatureFromBytes(challenge, alias);
  if (proof.code === 'userCanceled') return null;
  if (proof.code !== 'success' || !proof.signature) {
    throw new Error(proof.code ?? 'Signing failed');
  }
  return proof.signature;
}
```

Sign the exact bytes your server issued. `createSignature(text, alias)` signs UTF-8 text. If a challenge travels as Base64, decode it first when the server expects the original bytes. The default signature and public key strings use standard Base64.

### Verify on the server

The [Node.js verifier](./example/server/verify.cjs) accepts all six signing types and checks the registered algorithm and size. Run `node scripts/check-vectors.cjs` with a current Node 24 build to test it against Flutter fixtures and malformed inputs.

1. Bind the public key to an authenticated account during registration. Require proof of possession and apply your attestation policy here.
2. Issue a fresh, unpredictable, short-lived challenge for the account, key, session and intended action. Store the exact bytes on the server.
3. Call `verifyProof(registration, expectedBytes, signature)` with the **stored** key and challenge. Never accept a replacement public key or a client-selected challenge in the login response.
4. After verification, atomically consume the matching unexpired challenge once before granting access. Reject replay and races. See [OWASP transaction authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

A signature proves use of a private key. Whether that use required authentication depends on the key policy. A successful `simplePrompt` only authorizes a local UI action.

## Choose keys and algorithms

`createKeys` defaults to `keyTypes: ['rsa2048']`, Base64 public keys and authentication on use. List only acceptable signing types in preference order. Within each supported signing type, the module tries your decryption preferences in order. An omitted or empty `decryptionAlgorithms` requests no decryption capability.

| `keyType` | Signature | Android | iOS |
| --- | --- | --- | --- |
| `rsa2048` | RSA PKCS#1 v1.5, SHA-256 | Keystore, StrongBox eligible | Software RSA wrapped by a Secure Enclave key |
| `ecdsaP256` | ECDSA P-256, SHA-256, DER | Keystore, StrongBox eligible | Secure Enclave |
| `rsa3072` | RSA PKCS#1 v1.5, SHA-256 | Keystore | Software RSA wrapped by a Secure Enclave key |
| `ecdsaP384` | ECDSA P-384, SHA-384, DER | Keystore | Unsupported |
| `mlDsa65` | ML-DSA-65, empty context | Capable Keystore | Capable Secure Enclave |
| `mlDsa87` | ML-DSA-87, empty context | Capable Keystore | Capable Secure Enclave |

Android ML-DSA needs API 37+, a hardware Keystore feature version of at least 500 and the requested generator. Apple ML-DSA requires the iOS 26 SDK, iOS 26+ and a successful Secure Enclave probe. The portable X-Wing build flag has no effect on ML-DSA signing.

```ts
import {
  createKeys,
  supportedKeyTypes,
  supportedDecryptionAlgorithms,
} from 'react-native-biometric-signature';

const signers = await supportedKeyTypes(['mlDsa65', 'ecdsaP256']);
const decryptors = await supportedDecryptionAlgorithms();
const vault = await createKeys('vault-v1', {
  keyTypes: ['mlDsa65', 'ecdsaP256'],
  decryptionAlgorithms: ['xWing', 'classical'],
  failIfExists: true,
});
```

This can pair ML-DSA with X-Wing. If only classical decryption is available, selection skips ML-DSA and tries P-256. To require X-Wing, list only `'xWing'`. An empty `keyTypes` returns `invalidInput`. If no supported combination exists, selection returns `notSupported` before prompting or replacing an existing key. Capability queries can take an optional filter and return the supported choices. Creation can still fail because of policy, enrollment or provider errors.

## Authentication policy and hardware

| Creation option | Behavior |
| --- | --- |
| `requireAuthentication` | Defaults to `true`. Setting it to `false` allows unattended operations and suppresses prompts, including creation. Such a key cannot establish user presence. |
| `enforceBiometric` | Defaults to `false`. Requests authentication during creation, before an existing key is replaced. On Android, a P-256 key that decrypts with `classical` prompts either way unless `requireAuthentication` is `false`. |
| `setInvalidatedByBiometricEnrollment` | Defaults to `true` for biometric-only keys. Enrollment changes may invalidate the key. Credential-enabled and unattended keys have different guarantees. |
| `useDeviceCredentials` | Enables a device credential at creation where supported. On Android API 30+ also pass `allowDeviceCredentials: true` at use time to offer it. On iOS the Keychain policy is set at creation. |
| `useStrongBox` | Android only. `true` requires StrongBox and refuses a weaker fallback. Otherwise StrongBox is best effort for eligible keys. |
| `failIfExists` | Defaults to `false`. Use `true` to protect an existing alias and handle `keyAlreadyExists`. |

`getKeyInfo(alias, true)` requests validity and returns policy fields when known. Check `requiresAuthentication`, `invalidatedByBiometricEnrollment` and `allowsDeviceCredentials`. Older keys can have unknown values. `securityLevel` describes the **signer** only. Values include `strongBox`, `trustedEnvironment`, `secureHardware`, `secureEnclave` and `software`. Apple RSA runs in app memory after unwrapping. A separate encryption key has its own protection. `authenticationType` can be inferred or `unknown`.

```ts
import {
  biometricAuthAvailable,
  simplePrompt,
} from 'react-native-biometric-signature';

const availability = await biometricAuthAvailable('weak');
const prompt = await simplePrompt('Unlock saved items', {
  biometricStrength: 'weak',
  allowDeviceCredentials: true,
});
```

On Android, `biometricHardware` lists reported face, fingerprint and iris hardware regardless of enrollment. An empty array means none of these features was advertised. iOS has no such list. `availableBiometrics` estimates eligible prompt types. Check `canAuthenticate`, `hasEnrolledBiometrics` and `reason` separately. Android `simplePrompt` uses the strength checked for availability. `weak` accepts Class 2 or 3. The default is `strong` and cryptographic operations require Class 3 for biometric authentication.

### Prompt buttons

Set `fallbackButtonText` to offer another way to continue, such as your own password screen. It labels a button on prompts that accept only biometrics. Tapping that button returns `userFallback`.

```ts
import { createSignature } from 'react-native-biometric-signature';

export async function approve(request: string) {
  const proof = await createSignature(request, 'login', {
    cancelButtonText: 'Not now',
    fallbackButtonText: 'Use password',
  });
  if (proof.code === 'userFallback') return { usePassword: true };
  if (proof.code === 'userCanceled') return null;
  if (proof.code !== 'success' || !proof.signature) {
    throw new Error(proof.code ?? 'Signing failed');
  }
  return { signature: proof.signature };
}
```

| The user | Android | iOS | `code` |
| --- | --- | --- | --- |
| Dismisses the prompt | Back, a tap outside or the Cancel button | Cancel | `userCanceled` |
| Chooses the fallback | The button takes the place of Cancel | The button appears beside Cancel when the system offers a fallback, for example after failed Face ID scans | `userFallback` |

The label is ignored when it is blank and when the prompt accepts device credentials, through `allowDeviceCredentials` or, during creation, `useDeviceCredentials`. A blank `cancelButtonText` or `promptMessage` shows the default text.

Signing and decryption on iOS have further limits:

- The key's own policy decides whether the passcode is accepted. There, `allowDeviceCredentials: true` only turns off the label.
- The label applies only to keys whose stored policy forbids the passcode. Older keys may lack that record.
- X-Wing decryption and the migration of a legacy RSA key ignore the label. If the system shows its own button there for a biometric-only key, tapping it returns `authenticationFailed`.

### Android signing-key attestation

Provide a fresh, server-generated `attestationChallenge` of 1–128 bytes at creation. Omitting the challenge skips attestation.

| `attestationMode` | With a challenge |
| --- | --- |
| `enforceOnChallenge` (default) | Fail if attestation cannot be obtained. iOS returns `notSupported`. |
| `enforceOnChallengeIfSupported` | Permit an unattested key for unsupported attestation. Propagate transient failures. |
| `preferred` | Permit an unattested key after an attestation failure. |
| `disabled` | Ignore the challenge. |

`attestationErrorCode` and `attestationError` are set when creation fails because the key could not be attested, and when it falls back to an unattested key. Check `code` to tell the two apart. A failure without `attestationErrorCode` has another cause, such as an unavailable sensor. `attestationCertificateChain` contains DER certificates as `number[][]`, leaf first. Verify the chain and extension on a trusted server, including trusted roots, revocation, the exact challenge, registered key, app identity and required hardware and authorization policies. Follow [Android's attestation verification guide](https://developer.android.com/privacy-and-security/security-key-attestation). The signing chain does not attest a separate decrypting key.

## Decryption

Read `decryptionAlgorithm` from creation or key info before encrypting. Treat an absent value as unavailable. A separate signing and decryption pair has `isHybridMode: true`. Encrypt to the recipient below, using the default Base64 SubjectPublicKeyInfo (SPKI).

| Algorithm | Key type and platform | Recipient | Sender |
| --- | --- | --- | --- |
| `classical` | RSA, either platform | `publicKey` | RSA-OAEP SHA-256 with empty label. MGF1 uses SHA-1 on Android and SHA-256 on iOS. |
| `classical` | P-256, Android | `decryptingPublicKey` | ECIES with the separately wrapped P-256 key |
| `classical` | P-256, iOS | `publicKey` | Apple Security ECIES with X9.63 SHA-256 and AES-GCM |
| `xWing` | Any signer | `decryptingPublicKey` | X-Wing HPKE |

Android RSA and P-256 require an explicit decryption request. Apple RSA and P-256 inherently support classical decryption and report it unless paired with X-Wing. The Android and Apple ECIES formats differ. See the [Go 1.26 sender](./example/sender/main.go) for executable examples of each format.

```ts
import { decrypt, decryptBytes } from 'react-native-biometric-signature';

export async function openText(ciphertextBase64: string) {
  const result = await decrypt(ciphertextBase64, 'vault-v1');
  if (result.code !== 'success') throw new Error(result.code);
  return result.decryptedData;
}

export async function openBinary(ciphertext: Uint8Array) {
  const result = await decryptBytes(ciphertext, 'vault-v1');
  if (result.code !== 'success' || !result.decryptedBytes) {
    throw new Error(result.code ?? 'Decryption failed');
  }
  return new Uint8Array(result.decryptedBytes);
}
```

### X-Wing preview

X-Wing combines ML-KEM-768 and X25519. The native engine protects the seed at rest and releases it in native memory for decryption. Its storage and API may change during preview. Keep a recovery path and continue shipping a supported provider to devices with enrolled keys.

- Send one message per encapsulation using [HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) base mode, KEM `0x647a`, HKDF-SHA256 and AES-256-GCM. The raw recipient key inside SPKI is 1,216 bytes. Send the 1,120-byte encapsulation followed by ciphertext and the 16-byte tag. Use empty associated data.
- To bind a purpose, pass identical `info` bytes to the sender and to `decryptBytes(bytes, alias, { info })` or `decrypt(text, alias, 'base64', { info })`. The default is empty and the maximum is 65,535 bytes. Reserve this field for X-Wing.
- Bind the recipient key, algorithm, registration identity and a server nonce in a signed enrollment statement. Enforce the registered algorithm on the server to prevent downgrades. Base mode alone does not authenticate a sender.
- A wrong key, mismatched `info`, malformed payload or modified tag can produce `invalidInput`. For arbitrary plaintext bytes use `decryptBytes`. Restore a missing provider before trying to recover an existing pair. Replacing the alias loses access to ciphertext for the old key.

## API reference

All operations return promises. The table lists arguments in call order, with `?` marking optional values. Use `null` or omit the alias for the default key. Named keys use literal aliases of 1–128 UTF-8 bytes without NUL. Avoid `/` for Android classical P-256 storage.

| Call | Result |
| --- | --- |
| `createKeys(alias?, config?, keyFormat?, promptMessage?)` | `KeyCreationResult` |
| `createSignature(text, alias?, config?, signatureFormat?, keyFormat?, promptMessage?)` | `SignatureResult` |
| `createSignatureFromBytes(bytes, alias?, config?, signatureFormat?, keyFormat?, promptMessage?)` | `SignatureResult` |
| `decrypt(text, alias?, payloadFormat?, config?, promptMessage?)` | `DecryptResult` with UTF-8 `decryptedData` |
| `decryptBytes(bytes, alias?, config?, promptMessage?)` | `DecryptResult` with `decryptedBytes` |
| `getKeyInfo(alias?, checkValidity?, keyFormat?)` | `KeyInfo`. Validity probing defaults to `false`. |
| `biometricKeyExists({ keyAlias, checkValidity, keyFormat }?)` | `{ exists, isValid? }` |
| `listKeyAliases()` | Array of names including `null` when the default exists |
| `deleteKeys(alias?)`, `deleteAllKeys()` | Boolean cleanup outcome |
| `supportedKeyTypes(types?)`, `supportedDecryptionAlgorithms(algorithms?)` | Supported choices in preference order |
| `biometricAuthAvailable(strength?)`, `isDeviceLockSet()` | `BiometricAvailability` and a boolean, respectively |
| `simplePrompt(message, config?)` | `SimplePromptResult` with `success` and `code` |

`isSensorAvailable` aliases `biometricAuthAvailable`. `createBiometricSignature` aliases `createSignature`. Byte inputs accept `Uint8Array` or arrays of integers from 0 to 255. Returned byte fields are numeric arrays. Key formats are `base64`, `pem`, `hex` and `raw`. Signatures and encrypted string payloads support `base64`, `hex` and `raw`. The `raw` string path uses Base64. Use `signatureBytes` or `decryptBytes` for binary results. Prefer `publicKey` for interoperable SPKI because `publicKeyBytes` uses platform-specific representations.

### Hooks and errors

`useBiometricAvailability({ biometricStrength: 'strong' })` refreshes on mount by default. `useBiometricSignature({ keyAlias: 'login', refreshAvailabilityOnMount: true })` exposes the operations, `isLoading`, `error`, `availability` and the last key info, signature, decryption and prompt results. Omitted aliases inherit the hook's alias. Explicit `null` selects the default key.

Check `code === 'success'` on creation, signing, decryption and prompt results. Handle `userCanceled` and `systemCanceled` without changing enrollment. Android usually reports sending the app to the background as `userCanceled`. On `userFallback`, show [your own alternative](#prompt-buttons). For `notInteractive`, wait for the foreground. For `keyInvalidated` or `keyNotFound`, use your recovery flow before re-enrollment. Minor releases can add codes, so give a `switch` over them a default. See [all error codes and options](./src/types.ts).

Malformed arguments can reject with `TypeError`. Metadata and enumeration calls can reject with `notAvailable` on temporary store errors. Retry before treating any key as absent. A `false` deletion result means cleanup could be incomplete. Keep enough information to retry it.

## Try the API explorer

Run `npm ci` at the repository root, then `npm run example:android` or `npm run example:ios`. The Expo development build has Device, Keys, Sign and Decrypt tabs. To exercise portable X-Wing, enable `xwing` in `example/app.json` and prebuild and rebuild the app.

Create a decryption-capable test key and copy the recipient shown in Decrypt. From the repository root, substitute the copied value and the device platform.

```sh
go run example/sender/main.go -platform android -key 'BASE64_SPKI' -text 'Hello'
```

Paste the output into Decrypt. For X-Wing binary data, replace `-text 'Hello'` with `-hex 00ff80 -info 0102` and select binary output with the same hex info. Use test data only. The explorer displays operation results, including plaintext.

See [Contributing](./CONTRIBUTING.md) for local verification and [CHANGELOG.md](./CHANGELOG.md) for release history.

## License

[MIT](./LICENSE). The portable engine includes third-party sources with their own [licenses and attribution](./native/README.md).
