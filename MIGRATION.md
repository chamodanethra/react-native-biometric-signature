# Migrating from React Native 2.0.1 to 3.0.0

Version 3 moves the Android and iOS API from the Flutter 12.0.1 baseline to [biometric_signature 14.1.0](https://github.com/chamodanethra/biometric_signature/tree/565a83444b9b47f25ce714f21fffa516aee2d3a5). Compatibility is limited to records in the corresponding Flutter storage layouts. The same alias alone cannot recover a different private key.

## Before shipping the new binary

**Recover data encrypted for Android 2.x decryption keys while running 2.x.** Version 3 cannot open or automatically convert those records. Keep the old keys and an authenticated recovery path until you have verified that all required data can be restored.

| 2.0.1 record | What version 3 can use |
| --- | --- |
| Android Keystore RSA or EC signer | A matching signing entry in the same installed app. Its purposes stay fixed. |
| Android RSA `.decrypt` key | Incompatible. Version 3 requests decryption on the RSA signing key itself. |
| Android EC `.hybrid_ec.wrap` key and SharedPreferences | Incompatible. Version 3 uses the Flutter wrapping key and EC files. The ECIES wire format also changed. |
| iOS Secure Enclave P-256 or wrapped RSA | Matching Keychain entries can be reused. Verify the actual public key and a fresh signature. Policy metadata may be unknown. |

For Android apps that use decryption, plan a staged upgrade.

1. Inventory affected accounts, aliases, key identifiers and stored ciphertext. Stop issuing new data to retiring recipients. Use a 2.x app update to decrypt data and move it into your authenticated, encrypted recovery flow. If the server can reissue the data, verify that recovery path first. Keep plaintext out of logs and persistent unprotected storage.
2. Keep application identity and storage intact. Ship version 3 JavaScript and the version 3 native module together. A JS-only update cannot upgrade the native bridge. Avoid switching back and forth between versions writing different key records.
3. Register a new decryption-capable key under a **fresh alias**. Use `failIfExists: true`. Authenticate the registration and bind any separate recipient key to the signer. Reissue or re-encrypt the data to the new recipient. Test a round trip and verify the restored records before retiring the old registration.
4. Plan cleanup of retired Android records with code that knows the 2.x layout. Version 3 leaves those companion keys and preferences alone, including during `deleteAllKeys()`. Keep this in mind for users who skip the intermediate release. An alias rename, a reinstall or changing the ciphertext label cannot convert these keys.

If an earlier release never used decryption, focus on alias mapping and signing verification. When upgrading an existing app in place, preserve the Android application ID, signing identity and app sandbox, or the iOS Team ID, bundle ID and Keychain access. Test upgrades with a release-signed build on each supported platform. Device replacement, clearing app data and entitlement changes can make keys inaccessible.

## Map aliases before calling createKeys

Version 3 accepts the user-facing name. It adds the native prefix internally to every string, even if the string looks like a storage name.

| Argument used in 2.0.1 | Pass in 3.0.0 to reach the same record |
| --- | --- |
| Omitted, `null`, `DEFAULT_KEY_ALIAS` or `'biometric_key'` | `null` or omit it |
| `'login'` | `'login'` |
| `'biometric_key_login'` | `'login'` |
| A whitespace-only string on Android | `null`. On iOS check the literal name. |

A literal `'biometric_key'` in version 3 selects a named key. In `useBiometricSignature({ keyAlias: 'login' })`, omitting the argument inherits `'login'` and explicit `null` selects the default. New aliases require valid Unicode, 1–128 UTF-8 bytes and no NUL. Android classical EC storage also disallows `/`. The bridge can address an old empty or overlong alias only when storage confirms it. Empty aliases need a separate inventory entry. Rotate these records to a valid name.

```ts
import {
  getKeyInfo,
  listKeyAliases,
  normalizeBiometricError,
} from 'react-native-biometric-signature';

export async function inventory() {
  try {
    const entries = [];
    for (const alias of await listKeyAliases()) {
      entries.push({ alias, info: await getKeyInfo(alias, true) });
    }
    return entries;
  } catch (error) {
    if (normalizeBiometricError(error) === 'notAvailable') {
      // Leave the registration intact and retry after storage is available.
      return null;
    }
    throw error;
  }
}
```

Use the registered public key to verify a fresh signature before trusting an old alias. `exists` and `isValid` alone cannot establish a match. An older iOS RSA key may lack cached public key data until a successful unwrap. A prior RSA-to-EC replacement under one name can leave a stale wrapped record. If verification fails, preserve recoverable data and re-enroll under a new name.

**Creation replaces by default.** An unsupported selection fails before replacement starts. After replacement begins, a generation, wrapping or attestation failure can leave the previous key unavailable. Avoid using `createKeys` as an existence check. Verify the new enrollment and decrypt any old data before deleting the previous key.

## Update the API

| 2.0.1 | 3.0.0 |
| --- | --- |
| `SignatureType` and `DEFAULT_SIGNATURE_TYPE` | `KeyType` and `DEFAULT_KEY_TYPE` |
| Omitted type selected ECDSA P-256 | Defaults to `['rsa2048']`. Use `keyTypes: ['ecdsaP256']` to retain the previous choice. |
| `signatureType: 'rsa'` or `'ecdsa'` | `keyTypes: ['rsa2048']` or `['ecdsaP256']` |
| `enableDecryption: true` | `decryptionAlgorithms: ['classical']` |
| `enableDecryption: false` | Omit the preference or pass `[]`. iOS RSA and P-256 still support classical decryption. |
| `algorithm` and `keySize` | `keyType` on creation, info and signing results |
| `decryptingAlgorithm` and `decryptingKeySize` | `decryptionAlgorithm` on creation and info. Select the recipient using the table below. |
| `DEFAULT_KEY_ALIAS === 'biometric_key'` | `DEFAULT_KEY_ALIAS === null` |
| PEM public keys by default | Base64 SPKI by default. Pass `'pem'` explicitly to preserve the old text format. |
| Native byte results | Numeric arrays. For portable DER SPKI decode the default `publicKey` string. Apple `publicKeyBytes` can be PKCS#1, X9.63 or raw ML-DSA. |

The removed options cause a `TypeError` even in JavaScript. Update mocks and exhaustive switches. Both ordered lists can include more than one choice. Register the **selected** type and algorithm only after checking `code`. To keep P-256 and PEM for new enrollments, use the following pattern.

```ts
import { createKeys } from 'react-native-biometric-signature';

const created = await createKeys(
  'vault-v3',
  {
    keyTypes: ['ecdsaP256'],
    decryptionAlgorithms: ['classical'],
    failIfExists: true,
  },
  'pem'
);
```

| `decryptionAlgorithm` | Encrypt to |
| --- | --- |
| Absent | No decryption recipient |
| `classical`, RSA | `publicKey` using OAEP SHA-256. MGF1 uses SHA-1 on Android and SHA-256 on iOS. |
| `classical`, P-256 | Android `decryptingPublicKey` or iOS `publicKey` with the platform's ECIES format |
| `xWing` | `decryptingPublicKey` using HPKE with the same `info` at both ends |

The Android 3.x ECIES sender derives an AES-128 key and IV. The old Android 2.x payload included an IV and used AES-256. Use the [reference sender](./example/sender/main.go) to validate the new format. Never send new PKCS#1 v1.5 encryption payloads. Android checks the key's authorized padding. Apple requires positive legacy evidence before allowing legacy decryption and pins successful OAEP use. Missing policy metadata on a React Native 2.x key is insufficient to authorize a padding fallback.

## Check the release on devices

- Install a version 2 build, enroll default and named keys and save public keys and test ciphertext. Upgrade in place and compare aliases and signatures. Verify that duplicate enrollment with `failIfExists` protects the registration.
- Check cancellation, credential fallback, enrollment changes, lockout, invalidation and recovery on representative devices. Cancel the prompt while replacing a key, then confirm that the old key still signs and decrypts. If you set `fallbackButtonText`, tap that button in each flow that offers it. Treat unknown policy fields as unknown. Use `requireAuthentication: false` only for operations that can run without user presence.
- Test signed challenge verification with a changed payload and a consumed nonce. Verify required Android attestation and StrongBox policies on eligible and ineligible hardware.
- If opting into X-Wing, test builds with each provider setting, a wrong `info` and a modified tag. Retain a supported provider while any X-Wing ciphertext is in use. Restore provider support before replacing a key that appears unavailable.
- Retry temporary store failures. Do not erase the server registration based on an exception or a failed deletion. See the [API and recovery notes](./README.md#hooks-and-errors).
