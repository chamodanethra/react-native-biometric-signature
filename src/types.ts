import type * as api from './api';

export type AuthenticationType = 'credential' | 'biometric' | 'unknown';

export type BiometricType =
  | 'face'
  | 'fingerprint'
  | 'iris'
  | 'multiple'
  | 'unavailable';

export type BiometricStrength = 'strong' | 'weak';

/**
 * Normalized biometric error code emitted on both iOS and Android.
 *
 * Android distinguishes `lockedOutPermanent` (unlock with device credentials)
 * and `securityUpdateRequired`. iOS maps LAError.biometryLockout to `lockedOut`.
 * `userFallback` is returned only while `fallbackButtonText` is in effect; Cancel
 * buttons return `userCanceled`. Android usually reports sending the app to the
 * background as `userCanceled`, and iOS as `systemCanceled`.
 *
 * Minor releases may add values, so give a `switch` over them a default.
 */
export type BiometricError =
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
  | 'passcodeNotSet'
  | 'authenticationFailed'
  | 'notInteractive'
  | 'userFallback';

export type KeyType =
  | 'rsa2048'
  | 'ecdsaP256'
  | 'rsa3072'
  | 'ecdsaP384'
  | 'mlDsa65'
  | 'mlDsa87';

export type DecryptionAlgorithm = 'classical' | 'xWing';

export type AttestationMode =
  | 'enforceOnChallenge'
  | 'enforceOnChallengeIfSupported'
  | 'preferred'
  | 'disabled';

export type KeySecurityLevel =
  | 'strongBox'
  | 'trustedEnvironment'
  | 'secureEnclave'
  | 'secureHardware'
  | 'software';

export type ByteInput = Uint8Array | readonly number[];

export type KeyFormat = 'base64' | 'pem' | 'hex' | 'raw';

export type SignatureFormat = 'base64' | 'hex' | 'raw';

export type PayloadFormat = 'base64' | 'hex' | 'raw';

export interface BiometricAvailability {
  canAuthenticate?: boolean;
  hasEnrolledBiometrics?: boolean;
  availableBiometrics?: BiometricType[];
  reason?: string;
  /** Android hardware, independent of enrollment or prompt eligibility. */
  biometricHardware?: BiometricType[] | null;
}

export interface KeyCreationResult {
  publicKey?: string;
  publicKeyBytes?: number[];
  error?: string;
  code?: BiometricError;
  keyType?: KeyType;
  decryptingPublicKey?: string;
  decryptionAlgorithm?: DecryptionAlgorithm;
  /** DER certificates for the signing key, leaf first. Verify on the server. */
  attestationCertificateChain?: number[][];
  /** Applies only to the signing key. */
  securityLevel?: KeySecurityLevel;
  /**
   * Why the key could not be attested. Set when `attestationMode` fell back to an
   * unattested key, and when creation failed because of attestation. `code` then
   * has the same value. Unset when creation failed for another reason.
   */
  attestationErrorCode?: BiometricError;
  attestationError?: string;
  isHybridMode?: boolean;
  authenticationType?: AuthenticationType;
}

export interface SignatureResult {
  signature?: string;
  signatureBytes?: number[];
  publicKey?: string;
  error?: string;
  code?: BiometricError;
  keyType?: KeyType;
  authenticationType?: AuthenticationType;
}

export interface DecryptResult {
  decryptedData?: string;
  /** Binary plaintext returned only by decryptBytes. */
  decryptedBytes?: number[];
  error?: string;
  code?: BiometricError;
  authenticationType?: AuthenticationType;
}

export interface KeyInfo {
  exists?: boolean;
  isValid?: boolean;
  keyType?: KeyType;
  isHybridMode?: boolean;
  publicKey?: string;
  decryptingPublicKey?: string;
  decryptionAlgorithm?: DecryptionAlgorithm;
  /** DER certificates for the signing key, leaf first. Verify on the server. */
  attestationCertificateChain?: number[][];
  /** Applies only to the signing key. */
  securityLevel?: KeySecurityLevel;
  /** Unknown for older keys whose policy cannot be recovered. */
  requiresAuthentication?: boolean | null;
  invalidatedByBiometricEnrollment?: boolean | null;
  allowsDeviceCredentials?: boolean | null;
}

export interface CreateKeysConfig {
  /** Signing preferences in order. Defaults to ['rsa2048']. */
  keyTypes?: readonly KeyType[];
  /**
   * Authenticate before creating the key. On Android, an `ecdsaP256` key that
   * decrypts with `classical` prompts either way unless `requireAuthentication`
   * is false. The prompt comes before an existing key is replaced.
   */
  enforceBiometric?: boolean;
  setInvalidatedByBiometricEnrollment?: boolean;
  useDeviceCredentials?: boolean;
  /** Android only. Require StrongBox without falling back to the TEE. */
  useStrongBox?: boolean;
  /** Ordered preferences for each candidate signing type. Empty requests signing only. */
  decryptionAlgorithms?: readonly DecryptionAlgorithm[];
  promptSubtitle?: string;
  promptDescription?: string;
  cancelButtonText?: string;
  /**
   * Label for a button that offers another way to continue. Tapping it returns
   * `userFallback`. Android shows it in place of Cancel. iOS keeps Cancel and
   * decides when to show the button. Ignored when blank or when
   * `useDeviceCredentials` is true.
   */
  fallbackButtonText?: string;
  /** Set true to prevent replacement of an existing key. Defaults to false. */
  failIfExists?: boolean;
  /** Defaults to true. False permits use without verifying user presence. */
  requireAuthentication?: boolean;
  /** A single-use server challenge of 1–128 bytes for Android key attestation. */
  attestationChallenge?: ByteInput;
  attestationMode?: AttestationMode;
}

export interface CreateSignatureConfig {
  promptSubtitle?: string;
  promptDescription?: string;
  cancelButtonText?: string;
  /**
   * On Android, whether to accept the PIN, pattern or password. On iOS the
   * key's own `useDeviceCredentials` decides that, and true only turns off
   * `fallbackButtonText`.
   */
  allowDeviceCredentials?: boolean;
  /**
   * Label for a button that offers another way to continue. Tapping it returns
   * `userFallback`. Android shows it in place of Cancel. iOS keeps Cancel and
   * decides when to show the button. Ignored when blank or when
   * `allowDeviceCredentials` is true.
   *
   * iOS also needs a key whose stored policy requires biometrics only. It ignores
   * the label for X-Wing decryption and while migrating a legacy RSA key.
   */
  fallbackButtonText?: string;
}

export interface DecryptConfig extends CreateSignatureConfig {
  /** X-Wing HPKE info must match the sender. Maximum 65535 bytes. */
  info?: ByteInput;
}

export interface SimplePromptConfig {
  subtitle?: string;
  description?: string;
  cancelButtonText?: string;
  /**
   * Label for a button that offers another way to continue. Tapping it returns
   * `userFallback`. Android shows it in place of Cancel. iOS keeps Cancel and
   * decides when to show the button. Ignored when blank or when
   * `allowDeviceCredentials` is true.
   */
  fallbackButtonText?: string;
  allowDeviceCredentials?: boolean;
  biometricStrength?: BiometricStrength;
}

export interface SimplePromptResult {
  success?: boolean;
  error?: string;
  code?: BiometricError;
  authenticationType?: AuthenticationType;
}

export interface BiometricKeyExistsOptions {
  keyAlias?: string | null;
  checkValidity?: boolean;
  keyFormat?: KeyFormat;
}

export interface BiometricKeyExistsResult {
  exists: boolean;
  isValid?: boolean;
}

export interface UseBiometricAvailabilityOptions {
  refreshOnMount?: boolean;
  biometricStrength?: BiometricStrength;
}

export interface UseBiometricAvailabilityResult {
  availability?: BiometricAvailability;
  isLoading: boolean;
  error?: unknown;
  refreshAvailability: typeof api.biometricAuthAvailable;
}

export interface UseBiometricSignatureOptions {
  keyAlias?: string | null;
  refreshAvailabilityOnMount?: boolean;
  biometricStrength?: BiometricStrength;
}

export interface UseBiometricSignatureResult {
  availability?: BiometricAvailability;
  isLoading: boolean;
  error?: unknown;
  lastKeyInfo?: KeyInfo;
  lastSignature?: SignatureResult;
  lastDecryptResult?: DecryptResult;
  lastPromptResult?: SimplePromptResult;
  refreshAvailability: typeof api.biometricAuthAvailable;
  biometricAuthAvailable: typeof api.biometricAuthAvailable;
  createKeys: typeof api.createKeys;
  createSignature: typeof api.createSignature;
  createSignatureFromBytes: typeof api.createSignatureFromBytes;
  decrypt: typeof api.decrypt;
  decryptBytes: typeof api.decryptBytes;
  deleteKeys: typeof api.deleteKeys;
  deleteAllKeys: typeof api.deleteAllKeys;
  listKeyAliases: typeof api.listKeyAliases;
  getKeyInfo: typeof api.getKeyInfo;
  simplePrompt: typeof api.simplePrompt;
  isDeviceLockSet: typeof api.isDeviceLockSet;
  biometricKeyExists: typeof api.biometricKeyExists;
  supportedKeyTypes: typeof api.supportedKeyTypes;
  supportedDecryptionAlgorithms: typeof api.supportedDecryptionAlgorithms;
}
