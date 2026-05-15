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
 * Most codes are platform-agnostic, but a few are platform-specific:
 * - `lockedOutPermanent`: emitted natively on Android via
 *   `BiometricPrompt.ERROR_LOCKOUT_PERMANENT`. On iOS it is emitted when an
 *   `LAError.biometryLockout` recurs on a follow-up `canEvaluatePolicy` check
 *   (i.e. biometrics remain disabled until the user re-authenticates with the
 *   device passcode). Treat as "biometric flow requires passcode unlock".
 * - `securityUpdateRequired`: Android-only (`BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED`).
 *   iOS never emits this code.
 *
 * All other codes (`userCanceled`, `notAvailable`, `notEnrolled`, `lockedOut`,
 * `keyNotFound`, `keyInvalidated`, `invalidInput`, `notSupported`,
 * `systemCanceled`, `promptError`, `keyAlreadyExists`, `passcodeNotSet`,
 * `unknown`, `success`) are emitted on both platforms.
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
  | 'passcodeNotSet';

export type SignatureType = 'rsa' | 'ecdsa';

export type KeyFormat = 'base64' | 'pem' | 'hex' | 'raw';

export type SignatureFormat = 'base64' | 'hex' | 'raw';

export type PayloadFormat = 'base64' | 'hex' | 'raw';

export interface BiometricAvailability {
  canAuthenticate?: boolean;
  hasEnrolledBiometrics?: boolean;
  availableBiometrics?: BiometricType[];
  reason?: string;
}

export interface KeyCreationResult {
  publicKey?: string;
  publicKeyBytes?: number[];
  error?: string;
  code?: BiometricError;
  algorithm?: string;
  keySize?: number;
  decryptingPublicKey?: string;
  decryptingAlgorithm?: string;
  decryptingKeySize?: number;
  isHybridMode?: boolean;
  authenticationType?: AuthenticationType;
}

export interface SignatureResult {
  signature?: string;
  signatureBytes?: number[];
  publicKey?: string;
  error?: string;
  code?: BiometricError;
  algorithm?: string;
  keySize?: number;
  authenticationType?: AuthenticationType;
}

export interface DecryptResult {
  decryptedData?: string;
  error?: string;
  code?: BiometricError;
  authenticationType?: AuthenticationType;
}

export interface KeyInfo {
  exists?: boolean;
  isValid?: boolean;
  algorithm?: string;
  keySize?: number;
  isHybridMode?: boolean;
  publicKey?: string;
  decryptingPublicKey?: string;
  decryptingAlgorithm?: string;
  decryptingKeySize?: number;
}

export interface CreateKeysConfig {
  signatureType?: SignatureType;
  enforceBiometric?: boolean;
  setInvalidatedByBiometricEnrollment?: boolean;
  useDeviceCredentials?: boolean;
  useStrongBox?: boolean;
  enableDecryption?: boolean;
  promptSubtitle?: string;
  promptDescription?: string;
  cancelButtonText?: string;
  failIfExists?: boolean;
}

export interface CreateSignatureConfig {
  promptSubtitle?: string;
  promptDescription?: string;
  cancelButtonText?: string;
  allowDeviceCredentials?: boolean;
}

export interface DecryptConfig {
  promptSubtitle?: string;
  promptDescription?: string;
  cancelButtonText?: string;
  allowDeviceCredentials?: boolean;
}

export interface SimplePromptConfig {
  subtitle?: string;
  description?: string;
  cancelButtonText?: string;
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
}

export interface UseBiometricAvailabilityResult {
  availability?: BiometricAvailability;
  isLoading: boolean;
  error?: unknown;
  refreshAvailability: () => Promise<BiometricAvailability>;
}

export interface UseBiometricSignatureOptions {
  keyAlias?: string | null;
  refreshAvailabilityOnMount?: boolean;
}

export interface UseBiometricSignatureResult {
  availability?: BiometricAvailability;
  isLoading: boolean;
  error?: unknown;
  lastKeyInfo?: KeyInfo;
  lastSignature?: SignatureResult;
  lastDecryptResult?: DecryptResult;
  lastPromptResult?: SimplePromptResult;
  refreshAvailability: () => Promise<BiometricAvailability>;
  biometricAuthAvailable: () => Promise<BiometricAvailability>;
  createKeys: (
    keyAlias?: string | null,
    config?: CreateKeysConfig | null,
    keyFormat?: KeyFormat,
    promptMessage?: string | null
  ) => Promise<KeyCreationResult>;
  createSignature: (
    payload: string,
    keyAlias?: string | null,
    config?: CreateSignatureConfig | null,
    signatureFormat?: SignatureFormat,
    keyFormat?: KeyFormat,
    promptMessage?: string | null
  ) => Promise<SignatureResult>;
  decrypt: (
    payload: string,
    keyAlias?: string | null,
    payloadFormat?: PayloadFormat,
    config?: DecryptConfig | null,
    promptMessage?: string | null
  ) => Promise<DecryptResult>;
  deleteKeys: (keyAlias?: string | null) => Promise<boolean>;
  deleteAllKeys: () => Promise<boolean>;
  getKeyInfo: (
    keyAlias?: string | null,
    checkValidity?: boolean,
    keyFormat?: KeyFormat
  ) => Promise<KeyInfo>;
  simplePrompt: (
    promptMessage: string,
    config?: SimplePromptConfig | null
  ) => Promise<SimplePromptResult>;
  isDeviceLockSet: () => Promise<boolean>;
  biometricKeyExists: (
    options?: BiometricKeyExistsOptions
  ) => Promise<BiometricKeyExistsResult>;
}
