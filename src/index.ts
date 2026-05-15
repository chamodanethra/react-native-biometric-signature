export type {
  AuthenticationType,
  BiometricAvailability,
  BiometricError,
  BiometricKeyExistsOptions,
  BiometricKeyExistsResult,
  BiometricStrength,
  BiometricType,
  CreateKeysConfig,
  CreateSignatureConfig,
  DecryptConfig,
  DecryptResult,
  KeyCreationResult,
  KeyFormat,
  KeyInfo,
  PayloadFormat,
  SignatureFormat,
  SignatureResult,
  SignatureType,
  SimplePromptConfig,
  SimplePromptResult,
  UseBiometricAvailabilityOptions,
  UseBiometricAvailabilityResult,
  UseBiometricSignatureOptions,
  UseBiometricSignatureResult,
} from './types';

export {
  getErrorMessage,
  isBiometricError,
  normalizeBiometricError,
} from './errors';

export {
  DEFAULT_KEY_ALIAS,
  DEFAULT_KEY_FORMAT,
  DEFAULT_PAYLOAD_FORMAT,
  DEFAULT_SIGNATURE_FORMAT,
  DEFAULT_SIGNATURE_TYPE,
  biometricAuthAvailable,
  biometricKeyExists,
  createBiometricSignature,
  createKeys,
  createSignature,
  decrypt,
  deleteAllKeys,
  deleteKeys,
  getKeyInfo,
  isDeviceLockSet,
  isSensorAvailable,
  simplePrompt,
} from './api';

export { useBiometricAvailability } from './hooks/useBiometricAvailability';
export { useBiometricSignature } from './hooks/useBiometricSignature';
