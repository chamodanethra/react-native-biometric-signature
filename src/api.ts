import getNativeModule from './NativeBiometricSignature';
import { getErrorMessage, normalizeBiometricError } from './errors';
import type {
  BiometricAvailability,
  BiometricKeyExistsOptions,
  BiometricKeyExistsResult,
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
  SimplePromptConfig,
  SimplePromptResult,
  SignatureType,
} from './types';

// Matches the Flutter `biometric_signature` plugin's default alias so that
// two apps under the same applicationID (Android) or Team ID + Bundle ID
// (iOS) can share key material. See CHANGELOG.md > 2.0.0 for the breaking
// change note.
export const DEFAULT_KEY_ALIAS = 'biometric_key';
export const DEFAULT_KEY_FORMAT: KeyFormat = 'pem';
export const DEFAULT_SIGNATURE_FORMAT: SignatureFormat = 'base64';
export const DEFAULT_PAYLOAD_FORMAT: PayloadFormat = 'base64';
export const DEFAULT_SIGNATURE_TYPE: SignatureType = 'ecdsa';

const KEY_FORMATS = ['base64', 'pem', 'hex', 'raw'] as const;
const SIGNATURE_FORMATS = ['base64', 'hex', 'raw'] as const;
const PAYLOAD_FORMATS = ['base64', 'hex', 'raw'] as const;
const SIGNATURE_TYPES = ['rsa', 'ecdsa'] as const;

type NativeConfig = Record<string, unknown>;

function isRecord(value: unknown): value is NativeConfig {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function ensureString(value: unknown, name: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${name} must be a non-empty string.`);
  }

  return value;
}

function normalizeKeyAlias(keyAlias?: string | null): string {
  if (keyAlias == null) {
    return DEFAULT_KEY_ALIAS;
  }

  return ensureString(keyAlias, 'keyAlias');
}

function normalizeConfig(config: unknown, name: string): NativeConfig | null {
  if (config == null) {
    return null;
  }

  if (!isRecord(config)) {
    throw new TypeError(`${name} must be an object or null.`);
  }

  return { ...config };
}

function assertOneOf<T extends string>(
  value: unknown,
  allowed: readonly T[],
  name: string
): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) {
    throw new TypeError(
      `${name} must be one of: ${allowed.map((item) => `'${item}'`).join(', ')}.`
    );
  }

  return value as T;
}

function normalizeKeyFormat(keyFormat?: KeyFormat): KeyFormat {
  return assertOneOf(keyFormat ?? DEFAULT_KEY_FORMAT, KEY_FORMATS, 'keyFormat');
}

function normalizeSignatureFormat(
  signatureFormat?: SignatureFormat
): SignatureFormat {
  return assertOneOf(
    signatureFormat ?? DEFAULT_SIGNATURE_FORMAT,
    SIGNATURE_FORMATS,
    'signatureFormat'
  );
}

function normalizePayloadFormat(payloadFormat?: PayloadFormat): PayloadFormat {
  return assertOneOf(
    payloadFormat ?? DEFAULT_PAYLOAD_FORMAT,
    PAYLOAD_FORMATS,
    'payloadFormat'
  );
}

function normalizePromptMessage(
  promptMessage: string | null | undefined,
  defaultMessage: string | null
): string | null {
  if (promptMessage == null) {
    return defaultMessage;
  }

  return ensureString(promptMessage, 'promptMessage');
}

function normalizeCreateKeysConfig(
  config: CreateKeysConfig | null | undefined
): NativeConfig {
  const normalized = normalizeConfig(config, 'config') ?? {};
  const signatureType = assertOneOf(
    normalized.signatureType ?? DEFAULT_SIGNATURE_TYPE,
    SIGNATURE_TYPES,
    'config.signatureType'
  );

  return {
    ...normalized,
    signatureType,
  };
}

function normalizeSimplePromptConfig(
  config: SimplePromptConfig | null | undefined
): NativeConfig | null {
  const normalized = normalizeConfig(config, 'config');

  if (
    normalized?.biometricStrength != null &&
    normalized.biometricStrength !== 'strong' &&
    normalized.biometricStrength !== 'weak'
  ) {
    throw new TypeError("config.biometricStrength must be 'strong' or 'weak'.");
  }

  return normalized;
}

function normalizeObjectResult<T extends object>(value: unknown): T {
  if (!isRecord(value)) {
    return {} as T;
  }

  const result = { ...value };

  if (result.code != null) {
    result.code = normalizeBiometricError(result.code);
  }

  return result as T;
}

function expectedErrorResult<T extends { error?: string; code?: unknown }>(
  error: unknown
): T {
  return {
    error: getErrorMessage(error),
    code: normalizeBiometricError(error),
  } as T;
}

export async function biometricAuthAvailable(): Promise<BiometricAvailability> {
  const nativeModule = getNativeModule();

  try {
    return normalizeObjectResult<BiometricAvailability>(
      await nativeModule.biometricAuthAvailable()
    );
  } catch (error) {
    return {
      canAuthenticate: false,
      hasEnrolledBiometrics: false,
      availableBiometrics: ['unavailable'],
      reason: getErrorMessage(error),
    };
  }
}

export async function createKeys(
  keyAlias?: string | null,
  config?: CreateKeysConfig | null,
  keyFormat?: KeyFormat,
  promptMessage?: string | null
): Promise<KeyCreationResult> {
  const nativeModule = getNativeModule();
  const normalizedAlias = normalizeKeyAlias(keyAlias);
  const normalizedConfig = normalizeCreateKeysConfig(config);
  const normalizedKeyFormat = normalizeKeyFormat(keyFormat);
  const normalizedPromptMessage = normalizePromptMessage(
    promptMessage,
    'Authenticate to create a biometric key'
  );

  try {
    return normalizeObjectResult<KeyCreationResult>(
      await nativeModule.createKeys(
        normalizedAlias,
        normalizedConfig,
        normalizedKeyFormat,
        normalizedPromptMessage
      )
    );
  } catch (error) {
    return expectedErrorResult<KeyCreationResult>(error);
  }
}

export async function createSignature(
  payload: string,
  keyAlias?: string | null,
  config?: CreateSignatureConfig | null,
  signatureFormat?: SignatureFormat,
  keyFormat?: KeyFormat,
  promptMessage?: string | null
): Promise<SignatureResult> {
  const nativeModule = getNativeModule();
  const normalizedPayload = ensureString(payload, 'payload');
  const normalizedAlias = normalizeKeyAlias(keyAlias);
  const normalizedConfig = normalizeConfig(config, 'config');
  const normalizedSignatureFormat = normalizeSignatureFormat(signatureFormat);
  const normalizedKeyFormat = normalizeKeyFormat(keyFormat);
  const normalizedPromptMessage = normalizePromptMessage(
    promptMessage,
    'Authenticate to create a signature'
  );

  try {
    return normalizeObjectResult<SignatureResult>(
      await nativeModule.createSignature(
        normalizedPayload,
        normalizedAlias,
        normalizedConfig,
        normalizedSignatureFormat,
        normalizedKeyFormat,
        normalizedPromptMessage
      )
    );
  } catch (error) {
    return expectedErrorResult<SignatureResult>(error);
  }
}

export async function decrypt(
  payload: string,
  keyAlias?: string | null,
  payloadFormat?: PayloadFormat,
  config?: DecryptConfig | null,
  promptMessage?: string | null
): Promise<DecryptResult> {
  const nativeModule = getNativeModule();
  const normalizedPayload = ensureString(payload, 'payload');
  const normalizedAlias = normalizeKeyAlias(keyAlias);
  const normalizedPayloadFormat = normalizePayloadFormat(payloadFormat);
  const normalizedConfig = normalizeConfig(config, 'config');
  const normalizedPromptMessage = normalizePromptMessage(
    promptMessage,
    'Authenticate to decrypt'
  );

  try {
    return normalizeObjectResult<DecryptResult>(
      await nativeModule.decrypt(
        normalizedPayload,
        normalizedAlias,
        normalizedPayloadFormat,
        normalizedConfig,
        normalizedPromptMessage
      )
    );
  } catch (error) {
    return expectedErrorResult<DecryptResult>(error);
  }
}

export async function deleteKeys(keyAlias?: string | null): Promise<boolean> {
  const nativeModule = getNativeModule();
  const normalizedAlias = normalizeKeyAlias(keyAlias);

  try {
    return Boolean(await nativeModule.deleteKeys(normalizedAlias));
  } catch {
    return false;
  }
}

export async function deleteAllKeys(): Promise<boolean> {
  const nativeModule = getNativeModule();

  try {
    return Boolean(await nativeModule.deleteAllKeys());
  } catch {
    return false;
  }
}

export async function getKeyInfo(
  keyAlias?: string | null,
  checkValidity = false,
  keyFormat?: KeyFormat
): Promise<KeyInfo> {
  const nativeModule = getNativeModule();
  const normalizedAlias = normalizeKeyAlias(keyAlias);
  const normalizedKeyFormat = normalizeKeyFormat(keyFormat);

  if (typeof checkValidity !== 'boolean') {
    throw new TypeError('checkValidity must be a boolean.');
  }

  try {
    return normalizeObjectResult<KeyInfo>(
      await nativeModule.getKeyInfo(
        normalizedAlias,
        checkValidity,
        normalizedKeyFormat
      )
    );
  } catch {
    return { exists: false, isValid: false };
  }
}

export async function simplePrompt(
  promptMessage: string,
  config?: SimplePromptConfig | null
): Promise<SimplePromptResult> {
  const nativeModule = getNativeModule();
  const normalizedPromptMessage = ensureString(promptMessage, 'promptMessage');
  const normalizedConfig = normalizeSimplePromptConfig(config);

  try {
    return normalizeObjectResult<SimplePromptResult>(
      await nativeModule.simplePrompt(normalizedPromptMessage, normalizedConfig)
    );
  } catch (error) {
    return {
      success: false,
      ...expectedErrorResult<SimplePromptResult>(error),
    };
  }
}

export async function isDeviceLockSet(): Promise<boolean> {
  const nativeModule = getNativeModule();

  try {
    return Boolean(await nativeModule.isDeviceLockSet());
  } catch {
    return false;
  }
}

export function isSensorAvailable(): Promise<BiometricAvailability> {
  return biometricAuthAvailable();
}

export async function biometricKeyExists(
  options: BiometricKeyExistsOptions = {}
): Promise<BiometricKeyExistsResult> {
  const info = await getKeyInfo(
    options.keyAlias,
    options.checkValidity ?? false,
    options.keyFormat
  );

  return {
    exists: Boolean(info.exists),
    ...(options.checkValidity ? { isValid: Boolean(info.isValid) } : null),
  };
}

export function createBiometricSignature(
  payload: string,
  keyAlias?: string | null,
  config?: CreateSignatureConfig | null,
  signatureFormat?: SignatureFormat,
  keyFormat?: KeyFormat,
  promptMessage?: string | null
): Promise<SignatureResult> {
  return createSignature(
    payload,
    keyAlias,
    config,
    signatureFormat,
    keyFormat,
    promptMessage
  );
}
