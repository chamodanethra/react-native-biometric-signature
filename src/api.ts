import getNativeModule from './NativeBiometricSignature';
import {
  aliasError,
  canDeleteLegacyAlias,
  legacyKeyInfo,
  readKeyInfo,
} from './aliases';
import { getErrorMessage, normalizeBiometricError } from './errors';
import {
  assertOneOf,
  bytes,
  choices,
  DECRYPTION_ALGORITHMS,
  KEY_TYPES,
  normalizeConfig,
  normalizeCreateKeysConfig,
  normalizeDecryptConfig,
  promptMessage as normalizePrompt,
} from './validation';
import type {
  BiometricAvailability,
  BiometricKeyExistsOptions,
  BiometricKeyExistsResult,
  BiometricStrength,
  ByteInput,
  CreateKeysConfig,
  CreateSignatureConfig,
  DecryptConfig,
  DecryptionAlgorithm,
  DecryptResult,
  KeyCreationResult,
  KeyFormat,
  KeyInfo,
  KeyType,
  PayloadFormat,
  SignatureFormat,
  SignatureResult,
  SimplePromptConfig,
  SimplePromptResult,
} from './types';

export { listKeyAliases } from './aliases';

// Storage prefixes are native implementation details. A literal string,
// including "biometric_key", always identifies a named key.
export const DEFAULT_KEY_ALIAS = null;
export const DEFAULT_KEY_FORMAT: KeyFormat = 'base64';
export const DEFAULT_SIGNATURE_FORMAT: SignatureFormat = 'base64';
export const DEFAULT_PAYLOAD_FORMAT: PayloadFormat = 'base64';
export const DEFAULT_KEY_TYPE: KeyType = 'rsa2048';

const KEY_FORMATS = ['base64', 'pem', 'hex', 'raw'] as const;
const SIGNATURE_FORMATS = ['base64', 'hex', 'raw'] as const;
const PAYLOAD_FORMATS = ['base64', 'hex', 'raw'] as const;

function invalidInput(error: string) {
  return { code: 'invalidInput' as const, error };
}

function errorResult(error: unknown) {
  return {
    error: getErrorMessage(error),
    code: normalizeBiometricError(error),
  };
}

function normalizeResult<T extends object>(value: Record<string, unknown>): T {
  const result = { ...value };
  for (const field of ['code', 'attestationErrorCode']) {
    if (result[field] != null) {
      result[field] = normalizeBiometricError(result[field]);
    }
  }
  return result as T;
}

export async function biometricAuthAvailable(
  biometricStrength: BiometricStrength = 'strong'
): Promise<BiometricAvailability> {
  const nativeModule = getNativeModule();
  assertOneOf(biometricStrength, ['strong', 'weak'], 'biometricStrength');
  try {
    return await nativeModule.biometricAuthAvailable(biometricStrength);
  } catch (error) {
    return {
      canAuthenticate: false,
      hasEnrolledBiometrics: false,
      availableBiometrics: ['unavailable'],
      reason: getErrorMessage(error),
    };
  }
}

export async function supportedKeyTypes(
  typesToCheck?: readonly KeyType[]
): Promise<KeyType[]> {
  const nativeModule = getNativeModule();
  const filter =
    typesToCheck == null
      ? null
      : choices(typesToCheck, KEY_TYPES, 'typesToCheck');
  const supported = await nativeModule.supportedKeyTypes(filter);
  return [...new Set(filter ?? KEY_TYPES)].filter((type) =>
    supported.includes(type)
  );
}

export async function supportedDecryptionAlgorithms(
  algorithmsToCheck?: readonly DecryptionAlgorithm[]
): Promise<DecryptionAlgorithm[]> {
  const nativeModule = getNativeModule();
  const filter =
    algorithmsToCheck == null
      ? null
      : choices(algorithmsToCheck, DECRYPTION_ALGORITHMS, 'algorithmsToCheck');
  const supported = await nativeModule.supportedDecryptionAlgorithms(filter);
  return [...new Set(filter ?? DECRYPTION_ALGORITHMS)].filter((type) =>
    supported.includes(type)
  );
}

/** Replaces an existing key by default. Set failIfExists to protect it. */
export async function createKeys(
  keyAlias: string | null = DEFAULT_KEY_ALIAS,
  config?: CreateKeysConfig | null,
  keyFormat: KeyFormat = DEFAULT_KEY_FORMAT,
  promptMessage?: string | null
): Promise<KeyCreationResult> {
  const nativeModule = getNativeModule();
  const failure = aliasError(keyAlias);
  if (failure) {
    return invalidInput(failure);
  }
  const options = normalizeCreateKeysConfig(config, DEFAULT_KEY_TYPE);
  if (options.keyTypes.length === 0) {
    return invalidInput('config.keyTypes must not be empty.');
  }
  const challenge = options.attestationChallenge;
  if (challenge && (!challenge.length || challenge.length > 128)) {
    return invalidInput(
      'config.attestationChallenge must contain 1 to 128 bytes.'
    );
  }
  assertOneOf(keyFormat, KEY_FORMATS, 'keyFormat');
  const prompt = normalizePrompt(
    promptMessage,
    'Authenticate to create a biometric key'
  );
  try {
    return normalizeResult<KeyCreationResult>(
      await nativeModule.createKeys(keyAlias, options, keyFormat, prompt)
    );
  } catch (error) {
    return errorResult(error);
  }
}

// Use-time operations report store and alias failures as biometric results.
// Only legacy names require a metadata lookup before the operation.
async function runWithKey(
  alias: string | null,
  operation: () => Promise<Record<string, unknown>>
): Promise<SignatureResult | DecryptResult> {
  const failure = aliasError(alias);
  try {
    if (failure && alias !== null && !(await legacyKeyInfo(alias))) {
      return invalidInput(failure);
    }
    return normalizeResult(await operation());
  } catch (error) {
    return errorResult(error);
  }
}

function sign(
  payload: string | number[],
  keyAlias: string | null = DEFAULT_KEY_ALIAS,
  config?: CreateSignatureConfig | null,
  signatureFormat: SignatureFormat = DEFAULT_SIGNATURE_FORMAT,
  keyFormat: KeyFormat = DEFAULT_KEY_FORMAT,
  promptMessage?: string | null
): Promise<SignatureResult> {
  const nativeModule = getNativeModule();
  if (!payload.length) {
    return Promise.resolve(invalidInput('Payload is required.'));
  }
  assertOneOf(signatureFormat, SIGNATURE_FORMATS, 'signatureFormat');
  assertOneOf(keyFormat, KEY_FORMATS, 'keyFormat');
  const options = normalizeConfig(config);
  const prompt = normalizePrompt(
    promptMessage,
    'Authenticate to create a signature'
  );
  return runWithKey(keyAlias, () =>
    typeof payload === 'string'
      ? nativeModule.createSignature(
          payload,
          keyAlias,
          options,
          signatureFormat,
          keyFormat,
          prompt
        )
      : nativeModule.createSignatureFromBytes(
          payload,
          keyAlias,
          options,
          signatureFormat,
          keyFormat,
          prompt
        )
  );
}

export async function createSignature(
  payload: string,
  keyAlias?: string | null,
  config?: CreateSignatureConfig | null,
  signatureFormat?: SignatureFormat,
  keyFormat?: KeyFormat,
  promptMessage?: string | null
): Promise<SignatureResult> {
  if (typeof payload !== 'string') {
    throw new TypeError('payload must be a string.');
  }
  return sign(
    payload,
    keyAlias,
    config,
    signatureFormat,
    keyFormat,
    promptMessage
  );
}

export async function createSignatureFromBytes(
  payload: ByteInput,
  keyAlias?: string | null,
  config?: CreateSignatureConfig | null,
  signatureFormat?: SignatureFormat,
  keyFormat?: KeyFormat,
  promptMessage?: string | null
): Promise<SignatureResult> {
  return sign(
    bytes(payload, 'payload'),
    keyAlias,
    config,
    signatureFormat,
    keyFormat,
    promptMessage
  );
}

async function decryptPayload(
  payload: string | number[],
  keyAlias: string | null,
  payloadFormat: PayloadFormat,
  config?: DecryptConfig | null,
  promptMessage?: string | null
): Promise<DecryptResult> {
  const nativeModule = getNativeModule();
  if (!payload.length || (typeof payload === 'string' && !payload.trim())) {
    return invalidInput('Payload is required.');
  }
  const options = normalizeDecryptConfig(config);
  if (options?.info && options.info.length > 65535) {
    return invalidInput('config.info must contain at most 65535 bytes.');
  }
  const prompt = normalizePrompt(promptMessage, 'Authenticate to decrypt');
  return runWithKey(keyAlias, () =>
    typeof payload === 'string'
      ? nativeModule.decrypt(payload, keyAlias, payloadFormat, options, prompt)
      : nativeModule.decryptBytes(payload, keyAlias, options, prompt)
  );
}

export async function decrypt(
  payload: string,
  keyAlias: string | null = DEFAULT_KEY_ALIAS,
  payloadFormat: PayloadFormat = DEFAULT_PAYLOAD_FORMAT,
  config?: DecryptConfig | null,
  promptMessage?: string | null
): Promise<DecryptResult> {
  if (typeof payload !== 'string') {
    throw new TypeError('payload must be a string.');
  }
  assertOneOf(payloadFormat, PAYLOAD_FORMATS, 'payloadFormat');
  return decryptPayload(
    payload,
    keyAlias,
    payloadFormat,
    config,
    promptMessage
  );
}

export async function decryptBytes(
  payload: ByteInput,
  keyAlias: string | null = DEFAULT_KEY_ALIAS,
  config?: DecryptConfig | null,
  promptMessage?: string | null
): Promise<DecryptResult> {
  return decryptPayload(
    bytes(payload, 'payload'),
    keyAlias,
    'raw',
    config,
    promptMessage
  );
}

export async function deleteKeys(
  keyAlias: string | null = DEFAULT_KEY_ALIAS
): Promise<boolean> {
  const nativeModule = getNativeModule();
  const failure = aliasError(keyAlias);
  if (failure && keyAlias !== null) {
    let canDelete;
    try {
      canDelete = await canDeleteLegacyAlias(keyAlias);
    } catch {
      return false;
    }
    if (!canDelete) {
      throw new TypeError(failure);
    }
  }
  try {
    return (await nativeModule.deleteKeys(keyAlias)) === true;
  } catch {
    return false;
  }
}

export async function deleteAllKeys(): Promise<boolean> {
  const nativeModule = getNativeModule();
  try {
    return (await nativeModule.deleteAllKeys()) === true;
  } catch {
    return false;
  }
}

export async function getKeyInfo(
  keyAlias: string | null = DEFAULT_KEY_ALIAS,
  checkValidity = false,
  keyFormat: KeyFormat = DEFAULT_KEY_FORMAT
): Promise<KeyInfo> {
  if (typeof checkValidity !== 'boolean') {
    throw new TypeError('checkValidity must be a boolean.');
  }
  assertOneOf(keyFormat, KEY_FORMATS, 'keyFormat');
  const failure = aliasError(keyAlias);
  if (failure && keyAlias !== null) {
    const info = await legacyKeyInfo(keyAlias, checkValidity, keyFormat);
    if (!info) {
      throw new TypeError(failure);
    }
    return info;
  }
  return readKeyInfo(keyAlias, checkValidity, keyFormat);
}

export async function simplePrompt(
  promptMessage: string,
  config?: SimplePromptConfig | null
): Promise<SimplePromptResult> {
  const nativeModule = getNativeModule();
  const prompt = normalizePrompt(promptMessage);
  const options = normalizeConfig(config);
  try {
    return normalizeResult<SimplePromptResult>(
      await nativeModule.simplePrompt(prompt, options)
    );
  } catch (error) {
    return { success: false, ...errorResult(error) };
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

export const isSensorAvailable = biometricAuthAvailable;
export const createBiometricSignature = createSignature;
