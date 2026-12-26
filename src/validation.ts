import type { ByteInput, CreateKeysConfig, DecryptConfig } from './types';

export const KEY_TYPES = [
  'rsa2048',
  'ecdsaP256',
  'rsa3072',
  'ecdsaP384',
  'mlDsa65',
  'mlDsa87',
] as const;
export const DECRYPTION_ALGORITHMS = ['classical', 'xWing'] as const;
const ATTESTATION_MODES = [
  'enforceOnChallenge',
  'enforceOnChallengeIfSupported',
  'preferred',
  'disabled',
] as const;
const DEFAULT_PROMPT_MESSAGE = 'Authenticate';

export function assertOneOf<T extends string>(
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

export function choices<T extends string>(
  values: unknown,
  allowed: readonly T[],
  name: string
): T[] {
  if (!Array.isArray(values)) {
    throw new TypeError(`${name} must be an array.`);
  }
  return Array.from(values, (value) => assertOneOf(value, allowed, name));
}

export function bytes(value: ByteInput, name: string): number[] {
  if (!(value instanceof Uint8Array) && !Array.isArray(value)) {
    throw new TypeError(`${name} must be a Uint8Array or a byte array.`);
  }
  // Copy the view before any await. Array.from visits holes in sparse arrays.
  const copy = Array.from(value);
  if (copy.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
    throw new TypeError(`${name} must contain integers from 0 to 255.`);
  }
  return copy;
}

/** A blank message shows the default text. Only `fallback` makes it optional. */
export function promptMessage(
  value: string | null | undefined,
  fallback?: string
): string {
  const message = value ?? fallback;
  if (typeof message !== 'string') {
    throw new TypeError('promptMessage must be a string.');
  }
  return message.trim() ? message : (fallback ?? DEFAULT_PROMPT_MESSAGE);
}

export function normalizeConfig(
  config: unknown
): Record<string, unknown> | null {
  if (config == null) {
    return null;
  }
  if (
    typeof config !== 'object' ||
    Array.isArray(config) ||
    ArrayBuffer.isView(config)
  ) {
    throw new TypeError('config must be an object or null.');
  }
  const result: Record<string, unknown> = { ...config };
  for (const key of [
    'enforceBiometric',
    'setInvalidatedByBiometricEnrollment',
    'useDeviceCredentials',
    'useStrongBox',
    'failIfExists',
    'requireAuthentication',
    'allowDeviceCredentials',
  ]) {
    if (result[key] != null && typeof result[key] !== 'boolean') {
      throw new TypeError(`config.${key} must be a boolean.`);
    }
  }
  for (const key of [
    'promptSubtitle',
    'promptDescription',
    'cancelButtonText',
    'fallbackButtonText',
    'subtitle',
    'description',
  ]) {
    if (result[key] != null && typeof result[key] !== 'string') {
      throw new TypeError(`config.${key} must be a string.`);
    }
  }
  if (result.biometricStrength != null) {
    assertOneOf(
      result.biometricStrength,
      ['strong', 'weak'],
      'config.biometricStrength'
    );
  }
  return result;
}

export function normalizeCreateKeysConfig(
  config: CreateKeysConfig | null | undefined,
  defaultType: string
): Record<string, unknown> & {
  keyTypes: string[];
  attestationChallenge?: number[];
} {
  const result = normalizeConfig(config) ?? {};
  if ('signatureType' in result || 'enableDecryption' in result) {
    throw new TypeError(
      'signatureType and enableDecryption were removed. Use keyTypes and decryptionAlgorithms.'
    );
  }

  const keyTypes = choices(
    result.keyTypes ?? [defaultType],
    KEY_TYPES,
    'config.keyTypes'
  );
  if (result.decryptionAlgorithms != null) {
    result.decryptionAlgorithms = choices(
      result.decryptionAlgorithms,
      DECRYPTION_ALGORITHMS,
      'config.decryptionAlgorithms'
    );
  }
  if (result.attestationMode != null) {
    assertOneOf(
      result.attestationMode,
      ATTESTATION_MODES,
      'config.attestationMode'
    );
  }
  if (result.attestationMode === 'disabled') {
    delete result.attestationChallenge;
  } else if (result.attestationChallenge != null) {
    result.attestationChallenge = bytes(
      result.attestationChallenge as ByteInput,
      'config.attestationChallenge'
    );
  }

  return { ...result, keyTypes };
}

export function normalizeDecryptConfig(
  config?: DecryptConfig | null
): (Record<string, unknown> & { info?: number[] }) | null {
  const result = normalizeConfig(config);
  if (result?.info != null) {
    result.info = bytes(result.info as ByteInput, 'config.info');
  }
  return result;
}
