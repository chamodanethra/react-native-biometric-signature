import { useCallback, useRef, useState } from 'react';

import * as api from '../api';
import type {
  DecryptResult,
  KeyInfo,
  SignatureResult,
  SimplePromptResult,
  UseBiometricSignatureOptions,
  UseBiometricSignatureResult,
} from '../types';
import { useBiometricAvailability } from './useBiometricAvailability';

export function useBiometricSignature(
  options: UseBiometricSignatureOptions = {}
): UseBiometricSignatureResult {
  const {
    keyAlias,
    refreshAvailabilityOnMount = false,
    biometricStrength,
  } = options;
  const device = useBiometricAvailability({
    refreshOnMount: refreshAvailabilityOnMount,
    biometricStrength,
  });
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<unknown>();
  const [lastKeyInfo, setLastKeyInfo] = useState<KeyInfo>();
  const [lastSignature, setLastSignature] = useState<SignatureResult>();
  const [lastDecryptResult, setLastDecryptResult] = useState<DecryptResult>();
  const [lastPromptResult, setLastPromptResult] =
    useState<SimplePromptResult>();
  const pending = useRef(0);

  const run = useCallback(
    async <T>(operation: () => Promise<T>, onResult?: (value: T) => void) => {
      pending.current++;
      setIsLoading(true);
      setError(undefined);
      try {
        const result = await operation();
        onResult?.(result);
        return result;
      } catch (operationError) {
        setError(operationError);
        throw operationError;
      } finally {
        pending.current--;
        if (!pending.current) {
          setIsLoading(false);
        }
      }
    },
    []
  );

  const { refreshAvailability: checkAvailability } = device;
  const refreshAvailability = useCallback<typeof api.biometricAuthAvailable>(
    (strength) => run(() => checkAvailability(strength)),
    [checkAvailability, run]
  );

  // Omitted aliases inherit the hook alias. Explicit null selects the default.
  const createKeys = useCallback<typeof api.createKeys>(
    (alias = keyAlias, ...args) => run(() => api.createKeys(alias, ...args)),
    [keyAlias, run]
  );
  const createSignature = useCallback<typeof api.createSignature>(
    (payload, alias = keyAlias, ...args) =>
      run(() => api.createSignature(payload, alias, ...args), setLastSignature),
    [keyAlias, run]
  );
  const createSignatureFromBytes = useCallback<
    typeof api.createSignatureFromBytes
  >(
    (payload, alias = keyAlias, ...args) =>
      run(
        () => api.createSignatureFromBytes(payload, alias, ...args),
        setLastSignature
      ),
    [keyAlias, run]
  );
  const decrypt = useCallback<typeof api.decrypt>(
    (payload, alias = keyAlias, ...args) =>
      run(() => api.decrypt(payload, alias, ...args), setLastDecryptResult),
    [keyAlias, run]
  );
  const decryptBytes = useCallback<typeof api.decryptBytes>(
    (payload, alias = keyAlias, ...args) =>
      run(
        () => api.decryptBytes(payload, alias, ...args),
        setLastDecryptResult
      ),
    [keyAlias, run]
  );
  const deleteKeys = useCallback<typeof api.deleteKeys>(
    (alias = keyAlias) => run(() => api.deleteKeys(alias)),
    [keyAlias, run]
  );
  const deleteAllKeys = useCallback(() => run(api.deleteAllKeys), [run]);
  const listKeyAliases = useCallback(() => run(api.listKeyAliases), [run]);
  const getKeyInfo = useCallback<typeof api.getKeyInfo>(
    (alias = keyAlias, ...args) =>
      run(() => api.getKeyInfo(alias, ...args), setLastKeyInfo),
    [keyAlias, run]
  );
  const simplePrompt = useCallback<typeof api.simplePrompt>(
    (...args) => run(() => api.simplePrompt(...args), setLastPromptResult),
    [run]
  );
  const biometricKeyExists = useCallback<typeof api.biometricKeyExists>(
    ({ keyAlias: alias = keyAlias, ...args } = {}) =>
      run(() => api.biometricKeyExists({ ...args, keyAlias: alias })),
    [keyAlias, run]
  );
  const supportedKeyTypes = useCallback<typeof api.supportedKeyTypes>(
    (types) => run(() => api.supportedKeyTypes(types)),
    [run]
  );
  const supportedDecryptionAlgorithms = useCallback<
    typeof api.supportedDecryptionAlgorithms
  >(
    (algorithms) => run(() => api.supportedDecryptionAlgorithms(algorithms)),
    [run]
  );

  return {
    availability: device.availability,
    isLoading: isLoading || device.isLoading,
    error: error ?? device.error,
    lastKeyInfo,
    lastSignature,
    lastDecryptResult,
    lastPromptResult,
    refreshAvailability,
    biometricAuthAvailable: refreshAvailability,
    createKeys,
    createSignature,
    createSignatureFromBytes,
    decrypt,
    decryptBytes,
    deleteKeys,
    deleteAllKeys,
    listKeyAliases,
    getKeyInfo,
    simplePrompt,
    isDeviceLockSet: api.isDeviceLockSet,
    biometricKeyExists,
    supportedKeyTypes,
    supportedDecryptionAlgorithms,
  };
}
