import { useCallback, useEffect, useState } from 'react';

import {
  biometricAuthAvailable as biometricAuthAvailableApi,
  biometricKeyExists as biometricKeyExistsApi,
  createKeys as createKeysApi,
  createSignature as createSignatureApi,
  decrypt as decryptApi,
  deleteAllKeys as deleteAllKeysApi,
  deleteKeys as deleteKeysApi,
  getKeyInfo as getKeyInfoApi,
  isDeviceLockSet as isDeviceLockSetApi,
  simplePrompt as simplePromptApi,
} from '../api';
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
  UseBiometricSignatureOptions,
  UseBiometricSignatureResult,
} from '../types';

export function useBiometricSignature(
  options: UseBiometricSignatureOptions = {}
): UseBiometricSignatureResult {
  const { keyAlias, refreshAvailabilityOnMount = false } = options;
  const [availability, setAvailability] = useState<BiometricAvailability>();
  const [isLoading, setIsLoading] = useState(refreshAvailabilityOnMount);
  const [error, setError] = useState<unknown>();
  const [lastKeyInfo, setLastKeyInfo] = useState<KeyInfo>();
  const [lastSignature, setLastSignature] = useState<SignatureResult>();
  const [lastDecryptResult, setLastDecryptResult] = useState<DecryptResult>();
  const [lastPromptResult, setLastPromptResult] =
    useState<SimplePromptResult>();

  const run = useCallback(async <T>(operation: () => Promise<T>) => {
    setIsLoading(true);
    setError(undefined);

    try {
      return await operation();
    } catch (operationError) {
      setError(operationError);
      throw operationError;
    } finally {
      setIsLoading(false);
    }
  }, []);

  const refreshAvailability = useCallback(
    () =>
      run(async () => {
        const nextAvailability = await biometricAuthAvailableApi();
        setAvailability(nextAvailability);
        return nextAvailability;
      }),
    [run]
  );

  const createKeys = useCallback(
    (
      alias?: string | null,
      config?: CreateKeysConfig | null,
      keyFormat?: KeyFormat,
      promptMessage?: string | null
    ): Promise<KeyCreationResult> =>
      run(() =>
        createKeysApi(alias ?? keyAlias, config, keyFormat, promptMessage)
      ),
    [keyAlias, run]
  );

  const createSignature = useCallback(
    (
      payload: string,
      alias?: string | null,
      config?: CreateSignatureConfig | null,
      signatureFormat?: SignatureFormat,
      keyFormat?: KeyFormat,
      promptMessage?: string | null
    ): Promise<SignatureResult> =>
      run(async () => {
        const result = await createSignatureApi(
          payload,
          alias ?? keyAlias,
          config,
          signatureFormat,
          keyFormat,
          promptMessage
        );
        setLastSignature(result);
        return result;
      }),
    [keyAlias, run]
  );

  const decrypt = useCallback(
    (
      payload: string,
      alias?: string | null,
      payloadFormat?: PayloadFormat,
      config?: DecryptConfig | null,
      promptMessage?: string | null
    ): Promise<DecryptResult> =>
      run(async () => {
        const result = await decryptApi(
          payload,
          alias ?? keyAlias,
          payloadFormat,
          config,
          promptMessage
        );
        setLastDecryptResult(result);
        return result;
      }),
    [keyAlias, run]
  );

  const deleteKeys = useCallback(
    (alias?: string | null): Promise<boolean> =>
      run(() => deleteKeysApi(alias ?? keyAlias)),
    [keyAlias, run]
  );

  const deleteAllKeys = useCallback(
    (): Promise<boolean> => run(deleteAllKeysApi),
    [run]
  );

  const getKeyInfo = useCallback(
    (
      alias?: string | null,
      checkValidity?: boolean,
      keyFormat?: KeyFormat
    ): Promise<KeyInfo> =>
      run(async () => {
        const result = await getKeyInfoApi(
          alias ?? keyAlias,
          checkValidity,
          keyFormat
        );
        setLastKeyInfo(result);
        return result;
      }),
    [keyAlias, run]
  );

  const simplePrompt = useCallback(
    (
      promptMessage: string,
      config?: SimplePromptConfig | null
    ): Promise<SimplePromptResult> =>
      run(async () => {
        const result = await simplePromptApi(promptMessage, config);
        setLastPromptResult(result);
        return result;
      }),
    [run]
  );

  const biometricKeyExists = useCallback(
    (
      existsOptions: BiometricKeyExistsOptions = {}
    ): Promise<BiometricKeyExistsResult> =>
      run(() =>
        biometricKeyExistsApi({
          ...existsOptions,
          keyAlias: existsOptions.keyAlias ?? keyAlias,
        })
      ),
    [keyAlias, run]
  );

  useEffect(() => {
    if (!refreshAvailabilityOnMount) {
      setIsLoading(false);
      return;
    }

    refreshAvailability().catch(() => undefined);
  }, [refreshAvailability, refreshAvailabilityOnMount]);

  return {
    availability,
    isLoading,
    error,
    lastKeyInfo,
    lastSignature,
    lastDecryptResult,
    lastPromptResult,
    refreshAvailability,
    biometricAuthAvailable: refreshAvailability,
    createKeys,
    createSignature,
    decrypt,
    deleteKeys,
    deleteAllKeys,
    getKeyInfo,
    simplePrompt,
    isDeviceLockSet: isDeviceLockSetApi,
    biometricKeyExists,
  };
}
