import upgradeCases from '../fixtures/upgrade.json';
import {
  DEFAULT_KEY_ALIAS,
  biometricAuthAvailable,
  biometricKeyExists,
  createBiometricSignature,
  createKeys,
  createSignature,
  createSignatureFromBytes,
  decrypt,
  decryptBytes,
  deleteAllKeys,
  deleteKeys,
  getKeyInfo,
  isDeviceLockSet,
  isSensorAvailable,
  listKeyAliases,
  supportedKeyTypes,
  supportedDecryptionAlgorithms,
  normalizeBiometricError,
  simplePrompt,
} from '../src';

const nativeMock = globalThis.__BIOMETRIC_SIGNATURE_NATIVE_MOCK__;

describe('mirrored API wrappers', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('checks biometric availability through the native module', async () => {
    await expect(biometricAuthAvailable()).resolves.toMatchObject({
      canAuthenticate: true,
      availableBiometrics: ['face'],
    });
    await expect(isSensorAvailable()).resolves.toMatchObject({
      canAuthenticate: true,
    });
  });

  it('applies default key options for createKeys', async () => {
    await createKeys();

    expect(nativeMock.createKeys).toHaveBeenCalledWith(
      DEFAULT_KEY_ALIAS,
      { keyTypes: ['rsa2048'] },
      'base64',
      'Authenticate to create a biometric key'
    );
  });

  it('passes optional StrongBox and hybrid EC options to createKeys', async () => {
    await createKeys(
      'hybrid-key',
      {
        decryptionAlgorithms: ['classical'],
        keyTypes: ['ecdsaP256'],
        useStrongBox: true,
      },
      'raw'
    );

    expect(nativeMock.createKeys).toHaveBeenCalledWith(
      'hybrid-key',
      {
        decryptionAlgorithms: ['classical'],
        keyTypes: ['ecdsaP256'],
        useStrongBox: true,
      },
      'raw',
      'Authenticate to create a biometric key'
    );
  });

  it('passes format options through for signatures and aliases', async () => {
    nativeMock.createSignature.mockResolvedValueOnce({
      signatureBytes: [1, 2, 3],
      publicKey: 'abc',
    });

    await expect(
      createSignature(
        'server-challenge',
        'login-key',
        { allowDeviceCredentials: true },
        'raw',
        'hex',
        'Confirm login'
      )
    ).resolves.toEqual({
      signatureBytes: [1, 2, 3],
      publicKey: 'abc',
    });

    expect(nativeMock.createSignature).toHaveBeenCalledWith(
      'server-challenge',
      'login-key',
      { allowDeviceCredentials: true },
      'raw',
      'hex',
      'Confirm login'
    );
  });

  it('supports decrypt payload formats', async () => {
    await decrypt('aabbcc', 'decrypt-key', 'hex', null, 'Decrypt data');

    expect(nativeMock.decrypt).toHaveBeenCalledWith(
      'aabbcc',
      'decrypt-key',
      'hex',
      null,
      'Decrypt data'
    );
  });

  it('implements convenience wrappers through mirrored methods', async () => {
    await expect(
      biometricKeyExists({ keyAlias: 'login-key', checkValidity: true })
    ).resolves.toEqual({ exists: true, isValid: true });
    await createBiometricSignature('challenge', 'login-key');

    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith(
      'login-key',
      true,
      'base64'
    );
    expect(nativeMock.createSignature).toHaveBeenCalledWith(
      'challenge',
      'login-key',
      null,
      'base64',
      'base64',
      'Authenticate to create a signature'
    );
  });

  it('normalizes expected native prompt errors into result objects', async () => {
    nativeMock.simplePrompt.mockRejectedValueOnce(
      Object.assign(new Error('User canceled'), { code: 'LAErrorUserCancel' })
    );

    await expect(simplePrompt('Unlock')).resolves.toEqual({
      success: false,
      code: 'userCanceled',
      error: 'User canceled',
    });
  });

  it('validates programmer errors before calling native code', async () => {
    await expect(createSignature(123 as never, 'key')).rejects.toThrow(
      'payload must be a string'
    );
    await expect(getKeyInfo('key', false, 'der' as never)).rejects.toThrow(
      'keyFormat must be one of'
    );
  });

  it('normalizes known native error aliases', () => {
    expect(normalizeBiometricError('LAErrorBiometryNotEnrolled')).toBe(
      'notEnrolled'
    );
    expect(normalizeBiometricError('KeyPermanentlyInvalidatedException')).toBe(
      'keyInvalidated'
    );
  });

  it('deletes a key alias and returns the native boolean result', async () => {
    await expect(deleteKeys('login-key')).resolves.toBe(true);
    expect(nativeMock.deleteKeys).toHaveBeenCalledWith('login-key');
  });

  it('falls back to the default alias and swallows native errors when deleting', async () => {
    nativeMock.deleteKeys.mockRejectedValueOnce(new Error('keychain locked'));
    await expect(deleteKeys()).resolves.toBe(false);
    expect(nativeMock.deleteKeys).toHaveBeenCalledWith(DEFAULT_KEY_ALIAS);
  });

  it('deletes all keys via the native module', async () => {
    await expect(deleteAllKeys()).resolves.toBe(true);
    expect(nativeMock.deleteAllKeys).toHaveBeenCalled();
  });

  it('reports false when deleteAllKeys is rejected by the native side', async () => {
    nativeMock.deleteAllKeys.mockRejectedValueOnce(new Error('boom'));
    await expect(deleteAllKeys()).resolves.toBe(false);
  });

  it('returns the native key info payload on the success path', async () => {
    nativeMock.getKeyInfo.mockResolvedValueOnce({
      exists: true,
      isValid: true,
      keyType: 'ecdsaP256',
      publicKey: 'PUBLIC_KEY_PEM',
    });

    await expect(getKeyInfo('login-key', true, 'base64')).resolves.toEqual({
      exists: true,
      isValid: true,
      keyType: 'ecdsaP256',
      publicKey: 'PUBLIC_KEY_PEM',
    });
    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith(
      'login-key',
      true,
      'base64'
    );
  });

  it('returns the native simple prompt success result', async () => {
    nativeMock.simplePrompt.mockResolvedValueOnce({
      success: true,
      code: 'success',
      authenticationType: 'biometric',
    });

    await expect(
      simplePrompt('Unlock', { biometricStrength: 'strong' })
    ).resolves.toEqual({
      success: true,
      code: 'success',
      authenticationType: 'biometric',
    });
    expect(nativeMock.simplePrompt).toHaveBeenCalledWith('Unlock', {
      biometricStrength: 'strong',
    });
  });

  it('returns the device lock status from the native module', async () => {
    await expect(isDeviceLockSet()).resolves.toBe(true);
    expect(nativeMock.isDeviceLockSet).toHaveBeenCalled();
  });

  it('reports device lock as false when the native call rejects', async () => {
    nativeMock.isDeviceLockSet.mockRejectedValueOnce(new Error('boom'));
    await expect(isDeviceLockSet()).resolves.toBe(false);
  });
});

describe('v3 native contract', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('supports the same contract on the legacy NativeModules bridge', async () => {
    jest.doMock('../src/specs/NativeBiometricSignature', () => ({
      __esModule: true,
      default: null,
    }));
    try {
      await jest.isolateModulesAsync(async () => {
        const legacy = await import('../src/api');
        await expect(legacy.listKeyAliases()).resolves.toEqual([
          null,
          'login-key',
        ]);
        await legacy.decryptBytes([255], null);
        expect(nativeMock.decryptBytes).toHaveBeenCalledWith(
          [255],
          null,
          null,
          expect.any(String)
        );
      });
    } finally {
      jest.dontMock('../src/specs/NativeBiometricSignature');
    }
  });

  it('rejects an outdated binary before it can ignore key preferences', async () => {
    const bound = nativeMock.decryptBytes;
    try {
      Object.assign(nativeMock, { decryptBytes: undefined });
      await expect(createKeys()).rejects.toThrow('Rebuild the app');
      expect(nativeMock.createKeys).not.toHaveBeenCalled();
    } finally {
      nativeMock.decryptBytes = bound;
    }
  });

  it('keeps hardware independent of the selected strength and enrollment', async () => {
    nativeMock.biometricAuthAvailable.mockResolvedValueOnce({
      canAuthenticate: false,
      availableBiometrics: ['unavailable'],
      biometricHardware: ['face'],
    });
    await expect(biometricAuthAvailable()).resolves.toMatchObject({
      canAuthenticate: false,
      biometricHardware: ['face'],
    });
    expect(nativeMock.biometricAuthAvailable).toHaveBeenLastCalledWith(
      'strong'
    );
    await isSensorAvailable('weak');
    expect(nativeMock.biometricAuthAvailable).toHaveBeenLastCalledWith('weak');
    await expect(biometricAuthAvailable('bogus' as never)).rejects.toThrow(
      TypeError
    );
  });

  it('keeps capability queries limited to the requested algorithms', async () => {
    await expect(supportedKeyTypes()).resolves.toEqual([
      'rsa2048',
      'ecdsaP256',
    ]);
    expect(nativeMock.supportedKeyTypes).toHaveBeenCalledWith(null);
    await expect(
      supportedKeyTypes(['mlDsa87', 'rsa2048', 'rsa2048'])
    ).resolves.toEqual(['rsa2048']);
    await expect(supportedKeyTypes([])).resolves.toEqual([]);
    await expect(supportedDecryptionAlgorithms()).resolves.toEqual([
      'classical',
    ]);
    expect(nativeMock.supportedDecryptionAlgorithms).toHaveBeenCalledWith(null);
    await expect(supportedDecryptionAlgorithms(['xWing'])).resolves.toEqual([]);
    expect(nativeMock.supportedDecryptionAlgorithms).toHaveBeenCalledWith([
      'xWing',
    ]);
    await expect(supportedKeyTypes(['unknown' as never])).rejects.toThrow(
      TypeError
    );
  });

  it('forwards ordered preferences, policy, a raw challenge, and the selected pair', async () => {
    const config = {
      keyTypes: [
        'mlDsa65',
        'mlDsa87',
        'ecdsaP384',
        'rsa3072',
        'ecdsaP256',
        'rsa2048',
      ],
      decryptionAlgorithms: ['xWing', 'classical'],
      attestationChallenge: new Uint8Array([0, 128, 255]),
      attestationMode: 'enforceOnChallenge',
      requireAuthentication: false,
      failIfExists: true,
    } as const;
    const result = {
      keyType: 'mlDsa65',
      decryptionAlgorithm: 'xWing',
      isHybridMode: true,
      decryptingPublicKey: 'XWING',
      securityLevel: 'trustedEnvironment',
      attestationCertificateChain: [
        [0, 255],
        [127, 128],
      ],
      code: 'success',
    };
    nativeMock.createKeys.mockResolvedValueOnce(result);
    await expect(createKeys('vault', config)).resolves.toEqual(result);
    expect(nativeMock.createKeys).toHaveBeenCalledWith(
      'vault',
      { ...config, attestationChallenge: [0, 128, 255] },
      'base64',
      expect.any(String)
    );
    const info = {
      ...result,
      exists: true,
      requiresAuthentication: false,
      invalidatedByBiometricEnrollment: false,
      allowsDeviceCredentials: false,
    };
    nativeMock.getKeyInfo.mockResolvedValueOnce(info);
    await expect(getKeyInfo('vault')).resolves.toEqual(info);
  });

  it.each(['preferred', 'enforceOnChallengeIfSupported'] as const)(
    'retains the attestation fallback reason for %s',
    async (attestationMode) => {
      nativeMock.createKeys.mockResolvedValueOnce({
        code: 'success',
        attestationErrorCode: 'notSupported',
        attestationError: 'unavailable',
      });
      await expect(
        createKeys(null, { attestationChallenge: [128], attestationMode })
      ).resolves.toEqual({
        code: 'success',
        attestationErrorCode: 'notSupported',
        attestationError: 'unavailable',
      });
    }
  );

  it('checks lengths before prompting, and disabled attestation ignores the challenge', async () => {
    for (const attestationChallenge of [[], new Uint8Array(129)]) {
      await expect(
        createKeys(null, { attestationChallenge })
      ).resolves.toMatchObject({ code: 'invalidInput' });
    }
    await expect(createKeys(null, { keyTypes: [] })).resolves.toMatchObject({
      code: 'invalidInput',
    });
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
    await createKeys(null, {
      attestationMode: 'disabled',
      attestationChallenge: [],
    });
    expect(nativeMock.createKeys).toHaveBeenCalledWith(
      null,
      { keyTypes: ['rsa2048'], attestationMode: 'disabled' },
      'base64',
      expect.any(String)
    );
    await createKeys(null, { attestationChallenge: new Uint8Array(128) });
    expect(nativeMock.createKeys).toHaveBeenCalledTimes(2);
  });

  it.each([
    { signatureType: 'ecdsa' },
    { enableDecryption: true },
    { keyTypes: ['rsa'] },
    { keyTypes: 'rsa2048' },
    { decryptionAlgorithms: ['unknown'] },
    { attestationMode: 'ignore' },
    { requireAuthentication: 'false' },
    { useStrongBox: 1 },
    { failIfExists: 'true' },
  ])('rejects unsafe or stale configuration %j', async (config) => {
    await expect(createKeys('vault', config as never)).rejects.toThrow(
      TypeError
    );
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
  });

  it('signs only the requested byte view and does not convert it to text', async () => {
    const payload = new Uint8Array([3, 0, 255, 128, 1]).subarray(1, 4);
    await expect(
      createSignatureFromBytes(
        payload,
        'vault',
        { allowDeviceCredentials: true },
        'raw',
        'pem',
        'Sign'
      )
    ).resolves.toMatchObject({ signatureBytes: [0, 128, 255] });
    expect(nativeMock.createSignatureFromBytes).toHaveBeenCalledWith(
      [0, 255, 128],
      'vault',
      { allowDeviceCredentials: true },
      'raw',
      'pem',
      'Sign'
    );
    expect(nativeMock.createSignature).not.toHaveBeenCalled();
  });

  it('opens binary plaintext and forwards HPKE info for both payload shapes', async () => {
    const config = { info: new Uint8Array([0, 255]) };
    await expect(
      decryptBytes([0, 128, 255], undefined, config)
    ).resolves.toEqual({ decryptedBytes: [255, 0, 128] });
    expect(nativeMock.decryptBytes).toHaveBeenCalledWith(
      [0, 128, 255],
      null,
      { info: [0, 255] },
      'Authenticate to decrypt'
    );
    await expect(decrypt('AA==', null, 'base64', config)).resolves.toEqual({
      decryptedData: 'decrypted',
    });
    expect(nativeMock.decrypt).toHaveBeenCalledWith(
      'AA==',
      null,
      'base64',
      { info: [0, 255] },
      'Authenticate to decrypt'
    );
    expect(config.info).toBeInstanceOf(Uint8Array);
    await expect(
      decryptBytes([0], null, { info: new Uint8Array(65536) })
    ).resolves.toMatchObject({ code: 'invalidInput' });
    expect(nativeMock.decryptBytes).toHaveBeenCalledTimes(1);
  });

  it('rejects invalid bytes without truncation or coercion', async () => {
    for (const payload of [
      [-1],
      [256],
      [0.5],
      [NaN],
      new Array<number>(2),
      'abc' as never,
    ]) {
      await expect(createSignatureFromBytes(payload)).rejects.toThrow(
        TypeError
      );
      await expect(decryptBytes(payload)).rejects.toThrow(TypeError);
      await expect(decryptBytes([1], null, { info: payload })).rejects.toThrow(
        TypeError
      );
      await expect(
        createKeys(null, { attestationChallenge: payload })
      ).rejects.toThrow(TypeError);
    }
    expect(nativeMock.createSignatureFromBytes).not.toHaveBeenCalled();
    expect(nativeMock.decryptBytes).not.toHaveBeenCalled();
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
  });

  it('returns invalidInput for empty payloads without a prompt', async () => {
    for (const result of [
      createSignature(''),
      createSignatureFromBytes([]),
      decrypt(' \n'),
      decryptBytes(new Uint8Array(0)),
    ]) {
      await expect(result).resolves.toMatchObject({ code: 'invalidInput' });
    }
    expect(nativeMock.createSignature).not.toHaveBeenCalled();
    expect(nativeMock.createSignatureFromBytes).not.toHaveBeenCalled();
    expect(nativeMock.decrypt).not.toHaveBeenCalled();
    expect(nativeMock.decryptBytes).not.toHaveBeenCalled();
  });

  it.each([
    ['LAErrorAuthenticationFailed', 'authenticationFailed'],
    ['errSecAuthFailed', 'authenticationFailed'],
    ['LAErrorNotInteractive', 'notInteractive'],
    ['LAErrorAppCancel', 'systemCanceled'],
    ['errSecInteractionNotAllowed', 'notAvailable'],
  ])('preserves the meaning of %s', async (code, normalized) => {
    nativeMock.createSignature.mockRejectedValueOnce({
      code,
      message: 'native error',
    });
    await expect(createSignature('payload')).resolves.toEqual({
      code: normalized,
      error: 'native error',
    });
    expect(normalizeBiometricError(normalized)).toBe(normalized);
  });
});

describe('prompt text and buttons', () => {
  const fallbackButtonText = 'Use PIN instead';

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('forwards fallbackButtonText from every config that prompts', async () => {
    const config = { fallbackButtonText };

    await createKeys('vault', config);
    await createSignature('payload', 'vault', config);
    await createSignatureFromBytes([1], 'vault', config);
    await decrypt('AA==', 'vault', 'base64', config);
    await decryptBytes([1], 'vault', config);
    await simplePrompt('Unlock', config);

    for (const [call, position] of [
      [nativeMock.createKeys, 1],
      [nativeMock.createSignature, 2],
      [nativeMock.createSignatureFromBytes, 2],
      [nativeMock.decrypt, 3],
      [nativeMock.decryptBytes, 2],
      [nativeMock.simplePrompt, 1],
    ] as const) {
      expect(call.mock.calls[0]?.[position]).toMatchObject(config);
    }
  });

  it('rejects a fallbackButtonText that is not a string', async () => {
    const config = { fallbackButtonText: 1 } as never;
    const message = 'config.fallbackButtonText must be a string.';

    await expect(createKeys('vault', config)).rejects.toThrow(message);
    await expect(createSignature('payload', 'vault', config)).rejects.toThrow(
      message
    );
    await expect(decryptBytes([1], 'vault', config)).rejects.toThrow(message);
    await expect(simplePrompt('Unlock', config)).rejects.toThrow(message);
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
    expect(nativeMock.simplePrompt).not.toHaveBeenCalled();
  });

  it('reports the fallback button apart from a cancellation', async () => {
    nativeMock.simplePrompt.mockResolvedValueOnce({
      success: false,
      code: 'userFallback',
    });

    await expect(
      simplePrompt('Unlock', { fallbackButtonText })
    ).resolves.toEqual({ success: false, code: 'userFallback' });
    expect(normalizeBiometricError('LAErrorUserFallback')).toBe('userFallback');
    expect(normalizeBiometricError('LAErrorUserCancel')).toBe('userCanceled');
  });

  it.each(['', ' \n\t'])('shows the default text for %j', async (blank) => {
    await createKeys('vault', null, 'base64', blank);
    await createSignature('payload', 'vault', null, 'base64', 'base64', blank);
    await decryptBytes([1], 'vault', null, blank);
    await simplePrompt(blank);

    expect(nativeMock.createKeys.mock.calls[0]?.[3]).toBe(
      'Authenticate to create a biometric key'
    );
    expect(nativeMock.createSignature.mock.calls[0]?.[5]).toBe(
      'Authenticate to create a signature'
    );
    expect(nativeMock.decryptBytes.mock.calls[0]?.[3]).toBe(
      'Authenticate to decrypt'
    );
    expect(nativeMock.simplePrompt.mock.calls[0]?.[0]).toBe('Authenticate');
  });

  it('still rejects a prompt message that is missing or not a string', async () => {
    await expect(simplePrompt(undefined as never)).rejects.toThrow(TypeError);
    await expect(simplePrompt(null as never)).rejects.toThrow(TypeError);
    await expect(simplePrompt(1 as never)).rejects.toThrow(TypeError);
    await expect(createKeys(null, null, 'base64', {} as never)).rejects.toThrow(
      TypeError
    );
    expect(nativeMock.simplePrompt).not.toHaveBeenCalled();
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
  });

  it('tells a failed attestation apart from an unavailable sensor', async () => {
    const attestation = {
      code: 'notAvailable',
      error: 'keys not provisioned',
      attestationErrorCode: 'notAvailable',
      attestationError: 'keys not provisioned',
    };
    const sensor = { code: 'notAvailable', error: 'sensor unavailable' };
    nativeMock.createKeys
      .mockResolvedValueOnce(attestation)
      .mockResolvedValueOnce(sensor);
    const config = { attestationChallenge: [1] };

    await expect(createKeys(null, config)).resolves.toEqual(attestation);
    await expect(createKeys(null, config)).resolves.toEqual(sensor);
  });
});

describe('alias identity and migration', () => {
  const legacy = '🔑'.repeat(33);
  const unavailable = Object.assign(new Error('Try again'), {
    code: 'notAvailable',
  });

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('passes null and literal or prefixed names separately, including 128 UTF-8 bytes', async () => {
    const aliases = [
      ...upgradeCases.map(({ alias }) => alias),
      'biometric_key',
      '🔑'.repeat(32),
    ];
    nativeMock.listKeyAliases.mockResolvedValueOnce(aliases);
    await expect(listKeyAliases()).resolves.toEqual(aliases);
    for (const alias of aliases) {
      await createKeys(alias);
      expect(nativeMock.createKeys).toHaveBeenLastCalledWith(
        alias,
        expect.any(Object),
        'base64',
        expect.any(String)
      );
    }
    expect(DEFAULT_KEY_ALIAS).toBeNull();
  });

  it('never passes a NUL alias to native, even for cleanup', async () => {
    const alias = 'bad\0name';
    await expect(createKeys(alias)).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(createSignature('payload', alias)).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(decryptBytes([0], alias)).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(getKeyInfo(alias)).rejects.toThrow(TypeError);
    await expect(biometricKeyExists({ keyAlias: alias })).rejects.toThrow(
      TypeError
    );
    await expect(deleteKeys(alias)).rejects.toThrow(TypeError);
    expect(nativeMock.listKeyAliases).not.toHaveBeenCalled();
    expect(nativeMock.getKeyInfo).not.toHaveBeenCalled();
    expect(nativeMock.deleteKeys).not.toHaveBeenCalled();
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
  });

  it('requires an exact inventory entry for an empty name before checking a key', async () => {
    await expect(createKeys('')).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(createSignatureFromBytes([0], '')).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(getKeyInfo('')).rejects.toThrow(TypeError);
    await expect(deleteKeys('')).rejects.toThrow(TypeError);
    expect(nativeMock.getKeyInfo).not.toHaveBeenCalled();
    nativeMock.listKeyAliases.mockResolvedValueOnce([null, '']);
    await expect(getKeyInfo('', true, 'pem')).resolves.toMatchObject({
      exists: true,
    });
    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith('', true, 'pem');
  });

  it('permits using and retiring an existing legacy name without replacing it', async () => {
    await expect(createKeys(legacy)).resolves.toMatchObject({
      code: 'invalidInput',
    });
    await expect(
      createSignatureFromBytes([255], legacy)
    ).resolves.toHaveProperty('signatureBytes');
    await expect(decrypt('AA==', legacy)).resolves.toHaveProperty(
      'decryptedData'
    );
    await expect(deleteKeys(legacy)).resolves.toBe(true);
    expect(nativeMock.deleteKeys).toHaveBeenCalledWith(legacy);
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
  });

  it('allows cleanup of a listed remnant, without signing with a missing key', async () => {
    nativeMock.getKeyInfo
      .mockResolvedValueOnce({ exists: false })
      .mockResolvedValueOnce({ exists: false });
    await expect(createSignature('payload', legacy)).resolves.toMatchObject({
      code: 'invalidInput',
    });
    expect(nativeMock.createSignature).not.toHaveBeenCalled();
    nativeMock.listKeyAliases.mockResolvedValueOnce([legacy]);
    await expect(deleteKeys(legacy)).resolves.toBe(true);
    expect(nativeMock.deleteKeys).toHaveBeenCalledWith(legacy);
  });

  it('propagates temporary query failures and never reports a missing key', async () => {
    nativeMock.listKeyAliases.mockRejectedValueOnce(unavailable);
    await expect(listKeyAliases()).rejects.toBe(unavailable);
    nativeMock.getKeyInfo.mockRejectedValueOnce(unavailable);
    await expect(getKeyInfo('key')).rejects.toBe(unavailable);
    nativeMock.getKeyInfo.mockRejectedValueOnce(unavailable);
    await expect(biometricKeyExists()).rejects.toBe(unavailable);
    nativeMock.getKeyInfo.mockRejectedValueOnce(unavailable);
    await expect(createSignature('payload', legacy)).resolves.toMatchObject({
      code: 'notAvailable',
    });
    nativeMock.getKeyInfo.mockRejectedValueOnce(unavailable);
    await expect(deleteKeys(legacy)).resolves.toBe(false);
    expect(nativeMock.deleteKeys).not.toHaveBeenCalled();
    nativeMock.getKeyInfo.mockResolvedValueOnce({});
    await expect(getKeyInfo()).rejects.toMatchObject({ code: 'notAvailable' });
    nativeMock.deleteAllKeys.mockResolvedValueOnce(false);
    await expect(deleteAllKeys()).resolves.toBe(false);
  });
});
