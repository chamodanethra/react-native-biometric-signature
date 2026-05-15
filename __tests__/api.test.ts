import {
  DEFAULT_KEY_ALIAS,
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
      { signatureType: 'ecdsa' },
      'pem',
      'Authenticate to create a biometric key'
    );
  });

  it('passes optional StrongBox and hybrid EC options to createKeys', async () => {
    await createKeys(
      'hybrid-key',
      {
        enableDecryption: true,
        signatureType: 'ecdsa',
        useStrongBox: true,
      },
      'raw'
    );

    expect(nativeMock.createKeys).toHaveBeenCalledWith(
      'hybrid-key',
      {
        enableDecryption: true,
        signatureType: 'ecdsa',
        useStrongBox: true,
      },
      'raw',
      'Authenticate to create a biometric key'
    );
  });

  it('passes format options through for signatures and aliases', async () => {
    (nativeMock.createSignature as jest.Mock).mockResolvedValueOnce({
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
      'pem'
    );
    expect(nativeMock.createSignature).toHaveBeenCalledWith(
      'challenge',
      'login-key',
      null,
      'base64',
      'pem',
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
    await expect(createSignature('', 'key')).rejects.toThrow(
      'payload must be a non-empty string'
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
    (nativeMock.getKeyInfo as jest.Mock).mockResolvedValueOnce({
      exists: true,
      isValid: true,
      algorithm: 'SHA256withECDSA',
      keySize: 256,
      publicKey: 'PUBLIC_KEY_PEM',
    });

    await expect(getKeyInfo('login-key', true, 'pem')).resolves.toEqual({
      exists: true,
      isValid: true,
      algorithm: 'SHA256withECDSA',
      keySize: 256,
      publicKey: 'PUBLIC_KEY_PEM',
    });
    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith(
      'login-key',
      true,
      'pem'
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
