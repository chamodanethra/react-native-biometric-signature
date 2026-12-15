import { act, create } from 'react-test-renderer';

import {
  useBiometricAvailability,
  useBiometricSignature,
  type BiometricKeyExistsResult,
  type UseBiometricAvailabilityResult,
  type UseBiometricSignatureResult,
} from '../src';

const nativeMock = globalThis.__BIOMETRIC_SIGNATURE_NATIVE_MOCK__;

describe('hooks', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('does not run biometric signature prompts on mount', () => {
    let hook: UseBiometricSignatureResult | undefined;

    function Screen() {
      hook = useBiometricSignature();
      return null;
    }

    act(() => {
      create(<Screen />);
    });

    expect(hook?.isLoading).toBe(false);
    expect(nativeMock.createSignature).not.toHaveBeenCalled();
    expect(nativeMock.simplePrompt).not.toHaveBeenCalled();
  });

  it('updates signature state after an explicit method call', async () => {
    let hook: UseBiometricSignatureResult | undefined;

    function Screen() {
      hook = useBiometricSignature({ keyAlias: 'screen-key' });
      return null;
    }

    act(() => {
      create(<Screen />);
    });

    await act(async () => {
      await hook?.createSignature('challenge');
    });

    expect(nativeMock.createSignature).toHaveBeenCalledWith(
      'challenge',
      'screen-key',
      null,
      'base64',
      'base64',
      'Authenticate to create a signature'
    );
    expect(hook?.lastSignature).toMatchObject({ signature: 'SIGNATURE' });
    expect(hook?.isLoading).toBe(false);
  });

  it('refreshes availability on demand for availability hook', async () => {
    let hook: UseBiometricAvailabilityResult | undefined;

    function Screen() {
      hook = useBiometricAvailability({ refreshOnMount: false });
      return null;
    }

    act(() => {
      create(<Screen />);
    });

    expect(nativeMock.biometricAuthAvailable).not.toHaveBeenCalled();

    await act(async () => {
      await hook?.refreshAvailability();
    });

    expect(hook?.availability).toMatchObject({
      canAuthenticate: true,
      availableBiometrics: ['face'],
    });
  });

  it('exposes biometricKeyExists through the signature hook', async () => {
    let hook: UseBiometricSignatureResult | undefined;

    function Screen() {
      hook = useBiometricSignature({ keyAlias: 'hook-key' });
      return null;
    }

    act(() => {
      create(<Screen />);
    });

    let result: BiometricKeyExistsResult | undefined;

    await act(async () => {
      result = await hook?.biometricKeyExists({ checkValidity: true });
    });

    expect(result).toEqual({ exists: true, isValid: true });

    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith(
      'hook-key',
      true,
      'base64'
    );
  });

  it('auto-refreshes availability on mount when refreshOnMount is true', async () => {
    let hook: UseBiometricAvailabilityResult | undefined;

    function Screen() {
      hook = useBiometricAvailability({ refreshOnMount: true });
      return null;
    }

    await act(async () => {
      create(<Screen />);
    });

    expect(nativeMock.biometricAuthAvailable).toHaveBeenCalled();
    expect(hook?.availability).toMatchObject({
      canAuthenticate: true,
      availableBiometrics: ['face'],
    });
    expect(hook?.isLoading).toBe(false);
  });

  it('surfaces input-validation rejections through the hook error state', async () => {
    let hook: UseBiometricSignatureResult | undefined;

    function Screen() {
      hook = useBiometricSignature({ keyAlias: 'error-key' });
      return null;
    }

    act(() => {
      create(<Screen />);
    });

    await act(async () => {
      await expect(hook?.createSignatureFromBytes([300])).rejects.toThrow(
        'payload must contain integers'
      );
    });

    expect(hook?.error).toBeInstanceOf(TypeError);
    expect(hook?.isLoading).toBe(false);
    expect(hook?.lastSignature).toBeUndefined();
  });

  it('uses the hook alias for binary calls unless it is explicitly null', async () => {
    let hook: UseBiometricSignatureResult | undefined;
    function Screen() {
      hook = useBiometricSignature({ keyAlias: 'vault' });
      return null;
    }
    act(() => {
      create(<Screen />);
    });

    await act(async () => {
      await hook?.createSignatureFromBytes(new Uint8Array([255]));
      await hook?.decryptBytes([0], null, { info: [255] });
      await hook?.biometricKeyExists({ keyAlias: null });
      await hook?.deleteKeys(null);
    });

    expect(nativeMock.createSignatureFromBytes).toHaveBeenCalledWith(
      [255],
      'vault',
      null,
      'base64',
      'base64',
      expect.any(String)
    );
    expect(nativeMock.decryptBytes).toHaveBeenCalledWith(
      [0],
      null,
      { info: [255] },
      expect.any(String)
    );
    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith(null, false, 'base64');
    expect(nativeMock.deleteKeys).toHaveBeenCalledWith(null);
    expect(hook?.lastSignature?.signatureBytes).toEqual([0, 128, 255]);
    expect(hook?.lastDecryptResult?.decryptedBytes).toEqual([255, 0, 128]);
  });

  it('checks capabilities and inventory without prompting or creating keys', async () => {
    let hook: UseBiometricSignatureResult | undefined;
    function Screen() {
      hook = useBiometricSignature({
        biometricStrength: 'weak',
        refreshAvailabilityOnMount: true,
      });
      return null;
    }
    await act(async () => {
      create(<Screen />);
    });
    expect(nativeMock.biometricAuthAvailable).toHaveBeenCalledWith('weak');

    await act(async () => {
      await hook?.biometricAuthAvailable('strong');
      await expect(hook?.supportedKeyTypes(['rsa2048'])).resolves.toEqual([
        'rsa2048',
      ]);
      await expect(hook?.supportedDecryptionAlgorithms()).resolves.toEqual([
        'classical',
      ]);
      await expect(hook?.listKeyAliases()).resolves.toEqual([
        null,
        'login-key',
      ]);
    });

    expect(nativeMock.biometricAuthAvailable).toHaveBeenLastCalledWith(
      'strong'
    );
    expect(nativeMock.createKeys).not.toHaveBeenCalled();
    expect(nativeMock.simplePrompt).not.toHaveBeenCalled();
    expect(hook?.isLoading).toBe(false);
  });

  it('keeps the most recent strength check when calls finish out of order', async () => {
    let hook: UseBiometricAvailabilityResult | undefined;
    function Screen() {
      hook = useBiometricAvailability({
        refreshOnMount: false,
        biometricStrength: 'weak',
      });
      return null;
    }
    act(() => {
      create(<Screen />);
    });

    let finish: () => void = () => {};
    nativeMock.biometricAuthAvailable
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            finish = () => resolve({ canAuthenticate: true });
          })
      )
      .mockResolvedValueOnce({ canAuthenticate: false });
    await act(async () => {
      const pending = hook?.refreshAvailability();
      await hook?.refreshAvailability('strong');
      finish();
      await pending;
    });
    expect(nativeMock.biometricAuthAvailable.mock.calls).toEqual([
      ['weak'],
      ['strong'],
    ]);
    expect(hook?.availability?.canAuthenticate).toBe(false);
    expect(hook?.isLoading).toBe(false);
  });

  it('reports transient metadata failures without overwriting the last known key', async () => {
    let hook: UseBiometricSignatureResult | undefined;
    function Screen() {
      hook = useBiometricSignature();
      return null;
    }
    act(() => {
      create(<Screen />);
    });
    await act(async () => {
      await hook?.getKeyInfo();
    });
    nativeMock.getKeyInfo.mockRejectedValueOnce({ code: 'notAvailable' });
    await act(async () => {
      await expect(hook?.getKeyInfo()).rejects.toMatchObject({
        code: 'notAvailable',
      });
    });
    expect(hook?.lastKeyInfo?.exists).toBe(true);
    expect(hook?.error).toMatchObject({ code: 'notAvailable' });
    expect(hook?.isLoading).toBe(false);
  });
});
