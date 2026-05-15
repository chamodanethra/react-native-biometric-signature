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
      'pem',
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

    expect(nativeMock.getKeyInfo).toHaveBeenCalledWith('hook-key', true, 'pem');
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
      await expect(hook?.createSignature('')).rejects.toThrow(
        'payload must be a non-empty string'
      );
    });

    expect(hook?.error).toBeInstanceOf(TypeError);
    expect(hook?.isLoading).toBe(false);
    expect(hook?.lastSignature).toBeUndefined();
  });
});
