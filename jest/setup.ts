import type { Spec } from '../src/specs/NativeBiometricSignature';

const mockNativeModule = jest.mocked<Spec>({
  biometricAuthAvailable: jest.fn(async () => ({
    canAuthenticate: true,
    hasEnrolledBiometrics: true,
    availableBiometrics: ['face'],
  })),
  createKeys: jest.fn(async () => ({
    publicKey: 'PUBLIC_KEY',
    keyType: 'rsa2048',
  })),
  createSignature: jest.fn(async () => ({
    signature: 'SIGNATURE',
    publicKey: 'PUBLIC_KEY',
    keyType: 'rsa2048',
  })),
  createSignatureFromBytes: jest.fn(async () => ({
    signatureBytes: [0, 128, 255],
    keyType: 'rsa2048',
  })),
  decryptBytes: jest.fn(async () => ({ decryptedBytes: [255, 0, 128] })),
  supportedKeyTypes: jest.fn(async () => ['rsa2048', 'ecdsaP256']),
  supportedDecryptionAlgorithms: jest.fn(async () => ['classical']),
  listKeyAliases: jest.fn(async () => [null, 'login-key']),
  decrypt: jest.fn(async () => ({ decryptedData: 'decrypted' })),
  deleteKeys: jest.fn(async () => true),
  deleteAllKeys: jest.fn(async () => true),
  getKeyInfo: jest.fn(async () => ({
    exists: true,
    isValid: true,
    keyType: 'rsa2048',
  })),
  simplePrompt: jest.fn(async () => ({
    success: true,
    code: 'success',
    authenticationType: 'biometric',
  })),
  isDeviceLockSet: jest.fn(async () => true),
});

declare global {
  var __BIOMETRIC_SIGNATURE_NATIVE_MOCK__: typeof mockNativeModule;
}

jest.mock('react-native/Libraries/TurboModule/TurboModuleRegistry', () => ({
  get: jest.fn(() => mockNativeModule),
  getEnforcing: jest.fn(() => mockNativeModule),
}));

jest.mock('react-native', () => {
  return {
    NativeModules: {
      BiometricSignature: mockNativeModule,
    },
    Platform: {
      OS: 'ios',
      select: jest.fn((options) => options.ios ?? options.default),
    },
    TurboModuleRegistry: {
      get: jest.fn(() => mockNativeModule),
      getEnforcing: jest.fn(() => mockNativeModule),
    },
  };
});

globalThis.__BIOMETRIC_SIGNATURE_NATIVE_MOCK__ = mockNativeModule;

export {};
