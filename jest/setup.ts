const mockNativeModule = {
  biometricAuthAvailable: jest.fn(async () => ({
    canAuthenticate: true,
    hasEnrolledBiometrics: true,
    availableBiometrics: ['face'],
  })),
  createKeys: jest.fn(async () => ({
    publicKey: 'PUBLIC_KEY',
    algorithm: 'SHA256withECDSA',
    keySize: 256,
  })),
  createSignature: jest.fn(async () => ({
    signature: 'SIGNATURE',
    publicKey: 'PUBLIC_KEY',
    algorithm: 'SHA256withECDSA',
    keySize: 256,
  })),
  decrypt: jest.fn(async () => ({ decryptedData: 'decrypted' })),
  deleteKeys: jest.fn(async () => true),
  deleteAllKeys: jest.fn(async () => true),
  getKeyInfo: jest.fn(async () => ({
    exists: true,
    isValid: true,
    algorithm: 'SHA256withECDSA',
    keySize: 256,
  })),
  simplePrompt: jest.fn(async () => ({
    success: true,
    code: 'success',
    authenticationType: 'biometric',
  })),
  isDeviceLockSet: jest.fn(async () => true),
};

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
