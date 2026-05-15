import { NativeModules, Platform } from 'react-native';

import NativeBiometricSignatureTurboModule from './specs/NativeBiometricSignature';

type NativeObject = Record<string, unknown>;

export interface NativeBiometricSignatureModule {
  biometricAuthAvailable(): Promise<NativeObject>;
  createKeys(
    keyAlias: string | null,
    config: NativeObject | null,
    keyFormat: string,
    promptMessage: string | null
  ): Promise<NativeObject>;
  createSignature(
    payload: string,
    keyAlias: string | null,
    config: NativeObject | null,
    signatureFormat: string,
    keyFormat: string,
    promptMessage: string | null
  ): Promise<NativeObject>;
  decrypt(
    payload: string,
    keyAlias: string | null,
    payloadFormat: string,
    config: NativeObject | null,
    promptMessage: string | null
  ): Promise<NativeObject>;
  deleteKeys(keyAlias: string | null): Promise<boolean>;
  deleteAllKeys(): Promise<boolean>;
  getKeyInfo(
    keyAlias: string | null,
    checkValidity: boolean,
    keyFormat: string
  ): Promise<NativeObject>;
  simplePrompt(
    promptMessage: string,
    config: NativeObject | null
  ): Promise<NativeObject>;
  isDeviceLockSet(): Promise<boolean>;
}

const LINKING_ERROR =
  `The package 'react-native-biometric-signature' does not seem to be linked. ` +
  `Make sure:\n\n` +
  Platform.select({
    ios: "- You have run 'pod install'\n",
    android: '- You rebuilt the app after installing the package\n',
    default: '',
  }) +
  '- You are not using Expo Go; this package requires a development build\n';

function resolveNativeModule(): NativeBiometricSignatureModule {
  const module =
    NativeBiometricSignatureTurboModule ??
    NativeModules.BiometricSignature ??
    NativeModules.RNBiometricSignature;

  if (!module) {
    throw new Error(LINKING_ERROR);
  }

  return module as NativeBiometricSignatureModule;
}

export default resolveNativeModule;
