import { NativeModules, Platform } from 'react-native';

import NativeBiometricSignatureTurboModule, {
  type Spec,
} from './specs/NativeBiometricSignature';

// Both architectures must implement the same wire contract.
export type NativeBiometricSignatureModule = Spec;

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

  // An OTA JS update can run against a v2 binary. It would ignore keyTypes,
  // requireAuthentication and attestation, and could replace the wrong key.
  if (
    typeof module.supportedKeyTypes !== 'function' ||
    typeof module.supportedDecryptionAlgorithms !== 'function' ||
    typeof module.listKeyAliases !== 'function' ||
    typeof module.createSignatureFromBytes !== 'function' ||
    typeof module.decryptBytes !== 'function'
  ) {
    throw new Error(
      'Incompatible react-native-biometric-signature native module. Rebuild the app with version 3 or later.'
    );
  }

  return module as NativeBiometricSignatureModule;
}

export default resolveNativeModule;
