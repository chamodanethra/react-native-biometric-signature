import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

type UnsafeObject = { [key: string]: unknown };

export interface Spec extends TurboModule {
  biometricAuthAvailable(biometricStrength: string): Promise<UnsafeObject>;
  createKeys(
    keyAlias: string | null,
    config: UnsafeObject | null,
    keyFormat: string,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  createSignature(
    payload: string,
    keyAlias: string | null,
    config: UnsafeObject | null,
    signatureFormat: string,
    keyFormat: string,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  createSignatureFromBytes(
    payload: number[],
    keyAlias: string | null,
    config: UnsafeObject | null,
    signatureFormat: string,
    keyFormat: string,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  decrypt(
    payload: string,
    keyAlias: string | null,
    payloadFormat: string,
    config: UnsafeObject | null,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  decryptBytes(
    payload: number[],
    keyAlias: string | null,
    config: UnsafeObject | null,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  supportedDecryptionAlgorithms(
    algorithmsToCheck: string[] | null
  ): Promise<string[]>;
  deleteKeys(keyAlias: string | null): Promise<boolean>;
  deleteAllKeys(): Promise<boolean>;
  listKeyAliases(): Promise<(string | null)[]>;
  getKeyInfo(
    keyAlias: string | null,
    checkValidity: boolean,
    keyFormat: string
  ): Promise<UnsafeObject>;
  simplePrompt(
    promptMessage: string,
    config: UnsafeObject | null
  ): Promise<UnsafeObject>;
  isDeviceLockSet(): Promise<boolean>;
  supportedKeyTypes(typesToCheck: string[] | null): Promise<string[]>;
}

export default TurboModuleRegistry.get<Spec>('BiometricSignature');
