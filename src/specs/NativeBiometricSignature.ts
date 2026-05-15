import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

type UnsafeObject = { [key: string]: unknown };

export interface Spec extends TurboModule {
  biometricAuthAvailable(): Promise<UnsafeObject>;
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
  decrypt(
    payload: string,
    keyAlias: string | null,
    payloadFormat: string,
    config: UnsafeObject | null,
    promptMessage: string | null
  ): Promise<UnsafeObject>;
  deleteKeys(keyAlias: string | null): Promise<boolean>;
  deleteAllKeys(): Promise<boolean>;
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
}

export default TurboModuleRegistry.get<Spec>('BiometricSignature');
