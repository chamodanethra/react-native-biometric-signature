import { StatusBar } from 'expo-status-bar';
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import {
  Button,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import {
  biometricAuthAvailable,
  biometricKeyExists,
  createKeys,
  createSignature,
  decrypt,
  deleteAllKeys,
  deleteKeys,
  getKeyInfo,
  isDeviceLockSet,
  simplePrompt,
  useBiometricAvailability,
  useBiometricSignature,
  type BiometricAvailability,
  type KeyInfo,
} from 'react-native-biometric-signature';

const DEMO_ALIAS = 'com.example.biometric_signature.login';

export default function App() {
  const availabilityHook = useBiometricAvailability();
  const signatureHook = useBiometricSignature({ keyAlias: DEMO_ALIAS });
  const [availability, setAvailability] = useState<BiometricAvailability>();
  const [deviceLockSet, setDeviceLockSet] = useState<boolean>();
  const [keyInfo, setKeyInfo] = useState<KeyInfo>();
  const [keyExists, setKeyExists] = useState<boolean>();
  const [publicKey, setPublicKey] = useState<string>();
  const [signature, setSignature] = useState<string>();
  const [encryptedPayload, setEncryptedPayload] = useState('');
  const [decryptedResult, setDecryptedResult] = useState<string>();
  const [promptResult, setPromptResult] = useState<string>();
  const [errors, setErrors] = useState<string[]>([]);

  const availableTypes = useMemo(
    () => availability?.availableBiometrics?.join(', ') ?? 'Unknown',
    [availability]
  );

  const runAction = useCallback(
    async (label: string, action: () => Promise<void>) => {
      try {
        await action();
      } catch (error) {
        setErrors((current) => [
          `${label}: ${error instanceof Error ? error.message : String(error)}`,
          ...current,
        ]);
      }
    },
    []
  );

  const refreshDeviceState = useCallback(async () => {
    await runAction('Refresh device state', async () => {
      const [nextAvailability, nextLockStatus, nextKeyInfo, nextKeyExists] =
        await Promise.all([
          biometricAuthAvailable(),
          isDeviceLockSet(),
          getKeyInfo(DEMO_ALIAS, true),
          biometricKeyExists({ keyAlias: DEMO_ALIAS, checkValidity: true }),
        ]);

      setAvailability(nextAvailability);
      setDeviceLockSet(nextLockStatus);
      setKeyInfo(nextKeyInfo);
      setKeyExists(nextKeyExists.exists);
    });
  }, [runAction]);

  useEffect(() => {
    refreshDeviceState().catch((error) => {
      setErrors((current) => [
        `Refresh device state: ${
          error instanceof Error ? error.message : String(error)
        }`,
        ...current,
      ]);
    });
  }, [refreshDeviceState]);

  async function handleCreateKeys() {
    await runAction('Create keys', async () => {
      const result = await createKeys(
        DEMO_ALIAS,
        {
          decryptionAlgorithms: ['classical'],
          failIfExists: true,
          setInvalidatedByBiometricEnrollment: true,
          keyTypes: ['ecdsaP256'],
        },
        'pem'
      );

      setPublicKey(result.publicKey);
      await refreshDeviceState();
    });
  }

  async function handleCreateSignature() {
    await runAction('Create signature', async () => {
      const result = await createSignature(
        `challenge:${Date.now()}`,
        DEMO_ALIAS,
        { allowDeviceCredentials: false },
        'base64',
        'pem',
        'Sign in to the example app'
      );

      setSignature(result.signature);
      if (result.error) {
        setErrors((current) => [`Signature: ${result.error}`, ...current]);
      }
    });
  }

  async function handleDecrypt() {
    await runAction('Decrypt', async () => {
      const result = await decrypt(
        encryptedPayload,
        DEMO_ALIAS,
        'base64',
        { allowDeviceCredentials: false },
        'Decrypt example payload'
      );

      setDecryptedResult(result.decryptedData);
      if (result.error) {
        setErrors((current) => [`Decrypt: ${result.error}`, ...current]);
      }
    });
  }

  async function handlePrompt() {
    await runAction('Simple prompt', async () => {
      const result = await simplePrompt('Authenticate in the example app', {
        allowDeviceCredentials: true,
        biometricStrength: 'strong',
      });

      setPromptResult(JSON.stringify(result, null, 2));
    });
  }

  async function handleDeleteKeys() {
    await runAction('Delete key alias', async () => {
      await deleteKeys(DEMO_ALIAS);
      setPublicKey(undefined);
      setSignature(undefined);
      setDecryptedResult(undefined);
      await refreshDeviceState();
    });
  }

  async function handleDeleteAllKeys() {
    await runAction('Delete all keys', async () => {
      await deleteAllKeys();
      setPublicKey(undefined);
      setSignature(undefined);
      setDecryptedResult(undefined);
      await refreshDeviceState();
    });
  }

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <StatusBar style="dark" />
      <Text style={styles.title}>Biometric Signature</Text>
      <Text style={styles.subtitle}>Alias: {DEMO_ALIAS}</Text>

      <Section title="Device">
        <Row label="Can authenticate" value={availability?.canAuthenticate} />
        <Row label="Available biometrics" value={availableTypes} />
        <Row label="Screen lock set" value={deviceLockSet} />
        <Row
          label="Hook availability"
          value={availabilityHook.availability?.canAuthenticate}
        />
        <Button title="Refresh availability" onPress={refreshDeviceState} />
      </Section>

      <Section title="Keys">
        <Row label="Key exists" value={keyExists} />
        <Row label="Key valid" value={keyInfo?.isValid} />
        <Row label="Algorithm" value={keyInfo?.keyType ?? 'None'} />
        <Row label="Hybrid mode" value={keyInfo?.isHybridMode} />
        <Button title="Create keys" onPress={handleCreateKeys} />
        <View style={styles.gap} />
        <Button title="Delete this alias" onPress={handleDeleteKeys} />
        <View style={styles.gap} />
        <Button title="Delete all managed keys" onPress={handleDeleteAllKeys} />
      </Section>

      <Section title="Signature">
        <Button title="Create signature" onPress={handleCreateSignature} />
        <Field label="Public key" value={publicKey ?? keyInfo?.publicKey} />
        <Field
          label="Signature"
          value={signature ?? signatureHook.lastSignature?.signature}
        />
      </Section>

      <Section title="Decryption">
        <TextInput
          autoCapitalize="none"
          autoCorrect={false}
          onChangeText={setEncryptedPayload}
          placeholder="Base64 encrypted payload"
          style={styles.input}
          value={encryptedPayload}
        />
        <Button
          title="Decrypt payload"
          onPress={handleDecrypt}
          disabled={!encryptedPayload}
        />
        <Field label="Decrypted result" value={decryptedResult} />
      </Section>

      <Section title="Prompt Only">
        <Button title="Run simple prompt" onPress={handlePrompt} />
        <Field label="Prompt result" value={promptResult} />
      </Section>

      <Section title="Hook API">
        <Button
          title="Hook create signature"
          onPress={() => {
            signatureHook
              .createSignature(`hook-challenge:${Date.now()}`, DEMO_ALIAS)
              .catch((error) => {
                setErrors((current) => [
                  `Hook signature: ${
                    error instanceof Error ? error.message : String(error)
                  }`,
                  ...current,
                ]);
              });
          }}
        />
        <Row label="Hook loading" value={signatureHook.isLoading} />
        <Field
          label="Hook signature"
          value={signatureHook.lastSignature?.signature}
        />
      </Section>

      <Section title="Errors">
        {errors.length === 0 ? (
          <Text style={styles.muted}>No errors yet.</Text>
        ) : (
          errors.map((error) => (
            <Text key={error} style={styles.error}>
              {error}
            </Text>
          ))
        )}
      </Section>
    </ScrollView>
  );
}

function Section({ children, title }: { children: ReactNode; title: string }) {
  return (
    <View style={styles.section}>
      <Text style={styles.sectionTitle}>{title}</Text>
      {children}
    </View>
  );
}

function Row({ label, value }: { label: string; value: unknown }) {
  return (
    <View style={styles.row}>
      <Text style={styles.rowLabel}>{label}</Text>
      <Text style={styles.rowValue}>{formatValue(value)}</Text>
    </View>
  );
}

function Field({ label, value }: { label: string; value?: string }) {
  return (
    <View style={styles.field}>
      <Text style={styles.rowLabel}>{label}</Text>
      <Text selectable style={styles.code}>
        {value || 'None'}
      </Text>
    </View>
  );
}

function formatValue(value: unknown) {
  if (typeof value === 'boolean') {
    return value ? 'Yes' : 'No';
  }

  if (value == null) {
    return 'Unknown';
  }

  return String(value);
}

const styles = StyleSheet.create({
  container: {
    padding: 20,
    paddingTop: 72,
    backgroundColor: '#f7f8fb',
    gap: 16,
  },
  title: {
    color: '#162033',
    fontSize: 30,
    fontWeight: '700',
  },
  subtitle: {
    color: '#5f6c80',
    fontSize: 13,
  },
  section: {
    backgroundColor: '#ffffff',
    borderColor: '#d9deea',
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 14,
    gap: 10,
  },
  sectionTitle: {
    color: '#162033',
    fontSize: 17,
    fontWeight: '700',
  },
  row: {
    alignItems: 'center',
    flexDirection: 'row',
    justifyContent: 'space-between',
    gap: 12,
  },
  rowLabel: {
    color: '#465266',
    flex: 1,
    fontSize: 14,
  },
  rowValue: {
    color: '#162033',
    flex: 1,
    fontSize: 14,
    fontWeight: '600',
    textAlign: 'right',
  },
  field: {
    gap: 6,
  },
  code: {
    backgroundColor: '#eef2f7',
    borderRadius: 6,
    color: '#172033',
    fontFamily: 'Courier',
    fontSize: 12,
    lineHeight: 18,
    padding: 10,
  },
  input: {
    backgroundColor: '#ffffff',
    borderColor: '#c8d0de',
    borderRadius: 6,
    borderWidth: 1,
    color: '#162033',
    minHeight: 44,
    paddingHorizontal: 12,
  },
  gap: {
    height: 4,
  },
  muted: {
    color: '#6d7789',
  },
  error: {
    color: '#a33a3a',
  },
});
