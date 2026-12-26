import { StatusBar } from 'expo-status-bar';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Platform, ScrollView, Text, View } from 'react-native';
import { fromByteArray, toByteArray } from 'base64-js';
import {
  useBiometricAvailability,
  useBiometricSignature,
  type KeyType,
  type DecryptionAlgorithm,
  type BiometricStrength,
  type AttestationMode,
  type KeyInfo,
} from 'react-native-biometric-signature';
import { Button, Detail, Field, Section, Select, Toggle, s } from './Controls';

const tabs = ['Device', 'Keys', 'Sign', 'Decrypt'] as const;
const keyTypes: KeyType[] = [
  'rsa2048',
  'ecdsaP256',
  'rsa3072',
  'ecdsaP384',
  'mlDsa65',
  'mlDsa87',
];
const algorithms: DecryptionAlgorithm[] = ['classical', 'xWing'];
const modes: AttestationMode[] = [
  'enforceOnChallenge',
  'enforceOnChallengeIfSupported',
  'preferred',
  'disabled',
];

function toggle<T>(list: T[], item: T) {
  return list.includes(item) ? list.filter((i) => i !== item) : [...list, item];
}

function hex(value: string) {
  const compact = value.replace(/\s/g, '');
  if (!/^(?:[0-9a-f]{2})+$/i.test(compact))
    throw new Error('Enter one or more complete hex bytes, such as 00ff80.');
  return Uint8Array.from(compact.match(/../g)!, (pair) => parseInt(pair, 16));
}

function recipient(info?: KeyInfo) {
  if (!info?.exists || info.isValid === false || !info.decryptionAlgorithm)
    return;
  return info.decryptionAlgorithm === 'xWing' || info.isHybridMode
    ? info.decryptingPublicKey
    : info.publicKey;
}

function ciphertextBytes(input: string) {
  const base64 = input.replace(/[ \t\r\n]/g, '');
  if (!base64 || base64.length % 4 !== 0) {
    throw new Error('Paste the full Base64 ciphertext, including padding.');
  }
  const decoded = toByteArray(base64);
  if (fromByteArray(decoded) !== base64) {
    throw new Error('The ciphertext is not valid standard Base64.');
  }
  return decoded;
}

export default function App() {
  const [tab, setTab] = useState<(typeof tabs)[number]>('Device');
  const [strength, setStrength] = useState<BiometricStrength>('strong');
  const [credentials, setCredentials] = useState(false);
  const [fallback, setFallback] = useState('');
  const [name, setName] = useState('login');
  const alias = name || null;
  const [types, setTypes] = useState<KeyType[]>(['rsa2048']);
  const [algs, setAlgs] = useState<DecryptionAlgorithm[]>([]);
  const [supported, setSupported] = useState<KeyType[]>([]);
  const [decryptors, setDecryptors] = useState<DecryptionAlgorithm[]>([]);
  const [lock, setLock] = useState<boolean>();
  const [aliases, setAliases] = useState<(string | null)[]>([]);
  const [key, setKey] = useState<KeyInfo>();
  const [interactive, setInteractive] = useState(true);
  const [enroll, setEnroll] = useState(true);
  const [strongBox, setStrongBox] = useState(false);
  const [enforce, setEnforce] = useState(false);
  const [attestation, setAttestation] =
    useState<AttestationMode>('enforceOnChallenge');
  const [challenge, setChallenge] = useState('');
  const [message, setMessage] = useState('Hello from React Native');
  const [binary, setBinary] = useState(false);
  const [cipher, setCipher] = useState('');
  const [asBytes, setAsBytes] = useState(false);
  const [info, setInfo] = useState('');
  const [output, setOutput] = useState('');
  const [error, setError] = useState('');
  const busy = useRef(false);
  const [pending, setPending] = useState(false);
  const scroll = useRef<ScrollView>(null);
  const { availability, refreshAvailability } = useBiometricAvailability({
    biometricStrength: strength,
    refreshOnMount: false,
  });
  const api = useBiometricSignature({ keyAlias: alias });
  const {
    supportedKeyTypes,
    supportedDecryptionAlgorithms,
    isDeviceLockSet,
    listKeyAliases,
    getKeyInfo,
  } = api;

  const run = useCallback(async (task: () => Promise<unknown>) => {
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setError('');
    setOutput('');
    try {
      const result = await task();
      if (result !== undefined) setOutput(JSON.stringify(result, null, 2));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      busy.current = false;
      setPending(false);
    }
  }, []);

  const refreshDevice = useCallback(
    () =>
      run(async () => {
        const [keys, decryption, locked] = await Promise.all([
          supportedKeyTypes(),
          supportedDecryptionAlgorithms(),
          isDeviceLockSet(),
          refreshAvailability(strength),
        ]);
        setSupported(keys);
        setDecryptors(decryption);
        setLock(locked);
      }),
    [
      run,
      supportedKeyTypes,
      supportedDecryptionAlgorithms,
      isDeviceLockSet,
      refreshAvailability,
      strength,
    ]
  );
  useEffect(() => {
    refreshDevice();
  }, [refreshDevice]);

  function clearKey() {
    setKey(undefined);
    setOutput('');
    setError('');
    setCipher('');
    setInfo('');
  }
  function selectName(value: string) {
    if (value !== name) clearKey();
    setName(value);
  }
  async function inspect() {
    const next = await getKeyInfo(alias, true);
    if (recipient(next) !== recipient(key)) setCipher('');
    setKey(next);
    setAliases(await listKeyAliases());
    return next;
  }
  function changeTab(next: typeof tab) {
    setTab(next);
    setOutput('');
    setError('');
    scroll.current?.scrollTo({ y: 0, animated: false });
    if (next === 'Device') refreshDevice();
    else
      run(async () => {
        await inspect();
      });
  }
  function confirm(title: string, action: () => Promise<unknown>) {
    Alert.alert(
      title,
      'Existing ciphertext may become unreadable. This action cannot be undone.',
      [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Continue', style: 'destructive', onPress: () => run(action) },
      ]
    );
  }
  async function create(replace: boolean) {
    const config = {
      keyTypes: types,
      decryptionAlgorithms: algs,
      failIfExists: !replace,
      requireAuthentication: interactive,
      enforceBiometric: enforce,
      useDeviceCredentials: credentials,
      fallbackButtonText: fallback,
      setInvalidatedByBiometricEnrollment: enroll,
      useStrongBox: strongBox,
      attestationMode: attestation,
      ...(challenge && attestation !== 'disabled'
        ? { attestationChallenge: hex(challenge) }
        : {}),
    };
    clearKey();
    const result = await api.createKeys(alias, config);
    await inspect();
    return result;
  }
  async function remove(all: boolean) {
    clearKey();
    const complete = all ? await api.deleteAllKeys() : await api.deleteKeys();
    await inspect();
    if (!complete)
      throw new Error('Cleanup was incomplete. Keep your records and retry.');
    return { deleted: true };
  }
  const prompt = {
    allowDeviceCredentials: credentials,
    fallbackButtonText: fallback,
  };
  const fallbackField = (
    <Field
      title="Fallback button · biometric-only prompts"
      value={fallback}
      change={setFallback}
      hint="Use password"
    />
  );
  async function decrypt() {
    const live = await getKeyInfo(alias, true);
    if (
      !recipient(live) ||
      recipient(live) !== recipient(key) ||
      live.decryptionAlgorithm !== key?.decryptionAlgorithm
    ) {
      setKey(live);
      setCipher('');
      throw new Error(
        'The recipient changed or is unavailable. Check the key and encrypt again.'
      );
    }
    const config =
      info && live.decryptionAlgorithm === 'xWing'
        ? { ...prompt, info: hex(info) }
        : prompt;
    return asBytes
      ? api.decryptBytes(ciphertextBytes(cipher), alias, config)
      : api.decrypt(cipher, alias, 'base64', config);
  }
  const keyName = alias === null ? 'the default key' : '“' + alias + '”';
  return (
    <ScrollView
      ref={scroll}
      style={s.screen}
      contentContainerStyle={s.body}
      keyboardShouldPersistTaps="handled"
      contentInsetAdjustmentBehavior="automatic"
    >
      <StatusBar style="dark" />
      <Text style={s.kicker}>BIOMETRIC SIGNATURE / 3.1</Text>
      <Text style={s.title}>API explorer</Text>
      <View
        style={s.bodyGroup}
        pointerEvents={pending ? 'none' : 'auto'}
        accessibilityElementsHidden={pending}
      >
        <Select items={tabs} selected={[tab]} change={changeTab} />
        {tab === 'Device' ? (
          <>
            <Section title="Authentication">
              {Platform.OS === 'android' && (
                <>
                  <Select
                    items={['strong', 'weak'] as const}
                    selected={[strength]}
                    change={setStrength}
                  />
                  <Text style={s.hint}>
                    Strength applies to availability and the prompt below.
                    Biometric authentication for key operations requires a
                    strong biometric.
                  </Text>
                </>
              )}
              <Detail
                label="Can authenticate"
                value={availability?.canAuthenticate}
              />
              <Detail
                label="Enrolled"
                value={availability?.hasEnrolledBiometrics}
              />
              <Detail
                label="Prompt types"
                value={availability?.availableBiometrics}
              />
              {Platform.OS === 'android' && (
                <Detail
                  label="Reported hardware"
                  value={availability?.biometricHardware}
                />
              )}
              <Detail label="Device lock" value={lock} />
              {availability?.reason && (
                <Text style={s.hint}>{availability.reason}</Text>
              )}
              <Button title="Refresh device" onPress={refreshDevice} />
              <Toggle
                label="Allow device credentials"
                value={credentials}
                change={setCredentials}
              />
              {fallbackField}
              <Button
                title="Try prompt"
                onPress={() =>
                  run(() =>
                    api.simplePrompt('Confirm your identity', {
                      ...prompt,
                      biometricStrength: strength,
                    })
                  )
                }
              />
            </Section>
            <Section title="Supported algorithms">
              <Detail label="Signing" value={supported} />
              <Detail label="Decryption" value={decryptors} />
            </Section>
          </>
        ) : (
          <Section title="Key alias">
            <Field
              title="Leave blank for the default key"
              value={name}
              change={selectName}
              hint="Default key"
            />
            <Detail label="Type" value={key?.keyType} />
            <Detail label="Security level" value={key?.securityLevel} />
            <Detail label="Valid" value={key?.isValid} />
            <Detail
              label="Authentication required"
              value={key?.requiresAuthentication}
            />
            <Detail label="Decryption" value={key?.decryptionAlgorithm} />
            <Button title="Inspect key" onPress={() => run(inspect)} />
            {aliases.length > 0 && (
              <Text style={s.hint}>
                Stored aliases ·{' '}
                {aliases
                  .map((a) => (a === null ? '(default)' : JSON.stringify(a)))
                  .join(', ')}
              </Text>
            )}
          </Section>
        )}
        {tab === 'Keys' && (
          <>
            <Section title="Create a key">
              <Text style={s.hint}>
                Tap in preference order. Tap again to remove. The device tries
                each signing type with your decryption choices first.
              </Text>
              <Select
                items={keyTypes}
                selected={types}
                ordered
                change={(t) => setTypes(toggle(types, t))}
              />
              <Text style={s.label}>Decryption · optional</Text>
              <Select
                items={algorithms}
                selected={algs}
                ordered
                change={(a) => setAlgs(toggle(algs, a))}
              />
              <Toggle
                label="Require authentication"
                value={interactive}
                change={setInteractive}
              />
              {interactive ? (
                <>
                  <Toggle
                    label="Prompt at creation"
                    value={enforce}
                    change={setEnforce}
                  />
                  <Toggle
                    label="Allow device credentials"
                    value={credentials}
                    change={setCredentials}
                  />
                  <Toggle
                    label="Invalidate on enrollment change"
                    value={enroll}
                    change={setEnroll}
                  />
                  {fallbackField}
                </>
              ) : (
                <Text style={s.hint}>
                  The key can sign and decrypt without verifying user presence.
                </Text>
              )}
              {Platform.OS === 'android' && (
                <Toggle
                  label="Require StrongBox"
                  value={strongBox}
                  change={setStrongBox}
                />
              )}
              <Field
                title="Attestation challenge · optional hex"
                value={challenge}
                change={setChallenge}
                hint="Paste a fresh server challenge"
              />
              {challenge !== '' && (
                <Select
                  items={modes}
                  selected={[attestation]}
                  change={setAttestation}
                />
              )}
              <Button
                title="Create if absent"
                disabled={!types.length}
                onPress={() => run(() => create(false))}
              />
              <Button
                title="Replace key"
                disabled={!types.length}
                danger
                onPress={() =>
                  confirm('Replace ' + keyName + '?', () => create(true))
                }
              />
            </Section>
            <Section title="Remove keys">
              <Button
                title="Delete selected key"
                danger
                onPress={() =>
                  confirm('Delete ' + keyName + '?', () => remove(false))
                }
              />
              <Button
                title="Delete all keys"
                danger
                onPress={() =>
                  confirm('Delete every managed key in this app?', () =>
                    remove(true)
                  )
                }
              />
            </Section>
          </>
        )}
        {tab === 'Sign' && (
          <Section title="Sign a challenge">
            <Toggle
              label="Use binary input"
              value={binary}
              change={(value) => {
                setBinary(value);
                setMessage(value ? '00ff80' : 'Hello from React Native');
              }}
            />
            <Field
              title={binary ? 'Hex bytes' : 'UTF-8 text'}
              value={message}
              change={setMessage}
              multiline
            />
            {Platform.OS === 'android' && (
              <Toggle
                label="Allow device credentials"
                value={credentials}
                change={setCredentials}
              />
            )}
            {fallbackField}
            <Button
              title="Sign"
              onPress={() =>
                run(() =>
                  binary
                    ? api.createSignatureFromBytes(hex(message), alias, prompt)
                    : api.createSignature(message, alias, prompt)
                )
              }
            />
          </Section>
        )}
        {tab === 'Decrypt' && (
          <Section title="Open a message">
            <Text style={s.hint}>
              {recipient(key)
                ? 'Select the recipient key below and copy it to the Go sender. Paste its Base64 output here.'
                : 'Inspect a key with decryption enabled to get its recipient key.'}
            </Text>
            {!!recipient(key) && (
              <Text selectable style={s.output}>
                {recipient(key)}
              </Text>
            )}
            <Field
              title="Ciphertext · Base64"
              value={cipher}
              change={setCipher}
              multiline
            />
            {key?.decryptionAlgorithm === 'xWing' && (
              <Field
                title="HPKE info · optional hex"
                value={info}
                change={setInfo}
              />
            )}
            <Toggle
              label="Return binary plaintext"
              value={asBytes}
              change={setAsBytes}
            />
            {Platform.OS === 'android' && (
              <Toggle
                label="Allow device credentials"
                value={credentials}
                change={setCredentials}
              />
            )}
            {fallbackField}
            <Button
              title="Decrypt"
              disabled={!cipher || !recipient(key)}
              onPress={() => run(decrypt)}
            />
          </Section>
        )}
      </View>
      {pending && (
        <Text style={s.hint} accessibilityLiveRegion="polite">
          Working…
        </Text>
      )}
      {!!error && (
        <Text style={s.error} accessibilityLiveRegion="assertive">
          {error}
        </Text>
      )}
      {!!output && (
        <Section title="Result">
          <Text selectable style={s.output}>
            {output}
          </Text>
        </Section>
      )}
    </ScrollView>
  );
}
