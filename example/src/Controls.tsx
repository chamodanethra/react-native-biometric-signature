import type { ReactNode } from 'react';
import {
  Platform,
  Pressable,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';

export function Button({
  title,
  onPress,
  danger = false,
  disabled = false,
}: {
  title: string;
  onPress: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [
        s.button,
        danger && s.danger,
        (pressed || disabled) && s.dim,
      ]}
    >
      <Text style={s.buttonTitle}>{title}</Text>
    </Pressable>
  );
}

export function Section({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <View style={s.section}>
      <Text style={s.heading}>{title}</Text>
      {children}
    </View>
  );
}

export function Field({
  title,
  value,
  change,
  hint,
  multiline = false,
}: {
  title: string;
  value: string;
  change: (text: string) => void;
  hint?: string;
  multiline?: boolean;
}) {
  return (
    <View style={s.field}>
      <Text style={s.label}>{title}</Text>
      <TextInput
        accessibilityLabel={title}
        value={value}
        onChangeText={change}
        autoCapitalize="none"
        autoCorrect={false}
        multiline={multiline}
        style={[s.input, multiline && s.tall]}
        placeholder={hint}
        placeholderTextColor="#607686"
      />
    </View>
  );
}

export function Toggle({
  label,
  value,
  change,
}: {
  label: string;
  value: boolean;
  change: (next: boolean) => void;
}) {
  return (
    <View style={s.row}>
      <Text style={s.label}>{label}</Text>
      <Switch
        accessibilityLabel={label}
        value={value}
        onValueChange={change}
        trackColor={{ true: '#177361' }}
      />
    </View>
  );
}

export function Select<T extends string>({
  items,
  selected,
  change,
  ordered = false,
}: {
  items: readonly T[];
  selected: readonly T[];
  change: (item: T) => void;
  ordered?: boolean;
}) {
  return (
    <View style={s.choices}>
      {items.map((item) => {
        const index = selected.indexOf(item);
        return (
          <Pressable
            key={item}
            onPress={() => change(item)}
            accessibilityRole="button"
            accessibilityState={{ selected: index >= 0 }}
            style={[s.chip, index >= 0 && s.selected]}
          >
            <Text style={[s.chipText, index >= 0 && s.selectedText]}>
              {ordered && index >= 0 ? index + 1 + ' · ' : ''}
              {item}
            </Text>
          </Pressable>
        );
      })}
    </View>
  );
}

export function Detail({ label, value }: { label: string; value: unknown }) {
  const text = Array.isArray(value)
    ? value.join(', ') || 'None'
    : typeof value === 'boolean'
      ? value
        ? 'Yes'
        : 'No'
      : String(value ?? 'Unknown');
  return (
    <View style={s.row}>
      <Text style={s.label}>{label}</Text>
      <Text selectable style={s.value}>
        {text}
      </Text>
    </View>
  );
}

export const s = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#f2f5f8' },
  bodyGroup: { gap: 16 },
  body: {
    maxWidth: 700,
    width: '100%',
    alignSelf: 'center',
    paddingTop: 56,
    paddingHorizontal: 18,
    paddingBottom: 64,
    gap: 16,
  },
  title: {
    fontSize: 30,
    fontWeight: '700',
    letterSpacing: -0.8,
    color: '#102e43',
  },
  kicker: {
    fontSize: 12,
    fontWeight: '700',
    letterSpacing: 1.4,
    color: '#146957',
  },
  section: {
    padding: 17,
    gap: 13,
    backgroundColor: '#ffffff',
    borderRadius: 16,
    borderWidth: 1,
    borderColor: '#dce4ea',
  },
  heading: {
    fontSize: 20,
    fontWeight: '600',
    letterSpacing: -0.4,
    color: '#102e43',
  },
  label: { fontSize: 15, color: '#254355', fontWeight: '500', flexShrink: 1 },
  value: {
    fontSize: 15,
    fontWeight: '600',
    color: '#145d50',
    maxWidth: '57%',
    textAlign: 'right',
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
  },
  button: {
    backgroundColor: '#124f46',
    padding: 14,
    borderRadius: 12,
    alignItems: 'center',
  },
  buttonTitle: { fontSize: 16, fontWeight: '600', color: '#ffffff' },
  danger: { backgroundColor: '#932f35' },
  dim: { opacity: 0.45 },
  choices: { flexDirection: 'row', flexWrap: 'wrap', gap: 7 },
  chip: {
    paddingHorizontal: 13,
    minHeight: 42,
    justifyContent: 'center',
    backgroundColor: '#e9eef4',
    borderRadius: 12,
  },
  selected: { backgroundColor: '#15394d' },
  chipText: { fontSize: 14, color: '#254355', fontWeight: '600' },
  selectedText: { color: '#ffffff' },
  hint: { fontSize: 14, lineHeight: 20, color: '#476074' },
  field: { gap: 7 },
  input: {
    borderWidth: 1,
    borderColor: '#bac9d3',
    backgroundColor: '#fafcfe',
    borderRadius: 9,
    padding: 12,
    fontSize: 16,
    color: '#13384b',
  },
  tall: { minHeight: 82, maxHeight: 170, textAlignVertical: 'top' },
  output: {
    fontSize: 13,
    lineHeight: 19,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    color: '#243f50',
  },
  error: { color: '#a52330', fontWeight: '600' },
});
