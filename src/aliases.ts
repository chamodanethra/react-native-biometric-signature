import getNativeModule from './NativeBiometricSignature';
import type { KeyFormat, KeyInfo } from './types';

// React Native does not provide TextEncoder on every supported JS engine.
export function aliasError(alias: string | null): string | null {
  if (alias === null) {
    return null;
  }
  if (typeof alias !== 'string') {
    throw new TypeError('keyAlias must be a string or null.');
  }
  if (alias.length === 0) {
    return 'keyAlias must not be empty. Pass null for the default alias.';
  }
  if (alias.includes('\0')) {
    return 'keyAlias must not contain NUL characters.';
  }
  let size = 0;
  for (const character of alias) {
    const code = character.codePointAt(0)!;
    if (code >= 0xd800 && code <= 0xdfff) {
      return 'keyAlias must contain valid Unicode.';
    }
    size += code <= 0x7f ? 1 : code <= 0x7ff ? 2 : code <= 0xffff ? 3 : 4;
  }
  return size > 128 ? 'keyAlias must be at most 128 UTF-8 bytes.' : null;
}

function unavailable() {
  return Object.assign(new Error('Key metadata unavailable'), {
    code: 'notAvailable',
  });
}

export async function listKeyAliases(): Promise<(string | null)[]> {
  const aliases = await getNativeModule().listKeyAliases();
  if (
    !Array.isArray(aliases) ||
    aliases.some((item) => item !== null && typeof item !== 'string')
  ) {
    throw unavailable();
  }
  return aliases;
}

export async function readKeyInfo(
  alias: string | null,
  checkValidity: boolean,
  keyFormat: KeyFormat
): Promise<KeyInfo> {
  const info = await getNativeModule().getKeyInfo(
    alias,
    checkValidity,
    keyFormat
  );
  if (typeof info?.exists !== 'boolean') {
    throw unavailable();
  }
  return info;
}

// Legacy keys may have a long or empty name. Never send a NUL or a lone
// surrogate across the bridge, where it could name a different key.
function canCheckLegacyAlias(alias: string): boolean {
  return !alias.includes('\0') && !/[\ud800-\udfff]/u.test(alias);
}

export async function legacyKeyInfo(
  alias: string,
  checkValidity = false,
  keyFormat: KeyFormat = 'base64'
): Promise<KeyInfo | undefined> {
  if (!canCheckLegacyAlias(alias)) {
    return;
  }
  if (!alias && !(await listKeyAliases()).includes('')) {
    return;
  }
  const info = await readKeyInfo(alias, checkValidity, keyFormat);
  return info.exists ? info : undefined;
}

export async function canDeleteLegacyAlias(alias: string): Promise<boolean> {
  if (!canCheckLegacyAlias(alias)) {
    return false;
  }
  if (alias && (await legacyKeyInfo(alias))) {
    return true;
  }
  // A cleanup retry may have only the inventory record left.
  return (await listKeyAliases()).includes(alias);
}
