import type { BiometricError } from './types';

const BIOMETRIC_ERROR_VALUES: readonly BiometricError[] = [
  'success',
  'userCanceled',
  'notAvailable',
  'notEnrolled',
  'lockedOut',
  'lockedOutPermanent',
  'keyNotFound',
  'keyInvalidated',
  'unknown',
  'invalidInput',
  'securityUpdateRequired',
  'notSupported',
  'systemCanceled',
  'promptError',
  'keyAlreadyExists',
  'passcodeNotSet',
  'authenticationFailed',
  'notInteractive',
  'userFallback',
];

const NATIVE_ERROR_ALIASES: Record<string, BiometricError> = {
  AuthenticationFailed: 'authenticationFailed',
  AuthenticationLockout: 'lockedOut',
  AuthenticationLockoutPermanent: 'lockedOutPermanent',
  BiometryLockout: 'lockedOut',
  BiometryNotAvailable: 'notAvailable',
  BiometryNotEnrolled: 'notEnrolled',
  InvalidPayload: 'invalidInput',
  KeyPermanentlyInvalidatedException: 'keyInvalidated',
  LAErrorAppCancel: 'systemCanceled',
  LAErrorNotInteractive: 'notInteractive',
  KeyUserNotAuthenticatedException: 'authenticationFailed',
  UserNotAuthenticatedException: 'authenticationFailed',
  LAErrorAuthenticationFailed: 'authenticationFailed',
  LAErrorBiometryLockout: 'lockedOut',
  LAErrorBiometryNotAvailable: 'notAvailable',
  LAErrorBiometryNotEnrolled: 'notEnrolled',
  LAErrorPasscodeNotSet: 'passcodeNotSet',
  LAErrorSystemCancel: 'systemCanceled',
  LAErrorUserCancel: 'userCanceled',
  LAErrorUserFallback: 'userFallback',
  NoSuchAlgorithmException: 'notSupported',
  NoSuchProviderException: 'notSupported',
  NotAvailable: 'notAvailable',
  NotEnrolled: 'notEnrolled',
  UserCanceled: 'userCanceled',
  errSecAuthFailed: 'authenticationFailed',
  errSecInteractionNotAllowed: 'notAvailable',
  errSecItemNotFound: 'keyNotFound',
};

export function isBiometricError(value: unknown): value is BiometricError {
  return (
    typeof value === 'string' &&
    BIOMETRIC_ERROR_VALUES.includes(value as BiometricError)
  );
}

export function normalizeBiometricError(value: unknown): BiometricError {
  if (isBiometricError(value)) {
    return value;
  }

  if (typeof value === 'string') {
    const aliasedError = NATIVE_ERROR_ALIASES[value];
    if (isBiometricError(aliasedError)) {
      return aliasedError;
    }
  }

  if (value && typeof value === 'object') {
    const candidate = value as {
      code?: unknown;
      name?: unknown;
      domain?: unknown;
      nativeStackAndroid?: unknown;
      message?: unknown;
    };

    if (isBiometricError(candidate.code)) {
      return candidate.code;
    }

    if (typeof candidate.code === 'string') {
      return normalizeBiometricError(candidate.code);
    }

    if (typeof candidate.name === 'string') {
      return normalizeBiometricError(candidate.name);
    }

    if (typeof candidate.domain === 'string') {
      return normalizeBiometricError(candidate.domain);
    }

    if (typeof candidate.message === 'string') {
      return normalizeBiometricError(candidate.message);
    }
  }

  if (typeof value === 'string') {
    const normalized = value.toLowerCase();

    if (normalized.includes('not interactive')) {
      return 'notInteractive';
    }
    if (normalized.includes('authentication failed')) {
      return 'authenticationFailed';
    }
    if (normalized.includes('cancel')) {
      return 'userCanceled';
    }
    if (normalized.includes('lockout') || normalized.includes('locked')) {
      return normalized.includes('permanent')
        ? 'lockedOutPermanent'
        : 'lockedOut';
    }
    if (
      normalized.includes('not enrolled') ||
      normalized.includes('enrolled')
    ) {
      return 'notEnrolled';
    }
    if (
      normalized.includes('not available') ||
      normalized.includes('unavailable')
    ) {
      return 'notAvailable';
    }
    if (
      normalized.includes('invalidated') ||
      normalized.includes('permanently invalid')
    ) {
      return 'keyInvalidated';
    }
    if (normalized.includes('not found')) {
      return 'keyNotFound';
    }
    if (normalized.includes('passcode') || normalized.includes('credential')) {
      return 'passcodeNotSet';
    }
    if (normalized.includes('security update')) {
      return 'securityUpdateRequired';
    }
    if (
      normalized.includes('unsupported') ||
      normalized.includes('not supported')
    ) {
      return 'notSupported';
    }
  }

  return 'unknown';
}

export function getErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message) {
    return error.message;
  }

  if (error && typeof error === 'object') {
    const maybeMessage = (error as { message?: unknown }).message;
    if (typeof maybeMessage === 'string' && maybeMessage.length > 0) {
      return maybeMessage;
    }
  }

  return typeof error === 'string' && error.length > 0
    ? error
    : 'Unknown biometric error';
}
