import { useCallback, useEffect, useState } from 'react';

import { biometricAuthAvailable } from '../api';
import type {
  BiometricAvailability,
  UseBiometricAvailabilityOptions,
  UseBiometricAvailabilityResult,
} from '../types';

export function useBiometricAvailability(
  options: UseBiometricAvailabilityOptions = {}
): UseBiometricAvailabilityResult {
  const { refreshOnMount = true } = options;
  const [availability, setAvailability] = useState<BiometricAvailability>();
  const [isLoading, setIsLoading] = useState(refreshOnMount);
  const [error, setError] = useState<unknown>();

  const refreshAvailability = useCallback(async () => {
    setIsLoading(true);
    setError(undefined);

    try {
      const nextAvailability = await biometricAuthAvailable();
      setAvailability(nextAvailability);
      return nextAvailability;
    } catch (refreshError) {
      setError(refreshError);
      throw refreshError;
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!refreshOnMount) {
      setIsLoading(false);
      return;
    }

    refreshAvailability().catch(() => undefined);
  }, [refreshAvailability, refreshOnMount]);

  return {
    availability,
    isLoading,
    error,
    refreshAvailability,
  };
}
