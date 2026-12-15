import { useCallback, useEffect, useRef, useState } from 'react';

import { biometricAuthAvailable } from '../api';
import type {
  BiometricAvailability,
  UseBiometricAvailabilityOptions,
  UseBiometricAvailabilityResult,
} from '../types';

export function useBiometricAvailability(
  options: UseBiometricAvailabilityOptions = {}
): UseBiometricAvailabilityResult {
  const { refreshOnMount = true, biometricStrength = 'strong' } = options;
  const [availability, setAvailability] = useState<BiometricAvailability>();
  const [isLoading, setIsLoading] = useState(refreshOnMount);
  const [error, setError] = useState<unknown>();
  const request = useRef(0);

  const refreshAvailability = useCallback<typeof biometricAuthAvailable>(
    async (strength = biometricStrength) => {
      const id = ++request.current;
      setIsLoading(true);
      setError(undefined);
      try {
        const result = await biometricAuthAvailable(strength);
        if (request.current === id) {
          setAvailability(result);
        }
        return result;
      } catch (refreshError) {
        if (request.current === id) {
          setError(refreshError);
        }
        throw refreshError;
      } finally {
        if (request.current === id) {
          setIsLoading(false);
        }
      }
    },
    [biometricStrength]
  );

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
