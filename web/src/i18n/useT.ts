import { useCallback } from 'react';
import { useGatewayStore } from '../store/useGatewayStore';
import { translate } from './translations';

export function useT() {
  const language = useGatewayStore((s) => s.language);
  return useCallback(
    (key: string, vars?: Record<string, string | number>) => translate(language, key, vars),
    [language],
  );
}
