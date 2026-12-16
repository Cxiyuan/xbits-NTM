import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import type { QueryClient } from '@tanstack/react-query';
import {
  ApiError,
  isCapabilityUnavailable,
  isInvalidComponentError,
} from './errors';

export interface GlobalPollingStatus {
  readonly stale: boolean;
  readonly lastSuccessAt: string | null;
}

function computeGlobalStatus(queryClient: QueryClient): GlobalPollingStatus {
  let stale = false;
  let latestSuccess = 0;
  for (const query of queryClient.getQueryCache().getAll()) {
    const polling = (query.meta as { readonly polling?: boolean } | undefined)?.polling === true;
    if (!polling || query.observers.length === 0) {
      continue;
    }
    if (query.state.status !== 'error') {
      continue;
    }
    const error = query.state.error;
    if (
      isInvalidComponentError(error) ||
      (error instanceof ApiError && isCapabilityUnavailable(error))
    ) {
      continue;
    }
    stale = true;
    if (query.state.dataUpdatedAt > latestSuccess) {
      latestSuccess = query.state.dataUpdatedAt;
    }
  }
  return {
    stale,
    lastSuccessAt: latestSuccess > 0 ? new Date(latestSuccess).toISOString() : null,
  };
}

/**
 * Aggregate the active polling queries in the cache. Inactive/detail queries
 * are ignored, and the shell only renders the bar while at least one active
 * poll is degraded after the retry ladder.
 */
export function useGlobalPollingStatus(): GlobalPollingStatus {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<GlobalPollingStatus>(() =>
    computeGlobalStatus(queryClient),
  );

  useEffect(() => {
    const update = (): void => {
      setStatus((previous) => {
        const next = computeGlobalStatus(queryClient);
        return previous.stale === next.stale && previous.lastSuccessAt === next.lastSuccessAt
          ? previous
          : next;
      });
    };
    update();
    return queryClient.getQueryCache().subscribe(update);
  }, [queryClient]);

  return status;
}
