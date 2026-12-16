import { useQuery } from '@tanstack/react-query';
import type { QueryKey } from '@tanstack/react-query';
import { apiClient } from '../auth/session';
import { pollingQueryOptions } from '../polling';
import type { ApiError } from './errors';

export interface PollingQueryResult<T> {
  readonly data: T | undefined;
  readonly error: ApiError | null;
  readonly isLoading: boolean;
  readonly isFetching: boolean;
  /** True after the retry ladder is exhausted; the last good data is retained. */
  readonly isStale: boolean;
  /** ISO timestamp of the last successful refresh, or null when there is none. */
  readonly lastSuccessAt: string | null;
  readonly refetch: () => Promise<void>;
}

/**
 * Shared read-only polling hook. It reuses `src/polling.ts` for the frozen
 * interval, background-pause and 5/10/30/60 s retry ladder, and keeps the last
 * successful payload visible while a refresh is failing.
 */
export function usePollingQuery<T>(
  queryKey: QueryKey,
  path: string,
  intervalMs: number | ((data: T | undefined) => number),
  enabled = true,
): PollingQueryResult<T> {
  const options = pollingQueryOptions(5_000);
  const query = useQuery<T, ApiError>({
    queryKey,
    queryFn: ({ signal }) => apiClient.request<T>(path, { signal }),
    meta: { polling: true },
    enabled,
    ...options,
    refetchInterval:
      typeof intervalMs === 'number'
        ? intervalMs
        : (current) => intervalMs(current.state.data),
  });

  return {
    data: query.data,
    error: query.error ?? null,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isStale: query.isError,
    lastSuccessAt:
      query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
    refetch: () =>
      query
        .refetch()
        .then(() => undefined),
  };
}
