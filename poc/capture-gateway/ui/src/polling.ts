import { useEffect } from 'react';
import type { QueryClient } from '@tanstack/react-query';

/**
 * Polling cadence from the frozen capture-gateway contract (v0.3):
 * overview/feeds/resources/active recordings 5 s, idle recordings 15 s,
 * clock/config/filters 30 s.
 */
export const POLL_INTERVAL_MS = {
  overview: 5_000,
  feeds: 5_000,
  resources: 5_000,
  activeRecordings: 5_000,
  idleRecordings: 15_000,
  metrics: 15_000,
  logs: 15_000,
  clock: 30_000,
  config: 30_000,
  filters: 30_000,
  settings: 30_000,
  settingsSummary: 30_000,
} as const;

/** Retry backoff applied to a failing poll: 5 s, 10 s, 30 s, then 60 s. */
export const RETRY_DELAYS_MS = [5_000, 10_000, 30_000, 60_000] as const;

export const RETRY_COUNT = RETRY_DELAYS_MS.length;

export function retryDelay(failureCount: number): number {
  const index = Math.min(Math.max(Math.trunc(failureCount), 1), RETRY_DELAYS_MS.length) - 1;
  return RETRY_DELAYS_MS[index] ?? 60_000;
}

export interface PollingQueryOptions {
  readonly refetchInterval: number;
  /** Hidden tabs stop polling; the visibility listener refreshes once on return. */
  readonly refetchIntervalInBackground: false;
  readonly retry: number;
  readonly retryDelay: (failureCount: number) => number;
}

export function pollingQueryOptions(intervalMs: number): PollingQueryOptions {
  return {
    refetchInterval: intervalMs,
    refetchIntervalInBackground: false,
    retry: RETRY_COUNT,
    retryDelay,
  };
}

/** Active recordings poll every 5 s; idle ones fall back to 15 s. */
export function recordingsRefetchIntervalMs(hasActiveRecordings: boolean): number {
  return hasActiveRecordings
    ? POLL_INTERVAL_MS.activeRecordings
    : POLL_INTERVAL_MS.idleRecordings;
}

/**
 * When the tab becomes visible again, refresh active queries once. TanStack
 * Query already stops interval polling in background tabs
 * (`refetchIntervalInBackground: false`); this covers the gap between a tab
 * becoming visible and the next scheduled poll.
 */
export function useVisibilityRefresh(queryClient: QueryClient): void {
  useEffect(() => {
    const onVisibilityChange = (): void => {
      if (document.visibilityState === 'visible') {
        void queryClient.refetchQueries();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [queryClient]);
}
