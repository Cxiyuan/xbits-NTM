import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { QueryClient } from '@tanstack/react-query';
import {
  POLL_INTERVAL_MS,
  RETRY_COUNT,
  RETRY_DELAYS_MS,
  pollingQueryOptions,
  recordingsRefetchIntervalMs,
  retryDelay,
  useVisibilityRefresh,
} from './polling';

function setVisibility(state: 'visible' | 'hidden'): void {
  Object.defineProperty(document, 'visibilityState', {
    configurable: true,
    value: state,
  });
}

describe('polling cadence', () => {
  it('matches the frozen contract intervals', () => {
    expect(POLL_INTERVAL_MS.overview).toBe(5_000);
    expect(POLL_INTERVAL_MS.feeds).toBe(5_000);
    expect(POLL_INTERVAL_MS.resources).toBe(5_000);
    expect(POLL_INTERVAL_MS.activeRecordings).toBe(5_000);
    expect(POLL_INTERVAL_MS.idleRecordings).toBe(15_000);
    expect(POLL_INTERVAL_MS.clock).toBe(30_000);
    expect(POLL_INTERVAL_MS.config).toBe(30_000);
    expect(POLL_INTERVAL_MS.filters).toBe(30_000);
  });

  it('uses the 5/10/30/60 second backoff ladder', () => {
    expect([...RETRY_DELAYS_MS]).toEqual([5_000, 10_000, 30_000, 60_000]);
    expect(RETRY_COUNT).toBe(4);
  });

  it('keeps P-6 metrics diagnostics at the 15 s cadence', () => {
    expect(POLL_INTERVAL_MS.metrics).toBe(15_000);
    expect(POLL_INTERVAL_MS.logs).toBe(15_000);
    expect(POLL_INTERVAL_MS.feeds).toBe(5_000);
    expect(POLL_INTERVAL_MS.idleRecordings).toBe(15_000);
    expect(POLL_INTERVAL_MS.config).toBe(30_000);
  });

  it('clamps the retry delay at both ends', () => {
    expect(retryDelay(0)).toBe(5_000);
    expect(retryDelay(1)).toBe(5_000);
    expect(retryDelay(2)).toBe(10_000);
    expect(retryDelay(3)).toBe(30_000);
    expect(retryDelay(4)).toBe(60_000);
    expect(retryDelay(99)).toBe(60_000);
  });

  it('keeps polling paused while the tab is hidden', () => {
    const options = pollingQueryOptions(POLL_INTERVAL_MS.overview);
    expect(options.refetchInterval).toBe(5_000);
    expect(options.refetchIntervalInBackground).toBe(false);
    expect(options.retry).toBe(4);
    expect(options.retryDelay(2)).toBe(10_000);
  });

  it('switches recordings between active and idle cadence', () => {
    expect(recordingsRefetchIntervalMs(true)).toBe(5_000);
    expect(recordingsRefetchIntervalMs(false)).toBe(15_000);
  });
});

describe('useVisibilityRefresh', () => {
  afterEach(() => {
    setVisibility('visible');
  });

  it('refreshes active queries once when the tab becomes visible', () => {
    const queryClient = new QueryClient();
    const refetchQueries = vi.spyOn(queryClient, 'refetchQueries').mockResolvedValue();
    const { unmount } = renderHook(() => useVisibilityRefresh(queryClient));

    setVisibility('hidden');
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(refetchQueries).not.toHaveBeenCalled();

    setVisibility('visible');
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(refetchQueries).toHaveBeenCalledTimes(1);

    unmount();
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(refetchQueries).toHaveBeenCalledTimes(1);
  });
});
