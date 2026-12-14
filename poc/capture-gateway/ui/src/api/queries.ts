import { POLL_INTERVAL_MS, recordingsRefetchIntervalMs } from '../polling';
import { isActiveRecordingState } from '../recording';
import {
  API_PATHS,
  filterDetailPath,
  type AppliedConfig,
  type Capabilities,
  type CaptureSnapshot,
  type DesiredConfig,
  type FeedList,
  type FilterDetail,
  type FilterList,
  type Metrics,
  type RecordingList,
  type RecordingStatus,
} from './types';
import { usePollingQuery, type PollingQueryResult } from './usePollingQuery';
import { apiClient } from '../auth/session';

export function filterDetailQueryKey(filterId: string) {
  return ['filters', filterId] as const;
}

/** Fetch a fresh FilterDetail for the editor; callers pass a fresh stale cache intent. */
export function fetchFilterDetail(filterId: string, signal?: AbortSignal): Promise<FilterDetail> {
  return apiClient.request<FilterDetail>(filterDetailPath(filterId), {
    ...(signal === undefined ? {} : { signal }),
  });
}

export function hasActiveRecordings(data: RecordingList | undefined): boolean {
  if (data === undefined || !Array.isArray(data.items)) {
    return false;
  }
  return data.items.some((item: RecordingStatus) =>
    isActiveRecordingState(item.state),
  );
}

export function useCaptureStatus(): PollingQueryResult<CaptureSnapshot> {
  return usePollingQuery<CaptureSnapshot>(
    ['capture', 'status'],
    API_PATHS.capture,
    POLL_INTERVAL_MS.overview,
  );
}

export function useCapabilities(): PollingQueryResult<Capabilities> {
  return usePollingQuery<Capabilities>(
    ['capture', 'capabilities'],
    API_PATHS.capabilities,
    POLL_INTERVAL_MS.config,
  );
}

export function useAppliedConfig(): PollingQueryResult<AppliedConfig> {
  return usePollingQuery<AppliedConfig>(
    ['config', 'applied'],
    API_PATHS.appliedConfig,
    POLL_INTERVAL_MS.config,
  );
}

export function useDesiredConfig(): PollingQueryResult<DesiredConfig> {
  return usePollingQuery<DesiredConfig>(
    ['config', 'desired'],
    API_PATHS.desiredConfig,
    POLL_INTERVAL_MS.config,
  );
}

export function useFeeds(): PollingQueryResult<FeedList> {
  return usePollingQuery<FeedList>(['feeds'], API_PATHS.feeds, POLL_INTERVAL_MS.feeds);
}

export function useFilters(): PollingQueryResult<FilterList> {
  return usePollingQuery<FilterList>(
    ['filters'],
    API_PATHS.filters,
    POLL_INTERVAL_MS.filters,
  );
}

export function useMetrics(): PollingQueryResult<Metrics> {
  return usePollingQuery<Metrics>(
    ['metrics'],
    API_PATHS.metrics,
    POLL_INTERVAL_MS.resources,
  );
}

/**
 * P-6 diagnostics is a snapshot view and refreshes at the 15 s diagnostics
 * cadence. It shares the cache key with the overview's 5 s drop/resource read
 * because the two pages are never mounted at the same time.
 */
export function useMetricsSnapshot(): PollingQueryResult<Metrics> {
  return usePollingQuery<Metrics>(
    ['metrics'],
    API_PATHS.metrics,
    POLL_INTERVAL_MS.metrics,
  );
}

/**
 * Clock state is folded into the metrics snapshot by the frozen contract.
 * Poll a separate cache key at the clock cadence so the 5 s metrics poll used
 * for drops/resources cannot silently change the clock refresh interval.
 */
export function useClock(): PollingQueryResult<Metrics> {
  return usePollingQuery<Metrics>(
    ['metrics', 'clock'],
    API_PATHS.metrics,
    POLL_INTERVAL_MS.clock,
  );
}

export function useRecordings(): PollingQueryResult<RecordingList> {
  return usePollingQuery<RecordingList>(
    ['recordings'],
    API_PATHS.recordings,
    (data) => recordingsRefetchIntervalMs(hasActiveRecordings(data)),
  );
}
