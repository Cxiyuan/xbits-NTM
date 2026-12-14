import { POLL_INTERVAL_MS, recordingsRefetchIntervalMs } from '../polling';
import {
  API_PATHS,
  type AppliedConfig,
  type Capabilities,
  type DesiredConfig,
  type FeedList,
  type FilterList,
  type Metrics,
  type RecordingList,
  type RecordingStatus,
  type UiOverview,
} from './types';
import { usePollingQuery, type PollingQueryResult } from './usePollingQuery';

const ACTIVE_RECORDING_STATES = new Set(['ARMING', 'ACTIVE', 'FINALIZING']);

export function hasActiveRecordings(data: RecordingList | undefined): boolean {
  return (
    data?.items.some((item: RecordingStatus) =>
      ACTIVE_RECORDING_STATES.has(item.state),
    ) ?? false
  );
}

export function useOverview(): PollingQueryResult<UiOverview> {
  return usePollingQuery<UiOverview>(
    ['ui', 'overview'],
    API_PATHS.overview,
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

export function useRecordings(): PollingQueryResult<RecordingList> {
  return usePollingQuery<RecordingList>(
    ['recordings'],
    API_PATHS.recordings,
    (data) => recordingsRefetchIntervalMs(hasActiveRecordings(data)),
  );
}
