import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { POLL_INTERVAL_MS, pollingQueryOptions, recordingsRefetchIntervalMs } from '../polling';
import { isActiveRecordingState } from '../recording';
import {
  API_PATHS,
  filterDetailPath,
  logsPath,
  recordingDetailPath,
  settingsOperationPath,
  type AppliedConfig,
  type Capabilities,
  type CaptureSnapshot,
  type DesiredConfig,
  type FeedList,
  type FilterDetail,
  type FilterList,
  type LogEntry,
  type LogPage,
  type Metrics,
  type RecordingList,
  type RecordingStatus,
  type SettingsApplyOperation,
  type SettingsSnapshot,
  type SettingsSummary,
  type UiOverview,
} from './types';
import { usePollingQuery, type PollingQueryResult } from './usePollingQuery';
import { apiClient } from '../auth/session';
import { ApiError, isInvalidComponentError, isCapabilityUnavailable } from './errors';
import { SSH_MAINTENANCE_PATH, type SshMaintenanceStatus } from './sshMaintenance';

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

export function useCaptureStatus(enabled = true): PollingQueryResult<CaptureSnapshot> {
  return usePollingQuery<CaptureSnapshot>(
    ['capture', 'status'],
    API_PATHS.capture,
    POLL_INTERVAL_MS.overview,
    enabled,
  );
}

export function useCapabilities(): PollingQueryResult<Capabilities> {
  return usePollingQuery<Capabilities>(
    ['capture', 'capabilities'],
    API_PATHS.capabilities,
    POLL_INTERVAL_MS.config,
  );
}

/** Server-side aggregate snapshot; supplies source_errors and overview resources. */
export function useOverview(): PollingQueryResult<UiOverview> {
  return usePollingQuery<UiOverview>(
    ['ui', 'overview'],
    API_PATHS.overview,
    POLL_INTERVAL_MS.overview,
  );
}

export function useAppliedConfig(enabled = true): PollingQueryResult<AppliedConfig> {
  return usePollingQuery<AppliedConfig>(
    ['config', 'applied'],
    API_PATHS.appliedConfig,
    POLL_INTERVAL_MS.config,
    enabled,
  );
}

export function useDesiredConfig(enabled = true): PollingQueryResult<DesiredConfig> {
  return usePollingQuery<DesiredConfig>(
    ['config', 'desired'],
    API_PATHS.desiredConfig,
    POLL_INTERVAL_MS.config,
    enabled,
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


export function recordingDetailQueryKey(recordingId: string) {
  return ['recordings', 'detail', recordingId] as const;
}

/** Detail Drawer cadence: active recordings 5 s, terminal recordings 15 s. */
export function recordingDetailRefetchIntervalMs(
  state: string | null | undefined,
): number {
  return isActiveRecordingState(state)
    ? POLL_INTERVAL_MS.activeRecordings
    : POLL_INTERVAL_MS.idleRecordings;
}

/**
 * Recording detail poll. The caller renders this hook only while the Drawer is
 * open so closing unmounts the observer and stops polling/requests entirely.
 */
export function useRecordingDetail(
  recordingId: string,
  enabled = true,
): PollingQueryResult<RecordingStatus> {
  return usePollingQuery<RecordingStatus>(
    recordingDetailQueryKey(recordingId),
    recordingDetailPath(recordingId),
    (data) => recordingDetailRefetchIntervalMs(data?.state),
    enabled,
  );
}

export interface DiagnosticLogsParams {
  readonly severity: string;
  readonly component: string;
  readonly limit: number;
}

export interface DiagnosticLogsResult {
  readonly items: readonly LogEntry[];
  readonly error: ApiError | null;
  readonly isLoading: boolean;
  readonly isFetching: boolean;
  readonly isStale: boolean;
  readonly lastSuccessAt: string | null;
  readonly refetch: () => Promise<void>;
}

interface LogsAccumulator {
  readonly signature: string;
  readonly items: readonly LogEntry[];
  readonly cursor: number | undefined;
}

function logsSignature(params: DiagnosticLogsParams): string {
  return `${params.severity}\u0000${params.component}\u0000${params.limit}`;
}

function validCursor(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined;
}

function isTerminalLogsError(error: unknown): boolean {
  if (!(error instanceof ApiError)) {
    return false;
  }
  return isInvalidComponentError(error) || isCapabilityUnavailable(error);
}

/**
 * P-7 bounded diagnostic logs polling. The initial query and every filter
 * change issue a full query; subsequent 15 s polls reuse the last valid
 * `next_since_seq` as `since_seq` and merge order-safely by `seq`. A null
 * cursor is never serialized: the last known cursor is retained (or omitted
 * when there never was one).
 */
export function useDiagnosticLogs(params: DiagnosticLogsParams): DiagnosticLogsResult {
  const signature = logsSignature(params);
  const [accumulator, setAccumulator] = useState<LogsAccumulator>({
    signature,
    items: [],
    cursor: undefined,
  });
  const cursorRef = useRef<{ readonly signature: string; readonly cursor: number | undefined }>({
    signature,
    cursor: undefined,
  });
  const options = pollingQueryOptions(POLL_INTERVAL_MS.logs);
  const query = useQuery<LogPage, ApiError>({
    queryKey: ['logs', params.severity, params.component, params.limit],
    queryFn: () => {
      const current =
        cursorRef.current.signature === signature ? cursorRef.current.cursor : undefined;
      return apiClient.request<LogPage>(
        logsPath({
          ...(current === undefined ? {} : { sinceSeq: current }),
          ...(params.severity.trim() === '' ? {} : { severity: params.severity }),
          ...(params.component.trim() === '' ? {} : { component: params.component }),
          limit: params.limit,
        }),
      );
    },
    meta: { polling: true },
    refetchIntervalInBackground: options.refetchIntervalInBackground,
    retryDelay: options.retryDelay,
    retry: (failureCount, error) => {
      if (isTerminalLogsError(error)) {
        return false;
      }
      return failureCount < options.retry;
    },
    refetchInterval: (current) =>
      isTerminalLogsError(current.state.error)
        ? false
        : options.refetchInterval,
  });

  useEffect(() => {
    const page = query.data;
    if (page === undefined) {
      return;
    }
    const pageItems = Array.isArray(page.items) ? page.items : [];
    const previousCursor =
      cursorRef.current.signature === signature ? cursorRef.current.cursor : undefined;
    const nextCursor = validCursor(page.next_since_seq) ?? previousCursor;
    cursorRef.current = { signature, cursor: nextCursor };
    setAccumulator((previous) => {
      const base: LogsAccumulator =
        previous.signature === signature
          ? previous
          : { signature, items: [], cursor: undefined };
      const bySeq = new Map<number, LogEntry>();
      for (const entry of base.items) {
        bySeq.set(entry.seq, entry);
      }
      for (const entry of pageItems) {
        bySeq.set(entry.seq, entry);
      }
      const items = [...bySeq.values()].sort((left, right) => left.seq - right.seq);
      return { signature, items, cursor: nextCursor };
    });
  }, [query.data, signature]);

  const items = accumulator.signature === signature ? accumulator.items : [];
  return {
    items,
    error: query.error ?? null,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isStale:
      query.isError &&
      !isTerminalLogsError(query.error),
    lastSuccessAt:
      query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
    refetch: () => query.refetch().then(() => undefined),
  };
}

/** ISO Phase 1 SSH maintenance snapshot; a 404/501 is surfaced as a capability gap. */
export function fetchSshMaintenance(signal?: AbortSignal): Promise<SshMaintenanceStatus> {
  return apiClient.request<SshMaintenanceStatus>(SSH_MAINTENANCE_PATH, {
    ...(signal === undefined ? {} : { signal }),
  });
}

/** Authoritative settings snapshot fetcher shared by polling and manual refresh. */
export function fetchSettings(signal?: AbortSignal): Promise<SettingsSnapshot> {
  return apiClient.request<SettingsSnapshot>(API_PATHS.settings, {
    ...(signal === undefined ? {} : { signal }),
  });
}

export function fetchSettingsOperation(
  operationId: string,
  signal?: AbortSignal,
): Promise<SettingsApplyOperation> {
  return apiClient.request<SettingsApplyOperation>(
    settingsOperationPath(operationId),
    { ...(signal === undefined ? {} : { signal }) },
  );
}

export function fetchSettingsSummary(signal?: AbortSignal): Promise<SettingsSummary> {
  return apiClient.request<SettingsSummary>(API_PATHS.settingsSummary, {
    ...(signal === undefined ? {} : { signal }),
  });
}

/** Full settings snapshot poll: 30 s cadence with the shared retry/STALE rules. */
export function useSettings(): PollingQueryResult<SettingsSnapshot> {
  return usePollingQuery<SettingsSnapshot>(
    ['settings'],
    API_PATHS.settings,
    POLL_INTERVAL_MS.settings,
  );
}

export interface SettingsSummaryResult {
  readonly data: SettingsSummary | undefined;
  readonly isError: boolean;
}

/**
 * Silent top-bar summary poll. It intentionally does NOT set
 * `meta.polling`, never feeds the global STALE bar, and swallows errors so a
 * missing/failing settings summary cannot add shell noise.
 */
export function useSettingsSummary(enabled = true): SettingsSummaryResult {
  const query = useQuery<SettingsSummary, ApiError>({
    queryKey: ['settings', 'summary'],
    queryFn: () => fetchSettingsSummary(),
    enabled,
    refetchInterval: POLL_INTERVAL_MS.settingsSummary,
    refetchIntervalInBackground: false,
    retry: false,
  });
  return {
    data: query.isError ? undefined : query.data,
    isError: query.isError,
  };
}
