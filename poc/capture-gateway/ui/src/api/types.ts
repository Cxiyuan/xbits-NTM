import type { components, operations } from './openapi';

/**
 * Re-export the frozen contract types used by the read-only pages. Nothing
 * here invents a field; every type points at `src/api/openapi.d.ts`, which is
 * generated from `poc/capture-gateway/api/openapi.yaml`.
 */
export type CaptureSnapshot =
  operations['getCapture']['responses'][200]['content']['application/json'];
export type CaptureStatus = components['schemas']['CaptureStatus'];
export type Capabilities = components['schemas']['Capabilities'];
export type CapabilitySource = Capabilities['sources'][number];
export type AppliedConfig = components['schemas']['AppliedConfig'];
export type AppliedFeed = components['schemas']['AppliedFeed'];
export type DesiredConfig = components['schemas']['DesiredConfig'];
export type FeedStatus = components['schemas']['FeedStatus'];

type GeneratedFilterStatus = components['schemas']['FilterStatus'];

/**
 * Runtime shape emitted by the capture gateway's `/v1/filters` handler.
 * The frozen OpenAPI document still describes `last_error` as an OperationError
 * object and allows the broader RevisionState enum; the gateway serializes
 * `last_error` as a plain string (omitempty) and emits only APPLIED/PENDING.
 * `rules` and `interface` may also be absent/null at runtime and are treated
 * as unknown rather than as an observed zero.
 */
export type FilterStatus = Omit<
  GeneratedFilterStatus,
  'apply_state' | 'interface' | 'rules' | 'last_error'
> & {
  apply_state: string;
  interface?: string | null;
  rules?: number | null;
  last_error?: string | null;
};

type GeneratedRecordingStatus = components['schemas']['RecordingStatus'];

export type UploadState = components['schemas']['UploadState'];
export type UploadSegmentStatus = components['schemas']['UploadSegmentStatus'];
export type RecordingUploadStatus = components['schemas']['RecordingUploadStatus'];
export type LocalArtifactStatus = components['schemas']['LocalArtifactStatus'];
export type RecordingLimit = components['schemas']['RecordingLimit'];
export type RecordingRequest = components['schemas']['RecordingRequest'];
export type LogEntry = components['schemas']['LogEntry'];
export type LogPage = components['schemas']['LogPage'];
export type ArtifactDownloadTicket = components['schemas']['ArtifactDownloadTicket'];

/**
 * The gateway returns on-disk artifact metadata as path/bytes/packets and no
 * upload status at all. The generated OpenAPI type still carries `upload` and
 * a different LocalArtifactStatus shape. CONTRACT_PENDING: keep the real
 * runtime fields optional and expose the contract fields only when the server
 * actually returns them; the UI never invents a value for either shape.
 */
export interface RecordingArtifactStatus {
  readonly path?: string;
  readonly bytes?: number | null;
  readonly packets?: number | null;
  readonly available?: boolean | null;
  readonly size_bytes?: number | null;
  readonly sha256?: string | null;
  readonly remote_state?: UploadState | string | null;
}

export type RecordingStatus = Omit<
  GeneratedRecordingStatus,
  'upload' | 'artifact'
> & {
  artifact?: RecordingArtifactStatus | null;
  upload?: RecordingUploadStatus | null;
};

export type FilterRule = components['schemas']['FilterRule'];
export interface FilterSpec {
  readonly interface?: string;
  readonly rules: FilterRule[];
}
export type FilterDetail = FilterStatus & { readonly spec: FilterSpec };

export type RecordingManifest = components['schemas']['RecordingManifest'];
export type Metrics = components['schemas']['Metrics'];
export type ResourceSample = components['schemas']['ResourceSample'];
export type ClockStatus = components['schemas']['ClockStatus'];
export type OperationError = components['schemas']['OperationError'];
export type ServiceState = components['schemas']['ServiceState'];
export type FeedState = components['schemas']['FeedState'];
export type NullableCount = components['schemas']['NullableCount'];

export interface FeedList {
  readonly items: FeedStatus[];
}

export interface FilterList {
  readonly items: FilterStatus[];
}

export interface RecordingList {
  readonly items: RecordingStatus[];
}

/** Read-only and P2 endpoints the UI can call. */
export const API_PATHS = Object.freeze({
  capture: '/v1/capture',
  capabilities: '/v1/capture/capabilities',
  appliedConfig: '/v1/config/applied',
  desiredConfig: '/v1/config/desired',
  feeds: '/v1/feeds',
  filters: '/v1/filters',
  recordings: '/v1/recordings',
  metrics: '/v1/metrics',
  logs: '/v1/logs',
} as const);

export type ApiPath = (typeof API_PATHS)[keyof typeof API_PATHS];

export function filterDetailPath(filterId: string): string {
  return `/v1/filters/${encodeURIComponent(filterId)}`;
}

export function feedRestartPath(feedId: string): string {
  return `/v1/feeds/${encodeURIComponent(feedId)}/restart`;
}

export function recordingDetailPath(recordingId: string): string {
  return `/v1/recordings/${encodeURIComponent(recordingId)}`;
}

export function recordingDownloadTicketPath(recordingId: string): string {
  return `/v1/recordings/${encodeURIComponent(recordingId)}/download-ticket`;
}

export function recordingArtifactPath(recordingId: string): string {
  return `/v1/recordings/${encodeURIComponent(recordingId)}/artifact`;
}

export interface LogsQuery {
  readonly sinceSeq?: number;
  readonly severity?: string;
  readonly component?: string;
  readonly limit?: number;
}

/** Strict `/v1/logs` query: only contract fields, never null/NaN cursors. */
export function logsPath(query: LogsQuery = {}): string {
  const params = new URLSearchParams();
  if (typeof query.sinceSeq === 'number' && Number.isSafeInteger(query.sinceSeq) && query.sinceSeq >= 0) {
    params.set('since_seq', String(query.sinceSeq));
  }
  const severity = query.severity?.trim() ?? '';
  if (severity !== '') {
    params.set('severity', severity);
  }
  const component = query.component?.trim() ?? '';
  if (component !== '') {
    params.set('component', component.slice(0, 64));
  }
  if (typeof query.limit === 'number' && Number.isSafeInteger(query.limit)) {
    params.set('limit', String(query.limit));
  }
  const serialized = params.toString();
  return serialized === '' ? API_PATHS.logs : `${API_PATHS.logs}?${serialized}`;
}
