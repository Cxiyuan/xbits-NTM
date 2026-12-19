import type { components, operations } from './openapi';

/**
 * Re-export the frozen contract types used by the read-only pages. Nothing
 * here invents a field; every type points at `src/api/openapi.d.ts`, which is
 * generated from `poc/capture-gateway/api/openapi.yaml`.
 */
export type CaptureSnapshot =
  operations['getCapture']['responses'][200]['content']['application/json'];
export type CaptureStatus = components['schemas']['CaptureStatus'];
export type UiOverview = components['schemas']['UiOverview'];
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
 * The 0.3.x gateway emits `artifact` using the contract `LocalArtifactStatus`
 * shape (available, size_bytes, sha256, remote_state; never filesystem paths).
 * `upload` is not emitted by 0.3.x and has no upload/segment endpoints, so it
 * stays optional and nullable; the UI never invents a value for it.
 */
export type RecordingStatus = Omit<GeneratedRecordingStatus, 'upload'> & {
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

/** Probe settings contract 0.4.0 types (frozen OpenAPI bindings only). */
type GeneratedSettingsSnapshot = components['schemas']['SettingsSnapshot'];
type GeneratedPlatformSettingsState = components['schemas']['PlatformSettingsState'];
export type SettingsSummary = components['schemas']['SettingsSummary'];
export type SettingsStore = components['schemas']['SettingsStore'];
export type SettingsCategory = components['schemas']['SettingsCategory'];
export type ProbeConfigCategory = components['schemas']['ProbeConfigCategory'];
export type SettingsSource = components['schemas']['SettingsSource'];
export type SettingsApplyState = components['schemas']['SettingsApplyState'];
export type SettingsOperationState = components['schemas']['SettingsOperationState'];
export type SettingsStoreState = components['schemas']['SettingsStoreState'];
export type SettingsFieldState = components['schemas']['SettingsFieldState'];
export type ApplyMode = components['schemas']['ApplyMode'];
export type SettingsPermission = components['schemas']['SettingsPermission'];
export type PrincipalRole = components['schemas']['PrincipalRole'];
export type PlatformSettings = components['schemas']['PlatformSettings'];
export type PlatformSettingsInput = components['schemas']['PlatformSettingsInput'];
export type PlatformSettingsState = GeneratedPlatformSettingsState & {
  /** Saved platform egress IP literal; null when never set. */
  readonly platform_ip?: string | null;
  /** Timestamp of the last successful platform-IP save. */
  readonly platform_ip_updated_at?: string | null;
};
export interface PlatformIPState {
  readonly platform_ip: string;
  readonly platform_ip_updated_at: string;
}
export type SettingsSnapshot = Omit<GeneratedSettingsSnapshot, 'platform'> & {
  readonly platform: PlatformSettingsState;
};
export type PlatformHealth = components['schemas']['PlatformHealth'];
export type PlatformConnectivityTestResult =
  components['schemas']['PlatformConnectivityTestResult'];
export type CaptureSettings = components['schemas']['CaptureSettings'];
export type CaptureSettingsState = components['schemas']['CaptureSettingsState'];
export type RecordingSettings = components['schemas']['RecordingSettings'];
export type RecordingSettingsState = components['schemas']['RecordingSettingsState'];
export type FilterSettings = components['schemas']['FilterSettings'];
export type FilterSettingsState = components['schemas']['FilterSettingsState'];
export type SuppressionSettings = components['schemas']['SuppressionSettings'];
export type SuppressionSettingsState = components['schemas']['SuppressionSettingsState'];
export type NdpiSettings = components['schemas']['NdpiSettings'];
export type NormalizationSettings = components['schemas']['NormalizationSettings'];
export type NormalizationSettingsState =
  components['schemas']['NormalizationSettingsState'];
export type NormalizationDerived = components['schemas']['NormalizationDerived'];
export type NdpiDerivedInfo = components['schemas']['NdpiDerivedInfo'];
export type SettingsApplyOperation = components['schemas']['SettingsApplyOperation'];
export type SystemInfo = components['schemas']['SystemInfo'];
export type BootstrapInfo = components['schemas']['BootstrapInfo'];
export type ProbeConfigState =
  | CaptureSettingsState
  | RecordingSettingsState
  | FilterSettingsState
  | SuppressionSettingsState
  | NormalizationSettingsState;
export type ProbeConfigPayload =
  | CaptureSettings
  | RecordingSettings
  | FilterSettings
  | SuppressionSettings
  | NormalizationSettings;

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
  overview: '/v1/ui/overview',
  appliedConfig: '/v1/config/applied',
  desiredConfig: '/v1/config/desired',
  feeds: '/v1/feeds',
  filters: '/v1/filters',
  recordings: '/v1/recordings',
  metrics: '/v1/metrics',
  logs: '/v1/logs',
  settings: '/v1/settings',
  settingsSummary: '/v1/settings/summary',
  platformSettings: '/v1/settings/platform',
  platformConnectivityTest: '/v1/settings/platform/connectivity-test',
  probeConfigBase: '/v1/settings/probe-config',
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

export function recordingStopPath(recordingId: string): string {
  return `/v1/recordings/${encodeURIComponent(recordingId)}/stop`;
}

export function recordingArtifactPath(recordingId: string): string {
  return `/v1/recordings/${encodeURIComponent(recordingId)}/artifact`;
}

export function probeConfigPath(category: ProbeConfigCategory): string {
  return `${API_PATHS.probeConfigBase}/${encodeURIComponent(category)}`;
}

export function settingsOperationPath(operationId: string): string {
  return `/v1/settings/operations/${encodeURIComponent(operationId)}`;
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
    params.set('component', component);
  }
  if (typeof query.limit === 'number' && Number.isSafeInteger(query.limit)) {
    params.set('limit', String(query.limit));
  }
  const serialized = params.toString();
  return serialized === '' ? API_PATHS.logs : `${API_PATHS.logs}?${serialized}`;
}
