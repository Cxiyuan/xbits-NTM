import type { components, operations } from './openapi';

/**
 * Re-export the frozen contract types used by the read-only pages. Nothing
 * here invents a field; every type points at `src/api/openapi.d.ts`, which is
 * generated from `poc/capture-gateway/api/openapi.yaml`.
 */
export type UiOverview = components['schemas']['UiOverview'];
export type CaptureSnapshot =
  operations['getCapture']['responses'][200]['content']['application/json'];
export type CaptureStatus = components['schemas']['CaptureStatus'];
export type Capabilities = components['schemas']['Capabilities'];
export type CapabilitySource = Capabilities['sources'][number];
export type AppliedConfig = components['schemas']['AppliedConfig'];
export type AppliedFeed = components['schemas']['AppliedFeed'];
export type DesiredConfig = components['schemas']['DesiredConfig'];
export type FeedStatus = components['schemas']['FeedStatus'];
export type FilterStatus = components['schemas']['FilterStatus'];
export type RecordingStatus = components['schemas']['RecordingStatus'];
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

/** Read-only endpoints the P1 pages can call today. */
export const API_PATHS = Object.freeze({
  overview: '/v1/ui/overview',
  capture: '/v1/capture',
  capabilities: '/v1/capture/capabilities',
  appliedConfig: '/v1/config/applied',
  desiredConfig: '/v1/config/desired',
  feeds: '/v1/feeds',
  filters: '/v1/filters',
  recordings: '/v1/recordings',
  metrics: '/v1/metrics',
} as const);

export type ApiPath = (typeof API_PATHS)[keyof typeof API_PATHS];
