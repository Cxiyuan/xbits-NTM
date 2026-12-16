import type {
  AppliedConfig,
  ArtifactDownloadTicket,
  Capabilities,
  CaptureSnapshot,
  ClockStatus,
  DesiredConfig,
  FeedList,
  FeedStatus,
  FilterDetail,
  FilterList,
  FilterSpec,
  FilterStatus,
  LogEntry,
  LogPage,
  Metrics,
  RecordingList,
  RecordingStatus,
  RecordingUploadStatus,
  ResourceSample,
  UiOverview,
} from '../api/types';

const TIMESTAMP = '2026-12-14T10:00:00Z';
const HASH_A = `sha256:${'a'.repeat(64)}`;
const HASH_B = `sha256:${'b'.repeat(64)}`;

export interface CaptureFixtureOptions {
  readonly serviceState?: CaptureSnapshot['service']['state'];
  readonly ready?: boolean;
  readonly captureState?: CaptureSnapshot['capture']['state'];
  readonly source?: CaptureSnapshot['capture']['source'];
  readonly requestedProfile?: CaptureSnapshot['capture']['requested_profile'];
  readonly effectiveProfile?: CaptureSnapshot['capture']['effective_profile'];
  readonly ringMib?: number;
  readonly lastError?: string | null;
}

export function captureSnapshotFixture(
  options: CaptureFixtureOptions = {},
): CaptureSnapshot {
  const {
    serviceState = 'DEGRADED',
    ready = false,
    captureState = 'DEGRADED',
    source = 'af_packet',
    requestedProfile = '16p',
    effectiveProfile = '16p',
    ringMib = 256,
    lastError = 'ring overflow',
  } = options;
  return {
    schema_version: 1,
    generated_at: TIMESTAMP,
    service: {
      version: '0.3.4',
      commit: 'abcdef0123456789',
      state: serviceState,
      ready,
    },
    capture: {
      source,
      state: captureState,
      offered_source: 'unavailable',
      interface: 'eth0',
      ring_mib: ringMib,
      fanout_profile: 'real',
      requested_profile: requestedProfile,
      effective_profile: effectiveProfile,
      started_at: TIMESTAMP,
      ...(lastError === null ? {} : { last_error: lastError }),
    },
    config_revision: 1,
  };
}

export interface MetricsFixtureOptions {
  readonly resourceCurrent?: number | null;
  readonly resourceState?: ResourceSample['state'];
  readonly ringDrops?: number | null;
  readonly feedQueueDrops?: number | null;
  readonly recorderDrops?: number | null;
  readonly continuity?: Metrics['capture_continuity'];
  readonly clockState?: ClockStatus['state'];
  readonly desiredRevision?: number;
  readonly appliedRevision?: number;
}

export function metricsFixture(options: MetricsFixtureOptions = {}): Metrics {
  const {
    resourceCurrent = 0,
    resourceState = resourceCurrent === null ? 'UNKNOWN' : 'NORMAL',
    ringDrops = 0,
    feedQueueDrops = 0,
    recorderDrops = 0,
    continuity = 'CONTINUOUS',
    clockState = 'SYNCED',
    desiredRevision = 2,
    appliedRevision = 1,
  } = options;
  return {
    schema_version: 2,
    generated_at: TIMESTAMP,
    monotonic_ns: 100,
    snapshot_seq: 1,
    sample_kind: 'snapshot',
    capture: {
      run_marker: 'run-1',
      offered_source: 'unavailable',
      counter_epoch: 1,
      window_started_at: TIMESTAMP,
      source_total_frames: null,
      n_sent: null,
      n_received: null,
      n_ingested: null,
      n_written: null,
      ring_drops: ringDrops,
      feed_queue_drops: feedQueueDrops,
      recorder_drops: recorderDrops,
      filtered_out: null,
      expected_advanced_by_filter: null,
      missing_frames: null,
      missing_seq: null,
      dup_seq: null,
      truncated_by_snaplen: null,
      malformed_decode: null,
      truncated_frames: null,
      malformed_packets: null,
      reconciliation: {
        state: 'unknown',
        unexplained: null,
        run_state: 'partial',
        counter_reset: false,
      },
    },
    component_drops: {
      ring: null,
      feed: null,
      recorder: null,
      filter: null,
    },
    rule_revision: null,
    config_revision: appliedRevision,
    desired_config_revision: desiredRevision,
    applied_config_revision: appliedRevision,
    capture_continuity: continuity,
    resources: [
      {
        kind: 'memory_bytes',
        component: 'gateway',
        current: resourceCurrent,
        limit: resourceCurrent === null ? null : 1024,
        ratio: resourceCurrent === null ? null : 0,
        state: resourceState,
        sampled_at: resourceCurrent === null ? null : TIMESTAMP,
        source: 'proc',
      },
    ],
    clock: {
      state: clockState,
      source_type: clockState === 'SYNCED' ? 'chrony' : null,
      stratum: clockState === 'SYNCED' ? 2 : null,
      offset_ms: clockState === 'SYNCED' ? 0.5 : null,
      max_error_ms: clockState === 'SYNCED' ? 1.5 : null,
      last_sync_at: clockState === 'SYNCED' ? TIMESTAMP : null,
      sampled_at: TIMESTAMP,
    },
    feeds: [],
  };
}

export interface UiOverviewFixtureOptions {
  readonly generatedAt?: string;
  readonly sourceErrors?: NonNullable<UiOverview['source_errors']>;
  readonly resources?: ResourceSample[];
  readonly desiredRevision?: number;
  readonly appliedRevision?: number;
}

/** Default `/v1/ui/overview` payload with no server-reported source errors. */
export function uiOverviewFixture(
  options: UiOverviewFixtureOptions = {},
): UiOverview {
  const {
    generatedAt = TIMESTAMP,
    sourceErrors = [],
    resources = [],
    desiredRevision = 2,
    appliedRevision = 1,
  } = options;
  const capture = captureSnapshotFixture({
    serviceState: 'RUNNING',
    ready: true,
    captureState: 'RUNNING',
    lastError: null,
  });
  const clock = metricsFixture().clock;
  return {
    schema_version: 1,
    generated_at: generatedAt,
    service: capture.service,
    capture: capture.capture,
    resources,
    clock,
    desired_config_revision: desiredRevision,
    applied_config_revision: appliedRevision,
    active_recordings: [],
    source_errors: sourceErrors,
  };
}

export function feedListFixture(items?: FeedStatus[]): FeedList {
  return {
    items: items ?? [
      {
        feed_id: 'suricata',
        engine: 'suricata',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: 1,
        fanout_id: 1,
        fanout_status: 'frozen',
        state: 'READY',
        queue_depth: 0,
        drops: 0,
        restart_count: 0,
        gap_count: 0,
        last_packet_at: TIMESTAMP,
      },
      {
        feed_id: 'zeek',
        engine: 'zeek',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: 2,
        fanout_id: 2,
        fanout_status: 'frozen',
        state: 'DEGRADED',
        queue_depth: 1,
        drops: 0,
        restart_count: 0,
        gap_count: 0,
        last_packet_at: TIMESTAMP,
      },
      {
        feed_id: 'ndpi',
        engine: 'ndpi',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: 3,
        fanout_id: null,
        fanout_status: 'missing',
        state: 'FAILED',
        queue_depth: 0,
        drops: 0,
        restart_count: 1,
        gap_count: 1,
        last_packet_at: null,
      },
    ],
  };
}

export function feedStatusFixture(
  overrides: Partial<FeedStatus> & Pick<FeedStatus, 'feed_id'>,
): FeedStatus {
  return {
    engine: 'suricata',
    interface: 'eth0',
    queue_capacity: 1024,
    configured_fanout_id: 1,
    fanout_id: 1,
    fanout_status: 'frozen',
    state: 'READY',
    queue_depth: 0,
    drops: 0,
    restart_count: 0,
    gap_count: 0,
    last_packet_at: TIMESTAMP,
    ...overrides,
  };
}

export function metricsFeedFixture(
  overrides: Partial<Metrics['feeds'][number]> &
    Pick<Metrics['feeds'][number], 'feed_id'>,
): Metrics['feeds'][number] {
  return {
    role: 'capture',
    state: 'READY',
    counter_epoch: 1,
    n_received: 0,
    n_ingested: 0,
    ring_drops: 0,
    feed_queue_drops: 0,
    reconciliation: {
      state: 'ok',
      unexplained: 0,
      counter_reset: false,
      sent_sampled_at: TIMESTAMP,
      ingested_sampled_at: TIMESTAMP,
      sample_interval_ms: 1_000,
      tick_send_rate_fps: 1_000,
    },
    queue_depth: 0,
    queue_capacity: 1024,
    drops: 0,
    last_packet_at: TIMESTAMP,
    restart_count: 0,
    gap_count: 0,
    ...overrides,
  };
}

export function filterStatusFixture(
  overrides: Partial<FilterStatus> & Pick<FilterStatus, 'id'>,
): FilterStatus {
  return {
    revision: 1,
    desired_revision: 1,
    applied_revision: 1,
    version: 'filter/v1',
    hash: HASH_A,
    desired_hash: HASH_A,
    applied_hash: HASH_A,
    apply_state: 'APPLIED',
    interface: 'eth0',
    rules: 2,
    updated_at: TIMESTAMP,
    applied_at: TIMESTAMP,
    ...overrides,
  };
}

export function filterListFixture(items?: FilterStatus[]): FilterList {
  return {
    items: items ?? [
      filterStatusFixture({ id: 'filter-allow-web' }),
      filterStatusFixture({
        id: 'filter-pending',
        revision: 2,
        desired_revision: 2,
        applied_revision: 1,
        desired_hash: HASH_B,
        applied_hash: HASH_A,
        apply_state: 'PENDING',
        last_error: '等待应用到采集路径',
      }),
    ],
  };
}


export function filterSpecFixture(overrides: Partial<FilterSpec> = {}): FilterSpec {
  return {
    interface: 'eth0',
    rules: [
      {
        protocols: ['tcp'],
        src_cidrs: ['10.0.0.0/8'],
        dst_cidrs: [],
        src_ports: [],
        dst_ports: ['443'],
        direction: 'forward',
        any_endpoint: false,
      },
      {
        protocols: ['udp'],
        src_cidrs: [],
        dst_cidrs: ['192.168.1.0/24'],
        src_ports: ['53'],
        dst_ports: [],
        direction: 'bidirectional',
        any_endpoint: false,
      },
    ],
    ...overrides,
  };
}

export function filterDetailFixture(
  overrides: Partial<FilterDetail> & Pick<FilterDetail, 'id'>,
): FilterDetail {
  const { spec, ...statusOverrides } = overrides;
  return {
    ...filterStatusFixture(statusOverrides),
    spec: spec ?? filterSpecFixture(),
  };
}

export function recordingStatusFixture(
  overrides: Partial<RecordingStatus> & Pick<RecordingStatus, 'id'>,
): RecordingStatus {
  const { id } = overrides;
  return {
    state: 'COMPLETED',
    revision: 1,
    updated_at: TIMESTAMP,
    manifest: {
      recording_id: id,
      artifact: 'recording.pcapng',
      format: 'pcapng',
      bytes: 0,
      packets: 0,
      first_packet: TIMESTAMP,
      last_packet: TIMESTAMP,
      checksum: { algorithm: 'sha256', value: 'a'.repeat(64) },
      complete: true,
    },
    ...overrides,
  };
}

export function recordingListFixture(items?: RecordingStatus[]): RecordingList {
  return {
    items: items ?? [
      {
        id: 'rec-arming',
        state: 'ARMING',
        revision: 1,
        updated_at: '2026-12-14T10:00:00Z',
      },
      {
        id: 'rec-active',
        state: 'ACTIVE',
        revision: 2,
        updated_at: '2026-12-14T10:01:00Z',
      },
      {
        id: 'rec-finalizing',
        state: 'FINALIZING',
        revision: 3,
        updated_at: '2026-12-14T10:02:00Z',
      },
      {
        id: 'rec-completed',
        state: 'COMPLETED',
        revision: 4,
        updated_at: '2026-12-14T10:03:00Z',
        manifest: {
          recording_id: 'rec-completed',
          artifact: 'rec-completed.pcapng',
          format: 'pcapng',
          bytes: 1024,
          packets: 12,
          first_packet: '2026-12-14T10:00:00Z',
          last_packet: '2026-12-14T10:03:00Z',
          checksum: { algorithm: 'sha256', value: 'b'.repeat(64) },
          complete: true,
        },
      },
    ],
  };
}

export interface AppliedConfigFixtureOptions {
  readonly appliedRevision?: number;
  readonly desiredRevision?: number;
  readonly requestedProfile?: AppliedConfig['requested_profile'];
  readonly effectiveProfile?: AppliedConfig['effective_profile'];
  readonly fanoutId?: number | null;
}

export function appliedConfigFixture(
  options: AppliedConfigFixtureOptions = {},
): AppliedConfig {
  const {
    appliedRevision = 1,
    desiredRevision = 2,
    requestedProfile = '16p',
    effectiveProfile = '16p',
    fanoutId = 1,
  } = options;
  return {
    schema_version: 1,
    config_revision: appliedRevision,
    desired_revision: desiredRevision,
    applied_revision: appliedRevision,
    desired_hash: HASH_B,
    applied_hash: HASH_A,
    revision_state: appliedRevision === desiredRevision ? 'APPLIED' : 'PENDING',
    fanout_profile: 'real',
    requested_profile: requestedProfile,
    effective_profile: effectiveProfile,
    effective_profile_source: 'explicit-config',
    applied_at: TIMESTAMP,
    feeds: [
      {
        feed_id: 'suricata',
        engine: 'suricata',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: fanoutId,
        fanout_id: fanoutId,
        fanout_status: fanoutId === null ? 'missing' : 'in_use',
      },
    ],
  };
}

export function desiredConfigFixture(
  options: { desiredRevision?: number; appliedRevision?: number } = {},
): DesiredConfig {
  const { desiredRevision = 2, appliedRevision = 1 } = options;
  return {
    schema_version: 1,
    desired_revision: desiredRevision,
    applied_revision: appliedRevision,
    desired_hash: HASH_B,
    applied_hash: HASH_A,
    revision_state: desiredRevision === appliedRevision ? 'APPLIED' : 'PENDING',
    updated_at: TIMESTAMP,
    config: {
      fanout_profile: 'real',
      feeds: [{ feed_id: 'suricata', engine: 'suricata' }],
    },
  };
}

export interface CapabilitiesFixtureOptions {
  readonly sourceAvailable?: boolean;
  readonly sourceReason?: string;
  readonly recordingAvailable?: boolean;
  readonly recordingReason?: string;
}

export function capabilitiesFixture(
  options: CapabilitiesFixtureOptions = {},
): Capabilities {
  const {
    sourceAvailable = false,
    sourceReason = 'AF_PACKET requires CAP_NET_RAW',
    recordingAvailable = false,
    recordingReason = 'recorder writer not built',
  } = options;
  return {
    schema_version: 1,
    sources: [
      {
        name: 'af_packet',
        kind: 'live',
        available: sourceAvailable,
        ...(sourceAvailable ? {} : { reason: sourceReason }),
        packet_format: 'raw',
      },
      {
        name: 'pcap',
        kind: 'replay',
        available: true,
        packet_format: 'pcap',
      },
    ],
    fanout: {
      mechanism: 'Linux PACKET_FANOUT',
      per_engine_socket: true,
      cross_engine_fanout: false,
    },
    filter: {
      version: 'filter/v1',
      raw_bpf_external_api: false,
      protocols: ['tcp', 'udp'],
      directions: ['forward', 'bidirectional'],
    },
    recording: {
      format: 'pcapng',
      available: recordingAvailable,
      ...(recordingAvailable ? {} : { reason: recordingReason }),
    },
    metrics: {
      unknown_representation: 'null',
    },
    kafka: {
      capture_metrics_only: true,
      raw_packets: false,
      business_events: false,
    },
    ui: {
      embedded: true,
      static_base_path: '/ui/',
      session_auth: true,
      csrf: true,
      overview_aggregate: true,
      browser_history_samples: 0,
    },
    observability: {
      resource_watermarks: true,
      clock_status: true,
      bounded_logs: true,
      log_ring_default_entries: 2048,
      log_ring_max_entries: 8192,
      log_max_retention_seconds: 86400,
    },
    downloads: {
      local_artifact_ticket: true,
      ticket_ttl_seconds: 60,
      byte_range: true,
    },
  };
}


export function logEntryFixture(
  overrides: Partial<LogEntry> & Pick<LogEntry, 'seq'>,
): LogEntry {
  return {
    timestamp: TIMESTAMP,
    component: 'gateway',
    severity: 'INFO',
    code: 'capture_poll',
    message: 'capture loop healthy',
    request_id: `req-${overrides.seq}`,
    feed_id: null,
    recording_id: null,
    ...overrides,
  };
}

export function logPageFixture(
  items: LogEntry[] = [logEntryFixture({ seq: 1 }), logEntryFixture({ seq: 2 })],
  nextSinceSeq: number | null = items.length > 0 ? (items[items.length - 1]?.seq ?? null) : null,
): LogPage {
  return { items, next_since_seq: nextSinceSeq };
}

export function recordingUploadFixture(
  overrides: Partial<RecordingUploadStatus> = {},
): RecordingUploadStatus {
  return {
    state: 'UPLOADING',
    bytes_total: 2048,
    bytes_confirmed: 1024,
    backlog_bytes: 1024,
    current_rate_bytes_per_second: 512,
    attempts: 1,
    next_retry_at: null,
    last_error_code: null,
    segments: [
      {
        segment_seq: 0,
        state: 'UPLOADING',
        bytes_total: 1024,
        bytes_confirmed: 512,
        current_rate_bytes_per_second: 512,
        client_sha256: 'a'.repeat(64),
        remote_checksum: null,
        remote_object_id: null,
        attempts: 1,
        next_retry_at: null,
        last_error_code: null,
      },
    ],
    ...overrides,
  };
}

export function downloadTicketFixture(
  overrides: Partial<ArtifactDownloadTicket> = {},
): ArtifactDownloadTicket {
  return {
    ticket: 'ticket-secret-value-0123456789abcdef',
    expires_at: '2026-12-14T10:01:00Z',
    single_use: true,
    max_ranges: 1,
    ...overrides,
  };
}
