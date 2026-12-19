import type {
  ApplyMode,
  CaptureSettingsState,
  FilterSettingsState,
  NormalizationSettingsState,
  OperationError,
  PlatformSettingsState,
  ProbeConfigCategory,
  RecordingSettingsState,
  SettingsApplyState,
  SettingsCategory,
  SettingsFieldState,
  SettingsSnapshot,
  SettingsSummary,
  SuppressionSettingsState,
} from '../api/types';

const TIMESTAMP = '2026-12-14T10:00:00Z';
const HASH_A = `sha256:${'a'.repeat(64)}`;
const HASH_B = `sha256:${'b'.repeat(64)}`;

export function fieldStateFixture(
  field: string,
  apply_mode: ApplyMode,
  apply_state: SettingsApplyState = 'APPLIED',
  last_error: OperationError | null = null,
): SettingsFieldState {
  return { field, apply_mode, apply_state, last_error };
}

export function operationErrorFixture(
  overrides: Partial<OperationError> = {},
): OperationError {
  return {
    code: 'SETTINGS_APPLY_FAILED',
    message: 'apply failed',
    retryable: true,
    occurred_at: TIMESTAMP,
    ...overrides,
  };
}

export function settingsSummaryFixture(
  overrides: Partial<SettingsSummary> = {},
): SettingsSummary {
  return {
    schema_version: 1,
    generated_at: TIMESTAMP,
    store_state: 'READY',
    apply_state: 'APPLIED',
    pending_sections: [],
    pending_restart_sections: [],
    failed_sections: [],
    ...overrides,
  };
}

export const PROBE_FIELD_DEFAULTS: Readonly<
  Record<ProbeConfigCategory, readonly { field: string; mode: ApplyMode }[]>
> = Object.freeze({
  capture: [
    { field: 'ring_mib', mode: 'RESTART' },
    { field: 'warn_percent', mode: 'HOT' },
    { field: 'degrade_percent', mode: 'HOT' },
  ],
  recording: [
    { field: 'default_ttl_seconds', mode: 'NEXT_RECORDING' },
    { field: 'max_ttl_seconds', mode: 'NEXT_RECORDING' },
    { field: 'default_snaplen', mode: 'NEXT_RECORDING' },
    { field: 'max_artifact_bytes', mode: 'NEXT_RECORDING' },
  ],
  filters: [{ field: 'max_active_sets', mode: 'RESTART' }],
  suppression: [
    { field: 'max_entries', mode: 'RESTART' },
    { field: 'clock_skew_seconds', mode: 'HOT' },
    { field: 'command_rate_per_second', mode: 'HOT' },
    { field: 'command_rate_burst', mode: 'HOT' },
  ],
  normalization: [
    { field: 'ndpi.ja3s_fingerprint_enabled', mode: 'RESTART' },
    { field: 'ndpi.ja4c_fingerprint_enabled', mode: 'RESTART' },
    { field: 'ndpi.tls_max_blocks', mode: 'RESTART' },
  ],
});

export function probeFieldStates(
  category: ProbeConfigCategory,
  applyState: SettingsApplyState = 'APPLIED',
): SettingsFieldState[] {
  return PROBE_FIELD_DEFAULTS[category].map(({ field, mode }) =>
    fieldStateFixture(field, mode, applyState),
  );
}

const DEFAULT_BOOTSTRAP_EFFECTIVE = {
  platform: { kafka_brokers: ['bootstrap-kafka:9092'] },
  capture: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
  recording: {
    default_ttl_seconds: 3600,
    max_ttl_seconds: 86400,
    default_snaplen: 262144,
    max_artifact_bytes: 2147483648,
  },
  filters: { max_active_sets: 64 },
  suppression: {
    max_entries: 4096,
    clock_skew_seconds: 5,
    command_rate_per_second: 20,
    command_rate_burst: 100,
  },
  normalization: {
    ndpi: {
      ja3s_fingerprint_enabled: true,
      ja4c_fingerprint_enabled: true,
      tls_max_blocks: 0,
    },
  },
} as const;

export function platformStateFixture(
  overrides: Partial<PlatformSettingsState> = {},
): PlatformSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: { kafka_brokers: ['kafka-1.example:9092'] },
    applied: { kafka_brokers: ['kafka-1.example:9092'] },
    field_states: [fieldStateFixture('kafka_brokers', 'HOT', 'APPLIED')],
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    default_port: 9092,
    health: {
      state: 'CONNECTED',
      checked_at: TIMESTAMP,
      latency_ms: 12,
      last_error: null,
    },
    platform_tls_bound: false,
    bound_platform_ip: null,
    saved_platform_ip: null,
    saved_platform_ip_state: null,
    saved_platform_ip_audit_pending: false,
    saved_platform_ip_updated_at: null,
    saved_platform_ip_updated_by: null,
    platform_tls_leaf_sha256: null,
    platform_tls_spki_sha256: null,
    platform_tls_serial_number: null,
    platform_tls_sans: null,
    platform_tls_not_before: null,
    platform_tls_not_after: null,
    platform_tls_bound_at: null,
    platform_tls_actor: null,
    platform_tls_probe_port: 9094,
    platform_tls_last_error: null,
    last_apply_outcome: null,
    last_apply_reason: null,
    last_apply_at: null,
    last_apply_intent_sha256: null,
    last_apply_result_unknown: true,
    ...overrides,
  };
}

export function captureStateFixture(
  overrides: Partial<CaptureSettingsState> = {},
): CaptureSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
    applied: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
    field_states: probeFieldStates('capture', 'APPLIED'),
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    ...overrides,
  };
}

export function recordingStateFixture(
  overrides: Partial<RecordingSettingsState> = {},
): RecordingSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: {
      default_ttl_seconds: 3600,
      max_ttl_seconds: 86400,
      default_snaplen: 262144,
      max_artifact_bytes: 2147483648,
    },
    applied: {
      default_ttl_seconds: 3600,
      max_ttl_seconds: 86400,
      default_snaplen: 262144,
      max_artifact_bytes: 2147483648,
    },
    field_states: probeFieldStates('recording', 'APPLIED'),
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    ...overrides,
  };
}

export function filterSettingsStateFixture(
  overrides: Partial<FilterSettingsState> = {},
): FilterSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: { max_active_sets: 64 },
    applied: { max_active_sets: 64 },
    field_states: probeFieldStates('filters', 'APPLIED'),
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    ...overrides,
  };
}

export function suppressionStateFixture(
  overrides: Partial<SuppressionSettingsState> = {},
): SuppressionSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: {
      max_entries: 4096,
      clock_skew_seconds: 5,
      command_rate_per_second: 20,
      command_rate_burst: 100,
    },
    applied: {
      max_entries: 4096,
      clock_skew_seconds: 5,
      command_rate_per_second: 20,
      command_rate_burst: 100,
    },
    field_states: probeFieldStates('suppression', 'APPLIED'),
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    ...overrides,
  };
}

export function normalizationStateFixture(
  overrides: Partial<NormalizationSettingsState> = {},
): NormalizationSettingsState {
  return {
    desired_revision: 2,
    applied_revision: 2,
    source: 'mysql',
    apply_state: 'APPLIED',
    desired: {
      ndpi: {
        ja3s_fingerprint_enabled: true,
        ja4c_fingerprint_enabled: true,
        tls_max_blocks: 0,
      },
    },
    applied: {
      ndpi: {
        ja3s_fingerprint_enabled: true,
        ja4c_fingerprint_enabled: true,
        tls_max_blocks: 0,
      },
    },
    field_states: probeFieldStates('normalization', 'APPLIED'),
    derived: {
      ndpi: {
        ja4r: 'AVAILABLE',
        risk_bitmap_version: '2026.01',
        model_version: 'v1.2.3',
        config_sha256: HASH_A,
        exporter_config_sha256: HASH_B,
      },
    },
    updated_at: TIMESTAMP,
    updated_by: 'admin-1',
    applied_at: TIMESTAMP,
    last_error: null,
    ...overrides,
  };
}

export function settingsSnapshotFixture(
  overrides: Partial<SettingsSnapshot> = {},
): SettingsSnapshot {
  const summary = overrides.summary ?? settingsSummaryFixture();
  return {
    schema_version: 1,
    generated_at: TIMESTAMP,
    store: {
      connection_state: 'CONNECTED',
      state: 'READY',
      schema_version: 1,
      migration_version: 3,
      last_error: null,
    },
    summary,
    system_info: {
      bootstrap: {
        source: 'file',
        loaded_at: TIMESTAMP,
        effective_settings: {
          ...DEFAULT_BOOTSTRAP_EFFECTIVE,
          platform: { kafka_brokers: ['bootstrap-kafka:9092'] },
          capture: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
        },
      },
      capture: {
        interface: 'eth0',
        probe_id: 'probe-a',
        gateway_id: 'gw-a',
        fanout_profile: '16p',
        feeds: [
          {
            feed_id: 'suricata-1',
            engine: 'suricata',
            interface: 'eth0',
            fanout_id: 1,
          },
        ],
      },
      engines: {
        suricata_version: '7.0.8',
        zeek_version: '6.0.4',
        ndpi_version: '4.10',
        ndpi_risk_bitmap_version: '2026.01',
        ndpi_model_version: 'v1.2.3',
      },
      rules_image: {
        image: 'registry.example/rules:1.2.3',
        version: '1.2.3',
        digest: HASH_A,
        source_commit: 'abcdef0123456789',
        ruleset_version: '2026.12',
        ruleset_sha256: HASH_B,
      },
      kafka_transport: {
        tls_configured: false,
        sasl_configured: null,
      },
      switches: {
        suppression_enabled: false,
        audit_enabled: true,
        capture_attestation_enabled: null,
      },
      retention: {
        recording_default_ttl_seconds: 3600,
        recording_max_ttl_seconds: 86400,
        pcap_staging_max_bytes: 1073741824,
        log_max_retention_seconds: 604800,
      },
    },
    platform: platformStateFixture(),
    capture: captureStateFixture(),
    recording: recordingStateFixture(),
    filters: filterSettingsStateFixture(),
    suppression: suppressionStateFixture(),
    normalization: normalizationStateFixture(),
    ...overrides,
  };
}

export function uninitializedPlatformStateFixture(): PlatformSettingsState {
  return {
    desired_revision: null,
    applied_revision: null,
    source: null,
    apply_state: 'UNKNOWN',
    desired: null,
    applied: null,
    field_states: [fieldStateFixture('kafka_brokers', 'HOT', 'UNKNOWN')],
    updated_at: null,
    updated_by: null,
    applied_at: null,
    last_error: null,
    default_port: 9092,
    health: {
      state: 'UNKNOWN',
      checked_at: null,
      latency_ms: null,
      last_error: null,
    },
    platform_tls_bound: false,
    bound_platform_ip: null,
    saved_platform_ip: null,
    saved_platform_ip_state: null,
    saved_platform_ip_audit_pending: false,
    saved_platform_ip_updated_at: null,
    saved_platform_ip_updated_by: null,
    platform_tls_leaf_sha256: null,
    platform_tls_spki_sha256: null,
    platform_tls_serial_number: null,
    platform_tls_sans: null,
    platform_tls_not_before: null,
    platform_tls_not_after: null,
    platform_tls_bound_at: null,
    platform_tls_actor: null,
    platform_tls_probe_port: 9094,
    platform_tls_last_error: null,
    last_apply_outcome: null,
    last_apply_reason: null,
    last_apply_at: null,
    last_apply_intent_sha256: null,
    last_apply_result_unknown: true,
  };
}

/**
 * Contract-complete UNINITIALIZED snapshot: GET is 200, all editable state is
 * nullable/null, field states are complete UNKNOWN, and bootstrap fallback is
 * only exposed under system_info.bootstrap.effective_settings.
 */
export function uninitializedSettingsSnapshotFixture(
  overrides: Partial<SettingsSnapshot> = {},
): SettingsSnapshot {
  const summary = settingsSummaryFixture({
    store_state: 'UNINITIALIZED',
    apply_state: 'UNKNOWN',
  });
  const uninitList = (category: ProbeConfigCategory): SettingsFieldState[] =>
    PROBE_FIELD_DEFAULTS[category].map(({ field, mode }) =>
      fieldStateFixture(field, mode, 'UNKNOWN'),
    );
  return {
    schema_version: 1,
    generated_at: TIMESTAMP,
    store: {
      connection_state: 'CONNECTED',
      state: 'UNINITIALIZED',
      schema_version: null,
      migration_version: null,
      last_error: null,
    },
    summary,
    system_info: {
      bootstrap: {
        source: 'default',
        loaded_at: TIMESTAMP,
        effective_settings: {
          platform: { kafka_brokers: ['bootstrap-kafka:9092'] },
          capture: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
          recording: {
            default_ttl_seconds: 3600,
            max_ttl_seconds: 86400,
            default_snaplen: 262144,
            max_artifact_bytes: 2147483648,
          },
          filters: { max_active_sets: 64 },
          suppression: {
            max_entries: 4096,
            clock_skew_seconds: 5,
            command_rate_per_second: 20,
            command_rate_burst: 100,
          },
          normalization: {
            ndpi: {
              ja3s_fingerprint_enabled: true,
              ja4c_fingerprint_enabled: true,
              tls_max_blocks: 0,
            },
          },
        },
      },
      capture: {
        interface: null,
        probe_id: null,
        gateway_id: null,
        fanout_profile: null,
        feeds: null,
      },
      engines: {
        suricata_version: null,
        zeek_version: null,
        ndpi_version: null,
        ndpi_risk_bitmap_version: null,
        ndpi_model_version: null,
      },
      rules_image: {
        image: null,
        version: null,
        digest: null,
        source_commit: null,
        ruleset_version: null,
        ruleset_sha256: null,
      },
      kafka_transport: {
        tls_configured: null,
        sasl_configured: null,
      },
      switches: {
        suppression_enabled: null,
        audit_enabled: null,
        capture_attestation_enabled: null,
      },
      retention: {
        recording_default_ttl_seconds: null,
        recording_max_ttl_seconds: null,
        pcap_staging_max_bytes: null,
        log_max_retention_seconds: null,
      },
    },
    platform: uninitializedPlatformStateFixture(),
    capture: captureStateFixture({
      desired_revision: null,
      applied_revision: null,
      source: null,
      apply_state: 'UNKNOWN',
      desired: null,
      applied: null,
      field_states: uninitList('capture'),
      updated_at: null,
      updated_by: null,
      applied_at: null,
      last_error: null,
    }),
    recording: recordingStateFixture({
      desired_revision: null,
      applied_revision: null,
      source: null,
      apply_state: 'UNKNOWN',
      desired: null,
      applied: null,
      field_states: uninitList('recording'),
      updated_at: null,
      updated_by: null,
      applied_at: null,
      last_error: null,
    }),
    filters: filterSettingsStateFixture({
      desired_revision: null,
      applied_revision: null,
      source: null,
      apply_state: 'UNKNOWN',
      desired: null,
      applied: null,
      field_states: uninitList('filters'),
      updated_at: null,
      updated_by: null,
      applied_at: null,
      last_error: null,
    }),
    suppression: suppressionStateFixture({
      desired_revision: null,
      applied_revision: null,
      source: null,
      apply_state: 'UNKNOWN',
      desired: null,
      applied: null,
      field_states: uninitList('suppression'),
      updated_at: null,
      updated_by: null,
      applied_at: null,
      last_error: null,
    }),
    normalization: normalizationStateFixture({
      desired_revision: null,
      applied_revision: null,
      source: null,
      apply_state: 'UNKNOWN',
      desired: null,
      applied: null,
      field_states: uninitList('normalization'),
      derived: {
        ndpi: {
          ja4r: null,
          risk_bitmap_version: null,
          model_version: null,
          config_sha256: null,
          exporter_config_sha256: null,
        },
      },
      updated_at: null,
      updated_by: null,
      applied_at: null,
      last_error: null,
    }),
    ...overrides,
  };
}

export const SETTINGS_TEST_HASHES = { HASH_A, HASH_B } as const;

export const SETTINGS_CATEGORIES_FOR_TEST: readonly SettingsCategory[] = [
  'platform',
  'capture',
  'recording',
  'filters',
  'suppression',
  'normalization',
];
