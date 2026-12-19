import type {
  ApplyMode,
  CaptureSettings,
  FilterSettings,
  NormalizationSettings,
  OperationError,
  PlatformSettings,
  ProbeConfigCategory,
  ProbeConfigPayload,
  RecordingSettings,
  SettingsApplyOperation,
  SettingsApplyState,
  SettingsCategory,
  SettingsFieldState,
  SuppressionSettings,
} from './api/types';
import { UNKNOWN_LABEL } from './format';

export const SETTINGS_CATEGORIES: readonly SettingsCategory[] = Object.freeze([
  'platform',
  'capture',
  'recording',
  'filters',
  'suppression',
  'normalization',
]);

export const PROBE_CATEGORIES: readonly ProbeConfigCategory[] = Object.freeze([
  'capture',
  'recording',
  'filters',
  'suppression',
  'normalization',
]);

export const KAFKA_DEFAULT_PORT = 9092;
export const MAX_KAFKA_BROKERS = 16;

export interface NumericFieldSpec {
  readonly field: string;
  readonly label: string;
  readonly kind: 'integer';
  readonly min: number;
  readonly max: number;
  readonly defaultValue: number;
  readonly applyMode: ApplyMode;
}

export interface BooleanFieldSpec {
  readonly field: string;
  readonly label: string;
  readonly kind: 'boolean';
  readonly defaultValue: boolean;
  readonly applyMode: ApplyMode;
}

export type ProbeFieldSpec = NumericFieldSpec | BooleanFieldSpec;

export const PROBE_FIELDS: Readonly<
  Record<ProbeConfigCategory, readonly ProbeFieldSpec[]>
> = Object.freeze({
  capture: Object.freeze([
    Object.freeze({
      field: 'ring_mib',
      label: '采集环大小 MiB',
      kind: 'integer',
      min: 128,
      max: 512,
      defaultValue: 128,
      applyMode: 'RESTART',
    }),
    Object.freeze({
      field: 'warn_percent',
      label: '告警水位 %',
      kind: 'integer',
      min: 1,
      max: 99,
      defaultValue: 80,
      applyMode: 'HOT',
    }),
    Object.freeze({
      field: 'degrade_percent',
      label: '降级水位 %',
      kind: 'integer',
      min: 2,
      max: 100,
      defaultValue: 90,
      applyMode: 'HOT',
    }),
  ]),
  recording: Object.freeze([
    Object.freeze({
      field: 'default_ttl_seconds',
      label: '默认保留时间 秒',
      kind: 'integer',
      min: 1,
      max: 604800,
      defaultValue: 3600,
      applyMode: 'NEXT_RECORDING',
    }),
    Object.freeze({
      field: 'max_ttl_seconds',
      label: '最大保留时间 秒',
      kind: 'integer',
      min: 1,
      max: 604800,
      defaultValue: 86400,
      applyMode: 'NEXT_RECORDING',
    }),
    Object.freeze({
      field: 'default_snaplen',
      label: '默认 snaplen 字节',
      kind: 'integer',
      min: 64,
      max: 262144,
      defaultValue: 262144,
      applyMode: 'NEXT_RECORDING',
    }),
    Object.freeze({
      field: 'max_artifact_bytes',
      label: '最大产物字节',
      kind: 'integer',
      min: 1,
      max: 2147483648,
      defaultValue: 2147483648,
      applyMode: 'NEXT_RECORDING',
    }),
  ]),
  filters: Object.freeze([
    Object.freeze({
      field: 'max_active_sets',
      label: '最大活跃过滤集',
      kind: 'integer',
      min: 1,
      max: 256,
      defaultValue: 64,
      applyMode: 'RESTART',
    }),
  ]),
  suppression: Object.freeze([
    Object.freeze({
      field: 'max_entries',
      label: '最大抑制条目',
      kind: 'integer',
      min: 1,
      max: 4096,
      defaultValue: 4096,
      applyMode: 'RESTART',
    }),
    Object.freeze({
      field: 'clock_skew_seconds',
      label: '命令时钟偏差 秒',
      kind: 'integer',
      min: 0,
      max: 5,
      defaultValue: 5,
      applyMode: 'HOT',
    }),
    Object.freeze({
      field: 'command_rate_per_second',
      label: '命令速率 每秒',
      kind: 'integer',
      min: 1,
      max: 10000,
      defaultValue: 20,
      applyMode: 'HOT',
    }),
    Object.freeze({
      field: 'command_rate_burst',
      label: '命令突发容量',
      kind: 'integer',
      min: 1,
      max: 100000,
      defaultValue: 100,
      applyMode: 'HOT',
    }),
  ]),
  normalization: Object.freeze([
    Object.freeze({
      field: 'ndpi.ja3s_fingerprint_enabled',
      label: 'nDPI JA3S 指纹分析',
      kind: 'boolean',
      defaultValue: true,
      applyMode: 'RESTART',
    }),
    Object.freeze({
      field: 'ndpi.ja4c_fingerprint_enabled',
      label: 'nDPI JA4 客户端指纹分析',
      kind: 'boolean',
      defaultValue: true,
      applyMode: 'RESTART',
    }),
    Object.freeze({
      field: 'ndpi.tls_max_blocks',
      label: 'TLS 最大分析块数',
      kind: 'integer',
      min: 0,
      max: 256,
      defaultValue: 0,
      applyMode: 'RESTART',
    }),
  ]),
});

export type ProbeFormValues = Readonly<Record<string, string | boolean>>;

export function getSettingsPathValue(source: unknown, field: string): unknown {
  let current: unknown = source;
  for (const segment of field.split('.')) {
    if (current === null || current === undefined || typeof current !== 'object') {
      return undefined;
    }
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

function parseFormNumber(value: string | boolean | undefined): number {
  if (typeof value === 'number') {
    return value;
  }
  if (typeof value === 'boolean' || value === undefined) {
    return Number.NaN;
  }
  return Number(value.trim());
}

export function initialProbeFormValues(
  category: ProbeConfigCategory,
  desired: ProbeConfigPayload | null | undefined,
): ProbeFormValues {
  const values: Record<string, string | boolean> = {};
  for (const spec of PROBE_FIELDS[category]) {
    const current = getSettingsPathValue(desired ?? null, spec.field);
    if (spec.kind === 'boolean') {
      values[spec.field] = typeof current === 'boolean' ? current : spec.defaultValue;
    } else {
      values[spec.field] =
        typeof current === 'number' && Number.isFinite(current)
          ? String(current)
          : String(spec.defaultValue);
    }
  }
  return values;
}

export function buildProbeConfigPayload(
  category: ProbeConfigCategory,
  values: ProbeFormValues,
): ProbeConfigPayload {
  const numberAt = (field: string): number =>
    parseFormNumber(values[field]);
  const booleanAt = (field: string): boolean => values[field] === true;
  switch (category) {
    case 'capture': {
      const payload: CaptureSettings = {
        ring_mib: numberAt('ring_mib'),
        warn_percent: numberAt('warn_percent'),
        degrade_percent: numberAt('degrade_percent'),
      };
      return payload;
    }
    case 'recording': {
      const payload: RecordingSettings = {
        default_ttl_seconds: numberAt('default_ttl_seconds'),
        max_ttl_seconds: numberAt('max_ttl_seconds'),
        default_snaplen: numberAt('default_snaplen'),
        max_artifact_bytes: numberAt('max_artifact_bytes'),
      };
      return payload;
    }
    case 'filters': {
      const payload: FilterSettings = {
        max_active_sets: numberAt('max_active_sets'),
      };
      return payload;
    }
    case 'suppression': {
      const payload: SuppressionSettings = {
        max_entries: numberAt('max_entries'),
        clock_skew_seconds: numberAt('clock_skew_seconds'),
        command_rate_per_second: numberAt('command_rate_per_second'),
        command_rate_burst: numberAt('command_rate_burst'),
      };
      return payload;
    }
    case 'normalization': {
      const payload: NormalizationSettings = {
        ndpi: {
          ja3s_fingerprint_enabled: booleanAt('ndpi.ja3s_fingerprint_enabled'),
          ja4c_fingerprint_enabled: booleanAt('ndpi.ja4c_fingerprint_enabled'),
          tls_max_blocks: numberAt('ndpi.tls_max_blocks'),
        },
      };
      return payload;
    }
  }
}

/**
 * Complete a bare Kafka broker address with the contract default port before
 * submission. Bare [IPv6] gets the default port appended, while explicit
 * host:port and [IPv6]:port stay unchanged; schemes, userinfo, paths, queries,
 * fragments and whitespace pass through untouched so the server can reject
 * them with its own 422 locator.
 */
export function completeKafkaBrokerInput(
  input: string,
  defaultPort: number = KAFKA_DEFAULT_PORT,
): string {
  if (input.length === 0) {
    return input;
  }
  if (/[\s/@?#%]/.test(input)) {
    return input;
  }
  if (input.startsWith('[')) {
    const closingBracket = input.indexOf(']');
    if (closingBracket === -1) {
      return input;
    }
    return input.slice(closingBracket + 1) === ''
      ? `${input}:${defaultPort}`
      : input;
  }
  const colonCount = input.split(':').length - 1;
  if (colonCount === 0) {
    return `${input}:${defaultPort}`;
  }
  if (colonCount === 1) {
    return input;
  }
  return `[${input}]:${defaultPort}`;
}

/** Category apply_state precedence: FAILED, APPLYING, PENDING, ACCEPTED, APPLIED, UNKNOWN. */
export function deriveCategoryApplyState(
  fieldStates: readonly Pick<SettingsFieldState, 'apply_state'>[] | null | undefined,
  fallback: SettingsApplyState | null | undefined,
): SettingsApplyState {
  if (fieldStates !== null && fieldStates !== undefined && fieldStates.length > 0) {
    const states = fieldStates.map((field) => field.apply_state);
    if (states.includes('FAILED')) {
      return 'FAILED';
    }
    if (states.includes('APPLYING')) {
      return 'APPLYING';
    }
    if (states.includes('PENDING')) {
      return 'PENDING';
    }
    if (states.includes('ACCEPTED')) {
      return 'ACCEPTED';
    }
    if (states.includes('APPLIED')) {
      return 'APPLIED';
    }
    return 'UNKNOWN';
  }
  return fallback ?? 'UNKNOWN';
}

export function isPendingOperationState(state: string): boolean {
  return state === 'PENDING' || state === 'APPLYING';
}

export function isTerminalOperationState(state: string): boolean {
  return (
    state === 'APPLIED' ||
    state === 'ACCEPTED' ||
    state === 'FAILED' ||
    state === 'AWAITING_RESTART' ||
    state === 'SUPERSEDED'
  );
}

export function platformDesiredDiffersFromApplied(
  desired: PlatformSettings | null | undefined,
  applied: PlatformSettings | null | undefined,
): boolean {
  if (desired === null || desired === undefined) {
    return false;
  }
  if (applied === null || applied === undefined) {
    return true;
  }
  if (desired.kafka_brokers.length !== applied.kafka_brokers.length) {
    return true;
  }
  return desired.kafka_brokers.some(
    (broker, index) => broker !== applied.kafka_brokers[index],
  );
}

export function formatOperationError(
  error: OperationError | null | undefined,
): string {
  if (error === null || error === undefined) {
    return '无';
  }
  return `${error.code}: ${error.message}`;
}

export function booleanText(value: boolean | null | undefined): string {
  if (value === null || value === undefined) {
    return UNKNOWN_LABEL;
  }
  return value ? '是' : '否';
}

export function formatSettingsValue(value: unknown): string {
  if (value === null || value === undefined) {
    return UNKNOWN_LABEL;
  }
  if (typeof value === 'boolean') {
    return booleanText(value);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? String(value) : UNKNOWN_LABEL;
  }
  if (typeof value === 'string') {
    return value === '' ? UNKNOWN_LABEL : value;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return '空';
    }
    return value
      .map((item) => (typeof item === 'string' ? item : formatSettingsValue(item)))
      .join('、');
  }
  return UNKNOWN_LABEL;
}

export function settingsOperationIsTerminal(
  operation: SettingsApplyOperation | null | undefined,
): boolean {
  return operation !== null && operation !== undefined && isTerminalOperationState(operation.state);
}
