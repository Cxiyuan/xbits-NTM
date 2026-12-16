import { describe, expect, it } from 'vitest';
import {
  booleanText,
  buildProbeConfigPayload,
  completeKafkaBrokerInput,
  deriveCategoryApplyState,
  formatSettingsValue,
  getSettingsPathValue,
  initialProbeFormValues,
  isPendingOperationState,
  isTerminalOperationState,
  platformDesiredDiffersFromApplied,
} from './settings';
import { fieldStateFixture, operationErrorFixture } from './test-utils/settingsFixtures';

describe('completeKafkaBrokerInput', () => {
  it.each([
    ['10.0.0.1', '10.0.0.1:9092'],
    ['broker.example', 'broker.example:9092'],
    ['2001:db8::1', '[2001:db8::1]:9092'],
    ['[2001:db8::1]', '[2001:db8::1]:9092'],
    ['KAFKA-1', 'KAFKA-1:9092'],
  ])('completes bare address %s with the default port', (input, expected) => {
    expect(completeKafkaBrokerInput(input)).toBe(expected);
  });

  it.each([
    ['broker.example:19092', 'broker.example:19092'],
    ['10.0.0.1:19092', '10.0.0.1:19092'],
    ['[2001:db8::1]:9092', '[2001:db8::1]:9092'],
    ['[2001:db8::1]:19092', '[2001:db8::1]:19092'],
    ['[2001:db8::1]suffix', '[2001:db8::1]suffix'],
    ['[2001:db8::1', '[2001:db8::1'],
  ])('leaves explicit port/bracketed input %s unchanged', (input, expected) => {
    expect(completeKafkaBrokerInput(input)).toBe(expected);
  });

  it.each([
    ['kafka://broker.example', 'kafka://broker.example'],
    ['user:pass@broker.example', 'user:pass@broker.example'],
    ['broker.example/path', 'broker.example/path'],
    ['broker.example?x=1', 'broker.example?x=1'],
    ['broker.example#frag', 'broker.example#frag'],
    [' broker.example ', ' broker.example '],
    ['fe80::1%eth0', 'fe80::1%eth0'],
    ['', ''],
    ['   ', '   '],
  ])('passes invalid/hostile input %j through for server validation', (input, expected) => {
    expect(completeKafkaBrokerInput(input)).toBe(expected);
  });

  it('uses the supplied platform default port', () => {
    expect(completeKafkaBrokerInput('10.0.0.1', 19092)).toBe('10.0.0.1:19092');
    expect(completeKafkaBrokerInput('2001:db8::1', 19092)).toBe(
      '[2001:db8::1]:19092',
    );
    expect(completeKafkaBrokerInput('[2001:db8::1]', 19092)).toBe(
      '[2001:db8::1]:19092',
    );
  });
});

describe('probe payload builders', () => {
  it('builds exact category objects (not wrapped in {value})', () => {
    expect(
      buildProbeConfigPayload('capture', {
        ring_mib: '256',
        warn_percent: '75',
        degrade_percent: '85',
      }),
    ).toEqual({ ring_mib: 256, warn_percent: 75, degrade_percent: 85 });
    expect(
      buildProbeConfigPayload('recording', {
        default_ttl_seconds: '120',
        max_ttl_seconds: '600',
        default_snaplen: '1500',
        max_artifact_bytes: '1024',
      }),
    ).toEqual({
      default_ttl_seconds: 120,
      max_ttl_seconds: 600,
      default_snaplen: 1500,
      max_artifact_bytes: 1024,
    });
    expect(
      buildProbeConfigPayload('filters', { max_active_sets: '32' }),
    ).toEqual({ max_active_sets: 32 });
    expect(
      buildProbeConfigPayload('suppression', {
        max_entries: '100',
        clock_skew_seconds: '0',
        command_rate_per_second: '50',
        command_rate_burst: '200',
      }),
    ).toEqual({
      max_entries: 100,
      clock_skew_seconds: 0,
      command_rate_per_second: 50,
      command_rate_burst: 200,
    });
    expect(
      buildProbeConfigPayload('normalization', {
        'ndpi.ja3s_fingerprint_enabled': false,
        'ndpi.ja4c_fingerprint_enabled': true,
        'ndpi.tls_max_blocks': '64',
      }),
    ).toEqual({
      ndpi: {
        ja3s_fingerprint_enabled: false,
        ja4c_fingerprint_enabled: true,
        tls_max_blocks: 64,
      },
    });
  });

  it('initializes form values from desired with contract defaults as fallback', () => {
    const capture = initialProbeFormValues('capture', {
      ring_mib: 256,
      warn_percent: 70,
      degrade_percent: 85,
    });
    expect(capture).toEqual({
      ring_mib: '256',
      warn_percent: '70',
      degrade_percent: '85',
    });
    const normalization = initialProbeFormValues('normalization', {
      ndpi: {
        ja3s_fingerprint_enabled: false,
        ja4c_fingerprint_enabled: true,
        tls_max_blocks: 12,
      },
    });
    expect(normalization).toEqual({
      'ndpi.ja3s_fingerprint_enabled': false,
      'ndpi.ja4c_fingerprint_enabled': true,
      'ndpi.tls_max_blocks': '12',
    });
    expect(initialProbeFormValues('filters', null)).toEqual({
      max_active_sets: '64',
    });
  });
});

describe('settings display helpers', () => {
  it('prefers FAILED > APPLYING > PENDING > APPLIED > UNKNOWN from field states', () => {
    expect(
      deriveCategoryApplyState(
        [
          fieldStateFixture('a', 'HOT', 'APPLIED'),
          fieldStateFixture('b', 'HOT', 'PENDING'),
          fieldStateFixture('c', 'HOT', 'APPLYING'),
          fieldStateFixture('d', 'HOT', 'FAILED'),
        ],
        'APPLIED',
      ),
    ).toBe('FAILED');
    expect(
      deriveCategoryApplyState(
        [
          fieldStateFixture('a', 'HOT', 'APPLIED'),
          fieldStateFixture('b', 'HOT', 'PENDING'),
          fieldStateFixture('c', 'HOT', 'APPLYING'),
        ],
        'FAILED',
      ),
    ).toBe('APPLYING');
    expect(
      deriveCategoryApplyState(
        [
          fieldStateFixture('a', 'HOT', 'APPLIED'),
          fieldStateFixture('b', 'RESTART', 'PENDING'),
        ],
        'FAILED',
      ),
    ).toBe('PENDING');
    expect(
      deriveCategoryApplyState(
        [fieldStateFixture('a', 'HOT', 'APPLIED')],
        'FAILED',
      ),
    ).toBe('APPLIED');
    expect(
      deriveCategoryApplyState(
        [fieldStateFixture('a', 'HOT', 'UNKNOWN')],
        'APPLIED',
      ),
    ).toBe('UNKNOWN');
    expect(deriveCategoryApplyState([], 'APPLIED')).toBe('APPLIED');
    expect(deriveCategoryApplyState([], null)).toBe('UNKNOWN');
  });

  it('detects operation terminal/pending states', () => {
    for (const state of ['PENDING', 'APPLYING']) {
      expect(isPendingOperationState(state)).toBe(true);
      expect(isTerminalOperationState(state)).toBe(false);
    }
    for (const state of ['APPLIED', 'FAILED', 'AWAITING_RESTART', 'SUPERSEDED']) {
      expect(isPendingOperationState(state)).toBe(false);
      expect(isTerminalOperationState(state)).toBe(true);
    }
    expect(isTerminalOperationState('SOMETHING_ELSE')).toBe(false);
  });

  it('compares desired and applied brokers and formats values honestly', () => {
    expect(
      platformDesiredDiffersFromApplied(
        { kafka_brokers: ['a:9092'] },
        { kafka_brokers: ['a:9092'] },
      ),
    ).toBe(false);
    expect(
      platformDesiredDiffersFromApplied(
        { kafka_brokers: ['a:9092', 'b:9092'] },
        { kafka_brokers: ['a:9092'] },
      ),
    ).toBe(true);
    expect(platformDesiredDiffersFromApplied(null, null)).toBe(false);
    expect(
      platformDesiredDiffersFromApplied({ kafka_brokers: [] }, null),
    ).toBe(true);
    expect(getSettingsPathValue({ ndpi: { tls_max_blocks: 4 } }, 'ndpi.tls_max_blocks')).toBe(4);
    expect(getSettingsPathValue({ ndpi: null }, 'ndpi.tls_max_blocks')).toBeUndefined();
    expect(booleanText(false)).toBe('否');
    expect(booleanText(true)).toBe('是');
    expect(booleanText(null)).toBe('未知');
    expect(formatSettingsValue(null)).toBe('未知');
    expect(formatSettingsValue(0)).toBe('0');
    expect(formatSettingsValue(false)).toBe('否');
    expect(formatSettingsValue('')).toBe('未知');
    expect(formatSettingsValue(['a', 'b'])).toBe('a、b');
    expect(formatSettingsValue([])).toBe('空');
    expect(
      formatSettingsValue(operationErrorFixture({ code: 'E', message: 'm' })),
    ).toBe('未知');
  });
});
