import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { metricsFeedFixture, metricsFixture } from '../test-utils/apiFixtures';
import { jsonResponse, stubApi } from '../test-utils/stubApi';
import type { Metrics } from '../api/types';

import {
  METRICS_FEED_COLUMNS,
  METRICS_FEED_TABLE_SCROLL,
  METRICS_FEED_TABLE_WIDTH,
} from './MetricsPage';

interface PollingModule {
  readonly pollingQueryOptions: (intervalMs: number) => {
    readonly refetchInterval: number;
    readonly refetchIntervalInBackground: false;
    readonly retry: number;
    readonly retryDelay: (failureCount: number) => number;
  };
  readonly [key: string]: unknown;
}

vi.mock('../polling', async (importOriginal) => {
  const actual = await importOriginal<PollingModule>();
  return {
    ...actual,
    pollingQueryOptions: (intervalMs: number) => ({
      ...actual.pollingQueryOptions(intervalMs),
      retry: 0,
    }),
  };
});

function sectionByTitle(title: string): HTMLElement {
  const heading = screen.getByRole('heading', { name: title });
  const section = heading.closest('section');
  if (section === null) {
    throw new Error(`section ${title} is missing`);
  }
  return section;
}

function valueFor(title: string, label: string): HTMLElement {
  const section = sectionByTitle(title);
  const term = within(section).getByText(label);
  const wrapper = term.closest('div');
  const value = wrapper?.querySelector('dd');
  if (!(value instanceof HTMLElement)) {
    throw new Error(`value for ${label} in ${title} is missing`);
  }
  return value;
}

describe('MetricsPage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows snapshot semantics, capture counts, missing_frames, drops, integrity and reconciliation without trends', async () => {
    const base = metricsFixture({ continuity: 'GAPS_DETECTED' });
    const metrics: Metrics = {
      ...base,
      capture: {
        ...base.capture,
        source_total_frames: 128,
        n_sent: 10,
        n_received: 20,
        n_ingested: 19,
        n_written: 18,
        ring_drops: 1,
        feed_queue_drops: 2,
        recorder_drops: 3,
        filtered_out: 128,
        expected_advanced_by_filter: 128,
        missing_frames: 20,
        truncated_by_snaplen: 4,
        malformed_decode: 5,
        missing_seq: 4,
        dup_seq: 5,
        truncated_frames: 6,
        malformed_packets: 7,
        reconciliation: {
          state: 'mismatch',
          unexplained: 4,
          run_state: 'complete',
          counter_reset: false,
        },
      },
      component_drops: { ring: 8, feed: 9, recorder: 10, filter: 11 },
      feeds: [
        metricsFeedFixture({
          feed_id: 'suricata',
          reconciliation: {
            ...metricsFeedFixture({ feed_id: 'suricata' }).reconciliation!,
            state: 'mismatch',
            unexplained: 2,
            counter_reset: true,
          },
        }),
      ],
    };
    stubApi({ '/v1/metrics': jsonResponse(200, metrics) });
    renderApp('/metrics');

    expect(await screen.findByText('snapshot')).toBeVisible();
    expect(valueFor('快照语义', 'generated_at')).toHaveTextContent(
      '2026-12-14 10:00:00 UTC',
    );

    expect(valueFor('采集计数', 'source_total_frames')).toHaveTextContent('128');
    expect(valueFor('采集计数', 'n_sent')).toHaveTextContent('10');
    expect(valueFor('采集计数', 'n_received')).toHaveTextContent('20');
    expect(valueFor('采集计数', 'n_ingested')).toHaveTextContent('19');
    expect(valueFor('采集计数', 'n_written')).toHaveTextContent('18');
    expect(valueFor('采集计数', 'filtered_out')).toHaveTextContent('128');
    expect(valueFor('采集计数', 'expected_advanced_by_filter')).toHaveTextContent('128');
    expect(valueFor('采集计数', 'truncated_by_snaplen')).toHaveTextContent('4');
    expect(valueFor('采集计数', 'malformed_decode')).toHaveTextContent('5');

    expect(valueFor('丢包', 'ring_drops')).toHaveTextContent('1');
    expect(valueFor('丢包', 'feed_queue_drops')).toHaveTextContent('2');
    expect(valueFor('丢包', 'recorder_drops')).toHaveTextContent('3');
    expect(valueFor('丢包', 'component_drops.ring')).toHaveTextContent('8');
    expect(valueFor('丢包', 'component_drops.feed')).toHaveTextContent('9');
    expect(valueFor('丢包', 'component_drops.recorder')).toHaveTextContent('10');
    expect(valueFor('丢包', 'component_drops.filter')).toHaveTextContent('11');

    expect(valueFor('完整性', 'missing_seq')).toHaveTextContent('4');
    expect(valueFor('完整性', 'dup_seq')).toHaveTextContent('5');
    expect(valueFor('完整性', 'missing_frames')).toHaveTextContent('20');
    expect(valueFor('完整性', 'truncated_frames')).toHaveTextContent('6');
    expect(valueFor('完整性', 'malformed_packets')).toHaveTextContent('7');

    expect(screen.getByTestId('reconciliation-state')).toHaveTextContent('mismatch');
    expect(screen.getByTestId('reconciliation-unexplained')).toHaveTextContent('4');
    expect(screen.getByTestId('reconciliation-run-state')).toHaveTextContent('complete');
    expect(screen.getByTestId('reconciliation-counter-reset')).toHaveTextContent('false');
    expect(
      within(screen.getByTestId('reconciliation-counter-reset')).getByText('false'),
    ).toHaveAttribute('data-unknown', 'false');

    const feedRow = document.querySelector<HTMLElement>('[data-row-key="suricata"]');
    expect(feedRow).not.toBeNull();
    expect(within(feedRow as HTMLElement).getByText('mismatch')).toBeVisible();
    expect(within(feedRow as HTMLElement).getAllByText('2').length).toBeGreaterThan(0);
    expect(within(feedRow as HTMLElement).getByText('true')).toBeVisible();

    expect(screen.getByText('GAPS_DETECTED')).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(screen.getByTestId('continuity-attention')).toHaveTextContent(
      'GAPS_DETECTED',
    );
    expect(screen.queryByText(/趋势/)).not.toBeInTheDocument();
  });

  it('renders null as unknown, zero as zero, and UNKNOWN continuity at first level', async () => {
    const base = metricsFixture({ continuity: 'UNKNOWN' });
    const metrics = {
      ...base,
      capture: {
        ...base.capture,
        n_sent: null,
        n_received: 0,
        ring_drops: null,
        feed_queue_drops: 0,
        missing_seq: null,
        dup_seq: 0,
        missing_frames: null,
        truncated_frames: null,
        malformed_packets: 0,
        reconciliation: {
          state: 'unknown',
          unexplained: null,
          run_state: 'complete',
          counter_reset: false,
        },
      },
      component_drops: { ring: null, feed: 0, recorder: null, filter: 0 },
      rule_revision: null,
      desired_config_revision: null,
      applied_config_revision: null,
    } as unknown as Metrics;
    stubApi({ '/v1/metrics': jsonResponse(200, metrics) });
    renderApp('/metrics');

    await screen.findByText('snapshot');
    expect(await screen.findByText('UNKNOWN', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(screen.getByTestId('continuity-attention')).toHaveTextContent('UNKNOWN');

    for (const [section, label] of [
      ['采集计数', 'n_sent'],
      ['丢包', 'ring_drops'],
      ['丢包', 'component_drops.ring'],
      ['完整性', 'missing_seq'],
      ['完整性', 'missing_frames'],
      ['完整性', 'truncated_frames'],
      ['配置版本', 'rule_revision'],
      ['配置版本', 'desired_config_revision'],
      ['配置版本', 'applied_config_revision'],
    ] as const) {
      expect(within(valueFor(section, label)).getByText('未知')).toBeVisible();
    }
    const unexplained = screen.getByTestId('reconciliation-unexplained');
    expect(unexplained).toHaveTextContent('未知');
    expect(within(unexplained).getByText('未知')).toHaveAttribute(
      'data-unknown',
      'true',
    );
    expect(screen.getByTestId('reconciliation-counter-reset')).toHaveTextContent('false');
    expect(
      within(screen.getByTestId('reconciliation-counter-reset')).getByText('false'),
    ).toHaveAttribute('data-unknown', 'false');
    expect(screen.getByTestId('reconciliation-run-state')).toHaveTextContent('complete');

    for (const [section, label] of [
      ['采集计数', 'n_received'],
      ['丢包', 'feed_queue_drops'],
      ['丢包', 'component_drops.feed'],
      ['完整性', 'dup_seq'],
      ['完整性', 'malformed_packets'],
    ] as const) {
      expect(valueFor(section, label)).toHaveTextContent('0');
      expect(within(valueFor(section, label)).queryByText('未知')).not.toBeInTheDocument();
    }
  });

  it('marks a resource sample older than the snapshot as STALE and keeps its sampled_at', async () => {
    const base = metricsFixture();
    const metrics: Metrics = {
      ...base,
      generated_at: '2026-12-14T10:02:00Z',
      resources: [
        {
          kind: 'memory_bytes',
          component: 'gateway',
          current: 512,
          limit: 1024,
          ratio: 0.5,
          state: 'NORMAL',
          sampled_at: '2026-12-14T10:00:00Z',
          source: 'proc',
        },
        {
          kind: 'cpu',
          component: 'gateway',
          current: null,
          limit: null,
          ratio: null,
          state: 'UNKNOWN',
          sampled_at: null,
          source: 'proc',
        },
      ],
    };
    stubApi({ '/v1/metrics': jsonResponse(200, metrics) });
    renderApp('/metrics');

    const memoryRow = (await screen.findByText('memory_bytes')).closest('tr');
    expect(memoryRow).not.toBeNull();
    expect(within(memoryRow as HTMLElement).getByText('512 B')).toBeVisible();
    expect(
      within(memoryRow as HTMLElement).getByText('2026-12-14 10:00:00 UTC'),
    ).toBeVisible();
    expect(
      within(memoryRow as HTMLElement).getByTestId('resource-stale-memory_bytes:gateway'),
    ).toHaveTextContent('STALE');

    const cpuRow = screen.getByText('cpu').closest('tr');
    expect(cpuRow).not.toBeNull();
    expect(within(cpuRow as HTMLElement).getAllByText('未知').length).toBeGreaterThan(0);
    expect(
      within(cpuRow as HTMLElement).queryByTestId('resource-stale-cpu:gateway'),
    ).not.toBeInTheDocument();
  });

  it('renders the per-feed table with explicit widths, a fixed feed_id column and no row selection', async () => {
    const base = metricsFixture();
    const metrics: Metrics = {
      ...base,
      feeds: [
        metricsFeedFixture({ feed_id: 'suricata' }),
        metricsFeedFixture({
          feed_id: 'zeek',
          state: 'DEGRADED',
          n_received: null,
          ring_drops: 2,
          last_packet_at: null,
        }),
        metricsFeedFixture({
          feed_id: 'ndpi',
          state: 'UNRECOGNISED' as Metrics['feeds'][number]['state'],
        }),
      ],
    };
    stubApi({ '/v1/metrics': jsonResponse(200, metrics) });
    renderApp('/metrics');

    await screen.findByText('snapshot');
    const feedRow = (feedId: string): HTMLElement => {
      const row = document.querySelector<HTMLElement>(
        `[data-row-key="${feedId}"]`,
      );
      if (row === null) {
        throw new Error(`feed row ${feedId} is missing`);
      }
      return row;
    };
    await screen.findByText('suricata');
    expect(METRICS_FEED_COLUMNS.every((column) => column.width !== undefined)).toBe(true);
    expect(METRICS_FEED_COLUMNS[0]).toMatchObject({
      key: 'feed_id',
      fixed: 'left',
      width: 150,
    });
    expect(METRICS_FEED_TABLE_SCROLL.x).toBe(METRICS_FEED_TABLE_WIDTH);

    const degraded = feedRow('zeek');
    expect(within(degraded).getByText('DEGRADED')).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(within(degraded).getAllByText('未知').length).toBeGreaterThan(0);

    const unknown = feedRow('ndpi');
    expect(within(unknown).getByText('未知', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(within(unknown).queryByText('UNRECOGNISED')).not.toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  });
});
