import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { feedListFixture, feedStatusFixture } from '../test-utils/apiFixtures';
import type { FeedStatus } from '../api/types';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  FEED_COLUMNS,
  FEED_TABLE_SCROLL,
  FEED_TABLE_WIDTH,
} from './FeedsPage';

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

function rowFor(feedId: string): HTMLElement {
  // Virtualized Arco tables render rows as divs (no <tr> in the body) and
  // expose the caller's row key on every row.
  const row = document.querySelector<HTMLElement>(
    `[data-row-key="${feedId}"]`,
  );
  if (row === null) {
    throw new Error(`row for ${feedId} is missing`);
  }
  return row;
}

describe('FeedsPage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('defines explicit widths and pins feed_id without enabling row selection', () => {
    expect(FEED_COLUMNS.every((column) => column.width !== undefined)).toBe(true);
    expect(FEED_COLUMNS[0]).toMatchObject({
      key: 'feed_id',
      fixed: 'left',
      width: 150,
    });
    expect(FEED_TABLE_SCROLL.x).toBe(FEED_TABLE_WIDTH);
    expect(FEED_TABLE_WIDTH).toBeGreaterThan(0);
  });

  it('renders every FeedState with the right severity and keeps unknown values unknown', async () => {
    const states = [
      ['CONFIGURED', 'warning'],
      ['STARTING', 'warning'],
      ['READY', 'normal'],
      ['DEGRADED', 'critical'],
      ['FAILED', 'critical'],
      ['STOPPED', 'warning'],
    ] as const;
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([
          ...states.map(([state]) =>
            feedStatusFixture({ feed_id: `feed-${state}`, state }),
          ),
          feedStatusFixture({
            feed_id: 'feed-unknown',
            state: 'HIBERNATING' as FeedStatus['state'],
          }),
        ]),
      ),
    });
    renderApp('/feeds');

    await screen.findByText('feed-CONFIGURED');
    for (const [state, severity] of states) {
      const badge = within(rowFor(`feed-${state}`)).getByText(state, {
        selector: '.state-badge',
      });
      expect(badge).toHaveAttribute('data-severity', severity);
      expect(badge).toHaveAttribute('data-state', state);
    }

    const unknownRow = rowFor('feed-unknown');
    const unknownBadge = within(unknownRow).getByText('未知', {
      selector: '.state-badge',
    });
    expect(unknownBadge).toHaveAttribute('data-severity', 'critical');
    expect(unknownBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(within(unknownRow).queryByText('HIBERNATING')).not.toBeInTheDocument();
    const attention = screen.getByTestId('feed-attention');
    expect(attention).toHaveTextContent('feed-DEGRADED');
    expect(attention).toHaveTextContent('feed-FAILED');
    expect(attention).toHaveTextContent('feed-unknown（未知）');
    expect(attention).not.toHaveTextContent('feed-READY');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  });

  it('renders frozen as healthy and flags all four fanout conflicts with occupant ids', async () => {
    const conflictFeed = (
      feedId: string,
      fanoutStatus: FeedStatus['fanout_status'],
    ) =>
      feedStatusFixture({
        feed_id: feedId,
        fanout_status: fanoutStatus,
        configured_fanout_id: 7,
        fanout_id: 9,
        failure: {
          code: 'FANOUT_CONFLICT',
          message: 'fanout id conflict',
          conflicts: ['occupant-a', 'occupant-b'],
        },
      });
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([
          feedStatusFixture({ feed_id: 'healthy', fanout_status: 'frozen' }),
          conflictFeed('missing-feed', 'missing'),
          conflictFeed('duplicate-feed', 'duplicate'),
          conflictFeed('invalid-feed', 'invalid'),
          conflictFeed('in-use-feed', 'in_use'),
          feedStatusFixture({
            feed_id: 'unknown-fanout',
            fanout_status: 'rebinding' as FeedStatus['fanout_status'],
          }),
        ]),
      ),
    });
    renderApp('/feeds');

    await screen.findByText('healthy');
    const healthyBadge = within(rowFor('healthy')).getByText('frozen', {
      selector: '.state-badge',
    });
    expect(healthyBadge).toHaveAttribute('data-severity', 'normal');

    for (const feedId of [
      'missing-feed',
      'duplicate-feed',
      'invalid-feed',
      'in-use-feed',
    ]) {
      const row = rowFor(feedId);
      const status = feedId.replace('-feed', '').replace('-', '_');
      const badge = within(row).getByText(status, { selector: '.state-badge' });
      expect(badge).toHaveAttribute('data-severity', 'critical');
      const detail = within(row).getByTestId(`fanout-detail-${feedId}`);
      expect(detail).toHaveTextContent('占用者：occupant-a、occupant-b');
      expect(detail).toHaveTextContent('配置');
      expect(detail).toHaveTextContent('7');
      expect(detail).toHaveTextContent('当前');
      expect(detail).toHaveTextContent('9');
    }

    const unknownRow = rowFor('unknown-fanout');
    const unknownBadge = within(unknownRow).getByText('未知', {
      selector: '.state-badge',
    });
    expect(unknownBadge).toHaveAttribute('data-severity', 'critical');
    expect(within(unknownRow).queryByText('rebinding')).not.toBeInTheDocument();
    expect(within(unknownRow).queryByTestId(/fanout-detail/)).not.toBeInTheDocument();
  });

  it('distinguishes unknown counters from observed zeros', async () => {
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([
          feedStatusFixture({
            feed_id: 'unknown-counts',
            queue_depth: null as unknown as number,
            queue_capacity: null as unknown as number,
            drops: null as unknown as number,
            restart_count: null as unknown as number,
            gap_count: null as unknown as number,
            last_packet_at: null as unknown as string,
            configured_fanout_id: null,
            fanout_id: null,
          }),
          feedStatusFixture({
            feed_id: 'zero-counts',
            queue_depth: 0,
            queue_capacity: 0,
            drops: 0,
            restart_count: 0,
            gap_count: 0,
          }),
        ]),
      ),
    });
    renderApp('/feeds');

    await screen.findByText('unknown-counts');
    const unknownRow = rowFor('unknown-counts');
    expect(within(unknownRow).getAllByText('未知').length).toBeGreaterThanOrEqual(8);
    expect(within(unknownRow).queryByText('0')).not.toBeInTheDocument();

    const zeroRow = rowFor('zero-counts');
    expect(within(zeroRow).getAllByText('0').length).toBeGreaterThanOrEqual(5);
    expect(within(zeroRow).queryByText('未知')).not.toBeInTheDocument();
  });

  it('keeps the last data visible through a failed poll and recovers after STALE', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(
          200,
          feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
        ),
      )
      .mockResolvedValueOnce(
        errorResponse(503, 'SERVICE_UNAVAILABLE', 'feeds unavailable'),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          200,
          feedListFixture([
            feedStatusFixture({ feed_id: 'suricata', state: 'DEGRADED' }),
          ]),
        ),
      );
    vi.stubGlobal('fetch', fetchMock);
    const { queryClient } = renderApp('/feeds');

    await waitFor(() => {
      expect(
        document.querySelector('[data-row-key="suricata"]'),
      ).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['feeds'] });

    expect(await screen.findByText(/数据可能已过期/)).toBeVisible();
    expect(screen.getByText(/最后成功刷新/)).toBeVisible();
    expect(rowFor('suricata')).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['feeds'] });
    await waitFor(() => {
      expect(screen.queryByText(/数据可能已过期/)).not.toBeInTheDocument();
    });
    expect(
      within(rowFor('suricata')).getByText('DEGRADED', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
  });
});
