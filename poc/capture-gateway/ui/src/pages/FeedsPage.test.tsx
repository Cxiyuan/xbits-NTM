import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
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
    expect(FEED_COLUMNS.find((column) => column.key === 'actions')).toMatchObject({
      title: '操作',
      fixed: 'right',
      width: 100,
    });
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
    const responses = [
      jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
      ),
      errorResponse(503, 'SERVICE_UNAVAILABLE', 'feeds unavailable'),
      jsonResponse(
        200,
        feedListFixture([
          feedStatusFixture({ feed_id: 'suricata', state: 'DEGRADED' }),
        ]),
      ),
    ];
    stubApi({
      '/v1/feeds': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/feeds request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/feeds');

    await waitFor(() => {
      expect(
        document.querySelector('[data-row-key="suricata"]'),
      ).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['feeds'] });

    expect(await screen.findByText(/数据过期 · 最后成功/)).toBeVisible();
    expect(screen.getAllByText(/最后成功/).length).toBeGreaterThan(0);
    expect(rowFor('suricata')).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['feeds'] });
    await waitFor(() => {
      expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
    });
    expect(
      within(rowFor('suricata')).getByText('DEGRADED', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
  });

  it('renders feed.last_error when failure is absent and 无 when both are absent', async () => {
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([
          feedStatusFixture({
            feed_id: 'ndpi',
            state: 'STOPPED',
            failure: null,
            last_error: 'interface offline: link down',
          }),
          feedStatusFixture({
            feed_id: 'suricata',
            failure: null,
            last_error: null as unknown as string,
          }),
          feedStatusFixture({
            feed_id: 'zeek',
            failure: {
              code: 'FANOUT_CONFLICT',
              message: 'fanout id conflict',
              conflicts: [],
            },
            last_error: 'should not shadow structured failure',
          }),
        ]),
      ),
    });
    renderApp('/feeds');

    await screen.findByText('ndpi');
    const ndpiRow = rowFor('ndpi');
    expect(within(ndpiRow).getByText('interface offline: link down')).toBeVisible();
    expect(within(ndpiRow).queryByText('无')).not.toBeInTheDocument();

    const suricataRow = rowFor('suricata');
    expect(within(suricataRow).getByText('无')).toBeVisible();

    const zeekRow = rowFor('zeek');
    expect(zeekRow).toHaveTextContent('FANOUT_CONFLICT');
    expect(zeekRow).toHaveTextContent('fanout id conflict');
    expect(zeekRow).not.toHaveTextContent('should not shadow structured failure');
  });
});

function writeErrorEnvelope(
  status: number,
  code: string,
  message: string,
  requestId: string,
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: requestId,
      timestamp: '2026-12-14T10:00:00Z',
    },
  });
}

function feedGetCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === '/v1/feeds' && (init?.method ?? 'GET') === 'GET',
    );
}

function postRestartCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input).includes('/restart') && init?.method === 'POST',
    );
}

async function openRestartPopconfirm(feedId: string): Promise<HTMLElement> {
  fireEvent.click(screen.getByTestId(`restart-feed-${feedId}`));
  const title = await screen.findByText(`重启 ${feedId}？`);
  const container = title.closest('.arco-popconfirm');
  if (!(container instanceof HTMLElement)) {
    throw new Error('popconfirm container is missing');
  }
  return container;
}

function confirmPopconfirm(container: HTMLElement): void {
  fireEvent.click(
    within(container).getByRole('button', { name: /重\s*启/ }),
  );
}

describe('FeedsPage restart action', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('confirms, POSTs encoded restart without If-Match and CSRF with key, applies 202 and refreshes', async () => {
    const feedId = 'feed/a b';
    const initial = feedStatusFixture({ feed_id: feedId, state: 'READY', restart_count: 0 });
    const accepted = feedStatusFixture({
      feed_id: feedId,
      state: 'STARTING',
      restart_count: 1,
    });
    let listCalls = 0;
    stubApi({
      '/v1/feeds': () => {
        listCalls += 1;
        return jsonResponse(
          200,
          feedListFixture([listCalls === 1 ? initial : accepted]),
        );
      },
      [`POST /v1/feeds/${encodeURIComponent(feedId)}/restart`]: jsonResponse(202, accepted),
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor(feedId)).toBeVisible();
    });

    const popconfirm = await openRestartPopconfirm(feedId);
    expect(popconfirm).toHaveTextContent(`重启 ${feedId}？`);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '取消' })).toBeVisible();
    });
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    await screen.findByText(`已受理重启 ${feedId}`);
    const posts = postRestartCalls();
    expect(posts).toHaveLength(1);
    const [url, init] = posts[0] as [string, RequestInit];
    expect(url).toBe(`/v1/feeds/${encodeURIComponent(feedId)}/restart`);
    const headers = new Headers(init.headers);
    expect(headers.get('Idempotency-Key')).toBeTruthy();
    expect(headers.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(headers.get('If-Match')).toBeNull();
    expect(init.body).toBeUndefined();

    await waitFor(() => {
      expect(within(rowFor(feedId)).getByText('STARTING', { selector: '.state-badge' })).toBeVisible();
    });
    await waitFor(() => expect(listCalls).toBeGreaterThanOrEqual(2));
  });

  it('maps 409 to 重启已在进行中 and refreshes the feed list', async () => {
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
      ),
      'POST /v1/feeds/suricata/restart': errorResponse(
        409,
        'restart_in_progress',
        'restart already running',
      ),
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor('suricata')).toBeVisible();
    });
    expect(feedGetCalls()).toHaveLength(1);

    const popconfirm = await openRestartPopconfirm('suricata');
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    const banner = await screen.findByTestId('feed-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'conflict');
    expect(banner).toHaveTextContent('重启已在进行中');
    expect(banner).toHaveTextContent('restart_in_progress');
    expect(banner).toHaveTextContent('restart already running');
    expect(banner).toHaveTextContent('test-request');
    await waitFor(() => expect(feedGetCalls().length).toBeGreaterThanOrEqual(2));
    expect(postRestartCalls()).toHaveLength(1);
  });

  it('maps 404 to a refreshed resource state and refreshes the list', async () => {
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
      ),
      'POST /v1/feeds/suricata/restart': errorResponse(
        404,
        'feed_not_found',
        'feed disappeared',
      ),
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor('suricata')).toBeVisible();
    });

    const popconfirm = await openRestartPopconfirm('suricata');
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    const banner = await screen.findByTestId('feed-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'not_found');
    expect(banner).toHaveTextContent('资源不存在，已刷新');
    expect(banner).toHaveTextContent('feed_not_found');
    expect(banner).toHaveTextContent('test-request');
    await waitFor(() => expect(feedGetCalls().length).toBeGreaterThanOrEqual(2));
  });

  it('shows 501 as a neutral capability not implemented state, not an error or retry', async () => {
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
      ),
      'POST /v1/feeds/suricata/restart': errorResponse(
        501,
        'not_implemented',
        'feed restart is not implemented in P0',
      ),
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor('suricata')).toBeVisible();
    });

    const popconfirm = await openRestartPopconfirm('suricata');
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    const banner = await screen.findByTestId('feed-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'capability_unavailable');
    expect(banner).not.toHaveAttribute('role');
    expect(within(banner).getByTestId('capability-unavailable')).toHaveTextContent(
      '能力未实现',
    );
    expect(banner).toHaveTextContent('重启 Feed');
    expect(banner).toHaveTextContent('not_implemented');
    expect(banner).toHaveTextContent('test-request');
    expect(within(banner).queryByRole('button', { name: /重\s*试/ })).not.toBeInTheDocument();
    expect(postRestartCalls()).toHaveLength(1);
    expect(feedGetCalls()).toHaveLength(1);
  });

  it('retains the same key for a 503 retry and completes after acceptance', async () => {
    const initial = feedStatusFixture({ feed_id: 'suricata', state: 'READY' });
    const accepted = feedStatusFixture({
      feed_id: 'suricata',
      state: 'STARTING',
      restart_count: 2,
    });
    let feedAttempts = 0;
    let restartAttempts = 0;
    stubApi({
      '/v1/feeds': () => {
        feedAttempts += 1;
        return jsonResponse(
          200,
          feedListFixture([feedAttempts === 1 ? initial : accepted]),
        );
      },
      'POST /v1/feeds/suricata/restart': () => {
        restartAttempts += 1;
        if (restartAttempts === 1) {
          return writeErrorEnvelope(
            503,
            'SERVICE_UNAVAILABLE',
            'restart service unavailable',
            'req-restart-503',
          );
        }
        return jsonResponse(202, accepted);
      },
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor('suricata')).toBeVisible();
    });

    const popconfirm = await openRestartPopconfirm('suricata');
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    const banner = await screen.findByTestId('feed-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(banner).toHaveTextContent('req-restart-503');
    expect(postRestartCalls()).toHaveLength(1);

    const firstHeaders = new Headers(
      (postRestartCalls()[0] as [string, RequestInit])[1].headers,
    );
    const firstKey = firstHeaders.get('Idempotency-Key');
    expect(firstKey).toBeTruthy();

    fireEvent.click(within(banner).getByRole('button', { name: /重\s*试/ }));
    await screen.findByText('已受理重启 suricata');
    const posts = postRestartCalls();
    expect(posts).toHaveLength(2);
    const secondHeaders = new Headers(
      (posts[1] as [string, RequestInit])[1].headers,
    );
    expect(secondHeaders.get('Idempotency-Key')).toBe(firstKey);
    expect(String(posts[1]?.[0])).toBe('/v1/feeds/suricata/restart');
    await waitFor(() => {
      expect(within(rowFor('suricata')).getByText('STARTING', { selector: '.state-badge' })).toBeVisible();
    });
  });

  it('retains the same key when retrying after a network failure', async () => {
    let restartAttempts = 0;
    stubApi({
      '/v1/feeds': jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata' })]),
      ),
      'POST /v1/feeds/suricata/restart': () => {
        restartAttempts += 1;
        if (restartAttempts === 1) {
          throw new TypeError('fetch failed');
        }
        return jsonResponse(
          202,
          feedStatusFixture({ feed_id: 'suricata', state: 'STARTING' }),
        );
      },
    });
    renderApp('/feeds');
    await waitFor(() => {
      expect(rowFor('suricata')).toBeVisible();
    });

    const popconfirm = await openRestartPopconfirm('suricata');
    await act(async () => {
      confirmPopconfirm(popconfirm);
    });

    const banner = await screen.findByTestId('feed-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('NETWORK_ERROR');
    expect(banner).toHaveTextContent('未知');
    const firstKey = new Headers(
      (postRestartCalls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');

    fireEvent.click(within(banner).getByRole('button', { name: /重\s*试/ }));
    await screen.findByText('已受理重启 suricata');
    const secondKey = new Headers(
      (postRestartCalls()[1] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(secondKey).toBe(firstKey);
  });
});
