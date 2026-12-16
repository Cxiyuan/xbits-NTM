import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  appliedConfigFixture,
  captureSnapshotFixture,
  desiredConfigFixture,
  feedListFixture,
  metricsFixture,
  recordingListFixture,
  uiOverviewFixture,
} from '../test-utils/apiFixtures';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';

// Keep failing sources from entering the production 5/10/30/60 s retry ladder;
// the section isolation tests assert the first settled error state.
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

function okOverviewRoutes(): Record<string, Response> {
  return {
    '/v1/capture': jsonResponse(200, captureSnapshotFixture()),
    '/v1/metrics': jsonResponse(200, metricsFixture()),
    '/v1/feeds': jsonResponse(200, feedListFixture()),
    '/v1/recordings': jsonResponse(200, recordingListFixture()),
    '/v1/config/applied': jsonResponse(200, appliedConfigFixture()),
    '/v1/config/desired': jsonResponse(200, desiredConfigFixture()),
  };
}

describe('OverviewPage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('renders null as unknown, never as zero, and keeps critical states visible', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': jsonResponse(
        200,
        metricsFixture({
          resourceCurrent: null,
          resourceState: 'UNKNOWN',
          ringDrops: null,
          feedQueueDrops: null,
          recorderDrops: null,
          continuity: 'UNKNOWN',
          clockState: 'UNSYNCED',
        }),
      ),
    });
    renderApp('/');

    const degraded = await screen.findAllByText('DEGRADED');
    expect(degraded[0]).toBeVisible();
    expect(degraded[0]?.closest('[role="tooltip"]')).toBeNull();

    expect(await screen.findByText('abcdef0')).toBeInTheDocument();
    expect(screen.getByText('abcdef0123456789')).toBeInTheDocument();

    const row = await screen.findByText('memory_bytes');
    const tableRow = row.closest('tr');
    expect(tableRow).not.toBeNull();
    expect(within(tableRow as HTMLElement).getAllByText('未知').length).toBeGreaterThan(0);
    expect(within(tableRow as HTMLElement).queryByText('0')).not.toBeInTheDocument();

    for (const label of [
      'capture.ring_drops',
      'capture.feed_queue_drops',
      'capture.recorder_drops',
    ]) {
      const cell = screen.getByText(label).closest('div');
      expect(cell).not.toBeNull();
      expect(within(cell as HTMLElement).getByText('未知')).toBeInTheDocument();
    }
    expect(screen.queryByText('非零丢包')).not.toBeInTheDocument();
    expect(await screen.findByText('UNSYNCED')).toBeVisible();
  });

  it('renders an observed zero as zero, not as unknown', async () => {
    stubApi(okOverviewRoutes());
    renderApp('/');

    const row = await screen.findByText('memory_bytes');
    const tableRow = row.closest('tr');
    expect(tableRow).not.toBeNull();
    expect(within(tableRow as HTMLElement).getByText('0 B')).toBeInTheDocument();
    expect(within(tableRow as HTMLElement).getByText('0.0%')).toBeInTheDocument();
    expect(within(tableRow as HTMLElement).queryByText('未知')).not.toBeInTheDocument();
    expect(screen.getByText('NORMAL')).toHaveAttribute('data-severity', 'normal');
    expect(screen.getByText('SYNCED')).toHaveAttribute('data-severity', 'normal');
  });

  it('renders every page-level state badge, including active recording states', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/capture': jsonResponse(
        200,
        captureSnapshotFixture({
          serviceState: 'FAILED',
          captureState: 'DEGRADED',
          source: 'disabled',
        }),
      ),
      '/v1/metrics': jsonResponse(
        200,
        metricsFixture({ continuity: 'GAPS_DETECTED', clockState: 'UNSYNCED' }),
      ),
    });
    renderApp('/');

    const failedBadge = (await screen.findAllByText('FAILED', { selector: '.state-badge' }))[0];
    expect(failedBadge).toHaveAttribute('data-severity', 'critical');
    const degradedBadge = screen.getAllByText('DEGRADED', { selector: '.state-badge' })[0];
    expect(degradedBadge).toHaveAttribute('data-severity', 'critical');
    expect(await screen.findByText('GAPS_DETECTED')).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(await screen.findByText('UNSYNCED')).toHaveAttribute('data-severity', 'critical');
    expect(screen.getByText('已禁用')).toBeVisible();
    expect(screen.getByText('（disabled）')).toBeVisible();

    const feedSection = screen.getByText('Feed 计数').closest('section');
    expect(feedSection).not.toBeNull();
    expect(
      within(feedSection as HTMLElement).getAllByText('READY').length,
    ).toBeGreaterThan(0);
    expect(
      within(feedSection as HTMLElement).getAllByText('DEGRADED').length,
    ).toBeGreaterThan(0);
    expect(
      within(feedSection as HTMLElement).getAllByText('FAILED').length,
    ).toBeGreaterThan(0);
    expect(within(feedSection as HTMLElement).getAllByText('1')).toHaveLength(3);

    expect((await screen.findAllByText('rec-arming')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('rec-active').length).toBeGreaterThan(0);
    expect(screen.getAllByText('rec-finalizing').length).toBeGreaterThan(0);
    expect(screen.queryAllByText('rec-completed')).toHaveLength(0);
    for (const state of ['ARMING', 'ACTIVE', 'FINALIZING']) {
      expect(screen.getAllByText(state)[0]).toBeVisible();
    }
  });

  it('labels disabled and mock capture sources explicitly', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/capture': jsonResponse(200, captureSnapshotFixture({ source: 'mock' })),
    });
    renderApp('/');
    expect(await screen.findByText('模拟源')).toBeVisible();
    expect(screen.getByText('（mock）')).toBeVisible();
  });

  it('marks a lower effective profile and labels legacy 8p without rewriting it', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/capture': jsonResponse(
        200,
        captureSnapshotFixture({ requestedProfile: '16p', effectiveProfile: '8p' }),
      ),
    });
    renderApp('/');

    const comparison = await screen.findByTestId('profile-comparison');
    await waitFor(() => expect(comparison.textContent).toContain('不一致'));
    expect(comparison.textContent).toContain('effective 8p 低于 requested 16p');
    expect(screen.getAllByText(/非当前支持（legacy 8p）/)).toHaveLength(1);
    expect(screen.getByText('8p')).toBeVisible();
  });

  it('keeps legacy 8p visible even when requested and effective agree', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/capture': jsonResponse(
        200,
        captureSnapshotFixture({ requestedProfile: '8p', effectiveProfile: '8p' }),
      ),
    });
    renderApp('/');

    const comparison = await screen.findByTestId('profile-comparison');
    await waitFor(() => expect(comparison.textContent).toContain('一致'));
    expect(screen.getAllByText(/非当前支持（legacy 8p）/)).toHaveLength(2);
  });

  it('keeps the session and shows an inline alert on 403 without redirecting to login', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': errorResponse(403, 'CSRF_INVALID', 'csrf token rejected'),
    });
    renderApp('/');

    expect(await screen.findByText('服务状态')).toBeVisible();
    expect((await screen.findAllByText(/CSRF_INVALID: csrf token rejected/)).length)
      .toBeGreaterThan(0);
    expect(screen.getAllByText(/test-request/).length).toBeGreaterThan(0);
    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(screen.queryByText('登录探针控制台')).not.toBeInTheDocument();
  });

  it('shows auto and 16p profiles as raw read-only values with no legacy rewrite', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/capture': jsonResponse(
        200,
        captureSnapshotFixture({ requestedProfile: 'auto' as never, effectiveProfile: '16p' }),
      ),
    });
    renderApp('/');

    const comparison = await screen.findByTestId('profile-comparison');
    await waitFor(() =>
      expect(comparison.textContent).toContain('requested auto / effective 16p'),
    );
    expect(screen.getByText('auto')).toBeVisible();
    expect(screen.getAllByText('16p').length).toBeGreaterThan(0);
    expect(screen.queryByText(/非当前支持/)).not.toBeInTheDocument();
    for (const [, init] of vi.mocked(fetch).mock.calls) {
      expect(init?.method).toBe('GET');
    }
  });

  it('shows pending config revisions as 待应用, not as applied', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': jsonResponse(
        200,
        metricsFixture({ desiredRevision: 2, appliedRevision: 1 }),
      ),
    });
    renderApp('/');

    const state = await screen.findByTestId('config-revision-state');
    await waitFor(() => expect(state.textContent).toContain('待应用'));
    expect(state.textContent).toContain('PENDING');
    expect(state.textContent).not.toContain('APPLIED');
  });

  it('shows matching config revisions as applied', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': jsonResponse(
        200,
        metricsFixture({ desiredRevision: 3, appliedRevision: 3 }),
      ),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ appliedRevision: 3, desiredRevision: 3 }),
      ),
      '/v1/config/desired': jsonResponse(
        200,
        desiredConfigFixture({ desiredRevision: 3, appliedRevision: 3 }),
      ),
    });
    renderApp('/');

    const state = await screen.findByTestId('config-revision-state');
    await waitFor(() => expect(state.textContent).toContain('APPLIED'));
    expect(state.textContent).not.toContain('待应用');
  });

  it('isolates a failing metrics and clock source while the rest stays visible', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': errorResponse(503, 'SERVICE_UNAVAILABLE', 'metrics unavailable'),
    });
    renderApp('/');

    expect(await screen.findByText('服务状态')).toBeVisible();
    expect(screen.getByText('Feed 计数')).toBeVisible();
    expect(await screen.findByText('rec-active')).toBeVisible();
    expect(screen.getByText('待应用')).toBeVisible();
    expect((await screen.findAllByText(/SERVICE_UNAVAILABLE: metrics unavailable/)).length)
      .toBeGreaterThan(0);
    expect(screen.getAllByText(/服务不可用/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/test-request/).length).toBeGreaterThan(0);
    expect((await screen.findAllByText('/v1/metrics')).length).toBeGreaterThan(0);
    expect(screen.getByText('资源水位')).toBeVisible();
    expect(screen.getByText('时间源')).toBeVisible();
  });

  it('renders server-reported source_errors from /v1/ui/overview with retryable and occurred_at', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/ui/overview': jsonResponse(
        200,
        uiOverviewFixture({
          sourceErrors: [
            {
              code: 'capture_degraded',
              message: 'capture ring allocation is degraded',
              retryable: true,
              occurred_at: '2026-12-15T00:00:00Z',
            },
            {
              code: 'interface_offline',
              message: 'capture source offline: interface eth0 link down',
              retryable: false,
              occurred_at: '2026-12-14T23:59:00Z',
            },
          ],
        }),
      ),
    });
    renderApp('/');

    expect(await screen.findByText('capture_degraded')).toBeVisible();
    expect(screen.getByText('capture ring allocation is degraded')).toBeVisible();
    expect(
      screen.getByText('capture source offline: interface eth0 link down'),
    ).toBeVisible();
    expect(screen.getByText('2026-12-15 00:00:00 UTC')).toBeVisible();
    expect(screen.queryByText('无数据源错误')).not.toBeInTheDocument();
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();
    const row = screen.getByText('capture_degraded').closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText('是')).toBeVisible();
    const offlineRow = screen
      .getByText('interface_offline')
      .closest('tr');
    expect(offlineRow).not.toBeNull();
    expect(within(offlineRow as HTMLElement).getByText('否')).toBeVisible();
  });

  it('shows an overview query error as a source-error row without dropping loaded data', async () => {
    stubApi({
      ...okOverviewRoutes(),
      '/v1/ui/overview': errorResponse(
        503,
        'SERVICE_UNAVAILABLE',
        'overview unavailable',
      ),
    });
    renderApp('/');

    expect(await screen.findByText('服务状态')).toBeVisible();
    const errorSection = screen.getByText('数据源错误').closest('section');
    expect(errorSection).not.toBeNull();
    await waitFor(() => {
      expect(
        within(errorSection as HTMLElement).getByText('/v1/ui/overview'),
      ).toBeVisible();
    });
    expect(
      within(errorSection as HTMLElement).getByText('SERVICE_UNAVAILABLE'),
    ).toBeVisible();
    expect(within(errorSection as HTMLElement).queryByText('无数据源错误')).not.toBeInTheDocument();
  });

  it('renders config revision_error and last_error values', async () => {
    const applied = appliedConfigFixture();
    const desired = desiredConfigFixture();
    stubApi({
      ...okOverviewRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...applied,
        revision_error: {
          code: 'apply_failed',
          message: 'fanout rebind failed',
          retryable: true,
          occurred_at: '2026-12-15T00:00:00Z',
        },
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desired,
        last_error: {
          code: 'validation_failed',
          message: 'desired revision rejected',
          retryable: false,
          occurred_at: '2026-12-15T00:00:01Z',
        },
      }),
    });
    renderApp('/');

    await waitFor(() => {
      expect(screen.getByTestId('overview-applied-revision-error')).toHaveTextContent(
        'apply_failed: fanout rebind failed',
      );
    });
    await waitFor(() => {
      expect(screen.getByTestId('overview-desired-last-error')).toHaveTextContent(
        'validation_failed: desired revision rejected',
      );
    });
  });

  it('renders null config revision_error and last_error as 无, not 未知', async () => {
    const applied = appliedConfigFixture();
    const desired = desiredConfigFixture();
    stubApi({
      ...okOverviewRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...applied,
        revision_error: null,
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desired,
        last_error: null,
      }),
    });
    renderApp('/');

    await waitFor(() => {
      expect(screen.getByTestId('overview-applied-revision-error')).toHaveTextContent('无');
    });
    await waitFor(() => {
      expect(screen.getByTestId('overview-desired-last-error')).toHaveTextContent('无');
    });
    expect(screen.getByTestId('overview-applied-revision-error')).not.toHaveTextContent('未知');
    expect(screen.getByTestId('overview-desired-last-error')).not.toHaveTextContent('未知');
  });

  it('shows a top-level STALE banner with last successful sample time and row-level STALE badges', async () => {
    const staleResources = metricsFixture().resources.map((sample) => ({
      ...sample,
      sampled_at: '2026-12-15T00:00:00Z',
    }));
    const metrics = {
      ...metricsFixture(),
      generated_at: '2026-12-15T00:02:00Z',
      resources: staleResources,
    };
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': jsonResponse(200, metrics),
      '/v1/ui/overview': jsonResponse(
        200,
        uiOverviewFixture({
          generatedAt: '2026-12-15T00:02:00Z',
          resources: staleResources,
        }),
      ),
    });
    renderApp('/');

    const banner = await screen.findByTestId('overview-stale-banner');
    expect(banner).toHaveTextContent('STALE');
    expect(banner).toHaveTextContent('2026-12-15 00:00:00 UTC');
    expect(screen.queryByTestId('global-stale')).not.toBeInTheDocument();
    expect(
      await screen.findByTestId('resource-stale-memory_bytes:gateway'),
    ).toHaveTextContent('STALE');
  });

  it('does not show a top-level STALE banner for fresh resource samples', async () => {
    const freshResources = metricsFixture().resources;
    stubApi({
      ...okOverviewRoutes(),
      '/v1/metrics': jsonResponse(
        200,
        metricsFixture({ resourceCurrent: 0 }),
      ),
      '/v1/ui/overview': jsonResponse(
        200,
        uiOverviewFixture({
          generatedAt: '2026-12-14T10:00:00Z',
          resources: freshResources,
        }),
      ),
    });
    renderApp('/');

    expect(await screen.findByText('memory_bytes')).toBeVisible();
    expect(screen.queryByTestId('overview-stale-banner')).not.toBeInTheDocument();
    expect(screen.queryByTestId('resource-stale-memory_bytes:gateway')).not.toBeInTheDocument();
  });
});
