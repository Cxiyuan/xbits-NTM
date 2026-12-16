import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  appliedConfigFixture,
  capabilitiesFixture,
  captureSnapshotFixture,
  desiredConfigFixture,
  feedListFixture,
  feedStatusFixture,
} from '../test-utils/apiFixtures';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  settingsSnapshotFixture,
  settingsSummaryFixture,
} from '../test-utils/settingsFixtures';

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

const SHELL_HASH = `sha256:${'0'.repeat(64)}`;

function shellRoutes(overrides: Record<string, Response> = {}) {
  const applied = {
    ...appliedConfigFixture({ appliedRevision: 1, desiredRevision: 1 }),
    desired_hash: SHELL_HASH,
    applied_hash: SHELL_HASH,
  };
  const desired = {
    ...desiredConfigFixture({ desiredRevision: 1, appliedRevision: 1 }),
    desired_hash: SHELL_HASH,
    applied_hash: SHELL_HASH,
  };
  return {
    '/v1/capture': jsonResponse(
      200,
      captureSnapshotFixture({
        serviceState: 'RUNNING',
        ready: true,
        captureState: 'RUNNING',
        lastError: null,
      }),
    ),
    '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
    '/v1/config/applied': jsonResponse(200, applied),
    '/v1/config/desired': jsonResponse(200, desired),
    ...overrides,
  };
}

describe('AppShell grouped navigation and topbar', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('renders the grouped 216px shell menu and active route highlight', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/filters': jsonResponse(200, { items: [] }),
    });
    const { router } = renderApp('/filters');

    expect(screen.getByText('探针控制台')).toBeVisible();
    const menu = screen.getByRole('menu');
    expect(menu).toBeVisible();
    for (const group of ['运行', '采集', '录制与引擎', '诊断', '系统']) {
      expect(
        screen.getByText(group, { selector: '.arco-menu-group-title span' }),
      ).toBeVisible();
    }
    expect(screen.getByRole('link', { name: '总览' })).toHaveAttribute('href', '/');
    expect(screen.getByRole('link', { name: '采集' })).toHaveAttribute('href', '/capture');
    expect(screen.getByRole('link', { name: '过滤器' })).toHaveAttribute('href', '/filters');
    expect(screen.getByRole('link', { name: '临时录制' })).toHaveAttribute('href', '/recordings');
    expect(screen.getByRole('link', { name: '引擎与 Feed' })).toHaveAttribute('href', '/feeds');
    expect(screen.getByRole('link', { name: '指标诊断' })).toHaveAttribute('href', '/metrics');
    expect(screen.getByRole('link', { name: '诊断日志' })).toHaveAttribute('href', '/logs');
    expect(screen.getByRole('link', { name: '系统设置' })).toHaveAttribute('href', '/settings');
    expect(screen.getByRole('link', { name: '过滤器' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(screen.getByRole('link', { name: '总览' })).not.toHaveAttribute('aria-current');
    expect(screen.getByTestId('shell-page-title')).toHaveTextContent('过滤器');

    expect(router.state.location.pathname).toBe('/filters');
  });

  it('routes /logs to the diagnostic logs page and highlights the menu entry', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/logs': jsonResponse(200, { items: [], next_since_seq: null }),
    });
    renderApp('/logs');
    expect(screen.getByRole('heading', { name: '诊断日志' })).toBeVisible();
    expect(screen.getByRole('link', { name: '诊断日志' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(screen.getByTestId('shell-page-title')).toHaveTextContent('诊断日志');
    await waitFor(() => {
      expect(
        vi.mocked(fetch).mock.calls.some(([input]) =>
          String(input).startsWith('/v1/logs'),
        ),
      ).toBe(true);
    });
  });

  it.each(['DEGRADED', 'FAILED'] as const)(
    'shows %s service state as a first-class topbar badge',
    async (state) => {
      stubApi({
        ...shellRoutes(),
        '/v1/capture': jsonResponse(
          200,
          captureSnapshotFixture({
            serviceState: state,
            ready: false,
            captureState: state,
            lastError: 'service degraded',
          }),
        ),
      });
      renderApp('/capture');

      await waitFor(() => {
        expect(screen.getByTestId('shell-service-state')).toHaveTextContent(state);
      });
      const badge = screen
        .getByTestId('shell-service-state')
        .querySelector('.state-badge');
      expect(badge).toHaveAttribute('data-severity', 'critical');
      expect(badge).toHaveAttribute('data-state', state);
    },
  );

  it('shows the config-pending badge for revision or hash mismatch and links to /capture', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        {
          ...appliedConfigFixture({ appliedRevision: 2, desiredRevision: 3 }),
          applied_hash: SHELL_HASH,
          desired_hash: `sha256:${'1'.repeat(64)}`,
        },
      ),
      '/v1/config/desired': jsonResponse(
        200,
        {
          ...desiredConfigFixture({ desiredRevision: 3, appliedRevision: 2 }),
          applied_hash: SHELL_HASH,
          desired_hash: `sha256:${'1'.repeat(64)}`,
        },
      ),
    });
    const { router } = renderApp('/capture');

    const badge = await screen.findByTestId('config-pending-badge');
    expect(badge).toHaveTextContent('配置待应用');
    expect(badge).toHaveAttribute('href', '/capture');
    fireEvent.click(badge);
    await waitFor(() => expect(router.state.location.pathname).toBe('/capture'));
  });

  it('shows the config-pending badge when revisions match but hashes differ, and hides it when both match', async () => {
    const hashA = `sha256:${'a'.repeat(64)}`;
    const hashB = `sha256:${'b'.repeat(64)}`;
    stubApi({
      ...shellRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...appliedConfigFixture({ appliedRevision: 2, desiredRevision: 2 }),
        desired_hash: hashA,
        applied_hash: hashA,
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desiredConfigFixture({ desiredRevision: 2, appliedRevision: 2 }),
        desired_hash: hashA,
        applied_hash: hashA,
      }),
    });
    renderApp('/capture');
    await waitFor(() => {
      expect(screen.getByTestId('shell-service-state')).toHaveTextContent('RUNNING');
    });
    expect(screen.queryByTestId('config-pending-badge')).not.toBeInTheDocument();

    vi.unstubAllGlobals();
    stubApi({
      ...shellRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...appliedConfigFixture({ appliedRevision: 2, desiredRevision: 2 }),
        desired_hash: hashB,
        applied_hash: hashA,
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desiredConfigFixture({ desiredRevision: 2, appliedRevision: 2 }),
        desired_hash: hashB,
        applied_hash: hashA,
      }),
    });
    renderApp('/capture');
    expect(await screen.findByTestId('config-pending-badge')).toHaveTextContent(
      '配置待应用',
    );
  });

  it('shows the config-pending badge when either config response reports a pending revision', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...appliedConfigFixture({ appliedRevision: 2, desiredRevision: 3 }),
        desired_hash: SHELL_HASH,
        applied_hash: SHELL_HASH,
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desiredConfigFixture({ desiredRevision: 2, appliedRevision: 2 }),
        desired_hash: SHELL_HASH,
        applied_hash: SHELL_HASH,
      }),
    });
    renderApp('/capture');
    expect(await screen.findByTestId('config-pending-badge')).toHaveTextContent(
      '配置待应用',
    );
  });

  it('renders identity, role and logout that deletes the session and redirects to login', async () => {
    const deleteCalls: RequestInit[] = [];
    stubApi({
      ...shellRoutes(),
      'DELETE /v1/ui/session': ({ init }) => {
        deleteCalls.push(init ?? {});
        return new Response(null, { status: 204 });
      },
    });
    const { router } = renderApp('/capture');

    await screen.findByTestId('shell-service-state');
    expect(screen.getByTestId('principal-name')).toHaveTextContent('Operator One');
    expect(screen.getByTestId('principal-role')).toHaveTextContent('operator');
    fireEvent.click(screen.getByRole('button', { name: /退出登录/ }));

    await waitFor(() => expect(router.state.location.pathname).toBe('/login'));
    expect(sessionStore.getSnapshot().status).toBe('anonymous');
    expect(deleteCalls).toHaveLength(1);
    expect(new Headers(deleteCalls[0]?.headers).get('X-CSRF-Token')).toBe(
      SESSION_TEST_DOUBLE.csrf_token,
    );
    expect(await screen.findByRole('heading', { name: '登录探针控制台' })).toBeVisible();
  });

  it('shows one global STALE bar with last success time, retains page data, and hides it on recovery', async () => {
    const responses = [
      jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata', state: 'READY' })]),
      ),
      errorResponse(503, 'SERVICE_UNAVAILABLE', 'feeds unavailable'),
      jsonResponse(
        200,
        feedListFixture([feedStatusFixture({ feed_id: 'suricata', state: 'DEGRADED' })]),
      ),
    ];
    stubApi({
      ...shellRoutes(),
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
      expect(document.querySelector('[data-row-key="suricata"]')).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['feeds'] });

    const stale = await screen.findByTestId('global-stale');
    expect(stale).toBeVisible();
    expect(stale).toHaveTextContent(/数据过期 · 最后成功 \d{2}:\d{2}:\d{2}/);
    expect(screen.getAllByTestId('stale-banner')).toHaveLength(1);
    expect(document.querySelector('[data-row-key="suricata"]')).not.toBeNull();
    expect(screen.getByText('READY', { selector: '.state-badge' })).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['feeds'] });
    await waitFor(() => {
      expect(screen.queryByTestId('global-stale')).not.toBeInTheDocument();
    });
    expect(
      screen.getByText('DEGRADED', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
  });
});


describe('topbar settings badge and /settings navigation', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows a distinct settings badge for READY pending/restart/failed summaries and navigates to /settings', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/settings/summary': jsonResponse(
        200,
        settingsSummaryFixture({
          store_state: 'READY',
          apply_state: 'PENDING',
          pending_sections: ['capture'],
          pending_restart_sections: ['capture'],
          failed_sections: ['platform'],
        }),
      ),
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
    });
    const { router } = renderApp('/capture');

    const badge = await screen.findByTestId('settings-pending-badge');
    expect(badge).toHaveTextContent('系统设置待处理');
    expect(badge).toHaveAttribute('href', '/settings');
    expect(badge).not.toBe(screen.queryByTestId('config-pending-badge'));
    expect(screen.queryByTestId('config-pending-badge')).not.toBeInTheDocument();

    fireEvent.click(badge);
    await waitFor(() => expect(router.state.location.pathname).toBe('/settings'));
    expect(await screen.findByRole('heading', { name: '系统设置' })).toBeVisible();
  });

  it.each([
    ['empty lists', settingsSummaryFixture()],
    [
      'UNINITIALIZED store even with stale sections',
      settingsSummaryFixture({
        store_state: 'UNINITIALIZED',
        apply_state: 'UNKNOWN',
        pending_sections: ['capture'],
        pending_restart_sections: ['recording'],
        failed_sections: ['platform'],
      }),
    ],
  ])('hides the settings badge for %s', async (_label, summary) => {
    stubApi({
      ...shellRoutes(),
      '/v1/settings/summary': jsonResponse(200, summary),
    });
    renderApp('/capture');
    await waitFor(() => {
      expect(
        vi.mocked(fetch).mock.calls.some(([input]) =>
          String(input) === '/v1/settings/summary',
        ),
      ).toBe(true);
    });
    expect(screen.queryByTestId('settings-pending-badge')).not.toBeInTheDocument();
  });

  it.each([
    ['404 not found', errorResponse(404, 'NOT_FOUND', 'no summary')],
    ['503 unavailable', errorResponse(503, 'settings_store_unavailable', 'store down')],
  ])('hides the settings badge silently on %s without shell noise', async (_label, response) => {
    stubApi({
      ...shellRoutes(),
      '/v1/settings/summary': response,
    });
    renderApp('/capture');
    await waitFor(() => {
      expect(
        vi.mocked(fetch).mock.calls.some(([input]) =>
          String(input) === '/v1/settings/summary',
        ),
      ).toBe(true);
    });
    expect(screen.queryByTestId('settings-pending-badge')).not.toBeInTheDocument();
    expect(screen.queryByTestId('global-stale')).not.toBeInTheDocument();
    expect(screen.queryByText(/settings_store_unavailable|no summary/)).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps the existing config-pending badge unchanged and independent of the settings badge', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...appliedConfigFixture({ appliedRevision: 2, desiredRevision: 3 }),
        desired_hash: SHELL_HASH,
        applied_hash: SHELL_HASH,
      }),
      '/v1/settings/summary': jsonResponse(200, settingsSummaryFixture()),
    });
    renderApp('/capture');
    const configBadge = await screen.findByTestId('config-pending-badge');
    expect(configBadge).toHaveTextContent('配置待应用');
    expect(configBadge).toHaveAttribute('href', '/capture');
    expect(screen.queryByTestId('settings-pending-badge')).not.toBeInTheDocument();
  });

  it('does not fetch or show the settings badge without settings:read', async () => {
    sessionStore.setSession({
      ...SESSION_TEST_DOUBLE,
      principal: {
        ...SESSION_TEST_DOUBLE.principal,
        role: 'operator',
        permissions: [],
      },
    });
    stubApi({
      ...shellRoutes(),
      '/v1/settings/summary': jsonResponse(
        200,
        settingsSummaryFixture({ pending_sections: ['capture'] }),
      ),
    });
    renderApp('/capture');
    await waitFor(() => {
      expect(screen.getByTestId('shell-service-state')).toHaveTextContent('RUNNING');
    });
    expect(
      vi.mocked(fetch).mock.calls.some(([input]) =>
        String(input) === '/v1/settings/summary',
      ),
    ).toBe(false);
    expect(screen.queryByTestId('settings-pending-badge')).not.toBeInTheDocument();
  });

  it('never marks the summary query as a global polling query', async () => {
    stubApi({
      ...shellRoutes(),
      '/v1/settings/summary': jsonResponse(
        200,
        settingsSummaryFixture({ pending_sections: ['capture'] }),
      ),
    });
    const { queryClient } = renderApp('/capture');
    await screen.findByTestId('settings-pending-badge');
    const summaryQueries = queryClient
      .getQueryCache()
      .findAll({ queryKey: ['settings', 'summary'] });
    expect(summaryQueries.length).toBeGreaterThan(0);
    for (const query of summaryQueries) {
      expect(query.meta?.polling).not.toBe(true);
    }
  });
});
