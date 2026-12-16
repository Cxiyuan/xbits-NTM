import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  appliedConfigFixture,
  capabilitiesFixture,
  captureSnapshotFixture,
  desiredConfigFixture,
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

function okCaptureRoutes(): Record<string, Response> {
  return {
    '/v1/capture': jsonResponse(200, captureSnapshotFixture()),
    '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
    '/v1/config/applied': jsonResponse(200, appliedConfigFixture()),
    '/v1/config/desired': jsonResponse(200, desiredConfigFixture()),
  };
}

describe('CapturePage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('renders source availability and capability gaps with the API reason', async () => {
    stubApi(okCaptureRoutes());
    renderApp('/capture');

    expect(await screen.findByText('af_packet')).toBeVisible();
    expect(screen.getByText('不可用')).toBeVisible();
    expect(screen.getByText('AF_PACKET requires CAP_NET_RAW')).toBeVisible();

    expect(screen.getByText('跨引擎 fanout')).toBeVisible();
    expect(
      screen.getByText('每个引擎使用独立 socket，不能跨引擎共享。'),
    ).toBeVisible();
    expect(screen.getByText('外部原始 BPF')).toBeVisible();
    const recordingPlaceholder = screen
      .getAllByTestId('capability-unavailable')
      .find((element) => element.textContent?.includes('录制写入器尚未实现'));
    expect(recordingPlaceholder).toBeDefined();
    expect(recordingPlaceholder).toHaveTextContent('临时录制');
    expect(recordingPlaceholder).not.toHaveTextContent('recorder writer not built');
    expect(screen.getAllByText('recorder writer not built').length).toBeGreaterThan(0);

    expect(screen.getByText('in_use')).toHaveAttribute('data-severity', 'critical');
    expect(
      screen.getAllByText('PENDING', { selector: '.state-badge' }).length,
    ).toBeGreaterThan(0);
  });

  it('renders applied revision_error and desired last_error, and shows 无 for null reasons', async () => {
    const applied = appliedConfigFixture();
    const desired = desiredConfigFixture();
    stubApi({
      ...okCaptureRoutes(),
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
    renderApp('/capture');

    await waitFor(() => {
      expect(screen.getByTestId('capture-applied-revision-error')).toHaveTextContent(
        'apply_failed: fanout rebind failed',
      );
    });
    await waitFor(() => {
      expect(screen.getByTestId('capture-desired-last-error')).toHaveTextContent(
        'validation_failed: desired revision rejected',
      );
    });
  });

  it('shows 无 for null applied revision_error and desired last_error', async () => {
    const applied = appliedConfigFixture();
    const desired = desiredConfigFixture();
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(200, {
        ...applied,
        revision_error: null,
      }),
      '/v1/config/desired': jsonResponse(200, {
        ...desired,
        last_error: null,
      }),
    });
    renderApp('/capture');

    await waitFor(() => {
      expect(screen.getByTestId('capture-applied-revision-error')).toHaveTextContent('无');
    });
    await waitFor(() => {
      expect(screen.getByTestId('capture-desired-last-error')).toHaveTextContent('无');
    });
    expect(screen.getByTestId('capture-applied-revision-error')).not.toHaveTextContent('未知');
    expect(screen.getByTestId('capture-desired-last-error')).not.toHaveTextContent('未知');
  });

  it('renders null feed values as unknown, never as zero', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ fanoutId: null }),
      ),
    });
    renderApp('/capture');

    const feedCell = (await screen.findAllByText('suricata'))[0];
    const row = feedCell?.closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getAllByText('未知').length).toBeGreaterThan(0);
    expect(within(row as HTMLElement).queryByText('0')).not.toBeInTheDocument();
  });

  it('renders capture, revision and fanout state badges at first level', async () => {
    const applied = appliedConfigFixture();
    stubApi({
      ...okCaptureRoutes(),
      '/v1/capture': jsonResponse(
        200,
        captureSnapshotFixture({ captureState: 'DEGRADED' }),
      ),
      '/v1/config/applied': jsonResponse(200, {
        ...applied,
        revision_state: 'FAILED',
        feeds: [
          {
            ...applied.feeds[0],
            fanout_status: 'invalid',
          },
        ],
      }),
    });
    renderApp('/capture');

    const degradedBadge = (await screen.findAllByText('DEGRADED', { selector: '.state-badge' }))[0];
    expect(degradedBadge).toHaveAttribute('data-severity', 'critical');
    expect(
      screen.getByText('FAILED', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
    expect(screen.getAllByText('PENDING', { selector: '.state-badge' }).length).toBeGreaterThan(0);
    expect(
      await screen.findByText('invalid', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
  });

  it('shows desired content and marks a newer desired revision as 待应用', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ appliedRevision: 1, desiredRevision: 2 }),
      ),
      '/v1/config/desired': jsonResponse(
        200,
        desiredConfigFixture({ desiredRevision: 2, appliedRevision: 1 }),
      ),
    });
    renderApp('/capture');

    const state = await screen.findByTestId('desired-config-state');
    await waitFor(() =>
      expect(state.textContent).toContain('待应用（目标 revision 尚未生效）'),
    );
    expect(state.textContent).toContain('PENDING');

    const content = await screen.findByTestId('desired-config-content');
    expect(content.textContent).toContain('"fanout_profile": "real"');
    expect(content.textContent).toContain('suricata');
  });

  it('shows matching desired and applied revisions as applied', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ appliedRevision: 3, desiredRevision: 3 }),
      ),
      '/v1/config/desired': jsonResponse(
        200,
        desiredConfigFixture({ desiredRevision: 3, appliedRevision: 3 }),
      ),
    });
    renderApp('/capture');

    const state = await screen.findByTestId('desired-config-state');
    await waitFor(() => expect(state.textContent).toContain('APPLIED'));
    expect(state.textContent).not.toContain('待应用');
  });

  it('labels a legacy 8p applied profile and a lower effective profile', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ requestedProfile: '16p', effectiveProfile: '8p' }),
      ),
    });
    renderApp('/capture');

    const comparison = await screen.findByTestId('applied-profile-comparison');
    await waitFor(() =>
      expect(comparison.textContent).toContain('effective 8p 低于 requested 16p'),
    );
    expect(screen.getAllByText(/非当前支持（legacy 8p）/)).toHaveLength(1);
    expect(screen.getByText('8p')).toBeVisible();
  });

  it('renders recorder_unavailable as 能力不可用 with 录制未实现（P1）, not a red failure', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/capture/capabilities': jsonResponse(
        200,
        capabilitiesFixture({ recordingReason: 'recorder_unavailable' }),
      ),
    });
    renderApp('/capture');

    expect(await screen.findByText('录制未实现（P1）')).toBeVisible();
    expect(screen.getAllByText('能力不可用').length).toBeGreaterThan(0);
    expect(screen.getAllByText('临时录制').length).toBeGreaterThan(0);
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();
  });

  it('renders a 501 capabilities response as capability unavailable, not a red failure', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/capture/capabilities': errorResponse(
        501,
        'NOT_IMPLEMENTED',
        'capabilities not implemented',
      ),
    });
    renderApp('/capture');

    expect(await screen.findByText('ring overflow')).toBeVisible();
    expect((await screen.findAllByText('能力不可用')).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/NOT_IMPLEMENTED: capabilities not implemented/).length)
      .toBeGreaterThan(0);
    expect(document.querySelector('.query-error')).toBeNull();
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();
  });

  it('shows auto and 16p as raw read-only values with no mutation controls', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/applied': jsonResponse(
        200,
        appliedConfigFixture({ requestedProfile: 'auto' as never, effectiveProfile: '16p' }),
      ),
    });
    renderApp('/capture');

    const comparison = await screen.findByTestId('applied-profile-comparison');
    await waitFor(() =>
      expect(comparison.textContent).toContain('requested auto / effective 16p'),
    );
    expect(screen.getByText('auto')).toBeVisible();
    expect(screen.getAllByText('16p').length).toBeGreaterThan(0);
    expect(screen.queryByText(/非当前支持/)).not.toBeInTheDocument();
    expect(document.querySelectorAll('form, input, select, textarea')).toHaveLength(0);
    expect(screen.queryByRole('button', { name: /提交|保存|应用|发起|重启|取消/ }))
      .not.toBeInTheDocument();
    for (const [, init] of vi.mocked(fetch).mock.calls) {
      expect(init?.method).toBe('GET');
    }
  });

  it('isolates a failing capabilities source while capture and config stay visible', async () => {
    stubApi({
      ...okCaptureRoutes(),
      '/v1/capture/capabilities': errorResponse(
        503,
        'SERVICE_UNAVAILABLE',
        'capabilities unavailable',
      ),
    });
    renderApp('/capture');

    expect(await screen.findByText('ring overflow')).toBeVisible();
    expect(screen.getByText('启动时间')).toBeVisible();
    expect(screen.getByText('config_revision')).toBeVisible();
    expect(await screen.findByTestId('desired-config-content')).toBeVisible();
    expect(
      (await screen.findAllByText(/SERVICE_UNAVAILABLE: capabilities unavailable/)).length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText(/服务不可用/).length).toBeGreaterThan(0);
    expect(screen.getByText('能力边界')).toBeVisible();
  });

  it('labels missing desired content instead of inventing a value', async () => {
    const desired = desiredConfigFixture();
    const withoutContent = {
      schema_version: desired.schema_version,
      desired_revision: desired.desired_revision,
      applied_revision: desired.applied_revision,
      desired_hash: desired.desired_hash,
      applied_hash: desired.applied_hash,
      revision_state: desired.revision_state,
      updated_at: desired.updated_at,
    };
    stubApi({
      ...okCaptureRoutes(),
      '/v1/config/desired': jsonResponse(200, withoutContent),
    });
    renderApp('/capture');

    expect(await screen.findByText('本快照未包含目标配置内容。')).toBeVisible();
  });
});
