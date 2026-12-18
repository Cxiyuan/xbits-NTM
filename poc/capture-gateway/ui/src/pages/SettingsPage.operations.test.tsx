import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { renderApp } from '../test-utils/renderApp';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  settingsSnapshotFixture,
} from '../test-utils/settingsFixtures';
import {
  ADMIN_SESSION,
  bodyOf,
  changeInput,
  fetchCalls,
  headerOf,
  openSettingsDrawer,
  settingsOperationFixture,
} from '../test-utils/settingsTestHelpers';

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

async function flush(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

async function advance(ms: number): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
  await flush();
}

async function settleFake(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
      await Promise.resolve();
      await Promise.resolve();
    });
  }
}

function operationGetCount(operationId = 'op-1'): number {
  return fetchCalls(`/v1/settings/operations/${operationId}`, 'GET').length;
}

describe('SettingsPage operation polling', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    vi.useRealTimers();
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('polls pending operations at 1s, 2s, 5s and stops on terminal state with one settings refresh', async () => {
    const operationResponses = [
      jsonResponse(
        200,
        settingsOperationFixture({
          state: 'APPLYING',
          category: 'capture',
          requires_restart: true,
          changed_fields: ['ring_mib'],
          desired_revision: 3,
        }),
      ),
      jsonResponse(
        200,
        settingsOperationFixture({
          state: 'APPLIED',
          category: 'capture',
          requires_restart: true,
          changed_fields: ['ring_mib'],
          desired_revision: 3,
        }),
      ),
    ];
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-1',
          state: 'PENDING',
          category: 'capture',
          requires_restart: true,
          changed_fields: ['ring_mib'],
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-1': () => {
        const next = operationResponses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra operation poll');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');

    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();

    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'PENDING',
    );
    expect(screen.getByTestId('settings-operation-polling')).toBeVisible();
    expect(screen.getByTestId('settings-operation-requires-restart')).toHaveTextContent(
      '是',
    );
    expect(screen.getByTestId('settings-operation-changed-fields')).toHaveTextContent(
      'ring_mib',
    );
    expect(screen.getByTestId('settings-operation-last-error')).toHaveTextContent('无');
    expect(operationGetCount()).toBe(0);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(1);

    await advance(999);
    expect(operationGetCount()).toBe(0);
    await advance(1);
    expect(operationGetCount()).toBe(1);
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'APPLYING',
    );
    await advance(1999);
    expect(operationGetCount()).toBe(1);
    await advance(1);
    expect(operationGetCount()).toBe(2);
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'APPLIED',
    );
    expect(screen.queryByTestId('settings-operation-polling')).not.toBeInTheDocument();
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);

    await advance(20_000);
    expect(operationGetCount()).toBe(2);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
  });

  it('does not poll when the initial 202 is already terminal but refreshes GET /v1/settings once', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/filters': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-terminal',
          category: 'filters',
          state: 'APPLIED',
          changed_fields: ['max_active_sets'],
          desired_revision: 3,
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('filters');
    changeInput('setting-max_active_sets', '32');

    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'APPLIED',
    );
    expect(screen.getByTestId('settings-operation-outcome')).toHaveTextContent(
      '已应用',
    );
    expect(operationGetCount('op-terminal')).toBe(0);
    expect(
      fetchCalls('/v1/settings/operations/op-terminal', 'GET'),
    ).toHaveLength(0);
    await settleFake();
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
    await advance(20_000);
    expect(
      fetchCalls('/v1/settings/operations/op-terminal', 'GET'),
    ).toHaveLength(0);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
  });

  it('treats AWAITING_RESTART as terminal, stops polling, refreshes once and keeps desired new / applied old PENDING', async () => {
    const initial = settingsSnapshotFixture();
    const restarted = settingsSnapshotFixture({
      capture: {
        ...initial.capture,
        desired_revision: 3,
        applied_revision: 2,
        desired: { ring_mib: 256, warn_percent: 80, degrade_percent: 90 },
        applied: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
        apply_state: 'PENDING',
        field_states: [
          {
            field: 'ring_mib',
            apply_mode: 'RESTART',
            apply_state: 'PENDING',
            last_error: null,
          },
          ...initial.capture.field_states.slice(1),
        ],
      },
    });
    let settingsGets = 0;
    let opGets = 0;
    stubApi({
      '/v1/settings': () => {
        settingsGets += 1;
        return jsonResponse(200, settingsGets === 1 ? initial : restarted);
      },
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-restart',
          category: 'capture',
          state: 'PENDING',
          requires_restart: true,
          changed_fields: ['ring_mib'],
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-restart': () => {
        opGets += 1;
        return jsonResponse(
          200,
          settingsOperationFixture({
            operation_id: 'op-restart',
            category: 'capture',
            state: 'AWAITING_RESTART',
            requires_restart: true,
            changed_fields: ['ring_mib'],
            desired_revision: 3,
          }),
        );
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-ring_mib', '256');

    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    await advance(1000);
    expect(opGets).toBe(1);
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'AWAITING_RESTART',
    );
    expect(screen.queryByTestId('settings-operation-polling')).not.toBeInTheDocument();
    await settleFake();
    expect(settingsGets).toBe(2);
    expect(screen.getByTestId('probe-field-capture-ring_mib-desired')).toHaveTextContent(
      '256',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib-applied')).toHaveTextContent(
      '128',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib')).toHaveAttribute(
      'data-pending',
      'true',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib')).toHaveTextContent(
      '等待重启',
    );
    await advance(20_000);
    expect(opGets).toBe(1);
    expect(settingsGets).toBe(2);
  });

  it('stops polling on SUPERSEDED and refreshes once', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-superseded',
          category: 'capture',
          state: 'PENDING',
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-superseded': jsonResponse(
        200,
        settingsOperationFixture({
          operation_id: 'op-superseded',
          category: 'capture',
          state: 'SUPERSEDED',
          desired_revision: 3,
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '70');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    await advance(1000);
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'SUPERSEDED',
    );
    await settleFake();
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
    await advance(20_000);
    expect(operationGetCount('op-superseded')).toBe(1);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
  });

  it('stops on FAILED, shows last_error/changed_fields, refreshes once and explicit retry uses a new key/current revision', async () => {
    const failedSnapshot = settingsSnapshotFixture({
      capture: {
        ...settingsSnapshotFixture().capture,
        desired_revision: 3,
        applied_revision: 2,
        desired: { ring_mib: 128, warn_percent: 75, degrade_percent: 90 },
        applied: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
        apply_state: 'FAILED',
        field_states: [
          {
            field: 'ring_mib',
            apply_mode: 'RESTART',
            apply_state: 'APPLIED',
            last_error: null,
          },
          {
            field: 'warn_percent',
            apply_mode: 'HOT',
            apply_state: 'FAILED',
            last_error: {
              code: 'APPLY_FAILED',
              message: 'boom',
              retryable: true,
              occurred_at: '2026-12-14T10:00:00Z',
            },
          },
          {
            field: 'degrade_percent',
            apply_mode: 'HOT',
            apply_state: 'APPLIED',
            last_error: null,
          },
        ],
        last_error: {
          code: 'APPLY_FAILED',
          message: 'boom',
          retryable: true,
          occurred_at: '2026-12-14T10:00:00Z',
        },
      },
    });
    let settingsGets = 0;
    let putCount = 0;
    stubApi({
      '/v1/settings': () => {
        settingsGets += 1;
        return jsonResponse(
          200,
          settingsGets === 1 ? settingsSnapshotFixture() : failedSnapshot,
        );
      },
      'PUT /v1/settings/probe-config/capture': () => {
        putCount += 1;
        if (putCount === 1) {
          return jsonResponse(
            202,
            settingsOperationFixture({
              operation_id: 'op-fail',
              category: 'capture',
              state: 'PENDING',
              changed_fields: ['warn_percent'],
              desired_revision: 3,
            }),
          );
        }
        return jsonResponse(
          202,
          settingsOperationFixture({
            operation_id: 'op-retry',
            category: 'capture',
            state: 'APPLIED',
            changed_fields: ['warn_percent'],
            desired_revision: 3,
          }),
        );
      },
      'GET /v1/settings/operations/op-fail': jsonResponse(
        200,
        settingsOperationFixture({
          operation_id: 'op-fail',
          category: 'capture',
          state: 'FAILED',
          changed_fields: ['warn_percent'],
          desired_revision: 3,
          last_error: {
            code: 'APPLY_FAILED',
            message: 'boom',
            retryable: true,
            occurred_at: '2026-12-14T10:00:00Z',
          },
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    await advance(1000);

    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'FAILED',
    );
    expect(screen.getByTestId('settings-operation-last-error')).toHaveTextContent(
      'APPLY_FAILED: boom',
    );
    expect(screen.getByTestId('settings-operation-changed-fields')).toHaveTextContent(
      'warn_percent',
    );
    await settleFake();
    expect(settingsGets).toBe(2);
    expect(screen.getByTestId('probe-field-capture-warn_percent-desired')).toHaveTextContent(
      '75',
    );
    await advance(10_000);
    expect(operationGetCount('op-fail')).toBe(1);
    expect(settingsGets).toBe(2);

    vi.useRealTimers();
    fireEvent.click(screen.getByTestId('edit-settings-capture'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => expect(putCount).toBe(2));
    const puts = fetchCalls('/v1/settings/probe-config/capture', 'PUT');
    const first = puts[0];
    const second = puts[1];
    if (first === undefined || second === undefined) {
      throw new Error('missing retry PUT calls');
    }
    expect(headerOf(second, 'Idempotency-Key')).not.toBe(
      headerOf(first, 'Idempotency-Key'),
    );
    expect(headerOf(second, 'If-Match')).toBe('3');
    expect(bodyOf(second)).toEqual({
      ring_mib: 128,
      warn_percent: 75,
      degrade_percent: 90,
    });
  });

  it('times out at 30s, stops auto-polling, keeps manual refresh that can resolve the operation', async () => {
    const opResponses = [
      ...Array.from({ length: 7 }, () =>
        jsonResponse(
          200,
          settingsOperationFixture({
            operation_id: 'op-timeout',
            category: 'capture',
            state: 'PENDING',
            changed_fields: ['warn_percent'],
            desired_revision: 3,
          }),
        ),
      ),
      jsonResponse(
        200,
        settingsOperationFixture({
          operation_id: 'op-timeout',
          category: 'capture',
          state: 'APPLIED',
          changed_fields: ['warn_percent'],
          desired_revision: 3,
        }),
      ),
    ];
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-timeout',
          category: 'capture',
          state: 'PENDING',
          changed_fields: ['warn_percent'],
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-timeout': () => {
        const next = opResponses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra timeout poll');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();

    await advance(29_000);
    expect(operationGetCount('op-timeout')).toBe(7);
    expect(screen.queryByTestId('settings-operation-timeout')).not.toBeInTheDocument();
    await advance(1000);
    expect(screen.getByTestId('settings-operation-timeout')).toBeVisible();
    expect(screen.queryByTestId('settings-operation-polling')).not.toBeInTheDocument();
    expect(operationGetCount('op-timeout')).toBe(7);
    await settleFake();
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);
    await advance(20_000);
    expect(operationGetCount('op-timeout')).toBe(7);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(2);

    vi.useRealTimers();
    fireEvent.click(screen.getByTestId('settings-operation-refresh'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
    expect(screen.queryByTestId('settings-operation-timeout')).not.toBeInTheDocument();
    expect(screen.getByTestId('settings-operation-refresh')).not.toBeDisabled();
  });

  it('surfaces operation poll errors honestly without fake progress or further auto-polling, with manual refresh', async () => {
    let opCalls = 0;
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-error',
          category: 'capture',
          state: 'PENDING',
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-error': () => {
        opCalls += 1;
        if (opCalls === 1) {
          return errorResponse(
            503,
            'settings_store_unavailable',
            'operation store down',
          );
        }
        return jsonResponse(
          200,
          settingsOperationFixture({
            operation_id: 'op-error',
            category: 'capture',
            state: 'APPLIED',
            desired_revision: 3,
          }),
        );
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    await advance(1000);

    const pollError = screen.getByTestId('settings-operation-poll-error');
    expect(pollError).toBeVisible();
    expect(pollError).toHaveTextContent('settings_store_unavailable');
    expect(pollError).toHaveTextContent('operation store down');
    expect(pollError).toHaveTextContent('test-request');
    expect(screen.getByTestId('settings-operation')).toHaveAttribute(
      'data-state',
      'PENDING',
    );
    expect(screen.queryByTestId('settings-operation-polling')).not.toBeInTheDocument();
    await advance(20_000);
    expect(opCalls).toBe(1);
    expect(fetchCalls('/v1/settings', 'GET')).toHaveLength(1);

    vi.useRealTimers();
    fireEvent.click(screen.getByTestId('settings-operation-refresh'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
    expect(screen.queryByTestId('settings-operation-poll-error')).not.toBeInTheDocument();
    expect(opCalls).toBe(2);
  });

  it('clears a stale operation poll error after manual refresh succeeds while still pending', async () => {
    let opCalls = 0;
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-refresh-pending',
          category: 'capture',
          state: 'PENDING',
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-refresh-pending': () => {
        opCalls += 1;
        if (opCalls === 1) {
          return errorResponse(
            503,
            'settings_store_unavailable',
            'operation store down',
          );
        }
        return jsonResponse(
          200,
          settingsOperationFixture({
            operation_id: 'op-refresh-pending',
            category: 'capture',
            state: 'APPLYING',
            desired_revision: 3,
          }),
        );
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    await advance(1000);
    expect(screen.getByTestId('settings-operation-poll-error')).toBeVisible();

    vi.useRealTimers();
    fireEvent.click(screen.getByTestId('settings-operation-refresh'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLYING',
      );
    });
    expect(screen.queryByTestId('settings-operation-poll-error')).not.toBeInTheDocument();
    expect(opCalls).toBe(2);
  });

  it('cleans up timers and does not poll after unmount', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-unmount',
          category: 'capture',
          state: 'PENDING',
          desired_revision: 3,
        }),
      ),
      'GET /v1/settings/operations/op-unmount': jsonResponse(
        200,
        settingsOperationFixture({
          operation_id: 'op-unmount',
          category: 'capture',
          state: 'PENDING',
          desired_revision: 3,
        }),
      ),
    });
    const view = renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-warn_percent', '75');
    vi.useFakeTimers();
    fireEvent.click(screen.getByTestId('settings-apply'));
    await flush();
    view.unmount();
    await advance(10_000);
    expect(operationGetCount('op-unmount')).toBe(0);
  });
});
