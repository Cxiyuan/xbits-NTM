import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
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
  inputValue,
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

function settingsError(
  status: number,
  code: string,
  message: string,
  details?: unknown,
): Response {
  const response = errorResponse(status, code, message, details);
  return response;
}

function drawer(): HTMLElement {
  return screen.getByTestId('settings-drawer-content');
}

describe('SettingsPage writes: platform drawer and connectivity', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('completes bare broker inputs, enforces 1..16 rows, PUTs exact body with key/If-Match/CSRF and starts operation flow', async () => {
    const snapshot = settingsSnapshotFixture();
    stubApi({
      '/v1/settings': jsonResponse(200, snapshot),
      'PUT /v1/settings/platform': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-platform-1',
          category: 'platform',
          state: 'APPLIED',
          requires_restart: false,
          desired_revision: 3,
          changed_fields: ['kafka_brokers'],
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');

    expect(within(drawer()).getByTestId('platform-default-port-hint')).toHaveTextContent(
      '9092',
    );
    expect(within(drawer()).getByText('Kafka 服务地址')).toBeVisible();
    const firstRow = within(drawer()).getByTestId('setting-platform-broker-row-0');
    expect(firstRow).toHaveAttribute('data-settings-field', 'kafka_brokers[0]');
    expect(within(firstRow).getByText('地址 1')).toBeVisible();
    expect(inputValue('setting-kafka_brokers-0')).toBe('kafka-1.example:9092');
    expect(screen.getByTestId('settings-remove-broker-0')).toBeDisabled();

    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-1', 'broker.example');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-2', '2001:db8::1');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-3', '[2001:db8::1]:19092');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-4', 'broker.example:19092');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-5', '10.0.0.2:19092');
    // Add a row and remove it before submit to test row removal.
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-6', 'temporary.example');
    fireEvent.click(screen.getByTestId('settings-remove-broker-6'));

    // Fill up to the 16-broker maximum.
    for (let i = 0; i < 10; i += 1) {
      fireEvent.click(screen.getByTestId('settings-add-broker'));
    }
    expect(screen.getAllByTestId(/^setting-kafka_brokers-/)).toHaveLength(16);
    expect(screen.getByTestId('settings-add-broker')).toBeDisabled();
    // Remove the extra 10 rows back to 6 using the last row each time.
    for (let i = 15; i >= 6; i -= 1) {
      fireEvent.click(screen.getByTestId(`settings-remove-broker-${i}`));
    }

    fireEvent.click(screen.getByTestId('settings-apply'));

    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(1);
    });
    const put = fetchCalls('/v1/settings/platform', 'PUT')[0];
    if (put === undefined) {
      throw new Error('missing platform PUT');
    }
    expect(bodyOf(put)).toEqual({
      kafka_brokers: [
        '10.0.0.1:9092',
        'broker.example:9092',
        '[2001:db8::1]:9092',
        '[2001:db8::1]:19092',
        'broker.example:19092',
        '10.0.0.2:19092',
      ],
    });
    expect(headerOf(put, 'Idempotency-Key')).toBeTruthy();
    expect(headerOf(put, 'If-Match')).toBe('2');
    expect(headerOf(put, 'X-CSRF-Token')).toBe(ADMIN_SESSION.csrf_token);

    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
    expect(screen.queryByTestId('settings-drawer-content')).not.toBeInTheDocument();
    expect(screen.getByTestId('settings-operation-id')).toHaveTextContent(
      'op-platform-1',
    );
    expect(screen.getByTestId('settings-operation-outcome')).toHaveTextContent(
      '已应用',
    );
    // Terminal operation refreshes the authoritative snapshot once and does
    // not enter the operation polling schedule.
    expect(fetchCalls('/v1/settings', 'GET').length).toBeGreaterThanOrEqual(2);
    expect(fetchCalls('/v1/settings/operations/op-platform-1', 'GET')).toHaveLength(0);
  });

  it('runs connectivity test with CSRF only (no Idempotency-Key/If-Match), renders reachable per-endpoint results, never persists or closes', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'POST /v1/settings/platform/connectivity-test': jsonResponse(200, {
        schema_version: 1,
        state: 'REACHABLE',
        checked_at: '2026-12-14T10:02:00Z',
        latency_ms: 18,
        last_error: null,
        results: [
          {
            endpoint: '10.0.0.1:9092',
            state: 'REACHABLE',
            latency_ms: 18,
            last_error: null,
          },
          {
            endpoint: '[2001:db8::1]:9092',
            state: 'REACHABLE',
            latency_ms: 7,
            last_error: null,
          },
        ],
      }),
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-1', '2001:db8::1');

    fireEvent.click(screen.getByTestId('settings-test-connectivity'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform/connectivity-test', 'POST')).toHaveLength(
        1,
      );
    });
    const post = fetchCalls(
      '/v1/settings/platform/connectivity-test',
      'POST',
    )[0];
    if (post === undefined) {
      throw new Error('missing connectivity POST');
    }
    expect(bodyOf(post)).toEqual({
      kafka_brokers: ['10.0.0.1:9092', '[2001:db8::1]:9092'],
    });
    expect(headerOf(post, 'X-CSRF-Token')).toBe(ADMIN_SESSION.csrf_token);
    expect(headerOf(post, 'Idempotency-Key')).toBeNull();
    expect(headerOf(post, 'If-Match')).toBeNull();

    const result = await screen.findByTestId('settings-connectivity-result');
    expect(result).toHaveAttribute('data-state', 'REACHABLE');
    expect(result).toHaveTextContent('REACHABLE');
    expect(result).toHaveTextContent('2026-12-14 10:02:00 UTC');
    expect(screen.getByTestId('connectivity-latency')).toHaveTextContent('18 ms');
    expect(screen.getByTestId('connectivity-last-error')).toHaveTextContent('无');
    expect(screen.getByTestId('connectivity-result-0')).toHaveAttribute(
      'data-endpoint',
      '10.0.0.1:9092',
    );
    expect(screen.getByTestId('connectivity-result-1')).toHaveAttribute(
      'data-endpoint',
      '[2001:db8::1]:9092',
    );
    expect(screen.getByTestId('connectivity-result-1')).toHaveTextContent('7 ms');
    expect(drawer()).toBeVisible();
    expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);

    changeInput('setting-kafka_brokers-0', '10.0.0.2');
    expect(
      screen.queryByTestId('settings-connectivity-result'),
    ).not.toBeInTheDocument();
  });

  it('renders unreachable connectivity with null latency as 未知 and per-endpoint errors without closing', async () => {
    const lastError = {
      code: 'KAFKA_UNREACHABLE',
      message: 'connection refused',
      retryable: true,
      occurred_at: '2026-12-14T10:02:00Z',
    };
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'POST /v1/settings/platform/connectivity-test': jsonResponse(200, {
        schema_version: 1,
        state: 'UNREACHABLE',
        checked_at: '2026-12-14T10:02:00Z',
        latency_ms: null,
        last_error: lastError,
        results: [
          {
            endpoint: 'kafka-1.example:9092',
            state: 'REACHABLE',
            latency_ms: 5,
            last_error: null,
          },
          {
            endpoint: 'kafka-2.example:9092',
            state: 'UNREACHABLE',
            latency_ms: null,
            last_error: lastError,
          },
        ],
      }),
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    fireEvent.click(screen.getByTestId('settings-test-connectivity'));
    const result = await screen.findByTestId('settings-connectivity-result');
    expect(result).toHaveAttribute('data-state', 'UNREACHABLE');
    expect(result.querySelector('.state-badge')).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(screen.getByTestId('connectivity-latency')).toHaveTextContent('未知');
    expect(screen.getByTestId('connectivity-last-error')).toHaveTextContent(
      'KAFKA_UNREACHABLE: connection refused',
    );
    expect(screen.getByTestId('connectivity-result-1')).toHaveAttribute(
      'data-state',
      'UNREACHABLE',
    );
    expect(screen.getByTestId('connectivity-result-1')).toHaveTextContent('未知');
    expect(screen.getByTestId('connectivity-result-1')).toHaveTextContent(
      'KAFKA_UNREACHABLE: connection refused',
    );
    expect(drawer()).toBeVisible();
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
    changeInput('setting-kafka_brokers-0', 'kafka-edited.example');
    expect(
      screen.queryByTestId('settings-connectivity-result'),
    ).not.toBeInTheDocument();
  });

  it.each([
    ['403 settings_write_forbidden', 403, 'settings_write_forbidden', 'forbidden'],
    ['503 connectivity_test_unavailable', 503, 'connectivity_test_unavailable', 'service_unavailable'],
  ])(
    'surfaces connectivity %s without closing or losing input',
    async (_label, status, code, kind) => {
      stubApi({
        '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
        'POST /v1/ui/session/renew': jsonResponse(200, {
          ...ADMIN_SESSION,
          csrf_token: 'csrf-renewed-token',
        }),
        'POST /v1/settings/platform/connectivity-test': settingsError(
          status,
          code,
          'connectivity rejected',
        ),
      });
      renderApp('/settings');
      await openSettingsDrawer('platform');
      changeInput('setting-kafka_brokers-0', '10.0.0.1');
      fireEvent.click(screen.getByTestId('settings-test-connectivity'));
      const error = await screen.findByTestId('settings-connectivity-error');
      expect(error).toHaveAttribute('data-error-kind', kind);
      expect(error).toHaveTextContent(code);
      expect(drawer()).toBeVisible();
      expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
      expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
    },
  );

  it('maps connectivity 422 details to the platform row and keeps input', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'POST /v1/settings/platform/connectivity-test': settingsError(
        422,
        'invalid_settings',
        'kafka_brokers[1] is invalid',
        { category: 'platform', field: 'kafka_brokers[1]' },
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-1', 'bad host');
    fireEvent.click(screen.getByTestId('settings-test-connectivity'));

    const error = await screen.findByTestId('settings-connectivity-error');
    expect(error).toHaveAttribute('data-error-kind', 'validation');
    const details = await screen.findByTestId('settings-validation-details');
    expect(details).toHaveTextContent('平台设置.platform.kafka_brokers[1]'.replace('平台设置.', ''));
    const secondRow = screen.getByTestId('setting-platform-broker-row-1');
    expect(secondRow).toHaveAttribute('data-settings-field', 'kafka_brokers[1]');
    expect(within(secondRow).getByText('地址 2')).toBeVisible();
    expect(within(secondRow).queryByText('kafka_brokers[1]')).not.toBeInTheDocument();
    expect(screen.getByTestId('setting-platform-broker-row-1')).toHaveAttribute(
      'data-validation-error',
      'true',
    );
    expect(inputValue('setting-kafka_brokers-1')).toBe('bad host');
    expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
    expect(drawer()).toBeVisible();
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
  });

  it('maps platform PUT 422 details to indexed row/general field and keeps input', async () => {
    const responses = [
      settingsError(422, 'invalid_settings', 'row 1 invalid', {
        category: 'platform',
        field: 'kafka_brokers[1]',
      }),
      settingsError(422, 'invalid_settings', 'list invalid', {
        category: 'platform',
        field: 'kafka_brokers',
      }),
    ];
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/platform': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra platform PUT');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-add-broker'));
    changeInput('setting-kafka_brokers-1', 'bad host');
    fireEvent.click(screen.getByTestId('settings-apply'));

    await screen.findByTestId('settings-write-error');
    expect(await screen.findByTestId('settings-validation-details')).toHaveTextContent(
      'platform.kafka_brokers[1]',
    );
    expect(screen.getByTestId('setting-platform-broker-row-1')).toHaveAttribute(
      'data-validation-error',
      'true',
    );
    expect(screen.getByTestId('setting-kafka_brokers-0').closest('[data-validation-error]')).toBeNull();
    expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
    expect(inputValue('setting-kafka_brokers-1')).toBe('bad host');
    expect(drawer()).toBeVisible();

    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(2);
    });
    await waitFor(() => {
      expect(screen.getByTestId('settings-validation-details')).toHaveTextContent(
        'platform.kafka_brokers',
      );
    });
    expect(
      drawer().querySelector('[data-settings-field="kafka_brokers"]'),
    ).toHaveAttribute('data-validation-error', 'true');
    expect(screen.getByTestId('setting-platform-broker-row-1')).not.toHaveAttribute(
      'data-validation-error',
    );
    expect(inputValue('setting-kafka_brokers-1')).toBe('bad host');
  });

  it('on 412 refreshes authoritative GET, keeps drawer input, and next explicit apply uses a NEW key and refreshed If-Match', async () => {
    const initial = settingsSnapshotFixture();
    const refreshed = settingsSnapshotFixture({
      platform: {
        ...initial.platform,
        desired_revision: 5,
        desired: { kafka_brokers: ['kafka-server:9092'] },
        applied: { kafka_brokers: ['kafka-server:9092'] },
      },
    });
    const getResponses = [
      jsonResponse(200, initial),
      jsonResponse(200, refreshed),
      jsonResponse(200, refreshed),
    ];
    const putResponses = [
      settingsError(412, 'precondition_failed', 'revision changed'),
      jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-platform-2',
          category: 'platform',
          state: 'APPLIED',
          desired_revision: 6,
          changed_fields: ['kafka_brokers'],
        }),
      ),
    ];
    stubApi({
      '/v1/settings': () => {
        const next = getResponses.shift() ?? jsonResponse(200, refreshed);
        return next;
      },
      'PUT /v1/settings/platform': () => {
        const next = putResponses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra platform PUT');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-apply'));

    const error = await screen.findByTestId('settings-write-error');
    expect(error).toHaveAttribute('data-error-kind', 'precondition_failed');
    expect(drawer()).toBeVisible();
    expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
    await waitFor(() => {
      expect(fetchCalls('/v1/settings', 'GET').length).toBeGreaterThanOrEqual(2);
    });
    const firstPut = fetchCalls('/v1/settings/platform', 'PUT')[0];
    if (firstPut === undefined) {
      throw new Error('missing first PUT');
    }
    const firstKey = headerOf(firstPut, 'Idempotency-Key');
    expect(headerOf(firstPut, 'If-Match')).toBe('2');
    expect(firstKey).toBeTruthy();

    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(2);
    });
    const secondPut = fetchCalls('/v1/settings/platform', 'PUT')[1];
    if (secondPut === undefined) {
      throw new Error('missing second PUT');
    }
    const secondKey = headerOf(secondPut, 'Idempotency-Key');
    expect(secondKey).toBeTruthy();
    expect(secondKey).not.toBe(firstKey);
    expect(headerOf(secondPut, 'If-Match')).toBe('5');
    expect(bodyOf(secondPut)).toEqual({ kafka_brokers: ['10.0.0.1:9092'] });
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
  });

  it.each([
    [409, 'settings_store_uninitialized', 'conflict', '设置存储未初始化，无法写入'],
    [409, 'idempotency_conflict', 'idempotency_conflict', '提交状态异常，请刷新后重试'],
    [403, 'settings_write_forbidden', 'forbidden', '无权限修改系统设置'],
    [503, 'settings_store_unavailable', 'service_unavailable', '设置存储不可用'],
  ])(
    'keeps platform drawer/input on %i %s (%s)',
    async (status, code, kind, title) => {
      stubApi({
        '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
        'POST /v1/ui/session/renew': jsonResponse(200, {
          ...ADMIN_SESSION,
          csrf_token: 'csrf-renewed-token',
        }),
        'PUT /v1/settings/platform': settingsError(status, code, 'error detail'),
      });
      renderApp('/settings');
      await openSettingsDrawer('platform');
      changeInput('setting-kafka_brokers-0', '10.0.0.1');
      fireEvent.click(screen.getByTestId('settings-apply'));
      const error = await screen.findByTestId('settings-write-error');
      expect(error).toHaveAttribute('data-error-kind', kind);
      expect(error).toHaveTextContent(title);
      expect(drawer()).toBeVisible();
      expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
      if (code === 'settings_store_unavailable') {
        expect(within(error).getByRole('button', { name: /重试/ })).toBeVisible();
      }
      expect(fetchCalls('/v1/settings/platform/connectivity-test', 'POST')).toHaveLength(
        0,
      );
    },
  );

  it('shows a FAILED platform_connector_unavailable operation and UNKNOWN health honestly after 202', async () => {
    const connectorError = {
      code: 'platform_connector_unavailable',
      message: 'platform Kafka connector is not available',
      retryable: true,
      occurred_at: '2026-12-14T10:00:02Z',
    };
    const initial = settingsSnapshotFixture();
    const failed = settingsSnapshotFixture({
      summary: {
        ...initial.summary,
        apply_state: 'FAILED',
        pending_sections: [],
        failed_sections: ['platform'],
      },
      platform: {
        ...initial.platform,
        desired_revision: 3,
        applied_revision: 2,
        desired: { kafka_brokers: ['10.0.0.1:9092'] },
        applied: { kafka_brokers: ['kafka-1.example:9092'] },
        apply_state: 'FAILED',
        field_states: [
          {
            field: 'kafka_brokers',
            apply_mode: 'HOT',
            apply_state: 'FAILED',
            last_error: connectorError,
          },
        ],
        last_error: connectorError,
        health: {
          state: 'UNKNOWN',
          checked_at: null,
          latency_ms: null,
          last_error: null,
        },
      },
    });
    let settingsGets = 0;
    stubApi({
      '/v1/settings': () => {
        settingsGets += 1;
        return jsonResponse(200, settingsGets === 1 ? initial : failed);
      },
      'PUT /v1/settings/platform': jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-platform-connector',
          category: 'platform',
          state: 'FAILED',
          requires_restart: false,
          desired_revision: 3,
          changed_fields: ['kafka_brokers'],
          last_error: connectorError,
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('platform');
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-apply'));

    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'FAILED',
      );
    });
    expect(screen.queryByTestId('settings-drawer-content')).not.toBeInTheDocument();
    expect(screen.getByTestId('settings-operation-state')).toHaveTextContent('FAILED');
    expect(screen.getByTestId('settings-operation-last-error')).toHaveTextContent(
      'platform_connector_unavailable: platform Kafka connector is not available',
    );
    const outcome = screen.getByTestId('settings-operation-outcome');
    expect(outcome).toHaveAttribute('data-outcome', 'failed');
    expect(outcome).toHaveTextContent(
      'desired 已保存，未应用：platform Kafka connector is not available',
    );
    expect(screen.getByTestId('settings-operation-changed-fields')).toHaveTextContent(
      'kafka_brokers',
    );
    expect(screen.getByTestId('settings-operation-requires-restart')).toHaveTextContent(
      '否',
    );

    await waitFor(() => {
      expect(screen.getByTestId('platform-apply-state')).toHaveTextContent('FAILED');
    });
    expect(screen.getByTestId('platform-last-error')).toHaveTextContent(
      'platform_connector_unavailable: platform Kafka connector is not available',
    );
    expect(screen.getByTestId('platform-desired-brokers')).toHaveTextContent(
      '10.0.0.1:9092',
    );
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );
    expect(screen.getByTestId('platform-pending-desired')).toHaveTextContent(
      '10.0.0.1:9092',
    );
    expect(screen.getByTestId('field-state-platform-kafka_brokers')).toHaveAttribute(
      'data-apply-state',
      'FAILED',
    );
    expect(screen.getByTestId('field-state-platform-kafka_brokers')).toHaveTextContent(
      'platform_connector_unavailable',
    );
    const healthBadge = screen
      .getByTestId('platform-health-state')
      .querySelector('.state-badge');
    expect(healthBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(healthBadge).toHaveAttribute('data-severity', 'critical');
    expect(healthBadge).not.toHaveClass('state-badge--normal');
    expect(screen.getByTestId('platform-health-latency')).toHaveTextContent('未知');
    expect(settingsGets).toBeGreaterThanOrEqual(2);
  });
});

describe('SettingsPage writes: probe categories', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it.each([
    [
      'capture',
      [
        ['ring_mib', '256'],
        ['warn_percent', '75'],
        ['degrade_percent', '85'],
      ],
      { ring_mib: 256, warn_percent: 75, degrade_percent: 85 },
    ],
    [
      'recording',
      [
        ['default_ttl_seconds', '120'],
        ['max_ttl_seconds', '600'],
        ['default_snaplen', '1500'],
        ['max_artifact_bytes', '1024'],
      ],
      {
        default_ttl_seconds: 120,
        max_ttl_seconds: 600,
        default_snaplen: 1500,
        max_artifact_bytes: 1024,
      },
    ],
    [
      'filters',
      [['max_active_sets', '32']],
      { max_active_sets: 32 },
    ],
    [
      'suppression',
      [
        ['max_entries', '100'],
        ['clock_skew_seconds', '0'],
        ['command_rate_per_second', '50'],
        ['command_rate_burst', '200'],
      ],
      {
        max_entries: 100,
        clock_skew_seconds: 0,
        command_rate_per_second: 50,
        command_rate_burst: 200,
      },
    ],
  ] as const)(
    'PUTs the exact %s desired object with key/If-Match/CSRF',
    async (category, inputs, expectedBody) => {
      const path = `/v1/settings/probe-config/${category}`;
      stubApi({
        '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
        [`PUT ${path}`]: jsonResponse(
          202,
          settingsOperationFixture({
            operation_id: `op-${category}`,
            category,
            state: 'APPLIED',
            desired_revision: 3,
            changed_fields: inputs.map(([field]) => field),
          }),
        ),
      });
      renderApp('/settings');
      await openSettingsDrawer(category);
      for (const [field, value] of inputs) {
        changeInput(`setting-${field}`, value);
      }
      fireEvent.click(screen.getByTestId('settings-apply'));
      await waitFor(() => {
        expect(fetchCalls(path, 'PUT')).toHaveLength(1);
      });
      const put = fetchCalls(path, 'PUT')[0];
      if (put === undefined) {
        throw new Error(`missing PUT for ${category}`);
      }
      expect(bodyOf(put)).toEqual(expectedBody);
      expect(headerOf(put, 'Idempotency-Key')).toBeTruthy();
      expect(headerOf(put, 'If-Match')).toBe('2');
      expect(headerOf(put, 'X-CSRF-Token')).toBe(ADMIN_SESSION.csrf_token);
      await waitFor(() => {
        expect(screen.getByTestId('settings-operation')).toHaveAttribute(
          'data-state',
          'APPLIED',
        );
      });
      expect(screen.queryByTestId('settings-drawer-content')).not.toBeInTheDocument();
    },
  );

  it('PUTs normalization as exactly {ndpi:{...}} and toggles boolean switches', async () => {
    const path = '/v1/settings/probe-config/normalization';
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      [`PUT ${path}`]: jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-normalization',
          category: 'normalization',
          state: 'APPLIED',
          requires_restart: true,
          desired_revision: 3,
          changed_fields: ['ndpi.ja3s_fingerprint_enabled', 'ndpi.tls_max_blocks'],
        }),
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('normalization');
    const ja3s = screen.getByTestId('setting-ndpi.ja3s_fingerprint_enabled');
    expect(ja3s).toHaveAttribute('aria-checked', 'true');
    fireEvent.click(ja3s);
    expect(ja3s).toHaveAttribute('aria-checked', 'false');
    changeInput('setting-ndpi.tls_max_blocks', '64');
    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => {
      expect(fetchCalls(path, 'PUT')).toHaveLength(1);
    });
    const put = fetchCalls(path, 'PUT')[0];
    if (put === undefined) {
      throw new Error('missing normalization PUT');
    }
    expect(bodyOf(put)).toEqual({
      ndpi: {
        ja3s_fingerprint_enabled: false,
        ja4c_fingerprint_enabled: true,
        tls_max_blocks: 64,
      },
    });
    expect(headerOf(put, 'If-Match')).toBe('2');
    expect(headerOf(put, 'Idempotency-Key')).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
  });

  it('on probe 412 refreshes, keeps drawer input and next explicit apply uses refreshed revision + new key', async () => {
    const initial = settingsSnapshotFixture();
    const refreshed = settingsSnapshotFixture({
      capture: {
        ...initial.capture,
        desired_revision: 4,
        desired: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
      },
    });
    let gets = 0;
    const putResponses = [
      settingsError(412, 'precondition_failed', 'revision mismatch'),
      jsonResponse(
        202,
        settingsOperationFixture({
          operation_id: 'op-capture-2',
          category: 'capture',
          state: 'APPLIED',
          desired_revision: 5,
          changed_fields: ['ring_mib', 'warn_percent', 'degrade_percent'],
        }),
      ),
    ];
    stubApi({
      '/v1/settings': () => {
        gets += 1;
        return jsonResponse(200, gets === 1 ? initial : refreshed);
      },
      'PUT /v1/settings/probe-config/capture': () => {
        const next = putResponses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra capture PUT');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-ring_mib', '256');
    changeInput('setting-warn_percent', '75');
    changeInput('setting-degrade_percent', '85');
    fireEvent.click(screen.getByTestId('settings-apply'));

    await screen.findByTestId('settings-write-error');
    expect(drawer()).toBeVisible();
    expect(inputValue('setting-ring_mib')).toBe('256');
    expect(inputValue('setting-warn_percent')).toBe('75');
    expect(inputValue('setting-degrade_percent')).toBe('85');
    await waitFor(() => expect(fetchCalls('/v1/settings', 'GET').length).toBeGreaterThanOrEqual(2));

    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/probe-config/capture', 'PUT')).toHaveLength(2);
    });
    const first = fetchCalls('/v1/settings/probe-config/capture', 'PUT')[0];
    const second = fetchCalls('/v1/settings/probe-config/capture', 'PUT')[1];
    if (first === undefined || second === undefined) {
      throw new Error('missing capture PUT calls');
    }
    expect(headerOf(first, 'If-Match')).toBe('2');
    expect(headerOf(second, 'If-Match')).toBe('4');
    expect(headerOf(second, 'Idempotency-Key')).not.toBe(headerOf(first, 'Idempotency-Key'));
    expect(bodyOf(second)).toEqual({
      ring_mib: 256,
      warn_percent: 75,
      degrade_percent: 85,
    });
    await waitFor(() => {
      expect(screen.getByTestId('settings-operation')).toHaveAttribute(
        'data-state',
        'APPLIED',
      );
    });
  });

  it('maps probe 422 details (degrade_percent, ring_mib, ndpi.tls_max_blocks) to fields and keeps input', async () => {
    const captureResponses = [
      settingsError(422, 'invalid_settings', 'degrade invalid', {
        category: 'capture',
        field: 'degrade_percent',
      }),
      settingsError(422, 'invalid_settings', 'ring invalid', {
        category: 'capture',
        field: 'ring_mib',
      }),
    ];
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/capture': () => {
        const next = captureResponses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra capture PUT');
        }
        return next;
      },
    });
    renderApp('/settings');
    await openSettingsDrawer('capture');
    changeInput('setting-ring_mib', '600');
    changeInput('setting-warn_percent', '99');
    changeInput('setting-degrade_percent', '50');
    fireEvent.click(screen.getByTestId('settings-apply'));
    await screen.findByTestId('settings-write-error');
    expect(await screen.findByTestId('settings-validation-details')).toHaveTextContent(
      'capture.degrade_percent',
    );
    expect(screen.getByTestId('setting-field-degrade_percent')).toHaveAttribute(
      'data-validation-error',
      'true',
    );
    expect(inputValue('setting-ring_mib')).toBe('600');
    expect(inputValue('setting-warn_percent')).toBe('99');
    expect(inputValue('setting-degrade_percent')).toBe('50');

    fireEvent.click(screen.getByTestId('settings-apply'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-validation-details')).toHaveTextContent(
        'capture.ring_mib',
      );
    });
    expect(screen.getByTestId('setting-field-ring_mib')).toHaveAttribute(
      'data-validation-error',
      'true',
    );
    expect(screen.getByTestId('setting-field-degrade_percent')).not.toHaveAttribute(
      'data-validation-error',
    );
    expect(inputValue('setting-ring_mib')).toBe('600');
    expect(drawer()).toBeVisible();
    vi.unstubAllGlobals();

    sessionStore.setSession(ADMIN_SESSION);
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'PUT /v1/settings/probe-config/normalization': settingsError(
        422,
        'invalid_settings',
        'tls blocks invalid',
        { category: 'normalization', field: 'ndpi.tls_max_blocks' },
      ),
    });
    renderApp('/settings');
    await openSettingsDrawer('normalization');
    changeInput('setting-ndpi.tls_max_blocks', '999');
    fireEvent.click(screen.getByTestId('settings-apply'));
    await screen.findByTestId('settings-write-error');
    expect(await screen.findByTestId('settings-validation-details')).toHaveTextContent(
      'normalization.ndpi.tls_max_blocks',
    );
    expect(screen.getByTestId('setting-field-ndpi.tls_max_blocks')).toHaveAttribute(
      'data-validation-error',
      'true',
    );
    expect(inputValue('setting-ndpi.tls_max_blocks')).toBe('999');
  });

  it.each([
    [409, 'settings_store_uninitialized', 'conflict'],
    [403, 'settings_write_forbidden', 'forbidden'],
    [503, 'settings_store_unavailable', 'service_unavailable'],
  ])(
    'keeps probe drawer/input on %i %s',
    async (status, code, kind) => {
      stubApi({
        '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
        'POST /v1/ui/session/renew': jsonResponse(200, {
          ...ADMIN_SESSION,
          csrf_token: 'csrf-renewed-token',
        }),
        'PUT /v1/settings/probe-config/filters': settingsError(
          status,
          code,
          'probe write failed',
        ),
      });
      renderApp('/settings');
      await openSettingsDrawer('filters');
      changeInput('setting-max_active_sets', '32');
      fireEvent.click(screen.getByTestId('settings-apply'));
      const error = await screen.findByTestId('settings-write-error');
      expect(error).toHaveAttribute('data-error-kind', kind);
      expect(drawer()).toBeVisible();
      expect(inputValue('setting-max_active_sets')).toBe('32');
    },
  );
});
