import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  captureStateFixture,
  fieldStateFixture,
  operationErrorFixture,
  platformStateFixture,
  settingsSnapshotFixture,
  uninitializedSettingsSnapshotFixture,
} from '../test-utils/settingsFixtures';
import {
  ADMIN_SESSION,
  bodyOf,
  changeInput,
  fetchCalls,
  headerOf,
  inputValue,
  setAdminSession,
  waitForSettingsLoaded,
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

describe('SettingsPage read-only, system info and uninitialized states', () => {
  beforeEach(() => {
    setAdminSession();
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('renders store/platform/probe tabs with desired vs applied, revisions, metadata, field states and pending markers', async () => {
    const snapshot = settingsSnapshotFixture({
      summary: {
        schema_version: 1,
        generated_at: '2026-12-14T10:00:00Z',
        store_state: 'READY',
        apply_state: 'PENDING',
        pending_sections: ['platform', 'capture'],
        pending_restart_sections: ['capture'],
        failed_sections: [],
      },
      platform: platformStateFixture({
        desired_revision: 5,
        applied_revision: 4,
        source: 'mysql',
        apply_state: 'APPLIED',
        desired: { kafka_brokers: ['kafka-a:9092', 'kafka-b:9092'] },
        applied: { kafka_brokers: ['kafka-a:9092'] },
        field_states: [
          fieldStateFixture('kafka_brokers', 'HOT', 'PENDING'),
        ],
        updated_by: 'admin-9',
        updated_at: '2026-12-14T09:00:00Z',
        applied_at: '2026-12-14T08:00:00Z',
        health: {
          state: 'CONNECTED',
          checked_at: '2026-12-14T10:00:00Z',
          latency_ms: 12,
          last_error: null,
        },
      }),
      capture: captureStateFixture({
        desired_revision: 7,
        applied_revision: 6,
        source: 'environment',
        apply_state: 'APPLIED',
        desired: { ring_mib: 256, warn_percent: 80, degrade_percent: 90 },
        applied: { ring_mib: 128, warn_percent: 80, degrade_percent: 90 },
        field_states: [
          fieldStateFixture('ring_mib', 'RESTART', 'PENDING'),
          fieldStateFixture('warn_percent', 'HOT', 'APPLIED'),
          fieldStateFixture('degrade_percent', 'HOT', 'APPLIED'),
        ],
        updated_by: 'operator-2',
      }),
    });
    stubApi({ '/v1/settings': jsonResponse(200, snapshot) });
    renderApp('/settings');
    await waitForSettingsLoaded();

    expect(screen.getByRole('heading', { name: '系统设置' })).toBeVisible();
    expect(screen.getByRole('heading', { name: '上级对接平台' })).toBeVisible();
    expect(screen.getByRole('heading', { name: '探针配置（MySQL）' })).toBeVisible();
    expect(screen.getByRole('heading', { name: '系统信息' })).toBeVisible();
    expect(screen.getByTestId('settings-store-state')).toHaveTextContent('READY');
    expect(
      screen.getByTestId('settings-store-state').querySelector('.state-badge'),
    ).toHaveAttribute('data-severity', 'normal');
    expect(screen.getByTestId('settings-store-connection')).toHaveTextContent(
      'CONNECTED',
    );
    expect(screen.getByTestId('settings-store-schema-version')).toHaveTextContent('1');
    expect(screen.getByTestId('settings-store-migration-version')).toHaveTextContent('3');
    expect(screen.getByTestId('settings-store-last-error')).toHaveTextContent('无');
    expect(screen.getByTestId('settings-summary-apply-state')).toHaveTextContent(
      'PENDING',
    );

    expect(screen.getByTestId('platform-desired-brokers')).toHaveTextContent(
      'kafka-a:9092、kafka-b:9092',
    );
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-a:9092',
    );
    expect(screen.getByTestId('platform-pending-desired')).toHaveTextContent(
      'kafka-a:9092、kafka-b:9092',
    );
    expect(screen.getByTestId('platform-pending-desired')).toHaveTextContent(
      '待生效',
    );
    expect(screen.getByTestId('platform-desired-revision')).toHaveTextContent('5');
    expect(screen.getByTestId('platform-applied-revision')).toHaveTextContent('4');
    expect(screen.getByTestId('platform-source')).toHaveTextContent('mysql');
    expect(screen.getByTestId('platform-updated-by')).toHaveTextContent('admin-9');
    expect(screen.getByTestId('platform-updated-at')).toHaveTextContent(
      '2026-12-14 09:00:00 UTC',
    );
    expect(screen.getByTestId('platform-applied-at')).toHaveTextContent(
      '2026-12-14 08:00:00 UTC',
    );
    expect(screen.getByTestId('platform-last-error')).toHaveTextContent('无');
    expect(screen.getByTestId('platform-apply-state')).toHaveTextContent('PENDING');
    const platformFieldRow = screen.getByTestId(
      'field-state-platform-kafka_brokers',
    );
    expect(platformFieldRow).toHaveAttribute('data-apply-mode', 'HOT');
    expect(platformFieldRow).toHaveAttribute('data-apply-state', 'PENDING');
    expect(platformFieldRow).toHaveTextContent('kafka_brokers');

    expect(screen.getByTestId('platform-health')).toHaveAttribute(
      'data-state',
      'CONNECTED',
    );
    const healthBadge = screen
      .getByTestId('platform-health-state')
      .querySelector('.state-badge');
    expect(healthBadge).toHaveAttribute('data-severity', 'normal');
    expect(screen.getByTestId('platform-health-checked-at')).toHaveTextContent(
      '2026-12-14 10:00:00 UTC',
    );
    expect(screen.getByTestId('platform-health-latency')).toHaveTextContent(
      '12 ms',
    );
    expect(screen.getByTestId('platform-health-last-error')).toHaveTextContent(
      '无',
    );

    // Capture active by default: category apply_state derives PENDING from the
    // field states even though the fixture's fallback value says APPLIED.
    expect(screen.getByTestId('probe-apply-state-capture')).toHaveTextContent(
      'PENDING',
    );
    expect(screen.getByTestId('probe-desired-revision-capture')).toHaveTextContent(
      '7',
    );
    expect(screen.getByTestId('probe-applied-revision-capture')).toHaveTextContent(
      '6',
    );
    expect(screen.getByTestId('probe-source-capture')).toHaveTextContent(
      'environment',
    );
    expect(screen.getByTestId('probe-updated-by-capture')).toHaveTextContent(
      'operator-2',
    );
    expect(screen.getByTestId('probe-last-error-capture')).toHaveTextContent('无');

    const ringRow = screen.getByTestId('probe-field-capture-ring_mib');
    expect(ringRow).toHaveAttribute('data-pending', 'true');
    expect(ringRow).toHaveAttribute('data-apply-mode', 'RESTART');
    expect(ringRow).toHaveAttribute('data-apply-state', 'PENDING');
    expect(ringRow).toHaveTextContent('待生效');
    expect(ringRow).toHaveTextContent('等待重启');
    expect(screen.getByTestId('probe-field-capture-ring_mib-desired')).toHaveTextContent(
      '256',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib-applied')).toHaveTextContent(
      '128',
    );
    const warnRow = screen.getByTestId('probe-field-capture-warn_percent');
    expect(warnRow).toHaveAttribute('data-pending', 'false');
    expect(warnRow).toHaveTextContent('80');

    for (const category of [
      'recording',
      'filters',
      'suppression',
      'normalization',
    ] as const) {
      fireEvent.click(screen.getByTestId(`settings-tab-${category}`));
      expect(screen.getByTestId(`settings-panel-${category}`)).toBeVisible();
      expect(screen.getByTestId(`probe-values-${category}`)).toBeVisible();
      expect(
        screen.getByTestId(`probe-desired-revision-${category}`),
      ).toHaveTextContent('2');
    }
    expect(screen.getByTestId('probe-field-normalization-ndpi.tls_max_blocks')).toHaveTextContent(
      '0',
    );
    expect(screen.getByTestId('normalization-derived')).toBeVisible();
    expect(screen.getByTestId('normalization-derived-ja4r')).toHaveTextContent(
      'AVAILABLE',
    );
    expect(
      screen.getByTestId('normalization-derived-risk-bitmap-version'),
    ).toHaveTextContent('2026.01');
    expect(screen.getByTestId('normalization-derived-model-version')).toHaveTextContent(
      'v1.2.3',
    );
    expect(screen.getByTestId('normalization-derived-config-sha256')).toHaveTextContent(
      /^sha256:a+$/,
    );
    expect(
      screen.getByTestId('normalization-derived-exporter-config-sha256'),
    ).toHaveTextContent(/^sha256:b+$/);
  });

  it.each([
    ['UNKNOWN', 'critical'],
    ['CONNECTED', 'normal'],
    ['DEGRADED', 'warning'],
    ['DISCONNECTED', 'critical'],
  ] as const)(
    'renders platform health %s with non-green severity %s when not connected',
    async (state, severity) => {
      const snapshot = settingsSnapshotFixture({
        platform: platformStateFixture({
          health: {
            state,
            checked_at: state === 'UNKNOWN' ? null : '2026-12-14T10:00:00Z',
            latency_ms: state === 'UNKNOWN' ? null : 7,
            last_error:
              state === 'UNKNOWN'
                ? null
                : operationErrorFixture({ code: 'KAFKA_DOWN', message: 'down' }),
          },
        }),
      });
      stubApi({ '/v1/settings': jsonResponse(200, snapshot) });
      renderApp('/settings');
      await waitForSettingsLoaded();
      const badge = screen
        .getByTestId('platform-health-state')
        .querySelector('.state-badge');
      expect(badge).toHaveAttribute('data-state', state);
      expect(badge).toHaveAttribute('data-severity', severity);
      if (state === 'UNKNOWN') {
        expect(badge).not.toHaveClass('state-badge--normal');
        expect(screen.getByTestId('platform-health-latency')).toHaveTextContent(
          '未知',
        );
        expect(screen.getByTestId('platform-health-checked-at')).toHaveTextContent(
          '未知',
        );
      }
    },
  );

  it('renders normalization derived nulls as 未知 and keeps derived values outside the edit table', async () => {
    const snapshot = settingsSnapshotFixture({
      normalization: {
        ...settingsSnapshotFixture().normalization,
        derived: {
          ndpi: {
            ja4r: null,
            risk_bitmap_version: null,
            model_version: null,
            config_sha256: null,
            exporter_config_sha256: null,
          },
        },
      },
    });
    stubApi({ '/v1/settings': jsonResponse(200, snapshot) });
    renderApp('/settings');
    await waitForSettingsLoaded();
    fireEvent.click(screen.getByTestId('settings-tab-normalization'));
    const derived = screen.getByTestId('normalization-derived');
    expect(within(derived).getByTestId('normalization-derived-ja4r')).toHaveTextContent(
      '未知',
    );
    expect(
      within(derived).getByTestId('normalization-derived-risk-bitmap-version'),
    ).toHaveTextContent('未知');
    expect(
      within(derived).getByTestId('normalization-derived-model-version'),
    ).toHaveTextContent('未知');
    expect(
      within(derived).getByTestId('normalization-derived-config-sha256'),
    ).toHaveTextContent('未知');
    expect(
      within(derived).getByTestId('normalization-derived-exporter-config-sha256'),
    ).toHaveTextContent('未知');
    expect(derived.querySelector('input')).toBeNull();
  });

  it('renders all read-only system info blocks with honest booleans and unknown nulls', async () => {
    const snapshot = settingsSnapshotFixture();
    stubApi({ '/v1/settings': jsonResponse(200, snapshot) });
    renderApp('/settings');
    await waitForSettingsLoaded();

    const systemInfo = screen.getByTestId('settings-system-info');
    expect(within(systemInfo).queryByRole('button')).toBeNull();
    expect(within(systemInfo).queryByRole('textbox')).toBeNull();

    expect(screen.getByTestId('system-bootstrap-source')).toHaveTextContent('file');
    expect(screen.getByTestId('system-bootstrap-loaded-at')).toHaveTextContent(
      '2026-12-14 10:00:00 UTC',
    );
    expect(
      screen.getByTestId('bootstrap-effective-platform-kafka_brokers'),
    ).toHaveTextContent('bootstrap-kafka:9092');
    expect(
      screen.getByTestId('bootstrap-effective-capture-ring_mib'),
    ).toHaveTextContent('128');

    expect(screen.getByTestId('system-capture-interface')).toHaveTextContent('eth0');
    expect(screen.getByTestId('system-capture-probe-id')).toHaveTextContent(
      'probe-a',
    );
    expect(screen.getByTestId('system-capture-gateway-id')).toHaveTextContent(
      'gw-a',
    );
    expect(screen.getByTestId('system-capture-fanout-profile')).toHaveTextContent(
      '16p',
    );
    const feed = screen.getByTestId('system-capture-feed-0');
    expect(feed).toHaveTextContent('suricata-1');
    expect(feed).toHaveTextContent('suricata');
    expect(feed).toHaveTextContent('eth0');
    expect(feed).toHaveTextContent('1');

    expect(screen.getByTestId('system-engines-suricata')).toHaveTextContent('7.0.8');
    expect(screen.getByTestId('system-engines-zeek')).toHaveTextContent('6.0.4');
    expect(screen.getByTestId('system-engines-ndpi')).toHaveTextContent('4.10');
    expect(screen.getByTestId('system-engines-ndpi-risk-bitmap')).toHaveTextContent(
      '2026.01',
    );
    expect(screen.getByTestId('system-engines-ndpi-model')).toHaveTextContent(
      'v1.2.3',
    );

    expect(screen.getByTestId('system-rules-image-image')).toHaveTextContent(
      'registry.example/rules:1.2.3',
    );
    expect(screen.getByTestId('system-rules-image-version')).toHaveTextContent(
      '1.2.3',
    );
    expect(screen.getByTestId('system-rules-image-digest')).toHaveTextContent(
      /^sha256:a+$/,
    );
    expect(screen.getByTestId('system-rules-image-source-commit')).toHaveTextContent(
      'abcdef0123456789',
    );
    expect(screen.getByTestId('system-rules-image-ruleset-version')).toHaveTextContent(
      '2026.12',
    );
    expect(screen.getByTestId('system-rules-image-ruleset-sha256')).toHaveTextContent(
      /^sha256:b+$/,
    );

    const tls = screen.getByTestId('system-kafka-tls-configured');
    expect(tls).toHaveTextContent('否');
    expect(tls.querySelector('[data-boolean]')).toHaveAttribute(
      'data-boolean',
      'false',
    );
    const sasl = screen.getByTestId('system-kafka-sasl-configured');
    expect(sasl).toHaveTextContent('未知');
    expect(sasl.querySelector('[data-boolean]')).toHaveAttribute(
      'data-boolean',
      'unknown',
    );

    const suppression = screen.getByTestId('system-switch-suppression');
    expect(suppression).toHaveTextContent('否');
    expect(suppression.querySelector('[data-boolean]')).toHaveAttribute(
      'data-boolean',
      'false',
    );
    expect(screen.getByTestId('system-switch-audit')).toHaveTextContent('是');
    expect(
      screen.getByTestId('system-switch-audit').querySelector('[data-boolean]'),
    ).toHaveAttribute('data-boolean', 'true');
    expect(screen.getByTestId('system-switch-capture-attestation')).toHaveTextContent(
      '未知',
    );

    expect(
      screen.getByTestId('system-retention-recording-default-ttl'),
    ).toHaveTextContent('3600');
    expect(screen.getByTestId('system-retention-recording-max-ttl')).toHaveTextContent(
      '86400',
    );
    expect(
      screen.getByTestId('system-retention-pcap-staging-max-bytes'),
    ).toHaveTextContent('1073741824');
    expect(
      screen.getByTestId('system-retention-log-max-retention-seconds'),
    ).toHaveTextContent('604800');
  });

  it('renders feeds null as 未知 and an empty feed list as 空', async () => {
    const base = settingsSnapshotFixture();
    stubApi({
      '/v1/settings': jsonResponse(200, {
        ...base,
        system_info: {
          ...base.system_info,
          capture: { ...base.system_info.capture, feeds: null },
        },
      }),
    });
    const first = renderApp('/settings');
    await waitForSettingsLoaded();
    expect(screen.getByTestId('system-capture-feeds')).toHaveTextContent('未知');
    first.unmount();
    vi.unstubAllGlobals();

    stubApi({
      '/v1/settings': jsonResponse(200, {
        ...base,
        system_info: {
          ...base.system_info,
          capture: { ...base.system_info.capture, feeds: [] },
        },
      }),
    });
    renderApp('/settings');
    await waitForSettingsLoaded();
    expect(screen.getByTestId('system-capture-feeds')).toHaveTextContent('空');
  });

  it('renders UNINITIALIZED honestly with 未配置, admin connectivity test, disabled probe edits, complete UNKNOWN states and read-only bootstrap fallback', async () => {
    const snapshot = uninitializedSettingsSnapshotFixture();
    stubApi({
      '/v1/settings': jsonResponse(200, snapshot),
      'POST /v1/settings/platform/connectivity-test': jsonResponse(200, {
        schema_version: 1,
        state: 'REACHABLE',
        checked_at: '2026-12-14T10:02:00Z',
        latency_ms: 12,
        last_error: null,
        results: [
          {
            endpoint: '10.0.0.1:9092',
            state: 'REACHABLE',
            latency_ms: 12,
            last_error: null,
          },
        ],
      }),
    });
    renderApp('/settings');
    await waitForSettingsLoaded();

    expect(screen.getByTestId('settings-uninitialized')).toHaveTextContent('未配置');
    expect(screen.getByTestId('settings-store-state')).toHaveTextContent(
      'UNINITIALIZED',
    );
    expect(screen.getByTestId('settings-store-schema-version')).toHaveTextContent(
      '未知',
    );
    expect(screen.getByTestId('settings-store-migration-version')).toHaveTextContent(
      '未知',
    );
    expect(screen.getByTestId('settings-store-last-error')).toHaveTextContent('无');
    expect(screen.getByTestId('settings-summary-apply-state')).toHaveTextContent(
      'UNKNOWN',
    );

    expect(screen.getByTestId('platform-desired-brokers')).toHaveTextContent(
      '未配置',
    );
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      '未配置',
    );
    expect(screen.queryByTestId('platform-pending-desired')).not.toBeInTheDocument();
    expect(screen.getByTestId('platform-desired-revision')).toHaveTextContent('未知');
    expect(screen.getByTestId('platform-applied-revision')).toHaveTextContent('未知');
    expect(screen.getByTestId('platform-source')).toHaveTextContent('未知');
    expect(screen.getByTestId('platform-updated-by')).toHaveTextContent('未知');
    expect(screen.getByTestId('platform-updated-at')).toHaveTextContent('未知');
    expect(screen.getByTestId('platform-applied-at')).toHaveTextContent('未知');

    const healthBadge = screen
      .getByTestId('platform-health-state')
      .querySelector('.state-badge');
    expect(healthBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(healthBadge).toHaveAttribute('data-severity', 'critical');
    expect(healthBadge).not.toHaveClass('state-badge--normal');
    expect(screen.getByTestId('platform-health-latency')).toHaveTextContent('未知');
    expect(
      screen.getByTestId('field-state-platform-kafka_brokers'),
    ).toHaveAttribute('data-apply-state', 'UNKNOWN');

    expect(screen.getByTestId('probe-field-capture-ring_mib-desired')).toHaveTextContent(
      '未配置',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib-applied')).toHaveTextContent(
      '未配置',
    );
    expect(screen.getByTestId('probe-field-capture-ring_mib')).toHaveAttribute(
      'data-apply-state',
      'UNKNOWN',
    );
    expect(screen.getByTestId('probe-apply-state-capture')).toHaveTextContent(
      'UNKNOWN',
    );

    fireEvent.click(screen.getByTestId('settings-tab-normalization'));
    expect(
      screen.getByTestId('normalization-derived-ja4r'),
    ).toHaveTextContent('未知');
    expect(
      screen.getByTestId('normalization-derived-config-sha256'),
    ).toHaveTextContent('未知');

    expect(
      screen.getByTestId('bootstrap-effective-platform-kafka_brokers'),
    ).toHaveTextContent('bootstrap-kafka:9092');
    expect(screen.getByTestId('system-bootstrap-source')).toHaveTextContent(
      'default',
    );

    for (const category of [
      'capture',
      'recording',
      'filters',
      'suppression',
      'normalization',
    ] as const) {
      fireEvent.click(screen.getByTestId(`settings-tab-${category}`));
      expect(screen.getByTestId(`edit-settings-${category}`)).toBeDisabled();
    }

    const platformEdit = screen.getByTestId('edit-settings-platform');
    expect(platformEdit).not.toBeDisabled();
    fireEvent.click(platformEdit);
    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    expect(screen.getByText('编辑上级对接平台')).toBeVisible();
    expect(screen.queryByText(/接口：POST/)).not.toBeInTheDocument();
    expect(screen.getByTestId('setting-kafka_brokers-0')).not.toBeDisabled();
    expect(screen.getByTestId('settings-add-broker')).not.toBeDisabled();
    expect(screen.getByTestId('settings-apply')).toBeDisabled();
    expect(screen.getByTestId('settings-test-connectivity')).not.toBeDisabled();
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-test-connectivity'));
    await waitFor(() => {
      expect(
        fetchCalls('/v1/settings/platform/connectivity-test', 'POST'),
      ).toHaveLength(1);
    });
    const connectivityPost = fetchCalls(
      '/v1/settings/platform/connectivity-test',
      'POST',
    )[0];
    if (connectivityPost === undefined) {
      throw new Error('missing connectivity POST');
    }
    expect(bodyOf(connectivityPost)).toEqual({
      kafka_brokers: ['10.0.0.1:9092'],
    });
    expect(headerOf(connectivityPost, 'X-CSRF-Token')).toBe(
      ADMIN_SESSION.csrf_token,
    );
    expect(headerOf(connectivityPost, 'Idempotency-Key')).toBeNull();
    expect(headerOf(connectivityPost, 'If-Match')).toBeNull();
    expect(
      await screen.findByTestId('settings-connectivity-result'),
    ).toHaveAttribute('data-state', 'REACHABLE');
    fireEvent.click(screen.getByTestId('settings-apply'));
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
    expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
  });

  it('hides all edit controls for a read-only operator while keeping values visible', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    stubApi({ '/v1/settings': jsonResponse(200, settingsSnapshotFixture()) });
    renderApp('/settings');
    await waitForSettingsLoaded();
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );
    expect(screen.queryByTestId('edit-settings-platform')).not.toBeInTheDocument();
    expect(screen.queryByTestId('edit-settings-capture')).not.toBeInTheDocument();
    for (const category of [
      'recording',
      'filters',
      'suppression',
      'normalization',
    ] as const) {
      fireEvent.click(screen.getByTestId(`settings-tab-${category}`));
      expect(
        screen.queryByTestId(`edit-settings-${category}`),
      ).not.toBeInTheDocument();
    }
    expect(
      screen.queryByRole('button', { name: /编辑/ }),
    ).not.toBeInTheDocument();
  });

  it('keeps operator read-only without edit or connectivity test entry in UNINITIALIZED', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    stubApi({
      '/v1/settings': jsonResponse(200, uninitializedSettingsSnapshotFixture()),
    });
    renderApp('/settings');
    await waitForSettingsLoaded();
    expect(screen.getByTestId('settings-uninitialized')).toBeVisible();
    expect(screen.queryByTestId('edit-settings-platform')).not.toBeInTheDocument();
    expect(screen.queryByTestId('settings-test-connectivity')).not.toBeInTheDocument();
    expect(screen.queryByTestId('settings-drawer-content')).not.toBeInTheDocument();
    for (const category of [
      'capture',
      'recording',
      'filters',
      'suppression',
      'normalization',
    ] as const) {
      fireEvent.click(screen.getByTestId(`settings-tab-${category}`));
      expect(
        screen.queryByTestId(`edit-settings-${category}`),
      ).not.toBeInTheDocument();
    }
    expect(
      fetchCalls('/v1/settings/platform/connectivity-test', 'POST'),
    ).toHaveLength(0);
  });

  it('shows an honest initial 503 error and recovers through retry', async () => {
    const responses = [
      errorResponse(503, 'settings_store_unavailable', 'settings store down'),
      jsonResponse(200, settingsSnapshotFixture()),
    ];
    stubApi({
      '/v1/settings': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/settings request');
        }
        return next;
      },
    });
    renderApp('/settings');
    const initialError = await screen.findByTestId('settings-initial-error');
    expect(initialError).toBeVisible();
    expect(initialError).toHaveTextContent('settings_store_unavailable');
    expect(initialError).toHaveTextContent('settings store down');
    expect(initialError).toHaveTextContent('test-request');
    expect(screen.getAllByText(/settings_store_unavailable/)).toHaveLength(1);
    expect(
      screen.queryByText(/（请求 test-request）/),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId('settings-loading')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('settings-retry'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-store-state')).toHaveTextContent('READY');
    });
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );
  });

  it('keeps the last snapshot on STALE/503, shows STALE, disables writes but allows admin connectivity test and recovers', async () => {
    const responses = [
      jsonResponse(200, settingsSnapshotFixture()),
      errorResponse(503, 'settings_store_unavailable', 'store down'),
      jsonResponse(200, settingsSnapshotFixture()),
    ];
    stubApi({
      '/v1/settings': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/settings request');
        }
        return next;
      },
      'POST /v1/settings/platform/connectivity-test': errorResponse(
        503,
        'connectivity_test_unavailable',
        'connectivity probe unavailable',
      ),
    });
    const { queryClient } = renderApp('/settings');
    await waitForSettingsLoaded();
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );

    await queryClient.refetchQueries({ queryKey: ['settings'] });
    expect(await screen.findByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );
    const pageError = await screen.findByText(/settings_store_unavailable/);
    expect(pageError).toBeVisible();
    expect(screen.getByTestId('global-stale')).toBeVisible();
    expect(screen.getByTestId('platform-applied-brokers')).toHaveTextContent(
      'kafka-1.example:9092',
    );
    expect(screen.getByTestId('settings-store-state')).toHaveTextContent('READY');
    expect(screen.getByTestId('edit-settings-platform')).not.toBeDisabled();
    expect(screen.getByTestId('edit-settings-capture')).toBeDisabled();

    fireEvent.click(screen.getByTestId('edit-settings-platform'));
    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    expect(screen.getByTestId('setting-kafka_brokers-0')).not.toBeDisabled();
    expect(screen.getByTestId('settings-apply')).toBeDisabled();
    expect(screen.getByTestId('settings-test-connectivity')).not.toBeDisabled();
    changeInput('setting-kafka_brokers-0', '10.0.0.1');
    fireEvent.click(screen.getByTestId('settings-test-connectivity'));
    await waitFor(() => {
      expect(
        fetchCalls('/v1/settings/platform/connectivity-test', 'POST'),
      ).toHaveLength(1);
    });
    const staleConnectivityPost = fetchCalls(
      '/v1/settings/platform/connectivity-test',
      'POST',
    )[0];
    if (staleConnectivityPost === undefined) {
      throw new Error('missing stale connectivity POST');
    }
    expect(bodyOf(staleConnectivityPost)).toEqual({
      kafka_brokers: ['10.0.0.1:9092'],
    });
    expect(headerOf(staleConnectivityPost, 'X-CSRF-Token')).toBe(
      ADMIN_SESSION.csrf_token,
    );
    expect(headerOf(staleConnectivityPost, 'Idempotency-Key')).toBeNull();
    expect(headerOf(staleConnectivityPost, 'If-Match')).toBeNull();
    const connectivityError = await screen.findByTestId(
      'settings-connectivity-error',
    );
    expect(connectivityError).toBeVisible();
    expect(connectivityError).toHaveAttribute(
      'data-error-kind',
      'service_unavailable',
    );
    expect(connectivityError).toHaveTextContent('connectivity_test_unavailable');
    expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    expect(inputValue('setting-kafka_brokers-0')).toBe('10.0.0.1');
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
    fireEvent.click(screen.getByTestId('settings-cancel'));

    await queryClient.refetchQueries({ queryKey: ['settings'] });
    await waitFor(() => {
      expect(screen.queryByTestId('global-stale')).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(screen.getByTestId('edit-settings-platform')).not.toBeDisabled();
    });
    expect(screen.getByTestId('edit-settings-capture')).not.toBeDisabled();
    expect(screen.queryByText(/settings_store_unavailable/)).not.toBeInTheDocument();
  });
});
