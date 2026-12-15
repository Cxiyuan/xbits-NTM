import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  settingsSnapshotFixture,
  uninitializedSettingsSnapshotFixture,
} from '../test-utils/settingsFixtures';
import {
  ADMIN_SESSION,
  bodyOf,
  changeInput,
  fetchCalls,
  headerOf,
  setAdminSession,
} from '../test-utils/settingsTestHelpers';
import { SettingsEditDrawer } from './SettingsEditDrawer';

describe('SettingsEditDrawer permission/uninitialized behavior', () => {
  beforeEach(() => {
    setAdminSession();
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('allows platform candidate edits and connectivity test in UNINITIALIZED while apply stays disabled', async () => {
    const onAccepted = vi.fn();
    const onClose = vi.fn();
    stubApi({
      'POST /v1/settings/platform/connectivity-test': jsonResponse(200, {
        schema_version: 1,
        state: 'REACHABLE',
        checked_at: '2026-12-14T10:02:00Z',
        latency_ms: 15,
        last_error: null,
        results: [
          {
            endpoint: '10.0.0.1:9092',
            state: 'REACHABLE',
            latency_ms: 15,
            last_error: null,
          },
        ],
      }),
    });
    render(
      <SettingsEditDrawer
        category="platform"
        snapshot={uninitializedSettingsSnapshotFixture()}
        canWrite
        writesDisabled
        onClose={onClose}
        onRefreshSettings={vi.fn().mockResolvedValue(undefined)}
        onAccepted={onAccepted}
      />,
    );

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
    const post = fetchCalls('/v1/settings/platform/connectivity-test', 'POST')[0];
    if (post === undefined) {
      throw new Error('missing connectivity POST');
    }
    expect(bodyOf(post)).toEqual({ kafka_brokers: ['10.0.0.1:9092'] });
    expect(headerOf(post, 'X-CSRF-Token')).toBe(ADMIN_SESSION.csrf_token);
    expect(headerOf(post, 'Idempotency-Key')).toBeNull();
    expect(headerOf(post, 'If-Match')).toBeNull();
    expect(
      await screen.findByTestId('settings-connectivity-result'),
    ).toHaveAttribute('data-state', 'REACHABLE');
    fireEvent.click(screen.getByTestId('settings-apply'));
    expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(0);
    expect(onAccepted).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('disables apply, connectivity and candidate inputs without settings:write', async () => {
    stubApi({});
    render(
      <SettingsEditDrawer
        category="platform"
        snapshot={uninitializedSettingsSnapshotFixture()}
        canWrite={false}
        writesDisabled={false}
        onClose={vi.fn()}
        onRefreshSettings={vi.fn().mockResolvedValue(undefined)}
        onAccepted={vi.fn()}
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    expect(screen.getByTestId('settings-apply')).toBeDisabled();
    expect(screen.getByTestId('settings-test-connectivity')).toBeDisabled();
    expect(screen.getByTestId('settings-cancel')).not.toBeDisabled();
    expect(screen.getByTestId('setting-kafka_brokers-0')).toBeDisabled();
  });

  it('uses the probe IA title and disables probe writes when writes are disabled', async () => {
    stubApi({});
    render(
      <SettingsEditDrawer
        category="capture"
        snapshot={settingsSnapshotFixture()}
        canWrite
        writesDisabled
        onClose={vi.fn()}
        onRefreshSettings={vi.fn().mockResolvedValue(undefined)}
        onAccepted={vi.fn()}
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    expect(screen.getByText('编辑探针配置（MySQL）')).toBeVisible();
    expect(screen.getByTestId('setting-ring_mib')).toBeDisabled();
    expect(screen.getByTestId('settings-apply')).toBeDisabled();
  });
});
