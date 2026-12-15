import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { stubApi } from '../test-utils/stubApi';
import { uninitializedSettingsSnapshotFixture } from '../test-utils/settingsFixtures';
import { setAdminSession } from '../test-utils/settingsTestHelpers';
import { SettingsEditDrawer } from './SettingsEditDrawer';

describe('SettingsEditDrawer permission/uninitialized disabling', () => {
  beforeEach(() => {
    setAdminSession();
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('disables edits, apply and connectivity test in UNINITIALIZED state', async () => {
    const onAccepted = vi.fn();
    const onClose = vi.fn();
    stubApi({});
    render(
      <SettingsEditDrawer
        category="platform"
        snapshot={uninitializedSettingsSnapshotFixture()}
        canWrite
        actionsDisabled
        onClose={onClose}
        onRefreshSettings={vi.fn().mockResolvedValue(undefined)}
        onAccepted={onAccepted}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
    });
    expect(screen.getByTestId('setting-kafka_brokers-0')).toBeDisabled();
    expect(screen.getByTestId('settings-apply')).toBeDisabled();
    expect(screen.getByTestId('settings-test-connectivity')).toBeDisabled();
    expect(screen.getByTestId('settings-add-broker')).toBeDisabled();
    fireEvent.click(screen.getByTestId('settings-test-connectivity'));
    fireEvent.click(screen.getByTestId('settings-apply'));
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
    expect(onAccepted).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('disables apply and connectivity without settings:write', async () => {
    stubApi({});
    render(
      <SettingsEditDrawer
        category="platform"
        snapshot={uninitializedSettingsSnapshotFixture()}
        canWrite={false}
        actionsDisabled={false}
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
});
