import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { renderApp } from '../test-utils/renderApp';
import { jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  platformStateFixture,
  settingsSnapshotFixture,
} from '../test-utils/settingsFixtures';
import {
  ADMIN_SESSION,
  bodyOf,
  fetchCalls,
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

describe('SettingsPage platform IP', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows only the saved IP and update time, and saves an IP literal without a revision operation', async () => {
    const snapshot = settingsSnapshotFixture({
      platform: platformStateFixture({
        platform_ip: '2001:DB8::1',
        platform_ip_updated_at: '2026-12-14T10:00:00Z',
        updated_at: '2026-12-14T09:00:00Z',
      }),
    });
    stubApi({
      '/v1/settings': jsonResponse(200, snapshot),
      'PUT /v1/settings/platform': jsonResponse(200, {
        platform_ip: '10.0.0.5',
        platform_ip_updated_at: '2026-12-14T11:00:00Z',
        effective_at: '2026-12-14T11:00:00Z',
      }),
    });
    renderApp('/settings');
    await waitForSettingsLoaded();

    expect(screen.getByTestId('platform-ip')).toHaveTextContent('2001:DB8::1');
    expect(screen.getByTestId('platform-ip-updated-at')).toHaveTextContent(
      '2026-12-14 10:00:00 UTC',
    );
    fireEvent.change(screen.getByTestId('platform-ip-input'), {
      target: { value: '10.0.0.5' },
    });
    fireEvent.click(screen.getByTestId('platform-ip-save'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform', 'PUT')).toHaveLength(1);
    });
    const put = fetchCalls('/v1/settings/platform', 'PUT')[0];
    if (put === undefined) {
      throw new Error('missing platform IP PUT');
    }
    expect(bodyOf(put)).toEqual({ platform_ip: '10.0.0.5' });
  });
});
