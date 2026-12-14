import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import type { UiOverview } from '../api/types';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function overviewFixture(current: number | null): UiOverview {
  return {
    schema_version: 1,
    generated_at: '2026-12-14T10:00:00Z',
    service: {
      version: '0.3.4',
      commit: 'abcdef0123456789',
      state: 'DEGRADED',
      ready: false,
    },
    capture: {
      source: 'af_packet',
      state: 'DEGRADED',
      offered_source: 'unavailable',
      interface: 'eth0',
      ring_mib: 64,
      fanout_profile: 'real',
      requested_profile: '16p',
      effective_profile: '16p',
      started_at: null,
    },
    resources: [
      {
        kind: 'memory_bytes',
        component: 'gateway',
        current,
        limit: current === null ? null : 1024,
        ratio: current === null ? null : 0,
        state: current === null ? 'UNKNOWN' : 'NORMAL',
        sampled_at: current === null ? null : '2026-12-14T10:00:00Z',
        source: 'proc',
      },
    ],
    clock: {
      state: 'DEGRADED',
      source_type: null,
      stratum: null,
      offset_ms: null,
      max_error_ms: null,
      last_sync_at: null,
      sampled_at: '2026-12-14T10:00:00Z',
    },
    desired_config_revision: 2,
    applied_config_revision: 1,
    active_recordings: [],
    source_errors: [],
  };
}

function stubOverview(current: number | null): void {
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/v1/ui/overview')) {
        return Promise.resolve(jsonResponse(200, overviewFixture(current)));
      }
      return Promise.resolve(jsonResponse(200, {}));
    }),
  );
}

describe('OverviewPage status rules', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('renders null as unknown, never as zero, and keeps DEGRADED at first level', async () => {
    stubOverview(null);
    renderApp('/');

    const degraded = await screen.findAllByText('DEGRADED');
    expect(degraded.length).toBeGreaterThan(0);
    expect(degraded[0]).toBeVisible();
    expect(degraded[0]?.closest('[role="tooltip"]')).toBeNull();

    const row = await screen.findByText('memory_bytes');
    const tableRow = row.closest('tr');
    expect(tableRow).not.toBeNull();
    expect(within(tableRow as HTMLElement).getAllByText('未知').length).toBeGreaterThan(0);
    expect(within(tableRow as HTMLElement).queryByText('0')).not.toBeInTheDocument();
  });

  it('renders an observed zero as zero, not as unknown', async () => {
    stubOverview(0);
    renderApp('/');

    const row = await screen.findByText('memory_bytes');
    const tableRow = row.closest('tr');
    expect(tableRow).not.toBeNull();
    await waitFor(() => {
      expect(within(tableRow as HTMLElement).getByText('0 B')).toBeInTheDocument();
    });
    expect(within(tableRow as HTMLElement).getByText('0.0%')).toBeInTheDocument();
    expect(within(tableRow as HTMLElement).queryByText('未知')).not.toBeInTheDocument();
  });
});
