import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  capabilitiesFixture,
  recordingListFixture,
  recordingStatusFixture,
} from '../test-utils/apiFixtures';
import type { RecordingStatus } from '../api/types';
import { hasActiveRecordings } from '../api/queries';
import { recordingsRefetchIntervalMs } from '../polling';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  RECORDING_COLUMNS,
  RECORDING_TABLE_SCROLL,
  RECORDING_TABLE_WIDTH,
} from './RecordingsPage';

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

function rowFor(recordingId: string): HTMLElement {
  const row = document.querySelector<HTMLElement>(
    `[data-row-key="${recordingId}"]`,
  );
  if (row === null) {
    throw new Error(`row for ${recordingId} is missing`);
  }
  return row;
}

function recordingShellRoutes() {
  return {
    '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
  };
}

describe('RecordingsPage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('defines explicit widths, pins id and actions, includes upload status and reads only read endpoints', async () => {
    stubApi({
      ...recordingShellRoutes(),
      '/v1/recordings': jsonResponse(200, recordingListFixture()),
    });
    renderApp('/recordings');

    await screen.findByText('rec-completed');
    expect(RECORDING_COLUMNS.every((column) => column.width !== undefined)).toBe(true);
    expect(RECORDING_COLUMNS.map((column) => column.key)).toEqual([
      'id',
      'state',
      'revision',
      'updated_at',
      'manifest.bytes',
      'manifest.packets',
      'upload.state',
      'error',
      'actions',
    ]);
    expect(RECORDING_COLUMNS[0]).toMatchObject({
      key: 'id',
      fixed: 'left',
      width: 240,
    });
    expect(RECORDING_COLUMNS.find((column) => column.key === 'actions')).toMatchObject({
      title: '操作',
      fixed: 'right',
      width: 240,
    });
    expect(RECORDING_TABLE_SCROLL.x).toBe(RECORDING_TABLE_WIDTH);
    expect(RECORDING_TABLE_WIDTH).toBeGreaterThan(0);
    expect(document.querySelector('.arco-table-virtualized')).not.toBeNull();
    expect(screen.getByTestId('dt-header-upload.state')).toHaveTextContent('上传状态');
    expect(screen.getByTestId('dt-header-actions')).toHaveTextContent('操作');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);

    const calls = vi.mocked(fetch).mock.calls;
    const recordingCalls = calls.filter(
      ([input]) => String(input) === '/v1/recordings',
    );
    expect(recordingCalls.length).toBeGreaterThan(0);
    for (const [input, init] of calls) {
      expect(String(input)).toMatch(
        /^\/v1\/(recordings|capture(\/capabilities)?|config\/(applied|desired)|settings\/summary)$/,
      );
      expect(init?.method).toBe('GET');
    }
  });

  it('renders all eight states, keeps non-terminal states visible at top level and turns unknowns into 未知', async () => {
    const states = [
      ['REQUESTED', 'warning'],
      ['ARMING', 'warning'],
      ['ACTIVE', 'warning'],
      ['FINALIZING', 'warning'],
      ['COMPLETED', 'normal'],
      ['FAILED', 'critical'],
      ['EXPIRED', 'critical'],
      ['CANCELLED', 'warning'],
    ] as const;
    stubApi({
      ...recordingShellRoutes(),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture([
          ...states.map(([state]) =>
            recordingStatusFixture({ id: `rec-${state}`, state }),
          ),
          recordingStatusFixture({
            id: 'rec-unknown',
            state: 'PAUSED' as RecordingStatus['state'],
          }),
        ]),
      ),
    });
    renderApp('/recordings');

    await screen.findByText('rec-REQUESTED');
    for (const [state, severity] of states) {
      const badge = within(rowFor(`rec-${state}`)).getByText(state, {
        selector: '.state-badge',
      });
      expect(badge).toHaveAttribute('data-severity', severity);
      expect(badge).toHaveAttribute('data-state', state);
    }

    const unknownRow = rowFor('rec-unknown');
    const unknownBadge = within(unknownRow).getByText('未知', {
      selector: '.state-badge',
    });
    expect(unknownBadge).toHaveAttribute('data-severity', 'critical');
    expect(unknownBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(within(unknownRow).queryByText('PAUSED')).not.toBeInTheDocument();
    expect(within(unknownRow).queryByText('COMPLETED')).not.toBeInTheDocument();

    const banner = screen.getByTestId('recording-active-banner');
    expect(banner).toBeVisible();
    for (const state of ['REQUESTED', 'ARMING', 'ACTIVE', 'FINALIZING']) {
      expect(banner).toHaveTextContent(`rec-${state}（${state}）`);
    }
    for (const state of ['COMPLETED', 'FAILED', 'EXPIRED', 'CANCELLED']) {
      expect(banner).not.toHaveTextContent(`rec-${state}`);
    }
    expect(banner).not.toHaveTextContent('rec-unknown');
  });

  it('treats every non-terminal recording state as active for the 5 s cadence', () => {
    for (const state of ['REQUESTED', 'ARMING', 'ACTIVE', 'FINALIZING'] as const) {
      const list = recordingListFixture([
        recordingStatusFixture({ id: `rec-${state}`, state }),
      ]);
      expect(hasActiveRecordings(list)).toBe(true);
      expect(
        recordingsRefetchIntervalMs(hasActiveRecordings(list)),
      ).toBe(5_000);
    }
    for (const state of [
      'COMPLETED',
      'FAILED',
      'EXPIRED',
      'CANCELLED',
    ] as const) {
      const list = recordingListFixture([
        recordingStatusFixture({ id: `rec-${state}`, state }),
      ]);
      expect(hasActiveRecordings(list)).toBe(false);
      expect(
        recordingsRefetchIntervalMs(hasActiveRecordings(list)),
      ).toBe(15_000);
    }
    expect(hasActiveRecordings(undefined)).toBe(false);
    expect(
      hasActiveRecordings(
        recordingListFixture([
          recordingStatusFixture({
            id: 'rec-unknown',
            state: 'PAUSED' as RecordingStatus['state'],
          }),
        ]),
      ),
    ).toBe(false);
  });

  it('renders missing manifest counts as 未知, real zeros as 0 and empty errors as 无', async () => {
    stubApi({
      ...recordingShellRoutes(),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture([
          recordingStatusFixture({
            id: 'rec-missing-manifest',
            state: 'FAILED',
            manifest: null,
            error: 'manifest was never produced',
          }),
          recordingStatusFixture({
            id: 'rec-missing-fields',
            state: 'REQUESTED',
            manifest: undefined,
            error: '',
          }),
          recordingStatusFixture({
            id: 'rec-zero-counts',
            state: 'COMPLETED',
            error: null as unknown as string,
            manifest: {
              recording_id: 'rec-zero-counts',
              artifact: 'empty.pcapng',
              format: 'pcapng',
              bytes: 0,
              packets: 0,
              first_packet: '2026-12-14T10:00:00Z',
              last_packet: '2026-12-14T10:00:00Z',
              checksum: { algorithm: 'sha256', value: 'c'.repeat(64) },
              complete: true,
            },
          }),
        ]),
      ),
    });
    renderApp('/recordings');

    await screen.findByText('rec-missing-manifest');
    for (const id of ['rec-missing-manifest', 'rec-missing-fields']) {
      const row = rowFor(id);
      expect(within(row).getAllByText('未知')).toHaveLength(2);
      expect(within(row).queryByText('0')).not.toBeInTheDocument();
    }
    const manifestError = within(rowFor('rec-missing-manifest')).getByTestId(
      'recording-error-rec-missing-manifest',
    );
    expect(manifestError).toHaveTextContent('录制清单未生成');
    expect(manifestError).toHaveAttribute('title', 'manifest was never produced');
    expect(
      within(rowFor('rec-missing-fields')).getByTestId(
        'recording-error-rec-missing-fields',
      ),
    ).toHaveTextContent('无');

    const zeroRow = rowFor('rec-zero-counts');
    expect(within(zeroRow).queryByText('未知')).not.toBeInTheDocument();
    expect(within(zeroRow).getAllByText('0')).toHaveLength(2);
    expect(
      within(zeroRow).getByTestId('recording-error-rec-zero-counts'),
    ).toHaveTextContent('无');
  });

  it('renders readable reason text for known raw reason codes while keeping raw evidence', async () => {
    stubApi({
      ...recordingShellRoutes(),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture([
          recordingStatusFixture({
            id: 'rec-code-error',
            state: 'FAILED',
            error: 'recorder_unavailable',
          }),
        ]),
      ),
    });
    renderApp('/recordings');

    const errorCell = await screen.findByTestId('recording-error-rec-code-error');
    expect(errorCell).toHaveTextContent('录制未实现（P1）');
    expect(errorCell).not.toHaveTextContent('recorder_unavailable');
    expect(errorCell).toHaveAttribute('title', 'recorder_unavailable');
  });

  it('renders 501 recorder_unavailable as 能力不可用 with 录制未实现（P1）, not a red failure', async () => {
    stubApi({
      '/v1/recordings': errorResponse(
        501,
        'recorder_unavailable',
        'recording is not implemented yet',
      ),
    });
    renderApp('/recordings');

    expect((await screen.findAllByText('能力不可用')).length).toBeGreaterThan(0);
    expect(screen.getAllByText('录制未实现（P1）').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/recorder_unavailable: recording is not implemented yet/).length)
      .toBeGreaterThan(0);
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps the last data visible through a failed poll and recovers after STALE', async () => {
    const responses = [
      jsonResponse(
        200,
        recordingListFixture([
          recordingStatusFixture({ id: 'rec-a', state: 'ACTIVE' }),
        ]),
      ),
      errorResponse(503, 'SERVICE_UNAVAILABLE', 'recordings unavailable'),
      jsonResponse(
        200,
        recordingListFixture([
          recordingStatusFixture({
            id: 'rec-a',
            state: 'FAILED',
            error: 'recorder failed',
          }),
        ]),
      ),
    ];
    stubApi({
      ...recordingShellRoutes(),
      '/v1/recordings': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/recordings request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/recordings');

    await waitFor(() => {
      expect(document.querySelector('[data-row-key="rec-a"]')).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['recordings'] });

    expect(await screen.findByText(/数据过期 · 最后成功/)).toBeVisible();
    expect(screen.getAllByText(/最后成功/).length).toBeGreaterThan(0);
    expect(rowFor('rec-a')).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['recordings'] });
    await waitFor(() => {
      expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
    });
    const recovered = rowFor('rec-a');
    expect(within(recovered).getByText('FAILED', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(within(recovered).getByTestId('recording-error-rec-a')).toHaveTextContent(
      'recorder failed',
    );
    expect(screen.queryByTestId('recording-active-banner')).not.toBeInTheDocument();
  });
});
