import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  capabilitiesFixture,
  recordingListFixture,
  recordingStatusFixture,
  recordingUploadFixture,
} from '../test-utils/apiFixtures';
import type { RecordingStatus } from '../api/types';
import { jsonResponse, stubApi } from '../test-utils/stubApi';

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

function postCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(([, init]) => init?.method === 'POST');
}

function inputByTestId(testId: string): HTMLInputElement {
  const element = screen.getByTestId(testId);
  if (element instanceof HTMLInputElement) {
    return element;
  }
  const nested = element.querySelector('input');
  if (nested instanceof HTMLInputElement) {
    return nested;
  }
  throw new Error(`input for ${testId} is missing`);
}

function setInput(testId: string, value: string): void {
  fireEvent.change(inputByTestId(testId), { target: { value } });
}

describe('RecordingsPage P-4 list, capabilities and entries', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('hides the start entry while capabilities are loading and keeps it clickable with a readable capability badge when unavailable', async () => {
    let resolveCapabilities!: (response: Response) => void;
    const capabilitiesPending = new Promise<Response>((resolve) => {
      resolveCapabilities = resolve;
    });
    stubApi({
      '/v1/recordings': jsonResponse(200, recordingListFixture()),
      '/v1/capture/capabilities': () => capabilitiesPending,
    });
    renderApp('/recordings');

    await screen.findByText('rec-completed');
    expect(screen.queryByTestId('recording-start-open')).not.toBeInTheDocument();
    expect(screen.queryByTestId('capability-unavailable')).not.toBeInTheDocument();

    resolveCapabilities(
      jsonResponse(
        200,
        capabilitiesFixture({
          recordingAvailable: false,
          recordingReason: 'recorder writer not built',
        }),
      ),
    );
    const unavailable = await screen.findByTestId('capability-unavailable');
    expect(unavailable).toHaveTextContent('发起录制');
    expect(unavailable).toHaveTextContent('录制写入器尚未实现');
    expect(unavailable).not.toHaveTextContent('recorder writer not built');
    const action = screen.getByTestId('recording-start-action');
    expect(action).toHaveAttribute('data-capability-available', 'false');
    expect(action).toHaveAttribute('data-raw-reason', 'recorder writer not built');
    expect(screen.getByTestId('recording-start-open')).toHaveTextContent('发起录制');
    expect(postCalls()).toHaveLength(0);

    fireEvent.click(screen.getByTestId('recording-start-open'));
    expect(await screen.findByTestId('recording-start-content')).toBeVisible();
    expect(postCalls()).toHaveLength(0);
  });

  it('submits the real POST /v1/recordings request from the unavailable-capability entry and surfaces 501 neutrally', async () => {
    let postBody: unknown = null;
    stubApi({
      '/v1/recordings': jsonResponse(200, recordingListFixture()),
      '/v1/capture/capabilities': jsonResponse(
        200,
        capabilitiesFixture({
          recordingAvailable: false,
          recordingReason: 'triggered recording writer is not implemented in P0',
        }),
      ),
      '/v1/filters': jsonResponse(200, { items: [] }),
      'POST /v1/recordings': ({ init }) => {
        postBody =
          typeof init?.body === 'string' ? JSON.parse(init.body) : null;
        return jsonResponse(501, {
          error: {
            code: 'recorder_unavailable',
            message: 'temporary recording is not implemented in P0',
            request_id: 'req-v03-recordings-501',
            timestamp: '2026-12-15T00:00:00Z',
          },
        });
      },
    });
    renderApp('/recordings');

    const open = await screen.findByTestId('recording-start-open');
    expect(open).toBeVisible();
    expect(screen.getByTestId('capability-unavailable')).toHaveTextContent(
      '触发式录制尚未实现（P0 能力边界）',
    );
    fireEvent.click(open);
    await screen.findByTestId('recording-start-content');
    setInput('recording-trigger', 'start');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const banner = await screen.findByTestId('recording-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'capability_unavailable');
    const neutral = within(banner).getByTestId('capability-unavailable');
    expect(neutral).toHaveTextContent('发起录制');
    expect(neutral).toHaveTextContent('能力不可用');
    expect(neutral).toHaveTextContent('能力不可用（recorder_unavailable）');
    expect(banner).toHaveTextContent('请求 ID：req-v03-recordings-501');
    expect(banner).not.toHaveAttribute('role');
    expect(screen.queryByText('已受理')).not.toBeInTheDocument();
    expect(screen.getByTestId('recording-start-content')).toBeVisible();
    const posts = postCalls();
    expect(posts).toHaveLength(1);
    expect(String(posts[0]?.[0])).toBe('/v1/recordings');
    expect(postBody).toMatchObject({
      limits: {
        mode: 'triggered',
        trigger: 'start',
        duration_seconds: 30,
        ttl_seconds: 45,
      },
    });
  });

  it('shows the start entry only when recording capability is explicitly available', async () => {
    stubApi({
      '/v1/recordings': jsonResponse(200, recordingListFixture()),
      '/v1/capture/capabilities': jsonResponse(
        200,
        capabilitiesFixture({ recordingAvailable: true }),
      ),
    });
    renderApp('/recordings');

    const open = await screen.findByTestId('recording-start-open');
    expect(open).toHaveTextContent('发起录制');
    expect(screen.queryByTestId('capability-unavailable')).not.toBeInTheDocument();
  });

  it('renders every upload state with its severity, NOT_CONFIGURED neutrally, and missing/null/unknown honestly', async () => {
    const uploadRows: Array<[string, RecordingStatus['upload']]> = [
      ['pending', recordingUploadFixture({ state: 'PENDING' })],
      ['uploading', recordingUploadFixture({ state: 'UPLOADING' })],
      ['verifying', recordingUploadFixture({ state: 'VERIFYING' })],
      ['confirmed', recordingUploadFixture({ state: 'CONFIRMED' })],
      ['retry', recordingUploadFixture({ state: 'RETRY_WAIT' })],
      ['failed', recordingUploadFixture({ state: 'FAILED' })],
      ['unconfigured', recordingUploadFixture({ state: 'NOT_CONFIGURED' })],
      [
        'unknown-enum',
        recordingUploadFixture({
          state: 'MYSTERY' as RecordingStatus['upload'] extends infer U
            ? U extends { state: infer S }
              ? S
              : never
            : never,
        }),
      ],
      ['missing', undefined],
      ['null', null],
    ];
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture(
          uploadRows.map(([id, upload]) =>
            recordingStatusFixture({
              id: `rec-${id}`,
              state: 'COMPLETED',
              upload,
            }),
          ),
        ),
      ),
    });
    renderApp('/recordings');

    await screen.findByText('rec-pending');
    const expected: Array<[string, string, string]> = [
      ['pending', 'PENDING', 'warning'],
      ['uploading', 'UPLOADING', 'warning'],
      ['verifying', 'VERIFYING', 'warning'],
      ['confirmed', 'CONFIRMED', 'normal'],
      ['retry', 'RETRY_WAIT', 'warning'],
      ['failed', 'FAILED', 'critical'],
      ['unconfigured', '未配置上传', 'neutral'],
    ];
    for (const [id, text, severity] of expected) {
      const cell = within(rowFor(`rec-${id}`)).getByTestId(`recording-upload-rec-${id}`);
      const badge = within(cell).getByText(text, { selector: '.state-badge' });
      expect(badge).toHaveAttribute('data-severity', severity);
    }
    const unknownCell = within(rowFor('rec-unknown-enum')).getByTestId(
      'recording-upload-rec-unknown-enum',
    );
    const unknownBadge = within(unknownCell).getByText('未知', {
      selector: '.state-badge',
    });
    expect(unknownBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(unknownCell).not.toHaveTextContent('MYSTERY');
    expect(
      within(rowFor('rec-missing')).getByTestId('recording-upload-rec-missing'),
    ).toHaveTextContent('未提供');
    expect(
      within(rowFor('rec-null')).getByTestId('recording-upload-rec-null'),
    ).toHaveTextContent('未知');
  });

  it('gates list/detail download on artifact.available && manifest.complete, opens details by action/row click and never renders cancel', async () => {
    const completedManifest = recordingStatusFixture({ id: 'rec-downloadable' }).manifest;
    const rows = recordingListFixture([
      recordingStatusFixture({
        id: 'rec-downloadable',
        state: 'COMPLETED',
        artifact: {
          available: true,
          size_bytes: 10,
          sha256: 'a'.repeat(64),
          remote_state: 'CONFIRMED',
        },
        manifest: completedManifest,
      }),
      recordingStatusFixture({
        id: 'rec-incomplete',
        state: 'COMPLETED',
        artifact: { available: true, size_bytes: 10, sha256: null, remote_state: 'UPLOADING' },
        manifest: { ...completedManifest!, complete: false as true },
      }),
      recordingStatusFixture({
        id: 'rec-unavailable',
        state: 'COMPLETED',
        artifact: { available: false, size_bytes: null, sha256: null, remote_state: 'NOT_CONFIGURED' },
        manifest: completedManifest,
      }),
      recordingStatusFixture({
        id: 'rec-no-artifact',
        state: 'COMPLETED',
        manifest: completedManifest,
      }),
      recordingStatusFixture({
        id: 'rec-cancelled',
        state: 'CANCELLED',
        manifest: null,
      }),
    ]);
    const detailById = new Map<string, RecordingStatus>();
    for (const row of rows.items) {
      detailById.set(row.id, row);
    }
    stubApi({
      '/v1/capture/capabilities': jsonResponse(
        200,
        capabilitiesFixture({ recordingAvailable: false }),
      ),
      '/v1/recordings': jsonResponse(200, rows),
      '/v1/recordings/rec-downloadable': jsonResponse(200, detailById.get('rec-downloadable')!),
      '/v1/recordings/rec-incomplete': jsonResponse(200, detailById.get('rec-incomplete')!),
    });
    renderApp('/recordings');

    await screen.findByText('rec-downloadable');
    expect(postCalls()).toHaveLength(0);
    expect(screen.getByTestId('recording-start-open')).toBeVisible();
    expect(screen.queryByText(/取消/)).not.toBeInTheDocument();

    expect(screen.getByTestId('download-recording-rec-downloadable')).toBeVisible();
    for (const id of ['rec-incomplete', 'rec-unavailable', 'rec-no-artifact', 'rec-cancelled']) {
      expect(screen.queryByTestId(`download-recording-${id}`)).not.toBeInTheDocument();
    }
    for (const id of rows.items.map((row) => row.id)) {
      expect(screen.getByTestId(`recording-detail-${id}`)).toHaveTextContent('详情');
    }

    fireEvent.click(screen.getByTestId('recording-detail-rec-incomplete'));
    expect(await screen.findByTestId('recording-detail-content')).toBeVisible();
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent('rec-incomplete');
    expect(screen.queryByTestId('detail-download-recording-rec-incomplete')).not.toBeInTheDocument();
    expect(
      vi.mocked(fetch).mock.calls.some(([input]) =>
        String(input).includes('/cancel'),
      ),
    ).toBe(false);
    fireEvent.click(screen.getByTestId('recording-detail-close'));
    await waitFor(() => {
      expect(screen.queryByTestId('recording-detail-content')).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('recording-id-rec-downloadable'));
    expect(await screen.findByTestId('recording-detail-content')).toBeVisible();
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent('rec-downloadable');
    expect(screen.getByTestId('detail-download-recording-rec-downloadable')).toHaveTextContent(
      '下载产物',
    );
  });
});
