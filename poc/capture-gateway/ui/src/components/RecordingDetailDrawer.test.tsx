import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  capabilitiesFixture,
  recordingListFixture,
  recordingStatusFixture,
  recordingUploadFixture,
} from '../test-utils/apiFixtures';
import {
  recordingDetailQueryKey,
  recordingDetailRefetchIntervalMs,
} from '../api/queries';
import type {
  RecordingManifest,
  RecordingStatus,
  UploadSegmentStatus,
} from '../api/types';
import { jsonResponse, stubApi } from '../test-utils/stubApi';

interface PollingModule {
  readonly pollingQueryOptions: (intervalMs: number) => {
    readonly retry: number;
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

function writeErrorResponse(
  status: number,
  code: string,
  message: string,
  requestId: string,
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: requestId,
      timestamp: '2026-12-14T10:00:00Z',
    },
  });
}

function detailCalls(recordingId: string) {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input]) =>
        String(input) === `/v1/recordings/${encodeURIComponent(recordingId)}`,
    );
}

function baseRoutes(detail: RecordingStatus | (() => Response)) {
  return {
    '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
    '/v1/recordings': jsonResponse(
      200,
      recordingListFixture([
        recordingStatusFixture({ id: 'rec-detail', state: 'ACTIVE' }),
      ]),
    ),
    '/v1/recordings/rec-detail':
      typeof detail === 'function' ? detail : jsonResponse(200, detail),
  };
}

async function openDetail(): Promise<HTMLElement> {
  await screen.findByTestId('recording-id-rec-detail');
  fireEvent.click(screen.getByTestId('recording-id-rec-detail'));
  expect(await screen.findByTestId('recording-detail-content')).toBeVisible();
  return await screen.findByTestId('recording-detail-id');
}

describe('RecordingDetailDrawer P-4', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('fetches detail only while open, polls active at 5s and terminal cadence at 15s, and stops/removes the observer on close', async () => {
    const detail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'ACTIVE',
      upload: recordingUploadFixture(),
    });
    stubApi(baseRoutes(detail));
    const { queryClient } = renderApp('/recordings');
    await screen.findByTestId('recording-id-rec-detail');
    expect(detailCalls('rec-detail')).toHaveLength(0);

    fireEvent.click(screen.getByTestId('recording-id-rec-detail'));
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent(
      'rec-detail',
    );
    expect(detailCalls('rec-detail')).toHaveLength(1);
    expect(recordingDetailRefetchIntervalMs('REQUESTED')).toBe(5_000);
    expect(recordingDetailRefetchIntervalMs('ARMING')).toBe(5_000);
    expect(recordingDetailRefetchIntervalMs('ACTIVE')).toBe(5_000);
    expect(recordingDetailRefetchIntervalMs('FINALIZING')).toBe(5_000);
    for (const state of ['COMPLETED', 'FAILED', 'EXPIRED', 'CANCELLED']) {
      expect(recordingDetailRefetchIntervalMs(state)).toBe(15_000);
    }
    const entry = queryClient
      .getQueryCache()
      .find({ queryKey: recordingDetailQueryKey('rec-detail') });
    expect(entry?.observers.length).toBe(1);
    const options = entry?.observers[0]?.options;
    expect(options?.refetchIntervalInBackground).toBe(false);
    expect(typeof options?.refetchInterval).toBe('function');
    if (typeof options?.refetchInterval === 'function') {
      expect(options.refetchInterval(entry as never)).toBe(5_000);
    }

    fireEvent.click(screen.getByTestId('recording-detail-close'));
    await waitFor(() => {
      expect(screen.queryByTestId('recording-detail-content')).not.toBeInTheDocument();
    });
    expect(
      queryClient
        .getQueryCache()
        .find({ queryKey: recordingDetailQueryKey('rec-detail') })?.observers.length ?? 0,
    ).toBe(0);
    const callsAfterClose = detailCalls('rec-detail').length;
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'visible',
    });
    document.dispatchEvent(new Event('visibilitychange'));
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(detailCalls('rec-detail')).toHaveLength(callsAfterClose);
  });

  it('shows an initial detail error with code/message/request_id and retries in place', async () => {
    let attempts = 0;
    const detail = recordingStatusFixture({ id: 'rec-detail', state: 'ACTIVE' });
    stubApi(
      baseRoutes(() => {
        attempts += 1;
        if (attempts === 1) {
          return writeErrorResponse(
            503,
            'SERVICE_UNAVAILABLE',
            'detail down',
            'req-detail-1',
          );
        }
        return jsonResponse(200, detail);
      }),
    );
    renderApp('/recordings');
    await screen.findByTestId('recording-id-rec-detail');
    fireEvent.click(screen.getByTestId('recording-id-rec-detail'));

    const error = await screen.findByTestId('recording-detail-error');
    expect(error).toHaveTextContent('SERVICE_UNAVAILABLE: detail down');
    expect(error).toHaveTextContent('req-detail-1');
    fireEvent.click(screen.getByTestId('recording-detail-retry'));
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent(
      'rec-detail',
    );
    expect(attempts).toBe(2);
    expect(screen.queryByTestId('recording-detail-error')).not.toBeInTheDocument();
  });

  it('renders active steps, full manifest, artifact and upload/segments/progress details', async () => {
    const manifest: RecordingManifest = {
      recording_id: 'rec-detail',
      artifact: 'rec-detail.pcapng',
      format: 'pcapng',
      bytes: 1024,
      packets: 12,
      first_packet: '2026-12-14T10:00:00Z',
      last_packet: '2026-12-14T10:03:00Z',
      checksum: { algorithm: 'sha256', value: 'c'.repeat(64) },
      complete: true,
    };
    const unknownSegment = {
      segment_seq: 1,
      state: 'UNKNOWN_STATE',
      bytes_total: null,
      bytes_confirmed: null,
      current_rate_bytes_per_second: null,
      client_sha256: null,
      remote_checksum: null,
      remote_object_id: null,
      attempts: null,
      next_retry_at: null,
      last_error_code: null,
    } as unknown as UploadSegmentStatus;
    const upload = recordingUploadFixture({
      state: 'UPLOADING',
      bytes_total: 2048,
      bytes_confirmed: 1024,
      backlog_bytes: 1024,
      current_rate_bytes_per_second: 512,
      attempts: 3,
      next_retry_at: null,
      last_error_code: null,
      segments: [
        recordingUploadFixture().segments[0]!,
        unknownSegment,
      ],
    });
    stubApi(
      baseRoutes(
        recordingStatusFixture({
          id: 'rec-detail',
          state: 'ACTIVE',
          updated_at: '2026-12-14T10:05:00Z',
          error: null as unknown as string,
          manifest,
          artifact: {
            available: true,
            size_bytes: 1024,
            sha256: 'd'.repeat(64),
            remote_state: 'CONFIRMED',
          },
          upload,
        }),
      ),
    );
    renderApp('/recordings');
    await openDetail();

    const content = screen.getByTestId('recording-detail-content');
    expect(within(content).getByTestId('recording-detail-state')).toHaveTextContent(
      'ACTIVE',
    );
    expect(
      within(content).getByTestId('recording-detail-updated-at'),
    ).toHaveTextContent('2026-12-14 10:05:00 UTC');
    expect(
      within(content).getByTestId('recording-detail-error-text'),
    ).toHaveTextContent('无');
    const steps = within(content).getByTestId('recording-steps');
    for (const step of ['REQUESTED', 'ARMING', 'ACTIVE', 'FINALIZING', 'COMPLETED']) {
      expect(within(steps).getByText(step)).toBeVisible();
    }
    expect(within(content).getByTestId('manifest-artifact')).toHaveTextContent(
      'rec-detail.pcapng',
    );
    expect(within(content).getByTestId('manifest-format')).toHaveTextContent('pcapng');
    expect(within(content).getByTestId('manifest-bytes')).toHaveTextContent('1024');
    expect(within(content).getByTestId('manifest-packets')).toHaveTextContent('12');
    expect(within(content).getByTestId('manifest-first-packet')).toHaveTextContent(
      '2026-12-14 10:00:00 UTC',
    );
    expect(within(content).getByTestId('manifest-last-packet')).toHaveTextContent(
      '2026-12-14 10:03:00 UTC',
    );
    expect(
      within(content).getByTestId('manifest-checksum-algorithm'),
    ).toHaveTextContent('sha256');
    expect(within(content).getByTestId('manifest-checksum-value')).toHaveTextContent(
      'c'.repeat(64),
    );
    expect(within(content).getByTestId('manifest-complete')).toHaveTextContent('是');

    expect(within(content).getByTestId('artifact-available')).toHaveTextContent('是');
    expect(within(content).getByTestId('artifact-size-bytes')).toHaveTextContent('1024');
    expect(within(content).getByTestId('artifact-sha256')).toHaveTextContent(
      'd'.repeat(64),
    );
    expect(
      within(within(content).getByTestId('artifact-remote-state')).getByText(
        'CONFIRMED',
        { selector: '.state-badge' },
      ),
    ).toHaveAttribute('data-severity', 'normal');
    expect(
      within(content).getByTestId('detail-download-recording-rec-detail'),
    ).toHaveTextContent('下载产物');

    expect(
      within(within(content).getByTestId('upload-state')).getByText('UPLOADING', {
        selector: '.state-badge',
      }),
    ).toHaveAttribute('data-severity', 'warning');
    expect(within(content).getByTestId('upload-bytes-total')).toHaveTextContent('2048');
    expect(within(content).getByTestId('upload-bytes-confirmed')).toHaveTextContent(
      '1024',
    );
    expect(within(content).getByTestId('upload-backlog-bytes')).toHaveTextContent(
      '1024',
    );
    expect(within(content).getByTestId('upload-rate')).toHaveTextContent('512');
    expect(within(content).getByTestId('upload-attempts')).toHaveTextContent('3');
    expect(within(content).getByTestId('upload-next-retry-at')).toHaveTextContent(
      '未知',
    );
    expect(within(content).getByTestId('upload-last-error-code')).toHaveTextContent(
      '未知',
    );
    const progress = within(content).getByTestId('recording-upload-progress');
    expect(progress).toBeVisible();
    expect(progress).toHaveTextContent('50%');

    const segmentRow = content.querySelector<HTMLElement>('[data-row-key="1"]');
    expect(segmentRow).not.toBeNull();
    expect(within(segmentRow!).getByText('未知', { selector: '.state-badge' })).toHaveAttribute(
      'data-state',
      'UNKNOWN',
    );
    expect(within(segmentRow!).getAllByText('未知').length).toBeGreaterThanOrEqual(8);
    expect(content.querySelector('.arco-table-virtualized')).not.toBeNull();
  });

  it('renders terminal/unknown states honestly without faking completed steps, and missing/null upload+artifact+manifest as 未知/未提供', async () => {
    const failed = recordingStatusFixture({
      id: 'rec-detail',
      state: 'FAILED',
      error: 'recorder failed',
      manifest: null,
      artifact: undefined,
      upload: undefined,
    });
    stubApi(baseRoutes(failed));
    renderApp('/recordings');
    await openDetail();

    const content = screen.getByTestId('recording-detail-content');
    expect(within(content).getByTestId('recording-detail-error-text')).toHaveTextContent(
      'recorder failed',
    );
    const steps = within(content).getByTestId('recording-steps');
    expect(within(steps).getByText('FAILED')).toBeVisible();
    expect(within(steps).getByText('recorder failed')).toBeVisible();
    for (const later of ['REQUESTED', 'ARMING', 'ACTIVE', 'FINALIZING', 'COMPLETED']) {
      expect(within(steps).queryByText(later)).not.toBeInTheDocument();
    }
    expect(within(content).getByTestId('recording-manifest-missing')).toHaveTextContent(
      '清单未生成',
    );
    const missingArtifact = within(content).getByTestId('recording-artifact-missing');
    expect(missingArtifact).toHaveTextContent('未知');
    expect(missingArtifact).toHaveAttribute('data-artifact-state', 'missing');
    const missingUpload = within(content).getByTestId('recording-upload-missing');
    expect(missingUpload).toHaveTextContent('未提供');
    expect(missingUpload).toHaveAttribute('data-upload-state', 'missing');
    expect(within(content).queryByTestId('recording-upload-progress')).not.toBeInTheDocument();
    expect(within(content).queryByText('NOT_CONFIGURED')).not.toBeInTheDocument();
    expect(within(content).queryByText('未配置上传')).not.toBeInTheDocument();
    expect(within(content).queryByText('暂无分段')).not.toBeInTheDocument();
    expect(
      within(content).queryByTestId('detail-download-recording-rec-detail'),
    ).not.toBeInTheDocument();
    expect(
      within(content).queryByRole('button', { name: /取消/ }),
    ).not.toBeInTheDocument();
  });

  it('renders CANCELLED and unknown-state steps, null upload/artifact, and partial manifest with nulls/unknown enum without fake zeros or download', async () => {
    const cancelled = recordingStatusFixture({
      id: 'rec-detail',
      state: 'CANCELLED',
      error: '',
      manifest: null,
      artifact: null,
      upload: null,
    });
    let currentDetail: RecordingStatus = cancelled;
    stubApi({
      ...baseRoutes(() => jsonResponse(200, currentDetail)),
    });
    renderApp('/recordings');
    await openDetail();

    let content = screen.getByTestId('recording-detail-content');
    let steps = within(content).getByTestId('recording-steps');
    expect(within(steps).getByText('CANCELLED')).toBeVisible();
    expect(within(steps).getByText('无')).toBeVisible();
    expect(within(steps).queryByText('COMPLETED')).not.toBeInTheDocument();
    const nullArtifact = within(content).getByTestId('recording-artifact-missing');
    expect(nullArtifact).toHaveTextContent('未知');
    expect(nullArtifact).toHaveAttribute('data-artifact-state', 'null');
    const nullUpload = within(content).getByTestId('recording-upload-missing');
    expect(nullUpload).toHaveTextContent('未知');
    expect(nullUpload).toHaveAttribute('data-upload-state', 'null');
    expect(within(content).queryByTestId('recording-upload-progress')).not.toBeInTheDocument();
    expect(within(content).queryByText('未配置上传')).not.toBeInTheDocument();
    expect(
      within(content).queryByTestId('detail-download-recording-rec-detail'),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId('recording-detail-close'));
    await waitFor(() => {
      expect(screen.queryByTestId('recording-detail-content')).not.toBeInTheDocument();
    });

    const partialManifest = {
      recording_id: 'rec-detail',
      artifact: null,
      format: '',
      bytes: null,
      packets: undefined,
      first_packet: null,
      last_packet: null,
      checksum: undefined,
      complete: false,
    } as unknown as RecordingManifest;
    currentDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'PAUSED' as RecordingStatus['state'],
      error: null as unknown as string,
      manifest: partialManifest,
      artifact: {
        available: null,
        size_bytes: null,
        sha256: null,
        remote_state: 'MYSTERY',
      } as unknown as RecordingStatus['artifact'],
      upload: recordingUploadFixture({
        state: 'NOT_CONFIGURED',
        bytes_total: 0,
        bytes_confirmed: 0,
        backlog_bytes: null as unknown as number,
        current_rate_bytes_per_second: null,
        attempts: 1,
        next_retry_at: null,
        last_error_code: null,
        segments: [],
      }),
    });
    fireEvent.click(screen.getByTestId('recording-id-rec-detail'));
    await waitFor(() => {
      expect(screen.getByTestId('recording-detail-content')).toBeVisible();
    });
    await waitFor(() => {
      expect(screen.getByTestId('manifest-complete')).toHaveTextContent('否');
    });

    content = screen.getByTestId('recording-detail-content');
    steps = within(content).getByTestId('recording-steps');
    expect(within(steps).getByText('未知')).toBeVisible();
    for (const value of [
      'manifest-artifact',
      'manifest-format',
      'manifest-bytes',
      'manifest-packets',
      'manifest-first-packet',
      'manifest-last-packet',
      'manifest-checksum-algorithm',
      'manifest-checksum-value',
    ]) {
      expect(within(content).getByTestId(value)).toHaveTextContent('未知');
    }
    expect(within(content).getByTestId('manifest-complete')).toHaveTextContent('否');

    expect(within(content).getByTestId('artifact-available')).toHaveTextContent('未知');
    expect(within(content).getByTestId('artifact-size-bytes')).toHaveTextContent('未知');
    expect(within(content).getByTestId('artifact-sha256')).toHaveTextContent('未知');
    expect(
      within(within(content).getByTestId('artifact-remote-state')).getByText('未知', {
        selector: '.state-badge',
      }),
    ).toHaveAttribute('data-state', 'UNKNOWN');

    const uploadState = within(within(content).getByTestId('upload-state')).getByText(
      '未配置上传',
      { selector: '.state-badge' },
    );
    expect(uploadState).toHaveAttribute('data-severity', 'neutral');
    expect(within(content).getByTestId('upload-bytes-total')).toHaveTextContent('0');
    expect(within(content).getByTestId('upload-bytes-confirmed')).toHaveTextContent('0');
    expect(within(content).getByTestId('upload-backlog-bytes')).toHaveTextContent('未知');
    expect(within(content).getByTestId('upload-rate')).toHaveTextContent('未知');
    expect(within(content).getByTestId('upload-attempts')).toHaveTextContent('1');
    expect(within(content).getByTestId('upload-next-retry-at')).toHaveTextContent('未知');
    expect(within(content).getByTestId('upload-last-error-code')).toHaveTextContent('未知');
    expect(within(content).queryByTestId('recording-upload-progress')).not.toBeInTheDocument();
    expect(within(content).getByText('暂无分段')).toBeVisible();
    expect(
      within(content).queryByTestId('detail-download-recording-rec-detail'),
    ).not.toBeInTheDocument();
  });

  it('shows upload segments missing/null distinctly rather than as an empty/fake table', async () => {
    for (const [id, segments, expected] of [
      ['rec-detail', undefined, '未提供'],
      ['rec-detail', null, '未知'],
    ] as const) {
      const detail = recordingStatusFixture({
        id,
        state: 'ACTIVE',
        upload: recordingUploadFixture({
          segments: segments as unknown as UploadSegmentStatus[],
        }),
      });
      stubApi(baseRoutes(detail));
      const view = renderApp('/recordings');
      await openDetail();
      const content = screen.getByTestId('recording-detail-content');
      const missing = within(content).getByTestId('upload-segments-missing');
      expect(missing).toHaveTextContent(expected);
      expect(within(content).queryByText('暂无分段')).not.toBeInTheDocument();
      view.unmount();
    }
  });

  it('renders unavailable artifact with null fields as 未知, NOT_CONFIGURED neutrally, and never path', async () => {
    const detail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'COMPLETED',
      manifest: {
        ...recordingStatusFixture({ id: 'rec-detail' }).manifest!,
        complete: false as true,
      },
      artifact: {
        available: false,
        size_bytes: null,
        sha256: null,
        remote_state: 'NOT_CONFIGURED',
      },
    });
    stubApi(baseRoutes(detail));
    renderApp('/recordings');
    await openDetail();

    const content = screen.getByTestId('recording-detail-content');
    expect(within(content).getByTestId('artifact-available')).toHaveTextContent('否');
    expect(within(content).getByTestId('artifact-size-bytes')).toHaveTextContent('未知');
    expect(within(content).getByTestId('artifact-sha256')).toHaveTextContent('未知');
    const remoteBadge = within(content).getByTestId('artifact-remote-state');
    const neutral = within(remoteBadge).getByText(/未配置/, { selector: '.state-badge' });
    expect(neutral).toHaveAttribute('data-severity', 'neutral');
    expect(neutral).toHaveAttribute('data-state', 'NOT_CONFIGURED');
    expect(within(content).queryByTestId('artifact-path')).not.toBeInTheDocument();
    expect(within(content).getByTestId('recording-artifact')).not.toHaveTextContent(
      /\bpath\b/,
    );
    expect(
      within(content).queryByTestId('detail-download-recording-rec-detail'),
    ).not.toBeInTheDocument();
  });

  it('shows 停止录制 only for non-terminal recording states and never renders cancel', async () => {
    for (const state of ['REQUESTED', 'ARMING', 'ACTIVE', 'FINALIZING']) {
      stubApi(
        baseRoutes(
          recordingStatusFixture({
            id: 'rec-detail',
            state: state as RecordingStatus['state'],
          }),
        ),
      );
      const view = renderApp('/recordings');
      await openDetail();
      const button = screen.getByTestId('recording-stop-submit');
      expect(button).toHaveTextContent('停止录制');
      expect(button).not.toBeDisabled();
      expect(screen.queryByRole('button', { name: /取消/ })).not.toBeInTheDocument();
      view.unmount();
    }
    for (const state of ['COMPLETED', 'FAILED', 'EXPIRED', 'CANCELLED']) {
      stubApi(
        baseRoutes(
          recordingStatusFixture({
            id: 'rec-detail',
            state: state as RecordingStatus['state'],
          }),
        ),
      );
      const view = renderApp('/recordings');
      await openDetail();
      expect(screen.queryByTestId('recording-stop-submit')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /取消/ })).not.toBeInTheDocument();
      view.unmount();
    }
    expect(
      vi
        .mocked(fetch)
        .mock.calls.some(([input]) => String(input).includes('/cancel')),
    ).toBe(false);
  });

  it('stops a recording with POST /stop, Idempotency-Key, CSRF and no If-Match, then updates detail and refreshes list', async () => {
    const activeDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'ACTIVE',
      revision: 1,
      updated_at: '2026-12-14T10:05:00Z',
    });
    const stoppedDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'COMPLETED',
      revision: 2,
      updated_at: '2026-12-14T10:06:00Z',
    });
    let stopped = false;
    const listStates: string[] = [];
    const stopHeaders: Headers[] = [];
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': () => {
        const state = stopped ? stoppedDetail.state : activeDetail.state;
        listStates.push(state);
        return jsonResponse(
          200,
          recordingListFixture([{ ...(stopped ? stoppedDetail : activeDetail) }]),
        );
      },
      '/v1/recordings/rec-detail': () =>
        jsonResponse(200, stopped ? stoppedDetail : activeDetail),
      'POST /v1/recordings/rec-detail/stop': ({ init }) => {
        stopHeaders.push(new Headers(init?.headers));
        if (init?.body !== undefined) {
          throw new Error('stop must not send a body');
        }
        stopped = true;
        return jsonResponse(200, stoppedDetail);
      },
    });
    renderApp('/recordings');
    await openDetail();
    const listCallsBefore = listStates.length;
    fireEvent.click(screen.getByTestId('recording-stop-submit'));

    expect(await screen.findByText('已停止录制')).toBeVisible();
    await waitFor(() => {
      expect(
        within(screen.getByTestId('recording-detail-state')).getByText('COMPLETED', {
          selector: '.state-badge',
        }),
      ).toBeVisible();
    });
    expect(screen.queryByTestId('recording-stop-submit')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /取消/ })).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('/cancel');
    await waitFor(() => {
      expect(listStates.length).toBeGreaterThan(listCallsBefore);
    });
    const postCalls = vi
      .mocked(fetch)
      .mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/recordings/rec-detail/stop' &&
          init?.method === 'POST',
      );
    expect(postCalls).toHaveLength(1);
    expect(stopHeaders).toHaveLength(1);
    const headers = stopHeaders[0]!;
    expect(headers.get('Idempotency-Key')).toBeTruthy();
    expect(headers.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(headers.has('If-Match')).toBe(false);
    expect(stopHeaders[0]?.get('If-Match')).toBeNull();
  });

  it('disables duplicate stop and close while the stop request is in flight', async () => {
    const activeDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'ACTIVE',
    });
    const stoppedDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'COMPLETED',
    });
    let resolveStop!: (response: Response) => void;
    const pendingStop = new Promise<Response>((resolve) => {
      resolveStop = resolve;
    });
    let stopCallCount = 0;
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture([activeDetail]),
      ),
      '/v1/recordings/rec-detail': jsonResponse(200, activeDetail),
      'POST /v1/recordings/rec-detail/stop': () => {
        stopCallCount += 1;
        return pendingStop;
      },
    });
    renderApp('/recordings');
    await openDetail();
    const stopButton = screen.getByTestId('recording-stop-submit');
    fireEvent.click(stopButton);
    await waitFor(() => expect(stopButton).toBeDisabled());
    fireEvent.click(stopButton);
    expect(stopCallCount).toBe(1);
    const closeButton = screen.getByTestId('recording-detail-close');
    expect(closeButton).toBeDisabled();
    fireEvent.click(closeButton);
    expect(screen.getByTestId('recording-detail-content')).toBeVisible();

    await act(async () => {
      resolveStop(jsonResponse(200, stoppedDetail));
      await pendingStop;
    });
    expect(await screen.findByText('已停止录制')).toBeVisible();
    await waitFor(() => {
      expect(screen.queryByTestId('recording-stop-submit')).not.toBeInTheDocument();
    });
  });

  it.each([
    [400, 'bad_request', 'invalid stop', '提交失败'],
    [422, 'invalid_request', 'invalid stop', '提交内容无效'],
    [404, 'NOT_FOUND', 'recording gone', '资源不存在，已刷新'],
  ] as const)(
    'keeps the drawer and shows the shared %i error without auto-retry',
    async (status, code, message, title) => {
      const activeDetail = recordingStatusFixture({
        id: 'rec-detail',
        state: 'ACTIVE',
      });
      let stopCalls = 0;
      stubApi({
        '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
        '/v1/recordings': jsonResponse(
          200,
          recordingListFixture([activeDetail]),
        ),
        '/v1/recordings/rec-detail': jsonResponse(200, activeDetail),
        'POST /v1/recordings/rec-detail/stop': () => {
          stopCalls += 1;
          return writeErrorResponse(status, code, message, `req-stop-${status}`);
        },
      });
      renderApp('/recordings');
      await openDetail();
      fireEvent.click(screen.getByTestId('recording-stop-submit'));

      const banner = await screen.findByTestId('recording-stop-error');
      expect(banner).toHaveTextContent(title);
      expect(banner).toHaveTextContent(code);
      expect(banner).toHaveTextContent(message);
      expect(banner).toHaveTextContent(`req-stop-${status}`);
      expect(
        within(banner).queryByRole('button', { name: /重\s*试/ }),
      ).not.toBeInTheDocument();
      expect(stopCalls).toBe(1);
      expect(screen.getByTestId('recording-detail-content')).toBeVisible();
      expect(screen.getByTestId('recording-stop-submit')).toBeVisible();
      await new Promise((resolve) => setTimeout(resolve, 40));
      expect(stopCalls).toBe(1);
    },
  );

  it.each([
    ['503', 'SERVICE_UNAVAILABLE', 'busy'],
    ['network', 'NETWORK_ERROR', 'network down'],
  ] as const)(
    'retries %s stop with the same Idempotency-Key and no auto-retry',
    async (kind, code, message) => {
      const activeDetail = recordingStatusFixture({
        id: 'rec-detail',
        state: 'ACTIVE',
      });
      const stoppedDetail = recordingStatusFixture({
        id: 'rec-detail',
        state: 'COMPLETED',
      });
      let stopCalls = 0;
      const keys: string[] = [];
      const ifMatches: Array<string | null> = [];
      stubApi({
        '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
        '/v1/recordings': jsonResponse(
          200,
          recordingListFixture([activeDetail]),
        ),
        '/v1/recordings/rec-detail': jsonResponse(200, activeDetail),
        'POST /v1/recordings/rec-detail/stop': ({ init }) => {
          stopCalls += 1;
          const headers = new Headers(init?.headers);
          keys.push(headers.get('Idempotency-Key') ?? '');
          ifMatches.push(headers.get('If-Match'));
          if (stopCalls === 1) {
            if (kind === 'network') {
              throw new TypeError(message);
            }
            return writeErrorResponse(503, code, message, 'req-stop-503');
          }
          return jsonResponse(200, stoppedDetail);
        },
      });
      renderApp('/recordings');
      await openDetail();
      fireEvent.click(screen.getByTestId('recording-stop-submit'));

      const banner = await screen.findByTestId('recording-stop-error');
      expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
      expect(banner).toHaveTextContent('服务不可用');
      expect(banner).toHaveTextContent(code);
      expect(banner).toHaveTextContent(message);
      expect(stopCalls).toBe(1);
      expect(screen.getByTestId('recording-detail-content')).toBeVisible();

      fireEvent.click(within(banner).getByRole('button', { name: /重\s*试/ }));
      expect(await screen.findByText('已停止录制')).toBeVisible();
      expect(stopCalls).toBe(2);
      expect(keys).toHaveLength(2);
      expect(keys[0]).toBeTruthy();
      expect(keys[1]).toBe(keys[0]);
      expect(ifMatches).toEqual([null, null]);
      await waitFor(() => {
        expect(screen.queryByTestId('recording-stop-submit')).not.toBeInTheDocument();
      });
    },
  );

  it('renders recording reason codes as readable copy while retaining the raw reason title', async () => {
    const failed = recordingStatusFixture({
      id: 'rec-detail',
      state: 'FAILED',
      error: 'recorder_unavailable',
    });
    stubApi(baseRoutes(failed));
    renderApp('/recordings');
    await openDetail();

    const content = screen.getByTestId('recording-detail-content');
    const errorText = within(content).getByTestId('recording-detail-error-text');
    expect(errorText).toHaveTextContent('录制未实现（P1）');
    expect(errorText).not.toHaveTextContent('recorder_unavailable');
    expect(errorText).toHaveAttribute('title', 'recorder_unavailable');
  });

  it('renews CSRF once on 403 stop, reuses the same key, keeps the session and updates detail', async () => {
    const activeDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'ACTIVE',
    });
    const stoppedDetail = recordingStatusFixture({
      id: 'rec-detail',
      state: 'COMPLETED',
    });
    const renewed = { ...SESSION_TEST_DOUBLE, csrf_token: 'csrf-renewed-token' };
    let stopCalls = 0;
    const headersSeen: Headers[] = [];
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(
        200,
        recordingListFixture([activeDetail]),
      ),
      '/v1/recordings/rec-detail': jsonResponse(200, activeDetail),
      'POST /v1/ui/session/renew': jsonResponse(200, renewed),
      'POST /v1/recordings/rec-detail/stop': ({ init }) => {
        stopCalls += 1;
        headersSeen.push(new Headers(init?.headers));
        if (stopCalls === 1) {
          return writeErrorResponse(
            403,
            'CSRF_INVALID',
            'csrf rejected',
            'req-stop-403',
          );
        }
        return jsonResponse(200, stoppedDetail);
      },
    });
    renderApp('/recordings');
    await openDetail();
    fireEvent.click(screen.getByTestId('recording-stop-submit'));

    expect(await screen.findByText('已停止录制')).toBeVisible();
    expect(stopCalls).toBe(2);
    expect(headersSeen[0]?.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(headersSeen[1]?.get('X-CSRF-Token')).toBe('csrf-renewed-token');
    expect(headersSeen[1]?.get('Idempotency-Key')).toBe(
      headersSeen[0]?.get('Idempotency-Key'),
    );
    expect(headersSeen[0]?.has('If-Match')).toBe(false);
    expect(headersSeen[1]?.has('If-Match')).toBe(false);
    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe('csrf-renewed-token');
    await waitFor(() => {
      expect(screen.queryByTestId('recording-stop-submit')).not.toBeInTheDocument();
    });
  });
});
