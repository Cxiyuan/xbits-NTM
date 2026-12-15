import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  capabilitiesFixture,
  downloadTicketFixture,
  recordingListFixture,
  recordingStatusFixture,
} from '../test-utils/apiFixtures';
import type { RecordingStatus } from '../api/types';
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

const SECRET = 'ticket-secret-value-0123456789abcdef';

function errorResponse(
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

function downloadableRecording(id = 'rec-a'): RecordingStatus {
  return recordingStatusFixture({
    id,
    state: 'COMPLETED',
    artifact: {
      available: true,
      size_bytes: 1024,
      sha256: 'a'.repeat(64),
      remote_state: 'CONFIRMED',
    },
    manifest: {
      ...recordingStatusFixture({ id }).manifest!,
      complete: true,
    },
  });
}

function ticketCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input]) => secretPath(String(input), '/download-ticket'),
    );
}

function secretPath(url: string, suffix: string): boolean {
  return url.endsWith(suffix);
}

function artifactCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(([input]) => String(input).endsWith('/artifact'));
}

function binaryResponse(): Response {
  return new Response('pcapng-bytes', {
    status: 200,
    headers: { 'content-type': 'application/octet-stream' },
  });
}

function detailCalls(id = 'rec-a') {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === `/v1/recordings/${id}` &&
        (init?.method ?? 'GET') === 'GET',
    );
}

describe('P-4 download UI integration', () => {
  let anchors: Array<{ readonly download: string; readonly href: string }>;

  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    anchors = [];
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      value: vi.fn(() => 'blob:fake-object-url'),
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      value: vi.fn(),
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      anchors.push({ download: this.download, href: this.href });
    });
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('prevents duplicate list downloads while pending, downloads the blob cleanly, and never exposes the ticket', async () => {
    let resolveTicket!: (response: Response) => void;
    const pendingTicket = new Promise<Response>((resolve) => {
      resolveTicket = resolve;
    });
    let ticketRequested = 0;
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(200, recordingListFixture([downloadableRecording()])),
      'POST /v1/recordings/rec-a/download-ticket': () => {
        ticketRequested += 1;
        return pendingTicket;
      },
      '/v1/recordings/rec-a/artifact': () => binaryResponse(),
    });
    renderApp('/recordings');
    const downloadButton = await screen.findByTestId('download-recording-rec-a');
    fireEvent.click(downloadButton);
    fireEvent.click(downloadButton);
    await waitFor(() => expect(ticketRequested).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(ticketCalls()).toHaveLength(1);
    expect(artifactCalls()).toHaveLength(0);

    await act(async () => {
      resolveTicket(
        jsonResponse(201, downloadTicketFixture({ ticket: SECRET })),
      );
      await pendingTicket;
    });
    await waitFor(() => expect(anchors).toHaveLength(1));
    expect(artifactCalls()).toHaveLength(1);
    expect(ticketCalls()).toHaveLength(1);
    expect(anchors[0]).toEqual({
      download: 'recording-rec-a.pcapng',
      href: 'blob:fake-object-url',
    });
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:fake-object-url');
    expect(document.body.innerHTML).not.toContain(SECRET);
    expect(document.querySelectorAll('a.download-anchor')).toHaveLength(0);
  });

  it('shows a detail download error with request_id without closing the detail Drawer or losing context', async () => {
    const detail = downloadableRecording();
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(200, recordingListFixture([detail])),
      '/v1/recordings/rec-a': jsonResponse(200, detail),
      'POST /v1/recordings/rec-a/download-ticket': () =>
        errorResponse(
          503,
          'SERVICE_UNAVAILABLE',
          'download ticket service down',
          'req-detail-download-503',
        ),
    });
    renderApp('/recordings');
    fireEvent.click(await screen.findByTestId('recording-detail-rec-a'));
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent(
      'rec-a',
    );
    const detailButton = await screen.findByTestId('detail-download-recording-rec-a');
    fireEvent.click(detailButton);

    const error = await screen.findByTestId('recording-download-error');
    expect(error).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(error).toHaveTextContent('服务不可用');
    expect(error).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(error).toHaveTextContent('req-detail-download-503');
    expect(screen.getByTestId('recording-detail-content')).toBeVisible();
    expect(screen.getByTestId('recording-detail-id')).toHaveTextContent('rec-a');
    expect(screen.queryByTestId('recording-detail-close')).toBeVisible();
    expect(artifactCalls()).toHaveLength(0);
    expect(anchors).toHaveLength(0);
    expect(document.body.innerHTML).not.toContain(SECRET);
  });

  it('shows list download errors in the shared banner with code/request_id and keeps the list actionable', async () => {
    const detail = downloadableRecording();
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': jsonResponse(200, recordingListFixture([detail])),
      'POST /v1/ui/session/renew': () =>
        errorResponse(403, 'CSRF_INVALID', 'renew denied', 'req-renew-403'),
      'POST /v1/recordings/rec-a/download-ticket': () =>
        errorResponse(
          403,
          'FORBIDDEN',
          'download forbidden',
          'req-list-download-403',
        ),
    });
    renderApp('/recordings');
    fireEvent.click(await screen.findByTestId('download-recording-rec-a'));
    const error = await screen.findByTestId('recording-list-download-error');
    expect(error).toHaveAttribute('data-error-kind', 'forbidden');
    expect(error).toHaveTextContent('无权限下载产物');
    expect(error).toHaveTextContent('FORBIDDEN');
    expect(error).toHaveTextContent('req-list-download-403');
    expect(error).toHaveTextContent('download forbidden');
    expect(error).not.toHaveTextContent(SECRET);
    expect(document.body.innerHTML).not.toContain(SECRET);
    expect(screen.getByTestId('download-recording-rec-a')).toBeVisible();
    expect(artifactCalls()).toHaveLength(0);
  });

  it('refreshes list and detail on a download 404 while keeping the detail Drawer open', async () => {
    const detail = downloadableRecording();
    let listFetches = 0;
    let detailFetches = 0;
    stubApi({
      '/v1/capture/capabilities': jsonResponse(200, capabilitiesFixture()),
      '/v1/recordings': () => {
        listFetches += 1;
        return jsonResponse(200, recordingListFixture([detail]));
      },
      '/v1/recordings/rec-a': () => {
        detailFetches += 1;
        return jsonResponse(200, detail);
      },
      'POST /v1/recordings/rec-a/download-ticket': () =>
        errorResponse(404, 'NOT_FOUND', 'artifact gone', 'req-download-404'),
    });
    renderApp('/recordings');
    fireEvent.click(await screen.findByTestId('recording-detail-rec-a'));
    expect(await screen.findByTestId('recording-detail-id')).toHaveTextContent(
      'rec-a',
    );
    await waitFor(() => expect(detailCalls()).toHaveLength(1));
    const listBefore = listFetches;
    const detailBefore = detailFetches;
    fireEvent.click(
      await screen.findByTestId('detail-download-recording-rec-a'),
    );

    const error = await screen.findByTestId('recording-download-error');
    expect(error).toHaveTextContent('下载失败：资源不存在');
    expect(error).toHaveTextContent('req-download-404');
    await waitFor(() => {
      expect(listFetches).toBeGreaterThan(listBefore);
      expect(detailFetches).toBeGreaterThan(detailBefore);
    });
    expect(screen.getByTestId('recording-detail-content')).toBeVisible();
    expect(screen.getByTestId('recording-detail-id')).toHaveTextContent('rec-a');
    expect(within(screen.getByTestId('recording-detail-content')).getByTestId(
      'recording-download-error',
    )).toBeVisible();
  });
});
