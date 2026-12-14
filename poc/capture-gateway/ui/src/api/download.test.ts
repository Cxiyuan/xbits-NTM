import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { sessionStore } from '../auth/session';
import { downloadTicketFixture } from '../test-utils/apiFixtures';
import { SESSION_TEST_DOUBLE } from '../test-utils/renderApp';
import { downloadRecordingArtifact } from './download';

const SECRET = 'ticket-secret-value-0123456789abcdef';

function errorEnvelope(
  status: number,
  code: string,
  message: string,
  requestId: string,
): Response {
  return new Response(
    JSON.stringify({
      error: {
        code,
        message,
        request_id: requestId,
        timestamp: '2026-12-14T10:00:00Z',
      },
    }),
    { status, headers: { 'content-type': 'application/json' } },
  );
}

function binaryResponse(): Response {
  return new Response('pcapng-bytes', {
    status: 200,
    headers: { 'content-type': 'application/octet-stream' },
  });
}

function ticketResponse(overrides: { ticket?: string; status?: number } = {}): Response {
  return new Response(
    JSON.stringify(
      downloadTicketFixture({
        ...(overrides.ticket === undefined ? {} : { ticket: overrides.ticket }),
      }),
    ),
    {
      status: overrides.status ?? 201,
      headers: { 'content-type': 'application/json' },
    },
  );
}

interface FetchCall {
  readonly url: string;
  readonly init: RequestInit | undefined;
}

function parseInit(init: RequestInit | undefined): {
  readonly method: string;
  readonly headers: Headers;
  readonly body: unknown;
  readonly credentials: RequestCredentials | undefined;
} {
  return {
    method: (init?.method ?? 'GET').toUpperCase(),
    headers: new Headers(init?.headers),
    body: init?.body,
    credentials: init?.credentials,
  };
}

describe('P-4 artifact download', () => {
  let anchors: Array<{
    readonly download: string;
    readonly href: string;
    readonly connected: boolean;
  }>;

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
      anchors.push({
        download: this.download,
        href: this.href,
        connected: this.isConnected,
      });
    });
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('requests a fresh ticket with key+CSRF, fetches the artifact with only the ticket header and same-origin credentials, triggers a blob anchor, revokes the URL and keeps the ticket secret', async () => {
    const calls: FetchCall[] = [];
    const responses = [ticketResponse(), binaryResponse()];
    const consoleSpies = (['log', 'info', 'warn', 'error', 'debug'] as const).map(
      (method) => vi.spyOn(console, method).mockImplementation(() => undefined),
    );
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      const next = responses.shift();
      if (next === undefined) {
        throw new Error(`unexpected fetch ${url}`);
      }
      return Promise.resolve(next);
    });

    const outcome = await downloadRecordingArtifact('rec-1');
    expect(outcome).toEqual({ error: null, notFound: false });
    expect(calls).toHaveLength(2);

    const ticketCall = calls[0]!;
    expect(ticketCall.url).toBe('/v1/recordings/rec-1/download-ticket');
    const ticketInit = parseInit(ticketCall.init);
    expect(ticketInit.method).toBe('POST');
    expect(ticketInit.headers.get('Idempotency-Key')).toBeTruthy();
    expect(ticketInit.headers.get('X-CSRF-Token')).toBe(
      SESSION_TEST_DOUBLE.csrf_token,
    );
    expect(ticketInit.headers.has('If-Match')).toBe(false);
    expect(ticketInit.body).toBeUndefined();

    const artifactCall = calls[1]!;
    expect(artifactCall.url).toBe('/v1/recordings/rec-1/artifact');
    expect(artifactCall.url).not.toContain('?');
    expect(artifactCall.url).not.toContain(SECRET);
    const artifactInit = parseInit(artifactCall.init);
    expect(artifactInit.method).toBe('GET');
    expect(artifactInit.credentials).toBe('same-origin');
    const headerNames = [...artifactInit.headers.keys()];
    expect(headerNames).toEqual(['artifact-ticket']);
    expect(artifactInit.headers.get('Artifact-Ticket')).toBe(SECRET);
    expect(artifactInit.headers.get('Accept')).toBeNull();
    expect(artifactInit.body).toBeUndefined();

    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:fake-object-url');
    expect(anchors).toHaveLength(1);
    expect(anchors[0]).toEqual({
      download: 'recording-rec-1.pcapng',
      href: 'blob:fake-object-url',
      connected: true,
    });
    expect(document.querySelectorAll('a.download-anchor')).toHaveLength(0);
    expect(document.body.innerHTML).not.toContain(SECRET);
    expect(document.body.textContent ?? '').not.toContain(SECRET);
    expect(JSON.stringify(window.localStorage)).not.toContain(SECRET);
    expect(JSON.stringify(window.sessionStorage)).not.toContain(SECRET);
    for (const spy of consoleSpies) {
      for (const args of spy.mock.calls) {
        expect(JSON.stringify(args)).not.toContain(SECRET);
      }
    }
  });

  it('automatically issues a new ticket once and retries a 410 with a new key/header, then succeeds', async () => {
    const keys: Array<string | null> = [];
    const tickets = ['ticket-one-secret', 'ticket-two-secret'];
    const calls: FetchCall[] = [];
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith('/download-ticket')) {
        keys.push(new Headers(init?.headers).get('Idempotency-Key'));
        return Promise.resolve(ticketResponse({ ticket: tickets.shift() }));
      }
      const artifactHeaders = new Headers(init?.headers);
      if (artifactHeaders.get('Artifact-Ticket') === 'ticket-one-secret') {
        return Promise.resolve(
          errorEnvelope(410, 'artifact_ticket_expired', 'expired', 'req-410-first'),
        );
      }
      return Promise.resolve(binaryResponse());
    });

    const outcome = await downloadRecordingArtifact('rec-1');
    expect(outcome).toEqual({ error: null, notFound: false });
    expect(calls.map((call) => call.url)).toEqual([
      '/v1/recordings/rec-1/download-ticket',
      '/v1/recordings/rec-1/artifact',
      '/v1/recordings/rec-1/download-ticket',
      '/v1/recordings/rec-1/artifact',
    ]);
    expect(keys).toHaveLength(2);
    expect(keys[0]).toBeTruthy();
    expect(keys[1]).toBeTruthy();
    expect(keys[1]).not.toBe(keys[0]);
    expect(new Headers(calls[1]!.init?.headers).get('Artifact-Ticket')).toBe(
      'ticket-one-secret',
    );
    expect(new Headers(calls[3]!.init?.headers).get('Artifact-Ticket')).toBe(
      'ticket-two-secret',
    );
    expect(anchors).toHaveLength(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledTimes(1);
    expect(document.body.innerHTML).not.toContain('ticket-one-secret');
    expect(document.body.innerHTML).not.toContain('ticket-two-secret');
  });

  it('shows the expired-ticket message after a second 410, stays bounded, and redacts the ticket from errors', async () => {
    const tickets = ['ticket-first-secret', 'ticket-second-secret'];
    const calls: FetchCall[] = [];
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith('/download-ticket')) {
        return Promise.resolve(ticketResponse({ ticket: tickets.shift() }));
      }
      const ticket = new Headers(init?.headers).get('Artifact-Ticket') ?? '';
      return Promise.resolve(
        errorEnvelope(
          410,
          'artifact_ticket_expired',
          `ticket ${ticket} expired`,
          'req-410',
        ),
      );
    });

    const outcome = await downloadRecordingArtifact('rec-1');
    expect(calls).toHaveLength(4);
    expect(outcome.notFound).toBe(false);
    expect(outcome.error?.title).toBe('下载凭据已过期，请重试');
    expect(outcome.error?.requestId).toBe('req-410');
    expect(JSON.stringify(outcome)).not.toContain('ticket-first-secret');
    expect(JSON.stringify(outcome)).not.toContain('ticket-second-secret');
    expect(document.body.innerHTML).not.toContain('ticket-first-secret');
    expect(document.body.innerHTML).not.toContain('ticket-second-secret');
    expect(URL.createObjectURL).not.toHaveBeenCalled();
    expect(anchors).toHaveLength(0);
  });

  it('maps ticket failures and 403/404/503/network artifact failures to short errors with request_id, without ticket leaks', async () => {
    const ticket503 = vi.fn(() =>
      Promise.resolve(
        errorEnvelope(503, 'SERVICE_UNAVAILABLE', 'ticket service down', 'req-ticket-503'),
      ),
    );
    vi.stubGlobal('fetch', ticket503);
    const ticketFail = await downloadRecordingArtifact('rec-1');
    expect(ticketFail.notFound).toBe(false);
    expect(ticketFail.error).toMatchObject({
      kind: 'service_unavailable',
      title: '服务不可用',
      code: 'SERVICE_UNAVAILABLE',
      requestId: 'req-ticket-503',
    });
    expect(ticket503).toHaveBeenCalledTimes(1);
    expect(URL.createObjectURL).not.toHaveBeenCalled();

    const ticket404 = vi.fn(() =>
      Promise.resolve(
        errorEnvelope(404, 'NOT_FOUND', 'no recording', 'req-ticket-404'),
      ),
    );
    vi.stubGlobal('fetch', ticket404);
    const missingTicket = await downloadRecordingArtifact('rec-1');
    expect(missingTicket.notFound).toBe(true);
    expect(missingTicket.error).toMatchObject({
      kind: 'not_found',
      title: '下载失败：资源不存在',
      requestId: 'req-ticket-404',
    });
    expect(ticket404).toHaveBeenCalledTimes(1);

    const cases: Array<{
      readonly status: number;
      readonly code: string;
      readonly title: string;
      readonly kind: string;
      readonly notFound: boolean;
      readonly requestId: string;
    }> = [
      {
        status: 403,
        code: 'FORBIDDEN',
        title: '无权限下载产物',
        kind: 'forbidden',
        notFound: false,
        requestId: 'req-403',
      },
      {
        status: 404,
        code: 'NOT_FOUND',
        title: '下载失败：资源不存在',
        kind: 'not_found',
        notFound: true,
        requestId: 'req-404',
      },
      {
        status: 503,
        code: 'SERVICE_UNAVAILABLE',
        title: '服务不可用',
        kind: 'service_unavailable',
        notFound: false,
        requestId: 'req-503',
      },
    ];
    for (const entry of cases) {
      let callCount = 0;
      vi.stubGlobal('fetch', (url: string, init?: RequestInit) => {
        callCount += 1;
        if (url.endsWith('/download-ticket')) {
          return Promise.resolve(ticketResponse());
        }
        const ticket = new Headers(init?.headers).get('Artifact-Ticket') ?? '';
        expect(init?.headers).toBeInstanceOf(Object);
        return Promise.resolve(
          errorEnvelope(
            entry.status,
            entry.code,
            `${entry.code} while downloading with ${ticket}`,
            entry.requestId,
          ),
        );
      });
      const outcome = await downloadRecordingArtifact('rec-1');
      expect(callCount).toBe(2);
      expect(outcome.notFound).toBe(entry.notFound);
      expect(outcome.error).toMatchObject({
        kind: entry.kind,
        title: entry.title,
        code: entry.code,
        requestId: entry.requestId,
      });
      expect(JSON.stringify(outcome)).not.toContain(SECRET);
    }

    let networkTicketIssued = false;
    vi.stubGlobal('fetch', (url: string) => {
      if (url.endsWith('/download-ticket')) {
        networkTicketIssued = true;
        return Promise.resolve(ticketResponse());
      }
      return Promise.reject(new TypeError('connection lost'));
    });
    const networkOutcome = await downloadRecordingArtifact('rec-1');
    expect(networkTicketIssued).toBe(true);
    expect(networkOutcome.notFound).toBe(false);
    expect(networkOutcome.error).toMatchObject({
      kind: 'service_unavailable',
      title: '服务不可用',
    });
    expect(JSON.stringify(networkOutcome)).not.toContain(SECRET);
    expect(URL.createObjectURL).not.toHaveBeenCalled();
  });

  it('cleans up URL/ticket and leaves no anchor when the blob download throws', async () => {
    vi.stubGlobal('fetch', (url: string) => {
      if (url.endsWith('/download-ticket')) {
        return Promise.resolve(ticketResponse());
      }
      return Promise.resolve(binaryResponse());
    });
    vi.mocked(HTMLAnchorElement.prototype.click).mockImplementation(() => {
      throw new Error('click blocked');
    });

    const outcome = await downloadRecordingArtifact('rec-1');
    expect(outcome.error).not.toBeNull();
    expect(outcome.notFound).toBe(false);
    expect(JSON.stringify(outcome)).not.toContain(SECRET);
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:fake-object-url');
    expect(document.querySelectorAll('a.download-anchor')).toHaveLength(0);
    expect(document.body.innerHTML).not.toContain(SECRET);
  });
});
