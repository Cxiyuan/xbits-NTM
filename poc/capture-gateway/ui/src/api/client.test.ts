import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from './client';
import { ApiError } from './errors';

const CSRF_ERROR = {
  error: {
    code: 'CSRF_INVALID',
    message: 'csrf token rejected',
    request_id: 'req-csrf',
    timestamp: '2026-12-13T18:00:00Z',
  },
};

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function createHarness(initialToken: string | null = 'csrf-old') {
  let csrfToken = initialToken;
  const fetchMock = vi.fn();
  const renewSession = vi.fn(async () => {
    csrfToken = 'csrf-new';
    return csrfToken;
  });
  const onUnauthorized = vi.fn();
  const client = new ApiClient({
    getCsrfToken: () => csrfToken,
    renewSession,
    onUnauthorized,
    fetchImpl: fetchMock,
  });
  return { client, fetchMock, renewSession, onUnauthorized };
}

function firstCall(fetchMock: ReturnType<typeof vi.fn>): [string, RequestInit] {
  const call = fetchMock.mock.calls[0];
  if (call === undefined) {
    throw new Error('fetch was not called');
  }
  return call as [string, RequestInit];
}

describe('ApiClient read requests', () => {
  it('uses same-origin credentials and never sends CSRF on GET', async () => {
    const { client, fetchMock } = createHarness();
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { ok: true }));

    await expect(client.request('/v1/metrics')).resolves.toEqual({ ok: true });

    const [url, init] = firstCall(fetchMock);
    expect(url).toBe('/v1/metrics');
    expect(init.method).toBe('GET');
    expect(init.credentials).toBe('same-origin');
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBeNull();
    expect(new Headers(init.headers).get('Accept')).toBe('application/json');
  });

  it('returns undefined for 204 responses', async () => {
    const { client, fetchMock } = createHarness();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

    await expect(client.request('/v1/ui/session', { method: 'DELETE' })).resolves.toBeUndefined();
  });
});

describe('ApiClient write requests', () => {
  it('attaches the CSRF header and JSON body', async () => {
    const { client, fetchMock } = createHarness('csrf-abc');
    fetchMock.mockResolvedValueOnce(jsonResponse(201, { csrf_token: 'next' }));

    await client.request('/v1/ui/session', {
      method: 'POST',
      headers: { Authorization: 'Bearer secret' },
      body: { hello: 'world' },
    });

    const [, init] = firstCall(fetchMock);
    const headers = new Headers(init.headers);
    expect(headers.get('X-CSRF-Token')).toBe('csrf-abc');
    expect(headers.get('Content-Type')).toBe('application/json');
    expect(headers.get('Authorization')).toBe('Bearer secret');
    expect(init.body).toBe('{"hello":"world"}');
  });

  it('omits the CSRF header while no token is held', async () => {
    const { client, fetchMock } = createHarness(null);
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

    await client.request('/v1/ui/session', { method: 'DELETE' });

    const [, init] = firstCall(fetchMock);
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBeNull();
  });

  it('renews the token and retries exactly once on 403', async () => {
    const { client, fetchMock, renewSession } = createHarness('csrf-stale');
    fetchMock
      .mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR))
      .mockResolvedValueOnce(jsonResponse(200, { applied: true }));

    await expect(client.request('/v1/ui/session/renew', { method: 'POST' })).resolves.toEqual({
      applied: true,
    });

    expect(renewSession).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [, retryInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(new Headers(retryInit.headers).get('X-CSRF-Token')).toBe('csrf-new');
  });

  it('does not retry or clear the session when renewal fails with 403', async () => {
    const fetchMock = vi.fn();
    const renewSession = vi.fn(async () => null);
    const onUnauthorized = vi.fn();
    const client = new ApiClient({
      getCsrfToken: () => 'csrf-stale',
      renewSession,
      onUnauthorized,
      fetchImpl: fetchMock,
    });
    fetchMock.mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR));

    await expect(client.request('/v1/ui/session', { method: 'DELETE' })).rejects.toMatchObject({
      status: 403,
      code: 'CSRF_INVALID',
      requestId: 'req-csrf',
    });
    expect(renewSession).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('does not retry a second 403', async () => {
    const { client, fetchMock, renewSession } = createHarness('csrf-stale');
    fetchMock
      .mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR))
      .mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR));

    await expect(client.request('/v1/ui/session/renew', { method: 'POST' })).rejects.toMatchObject(
      { status: 403, code: 'CSRF_INVALID', requestId: 'req-csrf' },
    );
    expect(renewSession).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('never renews for a 403 on a read request', async () => {
    const { client, fetchMock, renewSession } = createHarness();
    fetchMock.mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR));

    await expect(client.request('/v1/metrics')).rejects.toBeInstanceOf(ApiError);
    expect(renewSession).not.toHaveBeenCalled();
  });

  it('honours csrfRetry: false for session bootstrap calls', async () => {
    const { client, fetchMock, renewSession } = createHarness();
    fetchMock.mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR));

    await expect(
      client.request('/v1/ui/session', { method: 'POST', csrfRetry: false }),
    ).rejects.toMatchObject({ status: 403 });
    expect(renewSession).not.toHaveBeenCalled();
  });
});

describe('ApiClient failure mapping', () => {
  it('clears the session on 401 before surfacing the error', async () => {
    const { client, fetchMock, onUnauthorized } = createHarness();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(401, {
        error: {
          code: 'UNAUTHORIZED',
          message: 'session expired',
          request_id: 'req-401',
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );

    const error = await client.request('/v1/metrics').catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(401);
    expect((error as ApiError).code).toBe('UNAUTHORIZED');
    expect((error as ApiError).requestId).toBe('req-401');
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it.each([
    [409, 'CONFLICT'],
    [422, 'UNPROCESSABLE_ENTITY'],
    [501, 'NOT_IMPLEMENTED'],
    [503, 'SERVICE_UNAVAILABLE'],
  ])('maps %i into a structured ApiError', async (status, code) => {
    const { client, fetchMock } = createHarness();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(status, {
        error: {
          code,
          message: `${code} detail`,
          request_id: `req-${status}`,
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );

    const error = (await client
      .request('/v1/capture')
      .catch((cause: unknown) => cause)) as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(status);
    expect(error.code).toBe(code);
    expect(error.message).toBe(`${code} detail`);
    expect(error.requestId).toBe(`req-${status}`);
  });

  it('wraps transport failures', async () => {
    const { client, fetchMock } = createHarness();
    fetchMock.mockRejectedValueOnce(new TypeError('fetch failed'));

    await expect(client.request('/v1/metrics')).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
    });
  });

  it('keeps the response request id when the body is not JSON', async () => {
    const { client, fetchMock } = createHarness();
    fetchMock.mockResolvedValueOnce(
      new Response('<html>bad gateway</html>', {
        status: 502,
        headers: { 'x-request-id': 'hdr-9' },
      }),
    );

    await expect(client.request('/v1/metrics')).rejects.toMatchObject({
      status: 502,
      code: 'UNEXPECTED_RESPONSE',
      requestId: 'hdr-9',
    });
  });
});
