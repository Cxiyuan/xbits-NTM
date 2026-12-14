import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function submitToken(token: string): Promise<void> {
  fireEvent.change(screen.getByLabelText('访问令牌'), { target: { value: token } });
  fireEvent.click(screen.getByRole('button', { name: /登\s*录/ }));
}

describe('LoginPage', () => {
  beforeEach(() => {
    sessionStore.clear();
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('exchanges the bearer token, stores the session, and follows return_to', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(201, SESSION_TEST_DOUBLE));
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/login?return_to=%2Fui%2Fcapture');

    await submitToken('operator-token');

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/capture');
    });
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION_TEST_DOUBLE.csrf_token);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/v1/ui/session');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer operator-token');
    expect(init.credentials).toBe('same-origin');
  });

  it('surfaces ApiError details and stays anonymous when login fails', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(503, {
        error: {
          code: 'SERVICE_UNAVAILABLE',
          message: 'capture gateway is not ready',
          request_id: 'req-login-1',
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/login');

    await submitToken('operator-token');

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('capture gateway is not ready');
    expect(alert).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(alert).toHaveTextContent('req-login-1');
    expect(router.state.location.pathname).toBe('/login');
    expect(sessionStore.getSnapshot().status).toBe('anonymous');
  });

  it.each([
    [404, 'NOT_FOUND'],
    [501, 'NOT_IMPLEMENTED'],
  ])(
    'reports HTTP %i as a missing gateway session endpoint, not a token error',
    async (status, code) => {
      const fetchMock = vi.fn().mockResolvedValue(
        jsonResponse(status, {
          error: {
            code,
            message: 'session endpoint is not served',
            request_id: `req-${status}`,
            timestamp: '2026-12-13T18:00:00Z',
          },
        }),
      );
      vi.stubGlobal('fetch', fetchMock);
      const { router } = renderApp('/login');

      await submitToken('operator-token');

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('网关未提供会话接口');
      expect(alert).toHaveTextContent(`HTTP ${status}`);
      expect(alert).not.toHaveTextContent('session endpoint is not served');
      expect(alert).not.toHaveTextContent(code);
      expect(router.state.location.pathname).toBe('/login');
      expect(sessionStore.getSnapshot().status).toBe('anonymous');
    },
  );

  it.each([
    [401, 'AUTHENTICATION_REQUIRED', 'invalid operator token'],
    [403, 'FORBIDDEN', 'operator token is not allowed'],
  ])(
    'keeps the existing token/permission error for HTTP %i',
    async (status, code, message) => {
      const fetchMock = vi.fn().mockResolvedValue(
        jsonResponse(status, {
          error: {
            code,
            message,
            request_id: `req-${status}`,
            timestamp: '2026-12-13T18:00:00Z',
          },
        }),
      );
      vi.stubGlobal('fetch', fetchMock);
      const { router } = renderApp('/login');

      await submitToken('operator-token');

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(message);
      expect(alert).toHaveTextContent(code);
      expect(alert).toHaveTextContent(`req-${status}`);
      expect(alert).not.toHaveTextContent('网关未提供会话接口');
      expect(router.state.location.pathname).toBe('/login');
      expect(sessionStore.getSnapshot().status).toBe('anonymous');
    },
  );
});
