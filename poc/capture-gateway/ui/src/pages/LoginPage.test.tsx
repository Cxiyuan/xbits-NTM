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

async function submitLogin(username: string, password: string): Promise<void> {
  fireEvent.change(screen.getByLabelText('用户名'), { target: { value: username } });
  fireEvent.change(screen.getByLabelText('密码'), { target: { value: password } });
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

  it('exchanges username/password, stores the session, and follows return_to', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse(201, SESSION_TEST_DOUBLE));
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/login?return_to=%2Fui%2Fcapture');

    await submitLogin('operator', 'correct horse battery');

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/capture');
    });
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION_TEST_DOUBLE.csrf_token);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/v1/ui/session');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('Authorization')).toBeNull();
    expect(JSON.parse(String(init.body))).toEqual({
      username: 'operator',
      password: 'correct horse battery',
    });
    expect(init.credentials).toBe('same-origin');
  });

  it('renders username/password fields without any default-credential hint', () => {
    renderApp('/login');

    expect(screen.getByLabelText('用户名')).toHaveAttribute(
      'autocomplete',
      'username',
    );
    expect(screen.getByLabelText('密码')).toHaveAttribute(
      'autocomplete',
      'current-password',
    );
    expect(screen.queryByText(/默认账号|默认口令|xbitprobe/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText('访问令牌')).not.toBeInTheDocument();
  });

  it.each([
    [401, 'AUTHENTICATION_REQUIRED', 'invalid operator credential', '用户名或密码错误'],
    [403, 'FORBIDDEN', 'account is disabled', '账号不可用'],
  ])(
    'maps HTTP %i to stable account copy without echoing the server message',
    async (status, code, message, expected) => {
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

      await submitLogin('operator', 'wrong password');

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(expected);
      expect(alert).toHaveTextContent(`req-${status}`);
      expect(alert).not.toHaveTextContent(message);
      expect(router.state.location.pathname).toBe('/login');
      expect(sessionStore.getSnapshot().status).toBe('anonymous');
    },
  );

  it.each([
    [404, 'NOT_FOUND'],
    [501, 'NOT_IMPLEMENTED'],
  ])(
    'reports HTTP %i as a missing gateway session endpoint, not a credential error',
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

      await submitLogin('operator', 'password');

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('网关未提供会话接口');
      expect(alert).toHaveTextContent(`HTTP ${status}`);
      expect(alert).not.toHaveTextContent('session endpoint is not served');
      expect(router.state.location.pathname).toBe('/login');
      expect(sessionStore.getSnapshot().status).toBe('anonymous');
    },
  );

  it('labels 503 as service unavailable and keeps the request id', async () => {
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
    renderApp('/login');

    await submitLogin('operator', 'password');

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('服务不可用');
    expect(alert).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(alert).toHaveTextContent('req-login-1');
  });

  it('renders the 429 retry hint with the server-provided seconds', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(429, {
        error: {
          code: 'RATE_LIMITED',
          message: 'too many attempts',
          request_id: 'req-429',
          retry_after_seconds: 30,
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/login');

    await submitLogin('operator', 'password');

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('尝试过多，请 30 秒后重试');
  });

  it('omits the countdown when a 429 response carries no seconds', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(429, {
        error: {
          code: 'RATE_LIMITED',
          message: 'too many attempts',
          request_id: 'req-429',
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/login');

    await submitLogin('operator', 'password');

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('尝试过多');
    expect(alert).not.toHaveTextContent('秒后重试');
  });
});
