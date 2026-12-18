import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';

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
    vi.restoreAllMocks();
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

  it('stays on the login page when the session omits password_change_required', async () => {
    const { password_change_required: _flag, ...incomplete } = SESSION_TEST_DOUBLE;
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(201, incomplete));
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/login');

    await submitLogin('operator', 'correct horse battery');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'password_change_required',
    );
    expect(router.state.location.pathname).toBe('/login');
    expect(sessionStore.getSnapshot().status).toBe('anonymous');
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

  it('shows a 401 credential rejection inline without a global logout', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(401, {
        error: {
          code: 'invalid_credentials',
          message: 'invalid username or password',
          request_id: 'req-login-401',
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { router, queryClient } = renderApp(
      '/login?return_to=%2Fui%2Fcapture',
    );
    queryClient.setQueryData(['marker'], 'keep');
    const clear = vi.spyOn(sessionStore, 'clear');

    await submitLogin('operator', 'wrong-password');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      '用户名或密码错误',
    );
    expect(router.state.location.pathname).toBe('/login');
    expect(router.state.location.search).toBe('?return_to=%2Fui%2Fcapture');
    expect(sessionStore.getSnapshot().status).toBe('anonymous');
    expect(queryClient.getQueryData(['marker'])).toBe('keep');
    expect(clear).not.toHaveBeenCalled();
  });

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

  it.each([
    ['console_uninitialized', '控制台尚未初始化'],
    ['console_auth_unavailable', '认证服务不可用'],
  ])('maps 503 %s to its own message', async (code, expected) => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(503, {
        error: {
          code,
          message: 'console unavailable',
          request_id: `req-${code}`,
          timestamp: '2026-12-13T18:00:00Z',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/login');

    await submitLogin('operator', 'password');

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(expected);
    expect(alert).not.toHaveTextContent('服务不可用：');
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

  it('prefers the Retry-After header when the body has no seconds', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(
        429,
        {
          error: {
            code: 'RATE_LIMITED',
            message: 'too many attempts',
            request_id: 'req-429-header',
            timestamp: '2026-12-13T18:00:00Z',
          },
        },
        { 'retry-after': '45' },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/login');

    await submitLogin('operator', 'password');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      '尝试过多，请 45 秒后重试',
    );
  });

  it('prefers the Retry-After header over the body seconds', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(
        429,
        {
          error: {
            code: 'RATE_LIMITED',
            message: 'too many attempts',
            request_id: 'req-429-both',
            retry_after_seconds: 30,
            timestamp: '2026-12-13T18:00:00Z',
          },
        },
        { 'retry-after': '10' },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/login');

    await submitLogin('operator', 'password');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      '尝试过多，请 10 秒后重试',
    );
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
