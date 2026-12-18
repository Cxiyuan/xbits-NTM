import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import type { UiSessionPayload } from '../auth/sessionStore';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { settingsSnapshotFixture } from '../test-utils/settingsFixtures';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';

const FORCED_SESSION: UiSessionPayload = {
  ...SESSION_TEST_DOUBLE,
  password_change_required: true,
};

/** Minimal committed 0.4.1 response used as the valid baseline in shape tests. */
function validPasswordBody(): Record<string, unknown> {
  return {
    password_changed_at: '2026-12-18T10:00:00Z',
    root_password_rotated_at: '2026-12-18T10:00:01Z',
    root_password_rotated: true,
    session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
  };
}

function fill(label: string, value: string): void {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function submit(): void {
  if (screen.queryByLabelText('bootstrap 令牌') !== null) {
    fill('bootstrap 令牌', 'test-bootstrap-token');
  }
  fireEvent.click(screen.getByRole('button', { name: '修改密码' }));
}

function submitWithoutBootstrap(): void {
  fireEvent.click(screen.getByRole('button', { name: '修改密码' }));
}

describe('ChangePasswordPage', () => {
  beforeEach(() => {
    sessionStore.clear();
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('redirects a forced session to /change-password with return_to and no AppShell navigation', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, {}));
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/settings');

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/change-password');
    });
    // A forced session may only use the password endpoint, so the shell must
    // not fire any protected query before or after the redirect.
    expect(fetchMock).not.toHaveBeenCalled();
    expect(router.state.location.search).toBe('?return_to=%2Fui%2Fsettings');
    expect(await screen.findByTestId('forced-password-notice')).toHaveTextContent(
      '首次登录需修改初始密码',
    );
    expect(screen.queryByTestId('shell-page-title')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: '系统设置' })).not.toBeInTheDocument();
  });

  it('is reachable from the AppShell account area as a normal page', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, {})));
    renderApp('/change-password');

    expect(await screen.findByRole('heading', { name: '修改密码' })).toBeInTheDocument();
    expect(screen.getByTestId('account-change-password')).toHaveAttribute(
      'href',
      '/change-password',
    );
    expect(screen.getByTestId('shell-page-title')).toHaveTextContent('总览');
    expect(screen.queryByTestId('forced-password-notice')).not.toBeInTheDocument();
  });

  it.each([
    ['current-password', 'short', 'short', '至少 12 位'],
    [
      'same-password-123',
      'same-password-123',
      'same-password-123',
      '不得与当前密码相同',
    ],
    ['current-password', 'a'.repeat(12), 'b'.repeat(12), '两次输入的新密码不一致'],
  ])(
    'validates the new password before submitting (%s -> %s)',
    async (currentPassword, newPassword, confirmation, expected) => {
      sessionStore.setSession(FORCED_SESSION);
      const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, {}));
      vi.stubGlobal('fetch', fetchMock);
      renderApp('/change-password');

      fill('当前密码', currentPassword);
      fill('新密码', newPassword);
      fill('确认新密码', confirmation);
      submit();

      const error = await screen.findByTestId('password-change-error');
      expect(error).toHaveTextContent(expected);
      expect(
        fetchMock.mock.calls.some(([input]) => String(input) === '/v1/ui/password'),
      ).toBe(false);
    },
  );

  it('posts the password change, updates the session, and never renders a root password', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const changedSession: UiSessionPayload = {
      ...SESSION_TEST_DOUBLE,
      csrf_token: 'csrf-after-change-token-0123456789',
      password_change_required: false,
    };
    const rootSecret = 'root-password-must-never-render-7f3c';
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === '/v1/ui/password' && init?.method === 'POST') {
        return Promise.resolve(
          jsonResponse(200, {
            password_changed_at: '2026-12-18T10:00:00Z',
            root_password_rotated_at: '2026-12-18T10:00:01Z',
            root_password_rotated: true,
            session: changedSession,
            root_password: rootSecret,
          }),
        );
      }
      return Promise.resolve(jsonResponse(200, {}));
    });
    vi.stubGlobal('fetch', fetchMock);
    const { router } = renderApp('/change-password?return_to=%2Fui%2Fsettings');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    expect(await screen.findByTestId('password-change-success')).toHaveTextContent(
      '密码已更新，root 密码已同步重算',
    );
    expect(document.body.textContent ?? '').not.toContain(rootSecret);
    expect(screen.queryByText(/复制|下载/)).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(false);
    expect(sessionStore.getSnapshot().csrfToken).toBe(
      'csrf-after-change-token-0123456789',
    );

    const call = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input) === '/v1/ui/password' && init?.method === 'POST',
    );
    expect(call).toBeDefined();
    const [, init] = call as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({
      current_password: 'current-password',
      new_password: 'a-new-password-123',
      bootstrap_token: 'test-bootstrap-token',
    });
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBe(
      FORCED_SESSION.csrf_token,
    );
    expect(new Headers(init.headers).get('Idempotency-Key')).toHaveLength(36);

    fireEvent.click(screen.getByTestId('password-change-return'));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/settings');
    });
  });


  it('shows a 422 field locator on the new-password input, not as a global banner', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(422, {
          error: {
            code: 'invalid_password',
            message: 'new password rejected by policy',
            request_id: 'req-password-422',
            details: { field: 'new_password' },
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    await waitFor(() => {
      const item = screen.getByTestId('password-new').closest('.arco-form-item');
      expect(item).toHaveTextContent('new password rejected by policy');
    });
    expect(screen.queryByTestId('password-change-error')).not.toBeInTheDocument();
  });

  it('falls back to the short 422 copy when the server message is blank', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(422, {
          error: {
            code: 'invalid_password',
            message: '   ',
            request_id: 'req-password-422-blank',
            details: { field: 'new_password' },
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    await waitFor(() => {
      const item = screen.getByTestId('password-new').closest('.arco-form-item');
      expect(item).toHaveTextContent('新密码不符合要求');
    });
  });

  it('surfaces a 409 idempotency conflict once without retrying', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi.fn().mockResolvedValue(
      errorResponse(409, 'idempotency_key_conflict', 'key reused for another request'),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    expect(await screen.findByTestId('password-change-error')).toHaveTextContent(
      '提交内容已变化，请重新提交',
    );
    const calls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      );
    expect(calls()).toHaveLength(1);
    const firstKey = new Headers(
      (calls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);

    fetchMock.mockResolvedValue(
      jsonResponse(200, {
        password_changed_at: '2026-12-18T10:05:00Z',
        root_password_rotated_at: '2026-12-18T10:05:01Z',
        root_password_rotated: true,
        session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
      }),
    );
    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();
    expect(calls()).toHaveLength(2);
    const nextKey = new Headers(
      (calls()[1] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(nextKey).not.toBe(firstKey);
  });

  it('reuses the same key across the internal CSRF retry', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const passwordCalls: [string, RequestInit][] = [];
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/v1/ui/password') {
        passwordCalls.push([url, init ?? {}]);
        if (passwordCalls.length === 1) {
          return Promise.resolve(
            jsonResponse(403, {
              error: {
                code: 'CSRF_INVALID',
                message: 'csrf rejected',
                request_id: 'req-csrf',
                timestamp: '2026-12-18T10:00:00Z',
              },
            }),
          );
        }
        return Promise.resolve(
          jsonResponse(200, {
            password_changed_at: '2026-12-18T10:00:00Z',
            root_password_rotated_at: '2026-12-18T10:00:01Z',
            root_password_rotated: true,
            session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
          }),
        );
      }
      if (url === '/v1/ui/session/renew') {
        return Promise.resolve(
          jsonResponse(200, {
            ...SESSION_TEST_DOUBLE,
            csrf_token: 'csrf-renewed-token-0123456789',
          }),
        );
      }
      return Promise.resolve(jsonResponse(200, {}));
    });
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();
    expect(passwordCalls).toHaveLength(2);
    const [first, second] = passwordCalls;
    if (first === undefined || second === undefined) {
      throw new Error('missing password calls');
    }
    const firstKey = new Headers(first[1].headers).get('Idempotency-Key');
    const secondKey = new Headers(second[1].headers).get('Idempotency-Key');
    expect(secondKey).toBe(firstKey);
    expect(new Headers(first[1].headers).get('X-CSRF-Token')).toBe(
      FORCED_SESSION.csrf_token,
    );
    expect(new Headers(second[1].headers).get('X-CSRF-Token')).toBe(
      'csrf-renewed-token-0123456789',
    );
  });

  it('keeps the key after a network failure so a retry cannot rotate twice', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('network down'))
      .mockResolvedValueOnce(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: '2026-12-18T10:00:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();
    expect(await screen.findByTestId('password-change-error')).toBeInTheDocument();

    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();

    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      ) as [string, RequestInit][];
    const calls = passwordCalls();
    expect(calls).toHaveLength(2);
    const [firstCall, retryCall] = calls;
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('missing password calls');
    }
    expect(new Headers(retryCall[1].headers).get('Idempotency-Key')).toBe(
      new Headers(firstCall[1].headers).get('Idempotency-Key'),
    );
  });

  it('starts a new key after a 422 rejection', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(422, {
          error: {
            code: 'weak_password',
            message: 'new password rejected by policy',
            request_id: 'req-422-key',
            details: { field: 'new_password' },
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:01:00Z',
          root_password_rotated_at: '2026-12-18T10:01:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();
    await waitFor(() => {
      const item = screen.getByTestId('password-new').closest('.arco-form-item');
      expect(item).toHaveTextContent('new password rejected by policy');
    });

    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();

    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      ) as [string, RequestInit][];
    const calls = passwordCalls();
    expect(calls).toHaveLength(2);
    const [firstCall, retryCall] = calls;
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('missing password calls');
    }
    expect(new Headers(retryCall[1].headers).get('Idempotency-Key')).not.toBe(
      new Headers(firstCall[1].headers).get('Idempotency-Key'),
    );
  });

  it('shows a 400 idempotency_key_invalid as a form error without retrying', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(400, {
          error: {
            code: 'idempotency_key_invalid',
            message: 'idempotency key rejected',
            request_id: 'req-400-key',
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:01:00Z',
          root_password_rotated_at: '2026-12-18T10:01:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();
    expect(await screen.findByTestId('password-change-error')).toHaveTextContent(
      'idempotency_key_invalid',
    );

    // A 400 is a definite rejection: the same values start a new intent.
    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();

    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      ) as [string, RequestInit][];
    const calls = passwordCalls();
    expect(calls).toHaveLength(2);
    const [firstCall, retryCall] = calls;
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('missing password calls');
    }
    expect(new Headers(retryCall[1].headers).get('Idempotency-Key')).not.toBe(
      new Headers(firstCall[1].headers).get('Idempotency-Key'),
    );
  });

  it('keeps the key after a 503 so the retry is the same intent', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(503, {
          error: {
            code: 'root_password_rotation_failed',
            message: 'root rotation transaction rolled back',
            request_id: 'req-password-503',
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: '2026-12-18T10:00:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    const error = await screen.findByTestId('password-change-error');
    expect(error).toHaveTextContent('改密失败，请重试');
    expect(document.body.textContent ?? '').not.toContain('已重算');
    expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
    expect(sessionStore.getSnapshot().csrfToken).toBe(FORCED_SESSION.csrf_token);

    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();

    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      ) as [string, RequestInit][];
    const calls = passwordCalls();
    expect(calls).toHaveLength(2);
    const [firstCall, retryCall] = calls;
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('missing password calls');
    }
    expect(new Headers(retryCall[1].headers).get('Idempotency-Key')).toBe(
      new Headers(firstCall[1].headers).get('Idempotency-Key'),
    );
  });

  it('starts a new key after a 401 rejection', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(401, {
          error: {
            code: 'invalid_current_password',
            message: 'current password rejected',
            request_id: 'req-401-key',
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:01:00Z',
          root_password_rotated_at: '2026-12-18T10:01:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();
    expect(await screen.findByTestId('password-change-error')).toHaveTextContent(
      '当前密码或 bootstrap 令牌不正确',
    );

    submit();
    expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();

    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      ) as [string, RequestInit][];
    const calls = passwordCalls();
    expect(calls).toHaveLength(2);
    const [firstCall, retryCall] = calls;
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('missing password calls');
    }
    expect(new Headers(retryCall[1].headers).get('Idempotency-Key')).not.toBe(
      new Headers(firstCall[1].headers).get('Idempotency-Key'),
    );
  });

  it('rejects a 200 that omits the required rotated boolean', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: null,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    const error = await screen.findByTestId('password-change-error');
    expect(error).toHaveTextContent('改密响应不完整');
    expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
    expect(sessionStore.getSnapshot().csrfToken).toBe(FORCED_SESSION.csrf_token);
  });

  it.each([
    [
      'missing password_changed_at',
      () => {
        const body = validPasswordBody();
        delete body.password_changed_at;
        return body;
      },
    ],
    ['numeric password_changed_at', () => ({ ...validPasswordBody(), password_changed_at: 123 })],
    ['empty password_changed_at', () => ({ ...validPasswordBody(), password_changed_at: '' })],
    [
      'missing root_password_rotated_at key',
      () => {
        const body = validPasswordBody();
        delete body.root_password_rotated_at;
        return body;
      },
    ],
    [
      'wrong root_password_rotated_at type',
      () => ({ ...validPasswordBody(), root_password_rotated_at: 42 }),
    ],
    [
      'rotated true with a null rotated_at',
      () => ({
        ...validPasswordBody(),
        root_password_rotated: true,
        root_password_rotated_at: null,
      }),
    ],
    [
      'rotated false with a rotated_at string',
      () => ({
        ...validPasswordBody(),
        root_password_rotated: false,
        root_password_rotated_at: '2026-12-18T10:00:01Z',
      }),
    ],
    [
      'rotated true with an empty rotated_at',
      () => ({
        ...validPasswordBody(),
        root_password_rotated: true,
        root_password_rotated_at: '',
      }),
    ],
  ])(
    'rejects an incomplete 200 (%s) without touching the session or claiming success',
    async (_name, makeBody) => {
      sessionStore.setSession(FORCED_SESSION);
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(jsonResponse(200, makeBody()))
        .mockResolvedValueOnce(
          jsonResponse(200, {
            ...validPasswordBody(),
            session: {
              ...SESSION_TEST_DOUBLE,
              csrf_token: 'csrf-good-body-0123456789',
              password_change_required: false,
            },
          }),
        );
      vi.stubGlobal('fetch', fetchMock);
      renderApp('/change-password');

      fill('当前密码', 'current-password');
      fill('新密码', 'a-new-password-123');
      fill('确认新密码', 'a-new-password-123');
      submit();

      const error = await screen.findByTestId('password-change-error');
      expect(error).toHaveTextContent('改密响应不完整，请刷新后重新登录确认');
      expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
      expect(document.body.textContent ?? '').not.toContain('已重算');
      expect(sessionStore.getSnapshot().csrfToken).toBe(FORCED_SESSION.csrf_token);
      expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);

      // A malformed 200 is a definite outcome for key purposes: the next
      // submit is a new intent with a fresh key.
      const passwordCalls = () =>
        fetchMock.mock.calls.filter(
          ([input, init]) =>
            String(input) === '/v1/ui/password' && init?.method === 'POST',
        ) as [string, RequestInit][];
      const firstCall = passwordCalls()[0];
      if (firstCall === undefined) {
        throw new Error('missing first password call');
      }
      const firstKey = new Headers(firstCall[1].headers).get('Idempotency-Key');

      submit();
      expect(await screen.findByTestId('password-change-success')).toBeInTheDocument();
      const calls = passwordCalls();
      expect(calls).toHaveLength(2);
      const retry = calls[1];
      if (retry === undefined) {
        throw new Error('missing retry call');
      }
      expect(new Headers(retry[1].headers).get('Idempotency-Key')).not.toBe(
        firstKey,
      );
      expect(sessionStore.getSnapshot().csrfToken).toBe(
        'csrf-good-body-0123456789',
      );
    },
  );

  it('accepts only HTTP 200 as password-change success', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(201, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: '2026-12-18T10:00:01Z',
          root_password_rotated: true,
          session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    const error = await screen.findByTestId('password-change-error');
    expect(error).toHaveTextContent('改密响应不完整');
    expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
  });

  it('reports a non-rotated root without claiming the root password was recalculated', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: null,
          root_password_rotated: false,
          session: {
            ...SESSION_TEST_DOUBLE,
            csrf_token: 'csrf-after-non-rotated-0123456789',
            password_change_required: false,
          },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    const success = await screen.findByTestId('password-change-success');
    expect(success).toHaveTextContent(
      '密码已更新；下次开启 SSH 维护时按新密码生成 root 密码',
    );
    expect(success).not.toHaveTextContent('已同步重算');
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(false);
    expect(sessionStore.getSnapshot().csrfToken).toBe(
      'csrf-after-non-rotated-0123456789',
    );
  });

  it('requires and sends the bootstrap token in forced mode', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse(200, {
        password_changed_at: '2026-12-18T10:00:00Z',
        root_password_rotated_at: '2026-12-18T10:00:01Z',
        root_password_rotated: true,
        session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    fill('bootstrap 令牌', 'bootstrap-token-abc');
    submitWithoutBootstrap();

    await screen.findByTestId('password-change-success');
    const call = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input) === '/v1/ui/password' && init?.method === 'POST',
    );
    expect(call).toBeDefined();
    const [, init] = call as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({
      current_password: 'current-password',
      new_password: 'a-new-password-123',
      bootstrap_token: 'bootstrap-token-abc',
    });
  });

  it('blocks the forced form until a bootstrap token is entered', async () => {
    sessionStore.setSession(FORCED_SESSION);
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, {}));
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submitWithoutBootstrap();

    expect(await screen.findByText('请输入 bootstrap 令牌')).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([input]) => String(input) === '/v1/ui/password'),
    ).toBe(false);
  });

  it('maps a forced 401 to the combined password/token message', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        errorResponse(401, 'invalid_current_password', 'current password is wrong'),
      ),
    );
    const { router, queryClient } = renderApp('/change-password');
    queryClient.setQueryData(['marker'], 'keep');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    expect(await screen.findByTestId('password-change-error')).toHaveTextContent(
      '当前密码或 bootstrap 令牌不正确',
    );
    expect(router.state.location.pathname).toBe('/change-password');
    expect(queryClient.getQueryData(['marker'])).toBe('keep');
    expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
    expect(sessionStore.getSnapshot().csrfToken).toBe(FORCED_SESSION.csrf_token);
  });

  it('hides and omits the bootstrap token for a normal password change', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    const fetchMock = vi.fn((_input: RequestInfo | URL, _init?: RequestInit) =>
      Promise.resolve(
        jsonResponse(200, {
          password_changed_at: '2026-12-18T10:00:00Z',
          root_password_rotated_at: null,
          root_password_rotated: false,
          session: SESSION_TEST_DOUBLE,
        }),
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    expect(screen.queryByLabelText('bootstrap 令牌')).not.toBeInTheDocument();
    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    await screen.findByTestId('password-change-success');
    const call = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input) === '/v1/ui/password' && init?.method === 'POST',
    );
    expect(call).toBeDefined();
    const [, init] = call as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({
      current_password: 'current-password',
      new_password: 'a-new-password-123',
    });
  });

  it('shows the normal-mode 401 copy inline without navigating', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    stubApi({
      'POST /v1/ui/password': errorResponse(
        401,
        'invalid_current_password',
        'current password is wrong',
      ),
    });
    const { router, queryClient } = renderApp('/change-password');
    queryClient.setQueryData(['marker'], 'keep');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    expect(await screen.findByTestId('password-change-error')).toHaveTextContent(
      '当前密码不正确',
    );
    expect(router.state.location.pathname).toBe('/change-password');
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(queryClient.getQueryData(['marker'])).toBe('keep');
  });

  it('ignores a duplicate submit while the first request is in flight', async () => {
    sessionStore.setSession(FORCED_SESSION);
    let resolveRequest: ((response: Response) => void) | undefined;
    const fetchMock = vi.fn(
      (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Promise<Response>((resolve) => {
          resolveRequest = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    const passwordCalls = () =>
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input) === '/v1/ui/password' && init?.method === 'POST',
      );

    submit();
    await waitFor(() => {
      expect(passwordCalls()).toHaveLength(1);
    });
    submit();
    expect(passwordCalls()).toHaveLength(1);

    resolveRequest?.(
      jsonResponse(200, {
        password_changed_at: '2026-12-18T10:00:00Z',
        root_password_rotated_at: '2026-12-18T10:00:01Z',
        root_password_rotated: true,
        session: { ...SESSION_TEST_DOUBLE, password_change_required: false },
      }),
    );
    await screen.findByTestId('password-change-success');
  });

  it('turns a global 403 password_change_required into the forced change page', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    stubApi({
      '/v1/capture': errorResponse(
        403,
        'password_change_required',
        'a password change is required',
      ),
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
    });
    const { router } = renderApp('/settings');

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/change-password');
    });
    expect(router.state.location.search).toBe('?return_to=%2Fui%2Fsettings');
    expect(await screen.findByTestId('forced-password-notice')).toHaveTextContent(
      '首次登录需修改初始密码',
    );
    expect(screen.queryByText(/无权限执行该操作/)).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION_TEST_DOUBLE.csrf_token);
  });

  it('reports a missing password endpoint and keeps the forced session unchanged', async () => {
    sessionStore.setSession(FORCED_SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(404, {
          error: {
            code: 'NOT_FOUND',
            message: 'password endpoint is not served',
            request_id: 'req-password-404',
            timestamp: '2026-12-18T10:00:00Z',
          },
        }),
      ),
    );
    renderApp('/change-password');

    fill('当前密码', 'current-password');
    fill('新密码', 'a-new-password-123');
    fill('确认新密码', 'a-new-password-123');
    submit();

    const error = await screen.findByTestId('password-change-error');
    expect(error).toHaveTextContent('网关未提供改密接口（HTTP 404）');
    expect(screen.queryByTestId('password-change-success')).not.toBeInTheDocument();
    expect(sessionStore.getSnapshot().passwordChangeRequired).toBe(true);
    expect(sessionStore.getSnapshot().csrfToken).toBe(FORCED_SESSION.csrf_token);
  });
});
