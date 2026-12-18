import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { settingsSnapshotFixture } from '../test-utils/settingsFixtures';
import {
  ADMIN_SESSION,
  bodyOf,
  changeInput,
  fetchCalls,
  headerOf,
} from '../test-utils/settingsTestHelpers';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';

interface SshStatusOverrides {
  readonly enabled?: boolean;
  readonly root_password_login?: boolean;
  readonly expires_at?: string | null;
  readonly opened_at?: string | null;
  readonly opened_by?: string | null;
  readonly last_auto_disabled_at?: string | null;
  readonly server_time?: string;
  readonly disable_pending?: boolean;
}

function sshStatus(overrides: SshStatusOverrides = {}) {
  return {
    enabled: false,
    root_password_login: false,
    expires_at: null,
    opened_at: null,
    opened_by: null,
    last_auto_disabled_at: null,
    server_time: '2026-12-18T10:00:00Z',
    ...overrides,
  };
}

async function waitForSshSection(): Promise<void> {
  await screen.findByTestId('ssh-maintenance-section');
}

async function confirmOpen(password = 'admin-password'): Promise<void> {
  await screen.findByTestId('ssh-maintenance-admin-password');
  changeInput('ssh-maintenance-admin-password', password);
  fireEvent.click(screen.getByRole('button', { name: '确认' }));
}

describe('SettingsPage SSH maintenance', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows a capability gap instead of a fake switch when the endpoint is missing', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': errorResponse(
        404,
        'NOT_FOUND',
        'ssh maintenance is not served',
      ),
    });
    renderApp('/settings');

    const capability = await screen.findByTestId('ssh-maintenance-capability');
    expect(capability).toHaveTextContent('网关未提供 SSH 维护接口（HTTP 404）');
    expect(screen.queryByTestId('ssh-maintenance-switch')).not.toBeInTheDocument();
  });

  it('renders the closed state and PUTs an explicit enable with an idempotency key', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          enabled: true,
          root_password_login: true,
          expires_at: '2026-12-18T11:00:00Z',
          opened_at: '2026-12-18T10:00:00Z',
          opened_by: 'admin-1',
        }),
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已关闭',
    );
    expect(screen.getByTestId('ssh-maintenance-remaining')).toHaveTextContent(
      '未开启',
    );
    const toggle = screen.getByTestId('ssh-maintenance-switch');
    expect(toggle).not.toBeDisabled();

    fireEvent.click(toggle);
    expect(
      await screen.findByText('临时开启 root 密码登录，最长 24 小时，到期自动关闭'),
    ).toBeInTheDocument();
    await confirmOpen();

    await waitFor(() => {
      expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(1);
    });
    const put = fetchCalls('/v1/system/ssh-maintenance', 'PUT')[0];
    if (put === undefined) {
      throw new Error('missing SSH maintenance PUT');
    }
    expect(bodyOf(put)).toEqual({
      enabled: true,
      admin_password: 'admin-password',
    });
    expect(headerOf(put, 'Idempotency-Key')).toBeTruthy();
    expect(headerOf(put, 'X-CSRF-Token')).toBe(ADMIN_SESSION.csrf_token);
    expect(headerOf(put, 'If-Match')).toBeNull();
  });

  it('requires the admin password before opening the maintenance window', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    fireEvent.click(await screen.findByRole('button', { name: '确认' }));

    expect(
      await screen.findByTestId('ssh-maintenance-admin-password-error'),
    ).toHaveTextContent('请输入管理员密码');
    expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(0);
  });

  it('treats disable_pending as still closing instead of disabled', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          enabled: true,
          root_password_login: true,
          expires_at: '2026-12-18T11:00:00Z',
          opened_at: '2026-12-18T10:00:00Z',
          opened_by: 'admin-1',
          disable_pending: true,
        }),
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-state')).toHaveTextContent(
      '关闭处理中',
    );
    expect(screen.getByTestId('ssh-maintenance-state')).not.toHaveTextContent(
      '已关闭',
    );
    expect(screen.getByTestId('ssh-maintenance-switch')).toBeDisabled();
  });

  it('clears the admin password from the DOM after a successful open', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': ({ init }) => {
        const enabled = (JSON.parse(String(init?.body)) as { enabled: boolean }).enabled;
        return jsonResponse(
          200,
          sshStatus({
            enabled,
            root_password_login: enabled,
            expires_at: enabled ? '2026-12-18T11:00:00Z' : null,
            opened_at: enabled ? '2026-12-18T10:00:00Z' : null,
            opened_by: enabled ? 'admin-1' : null,
          }),
        );
      },
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    await confirmOpen();

    await waitFor(() => {
      expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
        '已开启',
      );
    });
    const password = screen.queryByTestId('ssh-maintenance-admin-password');
    if (password !== null) {
      expect(password).toHaveValue('');
    }
    expect(document.body.textContent ?? '').not.toContain('admin-password');
  });

  it.each([
    [401, 'invalid_admin_password'],
    [401, 'invalid_credentials'],
    [403, 'invalid_admin_password'],
  ])(
    'maps admin-password rejection (%i %s) under the input without closing the popover',
    async (status, code) => {
      stubApi({
        '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
        'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
        // A 403 may trigger the client's CSRF retry; the retried PUT carries
        // the same credential error and is the one surfaced inline.
        'POST /v1/ui/session/renew': jsonResponse(200, ADMIN_SESSION),
        'PUT /v1/system/ssh-maintenance': errorResponse(
          status,
          code,
          'admin credential rejected',
        ),
      });
      const { router, queryClient } = renderApp('/settings');
      queryClient.setQueryData(['marker'], 'keep');
      await waitForSshSection();

      fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
      await confirmOpen('wrong-admin-password');

      expect(
        await screen.findByTestId('ssh-maintenance-admin-password-error'),
      ).toHaveTextContent('管理员密码不正确');
      expect(screen.getByTestId('ssh-maintenance-admin-password')).toHaveValue('');
      expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
        '已关闭',
      );
      expect(screen.getByTestId('ssh-maintenance-switch')).toHaveAttribute(
        'aria-checked',
        'false',
      );
      expect(screen.queryByTestId('ssh-maintenance-write-error')).not.toBeInTheDocument();
      expect(router.state.location.pathname).toBe('/settings');
      expect(sessionStore.getSnapshot().csrfToken).toBe(ADMIN_SESSION.csrf_token);
      expect(queryClient.getQueryData(['marker'])).toBe('keep');
    },
  );

  it('clears the admin password when the confirmation is cancelled', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    const password = await screen.findByTestId('ssh-maintenance-admin-password');
    changeInput('ssh-maintenance-admin-password', 'admin-password');
    expect(password).toHaveValue('admin-password');
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    await waitFor(() => {
      expect(
        screen.queryByTestId('ssh-maintenance-admin-password'),
      ).not.toBeInTheDocument();
    });

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    expect(await screen.findByTestId('ssh-maintenance-admin-password')).toHaveValue(
      '',
    );
    expect(
      screen.queryByTestId('ssh-maintenance-admin-password-error'),
    ).not.toBeInTheDocument();
    expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(0);
  });

  it('shows an enabled countdown derived from expires_at and server_time', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          enabled: true,
          root_password_login: true,
          expires_at: '2026-12-18T11:00:00Z',
          opened_at: '2026-12-18T10:00:00Z',
          opened_by: 'admin-1',
        }),
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已开启',
    );
    expect(screen.getByTestId('ssh-maintenance-remaining').textContent ?? '').toMatch(
      /^0[01]:[0-5][0-9]:[0-5][0-9]$/,
    );
    expect(screen.getByTestId('ssh-maintenance-opened-by')).toHaveTextContent(
      'admin-1',
    );
  });

  it('does not issue a second enable and keeps the original server expiry', async () => {
    const expiresAt = '2026-12-18T11:00:00Z';
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': ({ init }) => {
        const body = JSON.parse(String(init?.body)) as { enabled: boolean };
        return jsonResponse(
          200,
          sshStatus({
            enabled: body.enabled,
            root_password_login: body.enabled,
            expires_at: body.enabled ? expiresAt : null,
            opened_at: body.enabled ? '2026-12-18T10:00:00Z' : null,
            opened_by: body.enabled ? 'admin-1' : null,
          }),
        );
      },
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    await confirmOpen();

    await waitFor(() => {
      expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
        '已开启',
      );
    });
    // Refetching the already-enabled state must not trigger a second enable
    // request that could extend the expiry.
    expect(screen.getByTestId('ssh-maintenance-switch')).toHaveAttribute(
      'aria-checked',
      'true',
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    const enablePuts = fetchCalls('/v1/system/ssh-maintenance', 'PUT');
    expect(enablePuts).toHaveLength(1);
    const put = enablePuts[0];
    if (put === undefined) {
      throw new Error('missing SSH maintenance enable PUT');
    }
    expect(bodyOf(put)).toEqual({
      enabled: true,
      admin_password: 'admin-password',
    });
    expect(screen.getByTestId('ssh-maintenance-remaining').textContent ?? '').toMatch(
      /^0[01]:[0-5][0-9]:[0-5][0-9]$/,
    );
  });

  it('renders the server-confirmed automatic close with its timestamp', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          opened_at: '2026-12-18T09:00:00Z',
          opened_by: 'admin-1',
          last_auto_disabled_at: '2026-12-18T10:00:00Z',
        }),
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已自动关闭',
    );
    expect(
      screen.getByTestId('ssh-maintenance-last-auto-disabled'),
    ).toHaveTextContent('2026-12-18 10:00:00 UTC');
  });

  it('keeps the switch read-only for operators with a permission explanation', async () => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-switch')).toBeDisabled();
    expect(screen.getByTestId('ssh-maintenance-operator-hint')).toHaveTextContent(
      '需要管理员权限',
    );
  });

  it('shows a read error banner with code and request id', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      '/v1/system/ssh-maintenance': errorResponse(
        503,
        'SERVICE_UNAVAILABLE',
        'ssh maintenance unavailable',
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    const banner = await screen.findByTestId('ssh-maintenance-error');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(banner).toHaveTextContent('test-request');
    expect(screen.queryByTestId('ssh-maintenance-switch')).not.toBeInTheDocument();
  });


  it('takes the post-close state from the PUT response without another GET', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          enabled: true,
          root_password_login: true,
          expires_at: '2026-12-18T11:00:00Z',
          opened_at: '2026-12-18T10:00:00Z',
          opened_by: 'admin-1',
        }),
      ),
      'PUT /v1/system/ssh-maintenance': ({ init }) => {
        const body = JSON.parse(String(init?.body)) as { enabled: boolean };
        return jsonResponse(
          200,
          sshStatus({
            enabled: body.enabled,
            root_password_login: body.enabled,
            expires_at: body.enabled ? '2026-12-18T11:00:00Z' : null,
            opened_at: '2026-12-18T10:00:00Z',
            opened_by: 'admin-1',
          }),
        );
      },
    });
    renderApp('/settings');
    await waitForSshSection();

    expect(await screen.findByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已开启',
    );
    expect(screen.queryByText(/操作中|待生效/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('ssh-maintenance-switch'));

    await waitFor(() => {
      expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(1);
    });
    const put = fetchCalls('/v1/system/ssh-maintenance', 'PUT')[0];
    if (put === undefined) {
      throw new Error('missing SSH maintenance close PUT');
    }
    expect(bodyOf(put)).toEqual({ enabled: false });
    expect(
      screen.queryByText('临时开启 root 密码登录，最长 24 小时，到期自动关闭'),
    ).not.toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
        '已关闭',
      );
    });
    expect(fetchCalls('/v1/system/ssh-maintenance', 'GET')).toHaveLength(1);
    expect(screen.queryByText(/操作中|待生效/)).not.toBeInTheDocument();
  });

  it('shows a write error banner when the close request fails', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(
        200,
        sshStatus({
          enabled: true,
          root_password_login: true,
          expires_at: '2026-12-18T11:00:00Z',
          opened_at: '2026-12-18T10:00:00Z',
          opened_by: 'admin-1',
        }),
      ),
      'PUT /v1/system/ssh-maintenance': errorResponse(
        503,
        'SERVICE_UNAVAILABLE',
        'ssh maintenance write failed',
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));

    const banner = await screen.findByTestId('ssh-maintenance-write-error');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent('已开启');
  });

  it('keeps the confirmation open and asks for the password again after a 503', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': errorResponse(
        503,
        'SERVICE_UNAVAILABLE',
        'ssh maintenance write failed',
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    await confirmOpen();

    const inline = await screen.findByTestId(
      'ssh-maintenance-admin-password-error',
    );
    expect(inline).toHaveTextContent('请重新输入管理员密码后重试');
    expect(screen.getByTestId('ssh-maintenance-admin-password')).toHaveValue('');
    expect(screen.getByRole('button', { name: '确认' })).toBeInTheDocument();
    expect(
      screen.queryByTestId('ssh-maintenance-write-error'),
    ).not.toBeInTheDocument();
    expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(1);
    expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已关闭',
    );
    expect(screen.getByTestId('ssh-maintenance-switch')).toHaveAttribute(
      'aria-checked',
      'false',
    );
  });

  it('keeps the confirmation open for other failures and shows the inline error', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, settingsSnapshotFixture()),
      'GET /v1/system/ssh-maintenance': jsonResponse(200, sshStatus()),
      'PUT /v1/system/ssh-maintenance': errorResponse(
        500,
        'INTERNAL_ERROR',
        'ssh maintenance write exploded',
      ),
    });
    renderApp('/settings');
    await waitForSshSection();

    fireEvent.click(await screen.findByTestId('ssh-maintenance-switch'));
    await confirmOpen();

    const inline = await screen.findByTestId(
      'ssh-maintenance-admin-password-error',
    );
    expect(inline).not.toBeEmptyDOMElement();
    expect(screen.getByTestId('ssh-maintenance-admin-password')).toHaveValue('');
    expect(
      screen.queryByTestId('ssh-maintenance-write-error'),
    ).not.toBeInTheDocument();
    expect(fetchCalls('/v1/system/ssh-maintenance', 'PUT')).toHaveLength(1);
    expect(screen.getByTestId('ssh-maintenance-state')).toHaveTextContent(
      '已关闭',
    );
  });
});
