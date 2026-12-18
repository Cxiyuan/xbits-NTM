import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createPasswordChangeRequiredHandler,
  createUnauthorizedHandler,
  logout,
  registerUnauthorizedListener,
  renewSession,
  sessionStore,
} from './session';
import { SessionStore, type UiSessionPayload } from './sessionStore';

const SESSION: UiSessionPayload = {
  csrf_token: 'csrf-token-value',
  principal: {
    id: 'operator-1',
    display_name: 'Operator One',
    role: 'operator',
    permissions: ['settings:read'],
  },
  idle_expires_at: '2026-12-13T18:30:00Z',
  absolute_expires_at: '2026-12-13T22:00:00Z',
  password_change_required: false,
};

const RENEWED_SESSION = { ...SESSION, csrf_token: 'csrf-renewed-value' };

const CSRF_ERROR = {
  error: {
    code: 'CSRF_INVALID',
    message: 'csrf token rejected',
    request_id: 'req-csrf',
    timestamp: '2026-12-13T18:00:00Z',
  },
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function setLocation(path: string): void {
  window.history.replaceState({}, '', path);
}

describe('createUnauthorizedHandler', () => {
  afterEach(() => {
    setLocation('/');
  });

  it('clears the session and redirects to /ui/login with return_to', () => {
    setLocation('/ui/capture?feed=7');
    const store = new SessionStore();
    store.setSession(SESSION);
    const redirect = vi.fn();

    createUnauthorizedHandler(store, redirect)();

    expect(store.getSnapshot().status).toBe('anonymous');
    expect(redirect).toHaveBeenCalledWith(
      '/ui/login?return_to=%2Fui%2Fcapture%3Ffeed%3D7',
    );
  });

  it('handles concurrent 401s with a single clear and redirect', () => {
    setLocation('/ui/metrics?foo=bar');
    const store = new SessionStore();
    store.setSession(SESSION);
    const redirect = vi.fn();
    const cleanup = vi.fn();
    const unregister = registerUnauthorizedListener(cleanup);
    const handler = createUnauthorizedHandler(store, redirect);

    handler();
    handler();

    expect(store.getSnapshot().status).toBe('anonymous');
    expect(cleanup).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith(
      '/ui/login?return_to=%2Fui%2Fmetrics%3Ffoo%3Dbar',
    );
    unregister();
  });

  it('sanitises the current location before redirecting', () => {
    setLocation('/ui/');
    const store = new SessionStore();
    const redirect = vi.fn();

    createUnauthorizedHandler(store, redirect)();

    expect(redirect).toHaveBeenCalledWith('/ui/login?return_to=%2Fui%2F');
  });

  it('resets the handling latch after a new session is established', () => {
    setLocation('/ui/metrics?foo=bar');
    const store = new SessionStore();
    store.setSession(SESSION);
    const redirect = vi.fn();
    const handler = createUnauthorizedHandler(store, redirect);

    handler();
    handler();
    expect(redirect).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith(
      '/ui/login?return_to=%2Fui%2Fmetrics%3Ffoo%3Dbar',
    );

    store.setSession(RENEWED_SESSION);
    setLocation('/ui/capture?feed=9');
    handler();
    expect(redirect).toHaveBeenCalledTimes(2);
    expect(redirect).toHaveBeenLastCalledWith(
      '/ui/login?return_to=%2Fui%2Fcapture%3Ffeed%3D9',
    );
    expect(store.getSnapshot().status).toBe('anonymous');
  });

  it('does not reset the latch when the first 401 clears the session', () => {
    const store = new SessionStore();
    store.setSession(SESSION);
    const redirect = vi.fn();
    const handler = createUnauthorizedHandler(store, redirect);

    handler();
    handler();

    expect(store.getSnapshot().status).toBe('anonymous');
    expect(redirect).toHaveBeenCalledTimes(1);
  });

  it('clears the query-cache cleanup listeners on 401 and keeps return_to site-relative', () => {
    const store = new SessionStore();
    store.setSession(SESSION);
    const redirect = vi.fn();
    const cleanup = vi.fn();
    const unregister = registerUnauthorizedListener(cleanup);

    createUnauthorizedHandler(
      store,
      redirect,
      () => 'https://evil.example/ui/capture?feed=7',
    )();

    expect(cleanup).toHaveBeenCalledTimes(1);
    expect(redirect).toHaveBeenCalledWith('/ui/login?return_to=%2Fui%2F');
    unregister();
    redirect.mockClear();
    createUnauthorizedHandler(store, redirect, () => '/ui//evil')();
    expect(redirect).toHaveBeenCalledWith('/ui/login?return_to=%2Fui%2F');
  });
});

describe('createPasswordChangeRequiredHandler', () => {
  it('marks the session forced, preserves credentials, and resets page data', () => {
    const store = new SessionStore();
    store.setSession(SESSION);
    const cleanup = vi.fn();
    const unregister = registerUnauthorizedListener(cleanup);

    createPasswordChangeRequiredHandler(store)();

    expect(store.getSnapshot().status).toBe('authenticated');
    expect(store.getSnapshot().passwordChangeRequired).toBe(true);
    expect(store.getSnapshot().csrfToken).toBe(SESSION.csrf_token);
    expect(store.getSnapshot().principal).toEqual(SESSION.principal);
    expect(cleanup).toHaveBeenCalledTimes(1);
    unregister();
  });

  it('does not clear or redirect an anonymous session', () => {
    const store = new SessionStore();
    const cleanup = vi.fn();
    const unregister = registerUnauthorizedListener(cleanup);

    createPasswordChangeRequiredHandler(store)();

    expect(store.getSnapshot().status).toBe('anonymous');
    expect(store.getSnapshot().passwordChangeRequired).toBe(false);
    expect(cleanup).toHaveBeenCalledTimes(1);
    unregister();
  });
});

describe('renewSession', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStore.clear();
  });

  it('rejects a renewal without password_change_required and keeps the old session', async () => {
    sessionStore.setSession(SESSION);
    const { password_change_required: _flag, ...withoutFlag } = SESSION;
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, withoutFlag)));

    await expect(renewSession()).rejects.toMatchObject({
      code: 'UNEXPECTED_RESPONSE',
      message: '续期响应缺少 password_change_required，本地会话未更新',
    });

    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION.csrf_token);
    expect(sessionStore.getSnapshot().principal).toEqual(SESSION.principal);
  });

  it('keeps the current CSRF token when renewal omits it', async () => {
    sessionStore.setSession(SESSION);
    const { csrf_token: _csrf, ...withoutCsrf } = SESSION;
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, withoutCsrf)));

    await expect(renewSession()).resolves.toBe(SESSION.csrf_token);

    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION.csrf_token);
    expect(sessionStore.getSnapshot().principal).toEqual(SESSION.principal);
  });

  it('keeps the current principal when renewal omits it', async () => {
    sessionStore.setSession(SESSION);
    const { principal: _principal, ...withoutPrincipal } = SESSION;
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(200, { ...withoutPrincipal, csrf_token: 'csrf-renewed-value' }),
      ),
    );

    await expect(renewSession()).resolves.toBe('csrf-renewed-value');

    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe('csrf-renewed-value');
    expect(sessionStore.getSnapshot().principal).toEqual(SESSION.principal);
  });

  it('rejects a renewal that omits both CSRF and principal without clearing state', async () => {
    sessionStore.setSession(SESSION);
    const { csrf_token: _csrf, principal: _principal, ...rest } = SESSION;
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, rest)));

    await expect(renewSession()).rejects.toMatchObject({
      code: 'UNEXPECTED_RESPONSE',
    });

    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION.csrf_token);
  });

  it('keeps the existing session and CSRF token when renewal returns 403', async () => {
    sessionStore.setSession(SESSION);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(403, CSRF_ERROR)));

    await expect(renewSession()).resolves.toBeNull();

    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe(SESSION.csrf_token);
  });
});

describe('logout', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStore.clear();
    setLocation('/');
  });

  it('renews the CSRF token, retries the DELETE once, and clears the session', async () => {
    sessionStore.setSession(SESSION);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(403, CSRF_ERROR))
      .mockResolvedValueOnce(jsonResponse(200, RENEWED_SESSION))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetchMock);

    await logout();

    expect(fetchMock).toHaveBeenCalledTimes(3);
    const [renewUrl, renewInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(renewUrl).toBe('/v1/ui/session/renew');
    expect(renewInit.method).toBe('POST');
    const [deleteUrl, deleteInit] = fetchMock.mock.calls[2] as [string, RequestInit];
    expect(deleteUrl).toBe('/v1/ui/session');
    expect(deleteInit.method).toBe('DELETE');
    expect(new Headers(deleteInit.headers).get('X-CSRF-Token')).toBe('csrf-renewed-value');
    expect(sessionStore.getSnapshot().status).toBe('anonymous');
  });

  it('clears local state even when the DELETE fails', async () => {
    sessionStore.setSession(SESSION);
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('network down')),
    );

    await expect(logout()).rejects.toMatchObject({ code: 'NETWORK_ERROR' });

    expect(sessionStore.getSnapshot().status).toBe('anonymous');
  });
});
