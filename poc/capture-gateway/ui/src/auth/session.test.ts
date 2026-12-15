import { afterEach, describe, expect, it, vi } from 'vitest';
import { createUnauthorizedHandler, logout, sessionStore } from './session';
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

  it('sanitises the current location before redirecting', () => {
    setLocation('/ui/');
    const store = new SessionStore();
    const redirect = vi.fn();

    createUnauthorizedHandler(store, redirect)();

    expect(redirect).toHaveBeenCalledWith('/ui/login?return_to=%2Fui%2F');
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
