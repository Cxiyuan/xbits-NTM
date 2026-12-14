import { ApiClient } from '../api/client';
import { ApiError } from '../api/errors';
import { loginBrowserPath, sanitizeReturnTo } from './returnTo';
import { SessionStore, type UiSessionPayload } from './sessionStore';

export const UI_SESSION_PATH = '/v1/ui/session';
export const UI_SESSION_RENEW_PATH = '/v1/ui/session/renew';

/** Process-wide session state. The CSRF token stays in memory only. */
export const sessionStore = new SessionStore();

export type RedirectFn = (url: string) => void;

export const defaultRedirect: RedirectFn = (url) => {
  window.location.assign(url);
};

/** Clear the session and send the browser to the login page with return_to. */
export function createUnauthorizedHandler(
  store: SessionStore,
  redirect: RedirectFn,
): () => void {
  return () => {
    store.clear();
    const current = `${window.location.pathname}${window.location.search}`;
    const safe = sanitizeReturnTo(current) ?? '/ui/';
    redirect(loginBrowserPath(safe));
  };
}

/**
 * POST /v1/ui/session/renew only extends the idle window. The caller keeps the
 * cookie; only the CSRF token needs to be refreshed.
 */
export async function renewSession(): Promise<string | null> {
  try {
    const payload = await apiClient.request<UiSessionPayload>(UI_SESSION_RENEW_PATH, {
      method: 'POST',
      csrfRetry: false,
    });
    sessionStore.setSession(payload);
    return payload.csrf_token;
  } catch (cause) {
    // A 401 means the session is gone; a 403 renewal failure must not log the
    // user out (403 keeps the session and surfaces the write error instead).
    if (cause instanceof ApiError && cause.status === 401) {
      sessionStore.clear();
      return null;
    }
    if (cause instanceof ApiError && cause.status === 403) {
      return null;
    }
    throw cause;
  }
}

export const apiClient = new ApiClient({
  getCsrfToken: () => sessionStore.getSnapshot().csrfToken,
  renewSession,
  onUnauthorized: createUnauthorizedHandler(sessionStore, defaultRedirect),
});

/** Exchange the operator bearer token for a browser session cookie. */
export async function login(token: string): Promise<void> {
  const payload = await apiClient.request<UiSessionPayload>(UI_SESSION_PATH, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    csrfRetry: false,
  });
  sessionStore.setSession(payload);
}

/** DELETE /v1/ui/session; local state is cleared even when the call fails. */
export async function logout(): Promise<void> {
  try {
    await apiClient.request<void>(UI_SESSION_PATH, { method: 'DELETE' });
  } finally {
    sessionStore.clear();
  }
}
