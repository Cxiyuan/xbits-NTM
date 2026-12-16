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

const unauthorizedListeners = new Set<() => void>();

/**
 * Register cleanup that must run on 401 (for example clearing the React Query
 * cache so previously fetched sensitive responses cannot be reused).
 */
export function registerUnauthorizedListener(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

/** Clear the session and send the browser to the login page with return_to. */
export function createUnauthorizedHandler(
  store: SessionStore,
  redirect: RedirectFn,
  currentLocation: () => string = () =>
    `${window.location.pathname}${window.location.search}`,
): () => void {
  let handling = false;
  // A fresh login or renewal establishes a new session; allow a later expiry
  // to redirect again instead of leaving the handler permanently latched.
  store.subscribe(() => {
    if (store.getSnapshot().status === 'authenticated') {
      handling = false;
    }
  });
  return () => {
    // Parallel polls can all answer 401; only the first response clears state
    // and redirects using the original return_to location.
    if (handling) {
      return;
    }
    handling = true;
    store.clear();
    for (const listener of [...unauthorizedListeners]) {
      listener();
    }
    const safe = sanitizeReturnTo(currentLocation()) ?? '/ui/';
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
    // 401 means the session expired and is already being cleared/redirected.
    // A 403 CSRF rejection does not revoke an otherwise valid session: keep it
    // so the caller can surface the inline error without a login redirect.
    if (cause instanceof ApiError) {
      if (cause.status === 401) {
        sessionStore.clear();
      }
      if (cause.status === 401 || cause.status === 403) {
        return null;
      }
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
