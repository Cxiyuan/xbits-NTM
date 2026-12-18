import { ApiClient } from '../api/client';
import { ApiError, UNEXPECTED_RESPONSE_CODE } from '../api/errors';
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

/**
 * Cleanup that must run whenever the current page's data is no longer usable:
 * a 401 session expiry or a global forced-password-change redirect. The main
 * entry point clears the React Query cache so old page data cannot be reused.
 */
const unauthorizedListeners = new Set<() => void>();

/** Register cleanup for 401 expiry and forced-password-change page switches. */
export function registerUnauthorizedListener(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

/**
 * Mark the current session as requiring a password change, clear page data,
 * and let `RequireSession` navigate to the change-password page. The session
 * itself (CSRF token and principal) is preserved.
 */
export function createPasswordChangeRequiredHandler(store: SessionStore): () => void {
  return () => {
    store.markPasswordChangeRequired();
    for (const listener of [...unauthorizedListeners]) {
      listener();
    }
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
    // Renewal is additive: a missing CSRF token keeps the current one, and a
    // missing principal keeps the current principal. Only a response with
    // neither is unusable.
    const current = sessionStore.getSnapshot();
    const hasCsrf =
      typeof payload.csrf_token === 'string' && payload.csrf_token.length > 0;
    const hasPrincipal =
      typeof payload.principal?.id === 'string' && payload.principal.id.length > 0;
    if (!hasCsrf && !hasPrincipal) {
      throw new ApiError({
        status: 200,
        code: UNEXPECTED_RESPONSE_CODE,
        message: '续期响应不完整，本地会话未更新',
        requestId: null,
      });
    }
    if (typeof payload.password_change_required !== 'boolean') {
      // A renewal that omits the required flag is incomplete. Keep the old
      // session rather than treating the account as commissioned.
      throw new ApiError({
        status: 200,
        code: UNEXPECTED_RESPONSE_CODE,
        message: '续期响应缺少 password_change_required，本地会话未更新',
        requestId: null,
      });
    }
    const csrfToken = hasCsrf ? payload.csrf_token : current.csrfToken;
    const principal = hasPrincipal ? payload.principal : current.principal;
    if (csrfToken === null || csrfToken.length === 0 || principal === null) {
      throw new ApiError({
        status: 200,
        code: UNEXPECTED_RESPONSE_CODE,
        message: '续期响应不完整，本地会话未更新',
        requestId: null,
      });
    }
    sessionStore.setSession({
      ...payload,
      csrf_token: csrfToken,
      principal,
      password_change_required: payload.password_change_required,
    });
    return csrfToken;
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
  onPasswordChangeRequired: createPasswordChangeRequiredHandler(sessionStore),
});

/** Exchange the operator username/password for a browser session cookie. */
export async function login(username: string, password: string): Promise<void> {
  const payload = await apiClient.request<UiSessionPayload>(UI_SESSION_PATH, {
    method: 'POST',
    body: { username, password },
    csrfRetry: false,
    authFailure: 'form',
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
