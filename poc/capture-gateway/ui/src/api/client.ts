import {
  INVALID_CURRENT_PASSWORD_CODE,
  PASSWORD_CHANGE_REQUIRED_CODE,
  apiErrorFromResponse,
  networkApiError,
  type ApiError,
} from './errors';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;
/**
 * A 401 is normally a session expiry (`global`: clear state and redirect).
 * Credential-checking endpoints opt into `form`: surface the rejection inline
 * and keep the session, because the user can retry without logging in again.
 */
export type AuthFailureMode = 'global' | 'form';

export interface ApiRequestOptions {
  readonly method?: HttpMethod;
  readonly body?: unknown;
  readonly signal?: AbortSignal;
  readonly headers?: Readonly<Record<string, string>>;
  /**
   * Retry a non-GET request once after renewing the CSRF token when the gateway
   * answers 403. Session bootstrap calls disable this so a bad credential can
   * never trigger a renewal loop.
   */
  readonly csrfRetry?: boolean;
  /** Defaults to `global`; use `form` for login/password/re-authentication. */
  readonly authFailure?: AuthFailureMode;
}

export interface ApiClientOptions {
  /** CSRF token lives in memory only; this reads the current session snapshot. */
  readonly getCsrfToken: () => string | null;
  /** Renew the browser session and return the refreshed CSRF token. */
  readonly renewSession: () => Promise<string | null>;
  /** Called on 401 before the error is thrown: clears state and redirects. */
  readonly onUnauthorized: () => void;
  /** Called on 403 `password_change_required`: marks the forced-change state. */
  readonly onPasswordChangeRequired?: () => void;
  readonly fetchImpl?: FetchLike;
  readonly baseUrl?: string;
}

async function readBody(response: Response): Promise<unknown> {
  const text = await response.text();
  if (text.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function isAbortError(cause: unknown): boolean {
  return cause instanceof Error && cause.name === 'AbortError';
}

/**
 * Thin JSON client for the capture gateway contract. It never retries write
 * requests other than the single CSRF renewal described above.
 */
export class ApiClient {
  private readonly options: ApiClientOptions;

  constructor(options: ApiClientOptions) {
    this.options = options;
  }

  async request<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
    const result = await this.send(path, options, false);
    return result.body as T;
  }

  /**
   * Like `request`, but also exposes the HTTP status so contracts that require
   * a specific success code (for example the password 200) can enforce it.
   */
  async requestWithStatus<T>(
    path: string,
    options: ApiRequestOptions = {},
  ): Promise<{ readonly status: number; readonly body: T }> {
    const result = await this.send(path, options, false);
    return { status: result.status, body: result.body as T };
  }

  private async send(
    path: string,
    options: ApiRequestOptions,
    alreadyRetriedCsrf: boolean,
  ): Promise<{ readonly status: number; readonly body: unknown }> {
    const method = options.method ?? 'GET';
    const isWrite = method !== 'GET';
    const headers = new Headers(options.headers);
    headers.set('Accept', 'application/json');

    let body: string | undefined;
    if (options.body !== undefined) {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(options.body);
    }
    if (isWrite) {
      const csrfToken = this.options.getCsrfToken();
      if (csrfToken !== null) {
        headers.set('X-CSRF-Token', csrfToken);
      }
    }

    const fetchImpl = this.options.fetchImpl ?? globalThis.fetch;
    let response: Response;
    try {
      response = await fetchImpl(`${this.options.baseUrl ?? ''}${path}`, {
        method,
        headers,
        body,
        credentials: 'same-origin',
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
    } catch (cause) {
      if (isAbortError(cause)) {
        throw cause;
      }
      throw networkApiError(cause);
    }

    if (response.status === 401) {
      const error = await this.toApiError(response);
      // Form endpoints (login, password change, SSH re-authentication) show the
      // rejection inline. Everywhere else a 401 means the session expired.
      const formFailure = options.authFailure === 'form';
      if (!formFailure && error.code !== INVALID_CURRENT_PASSWORD_CODE) {
        this.options.onUnauthorized();
      }
      throw error;
    }

    if (!response.ok) {
      const error = await this.toApiError(response);
      // Forced password change is a session state, not an ordinary permission
      // denial: let the global handler switch pages before any CSRF renewal.
      if (
        response.status === 403 &&
        error.code === PASSWORD_CHANGE_REQUIRED_CODE
      ) {
        this.options.onPasswordChangeRequired?.();
        throw error;
      }
      const csrfRetryAllowed = isWrite && !alreadyRetriedCsrf && options.csrfRetry !== false;
      if (response.status === 403 && csrfRetryAllowed) {
        const renewedToken = await this.options.renewSession();
        if (renewedToken === null || renewedToken.length === 0) {
          throw error;
        }
        return this.send(path, options, true);
      }
      throw error;
    }

    if (response.status === 204 || response.status === 205) {
      return { status: response.status, body: undefined };
    }
    return { status: response.status, body: await readBody(response) };
  }

  private async toApiError(response: Response): Promise<ApiError> {
    let payload: unknown;
    try {
      payload = await readBody(response);
    } catch {
      payload = undefined;
    }
    return apiErrorFromResponse(
      response.status,
      payload,
      response.headers.get('x-request-id'),
      response.headers.get('retry-after'),
    );
  }
}
