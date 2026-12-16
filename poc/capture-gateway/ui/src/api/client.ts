import { apiErrorFromResponse, networkApiError, type ApiError } from './errors';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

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
}

export interface ApiClientOptions {
  /** CSRF token lives in memory only; this reads the current session snapshot. */
  readonly getCsrfToken: () => string | null;
  /** Renew the browser session and return the refreshed CSRF token. */
  readonly renewSession: () => Promise<string | null>;
  /** Called on 401 before the error is thrown: clears state and redirects. */
  readonly onUnauthorized: () => void;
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
    return (await this.send(path, options, false)) as T;
  }

  private async send(
    path: string,
    options: ApiRequestOptions,
    alreadyRetriedCsrf: boolean,
  ): Promise<unknown> {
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
      this.options.onUnauthorized();
      throw await this.toApiError(response);
    }

    const csrfRetryAllowed = isWrite && !alreadyRetriedCsrf && options.csrfRetry !== false;
    if (response.status === 403 && csrfRetryAllowed) {
      const renewedToken = await this.options.renewSession();
      if (renewedToken === null || renewedToken.length === 0) {
        throw await this.toApiError(response);
      }
      return this.send(path, options, true);
    }

    if (!response.ok) {
      throw await this.toApiError(response);
    }

    if (response.status === 204 || response.status === 205) {
      return undefined;
    }
    return readBody(response);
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
    );
  }
}
