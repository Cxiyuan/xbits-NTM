import { vi } from 'vitest';

export function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

export function errorResponse(
  status: number,
  code: string,
  message: string,
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: 'test-request',
      timestamp: '2026-12-14T10:00:00Z',
    },
  });
}

export type RouteValue = Response | (() => Response);

/**
 * Stub only the API paths a page should read. An unregistered path returns a
 * real 404 envelope so a page that invents an endpoint fails visibly.
 */
export function stubApi(routes: Readonly<Record<string, RouteValue>>): void {
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      const path = url.split('?')[0] ?? url;
      const value = routes[path];
      if (value === undefined) {
        return Promise.resolve(
          errorResponse(404, 'NOT_FOUND', `unexpected request for ${path}`),
        );
      }
      // A Response body can only be read once. Clone a pristine template for
      // every request so two hooks may legitimately poll the same endpoint.
      const response = typeof value === 'function' ? value() : value;
      return Promise.resolve(response.clone());
    }),
  );
}
