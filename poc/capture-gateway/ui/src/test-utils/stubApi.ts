import { vi } from 'vitest';
import {
  appliedConfigFixture,
  captureSnapshotFixture,
  desiredConfigFixture,
  uiOverviewFixture,
} from './apiFixtures';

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
  details?: unknown,
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: 'test-request',
      timestamp: '2026-12-14T10:00:00Z',
      ...(details === undefined ? {} : { details }),
    },
  });
}

export interface StubRequest {
  readonly method: string;
  readonly path: string;
  readonly url: string;
  readonly init: RequestInit | undefined;
}

export type RouteValue =
  | Response
  | ((request: StubRequest) => Response | Promise<Response>);

const SHELL_HASH = `sha256:${'0'.repeat(64)}`;

/**
 * The authenticated shell always polls capture status and the desired/applied
 * config. Give those endpoints successful defaults so page tests that stub
 * only their own route do not fail on unrelated shell noise. Any explicitly
 * registered route still wins, and every other unregistered path is a 404.
 */
function defaultShellResponse(method: string, path: string): Response | undefined {
  if (method !== 'GET') {
    return undefined;
  }
  if (path === '/v1/capture') {
    return jsonResponse(
      200,
      captureSnapshotFixture({
        serviceState: 'RUNNING',
        ready: true,
        captureState: 'RUNNING',
        lastError: null,
      }),
    );
  }
  if (path === '/v1/config/applied') {
    return jsonResponse(200, {
      ...appliedConfigFixture({ appliedRevision: 1, desiredRevision: 1 }),
      desired_hash: SHELL_HASH,
      applied_hash: SHELL_HASH,
    });
  }
  if (path === '/v1/config/desired') {
    return jsonResponse(200, {
      ...desiredConfigFixture({ desiredRevision: 1, appliedRevision: 1 }),
      desired_hash: SHELL_HASH,
      applied_hash: SHELL_HASH,
    });
  }
  if (path === '/v1/ui/overview') {
    return jsonResponse(200, uiOverviewFixture());
  }
  if (path === '/v1/settings/summary') {
    return jsonResponse(200, {
      schema_version: 1,
      generated_at: '2026-12-14T10:00:00Z',
      store_state: 'READY',
      apply_state: 'APPLIED',
      pending_sections: [],
      pending_restart_sections: [],
      failed_sections: [],
    });
  }
  return undefined;
}

/**
 * Stub only the API paths a test owns. Keys may be a path (`/v1/filters`) or
 * method-qualified (`PUT /v1/filters/filter-a`); the method-qualified key wins.
 * An unregistered path returns a real 404 envelope so a page that invents an
 * endpoint fails visibly.
 */
export function stubApi(routes: Readonly<Record<string, RouteValue>>): void {
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const path = url.split('?')[0] ?? url;
      const method = (init?.method ?? 'GET').toUpperCase();
      const value =
        routes[`${method} ${path}`] ??
        routes[path] ??
        undefined;
      if (value === undefined) {
        const fallback = defaultShellResponse(method, path);
        if (fallback !== undefined) {
          return Promise.resolve(fallback);
        }
        return Promise.resolve(
          errorResponse(404, 'NOT_FOUND', `unexpected request for ${path}`),
        );
      }
      // A Response body can only be read once. Clone a pristine template for
      // every request so two hooks may legitimately poll the same endpoint.
      const response =
        typeof value === 'function'
          ? value({ method, path, url, init })
          : value;
      return Promise.resolve(response).then((resolved) => resolved.clone());
    }),
  );
}
