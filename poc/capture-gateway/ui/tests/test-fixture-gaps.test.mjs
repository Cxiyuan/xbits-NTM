import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DECLARED_ENDPOINT_GAP_DEFINITIONS,
  DECLARED_ENDPOINT_GAP_NOTE,
  createFixtureRouter,
  isDeclaredEndpointGap,
  matchDeclaredEndpointGap,
  summarizeDeclaredEndpointGapEntries,
  summarizeProbeCounts,
} from '../scripts/test-fixture.mjs';

function createContract() {
  return {
    selection: {
      header: 'X-Fixture-Case',
      query: 'fixture',
      default: 'HEALTHY',
    },
    cases: [
      {
        case: 'HEALTHY',
        responses: {
          'GET /v1/capture': {
            status: 200,
            body: { service: { state: 'RUNNING' } },
            headers: { 'Content-Type': 'application/json' },
          },
        },
      },
    ],
  };
}

function createFakeResponse() {
  return {
    statusCode: null,
    headers: null,
    body: null,
    writeHead(statusCode, headers) {
      this.statusCode = statusCode;
      this.headers = headers;
    },
    end(body) {
      this.body = body;
    },
  };
}

function callRouter(routeApi, method, target) {
  const response = createFakeResponse();
  routeApi(
    { method, headers: {}, url: target },
    response,
    new URL(target, 'http://127.0.0.1'),
  );
  let json;
  try {
    json = JSON.parse(response.body);
  } catch {
    json = null;
  }
  return { status: response.statusCode, json };
}

test('declared endpoint gap matches only exact GET /v1/settings/summary without query', () => {
  assert.deepEqual(
    DECLARED_ENDPOINT_GAP_DEFINITIONS.map(({ method, path, reason }) => ({
      method,
      path,
      reason,
    })),
    [
      {
        method: 'GET',
        path: '/v1/settings/summary',
        reason: 'declared-endpoint-gap',
      },
    ],
  );
  assert.equal(isDeclaredEndpointGap('GET', '/v1/settings/summary', ''), true);
  assert.equal(
    matchDeclaredEndpointGap('GET', '/v1/settings/summary', '')?.reason,
    'declared-endpoint-gap',
  );
  assert.match(DECLARED_ENDPOINT_GAP_NOTE, /后台 0\.4\.0 官方 fixture 无 \/v1\/settings\* 运行样例/);
  assert.match(DECLARED_ENDPOINT_GAP_NOTE, /后续 0\.4\.x 官方 fixture 补 summary\/scenarios 后必须移除该豁免/);
});

test('declared endpoint gap rejects other methods, paths, prefixes and queries', () => {
  const rejected = [
    ['POST', '/v1/settings/summary', ''],
    ['DELETE', '/v1/settings/summary', ''],
    ['GET', '/v1/settings', ''],
    ['GET', '/v1/settings/summary/', ''],
    ['GET', '/v1/settings/summary/extra', ''],
    ['GET', '/v1/settings/summaryx', ''],
    ['GET', '/v1/settings/summary?fixture=HEALTHY', '?fixture=HEALTHY'],
    ['GET', '/v1/settings/summary?anything=1', '?anything=1'],
    ['GET', '/v1/settings/summary', '?'],
    ['GET', '/v1/settings/*', ''],
    ['POST', '/v1/settings/platform', ''],
  ];
  for (const [method, pathname, search] of rejected) {
    assert.equal(
      isDeclaredEndpointGap(method, pathname, search),
      false,
      `${method} ${pathname}${search} must not be treated as a declared gap`,
    );
    assert.equal(matchDeclaredEndpointGap(method, pathname, search), null);
  }
});

test('fixture router records exact gap as 404 without hits or fake fixture response', () => {
  const requestLog = [];
  const routeApi = createFixtureRouter(createContract(), requestLog);

  const gap = callRouter(routeApi, 'GET', '/v1/settings/summary');
  assert.equal(gap.status, 404);
  assert.equal(gap.json?.error?.code, 'fixture_endpoint_not_found');
  assert.equal(requestLog[0].matched, false);
  assert.equal(requestLog[0].reason, 'declared-endpoint-gap');

  const queryMiss = callRouter(
    routeApi,
    'GET',
    '/v1/settings/summary?fixture=HEALTHY',
  );
  assert.equal(queryMiss.status, 404);
  assert.equal(requestLog[1].matched, false);
  assert.equal(requestLog[1].reason, 'unmatched-endpoint');

  const emptyQueryMiss = callRouter(
    routeApi,
    'GET',
    '/v1/settings/summary?',
  );
  assert.equal(emptyQueryMiss.status, 404);
  assert.equal(requestLog[2].matched, false);
  assert.equal(requestLog[2].reason, 'unmatched-endpoint');

  const methodMiss = callRouter(routeApi, 'POST', '/v1/settings/summary');
  assert.equal(methodMiss.status, 404);
  assert.equal(requestLog[3].matched, false);
  assert.equal(requestLog[3].reason, 'unmatched-endpoint');

  const pathMiss = callRouter(routeApi, 'GET', '/v1/settings/summary/extra');
  assert.equal(pathMiss.status, 404);
  assert.equal(requestLog[4].matched, false);
  assert.equal(requestLog[4].reason, 'unmatched-endpoint');

  const hit = callRouter(routeApi, 'GET', '/v1/capture');
  assert.equal(hit.status, 200);
  assert.equal(requestLog[5].matched, true);
  assert.equal(requestLog[5].reason, undefined);

  const summary = summarizeProbeCounts(requestLog);
  assert.equal(summary.total, 6);
  assert.equal(summary.hits, 1);
  assert.equal(summary.misses, 5);
  assert.equal(summary.unmatched.length, 5);
  assert.equal(summary.declared_endpoint_gaps.count, 1);
  assert.equal(summary.declared_endpoint_gaps.total, 1);
  assert.deepEqual(
    summary.declared_endpoint_gaps.by_endpoint.map(({ method, path, count }) => ({
      method,
      path,
      count,
    })),
    [{ method: 'GET', path: '/v1/settings/summary', count: 1 }],
  );
  assert.deepEqual(
    summary.declared_endpoint_gaps.entries.map(({ method, path, reason }) => ({
      method,
      path,
      reason,
    })),
    [{ method: 'GET', path: '/v1/settings/summary', reason: 'declared-endpoint-gap' }],
  );
  assert.equal(summary.undeclared_misses, 4);
  assert.equal(summary.undeclared_unmatched.length, 4);
  assert.deepEqual(
    summary.unmatched.map(({ method, path, reason }) => ({
      method,
      path,
      reason,
    })),
    [
      {
        method: 'GET',
        path: '/v1/settings/summary',
        reason: 'declared-endpoint-gap',
      },
      {
        method: 'GET',
        path: '/v1/settings/summary',
        reason: 'unmatched-endpoint',
      },
      {
        method: 'GET',
        path: '/v1/settings/summary',
        reason: 'unmatched-endpoint',
      },
      {
        method: 'POST',
        path: '/v1/settings/summary',
        reason: 'unmatched-endpoint',
      },
      {
        method: 'GET',
        path: '/v1/settings/summary/extra',
        reason: 'unmatched-endpoint',
      },
    ],
  );
});

test('declared gap counts aggregate by case and endpoint while remaining out of hits', () => {
  const entries = [
    {
      probe: null,
      method: 'GET',
      path: '/v1/settings/summary',
      key: 'GET /v1/settings/summary',
      case: 'HEALTHY',
      source: 'default',
      status: 404,
      matched: false,
      reason: 'declared-endpoint-gap',
    },
    {
      probe: null,
      method: 'GET',
      path: '/v1/settings/summary',
      key: 'GET /v1/settings/summary',
      case: 'AUTH_401',
      source: 'default',
      status: 404,
      matched: false,
      reason: 'declared-endpoint-gap',
    },
    {
      probe: null,
      method: 'GET',
      path: '/v1/settings/summary',
      key: 'GET /v1/settings/summary',
      case: 'AUTH_401',
      source: 'default',
      status: 404,
      matched: false,
      reason: 'declared-endpoint-gap',
    },
    {
      probe: null,
      method: 'GET',
      path: '/v1/capture',
      key: 'GET /v1/capture',
      case: 'HEALTHY',
      source: 'default',
      status: 200,
      matched: true,
      reason: undefined,
    },
  ];
  const counts = summarizeProbeCounts(entries);
  assert.equal(counts.hits, 1);
  assert.equal(counts.declared_endpoint_gaps.count, 3);
  assert.equal(counts.declared_endpoint_gaps.total, 3);
  assert.deepEqual(
    counts.declared_endpoint_gaps.by_case.map(({ case: caseName, count }) => ({
      case: caseName,
      count,
    })),
    [
      { case: 'HEALTHY', count: 1 },
      { case: 'AUTH_401', count: 2 },
    ],
  );
  assert.deepEqual(
    counts.declared_endpoint_gaps.by_endpoint.map(({ method, path, count }) => ({
      method,
      path,
      count,
    })),
    [{ method: 'GET', path: '/v1/settings/summary', count: 3 }],
  );
  assert.equal(counts.undeclared_misses, 0);
  const direct = summarizeDeclaredEndpointGapEntries(entries.slice(0, 3));
  assert.equal(direct.count, 3);
  assert.equal(direct.total, 3);
});
