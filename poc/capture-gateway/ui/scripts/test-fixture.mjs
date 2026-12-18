#!/usr/bin/env node
/* global window, document, HTMLElement */
/**
 * Drive the production UI bundle against the official UI contract fixture
 * artifact across all P1 pages and all 12 root cases.
 *
 * - Serves only dist/ under the production CSP static headers.
 * - API responses come only from the verified fixture JSON selected through
 *   manifest.selection (X-Fixture-Case header, fixture query, default HEALTHY).
 *   Unmatched API requests, invalid selections and network failures fail.
 * - Verifies the fixture bindings dynamically against the tracked OpenAPI via
 *   scripts/fixture-contract.mjs (no hardcoded OpenAPI sha/version/head sha).
 * - Writes dist/ui-fixture-report.json and exits non-zero on any failure.
 */
import { writeFileSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import path from 'node:path';
import process from 'node:process';
import { isDeepStrictEqual } from 'node:util';
import puppeteer from 'puppeteer-core';

import { verifyFixtureContract } from './fixture-contract.mjs';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const REPORT_PATH = path.join(DIST_DIR, 'ui-fixture-report.json');
const CHROME_BIN = process.env.CHROME_BIN ?? '/usr/bin/google-chrome';
const VIEWPORT_WIDTH = 1280;
const VIEWPORT_HEIGHT = 800;
const RETRY_LADDER_MS = [5_000, 10_000, 30_000, 60_000];
const FAST_RETRY_MS = 15;
const NAV_TIMEOUT_MS = 15_000;
const WAIT_TIMEOUT_MS = 15_000;
const FIXTURE_PROBE_HEADER = 'X-Fixture-Probe';

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "worker-src 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

const CONTENT_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'],
]);

const PAGE_TITLES = {
  overview: '总览',
  capture: '采集',
  filters: '过滤器',
  recordings: '临时录制',
  feeds: '引擎与 Feed',
  metrics: '指标诊断',
  logs: '诊断日志',
  settings: '系统设置',
};

/**
 * AUTH_401 logs in with a settings:read session, loads protected pages and
 * receives 401. The first 401 triggers the expected window.location.assign
 * redirect to /ui/login, which can abort still-unread responses in Chromium and
 * surface as requestfailed/net::ERR_ABORTED. Only an ERR_ABORTED for the exact
 * method+path that already received a recorded 401 in AUTH_401's expected
 * redirect flow may be classified as an expected navigation abort; everything
 * else remains an unexpected network failure.
 */
export const EXPECTED_NAVIGATION_ABORT_CASE = 'AUTH_401';
export const EXPECTED_NAVIGATION_ABORT_ERROR = 'net::ERR_ABORTED';

const UI_CONFLICT_NOTES = {
  STATE_SERVICE_DEGRADED: [],
  STATE_STALE_OFFLINE: [],
  GAPS: [],
  NULL_SELECTED: [],
  ZERO: [
    'logs.next_since_seq 是增量轮询游标而非表格展示字段，UI 在后续请求中复用该游标；其余 declared zero_fields 均在页面上实测为真实数字 0/false，而非未知。',
  ],
  V03_MISSING: [
    'FeedsPage 的 restart-feed-* 按钮在能力不可用时仍保持渲染；点击确认后 POST 返回 501，并显示能力未实现中性横幅（非伪造成功）。',
    'POST /v1/recordings 501 在 V03 capabilities unavailable 时按 TP-UI §4.4 P-4 不渲染发起入口（无法从 UI 触发，由单测覆盖 available=true + POST 501 中性反馈；fixture 已有直接 HTTP 失败探针）。',
  ],
  SERVER_5XX: [],
};

function nowIso() {
  return new Date().toISOString();
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function resolveDistPath(distDir, urlPath) {
  if (urlPath === '/' || urlPath === '' || urlPath === '/ui/') {
    return path.join(distDir, 'index.html');
  }
  const stripped = urlPath.startsWith('/ui/') ? urlPath.slice('/ui/'.length) : urlPath.slice(1);
  const absolutePath = path.join(distDir, stripped);
  if (!absolutePath.startsWith(`${distDir}${path.sep}`)) {
    return null;
  }
  return absolutePath;
}

/**
 * ISO Phase 1 endpoints live outside the 0.4.1 scenario fixture set. The UI
 * probes them to decide whether to render the capability-unavailable branch, so
 * their deliberate 404 is recorded as a declared gap instead of an undeclared
 * unmatched request; drop an entry once the fixture carries it.
 */
const DECLARED_CAPABILITY_GAP_ENDPOINTS = new Set([
  'GET /v1/system/ssh-maintenance',
]);

function isApiPath(pathname) {
  return (
    pathname === '/healthz' ||
    pathname === '/readyz' ||
    pathname.startsWith('/v1/')
  );
}

function headerValue(headers, name) {
  const raw = headers[name.toLowerCase()];
  if (Array.isArray(raw)) {
    return raw[0];
  }
  return typeof raw === 'string' ? raw : undefined;
}

function jsonResponseBody(body) {
  return body === null || body === undefined ? null : JSON.stringify(body);
}

/**
 * Contract 0.4.1 makes UiSession.password_change_required required; the frozen
 * 0.4.0 fixture artifact predates the field. Complete only the session envelope
 * here so the pinned artifact stays byte-identical. Remove this shim together
 * with DECLARED_CAPABILITY_GAP_ENDPOINTS when the 0.4.1 artifact lands.
 */
function completeSessionBody(key, body) {
  if (
    (key === 'POST /v1/ui/session' || key === 'POST /v1/ui/session/renew') &&
    body !== null &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    (Object.prototype.hasOwnProperty.call(body, 'csrf_token') ||
      Object.prototype.hasOwnProperty.call(body, 'principal')) &&
    typeof body.password_change_required !== 'boolean'
  ) {
    return { ...body, password_change_required: false };
  }
  return body;
}

function send(response, status, body, contentType, extraHeaders = {}) {
  response.writeHead(status, {
    'Content-Type': contentType,
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  response.end(body);
}

export function createFixtureRouter(contract, requestLog) {
  const selection = contract.selection;
  const caseByName = new Map(contract.cases.map((item) => [item.case, item]));

  return function routeApi(request, response, requestUrl) {
    const method = request.method ?? 'GET';
    const pathname = requestUrl.pathname;
    const probeKind = headerValue(request.headers, FIXTURE_PROBE_HEADER) ?? null;
    const headerRaw = headerValue(request.headers, selection.header);
    const queryRaw = requestUrl.searchParams.get(selection.query);
    let rawValue = null;
    let selectionSource = 'default';
    if (headerRaw !== undefined) {
      rawValue = headerRaw;
      selectionSource = 'header';
    } else if (queryRaw !== null) {
      rawValue = queryRaw;
      selectionSource = 'query';
    }
    const selectedName = rawValue === null ? selection.default : rawValue;
    const key = `${method} ${pathname}`;
    const entry = {
      method,
      path: pathname,
      key,
      case: selectedName,
      source: selectionSource,
      probe: probeKind,
      status: null,
      matched: false,
      timestamp: nowIso(),
    };

    if (!caseByName.has(selectedName)) {
      entry.reason = 'invalid-selection';
      entry.status = 400;
      requestLog.push(entry);
      send(
        response,
        400,
        JSON.stringify({
          error: {
            code: 'invalid_fixture_selection',
            message: `unknown fixture case selection: ${String(selectedName)}`,
          },
        }),
        'application/json; charset=utf-8',
      );
      return;
    }

    const fixtureCase = caseByName.get(selectedName);
    const fixture = fixtureCase.responses[key];
    if (fixture === undefined && DECLARED_CAPABILITY_GAP_ENDPOINTS.has(key)) {
      // The declared-failure cases still assert that every protected request
      // returns their declared status. Mirror the envelope of another protected
      // endpoint in that case instead of short-circuiting with the 404 probe.
      const declaredStatus =
        fixtureCase.expected_failure === true
          ? fixtureCase.declared_conditions?.http_status
          : undefined;
      if (typeof declaredStatus === 'number' && declaredStatus !== 404) {
        const prototype = Object.values(fixtureCase.responses).find(
          (candidate) =>
            candidate?.status === declaredStatus &&
            typeof candidate.body?.error?.code === 'string',
        );
        if (prototype !== undefined) {
          entry.reason = 'declared-capability-gap';
          entry.status = declaredStatus;
          entry.matched = true;
          requestLog.push(entry);
          send(
            response,
            declaredStatus,
            JSON.stringify(prototype.body),
            prototype.headers?.['Content-Type'] ?? 'application/json; charset=utf-8',
          );
          return;
        }
      }
      entry.reason = 'declared-capability-gap';
      entry.status = 404;
      entry.matched = true;
      requestLog.push(entry);
      send(
        response,
        404,
        JSON.stringify({
          error: {
            code: 'fixture_endpoint_not_frozen',
            message: `${key} is not frozen in the fixture contract yet`,
          },
        }),
        'application/json; charset=utf-8',
      );
      return;
    }
    if (fixture === undefined) {
      entry.reason = 'unmatched-endpoint';
      entry.status = 404;
      requestLog.push(entry);
      send(
        response,
        404,
        JSON.stringify({
          error: {
            code: 'fixture_endpoint_not_found',
            message: `fixture ${selectedName} has no response for ${key}`,
          },
        }),
        'application/json; charset=utf-8',
      );
      return;
    }

    const body = jsonResponseBody(completeSessionBody(key, fixture.body));
    entry.status = fixture.status;
    entry.matched = true;
    requestLog.push(entry);
    const headers = {};
    for (const [name, value] of Object.entries(fixture.headers ?? {})) {
      headers[name] = value;
    }
    const contentType = fixture.headers?.['Content-Type'] ?? 'application/json; charset=utf-8';
    send(response, fixture.status, body ?? '', contentType, headers);
  };
}

async function startFixtureServer(contract) {
  const requestLog = [];
  const routeApi = createFixtureRouter(contract, requestLog);
  const server = createServer(async (request, response) => {
    const requestUrl = new URL(request.url ?? '/', 'http://127.0.0.1');
    try {
      if (isApiPath(requestUrl.pathname)) {
        routeApi(request, response, requestUrl);
        return;
      }
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        send(response, 405, 'method not allowed', 'text/plain; charset=utf-8');
        return;
      }
      if (requestUrl.pathname === '/') {
        response.writeHead(302, {
          Location: '/ui/',
          'Content-Security-Policy': CSP,
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'no-store',
        });
        response.end();
        return;
      }
      let filePath = resolveDistPath(DIST_DIR, decodeURIComponent(requestUrl.pathname));
      if (filePath === null) {
        send(response, 403, 'forbidden', 'text/plain; charset=utf-8');
        return;
      }
      const info = await stat(filePath).catch(() => null);
      if (info === null || !info.isFile()) {
        if (path.extname(requestUrl.pathname) === '') {
          filePath = path.join(DIST_DIR, 'index.html');
        } else {
          send(response, 404, 'not found', 'text/plain; charset=utf-8');
          return;
        }
      }
      const body = await readFile(filePath);
      send(
        response,
        200,
        body,
        CONTENT_TYPES.get(path.extname(filePath)) ?? 'application/octet-stream',
      );
    } catch (error) {
      send(
        response,
        500,
        `fixture server error: ${error instanceof Error ? error.message : String(error)}`,
        'text/plain; charset=utf-8',
      );
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  return {
    server,
    requestLog,
    origin: `http://127.0.0.1:${address.port}`,
  };
}

function sameHeaders(actualHeaders, expectedHeaders) {
  for (const [name, expected] of Object.entries(expectedHeaders ?? {})) {
    const actual = actualHeaders.get(name);
    if (actual !== expected) {
      return { ok: false, header: name, expected, actual };
    }
  }
  return { ok: true };
}

async function probeResponse(origin, contract, request) {
  const selection = contract.selection;
  const headers = {};
  if (request.headerCase !== undefined) {
    headers[selection.header] = request.headerCase;
  }
  if (request.probeKind !== undefined) {
    headers[FIXTURE_PROBE_HEADER] = request.probeKind;
  }
  let target = request.path;
  if (request.queryCase !== undefined) {
    const separator = target.includes('?') ? '&' : '?';
    target = `${target}${separator}${selection.query}=${encodeURIComponent(request.queryCase)}`;
  }
  const response = await fetch(`${origin}${target}`, {
    method: request.method ?? 'GET',
    headers,
  });
  const contentType = response.headers.get('content-type');
  const text = await response.text();
  let json = null;
  if (text.length > 0) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  return {
    status: response.status,
    headers: response.headers,
    contentType,
    text,
    json,
  };
}

async function runSelectionProbes(origin, contract, requestLog) {
  const selection = contract.selection;
  const probes = [];
  const addResult = (name, passed, expected, actual) => {
    probes.push({ name, passed, expected, actual });
  };
  const requestCase = (name) => contract.cases.find((item) => item.case === name);

  for (const fixtureCase of contract.cases) {
    const expected = fixtureCase.responses['GET /v1/capture'];
    for (const [label, request] of [
      ['header', { headerCase: fixtureCase.case, probeKind: 'selection-header' }],
      ['query', { queryCase: fixtureCase.case, probeKind: 'selection-query' }],
      [
        'header_precedence',
        {
          headerCase: fixtureCase.case,
          queryCase: fixtureCase.case === selection.default ? 'ZERO' : selection.default,
          probeKind: 'selection-precedence',
        },
      ],
    ]) {
      const result = await probeResponse(origin, contract, {
        ...request,
        path: '/v1/capture',
      });
      const bodyMatches = isDeepStrictEqual(result.json, expected.body);
      const headerCheck = sameHeaders(result.headers, expected.headers);
      const passed =
        result.status === expected.status && bodyMatches && headerCheck.ok;
      addResult(
        `${fixtureCase.case}:${label}`,
        passed,
        {
          status: expected.status,
          body: expected.body,
          headers: expected.headers ?? {},
        },
        {
          status: result.status,
          body: result.json,
          header_check: headerCheck,
        },
      );
    }
  }

  const defaultCase = requestCase(selection.default);
  const defaultExpected = defaultCase.responses['GET /v1/capture'];
  const defaultResult = await probeResponse(origin, contract, {
    path: '/v1/capture',
    probeKind: 'selection-default',
  });
  addResult(
    `${selection.default}:default`,
    defaultResult.status === defaultExpected.status &&
      isDeepStrictEqual(defaultResult.json, defaultExpected.body) &&
      sameHeaders(defaultResult.headers, defaultExpected.headers).ok,
    { status: defaultExpected.status, body: defaultExpected.body },
    { status: defaultResult.status, body: defaultResult.json },
  );

  for (const [label, request] of [
    [
      'invalid_query',
      {
        path: '/v1/capture',
        queryCase: '__INVALID_FIXTURE_CASE__',
        probeKind: 'selection-invalid',
      },
    ],
    [
      'invalid_header',
      {
        path: '/v1/capture',
        headerCase: '__INVALID_FIXTURE_CASE__',
        probeKind: 'selection-invalid',
      },
    ],
  ]) {
    const result = await probeResponse(origin, contract, request);
    const passed =
      result.status === 400 &&
      result.json?.error?.code === 'invalid_fixture_selection';
    addResult(
      `invalid:${label}`,
      passed,
      { status: 400, error_code: 'invalid_fixture_selection' },
      { status: result.status, body: result.json },
    );
  }

  const rejectedSelectionLogs = requestLog.filter(
    (entry) => entry.probe === 'selection-invalid',
  );
  const invalidRejected =
    rejectedSelectionLogs.length === 2 &&
    rejectedSelectionLogs.every(
      (entry) => entry.matched === false && entry.status === 400,
    );
  addResult(
    'invalid:fail_closed',
    invalidRejected,
    { rejected_requests: 2 },
    {
      rejected_requests: rejectedSelectionLogs.length,
      log: rejectedSelectionLogs,
    },
  );

  return probes;
}

async function runExpectedFailureProbes(origin, contract, fixtureCase) {
  const results = [];
  for (const declared of fixtureCase.expected_failures) {
    const key = `${declared.method} ${declared.path}`;
    const expected = fixtureCase.responses[key];
    const result = await probeResponse(origin, contract, {
      method: declared.method,
      path: declared.path,
      headerCase: fixtureCase.case,
      probeKind: 'expected-failure',
    });
    const headerCheck = sameHeaders(result.headers, expected.headers);
    const checks = {
      method_matches: declared.method === key.split(' ')[0],
      status:
        result.status === declared.expected_http_status &&
        result.status === expected.status,
      error_code:
        declared.expected_error_code ===
        expected.body?.error?.code,
      body: isDeepStrictEqual(result.json, expected.body),
      declared_body: isDeepStrictEqual(
        declared.expected_error_body,
        expected.body,
      ),
      headers: headerCheck.ok,
    };
    const passed = Object.values(checks).every(Boolean);
    results.push({
      method: declared.method,
      path: declared.path,
      expected_http_status: declared.expected_http_status,
      expected_error_code: declared.expected_error_code,
      passed,
      checks,
      actual_status: result.status,
      actual_error_code: result.json?.error?.code ?? null,
      header_check: headerCheck,
    });
  }
  return results;
}

function createCaseAssertions() {
  const assertions = [];
  return {
    assertions,
    check(name, condition, expected, actual, details = undefined) {
      const record = {
        name,
        passed: Boolean(condition),
        expected,
        actual,
      };
      if (details !== undefined) {
        record.details = details;
      }
      assertions.push(record);
      return Boolean(condition);
    },
    summary() {
      const passed = assertions.filter((item) => item.passed).length;
      return {
        total: assertions.length,
        passed,
        failed: assertions.length - passed,
        all_passed: passed === assertions.length,
      };
    },
  };
}

async function installPageHooks(page, contextState, label, selection) {
  page.on('console', (message) => {
    const text = message.text();
    if (
      message.type() === 'error' &&
      (/content security policy/i.test(text) || /refused to/i.test(text))
    ) {
      contextState.consoleCspErrors.push(`[${label}] ${text}`);
    }
  });
  page.on('pageerror', (error) => {
    contextState.pageErrors.push(`[${label}] ${error.message}`);
  });
  page.on('request', (request) => {
    const requestUrl = new URL(request.url());
    if (!isApiPath(requestUrl.pathname)) {
      return;
    }
    const headers = request.headers();
    const headerRaw = headers[selection.header.toLowerCase()];
    const queryRaw = requestUrl.searchParams.get(selection.query);
    const source =
      headerRaw !== undefined ? 'header' : queryRaw !== null ? 'query' : 'default';
    const selected = headerRaw ?? queryRaw ?? selection.default;
    contextState.requestLog.push({
      method: request.method(),
      path: requestUrl.pathname,
      key: `${request.method()} ${requestUrl.pathname}`,
      case: selected,
      source,
      probe: null,
      timestamp: nowIso(),
    });
    if (Array.isArray(contextState.requestDetails)) {
      contextState.requestDetails.push({
        method: request.method(),
        path: requestUrl.pathname,
        key: `${request.method()} ${requestUrl.pathname}`,
        case: selected,
        headers,
        postData: request.postData() ?? null,
        timestamp: nowIso(),
      });
    }
  });
  page.on('requestfailed', (request) => {
    const requestUrl = new URL(request.url());
    if (isApiPath(requestUrl.pathname)) {
      contextState.networkFailures.push({
        label,
        method: request.method(),
        path: requestUrl.pathname,
        error: request.failure()?.errorText ?? 'unknown',
      });
    }
  });
  page.on('response', (response) => {
    const requestUrl = new URL(response.url());
    if (!isApiPath(requestUrl.pathname)) {
      return;
    }
    const status = response.status();
    const method = response.request().method();
    const headers = response.request().headers();
    const headerRaw = headers[selection.header.toLowerCase()];
    const queryRaw = requestUrl.searchParams.get(selection.query);
    const selected = headerRaw ?? queryRaw ?? selection.default;
    contextState.responseLog.push({
      method,
      path: requestUrl.pathname,
      key: `${method} ${requestUrl.pathname}`,
      status,
      case: selected,
      source:
        headerRaw !== undefined ? 'header' : queryRaw !== null ? 'query' : 'default',
    });
    if (status >= 500 || status === 0) {
      contextState.httpErrors.push({
        label,
        method,
        path: requestUrl.pathname,
        status,
      });
    }
  });
  await page.evaluateOnNewDocument(
    (ladder, fastDelay) => {
      window.__cspViolations = [];
      document.addEventListener('securitypolicyviolation', (event) => {
        window.__cspViolations.push({
          violatedDirective: event.violatedDirective,
          effectiveDirective: event.effectiveDirective,
          blockedURI: event.blockedURI,
          sourceFile: event.sourceFile,
          lineNumber: event.lineNumber,
        });
      });
      window.__fixtureFastRetry = false;
      window.__fixtureTimeoutDelays = [];
      const nativeSetTimeout = window.setTimeout.bind(window);
      const ladderSet = new Set(ladder);
      window.setTimeout = function patchedSetTimeout(handler, delay, ...args) {
        if (
          window.__fixtureFastRetry === true &&
          typeof delay === 'number' &&
          ladderSet.has(delay)
        ) {
          window.__fixtureTimeoutDelays.push(delay);
          const isQueryGcTimer =
            typeof handler === 'function' &&
            String(handler).includes('optionalRemove');
          if (isQueryGcTimer) {
            // React Query's 60 s gc timer shares the ladder maximum; keep the
            // real delay so inactive page caches survive the 503 phase.
            return nativeSetTimeout(handler, delay, ...args);
          }
          return nativeSetTimeout(handler, fastDelay, ...args);
        }
        return nativeSetTimeout(handler, delay, ...args);
      };
    },
    RETRY_LADDER_MS,
    FAST_RETRY_MS,
  );
}

async function readCspState(page) {
  return page.evaluate(() => ({
    violations: Array.isArray(window.__cspViolations)
      ? window.__cspViolations.slice()
      : [],
  }));
}

async function getText(page, selector) {
  return page.evaluate((target) => {
    const element = document.querySelector(target);
    return element === null ? null : (element.textContent ?? '').trim();
  }, selector);
}

async function getTexts(page, selector) {
  return page.evaluate((target) => {
    return [...document.querySelectorAll(target)].map((element) =>
      (element.textContent ?? '').trim(),
    );
  }, selector);
}

async function exists(page, selector) {
  return page.evaluate((target) => document.querySelector(target) !== null, selector);
}

async function bodyText(page) {
  return page.evaluate(() => (document.body.textContent ?? '').replace(/\s+/g, ' ').trim());
}

async function waitForCondition(page, fn, arg, label, timeout = WAIT_TIMEOUT_MS) {
  try {
    await page.waitForFunction(fn, { timeout, polling: 50 }, arg);
  } catch (cause) {
    throw new Error(`timed out waiting for ${label}: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
  }
}

async function waitForText(page, selector, expected, label = selector) {
  await waitForCondition(
    page,
    ([target, wanted]) => {
      const element = document.querySelector(target);
      return element !== null && (element.textContent ?? '').includes(wanted);
    },
    [selector, expected],
    `${label} to include ${JSON.stringify(expected)}`,
  );
}

async function waitForPageSettled(page, label) {
  await waitForCondition(
    page,
    () =>
      document.querySelector('[data-testid="page-layout"]') !== null &&
      document.querySelectorAll('[data-testid="data-table-loading"]').length === 0 &&
      document.querySelectorAll('[data-testid="recording-detail-loading"]').length === 0 &&
      document.querySelectorAll('[data-testid="filter-detail-loading"]').length === 0 &&
      document.querySelectorAll('[data-testid="settings-loading"]').length === 0,
    null,
    `${label} content to settle`,
  );
}

async function loginOnPage(
  page,
  origin,
  loginPath = '/ui/login',
  { waitForNavigation = false } = {},
) {
  await page.goto(`${origin}${loginPath}`, {
    waitUntil: 'domcontentloaded',
    timeout: NAV_TIMEOUT_MS,
  });
  await page.waitForSelector('.login-page', { timeout: WAIT_TIMEOUT_MS });
  await page.waitForSelector('input[type="password"]', { timeout: WAIT_TIMEOUT_MS });
  await page.type('input[autocomplete="username"]', 'fixture-operator');
  await page.type('input[type="password"]', 'fixture-operator-password');
  const navigation = waitForNavigation
    ? page.waitForNavigation({
        waitUntil: 'domcontentloaded',
        timeout: NAV_TIMEOUT_MS,
      })
    : null;
  await page.click('button[type="submit"]');
  if (navigation !== null) {
    await navigation;
  }
}

async function waitForShell(page, title) {
  try {
    await page.waitForSelector('[data-testid="shell-page-title"]', {
      timeout: WAIT_TIMEOUT_MS,
    });
    if (title !== undefined) {
      await waitForText(page, '[data-testid="shell-page-title"]', title, 'shell title');
    }
    await page.waitForSelector('[data-testid="page-layout"]', {
      timeout: WAIT_TIMEOUT_MS,
    });
  } catch (cause) {
    const diagnostic = await page
      .evaluate(() => ({
        url: window.location.href,
        visibility: document.visibilityState,
        shellTitle: document.querySelector('[data-testid="shell-page-title"]')?.textContent ?? null,
        hasLoginPage: document.querySelector('.login-page') !== null,
        hasShell: document.querySelector('.app-shell') !== null,
        hasPageLayout: document.querySelector('[data-testid="page-layout"]') !== null,
        bodyExcerpt: (document.body.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 240),
      }))
      .catch(() => null);
    const reason = cause instanceof Error ? cause.message : String(cause);
    throw new Error(
      `[waitForShell] title=${JSON.stringify(title)} failed: ${reason}; diagnostic=${JSON.stringify(diagnostic)}`,
      { cause },
    );
  }
}

async function clickSelector(page, selector) {
  const clicked = await page.evaluate((target) => {
    const candidates = [...document.querySelectorAll(target)];
    const visible = candidates.find((element) => {
      const rect = element.getBoundingClientRect();
      const style = window.getComputedStyle(element);
      return (
        rect.width > 0 &&
        rect.height > 0 &&
        style.visibility !== 'hidden' &&
        style.display !== 'none'
      );
    });
    if (!visible) {
      return false;
    }
    visible.scrollIntoView({ block: 'center', inline: 'center' });
    if (visible instanceof HTMLElement) {
      visible.click();
      return true;
    }
    return false;
  }, selector);
  if (!clicked) {
    throw new Error(`no visible clickable element for selector ${selector}`);
  }
}

const NAV_LINKS = {
  overview: '/ui/',
  capture: '/ui/capture',
  filters: '/ui/filters',
  recordings: '/ui/recordings',
  feeds: '/ui/feeds',
  metrics: '/ui/metrics',
  logs: '/ui/logs',
  settings: '/ui/settings',
};

async function navigateSpa(page, key) {
  const href = NAV_LINKS[key];
  const selector =
    href === '/ui/' ? 'a[href="/ui/"], a[href="/ui"]' : `a[href="${href}"]`;
  await page.waitForSelector(selector, { timeout: WAIT_TIMEOUT_MS });
  await clickSelector(page, selector);
  await waitForShell(page, PAGE_TITLES[key]);
  await waitForPageSettled(page, key);
}

function formatBytesForTest(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '未知';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(2)} ${units[unitIndex]}`;
}

function formatTimestampForTest(value) {
  if (value === null || value === undefined || value === '') {
    return '未知';
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '未知';
  }
  const pad = (number) => String(number).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

function displayTextOrUnknown(value) {
  return value === null || value === undefined || value === '' ? '未知' : value;
}

function formatOperationErrorForTest(error) {
  if (error === null || error === undefined) {
    return '无';
  }
  const code =
    typeof error.code === 'string' && error.code.trim() !== ''
      ? error.code
      : '未知';
  const message =
    typeof error.message === 'string' && error.message.trim() !== ''
      ? error.message
      : '未知';
  return `${code}: ${message}`;
}

const RECORDING_REASON_LABELS_FOR_TEST = {
  recorder_unavailable: '录制未实现（P1）',
  recording_unavailable: '录制未实现（P1）',
  'triggered recording writer is not implemented in P0':
    '触发式录制尚未实现（P0 能力边界）',
  'temporary recording is not implemented in P0': '临时录制尚未实现（P0）',
  'recorder writer not built': '录制写入器尚未实现',
  'manifest was never produced': '录制清单未生成',
};

function formatRecordingReasonForTest(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    return '无';
  }
  const trimmed = value.trim();
  return RECORDING_REASON_LABELS_FOR_TEST[trimmed] ?? trimmed;
}

function expectedFeedFailureText(feed) {
  if (feed.failure !== null && feed.failure !== undefined) {
    return `${displayTextOrUnknown(feed.failure.code)}: ${displayTextOrUnknown(feed.failure.message)}`;
  }
  if (typeof feed.last_error === 'string' && feed.last_error.trim() !== '') {
    return feed.last_error;
  }
  return '无';
}

async function readSection(page, title) {
  return page.evaluate((sectionTitle) => {
    for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
      const heading = section.querySelector('h5');
      if ((heading?.textContent ?? '').trim() === sectionTitle) {
        const rows = [...section.querySelectorAll('dl.detail-grid > div')].map((row) => ({
          label: (row.querySelector('dt')?.textContent ?? '').trim(),
          value: (row.querySelector('dd')?.textContent ?? '').trim(),
        }));
        const tables = [...section.querySelectorAll('.arco-table')].map((table) =>
          (table.textContent ?? '').replace(/\s+/g, ' ').trim(),
        );
        return {
          text: (section.textContent ?? '').replace(/\s+/g, ' ').trim(),
          rows,
          tables,
        };
      }
    }
    return null;
  }, title);
}

function rowValue(section, label) {
  if (section === null) {
    return null;
  }
  const row = section.rows.find((item) => item.label === label);
  return row === undefined ? null : row.value;
}

function parseTrailingInteger(text) {
  if (typeof text !== 'string') {
    return null;
  }
  const match = text.match(/(\d+)\s*$/);
  return match === null ? null : Number(match[1]);
}

async function assertOverviewCommon(a, page, fixtureCase, options = {}) {
  const sessionBody = fixtureCase.responses['POST /v1/ui/session']?.body;
  const expectedPrincipal =
    options.expectedPrincipal ?? {
      display_name: sessionBody?.principal?.display_name ?? 'Fixture Operator',
      role: sessionBody?.principal?.role ?? 'operator',
    };
  const captureResponse = fixtureCase.responses['GET /v1/capture'];
  const capture = captureResponse.body;
  const feedsBody = fixtureCase.responses['GET /v1/feeds'].body;
  const metricsBody = fixtureCase.responses['GET /v1/metrics'].body;
  const feedItems = Array.isArray(feedsBody.items) ? feedsBody.items : [];
  const expectedState = capture.service.state;
  await waitForCondition(
    page,
    (state) => {
      const badge = document.querySelector(
        '[data-testid="shell-service-state"] [data-state]',
      );
      return badge !== null && badge.getAttribute('data-state') === state;
    },
    expectedState,
    `shell service state ${expectedState}`,
  );
  await waitForPageSettled(page, 'overview');

  a.check(
    'shell.principal',
    (await getText(page, '[data-testid="principal-name"]')) ===
      expectedPrincipal.display_name &&
      (await getText(page, '[data-testid="principal-role"]')) ===
        expectedPrincipal.role,
    expectedPrincipal,
    {
      display_name: await getText(page, '[data-testid="principal-name"]'),
      role: await getText(page, '[data-testid="principal-role"]'),
    },
  );
  a.check(
    'shell.service_state',
    (await getText(page, '[data-testid="shell-service-state"] [data-state]')) ===
      expectedState,
    expectedState,
    await getText(page, '[data-testid="shell-service-state"] [data-state]'),
  );

  const serviceSection = await readSection(page, '服务状态');
  const expectedReady = capture.service.ready
    ? '已就绪'
    : `未就绪：${
        capture.capture.last_error === undefined || capture.capture.last_error === ''
          ? 'API 未提供原因'
          : capture.capture.last_error
      }`;
  a.check(
    'overview.service_state',
    rowValue(serviceSection, '状态') === capture.service.state,
    capture.service.state,
    rowValue(serviceSection, '状态'),
  );
  a.check(
    'overview.service_ready',
    rowValue(serviceSection, '就绪') === expectedReady,
    expectedReady,
    rowValue(serviceSection, '就绪'),
  );
  a.check(
    'overview.service_version',
    rowValue(serviceSection, '版本') === capture.service.version &&
      rowValue(serviceSection, 'Commit（完整）') === capture.service.commit,
    { version: capture.service.version, commit: capture.service.commit },
    {
      version: rowValue(serviceSection, '版本'),
      commit: rowValue(serviceSection, 'Commit（完整）'),
    },
  );

  const captureSection = await readSection(page, '采集源');
  const expectedProfile = `${capture.capture.requested_profile}`;
  a.check(
    'overview.capture_source',
    captureSection !== null &&
      captureSection.text.includes(capture.capture.state) &&
      captureSection.text.includes(capture.capture.source) &&
      captureSection.text.includes(capture.capture.interface) &&
      captureSection.text.includes(`${capture.capture.ring_mib} MiB`) &&
      captureSection.text.includes(expectedProfile) &&
      captureSection.text.includes(capture.capture.effective_profile),
    {
      state: capture.capture.state,
      source: capture.capture.source,
      interface: capture.capture.interface,
      ring_mib: capture.capture.ring_mib,
      requested_profile: capture.capture.requested_profile,
      effective_profile: capture.capture.effective_profile,
    },
    captureSection?.text ?? null,
  );

  const configSection = await readSection(page, '配置版本');
  const expectedDesired =
    fixtureCase.responses['GET /v1/config/desired'].body.desired_revision;
  const expectedApplied =
    fixtureCase.responses['GET /v1/config/applied'].body.applied_revision;
  a.check(
    'overview.config_revisions',
    configSection !== null &&
      configSection.text.includes(String(expectedDesired)) &&
      configSection.text.includes(String(expectedApplied)),
    { desired: expectedDesired, applied: expectedApplied },
    configSection?.text ?? null,
  );
  const appliedConfigBody = fixtureCase.responses['GET /v1/config/applied'].body;
  const desiredConfigBody = fixtureCase.responses['GET /v1/config/desired'].body;
  const expectedAppliedRevisionError = formatOperationErrorForTest(
    appliedConfigBody.revision_error,
  );
  const expectedDesiredLastError = formatOperationErrorForTest(
    desiredConfigBody.last_error,
  );
  a.check(
    'overview.config_error_fields',
    rowValue(configSection, 'revision_error') === expectedAppliedRevisionError &&
      rowValue(configSection, 'last_error') === expectedDesiredLastError,
    {
      revision_error: expectedAppliedRevisionError,
      last_error: expectedDesiredLastError,
    },
    {
      revision_error: rowValue(configSection, 'revision_error'),
      last_error: rowValue(configSection, 'last_error'),
    },
  );

  const dropSection = await readSection(page, '丢包汇总');
  const parseDropRow = (label, value) => ({
    label,
    value: value === null || value === undefined ? '未知' : String(value),
    actual: rowValue(dropSection, label),
  });
  const dropRows = [
    parseDropRow('capture.ring_drops', metricsBody.capture.ring_drops),
    parseDropRow('capture.feed_queue_drops', metricsBody.capture.feed_queue_drops),
    parseDropRow('capture.recorder_drops', metricsBody.capture.recorder_drops),
  ];
  a.check(
    'overview.drop_counts',
    dropSection !== null &&
      dropRows.every(({ value, actual }) => {
        if (actual === null) {
          return false;
        }
        const leading = actual.trim().match(/^\d+/);
        const actualNumber = leading === null ? null : Number(leading[0]);
        return value === '未知'
          ? actual.includes('未知')
          : actualNumber === Number(value);
      }),
    dropRows.map(({ label, value }) => ({ label, value })),
    dropRows.map(({ label, actual }) => ({ label, actual })),
  );

  const continuitySection = await readSection(page, '连续性');
  a.check(
    'overview.continuity',
    continuitySection !== null &&
      continuitySection.text.includes(metricsBody.capture_continuity),
    metricsBody.capture_continuity,
    continuitySection?.text ?? null,
  );

  const feedSection = await readSection(page, 'Feed 计数');
  const expectedCounts = {
    READY: feedItems.filter((item) => item.state === 'READY').length,
    DEGRADED: feedItems.filter((item) => item.state === 'DEGRADED').length,
    FAILED: feedItems.filter((item) => item.state === 'FAILED').length,
    total: feedItems.length,
  };
  a.check(
    'overview.feed_counts',
    feedSection !== null &&
      parseTrailingInteger(rowValue(feedSection, 'READY')) === expectedCounts.READY &&
      parseTrailingInteger(rowValue(feedSection, 'DEGRADED')) === expectedCounts.DEGRADED &&
      parseTrailingInteger(rowValue(feedSection, 'FAILED')) === expectedCounts.FAILED &&
      parseTrailingInteger(rowValue(feedSection, '合计')) === expectedCounts.total,
    expectedCounts,
    {
      READY: rowValue(feedSection, 'READY'),
      DEGRADED: rowValue(feedSection, 'DEGRADED'),
      FAILED: rowValue(feedSection, 'FAILED'),
      合计: rowValue(feedSection, '合计'),
    },
  );

  const clockSection = await readSection(page, '时间源');
  a.check(
    'overview.clock_state',
    clockSection !== null &&
      clockSection.text.includes(metricsBody.clock.state),
    metricsBody.clock.state,
    clockSection?.text ?? null,
  );

  const overviewBody = fixtureCase.responses['GET /v1/ui/overview'].body;
  const sourceErrors = Array.isArray(overviewBody.source_errors)
    ? overviewBody.source_errors
    : [];
  const errorSection = await readSection(page, '数据源错误');
  if (sourceErrors.length === 0) {
    a.check(
      'overview.source_errors',
      errorSection !== null &&
        errorSection.text.includes('无数据源错误') &&
        !(await exists(page, '[data-testid="data-table-error"]')),
      'no source errors when GET /v1/ui/overview returns none and all backing queries succeed',
      errorSection?.text ?? null,
    );
  } else {
    await waitForCondition(
      page,
      (codes) => {
        for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
          const heading = section.querySelector('h5');
          if ((heading?.textContent ?? '').trim() !== '数据源错误') {
            continue;
          }
          const text = section.textContent ?? '';
          return codes.every((code) => text.includes(code));
        }
        return false;
      },
      sourceErrors.map((error) => error.code),
      'overview source_errors rows',
    );
    const sourceErrorRows = await page.evaluate(() => {
      for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
        const heading = section.querySelector('h5');
        if ((heading?.textContent ?? '').trim() === '数据源错误') {
          return [...section.querySelectorAll('[data-row-key]')].map((row) =>
            (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
          );
        }
      }
      return [];
    });
    const sourceErrorSectionState = await page.evaluate(() => {
      for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
        const heading = section.querySelector('h5');
        if ((heading?.textContent ?? '').trim() === '数据源错误') {
          return {
            hasError: section.querySelector('[data-testid="data-table-error"]') !== null,
            hasEmpty: section.querySelector('[data-testid="data-table-empty"]') !== null,
            text: (section.textContent ?? '').replace(/\s+/g, ' ').trim(),
          };
        }
      }
      return null;
    });
    const expectedRows = sourceErrors.map((error) => ({
      code: error.code,
      message: error.message,
      retryable: error.retryable === true ? '是' : error.retryable === false ? '否' : '未知',
      occurred_at: formatTimestampForTest(error.occurred_at),
    }));
    const rowMismatches = expectedRows
      .map((expectedRow) => {
        const found = sourceErrorRows.some(
          (row) =>
            row.includes(expectedRow.code) &&
            row.includes(expectedRow.message) &&
            row.includes(expectedRow.retryable) &&
            row.includes(expectedRow.occurred_at),
        );
        return found ? null : expectedRow;
      })
      .filter((item) => item !== null);
    a.check(
      'overview.source_errors',
      errorSection !== null &&
        sourceErrorSectionState !== null &&
        !sourceErrorSectionState.text.includes('无数据源错误') &&
        rowMismatches.length === 0 &&
        sourceErrorRows.length === sourceErrors.length &&
        sourceErrorSectionState.hasError === false &&
        sourceErrorSectionState.hasEmpty === false &&
        !(await exists(page, '[data-testid="data-table-error"]')),
      expectedRows,
      { rows: sourceErrorRows, mismatches: rowMismatches, section: sourceErrorSectionState },
    );
  }
  await assertResourceTable(a, page, '资源水位', metricsBody, 'overview');
}

async function assertCapturePage(a, page, fixtureCase) {
  const capture = fixtureCase.responses['GET /v1/capture'].body;
  const capabilities = fixtureCase.responses['GET /v1/capture/capabilities'].body;
  await waitForCondition(
    page,
    () => {
      const text = document.body.textContent ?? '';
      return !text.includes('加载中…)') &&
        document.querySelector('[data-testid="page-layout"]') !== null;
    },
    null,
    'capture page render',
  );
  const launchSection = await readSection(page, '启动错误');
  const expectedLastError =
    capture.capture.last_error === undefined || capture.capture.last_error === ''
      ? '无'
      : capture.capture.last_error;
  a.check(
    'capture.state_and_error',
    launchSection !== null &&
      launchSection.text.includes(capture.capture.state) &&
      launchSection.text.includes(expectedLastError),
    { state: capture.capture.state, last_error: expectedLastError },
    launchSection?.text ?? null,
  );

  const boundarySection = await readSection(page, '能力边界');
  const boundaryText = boundarySection?.text ?? '';
  const sourceSection = await readSection(page, '源与可用性');
  const sourceTableText = sourceSection?.text ?? '';
  const sources = Array.isArray(capabilities.sources) ? capabilities.sources : [];
  const sourceChecks = sources.map((source) => {
    const availability = source.available ? '可用' : '不可用';
    const reason =
      source.reason === undefined || source.reason === ''
        ? source.available
          ? '—'
          : 'API 未提供原因'
        : source.reason;
    const packetFormat =
      source.packet_format === undefined || source.packet_format === ''
        ? '未知'
        : source.packet_format;
    return {
      name: source.name,
      missing: [source.name, source.kind, availability, reason, packetFormat].filter(
        (part) => typeof part === 'string' && !sourceTableText.includes(part),
      ),
    };
  });
  const recordingAvailable = capabilities.recording?.available === true;
  const hasRecordingCapability = recordingAvailable
    ? boundaryText.includes('录制能力可用')
    : boundaryText.includes('临时录制');
  const expectedRecordingDetail = recordingAvailable
    ? '录制能力可用'
    : capabilities.recording?.reason === undefined || capabilities.recording?.reason === ''
      ? 'API 未提供原因'
      : formatRecordingReasonForTest(capabilities.recording.reason);
  a.check(
    'capture.source_table',
    sources.length > 0 && sourceChecks.every((item) => item.missing.length === 0),
    sources.map((source) => ({
      name: source.name,
      kind: source.kind,
      available: source.available,
      reason: source.reason ?? null,
      packet_format: source.packet_format ?? null,
    })),
    { source_table: sourceTableText, mismatches: sourceChecks.filter((item) => item.missing.length > 0) },
  );
  a.check(
    'capture.capability_boundary',
    boundaryText.includes('Linux PACKET_FANOUT') &&
      boundaryText.includes('filter/v1') &&
      boundaryText.includes('recording.available') &&
      hasRecordingCapability &&
      (recordingAvailable || boundaryText.includes(expectedRecordingDetail)) &&
      boundaryText.includes(capabilities.metrics.unknown_representation) &&
      boundaryText.includes('跨引擎 fanout') &&
      boundaryText.includes('外部原始 BPF'),
    {
      fanout_mechanism: capabilities.fanout?.mechanism,
      filter_version: capabilities.filter?.version,
      recording_available: recordingAvailable,
      recording_detail: expectedRecordingDetail,
      unknown_representation: capabilities.metrics?.unknown_representation,
    },
    {
      boundary: boundaryText,
    },
  );

  const appliedSection = await readSection(page, '已应用配置');
  const desiredSection = await readSection(page, '目标配置');
  const applied = fixtureCase.responses['GET /v1/config/applied'].body;
  const desired = fixtureCase.responses['GET /v1/config/desired'].body;
  a.check(
    'capture.config_sections',
    appliedSection !== null &&
      desiredSection !== null &&
      appliedSection.text.includes(String(applied.applied_revision)) &&
      desiredSection.text.includes(String(desired.desired_revision)) &&
      desiredSection.text.includes(JSON.stringify(desired.config.fanout_profile)),
    { applied_revision: applied.applied_revision, desired_revision: desired.desired_revision },
    {
      applied: appliedSection?.text ?? null,
      desired: desiredSection?.text ?? null,
    },
  );
  const expectedAppliedRevisionError = formatOperationErrorForTest(
    applied.revision_error,
  );
  const expectedDesiredLastError = formatOperationErrorForTest(desired.last_error);
  a.check(
    'capture.config_error_fields',
    rowValue(appliedSection, 'revision_error') === expectedAppliedRevisionError &&
      rowValue(desiredSection, 'last_error') === expectedDesiredLastError,
    {
      revision_error: expectedAppliedRevisionError,
      last_error: expectedDesiredLastError,
    },
    {
      revision_error: rowValue(appliedSection, 'revision_error'),
      last_error: rowValue(desiredSection, 'last_error'),
    },
  );
}

function abbreviateHashForTest(hash) {
  if (typeof hash !== 'string' || hash.trim() === '') {
    return '未知';
  }
  return hash.length > 24 ? `${hash.slice(0, 20)}…` : hash;
}

function displayQuestion(value) {
  return value === null || value === undefined ? '未知' : String(value);
}

async function assertFiltersPage(a, page, fixtureCase) {
  const listBody = fixtureCase.responses['GET /v1/filters'].body;
  const items = Array.isArray(listBody.items) ? listBody.items : [];
  if (items.length === 0) {
    const section = await readSection(page, '规则列表');
    a.check(
      'filters.empty_state',
      section !== null &&
        section.text.includes('当前没有过滤器') &&
        !(await exists(page, '[data-testid="data-table-error"]')) &&
        !(await exists(page, '[data-testid="filter-error-banner"]')),
      { empty_text: '当前没有过滤器', error: false },
      {
        section: section?.text ?? null,
        has_error: await exists(page, '[data-testid="data-table-error"]'),
      },
    );
    return;
  }

  const first = items[0];
  await page.waitForSelector(`[data-testid="edit-filter-${first.id}"]`, {
    timeout: WAIT_TIMEOUT_MS,
  });
  const expectedLastError =
    typeof first.last_error === 'string' && first.last_error.trim() !== ''
      ? first.last_error
      : '无';
  const rowState = {
    hash: await getText(page, `[data-testid="filter-hash-${first.id}"]`),
    desired_hash: await getText(
      page,
      `[data-testid="filter-desired-hash-${first.id}"]`,
    ),
    applied_hash: await getText(
      page,
      `[data-testid="filter-applied-hash-${first.id}"]`,
    ),
    apply_state: await getText(page, `[data-testid="filter-apply-${first.id}"]`),
    interface: await getText(page, `[data-testid="filter-interface-${first.id}"]`),
    rules: await getText(page, `[data-testid="filter-rules-${first.id}"]`),
    last_error: await getText(page, `[data-testid="filter-last-error-${first.id}"]`),
  };
  a.check(
    'filters.list_row',
    rowState.hash === displayQuestion(first.hash) &&
      rowState.desired_hash === displayQuestion(first.desired_hash) &&
      rowState.applied_hash === displayQuestion(first.applied_hash) &&
      rowState.apply_state.includes(first.apply_state) &&
      rowState.interface === displayQuestion(first.interface) &&
      rowState.rules === displayQuestion(first.rules) &&
      (await exists(page, '[data-testid="data-table-error"]')) === false,
    {
      hash: displayQuestion(first.hash),
      desired_hash: displayQuestion(first.desired_hash),
      applied_hash: displayQuestion(first.applied_hash),
      apply_state: first.apply_state,
      interface: displayQuestion(first.interface),
      rules: displayQuestion(first.rules),
      last_error: expectedLastError,
    },
    rowState,
  );

  await clickSelector(page, `[data-testid="edit-filter-${first.id}"]`);
  await page.waitForSelector('[data-testid="filter-drawer-content"]', {
    timeout: WAIT_TIMEOUT_MS,
  });
  await page.waitForSelector('[data-testid="filter-detail-id"]', {
    timeout: WAIT_TIMEOUT_MS,
  });
  const detail = fixtureCase.responses[`GET /v1/filters/${first.id}`].body;
  const detailState = {
    id: await getText(page, '[data-testid="filter-detail-id"]'),
    apply_state: await getText(page, '[data-testid="filter-detail-apply-state"]'),
    desired_revision: await getText(
      page,
      '[data-testid="filter-detail-desired-revision"]',
    ),
    applied_revision: await getText(
      page,
      '[data-testid="filter-detail-applied-revision"]',
    ),
    hash: await getText(page, '[data-testid="filter-detail-hash"]'),
    desired_hash: await getText(page, '[data-testid="filter-detail-desired_hash"]'),
    applied_hash: await getText(page, '[data-testid="filter-detail-applied_hash"]'),
  };
  a.check(
    'filters.detail_drawer',
    detailState.id === detail.id &&
      detailState.apply_state.includes(detail.apply_state) &&
      detailState.desired_revision === displayQuestion(detail.desired_revision) &&
      detailState.applied_revision === displayQuestion(detail.applied_revision) &&
      detailState.hash === abbreviateHashForTest(detail.hash) &&
      detailState.desired_hash === abbreviateHashForTest(detail.desired_hash) &&
      detailState.applied_hash === abbreviateHashForTest(detail.applied_hash),
    {
      id: detail.id,
      apply_state: detail.apply_state,
      desired_revision: displayQuestion(detail.desired_revision),
      applied_revision: displayQuestion(detail.applied_revision),
      hash: abbreviateHashForTest(detail.hash),
      desired_hash: abbreviateHashForTest(detail.desired_hash),
      applied_hash: abbreviateHashForTest(detail.applied_hash),
    },
    detailState,
  );
  await clickSelector(page, '[data-testid="filter-cancel"]');
  await page.waitForFunction(
    () => !document.querySelector('[data-testid="filter-detail-id"]'),
    { timeout: WAIT_TIMEOUT_MS },
  );
}

async function assertRecordingsPage(a, page, fixtureCase) {
  const listBody = fixtureCase.responses['GET /v1/recordings'].body;
  const items = Array.isArray(listBody.items) ? listBody.items : [];
  const capabilities = fixtureCase.responses['GET /v1/capture/capabilities'].body;
  if (items.length === 0) {
    const section = await readSection(page, '录制列表');
    a.check(
      'recordings.empty_state',
      section !== null &&
        section.text.includes('当前没有录制') &&
        !(await exists(page, '[data-testid="data-table-error"]')),
      { empty_text: '当前没有录制', error: false },
      {
        section: section?.text ?? null,
        has_error: await exists(page, '[data-testid="data-table-error"]'),
      },
    );
    if (capabilities.recording?.available === true) {
      a.check(
        'recordings.start_action_available',
        await exists(page, '[data-testid="recording-start-open"]'),
        true,
        await exists(page, '[data-testid="recording-start-open"]'),
      );
    }
    return;
  }

  const first = items[0];
  await page.waitForSelector(`[data-testid="recording-detail-${first.id}"]`, {
    timeout: WAIT_TIMEOUT_MS,
  });
  const expectedUploadText =
    first.upload === undefined ? '未提供' : first.upload === null ? '未知' : null;
  const uploadText = await getText(page, `[data-testid="recording-upload-${first.id}"]`);
  const uploadCellOk =
    expectedUploadText !== null
      ? uploadText === expectedUploadText &&
        (await page.evaluate(
          (id, state) =>
            document
              .querySelector(`[data-testid="recording-upload-${id}"]`)
              ?.getAttribute('data-upload-state') === state,
          first.id,
          first.upload === undefined ? 'missing' : 'null',
        ))
      : await page.evaluate(
          (id, state) => {
            const badge = document.querySelector(
              `[data-testid="recording-upload-${id}"] [data-state]`,
            );
            return (
              badge !== null &&
              badge.getAttribute('data-state') === state &&
              (state !== 'RETRY_WAIT' ||
                badge.getAttribute('data-severity') === 'warning')
            );
          },
          first.id,
          first.upload.state,
        );
  const expectedRowError = formatRecordingReasonForTest(first.error);
  const rowText = await page.evaluate(
    (id) =>
      (
        document.querySelector(`[data-testid="recording-id-${id}"]`)?.closest('[data-row-key]')
          ?.textContent ?? ''
      ).replace(/\s+/g, ' ').trim(),
    first.id,
  );
  a.check(
    'recordings.list_row',
    rowText.includes(first.id) &&
      rowText.includes(first.state) &&
      uploadCellOk &&
      rowText.includes(
        displayQuestion(first.manifest === null ? null : first.manifest?.bytes),
      ) &&
      rowText.includes(
        displayQuestion(first.manifest === null ? null : first.manifest?.packets),
      ) &&
      (await getText(page, `[data-testid="recording-error-${first.id}"]`)) ===
        expectedRowError,
    {
      id: first.id,
      state: first.state,
      upload: expectedUploadText ?? first.upload.state,
      error: expectedRowError,
    },
    {
      row: rowText,
      upload: uploadText,
      error: await getText(page, `[data-testid="recording-error-${first.id}"]`),
    },
  );

  await clickSelector(page, `[data-testid="recording-detail-${first.id}"]`);
  await page.waitForSelector('[data-testid="recording-detail-content"]', {
    timeout: WAIT_TIMEOUT_MS,
  });
  const detail = fixtureCase.responses[`GET /v1/recordings/${first.id}`].body;
  await waitForCondition(
    page,
    () => document.querySelector('[data-testid="recording-detail-id"]') !== null,
    null,
    'recording detail drawer loaded',
  );
  const detailBase = {
    id: await getText(page, '[data-testid="recording-detail-id"]'),
    state: await getText(page, '[data-testid="recording-detail-state"]'),
    updated_at: await getText(
      page,
      '[data-testid="recording-detail-updated-at"]',
    ),
    error: await getText(page, '[data-testid="recording-detail-error-text"]'),
  };
  a.check(
    'recordings.detail_base',
    detailBase.id === detail.id &&
      detailBase.state.includes(detail.state) &&
      detailBase.updated_at === formatTimestampForTest(detail.updated_at) &&
      detailBase.error === formatRecordingReasonForTest(detail.error),
    {
      id: detail.id,
      state: detail.state,
      updated_at: formatTimestampForTest(detail.updated_at),
      error: formatRecordingReasonForTest(detail.error),
    },
    detailBase,
  );

  if (detail.manifest === null || detail.manifest === undefined) {
    a.check(
      'recordings.manifest_absent_unknown',
      (await exists(page, '[data-testid="recording-manifest-missing"]')) &&
        (await getText(page, '[data-testid="recording-manifest-missing"]')) ===
          '清单未生成' &&
        !(await exists(page, '[data-testid="manifest-artifact"]')),
      '清单未生成 with no fabricated manifest fields',
      {
        missing_text: await getText(page, '[data-testid="recording-manifest-missing"]'),
        has_manifest_artifact: await exists(page, '[data-testid="manifest-artifact"]'),
      },
    );
  } else {
    const manifestState = {
      artifact: await getText(page, '[data-testid="manifest-artifact"]'),
      format: await getText(page, '[data-testid="manifest-format"]'),
      bytes: await getText(page, '[data-testid="manifest-bytes"]'),
      packets: await getText(page, '[data-testid="manifest-packets"]'),
      complete: await getText(page, '[data-testid="manifest-complete"]'),
    };
    a.check(
      'recordings.manifest_fields',
      manifestState.artifact === detail.manifest.artifact &&
        manifestState.format === detail.manifest.format &&
        manifestState.bytes === displayQuestion(detail.manifest.bytes) &&
        manifestState.packets === displayQuestion(detail.manifest.packets) &&
        manifestState.complete ===
          (detail.manifest.complete === null ||
          detail.manifest.complete === undefined
            ? '未知'
            : detail.manifest.complete
              ? '是'
              : '否'),
      {
        artifact: detail.manifest.artifact,
        format: detail.manifest.format,
        bytes: displayQuestion(detail.manifest.bytes),
        packets: displayQuestion(detail.manifest.packets),
        complete:
          detail.manifest.complete === null || detail.manifest.complete === undefined
            ? '未知'
            : detail.manifest.complete
              ? '是'
              : '否',
      },
      manifestState,
    );
  }

  if (detail.artifact === null || detail.artifact === undefined) {
    a.check(
      'recordings.artifact_absent_unknown',
      (await getText(page, '[data-testid="recording-artifact-missing"]')) === '未知' &&
        !(await exists(page, '[data-testid="artifact-size-bytes"]')),
      '未知 with no fabricated artifact fields',
      {
        missing_text: await getText(page, '[data-testid="recording-artifact-missing"]'),
        has_artifact_size: await exists(page, '[data-testid="artifact-size-bytes"]'),
      },
    );
  } else {
    const artifactState = {
      available: await getText(page, '[data-testid="artifact-available"]'),
      size_bytes: await getText(page, '[data-testid="artifact-size-bytes"]'),
      sha256: await getText(page, '[data-testid="artifact-sha256"]'),
      remote_state: await getText(page, '[data-testid="artifact-remote-state"]'),
    };
    a.check(
      'recordings.artifact_fields',
      artifactState.available ===
        (detail.artifact.available === null || detail.artifact.available === undefined
          ? '未知'
          : detail.artifact.available
            ? '是'
            : '否') &&
        artifactState.size_bytes === displayQuestion(detail.artifact.size_bytes) &&
        artifactState.sha256 === displayQuestion(detail.artifact.sha256) &&
        artifactState.remote_state.includes(detail.artifact.remote_state),
      {
        available: detail.artifact.available === null || detail.artifact.available === undefined
          ? '未知'
          : detail.artifact.available
            ? '是'
            : '否',
        size_bytes: displayQuestion(detail.artifact.size_bytes),
        sha256: displayQuestion(detail.artifact.sha256),
        remote_state: detail.artifact.remote_state,
      },
      artifactState,
    );
  }

  if (detail.upload === null || detail.upload === undefined) {
    const expectedText = detail.upload === undefined ? '未提供' : '未知';
    a.check(
      'recordings.upload_absent_unknown',
      (await getText(page, '[data-testid="recording-upload-missing"]')) ===
        expectedText &&
        !(await exists(page, '[data-testid="upload-bytes-total"]')),
      expectedText,
      {
        missing_text: await getText(page, '[data-testid="recording-upload-missing"]'),
        has_upload_bytes: await exists(page, '[data-testid="upload-bytes-total"]'),
      },
    );
  } else {
    const uploadState = {
      state: await getText(page, '[data-testid="upload-state"]'),
      bytes_total: await getText(page, '[data-testid="upload-bytes-total"]'),
      bytes_confirmed: await getText(
        page,
        '[data-testid="upload-bytes-confirmed"]',
      ),
      backlog_bytes: await getText(page, '[data-testid="upload-backlog-bytes"]'),
      attempts: await getText(page, '[data-testid="upload-attempts"]'),
      next_retry_at: await getText(page, '[data-testid="upload-next-retry-at"]'),
      last_error_code: await getText(
        page,
        '[data-testid="upload-last-error-code"]',
      ),
    };
    const segmentText = await page.evaluate(() => {
      const upload = document.querySelector('[data-testid="recording-upload"]');
      const table = upload?.querySelector('.arco-table');
      return (table?.textContent ?? '').replace(/\s+/g, ' ').trim();
    });
    const firstSegment = Array.isArray(detail.upload.segments)
      ? detail.upload.segments[0]
      : null;
    a.check(
      'recordings.upload_fields',
      uploadState.state.includes(detail.upload.state) &&
        (await page.evaluate(
          (state) => {
            const badge = document.querySelector(
              '[data-testid="upload-state"] [data-state]',
            );
            return (
              badge !== null &&
              badge.getAttribute('data-state') === state &&
              (state !== 'RETRY_WAIT' ||
                badge.getAttribute('data-severity') === 'warning')
            );
          },
          detail.upload.state,
        )) &&
        uploadState.bytes_total === displayQuestion(detail.upload.bytes_total) &&
        uploadState.bytes_confirmed ===
          displayQuestion(detail.upload.bytes_confirmed) &&
        uploadState.backlog_bytes ===
          displayQuestion(detail.upload.backlog_bytes) &&
        uploadState.attempts === displayQuestion(detail.upload.attempts) &&
        uploadState.next_retry_at ===
          formatTimestampForTest(detail.upload.next_retry_at) &&
        uploadState.last_error_code ===
          displayQuestion(detail.upload.last_error_code) &&
        (firstSegment === null ||
          (segmentText.includes(firstSegment.state) &&
            segmentText.includes(
              firstSegment.remote_checksum === null
                ? '未知'
                : firstSegment.remote_checksum,
            ) &&
            segmentText.includes(
              firstSegment.remote_object_id === null
                ? '未知'
                : firstSegment.remote_object_id,
            ))),
      {
        state: detail.upload.state,
        bytes_total: displayQuestion(detail.upload.bytes_total),
        bytes_confirmed: displayQuestion(detail.upload.bytes_confirmed),
        backlog_bytes: displayQuestion(detail.upload.backlog_bytes),
        attempts: displayQuestion(detail.upload.attempts),
        next_retry_at: formatTimestampForTest(detail.upload.next_retry_at),
        last_error_code: displayQuestion(detail.upload.last_error_code),
        segment_unknown_remote:
          firstSegment === null
            ? null
            : {
                remote_checksum: firstSegment.remote_checksum ?? '未知',
                remote_object_id: firstSegment.remote_object_id ?? '未知',
              },
      },
      { upload: uploadState, segment_table: segmentText },
    );
  }

  await clickSelector(page, '[data-testid="recording-detail-close"]');
  await page.waitForFunction(
    () => !document.querySelector('[data-testid="recording-detail-id"]'),
    { timeout: WAIT_TIMEOUT_MS },
  );
}

async function assertFeedsPage(a, page, fixtureCase) {
  const listBody = fixtureCase.responses['GET /v1/feeds'].body;
  const items = Array.isArray(listBody.items) ? listBody.items : [];
  if (items.length === 0) {
    const section = await readSection(page, 'Feed 状态');
    a.check(
      'feeds.empty_state',
      section !== null &&
        section.text.includes('当前没有 feed') &&
        !(await exists(page, '[data-testid="data-table-error"]')) &&
        !(await exists(page, '[data-testid="feed-attention"]')),
      { empty_text: '当前没有 feed', error: false },
      {
        section: section?.text ?? null,
        has_error: await exists(page, '[data-testid="data-table-error"]'),
        has_attention: await exists(page, '[data-testid="feed-attention"]'),
      },
    );
    return;
  }

  await page.waitForSelector(`[data-testid="restart-feed-${items[0].feed_id}"]`, {
    timeout: WAIT_TIMEOUT_MS,
  });
  const rows = {};
  for (const feed of items) {
    rows[feed.feed_id] = await page.evaluate((id) => {
      const cell = document.querySelector(`[data-testid="restart-feed-${id}"]`);
      const row = cell?.closest('[data-row-key]');
      return (row?.textContent ?? '').replace(/\s+/g, ' ').trim();
    }, feed.feed_id);
  }
  const allRowsOk = items.every((feed) => {
    const row = rows[feed.feed_id] ?? '';
    const expectedLastPacket = formatTimestampForTest(feed.last_packet_at);
    return (
      row.includes(feed.feed_id) &&
      row.includes(feed.state) &&
      row.includes(displayQuestion(feed.queue_depth)) &&
      row.includes(displayQuestion(feed.gap_count)) &&
      row.includes(displayQuestion(feed.drops)) &&
      row.includes(displayQuestion(feed.fanout_id)) &&
      row.includes(String(feed.fanout_status ?? '未知')) &&
      row.includes(expectedLastPacket)
    );
  });
  a.check(
    'feeds.table_rows',
    allRowsOk,
    items.map((feed) => ({
      feed_id: feed.feed_id,
      state: feed.state,
      queue_depth: displayQuestion(feed.queue_depth),
      gap_count: displayQuestion(feed.gap_count),
      drops: displayQuestion(feed.drops),
      fanout_id: displayQuestion(feed.fanout_id),
      last_packet_at: formatTimestampForTest(feed.last_packet_at),
    })),
    rows,
  );

  const failureCells = {};
  for (const feed of items) {
    failureCells[feed.feed_id] = await getText(
      page,
      `[data-testid="feed-failure-${feed.feed_id}"]`,
    );
  }
  const expectedFailures = Object.fromEntries(
    items.map((feed) => [feed.feed_id, expectedFeedFailureText(feed)]),
  );
  a.check(
    'feeds.failure_column',
    items.every((feed) => failureCells[feed.feed_id] === expectedFailures[feed.feed_id]),
    expectedFailures,
    failureCells,
  );

  const attentionItems = items.filter(
    (feed) =>
      feed.state === 'DEGRADED' ||
      feed.state === 'FAILED' ||
      !['CONFIGURED', 'STARTING', 'READY', 'DEGRADED', 'FAILED', 'STOPPED'].includes(
        feed.state,
      ),
  );
  const attentionText = await getText(page, '[data-testid="feed-attention"]');
  if (attentionItems.length === 0) {
    a.check(
      'feeds.attention_banner',
      attentionText === null,
      null,
      attentionText,
    );
  } else {
    const expected = `异常 feed：${attentionItems
      .map((feed) => `${feed.feed_id}（${feed.state}）`)
      .join('、')}`;
    a.check(
      'feeds.attention_banner',
      attentionText === expected,
      expected,
      attentionText,
    );
  }
}

function formatResourceValueForTest(sample, value) {
  const byteKinds = new Set([
    'memory_bytes',
    'disk_bytes',
    'ring_bytes',
    'pcap_staging_bytes',
  ]);
  return byteKinds.has(sample.kind)
    ? formatBytesForTest(value)
    : String(value);
}

async function assertResourceTable(a, page, sectionTitle, metricsBody, labelPrefix) {
  const resources = Array.isArray(metricsBody.resources) ? metricsBody.resources : [];
  const rows = await page.evaluate((title) => {
    for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
      const heading = section.querySelector('h5');
      if ((heading?.textContent ?? '').trim() === title) {
        return [...section.querySelectorAll('[data-row-key]')].map((row) => ({
          key: row.getAttribute('data-row-key'),
          text: (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
          staleBadges: [...row.querySelectorAll('[data-testid^="resource-stale-"]')].map(
            (badge) => (badge.textContent ?? '').trim(),
          ),
        }));
      }
    }
    return [];
  }, sectionTitle);
  const rowByKey = new Map(rows.map((row) => [row.key, row]));
  const mismatches = [];
  for (const sample of resources) {
    const key = `${sample.kind}:${sample.component}`;
    const row = rowByKey.get(key);
    if (row === undefined) {
      mismatches.push({ key, reason: 'missing row' });
      continue;
    }
    const expectedParts = [sample.state];
    let expectedCurrent;
    let expectedLimit;
    if (sample.current === null || sample.current === undefined) {
      expectedCurrent = '未知';
    } else {
      expectedCurrent = formatResourceValueForTest(sample, sample.current);
    }
    if (sample.limit === null || sample.limit === undefined) {
      expectedLimit = '未知';
    } else {
      expectedLimit = formatResourceValueForTest(sample, sample.limit);
    }
    const expectedRatio =
      sample.ratio === null || sample.ratio === undefined
        ? '未知'
        : `${(sample.ratio * 100).toFixed(1)}%`;
    const expectedSampledAt = formatTimestampForTest(sample.sampled_at);
    expectedParts.push(expectedCurrent, expectedLimit, expectedRatio, expectedSampledAt);
    const missingParts = expectedParts.filter((part) => !row.text.includes(part));
    if (missingParts.length > 0) {
      mismatches.push({ key, missing_parts: missingParts, row: row.text });
    }
  }
  const extraRows = rows
    .map((row) => row.key)
    .filter((key) => !resources.some((sample) => `${sample.kind}:${sample.component}` === key));
  a.check(
    `${labelPrefix}.resources`,
    mismatches.length === 0 && extraRows.length === 0 && rows.length === resources.length,
    resources.map((sample) => {
      const expectedCurrent =
        sample.current === null || sample.current === undefined
          ? '未知'
          : formatResourceValueForTest(sample, sample.current);
      const expectedLimit =
        sample.limit === null || sample.limit === undefined
          ? '未知'
          : formatResourceValueForTest(sample, sample.limit);
      const expectedRatio =
        sample.ratio === null || sample.ratio === undefined
          ? '未知'
          : `${(sample.ratio * 100).toFixed(1)}%`;
      return {
        key: `${sample.kind}:${sample.component}`,
        state: sample.state,
        current: expectedCurrent,
        limit: expectedLimit,
        ratio: expectedRatio,
        sampled_at: formatTimestampForTest(sample.sampled_at),
      };
    }),
    { rows, mismatches, extraRows },
  );
  return rows;
}

async function assertMetricsPage(a, page, fixtureCase) {
  const metricsBody = fixtureCase.responses['GET /v1/metrics'].body;
  const capture = metricsBody.capture ?? {};
  await page.waitForSelector('[data-testid="continuity-attention"], [data-testid="page-section"]', {
    timeout: WAIT_TIMEOUT_MS,
  });
  await waitForPageSettled(page, 'metrics');

  const countSection = await readSection(page, '采集计数');
  const countState = {
    n_sent: rowValue(countSection, 'n_sent'),
    n_received: rowValue(countSection, 'n_received'),
    n_ingested: rowValue(countSection, 'n_ingested'),
    n_written: rowValue(countSection, 'n_written'),
  };
  a.check(
    'metrics.capture_counts',
    countState.n_sent === displayQuestion(capture.n_sent) &&
      countState.n_received === displayQuestion(capture.n_received) &&
      countState.n_ingested === displayQuestion(capture.n_ingested) &&
      countState.n_written === displayQuestion(capture.n_written),
    {
      n_sent: displayQuestion(capture.n_sent),
      n_received: displayQuestion(capture.n_received),
      n_ingested: displayQuestion(capture.n_ingested),
      n_written: displayQuestion(capture.n_written),
    },
    countState,
  );

  const extendedCountState = {
    source_total_frames: rowValue(countSection, 'source_total_frames'),
    filtered_out: rowValue(countSection, 'filtered_out'),
    expected_advanced_by_filter: rowValue(
      countSection,
      'expected_advanced_by_filter',
    ),
    truncated_by_snaplen: rowValue(countSection, 'truncated_by_snaplen'),
    malformed_decode: rowValue(countSection, 'malformed_decode'),
  };
  a.check(
    'metrics.capture_extended_counts',
    extendedCountState.source_total_frames ===
      displayQuestion(capture.source_total_frames) &&
      extendedCountState.filtered_out === displayQuestion(capture.filtered_out) &&
      extendedCountState.expected_advanced_by_filter ===
        displayQuestion(capture.expected_advanced_by_filter) &&
      extendedCountState.truncated_by_snaplen ===
        displayQuestion(capture.truncated_by_snaplen) &&
      extendedCountState.malformed_decode === displayQuestion(capture.malformed_decode),
    {
      source_total_frames: displayQuestion(capture.source_total_frames),
      filtered_out: displayQuestion(capture.filtered_out),
      expected_advanced_by_filter: displayQuestion(
        capture.expected_advanced_by_filter,
      ),
      truncated_by_snaplen: displayQuestion(capture.truncated_by_snaplen),
      malformed_decode: displayQuestion(capture.malformed_decode),
    },
    extendedCountState,
  );

  const dropSection = await readSection(page, '丢包');
  const dropState = {
    ring_drops: rowValue(dropSection, 'ring_drops'),
    feed_queue_drops: rowValue(dropSection, 'feed_queue_drops'),
    recorder_drops: rowValue(dropSection, 'recorder_drops'),
    'component_drops.ring': rowValue(dropSection, 'component_drops.ring'),
    'component_drops.feed': rowValue(dropSection, 'component_drops.feed'),
    'component_drops.recorder': rowValue(dropSection, 'component_drops.recorder'),
    'component_drops.filter': rowValue(dropSection, 'component_drops.filter'),
  };
  a.check(
    'metrics.drop_counts',
    dropState.ring_drops === displayQuestion(capture.ring_drops) &&
      dropState.feed_queue_drops === displayQuestion(capture.feed_queue_drops) &&
      dropState.recorder_drops === displayQuestion(capture.recorder_drops) &&
      dropState['component_drops.ring'] ===
        displayQuestion(metricsBody.component_drops?.ring) &&
      dropState['component_drops.feed'] ===
        displayQuestion(metricsBody.component_drops?.feed) &&
      dropState['component_drops.recorder'] ===
        displayQuestion(metricsBody.component_drops?.recorder) &&
      dropState['component_drops.filter'] ===
        displayQuestion(metricsBody.component_drops?.filter),
    {
      ring_drops: displayQuestion(capture.ring_drops),
      feed_queue_drops: displayQuestion(capture.feed_queue_drops),
      recorder_drops: displayQuestion(capture.recorder_drops),
      component_drops: metricsBody.component_drops ?? null,
    },
    dropState,
  );

  const integritySection = await readSection(page, '完整性');
  const integrityState = {
    missing_seq: rowValue(integritySection, 'missing_seq'),
    dup_seq: rowValue(integritySection, 'dup_seq'),
    truncated_frames: rowValue(integritySection, 'truncated_frames'),
    malformed_packets: rowValue(integritySection, 'malformed_packets'),
  };
  a.check(
    'metrics.integrity',
    integrityState.missing_seq === displayQuestion(capture.missing_seq) &&
      integrityState.dup_seq === displayQuestion(capture.dup_seq) &&
      integrityState.truncated_frames === displayQuestion(capture.truncated_frames) &&
      integrityState.malformed_packets === displayQuestion(capture.malformed_packets),
    {
      missing_seq: displayQuestion(capture.missing_seq),
      dup_seq: displayQuestion(capture.dup_seq),
      truncated_frames: displayQuestion(capture.truncated_frames),
      malformed_packets: displayQuestion(capture.malformed_packets),
    },
    integrityState,
  );
  const missingFramesActual = rowValue(integritySection, 'missing_frames');
  a.check(
    'metrics.missing_frames',
    missingFramesActual === displayQuestion(capture.missing_frames),
    displayQuestion(capture.missing_frames),
    missingFramesActual,
  );

  const reconciliation = capture.reconciliation;
  const reconciliationSection = await readSection(page, '对账');
  const expectedReconciliation = {
    state: displayTextOrUnknown(reconciliation?.state),
    unexplained: displayQuestion(reconciliation?.unexplained),
    run_state: displayTextOrUnknown(reconciliation?.run_state),
    counter_reset:
      reconciliation?.counter_reset === null ||
      reconciliation?.counter_reset === undefined
        ? '未知'
        : reconciliation.counter_reset
          ? 'true'
          : 'false',
  };
  const actualReconciliation = {
    state: rowValue(reconciliationSection, 'state'),
    unexplained: rowValue(reconciliationSection, 'unexplained'),
    run_state: rowValue(reconciliationSection, 'run_state'),
    counter_reset: rowValue(reconciliationSection, 'counter_reset'),
  };
  a.check(
    'metrics.reconciliation',
    reconciliationSection !== null &&
      actualReconciliation.state === expectedReconciliation.state &&
      actualReconciliation.unexplained === expectedReconciliation.unexplained &&
      actualReconciliation.run_state === expectedReconciliation.run_state &&
      actualReconciliation.counter_reset === expectedReconciliation.counter_reset,
    expectedReconciliation,
    actualReconciliation,
  );

  const continuitySection = await readSection(page, '连续性');
  a.check(
    'metrics.continuity',
    continuitySection !== null &&
      continuitySection.text.includes(metricsBody.capture_continuity),
    metricsBody.capture_continuity,
    continuitySection?.text ?? null,
  );

  const continuityAttentionExpected =
    metricsBody.capture_continuity === 'GAPS_DETECTED' ||
    metricsBody.capture_continuity === 'UNKNOWN';
  const continuityAttention = await getText(page, '[data-testid="continuity-attention"]');
  a.check(
    'metrics.continuity_attention',
    continuityAttentionExpected
      ? continuityAttention === `采集连续性：${metricsBody.capture_continuity}`
      : continuityAttention === null,
    continuityAttentionExpected
      ? `采集连续性：${metricsBody.capture_continuity}`
      : null,
    continuityAttention,
  );

  const configSection = await readSection(page, '配置版本');
  const configState = {
    rule_revision: rowValue(configSection, 'rule_revision'),
    desired_config_revision: rowValue(configSection, 'desired_config_revision'),
    applied_config_revision: rowValue(configSection, 'applied_config_revision'),
  };
  a.check(
    'metrics.config_revisions',
    configState.rule_revision === displayQuestion(metricsBody.rule_revision) &&
      configState.desired_config_revision ===
        displayQuestion(metricsBody.desired_config_revision) &&
      configState.applied_config_revision ===
        displayQuestion(metricsBody.applied_config_revision),
    {
      rule_revision: displayQuestion(metricsBody.rule_revision),
      desired_config_revision: displayQuestion(metricsBody.desired_config_revision),
      applied_config_revision: displayQuestion(metricsBody.applied_config_revision),
    },
    configState,
  );

  await assertResourceTable(a, page, '资源水位', metricsBody, 'metrics');

  const feeds = Array.isArray(metricsBody.feeds) ? metricsBody.feeds : [];
  const feedSection = await readSection(page, '逐 Feed');
  if (feeds.length === 0) {
    a.check(
      'metrics.feed_table',
      feedSection !== null && feedSection.text.includes('本快照没有 feed'),
      '本快照没有 feed',
      feedSection?.text ?? null,
    );
  } else {
    const feedRows = await page.evaluate(() => {
      for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
        const heading = section.querySelector('h5');
        if ((heading?.textContent ?? '').trim() === '逐 Feed') {
          return [...section.querySelectorAll('[data-row-key]')].map((row) => ({
            key: row.getAttribute('data-row-key'),
            text: (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
          }));
        }
      }
      return [];
    });
    const byKey = new Map(feedRows.map((row) => [row.key, row.text]));
    const mismatches = [];
    for (const feed of feeds) {
      const text = byKey.get(feed.feed_id);
      if (text === undefined) {
        mismatches.push({ feed_id: feed.feed_id, reason: 'missing row' });
        continue;
      }
      const expectedParts = [
        feed.feed_id,
        feed.state,
        displayQuestion(feed.n_received),
        displayQuestion(feed.n_ingested),
        displayQuestion(feed.ring_drops),
        displayQuestion(feed.feed_queue_drops),
        displayQuestion(feed.drops),
        displayQuestion(feed.queue_depth),
        displayQuestion(feed.queue_capacity),
        displayQuestion(feed.restart_count),
        displayQuestion(feed.gap_count),
        formatTimestampForTest(feed.last_packet_at),
      ];
      const missing = expectedParts.filter((part) => !text.includes(part));
      if (missing.length > 0) {
        mismatches.push({ feed_id: feed.feed_id, missing, row: text });
      }
    }
    a.check(
      'metrics.feed_table',
      mismatches.length === 0 && feedRows.length === feeds.length,
      feeds.map((feed) => ({
        feed_id: feed.feed_id,
        state: feed.state,
        n_received: displayQuestion(feed.n_received),
        n_ingested: displayQuestion(feed.n_ingested),
        ring_drops: displayQuestion(feed.ring_drops),
        feed_queue_drops: displayQuestion(feed.feed_queue_drops),
        drops: displayQuestion(feed.drops),
        gap_count: displayQuestion(feed.gap_count),
        last_packet_at: formatTimestampForTest(feed.last_packet_at),
      })),
      { rows: feedRows, mismatches },
    );
  }
  const feedReconciliationRows = await page.evaluate(() => {
    for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
      const heading = section.querySelector('h5');
      if ((heading?.textContent ?? '').trim() === '逐 Feed') {
        return [...section.querySelectorAll('[data-row-key]')].map((row) => ({
          key: row.getAttribute('data-row-key'),
          text: (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
        }));
      }
    }
    return [];
  });
  const feedReconciliationByKey = new Map(
    feedReconciliationRows.map((row) => [row.key, row.text]),
  );
  const feedReconciliationMismatches = [];
  const expectedFeedReconciliation = feeds.map((feed) => {
    const reconciliation = feed.reconciliation;
    const expected = {
      feed_id: feed.feed_id,
      state: displayTextOrUnknown(reconciliation?.state),
      unexplained: displayQuestion(reconciliation?.unexplained),
      counter_reset:
        reconciliation?.counter_reset === null ||
        reconciliation?.counter_reset === undefined
          ? '未知'
          : reconciliation.counter_reset
            ? 'true'
            : 'false',
    };
    const rowText = feedReconciliationByKey.get(feed.feed_id);
    if (
      rowText === undefined ||
      !rowText.includes(expected.state) ||
      !rowText.includes(expected.unexplained) ||
      !rowText.includes(expected.counter_reset)
    ) {
      feedReconciliationMismatches.push({ ...expected, row: rowText ?? null });
    }
    return expected;
  });
  a.check(
    'metrics.feed_reconciliation',
    feeds.length === 0 ||
      (feedReconciliationMismatches.length === 0 &&
        feedReconciliationRows.length === feeds.length),
    expectedFeedReconciliation,
    { rows: feedReconciliationRows, mismatches: feedReconciliationMismatches },
  );
}

async function assertLogsPage(a, page, fixtureCase) {
  const response = fixtureCase.responses['GET /v1/logs'];
  const body = response.body;
  if (response.status >= 400 || body?.error !== undefined) {
    const envelope = body.error;
    const expectedText = `${envelope.code}: ${envelope.message}（request_id: ${envelope.request_id}）`;
    if (envelope.code === 'logs_unavailable') {
      await page.waitForSelector('[data-testid="data-table-unavailable"]', {
        timeout: WAIT_TIMEOUT_MS,
      });
      const placeholderText = await getText(page, '[data-testid="data-table-unavailable"]');
      const capabilityTexts = await getTexts(page, '[data-testid="capability-unavailable"]');
      a.check(
        'logs.capability_unavailable',
        placeholderText !== null &&
          placeholderText.includes('诊断日志能力不可用') &&
          placeholderText.includes(expectedText) &&
          capabilityTexts.length === 1 &&
          !(await exists(page, '[data-testid="data-table-error"]')) &&
          !(await exists(page, '[data-testid="data-table-empty"]')) &&
          !(await exists(page, '[data-testid="dt-row"]')) &&
          !(await exists(page, '[data-testid="stale-banner"]')),
        {
          capability_feature: '诊断日志能力不可用',
          error_text: expectedText,
          capability_placeholders: 1,
          generic_error: false,
          fake_empty: false,
          rows: 0,
          stale_banner: false,
        },
        {
          placeholder_text: placeholderText,
          capability_count: capabilityTexts.length,
          has_error: await exists(page, '[data-testid="data-table-error"]'),
          has_empty: await exists(page, '[data-testid="data-table-empty"]'),
          has_rows: await exists(page, '[data-testid="dt-row"]'),
          has_stale_banner: await exists(page, '[data-testid="stale-banner"]'),
        },
      );
      return;
    }
    await page.waitForSelector('[data-testid="data-table-error"]', {
      timeout: WAIT_TIMEOUT_MS,
    });
    const errorText = await getText(page, '[data-testid="data-table-error"]');
    a.check(
      'logs.error_state',
      errorText === expectedText &&
        !(await exists(page, '[data-testid="data-table-empty"]')) &&
        !(await exists(page, '[data-testid="dt-row"]')) &&
        !(await exists(page, '[data-testid="data-table-unavailable"]')),
      {
        error_text: expectedText,
        fake_empty: false,
        rows: 0,
        capability_placeholder: false,
      },
      {
        error_text: errorText,
        has_empty: await exists(page, '[data-testid="data-table-empty"]'),
        has_rows: await exists(page, '[data-testid="dt-row"]'),
        has_capability_placeholder: await exists(
          page,
          '[data-testid="data-table-unavailable"]',
        ),
      },
    );
    return;
  }
  const items = Array.isArray(body.items) ? body.items : [];
  if (items.length === 0) {
    await page.waitForSelector('[data-testid="data-table-empty"]', {
      timeout: WAIT_TIMEOUT_MS,
    });
    const section = await readSection(page, '日志');
    a.check(
      'logs.empty_state',
      section !== null &&
        section.text.includes('暂无日志') &&
        !(await exists(page, '[data-testid="data-table-error"]')) &&
        !(await exists(page, '[data-testid="logs-validation-error"]')),
      { empty_text: '暂无日志', error: false },
      {
        section: section?.text ?? null,
        has_error: await exists(page, '[data-testid="data-table-error"]'),
      },
    );
    return;
  }

  await page.waitForSelector('[data-testid="dt-row"]', { timeout: WAIT_TIMEOUT_MS });
  const rows = await page.evaluate(() => {
    for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
      const heading = section.querySelector('h5');
      if ((heading?.textContent ?? '').trim() === '日志') {
        return [...section.querySelectorAll('[data-row-key]')].map((row) => ({
          key: row.getAttribute('data-row-key'),
          text: (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
        }));
      }
    }
    return [];
  });
  const byKey = new Map(rows.map((row) => [row.key, row.text]));
  const mismatches = [];
  for (const item of items) {
    const text = byKey.get(String(item.seq));
    if (text === undefined) {
      mismatches.push({ seq: item.seq, reason: 'missing row' });
      continue;
    }
    const expectedParts = [
      String(item.seq),
      item.severity,
      item.component ?? '未知',
      item.code ?? '未知',
      item.message ?? '未知',
      item.request_id ?? '未知',
      item.feed_id ?? '未知',
      item.recording_id ?? '未知',
    ];
    const missing = expectedParts.filter((part) => !text.includes(part));
    if (missing.length > 0) {
      mismatches.push({ seq: item.seq, missing, row: text });
    }
  }
  a.check(
    'logs.rows',
    mismatches.length === 0 && rows.length === items.length,
    items.map((item) => ({
      seq: item.seq,
      severity: item.severity,
      component: item.component ?? '未知',
      code: item.code ?? '未知',
      message: item.message ?? '未知',
      feed_id: item.feed_id ?? '未知',
      recording_id: item.recording_id ?? '未知',
    })),
    { rows, mismatches },
  );
  a.check(
    'logs.no_error',
    !(await exists(page, '[data-testid="data-table-error"]')) &&
      !(await exists(page, '[data-testid="logs-validation-error"]')),
    { error: false },
    {
      has_error: await exists(page, '[data-testid="data-table-error"]'),
      has_validation_error: await exists(page, '[data-testid="logs-validation-error"]'),
    },
  );
}

function booleanTextForTest(value) {
  if (value === null || value === undefined) {
    return '未知';
  }
  return value ? '是' : '否';
}

function formatSettingsValueForTest(value) {
  if (value === null || value === undefined) {
    return '未知';
  }
  if (typeof value === 'boolean') {
    return booleanTextForTest(value);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? String(value) : '未知';
  }
  if (typeof value === 'string') {
    return value === '' ? '未知' : value;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return '空';
    }
    return value
      .map((item) =>
        typeof item === 'string' ? item : formatSettingsValueForTest(item),
      )
      .join('、');
  }
  return '未知';
}

function formatUnknownValueForTest(value, format) {
  if (value === null || value === undefined) {
    return '未知';
  }
  return format === undefined ? String(value) : format(value);
}

function getSettingsPathValueForTest(source, field) {
  let current = source;
  for (const segment of field.split('.')) {
    if (current === null || current === undefined || typeof current !== 'object') {
      return undefined;
    }
    current = current[segment];
  }
  return current;
}

function displaySettingsValueForTest(value, uninitialized) {
  if (value === null || value === undefined) {
    return uninitialized ? '未配置' : '未知';
  }
  return formatSettingsValueForTest(value);
}

function deriveCategoryApplyStateForTest(fieldStates, fallback) {
  if (Array.isArray(fieldStates) && fieldStates.length > 0) {
    const states = fieldStates.map((field) => field.apply_state);
    if (states.includes('FAILED')) {
      return 'FAILED';
    }
    if (states.includes('APPLYING')) {
      return 'APPLYING';
    }
    if (states.includes('PENDING')) {
      return 'PENDING';
    }
    if (states.includes('APPLIED')) {
      return 'APPLIED';
    }
    return 'UNKNOWN';
  }
  return fallback ?? 'UNKNOWN';
}

function platformDesiredDiffersFromAppliedForTest(desired, applied) {
  if (desired === null || desired === undefined) {
    return false;
  }
  if (applied === null || applied === undefined) {
    return true;
  }
  const desiredBrokers = Array.isArray(desired.kafka_brokers)
    ? desired.kafka_brokers
    : [];
  const appliedBrokers = Array.isArray(applied.kafka_brokers)
    ? applied.kafka_brokers
    : [];
  if (desiredBrokers.length !== appliedBrokers.length) {
    return true;
  }
  return desiredBrokers.some((broker, index) => broker !== appliedBrokers[index]);
}

function settingsApplyStateSeverityForTest(state) {
  switch (state) {
    case 'APPLIED':
    case 'HOT':
      return 'normal';
    case 'PENDING':
    case 'APPLYING':
    case 'AWAITING_RESTART':
    case 'RESTART':
    case 'NEXT_RECORDING':
      return 'warning';
    case 'FAILED':
    case 'UNKNOWN':
      return 'critical';
    case 'SUPERSEDED':
      return 'neutral';
    default:
      return 'neutral';
  }
}

function platformHealthSeverityForTest(state) {
  if (state === 'CONNECTED') {
    return 'normal';
  }
  if (state === 'DEGRADED') {
    return 'warning';
  }
  return 'critical';
}

function normalizeSettingsStateForTest(value) {
  const text = (value ?? '').trim();
  return text.length === 0 ? 'UNKNOWN' : text;
}

const SETTINGS_PROBE_CATEGORIES = [
  'capture',
  'recording',
  'filters',
  'suppression',
  'normalization',
];
const SETTINGS_ALL_CATEGORIES = ['platform', ...SETTINGS_PROBE_CATEGORIES];

const SETTINGS_PROBE_FIELDS = {
  capture: [
    { field: 'ring_mib', applyMode: 'RESTART' },
    { field: 'warn_percent', applyMode: 'HOT' },
    { field: 'degrade_percent', applyMode: 'HOT' },
  ],
  recording: [
    { field: 'default_ttl_seconds', applyMode: 'NEXT_RECORDING' },
    { field: 'max_ttl_seconds', applyMode: 'NEXT_RECORDING' },
    { field: 'default_snaplen', applyMode: 'NEXT_RECORDING' },
    { field: 'max_artifact_bytes', applyMode: 'NEXT_RECORDING' },
  ],
  filters: [{ field: 'max_active_sets', applyMode: 'RESTART' }],
  suppression: [
    { field: 'max_entries', applyMode: 'RESTART' },
    { field: 'clock_skew_seconds', applyMode: 'HOT' },
    { field: 'command_rate_per_second', applyMode: 'HOT' },
    { field: 'command_rate_burst', applyMode: 'HOT' },
  ],
  normalization: [
    { field: 'ndpi.ja3s_fingerprint_enabled', applyMode: 'RESTART' },
    { field: 'ndpi.ja4c_fingerprint_enabled', applyMode: 'RESTART' },
    { field: 'ndpi.tls_max_blocks', applyMode: 'RESTART' },
  ],
};

const SETTINGS_BOOTSTRAP_FIELDS = {
  platform: ['kafka_brokers'],
  capture: ['ring_mib', 'warn_percent', 'degrade_percent'],
  recording: [
    'default_ttl_seconds',
    'max_ttl_seconds',
    'default_snaplen',
    'max_artifact_bytes',
  ],
  filters: ['max_active_sets'],
  suppression: [
    'max_entries',
    'clock_skew_seconds',
    'command_rate_per_second',
    'command_rate_burst',
  ],
  normalization: [
    'ndpi.ja3s_fingerprint_enabled',
    'ndpi.ja4c_fingerprint_enabled',
    'ndpi.tls_max_blocks',
  ],
};

async function readElementDetails(page, selector) {
  return page.evaluate((target) => {
    const element = document.querySelector(target);
    if (element === null) {
      return null;
    }
    const style = window.getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return {
      text: (element.textContent ?? '').replace(/\s+/g, ' ').trim(),
      rawText: (element.textContent ?? '').trim(),
      dataState: element.getAttribute('data-state'),
      dataSeverity: element.getAttribute('data-severity'),
      dataMode: element.getAttribute('data-mode'),
      dataBoolean: element.getAttribute('data-boolean'),
      dataUnknown: element.getAttribute('data-unknown'),
      dataField: element.getAttribute('data-field'),
      dataApplyMode: element.getAttribute('data-apply-mode'),
      dataApplyState: element.getAttribute('data-apply-state'),
      dataPending: element.getAttribute('data-pending'),
      disabled:
        element.disabled === true ||
        element.getAttribute('aria-disabled') === 'true',
      visible:
        rect.width > 0 &&
        rect.height > 0 &&
        style.visibility !== 'hidden' &&
        style.display !== 'none',
    };
  }, selector);
}

async function readSettingsProbeRow(page, testId) {
  return page.evaluate((target) => {
    const row = document.querySelector(`[data-testid="${target}"]`);
    if (row === null) {
      return null;
    }
    const desiredEl = row.querySelector(`[data-testid="${target}-desired"]`);
    const pendingEl = row.querySelector(`[data-testid="${target}-pending"]`);
    const appliedEl = row.querySelector(`[data-testid="${target}-applied"]`);
    const restartEl = row.querySelector(`[data-testid="${target}-restart-pending"]`);
    const cells = [...row.querySelectorAll('td')].map((cell) =>
      (cell.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
    return {
      dataApplyMode: row.getAttribute('data-apply-mode'),
      dataApplyState: row.getAttribute('data-apply-state'),
      dataPending: row.getAttribute('data-pending'),
      desiredText: (desiredEl?.textContent ?? '').trim(),
      appliedText: (appliedEl?.textContent ?? '').trim(),
      hasPendingTag: pendingEl !== null,
      pendingTagText: (pendingEl?.textContent ?? '').trim(),
      hasRestartPending: restartEl !== null,
      restartPendingText: (restartEl?.textContent ?? '').trim(),
      cells,
    };
  }, testId);
}

async function waitForResponseLogEntry(
  contextState,
  predicate,
  label,
  startIndex = 0,
) {
  if (contextState === null || contextState === undefined) {
    return;
  }
  const deadline = Date.now() + WAIT_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if ((contextState.responseLog ?? []).slice(startIndex).some(predicate)) {
      return;
    }
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${label}`);
}

function completeKafkaBrokerInputForTest(input, defaultPort = 9092) {
  if (input.length === 0) {
    return input;
  }
  if (/[\s/@?#%]/.test(input)) {
    return input;
  }
  if (input.startsWith('[')) {
    const closingBracket = input.indexOf(']');
    if (closingBracket === -1) {
      return input;
    }
    return input.slice(closingBracket + 1) === ''
      ? `${input}:${defaultPort}`
      : input;
  }
  const colonCount = input.split(':').length - 1;
  if (colonCount === 0) {
    return `${input}:${defaultPort}`;
  }
  if (colonCount === 1) {
    return input;
  }
  return `[${input}]:${defaultPort}`;
}

async function assertSettingsPage(a, page, fixtureCase, contextState = null) {
  const response = fixtureCase.responses['GET /v1/settings'];
  if (response === undefined || response === null || response.status !== 200) {
    a.check(
      'settings.fixture_response_available',
      false,
      { status: 200, body: 'SettingsSnapshot' },
      response ?? null,
    );
    return;
  }
  const snapshot = response.body;
  const summaryResponse = fixtureCase.responses['GET /v1/settings/summary'];
  const summaryEndpoint =
    summaryResponse !== undefined && summaryResponse.status === 200
      ? summaryResponse.body
      : null;
  await waitForPageSettled(page, 'settings');
  await waitForCondition(
    page,
    () => document.querySelector('[data-testid="settings-store-state"]') !== null,
    null,
    'settings snapshot to render',
  );
  await waitForResponseLogEntry(
    contextState,
    (entry) =>
      entry.key === 'GET /v1/settings' &&
      entry.case === fixtureCase.case &&
      entry.status === response.status,
    `${fixtureCase.case} GET /v1/settings response`,
  );
  await waitForResponseLogEntry(
    contextState,
    (entry) =>
      entry.key === 'GET /v1/settings/summary' &&
      entry.case === fixtureCase.case &&
      entry.status === (summaryResponse?.status ?? 200),
    `${fixtureCase.case} GET /v1/settings/summary response`,
  );
  const settingsResponses = (contextState?.responseLog ?? []).filter(
    (entry) =>
      entry.key === 'GET /v1/settings' &&
      entry.case === fixtureCase.case &&
      entry.status === response.status,
  );
  const summaryResponses = (contextState?.responseLog ?? []).filter(
    (entry) =>
      entry.key === 'GET /v1/settings/summary' &&
      entry.case === fixtureCase.case &&
      entry.status === (summaryResponse?.status ?? 200),
  );
  a.check(
    'settings.endpoints_hit',
    settingsResponses.length > 0 && summaryResponses.length > 0,
    {
      'GET /v1/settings': response.status,
      'GET /v1/settings/summary': summaryResponse?.status ?? 200,
      hits_required: true,
    },
    {
      settings_responses: settingsResponses.length,
      summary_responses: summaryResponses.length,
    },
  );

  const shellTitle = await getText(page, '[data-testid="shell-page-title"]');
  const pageLayoutTitle = await getText(page, '[data-testid="page-layout"] h3');
  a.check(
    'settings.page_title',
    shellTitle === PAGE_TITLES.settings && pageLayoutTitle === PAGE_TITLES.settings,
    { shell_title: PAGE_TITLES.settings, page_title: PAGE_TITLES.settings },
    { shell_title: shellTitle, page_title: pageLayoutTitle },
  );
  a.check(
    'settings.loading_settled_with_snapshot',
    !(await exists(page, '[data-testid="settings-loading"]')) &&
      !(await exists(page, '[data-testid="settings-initial-error"]')) &&
      (await exists(page, '[data-testid="settings-system-info"]')) &&
      (await exists(page, '[data-testid="settings-uninitialized"]')) ===
        (snapshot.store?.state === 'UNINITIALIZED'),
    {
      loading: false,
      initial_error: false,
      system_info: true,
      uninitialized_banner: snapshot.store?.state === 'UNINITIALIZED',
    },
    {
      loading: await exists(page, '[data-testid="settings-loading"]'),
      initial_error: await exists(page, '[data-testid="settings-initial-error"]'),
      system_info: await exists(page, '[data-testid="settings-system-info"]'),
      uninitialized_banner: await exists(
        page,
        '[data-testid="settings-uninitialized"]',
      ),
    },
  );

  const store = snapshot.store ?? {};
  const storeStateBadge = await readElementDetails(
    page,
    '[data-testid="settings-store-state"] [data-state]',
  );
  const storeStateText = await getText(page, '[data-testid="settings-store-state"]');
  const storeConnectionBadge = await readElementDetails(
    page,
    '[data-testid="settings-store-connection"] [data-state]',
  );
  const storeConnectionState = normalizeSettingsStateForTest(
    store.connection_state,
  );
  const storeMismatches = [];
  if (
    storeStateBadge === null ||
    storeStateBadge.dataState !== store.state ||
    storeStateText !== store.state ||
    storeStateBadge.dataSeverity !==
      (store.state === 'READY' ? 'normal' : 'critical')
  ) {
    storeMismatches.push({
      field: 'store.state',
      expected: {
        state: store.state,
        severity: store.state === 'READY' ? 'normal' : 'critical',
      },
      actual: { badge: storeStateBadge, text: storeStateText },
    });
  }
  if (
    storeConnectionBadge === null ||
    storeConnectionBadge.dataState !== storeConnectionState ||
    storeConnectionBadge.dataSeverity !==
      platformHealthSeverityForTest(storeConnectionState) ||
    storeConnectionBadge.text !== storeConnectionState
  ) {
    storeMismatches.push({
      field: 'store.connection_state',
      expected: {
        state: storeConnectionState,
        severity: platformHealthSeverityForTest(storeConnectionState),
      },
      actual: storeConnectionBadge,
    });
  }
  for (const [field, selector, expected] of [
    [
      'store.schema_version',
      '[data-testid="settings-store-schema-version"]',
      formatUnknownValueForTest(store.schema_version),
    ],
    [
      'store.migration_version',
      '[data-testid="settings-store-migration-version"]',
      formatUnknownValueForTest(store.migration_version),
    ],
    [
      'store.last_error',
      '[data-testid="settings-store-last-error"]',
      formatOperationErrorForTest(store.last_error),
    ],
  ]) {
    const actual = await getText(page, selector);
    if (actual !== expected) {
      storeMismatches.push({ field, expected, actual });
    }
  }
  a.check(
    'settings.store_state',
    storeMismatches.length === 0,
    {
      state: store.state,
      connection_state: storeConnectionState,
      schema_version: formatUnknownValueForTest(store.schema_version),
      migration_version: formatUnknownValueForTest(store.migration_version),
      last_error: formatOperationErrorForTest(store.last_error),
    },
    storeMismatches,
  );

  const summary = snapshot.summary ?? {};
  const summaryApplyState = normalizeSettingsStateForTest(summary.apply_state);
  const summaryBadge = await readElementDetails(
    page,
    '[data-testid="settings-summary-apply-state"] [data-state]',
  );
  a.check(
    'settings.summary_apply_state',
    summaryBadge !== null &&
      summaryBadge.dataState === summaryApplyState &&
      summaryBadge.text === summaryApplyState &&
      summaryBadge.dataSeverity ===
        settingsApplyStateSeverityForTest(summaryApplyState),
    {
      state: summaryApplyState,
      severity: settingsApplyStateSeverityForTest(summaryApplyState),
    },
    summaryBadge,
  );

  const uninitialized = store.state === 'UNINITIALIZED';
  const platform = snapshot.platform ?? {};
  const platformApplyState = normalizeSettingsStateForTest(
    deriveCategoryApplyStateForTest(platform.field_states, platform.apply_state),
  );
  const platformApplyBadge = await readElementDetails(
    page,
    '[data-testid="platform-apply-state"] [data-state]',
  );
  const platformDesiredPending = platformDesiredDiffersFromAppliedForTest(
    platform.desired,
    platform.applied,
  );
  const platformPendingDetails = await readElementDetails(
    page,
    '[data-testid="platform-pending-desired"]',
  );
  const platformMismatches = [];
  if (
    platformApplyBadge === null ||
    platformApplyBadge.dataState !== platformApplyState ||
    platformApplyBadge.text !== platformApplyState ||
    platformApplyBadge.dataSeverity !==
      settingsApplyStateSeverityForTest(platformApplyState)
  ) {
    platformMismatches.push({
      field: 'platform.apply_state',
      expected: {
        state: platformApplyState,
        severity: settingsApplyStateSeverityForTest(platformApplyState),
      },
      actual: platformApplyBadge,
    });
  }
  for (const [field, selector, expected] of [
    [
      'platform.desired_revision',
      '[data-testid="platform-desired-revision"]',
      formatUnknownValueForTest(platform.desired_revision),
    ],
    [
      'platform.applied_revision',
      '[data-testid="platform-applied-revision"]',
      formatUnknownValueForTest(platform.applied_revision),
    ],
    [
      'platform.source',
      '[data-testid="platform-source"]',
      platform.source ?? '未知',
    ],
    [
      'platform.updated_by',
      '[data-testid="platform-updated-by"]',
      platform.updated_by ?? '未知',
    ],
    [
      'platform.updated_at',
      '[data-testid="platform-updated-at"]',
      formatTimestampForTest(platform.updated_at),
    ],
    [
      'platform.applied_at',
      '[data-testid="platform-applied-at"]',
      formatTimestampForTest(platform.applied_at),
    ],
    [
      'platform.last_error',
      '[data-testid="platform-last-error"]',
      formatOperationErrorForTest(platform.last_error),
    ],
    [
      'platform.desired.kafka_brokers',
      '[data-testid="platform-desired-brokers"]',
      displaySettingsValueForTest(platform.desired?.kafka_brokers, uninitialized),
    ],
    [
      'platform.applied.kafka_brokers',
      '[data-testid="platform-applied-brokers"]',
      displaySettingsValueForTest(platform.applied?.kafka_brokers, uninitialized),
    ],
  ]) {
    const actual = await getText(page, selector);
    if (actual !== expected) {
      platformMismatches.push({ field, expected, actual });
    }
  }
  if (platformDesiredPending) {
    const expectedBrokers = displaySettingsValueForTest(
      platform.desired?.kafka_brokers,
      false,
    );
    if (
      platformPendingDetails === null ||
      !platformPendingDetails.text.replace(/\s+/g, '').includes(`${expectedBrokers.replace(/\s+/g, '')}待生效`)
    ) {
      platformMismatches.push({
        field: 'platform.pending_desired',
        expected: `${expectedBrokers}待生效`,
        actual: platformPendingDetails,
      });
    }
  } else if (platformPendingDetails !== null) {
    platformMismatches.push({
      field: 'platform.pending_desired',
      expected: null,
      actual: platformPendingDetails,
    });
  }
  a.check(
    'settings.platform_values',
    platformMismatches.length === 0,
    {
      apply_state: platformApplyState,
      desired_revision: formatUnknownValueForTest(platform.desired_revision),
      applied_revision: formatUnknownValueForTest(platform.applied_revision),
      source: platform.source ?? '未知',
      updated_by: platform.updated_by ?? '未知',
      pending_desired: platformDesiredPending,
    },
    platformMismatches,
  );

  const health = platform.health ?? {};
  const healthState = normalizeSettingsStateForTest(health.state);
  const healthContainer = await readElementDetails(page, '[data-testid="platform-health"]');
  const healthBadge = await readElementDetails(
    page,
    '[data-testid="platform-health-state"] [data-state]',
  );
  const healthMismatches = [];
  if (
    healthContainer === null ||
    healthContainer.dataState !== health.state ||
    healthBadge === null ||
    healthBadge.dataState !== healthState ||
    healthBadge.text !== healthState ||
    healthBadge.dataSeverity !== platformHealthSeverityForTest(healthState)
  ) {
    healthMismatches.push({
      field: 'platform.health.state',
      expected: {
        container_data_state: health.state,
        state: healthState,
        severity: platformHealthSeverityForTest(healthState),
      },
      actual: { container: healthContainer, badge: healthBadge },
    });
  }
  for (const [field, selector, expected] of [
    [
      'platform.health.checked_at',
      '[data-testid="platform-health-checked-at"]',
      formatTimestampForTest(health.checked_at),
    ],
    [
      'platform.health.latency_ms',
      '[data-testid="platform-health-latency"]',
      formatUnknownValueForTest(health.latency_ms, (value) => `${value} ms`),
    ],
    [
      'platform.health.last_error',
      '[data-testid="platform-health-last-error"]',
      formatOperationErrorForTest(health.last_error),
    ],
  ]) {
    const actual = await getText(page, selector);
    if (actual !== expected) {
      healthMismatches.push({ field, expected, actual });
    }
  }
  a.check(
    'settings.platform_health',
    healthMismatches.length === 0,
    {
      state: healthState,
      severity: platformHealthSeverityForTest(healthState),
      checked_at: formatTimestampForTest(health.checked_at),
      latency_ms: formatUnknownValueForTest(health.latency_ms, (value) => `${value} ms`),
      last_error: formatOperationErrorForTest(health.last_error),
    },
    healthMismatches,
  );

  const platformFieldStates = Array.isArray(platform.field_states)
    ? platform.field_states
    : [];
  const platformFieldActual = await page.evaluate(() => {
    const table = document.querySelector('[data-testid="platform-field-states"]');
    if (table === null) {
      return null;
    }
    return [...table.querySelectorAll('tbody tr')].map((row) => ({
      testId: row.getAttribute('data-testid'),
      field: row.getAttribute('data-field'),
      applyMode: row.getAttribute('data-apply-mode'),
      applyState: row.getAttribute('data-apply-state'),
      cells: [...row.querySelectorAll('td')].map((cell) =>
        (cell.textContent ?? '').replace(/\s+/g, ' ').trim(),
      ),
    }));
  });
  const platformFieldMismatches = platformFieldActual === null
    ? [{ expected: platformFieldStates.length, actual: null }]
    : [];
  if (platformFieldActual !== null) {
    if (platformFieldActual.length !== platformFieldStates.length) {
      platformFieldMismatches.push({
        expected_count: platformFieldStates.length,
        actual_count: platformFieldActual.length,
      });
    }
    for (const fieldState of platformFieldStates) {
      const actual = platformFieldActual.find(
        (row) => row.field === fieldState.field,
      );
      const expected = {
        testId: `field-state-platform-${fieldState.field}`,
        field: fieldState.field,
        applyMode: fieldState.apply_mode,
        applyState: fieldState.apply_state,
        lastError: formatOperationErrorForTest(fieldState.last_error),
      };
      if (
        actual === undefined ||
        actual.testId !== expected.testId ||
        actual.applyMode !== expected.applyMode ||
        actual.applyState !== expected.applyState ||
        actual.cells[0] !== expected.field ||
        !actual.cells[1].startsWith(normalizeSettingsStateForTest(expected.applyMode)) ||
        !actual.cells[2].startsWith(normalizeSettingsStateForTest(expected.applyState)) ||
        actual.cells[3] !== expected.lastError
      ) {
        platformFieldMismatches.push({ expected, actual: actual ?? null });
      }
    }
  }
  a.check(
    'settings.platform_field_states',
    platformFieldMismatches.length === 0,
    platformFieldStates.map((fieldState) => ({
      field: fieldState.field,
      apply_mode: fieldState.apply_mode,
      apply_state: fieldState.apply_state,
      last_error: formatOperationErrorForTest(fieldState.last_error),
    })),
    platformFieldMismatches,
  );

  for (const category of SETTINGS_PROBE_CATEGORIES) {
    await clickSelector(page, `[data-testid="settings-tab-${category}"]`);
    await waitForCondition(
      page,
      (target) => {
        const tab = document.querySelector(`[data-testid="settings-tab-${target}"]`);
        return (
          document.querySelector(`[data-testid="settings-panel-${target}"]`) !== null &&
          tab?.getAttribute('aria-selected') === 'true'
        );
      },
      category,
      `settings tab ${category} active`,
    );
    const state = snapshot[category] ?? {};
    const fieldStates = Array.isArray(state.field_states)
      ? state.field_states
      : [];
    const applyState = normalizeSettingsStateForTest(
      deriveCategoryApplyStateForTest(fieldStates, state.apply_state),
    );
    const applyBadge = await readElementDetails(
      page,
      `[data-testid="probe-apply-state-${category}"] [data-state]`,
    );
    const metaMismatches = [];
    if (
      applyBadge === null ||
      applyBadge.dataState !== applyState ||
      applyBadge.text !== applyState ||
      applyBadge.dataSeverity !== settingsApplyStateSeverityForTest(applyState)
    ) {
      metaMismatches.push({
        field: 'apply_state',
        expected: {
          state: applyState,
          severity: settingsApplyStateSeverityForTest(applyState),
        },
        actual: applyBadge,
      });
    }
    for (const [field, selector, expected] of [
      [
        'desired_revision',
        `[data-testid="probe-desired-revision-${category}"]`,
        formatUnknownValueForTest(state.desired_revision),
      ],
      [
        'applied_revision',
        `[data-testid="probe-applied-revision-${category}"]`,
        formatUnknownValueForTest(state.applied_revision),
      ],
      [
        'source',
        `[data-testid="probe-source-${category}"]`,
        state.source ?? '未知',
      ],
      [
        'updated_by',
        `[data-testid="probe-updated-by-${category}"]`,
        state.updated_by ?? '未知',
      ],
      [
        'updated_at',
        `[data-testid="probe-updated-at-${category}"]`,
        formatTimestampForTest(state.updated_at),
      ],
      [
        'applied_at',
        `[data-testid="probe-applied-at-${category}"]`,
        formatTimestampForTest(state.applied_at),
      ],
      [
        'last_error',
        `[data-testid="probe-last-error-${category}"]`,
        formatOperationErrorForTest(state.last_error),
      ],
    ]) {
      const actual = await getText(page, selector);
      if (actual !== expected) {
        metaMismatches.push({ field, expected, actual });
      }
    }
    a.check(
      `settings.probe_${category}_meta`,
      metaMismatches.length === 0,
      {
        apply_state: applyState,
        desired_revision: formatUnknownValueForTest(state.desired_revision),
        applied_revision: formatUnknownValueForTest(state.applied_revision),
        source: state.source ?? '未知',
        updated_by: state.updated_by ?? '未知',
        updated_at: formatTimestampForTest(state.updated_at),
        applied_at: formatTimestampForTest(state.applied_at),
        last_error: formatOperationErrorForTest(state.last_error),
      },
      metaMismatches,
    );

    const specs = SETTINGS_PROBE_FIELDS[category];
    const fieldNames = specs.map((spec) => spec.field);
    for (const fieldState of fieldStates) {
      if (!fieldNames.includes(fieldState.field)) {
        fieldNames.push(fieldState.field);
      }
    }
    const fieldMismatches = [];
    for (const fieldName of fieldNames) {
      const spec = specs.find((item) => item.field === fieldName);
      const fieldState = fieldStates.find((item) => item.field === fieldName);
      const fallbackApplyMode =
        spec?.applyMode ?? fieldState?.apply_mode ?? 'UNKNOWN';
      const applyMode = normalizeSettingsStateForTest(
        fieldState?.apply_mode ?? fallbackApplyMode,
      );
      const fieldApplyState = normalizeSettingsStateForTest(
        fieldState?.apply_state ?? 'UNKNOWN',
      );
      const desiredRaw = getSettingsPathValueForTest(state.desired, fieldName);
      const appliedRaw = getSettingsPathValueForTest(state.applied, fieldName);
      const desiredIsNull = state.desired === null || state.desired === undefined;
      const appliedIsNull = state.applied === null || state.applied === undefined;
      const desiredText = desiredIsNull
        ? '未配置'
        : desiredRaw === undefined || desiredRaw === null
          ? '未知'
          : formatSettingsValueForTest(desiredRaw);
      const appliedText = appliedIsNull
        ? '未配置'
        : appliedRaw === undefined || appliedRaw === null
          ? '未知'
          : formatSettingsValueForTest(appliedRaw);
      const pending =
        (desiredRaw !== undefined &&
          (appliedRaw === undefined || desiredRaw !== appliedRaw)) ||
        fieldApplyState === 'PENDING' ||
        fieldApplyState === 'APPLYING';
      const restartPending =
        applyMode === 'RESTART' &&
        (fieldApplyState === 'PENDING' || fieldApplyState === 'APPLYING');
      const expectedLastError =
        fieldState === undefined
          ? '未知'
          : formatOperationErrorForTest(fieldState.last_error);
      const testId = `probe-field-${category}-${fieldName}`;
      const row = await readSettingsProbeRow(page, testId);
      const expected = {
        dataApplyMode: applyMode,
        dataApplyState: fieldApplyState,
        dataPending: pending ? 'true' : 'false',
        desiredText: `${desiredText}${pending ? '待生效' : ''}`,
        appliedText,
        hasPendingTag: pending,
        hasRestartPending: restartPending,
        lastError: expectedLastError,
      };
      const actual = row === null ? null : {
        dataApplyMode: row.dataApplyMode,
        dataApplyState: row.dataApplyState,
        dataPending: row.dataPending,
        desiredText: row.desiredText.replace(/\s+/g, ''),
        appliedText: row.appliedText,
        hasPendingTag: row.hasPendingTag,
        hasRestartPending: row.hasRestartPending,
        lastError: row.cells[5] ?? null,
      };
      const ok =
        row !== null &&
        row.dataApplyMode === expected.dataApplyMode &&
        row.dataApplyState === expected.dataApplyState &&
        row.dataPending === expected.dataPending &&
        row.desiredText.replace(/\s+/g, '') ===
          expected.desiredText.replace(/\s+/g, '') &&
        row.appliedText === expected.appliedText &&
        row.hasPendingTag === expected.hasPendingTag &&
        (!pending || row.pendingTagText === '待生效') &&
        row.hasRestartPending === expected.hasRestartPending &&
        (!restartPending || row.restartPendingText === '等待重启') &&
        row.cells.length >= 6 &&
        row.cells[0] === fieldName &&
        row.cells[3].replace(/\s+/g, '').startsWith(expected.dataApplyMode) &&
        row.cells[4] === expected.dataApplyState &&
        row.cells[5] === expected.lastError;
      if (!ok) {
        fieldMismatches.push({
          field: fieldName,
          expected,
          actual: row === null ? null : { ...actual, cells: row.cells },
        });
      }
    }
    a.check(
      `settings.probe_${category}_fields`,
      fieldMismatches.length === 0,
      fieldNames.map((fieldName) => {
        const fieldState = fieldStates.find((item) => item.field === fieldName);
        const spec = specs.find((item) => item.field === fieldName);
        return {
          field: fieldName,
          apply_mode: normalizeSettingsStateForTest(
            fieldState?.apply_mode ?? spec?.applyMode,
          ),
          apply_state: normalizeSettingsStateForTest(
            fieldState?.apply_state ?? 'UNKNOWN',
          ),
        };
      }),
      fieldMismatches,
    );

    if (category === 'normalization') {
      const derived = snapshot.normalization?.derived?.ndpi ?? {};
      const derivedMismatches = [];
      const derivedFields = [
        ['ja4r', 'normalization-derived-ja4r'],
        ['risk_bitmap_version', 'normalization-derived-risk-bitmap-version'],
        ['model_version', 'normalization-derived-model-version'],
        ['config_sha256', 'normalization-derived-config-sha256'],
        [
          'exporter_config_sha256',
          'normalization-derived-exporter-config-sha256',
        ],
      ];
      if (!(await exists(page, '[data-testid="normalization-derived"]'))) {
        derivedMismatches.push({ field: 'normalization-derived', expected: true, actual: false });
      }
      for (const [field, testId] of derivedFields) {
        const expected = formatSettingsValueForTest(derived?.[field]);
        const actual = await getText(page, `[data-testid="${testId}"]`);
        if (actual !== expected) {
          derivedMismatches.push({ field, expected, actual });
        }
      }
      a.check(
        'settings.normalization_derived',
        derivedMismatches.length === 0,
        Object.fromEntries(
          derivedFields.map(([field]) => [
            field,
            formatSettingsValueForTest(derived?.[field]),
          ]),
        ),
        derivedMismatches,
      );
    }
  }
  await clickSelector(page, '[data-testid="settings-tab-capture"]');

  const summaryEndpointExpectedPending =
    summaryEndpoint !== null &&
    summaryEndpoint.store_state === 'READY' &&
    Array.isArray(summaryEndpoint.pending_sections) &&
    Array.isArray(summaryEndpoint.pending_restart_sections) &&
    Array.isArray(summaryEndpoint.failed_sections) &&
    (summaryEndpoint.pending_sections.length > 0 ||
      summaryEndpoint.pending_restart_sections.length > 0 ||
      summaryEndpoint.failed_sections.length > 0);
  const pendingBadge = await readElementDetails(
    page,
    '[data-testid="settings-pending-badge"]',
  );
  a.check(
    'settings.summary_pending_badge',
    summaryEndpointExpectedPending
      ? pendingBadge !== null && pendingBadge.text === '系统设置待处理'
      : pendingBadge === null,
    { pending_badge_visible: summaryEndpointExpectedPending },
    pendingBadge,
  );

  if (fixtureCase.case === 'STATE_SERVICE_DEGRADED') {
    const summaryEndpointBody = summaryEndpoint ?? {};
    const captureRow = await readSettingsProbeRow(
      page,
      'probe-field-capture-ring_mib',
    );
    const captureCategoryBadge = await readElementDetails(
      page,
      '[data-testid="probe-apply-state-capture"] [data-state]',
    );
    await clickSelector(page, '[data-testid="settings-tab-normalization"]');
    await waitForCondition(
      page,
      () => document.querySelector('[data-testid="settings-panel-normalization"]') !== null,
      null,
      'normalization panel active',
    );
    const normalizationCategoryBadge = await readElementDetails(
      page,
      '[data-testid="probe-apply-state-normalization"] [data-state]',
    );
    const normalizationLastError = await getText(
      page,
      '[data-testid="probe-last-error-normalization"]',
    );
    const normalizationRow = await readSettingsProbeRow(
      page,
      'probe-field-normalization-ndpi.tls_max_blocks',
    );
    const expectedNormalizationError = formatOperationErrorForTest(
      snapshot.normalization?.last_error,
    );
    const expectedFailureMessage =
      snapshot.normalization?.last_error?.message ?? '';
    const expectedFailureCode =
      snapshot.normalization?.last_error?.code ?? '';
    const pageText = await bodyText(page);
    const pendingRestartSections = Array.isArray(
      summaryEndpointBody.pending_restart_sections,
    )
      ? summaryEndpointBody.pending_restart_sections
      : [];
    const failedSections = Array.isArray(summaryEndpointBody.failed_sections)
      ? summaryEndpointBody.failed_sections
      : [];
    const expectedCapturePending =
      Array.isArray(summaryEndpointBody.pending_sections) &&
      summaryEndpointBody.pending_sections.includes('capture');
    const expectedCaptureDesired = formatSettingsValueForTest(
      getSettingsPathValueForTest(snapshot.capture?.desired, 'ring_mib'),
    );
    const expectedCaptureApplied = formatSettingsValueForTest(
      getSettingsPathValueForTest(snapshot.capture?.applied, 'ring_mib'),
    );
    const normalizationDesiredRaw = getSettingsPathValueForTest(
      snapshot.normalization?.desired,
      'ndpi.tls_max_blocks',
    );
    const normalizationAppliedRaw = getSettingsPathValueForTest(
      snapshot.normalization?.applied,
      'ndpi.tls_max_blocks',
    );
    const normalizationTlsFieldState = Array.isArray(
      snapshot.normalization?.field_states,
    )
      ? snapshot.normalization.field_states.find(
          (fieldState) => fieldState.field === 'ndpi.tls_max_blocks',
        )
      : undefined;
    const expectedNormalizationDesired =
      formatSettingsValueForTest(normalizationDesiredRaw);
    const expectedNormalizationApplied =
      formatSettingsValueForTest(normalizationAppliedRaw);
    const expectedNormalizationPending =
      (normalizationDesiredRaw !== undefined &&
        (normalizationAppliedRaw === undefined ||
          normalizationDesiredRaw !== normalizationAppliedRaw)) ||
      normalizationTlsFieldState?.apply_state === 'PENDING' ||
      normalizationTlsFieldState?.apply_state === 'APPLYING';
    const expectedNormalizationPendingTag =
      normalizationTlsFieldState?.apply_state === 'PENDING' ||
      normalizationTlsFieldState?.apply_state === 'APPLYING';
    const captureFieldState = Array.isArray(snapshot.capture?.field_states)
      ? snapshot.capture.field_states.find(
          (fieldState) => fieldState.field === 'ring_mib',
        )
      : undefined;
    const captureCategoryApplyState = normalizeSettingsStateForTest(
      snapshot.capture?.apply_state,
    );
    const normalizationCategoryApplyState = normalizeSettingsStateForTest(
      snapshot.normalization?.apply_state,
    );
    const declaredConditions = fixtureCase.declared_conditions ?? {};
    const expectedSummaryPendingSections = Array.isArray(
      declaredConditions.settings_pending_sections,
    )
      ? declaredConditions.settings_pending_sections
      : summaryEndpointBody.pending_sections ?? [];
    const expectedSummaryPendingRestartSections = Array.isArray(
      declaredConditions.settings_pending_restart_sections,
    )
      ? declaredConditions.settings_pending_restart_sections
      : summaryEndpointBody.pending_restart_sections ?? [];
    const expectedSummaryFailedSections = Array.isArray(
      declaredConditions.settings_failed_sections,
    )
      ? declaredConditions.settings_failed_sections
      : summaryEndpointBody.failed_sections ?? [];
    a.check(
      'settings.service_degraded_snapshot_summary_complement',
      captureCategoryApplyState === 'PENDING' &&
        snapshot.capture?.last_error === null &&
        captureFieldState?.apply_mode === 'RESTART' &&
        captureFieldState?.apply_state === 'PENDING' &&
        captureFieldState?.last_error === null &&
        deriveCategoryApplyStateForTest(
          snapshot.capture?.field_states,
          snapshot.capture?.apply_state,
        ) === 'PENDING' &&
        captureCategoryBadge !== null &&
        captureCategoryBadge.dataState === captureCategoryApplyState &&
        captureCategoryBadge.dataSeverity === 'warning' &&
        captureRow !== null &&
        captureRow.dataApplyState === captureFieldState?.apply_state &&
        normalizationCategoryApplyState === 'FAILED' &&
        expectedFailureCode.length > 0 &&
        expectedFailureMessage.length > 0 &&
        snapshot.normalization?.last_error?.code === expectedFailureCode &&
        snapshot.normalization?.last_error?.message === expectedFailureMessage &&
        normalizationTlsFieldState?.apply_mode === 'RESTART' &&
        normalizationTlsFieldState?.apply_state === 'FAILED' &&
        normalizationTlsFieldState?.last_error?.code === expectedFailureCode &&
        normalizationTlsFieldState?.last_error?.message === expectedFailureMessage &&
        deriveCategoryApplyStateForTest(
          snapshot.normalization?.field_states,
          snapshot.normalization?.apply_state,
        ) === 'FAILED' &&
        normalizationCategoryBadge !== null &&
        normalizationCategoryBadge.dataState === normalizationCategoryApplyState &&
        normalizationCategoryBadge.dataSeverity === 'critical' &&
        normalizationRow !== null &&
        normalizationRow.dataApplyState ===
          normalizationTlsFieldState?.apply_state &&
        isDeepStrictEqual(snapshot.summary, summaryEndpoint) &&
        summaryEndpointBody.store_state === snapshot.store?.state &&
        summaryEndpointBody.apply_state === 'FAILED' &&
        summaryEndpointBody.apply_state === snapshot.summary?.apply_state &&
        isDeepStrictEqual(
          summaryEndpointBody.pending_sections,
          expectedSummaryPendingSections,
        ) &&
        isDeepStrictEqual(
          summaryEndpointBody.pending_restart_sections,
          expectedSummaryPendingRestartSections,
        ) &&
        isDeepStrictEqual(
          summaryEndpointBody.failed_sections,
          expectedSummaryFailedSections,
        ) &&
        expectedSummaryPendingSections.includes('capture') &&
        expectedSummaryPendingRestartSections.includes('capture') &&
        expectedSummaryFailedSections.includes('normalization') &&
        captureCategoryApplyState !== 'AWAITING_RESTART' &&
        normalizationCategoryApplyState !== 'AWAITING_RESTART' &&
        captureFieldState?.apply_state !== 'AWAITING_RESTART' &&
        normalizationTlsFieldState?.apply_state !== 'AWAITING_RESTART',
      {
        snapshot: {
          capture_apply_state: captureCategoryApplyState,
          capture_last_error: snapshot.capture?.last_error ?? null,
          capture_ring_mib_apply_mode: captureFieldState?.apply_mode ?? null,
          capture_ring_mib_apply_state: captureFieldState?.apply_state ?? null,
          normalization_apply_state: normalizationCategoryApplyState,
          normalization_last_error_code:
            snapshot.normalization?.last_error?.code ?? null,
          normalization_tls_max_blocks_apply_mode:
            normalizationTlsFieldState?.apply_mode ?? null,
          normalization_tls_max_blocks_apply_state:
            normalizationTlsFieldState?.apply_state ?? null,
        },
        summary: {
          apply_state: summaryEndpointBody.apply_state ?? null,
          pending_sections: summaryEndpointBody.pending_sections ?? [],
          pending_restart_sections:
            summaryEndpointBody.pending_restart_sections ?? [],
          failed_sections: summaryEndpointBody.failed_sections ?? [],
          matches_snapshot_summary: isDeepStrictEqual(
            snapshot.summary,
            summaryEndpoint,
          ),
        },
        page: {
          capture_badge: captureCategoryBadge?.dataState ?? null,
          capture_row: captureRow?.dataApplyState ?? null,
          normalization_badge: normalizationCategoryBadge?.dataState ?? null,
          normalization_row: normalizationRow?.dataApplyState ?? null,
        },
      },
      {
        snapshot: {
          capture_apply_state: snapshot.capture?.apply_state ?? null,
          capture_last_error: snapshot.capture?.last_error ?? null,
          capture_ring_mib_apply_mode: captureFieldState?.apply_mode ?? null,
          capture_ring_mib_apply_state: captureFieldState?.apply_state ?? null,
          normalization_apply_state: snapshot.normalization?.apply_state ?? null,
          normalization_last_error_code:
            snapshot.normalization?.last_error?.code ?? null,
          normalization_tls_max_blocks_apply_mode:
            normalizationTlsFieldState?.apply_mode ?? null,
          normalization_tls_max_blocks_apply_state:
            normalizationTlsFieldState?.apply_state ?? null,
        },
        summary: {
          apply_state: summaryEndpointBody.apply_state ?? null,
          pending_sections: summaryEndpointBody.pending_sections ?? [],
          pending_restart_sections:
            summaryEndpointBody.pending_restart_sections ?? [],
          failed_sections: summaryEndpointBody.failed_sections ?? [],
          endpoint_summary: summaryEndpoint,
          snapshot_summary: snapshot.summary ?? null,
        },
        page: {
          capture_badge: captureCategoryBadge,
          capture_row: captureRow,
          normalization_badge: normalizationCategoryBadge,
          normalization_row: normalizationRow,
        },
      },
    );
    a.check(
      'settings.service_degraded_pending_restart_and_failed_details',
      isDeepStrictEqual(snapshot.summary, summaryEndpoint) &&
        summaryEndpointExpectedPending &&
        pendingBadge !== null &&
        pendingBadge.text === '系统设置待处理' &&
        summaryEndpointBody.apply_state === 'FAILED' &&
        expectedCapturePending &&
        pendingRestartSections.includes('capture') &&
        failedSections.includes('normalization') &&
        captureCategoryBadge !== null &&
        captureCategoryBadge.dataState === 'PENDING' &&
        captureCategoryBadge.dataSeverity === 'warning' &&
        captureRow !== null &&
        captureRow.dataApplyMode === 'RESTART' &&
        captureRow.dataApplyState === 'PENDING' &&
        captureRow.dataPending === 'true' &&
        captureRow.hasRestartPending &&
        captureRow.restartPendingText === '等待重启' &&
        captureRow.desiredText.replace(/\s+/g, '') ===
          `${expectedCaptureDesired}待生效` &&
        captureRow.appliedText === expectedCaptureApplied &&
        normalizationCategoryBadge !== null &&
        normalizationCategoryBadge.dataState === 'FAILED' &&
        normalizationCategoryBadge.dataSeverity === 'critical' &&
        normalizationLastError === expectedNormalizationError &&
        normalizationLastError.includes(expectedFailureCode) &&
        normalizationLastError.includes(expectedFailureMessage) &&
        normalizationRow !== null &&
        normalizationRow.dataApplyMode === 'RESTART' &&
        normalizationRow.dataApplyState === 'FAILED' &&
        normalizationRow.dataPending ===
          (expectedNormalizationPending ? 'true' : 'false') &&
        normalizationRow.desiredText ===
          `${expectedNormalizationDesired}${expectedNormalizationPending ? '待生效' : ''}` &&
        normalizationRow.appliedText === expectedNormalizationApplied &&
        normalizationRow.hasPendingTag === expectedNormalizationPending &&
        normalizationRow.hasRestartPending === expectedNormalizationPendingTag &&
        normalizationRow.cells[5] === expectedNormalizationError &&
        pageText.includes(expectedFailureCode) &&
        pageText.includes(expectedFailureMessage),
      {
        summary_equal: isDeepStrictEqual(snapshot.summary, summaryEndpoint),
        pending_badge: pendingBadge?.text ?? null,
        pending_restart_sections: pendingRestartSections,
        failed_sections: failedSections,
        capture_desired: expectedCaptureDesired,
        capture_applied: expectedCaptureApplied,
        normalization_desired: expectedNormalizationDesired,
        normalization_applied: expectedNormalizationApplied,
        normalization_pending: expectedNormalizationPending,
      },
      {
        capture_category: captureCategoryBadge,
        capture_row: captureRow,
        normalization_category: normalizationCategoryBadge,
        normalization_last_error: normalizationLastError,
        normalization_row: normalizationRow,
        page_has_failure_code: pageText.includes(expectedFailureCode),
        page_has_failure_message: pageText.includes(expectedFailureMessage),
      },
    );
    await clickSelector(page, '[data-testid="settings-tab-capture"]');
  }

  const systemInfo = snapshot.system_info ?? {};
  const bootstrap = systemInfo.bootstrap ?? {};
  const effectiveSettings = bootstrap.effective_settings ?? {};
  const bootstrapMismatches = [];
  const bootstrapSource = await getText(page, '[data-testid="system-bootstrap-source"]');
  if (bootstrapSource !== (bootstrap.source ?? '未知')) {
    bootstrapMismatches.push({
      field: 'bootstrap.source',
      expected: bootstrap.source ?? '未知',
      actual: bootstrapSource,
    });
  }
  const bootstrapLoadedAt = await getText(
    page,
    '[data-testid="system-bootstrap-loaded-at"]',
  );
  const expectedBootstrapLoadedAt = formatTimestampForTest(bootstrap.loaded_at);
  if (bootstrapLoadedAt !== expectedBootstrapLoadedAt) {
    bootstrapMismatches.push({
      field: 'bootstrap.loaded_at',
      expected: expectedBootstrapLoadedAt,
      actual: bootstrapLoadedAt,
    });
  }
  for (const category of SETTINGS_ALL_CATEGORIES) {
    const row = await readElementDetails(
      page,
      `[data-testid="bootstrap-effective-row-${category}"]`,
    );
    if (row === null) {
      bootstrapMismatches.push({
        field: `bootstrap.effective_settings.${category}`,
        expected: 'row rendered',
        actual: null,
      });
      continue;
    }
    const value = effectiveSettings[category];
    const container = await getText(
      page,
      `[data-testid="bootstrap-effective-${category}"]`,
    );
    if (value === null || value === undefined) {
      if (container !== '未提供') {
        bootstrapMismatches.push({
          field: `bootstrap.effective_settings.${category}`,
          expected: '未提供',
          actual: container,
        });
      }
      continue;
    }
    for (const field of SETTINGS_BOOTSTRAP_FIELDS[category]) {
      const expected = formatSettingsValueForTest(
        getSettingsPathValueForTest(value, field),
      );
      const actual = await getText(
        page,
        `[data-testid="bootstrap-effective-${category}-${field}"]`,
      );
      if (actual !== expected) {
        bootstrapMismatches.push({
          field: `bootstrap.effective_settings.${category}.${field}`,
          expected,
          actual,
        });
      }
    }
  }
  a.check(
    'settings.system_info_bootstrap',
    bootstrapMismatches.length === 0,
    {
      source: bootstrap.source ?? '未知',
      loaded_at: formatTimestampForTest(bootstrap.loaded_at),
    },
    bootstrapMismatches,
  );

  const captureInfo = systemInfo.capture ?? {};
  const captureInfoMismatches = [];
  for (const [field, testId] of [
    ['interface', 'system-capture-interface'],
    ['probe_id', 'system-capture-probe-id'],
    ['gateway_id', 'system-capture-gateway-id'],
    ['fanout_profile', 'system-capture-fanout-profile'],
  ]) {
    const expected = formatSettingsValueForTest(captureInfo[field]);
    const actual = await getText(page, `[data-testid="${testId}"]`);
    if (actual !== expected) {
      captureInfoMismatches.push({ field: `capture.${field}`, expected, actual });
    }
  }
  const captureFeeds = captureInfo.feeds;
  if (captureFeeds === null) {
    const actual = await getText(page, '[data-testid="system-capture-feeds"]');
    if (actual !== '未知') {
      captureInfoMismatches.push({
        field: 'capture.feeds',
        expected: '未知',
        actual,
      });
    }
  } else if (Array.isArray(captureFeeds)) {
    if (captureFeeds.length === 0) {
      const actual = await getText(page, '[data-testid="system-capture-feeds"]');
      if (actual !== '空') {
        captureInfoMismatches.push({
          field: 'capture.feeds',
          expected: '空',
          actual,
        });
      }
    } else {
      const feedActual = await page.evaluate((count) => {
        const rows = [];
        for (let index = 0; index < count; index += 1) {
          const element = document.querySelector(
            `[data-testid="system-capture-feed-${index}"]`,
          );
          rows.push(
            element === null
              ? null
              : (element.textContent ?? '').replace(/\s+/g, ''),
          );
        }
        return rows;
      }, captureFeeds.length);
      const extraFeed = await exists(
        page,
        `[data-testid="system-capture-feed-${captureFeeds.length}"]`,
      );
      if (extraFeed) {
        captureInfoMismatches.push({
          field: 'capture.feeds',
          expected: captureFeeds.length,
          actual: 'extra feed row rendered',
        });
      }
      captureFeeds.forEach((feed, index) => {
        const expectedParts = [
          `feed_id：${feed.feed_id}`,
          `engine：${feed.engine}`,
          `interface：${formatSettingsValueForTest(feed.interface)}`,
          `fanout_id：${formatUnknownValueForTest(feed.fanout_id)}`,
        ].map((part) => part.replace(/\s+/g, ''));
        const actual = feedActual[index];
        const ok =
          actual !== null &&
          actual !== undefined &&
          expectedParts.every((part) => actual.includes(part));
        if (!ok) {
          captureInfoMismatches.push({
            field: `capture.feeds[${index}]`,
            expected: expectedParts,
            actual: actual ?? null,
          });
        }
      });
    }
  }
  a.check(
    'settings.system_info_capture',
    captureInfoMismatches.length === 0,
    {
      interface: formatSettingsValueForTest(captureInfo.interface),
      probe_id: formatSettingsValueForTest(captureInfo.probe_id),
      gateway_id: formatSettingsValueForTest(captureInfo.gateway_id),
      fanout_profile: formatSettingsValueForTest(captureInfo.fanout_profile),
      feeds: Array.isArray(captureFeeds) ? captureFeeds.length : captureFeeds,
    },
    captureInfoMismatches,
  );

  const engines = systemInfo.engines ?? {};
  const engineMismatches = [];
  for (const [field, testId] of [
    ['suricata_version', 'system-engines-suricata'],
    ['zeek_version', 'system-engines-zeek'],
    ['ndpi_version', 'system-engines-ndpi'],
    ['ndpi_risk_bitmap_version', 'system-engines-ndpi-risk-bitmap'],
    ['ndpi_model_version', 'system-engines-ndpi-model'],
  ]) {
    const expected = formatSettingsValueForTest(engines[field]);
    const actual = await getText(page, `[data-testid="${testId}"]`);
    if (actual !== expected) {
      engineMismatches.push({ field: `engines.${field}`, expected, actual });
    }
  }
  a.check(
    'settings.system_info_engines',
    engineMismatches.length === 0,
    Object.fromEntries(
      [
        'suricata_version',
        'zeek_version',
        'ndpi_version',
        'ndpi_risk_bitmap_version',
        'ndpi_model_version',
      ].map((field) => [field, formatSettingsValueForTest(engines[field])]),
    ),
    engineMismatches,
  );

  const rulesImage = systemInfo.rules_image ?? {};
  const rulesImageMismatches = [];
  for (const [field, testId] of [
    ['image', 'system-rules-image-image'],
    ['version', 'system-rules-image-version'],
    ['digest', 'system-rules-image-digest'],
    ['source_commit', 'system-rules-image-source-commit'],
    ['ruleset_version', 'system-rules-image-ruleset-version'],
    ['ruleset_sha256', 'system-rules-image-ruleset-sha256'],
  ]) {
    const expected = formatSettingsValueForTest(rulesImage[field]);
    const actual = await getText(page, `[data-testid="${testId}"]`);
    if (actual !== expected) {
      rulesImageMismatches.push({
        field: `rules_image.${field}`,
        expected,
        actual,
      });
    }
  }
  a.check(
    'settings.system_info_rules_image',
    rulesImageMismatches.length === 0,
    Object.fromEntries(
      [
        'image',
        'version',
        'digest',
        'source_commit',
        'ruleset_version',
        'ruleset_sha256',
      ].map((field) => [field, formatSettingsValueForTest(rulesImage[field])]),
    ),
    rulesImageMismatches,
  );

  const booleanActual = {};
  const booleanMismatches = [];
  const booleanFields = [
    ['kafka_transport.tls_configured', 'system-kafka-tls-configured', systemInfo.kafka_transport?.tls_configured],
    ['kafka_transport.sasl_configured', 'system-kafka-sasl-configured', systemInfo.kafka_transport?.sasl_configured],
    ['switches.suppression_enabled', 'system-switch-suppression', systemInfo.switches?.suppression_enabled],
    ['switches.audit_enabled', 'system-switch-audit', systemInfo.switches?.audit_enabled],
    ['switches.capture_attestation_enabled', 'system-switch-capture-attestation', systemInfo.switches?.capture_attestation_enabled],
  ];
  for (const [field, testId, value] of booleanFields) {
    const expectedData =
      value === null || value === undefined ? 'unknown' : value ? 'true' : 'false';
    const expectedText = booleanTextForTest(value);
    const actual = await readElementDetails(
      page,
      `[data-testid="${testId}"] [data-boolean]`,
    );
    booleanActual[field] = actual === null
      ? null
      : { data_boolean: actual.dataBoolean, text: actual.text };
    if (
      actual === null ||
      actual.dataBoolean !== expectedData ||
      actual.text !== expectedText
    ) {
      booleanMismatches.push({
        field,
        expected: { data_boolean: expectedData, text: expectedText },
        actual,
      });
    }
  }
  a.check(
    'settings.system_info_booleans',
    booleanMismatches.length === 0,
    booleanActual,
    booleanMismatches,
  );

  const retention = systemInfo.retention ?? {};
  const retentionMismatches = [];
  for (const [field, testId] of [
    ['recording_default_ttl_seconds', 'system-retention-recording-default-ttl'],
    ['recording_max_ttl_seconds', 'system-retention-recording-max-ttl'],
    ['pcap_staging_max_bytes', 'system-retention-pcap-staging-max-bytes'],
    ['log_max_retention_seconds', 'system-retention-log-max-retention-seconds'],
  ]) {
    const expected = formatUnknownValueForTest(retention[field]);
    const actual = await getText(page, `[data-testid="${testId}"]`);
    if (actual !== expected) {
      retentionMismatches.push({
        field: `retention.${field}`,
        expected,
        actual,
      });
    }
  }
  a.check(
    'settings.system_info_retention',
    retentionMismatches.length === 0,
    Object.fromEntries(
      [
        'recording_default_ttl_seconds',
        'recording_max_ttl_seconds',
        'pcap_staging_max_bytes',
        'log_max_retention_seconds',
      ].map((field) => [field, formatUnknownValueForTest(retention[field])]),
    ),
    retentionMismatches,
  );
}

async function runPageCaseHook(a, page, pageKey, fixtureCase) {
  const caseName = fixtureCase.case;
  if (caseName === 'HEALTHY') {
    if (pageKey === 'overview') {
      const criticalStates = await page.evaluate(() => {
        const found = [];
        for (const badge of document.querySelectorAll('[data-severity="critical"]')) {
          const section = badge.closest('[data-testid="page-section"]');
          const title = (section?.querySelector('h5')?.textContent ?? '').trim();
          const state = badge.getAttribute('data-state') ?? '';
          if (
            title === 'Feed 计数' &&
            (state === 'DEGRADED' || state === 'FAILED')
          ) {
            continue;
          }
          found.push({ section: title, state, text: (badge.textContent ?? '').trim() });
        }
        return found;
      });
      a.check(
        'healthy.no_misreported_critical_state',
        criticalStates.length === 0 &&
          !(await exists(page, '[data-testid="global-stale"]')) &&
          !(await exists(page, '[data-testid^="resource-stale-"]')),
        [],
        criticalStates,
      );
    }
    if (pageKey === 'metrics' || pageKey === 'feeds') {
      a.check(
        'healthy.no_attention_banner',
        !(await exists(page, '[data-testid="continuity-attention"]')) &&
          !(await exists(page, '[data-testid="feed-attention"]')) &&
          !(await exists(page, '[data-testid="data-table-error"]')),
        null,
        {
          continuity_attention: await exists(page, '[data-testid="continuity-attention"]'),
          feed_attention: await exists(page, '[data-testid="feed-attention"]'),
          data_table_error: await exists(page, '[data-testid="data-table-error"]'),
        },
      );
    }
  }

  if (caseName === 'ZERO') {
    if (pageKey === 'overview') {
      const clockSection = await readSection(page, '时间源');
      const captureSection = await readSection(page, '采集源');
      a.check(
        'zero.clock_and_capture_zero_vs_unknown',
        rowValue(clockSection, 'Stratum') === '0' &&
          rowValue(clockSection, '偏移') === '0.0 ms' &&
          rowValue(clockSection, '最大误差') === '0.0 ms' &&
          rowValue(clockSection, '同步状态') === 'SYNCED' &&
          captureSection !== null &&
          !captureSection.text.includes('未知'),
        {
          stratum: '0',
          offset_ms: '0.0 ms',
          max_error_ms: '0.0 ms',
          clock_state: 'SYNCED',
        },
        {
          stratum: rowValue(clockSection, 'Stratum'),
          offset: rowValue(clockSection, '偏移'),
          max_error: rowValue(clockSection, '最大误差'),
          state: rowValue(clockSection, '同步状态'),
        },
      );
      const zeroRowTexts = await page.evaluate(() => {
        const rows = [];
        for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
          const heading = (section.querySelector('h5')?.textContent ?? '').trim();
          if (heading === '资源水位' || heading === '丢包汇总') {
            rows.push({
              heading,
              text: (section.textContent ?? '').replace(/\s+/g, ' ').trim(),
              unknown: section.querySelectorAll('[data-unknown="true"]').length,
            });
          }
        }
        return rows;
      });
      a.check(
        'zero.overview_zeros_are_numeric',
        zeroRowTexts.every((item) => item.unknown === 0) &&
          zeroRowTexts.some((item) => item.text.includes('0.0%')),
        { unknown_values: 0, shows_zero_ratio: true },
        zeroRowTexts,
      );
    }
    if (pageKey === 'metrics') {
      const countSection = await readSection(page, '采集计数');
      a.check(
        'zero.metrics_counters_numeric_zero',
        ['n_sent', 'n_received', 'n_ingested', 'n_written'].every(
          (label) => rowValue(countSection, label) === '0',
        ) &&
          rowValue(countSection, 'n_sent') !== '未知',
        { n_sent: '0', n_received: '0', n_ingested: '0', n_written: '0' },
        {
          n_sent: rowValue(countSection, 'n_sent'),
          n_received: rowValue(countSection, 'n_received'),
          n_ingested: rowValue(countSection, 'n_ingested'),
          n_written: rowValue(countSection, 'n_written'),
        },
      );
      const zeroCounts = await page.evaluate(() => {
        const list = [...document.querySelectorAll('.known-value')].map(
          (node) => (node.textContent ?? '').trim(),
        );
        return {
          known_zero_count: list.filter((text) => text === '0').length,
          unknown_count: document.querySelectorAll('[data-unknown="true"]').length,
        };
      });
      a.check(
        'zero.metrics_known_zero_not_unknown',
        zeroCounts.known_zero_count > 0 && zeroCounts.unknown_count === 0,
        { known_zero_count: '>0', unknown_count: 0 },
        zeroCounts,
      );
      const integritySection = await readSection(page, '完整性');
      const dropSection = await readSection(page, '丢包');
      const reconciliationSection = await readSection(page, '对账');
      const zeroFieldValues = {
        source_total_frames: rowValue(countSection, 'source_total_frames'),
        n_sent: rowValue(countSection, 'n_sent'),
        n_received: rowValue(countSection, 'n_received'),
        n_ingested: rowValue(countSection, 'n_ingested'),
        n_written: rowValue(countSection, 'n_written'),
        filtered_out: rowValue(countSection, 'filtered_out'),
        expected_advanced_by_filter: rowValue(
          countSection,
          'expected_advanced_by_filter',
        ),
        truncated_by_snaplen: rowValue(countSection, 'truncated_by_snaplen'),
        malformed_decode: rowValue(countSection, 'malformed_decode'),
        ring_drops: rowValue(dropSection, 'ring_drops'),
        feed_queue_drops: rowValue(dropSection, 'feed_queue_drops'),
        recorder_drops: rowValue(dropSection, 'recorder_drops'),
        missing_seq: rowValue(integritySection, 'missing_seq'),
        dup_seq: rowValue(integritySection, 'dup_seq'),
        missing_frames: rowValue(integritySection, 'missing_frames'),
      };
      a.check(
        'zero.metrics_new_zero_fields_numeric',
        Object.values(zeroFieldValues).every((value) => value === '0'),
        Object.fromEntries(
          Object.keys(zeroFieldValues).map((label) => [label, '0']),
        ),
        zeroFieldValues,
      );
      const reconciliationValues = {
        state: rowValue(reconciliationSection, 'state'),
        unexplained: rowValue(reconciliationSection, 'unexplained'),
        run_state: rowValue(reconciliationSection, 'run_state'),
        counter_reset: rowValue(reconciliationSection, 'counter_reset'),
      };
      const counterResetUnknown = await page.evaluate(() =>
        document
          .querySelector('[data-testid="reconciliation-counter-reset"] .known-value')
          ?.getAttribute('data-unknown'),
      );
      a.check(
        'zero.metrics_reconciliation_numeric_false',
        reconciliationValues.state === 'ok' &&
          reconciliationValues.unexplained === '0' &&
          reconciliationValues.run_state === 'complete' &&
          reconciliationValues.counter_reset === 'false' &&
          counterResetUnknown === 'false',
        {
          state: 'ok',
          unexplained: '0',
          run_state: 'complete',
          counter_reset: 'false',
          counter_reset_data_unknown: 'false',
        },
        { ...reconciliationValues, counter_reset_data_unknown: counterResetUnknown },
      );
    }
    if (pageKey === 'settings') {
      const settingsBody = fixtureCase.responses['GET /v1/settings'].body;
      await clickSelector(page, '[data-testid="settings-tab-normalization"]');
      await waitForCondition(
        page,
        () => document.querySelector('[data-testid="settings-panel-normalization"]') !== null,
        null,
        'normalization panel active for ZERO',
      );
      const tlsRow = await readSettingsProbeRow(
        page,
        'probe-field-normalization-ndpi.tls_max_blocks',
      );
      const bootstrapTls = await getText(
        page,
        '[data-testid="bootstrap-effective-normalization-ndpi.tls_max_blocks"]',
      );
      await clickSelector(page, '[data-testid="settings-tab-capture"]');
      const expectedDesired = formatSettingsValueForTest(
        getSettingsPathValueForTest(
          settingsBody.normalization?.desired,
          'ndpi.tls_max_blocks',
        ),
      );
      const expectedApplied = formatSettingsValueForTest(
        getSettingsPathValueForTest(
          settingsBody.normalization?.applied,
          'ndpi.tls_max_blocks',
        ),
      );
      const expectedBootstrap = formatSettingsValueForTest(
        getSettingsPathValueForTest(
          settingsBody.system_info?.bootstrap?.effective_settings?.normalization,
          'ndpi.tls_max_blocks',
        ),
      );
      a.check(
        'zero.settings_real_zero_not_unknown',
        expectedDesired === '0' &&
          expectedApplied === '0' &&
          expectedBootstrap === '0' &&
          tlsRow !== null &&
          tlsRow.desiredText === '0' &&
          tlsRow.appliedText === '0' &&
          tlsRow.dataPending === 'false' &&
          bootstrapTls === '0' &&
          !tlsRow.desiredText.includes('未知') &&
          !tlsRow.appliedText.includes('未知'),
        {
          tls_max_blocks_desired: '0',
          tls_max_blocks_applied: '0',
          bootstrap_tls_max_blocks: '0',
          pending: false,
        },
        {
          tls_row: tlsRow,
          bootstrap_tls: bootstrapTls,
        },
      );
    }
    if (pageKey === 'logs') {
      const itemCount = fixtureCase.responses['GET /v1/logs'].body.items.length;
      a.check(
        'zero.lists_non_empty',
        itemCount > 0 && (await exists(page, '[data-testid="dt-row"]')),
        { log_items: itemCount, rows_rendered: true },
        { log_items: itemCount, rows_rendered: await exists(page, '[data-testid="dt-row"]') },
      );
    }
    if (pageKey === 'feeds' || pageKey === 'filters' || pageKey === 'recordings') {
      const count = await page.evaluate(
        () => document.querySelectorAll('[data-testid="dt-row"]').length,
      );
      a.check(
        `zero.${pageKey}_list_non_empty`,
        count > 0,
        '>0 rows',
        count,
      );
    }
  }

  if (caseName === 'NULL_SELECTED') {
    if (pageKey === 'overview') {
      const captureSection = await readSection(page, '采集源');
      const clockSection = await readSection(page, '时间源');
      a.check(
        'null_selected.overview_unknown_fields',
        rowValue(captureSection, '启动时间') === '未知' &&
          rowValue(clockSection, '同步状态') === 'UNKNOWN' &&
          rowValue(clockSection, '源类型') === '未知' &&
          rowValue(clockSection, 'Stratum') === '未知' &&
          rowValue(clockSection, '偏移') === '未知' &&
          rowValue(clockSection, '最大误差') === '未知' &&
          rowValue(clockSection, '最近同步') === '未知' &&
          rowValue(clockSection, '采样时间') ===
            formatTimestampForTest(metricsClockSampledAt(fixtureCase)),
        {
          started_at: '未知',
          clock_state: 'UNKNOWN',
          source_type: '未知',
          stratum: '未知',
          offset_ms: '未知',
          max_error_ms: '未知',
          last_sync_at: '未知',
          sampled_at: formatTimestampForTest(metricsClockSampledAt(fixtureCase)),
        },
        {
          started_at: rowValue(captureSection, '启动时间'),
          clock_state: rowValue(clockSection, '同步状态'),
          source_type: rowValue(clockSection, '源类型'),
          stratum: rowValue(clockSection, 'Stratum'),
          offset: rowValue(clockSection, '偏移'),
          max_error: rowValue(clockSection, '最大误差'),
          last_sync: rowValue(clockSection, '最近同步'),
          sampled_at: rowValue(clockSection, '采样时间'),
        },
      );
      const resourcesSection = await readSection(page, '资源水位');
      a.check(
        'null_selected.overview_resources_unknown',
        resourcesSection !== null &&
          resourcesSection.text.includes('UNKNOWN') &&
          resourcesSection.text.includes('未知') &&
          !/\b0(?:\.0+)?%/.test(resourcesSection.text),
        { state: 'UNKNOWN', values: '未知', fabricated_zero_ratio: false },
        resourcesSection?.text ?? null,
      );
    }
    if (pageKey === 'capture') {
      const launch = await readSection(page, '启动错误');
      a.check(
        'null_selected.capture_started_at_unknown',
        rowValue(launch, '启动时间') === '未知' &&
          !launch.text.includes('未就绪') &&
          launch.text.includes('RUNNING'),
        { started_at: '未知', state: 'RUNNING' },
        launch,
      );
    }
    if (pageKey === 'filters') {
      const rowText = await page.evaluate(() => {
        const row = document.querySelector('[data-testid="filter-hash-filter-allow-web"]')?.closest('[data-row-key]');
        return (row?.textContent ?? '').replace(/\s+/g, ' ').trim();
      });
      a.check(
        'null_selected.filters_applied_at_unknown',
        rowText.includes('未知') &&
          (await getText(page, '[data-testid="filter-last-error-filter-allow-web"]')) === '无' &&
          rowText.includes('APPLIED'),
        { applied_at: '未知', last_error: '无', apply_state: 'APPLIED' },
        rowText,
      );
    }
    if (pageKey === 'metrics') {
      const countSection = await readSection(page, '采集计数');
      const configSection = await readSection(page, '配置版本');
      const feeds = fixtureCase.responses['GET /v1/metrics'].body.feeds;
      const feedRowsText = await page.evaluate(() => {
        for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
          const heading = section.querySelector('h5');
          if ((heading?.textContent ?? '').trim() === '逐 Feed') {
            return [...section.querySelectorAll('[data-row-key]')].map((row) =>
              (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
            );
          }
        }
        return [];
      });
      const nullFeed = feeds.find(
        (feed) =>
          feed.n_received === null ||
          feed.n_ingested === null ||
          feed.drops === null ||
          feed.last_packet_at === null,
      );
      a.check(
        'null_selected.metrics_unknowns',
        ['n_sent', 'n_received', 'n_ingested', 'n_written'].every(
          (label) => rowValue(countSection, label) === '未知',
        ) &&
          rowValue(configSection, 'rule_revision') === '未知' &&
          feeds.length > 0 &&
          feedRowsText.length === feeds.length &&
          feedRowsText.every((text) => text.includes('READY')) &&
          nullFeed !== undefined &&
          feedRowsText.some(
            (text) => text.includes(nullFeed.feed_id) && text.includes('未知'),
          ),
        {
          capture_counts: '未知',
          rule_revision: '未知',
          feeds: 'null fields render 未知 while known READY rows remain visible',
        },
        {
          n_sent: rowValue(countSection, 'n_sent'),
          rule_revision: rowValue(configSection, 'rule_revision'),
          feed_rows: feedRowsText,
        },
      );
      const integritySection = await readSection(page, '完整性');
      const reconciliationSection = await readSection(page, '对账');
      const nullFieldValues = {
        source_total_frames: rowValue(countSection, 'source_total_frames'),
        filtered_out: rowValue(countSection, 'filtered_out'),
        expected_advanced_by_filter: rowValue(
          countSection,
          'expected_advanced_by_filter',
        ),
        truncated_by_snaplen: rowValue(countSection, 'truncated_by_snaplen'),
        malformed_decode: rowValue(countSection, 'malformed_decode'),
        missing_frames: rowValue(integritySection, 'missing_frames'),
      };
      const reconciliationValues = {
        state: rowValue(reconciliationSection, 'state'),
        unexplained: rowValue(reconciliationSection, 'unexplained'),
        run_state: rowValue(reconciliationSection, 'run_state'),
        counter_reset: rowValue(reconciliationSection, 'counter_reset'),
      };
      const unknownAttrs = await page.evaluate(() => ({
        unexplained: document
          .querySelector('[data-testid="reconciliation-unexplained"] .unknown-value')
          ?.getAttribute('data-unknown'),
        counter_reset: document
          .querySelector('[data-testid="reconciliation-counter-reset"] .known-value')
          ?.getAttribute('data-unknown'),
      }));
      a.check(
        'null_selected.metrics_reconciliation_and_new_fields',
        Object.values(nullFieldValues).every((value) => value === '未知') &&
          reconciliationValues.state === 'unknown' &&
          reconciliationValues.unexplained === '未知' &&
          reconciliationValues.run_state === 'complete' &&
          reconciliationValues.counter_reset === 'false' &&
          unknownAttrs.unexplained === 'true' &&
          unknownAttrs.counter_reset === 'false',
        {
          null_fields: '未知',
          state: 'unknown',
          unexplained: '未知',
          run_state: 'complete',
          counter_reset: 'false',
          data_unknown: { unexplained: 'true', counter_reset: 'false' },
        },
        { null_fields: nullFieldValues, reconciliation: reconciliationValues, unknownAttrs },
      );
    }
    if (pageKey === 'settings') {
      const settingsBody = fixtureCase.responses['GET /v1/settings'].body;
      const declaredSettingsNulls = Array.isArray(
        fixtureCase.declared_null_fields?.['GET /v1/settings'],
      )
        ? fixtureCase.declared_null_fields['GET /v1/settings']
        : [];
      const expectedFields = {
        'platform-updated-by': settingsBody.platform?.updated_by ?? '未知',
        'platform-updated-at': formatTimestampForTest(settingsBody.platform?.updated_at),
        'platform-applied-at': formatTimestampForTest(settingsBody.platform?.applied_at),
        'platform-health-checked-at': formatTimestampForTest(
          settingsBody.platform?.health?.checked_at,
        ),
        'platform-health-latency': formatUnknownValueForTest(
          settingsBody.platform?.health?.latency_ms,
          (value) => `${value} ms`,
        ),
        'probe-updated-by-capture': settingsBody.capture?.updated_by ?? '未知',
        'probe-updated-at-capture': formatTimestampForTest(settingsBody.capture?.updated_at),
        'probe-applied-at-capture': formatTimestampForTest(settingsBody.capture?.applied_at),
        'system-capture-probe-id': formatSettingsValueForTest(
          settingsBody.system_info?.capture?.probe_id,
        ),
        'system-capture-gateway-id': formatSettingsValueForTest(
          settingsBody.system_info?.capture?.gateway_id,
        ),
        'system-capture-fanout-profile': formatSettingsValueForTest(
          settingsBody.system_info?.capture?.fanout_profile,
        ),
        'system-engines-ndpi-model': formatSettingsValueForTest(
          settingsBody.system_info?.engines?.ndpi_model_version,
        ),
        'system-rules-image-image': formatSettingsValueForTest(
          settingsBody.system_info?.rules_image?.image,
        ),
      };
      const fieldActual = {};
      const mismatches = [];
      for (const [testId, expected] of Object.entries(expectedFields)) {
        const actual = await getText(page, `[data-testid="${testId}"]`);
        fieldActual[testId] = actual;
        if (actual !== expected || actual !== '未知') {
          mismatches.push({ field: testId, expected: '未知', actual });
        }
      }
      const healthBadge = await readElementDetails(
        page,
        '[data-testid="platform-health-state"] [data-state]',
      );
      const latencyUnknown = await readElementDetails(
        page,
        '[data-testid="platform-health-latency"] [data-unknown]',
      );
      const sasl = await readElementDetails(
        page,
        '[data-testid="system-kafka-sasl-configured"] [data-boolean]',
      );
      const attestation = await readElementDetails(
        page,
        '[data-testid="system-switch-capture-attestation"] [data-boolean]',
      );
      if (
        healthBadge === null ||
        healthBadge.dataState !== 'UNKNOWN' ||
        healthBadge.dataSeverity !== 'critical' ||
        healthBadge.text !== 'UNKNOWN'
      ) {
        mismatches.push({
          field: 'platform-health-state',
          expected: { state: 'UNKNOWN', severity: 'critical' },
          actual: healthBadge,
        });
      }
      if (
        latencyUnknown === null ||
        latencyUnknown.dataUnknown !== 'true' ||
        latencyUnknown.text !== '未知'
      ) {
        mismatches.push({
          field: 'platform-health-latency unknown marker',
          expected: { data_unknown: 'true', text: '未知' },
          actual: latencyUnknown,
        });
      }
      for (const [field, actual] of [
        ['system-kafka-sasl-configured', sasl],
        ['system-switch-capture-attestation', attestation],
      ]) {
        if (
          actual === null ||
          actual.dataBoolean !== 'unknown' ||
          actual.text !== '未知'
        ) {
          mismatches.push({
            field,
            expected: { data_boolean: 'unknown', text: '未知' },
            actual,
          });
        }
      }
      a.check(
        'null_selected.settings_null_fields_unknown',
        declaredSettingsNulls.length > 0 &&
          settingsBody.store?.state !== null &&
          settingsBody.store?.state !== undefined &&
          settingsBody.summary?.apply_state !== null &&
          settingsBody.summary?.apply_state !== undefined &&
          mismatches.length === 0 &&
          fieldActual['platform-updated-by'] === '未知' &&
          fieldActual['platform-health-latency'] !== '0 ms' &&
          fieldActual['platform-updated-at'] !== '1970-01-01 00:00:00 UTC',
        {
          declared_null_paths: '>0',
          required_store_apply_non_null: true,
          null_fields_render_as: '未知',
          fabricated_zero_or_false: false,
        },
        {
          mismatches,
          fields: fieldActual,
          healthBadge,
          latencyUnknown,
          sasl,
          attestation,
          declared_null_paths: declaredSettingsNulls.length,
          store_state: settingsBody.store?.state ?? null,
          summary_apply_state: settingsBody.summary?.apply_state ?? null,
        },
      );
    }
    if (pageKey === 'logs') {
      const items = fixtureCase.responses['GET /v1/logs'].body.items;
      const body = await bodyText(page);
      a.check(
        'null_selected.logs_null_ids_unknown',
        items.length > 0 &&
          items.some((item) => item.feed_id === null || item.recording_id === null) &&
          body.includes('未知'),
        { null_ids_render_as: '未知' },
        { body_excerpt: body.slice(0, 400) },
      );
    }
  }

  if (caseName === 'STATE_SERVICE_DEGRADED') {
    const capture = fixtureCase.responses['GET /v1/capture'].body;
    const reason = capture.capture.last_error;
    if (pageKey === 'overview') {
      const errorSection = await readSection(page, '数据源错误');
      const serviceSection = await readSection(page, '服务状态');
      const overviewBody = await bodyText(page);
      const sourceErrors = fixtureCase.responses['GET /v1/ui/overview'].body
        .source_errors;
      const expectedSourceErrors = sourceErrors.map((error) => ({
        code: error.code,
        message: error.message,
      }));
      a.check(
        'service_degraded.reason_visible',
        serviceSection !== null &&
          serviceSection.text.includes('DEGRADED') &&
          serviceSection.text.includes(reason) &&
          overviewBody.includes(reason) &&
          errorSection !== null &&
          sourceErrors.length > 0 &&
          sourceErrors.every(
            (error) =>
              errorSection.text.includes(error.code) &&
              errorSection.text.includes(error.message),
          ) &&
          !errorSection.text.includes('无数据源错误'),
        {
          state: 'DEGRADED',
          reason,
          overview_source_errors: expectedSourceErrors,
        },
        {
          service_section: serviceSection?.text ?? null,
          source_errors_section: errorSection?.text ?? null,
        },
      );
    }
    if (pageKey === 'logs') {
      const logText = await bodyText(page);
      a.check(
        'service_degraded.log_reason',
        logText.includes('service_degraded') && logText.includes(reason),
        { code: 'service_degraded', message: reason },
        logText.slice(0, 500),
      );
    }
  }

  if (caseName === 'STATE_UPLOAD_RETRY') {
    if (pageKey === 'recordings') {
      const listText = await page.evaluate(
        () =>
          (
            document.querySelector('[data-testid="recordings-table-wrap"]')?.textContent ?? ''
          ).replace(/\s+/g, ' ').trim(),
      );
      a.check(
        'upload_retry.warning_visible',
        listText.includes('COMPLETED') && listText.includes('RETRY_WAIT'),
        { recording_state: 'COMPLETED', upload_state: 'RETRY_WAIT (warning)' },
        listText,
      );
    }
  }

  if (caseName === 'STATE_RESOURCE_WATERMARK') {
    if (pageKey === 'overview' || pageKey === 'metrics') {
      const expectedStates = fixtureCase.responses['GET /v1/metrics'].body.resources.map(
        (sample) => sample.state,
      );
      const section = await readSection(page, '资源水位');
      a.check(
        `resource_watermark.${pageKey}_states`,
        section !== null && expectedStates.every((state) => section.text.includes(state)),
        expectedStates,
        section?.text ?? null,
      );
    }
  }

  if (caseName === 'STATE_STALE_OFFLINE') {
    if (pageKey === 'metrics') {
      const metrics = fixtureCase.responses['GET /v1/metrics'].body;
      const expectedIds = metrics.resources.map(
        (sample) => `resource-stale-${sample.kind}:${sample.component}`,
      );
      const badgeIds = await page.evaluate(() =>
        [...document.querySelectorAll('[data-testid^="resource-stale-"]')].map(
          (badge) => ({
            id: badge.getAttribute('data-testid'),
            text: (badge.textContent ?? '').trim(),
          }),
        ),
      );
      const staleIds = badgeIds.map((item) => item.id);
      a.check(
        'stale_offline.metrics_resource_stale',
        badgeIds.length === expectedIds.length &&
          expectedIds.every((id) => staleIds.includes(id)) &&
          badgeIds.every((item) => item.text === 'STALE'),
        expectedIds,
        badgeIds,
      );
      const section = await readSection(page, '资源水位');
      a.check(
        'stale_offline.old_snapshot_retained',
        section !== null &&
          section.text.includes('NORMAL') &&
          section.text.includes('0.8%') &&
          section.text.includes(
            formatTimestampForTest(metrics.resources[0].sampled_at),
          ),
        {
          state: 'NORMAL',
          memory_ratio: '0.8%',
          sampled_at: formatTimestampForTest(metrics.resources[0].sampled_at),
        },
        section?.text ?? null,
      );
      a.check(
        'stale_offline.no_global_stale_banner',
        !(await exists(page, '[data-testid="global-stale"]')),
        {
          global_stale_absent: true,
          note: 'global-stale is reserved for failed polling queries; sample freshness is shown by overview-stale-banner and row-level resource-stale badges',
        },
        { global_stale: await exists(page, '[data-testid="global-stale"]') },
      );
    }
    if (pageKey === 'overview') {
      const captureSection = await readSection(page, '采集源');
      const metrics = fixtureCase.responses['GET /v1/metrics'].body;
      const overview = fixtureCase.responses['GET /v1/ui/overview'].body;
      const overviewResources = Array.isArray(overview.resources)
        ? overview.resources
        : metrics.resources;
      const referenceTime = overview.generated_at ?? metrics.generated_at;
      const staleResources = overviewResources.filter(
        (sample) =>
          typeof sample.sampled_at === 'string' &&
          referenceTime !== null &&
          referenceTime !== undefined &&
          new Date(referenceTime).getTime() - new Date(sample.sampled_at).getTime() >
            60_000,
      );
      const latestSampleAt = staleResources
        .map((sample) => sample.sampled_at)
        .filter((value) => typeof value === 'string')
        .sort()
        .at(-1);
      const staleBannerText = await getText(page, '[data-testid="overview-stale-banner"]');
      const staleBadges = await page.evaluate(() =>
        [...document.querySelectorAll('[data-testid^="resource-stale-"]')].map(
          (badge) => ({
            id: badge.getAttribute('data-testid'),
            text: (badge.textContent ?? '').trim(),
          }),
        ),
      );
      const expectedStaleIds = staleResources.map(
        (sample) => `resource-stale-${sample.kind}:${sample.component}`,
      );
      a.check(
        'stale_offline.overview_top_level_stale_banner',
        staleResources.length > 0 &&
          staleBannerText !== null &&
          staleBannerText.includes('STALE') &&
          staleBannerText.includes(`${staleResources.length} 项`) &&
          staleBannerText.includes(formatTimestampForTest(latestSampleAt)) &&
          staleBadges.length === expectedStaleIds.length &&
          expectedStaleIds.every((id) =>
            staleBadges.some((badge) => badge.id === id && badge.text === 'STALE'),
          ) &&
          !(await exists(page, '[data-testid="global-stale"]')),
        {
          banner_contains: [
            'STALE',
            `${staleResources.length} 项`,
            formatTimestampForTest(latestSampleAt),
          ],
          stale_badges: expectedStaleIds,
          global_stale: false,
        },
        {
          banner: staleBannerText,
          stale_badges: staleBadges,
          global_stale: await exists(page, '[data-testid="global-stale"]'),
        },
      );
      const errorSection = await readSection(page, '数据源错误');
      const sourceErrors = overview.source_errors;
      a.check(
        'stale_offline.overview_source_error_visible',
        errorSection !== null &&
          sourceErrors.length > 0 &&
          sourceErrors.every(
            (error) =>
              errorSection.text.includes(error.code) &&
              errorSection.text.includes(error.message),
          ) &&
          !errorSection.text.includes('无数据源错误'),
        sourceErrors.map((error) => ({
          code: error.code,
          message: error.message,
        })),
        errorSection?.text ?? null,
      );
      a.check(
        'stale_offline.overview_state',
        captureSection !== null &&
          captureSection.text.includes('STOPPED') &&
          captureSection.text.includes(metrics.capture.last_error ?? ''),
        { capture_state: 'STOPPED', last_error: metrics.capture.last_error },
        captureSection?.text ?? null,
      );
    }
    if (pageKey === 'feeds') {
      const row = await page.evaluate(() => {
        const cell = document.querySelector('[data-testid="restart-feed-ndpi"]');
        return (cell?.closest('[data-row-key]')?.textContent ?? '')
          .replace(/\s+/g, ' ')
          .trim();
      });
      const ndpi = fixtureCase.responses['GET /v1/feeds'].body.items.find(
        (feed) => feed.feed_id === 'ndpi',
      );
      a.check(
        'stale_offline.ndpi_row',
        row.includes('STOPPED') &&
          row.includes(formatTimestampForTest(ndpi.last_packet_at)) &&
          typeof ndpi.last_error === 'string' &&
          row.includes(ndpi.last_error),
        {
          state: 'STOPPED',
          last_packet_at: formatTimestampForTest(ndpi.last_packet_at),
          last_error: ndpi.last_error,
        },
        row,
      );
    }
    if (pageKey === 'logs') {
      const text = await bodyText(page);
      a.check(
        'stale_offline.log_visible',
        text.includes('interface_offline') &&
          text.includes('capture source offline: interface eth0 link down'),
        { code: 'interface_offline', message: 'capture source offline: interface eth0 link down' },
        text.slice(0, 500),
      );
    }
  }

  if (caseName === 'GAPS') {
    const metrics = fixtureCase.responses['GET /v1/metrics'].body;
    if (pageKey === 'overview') {
      const dropSection = await readSection(page, '丢包汇总');
      const continuity = await readSection(page, '连续性');
      a.check(
        'gaps.overview_first_class',
        dropSection !== null &&
          dropSection.text.includes(String(metrics.capture.ring_drops)) &&
          dropSection.text.includes(String(metrics.capture.feed_queue_drops)) &&
          dropSection.text.includes(String(metrics.capture.recorder_drops)) &&
          (dropSection.text.match(/非零丢包/g) ?? []).length === 3 &&
          continuity !== null &&
          continuity.text.includes('GAPS_DETECTED'),
        {
          ring_drops: metrics.capture.ring_drops,
          feed_queue_drops: metrics.capture.feed_queue_drops,
          recorder_drops: metrics.capture.recorder_drops,
          nonzero_drop_markers: 3,
          continuity: 'GAPS_DETECTED',
        },
        { drop: dropSection?.text ?? null, continuity: continuity?.text ?? null },
      );
    }
    if (pageKey === 'metrics') {
      const integrity = await readSection(page, '完整性');
      const drops = await readSection(page, '丢包');
      const feedRows = await page.evaluate(() => {
        for (const section of document.querySelectorAll('[data-testid="page-section"]')) {
          const heading = section.querySelector('h5');
          if ((heading?.textContent ?? '').trim() === '逐 Feed') {
            return [...section.querySelectorAll('[data-row-key]')].map((row) => ({
              key: row.getAttribute('data-row-key'),
              text: (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
            }));
          }
        }
        return [];
      });
      const feedRowsOk = metrics.feeds.every((feed) => {
        const row = feedRows.find((item) => item.key === feed.feed_id);
        return row !== undefined && row.text.includes(String(feed.gap_count));
      });
      a.check(
        'gaps.metrics_evidence',
        rowValue(integrity, 'missing_seq') === String(metrics.capture.missing_seq) &&
          rowValue(integrity, 'dup_seq') === String(metrics.capture.dup_seq) &&
          rowValue(drops, 'ring_drops') === String(metrics.capture.ring_drops) &&
          rowValue(drops, 'feed_queue_drops') ===
            String(metrics.capture.feed_queue_drops) &&
          rowValue(drops, 'recorder_drops') ===
            String(metrics.capture.recorder_drops) &&
          feedRowsOk &&
          (await getText(page, '[data-testid="continuity-attention"]')) ===
            '采集连续性：GAPS_DETECTED',
        {
          missing_seq: metrics.capture.missing_seq,
          dup_seq: metrics.capture.dup_seq,
          ring_drops: metrics.capture.ring_drops,
          feed_queue_drops: metrics.capture.feed_queue_drops,
          recorder_drops: metrics.capture.recorder_drops,
          continuity_attention: '采集连续性：GAPS_DETECTED',
          feed_gap_counts: metrics.feeds.map((feed) => feed.gap_count),
        },
        {
          integrity,
          drops,
          feed_rows: feedRows,
          attention: await getText(page, '[data-testid="continuity-attention"]'),
        },
      );
      const counts = await readSection(page, '采集计数');
      const reconciliationSection = await readSection(page, '对账');
      const captureReconciliation = metrics.capture.reconciliation;
      const expectedReconciliation = {
        state: displayTextOrUnknown(captureReconciliation?.state),
        unexplained: displayQuestion(captureReconciliation?.unexplained),
        run_state: displayTextOrUnknown(captureReconciliation?.run_state),
        counter_reset:
          captureReconciliation?.counter_reset === null ||
          captureReconciliation?.counter_reset === undefined
            ? '未知'
            : captureReconciliation.counter_reset
              ? 'true'
              : 'false',
      };
      const feedReconciliationOk = metrics.feeds.every((feed) => {
        const row = feedRows.find((item) => item.key === feed.feed_id);
        if (row === undefined) {
          return false;
        }
        const reconciliation = feed.reconciliation;
        const expected = [
          displayTextOrUnknown(reconciliation?.state),
          displayQuestion(reconciliation?.unexplained),
          reconciliation?.counter_reset === null ||
          reconciliation?.counter_reset === undefined
            ? '未知'
            : reconciliation.counter_reset
              ? 'true'
              : 'false',
        ];
        return expected.every((part) => row.text.includes(part));
      });
      a.check(
        'gaps.metrics_reconciliation_evidence',
        rowValue(integrity, 'missing_frames') ===
          String(metrics.capture.missing_frames) &&
          rowValue(counts, 'source_total_frames') ===
            String(metrics.capture.source_total_frames) &&
          rowValue(counts, 'filtered_out') ===
            String(metrics.capture.filtered_out) &&
          rowValue(counts, 'expected_advanced_by_filter') ===
            String(metrics.capture.expected_advanced_by_filter) &&
          rowValue(reconciliationSection, 'state') ===
            expectedReconciliation.state &&
          rowValue(reconciliationSection, 'unexplained') ===
            expectedReconciliation.unexplained &&
          rowValue(reconciliationSection, 'run_state') ===
            expectedReconciliation.run_state &&
          rowValue(reconciliationSection, 'counter_reset') ===
            expectedReconciliation.counter_reset &&
          feedReconciliationOk,
        {
          missing_frames: String(metrics.capture.missing_frames),
          source_total_frames: String(metrics.capture.source_total_frames),
          filtered_out: String(metrics.capture.filtered_out),
          expected_advanced_by_filter: String(
            metrics.capture.expected_advanced_by_filter,
          ),
          reconciliation: expectedReconciliation,
          feed_reconciliation: metrics.feeds.map((feed) => ({
            feed_id: feed.feed_id,
            state: displayTextOrUnknown(feed.reconciliation?.state),
            unexplained: displayQuestion(feed.reconciliation?.unexplained),
            counter_reset:
              feed.reconciliation?.counter_reset === null ||
              feed.reconciliation?.counter_reset === undefined
                ? '未知'
                : feed.reconciliation.counter_reset
                  ? 'true'
                  : 'false',
          })),
        },
        {
          missing_frames: rowValue(integrity, 'missing_frames'),
          source_total_frames: rowValue(counts, 'source_total_frames'),
          filtered_out: rowValue(counts, 'filtered_out'),
          expected_advanced_by_filter: rowValue(
            counts,
            'expected_advanced_by_filter',
          ),
          reconciliation: {
            state: rowValue(reconciliationSection, 'state'),
            unexplained: rowValue(reconciliationSection, 'unexplained'),
            run_state: rowValue(reconciliationSection, 'run_state'),
            counter_reset: rowValue(reconciliationSection, 'counter_reset'),
          },
          feed_rows: feedRows,
        },
      );
    }
    if (pageKey === 'logs') {
      const text = await bodyText(page);
      a.check(
        'gaps.log_sequence_gap',
        text.includes('sequence_gap') &&
          text.includes('sequence gaps detected: missing_seq=12 dup_seq=3 gap_count=2'),
        {
          code: 'sequence_gap',
          message: 'sequence gaps detected: missing_seq=12 dup_seq=3 gap_count=2',
        },
        text.slice(0, 500),
      );
    }
  }

  if (caseName === 'EMPTY') {
    if (pageKey === 'overview') {
      const activeSection = await readSection(page, '录制中');
      a.check(
        'empty.overview_active_recordings',
        rowValue(activeSection, '数量') === '0' &&
          rowValue(activeSection, '最近一条') === '无' &&
          activeSection.text.includes('当前没有录制中的任务'),
        { count: '0', most_recent: '无', empty_text: '当前没有录制中的任务' },
        activeSection,
      );
    }
    if (pageKey === 'metrics') {
      const metrics = fixtureCase.responses['GET /v1/metrics'].body;
      const countSection = await readSection(page, '采集计数');
      const feedSection = await readSection(page, '逐 Feed');
      a.check(
        'empty.metrics_other_data_valid',
        rowValue(countSection, 'n_sent') === String(metrics.capture.n_sent) &&
          rowValue(countSection, 'n_written') === String(metrics.capture.n_written) &&
          feedSection !== null &&
          feedSection.text.includes('本快照没有 feed'),
        {
          n_sent: metrics.capture.n_sent,
          n_written: metrics.capture.n_written,
          empty_feed_text: '本快照没有 feed',
        },
        { count: countSection, feed: feedSection },
      );
    }
    if (pageKey === 'capture') {
      const capabilities = fixtureCase.responses['GET /v1/capture/capabilities'].body;
      const sourceSection = await readSection(page, '源与可用性');
      const boundarySection = await readSection(page, '能力边界');
      a.check(
        'empty.capture_capabilities_valid',
        sourceSection !== null &&
          sourceSection.text.includes('pcap') &&
          capabilities.sources.some((source) => source.name === 'pcap') &&
          boundarySection !== null &&
          boundarySection.text.includes(capabilities.filter.version),
        {
          sources_include: 'pcap',
          filter_version: capabilities.filter.version,
        },
        {
          source: sourceSection?.text ?? null,
          boundary: boundarySection?.text ?? null,
        },
      );
    }
  }

  if (caseName === 'V03_MISSING') {
    const capabilities = fixtureCase.responses['GET /v1/capture/capabilities'].body;
    const reason = capabilities.recording.reason;
    const readableReason = formatRecordingReasonForTest(reason);
    if (pageKey === 'capture') {
      const boundary = await readSection(page, '能力边界');
      a.check(
        'v03.capture_recording_unavailable',
        boundary !== null &&
          boundary.text.includes('临时录制') &&
          boundary.text.includes(reason) &&
          !boundary.text.includes('录制能力可用'),
        {
          feature: '临时录制',
          raw_reason_field: reason,
          readable_boundary: readableReason,
        },
        boundary?.text ?? null,
      );
      a.check(
        'v03.capture_recording_readable_reason',
        boundary !== null &&
          boundary.text.includes(readableReason) &&
          readableReason !== reason,
        {
          readable_boundary: readableReason,
          raw_reason_field_retained: reason,
        },
        boundary?.text ?? null,
      );
    }
    if (pageKey === 'recordings') {
      const capabilityTexts = await getTexts(page, '[data-testid="capability-unavailable"]');
      const startAction = await page.evaluate(() => {
        const node = document.querySelector('[data-testid="recording-start-action"]');
        return node === null
          ? null
          : {
              available: node.getAttribute('data-capability-available'),
              rawReason: node.getAttribute('data-raw-reason'),
              title: node.getAttribute('title'),
            };
      });
      const hasStartButton = await exists(page, '[data-testid="recording-start-open"]');
      a.check(
        'v03.recordings_start_unavailable',
        capabilityTexts.length === 1 &&
          capabilityTexts.some(
            (text) =>
              text.includes('发起录制') &&
              text.includes(readableReason) &&
              !text.includes(reason),
          ) &&
          !hasStartButton &&
          startAction !== null &&
          startAction.available === 'false' &&
          startAction.rawReason === reason &&
          startAction.title === reason,
        {
          feature: '发起录制',
          detail: readableReason,
          raw_reason_attr: reason,
          raw_reason_title: reason,
          capability_available: 'false',
          start_button: false,
        },
        {
          capability_texts: capabilityTexts,
          has_start_button: hasStartButton,
          start_action: startAction,
        },
      );
    }
    if (pageKey === 'feeds') {
      const buttonVisible = await exists(page, '[data-testid="restart-feed-suricata"]');
      a.check(
        'v03.feeds_restart_button_rendered_conflict',
        buttonVisible,
        {
          observed: true,
          conflict:
            'restart button remains rendered although POST restart returns 501 not_implemented',
        },
        { restart_button_rendered: buttonVisible },
      );
      await clickSelector(page, '[data-testid="restart-feed-suricata"]');
      await page.waitForSelector('[role="tooltip"]', {
        visible: true,
        timeout: WAIT_TIMEOUT_MS,
      });
      await waitForCondition(
        page,
        () =>
          [...document.querySelectorAll('[role="tooltip"]')].some(
            (element) =>
              (element.textContent ?? '').includes('重启 suricata？') &&
              element.getBoundingClientRect().width > 0,
          ),
        null,
        'feeds restart popconfirm open',
      );
      const clicked = await page.evaluate(() => {
        const tooltip = [...document.querySelectorAll('[role="tooltip"]')].find(
          (element) =>
            (element.textContent ?? '').includes('重启 suricata？') &&
            element.getBoundingClientRect().width > 0,
        );
        if (!tooltip) {
          return false;
        }
        const button = [...tooltip.querySelectorAll('button')].find((node) =>
          /^\s*重\s*启\s*$/.test(node.textContent ?? ''),
        );
        if (!button) {
          return false;
        }
        button.click();
        return true;
      });
      a.check(
        'v03.feeds_restart_confirm_clicked',
        clicked,
        true,
        clicked,
      );
      await page.waitForSelector('[data-testid="feed-write-error"]', {
        timeout: WAIT_TIMEOUT_MS,
      });
      const bannerText = await getText(page, '[data-testid="feed-write-error"]');
      const bannerKind = await page.evaluate(() =>
        document
          .querySelector('[data-testid="feed-write-error"]')
          ?.getAttribute('data-error-kind'),
      );
      a.check(
        'v03.feeds_restart_capability_unavailable',
        bannerKind === 'capability_unavailable' &&
          bannerText.includes('能力未实现') &&
          bannerText.includes('能力未实现（not_implemented）') &&
          bannerText.includes('req-fixture-v03-missing-restart') &&
          !bannerText.includes('已受理重启'),
        {
          error_kind: 'capability_unavailable',
          badge: '能力未实现',
          detail: '能力未实现（not_implemented）',
          request_id: 'req-fixture-v03-missing-restart',
          fake_success: false,
        },
        { banner_kind: bannerKind, banner_text: bannerText },
      );
    }
    if (pageKey === 'settings') {
      const settingsResponse = fixtureCase.responses['GET /v1/settings'];
      const settingsBody = settingsResponse?.body ?? {};
      const storeState = await readElementDetails(
        page,
        '[data-testid="settings-store-state"] [data-state]',
      );
      const captureRow = await readSettingsProbeRow(
        page,
        'probe-field-capture-ring_mib',
      );
      a.check(
        'v03.settings_200_rendered',
        settingsResponse?.status === 200 &&
          storeState !== null &&
          storeState.dataState === settingsBody.store?.state &&
          storeState.text === settingsBody.store?.state &&
          (await exists(page, '[data-testid="settings-system-info"]')) &&
          !(await exists(page, '[data-testid="settings-initial-error"]')) &&
          !(await exists(page, '[data-testid="settings-loading"]')) &&
          !(await exists(page, '[data-testid="settings-uninitialized"]')) &&
          captureRow !== null &&
          captureRow.desiredText ===
            formatSettingsValueForTest(
              getSettingsPathValueForTest(settingsBody.capture?.desired, 'ring_mib'),
            ) &&
          captureRow.appliedText ===
            formatSettingsValueForTest(
              getSettingsPathValueForTest(settingsBody.capture?.applied, 'ring_mib'),
            ),
        {
          settings_status: 200,
          store_state: settingsBody.store?.state,
          capture_ring_mib_desired: formatSettingsValueForTest(
            getSettingsPathValueForTest(settingsBody.capture?.desired, 'ring_mib'),
          ),
        },
        {
          settings_status: settingsResponse?.status ?? null,
          store_state: storeState,
          capture_row: captureRow,
          has_system_info: await exists(page, '[data-testid="settings-system-info"]'),
        },
      );
    }
    if (pageKey === 'logs') {
      await page.waitForSelector('[data-testid="data-table-unavailable"]', {
        timeout: WAIT_TIMEOUT_MS,
      });
      const body = fixtureCase.responses['GET /v1/logs'].body;
      const expectedError = `${body.error.code}: ${body.error.message}（request_id: ${body.error.request_id}）`;
      const placeholderText = await getText(page, '[data-testid="data-table-unavailable"]');
      const capabilityTexts = await getTexts(page, '[data-testid="capability-unavailable"]');
      const bodyTextContent = await bodyText(page);
      a.check(
        'v03.logs_capability_placeholder_not_fake_empty',
        placeholderText !== null &&
          placeholderText.includes('诊断日志能力不可用') &&
          placeholderText.includes(expectedError) &&
          bodyTextContent.includes(expectedError) &&
          capabilityTexts.length === 1 &&
          !(await exists(page, '[data-testid="data-table-error"]')) &&
          !(await exists(page, '[data-testid="data-table-empty"]')) &&
          !(await exists(page, '[data-testid="dt-row"]')),
        {
          capability_feature: '诊断日志能力不可用',
          error_text: expectedError,
          capability_placeholders: 1,
          generic_error: false,
          fake_empty: false,
          rows: 0,
        },
        {
          data_table_unavailable: placeholderText,
          capability_count: capabilityTexts.length,
          has_generic_error: await exists(page, '[data-testid="data-table-error"]'),
          has_empty: await exists(page, '[data-testid="data-table-empty"]'),
          has_rows: await exists(page, '[data-testid="dt-row"]'),
        },
      );
      a.check(
        'v03.logs_capability_placeholder_conflict_resolved',
        (await exists(page, '[data-testid="data-table-unavailable"]')) &&
          !(await exists(page, '[data-testid="data-table-error"]')) &&
          !(await exists(page, '[data-testid="stale-banner"]')),
        {
          capability_placeholder: true,
          generic_error: false,
          stale_banner: false,
          conflict_resolved:
            'logs_unavailable 404 is rendered as the single neutral capability-unavailable placeholder without retry/stale noise',
        },
        {
          capability_placeholder: await exists(
            page,
            '[data-testid="data-table-unavailable"]',
          ),
          generic_error: await exists(page, '[data-testid="data-table-error"]'),
          stale_banner: await exists(page, '[data-testid="stale-banner"]'),
        },
      );
    }
  }
}

function metricsClockSampledAt(fixtureCase) {
  return fixtureCase.responses['GET /v1/metrics'].body.clock?.sampled_at ?? null;
}

async function runStandardCase(browser, origin, contract, fixtureCase) {
  const contextState = {
    consoleCspErrors: [],
    pageErrors: [],
    networkFailures: [],
    httpErrors: [],
    requestLog: [],
    requestDetails: [],
    responseLog: [],
    expectedNavigationAborts: [],
    rawNetworkFailures: [],
  };
  const a = createCaseAssertions();
  const browserContext = await browser.createBrowserContext();
  const page = await browserContext.newPage();
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    if (fixtureCase.case !== contract.selection.default) {
      await page.setExtraHTTPHeaders({
        [contract.selection.header]: fixtureCase.case,
      });
    }
    await installPageHooks(page, contextState, fixtureCase.case, contract.selection);
    await loginOnPage(page, origin);
    await waitForShell(page, PAGE_TITLES.overview);
    await waitForPageSettled(page, 'overview');
    await assertOverviewCommon(a, page, fixtureCase);
    await runPageCaseHook(a, page, 'overview', fixtureCase);
    if (fixtureCase.case === 'V03_MISSING') {
      await page.evaluate(() => {
        window.__fixtureFastRetry = true;
      });
    }

    const pageAssertions = {
      capture: assertCapturePage,
      filters: assertFiltersPage,
      recordings: assertRecordingsPage,
      feeds: assertFeedsPage,
      metrics: assertMetricsPage,
      logs: assertLogsPage,
      settings: assertSettingsPage,
    };
    for (const pageKey of [
      'capture',
      'filters',
      'recordings',
      'feeds',
      'metrics',
      'logs',
      'settings',
    ]) {
      await navigateSpa(page, pageKey);
      await pageAssertions[pageKey](a, page, fixtureCase, contextState);
      await runPageCaseHook(a, page, pageKey, fixtureCase);
    }

    const csp = await readCspState(page);
    a.check(
      'csp.violations',
      csp.violations.length === 0,
      [],
      csp.violations,
    );
    a.check(
      'network.request_failures',
      contextState.networkFailures.length === 0,
      [],
      contextState.networkFailures,
    );
    a.check(
      'auth.expected_navigation_aborts_zero',
      contextState.expectedNavigationAborts.length === 0,
      [],
      contextState.expectedNavigationAborts,
    );
    a.check(
      'auth.raw_network_failures_zero',
      contextState.rawNetworkFailures.length === 0,
      [],
      contextState.rawNetworkFailures,
    );
    a.check(
      'browser.page_errors',
      contextState.pageErrors.length === 0,
      [],
      contextState.pageErrors,
    );
    a.check(
      'csp.console_errors',
      contextState.consoleCspErrors.length === 0,
      [],
      contextState.consoleCspErrors,
    );
    return {
      assertions: a.assertions,
      summary: a.summary(),
      contextState,
      extra: {
        pages_visited: [
          'overview',
          'capture',
          'filters',
          'recordings',
          'feeds',
          'metrics',
          'logs',
          'settings',
        ],
      },
    };
  } finally {
    await page.close().catch(() => undefined);
    await browserContext.close().catch(() => undefined);
  }
}

async function runAuth401Case(browser, origin, contract, fixtureCase) {
  const contextState = {
    consoleCspErrors: [],
    pageErrors: [],
    networkFailures: [],
    httpErrors: [],
    requestLog: [],
    requestDetails: [],
    responseLog: [],
    expectedNavigationAborts: [],
    rawNetworkFailures: [],
  };
  const a = createCaseAssertions();
  const browserContext = await browser.createBrowserContext();
  const page = await browserContext.newPage();
  const returnTo = '/ui/metrics?foo=bar';
  const initialLoginPath = `/ui/login?return_to=${encodeURIComponent(returnTo)}`;
  const expectedLoginPath = initialLoginPath;
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    await page.setExtraHTTPHeaders({
      [contract.selection.header]: fixtureCase.case,
    });
    await installPageHooks(page, contextState, fixtureCase.case, contract.selection);
    await loginOnPage(page, origin, initialLoginPath, { waitForNavigation: true });
    await page.waitForFunction(
      (expected) => `${window.location.pathname}${window.location.search}` === expected,
      { timeout: WAIT_TIMEOUT_MS },
      expectedLoginPath,
    );
    await page.waitForSelector('.login-page', { timeout: WAIT_TIMEOUT_MS });
    await page.waitForSelector('input[type="password"]', { timeout: WAIT_TIMEOUT_MS });

    const finalPath = `${new URL(page.url()).pathname}${new URL(page.url()).search}`;
    const returnToValue = new URL(page.url()).searchParams.get('return_to');
    const redirectMatched =
      finalPath === expectedLoginPath &&
      returnToValue === returnTo &&
      returnToValue.startsWith('/') &&
      !returnToValue.startsWith('//') &&
      !returnToValue.includes('\\');
    a.check(
      'auth.redirect_exact_return_to',
      redirectMatched,
      { path: expectedLoginPath, return_to: returnTo },
      { path: finalPath, return_to: returnToValue, full_url: page.url() },
    );
    a.check(
      'auth.login_page_shown',
      (await exists(page, '.login-page')) &&
        !(await exists(page, '.app-shell')) &&
        !(await exists(page, '[data-testid="page-layout"]')) &&
        !(await exists(page, '[data-testid="principal-name"]')),
      { login_page: true, app_shell: false, principal: false },
      {
        login_page: await exists(page, '.login-page'),
        app_shell: await exists(page, '.app-shell'),
        page_layout: await exists(page, '[data-testid="page-layout"]'),
        principal: await exists(page, '[data-testid="principal-name"]'),
      },
    );
    const body = await bodyText(page);
    a.check(
      'auth.protected_data_cleared',
      !body.includes('指标诊断') &&
        !body.includes('资源水位') &&
        !body.includes('Fixture Operator') &&
        !body.includes('RECORDINGS'),
      'login page only; no previous protected UI/principal',
      body.slice(0, 300),
    );

    const sessionAuthenticated = Boolean(
      await page.evaluate(
        () => document.querySelector('input[type="password"]') !== null,
      ),
    );
    a.check(
      'auth.session_post_created',
      sessionAuthenticated,
      true,
      sessionAuthenticated,
    );
    const responseLog = contextState.responseLog ?? [];
    const sessionResponse = responseLog.find(
      (entry) => entry.key === 'POST /v1/ui/session',
    );
    const protectedResponses = responseLog.filter(
      (entry) => entry.key !== 'POST /v1/ui/session',
    );
    const unauthorizedProtected = protectedResponses.filter(
      (entry) => entry.status === 401,
    );
    const expectedSessionStatus =
      fixtureCase.responses['POST /v1/ui/session']?.status ?? 201;
    const expectedSessionBody = fixtureCase.responses['POST /v1/ui/session']?.body ?? {};
    a.check(
      'auth.session_post_created_201',
      sessionResponse?.status === expectedSessionStatus &&
        sessionResponse?.status === 201 &&
        expectedSessionBody.principal?.role !== undefined,
      { status: 201, principal_present: true },
      {
        response: sessionResponse ?? null,
        expected_status: expectedSessionStatus,
        declared_principal: expectedSessionBody.principal ?? null,
      },
    );
    a.check(
      'auth.protected_requests_received_401',
      protectedResponses.length > 0 &&
        unauthorizedProtected.length === protectedResponses.length &&
        unauthorizedProtected.some((entry) => entry.key === 'GET /v1/metrics') &&
        !protectedResponses.some(
          (entry) => entry.key === 'POST /v1/ui/session' && entry.status === 401,
        ),
      {
        protected_requests_all_401: true,
        includes_metrics_401: true,
        session_post_not_treated_as_401: true,
      },
      {
        session_response: sessionResponse ?? null,
        protected_statuses: protectedResponses.map((entry) => ({
          key: entry.key,
          status: entry.status,
        })),
      },
    );
    const unprotectedKeys = new Set(['POST /v1/ui/session', 'GET /healthz', 'GET /readyz']);
    const fixtureProtectedResponses = Object.entries(fixtureCase.responses).filter(
      ([key]) => !unprotectedKeys.has(key),
    );
    const fixtureProtectedFailures = fixtureProtectedResponses
      .filter(
        ([, response]) =>
          response?.status !== fixtureCase.expected_http_status ||
          response?.body?.error?.code !== fixtureCase.expected_error_code,
      )
      .map(([key, response]) => ({
        key,
        status: response?.status ?? null,
        code: response?.body?.error?.code ?? null,
      }));
    const fixtureSettingsProtected = ['GET /v1/settings', 'GET /v1/settings/summary'].map(
      (key) => ({
        key,
        status: fixtureCase.responses[key]?.status ?? null,
        code: fixtureCase.responses[key]?.body?.error?.code ?? null,
      }),
    );
    const observedSettingsProtected = protectedResponses
      .filter((entry) =>
        entry.key === 'GET /v1/settings' || entry.key === 'GET /v1/settings/summary',
      )
      .map((entry) => ({ key: entry.key, status: entry.status }));
    a.check(
      'auth.settings_endpoints_protected_401',
      fixtureSettingsProtected.every(
        (entry) =>
          entry.status === fixtureCase.expected_http_status &&
          entry.code === fixtureCase.expected_error_code,
      ) &&
        observedSettingsProtected.every((entry) => entry.status === 401),
      {
        fixture: fixtureSettingsProtected.map((entry) => ({
          key: entry.key,
          status: fixtureCase.expected_http_status,
          code: fixtureCase.expected_error_code,
        })),
        observed_status: 401,
      },
      { fixture: fixtureSettingsProtected, observed: observedSettingsProtected },
    );
    a.check(
      'auth.all_protected_fixture_responses_401',
      fixtureProtectedResponses.length > 0 && fixtureProtectedFailures.length === 0,
      {
        count: fixtureProtectedResponses.length,
        status: fixtureCase.expected_http_status,
        code: fixtureCase.expected_error_code,
      },
      { failures: fixtureProtectedFailures },
    );
    const logAtStable = contextState.requestLog?.length ?? 0;
    await sleep(900);
    const logAfterWait = contextState.requestLog?.length ?? 0;
    a.check(
      'auth.no_continued_polling',
      logAfterWait === logAtStable,
      { requests_after_redirect: 0 },
      { before: logAtStable, after: logAfterWait },
    );

    const csp = await readCspState(page);
    const navigationAborts = classifyExpectedNavigationAborts({
      caseName: fixtureCase.case,
      networkFailures: contextState.networkFailures,
      responseLog,
      expectedRedirect: redirectMatched,
    });
    contextState.rawNetworkFailures = navigationAborts.rawNetworkFailures;
    contextState.expectedNavigationAborts =
      navigationAborts.expectedNavigationAborts;
    contextState.networkFailures = navigationAborts.unexpectedNetworkFailures;
    a.check('csp.violations', csp.violations.length === 0, [], csp.violations);
    a.check(
      'network.request_failures',
      contextState.networkFailures.length === 0,
      [],
      contextState.networkFailures,
    );
    a.check(
      'auth.expected_navigation_aborts_zero',
      contextState.expectedNavigationAborts.length === 0,
      [],
      contextState.expectedNavigationAborts,
    );
    a.check(
      'auth.raw_network_failures_zero',
      contextState.rawNetworkFailures.length === 0,
      [],
      contextState.rawNetworkFailures,
    );
    a.check(
      'browser.page_errors',
      contextState.pageErrors.length === 0,
      [],
      contextState.pageErrors,
    );
    a.check(
      'csp.console_errors',
      contextState.consoleCspErrors.length === 0,
      [],
      contextState.consoleCspErrors,
    );
    return {
      assertions: a.assertions,
      summary: a.summary(),
      contextState,
      extra: {
        pages_visited: ['login'],
        redirect: {
          from: returnTo,
          to: finalPath,
          return_to: returnToValue,
        },
        expected_navigation_aborts: contextState.expectedNavigationAborts,
      },
    };
  } finally {
    await page.close().catch(() => undefined);
    await browserContext.close().catch(() => undefined);
  }
}

async function runServer5xxCase(browser, origin, contract, fixtureCase) {
  const contextState = {
    consoleCspErrors: [],
    pageErrors: [],
    networkFailures: [],
    httpErrors: [],
    requestLog: [],
    requestDetails: [],
    responseLog: [],
    expectedNavigationAborts: [],
    rawNetworkFailures: [],
  };
  const a = createCaseAssertions();
  const browserContext = await browser.createBrowserContext();
  const page = await browserContext.newPage();
  const healthyCase = contract.cases.find((item) => item.case === 'HEALTHY');
  const healthyCapture = healthyCase.responses['GET /v1/capture'].body;
  const healthyFeeds = healthyCase.responses['GET /v1/feeds'].body;
  const healthySettings = healthyCase.responses['GET /v1/settings'].body;
  const errorEnvelope = fixtureCase.expected_error_body.error;
  const expectedErrorText = `服务不可用：${errorEnvelope.code}: ${errorEnvelope.message}（request_id: ${errorEnvelope.request_id}）`;
  const settingsFixture = fixtureCase.responses['GET /v1/settings'];
  const settingsSummaryFixture =
    fixtureCase.responses['GET /v1/settings/summary'];
  const settingsErrorEnvelope = settingsFixture.body.error;
  const expectedSettingsErrorText = `服务不可用：${settingsErrorEnvelope.code}: ${settingsErrorEnvelope.message}（request_id: ${settingsErrorEnvelope.request_id}）`;
  const sessionFixture = fixtureCase.responses['POST /v1/ui/session'];
  const expectedSessionBody = sessionFixture.body;
  const connectivityFixture =
    fixtureCase.responses['POST /v1/settings/platform/connectivity-test'];
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    await page.setExtraHTTPHeaders({
      [contract.selection.header]: fixtureCase.case,
    });
    await installPageHooks(page, contextState, fixtureCase.case, contract.selection);

    // 1) Log in with X-Fixture-Case: SERVER_5XX so the session comes from the
    // declared admin response, before switching to HEALTHY for snapshot seeding.
    await page.goto(`${origin}/ui/login`, {
      waitUntil: 'domcontentloaded',
      timeout: NAV_TIMEOUT_MS,
    });
    await page.waitForSelector('.login-page', { timeout: WAIT_TIMEOUT_MS });
    await page.waitForSelector('input[type="password"]', {
      timeout: WAIT_TIMEOUT_MS,
    });
    await page.type('input[autocomplete="username"]', 'fixture-operator');
    await page.type('input[type="password"]', 'fixture-operator-password');
    const sessionResponsePromise = page.waitForResponse(
      (response) => {
        const requestUrl = new URL(response.url());
        return (
          requestUrl.pathname === '/v1/ui/session' &&
          response.request().method() === 'POST'
        );
      },
      { timeout: NAV_TIMEOUT_MS },
    );
    await page.click('button[type="submit"]');
    const sessionResponse = await sessionResponsePromise;
    const sessionStatus = sessionResponse.status();
    const sessionBody = await sessionResponse.json();
    const declaredAdminRole =
      fixtureCase.declared_conditions?.admin_session_role ??
      expectedSessionBody.principal?.role;
    const declaredPermissions = Array.isArray(expectedSessionBody.principal?.permissions)
      ? expectedSessionBody.principal.permissions
      : [];
    const sessionPermissions = Array.isArray(sessionBody.principal?.permissions)
      ? sessionBody.principal.permissions
      : [];
    a.check(
      'server_5xx.admin_session_response',
      sessionStatus === sessionFixture.status &&
        sessionStatus === 201 &&
        isDeepStrictEqual(
          sessionBody,
          completeSessionBody('POST /v1/ui/session', expectedSessionBody),
        ) &&
        sessionBody.principal?.role === declaredAdminRole &&
        sessionBody.principal?.role === 'admin' &&
        declaredPermissions.includes('settings:read') &&
        declaredPermissions.includes('settings:write') &&
        sessionPermissions.includes('settings:read') &&
        sessionPermissions.includes('settings:write'),
      {
        status: 201,
        role: declaredAdminRole,
        permissions: declaredPermissions,
        body: expectedSessionBody,
      },
      {
        status: sessionStatus,
        body: sessionBody,
      },
    );

    // 2) Switch to HEALTHY with the same admin session and seed both the
    // overview and /settings snapshots before returning to SERVER_5XX.
    await page.setExtraHTTPHeaders({
      [contract.selection.header]: healthyCase.case,
    });
    await waitForShell(page, PAGE_TITLES.overview);
    await page.evaluate(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await waitForCondition(
      page,
      (expectedState) => {
        const badge = document.querySelector(
          '[data-testid="shell-service-state"] [data-state]',
        );
        return (
          badge !== null && badge.getAttribute('data-state') === expectedState
        );
      },
      healthyCapture.service.state,
      `healthy seed shell service state ${healthyCapture.service.state}`,
    );
    await waitForPageSettled(page, 'overview');
    const renderedPrincipalName = await getText(
      page,
      '[data-testid="principal-name"]',
    );
    const renderedPrincipalRole = await getText(
      page,
      '[data-testid="principal-role"]',
    );
    a.check(
      'server_5xx.admin_principal_rendered',
      renderedPrincipalName === expectedSessionBody.principal.display_name &&
        renderedPrincipalRole === expectedSessionBody.principal.role,
      {
        display_name: expectedSessionBody.principal.display_name,
        role: expectedSessionBody.principal.role,
      },
      { display_name: renderedPrincipalName, role: renderedPrincipalRole },
    );
    await assertOverviewCommon(a, page, healthyCase, {
      expectedPrincipal: {
        display_name: expectedSessionBody.principal.display_name,
        role: expectedSessionBody.principal.role,
      },
    });
    await runPageCaseHook(a, page, 'overview', healthyCase);

    const healthyService = await readSection(page, '服务状态');
    const healthyCaptureSection = await readSection(page, '采集源');
    const healthyFeedSection = await readSection(page, 'Feed 计数');
    a.check(
      'server_5xx.previous_snapshot_seeded_from_healthy',
      rowValue(healthyService, '状态') === healthyCapture.service.state &&
        rowValue(healthyService, '就绪') === '已就绪' &&
        rowValue(healthyService, '版本') === healthyCapture.service.version &&
        healthyCaptureSection !== null &&
        healthyCaptureSection.text.includes('RUNNING') &&
        healthyCaptureSection.text.includes('pcap') &&
        healthyFeedSection !== null &&
        parseTrailingInteger(rowValue(healthyFeedSection, 'READY')) ===
          healthyFeeds.items.filter((item) => item.state === 'READY').length,
      {
        state: healthyCapture.service.state,
        ready: '已就绪',
        version: healthyCapture.service.version,
        feeds_ready: healthyFeeds.items.filter((item) => item.state === 'READY').length,
      },
      {
        service: healthyService,
        capture: healthyCaptureSection,
        feeds: healthyFeedSection,
      },
    );

    await navigateSpa(page, 'settings');
    await page.evaluate(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await assertSettingsPage(a, page, healthyCase, contextState);
    const healthyPlatformEdit = await readElementDetails(
      page,
      '[data-testid="edit-settings-platform"]',
    );
    const healthyCaptureEdit = await readElementDetails(
      page,
      '[data-testid="edit-settings-capture"]',
    );
    const settingsShellTitle = await getText(
      page,
      '[data-testid="shell-page-title"]',
    );
    a.check(
      'server_5xx.settings_route_accessible_admin',
      settingsShellTitle === PAGE_TITLES.settings &&
        (await exists(page, '[data-testid="page-layout"]')) &&
        !(await exists(page, '.login-page')) &&
        healthyPlatformEdit !== null &&
        healthyPlatformEdit.visible &&
        !healthyPlatformEdit.disabled &&
        healthyCaptureEdit !== null &&
        healthyCaptureEdit.visible &&
        !healthyCaptureEdit.disabled,
      {
        shell_title: PAGE_TITLES.settings,
        admin_edit_controls_enabled: true,
      },
      {
        shell_title: settingsShellTitle,
        platform_edit: healthyPlatformEdit,
        capture_edit: healthyCaptureEdit,
      },
    );

    // 3) Return to SERVER_5XX and reset the retry/visibility measurement state
    // so no seed-phase timers or request counters leak into the 503 assertions.
    await page.setExtraHTTPHeaders({
      [contract.selection.header]: fixtureCase.case,
    });
    const serverPhaseRequestStart = contextState.requestLog.length;
    const serverPhaseResponseStart = contextState.responseLog.length;
    await page.evaluate(() => {
      window.__fixtureTimeoutDelays = [];
      window.__fixtureFastRetry = true;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await waitForResponseLogEntry(
      contextState,
      (entry) =>
        entry.key === 'GET /v1/settings' &&
        entry.case === fixtureCase.case &&
        entry.status === 503,
      'SERVER_5XX GET /v1/settings 503',
      serverPhaseResponseStart,
    );
    await waitForResponseLogEntry(
      contextState,
      (entry) =>
        entry.key === 'GET /v1/settings/summary' &&
        entry.case === fixtureCase.case &&
        entry.status === 503,
      'SERVER_5XX GET /v1/settings/summary 503',
      serverPhaseResponseStart,
    );
    await waitForCondition(
      page,
      (needle) => (document.body.textContent ?? '').includes(needle),
      expectedSettingsErrorText,
      'SERVER_5XX settings store unavailable error with request_id',
    );
    await waitForCondition(
      page,
      () => document.querySelector('[data-testid="global-stale"]') !== null,
      null,
      'SERVER_5XX settings global-stale banner',
    );

    const serverPhaseResponses = contextState.responseLog.slice(
      serverPhaseResponseStart,
    );
    const settingsObserved = serverPhaseResponses.filter(
      (entry) => entry.key === 'GET /v1/settings',
    );
    const summaryObserved = serverPhaseResponses.filter(
      (entry) => entry.key === 'GET /v1/settings/summary',
    );
    a.check(
      'server_5xx.settings_endpoints_503_store_unavailable',
      settingsFixture.status === 503 &&
        settingsFixture.body?.error?.code === 'settings_store_unavailable' &&
        settingsSummaryFixture.status === 503 &&
        settingsSummaryFixture.body?.error?.code ===
          'settings_store_unavailable' &&
        settingsObserved.length > 0 &&
        settingsObserved.every(
          (entry) =>
            entry.case === fixtureCase.case && entry.status === 503,
        ) &&
        summaryObserved.length > 0 &&
        summaryObserved.every(
          (entry) =>
            entry.case === fixtureCase.case && entry.status === 503,
        ),
      {
        settings_fixture: {
          status: settingsFixture.status,
          code: settingsFixture.body?.error?.code,
        },
        summary_fixture: {
          status: settingsSummaryFixture.status,
          code: settingsSummaryFixture.body?.error?.code,
        },
        browser_statuses: { settings: 503, summary: 503 },
      },
      {
        settings_fixture: {
          status: settingsFixture.status,
          code: settingsFixture.body?.error?.code,
        },
        summary_fixture: {
          status: settingsSummaryFixture.status,
          code: settingsSummaryFixture.body?.error?.code,
        },
        observed_settings: settingsObserved,
        observed_summary: summaryObserved,
      },
    );

    const retainedStoreBadge = await readElementDetails(
      page,
      '[data-testid="settings-store-state"] [data-state]',
    );
    const retainedStoreConnection = await readElementDetails(
      page,
      '[data-testid="settings-store-connection"] [data-state]',
    );
    const retainedPlatformDesired = await getText(
      page,
      '[data-testid="platform-desired-brokers"]',
    );
    const retainedPlatformApplied = await getText(
      page,
      '[data-testid="platform-applied-brokers"]',
    );
    const retainedPlatformHealth = await readElementDetails(
      page,
      '[data-testid="platform-health"]',
    );
    const retainedCaptureRow = await readSettingsProbeRow(
      page,
      'probe-field-capture-ring_mib',
    );
    const retainedSummaryBadge = await readElementDetails(
      page,
      '[data-testid="settings-summary-apply-state"] [data-state]',
    );
    const retainedShellState = {
      app_shell: await exists(page, '.app-shell'),
      page_layout: await exists(page, '[data-testid="page-layout"]'),
      shell_title: await getText(page, '[data-testid="shell-page-title"]'),
      principal_name: await getText(page, '[data-testid="principal-name"]'),
      principal_role: await getText(page, '[data-testid="principal-role"]'),
    };
    const retainedNoFakeState = {
      settings_loading: await exists(page, '[data-testid="settings-loading"]'),
      settings_initial_error: await exists(
        page,
        '[data-testid="settings-initial-error"]',
      ),
      settings_uninitialized: await exists(
        page,
        '[data-testid="settings-uninitialized"]',
      ),
      settings_operation: await exists(page, '[data-testid="settings-operation"]'),
      settings_write_error: await exists(
        page,
        '[data-testid="settings-write-error"]',
      ),
      success_message: await exists(page, '.arco-message'),
    };
    const expectedHealthyPlatformDesired = displaySettingsValueForTest(
      healthySettings.platform?.desired?.kafka_brokers,
      false,
    );
    const expectedHealthyPlatformApplied = displaySettingsValueForTest(
      healthySettings.platform?.applied?.kafka_brokers,
      false,
    );
    const expectedHealthyCaptureDesired = formatSettingsValueForTest(
      getSettingsPathValueForTest(healthySettings.capture?.desired, 'ring_mib'),
    );
    const expectedHealthyCaptureApplied = formatSettingsValueForTest(
      getSettingsPathValueForTest(healthySettings.capture?.applied, 'ring_mib'),
    );
    a.check(
      'server_5xx.settings_503_old_snapshot_retained',
      retainedStoreBadge !== null &&
        retainedStoreBadge.dataState === healthySettings.store?.state &&
        retainedStoreBadge.text === healthySettings.store?.state &&
        retainedStoreConnection !== null &&
        retainedStoreConnection.dataState ===
          normalizeSettingsStateForTest(healthySettings.store?.connection_state) &&
        retainedPlatformDesired === expectedHealthyPlatformDesired &&
        retainedPlatformApplied === expectedHealthyPlatformApplied &&
        retainedPlatformHealth !== null &&
        retainedPlatformHealth.dataState === healthySettings.platform?.health?.state &&
        retainedCaptureRow !== null &&
        retainedCaptureRow.desiredText === expectedHealthyCaptureDesired &&
        retainedCaptureRow.appliedText === expectedHealthyCaptureApplied &&
        retainedSummaryBadge !== null &&
        retainedSummaryBadge.dataState ===
          normalizeSettingsStateForTest(healthySettings.summary?.apply_state) &&
        retainedShellState.app_shell &&
        retainedShellState.page_layout &&
        retainedShellState.shell_title === PAGE_TITLES.settings &&
        retainedShellState.principal_name === expectedSessionBody.principal.display_name &&
        retainedShellState.principal_role === expectedSessionBody.principal.role &&
        Object.values(retainedNoFakeState).every((value) => value === false),
      {
        store_state: healthySettings.store?.state,
        platform_desired_brokers: expectedHealthyPlatformDesired,
        platform_applied_brokers: expectedHealthyPlatformApplied,
        capture_ring_mib: {
          desired: expectedHealthyCaptureDesired,
          applied: expectedHealthyCaptureApplied,
        },
        summary_apply_state: healthySettings.summary?.apply_state,
        shell_intact: true,
        fake_loading_error_empty_success: false,
      },
      {
        store_badge: retainedStoreBadge,
        store_connection: retainedStoreConnection,
        platform_desired: retainedPlatformDesired,
        platform_applied: retainedPlatformApplied,
        platform_health: retainedPlatformHealth,
        capture_row: retainedCaptureRow,
        summary_badge: retainedSummaryBadge,
        shell: retainedShellState,
        fake_state_checks: retainedNoFakeState,
      },
    );

    const settingsErrorBodyText = await bodyText(page);
    a.check(
      'server_5xx.settings_503_error_visible',
      settingsErrorBodyText.includes(expectedSettingsErrorText) &&
        settingsErrorBodyText.includes(settingsErrorEnvelope.request_id) &&
        settingsErrorBodyText.includes(settingsErrorEnvelope.code) &&
        settingsErrorBodyText.includes(settingsErrorEnvelope.message) &&
        (await exists(page, '[data-testid="global-stale"]')) &&
        (await exists(page, '[data-testid="page-layout"] .query-error[role="alert"]')),
      {
        error_text: expectedSettingsErrorText,
        request_id: settingsErrorEnvelope.request_id,
        global_stale: true,
        page_error_alert: true,
      },
      {
        includes_error_text: settingsErrorBodyText.includes(expectedSettingsErrorText),
        includes_request_id: settingsErrorBodyText.includes(
          settingsErrorEnvelope.request_id,
        ),
        global_stale: await exists(page, '[data-testid="global-stale"]'),
        page_error_alert: await exists(
          page,
          '[data-testid="page-layout"] .query-error[role="alert"]',
        ),
      },
    );

    const probeEditStates = {};
    for (const category of SETTINGS_PROBE_CATEGORIES) {
      await clickSelector(page, `[data-testid="settings-tab-${category}"]`);
      await waitForCondition(
        page,
        (target) => {
          const panel = document.querySelector(
            `[data-testid="settings-panel-${target}"]`,
          );
          const edit = document.querySelector(
            `[data-testid="edit-settings-${target}"]`,
          );
          return panel !== null && edit !== null;
        },
        category,
        `SERVER_5XX settings tab ${category} active`,
      );
      probeEditStates[category] = await readElementDetails(
        page,
        `[data-testid="edit-settings-${category}"]`,
      );
    }
    await clickSelector(page, '[data-testid="settings-tab-capture"]');
    a.check(
      'server_5xx.settings_probe_edit_disabled',
      SETTINGS_PROBE_CATEGORIES.every((category) => {
        const edit = probeEditStates[category];
        return edit !== null && edit.disabled === true && edit.visible === true;
      }),
      Object.fromEntries(
        SETTINGS_PROBE_CATEGORIES.map((category) => [
          category,
          { edit_disabled: true, visible: true },
        ]),
      ),
      probeEditStates,
    );

    const platformEditButton = await readElementDetails(
      page,
      '[data-testid="edit-settings-platform"]',
    );
    a.check(
      'server_5xx.settings_platform_edit_enabled',
      platformEditButton !== null &&
        platformEditButton.visible &&
        platformEditButton.disabled === false,
      { edit_enabled: true, visible: true },
      platformEditButton,
    );
    await clickSelector(page, '[data-testid="edit-settings-platform"]');
    await waitForCondition(
      page,
      () =>
        document.querySelector('[data-testid="settings-drawer-content"]') !== null &&
        document.querySelector('[data-testid="settings-platform-form"]') !== null &&
        document.querySelector('[data-testid="setting-kafka_brokers-0"]') !== null,
      null,
      'server_5xx platform drawer open',
    );
    const drawerApplyButton = await readElementDetails(
      page,
      '[data-testid="settings-apply"]',
    );
    const drawerConnectivityButton = await readElementDetails(
      page,
      '[data-testid="settings-test-connectivity"]',
    );
    const drawerCancelButton = await readElementDetails(
      page,
      '[data-testid="settings-cancel"]',
    );
    const drawerBrokerInput = await readElementDetails(
      page,
      '[data-testid="setting-kafka_brokers-0"]',
    );
    const drawerBrokerValue = await page.evaluate(() => {
      const element = document.querySelector(
        '[data-testid="setting-kafka_brokers-0"]',
      );
      if (element === null) {
        return null;
      }
      return element.tagName === 'INPUT'
        ? element.value
        : element.getAttribute('value');
    });
    const expectedHealthyBrokers = Array.isArray(
      healthySettings.platform?.desired?.kafka_brokers,
    )
      ? healthySettings.platform.desired.kafka_brokers
      : [];
    a.check(
      'server_5xx.settings_drawer_controls',
      drawerApplyButton !== null &&
        drawerApplyButton.disabled === true &&
        drawerConnectivityButton !== null &&
        drawerConnectivityButton.disabled === false &&
        drawerConnectivityButton.visible === true &&
        drawerCancelButton !== null &&
        drawerCancelButton.disabled === false &&
        drawerBrokerInput !== null &&
        drawerBrokerInput.disabled === false &&
        drawerBrokerValue === (expectedHealthyBrokers[0] ?? ''),
      {
        apply_disabled: true,
        connectivity_enabled: true,
        cancel_enabled: true,
        initial_broker: expectedHealthyBrokers[0] ?? '',
      },
      {
        apply: drawerApplyButton,
        connectivity: drawerConnectivityButton,
        cancel: drawerCancelButton,
        broker_input: drawerBrokerInput,
        broker_value: drawerBrokerValue,
      },
    );

    const connectivityRequestStart = contextState.requestDetails.length;
    const connectivityResponsePromise = page.waitForResponse(
      (response) => {
        const requestUrl = new URL(response.url());
        return (
          requestUrl.pathname === '/v1/settings/platform/connectivity-test' &&
          response.request().method() === 'POST'
        );
      },
      { timeout: WAIT_TIMEOUT_MS },
    );
    await clickSelector(page, '[data-testid="settings-test-connectivity"]');
    const connectivityResponse = await connectivityResponsePromise;
    const connectivityStatus = connectivityResponse.status();
    const connectivityBody = await connectivityResponse.json();
    await waitForCondition(
      page,
      () => document.querySelector('[data-testid="settings-connectivity-result"]') !== null,
      null,
      'connectivity result visible',
    );
    const connectivityResult = await readElementDetails(
      page,
      '[data-testid="settings-connectivity-result"]',
    );
    const connectivityLatencyText = await getText(
      page,
      '[data-testid="connectivity-latency"]',
    );
    const connectivityLastErrorText = await getText(
      page,
      '[data-testid="connectivity-last-error"]',
    );
    const connectivityRows = await page.evaluate(() => {
      const rows = [];
      for (const element of document.querySelectorAll(
        '[data-testid^="connectivity-result-"]',
      )) {
        if (element.getAttribute('data-testid') === 'settings-connectivity-result') {
          continue;
        }
        rows.push({
          testId: element.getAttribute('data-testid'),
          endpoint: element.getAttribute('data-endpoint'),
          state: element.getAttribute('data-state'),
          text: (element.textContent ?? '').replace(/\s+/g, ' ').trim(),
        });
      }
      return rows;
    });
    const connectivityRequestDetails = contextState.requestDetails
      .slice(connectivityRequestStart)
      .filter(
        (entry) =>
          entry.key === 'POST /v1/settings/platform/connectivity-test',
      );
    const allPutSettingsRequests = contextState.requestDetails.filter(
      (entry) =>
        entry.method === 'PUT' && entry.path.startsWith('/v1/settings/'),
    );
    const expectedConnectivityResponseBody = connectivityFixture.body;
    const defaultPort = healthySettings.platform?.default_port ?? 9092;
    const expectedConnectivityBrokers = expectedHealthyBrokers.map((broker) =>
      completeKafkaBrokerInputForTest(String(broker), defaultPort),
    );
    let connectivityRequestBody = null;
    if (connectivityRequestDetails[0]?.postData !== null && connectivityRequestDetails[0]?.postData !== undefined) {
      try {
        connectivityRequestBody = JSON.parse(connectivityRequestDetails[0].postData);
      } catch {
        connectivityRequestBody = connectivityRequestDetails[0].postData;
      }
    }
    const connectivityHeaders = connectivityRequestDetails[0]?.headers ?? {};
    a.check(
      'server_5xx.settings_connectivity_post_only',
      connectivityRequestDetails.length === 1 &&
        connectivityRequestDetails[0].case === fixtureCase.case &&
        connectivityHeaders['x-csrf-token'] === expectedSessionBody.csrf_token &&
        connectivityHeaders['idempotency-key'] === undefined &&
        connectivityHeaders['if-match'] === undefined &&
        isDeepStrictEqual(connectivityRequestBody, {
          kafka_brokers: expectedConnectivityBrokers,
        }) &&
        connectivityStatus === connectivityFixture.status &&
        connectivityStatus === 200 &&
        isDeepStrictEqual(connectivityBody, expectedConnectivityResponseBody) &&
        allPutSettingsRequests.length === 0 &&
        connectivityRequestDetails.every(
          (entry) =>
            entry.method === 'POST' &&
            entry.path === '/v1/settings/platform/connectivity-test',
        ),
      {
        requests: 1,
        method: 'POST',
        path: '/v1/settings/platform/connectivity-test',
        csrf_header: true,
        idempotency_key: null,
        if_match: null,
        body: { kafka_brokers: expectedConnectivityBrokers },
        response_status: 200,
        response_body: expectedConnectivityResponseBody,
        put_settings_requests: 0,
      },
      {
        requests: connectivityRequestDetails,
        parsed_body: connectivityRequestBody,
        headers: connectivityHeaders,
        response_status: connectivityStatus,
        response_body: connectivityBody,
        put_settings_requests: allPutSettingsRequests,
      },
    );

    const expectedConnectivityResults = Array.isArray(
      expectedConnectivityResponseBody.results,
    )
      ? expectedConnectivityResponseBody.results
      : [];
    const connectivityRowsMatch =
      connectivityRows.length === expectedConnectivityResults.length &&
      expectedConnectivityResults.every((item, index) => {
        const actual = connectivityRows[index];
        return (
          actual !== undefined &&
          actual.testId === `connectivity-result-${index}` &&
          actual.endpoint === item.endpoint &&
          actual.state === item.state &&
          actual.text.includes(item.endpoint) &&
          actual.text.includes(item.state) &&
          actual.text.includes(
            formatUnknownValueForTest(item.latency_ms, (value) => `${value} ms`),
          )
        );
      });
    const drawerStillOpen = await readElementDetails(
      page,
      '[data-testid="settings-drawer-content"]',
    );
    const platformFormStillOpen = await readElementDetails(
      page,
      '[data-testid="settings-platform-form"]',
    );
    a.check(
      'server_5xx.settings_connectivity_result_visible',
      connectivityResult !== null &&
        connectivityResult.visible &&
        connectivityResult.dataState === expectedConnectivityResponseBody.state &&
        connectivityLatencyText ===
          `latency_ms：${formatUnknownValueForTest(
            expectedConnectivityResponseBody.latency_ms,
            (value) => `${value} ms`,
          )}` &&
        connectivityLastErrorText ===
          `last_error：${formatOperationErrorForTest(
            expectedConnectivityResponseBody.last_error,
          )}` &&
        connectivityRowsMatch &&
        drawerStillOpen !== null &&
        drawerStillOpen.visible &&
        platformFormStillOpen !== null &&
        platformFormStillOpen.visible &&
        allPutSettingsRequests.length === 0,
      {
        state: expectedConnectivityResponseBody.state,
        latency_ms: formatUnknownValueForTest(
          expectedConnectivityResponseBody.latency_ms,
          (value) => `${value} ms`,
        ),
        last_error: formatOperationErrorForTest(
          expectedConnectivityResponseBody.last_error,
        ),
        results: expectedConnectivityResults,
        drawer_open: true,
        put_settings_requests: 0,
      },
      {
        result: connectivityResult,
        latency_text: connectivityLatencyText,
        last_error_text: connectivityLastErrorText,
        rows: connectivityRows,
        drawer: drawerStillOpen,
        platform_form: platformFormStillOpen,
      },
    );

    await clickSelector(page, '[data-testid="settings-cancel"]');
    await waitForCondition(
      page,
      () => document.querySelector('[data-testid="settings-drawer-content"]') === null,
      null,
      'server_5xx platform drawer closed',
    );
    a.check(
      'server_5xx.settings_drawer_closed',
      !(await exists(page, '[data-testid="settings-drawer-content"]')) &&
        (await exists(page, '[data-testid="settings-system-info"]')),
      { drawer_open: false, settings_page_retained: true },
      {
        drawer_open: await exists(page, '[data-testid="settings-drawer-content"]'),
        settings_page_retained: await exists(
          page,
          '[data-testid="settings-system-info"]',
        ),
      },
    );

    // 4) Navigate back to the overview under SERVER_5XX and verify the retained
    // HEALTHY snapshot, error envelope, retry ladder and all 8 stale pages.
    await navigateSpa(page, 'overview');
    await waitForCondition(
      page,
      (needle) => (document.body.textContent ?? '').includes(needle),
      expectedErrorText,
      'server_5xx service error with request_id',
    );
    await waitForCondition(
      page,
      () => document.querySelector('[data-testid="global-stale"]') !== null,
      null,
      'global-stale banner',
    );

    const retainedService = await readSection(page, '服务状态');
    const retainedCapture = await readSection(page, '采集源');
    const retainedFeeds = await readSection(page, 'Feed 计数');
    a.check(
      'server_5xx.previous_snapshot_retained',
      rowValue(retainedService, '状态') === healthyCapture.service.state &&
        rowValue(retainedService, '就绪') === '已就绪' &&
        rowValue(retainedService, '版本') === healthyCapture.service.version &&
        retainedService.text.includes(healthyCapture.service.commit.slice(0, 7)) &&
        retainedCapture !== null &&
        retainedCapture.text.includes('RUNNING') &&
        retainedCapture.text.includes('pcap') &&
        retainedCapture.text.includes('16p') &&
        await getText(page, '[data-testid="profile-comparison"]') === '一致' &&
        retainedFeeds !== null &&
        parseTrailingInteger(rowValue(retainedFeeds, 'READY')) ===
          healthyFeeds.items.filter((item) => item.state === 'READY').length &&
        await getText(page, '[data-testid="shell-service-state"] [data-state]') ===
          healthyCapture.service.state,
      {
        service_state: healthyCapture.service.state,
        ready: '已就绪',
        version: healthyCapture.service.version,
        commit: healthyCapture.service.commit.slice(0, 7),
        capture_state: 'RUNNING',
        source: 'pcap',
        profile: '16p',
        feeds_ready: healthyFeeds.items.filter((item) => item.state === 'READY').length,
      },
      {
        service: retainedService,
        capture: retainedCapture,
        feeds: retainedFeeds,
        profile_comparison: await getText(page, '[data-testid="profile-comparison"]'),
        shell_state: await getText(
          page,
          '[data-testid="shell-service-state"] [data-state]',
        ),
      },
    );

    const body = await bodyText(page);
    a.check(
      'server_5xx.error_and_request_id_visible',
      body.includes(expectedErrorText) &&
        body.includes(errorEnvelope.request_id) &&
        (await exists(page, '[data-testid="global-stale"]')),
      { error_text: expectedErrorText, request_id: errorEnvelope.request_id },
      {
        includes_error_text: body.includes(expectedErrorText),
        includes_request_id: body.includes(errorEnvelope.request_id),
        global_stale: await exists(page, '[data-testid="global-stale"]'),
      },
    );

    const observedDelays = await page.evaluate(() =>
      Array.isArray(window.__fixtureTimeoutDelays)
        ? window.__fixtureTimeoutDelays.slice()
        : [],
    );
    const uniqueDelays = [...new Set(observedDelays)].sort((left, right) => left - right);
    const captureHitsAfter = (contextState.requestLog ?? [])
      .slice(serverPhaseRequestStart)
      .filter(
        (entry) =>
          entry.case === fixtureCase.case && entry.key === 'GET /v1/capture',
      ).length;
    a.check(
      'server_5xx.retry_ladder_observed',
      isDeepStrictEqual(uniqueDelays, RETRY_LADDER_MS) &&
        captureHitsAfter >= RETRY_COUNT_FOR_TEST + 1,
      {
        unique_delays_ms: RETRY_LADDER_MS,
        min_capture_attempts: RETRY_COUNT_FOR_TEST + 1,
        measured_only_in_server_5xx_phase: true,
      },
      {
        unique_delays_ms: uniqueDelays,
        capture_attempts: captureHitsAfter,
        request_log_start: serverPhaseRequestStart,
      },
    );

    const visited = ['overview'];
    for (const pageKey of [
      'capture',
      'filters',
      'recordings',
      'feeds',
      'metrics',
      'logs',
      'settings',
    ]) {
      await navigateSpa(page, pageKey);
      visited.push(pageKey);
      await waitForCondition(
        page,
        () => document.querySelector('[data-testid="global-stale"]') !== null,
        null,
        `${pageKey} global-stale under 503`,
      );
      if (pageKey === 'logs') {
        await page.waitForSelector('[data-testid="data-table-error"]', {
          timeout: WAIT_TIMEOUT_MS,
        });
        const logsErrorText = await getText(page, '[data-testid="data-table-error"]');
        a.check(
          'server_5xx.logs_error_no_fabricated_success',
          logsErrorText === expectedErrorText &&
            !(await exists(page, '[data-testid="dt-row"]')) &&
            !(await exists(page, '[data-testid="data-table-empty"]')),
          { error_text: expectedErrorText, fake_rows: 0, fake_empty: false },
          {
            error_text: logsErrorText,
            rows: await exists(page, '[data-testid="dt-row"]'),
            empty: await exists(page, '[data-testid="data-table-empty"]'),
          },
        );
      }
      if (pageKey === 'settings') {
        a.check(
          'server_5xx.settings_still_retains_snapshot_after_page_walk',
          (await getText(page, '[data-testid="platform-desired-brokers"]')) ===
            expectedHealthyPlatformDesired &&
            (await exists(page, '[data-testid="settings-system-info"]')) &&
            !(await exists(page, '[data-testid="settings-initial-error"]')),
          {
            platform_desired_brokers: expectedHealthyPlatformDesired,
            settings_page_retained: true,
            initial_error: false,
          },
          {
            platform_desired_brokers: await getText(
              page,
              '[data-testid="platform-desired-brokers"]',
            ),
            settings_page_retained: await exists(
              page,
              '[data-testid="settings-system-info"]',
            ),
            initial_error: await exists(
              page,
              '[data-testid="settings-initial-error"]',
            ),
          },
        );
      }
    }

    const finalDelays = await page.evaluate(() =>
      Array.isArray(window.__fixtureTimeoutDelays)
        ? window.__fixtureTimeoutDelays.slice()
        : [],
    );
    const finalUniqueDelays = [...new Set(finalDelays)].sort(
      (left, right) => left - right,
    );
    a.check(
      'server_5xx.polling_all_pages',
      visited.length === 8 &&
        isDeepStrictEqual(finalUniqueDelays, RETRY_LADDER_MS),
      { pages_visited: 8, retry_delays_observed: RETRY_LADDER_MS },
      { pages_visited: visited, unique_delays: finalUniqueDelays },
    );

    const csp = await readCspState(page);
    a.check('csp.violations', csp.violations.length === 0, [], csp.violations);
    a.check(
      'network.request_failures',
      contextState.networkFailures.length === 0,
      [],
      contextState.networkFailures,
    );
    a.check(
      'browser.page_errors',
      contextState.pageErrors.length === 0,
      [],
      contextState.pageErrors,
    );
    a.check(
      'csp.console_errors',
      contextState.consoleCspErrors.length === 0,
      [],
      contextState.consoleCspErrors,
    );
    return {
      assertions: a.assertions,
      summary: a.summary(),
      contextState,
      extra: {
        pages_visited: visited,
        observed_retry_delays_ms: uniqueDelays,
        previous_snapshot_source: fixtureCase.declared_conditions.previous_snapshot_source,
      },
    };
  } finally {
    await page.close().catch(() => undefined);
    await browserContext.close().catch(() => undefined);
  }
}

const RETRY_COUNT_FOR_TEST = 4;


function buildContractBinding(contract) {
  return {
    contract_version: contract.contract_version,
    artifact_name: contract.artifact_name,
    artifact_dir: contract.artifact_dir,
    openapi_path: contract.openapi_path,
    openapi_relative_path: contract.openapi_relative_path,
    openapi_sha256: contract.openapi_sha256,
    openapi_source: contract.manifest.openapi_source,
    head_sha: contract.head_sha,
    generator_name: contract.manifest.generator_name,
    generator_version: contract.generator_version,
    fixture_sha256: contract.fixture_sha256,
    fixture_index: contract.manifest.fixture_index,
    manifest_sha256: contract.manifest_sha256,
    sha256sums_sha256: contract.sha256sums_sha256,
    sha256sums_entries: contract.sha256sums_entries,
    total_artifact_files: contract.total_artifact_files,
    source_path: contract.manifest.source_path,
    scenario_manifest: contract.manifest.scenario_manifest,
    scenario_manifest_sha256: contract.manifest.scenario_manifest_sha256,
    consumer: contract.manifest.consumer,
    frontend_authored_mocks: contract.manifest.frontend_authored_mocks,
    negative_case_validation: contract.manifest.negative_case_validation ?? null,
    selection: contract.selection,
    policy: contract.policy,
  };
}

function mapUnmatchedEntry(entry) {
  return {
    method: entry.method,
    path: entry.path,
    key: entry.key,
    case: entry.case,
    source: entry.source,
    status: entry.status,
    reason: entry.reason ?? null,
  };
}

function buildDeclaredEndpointGapsReport() {
  return {
    count: 0,
    total: 0,
    by_endpoint: [],
    by_case: [],
    entries: [],
    note: '0.4.x fixture covers all declared UI endpoints; declared_endpoint_gaps is retained only as an empty compatibility structure.',
    allowed_endpoints: [],
  };
}

export function summarizeProbeCounts(entries, caseName = null) {
  const browserEntries = entries
    .filter((entry) => entry.probe === null)
    .map((entry) =>
      caseName === null ? entry : { ...entry, case: caseName },
    );
  const hits = browserEntries.filter((entry) => entry.matched === true);
  const misses = browserEntries.filter((entry) => entry.matched !== true);
  return {
    total: browserEntries.length,
    hits: hits.length,
    misses: misses.length,
    unmatched: misses.map(mapUnmatchedEntry),
    undeclared_misses: misses.length,
    undeclared_unmatched: misses.map(mapUnmatchedEntry),
    declared_endpoint_gaps: buildDeclaredEndpointGapsReport(),
  };
}

export function classifyExpectedNavigationAborts({
  caseName,
  networkFailures = [],
  responseLog = [],
  expectedRedirect = false,
} = {}) {
  const rawNetworkFailures = networkFailures.map((failure) => ({ ...failure }));
  const expectedRedirectMatched =
    caseName === EXPECTED_NAVIGATION_ABORT_CASE && expectedRedirect === true;
  const unauthorizedResponseKeys = new Set(
    responseLog
      .filter(
        (entry) =>
          entry?.case === caseName &&
          entry.status === 401 &&
          entry.key !== 'POST /v1/ui/session',
      )
      .map((entry) => entry.key ?? `${entry.method} ${entry.path}`),
  );
  const expectedNavigationAborts = [];
  const unexpectedNetworkFailures = [];
  for (const failure of rawNetworkFailures) {
    const failureKey = `${failure.method} ${failure.path}`;
    const expected =
      expectedRedirectMatched &&
      failure.label === caseName &&
      failure.error === EXPECTED_NAVIGATION_ABORT_ERROR &&
      failureKey !== 'POST /v1/ui/session' &&
      unauthorizedResponseKeys.has(failureKey);
    if (expected) {
      expectedNavigationAborts.push({
        ...failure,
        classification: 'expected_navigation_abort',
        associated_response_status: 401,
        reason: 'AUTH_401 expected 401 redirect navigation abort',
      });
    } else {
      unexpectedNetworkFailures.push(failure);
    }
  }
  return {
    rawNetworkFailures,
    expectedNavigationAborts,
    unexpectedNetworkFailures,
  };
}

async function runFixtureBrowser(contract) {
  const distIndex = path.join(DIST_DIR, 'index.html');
  const distInfo = await stat(distIndex).catch(() => null);
  if (distInfo === null || !distInfo.isFile()) {
    throw new Error(`production build is missing: ${distIndex}`);
  }
  const { server, requestLog, origin } = await startFixtureServer(contract);
  const startedAt = nowIso();
  const selectionProbes = await runSelectionProbes(origin, contract, requestLog);
  const selectionProbeLog = requestLog.filter((entry) => entry.probe !== null);

  let browser = null;
  const caseResults = [];
  const allExpectedFailureProbes = [];
  const failures = [];
  try {
    browser = await puppeteer.launch({
      executablePath: CHROME_BIN,
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
    });
    for (const fixtureCase of contract.cases) {
      const caseLogStart = requestLog.length;
      const expectedFailureProbes = await runExpectedFailureProbes(
        origin,
        contract,
        fixtureCase,
      );
      let result;
      try {
        if (fixtureCase.case === 'AUTH_401') {
          result = await runAuth401Case(browser, origin, contract, fixtureCase);
        } else if (fixtureCase.case === 'SERVER_5XX') {
          result = await runServer5xxCase(browser, origin, contract, fixtureCase);
        } else {
          result = await runStandardCase(browser, origin, contract, fixtureCase);
        }
      } catch (error) {
        const message = error instanceof Error ? error.stack ?? error.message : String(error);
        failures.push(`${fixtureCase.case}: browser run failed: ${message}`);
        result = {
          assertions: [
            {
              name: 'case.execution',
              passed: false,
              expected: 'case runner completes',
              actual: message,
            },
          ],
          summary: { total: 1, passed: 0, failed: 1, all_passed: false },
          contextState: {
            consoleCspErrors: [],
            pageErrors: [message],
            networkFailures: [],
            httpErrors: [],
            requestLog: [],
            requestDetails: [],
            responseLog: [],
          },
          extra: { pages_visited: [], execution_error: message },
        };
      }
      const caseEntries = requestLog.slice(caseLogStart);
      const browserRequests = summarizeProbeCounts(caseEntries, fixtureCase.case);
      const declaredConditions = fixtureCase.expected_failures.map(
        (item) => item.condition,
      );
      const probesAllPassed =
        expectedFailureProbes.length === fixtureCase.expected_failures.length &&
        expectedFailureProbes.every((probe) => probe.passed);
      const conditionDeclaredMatch = fixtureCase.expected_failure
        ? declaredConditions.length > 0 &&
          declaredConditions.every(
            (condition) => condition === fixtureCase.negative_condition,
          )
        : fixtureCase.expected_failures.length === 0 &&
          fixtureCase.negative_condition === null;
      const expectedFailureMatch = fixtureCase.expected_failure
        ? probesAllPassed && conditionDeclaredMatch
        : fixtureCase.expected_failures.length === 0 &&
          fixtureCase.negative_condition === null;
      const negativeConditionMatch = fixtureCase.expected_failure
        ? probesAllPassed && conditionDeclaredMatch
        : fixtureCase.negative_condition === null &&
          fixtureCase.expected_failures.length === 0;
      const probeMatchesCondition = expectedFailureProbes.every(
        (probe, index) =>
          fixtureCase.expected_failures[index]?.condition ===
          fixtureCase.negative_condition,
      );
      const casePassed =
        Boolean(result.summary?.all_passed) &&
        expectedFailureMatch &&
        negativeConditionMatch &&
        probeMatchesCondition &&
        browserRequests.undeclared_misses === 0;
      const probeRecords = expectedFailureProbes.map((probe) => ({
        case: fixtureCase.case,
        ...probe,
      }));
      allExpectedFailureProbes.push(...probeRecords);
      const contextState = result.contextState ?? {};
      const caseNetworkFailures = contextState.networkFailures ?? [];
      const caseRawNetworkFailures =
        contextState.rawNetworkFailures ?? caseNetworkFailures;
      const caseExpectedNavigationAborts =
        contextState.expectedNavigationAborts ?? [];
      const cspAssertion = result.assertions.find(
        (assertion) => assertion.name === 'csp.violations',
      );
      const cspViolations = Array.isArray(cspAssertion?.actual)
        ? cspAssertion.actual
        : [];
      const caseRecord = {
        case: fixtureCase.case,
        description: fixtureCase.description,
        passed: casePassed,
        pass: casePassed,
        expected_failure: fixtureCase.expected_failure,
        negative_condition: fixtureCase.negative_condition,
        expected_http_status: fixtureCase.expected_http_status,
        expected_error_code: fixtureCase.expected_error_code,
        expected_failure_match: expectedFailureMatch,
        negative_condition_match: negativeConditionMatch,
        declared_conditions: fixtureCase.declared_conditions,
        selection: {
          method: fixtureCase.selection_method,
          header: contract.selection.header,
          query: contract.selection.query,
          default: contract.selection.default,
          fixture_url: fixtureCase.fixture_url,
          urls: fixtureCase.urls,
          fixture_file: fixtureCase.fixture_file,
          fixture_sha256: fixtureCase.fixture_sha256,
        },
        assertions: result.assertions,
        assertion_summary: result.summary,
        expected_failure_probes: probeRecords,
        declared_request_count: fixtureCase.request_count,
        declared_response_count: fixtureCase.response_count,
        browser_requests: browserRequests,
        request_hits: browserRequests.hits,
        request_misses: browserRequests.misses,
        unmatched_requests: browserRequests.unmatched,
        undeclared_unmatched_requests: browserRequests.undeclared_unmatched,
        declared_endpoint_gaps: buildDeclaredEndpointGapsReport(),
        csp_violations: cspViolations,
        console_csp_errors: contextState.consoleCspErrors ?? [],
        page_errors: contextState.pageErrors ?? [],
        network_failures: caseNetworkFailures,
        network_failure_count: caseNetworkFailures.length,
        expected_navigation_aborts: caseExpectedNavigationAborts,
        expected_navigation_abort_count: caseExpectedNavigationAborts.length,
        raw_network_failures: caseRawNetworkFailures,
        raw_network_failure_count: caseRawNetworkFailures.length,
        http_errors: contextState.httpErrors ?? [],
        ui_conflicts: UI_CONFLICT_NOTES[fixtureCase.case] ?? [],
        pages_visited: result.extra?.pages_visited ?? [],
        extra: result.extra ?? {},
      };
      caseResults.push(caseRecord);
      const failedAssertions = result.assertions.filter(
        (assertion) => !assertion.passed,
      );
      if (!casePassed) {
        failures.push(
          `${fixtureCase.case}: case failed (assertions ${result.summary.passed}/${result.summary.total}, expected_failure_match=${expectedFailureMatch}, negative_condition_match=${negativeConditionMatch}, browser_misses=${browserRequests.misses})`,
        );
        for (const assertion of failedAssertions) {
          failures.push(`  assertion ${assertion.name} failed`);
        }
      }
    }
  } finally {
    if (browser !== null) {
      await browser.close().catch(() => undefined);
    }
    await new Promise((resolve) => server.close(resolve));
  }

  const passedCases = caseResults.filter((item) => item.passed).length;
  const failedCases = caseResults.length - passedCases;
  const allBrowserEntries = requestLog.filter((entry) => entry.probe === null);
  const allBrowserCounts = summarizeProbeCounts(allBrowserEntries);
  const failedSelectionProbes = selectionProbes.filter((probe) => !probe.passed);
  const failedExpectedFailureProbes = allExpectedFailureProbes.filter(
    (probe) => !probe.passed,
  );
  const allAssertions = caseResults.flatMap((item) => item.assertions);
  const cspViolations = caseResults.flatMap((item) =>
    item.csp_violations.map((violation) => ({ case: item.case, ...violation })),
  );
  const consoleCspErrors = caseResults.flatMap((item) => item.console_csp_errors);
  const pageErrors = caseResults.flatMap((item) => item.page_errors);
  const networkFailures = caseResults.flatMap((item) =>
    item.network_failures.map((entry) => ({ case: item.case, ...entry })),
  );
  const expectedNavigationAborts = caseResults.flatMap((item) =>
    item.expected_navigation_aborts.map((entry) => ({
      case: item.case,
      ...entry,
    })),
  );
  const rawNetworkFailures = caseResults.flatMap((item) =>
    item.raw_network_failures.map((entry) => ({ case: item.case, ...entry })),
  );
  const unmatchedRequests = caseResults.flatMap((item) =>
    item.unmatched_requests.map((entry) => ({ ...entry, case: item.case })),
  );
  const undeclaredUnmatchedRequests = caseResults.flatMap((item) =>
    item.undeclared_unmatched_requests.map((entry) => ({
      ...entry,
      case: item.case,
    })),
  );
  const declaredEndpointGaps = buildDeclaredEndpointGapsReport();
  if (failedSelectionProbes.length > 0) {
    failures.push(`selection probes failed: ${failedSelectionProbes.map((p) => p.name).join(', ')}`);
  }
  if (failedExpectedFailureProbes.length > 0) {
    failures.push(
      `expected failure probes failed: ${failedExpectedFailureProbes
        .map((p) => `${p.case} ${p.method} ${p.path}`)
        .join(', ')}`,
    );
  }
  if (undeclaredUnmatchedRequests.length > 0) {
    failures.push(
      `unmatched browser API requests: ${undeclaredUnmatchedRequests.length}`,
    );
  }
  if (cspViolations.length > 0) {
    failures.push(`CSP violations: ${cspViolations.length}`);
  }
  if (consoleCspErrors.length > 0) {
    failures.push(`CSP console errors: ${consoleCspErrors.length}`);
  }
  if (pageErrors.length > 0) {
    failures.push(`browser page errors: ${pageErrors.length}`);
  }
  if (networkFailures.length > 0) {
    failures.push(`network request failures: ${networkFailures.length}`);
  }
  const allPassed =
    failures.length === 0 &&
    failedCases === 0 &&
    caseResults.length === contract.cases.length &&
    contract.cases.length === 12 &&
    selectionProbes.every((probe) => probe.passed) &&
    allExpectedFailureProbes.every((probe) => probe.passed) &&
    allBrowserCounts.undeclared_misses === 0 &&
    cspViolations.length === 0 &&
    consoleCspErrors.length === 0 &&
    pageErrors.length === 0 &&
    networkFailures.length === 0 &&
    expectedNavigationAborts.length === 0 &&
    rawNetworkFailures.length === 0;

  const binding = buildContractBinding(contract);
  const report = {
    schema_version: 1,
    generated_at: nowIso(),
    started_at: startedAt,
    test: 'test:fixture',
    status: allPassed ? 'pass' : 'fail',
    contract_version: contract.contract_version,
    artifact_name: contract.artifact_name,
    openapi_sha256: contract.openapi_sha256,
    openapi_source: contract.manifest.openapi_source,
    openapi_relative_path: contract.openapi_relative_path,
    head_sha: contract.head_sha,
    generator_version: contract.generator_version,
    fixture_sha256: contract.fixture_sha256,
    manifest_sha256: contract.manifest_sha256,
    sha256sums_sha256: contract.sha256sums_sha256,
    contract: binding,
    manifest_binding: binding,
    sha256sums: {
      status: contract.status === 'pass' ? 'pass' : 'fail',
      verified: contract.status === 'pass',
      file: path.join(contract.artifact_dir, 'SHA256SUMS'),
      entries: contract.sha256sums_entries,
      total_artifact_files: contract.total_artifact_files,
      sha256: contract.sha256sums_sha256,
      manifest_sha256: contract.manifest_sha256,
      fixture_sha256: contract.fixture_sha256,
      declared_null_fields_checked: contract.declared_null_fields_checked,
    },
    selection: {
      header: contract.selection.header,
      query: contract.selection.query,
      default: contract.selection.default,
      representative_url: contract.selection.representative_url,
      fixture_file: contract.selection.fixture_file,
      probes_total: selectionProbes.length,
      probes_passed: selectionProbes.filter((probe) => probe.passed).length,
      probes_failed: failedSelectionProbes.length,
      probes: selectionProbes,
      invalid_selection_rejections: selectionProbeLog.filter(
        (entry) => entry.probe === 'selection-invalid',
      ),
    },
    policy: contract.policy,
    cases: caseResults,
    expected_failure_probes: allExpectedFailureProbes,
    declared_endpoint_gaps: declaredEndpointGaps,
    requests: {
      hits: allBrowserCounts.hits,
      misses: allBrowserCounts.misses,
      total: allBrowserCounts.total,
      unmatched: unmatchedRequests,
      undeclared_unmatched: undeclaredUnmatchedRequests,
      declared_endpoint_gaps: declaredEndpointGaps.total,
    },
    request_hits: allBrowserCounts.hits,
    request_misses: allBrowserCounts.misses,
    unmatched_requests: unmatchedRequests,
    undeclared_unmatched_requests: undeclaredUnmatchedRequests,
    csp: {
      violations: cspViolations,
      violation_count: cspViolations.length,
      console_csp_errors: consoleCspErrors,
      console_csp_error_count: consoleCspErrors.length,
      page_errors: pageErrors,
      page_error_count: pageErrors.length,
      network_failures: networkFailures,
      network_failure_count: networkFailures.length,
      expected_navigation_aborts: expectedNavigationAborts,
      expected_navigation_abort_count: expectedNavigationAborts.length,
      raw_network_failures: rawNetworkFailures,
      raw_network_failure_count: rawNetworkFailures.length,
    },
    summary: {
      total_cases: caseResults.length,
      passed_cases: passedCases,
      failed_cases: failedCases,
      all_passed: allPassed,
      assertions_total: allAssertions.length,
      assertions_passed: allAssertions.filter((item) => item.passed).length,
      assertions_failed: allAssertions.filter((item) => !item.passed).length,
      expected_failure_probes_total: allExpectedFailureProbes.length,
      expected_failure_probes_passed: allExpectedFailureProbes.filter(
        (probe) => probe.passed,
      ).length,
      selection_probes_total: selectionProbes.length,
      selection_probes_passed: selectionProbes.filter((probe) => probe.passed)
        .length,
      request_hits: allBrowserCounts.hits,
      request_misses: allBrowserCounts.misses,
      unmatched_requests: unmatchedRequests.length,
      undeclared_unmatched_requests: undeclaredUnmatchedRequests.length,
      declared_endpoint_gaps: declaredEndpointGaps.total,
      csp_violations: cspViolations.length,
      console_csp_errors: consoleCspErrors.length,
      page_errors: pageErrors.length,
      network_failures: networkFailures.length,
      expected_navigation_aborts: expectedNavigationAborts.length,
      raw_network_failures: rawNetworkFailures.length,
      sha256sums_status: contract.status === 'pass' ? 'pass' : 'fail',
    },
    failures,
  };
  return report;
}

function writeReport(report) {
  try {
    writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`);
    return true;
  } catch (error) {
    console.error(
      `failed to write ${REPORT_PATH}: ${error instanceof Error ? error.message : String(error)}`,
    );
    return false;
  }
}

async function main() {
  let contract = null;
  let report;
  try {
    contract = verifyFixtureContract();
    report = await runFixtureBrowser(contract);
  } catch (error) {
    const message = error instanceof Error ? error.stack ?? error.message : String(error);
    const binding = contract === null ? null : buildContractBinding(contract);
    report = {
      schema_version: 1,
      generated_at: nowIso(),
      test: 'test:fixture',
      status: 'fail',
      contract_version: contract?.contract_version ?? null,
      artifact_name: contract?.artifact_name ?? null,
      openapi_sha256: contract?.openapi_sha256 ?? null,
      openapi_source: contract?.manifest?.openapi_source ?? null,
      head_sha: contract?.head_sha ?? null,
      generator_version: contract?.generator_version ?? null,
      fixture_sha256: contract?.fixture_sha256 ?? null,
      manifest_sha256: contract?.manifest_sha256 ?? null,
      sha256sums_sha256: contract?.sha256sums_sha256 ?? null,
      contract: binding,
      manifest_binding: binding,
      sha256sums: contract
        ? {
            status: contract.status,
            verified: contract.status === 'pass',
            entries: contract.sha256sums_entries,
            total_artifact_files: contract.total_artifact_files,
            sha256: contract.sha256sums_sha256,
          }
        : { status: 'fail', verified: false, entries: 0 },
      selection: contract
        ? {
            header: contract.selection.header,
            query: contract.selection.query,
            default: contract.selection.default,
            representative_url: contract.selection.representative_url,
            fixture_file: contract.selection.fixture_file,
            probes_total: 0,
            probes_passed: 0,
            probes_failed: 0,
            probes: [],
          }
        : null,
      cases: [],
      expected_failure_probes: [],
      declared_endpoint_gaps: buildDeclaredEndpointGapsReport(),
      requests: {
        hits: 0,
        misses: 0,
        total: 0,
        unmatched: [],
        undeclared_unmatched: [],
        declared_endpoint_gaps: 0,
      },
      request_hits: 0,
      request_misses: 0,
      unmatched_requests: [],
      undeclared_unmatched_requests: [],
      csp: {
        violations: [],
        violation_count: 0,
        console_csp_errors: [],
        console_csp_error_count: 0,
        page_errors: [],
        page_error_count: 0,
        network_failures: [],
        network_failure_count: 0,
        expected_navigation_aborts: [],
        expected_navigation_abort_count: 0,
        raw_network_failures: [],
        raw_network_failure_count: 0,
      },
      summary: {
        total_cases: 0,
        passed_cases: 0,
        failed_cases: 0,
        all_passed: false,
        assertions_total: 0,
        assertions_passed: 0,
        assertions_failed: 0,
        expected_failure_probes_total: 0,
        expected_failure_probes_passed: 0,
        selection_probes_total: 0,
        selection_probes_passed: 0,
        request_hits: 0,
        request_misses: 0,
        unmatched_requests: 0,
        undeclared_unmatched_requests: 0,
        declared_endpoint_gaps: 0,
        csp_violations: 0,
        console_csp_errors: 0,
        page_errors: 0,
        network_failures: 0,
        expected_navigation_aborts: 0,
        raw_network_failures: 0,
        sha256sums_status: 'fail',
      },
      failures: [message],
    };
  }
  const written = writeReport(report);
  const summary = report.summary;
  console.log(
    `fixture contract: status=${report.status} cases=${summary.passed_cases}/${summary.total_cases} assertions=${summary.assertions_passed}/${summary.assertions_total} hits=${summary.request_hits} misses=${summary.request_misses} unmatched=${summary.unmatched_requests} undeclared_unmatched=${summary.undeclared_unmatched_requests} declared_endpoint_gaps=${summary.declared_endpoint_gaps} csp_violations=${summary.csp_violations} page_errors=${summary.page_errors} network_failures=${summary.network_failures} expected_navigation_aborts=${summary.expected_navigation_aborts} raw_network_failures=${summary.raw_network_failures} expected_failure_probes=${summary.expected_failure_probes_passed}/${summary.expected_failure_probes_total} selection_probes=${summary.selection_probes_passed}/${summary.selection_probes_total}`,
  );
  console.log(`report: ${REPORT_PATH}`);
  if (report.failures.length > 0) {
    for (const failure of report.failures) {
      console.error(`FAIL: ${failure}`);
    }
  }
  if (!written || report.status !== 'pass' || !summary.all_passed) {
    process.exitCode = 1;
  }
}

if (import.meta.filename === process.argv[1]) {
  await main();
}
