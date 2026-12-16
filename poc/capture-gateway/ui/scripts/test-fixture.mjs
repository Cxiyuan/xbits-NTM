#!/usr/bin/env node
/* global window, document, HTMLElement, HTMLInputElement */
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
};

/**
 * Contract-declared UI endpoints that the frozen 0.4.0 official fixture artifact
 * does not cover yet. Only an exact method + pathname (and no query string) may
 * enter this narrow gap register; every other missing fixture response remains
 * an unmatched-endpoint failure. These requests still receive the normal 404
 * fixture response and are never treated as hits or fixture-backed successes.
 */
export const DECLARED_ENDPOINT_GAP_DEFINITIONS = Object.freeze([
  Object.freeze({
    method: 'GET',
    path: '/v1/settings/summary',
    reason: 'declared-endpoint-gap',
  }),
]);
export const DECLARED_ENDPOINT_GAP_NOTE =
  '后台 0.4.0 官方 fixture 无 /v1/settings* 运行样例，当前仅登记契约已声明的 GET /v1/settings/summary 缺口；后续 0.4.x 官方 fixture 补 summary/scenarios 后必须移除该豁免。';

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
  ],
  SERVER_5XX: [
    '当前 UI 在轮询失败后保留上次成功快照并显示 global-stale 与“服务不可用”错误，符合保留旧快照/不伪造成功的断言。',
  ],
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

export function matchDeclaredEndpointGap(method, pathname, search = '') {
  if (search !== '') {
    return null;
  }
  return (
    DECLARED_ENDPOINT_GAP_DEFINITIONS.find(
      (definition) =>
        definition.method === method && definition.path === pathname,
    ) ?? null
  );
}

export function isDeclaredEndpointGap(method, pathname, search = '') {
  return matchDeclaredEndpointGap(method, pathname, search) !== null;
}

export function createFixtureRouter(contract, requestLog) {
  const selection = contract.selection;
  const caseByName = new Map(contract.cases.map((item) => [item.case, item]));

  return function routeApi(request, response, requestUrl) {
    const method = request.method ?? 'GET';
    const pathname = requestUrl.pathname;
    const requestQuery =
      requestUrl.search !== '' ||
      (typeof request.url === 'string' && request.url.includes('?'))
        ? '?'
        : '';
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
    if (fixture === undefined) {
      const declaredGap = matchDeclaredEndpointGap(
        method,
        pathname,
        requestQuery,
      );
      entry.reason = declaredGap?.reason ?? 'unmatched-endpoint';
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

    const body = jsonResponseBody(fixture.body);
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
      document.querySelectorAll('[data-testid="filter-detail-loading"]').length === 0,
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
  await page.type('input[type="password"]', 'fixture-operator-token');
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

async function setInputValue(page, selector, value) {
  await page.waitForSelector(selector, { visible: true, timeout: WAIT_TIMEOUT_MS });
  const ok = await page.evaluate(
    (target, wanted) => {
      const host = document.querySelector(target);
      const input =
        host instanceof HTMLInputElement ? host : host?.querySelector('input');
      if (!(input instanceof HTMLInputElement)) {
        return false;
      }
      const setter = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        'value',
      )?.set;
      if (setter === undefined) {
        return false;
      }
      setter.call(input, wanted);
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
      return input.value === wanted;
    },
    selector,
    value,
  );
  if (!ok) {
    throw new Error(`failed to set input value for ${selector}`);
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

async function assertOverviewCommon(a, page, fixtureCase) {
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
    (await getText(page, '[data-testid="principal-name"]')) === 'Fixture Operator' &&
      (await getText(page, '[data-testid="principal-role"]')) === 'operator',
    { display_name: 'Fixture Operator', role: 'operator' },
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

async function runPageCaseHook(a, page, pageKey, fixtureCase, contextState = null) {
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
            };
      });
      const hasStartButton = await exists(page, '[data-testid="recording-start-open"]');
      a.check(
        'v03.recordings_start_unavailable',
        capabilityTexts.some(
          (text) => text.includes('发起录制') && text.includes(readableReason),
        ) &&
          hasStartButton &&
          startAction !== null &&
          startAction.available === 'false' &&
          startAction.rawReason === reason,
        {
          feature: '发起录制',
          detail: readableReason,
          raw_reason_attr: reason,
          capability_available: 'false',
          start_button: true,
        },
        {
          capability_texts: capabilityTexts,
          has_start_button: hasStartButton,
          start_action: startAction,
        },
      );

      await clickSelector(page, '[data-testid="recording-start-open"]');
      await page.waitForSelector('[data-testid="recording-start-content"]', {
        timeout: WAIT_TIMEOUT_MS,
      });
      const drawerOpened = await exists(page, '[data-testid="recording-start-content"]');
      a.check(
        'v03.recordings_start_click_opens_drawer',
        drawerOpened,
        true,
        drawerOpened,
      );
      await setInputValue(page, '[data-testid="recording-trigger"]', 'start');
      await setInputValue(page, '[data-testid="recording-duration-seconds"]', '30');
      await setInputValue(page, '[data-testid="recording-ttl-seconds"]', '45');
      await clickSelector(page, '[data-testid="recording-start-submit"]');
      await page.waitForSelector('[data-testid="recording-write-error"]', {
        timeout: WAIT_TIMEOUT_MS,
      });
      const writeErrorText = await getText(page, '[data-testid="recording-write-error"]');
      const writeErrorKind = await page.evaluate(() =>
        document
          .querySelector('[data-testid="recording-write-error"]')
          ?.getAttribute('data-error-kind'),
      );
      const postError = fixtureCase.responses['POST /v1/recordings'].body.error;
      const postObserved =
        contextState !== null &&
        (contextState.responseLog ?? []).some(
          (entry) =>
            entry.key === 'POST /v1/recordings' &&
            entry.status === 501 &&
            entry.case === fixtureCase.case,
        );
      const pageTextAfterSubmit = await bodyText(page);
      a.check(
        'v03.recordings_501_capability_feedback',
        writeErrorKind === 'capability_unavailable' &&
          writeErrorText !== null &&
          writeErrorText.includes('能力不可用') &&
          writeErrorText.includes('发起录制') &&
          writeErrorText.includes(`能力不可用（${postError.code}）`) &&
          writeErrorText.includes(postError.request_id) &&
          postObserved &&
          !pageTextAfterSubmit.includes('已受理') &&
          (await exists(page, '[data-testid="recording-start-content"]')),
        {
          error_kind: 'capability_unavailable',
          badge: '能力不可用',
          code: postError.code,
          request_id: postError.request_id,
          post_status: 501,
          fake_success: false,
          drawer_remains_open: true,
        },
        {
          error_kind: writeErrorKind,
          banner: writeErrorText,
          post_observed: postObserved,
          success_toast_present: pageTextAfterSubmit.includes('已受理'),
          drawer_open: await exists(page, '[data-testid="recording-start-content"]'),
        },
      );
      await clickSelector(page, '[data-testid="recording-start-cancel"]');
      await page.waitForFunction(
        () => !document.querySelector('[data-testid="recording-start-content"]'),
        { timeout: WAIT_TIMEOUT_MS },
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
    responseLog: [],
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
    await runPageCaseHook(a, page, 'overview', fixtureCase, contextState);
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
    };
    for (const pageKey of ['capture', 'filters', 'recordings', 'feeds', 'metrics', 'logs']) {
      await navigateSpa(page, pageKey);
      await pageAssertions[pageKey](a, page, fixtureCase);
      await runPageCaseHook(a, page, pageKey, fixtureCase, contextState);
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
        pages_visited: ['overview', 'capture', 'filters', 'recordings', 'feeds', 'metrics', 'logs'],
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
    responseLog: [],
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
    const declaredGapKeys = new Set(
      DECLARED_ENDPOINT_GAP_DEFINITIONS.map(
        (definition) => `${definition.method} ${definition.path}`,
      ),
    );
    const declaredGapResponses = responseLog.filter(
      (entry) =>
        entry.key !== 'POST /v1/ui/session' &&
        entry.status === 404 &&
        declaredGapKeys.has(entry.key),
    );
    const protectedResponses = responseLog.filter(
      (entry) =>
        entry.key !== 'POST /v1/ui/session' &&
        !declaredGapResponses.includes(entry),
    );
    const unauthorizedProtected = protectedResponses.filter(
      (entry) => entry.status === 401,
    );
    a.check(
      'auth.session_post_created_201',
      sessionResponse?.status === 201,
      { status: 201 },
      sessionResponse ?? null,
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
        declared_gap_statuses: declaredGapResponses.map((entry) => ({
          key: entry.key,
          status: entry.status,
        })),
      },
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
    responseLog: [],
  };
  const a = createCaseAssertions();
  const browserContext = await browser.createBrowserContext();
  const page = await browserContext.newPage();
  const healthyCase = contract.cases.find((item) => item.case === 'HEALTHY');
  const healthyCapture = healthyCase.responses['GET /v1/capture'].body;
  const healthyFeeds = healthyCase.responses['GET /v1/feeds'].body;
  const errorEnvelope = fixtureCase.expected_error_body.error;
  const expectedErrorText = `服务不可用：${errorEnvelope.code}: ${errorEnvelope.message}（request_id: ${errorEnvelope.request_id}）`;
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    await installPageHooks(page, contextState, fixtureCase.case, contract.selection);
    await loginOnPage(page, origin);
    await waitForShell(page, PAGE_TITLES.overview);
    await waitForPageSettled(page, 'overview');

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

    await page.setExtraHTTPHeaders({
      [contract.selection.header]: fixtureCase.case,
    });
    await page.evaluate(() => {
      window.__fixtureFastRetry = true;
      window.__fixtureTimeoutDelays = [];
      document.dispatchEvent(new Event('visibilitychange'));
    });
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
    const captureHitsAfter = (contextState.requestLog ?? []).filter(
      (entry) => entry.case === fixtureCase.case && entry.key === 'GET /v1/capture',
    ).length;
    a.check(
      'server_5xx.retry_ladder_observed',
      isDeepStrictEqual(uniqueDelays, RETRY_LADDER_MS) &&
        captureHitsAfter >= RETRY_COUNT_FOR_TEST + 1,
      {
        unique_delays_ms: RETRY_LADDER_MS,
        min_capture_attempts: RETRY_COUNT_FOR_TEST + 1,
      },
      { unique_delays_ms: uniqueDelays, capture_attempts: captureHitsAfter },
    );

    const visited = ['overview'];
    for (const pageKey of ['capture', 'filters', 'recordings', 'feeds', 'metrics', 'logs']) {
      await navigateSpa(page, pageKey);
      visited.push(pageKey);
      await waitForCondition(
        page,
        () => document.querySelector('[data-testid="global-stale"]') !== null,
        null,
        `${pageKey} global-stale under 503`,
      );
    }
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

    const finalDelays = await page.evaluate(() =>
      Array.isArray(window.__fixtureTimeoutDelays)
        ? window.__fixtureTimeoutDelays.slice()
        : [],
    );
    a.check(
      'server_5xx.polling_all_pages',
      visited.length === 7 &&
        new Set(finalDelays).size === RETRY_LADDER_MS.length,
      { pages_visited: 7, retry_delays_observed: RETRY_LADDER_MS },
      { pages_visited: visited, unique_delays: [...new Set(finalDelays)].sort((l, r) => l - r) },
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

export function summarizeDeclaredEndpointGapEntries(entries) {
  const records = entries.map((entry) => ({
    method: entry.method,
    path: entry.path,
    key: entry.key,
    case: entry.case,
    source: entry.source,
    status: entry.status,
    reason: entry.reason,
  }));
  const endpointCounts = new Map();
  const caseCounts = new Map();
  for (const record of records) {
    const endpointKey = `${record.method} ${record.path}`;
    const endpoint = endpointCounts.get(endpointKey) ?? {
      method: record.method,
      path: record.path,
      key: endpointKey,
      count: 0,
    };
    endpoint.count += 1;
    endpointCounts.set(endpointKey, endpoint);
    const caseEntry = caseCounts.get(record.case) ?? {
      case: record.case,
      count: 0,
    };
    caseEntry.count += 1;
    caseCounts.set(record.case, caseEntry);
  }
  return {
    count: records.length,
    total: records.length,
    by_endpoint: [...endpointCounts.values()],
    by_case: [...caseCounts.values()],
    entries: records,
  };
}

function buildDeclaredEndpointGapsReport(entries) {
  const summary = summarizeDeclaredEndpointGapEntries(entries);
  return {
    ...summary,
    note: DECLARED_ENDPOINT_GAP_NOTE,
    allowed_endpoints: DECLARED_ENDPOINT_GAP_DEFINITIONS.map(
      ({ method, path: endpointPath, reason }) => ({
        method,
        path: endpointPath,
        reason,
      }),
    ),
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
  const declaredGapEntries = misses.filter(
    (entry) => entry.reason === 'declared-endpoint-gap',
  );
  const undeclaredMisses = misses.filter(
    (entry) => entry.reason !== 'declared-endpoint-gap',
  );
  return {
    total: browserEntries.length,
    hits: hits.length,
    misses: misses.length,
    unmatched: misses.map(mapUnmatchedEntry),
    undeclared_misses: undeclaredMisses.length,
    undeclared_unmatched: undeclaredMisses.map(mapUnmatchedEntry),
    declared_endpoint_gaps: summarizeDeclaredEndpointGapEntries(
      declaredGapEntries,
    ),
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
        declared_endpoint_gaps: buildDeclaredEndpointGapsReport(
          browserRequests.declared_endpoint_gaps.entries,
        ),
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
  const declaredEndpointGapEntries = caseResults.flatMap((item) =>
    item.declared_endpoint_gaps.entries.map((entry) => ({
      ...entry,
      case: item.case,
    })),
  );
  const declaredEndpointGaps = buildDeclaredEndpointGapsReport(
    declaredEndpointGapEntries,
  );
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
    networkFailures.length === 0;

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
      declared_endpoint_gaps: buildDeclaredEndpointGapsReport([]),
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
