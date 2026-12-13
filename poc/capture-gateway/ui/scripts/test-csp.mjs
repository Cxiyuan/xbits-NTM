#!/usr/bin/env node
/* global window, document, getComputedStyle, location, HTMLElement */
/**
 * Verify the built UI under the production CSP.
 *
 * The capture gateway will serve /ui/ with:
 *   default-src 'none'; script-src 'self'; style-src 'self';
 *   style-src-attr 'none'; img-src 'self' data:; font-src 'self';
 *   connect-src 'self'
 *
 * This test serves dist/ from a 127.0.0.1-only static server with exactly that
 * header, drives the real production bundle with puppeteer-core against the
 * runner-installed Chrome, and asserts:
 *   - zero CSP violations, judged only by the event count and by each
 *     `directive` / `blockedURI` pair against an allowlist that is currently
 *     empty. The event's optional `sample` is written to `ui-csp-report.json`
 *     for humans but never asserted on (browsers may omit it),
 *   - zero <style> elements (all styles come from <link rel=stylesheet>),
 *   - Ant Design button styles are actually applied (computed values, not
 *     browser defaults),
 *   - Modal/Select/DatePicker are located by ARIA role (`[role="dialog"]`,
 *     `[role="listbox"]`) with a documented geometric fallback for DatePicker;
 *     application code never depends on `.ant-*`, and the test does not either,
 *   - those overlays open with real, in-viewport, trigger-anchored geometry
 *     and stay style-free,
 *   - CSSOM style writes are allowed while string style-attribute writes are
 *     blocked by `style-src-attr 'none'` (positive and negative directions).
 */
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import puppeteer from 'puppeteer-core';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const PROBE_DIST_DIR = path.join(UI_ROOT, 'dist-csp');
const PROBE_CONFIG = path.join(UI_ROOT, 'vite.csp-probe.config.ts');
const CHROME_BIN = process.env.CHROME_BIN ?? '/usr/bin/google-chrome';
const SIZE_LIMIT_BYTES = 3_145_728;
const VIEWPORT_WIDTH = 1280;
const VIEWPORT_HEIGHT = 800;
const RECT_TOLERANCE = 8;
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

const SESSION_PAYLOAD = {
  csrf_token: 'csp-test-csrf-token-0123456789abcdef',
  principal: { id: 'operator-csp', display_name: 'CSP Operator', role: 'operator' },
  idle_expires_at: '2026-12-13T18:30:00Z',
  absolute_expires_at: '2026-12-13T22:00:00Z',
};

const failures = [];

/**
 * Nothing is allowed to violate the policy: `style-src-attr 'none'`,
 * `worker-src 'none'`, `default-src 'none'` etc. are the contract. Keep the
 * list explicit so a future intentional exception has to name both its
 * directive and blocked URI instead of loosening the count check.
 *
 * Pass/fail uses only the event count and this list. `sample` is not part of
 * the judgement because browsers may omit it; see `ui-csp-report.json`.
 */
const ALLOWED_VIOLATIONS = [];

const cspReport = {
  generated_at: null,
  policy: CSP,
  viewport: { width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT },
  pages: {},
  overlays: [],
  style_attr_probe: null,
  failures,
};

function unexpectedViolations(violations) {
  return violations.filter((violation) => {
    const directive = violation.effectiveDirective ?? violation.violatedDirective ?? '';
    const blockedURI = violation.blockedURI ?? '';
    return !ALLOWED_VIOLATIONS.some(
      (allowed) =>
        allowed.directive.test(directive) && allowed.blockedURI.test(blockedURI),
    );
  });
}

function assertNoViolations(label, violations) {
  const unexpected = unexpectedViolations(violations);
  if (unexpected.length > 0) {
    fail(
      `${label}: ${unexpected.length} unexpected CSP violation(s): ` +
        JSON.stringify(unexpected, null, 2),
    );
  } else {
    pass(`${label}: zero CSP violations`);
  }
}

async function writeCspReport() {
  cspReport.generated_at = new Date().toISOString();
  cspReport.failures = failures.slice();
  // Evidence path: dist/ui-csp-report.json, uploaded with ui-size-report.json.
  const reportPath = path.join(DIST_DIR, 'ui-csp-report.json');
  await writeFile(reportPath, `${JSON.stringify(cspReport, null, 2)}\n`, 'utf8');
  console.log(`test:csp: wrote ${reportPath}`);
}

function fail(message) {
  failures.push(message);
  console.error(`test:csp: FAIL ${message}`);
}

function pass(message) {
  console.log(`test:csp: PASS ${message}`);
}

/**
 * Attribute a runtime <style> element to the AntD component that inserted it.
 * The overlay probe is the only place these are expected; naming the owner
 * keeps the failure actionable without changing AntD or the CSP.
 */
function describeRuntimeStyle(styleElement) {
  if (/html\s+body\s*\{[^}]*overflow/.test(styleElement)) {
    return 'AntD Modal scroll lock (html/body overflow)';
  }
  return 'unknown runtime stylesheet';
}

function send(response, status, body, contentType) {
  response.writeHead(status, {
    'Content-Type': contentType,
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  response.end(body);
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

async function startServer(distDir) {
  const server = createServer(async (request, response) => {
    const requestUrl = new URL(request.url ?? '/', 'http://127.0.0.1');
    if (process.env.CSP_DEBUG === '1') {
      console.log(`test:csp: request ${request.method} ${requestUrl.pathname}`);
    }
    if (request.method === 'POST' && requestUrl.pathname === '/v1/ui/session') {
      send(response, 200, JSON.stringify(SESSION_PAYLOAD), 'application/json; charset=utf-8');
      return;
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      send(response, 405, 'method not allowed', 'text/plain; charset=utf-8');
      return;
    }

    if (request.method === 'GET' && requestUrl.pathname === '/') {
      response.writeHead(302, {
        Location: '/ui/',
        'Content-Security-Policy': CSP,
        'Cache-Control': 'no-store',
      });
      response.end();
      return;
    }

    let filePath = resolveDistPath(distDir, decodeURIComponent(requestUrl.pathname));
    if (filePath === null) {
      send(response, 403, 'forbidden', 'text/plain; charset=utf-8');
      return;
    }
    const info = await stat(filePath).catch(() => null);
    if (info === null || !info.isFile()) {
      // SPA fallback for client-side routes such as /ui/login and /ui/capture.
      if (path.extname(requestUrl.pathname) === '') {
        filePath = path.join(distDir, 'index.html');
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
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  return { server, origin: `http://127.0.0.1:${address.port}` };
}

async function readCspState(page) {
  return page.evaluate(() => {
    const violations = Array.isArray(window.__cspViolations) ? window.__cspViolations : [];
    // cssinjs style tags carry data-rc-order / data-css-hash / data-token-hash;
    // include those attributes so a failure proves they were counted too.
    const styleElements = [...document.querySelectorAll('style')].map((element) => {
      const attributes = ['data-rc-order', 'data-css-hash', 'data-token-hash']
        .map((name) => `${name}=${element.getAttribute(name) ?? ''}`)
        .join(',');
      return `${attributes} :: ${(element.textContent ?? '').slice(0, 100)}`;
    });
    const stylesheetLinks = [...document.querySelectorAll('link[rel="stylesheet"]')].map(
      (element) => element.getAttribute('href'),
    );
    const button =
      document.querySelector('button[type="submit"]') ?? document.querySelector('button');
    const buttonStyle =
      button === null
        ? null
        : (() => {
            const computed = getComputedStyle(button);
            return {
              backgroundColor: computed.backgroundColor,
              borderTopWidth: computed.borderTopWidth,
              borderTopStyle: computed.borderTopStyle,
              borderTopLeftRadius: computed.borderTopLeftRadius,
              color: computed.color,
            };
          })();
    return {
      violations,
      styleElements,
      stylesheetLinks,
      styleSheetCount: document.styleSheets.length,
      bodyOverflowY: getComputedStyle(document.body).overflowY,
      buttonClass: button?.className ?? null,
      buttonStyle,
    };
  });
}

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function rectSummary(rect) {
  return (
    `left=${rect.left.toFixed(1)}, top=${rect.top.toFixed(1)}, ` +
    `right=${rect.right.toFixed(1)}, bottom=${rect.bottom.toFixed(1)}, ` +
    `width=${rect.width.toFixed(1)}, height=${rect.height.toFixed(1)}`
  );
}

function describeOverlay(name, info) {
  if (info === null) {
    return `${name}: not mounted`;
  }
  return (
    `${name}: rect(${rectSummary(info.rect)}), position=${info.position}, ` +
    `display=${info.display}, visibility=${info.visibility}, opacity=${info.opacity}`
  );
}

function overlayIsVisible(info) {
  return (
    info !== null &&
    info.rect.width > 0 &&
    info.rect.height > 0 &&
    info.display !== 'none' &&
    info.visibility !== 'hidden' &&
    Number(info.opacity) > 0
  );
}

function assertOverlayVisible(name, info) {
  if (!overlayIsVisible(info)) {
    fail(`${describeOverlay(name, info)} — expected a visible, nonzero box`);
    return false;
  }
  pass(`${name} is visible: ${describeOverlay(name, info)}`);
  return true;
}

function assertOverlayInViewport(name, info) {
  const { rect } = info;
  const overflow = {
    left: -RECT_TOLERANCE - rect.left,
    top: -RECT_TOLERANCE - rect.top,
    right: rect.right - (VIEWPORT_WIDTH + RECT_TOLERANCE),
    bottom: rect.bottom - (VIEWPORT_HEIGHT + RECT_TOLERANCE),
  };
  const outside = Object.entries(overflow).filter(([, amount]) => amount > 0);
  if (outside.length > 0) {
    fail(
      `${name} leaves the ${VIEWPORT_WIDTH}x${VIEWPORT_HEIGHT} viewport ` +
        `(tolerance ${RECT_TOLERANCE}px): ` +
        outside.map(([edge, amount]) => `${edge} by ${amount.toFixed(1)}px`).join(', ') +
        `; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(
      `${name} is fully inside the ${VIEWPORT_WIDTH}x${VIEWPORT_HEIGHT} viewport ` +
        `(tolerance ${RECT_TOLERANCE}px)`,
    );
  }
}

function edgeDistance(a, b) {
  const dx = Math.max(0, Math.max(a.left - b.right, b.left - a.right));
  const dy = Math.max(0, Math.max(a.top - b.bottom, b.top - a.bottom));
  return Math.hypot(dx, dy);
}

function recordOverlayReport(component, info, triggerInfo, state, locator) {
  cspReport.overlays.push({
    component,
    locator: locator ?? null,
    mounted: info !== null,
    rect:
      info === null
        ? null
        : {
            x: Number(info.rect.left.toFixed(2)),
            y: Number(info.rect.top.toFixed(2)),
            width: Number(info.rect.width.toFixed(2)),
            height: Number(info.rect.height.toFixed(2)),
          },
    position: info?.position ?? null,
    trigger_distance_px:
      info === null || triggerInfo === null
        ? null
        : Number(edgeDistance(info.rect, triggerInfo.rect).toFixed(2)),
    style_count: state?.styleElements.length ?? null,
    violations: state?.violations.length ?? null,
  });
}

function assertOverlayNearTrigger(name, info, triggerInfo) {
  const drop = info.rect;
  const trigger = triggerInfo.rect;
  const gap = Math.min(
    Math.abs(drop.top - trigger.bottom),
    Math.abs(trigger.top - drop.bottom),
  );
  if (gap > RECT_TOLERANCE) {
    fail(
      `${name} is not anchored to its trigger: gap=${gap.toFixed(1)}px > ` +
        `${RECT_TOLERANCE}px; ${describeOverlay(name, info)}; ` +
        `trigger rect(${rectSummary(trigger)})`,
    );
  } else {
    pass(`${name} is anchored to its trigger: gap=${gap.toFixed(1)}px`);
  }
}

function assertOverlayPosition(name, info, allowed) {
  if (!allowed.includes(info.position)) {
    fail(
      `${name} computed position is ${info.position}, expected one of ` +
        `${allowed.join('/')}; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(`${name} computed position is ${info.position}`);
  }
}

/**
 * The contract only requires the dialog itself to be positioned (non-static).
 * The fixed positioning layer belongs to the wrapper element (the dialog's
 * parent, e.g. AntD's modal wrapper or Arco's modal wrapper); asserting `fixed`/`absolute` on the
 * dialog would fail a correct implementation and misjudge the component.
 */
function assertOverlayPositionNotStatic(name, info) {
  if (info.position === 'static' || info.position === '') {
    fail(
      `${name} computed position is ${info.position || '(empty)'}, expected ` +
        `non-static; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(`${name} computed position is ${info.position} (non-static)`);
  }
}

async function readOverlay(page, selector) {
  return page.evaluate((target) => {
    const element = document.querySelector(target);
    if (element === null) {
      return null;
    }
    const rect = element.getBoundingClientRect();
    const computed = getComputedStyle(element);
    return {
      rect: {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
        width: rect.width,
        height: rect.height,
      },
      position: computed.position,
      display: computed.display,
      visibility: computed.visibility,
      opacity: computed.opacity,
    };
  }, selector);
}

/**
 * Locate the Select popup through its ARIA listbox, never through `.ant-*`.
 * rc-select renders the accessible `[role="listbox"]` as a zero-sized mirror
 * next to the visual list, so walk up to the first visible, positioned
 * ancestor: that is the real dropdown panel whose geometry matters.
 */
async function readSelectPopup(page) {
  return page.evaluate(() => {
    const listbox = document.querySelector('[role="listbox"]');
    if (listbox === null) {
      return null;
    }
    const describe = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    let node = listbox;
    while (node !== null && node !== document.body) {
      const rect = node.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && getComputedStyle(node).position !== 'static') {
        window.__cspSelectPopup = node;
        return {
          ...describe(node),
          strategy: 'aria: [role="listbox"] positioned ancestor',
        };
      }
      node = node.parentElement;
    }
    const fallback = listbox.parentElement;
    window.__cspSelectPopup = fallback;
    return fallback === null
      ? null
      : { ...describe(fallback), strategy: 'aria: [role="listbox"] nearest ancestor' };
  });
}

/**
 * DatePicker has no visible ARIA dialog/panel role in antd 6.7.3, so fall back
 * to the documented geometric locator: after the click, take the outermost
 * newly inserted visible element that is within 8px of the input control and
 * has a nonzero area. If a visible `[role="dialog"]` appears, prefer it.
 */
async function prepareDatePickerSearch(page) {
  await page.evaluate(() => {
    window.__cspPickerBaseline = new Set(document.querySelectorAll('body *'));
  });
}

async function readDatePickerPanel(page, triggerSelector) {
  return page.evaluate((selector) => {
    const describe = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    const isVisible = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return (
        rect.width > 0 &&
        rect.height > 0 &&
        computed.display !== 'none' &&
        computed.visibility !== 'hidden' &&
        Number(computed.opacity) > 0
      );
    };

    const visibleDialogs = [...document.querySelectorAll('[role="dialog"]')].filter(isVisible);
    if (visibleDialogs.length > 0) {
      window.__cspPickerPanel = visibleDialogs[0];
      return {
        ...describe(visibleDialogs[0]),
        strategy: 'aria: visible [role="dialog"]',
      };
    }

    const trigger = document.querySelector(selector);
    if (trigger === null) {
      return null;
    }
    const triggerRect = trigger.getBoundingClientRect();
    const baseline = window.__cspPickerBaseline ?? new Set();
    const candidates = [...document.querySelectorAll('body *')]
      .filter((element) => !baseline.has(element))
      .map((element) => {
        let depth = 0;
        let node = element;
        while (node !== null) {
          depth += 1;
          node = node.parentElement;
        }
        return { element, depth, ...describe(element) };
      })
      .filter(({ rect }) => rect.width > 0 && rect.height > 0)
      .map((candidate) => {
        const { rect } = candidate;
        const dx = Math.max(
          0,
          Math.max(rect.left - triggerRect.right, triggerRect.left - rect.right),
        );
        const dy = Math.max(
          0,
          Math.max(rect.top - triggerRect.bottom, triggerRect.top - rect.bottom),
        );
        return { ...candidate, distance: Math.hypot(dx, dy) };
      })
      .filter(
        ({ display, visibility, opacity, distance }) =>
          display !== 'none' &&
          visibility !== 'hidden' &&
          Number(opacity) > 0 &&
          distance <= 8,
      )
      .sort((a, b) => a.depth - b.depth || b.rect.width * b.rect.height - a.rect.width * a.rect.height);
    if (candidates.length === 0) {
      return null;
    }
    window.__cspPickerPanel = candidates[0].element;
    return {
      rect: candidates[0].rect,
      position: candidates[0].position,
      display: candidates[0].display,
      visibility: candidates[0].visibility,
      opacity: candidates[0].opacity,
      strategy: `geometry: new visible element ${candidates[0].distance.toFixed(1)}px from trigger`,
    };
  }, triggerSelector);
}

/**
 * Modal: `[role="dialog"]` is the dialog element; its parent is the fixed
 * positioning wrapper and the wrapper's sibling is the mask. No class names
 * are needed for any of the three.
 */
async function readModalParts(page) {
  return page.evaluate(() => {
    const describe = (element) => {
      if (element === null) {
        return null;
      }
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    const dialogs = [...document.querySelectorAll('[role="dialog"]')];
    const dialog =
      dialogs.find((element) => {
        const rect = element.getBoundingClientRect();
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          getComputedStyle(element).display !== 'none'
        );
      }) ??
      dialogs[0] ??
      null;
    if (dialog === null) {
      return null;
    }
    const wrapper = dialog.parentElement;
    const root = wrapper?.parentElement ?? null;
    const mask =
      root === null ? null : [...root.children].find((element) => element !== wrapper) ?? null;
    return {
      dialog: describe(dialog),
      wrapper: describe(wrapper),
      mask: describe(mask),
    };
  });
}

function recordPageState(label, state) {
  cspReport.pages[label] = {
    style_elements: state.styleElements,
    stylesheet_links: state.stylesheetLinks,
    body_overflow_y: state.bodyOverflowY,
    violations: state.violations,
  };
}

async function assertNoRuntimeStyles(page, label) {
  const state = await readCspState(page);
  recordPageState(label, state);
  if (state.styleElements.length !== 0) {
    const attributed = state.styleElements.map(
      (styleElement) => `${describeRuntimeStyle(styleElement)} :: ${styleElement}`,
    );
    fail(
      `${label}: ${state.styleElements.length} <style> element(s): ` +
        JSON.stringify(attributed, null, 2),
    );
  } else {
    pass(`${label}: zero <style> elements`);
  }
  assertNoViolations(label, state.violations);
  return state;
}

function buildOverlayProbe() {
  const viteBin = path.join(UI_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
  console.log('test:csp: building overlay probe into dist-csp/');
  execFileSync(process.execPath, [viteBin, 'build', '--config', PROBE_CONFIG], {
    cwd: UI_ROOT,
    stdio: 'inherit',
  });
}

async function installCspRecorder(page, consoleErrors, label = null) {
  if (label !== null) {
    page.on('console', (message) => {
      const text = message.text();
      if (process.env.CSP_DEBUG === '1') {
        console.log(`test:csp: [${label}] console[${message.type()}] ${text}`);
      }
      if (
        message.type() === 'error' &&
        (/content security policy/i.test(text) || /refused to/i.test(text))
      ) {
        consoleErrors.push(`[${label}] ${text}`);
      }
    });
    page.on('pageerror', (error) => {
      consoleErrors.push(`[${label}] pageerror: ${error.message}`);
      if (process.env.CSP_DEBUG === '1') {
        console.log(`test:csp: [${label}] pageerror ${error.message}`);
      }
    });
  }
  await page.evaluateOnNewDocument(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push({
        violatedDirective: event.violatedDirective,
        effectiveDirective: event.effectiveDirective,
        blockedURI: event.blockedURI,
        // Informational only: `sample` is optional and never asserted on.
        sample: event.sample,
        sourceFile: event.sourceFile,
        lineNumber: event.lineNumber,
      });
    });
  });
}

/**
 * Empirically prove both halves of `style-src-attr 'none'` on a real page:
 *  - CSSOM property writes are allowed and raise no violation,
 *  - writing the whole `style` attribute raises a style-src-attr violation and
 *    does not take effect.
 * If the negative direction does not violate, the header is not being enforced
 * and every "zero violations" assertion in this run is meaningless.
 */
async function runStyleAttrProbe(browser, origin) {
  const result = { positive: null, negative: null };
  const page = await browser.newPage();
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    await installCspRecorder(page, [], null);
    await page.goto(`${origin}/ui/login`, { waitUntil: 'networkidle0' });
    await page.waitForSelector('.login-page', { timeout: 15_000 });

    const positive = await page.evaluate(() => {
      const element = document.createElement('div');
      element.id = 'csp-style-attr-probe';
      document.body.appendChild(element);
      element.style.position = 'absolute';
      element.style.left = '13px';
      return {
        computedLeft: getComputedStyle(element).left,
        inlineStyle: element.getAttribute('style'),
      };
    });
    await sleep(200);
    const positiveViolations = await page.evaluate(() => window.__cspViolations.slice());
    result.positive = {
      computed_left: positive.computedLeft,
      inline_style: positive.inlineStyle,
      violation_triggered: positiveViolations.length > 0,
      violated_directive: positiveViolations[0]?.violatedDirective ?? null,
      violations: positiveViolations,
    };
    if (positive.computedLeft !== '13px') {
      fail(
        `style-src-attr positive probe: CSSOM write did not apply ` +
          `(computed left=${positive.computedLeft})`,
      );
    } else if (positiveViolations.length !== 0) {
      fail(
        `style-src-attr positive probe: CSSOM write raised ` +
          `${positiveViolations.length} violation(s): ` +
          JSON.stringify(positiveViolations, null, 2),
      );
    } else {
      pass(
        'style-src-attr positive probe: element.style.left=13px applied with zero violations',
      );
    }

    const negative = await page.evaluate(() => {
      const element = document.getElementById('csp-style-attr-probe');
      element.setAttribute('style', 'left: 17px');
      return {
        inlineStyle: element.getAttribute('style'),
        computedLeft: getComputedStyle(element).left,
      };
    });
    await page
      .waitForFunction(
        () => window.__cspViolations.some((violation) => /style-src-attr/.test(violation.violatedDirective)),
        { timeout: 5_000 },
      )
      .catch(() => null);
    const negativeViolations = await page.evaluate(() =>
      window.__cspViolations.filter((violation) => /style-src-attr/.test(violation.violatedDirective)),
    );
    result.negative = {
      computed_left: negative.computedLeft,
      inline_style: negative.inlineStyle,
      violation_triggered: negativeViolations.length > 0,
      violated_directive: negativeViolations[0]?.violatedDirective ?? null,
      violations: negativeViolations,
    };
    if (negativeViolations.length === 0) {
      fail(
        `style-src-attr negative probe: setAttribute('style') raised no ` +
          `style-src-attr violation (attribute=${JSON.stringify(negative.inlineStyle)}, ` +
          `computed left=${negative.computedLeft}); the CSP header is not enforced, ` +
          'so this run is invalid',
      );
    } else if (negative.computedLeft !== '13px') {
      fail(
        `style-src-attr negative probe: setAttribute('style') changed computed ` +
          `left to ${negative.computedLeft} despite ` +
          `${negativeViolations.length} style-src-attr violation(s)`,
      );
    } else {
      pass(
        'style-src-attr negative probe: setAttribute(\'style\') blocked with ' +
          `${negativeViolations.length} style-src-attr violation(s); ` +
          'computed left stays 13px',
      );
    }
  } finally {
    await page.close().catch(() => undefined);
  }
  return result;
}

async function main() {
  const distInfo = await stat(path.join(DIST_DIR, 'index.html')).catch(() => null);
  if (distInfo === null) {
    console.error('test:csp: dist/index.html is missing; run `npm run build` first');
    process.exit(1);
  }

  const { server, origin } = await startServer(DIST_DIR);
  let browser;
  try {
    browser = await puppeteer.launch({
      executablePath: CHROME_BIN,
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
    });
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });

    const consoleCspErrors = [];
    await installCspRecorder(page, consoleCspErrors, 'app');

    // 1. Load the site root; an anonymous session must land on the login page.
    await page.goto(`${origin}/`, { waitUntil: 'networkidle0' });
    await page.waitForSelector('.login-page', { timeout: 15_000 });
    const rootUrl = page.url();
    if (new URL(rootUrl).pathname !== '/ui/login') {
      fail(`/ did not redirect to /ui/login (got ${rootUrl})`);
    } else {
      pass('/ redirects anonymous visitors to /ui/login');
    }

    const loginState = await readCspState(page);
    recordPageState('login page', loginState);
    if (loginState.styleElements.length !== 0) {
      fail(
        `login page contains ${loginState.styleElements.length} <style> element(s): ` +
          JSON.stringify(loginState.styleElements),
      );
    } else {
      pass('login page has zero <style> elements');
    }
    if (loginState.styleSheetCount === 0 || loginState.stylesheetLinks.length === 0) {
      fail('no static stylesheet <link> was loaded on the login page');
    } else {
      pass(
        `login page loaded ${loginState.stylesheetLinks.length} static stylesheet ` +
          `file(s) and ${loginState.styleSheetCount} CSSStyleSheet(s)`,
      );
    }
    const cssHref = loginState.stylesheetLinks.find((href) => href?.endsWith('.css'));
    if (cssHref === undefined) {
      fail('login page has no static CSS <link> to verify');
    } else {
      const cssResponse = await fetch(`${origin}${cssHref}`);
      const cssBody = await cssResponse.arrayBuffer();
      const contentType = cssResponse.headers.get('content-type') ?? '';
      if (!cssResponse.ok) {
        fail(`static CSS asset ${cssHref} returned HTTP ${cssResponse.status}`);
      } else if (!contentType.includes('text/css')) {
        fail(`static CSS asset ${cssHref} has content-type ${contentType}`);
      } else if (cssBody.byteLength > SIZE_LIMIT_BYTES) {
        fail(
          `static CSS asset ${cssHref} is ${cssBody.byteLength} bytes ` +
            `(> ${SIZE_LIMIT_BYTES})`,
        );
      } else {
        pass(
          `static CSS asset ${cssHref} is ${cssBody.byteLength} bytes, ` +
            `${contentType} (<= ${SIZE_LIMIT_BYTES})`,
        );
      }
      if (
        cssResponse.ok &&
        contentType.includes('text/css') &&
        cssBody.byteLength <= SIZE_LIMIT_BYTES
      ) {
        const cssText = new TextDecoder().decode(cssBody);
        const requiredTokens = ['.ant-btn', '--ant-color-primary', 'css-var-_R_0_'];
        const missing = requiredTokens.filter((token) => !cssText.includes(token));
        if (missing.length > 0) {
          fail(
            `static CSS asset is missing Ant Design token(s): ${missing.join(', ')} ` +
              '(antd.css was not bundled or the cssVar key drifted)',
          );
        } else {
          pass('static CSS asset carries the Ant Design rules and cssVar-_R_0_ tokens');
        }
      }
    }
    if (loginState.buttonStyle === null) {
      fail('login page has no Ant Design button to measure');
    } else {
      const { backgroundColor, borderTopWidth, borderTopStyle, borderTopLeftRadius, color } =
        loginState.buttonStyle;
      if (
        backgroundColor === 'rgba(0, 0, 0, 0)' ||
        backgroundColor === 'transparent' ||
        backgroundColor === ''
      ) {
        fail(`primary button background is a browser default (${backgroundColor})`);
      } else if (borderTopWidth === '0px' || borderTopStyle === 'none') {
        fail(
          `primary button border is a browser default ` +
            `(${borderTopWidth} ${borderTopStyle})`,
        );
      } else if (borderTopLeftRadius === '0px' || borderTopLeftRadius === '') {
        fail(`primary button border-radius is a browser default (${borderTopLeftRadius})`);
      } else {
        pass(
          `primary button styles applied: background=${backgroundColor}, ` +
            `color=${color}, border=${borderTopWidth} ${borderTopStyle}, ` +
            `radius=${borderTopLeftRadius}`,
        );
      }
    }

    // 2. Log in through the real form, then exercise an authenticated AntD page.
    await page.type('input[type="password"]', 'csp-test-token');
    await page.keyboard.press('Enter');
    await page.waitForSelector('.app-shell', { timeout: 15_000 });
    pass('login submits and the authenticated layout renders');

    await page.evaluate(() => {
      const link = document.querySelector('a[href="/ui/capture"]');
      if (!(link instanceof HTMLElement)) {
        throw new Error('capture nav link is missing');
      }
      link.click();
    });
    await page.waitForFunction(
      () => location.pathname === '/ui/capture' && document.querySelector('.page-placeholder'),
      { timeout: 15_000 },
    );
    pass('/ui/capture renders the Ant Design layout shell');

    // Give the browser a turn to report any late violation.
    await new Promise((resolve) => setTimeout(resolve, 250));

    const shellState = await readCspState(page);
    recordPageState('authenticated page', shellState);
    if (shellState.styleElements.length !== 0) {
      fail(
        `authenticated page contains ${shellState.styleElements.length} <style> element(s): ` +
          JSON.stringify(shellState.styleElements),
      );
    } else {
      pass('authenticated page has zero <style> elements');
    }
    if (shellState.buttonStyle === null) {
      fail('authenticated page has no Ant Design button to measure');
    } else {
      const { backgroundColor, borderTopWidth, borderTopLeftRadius } = shellState.buttonStyle;
      if (backgroundColor === 'rgba(0, 0, 0, 0)' || backgroundColor === 'transparent') {
        fail(`authenticated button background is a browser default (${backgroundColor})`);
      } else if (borderTopWidth === '0px') {
        fail('authenticated button border is a browser default (0px)');
      } else if (borderTopLeftRadius === '0px' || borderTopLeftRadius === '') {
        fail(`authenticated button border-radius is a browser default (${borderTopLeftRadius})`);
      } else {
        pass(
          `authenticated button styles applied: background=${backgroundColor}, ` +
            `border=${borderTopWidth}, radius=${borderTopLeftRadius}`,
        );
      }
    }

    // 3. Mount the overlay probe in an isolated bundle. Overlays often inject
    //    styles or position themselves only when opened, so every assertion is
    //    made in the open state, in order, with the real geometry measured.
    let probeState = null;
    buildOverlayProbe();
    const probeIndex = await stat(path.join(PROBE_DIST_DIR, 'index.html')).catch(() => null);
    if (probeIndex === null) {
      fail('overlay probe build did not emit dist-csp/index.html');
    } else {
      const probe = await startServer(PROBE_DIST_DIR);
      let probePage;
      try {
        probePage = await browser.newPage();
        await probePage.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
        await installCspRecorder(probePage, consoleCspErrors, 'overlay-probe');
        await probePage.goto(`${probe.origin}/ui/`, { waitUntil: 'networkidle0' });
        await probePage.waitForSelector('.csp-probe', { timeout: 15_000 });
        probeState = await assertNoRuntimeStyles(probePage, 'overlay probe initial load');

        // 3a. Select: locate the popup through `[role="listbox"]`, open it by
        //     clicking the real trigger, and prove the panel is positioned
        //     next to that trigger instead of collapsing to 0x0 or (0, 0).
        const selectTrigger = await readOverlay(probePage, '.csp-probe__select');
        if (selectTrigger === null) {
          fail('overlay probe did not render the Select trigger');
        }
        await probePage.click('.csp-probe__select');
        await probePage.waitForSelector('[role="listbox"]', { timeout: 15_000 });
        await sleep(350);
        const selectInfo = await readSelectPopup(probePage);
        if (assertOverlayVisible('Select dropdown', selectInfo)) {
          assertOverlayInViewport('Select dropdown', selectInfo);
          if (selectTrigger !== null) {
            assertOverlayNearTrigger('Select dropdown', selectInfo, selectTrigger);
          }
          assertOverlayPosition('Select dropdown', selectInfo, ['absolute', 'fixed']);
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Select dropdown open');
        recordOverlayReport(
          'Select',
          selectInfo,
          selectTrigger,
          probeState,
          selectInfo?.strategy,
        );

        await probePage.keyboard.press('Escape');
        await probePage.waitForFunction(
          () => {
            const element = window.__cspSelectPopup;
            if (!element || !document.body.contains(element)) {
              return true;
            }
            const rect = element.getBoundingClientRect();
            return (
              rect.width === 0 ||
              rect.height === 0 ||
              getComputedStyle(element).display === 'none'
            );
          },
          { timeout: 15_000 },
        );

        // 3b. DatePicker: there is no visible ARIA dialog/panel role, so use
        //     the geometric fallback: after the click, take the outermost new
        //     visible element within 8px of the input control.
        const dateTrigger = await readOverlay(probePage, '.csp-probe__datepicker');
        if (dateTrigger === null) {
          fail('overlay probe did not render the DatePicker trigger');
        }
        await prepareDatePickerSearch(probePage);
        await probePage.click('.csp-probe__datepicker input');
        await probePage.waitForFunction(
          () => {
            const baseline = window.__cspPickerBaseline;
            if (!baseline) {
              return false;
            }
            return [...document.querySelectorAll('body *')].some((element) => {
              if (baseline.has(element)) {
                return false;
              }
              const rect = element.getBoundingClientRect();
              return (
                rect.width > 0 &&
                rect.height > 0 &&
                getComputedStyle(element).display !== 'none'
              );
            });
          },
          { timeout: 15_000 },
        );
        await sleep(350);
        const pickerInfo = await readDatePickerPanel(probePage, '.csp-probe__datepicker');
        if (assertOverlayVisible('DatePicker dropdown', pickerInfo)) {
          assertOverlayInViewport('DatePicker dropdown', pickerInfo);
          if (dateTrigger !== null) {
            assertOverlayNearTrigger('DatePicker dropdown', pickerInfo, dateTrigger);
          }
          assertOverlayPosition('DatePicker dropdown', pickerInfo, ['absolute', 'fixed']);
        }
        probeState = await assertNoRuntimeStyles(probePage, 'DatePicker dropdown open');
        recordOverlayReport(
          'DatePicker',
          pickerInfo,
          dateTrigger,
          probeState,
          pickerInfo?.strategy,
        );

        await probePage.keyboard.press('Escape');
        await probePage.waitForFunction(
          () => {
            const element = window.__cspPickerPanel;
            if (!element || !document.body.contains(element)) {
              return true;
            }
            const rect = element.getBoundingClientRect();
            return (
              rect.width === 0 ||
              rect.height === 0 ||
              getComputedStyle(element).display === 'none'
            );
          },
          { timeout: 15_000 },
        );

        // 3c. Modal: `[role="dialog"]` is the dialog. Its parent is the fixed
        //     positioning wrapper and the wrapper's sibling is the mask. The
        //     dialog itself only has to be non-static; the wrapper carries the
        //     fixed/absolute layer (contract §8.5 ③).
        const modalTrigger = await readOverlay(probePage, '.csp-probe__open-modal');
        await probePage.click('.csp-probe__open-modal');
        await probePage.waitForSelector('[role="dialog"]', { visible: true, timeout: 15_000 });
        await sleep(400);
        const modal = await readModalParts(probePage);
        if (modal === null) {
          fail('Modal did not mount a [role="dialog"] element');
        } else {
          if (assertOverlayVisible('Modal', modal.dialog)) {
            assertOverlayInViewport('Modal', modal.dialog);
            assertOverlayPositionNotStatic('Modal', modal.dialog);
          }
          if (assertOverlayVisible('Modal wrapper', modal.wrapper)) {
            assertOverlayInViewport('Modal wrapper', modal.wrapper);
            assertOverlayPosition('Modal wrapper', modal.wrapper, ['fixed', 'absolute']);
          }
          if (modal.mask === null) {
            fail('Modal mask (the dialog wrapper sibling) did not mount');
          } else if (modal.mask.display === 'none' || Number(modal.mask.opacity) <= 0) {
            fail(`Modal mask is not visible: ${describeOverlay('Modal mask', modal.mask)}`);
          } else {
            pass(`Modal mask is visible: ${describeOverlay('Modal mask', modal.mask)}`);
            assertOverlayPosition('Modal mask', modal.mask, ['fixed']);
          }
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Modal open');
        recordOverlayReport(
          'Modal',
          modal?.dialog ?? null,
          modalTrigger,
          probeState,
          'aria:[role="dialog"]',
        );

        // The runtime scroll lock is disabled, so the static stylesheet rule
        // must still keep the document from scrolling behind the open modal.
        if (probeState.bodyOverflowY !== 'hidden') {
          fail(`static scroll lock did not apply: body overflow-y=${probeState.bodyOverflowY}`);
        } else {
          pass('static stylesheet applies the modal scroll lock (body overflow-y=hidden)');
        }
        await probePage.keyboard.press('Escape');
        await probePage.waitForSelector('[role="dialog"]', { hidden: true, timeout: 15_000 });

        // 3d. Tooltip: open state must also stay style-free.
        const tooltipTrigger = await readOverlay(probePage, '.csp-probe__open-tooltip');
        await probePage.click('.csp-probe__open-tooltip');
        await probePage.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const tooltipInfo = await readOverlay(probePage, '[role="tooltip"]');
        assertOverlayVisible('Tooltip', tooltipInfo);
        probeState = await assertNoRuntimeStyles(probePage, 'Tooltip open');
        recordOverlayReport(
          'Tooltip',
          tooltipInfo,
          tooltipTrigger,
          probeState,
          'aria:[role="tooltip"]',
        );
        await probePage.mouse.move(5, 5);
        await sleep(300);

        // 3e. Dropdown: same open-state check, located by `[role="menu"]`.
        const dropdownTrigger = await readOverlay(probePage, '.csp-probe__open-dropdown');
        await probePage.click('.csp-probe__open-dropdown');
        await probePage.waitForSelector('[role="menu"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const dropdownInfo = await readOverlay(probePage, '[role="menu"]');
        if (assertOverlayVisible('Dropdown', dropdownInfo)) {
          assertOverlayInViewport('Dropdown', dropdownInfo);
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Dropdown open');
        recordOverlayReport(
          'Dropdown',
          dropdownInfo,
          dropdownTrigger,
          probeState,
          'aria:[role="menu"]',
        );

        // 3f. The probe's primary button must keep its AntD styling while all
        //     of the above overlays are exercised.
        if (probeState.buttonStyle === null) {
          fail('overlay probe has no Ant Design button to measure');
        } else {
          const { backgroundColor, borderTopLeftRadius } = probeState.buttonStyle;
          if (
            backgroundColor === 'rgba(0, 0, 0, 0)' ||
            backgroundColor === 'transparent' ||
            borderTopLeftRadius === '0px'
          ) {
            fail(
              `overlay probe button is unstyled: background=${backgroundColor}, ` +
                `radius=${borderTopLeftRadius}`,
            );
          } else {
            pass(
              `overlay probe button styles applied: background=${backgroundColor}, ` +
                `radius=${borderTopLeftRadius}`,
            );
          }
        }
      } finally {
        await probePage?.close().catch(() => undefined);
        await new Promise((resolve) => probe.server.close(resolve));
      }
    }

    // 4. Prove the `style-src-attr 'none'` semantics directly in the browser:
    //    CSSOM writes must work and string style-attribute writes must be
    //    blocked with a violation, otherwise the header is not enforced.
    cspReport.style_attr_probe = await runStyleAttrProbe(browser, origin);

    const violations = [
      ...loginState.violations,
      ...shellState.violations,
      ...(probeState?.violations ?? []),
    ];
    cspReport.violations = violations;
    cspReport.console_csp_errors = consoleCspErrors;
    assertNoViolations(
      'aggregate across /, /ui/login, /ui/capture and the overlay probe',
      violations,
    );
    if (consoleCspErrors.length > 0) {
      fail(`console reported CSP errors: ${JSON.stringify(consoleCspErrors, null, 2)}`);
    } else {
      pass('console reported no CSP errors');
    }
  } finally {
    await browser?.close().catch(() => undefined);
    await new Promise((resolve) => server.close(resolve));
  }

  await writeCspReport();

  if (failures.length > 0) {
    console.error(`test:csp: ${failures.length} assertion(s) failed`);
    process.exit(1);
  }
  console.log('test:csp: all assertions passed');
}

main().catch(async (error) => {
  console.error(`test:csp: crashed: ${error?.stack ?? error}`);
  await writeCspReport().catch(() => undefined);
  process.exit(1);
});
