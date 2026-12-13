#!/usr/bin/env node
/* global window, document, getComputedStyle, location, HTMLElement, HTMLInputElement */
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
 *   - Arco button styles are actually applied (computed values, not browser
 *     defaults),
 *   - Modal/Select/DatePicker/Tooltip/Dropdown/Popconfirm/Message/Notification
 *     are located by ARIA role (`[role="dialog"]`, `[role="listbox"]`,
 *     `[role="tooltip"]`, `[role="menu"]`, `[role="alert"]`) with a documented
 *     geometric fallback for DatePicker; triggers are located by `data-testid`.
 *     Application code and the test never depend on a component class name,
 *   - those overlays open with real, in-viewport, trigger-anchored geometry
 *     and stay style-free; the expected offset and its tolerance come from
 *     `overlay-contract.json` (single source, no per-overlay duplication),
 *   - CSSOM style writes are allowed while string style-attribute writes are
 *     blocked by `style-src-attr 'none'` (positive and negative directions).
 */
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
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

/**
 * Single source for the per-overlay geometry contract. `anchor` names what the
 * locating node is measured against (its trigger, or a viewport edge for global
 * notices); `expectedOffsetPx` is the default gap; `designOffset` is only
 * non-null where the component's own default configuration produces a larger
 * gap and the locating node has measured it. See the JSON `$comment`.
 */
const OVERLAY_CONTRACT = JSON.parse(
  readFileSync(path.join(UI_ROOT, 'overlay-contract.json'), 'utf8'),
);
const TABLE_PROBE = OVERLAY_CONTRACT.tableProbe;
const TABLE_WIDTH_TOLERANCE = TABLE_PROBE.widthTolerancePx;
const OFFSET_TOLERANCE = OVERLAY_CONTRACT.tolerancePx;
// The shared table value also bounds the viewport containment check.
const RECT_TOLERANCE = OFFSET_TOLERANCE;
const VALID_ANCHORS = new Set(['trigger', 'viewport-top', 'viewport-right']);
const contractFor = (component) => {
  const entry = OVERLAY_CONTRACT.overlays.find((item) => item.component === component);
  if (entry === undefined) {
    throw new Error(`overlay-contract.json has no entry for ${component}`);
  }
  if (!VALID_ANCHORS.has(entry.anchor)) {
    throw new Error(`overlay-contract.json has an unknown anchor for ${component}: ${entry.anchor}`);
  }
  return entry;
};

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
let passCount = 0;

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
  passCount += 1;
  console.log(`test:csp: PASS ${message}`);
}

/**
 * Attribute a runtime <style> element to whatever inserted it. Under the Arco
 * baseline nothing is expected to insert one: Arco ships a static stylesheet
 * and positions overlays through CSSOM writes, so this only makes a failure
 * actionable.
 */
function describeRuntimeStyle(styleElement) {
  if (/overflow/.test(styleElement)) {
    return 'runtime scroll-lock stylesheet (static CSS should own this)';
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

/**
 * Distance between the locating node and the anchor named by the contract.
 * `trigger`: shortest gap between the two rectangles (0 when they overlap or
 * one contains the other). `viewport-top` / `viewport-right`: the node's
 * distance to that viewport edge, because a global notice is anchored to the
 * viewport and not to the button that pushed it.
 */
function gapToAnchor(rect, triggerRect, anchor) {
  switch (anchor) {
    case 'trigger':
      if (triggerRect === null) {
        throw new Error('trigger-anchored overlay has no trigger rectangle');
      }
      return edgeDistance(rect, triggerRect);
    case 'viewport-top':
      return Math.max(0, rect.top);
    case 'viewport-right':
      return Math.max(0, VIEWPORT_WIDTH - rect.right);
    default:
      throw new Error(`overlay-contract.json has unknown anchor ${anchor}`);
  }
}

function roundedRect(rect) {
  return {
    x: Number(rect.left.toFixed(2)),
    y: Number(rect.top.toFixed(2)),
    width: Number(rect.width.toFixed(2)),
    height: Number(rect.height.toFixed(2)),
    right: Number(rect.right.toFixed(2)),
    bottom: Number(rect.bottom.toFixed(2)),
  };
}

function recordOverlayReport(component, info, triggerInfo, state, locator, extra = {}) {
  const contract = contractFor(component);
  const expected = contract.designOffset ?? contract.expectedOffsetPx;
  const gap =
    info === null
      ? null
      : gapToAnchor(info.rect, triggerInfo?.rect ?? null, contract.anchor);
  cspReport.overlays.push({
    component,
    locator: locator ?? null,
    locating_node: contract.locatingNode,
    anchor: contract.anchor,
    trigger_selector: `[data-testid="${contract.triggerTestId}"]`,
    trigger_rect: triggerInfo === null ? null : roundedRect(triggerInfo.rect),
    mounted: info !== null,
    rect: info === null ? null : roundedRect(info.rect),
    position: info?.position ?? null,
    gap_px: gap === null ? null : Number(gap.toFixed(2)),
    trigger_distance_px:
      info === null || triggerInfo === null
        ? null
        : Number(edgeDistance(info.rect, triggerInfo.rect).toFixed(2)),
    expected_offset_px: expected,
    tolerance_px: OFFSET_TOLERANCE,
    design_offset_note: contract.designOffsetNote ?? null,
    style_count: state?.styleElements.length ?? null,
    violations: state?.violations.length ?? null,
    ...extra,
  });
}

/**
 * Contract §8.5: the locating node must sit next to its anchor. The allowed
 * gap comes from the table: 0 by default, or a `designOffset` that the
 * component's own default configuration explains and the locating node has
 * measured. Never tune this per call site.
 */
function assertOverlayGap(name, info, triggerInfo, contract) {
  const gap = gapToAnchor(info.rect, triggerInfo?.rect ?? null, contract.anchor);
  const expected = contract.designOffset ?? contract.expectedOffsetPx;
  if (Math.abs(gap - expected) > OFFSET_TOLERANCE) {
    fail(
      `${name} is not anchored to its ${contract.anchor}: gap=${gap.toFixed(1)}px vs ` +
        `expected ${expected}px ± ${OFFSET_TOLERANCE}px; ${describeOverlay(name, info)}; ` +
        `trigger rect(${triggerInfo === null ? 'missing' : rectSummary(triggerInfo.rect)})`,
    );
  } else {
    pass(
      `${name} is anchored to its ${contract.anchor}: gap=${gap.toFixed(1)}px ` +
        `(expected ${expected}px ± ${OFFSET_TOLERANCE}px)`,
    );
  }
  return gap;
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
 * parent, e.g. the dialog wrapper of the component library); asserting `fixed`/`absolute` on the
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

async function readOverlay(page, selector, usePositionedAncestor = false) {
  return page.evaluate(
    (target, climb) => {
      const elements = [...document.querySelectorAll(target)];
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
      // Several mounted surfaces can share a role (e.g. a hidden tooltip that
      // is still in the DOM while a Popconfirm is open); the open one is the
      // last visible match, so prefer that and fall back to the first node.
      const visible = elements.filter((element) => {
        const rect = element.getBoundingClientRect();
        const computed = getComputedStyle(element);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          computed.display !== 'none' &&
          computed.visibility !== 'hidden' &&
          Number(computed.opacity) > 0
        );
      });
      const element = visible.at(-1) ?? elements[0];
      if (element === undefined) {
        return null;
      }
      if (!climb) {
        return describe(element);
      }
      // Arco keeps the ARIA-role node (tooltip content) static and positions
      // its wrapper; assert the real layer without naming component classes.
      let node = element;
      while (node !== null && node !== document.body) {
        const rect = node.getBoundingClientRect();
        if (
          rect.width > 0 &&
          rect.height > 0 &&
          getComputedStyle(node).position !== 'static'
        ) {
          return {
            ...describe(node),
            strategy: `aria: ${target} positioned ancestor`,
          };
        }
        node = node.parentElement;
      }
      return { ...describe(element), strategy: `aria: ${target}` };
    },
    selector,
    usePositionedAncestor,
  );
}

/**
 * Locate the Select popup through its ARIA listbox, never through a class name.
 * Arco renders `[role="listbox"]` inside the visual popup; walk up to the
 * first visible, positioned ancestor: that is the real dropdown panel whose
 * geometry matters.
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
 * DatePicker exposes no visible ARIA dialog/panel role in Arco 2.66.19, so
 * fall back to the documented geometric locator: after the click, take the
 * outermost newly inserted visible element that is within 8px of the input
 * control and has a nonzero area. If a visible `[role="dialog"]` appears,
 * prefer it.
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
 * positioning wrapper and the wrapper's sibling is the mask. No component
 * class names are needed for any of the three.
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

/**
 * Message and Notification are global notices: their DOM has `[role="alert"]`
 * but no trigger relationship. The locating node is the fixed wrapper that the
 * notice is rendered into, found by walking up from the alert with the expected
 * content (both surfaces can be on screen at once). No class name is used.
 */
async function waitForNotice(page, text) {
  await page.waitForFunction(
    (needle) =>
      [...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes(needle),
      ),
    { timeout: 15_000 },
    text,
  );
}

async function readNoticeLayer(page, text) {
  return page.evaluate((needle) => {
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
    const alert = [...document.querySelectorAll('[role="alert"]')].find(
      (element) => (element.textContent ?? '').includes(needle),
    );
    if (alert === undefined) {
      return null;
    }
    let node = alert;
    while (node !== null && node !== document.body) {
      const rect = node.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && getComputedStyle(node).position === 'fixed') {
        return {
          ...describe(node),
          strategy: 'aria: fixed ancestor of the [role="alert"] notice',
        };
      }
      node = node.parentElement;
    }
    return { ...describe(alert), strategy: 'aria: [role="alert"]' };
  }, text);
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

/**
 * Read the table probe's real geometry without depending on a component class
 * name: header cells carry a test id, rows carry a test id and every row's
 * children are in column order (selection cell first, then the 12 data
 * columns). Nothing is written back to the DOM.
 */
async function readTableProbe(page) {
  return page.evaluate((columnKeys) => {
    const rectOf = (element) => {
      const rect = element.getBoundingClientRect();
      return {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
        width: rect.width,
        height: rect.height,
      };
    };
    const body = document.querySelector('[data-testid="table-body-scroll"]');
    if (!(body instanceof HTMLElement)) {
      return null;
    }
    const headerScroll = document.querySelector('[data-testid="table-header-scroll"]');
    const headers = columnKeys.map((key) => {
      const element = document.querySelector(`[data-testid="table-header-${key}"]`);
      return element === null ? null : { key, ...rectOf(element) };
    });
    const rows = [...document.querySelectorAll('[data-testid="table-row"]')].map((row) => ({
      id: row.getAttribute('data-row-id'),
      ...rectOf(row),
      cells: [...row.children].map((cell) => ({
        ...rectOf(cell),
        content: cell.firstElementChild === null ? null : rectOf(cell.firstElementChild),
      })),
    }));
    const messages = [...document.querySelectorAll('body *')]
      .filter(
        (element) =>
          element.children.length === 0 &&
          /^(Name|Email) is required$/.test((element.textContent ?? '').trim()),
      )
      .map((element) => (element.textContent ?? '').trim());
    const selectedCount = document.querySelector('[data-testid="selected-count"]');
    return {
      styleCount: document.querySelectorAll('style').length,
      violationCount: Array.isArray(window.__cspViolations) ? window.__cspViolations.length : -1,
      body: {
        ...rectOf(body),
        scrollLeft: body.scrollLeft,
        scrollTop: body.scrollTop,
        scrollWidth: body.scrollWidth,
        scrollHeight: body.scrollHeight,
        clientWidth: body.clientWidth,
        clientHeight: body.clientHeight,
      },
      headerScrollLeft: headerScroll === null ? null : headerScroll.scrollLeft,
      headers,
      rows,
      selectedCount: selectedCount === null ? null : (selectedCount.textContent ?? '').trim(),
      messages: [...new Set(messages)],
    };
  }, TABLE_PROBE.columns.map((column) => column.key));
}

function assertHeaderWidths(label, geometry) {
  if (geometry === null) {
    fail(`${label}: the table probe did not mount`);
    return;
  }
  const items = TABLE_PROBE.columns.map((column, index) => ({
    key: column.key,
    declared: column.width,
    rendered: geometry.headers[index]?.width ?? Number.NaN,
  }));
  const mismatched = items.filter(
    (item) => Math.abs(item.rendered - item.declared) > TABLE_WIDTH_TOLERANCE,
  );
  const maxDelta = Math.max(
    ...items.map((item) => Math.abs(item.rendered - item.declared)),
  );
  if (mismatched.length > 0) {
    fail(
      `${label}: ${mismatched.length}/${items.length} header width(s) differ from the ` +
        `declared width by more than ${TABLE_WIDTH_TOLERANCE}px: ` +
        JSON.stringify(mismatched),
    );
  } else {
    pass(
      `${label}: ${items.length}/${items.length} header widths match their declared width ` +
        `within ${TABLE_WIDTH_TOLERANCE}px (max delta ${maxDelta.toFixed(2)}px; ` +
        `declared ${items.map((item) => item.declared).join('/')}, ` +
        `rendered ${items.map((item) => item.rendered.toFixed(2)).join('/')})`,
    );
  }
  return items;
}

function assertRowAlignment(label, row, headers, tolerance) {
  if (row === undefined) {
    fail(`${label}: no row was rendered`);
    return null;
  }
  const items = TABLE_PROBE.columns.map((column, index) => {
    const header = headers[index];
    const cell = row.cells[index + 1];
    return {
      key: column.key,
      headerLeft: header?.left ?? Number.NaN,
      cellLeft: cell?.left ?? Number.NaN,
      headerWidth: header?.width ?? Number.NaN,
      cellWidth: cell?.width ?? Number.NaN,
    };
  });
  const bad = items.filter(
    (item) =>
      Math.abs(item.cellLeft - item.headerLeft) > tolerance ||
      Math.abs(item.cellWidth - item.headerWidth) > tolerance,
  );
  const maxLeftDelta = Math.max(
    ...items.map((item) => Math.abs(item.cellLeft - item.headerLeft)),
  );
  const maxWidthDelta = Math.max(
    ...items.map((item) => Math.abs(item.cellWidth - item.headerWidth)),
  );
  if (bad.length > 0) {
    fail(
      `${label}: ${bad.length}/${items.length} cell boundaries miss the header by more than ` +
        `${tolerance}px: ${JSON.stringify(bad)}`,
    );
  } else {
    pass(
      `${label}: ${items.length}/${items.length} cell boundaries line up with the header ` +
        `within ${tolerance}px (max x delta ${maxLeftDelta.toFixed(2)}px, ` +
        `max width delta ${maxWidthDelta.toFixed(2)}px)`,
    );
  }
  return items;
}

function assertContentInsideCells(label, geometry) {
  if (geometry === null) {
    fail(`${label}: the table probe did not mount`);
    return;
  }
  const outside = [];
  for (const row of geometry.rows) {
    for (const [cellIndex, cell] of row.cells.entries()) {
      if (cell.content === null) {
        continue;
      }
      if (
        cell.content.left < cell.left - TABLE_WIDTH_TOLERANCE ||
        cell.content.right > cell.right + TABLE_WIDTH_TOLERANCE
      ) {
        outside.push({
          row: row.id,
          cellIndex,
          cell: [cell.left, cell.right],
          content: [cell.content.left, cell.content.right],
        });
      }
    }
  }
  if (outside.length > 0) {
    fail(`${label}: ${outside.length} cell content box(es) leave their cell: ${JSON.stringify(outside)}`);
  } else {
    pass(
      `${label}: no cell content box leaves its cell across ${geometry.rows.length} ` +
        `rendered row(s), tolerance ${TABLE_WIDTH_TOLERANCE}px`,
    );
  }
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
        // Locate the bundled stylesheet by our own class and Arco's design
        // tokens (custom properties), never by a component class selector.
        const requiredTokens = ['.login-page', '--primary-6', '--color-text-1'];
        const missing = requiredTokens.filter((token) => !cssText.includes(token));
        if (missing.length > 0) {
          fail(
            `static CSS asset is missing token(s): ${missing.join(', ')} ` +
              '(arco.css was not bundled or the token names drifted)',
          );
        } else {
          pass('static CSS asset carries the application rules and Arco design tokens');
        }
      }
    }
    if (loginState.buttonStyle === null) {
      fail('login page has no Arco button to measure');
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

    // 2. Log in through the real form, then exercise an authenticated page.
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
    pass('/ui/capture renders the Arco layout shell');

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
      fail('authenticated page has no Arco button to measure');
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

        // 3a. Select: open through the test-id trigger, locate the popup via
        //     `[role="listbox"]`'s positioned ancestor, and prove the panel is
        //     real, in-viewport and anchored to the trigger.
        const selectContract = contractFor('Select');
        const selectTrigger = await readOverlay(probePage, '[data-testid="open-select"]');
        if (selectTrigger === null) {
          fail('overlay probe did not render the Select trigger');
        }
        await probePage.click('[data-testid="open-select"]');
        await probePage.waitForSelector('[role="listbox"]', { timeout: 15_000 });
        await sleep(350);
        const selectInfo = await readSelectPopup(probePage);
        if (assertOverlayVisible('Select dropdown', selectInfo)) {
          assertOverlayInViewport('Select dropdown', selectInfo);
          if (selectTrigger !== null) {
            assertOverlayGap(
              'Select dropdown',
              selectInfo,
              selectTrigger,
              selectContract,
            );
          }
          assertOverlayPosition(
            'Select dropdown',
            selectInfo,
            selectContract.allowedPositions,
          );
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

        // 3b. DatePicker: no visible ARIA panel role, so use the geometric
        //     fallback: the outermost new visible element within 8px of the
        //     input control (area > 0).
        const pickerContract = contractFor('DatePicker');
        const dateTrigger = await readOverlay(probePage, '[data-testid="open-datepicker"]');
        if (dateTrigger === null) {
          fail('overlay probe did not render the DatePicker trigger');
        }
        await prepareDatePickerSearch(probePage);
        await probePage.click('[data-testid="open-datepicker"] input');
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
        const pickerInfo = await readDatePickerPanel(
          probePage,
          '[data-testid="open-datepicker"]',
        );
        if (assertOverlayVisible('DatePicker dropdown', pickerInfo)) {
          assertOverlayInViewport('DatePicker dropdown', pickerInfo);
          if (dateTrigger !== null) {
            assertOverlayGap(
              'DatePicker dropdown',
              pickerInfo,
              dateTrigger,
              pickerContract,
            );
          }
          assertOverlayPosition(
            'DatePicker dropdown',
            pickerInfo,
            pickerContract.allowedPositions,
          );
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
        // Arco's DatePicker closes on outside click; Escape alone leaves the
        // panel mounted, so click a corner that holds no trigger.
        await probePage.mouse.click(1240, 40);
        await sleep(250);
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
        //     dialog itself only has to be non-static; the wrapper is the
        //     locating node and carries the fixed/absolute layer (contract §8.5 ③).
        const modalContract = contractFor('Modal');
        const modalTrigger = await readOverlay(probePage, '[data-testid="open-modal"]');
        await probePage.click('[data-testid="open-modal"]');
        await probePage.waitForSelector('[role="dialog"]', { visible: true, timeout: 15_000 });
        await sleep(400);
        const modal = await readModalParts(probePage);
        const modalLayer =
          modal?.wrapper == null
            ? null
            : { ...modal.wrapper, strategy: 'aria: [role="dialog"] parent wrapper' };
        if (modal === null) {
          fail('Modal did not mount a [role="dialog"] element');
        } else {
          if (assertOverlayVisible('Modal', modal.dialog)) {
            assertOverlayInViewport('Modal', modal.dialog);
            assertOverlayPositionNotStatic('Modal', modal.dialog);
          }
          if (modalLayer === null) {
            fail('Modal dialog has no positioning wrapper to measure');
          } else if (assertOverlayVisible('Modal wrapper', modalLayer)) {
            assertOverlayInViewport('Modal wrapper', modalLayer);
            assertOverlayPosition(
              'Modal wrapper',
              modalLayer,
              modalContract.allowedPositions,
            );
            if (modalTrigger !== null) {
              assertOverlayGap('Modal wrapper', modalLayer, modalTrigger, modalContract);
            }
          }
          if (modal.mask === null) {
            fail('Modal mask (the dialog wrapper sibling) did not mount');
          } else if (modal.mask.display === 'none' || Number(modal.mask.opacity) <= 0) {
            fail(`Modal mask is not visible: ${describeOverlay('Modal mask', modal.mask)}`);
          } else {
            pass(`Modal mask is visible: ${describeOverlay('Modal mask', modal.mask)}`);
            assertOverlayPosition(
              'Modal mask',
              modal.mask,
              modalContract.maskAllowedPositions,
            );
          }
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Modal open');
        recordOverlayReport(
          'Modal',
          modalLayer,
          modalTrigger,
          probeState,
          'aria: [role="dialog"] parent wrapper',
          {
            dialog:
              modal?.dialog == null
                ? null
                : { rect: roundedRect(modal.dialog.rect), position: modal.dialog.position },
          },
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

        // 3d. Tooltip: open state must also stay style-free and anchored. The
        //     expected gap (12px) is the table's documented design offset.
        const tooltipContract = contractFor('Tooltip');
        const tooltipTrigger = await readOverlay(probePage, '[data-testid="open-tooltip"]');
        await probePage.click('[data-testid="open-tooltip"]');
        await probePage.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const tooltipInfo = await readOverlay(probePage, '[role="tooltip"]', true);
        if (assertOverlayVisible('Tooltip', tooltipInfo)) {
          assertOverlayInViewport('Tooltip', tooltipInfo);
          if (tooltipTrigger !== null) {
            assertOverlayGap(
              'Tooltip',
              tooltipInfo,
              tooltipTrigger,
              tooltipContract,
            );
          }
          assertOverlayPosition('Tooltip', tooltipInfo, tooltipContract.allowedPositions);
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Tooltip open');
        recordOverlayReport(
          'Tooltip',
          tooltipInfo,
          tooltipTrigger,
          probeState,
          tooltipInfo?.strategy,
        );
        await probePage.mouse.click(1240, 40);
        await probePage.waitForSelector('[role="tooltip"]', { hidden: true, timeout: 15_000 });

        // 3e. Dropdown: same open-state check, located by `[role="menu"]`.
        const dropdownContract = contractFor('Dropdown');
        const dropdownTrigger = await readOverlay(probePage, '[data-testid="open-dropdown"]');
        await probePage.click('[data-testid="open-dropdown"]');
        await probePage.waitForSelector('[role="menu"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const dropdownInfo = await readOverlay(probePage, '[role="menu"]');
        if (assertOverlayVisible('Dropdown', dropdownInfo)) {
          assertOverlayInViewport('Dropdown', dropdownInfo);
          if (dropdownTrigger !== null) {
            assertOverlayGap(
              'Dropdown',
              dropdownInfo,
              dropdownTrigger,
              dropdownContract,
            );
          }
          assertOverlayPosition(
            'Dropdown',
            dropdownInfo,
            dropdownContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Dropdown open');
        recordOverlayReport(
          'Dropdown',
          dropdownInfo,
          dropdownTrigger,
          probeState,
          'aria: [role="menu"]',
        );
        await probePage.mouse.click(1240, 40);
        await probePage.waitForSelector('[role="menu"]', { hidden: true, timeout: 15_000 });

        // 3f. Popconfirm: located by `[role="tooltip"]` (its content role).
        const popconfirmContract = contractFor('Popconfirm');
        const popconfirmTrigger = await readOverlay(
          probePage,
          '[data-testid="open-popconfirm"]',
        );
        await probePage.click('[data-testid="open-popconfirm"]');
        await probePage.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const popconfirmInfo = await readOverlay(probePage, '[role="tooltip"]', true);
        if (assertOverlayVisible('Popconfirm', popconfirmInfo)) {
          assertOverlayInViewport('Popconfirm', popconfirmInfo);
          if (popconfirmTrigger !== null) {
            assertOverlayGap(
              'Popconfirm',
              popconfirmInfo,
              popconfirmTrigger,
              popconfirmContract,
            );
          }
          assertOverlayPosition(
            'Popconfirm',
            popconfirmInfo,
            popconfirmContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Popconfirm open');
        recordOverlayReport(
          'Popconfirm',
          popconfirmInfo,
          popconfirmTrigger,
          probeState,
          popconfirmInfo?.strategy,
        );
        await probePage.keyboard.press('Escape');
        await probePage.waitForSelector('[role="tooltip"]', { hidden: true, timeout: 15_000 });

        // 3g. Imperative Message/Notification: the adapter path that calls
        //     CopyReactDOM.render. They are global notices, so the anchor is a
        //     viewport edge from the table; both position and gap are measured
        //     like every other overlay, and both surfaces must stay style-free.
        for (const component of ['Message', 'Notification']) {
          const noticeContract = contractFor(component);
          const triggerSelector = `[data-testid="${noticeContract.triggerTestId}"]`;
          const noticeTrigger = await readOverlay(probePage, triggerSelector);
          if (noticeTrigger === null) {
            fail(`overlay probe did not render the ${component} trigger`);
          }
          await probePage.click(triggerSelector);
          let noticeInfo = null;
          try {
            await waitForNotice(probePage, noticeContract.expectsText);
            await sleep(250);
            noticeInfo = await readNoticeLayer(probePage, noticeContract.expectsText);
          } catch (error) {
            fail(
              `${component} did not render its notice containing ` +
                `${JSON.stringify(noticeContract.expectsText)}: ${error?.message ?? error}`,
            );
          }
          if (noticeInfo !== null && assertOverlayVisible(component, noticeInfo)) {
            assertOverlayInViewport(component, noticeInfo);
            assertOverlayPosition(
              component,
              noticeInfo,
              noticeContract.allowedPositions,
            );
            if (noticeTrigger !== null) {
              assertOverlayGap(component, noticeInfo, noticeTrigger, noticeContract);
            }
          }
          probeState = await assertNoRuntimeStyles(probePage, `${component} open`);
          recordOverlayReport(
            component,
            noticeInfo,
            noticeTrigger,
            probeState,
            noticeInfo?.strategy,
          );
        }

        // 3h. Form.List: add and remove a row without runtime style writes.
        const formSelector = '.csp-probe__form input';
        const initialRows = await probePage.$$eval(formSelector, (elements) => elements.length);
        await probePage.click('[data-testid="add-row"]');
        await probePage.waitForFunction(
          (selector, count) => document.querySelectorAll(selector).length === count + 1,
          { timeout: 15_000 },
          formSelector,
          initialRows,
        );
        const rowsAfterAdd = await probePage.$$eval(formSelector, (elements) => elements.length);
        await probePage.click('[data-testid="remove-row"]');
        await probePage.waitForFunction(
          (selector, count) => document.querySelectorAll(selector).length === count,
          { timeout: 15_000 },
          formSelector,
          initialRows,
        );
        const rowsAfterRemove = await probePage.$$eval(
          formSelector,
          (elements) => elements.length,
        );
        if (rowsAfterAdd !== initialRows + 1 || rowsAfterRemove !== initialRows) {
          fail(
            `Form.List row count drifted: initial=${initialRows}, after add=${rowsAfterAdd}, ` +
              `after remove=${rowsAfterRemove}`,
          );
        } else {
          pass(
            `Form.List adds and removes rows: ${initialRows} -> ${rowsAfterAdd} -> ` +
              `${rowsAfterRemove}`,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Form.List add/remove');

        // 3i. The probe's primary button must keep its Arco styling while all
        //     of the above overlays are exercised.
        if (probeState.buttonStyle === null) {
          fail('overlay probe has no Arco button to measure');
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

        // 3j. Table layer: 12 explicitly sized columns with a fixed left
        //     column, a fixed right column, selection, pagination and
        //     virtualization all active on one table. Every measurement is
        //     made against overlay-contract.json's `tableProbe` entry.
        const tableReport = {
          contract: TABLE_PROBE,
          mount: null,
          header_widths: [],
          horizontal_scroll: null,
          virtualized: null,
          selection: null,
          pagination: null,
          form: null,
        };
        await probePage.waitForSelector('[data-testid="table-probe"]', {
          timeout: 15_000,
        });
        await probePage.waitForFunction(
          () => document.querySelectorAll('[data-testid="table-row"]').length > 0,
          { timeout: 15_000 },
        );
        await sleep(300);

        let tableState = await readTableProbe(probePage);
        const firstRowId = tableState?.rows[0]?.id ?? null;
        if (tableState === null || firstRowId === null) {
          fail('table probe did not render a body scroll container and a row');
        } else {
          const mountStyles = await assertNoRuntimeStyles(
            probePage,
            'table probe initial mount',
          );
          tableReport.mount = {
            style_count: mountStyles.styleElements.length,
            violations: mountStyles.violations.length,
            rendered_rows: tableState.rows.length,
            rows_in_page: TABLE_PROBE.pageSize,
            scroll_width: tableState.body.scrollWidth,
            client_width: tableState.body.clientWidth,
            scroll_height: tableState.body.scrollHeight,
            client_height: tableState.body.clientHeight,
          };
          if (
            tableState.rows.length >= TABLE_PROBE.pageSize ||
            tableState.rows.length === 0
          ) {
            fail(
              `table probe is not virtualized at mount: ${tableState.rows.length} row(s) ` +
                `rendered for ${TABLE_PROBE.pageSize} row(s) in the page`,
            );
          } else {
            pass(
              `table probe virtualizes at mount: ${tableState.rows.length} rendered row(s) ` +
                `for ${TABLE_PROBE.pageSize} row(s) in the page`,
            );
          }
          tableReport.header_widths =
            assertHeaderWidths('table probe initial mount', tableState) ?? [];

          // 3j.1 Fixed left/right columns: scroll the body to its horizontal
          //      end and compare the same row's fixed-cell x before/after.
          const fixedLeftBefore = tableState.rows[0].cells[1]?.left ?? Number.NaN;
          const fixedRightBefore =
            tableState.rows[0].cells[TABLE_PROBE.columns.length]?.left ?? Number.NaN;
          await probePage.evaluate(() => {
            const body = document.querySelector('[data-testid="table-body-scroll"]');
            if (!(body instanceof HTMLElement)) {
              throw new Error('table body scroll container is missing');
            }
            body.scrollLeft = body.scrollWidth - body.clientWidth;
          });
          await probePage
            .waitForFunction(
              (tolerance) => {
                const body = document.querySelector('[data-testid="table-body-scroll"]');
                const header = document.querySelector('[data-testid="table-header-scroll"]');
                if (!(body instanceof HTMLElement) || !(header instanceof HTMLElement)) {
                  return false;
                }
                return (
                  body.scrollLeft > 0 &&
                  Math.abs(header.scrollLeft - body.scrollLeft) <= tolerance
                );
              },
              { timeout: 15_000 },
              TABLE_WIDTH_TOLERANCE,
            )
            .catch(() => null);
          await sleep(250);
          const horizontalState = await readTableProbe(probePage);
          const sameRow = horizontalState?.rows.find((row) => row.id === firstRowId);
          const fixedLeftAfter = sameRow?.cells[1]?.left ?? Number.NaN;
          const fixedRightAfter =
            sameRow?.cells[TABLE_PROBE.columns.length]?.left ?? Number.NaN;
          const fixedOk =
            horizontalState !== null &&
            horizontalState.body.scrollLeft > 0 &&
            Math.abs(fixedLeftAfter - fixedLeftBefore) <= TABLE_WIDTH_TOLERANCE &&
            Math.abs(fixedRightAfter - fixedRightBefore) <= TABLE_WIDTH_TOLERANCE;
          tableReport.horizontal_scroll = {
            body_scroll_left: horizontalState?.body.scrollLeft ?? null,
            header_scroll_left: horizontalState?.headerScrollLeft ?? null,
            fixed_left_x_before: fixedLeftBefore,
            fixed_left_x_after: fixedLeftAfter,
            fixed_right_x_before: fixedRightBefore,
            fixed_right_x_after: fixedRightAfter,
            tolerance_px: TABLE_WIDTH_TOLERANCE,
          };
          if (!fixedOk) {
            fail(
              `fixed columns moved while the body scrolled horizontally: ` +
                `left x ${fixedLeftBefore} -> ${fixedLeftAfter}, ` +
                `right x ${fixedRightBefore} -> ${fixedRightAfter}, ` +
                `body scrollLeft=${horizontalState?.body.scrollLeft ?? 'missing'}, ` +
                `header scrollLeft=${horizontalState?.headerScrollLeft ?? 'missing'}`,
            );
          } else {
            pass(
              `fixed columns stay put while the body scrolls horizontally: ` +
                `left x ${fixedLeftBefore.toFixed(2)} -> ${fixedLeftAfter.toFixed(2)}, ` +
                `right x ${fixedRightBefore.toFixed(2)} -> ${fixedRightAfter.toFixed(2)} ` +
                `(tolerance ${TABLE_WIDTH_TOLERANCE}px, body scrollLeft ` +
                `${horizontalState.body.scrollLeft}, header scrollLeft ` +
                `${horizontalState.headerScrollLeft})`,
            );
          }
          assertContentInsideCells('table body scrolled horizontally', horizontalState);
          await assertNoRuntimeStyles(probePage, 'table body scrolled horizontally');

          // 3j.2 Virtualized vertical scroll: scroll to the end and check the
          //      first and last visible rows against the header.
          await probePage.evaluate(() => {
            const body = document.querySelector('[data-testid="table-body-scroll"]');
            if (body instanceof HTMLElement) {
              body.scrollLeft = 0;
            }
          });
          await probePage
            .waitForFunction(
              () => {
                const body = document.querySelector('[data-testid="table-body-scroll"]');
                const header = document.querySelector('[data-testid="table-header-scroll"]');
                return (
                  body instanceof HTMLElement &&
                  header instanceof HTMLElement &&
                  body.scrollLeft === 0 &&
                  header.scrollLeft === 0
                );
              },
              { timeout: 15_000 },
            )
            .catch(() => null);
          await probePage.evaluate(() => {
            const body = document.querySelector('[data-testid="table-body-scroll"]');
            if (!(body instanceof HTMLElement)) {
              throw new Error('table body scroll container is missing');
            }
            body.scrollTop = body.scrollHeight;
          });
          await probePage
            .waitForFunction(
              (previousId) => {
                const body = document.querySelector('[data-testid="table-body-scroll"]');
                const row = document.querySelector('[data-testid="table-row"]');
                return (
                  body instanceof HTMLElement &&
                  body.scrollTop > 0 &&
                  row !== null &&
                  row.getAttribute('data-row-id') !== previousId
                );
              },
              { timeout: 15_000 },
              firstRowId,
            )
            .catch(() => null);
          await sleep(400);
          const bottomState = await readTableProbe(probePage);
          const visibleRows =
            bottomState?.rows.filter(
              (row) => row.bottom > bottomState.body.top && row.top < bottomState.body.bottom,
            ) ?? [];
          const firstVisible = visibleRows[0];
          const lastVisible = visibleRows.at(-1);
          tableReport.virtualized = {
            rendered_rows_at_bottom: bottomState?.rows.length ?? null,
            rows_in_page: TABLE_PROBE.pageSize,
            visible_rows: visibleRows.map((row) => row.id),
            first_visible: firstVisible?.id ?? null,
            last_visible: lastVisible?.id ?? null,
            body_scroll_top: bottomState?.body.scrollTop ?? null,
          };
          if (
            bottomState === null ||
            bottomState.rows.length === 0 ||
            bottomState.rows.length >= TABLE_PROBE.pageSize
          ) {
            fail(
              `virtualized body did not stay virtual after scrolling to the end: ` +
                `${bottomState?.rows.length ?? 'missing'} rendered row(s) for ` +
                `${TABLE_PROBE.pageSize} row(s) in the page`,
            );
          } else {
            pass(
              `virtualized body renders ${bottomState.rows.length} of ` +
                `${TABLE_PROBE.pageSize} rows after scrolling to the end ` +
                `(scrollTop ${bottomState.body.scrollTop})`,
            );
          }
          if (firstVisible === undefined || lastVisible === undefined) {
            fail('virtualized body has no visible row after scrolling to the end');
          } else {
            const firstAlignment = assertRowAlignment(
              `virtualized first visible row ${firstVisible.id}`,
              firstVisible,
              bottomState.headers,
              TABLE_WIDTH_TOLERANCE,
            );
            const lastAlignment = assertRowAlignment(
              `virtualized last visible row ${lastVisible.id}`,
              lastVisible,
              bottomState.headers,
              TABLE_WIDTH_TOLERANCE,
            );
            tableReport.virtualized.first_alignment = firstAlignment;
            tableReport.virtualized.last_alignment = lastAlignment;
          }
          await assertNoRuntimeStyles(probePage, 'table body scrolled to the bottom');

          // 3j.3 Row selection: click a real row checkbox and compare the
          //      rendered selected count with the table's selection state.
          await probePage.evaluate(() => {
            const body = document.querySelector('[data-testid="table-body-scroll"]');
            if (body instanceof HTMLElement) {
              body.scrollTop = 0;
            }
          });
          await probePage
            .waitForFunction(
              (expectedId) => {
                const body = document.querySelector('[data-testid="table-body-scroll"]');
                const row = document.querySelector('[data-testid="table-row"]');
                return (
                  body instanceof HTMLElement &&
                  body.scrollTop === 0 &&
                  row !== null &&
                  row.getAttribute('data-row-id') === expectedId
                );
              },
              { timeout: 15_000 },
              firstRowId,
            )
            .catch(() => null);
          await sleep(200);
          const clickedRow = await probePage.evaluate(() => {
            const row = document.querySelector('[data-testid="table-row"]');
            const checkbox = row?.querySelector('input[type="checkbox"]');
            if (!(checkbox instanceof HTMLElement)) {
              return false;
            }
            checkbox.click();
            return true;
          });
          if (!clickedRow) {
            fail('table row has no checkbox to select');
          }
          await probePage
            .waitForFunction(
              () =>
                document.querySelector('[data-testid="selected-count"]')?.textContent?.trim() ===
                '1',
              { timeout: 15_000 },
            )
            .catch(() => null);
          await sleep(200);
          const selectionState = await readTableProbe(probePage);
          const rowChecked = await probePage.evaluate(() => {
            const checkbox = document.querySelector(
              '[data-testid="table-row"] input[type="checkbox"]',
            );
            return checkbox instanceof HTMLInputElement ? checkbox.checked : false;
          });
          tableReport.selection = {
            selected_count_rendered: selectionState?.selectedCount ?? null,
            first_row_checked: rowChecked,
          };
          if (selectionState?.selectedCount === '1' && rowChecked) {
            pass('row selection works: first row checked and the rendered count is 1');
          } else {
            fail(
              `row selection failed: rendered count ` +
                `${JSON.stringify(selectionState?.selectedCount ?? null)}, ` +
                `first row checked=${rowChecked}`,
            );
          }
          await assertNoRuntimeStyles(probePage, 'table after row selection');

          // 3j.4 Pagination: click page 2 and prove the page's rows changed
          //      without a runtime stylesheet.
          const pageBefore = await readTableProbe(probePage);
          const beforeFirstRowId = pageBefore?.rows[0]?.id ?? null;
          const clickedPage2 = await probePage.evaluate(() => {
            const items = [...document.querySelectorAll('[data-testid="table-probe"] li')];
            const pageTwo = items.find((item) => (item.textContent ?? '').trim() === '2');
            if (!(pageTwo instanceof HTMLElement)) {
              return false;
            }
            pageTwo.click();
            return true;
          });
          if (!clickedPage2) {
            fail('table pagination has no page 2 control');
          }
          await probePage
            .waitForFunction(
              (previousId) => {
                const row = document.querySelector('[data-testid="table-row"]');
                return row !== null && row.getAttribute('data-row-id') !== previousId;
              },
              { timeout: 15_000 },
              beforeFirstRowId,
            )
            .catch(() => null);
          await sleep(300);
          const pageAfter = await readTableProbe(probePage);
          const afterFirstRowId = pageAfter?.rows[0]?.id ?? null;
          const expectedFirstRowId = `row-${String(TABLE_PROBE.pageSize + 1).padStart(4, '0')}`;
          tableReport.pagination = {
            first_row_before: beforeFirstRowId,
            first_row_after: afterFirstRowId,
            expected_first_row_after: expectedFirstRowId,
          };
          if (afterFirstRowId !== null && afterFirstRowId !== beforeFirstRowId) {
            pass(
              `pagination works: page 1 first row ${beforeFirstRowId} -> page 2 first row ` +
                `${afterFirstRowId}`,
            );
          } else {
            fail(
              `pagination did not change the rows: page 1 first row ` +
                `${beforeFirstRowId}, page 2 first row ${afterFirstRowId}`,
            );
          }
          if (afterFirstRowId !== expectedFirstRowId) {
            fail(
              `page 2 starts at ${afterFirstRowId}, expected ${expectedFirstRowId} ` +
                `(page size ${TABLE_PROBE.pageSize})`,
            );
          } else {
            pass(`page 2 starts at the expected row ${expectedFirstRowId}`);
          }
          assertHeaderWidths('table after pagination to page 2', pageAfter);
          await assertNoRuntimeStyles(probePage, 'table after pagination to page 2');

          // 3j.5 Form layer: an empty submit must render both required-field
          //      messages while the page stays style-free.
          const formBefore = await readTableProbe(probePage);
          const emptyInputs = await probePage.evaluate(() =>
            ['required-name', 'required-email'].every((testId) => {
              const input = document.querySelector(`[data-testid="${testId}"]`);
              return input instanceof HTMLInputElement && input.value === '';
            }),
          );
          if (formBefore !== null && formBefore.messages.length > 0) {
            fail(
              `required-field messages were already rendered before submit: ` +
                JSON.stringify(formBefore.messages),
            );
          } else {
            pass('required-field messages are absent before the empty submit');
          }
          await probePage.click('[data-testid="submit-required-form"]');
          await probePage
            .waitForFunction(
              () =>
                document.body.innerText.includes('Name is required') &&
                document.body.innerText.includes('Email is required'),
              { timeout: 15_000 },
            )
            .catch(() => null);
          await sleep(300);
          const formAfter = await readTableProbe(probePage);
          const formStyles = await assertNoRuntimeStyles(
            probePage,
            'required form after empty submit',
          );
          tableReport.form = {
            inputs_empty_before_submit: emptyInputs,
            messages_before: formBefore?.messages ?? null,
            messages_after: formAfter?.messages ?? null,
            style_count: formStyles.styleElements.length,
            violations: formStyles.violations.length,
          };
          const requiredMessages = ['Name is required', 'Email is required'];
          const missingMessages = requiredMessages.filter(
            (message) => !(formAfter?.messages ?? []).includes(message),
          );
          if (missingMessages.length > 0) {
            fail(
              `empty submit did not render required-field message(s) ` +
                `${missingMessages.join(', ')}; rendered ` +
                JSON.stringify(formAfter?.messages ?? []),
            );
          } else {
            pass(
              `empty submit renders both required-field messages: ` +
                JSON.stringify(formAfter.messages),
            );
          }
          await assertNoRuntimeStyles(probePage, 'table and form probe final state');
        }
        cspReport.table_probe = tableReport;
      } finally {
        await probePage?.close().catch(() => undefined);
        await new Promise((resolve) => probe.server.close(resolve));
      }

      // The table is the single source: every declared overlay must have been
      // opened and measured above, otherwise a missing entry would silently
      // skip its position/gap assertions.
      const declared = OVERLAY_CONTRACT.overlays.map((entry) => entry.component);
      const exercised = new Set(cspReport.overlays.map((entry) => entry.component));
      const unexercised = declared.filter((component) => !exercised.has(component));
      if (unexercised.length > 0) {
        fail(
          `overlay-contract.json declares ${unexercised.join(', ')} but the probe did not ` +
            'exercise them; every entry must run position and gap',
        );
      } else {
        pass(
          `overlay-contract.json: ${declared.length}/${declared.length} declared overlay(s) ` +
            'measured (position + gap)',
        );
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
    console.error(`test:csp: summary: ${passCount} pass, ${failures.length} fail`);
    console.error(`test:csp: ${failures.length} assertion(s) failed`);
    process.exit(1);
  }
  console.log(`test:csp: summary: ${passCount} pass, 0 fail`);
  console.log('test:csp: all assertions passed');
}

main().catch(async (error) => {
  console.error(`test:csp: crashed: ${error?.stack ?? error}`);
  await writeCspReport().catch(() => undefined);
  process.exit(1);
});
