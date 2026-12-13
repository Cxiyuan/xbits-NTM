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
 *   - zero CSP violations (securitypolicyviolation + console CSP errors),
 *   - zero <style> elements (all styles come from <link rel=stylesheet>),
 *   - Ant Design button styles are actually applied (computed values, not
 *     browser defaults).
 */
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import puppeteer from 'puppeteer-core';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const PROBE_DIST_DIR = path.join(UI_ROOT, 'dist-csp');
const PROBE_CONFIG = path.join(UI_ROOT, 'vite.csp-probe.config.ts');
const CHROME_BIN = process.env.CHROME_BIN ?? '/usr/bin/google-chrome';
const SIZE_LIMIT_BYTES = 3_145_728;
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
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
    const button = document.querySelector('button.ant-btn-primary, button.ant-btn');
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
    const overlayStyles = {};
    for (const [name, selector] of Object.entries({
      modal: '.ant-modal-container',
      select: '.ant-select-dropdown',
      dropdown: '.ant-dropdown-menu',
      tooltip: '.ant-tooltip-container',
    })) {
      const element = document.querySelector(selector);
      if (element === null) {
        overlayStyles[name] = null;
        continue;
      }
      const computed = getComputedStyle(element);
      overlayStyles[name] = {
        selector,
        backgroundColor: computed.backgroundColor,
        borderTopLeftRadius: computed.borderTopLeftRadius,
        borderTopWidth: computed.borderTopWidth,
        display: computed.display,
      };
    }
    return {
      violations,
      styleElements,
      stylesheetLinks,
      styleSheetCount: document.styleSheets.length,
      bodyOverflowY: getComputedStyle(document.body).overflowY,
      buttonClass: button?.className ?? null,
      buttonStyle,
      overlayStyles,
    };
  });
}

function buildOverlayProbe() {
  const viteBin = path.join(UI_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
  console.log('test:csp: building overlay probe into dist-csp/');
  execFileSync(process.execPath, [viteBin, 'build', '--config', PROBE_CONFIG], {
    cwd: UI_ROOT,
    stdio: 'inherit',
  });
}

async function installCspRecorder(page, consoleErrors, label) {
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
  await page.evaluateOnNewDocument(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push({
        directive: event.violatedDirective,
        blockedURI: event.blockedURI,
        sourceFile: event.sourceFile,
        lineNumber: event.lineNumber,
      });
    });
  });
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

    // 3. Mount every overlay class in an isolated probe bundle. Overlays often
    //    inject styles only when opened, so this must be checked in the open
    //    state rather than inferred from the shell pages.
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
        await probePage.setViewport({ width: 1280, height: 800 });
        await installCspRecorder(probePage, consoleCspErrors, 'overlay-probe');
        await probePage.goto(`${probe.origin}/ui/`, { waitUntil: 'networkidle0' });
        await probePage.waitForSelector('.csp-probe', { timeout: 15_000 });
        for (const selector of [
          '.ant-modal-container',
          '.ant-select-dropdown',
          '.ant-dropdown-menu',
          '.ant-tooltip-container',
        ]) {
          await probePage.waitForSelector(selector, { timeout: 15_000 });
        }
        await new Promise((resolve) => setTimeout(resolve, 250));
        probeState = await readCspState(probePage);

        if (probeState.styleElements.length !== 0) {
          const attributed = probeState.styleElements.map(
            (styleElement) => `${describeRuntimeStyle(styleElement)} :: ${styleElement}`,
          );
          fail(
            `overlay probe page /ui/ (dist-csp) contains ` +
              `${probeState.styleElements.length} <style> element(s): ` +
              JSON.stringify(attributed, null, 2),
          );
        } else {
          pass('overlay probe has zero <style> elements with Modal/Select/Dropdown/Tooltip open');
        }

        // The runtime scroll lock is disabled, so the static stylesheet rule
        // must still keep the document from scrolling behind the open modal.
        if (probeState.bodyOverflowY !== 'hidden') {
          fail(`static scroll lock did not apply: body overflow-y=${probeState.bodyOverflowY}`);
        } else {
          pass('static stylesheet applies the modal scroll lock (body overflow-y=hidden)');
        }

        for (const [name, style] of Object.entries(probeState.overlayStyles)) {
          if (style === null) {
            fail(`overlay probe did not mount ${name}`);
          } else if (
            style.backgroundColor === 'rgba(0, 0, 0, 0)' ||
            style.backgroundColor === 'transparent' ||
            style.display === 'none'
          ) {
            fail(
              `overlay ${name} is unstyled: background=${style.backgroundColor}, ` +
                `display=${style.display}`,
            );
          } else {
            pass(
              `overlay ${name} styles applied: background=${style.backgroundColor}, ` +
                `radius=${style.borderTopLeftRadius}`,
            );
          }
        }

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

    const violations = [
      ...loginState.violations,
      ...shellState.violations,
      ...(probeState?.violations ?? []),
    ];
    if (violations.length > 0) {
      fail(`${violations.length} CSP violation(s): ${JSON.stringify(violations, null, 2)}`);
    } else {
      pass('zero CSP violations across /, /ui/login, /ui/capture and the overlay probe');
    }
    if (consoleCspErrors.length > 0) {
      fail(`console reported CSP errors: ${JSON.stringify(consoleCspErrors, null, 2)}`);
    } else {
      pass('console reported no CSP errors');
    }
  } finally {
    await browser?.close().catch(() => undefined);
    await new Promise((resolve) => server.close(resolve));
  }

  if (failures.length > 0) {
    console.error(`test:csp: ${failures.length} assertion(s) failed`);
    process.exit(1);
  }
  console.log('test:csp: all assertions passed');
}

main().catch((error) => {
  console.error(`test:csp: crashed: ${error?.stack ?? error}`);
  process.exit(1);
});
