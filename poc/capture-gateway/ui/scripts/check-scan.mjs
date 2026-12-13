#!/usr/bin/env node
/**
 * Fail the build when dist/ references anything outside the bundle: remote
 * hosts, protocol-relative URLs, external stylesheets/fonts/icons, or a
 * sourceMappingURL pointing off-origin.
 *
 * Absolute addresses fall into four groups:
 *
 *  1. Namespaces — `http://www.w3.org/...`. React DOM emits these XML/SVG/XLink
 *     namespace identifiers for SVG/MathML elements; they are never fetched.
 *  2. Loopback — `http://localhost`. react-router's internal base used to
 *     resolve relative URLs when no document location is available.
 *  3. Dependency-bound diagnostics — the three vendor documentation links below.
 *     The prefix is only accepted inside a chunk that carries the owning
 *     dependency's fingerprint, and the remaining path must still look like a
 *     documentation slug (no query, no fragment). Used by no other package, the
 *     prefix fails like any other URL.
 *  4. Everything else — fails with file, byte offset, snippet and, when known,
 *     the owning dependency.
 *
 * Loading positions are fatal regardless of the list: an absolute address
 * within 120 bytes of `fetch(`, `.open(`, `importScripts(`, a `src`/`href`
 * attribute or assignment, `@import` or `sourceMappingURL` fails, because a
 * diagnostic URL moved into a loading position becomes a remote request.
 * `dist/**\/*.html` and `dist/**\/*.css` may not contain any absolute address
 * at all: static markup and stylesheets have no diagnostic文案 to carry.
 *
 * The same pass reports runtime inline-style writes in dist/*.js
 * (`setAttribute("style")`, `setAttribute('style')`, `.cssText`). Under
 * `style-src-attr 'none'` those calls are CSP violations, so they fail here as
 * well and name the chunk that contains them.
 *
 * `scanText()` is exported so the classifier can be unit-tested with positive
 * and negative fixtures (`tests/check-scan.test.mjs`); the fixtures live
 * outside `dist/` and are never shipped or counted in the size budget.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');

const NAMESPACE_URL_PREFIXES = ['http://www.w3.org/'];
const LOOPBACK_URL = /^http:\/\/localhost(?::\d+)?(?:[/?#]|$)/;

/**
 * Non-loading vendor documentation URLs. Each entry is bound to the dependency
 * that owns it: `fingerprint` must appear in the same file, otherwise the
 * prefix is not allowed. `remainder` validates what follows the prefix and is
 * written against the literals the installed packages actually emit:
 *   - react.dev: `''` — the error code is concatenated at runtime, so the
 *     bundle stops at the trailing slash. A bounded error code (1-4 digits) is
 *     tolerated for older builds; any further path segment is not.
 *   - react-router: `routers/picking-a-router.` — at most three slug segments,
 *     and the trailing sentence period the bundle keeps is allowed.
 *   - @ungap/url-search-params: `.` — the sentence period only, no path.
 * A query or fragment is rejected for every entry before `remainder` runs.
 */
const ALLOWED_DIAGNOSTIC_URLS = [
  {
    prefix: 'https://react.dev/errors/',
    dependency: 'react-dom@19.3.1',
    reason: 'production error URL template; the code is concatenated at runtime',
    fingerprint: /Minified React error/,
    remainder: /^(?:[0-9]{1,4})?$/,
  },
  {
    prefix: 'https://reactrouter.com/en/main/',
    dependency: 'react-router@7.18.7',
    reason: 'router configuration error URL',
    fingerprint: /Please change the parent <Route path=/,
    remainder: /^(?:[0-9A-Za-z._-]+\/){0,3}[0-9A-Za-z._-]*$/,
  },
  {
    prefix: 'https://github.com/ungap/url-search-params',
    dependency: 'react-router@7.18.7 (bundled @ungap/url-search-params)',
    reason: 'polyfill notice',
    fingerprint: /URLSearchParams/,
    remainder: /^\.?$/,
  },
];

const ABSOLUTE_URL = /https?:\/\/[^\s"'`<>()\\]+/g;
const PROTOCOL_RELATIVE_ATTRIBUTE =
  /(?:href|src|action|srcset|poster|data)\s*=\s*["']\s*\/\/[^"'\s]/gi;
const CSS_EXTERNAL_REFERENCE = /(?:@import\s+|url\(\s*)["']?(?:https?:)?\/\//gi;
const EXTERNAL_SOURCE_MAP = /\/\/[#@]\s*sourceMappingURL\s*=\s*(?:https?:)?\/\//gi;

/** Tokens that turn a string into a load. Checked ±120 bytes around a URL. */
const LOADING_TOKEN =
  /fetch\s*\(|\.open\s*\(|importScripts\s*\(|(?:src|href)\s*=\s*["'`]|@import|sourceMappingURL/;
const LOADING_WINDOW = 120;

const INLINE_STYLE_PATTERNS = [
  { label: 'setAttribute("style"', pattern: /setAttribute\("style"/g },
  { label: "setAttribute('style'", pattern: /setAttribute\('style'/g },
  { label: '.cssText', pattern: /\.cssText/g },
];

const SCRIPT_EXTENSIONS = new Set(['.js', '.mjs']);
const STATIC_EXTENSIONS = new Set(['.html', '.css']);
const NAMESPACE_EXTENSIONS = new Set(['.svg']);

function isJavaScript(relativePath) {
  return SCRIPT_EXTENSIONS.has(path.extname(relativePath));
}

function isStaticAsset(relativePath) {
  return STATIC_EXTENSIONS.has(path.extname(relativePath));
}

function diagnosingEntry(url) {
  return (
    ALLOWED_DIAGNOSTIC_URLS.find((entry) => url.startsWith(entry.prefix)) ?? null
  );
}

/**
 * Why an absolute URL is accepted, or a human-readable rejection reason.
 * `fileText` is required for the dependency binding.
 */
function classifyAbsoluteUrl(url, fileText, relativePath) {
  if (NAMESPACE_URL_PREFIXES.some((prefix) => url.startsWith(prefix))) {
    return { allowed: true, reason: 'XML/SVG namespace identifier' };
  }
  if (LOOPBACK_URL.test(url)) {
    return { allowed: true, reason: 'loopback base for relative URL resolution' };
  }
  if (isStaticAsset(relativePath) || NAMESPACE_EXTENSIONS.has(path.extname(relativePath))) {
    return {
      allowed: false,
      reason: 'absolute address in a static asset (html/css/svg)',
    };
  }
  const entry = diagnosingEntry(url);
  if (entry === null) {
    return { allowed: false, reason: 'external URL', dependency: null };
  }
  if (!entry.fingerprint.test(fileText)) {
    return {
      allowed: false,
      reason: `URL uses the ${entry.dependency} documentation prefix outside that dependency's chunk`,
      dependency: entry.dependency,
    };
  }
  const remainder = url.slice(entry.prefix.length);
  if (remainder.includes('?') || remainder.includes('#')) {
    return {
      allowed: false,
      reason: 'documentation URL with a query or fragment',
      dependency: entry.dependency,
    };
  }
  if (!entry.remainder.test(remainder)) {
    return {
      allowed: false,
      reason: `documentation URL with an unexpected remainder ${JSON.stringify(remainder)}`,
      dependency: entry.dependency,
    };
  }
  return {
    allowed: true,
    reason: `${entry.dependency} ${entry.reason}`,
    dependency: entry.dependency,
  };
}

function hasLoadingToken(text, offset, length) {
  const start = Math.max(0, offset - LOADING_WINDOW);
  const end = Math.min(text.length, offset + length + LOADING_WINDOW);
  return LOADING_TOKEN.test(text.slice(start, end));
}

/**
 * Pure classifier over one file's text. Returns the violations as strings that
 * start with `relativePath:line (byte offset)`, plus every accepted
 * dependency-bound diagnostic URL so CI can print the attribution instead of
 * silently passing.
 */
export function classifyFile(relativePath, text) {
  const violations = [];
  const allowlisted = [];
  const lines = text.split('\n');
  const record = (message, offset) => {
    const lineNumber = text.slice(0, offset).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 160);
    violations.push(
      `${relativePath}:${lineNumber} (byte ${offset}): ${message} :: ${snippet}`,
    );
  };

  for (const match of text.matchAll(ABSOLUTE_URL)) {
    const url = match[0];
    const offset = match.index ?? 0;
    if (isJavaScript(relativePath) && hasLoadingToken(text, offset, url.length)) {
      record(
        `absolute URL in a loading position (fetch/XHR/importScripts/src/href/@import/sourceMappingURL): ${url}`,
        offset,
      );
      continue;
    }
    const verdict = classifyAbsoluteUrl(url, text, relativePath);
    if (verdict.allowed) {
      if (verdict.dependency != null) {
        allowlisted.push({
          url,
          dependency: verdict.dependency,
          reason: verdict.reason,
        });
      }
    } else {
      const owner =
        verdict.dependency === null ? '' : ` [dependency: ${verdict.dependency}]`;
      record(`${verdict.reason}: ${url}${owner}`, offset);
    }
  }

  for (const pattern of [
    PROTOCOL_RELATIVE_ATTRIBUTE,
    CSS_EXTERNAL_REFERENCE,
    EXTERNAL_SOURCE_MAP,
  ]) {
    for (const match of text.matchAll(pattern)) {
      record(`external reference ${match[0].trim()}`, match.index ?? 0);
    }
  }

  return { violations, allowlisted };
}

/** Violations only; kept for the fixtures and any other caller. */
export function scanText(relativePath, text) {
  return classifyFile(relativePath, text).violations;
}

export function scanInlineStyles(relativePath, text) {
  const findings = [];
  if (!isJavaScript(relativePath)) {
    return findings;
  }
  for (const { label, pattern } of INLINE_STYLE_PATTERNS) {
    const count = [...text.matchAll(pattern)].length;
    if (count > 0) {
      findings.push({ key: `${relativePath} :: ${label}`, count });
    }
  }
  return findings;
}

export { ALLOWED_DIAGNOSTIC_URLS, LOADING_TOKEN };

function collectFiles(directory, prefix = '') {
  const collected = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      collected.push(
        ...collectFiles(path.join(directory, entry.name), `${prefix}${entry.name}/`),
      );
    } else if (entry.isFile()) {
      collected.push(`${prefix}${entry.name}`);
    }
  }
  return collected;
}

function fail(message) {
  console.error(`check:scan: ${message}`);
  process.exit(1);
}

function main() {
  if (!statSync(DIST_DIR, { throwIfNoEntry: false })?.isDirectory()) {
    fail('dist/ is missing; run `npm run build` first');
  }

  // Scan web assets only. Generated reports and packaging inputs (SBOM,
  // size/CSP reports, manifest, SHA256SUMS, tar.zst) contain registry/package
  // URLs that are not loaded by the browser and are validated by their own
  // gates.
  const SCANNABLE_EXTENSIONS = new Set(['.html', '.js', '.mjs', '.css', '.svg']);
  const files = collectFiles(DIST_DIR)
    .filter((file) => SCANNABLE_EXTENSIONS.has(path.extname(file)))
    .sort();
  if (files.length === 0) {
    fail('dist/ does not contain any scannable web assets');
  }

  const violations = [];
  const allowlisted = [];
  const cspStringFindings = [];
  for (const file of files) {
    const buffer = readFileSync(path.join(DIST_DIR, file));
    if (buffer.includes(0)) {
      continue; // binary asset, nothing to scan
    }
    const text = buffer.toString('utf8');
    const classified = classifyFile(file, text);
    violations.push(...classified.violations);
    allowlisted.push(
      ...classified.allowlisted.map((entry) => ({ ...entry, file })),
    );
    cspStringFindings.push(...scanInlineStyles(file, text));
  }

  if (allowlisted.length > 0) {
    console.log(
      `check:scan: ${allowlisted.length} dependency-bound diagnostic URL(s) accepted:`,
    );
    for (const entry of allowlisted) {
      console.log(
        `check:scan:   ${entry.file}: ${entry.url} ` +
          `[dependency: ${entry.dependency}; ${entry.reason}]`,
      );
    }
  }

  if (cspStringFindings.length > 0) {
    console.error(
      "check:scan: runtime inline-style write report (CSP style-src-attr 'none')",
    );
    for (const { key, count } of cspStringFindings) {
      console.error(`check:scan:   ${key}: ${count}`);
    }
  }

  if (violations.length > 0) {
    for (const violation of violations) {
      console.error(`check:scan: ${violation}`);
    }
  }
  if (violations.length > 0 || cspStringFindings.length > 0) {
    fail(
      `${violations.length} external reference(s) and ${cspStringFindings.length} ` +
        `inline-style write(s) found across ${files.length} scanned file(s) in dist/`,
    );
  }

  console.log(
    `check:scan: ${files.length} file(s), no external references and no inline-style writes`,
  );
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main();
}
