#!/usr/bin/env node
/**
 * Fail the build when dist/ references anything outside the bundle: remote
 * hosts, protocol-relative URLs, external stylesheets/fonts/icons, or a
 * sourceMappingURL pointing off-origin.
 *
 * Allowed absolute addresses (the only two exceptions, both documented):
 *  - `http://www.w3.org/...` — XML/SVG/XLink namespaces. React DOM emits these
 *    namespace identifiers for SVG/MathML elements; they are not fetched.
 *  - `http://localhost` — react-router's internal base used to resolve
 *    relative URLs when no document location is available. It is a loopback
 *    identifier, never a remote host.
 *
 * Every other absolute address is reported with its file, byte offset, the
 * line snippet, and — when it is a known upstream documentation link — the
 * owning dependency. Third-party documentation links (react.dev,
 * reactrouter.com, github.com, …) are not stripped from the bundle: if one
 * appears, CI fails and the attribution below is reported for a decision.
 *
 * The same pass reports runtime inline-style writes in dist/*.js
 * (`setAttribute("style")`, `setAttribute('style')`, `.cssText`). Under
 * `style-src-attr 'none'` those calls are CSP violations, so they fail here as
 * well and name the chunk that contains them.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const ALLOWED_URL_PREFIXES = ['http://www.w3.org/'];
const LOOPBACK_URL = /^http:\/\/localhost(?::\d+)?(?:[/?#]|$)/;

const ABSOLUTE_URL = /https?:\/\/[^\s"'`<>()\\]+/g;
const PROTOCOL_RELATIVE_ATTRIBUTE =
  /(?:href|src|action|srcset|poster|data)\s*=\s*["']\s*\/\/[^"'\s]/gi;
const CSS_EXTERNAL_REFERENCE = /(?:@import\s+|url\(\s*)["']?(?:https?:)?\/\//gi;
const EXTERNAL_SOURCE_MAP = /\/\/[#@]\s*sourceMappingURL\s*=\s*(?:https?:)?\/\//gi;

const INLINE_STYLE_PATTERNS = [
  { label: 'setAttribute("style"', pattern: /setAttribute\("style"/g },
  { label: "setAttribute('style'", pattern: /setAttribute\('style'/g },
  { label: '.cssText', pattern: /\.cssText/g },
];

/**
 * Upstream documentation links that are intentionally not rewritten. Each one
 * fails the scan until the coordinator decides whether the owning dependency is
 * acceptable; the tag keeps the CI output attributable without erasing bytes.
 */
const VENDOR_DOCUMENTATION_ATTRIBUTION = [
  {
    prefix: 'https://react.dev/errors/',
    dependency: 'react-dom@19.3.1 (production error URLs)',
  },
  {
    prefix: 'https://reactrouter.com/en/main/',
    dependency: 'react-router@7.18.7 (router configuration error URLs)',
  },
  {
    prefix: 'https://github.com/ungap/url-search-params',
    dependency: 'react-router@7.18.7 (bundled @ungap/url-search-params notice)',
  },
];

function attributeUrl(url) {
  return (
    VENDOR_DOCUMENTATION_ATTRIBUTION.find((entry) => url.startsWith(entry.prefix))
      ?.dependency ?? null
  );
}

const violations = [];
const cspStringViolations = [];
const cspStringCounts = new Map();

function fail(message) {
  console.error(`check:scan: ${message}`);
  process.exit(1);
}

function scanFile(relativePath) {
  const absolutePath = path.join(DIST_DIR, relativePath);
  const buffer = readFileSync(absolutePath);
  if (buffer.includes(0)) {
    return; // binary asset, nothing to scan
  }
  const text = buffer.toString('utf8');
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
    const allowed =
      ALLOWED_URL_PREFIXES.some((prefix) => url.startsWith(prefix)) ||
      LOOPBACK_URL.test(url);
    if (!allowed) {
      const dependency = attributeUrl(url);
      const owner = dependency === null ? '' : ` [dependency: ${dependency}]`;
      record(`external URL ${url}${owner}`, match.index ?? 0);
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

  if (!relativePath.endsWith('.js')) {
    return;
  }
  for (const { label, pattern } of INLINE_STYLE_PATTERNS) {
    const count = [...text.matchAll(pattern)].length;
    if (count === 0) {
      continue;
    }
    const key = `${relativePath} :: ${label}`;
    cspStringCounts.set(key, count);
    cspStringViolations.push(`${relativePath}: ${count} occurrence(s) of ${label}`);
  }
}

function collectFiles(directory, prefix = '') {
  const collected = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      collected.push(...collectFiles(path.join(directory, entry.name), `${prefix}${entry.name}/`));
    } else if (entry.isFile()) {
      collected.push(`${prefix}${entry.name}`);
    }
  }
  return collected;
}

if (!statSync(DIST_DIR, { throwIfNoEntry: false })?.isDirectory()) {
  fail('dist/ is missing; run `npm run build` first');
}

// Scan web assets only. Generated reports and packaging inputs (SBOM,
// size report, manifest, SHA256SUMS, tar.zst) contain registry/package URLs
// that are not loaded by the browser and are validated by their own gates.
const SCANNABLE_EXTENSIONS = new Set(['.html', '.js', '.mjs', '.css', '.svg']);
const files = collectFiles(DIST_DIR)
  .filter((file) => SCANNABLE_EXTENSIONS.has(path.extname(file)))
  .sort();
if (files.length === 0) {
  fail('dist/ does not contain any scannable web assets');
}

for (const file of files) {
  scanFile(file);
}

if (cspStringCounts.size > 0) {
  console.error('check:scan: runtime inline-style write report (CSP style-src-attr \'none\')');
  for (const [key, count] of [...cspStringCounts.entries()].sort()) {
    console.error(`check:scan:   ${key}: ${count}`);
  }
}

if (violations.length > 0 || cspStringViolations.length > 0) {
  for (const violation of violations) {
    console.error(`check:scan: ${violation}`);
  }
  for (const violation of cspStringViolations) {
    console.error(`check:scan: ${violation}`);
  }
  fail(
    `${violations.length} external reference(s) and ${cspStringViolations.length} ` +
      `inline-style write(s) found across ${files.length} scanned file(s) in dist/`,
  );
}

console.log(
  `check:scan: ${files.length} file(s), no external references and no inline-style writes`,
);
