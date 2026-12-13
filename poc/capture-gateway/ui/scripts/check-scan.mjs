#!/usr/bin/env node
/**
 * Fail the build when dist/ references anything outside the bundle: remote
 * hosts, protocol-relative URLs, external stylesheets/fonts/icons, or a
 * sourceMappingURL pointing off-origin.
 *
 * Allowed absolute addresses:
 *  - `http://www.w3.org/...` — XML/XLink namespaces emitted by React.
 *  - `http://localhost` — loopback base used by the router to resolve paths,
 *    never an external host.
 *
 * Third-party documentation links (react.dev, reactrouter.com, …) are stripped
 * at build time by the `xbits-strip-external-documentation-origins` plugin, so
 * any new external address fails CI here.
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

const violations = [];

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
    violations.push(`${relativePath}:${lineNumber}: ${message} :: ${snippet}`);
  };

  for (const match of text.matchAll(ABSOLUTE_URL)) {
    const url = match[0];
    const allowed =
      ALLOWED_URL_PREFIXES.some((prefix) => url.startsWith(prefix)) ||
      LOOPBACK_URL.test(url);
    if (!allowed) {
      record(`external URL ${url}`, match.index ?? 0);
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

const files = collectFiles(DIST_DIR).sort();
if (files.length === 0) {
  fail('dist/ does not contain any build output');
}

for (const file of files) {
  scanFile(file);
}

if (violations.length > 0) {
  for (const violation of violations) {
    console.error(`check:scan: ${violation}`);
  }
  fail(`${violations.length} external reference(s) found in dist/`);
}

console.log(`check:scan: ${files.length} file(s), no external references`);
