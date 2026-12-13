/**
 * Classifier fixtures for `scripts/check-scan.mjs`.
 *
 * A scan that only ever runs on the real bundle cannot prove the classifier is
 * still able to reject anything, so both directions run in CI: the positives
 * must pass, and every negative must be rejected for its own reason. Fixtures
 * live in `tests/scan-fixtures/`, never in `dist/`, and are not counted in the
 * size budget.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { ALLOWED_DIAGNOSTIC_URLS, classifyFile, scanInlineStyles, scanText } from '../scripts/check-scan.mjs';

const FIXTURES = path.join(import.meta.dirname, 'scan-fixtures');

function scanFixture(name) {
  return scanText(name, readFileSync(path.join(FIXTURES, name), 'utf8'));
}

function classifyFixture(name) {
  return classifyFile(name, readFileSync(path.join(FIXTURES, name), 'utf8'));
}

const POSITIVE_FIXTURES = ['positive-js-diagnostics.js', 'positive-js-namespaces.js'];

const NEGATIVE_FIXTURES = [
  ['negative-js-fetch.js', /loading position/],
  ['negative-js-xhr-open.js', /loading position/],
  ['negative-js-src-assign.js', /loading position/],
  ['negative-js-sourcemap.js', /external reference/],
  ['negative-js-no-owner.js', /outside that dependency's chunk/],
  ['negative-js-query.js', /documentation URL with a query or fragment/],
  ['negative-js-errors-extra-segment.js', /documentation URL with an unexpected remainder "418\/extra"/],
  ['negative-js-ungap-version-segment.js', /documentation URL with an unexpected remainder "\/v2"/],
  ['negative-js-unknown-host.js', /external URL/],
  ['negative-html-link.html', /absolute address in a static asset/],
  ['negative-css-url.css', /absolute address in a static asset/],
  ['negative-css-import.css', /absolute address in a static asset/],
];

test('positive fixtures carry only dependency-bound diagnostics and namespaces', () => {
  for (const name of POSITIVE_FIXTURES) {
    assert.deepEqual(scanFixture(name), [], `${name} must pass the scan`);
  }
});

test('positive fixtures cover the three real vendor literals with their exact remainder', () => {
  // Each entry is the URL as the bundle writes it and the text that follows the
  // documented prefix. If a package upgrade appends a path segment, the
  // remainder assertion fails before the classifier silently accepts it.
  const expected = [
    ['https://react.dev/errors/', ''],
    ['https://reactrouter.com/en/main/routers/picking-a-router.', 'routers/picking-a-router.'],
    ['https://github.com/ungap/url-search-params.', '.'],
  ];
  const { violations, allowlisted } = classifyFixture('positive-js-diagnostics.js');
  assert.deepEqual(violations, []);
  const accepted = allowlisted.map((entry) => entry.url).sort();
  assert.deepEqual(
    accepted,
    expected.map(([url]) => url).sort(),
    'the positive fixture must exercise exactly the three dependency-bound literals',
  );
  for (const [url, remainder] of expected) {
    const entry = ALLOWED_DIAGNOSTIC_URLS.find((candidate) => url.startsWith(candidate.prefix));
    assert.ok(entry !== undefined, `${url} must match a documented prefix`);
    assert.equal(url.slice(entry.prefix.length), remainder, `${url} remainder`);
    assert.ok(entry.remainder.test(remainder), `${url} remainder must pass its own pattern`);
  }
});

test('negative fixtures are each rejected for their own reason', () => {
  for (const [name, reason] of NEGATIVE_FIXTURES) {
    const violations = scanFixture(name);
    assert.ok(violations.length > 0, `${name} must be rejected`);
    assert.ok(
      violations.some((violation) => reason.test(violation)),
      `${name} must be rejected with ${reason}, got: ${violations.join(' | ')}`,
    );
  }
});

test('the diagnostics allowlist is bound to prefixes, not bare hosts', () => {
  const violations = scanText(
    'assets/owned.js',
    'var template = "Minified React error #418";\n' +
      'var url = "https://react.dev/docs/installation";\n',
  );
  assert.equal(violations.length, 1);
  assert.match(violations[0], /external URL/);
  assert.match(violations[0], /https:\/\/react\.dev\/docs\/installation/);
});

test('inline-style writes are reported separately from external references', () => {
  const text =
    'var template = "Minified React error #418";\n' +
    'el.setAttribute("style", "left: 1px");\n' +
    'other.style.cssText = "left: 2px";\n';
  assert.deepEqual(scanText('assets/owned.js', text), []);
  const findings = scanInlineStyles('assets/owned.js', text);
  assert.deepEqual(
    findings.map((finding) => finding.count),
    [1, 1],
  );
});
