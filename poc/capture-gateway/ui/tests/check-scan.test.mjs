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

import { scanInlineStyles, scanText } from '../scripts/check-scan.mjs';

const FIXTURES = path.join(import.meta.dirname, 'scan-fixtures');

function scanFixture(name) {
  return scanText(name, readFileSync(path.join(FIXTURES, name), 'utf8'));
}

const POSITIVE_FIXTURES = ['positive-js-diagnostics.js', 'positive-js-namespaces.js'];

const NEGATIVE_FIXTURES = [
  ['negative-js-fetch.js', /loading position/],
  ['negative-js-xhr-open.js', /loading position/],
  ['negative-js-src-assign.js', /loading position/],
  ['negative-js-sourcemap.js', /external reference/],
  ['negative-js-no-owner.js', /outside that dependency's chunk/],
  ['negative-js-query.js', /query or fragment/],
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
