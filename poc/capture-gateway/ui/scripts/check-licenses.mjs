#!/usr/bin/env node
/**
 * Fail-closed license gate for runtime dependencies.
 *
 * Reads the CycloneDX SBOM produced by `npm sbom --omit=dev`, resolves every
 * component license (id, name, or SPDX expression) and rejects anything outside
 * the allowlist. A missing or unparseable license is a failure, never a pass.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const ALLOWLIST = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'CC0-1.0',
]);

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const defaultSbomPath = path.join(UI_ROOT, 'dist', 'ui-sbom.cdx.json');
const sbomPath = process.argv[2] === undefined ? defaultSbomPath : path.resolve(process.argv[2]);

function fail(message) {
  console.error(`check:licenses: ${message}`);
  process.exit(1);
}

function normalizeToken(token) {
  return token.replace(/[()]/g, '').trim();
}

function expressionTokens(expression) {
  return expression
    .split(/\s+(?:OR|AND|WITH)\s+/i)
    .map(normalizeToken)
    .filter((token) => token.length > 0);
}

function licensesFor(component) {
  const licenses = component.licenses;
  if (!Array.isArray(licenses) || licenses.length === 0) {
    return [];
  }
  const tokens = [];
  for (const entry of licenses) {
    if (typeof entry?.expression === 'string') {
      tokens.push(...expressionTokens(entry.expression));
      continue;
    }
    const id = entry?.license?.id;
    const name = entry?.license?.name;
    if (typeof id === 'string' && id.length > 0) {
      tokens.push(id.trim());
    } else if (typeof name === 'string' && name.length > 0) {
      tokens.push(name.trim());
    }
  }
  return tokens;
}

let sbom;
try {
  sbom = JSON.parse(readFileSync(sbomPath, 'utf8'));
} catch (error) {
  fail(`cannot read SBOM ${path.relative(UI_ROOT, sbomPath)}: ${error.message}`);
}

const components = Array.isArray(sbom.components) ? sbom.components : [];
if (components.length === 0) {
  fail('SBOM does not list any runtime components');
}

const offenders = [];
let checked = 0;
const licenseCounts = new Map();

for (const component of components) {
  const name = `${component.name ?? 'unknown'}@${component.version ?? 'unknown'}`;
  const tokens = licensesFor(component);
  if (tokens.length === 0) {
    offenders.push(`${name}: missing license`);
    continue;
  }
  checked += 1;
  for (const token of tokens) {
    licenseCounts.set(token, (licenseCounts.get(token) ?? 0) + 1);
    if (!ALLOWLIST.has(token)) {
      offenders.push(`${name}: ${token}`);
    }
  }
}

const summary = [...licenseCounts.entries()]
  .sort((a, b) => a[0].localeCompare(b[0]))
  .map(([license, count]) => `${license} x${count}`)
  .join(', ');

if (offenders.length > 0) {
  for (const offender of offenders) {
    console.error(`check:licenses: ${offender}`);
  }
  fail(`${offenders.length} license problem(s); allowlist is fixed`);
}

console.log(`check:licenses: ${checked} runtime component(s) within allowlist (${summary})`);
