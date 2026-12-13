#!/usr/bin/env node
/**
 * Enforce the compressed asset budget for the UI bundle.
 *
 * Every non-sourcemap file under dist/ is gzip-compressed with `gzip -9` and
 * the total compressed size must stay at or below 3 MiB. The per-file report is
 * written to dist/ui-size-report.json so the CI artifact can carry it.
 */
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const REPORT_PATH = path.join(DIST_DIR, 'ui-size-report.json');
const LIMIT_BYTES = 3_145_728;
const METHOD = 'gzip -9';

// Packaging outputs and the reports themselves are not delivered assets.
const SKIP_DIRECTORIES = new Set(['ui-artifact']);
const SKIP_FILES = new Set([
  'ui-size-report.json',
  'ui-sbom.cdx.json',
  'SHA256SUMS',
  'manifest.json',
]);

function fail(message) {
  console.error(`check:size: ${message}`);
  process.exit(1);
}

function collectFiles(directory, prefix = '') {
  const collected = [];
  const entries = readdirSync(directory, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRECTORIES.has(entry.name)) {
        continue;
      }
      collected.push(...collectFiles(path.join(directory, entry.name), `${prefix}${entry.name}/`));
      continue;
    }
    if (!entry.isFile()) {
      continue;
    }
    if (entry.name.endsWith('.map') || SKIP_FILES.has(entry.name) || entry.name.endsWith('.tar.zst')) {
      continue;
    }
    collected.push(`${prefix}${entry.name}`);
  }
  return collected;
}

function gzipSize(absolutePath) {
  return execFileSync('gzip', ['-9', '-c', absolutePath], {
    maxBuffer: 256 * 1024 * 1024,
  }).length;
}

if (!statSync(DIST_DIR, { throwIfNoEntry: false })?.isDirectory()) {
  fail('dist/ is missing; run `npm run build` first');
}

const files = collectFiles(DIST_DIR);
if (files.length === 0) {
  fail('dist/ does not contain any build output');
}

const entries = files.map((relativePath) => {
  const absolutePath = path.join(DIST_DIR, relativePath);
  return {
    path: relativePath,
    raw_bytes: statSync(absolutePath).size,
    gzip_bytes: gzipSize(absolutePath),
  };
});

const totalRawBytes = entries.reduce((sum, entry) => sum + entry.raw_bytes, 0);
const totalCompressedBytes = entries.reduce((sum, entry) => sum + entry.gzip_bytes, 0);

const report = {
  method: METHOD,
  limit_bytes: LIMIT_BYTES,
  total_raw_bytes: totalRawBytes,
  total_compressed_bytes: totalCompressedBytes,
  budget_used_ratio: Number((totalCompressedBytes / LIMIT_BYTES).toFixed(4)),
  files: entries,
  excluded: ['*.map', ...SKIP_FILES, '*.tar.zst', ...SKIP_DIRECTORIES],
};

writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

const percent = ((totalCompressedBytes / LIMIT_BYTES) * 100).toFixed(2);
for (const entry of entries) {
  console.log(
    `  ${entry.path}: ${entry.raw_bytes} raw / ${entry.gzip_bytes} gzip`,
  );
}
console.log(
  `check:size: ${totalCompressedBytes} compressed bytes (${percent}% of ${LIMIT_BYTES}) across ${entries.length} file(s)`,
);

if (totalCompressedBytes > LIMIT_BYTES) {
  fail(
    `compressed assets exceed the budget: ${totalCompressedBytes} > ${LIMIT_BYTES} bytes`,
  );
}

// Keep a literal read so an empty report can never silently pass.
if (readFileSync(REPORT_PATH, 'utf8').trim().length === 0) {
  fail('failed to write the size report');
}
