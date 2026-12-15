#!/usr/bin/env node
/**
 * Enforce the compressed asset budget for the UI bundle.
 *
 * The build output is packed into a deterministic tar (stable sort, epoch
 * mtime, root-owned, explicit format) and that archive stream is compressed
 * with `gzip -9`; the compressed stream size must stay at or below 3 MiB.
 * A per-file raw inventory plus the measured stream sizes are written to
 * dist/ui-size-report.json so the CI artifact can carry them.
 */
import { execFileSync } from 'node:child_process';
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const REPORT_PATH = path.join(DIST_DIR, 'ui-size-report.json');
const LIMIT_BYTES = 3_145_728;
const MAIN_CHUNK_WARN_BYTES = 819_200;
const ARCHIVE_FORMAT = 'gnu';
const ARCHIVE_MTIME = '@0';
const METHOD = `stable tar (--sort=name, --mtime=${ARCHIVE_MTIME}, owner/group 0) + gzip -9`;

// Packaging outputs and the reports themselves are not delivered assets.
const SKIP_DIRECTORIES = new Set(['ui-artifact']);
const SKIP_FILES = new Set([
  'ui-size-report.json',
  'ui-csp-report.json',
  'ui-acceptance-report.json',
  'ui-fixture-report.json',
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

if (!statSync(DIST_DIR, { throwIfNoEntry: false })?.isDirectory()) {
  fail('dist/ is missing; run `npm run build` first');
}

const files = collectFiles(DIST_DIR);
if (files.length === 0) {
  fail('dist/ does not contain any build output');
}

const fileEntries = files.map((relativePath) => ({
  path: relativePath,
  raw_bytes: statSync(path.join(DIST_DIR, relativePath)).size,
}));
const totalRawBytes = fileEntries.reduce((sum, entry) => sum + entry.raw_bytes, 0);

const cssAssets = fileEntries.filter((entry) => entry.path.endsWith('.css'));
if (cssAssets.length === 0) {
  fail('dist/ does not contain a CSS asset; the static stylesheet was not emitted');
}
const cssCompressedBytes = cssAssets.reduce((sum, entry) => {
  const cssBuffer = readFileSync(path.join(DIST_DIR, entry.path));
  const gzipBytes = execFileSync('gzip', ['-9', '-c'], {
    input: cssBuffer,
    maxBuffer: 32 * 1024 * 1024,
  }).length;
  entry.gzip_bytes = gzipBytes;
  return sum + gzipBytes;
}, 0);
if (cssCompressedBytes > LIMIT_BYTES) {
  fail(
    `CSS assets exceed the budget on their own: ${cssCompressedBytes} > ${LIMIT_BYTES} bytes ` +
      `(${cssAssets.map((entry) => entry.path).join(', ')})`,
  );
}

// Main entry chunk: read the module script from index.html. This is a soft
// warning (800 KiB gzip -9), not a gate; the total compressed stream above
// remains the hard budget.
const indexHtml = readFileSync(path.join(DIST_DIR, 'index.html'), 'utf8');
const entryMatch = indexHtml.match(/<script[^>]+src="([^"]+\.js)"/);
let mainChunk = null;
if (entryMatch !== null) {
  const entryPath = entryMatch[1].replace(/^\/ui\//, '').replace(/^\//, '');
  const entry = fileEntries.find((file) => file.path === entryPath);
  if (entry !== undefined) {
    const entryBuffer = readFileSync(path.join(DIST_DIR, entry.path));
    const gzipBytes = execFileSync('gzip', ['-9', '-c'], {
      input: entryBuffer,
      maxBuffer: 32 * 1024 * 1024,
    }).length;
    entry.gzip_bytes = gzipBytes;
    mainChunk = {
      path: entry.path,
      raw_bytes: entry.raw_bytes,
      gzip_bytes: gzipBytes,
      warn_limit_bytes: MAIN_CHUNK_WARN_BYTES,
      warning: gzipBytes > MAIN_CHUNK_WARN_BYTES,
    };
  }
}

const workDir = mkdtempSync(path.join(tmpdir(), 'xbits-ui-size-'));
const tarPath = path.join(workDir, 'dist.tar');
let tarBytes;
let compressedStreamBytes;
try {
  execFileSync('tar', [
    '--create',
    '--file',
    tarPath,
    '--directory',
    DIST_DIR,
    '--sort=name',
    `--mtime=${ARCHIVE_MTIME}`,
    '--owner=0',
    '--group=0',
    '--numeric-owner',
    `--format=${ARCHIVE_FORMAT}`,
    '--no-recursion',
    ...files,
  ]);
  tarBytes = readFileSync(tarPath);
  compressedStreamBytes = execFileSync('gzip', ['-9', '-c'], {
    input: tarBytes,
    maxBuffer: 512 * 1024 * 1024,
  }).length;
} finally {
  rmSync(workDir, { recursive: true, force: true });
}

const report = {
  method: METHOD,
  archive_format: ARCHIVE_FORMAT,
  archive_sort: 'name',
  archive_mtime: ARCHIVE_MTIME,
  archive_owner: '0:0',
  compression: 'gzip -9',
  limit_bytes: LIMIT_BYTES,
  compressed_stream_bytes: compressedStreamBytes,
  tar_stream_bytes: tarBytes.length,
  total_raw_bytes: totalRawBytes,
  css_assets: cssAssets,
  css_compressed_bytes: cssCompressedBytes,
  main_chunk: mainChunk,
  budget_used_ratio: Number((compressedStreamBytes / LIMIT_BYTES).toFixed(4)),
  files: fileEntries,
  excluded: ['*.map', ...SKIP_FILES, '*.tar.zst', ...SKIP_DIRECTORIES],
};

writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

const percent = ((compressedStreamBytes / LIMIT_BYTES) * 100).toFixed(2);
for (const entry of fileEntries) {
  console.log(`  ${entry.path}: ${entry.raw_bytes} raw bytes`);
}
for (const entry of cssAssets) {
  console.log(`  CSS ${entry.path}: ${entry.raw_bytes} raw / ${entry.gzip_bytes} gzip -9 bytes`);
}
if (mainChunk === null) {
  console.warn('check:size: WARN main entry chunk was not identified from dist/index.html');
} else if (mainChunk.warning) {
  console.warn(
    `check:size: WARN main chunk ${mainChunk.path}: ${mainChunk.gzip_bytes} gzip -9 bytes ` +
      `> warning threshold ${MAIN_CHUNK_WARN_BYTES} bytes (not a gate)`,
  );
} else {
  console.log(
    `  main chunk ${mainChunk.path}: ${mainChunk.raw_bytes} raw / ` +
      `${mainChunk.gzip_bytes} gzip -9 bytes (warn > ${MAIN_CHUNK_WARN_BYTES})`,
  );
}
console.log(
  `check:size: ${compressedStreamBytes} compressed stream bytes (${percent}% of ${LIMIT_BYTES}) ` +
    `from ${tarBytes.length} tar bytes across ${fileEntries.length} file(s) using ${METHOD}`,
);

if (compressedStreamBytes > LIMIT_BYTES) {
  fail(
    `compressed stream exceeds the budget: ${compressedStreamBytes} > ${LIMIT_BYTES} bytes ` +
      `(${percent}% of the limit, method: ${METHOD})`,
  );
}

// Keep a literal read so an empty report can never silently pass.
if (readFileSync(REPORT_PATH, 'utf8').trim().length === 0) {
  fail('failed to write the size report');
}
