#!/usr/bin/env node
/**
 * Fail when the bundle can perform a CSP-forbidden runtime style write.
 *
 * The production policy contains `style-src-attr 'none'`. Per-property CSSOM
 * writes (`element.style.left = ...`, used by React's `style` prop) are allowed;
 * writing the whole `style` attribute as a string is blocked and violates the
 * directive:
 *   - `setAttribute("style", ...)` / `setAttribute('style', ...)`
 *   - `element.style.cssText = ...`
 *
 * Upstream Ant Design has exactly three such call sites, and the baseline
 * avoids all three features that reach them:
 *   1. `@rc-component/input/es/calculateNodeHeight.js` — hidden-textarea sizing,
 *      reached only by `Input.TextArea` with `autoSize`, `showCount` or
 *      `allowClear`. This baseline uses a plain TextArea with none of the three.
 *   2. `antd/es/watermark/useWatermark.js` — reached only by `Watermark`.
 *      This baseline does not use `Watermark`.
 *   3. `antd/es/upload/utils.js` — canvas measuring via `.cssText`, reached only
 *      by `Upload`. This baseline does not use `Upload`.
 *
 * `@rc-component/trigger` and `@rc-component/motion` contain neither pattern:
 * overlay positioning goes through React's `style` prop (CSSOM), which the
 * strict-CSP browser test verifies empirically.
 *
 * Any occurrence still fails this gate — the known-item table only explains
 * where it came from and which feature would have to be adopted intentionally
 * before this gate can be revisited.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');

const PATTERNS = [
  { label: 'setAttribute("style"', regex: /setAttribute\("style"/g, known: ['rc-input', 'watermark'] },
  { label: "setAttribute('style'", regex: /setAttribute\('style'/g, known: ['rc-input', 'watermark'] },
  { label: '.cssText', regex: /\.cssText/g, known: ['upload'] },
];

const KNOWN_ITEMS = {
  'rc-input': {
    owner: '@rc-component/input/es/calculateNodeHeight.js',
    trigger: 'Input.TextArea with autoSize, showCount or allowClear',
    marker: /min-height:0|visibility:hidden|position:absolute !important/,
  },
  watermark: {
    owner: 'antd/es/watermark/useWatermark.js',
    trigger: 'Watermark',
    marker: /ant-watermark|background-repeat:repeat/,
  },
  upload: {
    owner: 'antd/es/upload/utils.js',
    trigger: 'Upload',
    marker: /position: fixed; left: 0; top: 0; width:/,
  },
};

function listJavaScriptFiles(root) {
  const files = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const absolute = path.join(root, entry.name);
    if (entry.isDirectory()) {
      files.push(...listJavaScriptFiles(absolute));
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      files.push(absolute);
    }
  }
  return files.sort();
}

function classify(context, candidates) {
  for (const id of candidates) {
    const item = KNOWN_ITEMS[id];
    if (item.marker.test(context)) {
      return { id, ...item };
    }
  }
  return { id: 'unattributed', owner: 'unknown dependency', trigger: 'unknown feature' };
}

const files = listJavaScriptFiles(DIST_DIR);
if (files.length === 0) {
  console.error('check:csp-strings: dist/ has no JavaScript assets; run `npm run build` first');
  process.exit(1);
}

let occurrences = 0;
for (const file of files) {
  const source = readFileSync(file, 'utf8');
  const relative = path.relative(DIST_DIR, file);
  for (const pattern of PATTERNS) {
    for (const match of source.matchAll(pattern.regex)) {
      occurrences += 1;
      const offset = match.index ?? 0;
      const context = source.slice(Math.max(0, offset - 3000), offset + 3000);
      const known = classify(context, pattern.known);
      const snippet = source.slice(Math.max(0, offset - 80), offset + 120).replace(/\s+/g, ' ');
      console.error(
        `check:csp-strings: ${relative}@${offset}: ${pattern.label} ` +
          `[known item: ${known.owner}; trigger: ${known.trigger}] :: ${snippet}`,
      );
    }
  }
}

if (occurrences > 0) {
  console.error(
    `check:csp-strings: ${occurrences} forbidden runtime style write(s); ` +
      'style-src-attr \'none\' blocks these calls',
  );
  process.exit(1);
}

console.log(
  `check:csp-strings: 0 forbidden runtime style write(s) across ${files.length} file(s); ` +
    'known items absent: rc-input hidden textarea, antd Watermark, antd Upload',
);
