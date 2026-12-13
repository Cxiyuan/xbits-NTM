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
 * The gate has two stages.
 *
 * 1. Source inventory. Every pattern is run over the whole installed
 *    `@arco-design/web-react/es/**` tree, not only over a remembered file, and
 *    every hit is printed with its file and line. This proves the patterns are
 *    not empty checks and that the known-site table below is still exhaustive.
 *    Arco 2.66.19 has exactly three call sites:
 *      a. `es/Input/autoSizeTextAreaHeight.js` — hidden mirror textarea,
 *         reached only by `Input.TextArea` with `autoSize`.
 *      b. `es/_hooks/useWatermark/index.js` — reached only by `Watermark`.
 *      c. `es/Typography/useCssEllipsis.js` — a `CSS.supports` fallback probe
 *         on a detached element. It only runs where `window.CSS.supports` is
 *         missing; the target browser has it, so this is a known false
 *         positive. It is still listed, marked 人工确认, and still counts as a
 *         hit: if it reaches the bundle the gate rejects the build.
 *    A hit that is not in the table fails the gate (fail closed) so an upgrade
 *    cannot move a write site into the bundle unnoticed.
 *
 * 2. Bundle scan. The same patterns run over `dist/*.js`; any occurrence fails.
 *    Each hit is attributed to a known site through its trigger marker, or
 *    reported as unattributed.
 *
 * Overlay positioning goes through React's `style` prop (CSSOM), which the
 * strict-CSP browser test verifies empirically.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const PACKAGE_ROOT = path.join(UI_ROOT, 'node_modules', '@arco-design', 'web-react');
const ARCO_ES = path.join(PACKAGE_ROOT, 'es');

const SITE_PATTERNS = [
  { label: 'setAttribute("style"', regex: /setAttribute\("style"/g },
  { label: "setAttribute('style'", regex: /setAttribute\('style'/g },
];

// `.cssText` has no call site in Arco 2.66.19, so it is not part of the source
// inventory; it stays in the bundle rule because it is a forbidden write no
// matter which dependency introduces it.
const CSS_TEXT_PATTERN = { label: '.cssText', regex: /\.cssText/g };

const BUNDLE_PATTERNS = [...SITE_PATTERNS, CSS_TEXT_PATTERN];

/**
 * The exhaustive table of string style-attribute writes in the installed
 * package, keyed by package-relative path. `marker` is the surrounding source
 * text that identifies the call site after minification.
 */
const KNOWN_SITES = {
  'es/Input/autoSizeTextAreaHeight.js': {
    id: 'textarea',
    trigger: 'Input.TextArea with autoSize',
    marker: /min-height:\s*0\s*!important/,
    pattern: /setAttribute\('style'/,
    status: 'avoided',
    note: 'hidden mirror textarea; this baseline never sets autoSize',
  },
  'es/_hooks/useWatermark/index.js': {
    id: 'watermark',
    trigger: 'Watermark',
    marker: /background-repeat:\s*repeat/,
    pattern: /setAttribute\('style'/,
    status: 'avoided',
    note: 'this baseline does not render Watermark',
  },
  'es/Typography/useCssEllipsis.js': {
    id: 'typography-css-ellipsis',
    trigger: 'Typography CSS ellipsis feature probe',
    marker: /CSS\.supports|typeof elem\.style\[key\]/,
    pattern: /setAttribute\("style"/,
    status: 'manual-review',
    note: '人工确认: only runs when window.CSS.supports is missing (detached probe); still counts as a hit',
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

function lineAt(source, offset) {
  const line = source.slice(0, offset).split('\n').length;
  const start = source.lastIndexOf('\n', Math.max(0, offset - 1)) + 1;
  const end = source.indexOf('\n', offset);
  const text = source.slice(start, end === -1 ? undefined : end).trim();
  return { line, text };
}

function snippetAt(source, offset) {
  return source.slice(Math.max(0, offset - 80), offset + 120).replace(/\s+/g, ' ');
}

function fail(message) {
  console.error(`check:csp-strings: ${message}`);
  process.exit(1);
}

/**
 * Stage 1: run every pattern over the installed sources and print each hit.
 * The table must be exhaustive and every pattern must hit at least one file.
 */
function auditArcoSources() {
  if (!listJavaScriptFiles(ARCO_ES).length) {
    fail(`${ARCO_ES} has no JavaScript files; the Arco dependency is not installed`);
  }
  const seen = new Map(Object.keys(KNOWN_SITES).map((key) => [key, 0]));
  const hitsByPattern = new Map(SITE_PATTERNS.map((pattern) => [pattern.label, 0]));
  const unclassified = [];

  for (const file of listJavaScriptFiles(ARCO_ES)) {
    const relative = path.relative(PACKAGE_ROOT, file).split(path.sep).join('/');
    const source = readFileSync(file, 'utf8');
    for (const pattern of SITE_PATTERNS) {
      for (const match of source.matchAll(pattern.regex)) {
        const offset = match.index ?? 0;
        const { line } = lineAt(source, offset);
        hitsByPattern.set(pattern.label, hitsByPattern.get(pattern.label) + 1);
        const site = KNOWN_SITES[relative];
        if (site === undefined) {
          unclassified.push(`${relative}:${line} ${pattern.label}`);
          console.log(
            `check:csp-strings: source ${relative}:${line}: ${pattern.label} [UNCLASSIFIED] :: ` +
              snippetAt(source, offset),
          );
          continue;
        }
        seen.set(relative, seen.get(relative) + 1);
        const label = site.status === 'manual-review' ? `人工确认 (${site.id})` : site.id;
        console.log(
          `check:csp-strings: source ${relative}:${line}: ${pattern.label} [${label}] ` +
            `trigger: ${site.trigger} :: ${snippetAt(source, offset)}`,
        );
      }
    }
  }

  console.log('check:csp-strings: pattern inventory over the installed Arco sources:');
  for (const pattern of SITE_PATTERNS) {
    const count = hitsByPattern.get(pattern.label);
    if (count === 0) {
      fail(
        `pattern ${pattern.label} matched no file under ${path.relative(UI_ROOT, ARCO_ES)}; ` +
          'the pattern is stale, so the bundle scan would be an empty check',
      );
    }
    console.log(`check:csp-strings:   ${pattern.label}: ${count} hit(s)`);
  }

  for (const [relative, site] of Object.entries(KNOWN_SITES)) {
    const absolute = path.join(PACKAGE_ROOT, relative);
    let source;
    try {
      source = readFileSync(absolute, 'utf8');
    } catch (error) {
      fail(
        `cannot read ${relative} (${error.code ?? error.message}); ` +
          'the Arco dependency moved or is not installed',
      );
    }
    const match = site.pattern.exec(source);
    if (match === null) {
      fail(
        `${relative} no longer contains ${site.pattern}; the known-site table is stale, ` +
          'update it before trusting the bundle scan',
      );
    }
    if (!site.marker.test(source)) {
      fail(`${relative} matched ${site.pattern} but the ${site.id} marker is missing; the call site changed shape`);
    }
    if ((seen.get(relative) ?? 0) === 0) {
      fail(`${relative} is in the known-site table but the inventory did not match it`);
    }
    const { line, text } = lineAt(source, match.index);
    console.log(
      `check:csp-strings: known site ${site.id} (${site.trigger}) ${relative}:${line}: ${text}` +
        (site.note === undefined ? '' : ` — ${site.note}`),
    );
  }

  if (unclassified.length > 0) {
    fail(
      `${unclassified.length} string style write(s) outside the known-site table: ` +
        `${unclassified.join(', ')}; review each one and add it to KNOWN_SITES before ` +
        'trusting the bundle scan',
    );
  }

  console.log(
    `check:csp-strings: ${Object.keys(KNOWN_SITES).length}/${Object.keys(KNOWN_SITES).length} ` +
      `known Arco write sites located in ${listJavaScriptFiles(ARCO_ES).length} source file(s)`,
  );
}

/** Attribute a bundle hit to a known site by its minified-context marker. */
function attribute(context) {
  for (const site of Object.values(KNOWN_SITES)) {
    if (site.marker.test(context)) {
      return site;
    }
  }
  return null;
}

auditArcoSources();

if (!statSync(DIST_DIR, { throwIfNoEntry: false })?.isDirectory()) {
  fail('dist/ is missing; run `npm run build` first');
}

const files = listJavaScriptFiles(DIST_DIR);
if (files.length === 0) {
  fail('dist/ has no JavaScript assets; run `npm run build` first');
}
let occurrences = 0;
for (const file of files) {
  const source = readFileSync(file, 'utf8');
  const relative = path.relative(DIST_DIR, file);
  for (const pattern of BUNDLE_PATTERNS) {
    for (const match of source.matchAll(pattern.regex)) {
      occurrences += 1;
      const offset = match.index ?? 0;
      const site = attribute(source.slice(Math.max(0, offset - 3000), offset + 3000));
      const owner =
        site === null
          ? 'unattributed'
          : site.status === 'manual-review'
            ? `人工确认 ${site.id}`
            : `${site.id} (${site.trigger})`;
      console.error(
        `check:csp-strings: ${relative}@${offset}: ${pattern.label} [known item: ${owner}] :: ` +
          snippetAt(source, offset),
      );
    }
  }
}

if (occurrences > 0) {
  fail(
    `${occurrences} forbidden runtime style write(s); style-src-attr 'none' blocks these calls`,
  );
}

console.log(
  `check:csp-strings: 0 forbidden runtime style write(s) across ${files.length} file(s); ` +
    'known items absent from dist: Arco autoSize TextArea, Arco Watermark, Arco CSS-ellipsis probe',
);
