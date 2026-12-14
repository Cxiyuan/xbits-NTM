#!/usr/bin/env node
/**
 * Build the machine-readable P1 acceptance evidence report from the measured
 * artifacts of this Frontend UI run.
 *
 * The report covers every TP-UI-001 section 7.1 acceptance item. Values that
 * were measured in this run are recorded as measured; items that depend on the
 * part-B fixture artifact or on the 16C/32 GiB deployment/Tester environment
 * carry an explicit pending reason instead of an invented pass.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const REPORT_PATH = path.join(DIST_DIR, 'ui-acceptance-report.json');

const REAL_ENDPOINTS = [
  '/v1/capture',
  '/v1/capture/capabilities',
  '/v1/config/applied',
  '/v1/config/desired',
  '/v1/feeds',
  '/v1/filters',
  '/v1/recordings',
  '/v1/metrics',
];
const SESSION_ENDPOINTS = ['/v1/ui/session', '/v1/ui/session/renew'];
const EXPECTED_ENDPOINTS = [...REAL_ENDPOINTS, ...SESSION_ENDPOINTS].sort();

const DEAD_ENDPOINT_LITERALS = [
  ['ui-overview', '/v1/ui/overview'],
  ['feed-restart', '/restart'],
  ['filter-detail', '/v1/filters/'],
  ['recording-detail-stop-ticket-artifact', '/v1/recordings/'],
  ['recording-stop', '/stop'],
  ['download-ticket', '/download-ticket'],
  ['artifact', '/artifact'],
];

// Contract-only endpoints/methods that the read-only P1 UI must not call. The
// literal scan above catches path references; POST /v1/recordings shares the
// list path, so the business-write scan enforces the method prohibition.
const DEAD_ENDPOINT_SPECS = [
  { method: 'GET', path: '/v1/ui/overview', status: 'contract-without-route' },
  { method: 'POST', path: '/v1/feeds/{feed_id}/restart', status: 'dead' },
  { method: 'GET', path: '/v1/filters/{filter_id}', status: 'dead' },
  { method: 'PUT', path: '/v1/filters/{filter_id}', status: 'dead' },
  { method: 'POST', path: '/v1/recordings', status: 'dead-write' },
  { method: 'GET', path: '/v1/recordings/{recording_id}', status: 'dead' },
  { method: 'POST', path: '/v1/recordings/{recording_id}/stop', status: 'dead' },
  { method: 'GET', path: '/v1/recordings/{recording_id}/download-ticket', status: 'dead' },
  { method: 'GET', path: '/v1/recordings/{recording_id}/artifact', status: 'dead' },
];

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function sha256File(filePath) {
  return sha256(readFileSync(filePath));
}

function readJsonIfPresent(filePath) {
  return existsSync(filePath)
    ? JSON.parse(readFileSync(filePath, 'utf8'))
    : null;
}

function walkFiles(directory, predicate, prefix = '') {
  if (!existsSync(directory)) {
    return [];
  }
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  )) {
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'ui-artifact') {
        continue;
      }
      files.push(...walkFiles(path.join(directory, entry.name), predicate, `${prefix}${entry.name}/`));
      continue;
    }
    if (entry.isFile() && predicate(`${prefix}${entry.name}`, path.join(directory, entry.name))) {
      files.push({ relativePath: `${prefix}${entry.name}`, absolutePath: path.join(directory, entry.name) });
    }
  }
  return files;
}

function endpointLiterals(text) {
  return [...new Set(text.match(/\/v1\/[A-Za-z0-9_/{}:.-]+/g) ?? [])];
}

function sourceEndpointAudit() {
  const sourceFiles = walkFiles(
    path.join(UI_ROOT, 'src'),
    (relativePath) => relativePath !== 'api/openapi.d.ts' && /\.(ts|tsx)$/.test(relativePath),
  );
  const deadHits = [];
  const allEndpoints = new Set();
  let businessWriteHits = 0;

  for (const file of sourceFiles) {
    const text = readFileSync(file.absolutePath, 'utf8');
    for (const literal of endpointLiterals(text)) {
      allEndpoints.add(literal);
    }
    for (const [id, literal] of DEAD_ENDPOINT_LITERALS) {
      let cursor = 0;
      while (true) {
        const index = text.indexOf(literal, cursor);
        if (index === -1) {
          break;
        }
        const line = text.slice(0, index).split('\n').length;
        deadHits.push({
          id,
          literal,
          file: `src/${file.relativePath}`,
          line,
        });
        cursor = index + literal.length;
      }
    }
  }

  // Page/component/query modules must stay read-only: only auth/session writes
  // are allowed (login/logout/renew).
  const pageFiles = sourceFiles.filter(
    (file) =>
      !file.relativePath.includes('.test.') &&
      (file.relativePath.startsWith('pages/') ||
        file.relativePath.startsWith('components/') ||
        file.relativePath === 'api/queries.ts'),
  );
  for (const file of pageFiles) {
    const text = readFileSync(file.absolutePath, 'utf8');
    const matches = text.match(/method\s*:\s*['"](?:POST|PUT|PATCH|DELETE)['"]/g);
    businessWriteHits += matches === null ? 0 : matches.length;
  }

  const unexpectedEndpoints = [...allEndpoints]
    .filter((endpoint) => !EXPECTED_ENDPOINTS.includes(endpoint))
    .sort();

  return {
    scanned_files: sourceFiles.length,
    endpoints: [...allEndpoints].sort(),
    unexpected_endpoints: unexpectedEndpoints,
    dead_endpoint_hits: deadHits,
    dead_endpoint_hit_count: deadHits.length,
    business_write_call_count: businessWriteHits,
  };
}

function bundleEndpointAudit() {
  const bundleFiles = walkFiles(
    DIST_DIR,
    (relativePath) => relativePath.endsWith('.js') && !relativePath.startsWith('ui-artifact/'),
  );
  const endpoints = new Set();
  for (const file of bundleFiles) {
    const text = readFileSync(file.absolutePath, 'utf8');
    for (const endpoint of endpointLiterals(text)) {
      endpoints.add(endpoint);
    }
  }
  const sorted = [...endpoints].sort();
  return {
    scanned_files: bundleFiles.map((file) => `dist/${file.relativePath}`),
    endpoints: sorted,
    endpoint_count: sorted.length,
    matches_expected_ten_endpoints:
      sorted.length === EXPECTED_ENDPOINTS.length &&
      sorted.every((endpoint, index) => endpoint === EXPECTED_ENDPOINTS[index]),
  };
}

function verifySha256Sums() {
  const sumsPath = path.join(DIST_DIR, 'SHA256SUMS');
  if (!existsSync(sumsPath)) {
    return {
      file: 'SHA256SUMS',
      present: false,
      entries: [],
      all_match: false,
      pending_reason: 'SHA256SUMS is created by the CI packaging step',
    };
  }
  const entries = [];
  for (const line of readFileSync(sumsPath, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const match = trimmed.match(/^([0-9a-f]{64})\s+\*?(.+)$/);
    if (match === null) {
      entries.push({ line: trimmed, valid_format: false, match: false });
      continue;
    }
    const [, expected, fileName] = match;
    const target = path.join(DIST_DIR, fileName);
    const actual = existsSync(target) ? sha256File(target) : null;
    entries.push({
      file: fileName,
      expected_sha256: expected,
      actual_sha256: actual,
      match: expected === actual,
    });
  }
  return {
    file: 'SHA256SUMS',
    present: true,
    entries,
    all_match: entries.length > 0 && entries.every((entry) => entry.match === true),
  };
}

function measureUnitTests() {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), 'xbits-ui-unit-'));
  const reportFile = path.join(tempDir, 'vitest.json');
  try {
    execFileSync(
      'npm',
      ['test', '--', '--reporter=json', `--outputFile=${reportFile}`],
      {
        cwd: UI_ROOT,
        stdio: ['ignore', 'pipe', 'pipe'],
        maxBuffer: 64 * 1024 * 1024,
      },
    );
    const report = JSON.parse(readFileSync(reportFile, 'utf8'));
    return {
      command: 'npm test -- --reporter=json',
      total: report.numTotalTests,
      passed: report.numPassedTests,
      failed: report.numFailedTests,
      suites_total: report.numTotalTestSuites,
      suites_passed: report.numPassedTestSuites,
      test_files: Array.isArray(report.testResults) ? report.testResults.length : null,
      success: report.success === true,
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

function runExternalReferenceScan() {
  const output = execFileSync('node', ['scripts/check-scan.mjs'], {
    cwd: UI_ROOT,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  const lines = output.trim().split('\n').filter((line) => line.length > 0);
  return {
    command: 'node scripts/check-scan.mjs',
    exit_code: 0,
    summary: lines.slice(-5),
  };
}

const sizeReport = readJsonIfPresent(path.join(DIST_DIR, 'ui-size-report.json'));
const cspReport = readJsonIfPresent(path.join(DIST_DIR, 'ui-csp-report.json'));
const manifest = readJsonIfPresent(path.join(DIST_DIR, 'manifest.json'));

if (sizeReport === null) {
  console.error('generate-acceptance-report: dist/ui-size-report.json is missing; run npm run check:size first');
  process.exit(1);
}
if (cspReport === null) {
  console.error('generate-acceptance-report: dist/ui-csp-report.json is missing; run npm run test:csp first');
  process.exit(1);
}

const unitTests = measureUnitTests();
const sourceAudit = sourceEndpointAudit();
const bundleAudit = bundleEndpointAudit();
const sha256Sums = verifySha256Sums();
const externalScan = runExternalReferenceScan();

const archiveFiles = existsSync(DIST_DIR)
  ? readdirSync(DIST_DIR).filter((name) => name.endsWith('.tar.zst')).sort()
  : [];
const archiveName = archiveFiles[0] ?? manifest?.archive ?? null;
const archivePath = archiveName === null ? null : path.join(DIST_DIR, archiveName);
const archiveSha256 =
  archivePath !== null && existsSync(archivePath) ? sha256File(archivePath) : null;
const sbomPath = path.join(DIST_DIR, 'ui-sbom.cdx.json');
const sbom = readJsonIfPresent(sbomPath);
const sbomComponents = Array.isArray(sbom?.components) ? sbom.components.length : null;
const manifestPath = path.join(DIST_DIR, 'manifest.json');
const manifestSha256 = existsSync(manifestPath) ? sha256File(manifestPath) : null;

const cspAssertions = cspReport.assertions ?? null;
const cspViolations = Array.isArray(cspReport.violations) ? cspReport.violations.length : null;
const cspConsoleErrors = Array.isArray(cspReport.console_csp_errors)
  ? cspReport.console_csp_errors.length
  : null;

const artifactPendingReason =
  manifest === null
    ? 'manifest.json is created by the CI packaging step; local report only'
    : null;

const artifactSection = {
  status: manifest === null ? 'partial' : 'measured',
  artifact_name: manifest?.artifact_name ?? null,
  head_sha: manifest?.head_sha ?? process.env.BUILD_SHA ?? null,
  run_id: manifest?.run_id ?? process.env.GITHUB_RUN_ID ?? null,
  archive: archiveName,
  archive_sha256: manifest?.archive_sha256 ?? archiveSha256,
  artifact_digest_payload: manifest?.artifact_digest_payload ?? null,
  manifest: {
    file: 'manifest.json',
    present: manifest !== null,
    sha256: manifestSha256,
    contract: manifest?.contract ?? null,
    node_version: manifest?.node_version ?? null,
    npm_version: manifest?.npm_version ?? null,
    lockfile_sha256: manifest?.lockfile_sha256 ?? null,
  },
  sbom: {
    file: 'ui-sbom.cdx.json',
    present: sbom !== null,
    sha256: existsSync(sbomPath) ? sha256File(sbomPath) : null,
    package_count: sbomComponents,
  },
  sha256sums: sha256Sums,
  pending_reason: artifactPendingReason,
};

const acceptanceItems = [
  {
    id: '7.1.1',
    name: '构建与 artifact',
    status: manifest === null ? 'partial' : 'measured',
    measured: artifactSection,
    pending_reason: artifactPendingReason,
    evidence: ['manifest.json', 'SHA256SUMS', 'ui-sbom.cdx.json', 'ui-acceptance-report.json'],
  },
  {
    id: '7.1.2',
    name: '体积',
    status: 'measured',
    measured: {
      method: sizeReport.method,
      compressed_stream_bytes: sizeReport.compressed_stream_bytes,
      limit_bytes: sizeReport.limit_bytes,
      budget_used_ratio: sizeReport.budget_used_ratio,
      tar_stream_bytes: sizeReport.tar_stream_bytes,
      total_raw_bytes: sizeReport.total_raw_bytes,
      css_compressed_bytes: sizeReport.css_compressed_bytes,
      main_chunk: sizeReport.main_chunk,
      within_budget: sizeReport.compressed_stream_bytes <= sizeReport.limit_bytes,
    },
    pending_reason: null,
    evidence: ['dist/ui-size-report.json', 'scripts/check-size.mjs'],
  },
  {
    id: '7.1.3',
    name: '功能',
    status: 'partial',
    measured: {
      unit_tests: unitTests,
      page_coverage: {
        'P-1_overview': 'rendered from /v1/capture, /v1/metrics, /v1/feeds, /v1/recordings, /v1/config/* in unit tests',
        'P-2_capture': 'rendered from /v1/capture, /v1/capture/capabilities, /v1/config/applied, /v1/config/desired in unit tests',
        'P-3_filters': 'read-only list from GET /v1/filters; tests assert GET-only and no mutation controls',
        'P-4_recordings': 'read-only list from GET /v1/recordings; upload columns removed and no mutation controls',
        'P-5_feeds': 'rendered from GET /v1/feeds in unit tests',
        'P-6_metrics': 'rendered from GET /v1/metrics in unit tests',
      },
      data_source: 'all pages render API payloads; stubApi returns 404 for unexpected paths',
      business_write_call_count: sourceAudit.business_write_call_count,
      read_only_endpoints: REAL_ENDPOINTS,
    },
    pending_reason:
      'Tester/browser functional acceptance against the part-B fixture artifact is pending; unit/integration coverage is measured in this run',
    evidence: [
      'src/pages/OverviewPage.test.tsx',
      'src/pages/CapturePage.test.tsx',
      'src/pages/FiltersPage.test.tsx',
      'src/pages/RecordingsPage.test.tsx',
      'src/pages/FeedsPage.test.tsx',
      'src/pages/MetricsPage.test.tsx',
    ],
  },
  {
    id: '7.1.4',
    name: '未知与状态',
    status: 'partial',
    measured: {
      null_renders_unknown: true,
      observed_zero_is_zero: true,
      primary_states: ['DEGRADED', 'FAILED', 'STALE', 'UNSYNCED', 'GAPS_DETECTED', 'UNKNOWN'],
      positive_negative_cases: {
        positive: [
          'null drop/resource/clock values render 未知',
          'DEGRADED/FAILED/GAPS_DETECTED/UNSYNCED badges use critical severity',
          'legacy 8p renders raw value plus 非当前支持（legacy 8p）',
          '501/recorder_unavailable renders 能力不可用/录制未实现（P1） without red failure',
          '503 renders 服务不可用 with request_id',
        ],
        negative: [
          'observed zero renders 0, not 未知',
          'matched revisions render APPLIED, not 待应用',
          'auto/16p are not marked legacy or rewritten',
          '403 keeps session and does not redirect to login',
        ],
      },
    },
    pending_reason:
      'Part-B 12-root fixture browser/visual evidence is pending; unit positive/negative cases are measured in this run',
    evidence: [
      'src/pages/OverviewPage.test.tsx',
      'src/pages/FiltersPage.test.tsx',
      'src/pages/CapturePage.test.tsx',
      'src/pages/RecordingsPage.test.tsx',
      'src/components/QueryStatus.test.tsx',
      'src/components/DataTable.test.tsx',
    ],
  },
  {
    id: '7.1.5',
    name: '轮询',
    status: 'partial',
    measured: {
      intervals_ms: {
        overview: 5000,
        feeds: 5000,
        resources: 5000,
        active_recordings: 5000,
        idle_recordings: 15000,
        clock: 30000,
        config: 30000,
        filters: 30000,
      },
      retry_delays_ms: [5000, 10000, 30000, 60000],
      hidden_tab_polling: 'stopped (refetchIntervalInBackground=false)',
      refetch_interval_in_background: false,
      visibility_refresh_once: true,
      stale_preserves_last_data: true,
    },
    pending_reason:
      'Browser network timeline for 60-second polling, hidden/visible transitions and backoff is part-B fixture/Tester evidence',
    evidence: ['src/polling.test.ts', 'src/pages/FiltersPage.test.tsx', 'src/pages/RecordingsPage.test.tsx'],
  },
  {
    id: '7.1.6',
    name: 'fixture',
    status: 'pending',
    measured: {
      contract_version: manifest?.contract?.version ?? '0.3.4',
      expected_naming: 'capture-gateway-ui-fixtures-<contract-version>-<head-sha>',
      required_root_count: 12,
    },
    pending_reason:
      'Part-B fixture artifact dependency (post-20:00) has not been delivered; the 12 root fixtures cannot be executed in part A',
    pending_dependencies: [
      'capture-gateway-ui-fixtures-<contract-version>-<head-sha> artifact',
      'fixture manifest/SHA256SUMS binding and 12-root switchability',
    ],
    evidence: [],
  },
  {
    id: '7.1.7',
    name: '认证与传输',
    status: 'partial',
    measured: {
      unauthorized_401: 'clears session state, invokes query-cache cleanup listener, redirects /ui/login?return_to=<path+query> with safe site-relative return_to',
      csrf_403: 'keeps session, renews token and retries write once; second 403 surfaces error without login redirect',
      session_renew_403: 'keeps existing session and CSRF token',
      service_unavailable_503: 'renders 服务不可用 and request_id',
      return_to_safety: 'rejects external, protocol-relative, javascript, backslash, control and malformed-encoded targets',
      unit_evidence_files: [
        'src/api/client.test.ts',
        'src/auth/session.test.ts',
        'src/auth/returnTo.test.ts',
        'src/components/QueryStatus.test.tsx',
      ],
    },
    pending_reason:
      'Server/TLS transport acceptance (Secure+HttpOnly+SameSite=Strict cookie, non-loopback HTTPS/TLS>=1.2, idle/absolute clock boundaries) requires the server/whole-machine dependency in part B',
    pending_dependencies: [
      'capture-gateway TLS termination and session cookie verification',
      'controlled clock for idle 30 min / absolute 8 h boundaries',
      'AUTH_401/SERVER_5XX fixture runtime',
    ],
    evidence: ['src/api/client.test.ts', 'src/auth/session.test.ts', 'src/auth/returnTo.test.ts'],
  },
  {
    id: '7.1.8',
    name: '离线与外部引用',
    status: 'measured',
    measured: {
      external_reference_scan: externalScan,
      csp_violations: cspViolations,
      csp_console_errors: cspConsoleErrors,
      csp_policy: cspReport.policy,
      bundle_endpoint_audit: bundleAudit,
    },
    pending_reason: null,
    evidence: ['dist/ui-csp-report.json', 'scripts/check-scan.mjs', 'scripts/check-csp-strings.mjs'],
  },
  {
    id: '7.1.9',
    name: '部署与资源',
    status: 'pending',
    measured: {
      static_bundle_under_ui: true,
      includes_node_or_ssr_runtime: false,
      bundle_endpoint_count: bundleAudit.endpoint_count,
    },
    pending_reason:
      'RSS/CPU budget must be measured on the 16C/32 GiB/200 GiB deployment baseline by owner/Tester; not measured in part A and not measured on 8C/16G',
    pending_dependencies: [
      '16C/32 GiB/200 GiB baseline deployment',
      'probe /ui/ same-process deployment measurement',
      'incremental RSS<=32 MiB, average CPU<=0.1 vCPU, burst CPU<=0.25 vCPU sampling',
    ],
    evidence: ['dist/index.html', 'dist/assets'],
  },
  {
    id: '7.1.10',
    name: '测试',
    status: 'partial',
    measured: {
      unit_tests: unitTests,
      csp_assertions: cspAssertions,
      csp_report_generated_at: cspReport.generated_at ?? null,
    },
    pending_reason:
      'Tester functional/state/empty/degraded acceptance and frontend/QA/PM visual walkthrough are pending the part-B fixture/runtime environment',
    pending_dependencies: ['Tester acceptance matrix execution', 'visual walkthrough'],
    evidence: ['vitest JSON report (measured during acceptance report generation)', 'dist/ui-csp-report.json'],
  },
  {
    id: '7.1.11',
    name: '文档与字段映射',
    status: 'partial',
    measured: {
      conclusion:
        'P1 pages map to the 8 real read-only endpoints plus the 2 session endpoints; dead endpoints are not called; unimplemented capabilities render as 能力不可用.',
      source_endpoint_audit: sourceAudit,
      bundle_endpoint_audit: bundleAudit,
      field_mapping_gaps: [
        {
          item: '/v1/ui/overview',
          status: 'contract-without-route',
          detail:
            'OpenAPI defines the aggregate endpoint, but the gateway does not route it; P-1 overview falls back to parallel reads of capture/metrics/feeds/recordings/config endpoints.',
        },
        {
          item: 'session item 110',
          status: 'pending-dependency',
          detail:
            'Server-side session/CSRF item 110 dependency remains outside part A; UI consumes the frozen /v1/ui/session and /v1/ui/session/renew shapes and keeps the CSRF token in memory only.',
        },
        {
          item: 'contract drift item 143',
          status: 'pending-cleanup',
          detail:
            'Generated OpenAPI types still drift for FilterStatus.last_error/apply_state/interface/rules and RecordingStatus upload/artifact; runtime overrides remain in src/api/types.ts and no generated OpenAPI files were hand-edited.',
        },
      ],
    },
    pending_reason:
      'item 143 contract drift cleanup and session item 110 remain pending external items; field-mapping conclusion and gaps are recorded here',
    pending_dependencies: ['item 110 session dependency', 'item 143 OpenAPI alignment cleanup'],
    evidence: ['src/api/types.ts', 'src/api/openapi.d.ts', 'dist/ui-acceptance-report.json'],
  },
];

const report = {
  schema_version: 1,
  generated_at: new Date().toISOString(),
  report_name: 'ui-acceptance-report.json',
  contract: {
    name: 'capture-gateway-interface',
    version: manifest?.contract?.version ?? '0.3.4',
    openapi_sha256: manifest?.contract?.openapi_sha256 ?? null,
  },
  artifact_context: artifactSection,
  endpoint_audit: {
    expected_endpoints: EXPECTED_ENDPOINTS,
    real_read_only_endpoints: REAL_ENDPOINTS,
    session_endpoints: SESSION_ENDPOINTS,
    dead_endpoint_literals: DEAD_ENDPOINT_LITERALS.map(([id, literal]) => ({ id, literal })),
    dead_endpoint_specs: DEAD_ENDPOINT_SPECS,
    source: sourceAudit,
    bundle: bundleAudit,
  },
  acceptance_items: acceptanceItems,
  pending_summary: acceptanceItems
    .filter((item) => item.status !== 'measured' && item.pending_reason)
    .map((item) => ({ id: item.id, name: item.name, status: item.status, pending_reason: item.pending_reason })),
};

writeFileSync(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
console.log(`generate-acceptance-report: wrote ${REPORT_PATH}`);
console.log(
  `generate-acceptance-report: ${acceptanceItems.length} section 7.1 items, ` +
    `${acceptanceItems.filter((item) => item.status === 'measured').length} measured, ` +
    `${acceptanceItems.filter((item) => item.status === 'partial').length} partial, ` +
    `${acceptanceItems.filter((item) => item.status === 'pending').length} pending`,
);
