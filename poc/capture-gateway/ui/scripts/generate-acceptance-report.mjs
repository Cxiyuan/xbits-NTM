#!/usr/bin/env node
/**
 * Build the machine-readable P1 acceptance evidence report from the measured
 * artifacts of this Frontend UI run.
 *
 * The report covers every TP-UI-001 section 7.1 acceptance item. Values that
 * were measured in this run are recorded as measured; items that depend on the
 * Tester environment, independent visual walkthrough or the 16C/32 GiB
 * deployment baseline carry an explicit pending reason instead of an invented
 * pass. Section 7.1.6 is measured only when the dynamic fixture binding and
 * all 12 contract fixture browser cases pass.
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
import { verifyFixtureContract } from './fixture-contract.mjs';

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
  '/v1/logs',
];
const DETAIL_READ_ENDPOINTS = [
  '/v1/filters/{filter_id}',
  '/v1/recordings/{recording_id}',
  '/v1/recordings/{recording_id}/artifact',
];
const READ_ENDPOINTS = [...REAL_ENDPOINTS, ...DETAIL_READ_ENDPOINTS];
const WRITE_ENDPOINT_SPECS = [
  { method: 'POST', path: '/v1/feeds/{feed_id}/restart' },
  { method: 'PUT', path: '/v1/filters/{filter_id}' },
  { method: 'POST', path: '/v1/recordings' },
  { method: 'POST', path: '/v1/recordings/{recording_id}/stop' },
  { method: 'POST', path: '/v1/recordings/{recording_id}/download-ticket' },
];
const SESSION_ENDPOINTS = ['/v1/ui/session', '/v1/ui/session/renew'];
const SESSION_ENDPOINT_SPECS = [
  { method: 'POST', path: '/v1/ui/session' },
  { method: 'DELETE', path: '/v1/ui/session' },
  { method: 'POST', path: '/v1/ui/session/renew' },
];

// Literal endpoint references emitted into the production source/bundle:
// base reads, template-string path prefixes for detail/write routes, and the
// session paths. This is audited against both src and dist.
const ENDPOINT_LITERALS = [
  '/v1/capture',
  '/v1/capture/capabilities',
  '/v1/config/applied',
  '/v1/config/desired',
  '/v1/feeds',
  '/v1/feeds/',
  '/v1/filters',
  '/v1/filters/',
  '/v1/recordings',
  '/v1/recordings/',
  '/v1/metrics',
  '/v1/logs',
  '/v1/ui/session',
  '/v1/ui/session/renew',
].sort();

// Reconciled with the UI routes shipped in capture-gateway contract 0.3.5
// (including feed restart, filter detail/edit, recording start/detail/stop/
// download and bounded diagnostic logs). `/v1/ui/overview` is defined by the
// contract but has no gateway route, and `GET /v1/feeds/{feed_id}` is routed
// by the gateway but not consumed by the P1 pages.
const CONTRACT_ENDPOINT_SPECS = [
  { method: 'GET', path: '/v1/capture', status: 'implemented-read' },
  { method: 'GET', path: '/v1/capture/capabilities', status: 'implemented-read' },
  { method: 'GET', path: '/v1/config/applied', status: 'implemented-read' },
  { method: 'GET', path: '/v1/config/desired', status: 'implemented-read' },
  { method: 'GET', path: '/v1/feeds', status: 'implemented-read' },
  { method: 'GET', path: '/v1/feeds/{feed_id}', status: 'contract-route-not-consumed-by-ui' },
  { method: 'POST', path: '/v1/feeds/{feed_id}/restart', status: 'implemented-write' },
  { method: 'GET', path: '/v1/filters', status: 'implemented-read' },
  { method: 'GET', path: '/v1/filters/{filter_id}', status: 'implemented-read' },
  { method: 'PUT', path: '/v1/filters/{filter_id}', status: 'implemented-write' },
  { method: 'GET', path: '/v1/recordings', status: 'implemented-read' },
  { method: 'POST', path: '/v1/recordings', status: 'implemented-write' },
  { method: 'GET', path: '/v1/recordings/{recording_id}', status: 'implemented-read' },
  { method: 'POST', path: '/v1/recordings/{recording_id}/stop', status: 'implemented-write' },
  { method: 'POST', path: '/v1/recordings/{recording_id}/download-ticket', status: 'implemented-write' },
  { method: 'GET', path: '/v1/recordings/{recording_id}/artifact', status: 'implemented-read' },
  { method: 'GET', path: '/v1/metrics', status: 'implemented-read' },
  { method: 'GET', path: '/v1/logs', status: 'implemented-read' },
  { method: 'POST', path: '/v1/ui/session', status: 'implemented-session' },
  { method: 'DELETE', path: '/v1/ui/session', status: 'implemented-session' },
  { method: 'POST', path: '/v1/ui/session/renew', status: 'implemented-session' },
  { method: 'GET', path: '/v1/ui/overview', status: 'contract-without-route' },
];

// Contract endpoints the UI must never reference (not routed by the gateway).
const DEAD_ENDPOINT_LITERALS = [['ui-overview', '/v1/ui/overview']];
const DEAD_ENDPOINT_SPECS = CONTRACT_ENDPOINT_SPECS.filter(
  (spec) => spec.status === 'contract-without-route',
);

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
    (relativePath) =>
      relativePath !== 'api/openapi.d.ts' &&
      !relativePath.includes('.test.') &&
      !relativePath.startsWith('test-utils/') &&
      /\.(ts|tsx)$/.test(relativePath),
  );
  const deadHits = [];
  const allEndpoints = new Set();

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

  // Production page/component/query modules may call the contract write
  // routes shipped in #49 (feed restart, filter update, recording lifecycle,
  // download ticket); auth/session writes live under auth/. Record every call
  // site so the report stays honest about non-GET behavior.
  const pageFiles = sourceFiles.filter(
    (file) =>
      file.relativePath.startsWith('pages/') ||
      file.relativePath.startsWith('components/') ||
      file.relativePath === 'api/queries.ts',
  );
  const businessWriteSites = [];
  for (const file of pageFiles) {
    const lines = readFileSync(file.absolutePath, 'utf8').split('\n');
    lines.forEach((line, index) => {
      const match = line.match(/method\s*:\s*['"](POST|PUT|PATCH|DELETE)['"]/);
      if (match !== null) {
        businessWriteSites.push({
          file: `src/${file.relativePath}`,
          line: index + 1,
          method: match[1],
        });
      }
    });
  }

  const unexpectedEndpoints = [...allEndpoints]
    .filter((endpoint) => !ENDPOINT_LITERALS.includes(endpoint))
    .sort();

  return {
    scanned_files: sourceFiles.length,
    scanned_scope:
      'production src/**/*.ts,tsx (excluding tests, test-utils and generated openapi.d.ts)',
    endpoints: [...allEndpoints].sort(),
    unexpected_endpoints: unexpectedEndpoints,
    dead_endpoint_hits: deadHits,
    dead_endpoint_hit_count: deadHits.length,
    business_write_call_count: businessWriteSites.length,
    business_write_call_sites: businessWriteSites,
    contract_write_endpoints: WRITE_ENDPOINT_SPECS,
    session_endpoints: SESSION_ENDPOINT_SPECS,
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
  const unexpectedEndpoints = sorted.filter(
    (endpoint) => !ENDPOINT_LITERALS.includes(endpoint),
  );
  return {
    scanned_files: bundleFiles.map((file) => `dist/${file.relativePath}`),
    endpoints: sorted,
    endpoint_count: sorted.length,
    expected_endpoint_count: ENDPOINT_LITERALS.length,
    unexpected_endpoints: unexpectedEndpoints,
    matches_expected_endpoints:
      sorted.length === ENDPOINT_LITERALS.length &&
      sorted.every((endpoint, index) => endpoint === ENDPOINT_LITERALS[index]),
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

function evaluateFixtureReport(report) {
  if (report === null) {
    return {
      present: false,
      binding_valid: false,
      all_cases_passed: false,
      selection_passed: false,
      requests_clean: false,
      runtime_clean: false,
      measured: false,
      reason: 'dist/ui-fixture-report.json is missing; run npm run test:fixture before generating the acceptance report',
      cases: [],
      summary: null,
    };
  }
  const bindingPairs = [
    ['contract_version', report.contract_version, report.manifest_binding?.contract_version],
    ['openapi_sha256', report.openapi_sha256, report.manifest_binding?.openapi_sha256],
    ['artifact_name', report.artifact_name, report.manifest_binding?.artifact_name],
    ['head_sha', report.head_sha, report.manifest_binding?.head_sha],
    ['generator_version', report.generator_version, report.manifest_binding?.generator_version],
    ['fixture_sha256', report.fixture_sha256, report.manifest_binding?.fixture_sha256],
    ['manifest_sha256', report.manifest_sha256, report.manifest_binding?.manifest_sha256],
    ['sha256sums_sha256', report.sha256sums_sha256, report.manifest_binding?.sha256sums_sha256],
  ];
  const bindingFieldsPresent = bindingPairs.every(
    ([, value, bound]) =>
      typeof value === 'string' &&
      value.length > 0 &&
      value === bound,
  );
  let runtimeBindingValid = false;
  let runtimeBindingError = null;
  try {
    const verified = verifyFixtureContract();
    runtimeBindingValid =
      report.contract_version === verified.contract_version &&
      report.openapi_sha256 === verified.openapi_sha256 &&
      report.artifact_name === verified.artifact_name &&
      report.head_sha === verified.head_sha &&
      report.generator_version === verified.generator_version &&
      report.fixture_sha256 === verified.fixture_sha256 &&
      report.manifest_sha256 === verified.manifest_sha256 &&
      report.sha256sums_sha256 === verified.sha256sums_sha256 &&
      report.sha256sums?.verified === true &&
      report.sha256sums?.status === 'pass' &&
      report.sha256sums?.entries === verified.sha256sums_entries &&
      report.sha256sums?.total_artifact_files === verified.total_artifact_files;
  } catch (cause) {
    runtimeBindingError = `fixture binding validation failed: ${
      cause instanceof Error ? cause.message : String(cause)
    }`;
  }
  const cases = Array.isArray(report.cases) ? report.cases : [];
  const allCasesPassed =
    cases.length === 12 &&
    report.summary?.total_cases === 12 &&
    report.summary?.passed_cases === 12 &&
    report.summary?.failed_cases === 0 &&
    report.summary?.all_passed === true &&
    report.summary?.assertions_failed === 0 &&
    cases.every(
      (fixtureCase) =>
        fixtureCase?.passed === true &&
        fixtureCase?.assertion_summary?.all_passed === true &&
        fixtureCase?.assertion_summary?.failed === 0 &&
        fixtureCase?.expected_failure_match === true &&
        fixtureCase?.negative_condition_match === true &&
        (fixtureCase?.request_misses ?? 0) === 0 &&
        (fixtureCase?.unmatched_requests?.length ?? 0) === 0,
    );
  const selectionPassed =
    report.selection?.probes_failed === 0 &&
    report.selection?.probes_passed === report.selection?.probes_total &&
    (report.selection?.probes_total ?? 0) > 0;
  const requestsClean =
    report.request_misses === 0 &&
    report.summary?.request_misses === 0 &&
    report.summary?.unmatched_requests === 0 &&
    Array.isArray(report.unmatched_requests) &&
    report.unmatched_requests.length === 0;
  const runtimeClean =
    report.csp?.violation_count === 0 &&
    report.csp?.console_csp_error_count === 0 &&
    report.csp?.page_error_count === 0 &&
    report.csp?.network_failure_count === 0 &&
    Array.isArray(report.csp?.violations) &&
    report.csp.violations.length === 0 &&
    Array.isArray(report.csp?.console_csp_errors) &&
    report.csp.console_csp_errors.length === 0 &&
    Array.isArray(report.csp?.page_errors) &&
    report.csp.page_errors.length === 0 &&
    Array.isArray(report.csp?.network_failures) &&
    report.csp.network_failures.length === 0;
  const bindingValid =
    report.status === 'pass' &&
    report.test === 'test:fixture' &&
    bindingFieldsPresent &&
    runtimeBindingValid &&
    selectionPassed &&
    report.summary?.sha256sums_status === 'pass';
  const measured = bindingValid && allCasesPassed && requestsClean && runtimeClean;
  let reason = null;
  if (!measured) {
    reason =
      runtimeBindingError ??
      (report.status !== 'pass'
        ? `fixture browser run status is ${String(report.status)}`
        : !bindingFieldsPresent
          ? 'fixture manifest binding fields are missing or inconsistent'
          : !runtimeBindingValid
            ? 'fixture report binding no longer matches the tracked OpenAPI/fixture artifact'
            : !selectionPassed
              ? 'fixture selection probes did not all pass'
              : !allCasesPassed
                ? 'one or more of the 12 fixture cases or assertions did not pass'
                : !requestsClean
                  ? 'fixture run recorded unmatched or missed requests'
                  : 'fixture run recorded CSP, page, or network failures');
  }
  return {
    present: true,
    binding_valid: bindingValid,
    all_cases_passed: allCasesPassed,
    selection_passed: selectionPassed,
    requests_clean: requestsClean,
    runtime_clean: runtimeClean,
    measured,
    reason,
    cases,
    summary: report.summary ?? null,
  };
}

const sizeReport = readJsonIfPresent(path.join(DIST_DIR, 'ui-size-report.json'));
const cspReport = readJsonIfPresent(path.join(DIST_DIR, 'ui-csp-report.json'));
const manifest = readJsonIfPresent(path.join(DIST_DIR, 'manifest.json'));
const fixtureReport = readJsonIfPresent(path.join(DIST_DIR, 'ui-fixture-report.json'));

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
const fixtureAudit = evaluateFixtureReport(fixtureReport);
const fixtureMeasured = fixtureAudit.measured;
const fixtureCaseResults = (fixtureAudit.cases ?? []).map((fixtureCase) => ({
  case: fixtureCase.case,
  passed: fixtureCase.passed === true,
  assertions: fixtureCase.assertion_summary ?? null,
  expected_failure: fixtureCase.expected_failure === true,
  expected_failure_match: fixtureCase.expected_failure_match === true,
  negative_condition: fixtureCase.negative_condition ?? null,
  negative_condition_match: fixtureCase.negative_condition_match === true,
  request_hits: fixtureCase.request_hits ?? 0,
  request_misses: fixtureCase.request_misses ?? 0,
  pages_visited: fixtureCase.pages_visited ?? [],
}));
const fixtureContractVersion =
  manifest?.contract?.version ?? fixtureReport?.contract_version ?? null;
const fixtureOpenApiSha256 =
  manifest?.contract?.openapi_sha256 ?? fixtureReport?.openapi_sha256 ?? null;
const fixtureEvidence = fixtureAudit.present
  ? ['dist/ui-fixture-report.json']
  : [];
const fixturePendingReason = fixtureAudit.measured
  ? null
  : fixtureAudit.reason;
const fixtureSection = {
  status: fixtureMeasured ? 'measured' : 'pending',
  measured: {
    contract_version: fixtureContractVersion,
    expected_naming: 'capture-gateway-ui-fixtures-<contract-version>-<head-sha>',
    required_root_count: 12,
    binding_validation: {
      status: fixtureAudit.binding_valid ? 'pass' : 'fail',
      verified_against_tracked_openapi: fixtureAudit.binding_valid,
      manifest_binding: fixtureReport?.manifest_binding ?? null,
    },
    artifact_name: fixtureReport?.artifact_name ?? null,
    content_sha256: fixtureReport?.fixture_sha256 ?? null,
    manifest_sha256: fixtureReport?.manifest_sha256 ?? null,
    sha256sums_sha256: fixtureReport?.sha256sums_sha256 ?? null,
    sha256sums: fixtureReport?.sha256sums ?? null,
    selection: fixtureReport?.selection
      ? {
          header: fixtureReport.selection.header,
          query: fixtureReport.selection.query,
          default: fixtureReport.selection.default,
          probes_total: fixtureReport.selection.probes_total,
          probes_passed: fixtureReport.selection.probes_passed,
          probes_failed: fixtureReport.selection.probes_failed,
        }
      : null,
    cases_total: fixtureCaseResults.length,
    cases_passed: fixtureCaseResults.filter((item) => item.passed).length,
    cases: fixtureCaseResults,
    requests: {
      hits: fixtureReport?.request_hits ?? 0,
      misses: fixtureReport?.request_misses ?? 0,
      unmatched: Array.isArray(fixtureReport?.unmatched_requests)
        ? fixtureReport.unmatched_requests.length
        : null,
    },
    csp_violations: fixtureReport?.csp?.violation_count ?? null,
    console_csp_errors: fixtureReport?.csp?.console_csp_error_count ?? null,
    page_errors: fixtureReport?.csp?.page_error_count ?? null,
    network_failures: fixtureReport?.csp?.network_failure_count ?? null,
    report_generated_at: fixtureReport?.generated_at ?? null,
  },
  pending_reason: fixturePendingReason,
  pending_dependencies: fixtureMeasured
    ? []
    : [
        'npm run test:fixture browser run with all 12 cases passing',
        'fixture binding validation against the tracked OpenAPI document',
      ],
  evidence: [
    ...fixtureEvidence,
    'scripts/fixture-contract.mjs',
    'tests/fixture-contract.test.mjs',
    'scripts/test-fixture.mjs',
  ],
};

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
        'P-3_filters': 'list GET /v1/filters, detail GET /v1/filters/{filter_id}, edit PUT /v1/filters/{filter_id} with revision precondition in unit tests',
        'P-4_recordings': 'list GET /v1/recordings, detail GET /v1/recordings/{recording_id}, start POST /v1/recordings, stop POST /v1/recordings/{recording_id}/stop and download ticket/artifact flow in unit tests',
        'P-5_feeds': 'rendered from GET /v1/feeds with POST /v1/feeds/{feed_id}/restart in unit tests',
        'P-6_metrics': 'rendered from GET /v1/metrics in unit tests',
        'P-7_logs': 'bounded diagnostic logs from GET /v1/logs with cursor filters in unit tests',
      },
      data_source: 'all pages render API payloads; stubApi returns 404 for unexpected paths',
      business_write_call_count: sourceAudit.business_write_call_count,
      contract_write_endpoints: WRITE_ENDPOINT_SPECS,
      read_endpoints: READ_ENDPOINTS,
      fixture_browser_cases: fixtureMeasured
        ? {
            source: 'dist/ui-fixture-report.json',
            cases_total: fixtureCaseResults.length,
            cases_passed: fixtureCaseResults.filter((item) => item.passed).length,
            pages: ['overview', 'capture', 'filters', 'recordings', 'feeds', 'metrics', 'logs'],
          }
        : null,
    },
    pending_reason: fixtureMeasured
      ? 'Part-B 12-case contract fixture browser run is measured in 7.1.6; independent Tester functional acceptance and frontend/QA/PM visual walkthrough remain pending'
      : 'Independent Tester functional acceptance and frontend/QA/PM visual walkthrough remain pending; see 7.1.6 for fixture browser status',
    evidence: [
      'src/pages/OverviewPage.test.tsx',
      'src/pages/CapturePage.test.tsx',
      'src/pages/FiltersPage.test.tsx',
      'src/pages/RecordingsPage.test.tsx',
      'src/pages/FeedsPage.test.tsx',
      'src/pages/MetricsPage.test.tsx',
      ...(fixtureMeasured ? fixtureEvidence : []),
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
      fixture_browser_cases: fixtureMeasured
        ? {
            source: 'dist/ui-fixture-report.json',
            zero: 'ZERO case asserts observed zero is 0, distinct from 未知/empty',
            null_selected: 'NULL_SELECTED case asserts null renders 未知',
            states: [
              'STATE_SERVICE_DEGRADED',
              'STATE_UPLOAD_RETRY',
              'STATE_RESOURCE_WATERMARK',
              'STATE_STALE_OFFLINE',
              'GAPS',
              'EMPTY',
              'AUTH_401',
              'SERVER_5XX',
              'V03_MISSING',
            ],
            cases_total: fixtureCaseResults.length,
            cases_passed: fixtureCaseResults.filter((item) => item.passed).length,
          }
        : null,
    },
    pending_reason: fixtureMeasured
      ? 'Part-B 12-case contract fixture browser run is measured in 7.1.6; independent Tester state/evidence acceptance and visual walkthrough remain pending'
      : 'Independent Tester state/evidence acceptance and visual walkthrough remain pending; see 7.1.6 for fixture browser status',
    evidence: [
      'src/pages/OverviewPage.test.tsx',
      'src/pages/FiltersPage.test.tsx',
      'src/pages/CapturePage.test.tsx',
      'src/pages/RecordingsPage.test.tsx',
      'src/components/QueryStatus.test.tsx',
      'src/components/DataTable.test.tsx',
      ...(fixtureMeasured ? fixtureEvidence : []),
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
      fixture_browser_evidence: fixtureMeasured
        ? 'SERVER_5XX case observes 503 retry behavior with 服务不可用 and request_id while retaining the previous snapshot'
        : null,
    },
    pending_reason: fixtureMeasured
      ? 'Part-B fixture browser run measured 503 retry/error behavior in 7.1.6; independent Tester 60-second polling timeline, hidden/visible transitions and visual walkthrough remain pending'
      : 'Independent Tester 60-second polling timeline, hidden/visible transitions and visual walkthrough remain pending; see 7.1.6 for fixture browser status',
    evidence: [
      'src/polling.test.ts',
      'src/pages/FiltersPage.test.tsx',
      'src/pages/RecordingsPage.test.tsx',
      ...(fixtureMeasured ? fixtureEvidence : []),
    ],
  },
  {
    id: '7.1.6',
    name: 'fixture',
    status: fixtureMeasured ? 'measured' : 'pending',
    measured: fixtureSection.measured,
    pending_reason: fixtureSection.pending_reason,
    pending_dependencies: fixtureSection.pending_dependencies,
    evidence: fixtureSection.evidence,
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
      fixture_browser_cases: fixtureMeasured
        ? fixtureCaseResults.filter((item) =>
            ['AUTH_401', 'SERVER_5XX'].includes(item.case),
          )
        : null,
    },
    pending_reason:
      'Server/TLS transport acceptance (Secure+HttpOnly+SameSite=Strict cookie, non-loopback HTTPS/TLS>=1.2, idle/absolute clock boundaries) requires the server/whole-machine TLS/session deployment dependency',
    pending_dependencies: [
      'capture-gateway TLS termination and session cookie verification',
      'controlled clock for idle 30 min / absolute 8 h boundaries',
      ...(fixtureMeasured ? [] : ['AUTH_401/SERVER_5XX fixture runtime']),
    ],
    evidence: [
      'src/api/client.test.ts',
      'src/auth/session.test.ts',
      'src/auth/returnTo.test.ts',
      ...(fixtureMeasured ? fixtureEvidence : []),
    ],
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
      fixture_csp_violations: fixtureReport?.csp?.violation_count ?? null,
      fixture_unmatched_requests: Array.isArray(fixtureReport?.unmatched_requests)
        ? fixtureReport.unmatched_requests.length
        : null,
    },
    pending_reason: null,
    evidence: [
      'dist/ui-csp-report.json',
      'scripts/check-scan.mjs',
      'scripts/check-csp-strings.mjs',
      ...(fixtureMeasured ? fixtureEvidence : []),
    ],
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
      'RSS/CPU budget must be measured on the 16C/32 GiB/200 GiB deployment baseline by owner/Tester; not measured in this frontend run and not measured on 8C/16G',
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
      fixture_browser_run: fixtureReport === null
        ? null
        : {
            report_file: 'dist/ui-fixture-report.json',
            generated_at: fixtureReport.generated_at ?? null,
            status: fixtureReport.status ?? null,
            binding_valid: fixtureAudit.binding_valid,
            all_cases_passed: fixtureAudit.all_cases_passed,
            selection_probes_passed: fixtureReport.selection?.probes_passed ?? null,
            selection_probes_total: fixtureReport.selection?.probes_total ?? null,
            expected_failure_probes_passed:
              fixtureReport.summary?.expected_failure_probes_passed ?? null,
            expected_failure_probes_total:
              fixtureReport.summary?.expected_failure_probes_total ?? null,
            assertions_passed: fixtureReport.summary?.assertions_passed ?? null,
            assertions_total: fixtureReport.summary?.assertions_total ?? null,
            request_hits: fixtureReport.request_hits ?? null,
            request_misses: fixtureReport.request_misses ?? null,
            unmatched_requests: Array.isArray(fixtureReport.unmatched_requests)
              ? fixtureReport.unmatched_requests.length
              : null,
          },
    },
    pending_reason:
      'Independent Tester functional/state/empty/degraded acceptance and frontend/QA/PM visual walkthrough remain pending',
    pending_dependencies: ['Tester acceptance matrix execution', 'visual walkthrough'],
    evidence: [
      'vitest JSON report (measured during acceptance report generation)',
      'dist/ui-csp-report.json',
      'dist/ui-fixture-report.json',
    ],
  },
  {
    id: '7.1.11',
    name: '文档与字段映射',
    status: 'partial',
    measured: {
      conclusion:
        'P1 pages map to the frozen contract read endpoints plus the shipped feed restart, filter edit, recording lifecycle/download and session endpoints; /v1/ui/overview is not routed and not called, GET /v1/feeds/{feed_id} is not consumed by the P1 pages, and unimplemented capabilities render as 能力不可用.',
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
          item: 'GET /v1/feeds/{feed_id}',
          status: 'contract-route-not-consumed-by-ui',
          detail:
            'The gateway routes the feed detail endpoint, but the P1 Feeds page uses the list endpoint plus POST /v1/feeds/{feed_id}/restart.',
        },
        {
          item: 'session item 110',
          status: 'pending-dependency',
          detail:
            'Server-side session/CSRF item 110 dependency remains outside the frontend scope; UI consumes the frozen /v1/ui/session and /v1/ui/session/renew shapes and keeps the CSRF token in memory only.',
        },
        {
          item: 'contract drift item 143',
          status: 'pending-cleanup',
          detail:
            'Generated OpenAPI types still differ from runtime serialization for FilterStatus.last_error/apply_state/interface/rules and RecordingStatus upload/artifact; runtime overrides remain in src/api/types.ts and no generated OpenAPI files were hand-edited.',
        },
      ],
    },
    pending_reason:
      'item 143 contract drift cleanup and session item 110 remain pending external items; field-mapping conclusion and reconciled endpoint audit are recorded here',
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
    version: fixtureContractVersion,
    openapi_sha256: fixtureOpenApiSha256,
  },
  artifact_context: artifactSection,
  endpoint_audit: {
    expected_endpoints: ENDPOINT_LITERALS,
    real_read_only_endpoints: READ_ENDPOINTS,
    write_endpoints: WRITE_ENDPOINT_SPECS,
    session_endpoints: SESSION_ENDPOINTS,
    session_endpoint_specs: SESSION_ENDPOINT_SPECS,
    dead_endpoint_literals: DEAD_ENDPOINT_LITERALS.map(([id, literal]) => ({ id, literal })),
    dead_endpoint_specs: DEAD_ENDPOINT_SPECS,
    endpoint_specs: CONTRACT_ENDPOINT_SPECS,
    contract_without_route: CONTRACT_ENDPOINT_SPECS.filter(
      (spec) => spec.status === 'contract-without-route',
    ),
    not_consumed_by_ui: CONTRACT_ENDPOINT_SPECS.filter(
      (spec) => spec.status === 'contract-route-not-consumed-by-ui',
    ),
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
