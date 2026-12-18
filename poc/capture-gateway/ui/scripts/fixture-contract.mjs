#!/usr/bin/env node
/**
 * Dynamic binding validator for the generated UI contract fixture artifact.
 *
 * The tracked OpenAPI document is the single source of truth for the contract
 * version, OpenAPI digest and `x-ui-fixture-policy`. Nothing in this module
 * pins a contract version, OpenAPI sha256 or head sha: those values are read
 * from the repository contract and verified against the fixture artifact.
 */
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
// The checked-in fixture artifact is the frozen 0.4.0 UI contract. The additive
// 0.4.1 server contract (api/openapi.yaml) must not rewrite it; ops regenerate a
// 0.4.1 fixture artifact with the official generator after the backend PR merges
// and the UI adopts it. Until then this validator is pinned to the frozen copy.
export const DEFAULT_OPENAPI_PATH = path.resolve(
  UI_ROOT,
  '..',
  'harness',
  'ui',
  'contracts',
  'openapi-v0.4.0.yaml',
);
export const DEFAULT_FIXTURE_DIR = path.resolve(
  UI_ROOT,
  'tests',
  'fixtures',
  'contract',
);
export const TRACKED_OPENAPI_RELATIVE =
  'poc/capture-gateway/harness/ui/contracts/openapi-v0.4.0.yaml';

const HEX64 = /^[0-9a-f]{64}$/;
const PATH_TOKEN = /^([A-Za-z0-9_]+)(?:\[([0-9]+)\])?$/;

function fail(message) {
  throw new Error(message);
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function readJson(filePath, label) {
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (cause) {
    fail(`${label} is not valid JSON: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
}

function stripYamlScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return '';
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseFlowList(raw) {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) {
    return null;
  }
  const inner = trimmed.slice(1, -1).trim();
  if (inner.length === 0) {
    return [];
  }
  return inner.split(',').map((item) => stripYamlScalar(item));
}

/**
 * Targeted YAML reader for the two top-level contract fields that bind the UI
 * fixtures: `info.version` and the `x-ui-fixture-policy` mapping. The document
 * itself is validated by the Go/contract gates; this reader intentionally
 * avoids introducing a YAML dependency into the frontend test runner.
 */
export function parseOpenApiContract(text) {
  const lines = text.split(/\r?\n/);
  let infoVersion = null;
  const policy = {};
  let section = null;
  let sectionIndent = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) {
      continue;
    }
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      const top = trimmed.match(/^([A-Za-z0-9_-]+):(.*)$/);
      if (top === null) {
        section = null;
        continue;
      }
      section = top[1];
      sectionIndent = 0;
      if (section === 'x-ui-fixture-policy') {
        const inline = top[2].trim();
        if (inline.length > 0 && inline !== '{}') {
          fail('x-ui-fixture-policy must be a block mapping');
        }
      }
      continue;
    }
    if (section === 'info' && indent > 0) {
      const match = trimmed.match(/^version:\s*(.*)$/);
      if (match !== null) {
        infoVersion = stripYamlScalar(match[1]);
      }
      continue;
    }
    if (section === 'x-ui-fixture-policy') {
      if (sectionIndent === 0) {
        sectionIndent = indent;
      }
      if (indent !== sectionIndent) {
        fail(`x-ui-fixture-policy contains unsupported nested content: ${trimmed}`);
      }
      const match = trimmed.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
      if (match === null) {
        fail(`x-ui-fixture-policy line is malformed: ${trimmed}`);
      }
      const [, key, rawValue] = match;
      const flowList = parseFlowList(rawValue);
      policy[key] = flowList ?? stripYamlScalar(rawValue);
    }
  }

  if (typeof infoVersion !== 'string' || infoVersion.length === 0) {
    fail('tracked OpenAPI document is missing info.version');
  }
  const declaredCases = policy.fixture_cases;
  if (!Array.isArray(declaredCases) || declaredCases.length === 0) {
    fail('tracked OpenAPI x-ui-fixture-policy is missing fixture_cases');
  }
  if (new Set(declaredCases).size !== declaredCases.length) {
    fail('tracked OpenAPI x-ui-fixture-policy fixture_cases contains duplicates');
  }
  for (const key of [
    'owner',
    'source_path',
    'scenario_manifest',
    'artifact_name_template',
    'artifact_contents',
    'artifact_binding',
    'consumer',
    'frontend_authored_mocks',
    'negative_case_validation',
  ]) {
    if (!(key in policy)) {
      fail(`tracked OpenAPI x-ui-fixture-policy is missing ${key}`);
    }
  }
  if (!Array.isArray(policy.artifact_contents) || policy.artifact_contents.length === 0) {
    fail('tracked OpenAPI x-ui-fixture-policy artifact_contents must be a list');
  }
  if (!Array.isArray(policy.artifact_binding) || policy.artifact_binding.length === 0) {
    fail('tracked OpenAPI x-ui-fixture-policy artifact_binding must be a list');
  }
  return { infoVersion, policy };
}

function parsePath(pathText) {
  if (typeof pathText !== 'string' || pathText.length === 0) {
    fail(`unsupported null-field path: ${String(pathText)}`);
  }
  return pathText.split('.').map((part) => {
    const match = part.match(PATH_TOKEN);
    if (match === null) {
      fail(`unsupported path component ${JSON.stringify(part)} in ${JSON.stringify(pathText)}`);
    }
    return {
      key: match[1],
      index: match[2] === undefined ? null : Number(match[2]),
    };
  });
}

function getPath(document, pathText) {
  let current = document;
  for (const token of parsePath(pathText)) {
    if (
      current === null ||
      typeof current !== 'object' ||
      Array.isArray(current) ||
      !Object.prototype.hasOwnProperty.call(current, token.key)
    ) {
      fail(`missing key ${JSON.stringify(token.key)} at ${JSON.stringify(pathText)}`);
    }
    current = current[token.key];
    if (token.index !== null) {
      if (!Array.isArray(current) || token.index >= current.length) {
        fail(`missing index ${token.index} at ${JSON.stringify(pathText)}`);
      }
      current = current[token.index];
    }
  }
  return current;
}

function collectNullPaths(value, prefix = '') {
  const paths = [];
  if (Array.isArray(value)) {
    value.forEach((child, index) => {
      const childPath = `${prefix}[${index}]`;
      if (child === null) {
        paths.push(childPath);
      } else {
        paths.push(...collectNullPaths(child, childPath));
      }
    });
  } else if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      const childPath = prefix.length === 0 ? key : `${prefix}.${key}`;
      if (child === null) {
        paths.push(childPath);
      } else {
        paths.push(...collectNullPaths(child, childPath));
      }
    }
  }
  return paths;
}

function parseSha256Sums(text) {
  const entries = new Map();
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.length === 0) {
      continue;
    }
    const match = line.match(/^([0-9a-f]{64}) {2}(.+)$/);
    if (match === null) {
      fail(`SHA256SUMS line ${index + 1} is malformed: ${JSON.stringify(line)}`);
    }
    const [, digest, relative] = match;
    if (entries.has(relative)) {
      fail(`SHA256SUMS lists ${relative} more than once`);
    }
    if (relative.startsWith('/') || relative.includes('\\') || relative.split('/').includes('..')) {
      fail(`SHA256SUMS contains an unsafe path: ${relative}`);
    }
    entries.set(relative, digest);
  }
  return entries;
}

function listDirectoryNames(directory) {
  return readdirSync(directory, { withFileTypes: true }).map((entry) => entry.name).sort();
}

function walkFiles(directory, prefix = '') {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const relative = `${prefix}${entry.name}`;
    if (entry.isDirectory()) {
      files.push(...walkFiles(path.join(directory, entry.name), `${relative}/`));
    } else if (entry.isFile()) {
      files.push(relative);
    } else {
      fail(`fixture artifact contains an unsupported entry: ${relative}`);
    }
  }
  return files.sort();
}

function assertEqual(actual, expected, label) {
  if (actual !== expected) {
    fail(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

/**
 * Verify a fixture artifact directory against the tracked OpenAPI policy.
 * Returns the binding summary consumed by the browser runner and acceptance
 * report; throws on the first failed invariant (fail closed).
 */
export function verifyFixtureContract(options = {}) {
  const fixtureDir = path.resolve(options.fixtureDir ?? DEFAULT_FIXTURE_DIR);
  const openapiPath = path.resolve(options.openapiPath ?? DEFAULT_OPENAPI_PATH);
  const repoRoot = path.resolve(
    options.repoRoot ?? path.resolve(UI_ROOT, '..', '..', '..'),
  );

  if (!statSync(fixtureDir, { throwIfNoEntry: false })?.isDirectory()) {
    fail(`fixture artifact directory is missing: ${fixtureDir}`);
  }
  if (!statSync(openapiPath, { throwIfNoEntry: false })?.isFile()) {
    fail(`tracked OpenAPI document is missing: ${openapiPath}`);
  }

  const openapiBytes = readFileSync(openapiPath);
  const openapiSha256 = sha256(openapiBytes);
  const { infoVersion, policy } = parseOpenApiContract(openapiBytes.toString('utf8'));
  const contractVersion = infoVersion;
  const expectedCases = policy.fixture_cases;

  const topLevel = listDirectoryNames(fixtureDir);
  const expectedTopLevel = ['SHA256SUMS', 'fixtures', 'manifest.json'];
  if (JSON.stringify(topLevel) !== JSON.stringify(expectedTopLevel)) {
    fail(
      `artifact top-level entries must be exactly ${JSON.stringify(expectedTopLevel)}, got ${JSON.stringify(topLevel)}`,
    );
  }

  const fixturesDir = path.join(fixtureDir, 'fixtures');
  if (!statSync(fixturesDir, { throwIfNoEntry: false })?.isDirectory()) {
    fail('fixtures/ is not a directory');
  }
  const fixtureEntries = listDirectoryNames(fixturesDir);
  const expectedFixtureEntries = [...expectedCases, 'index.v1.json'].sort();
  if (JSON.stringify(fixtureEntries) !== JSON.stringify(expectedFixtureEntries)) {
    fail(
      'fixtures/ entries must be exactly the declared cases plus index.v1.json; ' +
        `got ${JSON.stringify(fixtureEntries)}`,
    );
  }
  for (const caseName of expectedCases) {
    const caseDir = path.join(fixturesDir, caseName);
    if (!statSync(caseDir, { throwIfNoEntry: false })?.isDirectory()) {
      fail(`root fixture directory is missing: fixtures/${caseName}`);
    }
    const caseEntries = listDirectoryNames(caseDir);
    if (JSON.stringify(caseEntries) !== JSON.stringify(['fixture.json'])) {
      fail(`fixtures/${caseName}/ must contain exactly fixture.json, got ${JSON.stringify(caseEntries)}`);
    }
  }
  const actualFiles = walkFiles(fixtureDir).filter((relative) => relative !== 'SHA256SUMS');
  const checksumMap = parseSha256Sums(
    readFileSync(path.join(fixtureDir, 'SHA256SUMS'), 'utf8'),
  );
  const checksumPaths = [...checksumMap.keys()].sort();
  if (JSON.stringify(checksumPaths) !== JSON.stringify(actualFiles)) {
    fail(
      'SHA256SUMS must cover every artifact file except itself; ' +
        `unlisted=${JSON.stringify(actualFiles.filter((file) => !checksumMap.has(file)))}, ` +
        `missing_files=${JSON.stringify(checksumPaths.filter((file) => !actualFiles.includes(file)))}`,
    );
  }
  for (const [relative, digest] of checksumMap) {
    const actual = sha256(readFileSync(path.join(fixtureDir, relative)));
    if (actual !== digest) {
      fail(`SHA256SUMS mismatch for ${relative}: expected ${digest}, got ${actual}`);
    }
  }

  const manifestPath = path.join(fixtureDir, 'manifest.json');
  const manifestBytes = readFileSync(manifestPath);
  const manifest = readJson(manifestPath, 'manifest.json');
  if (checksumMap.get('manifest.json') !== sha256(manifestBytes)) {
    fail('SHA256SUMS entry for manifest.json does not match the actual file');
  }
  for (const field of policy.artifact_binding) {
    if (!(field in manifest)) {
      fail(`manifest.json is missing artifact_binding field ${field}`);
    }
  }
  for (const field of ['fixture_index', 'selection', 'fixture_cases', 'fixtures']) {
    if (!(field in manifest)) {
      fail(`manifest.json is missing required field ${field}`);
    }
  }
  assertEqual(manifest.contract_version, contractVersion, 'manifest contract_version');
  assertEqual(manifest.openapi_sha256, openapiSha256, 'manifest openapi_sha256');
  if (typeof manifest.head_sha !== 'string' || !/^[0-9a-f]{40}$/.test(manifest.head_sha)) {
    fail('manifest head_sha must be a 40-character lowercase hex commit sha');
  }
  if (
    typeof manifest.generator_name !== 'string' ||
    manifest.generator_name !== 'capture-gateway-ui-fixtures-generator'
  ) {
    fail('manifest generator_name must equal capture-gateway-ui-fixtures-generator');
  }
  if (typeof manifest.generator_version !== 'string' || manifest.generator_version.length === 0) {
    fail('manifest generator_version must be a non-empty string');
  }
  if (!HEX64.test(String(manifest.fixture_sha256))) {
    fail('manifest fixture_sha256 is not a 64-character lowercase hex digest');
  }
  const expectedArtifactName = String(policy.artifact_name_template)
    .replaceAll('${contract_version}', manifest.contract_version)
    .replaceAll('${head_sha}', manifest.head_sha);
  assertEqual(manifest.artifact_name, expectedArtifactName, 'manifest artifact_name');
  assertEqual(manifest.source_path, policy.source_path, 'manifest source_path');
  assertEqual(manifest.scenario_manifest, policy.scenario_manifest, 'manifest scenario_manifest');
  assertEqual(manifest.consumer, policy.consumer, 'manifest consumer');
  assertEqual(
    manifest.frontend_authored_mocks,
    policy.frontend_authored_mocks,
    'manifest frontend_authored_mocks',
  );
  assertEqual(
    manifest.negative_case_validation,
    policy.negative_case_validation,
    'manifest negative_case_validation',
  );
  if (manifest.consumer !== 'tester-only') {
    fail('manifest consumer must be tester-only');
  }
  if (manifest.frontend_authored_mocks !== 'forbidden') {
    fail('manifest frontend_authored_mocks must be forbidden');
  }
  if (manifest.negative_case_validation !== 'expected-failure-must-match-declared-condition') {
    fail('manifest negative_case_validation mismatch');
  }
  if (JSON.stringify(manifest.fixture_cases) !== JSON.stringify(expectedCases)) {
    fail('manifest fixture_cases must equal the ordered x-ui-fixture-policy list');
  }
  assertEqual(manifest.fixture_index, 'fixtures/index.v1.json', 'manifest fixture_index');

  if (typeof manifest.openapi_source !== 'string' || manifest.openapi_source.length === 0) {
    fail('manifest openapi_source must be declared');
  }
  const frozenOpenApiPath = path.resolve(repoRoot, manifest.openapi_source);
  if (!statSync(frozenOpenApiPath, { throwIfNoEntry: false })?.isFile()) {
    fail(`manifest openapi_source does not exist: ${manifest.openapi_source}`);
  }
  const frozenOpenApiSha = sha256(readFileSync(frozenOpenApiPath));
  if (frozenOpenApiSha !== openapiSha256) {
    fail(
      `manifest openapi_source ${manifest.openapi_source} sha256 ${frozenOpenApiSha} ` +
        `does not match tracked OpenAPI ${openapiSha256}`,
    );
  }
  if (typeof manifest.scenario_manifest_sha256 === 'string') {
    if (!HEX64.test(manifest.scenario_manifest_sha256)) {
      fail('manifest scenario_manifest_sha256 is not a 64-character lowercase hex digest');
    }
    const scenarioPath = path.resolve(
      repoRoot,
      manifest.source_path,
      manifest.scenario_manifest,
    );
    if (!statSync(scenarioPath, { throwIfNoEntry: false })?.isFile()) {
      fail(`manifest scenario_manifest does not exist: ${manifest.source_path}/${manifest.scenario_manifest}`);
    }
    const scenarioSha = sha256(readFileSync(scenarioPath));
    assertEqual(
      scenarioSha,
      manifest.scenario_manifest_sha256,
      'manifest scenario_manifest_sha256',
    );
  }

  const selection = manifest.selection;
  if (selection === null || typeof selection !== 'object' || Array.isArray(selection)) {
    fail('manifest selection must be an object');
  }
  assertEqual(selection.header, 'X-Fixture-Case', 'manifest selection.header');
  assertEqual(selection.query, 'fixture', 'manifest selection.query');
  if (!expectedCases.includes(selection.default)) {
    fail(`manifest selection.default is not one of the declared cases: ${selection.default}`);
  }
  assertEqual(
    selection.representative_url,
    '/v1/capture?fixture={case}',
    'manifest selection.representative_url',
  );
  assertEqual(
    selection.fixture_file,
    'fixtures/{case}/fixture.json',
    'manifest selection.fixture_file',
  );

  const indexFile = manifest.fixture_index;
  const indexPath = path.join(fixtureDir, indexFile);
  if (!statSync(indexPath, { throwIfNoEntry: false })?.isFile()) {
    fail(`fixture index is missing: ${indexFile}`);
  }
  const indexBytes = readFileSync(indexPath);
  const indexSha = sha256(indexBytes);
  assertEqual(manifest.fixture_sha256, indexSha, 'manifest fixture_sha256');
  assertEqual(checksumMap.get(indexFile), manifest.fixture_sha256, 'fixture index SHA256SUMS entry');
  const index = readJson(indexPath, indexFile);
  assertEqual(index.schema_version, 1, 'index schema_version');
  assertEqual(index.contract_version, contractVersion, 'index contract_version');
  assertEqual(index.openapi_sha256, openapiSha256, 'index openapi_sha256');
  assertEqual(index.head_sha, manifest.head_sha, 'index head_sha');
  assertEqual(index.generator_version, manifest.generator_version, 'index generator_version');
  if (JSON.stringify(index.fixture_cases) !== JSON.stringify(expectedCases)) {
    fail('fixtures/index.v1.json fixture_cases mismatch');
  }
  if (
    index.fixtures === null ||
    typeof index.fixtures !== 'object' ||
    Array.isArray(index.fixtures) ||
    JSON.stringify(Object.keys(index.fixtures)) !== JSON.stringify(expectedCases)
  ) {
    fail('index.fixtures keys must equal the ordered declared cases');
  }

  if (
    manifest.fixtures === null ||
    typeof manifest.fixtures !== 'object' ||
    Array.isArray(manifest.fixtures) ||
    JSON.stringify(Object.keys(manifest.fixtures)) !== JSON.stringify(expectedCases)
  ) {
    fail('manifest.fixtures keys must equal the ordered declared cases');
  }

  let declaredNullCount = 0;
  const cases = [];
  for (const caseName of expectedCases) {
    const entry = manifest.fixtures[caseName];
    const fixtureFile = `fixtures/${caseName}/fixture.json`;
    assertEqual(entry.root, caseName, `${caseName} manifest root`);
    assertEqual(entry.fixture_file, fixtureFile, `${caseName} manifest fixture_file`);
    const fixturePath = path.join(fixtureDir, fixtureFile);
    const fixtureBytes = readFileSync(fixturePath);
    const fixtureSha = sha256(fixtureBytes);
    assertEqual(entry.fixture_sha256, fixtureSha, `${caseName} manifest fixture_sha256`);
    assertEqual(checksumMap.get(fixtureFile), fixtureSha, `${caseName} SHA256SUMS fixture digest`);
    assertEqual(index.fixtures[caseName].fixture_sha256, fixtureSha, `${caseName} index digest`);
    assertEqual(index.fixtures[caseName].fixture_file, fixtureFile, `${caseName} index file`);

    const caseSelection = entry.selection_method;
    if (caseSelection === null || typeof caseSelection !== 'object') {
      fail(`${caseName} selection_method must be an object`);
    }
    assertEqual(caseSelection.header, selection.header, `${caseName} selection header`);
    assertEqual(caseSelection.query, selection.query, `${caseName} selection query`);
    assertEqual(caseSelection.value, caseName, `${caseName} selection value`);
    const expectedDefault = caseName === selection.default;
    if (typeof caseSelection.default !== 'boolean') {
      fail(`${caseName} selection_method.default must be a boolean`);
    }
    assertEqual(caseSelection.default, expectedDefault, `${caseName} selection default flag`);
    if (!String(entry.fixture_url ?? '').includes(`?${selection.query}=${caseName}`)) {
      fail(`${caseName} fixture_url must bind the selected case`);
    }
    if (
      !Array.isArray(entry.expected_ui) ||
      entry.expected_ui.length === 0 ||
      !entry.expected_ui.every((item) => typeof item === 'string' && item.length > 0)
    ) {
      fail(`${caseName} expected_ui must be a non-empty string list`);
    }
    if (typeof entry.expected_http_status !== 'number' || !Number.isInteger(entry.expected_http_status)) {
      fail(`${caseName} expected_http_status must be an integer`);
    }
    if (typeof entry.expected_failure !== 'boolean') {
      fail(`${caseName} expected_failure must be a boolean`);
    }
    if (
      !Array.isArray(entry.urls) ||
      entry.urls.length === 0 ||
      !entry.urls.every((item) => typeof item === 'string' && item.startsWith('/'))
    ) {
      fail(`${caseName} urls must be a non-empty path list`);
    }

    const fixture = readJson(fixturePath, `${caseName} fixture.json`);
    assertEqual(fixture.schema_version, 1, `${caseName} fixture schema_version`);
    assertEqual(fixture.case, caseName, `${caseName} fixture case`);
    assertEqual(fixture.artifact_name, expectedArtifactName, `${caseName} fixture artifact_name`);
    assertEqual(fixture.contract_version, contractVersion, `${caseName} fixture contract_version`);
    assertEqual(fixture.openapi_sha256, openapiSha256, `${caseName} fixture openapi_sha256`);
    assertEqual(fixture.head_sha, manifest.head_sha, `${caseName} fixture head_sha`);
    assertEqual(
      fixture.generator_version,
      manifest.generator_version,
      `${caseName} fixture generator_version`,
    );
    assertEqual(
      fixture.expected_failure,
      entry.expected_failure,
      `${caseName} fixture expected_failure`,
    );
    assertEqual(
      fixture.negative_condition,
      entry.negative_condition,
      `${caseName} fixture negative_condition`,
    );
    if (JSON.stringify(fixture.expected_ui) !== JSON.stringify(entry.expected_ui)) {
      fail(`${caseName} fixture expected_ui differs from manifest`);
    }
    if (JSON.stringify(fixture.declared_conditions) !== JSON.stringify(entry.declared_conditions)) {
      fail(`${caseName} fixture declared_conditions differs from manifest`);
    }
    const fixtureSelection = fixture.selection;
    if (fixtureSelection === null || typeof fixtureSelection !== 'object') {
      fail(`${caseName} fixture selection must be an object`);
    }
    assertEqual(fixtureSelection.header, selection.header, `${caseName} fixture selection header`);
    assertEqual(fixtureSelection.query, selection.query, `${caseName} fixture selection query`);
    assertEqual(fixtureSelection.value, caseName, `${caseName} fixture selection value`);
    assertEqual(fixtureSelection.default, expectedDefault, `${caseName} fixture selection default`);

    const responses = fixture.responses;
    if (responses === null || typeof responses !== 'object' || Array.isArray(responses)) {
      fail(`${caseName} fixture responses must be an object`);
    }
    const responseKeys = Object.keys(responses);
    if (responseKeys.length === 0) {
      fail(`${caseName} fixture responses must not be empty`);
    }
    const requests = entry.requests;
    if (!Array.isArray(requests) || requests.length !== responseKeys.length) {
      fail(`${caseName} manifest requests must match fixture responses one-to-one`);
    }
    const requestByKey = new Map();
    for (const requestItem of requests) {
      const key = `${requestItem.method} ${requestItem.path}`;
      if (requestByKey.has(key)) {
        fail(`${caseName} manifest requests contain duplicate endpoint ${key}`);
      }
      requestByKey.set(key, requestItem);
    }
    const responseKeySet = new Set(responseKeys);
    if (
      requestByKey.size !== responseKeySet.size ||
      [...requestByKey.keys()].some((key) => !responseKeySet.has(key))
    ) {
      fail(`${caseName} manifest request endpoints differ from fixture responses`);
    }

    const actualFailures = [];
    for (const endpoint of [...responseKeys].sort()) {
      const requestItem = requestByKey.get(endpoint);
      const responseItem = responses[endpoint];
      if (
        responseItem === null ||
        typeof responseItem !== 'object' ||
        typeof responseItem.status !== 'number' ||
        !Number.isInteger(responseItem.status)
      ) {
        fail(`${caseName}: malformed response for ${endpoint}`);
      }
      const status = responseItem.status;
      const body = responseItem.body;
      const space = endpoint.indexOf(' ');
      if (space <= 0) {
        fail(`${caseName}: malformed endpoint key ${JSON.stringify(endpoint)}`);
      }
      const method = endpoint.slice(0, space);
      const concretePath = endpoint.slice(space + 1);
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        fail(`${caseName}: unsupported method in ${endpoint}`);
      }
      assertEqual(requestItem.method, method, `${caseName} ${endpoint} request method`);
      assertEqual(requestItem.path, concretePath, `${caseName} ${endpoint} request path`);
      assertEqual(
        requestItem.expected_http_status,
        status,
        `${caseName} ${endpoint} manifest status`,
      );
      if (status >= 400) {
        if (
          body === null ||
          typeof body !== 'object' ||
          Array.isArray(body) ||
          body.error === null ||
          typeof body.error !== 'object' ||
          typeof body.error.code !== 'string' ||
          typeof body.error.message !== 'string'
        ) {
          fail(`${caseName}: ${endpoint} error response lacks ErrorEnvelope`);
        }
        const code = body.error.code;
        assertEqual(
          requestItem.expected_error_code,
          code,
          `${caseName} ${endpoint} manifest error code`,
        );
        if (JSON.stringify(requestItem.expected_error_body) !== JSON.stringify(body)) {
          fail(`${caseName}: ${endpoint} manifest error body mismatch`);
        }
        actualFailures.push({
          method,
          path: concretePath,
          status,
          error_code: code,
        });
      } else {
        if (requestItem.expected_error_code !== null) {
          fail(`${caseName}: ${endpoint} success response declares an error code`);
        }
        if (requestItem.expected_error_body !== null) {
          fail(`${caseName}: ${endpoint} success response declares an error body`);
        }
        if (status === 204 && body !== null) {
          fail(`${caseName}: ${endpoint} 204 response must not have a JSON body`);
        }
      }
    }

    if (entry.expected_failure === true) {
      if (typeof entry.negative_condition !== 'string' || entry.negative_condition.length === 0) {
        fail(`${caseName}: negative_condition must be declared`);
      }
      if (typeof entry.expected_error_code !== 'string') {
        fail(`${caseName}: expected_error_code must be declared`);
      }
      if (
        entry.expected_error_body === null ||
        typeof entry.expected_error_body !== 'object' ||
        Array.isArray(entry.expected_error_body)
      ) {
        fail(`${caseName}: expected_error_body must be declared`);
      }
      if (!Array.isArray(entry.expected_failures) || entry.expected_failures.length === 0) {
        fail(`${caseName}: expected_failures must be declared`);
      }
      const declaredFailures = entry.expected_failures;
      if (actualFailures.length !== declaredFailures.length) {
        fail(
          `${caseName}: expected_failures count does not match fixture error responses ` +
            `(${declaredFailures.length} != ${actualFailures.length})`,
        );
      }
      for (let index = 0; index < declaredFailures.length; index += 1) {
        const declaredFailure = declaredFailures[index];
        const actual = actualFailures[index];
        if (
          actual.method !== declaredFailure.method ||
          actual.path !== declaredFailure.path ||
          actual.status !== declaredFailure.expected_http_status ||
          actual.error_code !== declaredFailure.expected_error_code
        ) {
          fail(
            `${caseName}: declared failure does not match fixture response: ` +
              `${JSON.stringify(declaredFailure)} vs ${JSON.stringify(actual)}`,
          );
        }
      }
      const primary = entry.expected_failures[0];
      assertEqual(
        entry.expected_http_status,
        primary.expected_http_status,
        `${caseName} top-level expected_http_status`,
      );
      assertEqual(
        entry.expected_error_code,
        primary.expected_error_code,
        `${caseName} top-level expected_error_code`,
      );
      if (JSON.stringify(entry.expected_error_body) !== JSON.stringify(primary.expected_error_body)) {
        fail(`${caseName}: top-level expected_error_body must match primary failure`);
      }
    } else if (entry.expected_failure === false) {
      if (entry.negative_condition !== null) {
        fail(`${caseName}: positive case must not declare negative_condition`);
      }
      if (Array.isArray(entry.expected_failures) && entry.expected_failures.length > 0) {
        fail(`${caseName}: positive case must not declare expected_failures`);
      }
      if ('expected_failures' in entry && entry.expected_failures !== null && !Array.isArray(entry.expected_failures)) {
        fail(`${caseName}: positive case expected_failures must be absent or empty`);
      }
      assertEqual(entry.expected_http_status, 200, `${caseName} positive primary status`);
      if (entry.expected_error_code !== null || entry.expected_error_body !== null) {
        fail(`${caseName}: positive case must not declare error fields`);
      }
      if (actualFailures.length > 0) {
        fail(`${caseName}: positive case contains error responses`);
      }
    }

    const fixtureDeclaredNulls = fixture.declared_null_fields;
    if (
      fixtureDeclaredNulls === null ||
      typeof fixtureDeclaredNulls !== 'object' ||
      Array.isArray(fixtureDeclaredNulls)
    ) {
      fail(`${caseName}: fixture declared_null_fields must be an object`);
    }
    if (JSON.stringify(entry.declared_null_fields) !== JSON.stringify(fixtureDeclaredNulls)) {
      fail(`${caseName}: manifest declared_null_fields mismatch`);
    }
    let caseDeclaredNullCount = 0;
    for (const [endpoint, paths] of Object.entries(fixtureDeclaredNulls)) {
      if (!Object.prototype.hasOwnProperty.call(responses, endpoint)) {
        fail(`${caseName}: declared_null_fields endpoint missing: ${endpoint}`);
      }
      if (!Array.isArray(paths) || !paths.every((item) => typeof item === 'string')) {
        fail(`${caseName}: declared_null_fields ${endpoint} must be a string list`);
      }
      const body = responses[endpoint].body;
      for (const nullPath of paths) {
        const value = getPath(body, nullPath);
        if (value !== null) {
          fail(`${caseName}: declared null ${endpoint} ${nullPath} is ${JSON.stringify(value)}`);
        }
        declaredNullCount += 1;
        caseDeclaredNullCount += 1;
      }
    }
    if (caseName === 'NULL_SELECTED') {
      if (Object.keys(fixtureDeclaredNulls).length === 0) {
        fail('NULL_SELECTED must list declared null fields');
      }
      for (const endpoint of responseKeys) {
        const body = responses[endpoint].body;
        const actualNulls = new Set(collectNullPaths(body));
        const declaredHere = new Set(fixtureDeclaredNulls[endpoint] ?? []);
        const undeclared = [...actualNulls].filter((item) => !declaredHere.has(item)).sort();
        if (undeclared.length > 0) {
          fail(
            `NULL_SELECTED ${endpoint} has undeclared null fields: ${JSON.stringify(undeclared)}`,
          );
        }
      }
    }

    cases.push({
      case: caseName,
      fixture_file: fixtureFile,
      fixture_sha256: fixtureSha,
      description: fixture.description ?? entry.description ?? null,
      selection_method: {
        header: caseSelection.header,
        query: caseSelection.query,
        value: caseSelection.value,
        default: caseSelection.default,
      },
      fixture_url: entry.fixture_url,
      urls: entry.urls,
      expected_http_status: entry.expected_http_status,
      expected_error_code: entry.expected_error_code,
      expected_error_body: entry.expected_error_body,
      expected_failure: entry.expected_failure,
      negative_condition: entry.negative_condition,
      expected_ui: entry.expected_ui,
      declared_conditions: entry.declared_conditions,
      declared_null_fields: fixtureDeclaredNulls,
      declared_null_fields_count: caseDeclaredNullCount,
      request_count: requests.length,
      response_count: responseKeys.length,
      expected_failures: Array.isArray(entry.expected_failures) ? entry.expected_failures : [],
      requests: requests.map((requestItem) => ({
        method: requestItem.method,
        path: requestItem.path,
        url: requestItem.url,
        selection_query: requestItem.selection_query ?? null,
        expected_http_status: requestItem.expected_http_status,
        expected_error_code: requestItem.expected_error_code,
        expected_error_body: requestItem.expected_error_body,
      })),
      responses,
    });
  }

  for (const relative of checksumMap.keys()) {
    if (!actualFiles.includes(relative)) {
      fail(`SHA256SUMS references missing file ${relative}`);
    }
  }

  return {
    status: 'pass',
    artifact_dir: fixtureDir,
    openapi_path: openapiPath,
    openapi_relative_path: TRACKED_OPENAPI_RELATIVE,
    openapi_sha256: openapiSha256,
    contract_version: contractVersion,
    artifact_name: manifest.artifact_name,
    head_sha: manifest.head_sha,
    generator_version: manifest.generator_version,
    fixture_sha256: manifest.fixture_sha256,
    manifest_sha256: sha256(manifestBytes),
    sha256sums_sha256: sha256(readFileSync(path.join(fixtureDir, 'SHA256SUMS'))),
    sha256sums_entries: checksumMap.size,
    total_artifact_files: actualFiles.length + 1,
    fixture_index: indexFile,
    selection,
    policy,
    declared_null_fields_checked: declaredNullCount,
    cases,
    manifest,
    index,
  };
}

export function loadFixtureContract(options = {}) {
  return verifyFixtureContract(options);
}

function main() {
  try {
    const summary = verifyFixtureContract();
    const printable = { ...summary };
    delete printable.manifest;
    delete printable.index;
    printable.cases = summary.cases.map((item) => {
      const copy = { ...item };
      delete copy.responses;
      delete copy.requests;
      return copy;
    });
    console.log(JSON.stringify(printable, null, 2));
    console.log('UI fixture contract verification PASS');
  } catch (error) {
    console.error(
      `UI fixture contract verification FAILED: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
    process.exit(1);
  }
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename)
) {
  main();
}
