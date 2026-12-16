import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  DEFAULT_FIXTURE_DIR,
  DEFAULT_OPENAPI_PATH,
  parseOpenApiContract,
  verifyFixtureContract,
} from '../scripts/fixture-contract.mjs';

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function withFixtureCopy(callback) {
  const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'xbits-fixture-contract-'));
  const fixtureDir = path.join(tempRoot, 'contract');
  cpSync(DEFAULT_FIXTURE_DIR, fixtureDir, { recursive: true });
  try {
    return callback(fixtureDir);
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

function tamper(fixtureDir, relative, mutate) {
  const target = path.join(fixtureDir, relative);
  writeFileSync(target, mutate(readFileSync(target)));
}

function listFiles(directory, prefix = '') {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const relative = `${prefix}${entry.name}`;
    if (entry.isDirectory()) {
      files.push(...listFiles(path.join(directory, entry.name), `${relative}/`));
    } else if (entry.isFile()) {
      files.push(relative);
    }
  }
  return files.sort();
}

/**
 * Recompute every derived digest so a negative test reaches the semantic
 * invariant it targets instead of failing on an earlier checksum mismatch.
 */
function resealArtifact(fixtureDir, mutateManifest = (manifest) => manifest) {
  const manifestPath = path.join(fixtureDir, 'manifest.json');
  const indexPath = path.join(fixtureDir, 'fixtures', 'index.v1.json');
  const manifest = mutateManifest(JSON.parse(readFileSync(manifestPath, 'utf8')));
  const index = JSON.parse(readFileSync(indexPath, 'utf8'));
  for (const caseName of manifest.fixture_cases) {
    const relative = `fixtures/${caseName}/fixture.json`;
    const digest = sha256(readFileSync(path.join(fixtureDir, relative)));
    manifest.fixtures[caseName].fixture_sha256 = digest;
    index.fixtures[caseName].fixture_sha256 = digest;
  }
  writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  manifest.fixture_sha256 = sha256(readFileSync(indexPath));
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  const lines = listFiles(fixtureDir)
    .filter((relative) => relative !== 'SHA256SUMS')
    .map((relative) => `${sha256(readFileSync(path.join(fixtureDir, relative)))}  ${relative}`);
  writeFileSync(path.join(fixtureDir, 'SHA256SUMS'), `${lines.join('\n')}\n`, 'utf8');
}

function updateJson(fixtureDir, relative, mutate) {
  tamper(fixtureDir, relative, (buffer) => {
    const value = JSON.parse(buffer.toString('utf8'));
    mutate(value);
    return Buffer.from(`${JSON.stringify(value, null, 2)}\n`, 'utf8');
  });
}

test('official fixture tree validates dynamically against tracked OpenAPI', () => {
  const openapiBytes = readFileSync(DEFAULT_OPENAPI_PATH);
  const { infoVersion, policy } = parseOpenApiContract(openapiBytes.toString('utf8'));
  const summary = verifyFixtureContract();

  assert.equal(summary.status, 'pass');
  assert.equal(summary.contract_version, infoVersion);
  assert.equal(summary.openapi_sha256, sha256(openapiBytes));
  assert.deepEqual(
    summary.cases.map((item) => item.case),
    policy.fixture_cases,
  );
  assert.equal(summary.cases.length, policy.fixture_cases.length);
  assert.equal(summary.selection.header, 'X-Fixture-Case');
  assert.equal(summary.selection.query, 'fixture');
  assert.equal(summary.sha256sums_entries, 14);
  assert.equal(summary.cases.length, 12);
  assert.equal(
    summary.cases.filter((item) => item.selection_method.default).length,
    1,
  );
  assert.equal(
    summary.cases.find((item) => item.selection_method.default).case,
    summary.selection.default,
  );
});

test('validator fails closed when an artifact file is modified', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'fixtures/HEALTHY/fixture.json', (fixture) => {
      fixture.description = `${fixture.description} tampered`;
    });
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /SHA256SUMS mismatch/,
    );
  });
});

test('validator fails closed when SHA256SUMS is truncated', () => {
  withFixtureCopy((fixtureDir) => {
    tamper(fixtureDir, 'SHA256SUMS', (buffer) =>
      Buffer.from(buffer.toString('utf8').split('\n').slice(1).join('\n'), 'utf8'),
    );
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /SHA256SUMS must cover every artifact file except itself/,
    );
  });
});

test('validator fails closed when manifest OpenAPI binding is changed', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'manifest.json', (manifest) => {
      manifest.openapi_sha256 = '0'.repeat(64);
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /manifest openapi_sha256/,
    );
  });
});

test('validator fails closed when an extra file is added', () => {
  withFixtureCopy((fixtureDir) => {
    writeFileSync(path.join(fixtureDir, 'fixtures', 'HEALTHY', 'extra.json'), '{}\n');
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /must contain exactly fixture\.json/,
    );
  });
});

test('validator fails closed when a negative case fixture body drifts from the manifest', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'fixtures/V03_MISSING/fixture.json', (fixture) => {
      fixture.responses['GET /v1/logs'].body.error.message = 'tampered message';
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /manifest error body mismatch/,
    );
  });
});

test('validator fails closed when negative primary error code disagrees with expected_failures', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'manifest.json', (manifest) => {
      manifest.fixtures.AUTH_401.expected_error_code = 'unexpected';
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /top-level expected_error_code/,
    );
  });
});

test('validator fails closed when a declared null field is not null', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'fixtures/NULL_SELECTED/fixture.json', (fixture) => {
      fixture.responses['GET /v1/capture'].body.capture.started_at =
        '2026-12-15T00:00:00Z';
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /declared null GET \/v1\/capture capture\.started_at/,
    );
  });
});

test('validator rejects an OpenAPI document whose version disagrees with the artifact', () => {
  const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'xbits-fixture-openapi-'));
  try {
    const openapiPath = path.join(tempRoot, 'openapi.yaml');
    const source = readFileSync(DEFAULT_OPENAPI_PATH, 'utf8');
    writeFileSync(
      openapiPath,
      source.replace(/^(\s*version:\s*)\S+/m, (_match, prefix) => `${prefix}0.0.0`),
    );
    assert.throws(
      () => verifyFixtureContract({ openapiPath }),
      /manifest openapi_sha256|manifest contract_version/,
    );
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('validator fails closed when a fixture case is missing', () => {
  withFixtureCopy((fixtureDir) => {
    rmSync(path.join(fixtureDir, 'fixtures', 'ZERO'), { recursive: true, force: true });
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /fixtures\/ entries must be exactly/,
    );
  });
});

test('validator fails closed when a fixture sha disagrees with the index', () => {
  withFixtureCopy((fixtureDir) => {
    const indexPath = path.join(fixtureDir, 'fixtures', 'index.v1.json');
    const manifestPath = path.join(fixtureDir, 'manifest.json');
    const index = JSON.parse(readFileSync(indexPath, 'utf8'));
    index.fixtures.ZERO.fixture_sha256 = '0'.repeat(64);
    writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    manifest.fixture_sha256 = sha256(readFileSync(indexPath));
    writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    const lines = listFiles(fixtureDir)
      .filter((relative) => relative !== 'SHA256SUMS')
      .map((relative) => `${sha256(readFileSync(path.join(fixtureDir, relative)))}  ${relative}`);
    writeFileSync(path.join(fixtureDir, 'SHA256SUMS'), `${lines.join('\n')}\n`, 'utf8');
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /ZERO index digest/,
    );
  });
});

test('validator fails closed when artifact_name disagrees with the template', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'manifest.json', (manifest) => {
      manifest.artifact_name = `${manifest.artifact_name}-tampered`;
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /manifest artifact_name/,
    );
  });
});

test('validator fails closed when generator_name is tampered', () => {
  withFixtureCopy((fixtureDir) => {
    updateJson(fixtureDir, 'manifest.json', (manifest) => {
      manifest.generator_name = 'other-generator';
    });
    resealArtifact(fixtureDir);
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /manifest generator_name/,
    );
  });
});

test('validator fails closed when SHA256SUMS is missing an entry', () => {
  withFixtureCopy((fixtureDir) => {
    tamper(fixtureDir, 'SHA256SUMS', (buffer) =>
      Buffer.from(
        buffer
          .toString('utf8')
          .split('\n')
          .filter((line) => !line.endsWith('  fixtures/HEALTHY/fixture.json'))
          .join('\n'),
        'utf8',
      ),
    );
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /SHA256SUMS must cover every artifact file except itself/,
    );
  });
});

test('validator fails closed when SHA256SUMS lists an extra entry', () => {
  withFixtureCopy((fixtureDir) => {
    tamper(fixtureDir, 'SHA256SUMS', (buffer) =>
      Buffer.from(
        `${buffer.toString('utf8')}${'0'.repeat(64)}  fixtures/EXTRA/fixture.json\n`,
        'utf8',
      ),
    );
    assert.throws(
      () => verifyFixtureContract({ fixtureDir }),
      /SHA256SUMS must cover every artifact file except itself/,
    );
  });
});
