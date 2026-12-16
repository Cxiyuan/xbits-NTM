import assert from 'node:assert/strict';
import test from 'node:test';

import {
  EXPECTED_NAVIGATION_ABORT_CASE,
  EXPECTED_NAVIGATION_ABORT_ERROR,
  classifyExpectedNavigationAborts,
} from '../scripts/test-fixture.mjs';

test('AUTH_401 401 + ERR_ABORTED is classified as expected navigation abort only', () => {
  assert.equal(EXPECTED_NAVIGATION_ABORT_CASE, 'AUTH_401');
  assert.equal(EXPECTED_NAVIGATION_ABORT_ERROR, 'net::ERR_ABORTED');
  const failure = {
    label: 'AUTH_401',
    method: 'GET',
    path: '/v1/metrics',
    error: 'net::ERR_ABORTED',
  };
  const responses = [
    {
      case: 'AUTH_401',
      method: 'POST',
      path: '/v1/ui/session',
      key: 'POST /v1/ui/session',
      status: 201,
    },
    {
      case: 'AUTH_401',
      method: 'GET',
      path: '/v1/metrics',
      key: 'GET /v1/metrics',
      status: 401,
    },
  ];
  const result = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [failure],
    responseLog: responses,
    expectedRedirect: true,
  });
  assert.equal(result.rawNetworkFailures.length, 1);
  assert.deepEqual(result.rawNetworkFailures[0], failure);
  assert.equal(result.unexpectedNetworkFailures.length, 0);
  assert.equal(result.expectedNavigationAborts.length, 1);
  assert.deepEqual(result.expectedNavigationAborts[0], {
    ...failure,
    classification: 'expected_navigation_abort',
    associated_response_status: 401,
    reason: 'AUTH_401 expected 401 redirect navigation abort',
  });
});

test('non-ERR_ABORTED, non-AUTH_401, unassociated, or non-redirect aborts remain failures', () => {
  const authFailure = {
    label: 'AUTH_401',
    method: 'GET',
    path: '/v1/capture',
    error: 'net::ERR_ABORTED',
  };
  const authResponses = [
    {
      case: 'AUTH_401',
      method: 'GET',
      path: '/v1/capture',
      key: 'GET /v1/capture',
      status: 401,
    },
  ];

  const wrongError = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [{ ...authFailure, error: 'net::ERR_CONNECTION_REFUSED' }],
    responseLog: authResponses,
    expectedRedirect: true,
  });
  assert.equal(wrongError.expectedNavigationAborts.length, 0);
  assert.equal(wrongError.unexpectedNetworkFailures.length, 1);

  const otherCase = classifyExpectedNavigationAborts({
    caseName: 'HEALTHY',
    networkFailures: [{ ...authFailure, label: 'HEALTHY' }],
    responseLog: [{ ...authResponses[0], case: 'HEALTHY' }],
    expectedRedirect: true,
  });
  assert.equal(otherCase.expectedNavigationAborts.length, 0);
  assert.equal(otherCase.unexpectedNetworkFailures.length, 1);

  const noResponseAssociation = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [authFailure],
    responseLog: [
      {
        case: 'AUTH_401',
        method: 'GET',
        path: '/v1/settings/summary',
        key: 'GET /v1/settings/summary',
        status: 404,
      },
    ],
    expectedRedirect: true,
  });
  assert.equal(noResponseAssociation.expectedNavigationAborts.length, 0);
  assert.equal(noResponseAssociation.unexpectedNetworkFailures.length, 1);

  const non401Response = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [authFailure],
    responseLog: [{ ...authResponses[0], status: 404 }],
    expectedRedirect: true,
  });
  assert.equal(non401Response.expectedNavigationAborts.length, 0);
  assert.equal(non401Response.unexpectedNetworkFailures.length, 1);

  const redirectNotMatched = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [authFailure],
    responseLog: authResponses,
    expectedRedirect: false,
  });
  assert.equal(redirectNotMatched.expectedNavigationAborts.length, 0);
  assert.equal(redirectNotMatched.unexpectedNetworkFailures.length, 1);

  const sessionPostNotProtected = classifyExpectedNavigationAborts({
    caseName: 'AUTH_401',
    networkFailures: [
      {
        label: 'AUTH_401',
        method: 'POST',
        path: '/v1/ui/session',
        error: 'net::ERR_ABORTED',
      },
    ],
    responseLog: [
      {
        case: 'AUTH_401',
        method: 'POST',
        path: '/v1/ui/session',
        key: 'POST /v1/ui/session',
        status: 401,
      },
    ],
    expectedRedirect: true,
  });
  assert.equal(sessionPostNotProtected.expectedNavigationAborts.length, 0);
  assert.equal(sessionPostNotProtected.unexpectedNetworkFailures.length, 1);
});
