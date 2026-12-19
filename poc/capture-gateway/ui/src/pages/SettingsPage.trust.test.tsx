import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { renderApp } from '../test-utils/renderApp';
import { jsonResponse, stubApi } from '../test-utils/stubApi';
import { platformStateFixture, settingsSnapshotFixture } from '../test-utils/settingsFixtures';
import { ADMIN_SESSION, bodyOf, fetchCalls } from '../test-utils/settingsTestHelpers';

const TIMESTAMP = '2026-12-19T00:00:00Z';
const LEAF = '84a80b75d455036a2320a8df2613a97b05c6ee418afd0d3110bede62aaad95bb';

function boundSnapshot() {
  return settingsSnapshotFixture({
    platform: platformStateFixture({
      platform_tls_bound: true,
      bound_platform_ip: '172.16.196.77',
      saved_platform_ip: '172.16.196.77',
      desired: { kafka_brokers: ['172.16.196.77:9094'], platform_ip: '172.16.196.77' } as never,
      platform_tls_leaf_sha256: LEAF,
      platform_tls_spki_sha256: LEAF,
      platform_tls_serial_number: '1f2e3d',
      platform_tls_sans: ['IP:172.16.196.77'],
      platform_tls_not_before: '2026-12-18T00:00:00Z',
      platform_tls_not_after: '2125-11-24T00:00:00Z',
      platform_tls_bound_at: TIMESTAMP,
      platform_tls_actor: 'admin',
      platform_tls_probe_port: 9094,
      platform_tls_last_error: null,
    }),
  });
}

function probeResponse(probeId: string) {
  return {
    probe_id: probeId,
    platform_ip: '172.16.196.77',
    port: 9094,
    subject: 'CN=172.16.196.77',
    issuer: 'CN=172.16.196.77',
    sans: ['IP:172.16.196.77'],
    leaf_der_sha256: LEAF,
    spki_sha256: LEAF,
    serial_number: '1f2e3d',
    not_before: '2026-12-18T00:00:00Z',
    not_after: '2125-11-24T00:00:00Z',
    probe_expires_at: TIMESTAMP,
    is_ca: true,
    validity_days: 36000,
    accepted_risk: 'owner accepted the CA:TRUE platform certificate; the leaf DER pin is the trust anchor',
    chain_verified: false,
  };
}

describe('SettingsPage platform trust', () => {
  beforeEach(() => {
    sessionStore.setSession(ADMIN_SESSION);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows the read-only pin projection and never offers a skip-verification control', async () => {
    stubApi({ '/v1/settings': jsonResponse(200, boundSnapshot()) });
    renderApp('/settings');
    const panel = await screen.findByTestId('platform-trust');
    expect(within(panel).getByTestId('platform-trust-bound')).toHaveTextContent('BOUND');
    expect(within(panel).getByTestId('platform-trust-ip')).toHaveTextContent('172.16.196.77');
    expect(within(panel).getByTestId('platform-trust-leaf')).toHaveTextContent(LEAF);
    expect(within(panel).getByTestId('platform-trust-sans')).toHaveTextContent('IP:172.16.196.77');
    expect(within(panel).getByTestId('platform-trust-policy')).toHaveTextContent(
      '无跳过校验开关',
    );
    expect(screen.queryByText(/skip|跳过校验开关.*开启|InsecureSkipVerify/i)).toBeNull();
  });

  it('probes, confirms with the probe id only, and revokes', async () => {
    stubApi({
      '/v1/settings': jsonResponse(200, boundSnapshot()),
      'POST /v1/settings/platform/trust/probe': jsonResponse(200, probeResponse('probe-1')),
      'POST /v1/settings/platform/trust/bind': jsonResponse(202, {
        state: 'PENDING_APPLY',
        platform_ip: '172.16.196.77',
      }),
      'DELETE /v1/settings/platform/trust': jsonResponse(202, { state: 'PENDING_APPLY' }),
    });
    renderApp('/settings');
    await screen.findByTestId('platform-trust');

    expect(screen.getByTestId('platform-trust-target')).toHaveTextContent('172.16.196.77');
    fireEvent.click(screen.getByTestId('platform-trust-probe'));
    await screen.findByTestId('platform-trust-probe-result');
    expect(screen.getByTestId('platform-trust-probe-ca-warning')).toBeVisible();
    fireEvent.click(screen.getByTestId('platform-trust-bind'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform/trust/bind', 'POST')).toHaveLength(1);
    });
    const bindCall = fetchCalls('/v1/settings/platform/trust/bind', 'POST')[0];
    const body = bodyOf(bindCall as never) as Record<string, unknown>;
    expect(body).toEqual({ probe_id: 'probe-1', platform_ip: '172.16.196.77' });
    expect(body).not.toHaveProperty('leaf_der_sha256');

    fireEvent.click(screen.getByTestId('platform-trust-revoke'));
    await waitFor(() => {
      expect(fetchCalls('/v1/settings/platform/trust', 'DELETE')).toHaveLength(1);
    });
  });
});
