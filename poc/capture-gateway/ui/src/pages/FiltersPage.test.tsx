import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { filterListFixture, filterStatusFixture } from '../test-utils/apiFixtures';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';
import {
  FILTER_COLUMNS,
  FILTER_TABLE_SCROLL,
  FILTER_TABLE_WIDTH,
} from './FiltersPage';

interface PollingModule {
  readonly pollingQueryOptions: (intervalMs: number) => {
    readonly refetchInterval: number;
    readonly refetchIntervalInBackground: false;
    readonly retry: number;
    readonly retryDelay: (failureCount: number) => number;
  };
  readonly [key: string]: unknown;
}

vi.mock('../polling', async (importOriginal) => {
  const actual = await importOriginal<PollingModule>();
  return {
    ...actual,
    pollingQueryOptions: (intervalMs: number) => ({
      ...actual.pollingQueryOptions(intervalMs),
      retry: 0,
    }),
  };
});

const HASH_A = `sha256:${'a'.repeat(64)}`;
const HASH_B = `sha256:${'b'.repeat(64)}`;
const HASH_C = `sha256:${'c'.repeat(64)}`;

function rowFor(filterId: string): HTMLElement {
  const row = document.querySelector<HTMLElement>(
    `[data-row-key="${filterId}"]`,
  );
  if (row === null) {
    throw new Error(`row for ${filterId} is missing`);
  }
  return row;
}

describe('FiltersPage', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('defines explicit widths, pins id, virtualizes and reads only GET /v1/filters', async () => {
    stubApi({ '/v1/filters': jsonResponse(200, filterListFixture()) });
    renderApp('/filters');

    await screen.findByText('filter-allow-web');
    expect(FILTER_COLUMNS.every((column) => column.width !== undefined)).toBe(true);
    expect(FILTER_COLUMNS[0]).toMatchObject({
      key: 'id',
      fixed: 'left',
      width: 180,
    });
    expect(FILTER_TABLE_SCROLL.x).toBe(FILTER_TABLE_WIDTH);
    expect(FILTER_TABLE_WIDTH).toBeGreaterThan(0);
    expect(document.querySelector('.arco-table-virtualized')).not.toBeNull();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);

    const calls = vi.mocked(fetch).mock.calls;
    expect(calls.length).toBeGreaterThan(0);
    for (const [input, init] of calls) {
      expect(String(input)).toBe('/v1/filters');
      expect(init?.method).toBe('GET');
    }
  });

  it('renders APPLIED and PENDING and turns unknown apply_state into 未知', async () => {
    stubApi({
      '/v1/filters': jsonResponse(
        200,
        filterListFixture([
          filterStatusFixture({ id: 'filter-applied', apply_state: 'APPLIED' }),
          filterStatusFixture({
            id: 'filter-pending',
            revision: 2,
            desired_revision: 2,
            applied_revision: 2,
            apply_state: 'PENDING',
          }),
          filterStatusFixture({
            id: 'filter-unknown',
            apply_state: 'HOLDING',
          }),
        ]),
      ),
    });
    renderApp('/filters');

    await screen.findByText('filter-applied');
    const appliedRow = rowFor('filter-applied');
    const appliedBadge = within(appliedRow).getByText('APPLIED', {
      selector: '.state-badge',
    });
    expect(appliedBadge).toHaveAttribute('data-severity', 'normal');
    expect(within(appliedRow).queryByTestId('filter-pending-filter-applied')).not.toBeInTheDocument();

    const pendingRow = rowFor('filter-pending');
    const pendingBadge = within(pendingRow).getByText('PENDING', {
      selector: '.state-badge',
    });
    expect(pendingBadge).toHaveAttribute('data-severity', 'warning');
    expect(within(pendingRow).getByTestId('filter-pending-filter-pending')).toHaveTextContent(
      '待应用',
    );

    const unknownRow = rowFor('filter-unknown');
    const unknownBadge = within(unknownRow).getByText('未知', {
      selector: '.state-badge',
    });
    expect(unknownBadge).toHaveAttribute('data-severity', 'critical');
    expect(unknownBadge).toHaveAttribute('data-state', 'UNKNOWN');
    expect(within(unknownRow).queryByText('HOLDING')).not.toBeInTheDocument();
    expect(within(unknownRow).queryByText('APPLIED')).not.toBeInTheDocument();
  });

  it('shows desired and applied revisions and hashes side by side and marks mismatches 待应用', async () => {
    stubApi({
      '/v1/filters': jsonResponse(
        200,
        filterListFixture([
          filterStatusFixture({
            id: 'filter-revision-mismatch',
            revision: 11,
            desired_revision: 10,
            applied_revision: 7,
            hash: HASH_C,
            desired_hash: HASH_C,
            applied_hash: HASH_A,
            apply_state: 'PENDING',
          }),
          filterStatusFixture({
            id: 'filter-hash-mismatch',
            revision: 5,
            desired_revision: 5,
            applied_revision: 5,
            hash: HASH_B,
            desired_hash: HASH_B,
            applied_hash: HASH_A,
            apply_state: 'PENDING',
          }),
          filterStatusFixture({
            id: 'filter-matched',
            revision: 5,
            desired_revision: 5,
            applied_revision: 5,
            hash: HASH_A,
            desired_hash: HASH_A,
            applied_hash: HASH_A,
            apply_state: 'APPLIED',
          }),
        ]),
      ),
    });
    renderApp('/filters');

    await screen.findByText('filter-revision-mismatch');
    const revisionRow = rowFor('filter-revision-mismatch');
    expect(within(revisionRow).getByText('10')).toBeVisible();
    expect(within(revisionRow).getByText('7')).toBeVisible();
    expect(within(revisionRow).getByTestId('filter-desired-hash-filter-revision-mismatch')).toHaveTextContent(
      HASH_C,
    );
    expect(within(revisionRow).getByTestId('filter-applied-hash-filter-revision-mismatch')).toHaveTextContent(
      HASH_A,
    );
    expect(within(revisionRow).getByTestId('filter-pending-filter-revision-mismatch')).toHaveTextContent(
      '待应用',
    );

    const hashRow = rowFor('filter-hash-mismatch');
    expect(within(hashRow).getByTestId('filter-desired-hash-filter-hash-mismatch')).toHaveTextContent(
      HASH_B,
    );
    expect(within(hashRow).getByTestId('filter-applied-hash-filter-hash-mismatch')).toHaveTextContent(
      HASH_A,
    );
    expect(within(hashRow).getByTestId('filter-pending-filter-hash-mismatch')).toHaveTextContent(
      '待应用',
    );

    const matchedRow = rowFor('filter-matched');
    expect(within(matchedRow).queryByTestId('filter-pending-filter-matched')).not.toBeInTheDocument();
    expect(within(matchedRow).getByText('APPLIED', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'normal',
    );
    expect(within(matchedRow).getByTestId('filter-hash-filter-matched')).toHaveTextContent(
      HASH_A,
    );
  });

  it('renders last_error as a plain top-level string and shows 无 for empty or absent values', async () => {
    stubApi({
      '/v1/filters': jsonResponse(
        200,
        filterListFixture([
          filterStatusFixture({
            id: 'filter-string-error',
            last_error: 'disk quota exceeded: 42',
          }),
          filterStatusFixture({ id: 'filter-empty-error', last_error: '' }),
          filterStatusFixture({ id: 'filter-null-error', last_error: null }),
          filterStatusFixture({ id: 'filter-missing-error' }),
        ]),
      ),
    });
    renderApp('/filters');

    await screen.findByText('filter-string-error');
    const errorRow = rowFor('filter-string-error');
    expect(within(errorRow).getByTestId('filter-last-error-filter-string-error')).toHaveTextContent(
      'disk quota exceeded: 42',
    );
    const banner = screen.getByTestId('filter-error-banner');
    expect(banner).toBeVisible();
    expect(banner).toHaveTextContent('filter-string-error');
    expect(banner).toHaveTextContent('disk quota exceeded: 42');
    expect(banner).not.toHaveTextContent('filter-empty-error');

    for (const id of [
      'filter-empty-error',
      'filter-null-error',
      'filter-missing-error',
    ]) {
      expect(within(rowFor(id)).getByTestId(`filter-last-error-${id}`)).toHaveTextContent(
        '无',
      );
    }
  });

  it('shows unknown interface and rules as 未知 and keeps an observed zero rule count', async () => {
    stubApi({
      '/v1/filters': jsonResponse(
        200,
        filterListFixture([
          filterStatusFixture({
            id: 'filter-empty-interface',
            interface: '',
            rules: null,
            applied_at: null,
          }),
          filterStatusFixture({
            id: 'filter-missing-interface',
            interface: undefined,
            rules: undefined,
          }),
          filterStatusFixture({
            id: 'filter-zero-rules',
            interface: 'eth1',
            rules: 0,
          }),
        ]),
      ),
    });
    renderApp('/filters');

    await screen.findByText('filter-empty-interface');
    for (const id of ['filter-empty-interface', 'filter-missing-interface']) {
      const row = rowFor(id);
      expect(within(row).getByTestId(`filter-interface-${id}`)).toHaveTextContent('未知');
      expect(within(row).getByTestId(`filter-rules-${id}`)).toHaveTextContent('未知');
    }

    const zeroRow = rowFor('filter-zero-rules');
    expect(within(zeroRow).getByTestId('filter-interface-filter-zero-rules')).toHaveTextContent(
      'eth1',
    );
    const zeroRules = within(zeroRow).getByTestId('filter-rules-filter-zero-rules');
    expect(zeroRules).toHaveTextContent('0');
    expect(zeroRules.querySelector('[data-unknown="false"]')).not.toBeNull();
    expect(zeroRules.querySelector('[data-unknown="true"]')).toBeNull();

    const version = within(zeroRow).getByText('filter/v1');
    expect(version).toBeVisible();
    expect(
      within(zeroRow).getAllByText('2026-12-14 10:00:00 UTC').length,
    ).toBeGreaterThanOrEqual(2);
  });

  it('keeps the last data visible through a failed poll and recovers after STALE', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(
          200,
          filterListFixture([filterStatusFixture({ id: 'filter-a' })]),
        ),
      )
      .mockResolvedValueOnce(
        errorResponse(503, 'SERVICE_UNAVAILABLE', 'filters unavailable'),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          200,
          filterListFixture([
            filterStatusFixture({
              id: 'filter-a',
              desired_revision: 2,
              applied_revision: 1,
              desired_hash: HASH_B,
              applied_hash: HASH_A,
              apply_state: 'PENDING',
            }),
          ]),
        ),
      );
    vi.stubGlobal('fetch', fetchMock);
    const { queryClient } = renderApp('/filters');

    await waitFor(() => {
      expect(document.querySelector('[data-row-key="filter-a"]')).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['filters'] });

    expect(await screen.findByText(/数据可能已过期/)).toBeVisible();
    expect(screen.getByText(/最后成功刷新/)).toBeVisible();
    expect(rowFor('filter-a')).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['filters'] });
    await waitFor(() => {
      expect(screen.queryByText(/数据可能已过期/)).not.toBeInTheDocument();
    });
    const recovered = rowFor('filter-a');
    expect(within(recovered).getByText('PENDING', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'warning',
    );
    expect(
      within(recovered).getByTestId('filter-pending-filter-a'),
    ).toHaveTextContent('待应用');
  });
});
