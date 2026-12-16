import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { FilterSpec } from '../api/types';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  filterDetailFixture,
  filterListFixture,
  filterSpecFixture,
  filterStatusFixture,
} from '../test-utils/apiFixtures';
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
    expect(FILTER_COLUMNS.find((column) => column.key === 'actions')).toMatchObject({
      title: '操作',
      fixed: 'right',
      width: 100,
    });
    expect(FILTER_TABLE_SCROLL.x).toBe(FILTER_TABLE_WIDTH);
    expect(FILTER_TABLE_WIDTH).toBeGreaterThan(0);
    expect(document.querySelector('.arco-table-virtualized')).not.toBeNull();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    expect(screen.queryByRole('button', { name: /新建/ })).not.toBeInTheDocument();

    const calls = vi.mocked(fetch).mock.calls;
    const filterCalls = calls.filter(([input]) => String(input) === '/v1/filters');
    expect(filterCalls.length).toBeGreaterThan(0);
    for (const [input, init] of calls) {
      expect(String(input)).toMatch(
        /^\/v1\/(filters|capture|config\/(applied|desired)|settings\/summary)$/,
      );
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
    const responses = [
      jsonResponse(
        200,
        filterListFixture([filterStatusFixture({ id: 'filter-a' })]),
      ),
      errorResponse(503, 'SERVICE_UNAVAILABLE', 'filters unavailable'),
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
    ];
    stubApi({
      '/v1/filters': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/filters request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/filters');

    await waitFor(() => {
      expect(document.querySelector('[data-row-key="filter-a"]')).not.toBeNull();
    });
    await queryClient.refetchQueries({ queryKey: ['filters'] });

    expect(await screen.findByText(/数据过期 · 最后成功/)).toBeVisible();
    expect(screen.getAllByText(/最后成功/).length).toBeGreaterThan(0);
    expect(rowFor('filter-a')).toBeVisible();

    await queryClient.refetchQueries({ queryKey: ['filters'] });
    await waitFor(() => {
      expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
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

function filterWriteError(
  status: number,
  code: string,
  message: string,
  requestId: string,
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: requestId,
      timestamp: '2026-12-14T10:00:00Z',
    },
  });
}

function filterWriteErrorWithDetails(
  status: number,
  code: string,
  message: string,
  requestId: string,
  details: { readonly rule_index: number; readonly field: string },
): Response {
  return jsonResponse(status, {
    error: {
      code,
      message,
      request_id: requestId,
      timestamp: '2026-12-14T10:00:00Z',
      details,
    },
  });
}

function filterDetailGetCalls(filterId: string) {
  const path = `/v1/filters/${encodeURIComponent(filterId)}`;
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === path && (init?.method ?? 'GET') === 'GET',
    );
}

function filterPutCalls(filterId: string) {
  const path = `/v1/filters/${encodeURIComponent(filterId)}`;
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) => String(input) === path && init?.method === 'PUT',
    );
}

function filterListGetCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === '/v1/filters' && (init?.method ?? 'GET') === 'GET',
    );
}

async function waitForFilterRow(filterId: string): Promise<HTMLElement> {
  await waitFor(() => {
    expect(rowFor(filterId)).toBeVisible();
  });
  return rowFor(filterId);
}

async function openFilterDrawer(filterId: string): Promise<void> {
  await waitForFilterRow(filterId);
  fireEvent.click(screen.getByTestId(`edit-filter-${filterId}`));
  await waitFor(() => {
    expect(screen.getByTestId('filter-spec-editor')).toBeVisible();
  });
}

function inputByTestId(testId: string): HTMLInputElement {
  const element = screen.getByTestId(testId);
  if (element instanceof HTMLInputElement) {
    return element;
  }
  const nested = element.querySelector('input');
  if (nested instanceof HTMLInputElement) {
    return nested;
  }
  throw new Error(`input for ${testId} is missing`);
}

describe('FiltersPage P-3 editor', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('opens the 720px Drawer with a fresh detail GET, fills the form, shows meta/hash copy, and normalizes protocol aliases', async () => {
    const filterId = 'filter/a b';
    const listRow = filterStatusFixture({
      id: filterId,
      interface: 'list-only',
      desired_revision: 4,
    });
    let resolveDetail!: (response: Response) => void;
    const detailPending = new Promise<Response>((resolve) => {
      resolveDetail = resolve;
    });
    const detail = filterDetailFixture({
      id: filterId,
      desired_revision: 7,
      applied_revision: 6,
      apply_state: 'APPLIED',
      spec: filterSpecFixture({
        interface: 'eth0',
        rules: [
          {
            protocols: ['6', '17', '1', '58'] as unknown as FilterSpec['rules'][number]['protocols'],
            src_cidrs: ['10.0.0.0/8'],
            dst_cidrs: ['192.168.1.0/24'],
            src_ports: ['1000'],
            dst_ports: ['443', '8443'],
            direction: 'forward',
            any_endpoint: false,
          },
          {
            protocols: ['tcp'],
            src_cidrs: [],
            dst_cidrs: [],
            src_ports: [],
            dst_ports: [],
            direction: 'bidirectional',
            any_endpoint: true,
          },
        ],
      }),
    });
    Object.defineProperty(detail, 'hash', { value: HASH_C });
    Object.defineProperty(detail, 'desired_hash', { value: HASH_C });
    Object.defineProperty(detail, 'applied_hash', { value: HASH_A });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([listRow])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: () => detailPending,
    });
    renderApp('/filters');

    await waitForFilterRow(filterId);
    expect(filterDetailGetCalls(filterId)).toHaveLength(0);
    fireEvent.click(screen.getByTestId(`edit-filter-${filterId}`));
    expect(await screen.findByTestId('filter-detail-loading')).toBeVisible();
    await waitFor(() => {
      const drawer = document.querySelector('.arco-drawer');
      expect(drawer).not.toBeNull();
      expect((drawer as HTMLElement).style.width).toBe('720px');
    });
    await act(async () => {
      resolveDetail(jsonResponse(200, detail));
      await detailPending;
    });

    await waitFor(() => {
      expect(screen.getByTestId('filter-spec-editor')).toBeVisible();
    });
    expect(filterDetailGetCalls(filterId)).toHaveLength(1);
    expect(screen.getByTestId('filter-detail-id')).toHaveTextContent(filterId);
    expect(screen.getByTestId('filter-detail-apply-state')).toHaveTextContent('APPLIED');
    expect(screen.getByTestId('filter-detail-desired-revision')).toHaveTextContent('7');
    expect(screen.getByTestId('filter-detail-applied-revision')).toHaveTextContent('6');
    expect(screen.getByTestId('filter-detail-hash')).toHaveTextContent(
      `${HASH_C.slice(0, 20)}…`,
    );
    expect(screen.getByTestId('filter-detail-hash')).toHaveAttribute('title', HASH_C);
    expect(inputByTestId('filter-interface-input').value).toBe('eth0');
    expect(inputByTestId('filter-rule-src-cidrs-0').value).toBe('10.0.0.0/8');
    expect(inputByTestId('filter-rule-dst-cidrs-0').value).toBe('192.168.1.0/24');
    expect(inputByTestId('filter-rule-src-ports-0').value).toBe('1000');
    expect(inputByTestId('filter-rule-dst-ports-0').value).toBe('443, 8443');
    expect(screen.getByText('规则 1')).toBeVisible();
    expect(screen.getByText('规则 2')).toBeVisible();

    const protocolSelect = screen.getByTestId('filter-rule-protocols-0');
    expect(protocolSelect).toHaveTextContent('tcp');
    expect(protocolSelect).toHaveTextContent('udp');
    expect(protocolSelect).toHaveTextContent('icmp');
    expect(protocolSelect).toHaveTextContent('icmpv6');
    expect(protocolSelect).not.toHaveTextContent(/\b6\b/);

    expect(screen.getByTestId('filter-rule-any-endpoint-1')).toBeDisabled();
    expect(screen.getByTestId('filter-rule-any-endpoint-1')).toBeChecked();
    expect(screen.getByTestId('filter-rule-any-endpoint-0')).not.toBeDisabled();
    expect(screen.getByTestId('filter-rule-any-endpoint-0')).not.toBeChecked();

    await act(async () => {
      fireEvent.click(screen.getByTestId('filter-copy-desired_hash'));
    });
    await screen.findByText('已复制 desired_hash');
    expect(writeText).toHaveBeenCalledWith(HASH_C);
  });

  it('shows a detail error with retry without clearing the Drawer', async () => {
    const filterId = 'filter-detail-error';
    let detailCalls = 0;
    const detail = filterDetailFixture({ id: filterId });
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: () => {
        detailCalls += 1;
        if (detailCalls === 1) {
          return filterWriteError(503, 'SERVICE_UNAVAILABLE', 'detail down', 'req-detail-503');
        }
        return jsonResponse(200, detail);
      },
    });
    renderApp('/filters');
    await waitForFilterRow(filterId);
    fireEvent.click(screen.getByTestId(`edit-filter-${filterId}`));

    const error = await screen.findByTestId('filter-detail-error');
    expect(error).toHaveTextContent('SERVICE_UNAVAILABLE: detail down');
    expect(error).toHaveTextContent('req-detail-503');
    expect(screen.queryByTestId('filter-spec-editor')).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId('filter-detail-retry'));
    await waitFor(() => expect(screen.getByTestId('filter-spec-editor')).toBeVisible());
    expect(detailCalls).toBe(2);
  });

  it('adds/removes rules with a minimum of one, edits fields and submits an exact canonical spec', async () => {
    const filterId = 'filter-save';
    const initialDetail = filterDetailFixture({
      id: filterId,
      desired_revision: 9,
      spec: filterSpecFixture({
        interface: 'eth0',
        rules: [
          {
            protocols: ['6'],
            src_cidrs: [],
            dst_cidrs: [],
            src_ports: [],
            dst_ports: ['443'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      }),
    });
    const savedStatus = filterStatusFixture({
      id: filterId,
      revision: 10,
      desired_revision: 10,
      applied_revision: 10,
      apply_state: 'APPLIED',
      interface: 'eth2',
    });
    let saved = false;
    const putBodies: unknown[] = [];
    stubApi({
      '/v1/filters': () =>
        jsonResponse(
          200,
          filterListFixture([
            saved
              ? savedStatus
              : filterStatusFixture({ id: filterId, desired_revision: 9 }),
          ]),
        ),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(200, initialDetail),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        putBodies.push(JSON.parse(String(init?.body)));
        saved = true;
        return jsonResponse(200, savedStatus);
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);

    const deleteFirst = screen.getByTestId('filter-rule-delete-0');
    expect(deleteFirst).toBeDisabled();
    fireEvent.click(screen.getByTestId('filter-add-rule'));
    await waitFor(() => {
      expect(screen.getByText('规则 2')).toBeVisible();
    });
    expect(screen.getByTestId('filter-rule-delete-1')).not.toBeDisabled();
    expect(screen.getByTestId('filter-rule-delete-0')).not.toBeDisabled();

    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: ' eth2 ' },
    });
    fireEvent.change(inputByTestId('filter-rule-src-cidrs-0'), {
      target: { value: '10.0.0.0/8, 10.1.0.0/16' },
    });
    fireEvent.change(inputByTestId('filter-rule-src-ports-1'), {
      target: { value: ' 1234, 5678 ' },
    });
    fireEvent.change(inputByTestId('filter-rule-dst-ports-1'), {
      target: { value: '' },
    });

    fireEvent.click(screen.getByTestId('filter-rule-delete-1'));
    await waitFor(() => {
      expect(screen.queryByText('规则 2')).not.toBeInTheDocument();
    });
    expect(screen.getByTestId('filter-rule-delete-0')).toBeDisabled();

    fireEvent.click(screen.getByTestId('filter-add-rule'));
    await waitFor(() => expect(screen.getByText('规则 2')).toBeVisible());
    fireEvent.change(inputByTestId('filter-rule-dst-cidrs-1'), {
      target: { value: '192.0.2.0/24' },
    });
    fireEvent.change(inputByTestId('filter-rule-src-ports-1'), {
      target: { value: '53' },
    });

    fireEvent.click(screen.getByTestId('filter-save'));
    await act(async () => {
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(filterPutCalls(filterId)).toHaveLength(1);
    });
    const [url, init] = filterPutCalls(filterId)[0] as [string, RequestInit];
    expect(url).toBe(`/v1/filters/${encodeURIComponent(filterId)}`);
    const headers = new Headers(init.headers);
    expect(headers.get('Idempotency-Key')).toBeTruthy();
    expect(headers.get('If-Match')).toBe('9');
    expect(headers.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(putBodies[0]).toEqual({
      interface: 'eth2',
      rules: [
        {
          protocols: ['tcp'],
          src_cidrs: ['10.0.0.0/8', '10.1.0.0/16'],
          dst_ports: ['443'],
          direction: 'forward',
          any_endpoint: false,
        },
        {
          src_ports: ['53'],
          dst_cidrs: ['192.0.2.0/24'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    });
    await screen.findByText('已应用');
    await waitFor(() => {
      expect(screen.queryByTestId('filter-spec-editor')).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(filterListGetCalls().length).toBeGreaterThanOrEqual(2);
    });
    expect(
      within(rowFor(filterId)).getByTestId(`filter-interface-${filterId}`),
    ).toHaveTextContent('eth2');
  });

  it('keeps input on 422, shows generic code/message/request_id, focuses rules and never retries', async () => {
    const filterId = 'filter-422';
    const detail = filterDetailFixture({ id: filterId, desired_revision: 3 });
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(200, detail),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: filterWriteError(
        422,
        'invalid_filter',
        'rule 1 src_cidrs invalid',
        'req-422',
      ),
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth9' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const banner = await screen.findByTestId('filter-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'validation');
    expect(banner).toHaveTextContent('提交内容无效');
    expect(banner).toHaveTextContent('invalid_filter');
    expect(banner).toHaveTextContent('rule 1 src_cidrs invalid');
    expect(banner).toHaveTextContent('req-422');
    expect(banner).not.toHaveTextContent('rule_index');
    expect(inputByTestId('filter-interface-input').value).toBe('eth9');
    expect(screen.getByTestId('filter-rules')).toHaveFocus();
    expect(within(banner).queryByRole('button', { name: /重\s*试/ })).not.toBeInTheDocument();
    expect(filterPutCalls(filterId)).toHaveLength(1);
  });

  it('locates, focuses, scrolls and marks every editable rule field from 422 details for rule_index 0 and non-zero', async () => {
    const filterId = 'filter-422-details';
    const detail = filterDetailFixture({ id: filterId, desired_revision: 3 });
    const cases = [
      [0, 'protocols', 'filter-rule-protocols-0', 'filter-rule-field-protocols-0'],
      [0, 'src_cidrs', 'filter-rule-src-cidrs-0', 'filter-rule-field-src-cidrs-0'],
      [0, 'dst_cidrs', 'filter-rule-dst-cidrs-0', 'filter-rule-field-dst-cidrs-0'],
      [0, 'src_ports', 'filter-rule-src-ports-0', 'filter-rule-field-src-ports-0'],
      [0, 'dst_ports', 'filter-rule-dst-ports-0', 'filter-rule-field-dst-ports-0'],
      [0, 'direction', 'filter-rule-direction-0', 'filter-rule-field-direction-0'],
      [0, 'any_endpoint', 'filter-rule-any-endpoint-0', 'filter-rule-field-any-endpoint-0'],
      [1, 'src_cidrs', 'filter-rule-src-cidrs-1', 'filter-rule-field-src-cidrs-1'],
      [1, 'direction', 'filter-rule-direction-1', 'filter-rule-field-direction-1'],
    ] as const;
    const scrolled: Element[] = [];
    const originalScrollIntoView = HTMLElement.prototype.scrollIntoView;
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      value: function recordScroll(this: Element) {
        scrolled.push(this);
      },
    });
    try {
      let putCalls = 0;
      stubApi({
        '/v1/filters': jsonResponse(
          200,
          filterListFixture([filterStatusFixture({ id: filterId })]),
        ),
        [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(200, detail),
        [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: () => {
          const entry = cases[putCalls];
          putCalls += 1;
          if (entry === undefined) {
            throw new Error('unexpected extra PUT');
          }
          const [ruleIndex, field] = entry;
          return filterWriteErrorWithDetails(
            422,
            'invalid_filter',
            `rule ${ruleIndex} ${field} rejected`,
            `req-details-${putCalls}`,
            { rule_index: ruleIndex, field },
          );
        },
      });
      renderApp('/filters');
      await openFilterDrawer(filterId);

      for (const [ruleIndex, field, controlTestId, wrapperTestId] of cases) {
        const before = putCalls;
        fireEvent.click(screen.getByTestId('filter-save'));
        await waitFor(() => expect(putCalls).toBe(before + 1));
        const banner = await screen.findByTestId('filter-write-error');
        await waitFor(() => {
          expect(banner).toHaveTextContent(`req-details-${before + 1}`);
        });
        expect(banner).toHaveTextContent('invalid_filter');
        expect(banner).toHaveTextContent(`rule ${ruleIndex} ${field} rejected`);

        const wrapper = screen.getByTestId(wrapperTestId);
        expect(wrapper).toHaveAttribute('data-field', field);
        expect(wrapper).toHaveAttribute('data-validation-error', 'true');
        expect(wrapper).toHaveClass('filter-rule-field--invalid');
        expect(
          document.querySelectorAll('.filter-rule-field--invalid'),
        ).toHaveLength(1);

        const control = screen.getByTestId(controlTestId);
        expect(wrapper.contains(control)).toBe(true);
        await waitFor(() => {
          expect(wrapper.contains(document.activeElement)).toBe(true);
          expect(document.activeElement).not.toBe(document.body);
          expect(screen.getByTestId('filter-rules')).not.toHaveFocus();
          expect(scrolled).toContain(wrapper);
        });
      }
    } finally {
      if (originalScrollIntoView === undefined) {
        delete (HTMLElement.prototype as { scrollIntoView?: unknown })
          .scrollIntoView;
      } else {
        Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
          configurable: true,
          value: originalScrollIntoView,
        });
      }
    }
  });

  it('falls back to the generic 422 presentation for missing, out-of-range, unknown, and non-filter details without reading the message', async () => {
    const filterId = 'filter-422-fallback';
    const detail = filterDetailFixture({ id: filterId, desired_revision: 3 });
    const cases: Array<{
      readonly status: number;
      readonly code: string;
      readonly message: string;
      readonly requestId: string;
      readonly details?: { readonly rule_index: number; readonly field: string };
    }> = [
      {
        status: 422,
        code: 'invalid_filter',
        message: 'rule 0 src_cidrs rejected',
        requestId: 'req-fallback-missing',
      },
      {
        status: 422,
        code: 'invalid_filter',
        message: 'rule 0 src_cidrs rejected',
        requestId: 'req-fallback-range',
        details: { rule_index: 5, field: 'src_cidrs' },
      },
      {
        status: 422,
        code: 'invalid_filter',
        message: 'rule 0 src_cidrs rejected',
        requestId: 'req-fallback-field',
        details: { rule_index: 0, field: 'mystery_field' },
      },
      {
        status: 422,
        code: 'validation_failed',
        message: 'rule 0 src_cidrs rejected',
        requestId: 'req-fallback-nonfilter',
        details: { rule_index: 0, field: 'src_cidrs' },
      },
    ];
    let putCalls = 0;
    stubApi({
      '/v1/filters': jsonResponse(
        200,
        filterListFixture([filterStatusFixture({ id: filterId })]),
      ),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(200, detail),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: () => {
        const entry = cases[putCalls];
        putCalls += 1;
        if (entry === undefined) {
          throw new Error('unexpected extra PUT');
        }
        return entry.details === undefined
          ? filterWriteError(
              entry.status,
              entry.code,
              entry.message,
              entry.requestId,
            )
          : filterWriteErrorWithDetails(
              entry.status,
              entry.code,
              entry.message,
              entry.requestId,
              entry.details,
            );
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    const srcInput = inputByTestId('filter-rule-src-cidrs-0');

    for (const entry of cases) {
      const before = putCalls;
      fireEvent.click(screen.getByTestId('filter-save'));
      await waitFor(() => expect(putCalls).toBe(before + 1));
      const banner = await screen.findByTestId('filter-write-error');
      await waitFor(() => {
        expect(banner).toHaveTextContent(entry.requestId);
      });
      expect(banner).toHaveTextContent(entry.code);
      expect(banner).toHaveTextContent(entry.message);
      expect(
        document.querySelectorAll('.filter-rule-field--invalid'),
      ).toHaveLength(0);
      expect(screen.getByTestId('filter-rules')).toHaveFocus();
      expect(srcInput).not.toHaveFocus();
      expect(document.activeElement).not.toBe(srcInput);
    }
  });

  it('shows 409 conflict diff without overwriting, and 保留我的修改 keeps local input with a new If-Match and key', async () => {
    const filterId = 'filter-409';
    const initialDetail = filterDetailFixture({
      id: filterId,
      desired_revision: 5,
      spec: filterSpecFixture({ interface: 'eth0' }),
    });
    const latestDetail = filterDetailFixture({
      id: filterId,
      desired_revision: 8,
      spec: filterSpecFixture({
        interface: 'eth9',
        rules: [
          {
            protocols: ['tcp'],
            src_cidrs: ['10.9.0.0/16'],
            dst_cidrs: [],
            src_ports: [],
            dst_ports: ['8443'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      }),
    });
    let detailCalls = 0;
    let putCalls = 0;
    const putKeys: string[] = [];
    const putIfMatch: string[] = [];
    const savedStatus = filterStatusFixture({
      id: filterId,
      desired_revision: 9,
      apply_state: 'PENDING',
    });
    let saved = false;
    stubApi({
      '/v1/filters': () =>
        jsonResponse(
          200,
          filterListFixture([
            saved ? savedStatus : filterStatusFixture({ id: filterId, desired_revision: 5 }),
          ]),
        ),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: () => {
        detailCalls += 1;
        return jsonResponse(200, detailCalls === 1 ? initialDetail : latestDetail);
      },
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        putCalls += 1;
        const headers = new Headers(init?.headers);
        putKeys.push(headers.get('Idempotency-Key') ?? '');
        putIfMatch.push(headers.get('If-Match') ?? '');
        if (putCalls === 1) {
          return filterWriteError(409, 'revision_conflict', 'desired changed', 'req-409');
        }
        saved = true;
        return jsonResponse(200, savedStatus);
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth2' },
    });
    fireEvent.change(inputByTestId('filter-rule-src-cidrs-0'), {
      target: { value: '10.2.0.0/16' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const conflict = await screen.findByTestId('filter-conflict');
    expect(conflict).toHaveTextContent('配置已变更');
    expect(screen.getByTestId('filter-conflict-revision')).toHaveTextContent('5 → 8');
    expect(within(conflict).getByText('服务端最新')).toBeVisible();
    expect(within(conflict).getByText('本地修改')).toBeVisible();
    expect(screen.getByTestId('filter-diff-interface')).toHaveTextContent('eth9');
    expect(screen.getByTestId('filter-diff-interface')).toHaveTextContent('eth2');
    expect(screen.getByTestId('filter-diff-rules.0.src_cidrs')).toHaveTextContent(
      '10.9.0.0/16',
    );
    expect(screen.getByTestId('filter-diff-rules.0.src_cidrs')).toHaveTextContent(
      '10.2.0.0/16',
    );
    expect(inputByTestId('filter-interface-input').value).toBe('eth2');
    expect(screen.getByTestId('filter-save')).toBeDisabled();
    expect(screen.queryByTestId('filter-write-error')).not.toBeInTheDocument();
    await waitFor(() => expect(detailCalls).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(filterListGetCalls().length).toBeGreaterThanOrEqual(2));

    fireEvent.click(screen.getByTestId('filter-keep-local'));
    await waitFor(() => {
      expect(screen.queryByTestId('filter-conflict')).not.toBeInTheDocument();
    });
    expect(inputByTestId('filter-interface-input').value).toBe('eth2');
    expect(screen.getByTestId('filter-detail-desired-revision')).toHaveTextContent('8');
    expect(screen.getByTestId('filter-save')).not.toBeDisabled();
    fireEvent.click(screen.getByTestId('filter-save'));
    await screen.findByText('已应用');
    expect(putCalls).toBe(2);
    expect(putIfMatch).toEqual(['5', '8']);
    expect(putKeys[0]).toBeTruthy();
    expect(putKeys[1]).toBeTruthy();
    expect(putKeys[1]).not.toBe(putKeys[0]);
  });

  it('shows 412 precondition_failed diff and 载入服务端版本 replaces the form with the latest spec', async () => {
    const filterId = 'filter-412';
    const initialDetail = filterDetailFixture({
      id: filterId,
      desired_revision: 2,
      spec: filterSpecFixture({
        interface: 'eth0',
        rules: [
          {
            protocols: ['tcp'],
            src_cidrs: ['10.0.0.0/8'],
            dst_cidrs: [],
            src_ports: [],
            dst_ports: ['443'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      }),
    });
    const latestDetail = filterDetailFixture({
      id: filterId,
      desired_revision: 6,
      spec: filterSpecFixture({
        interface: 'eth6',
        rules: [
          {
            protocols: ['17'],
            src_cidrs: ['172.16.0.0/12'],
            dst_cidrs: [],
            src_ports: [],
            dst_ports: ['53'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      }),
    });
    let detailCalls = 0;
    const putIfMatch: string[] = [];
    const putBodies: unknown[] = [];
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: () => {
        detailCalls += 1;
        return jsonResponse(200, detailCalls === 1 ? initialDetail : latestDetail);
      },
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        const headers = new Headers(init?.headers);
        putIfMatch.push(headers.get('If-Match') ?? '');
        putBodies.push(JSON.parse(String(init?.body)));
        if (putIfMatch.length === 1) {
          return filterWriteError(412, 'precondition_failed', 'stale revision', 'req-412');
        }
        return jsonResponse(
          200,
          filterStatusFixture({ id: filterId, desired_revision: 6, apply_state: 'PENDING' }),
        );
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'local0' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const conflict = await screen.findByTestId('filter-conflict');
    expect(conflict).toHaveTextContent('配置已被修改，请刷新后重试');
    expect(screen.getByTestId('filter-conflict-revision')).toHaveTextContent('2 → 6');
    expect(inputByTestId('filter-interface-input').value).toBe('local0');
    expect(screen.getByTestId('filter-diff-interface')).toHaveTextContent('eth6');
    expect(screen.getByTestId('filter-diff-interface')).toHaveTextContent('local0');

    fireEvent.click(screen.getByTestId('filter-load-server'));
    await waitFor(() => {
      expect(screen.queryByTestId('filter-conflict')).not.toBeInTheDocument();
    });
    expect(inputByTestId('filter-interface-input').value).toBe('eth6');
    expect(inputByTestId('filter-rule-src-cidrs-0').value).toBe('172.16.0.0/12');
    expect(screen.getByTestId('filter-rule-protocols-0')).toHaveTextContent('udp');
    expect(screen.getByTestId('filter-detail-desired-revision')).toHaveTextContent('6');

    fireEvent.click(screen.getByTestId('filter-save'));
    await screen.findByText('已应用');
    expect(putIfMatch).toEqual(['2', '6']);
    expect(putBodies[1]).toEqual({
      interface: 'eth6',
      rules: [
        {
          protocols: ['udp'],
          src_cidrs: ['172.16.0.0/12'],
          dst_ports: ['53'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    });
  });

  it('refreshes detail and list on 409 idempotency_conflict while preserving local input and using a new key next submit', async () => {
    const filterId = 'filter-idem';
    const initialDetail = filterDetailFixture({ id: filterId, desired_revision: 3 });
    const refreshedDetail = filterDetailFixture({ id: filterId, desired_revision: 3 });
    let detailCalls = 0;
    const keys: string[] = [];
    let putCalls = 0;
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: () => {
        detailCalls += 1;
        return jsonResponse(200, detailCalls === 1 ? initialDetail : refreshedDetail);
      },
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        putCalls += 1;
        keys.push(new Headers(init?.headers).get('Idempotency-Key') ?? '');
        if (putCalls === 1) {
          return filterWriteError(
            409,
            'idempotency_conflict',
            'idempotency key reused',
            'req-idem',
          );
        }
        return jsonResponse(
          200,
          filterStatusFixture({ id: filterId, desired_revision: 3, apply_state: 'PENDING' }),
        );
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth3' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const banner = await screen.findByTestId('filter-write-error');
    expect(banner).toHaveTextContent('提交状态异常，请刷新后重试');
    expect(banner).toHaveTextContent('idempotency_conflict');
    expect(banner).toHaveTextContent('req-idem');
    expect(inputByTestId('filter-interface-input').value).toBe('eth3');
    await waitFor(() => expect(detailCalls).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(filterListGetCalls().length).toBeGreaterThanOrEqual(2));

    fireEvent.click(screen.getByTestId('filter-save'));
    await screen.findByText('已应用');
    expect(putCalls).toBe(2);
    expect(keys[1]).not.toBe(keys[0]);
  });

  it('shows 501 as neutral capability not implemented, keeps input and never retries', async () => {
    const filterId = 'filter-501';
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(
        200,
        filterDetailFixture({ id: filterId }),
      ),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: filterWriteError(
        501,
        'not_implemented',
        'filter edit not implemented',
        'req-501',
      ),
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth5' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const banner = await screen.findByTestId('filter-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'capability_unavailable');
    expect(banner).not.toHaveAttribute('role');
    expect(within(banner).getByTestId('capability-unavailable')).toHaveTextContent(
      '能力未实现',
    );
    expect(banner).toHaveTextContent('编辑过滤器');
    expect(banner).toHaveTextContent('not_implemented');
    expect(banner).toHaveTextContent('req-501');
    expect(within(banner).queryByRole('button', { name: /重\s*试/ })).not.toBeInTheDocument();
    expect(inputByTestId('filter-interface-input').value).toBe('eth5');
    expect(filterPutCalls(filterId)).toHaveLength(1);
    expect(screen.getByTestId('filter-spec-editor')).toBeVisible();
  });

  it('keeps the same key for a 503 retry and preserves input; 403 renews once without clearing session', async () => {
    const filterId = 'filter-503';
    let putCalls = 0;
    const keys: string[] = [];
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(
        200,
        filterDetailFixture({ id: filterId, desired_revision: 4 }),
      ),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        putCalls += 1;
        keys.push(new Headers(init?.headers).get('Idempotency-Key') ?? '');
        if (putCalls === 1) {
          return filterWriteError(503, 'SERVICE_UNAVAILABLE', 'busy', 'req-503');
        }
        return jsonResponse(
          200,
          filterStatusFixture({ id: filterId, desired_revision: 4, apply_state: 'PENDING' }),
        );
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth4' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));

    const banner = await screen.findByTestId('filter-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(banner).toHaveTextContent('req-503');
    expect(inputByTestId('filter-interface-input').value).toBe('eth4');
    expect(putCalls).toBe(1);
    fireEvent.click(within(banner).getByRole('button', { name: /重\s*试/ }));
    await screen.findByText('已应用');
    expect(putCalls).toBe(2);
    expect(keys[1]).toBe(keys[0]);
  });

  it('renews CSRF once on 403, preserves the form and session, and cancels without submitting', async () => {
    const filterId = 'filter-403';
    const renewed = { ...SESSION_TEST_DOUBLE, csrf_token: 'csrf-renewed-token' };
    let putCalls = 0;
    let writeText = '';
    const putHeaders: Headers[] = [];
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(
        200,
        filterDetailFixture({ id: filterId }),
      ),
      'POST /v1/ui/session/renew': jsonResponse(200, renewed),
      [`PUT /v1/filters/${encodeURIComponent(filterId)}`]: ({ init }) => {
        putCalls += 1;
        const headers = new Headers(init?.headers);
        putHeaders.push(headers);
        writeText = String(init?.body);
        if (putCalls === 1) {
          return filterWriteError(403, 'CSRF_INVALID', 'csrf rejected', 'req-403');
        }
        return jsonResponse(
          200,
          filterStatusFixture({ id: filterId, apply_state: 'PENDING' }),
        );
      },
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.change(inputByTestId('filter-interface-input'), {
      target: { value: 'eth7' },
    });
    fireEvent.click(screen.getByTestId('filter-save'));
    await screen.findByText('已应用');
    expect(putCalls).toBe(2);
    expect(writeText).toContain('eth7');
    expect(putHeaders[0]?.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(putHeaders[1]?.get('X-CSRF-Token')).toBe('csrf-renewed-token');
    expect(putHeaders[1]?.get('Idempotency-Key')).toBe(
      putHeaders[0]?.get('Idempotency-Key'),
    );
    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().csrfToken).toBe('csrf-renewed-token');
  });

  it('cancel closes the Drawer without sending a PUT', async () => {
    const filterId = 'filter-cancel';
    stubApi({
      '/v1/filters': jsonResponse(200, filterListFixture([filterStatusFixture({ id: filterId })])),
      [`/v1/filters/${encodeURIComponent(filterId)}`]: jsonResponse(
        200,
        filterDetailFixture({ id: filterId }),
      ),
    });
    renderApp('/filters');
    await openFilterDrawer(filterId);
    fireEvent.click(screen.getByTestId('filter-cancel'));
    await waitFor(() => {
      expect(screen.queryByTestId('filter-spec-editor')).not.toBeInTheDocument();
    });
    expect(filterPutCalls(filterId)).toHaveLength(0);
  });
});
