import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import { logEntryFixture, logPageFixture } from '../test-utils/apiFixtures';
import type { LogEntry } from '../api/types';
import { POLL_INTERVAL_MS, pollingQueryOptions } from '../polling';
import { LOG_COLUMNS, LOG_TABLE_SCROLL, LOG_TABLE_WIDTH } from './LogsPage';
import { errorResponse, jsonResponse, stubApi } from '../test-utils/stubApi';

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

function logsCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(([input]) => String(input).startsWith('/v1/logs'));
}

function rowFor(seq: number): HTMLElement {
  const row = document.querySelector<HTMLElement>(`[data-row-key="${seq}"]`);
  if (row === null) {
    throw new Error(`row for ${seq} is missing`);
  }
  return row;
}

async function chooseOption(testId: string, optionText: string): Promise<void> {
  const trigger = screen.getByTestId(testId);
  fireEvent.mouseDown(trigger);
  fireEvent.click(trigger);
  await waitFor(() => {
    expect(document.querySelector('[role="option"]')).not.toBeNull();
  });
  const options = [...document.querySelectorAll<HTMLElement>('[role="option"]')];
  const option = options.find((node) => node.textContent?.trim() === optionText);
  if (option === undefined) {
    throw new Error(`option ${optionText} is missing`);
  }
  fireEvent.click(option);
}

describe('LogsPage P-7', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it('shows 400 invalid_component as a validation error with code/request_id, no fake rows, no retry and no stale banner', async () => {
    const overlong = 'a'.repeat(64);
    stubApi({
      '/v1/logs': () =>
        jsonResponse(400, {
          error: {
            code: 'invalid_component',
            message: 'component must be at most 64 characters',
            request_id: 'req-invalid-component',
            timestamp: '2026-12-14T10:00:00Z',
          },
        }),
    });
    renderApp('/logs');

    const component = screen.getByTestId('logs-component');
    expect(component).toHaveAttribute('maxLength', '64');
    fireEvent.change(component, { target: { value: overlong } });

    await waitFor(() => expect(logsCalls()).toHaveLength(2));
    expect(String(logsCalls()[0]?.[0])).toBe('/v1/logs?limit=200');
    expect(String(logsCalls()[1]?.[0])).toBe(
      `/v1/logs?component=${overlong}&limit=200`,
    );
    const banner = await screen.findByTestId('logs-validation-error');
    expect(banner).toHaveAttribute('data-error-kind', 'validation');
    expect(banner).toHaveTextContent('查询参数无效');
    expect(banner).toHaveTextContent('invalid_component');
    expect(banner).toHaveTextContent('component must be at most 64 characters');
    expect(banner).toHaveTextContent('req-invalid-component');
    expect(within(banner).queryByRole('button', { name: /重\s*试/ })).not.toBeInTheDocument();
    expect(document.querySelector('.query-error')).toBeNull();
    expect(document.querySelectorAll('[data-row-key]')).toHaveLength(0);
    expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
    expect(screen.queryByText('capture loop healthy')).not.toBeInTheDocument();
    expect(screen.getByTestId('logs-validation-error')).toBeVisible();

    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(logsCalls()).toHaveLength(2);
  });

  it('clears prior rows when a new component query fails with invalid_component instead of showing fake or stale data', async () => {
    const responses = [
      jsonResponse(200, logPageFixture([logEntryFixture({ seq: 1, message: 'old row' })], 1)),
      jsonResponse(400, {
        error: {
          code: 'invalid_component',
          message: 'component too long',
          request_id: 'req-invalid-component-2',
          timestamp: '2026-12-14T10:00:00Z',
        },
      }),
    ];
    stubApi({
      '/v1/logs': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/logs request');
        }
        return next;
      },
    });
    renderApp('/logs');
    await screen.findByText('old row');
    expect(document.querySelectorAll('[data-row-key]')).toHaveLength(1);

    fireEvent.change(screen.getByTestId('logs-component'), {
      target: { value: 'b'.repeat(64) },
    });
    const banner = await screen.findByTestId('logs-validation-error');
    await waitFor(() => {
      expect(banner).toHaveTextContent('req-invalid-component-2');
    });
    expect(screen.getByText('invalid_component', { exact: false })).toBeVisible();
    expect(document.querySelectorAll('[data-row-key]')).toHaveLength(0);
    expect(screen.queryByText('old row')).not.toBeInTheDocument();
    expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
    expect(screen.getByText('—')).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(logsCalls()).toHaveLength(2);
  });

  it('loads a full initial query, polls incrementally with since_seq, merges/dedupes by seq and never sends a null cursor', async () => {
    const responses = [
      jsonResponse(
        200,
        logPageFixture(
          [
            logEntryFixture({ seq: 2, message: 'second' }),
            logEntryFixture({ seq: 1, message: 'first' }),
          ],
          2,
        ),
      ),
      jsonResponse(
        200,
        logPageFixture(
          [
            logEntryFixture({ seq: 2, message: 'second updated' }),
            logEntryFixture({ seq: 3, message: 'third' }),
          ],
          null,
        ),
      ),
      jsonResponse(200, logPageFixture([], null)),
      jsonResponse(200, logPageFixture([logEntryFixture({ seq: 4 })], 4)),
    ];
    stubApi({
      '/v1/logs': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/logs request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/logs');

    await screen.findByText('first');
    expect(LOG_COLUMNS.every((column) => column.width !== undefined)).toBe(true);
    expect(LOG_COLUMNS.map((column) => column.key)).toEqual([
      'timestamp',
      'severity',
      'component',
      'code',
      'message',
      'request_id',
      'feed_id',
      'recording_id',
      'seq',
    ]);
    expect(LOG_COLUMNS[0]).toMatchObject({
      key: 'timestamp',
      fixed: 'left',
      width: 220,
    });
    expect(LOG_TABLE_SCROLL.x).toBe(LOG_TABLE_WIDTH);
    expect(LOG_TABLE_WIDTH).toBeGreaterThan(0);
    expect(document.querySelector('.arco-table-virtualized')).not.toBeNull();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    expect(logsCalls()).toHaveLength(1);
    expect(String(logsCalls()[0]?.[0])).toBe('/v1/logs?limit=200');
    expect(document.querySelectorAll('[data-row-key]')).toHaveLength(2);

    await queryClient.refetchQueries({ queryKey: ['logs'] });
    await waitFor(() => expect(screen.getByText('third')).toBeVisible());
    expect(String(logsCalls()[1]?.[0])).toBe('/v1/logs?since_seq=2&limit=200');
    const seqs = [...document.querySelectorAll<HTMLElement>('[data-row-key]')].map(
      (row) => row.dataset.rowKey,
    );
    expect(seqs).toEqual(['1', '2', '3']);
    expect(screen.getByText('second updated')).toBeVisible();
    expect(screen.queryByText('second')).not.toBeInTheDocument();

    await queryClient.refetchQueries({ queryKey: ['logs'] });
    await waitFor(() => expect(logsCalls()).toHaveLength(3));
    expect(String(logsCalls()[2]?.[0])).toBe('/v1/logs?since_seq=2&limit=200');
    expect(String(logsCalls()[2]?.[0])).not.toMatch(/null|undefined|NaN/);

    await queryClient.refetchQueries({ queryKey: ['logs'] });
    await waitFor(() => expect(screen.getByText('capture loop healthy')).toBeVisible());
    expect(String(logsCalls()[3]?.[0])).toBe('/v1/logs?since_seq=2&limit=200');
  });

  it('resets cursor and items on filter changes and sends only contract query fields', async () => {
    const responseFor = (url: string): Response => {
      const params = new URL(url, 'http://localhost').searchParams;
      if (params.get('component') === 'gateway') {
        return jsonResponse(
          200,
          logPageFixture([logEntryFixture({ seq: 10, component: 'gateway' })], 10),
        );
      }
      if (params.get('severity') === 'WARN') {
        return jsonResponse(
          200,
          logPageFixture([logEntryFixture({ seq: 20, severity: 'WARN' })], 20),
        );
      }
      if (params.get('limit') === '50') {
        return jsonResponse(
          200,
          logPageFixture([logEntryFixture({ seq: 30, message: 'limit fifty' })], 30),
        );
      }
      return jsonResponse(200, logPageFixture([logEntryFixture({ seq: 1 })], 1));
    };
    stubApi({
      '/v1/logs': ({ url }) => responseFor(url),
    });
    const { queryClient } = renderApp('/logs');

    await screen.findByText('capture loop healthy');
    expect(String(logsCalls()[0]?.[0])).toBe('/v1/logs?limit=200');
    await queryClient.refetchQueries({ queryKey: ['logs'] });
    expect(String(logsCalls()[1]?.[0])).toBe('/v1/logs?since_seq=1&limit=200');

    const component = screen.getByTestId('logs-component');
    expect(component).toHaveAttribute('maxLength', '64');
    fireEvent.change(component, { target: { value: 'gateway' } });
    await waitFor(() => {
      expect(logsCalls()).toHaveLength(3);
    });
    expect(String(logsCalls()[2]?.[0])).toBe('/v1/logs?component=gateway&limit=200');
    await waitFor(() => expect(rowFor(10)).toBeVisible());
    expect(document.querySelector('[data-row-key="1"]')).toBeNull();

    await chooseOption('logs-severity', 'WARN');
    await waitFor(() => {
      expect(
        logsCalls().some(([input]) =>
          String(input).includes('severity=WARN'),
        ),
      ).toBe(true);
    });
    const severityCall = logsCalls().find(([input]) =>
      String(input).includes('severity=WARN'),
    );
    expect(String(severityCall?.[0])).toBe(
      '/v1/logs?severity=WARN&component=gateway&limit=200',
    );
    expect(String(severityCall?.[0])).not.toContain('since_seq');

    await chooseOption('logs-limit', '50');
    await waitFor(() => {
      expect(
        logsCalls().some(([input]) => String(input).includes('limit=50')),
      ).toBe(true);
    });
    const limitCall = logsCalls().find(([input]) =>
      String(input).includes('limit=50'),
    );
    expect(String(limitCall?.[0])).toContain('severity=WARN');
    expect(String(limitCall?.[0])).toContain('component=gateway');
    expect(String(limitCall?.[0])).not.toContain('since_seq');
  });

  it('renders severity badges, full message title truncation class and unknown/null fields', async () => {
    const entries: LogEntry[] = [
      logEntryFixture({ seq: 1, severity: 'DEBUG' }),
      logEntryFixture({ seq: 2, severity: 'INFO' }),
      logEntryFixture({ seq: 3, severity: 'WARN', message: 'warn message' }),
      logEntryFixture({ seq: 4, severity: 'ERROR', message: 'error message' }),
      logEntryFixture({ seq: 5, severity: 'CRITICAL', message: 'critical message' }),
      logEntryFixture({
        seq: 6,
        severity: 'TRACE' as LogEntry['severity'],
        component: '',
        code: null as unknown as string,
        message: null as unknown as string,
        request_id: null as unknown as string,
        feed_id: null,
        recording_id: null,
      }),
    ];
    stubApi({
      '/v1/logs': jsonResponse(200, logPageFixture(entries, 6)),
    });
    renderApp('/logs');

    await screen.findByText('warn message');
    expect(within(rowFor(3)).getByText('WARN', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'warning',
    );
    expect(within(rowFor(4)).getByText('ERROR', { selector: '.state-badge' })).toHaveAttribute(
      'data-severity',
      'critical',
    );
    expect(
      within(rowFor(5)).getByText('CRITICAL', { selector: '.state-badge' }),
    ).toHaveAttribute('data-severity', 'critical');
    const message = within(rowFor(3)).getByTestId('log-message');
    expect(message).toHaveClass('log-message-cell');
    expect(message).toHaveAttribute('title', 'warn message');
    const unknownRow = rowFor(6);
    expect(within(unknownRow).getByText('未知', { selector: '.state-badge' })).toHaveAttribute(
      'data-state',
      'UNKNOWN',
    );
    expect(within(unknownRow).queryByText('TRACE')).not.toBeInTheDocument();
    expect(within(unknownRow).getAllByText('未知').length).toBeGreaterThanOrEqual(7);
  });

  it('keeps data through a failed poll, shows STALE, recovers, and refreshes once when the tab becomes visible', async () => {
    const responses = [
      jsonResponse(200, logPageFixture([logEntryFixture({ seq: 1 })], 1)),
      errorResponse(503, 'SERVICE_UNAVAILABLE', 'logs unavailable'),
      jsonResponse(
        200,
        logPageFixture([logEntryFixture({ seq: 2, message: 'recovered log' })], 2),
      ),
      jsonResponse(
        200,
        logPageFixture([logEntryFixture({ seq: 3, message: 'visible refresh' })], 3),
      ),
    ];
    stubApi({
      '/v1/logs': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/logs request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/logs');
    await screen.findByText('capture loop healthy');
    expect(POLL_INTERVAL_MS.logs).toBe(15_000);
    expect(pollingQueryOptions(POLL_INTERVAL_MS.logs)).toMatchObject({
      refetchInterval: 15_000,
      refetchIntervalInBackground: false,
    });

    await queryClient.refetchQueries({ queryKey: ['logs'] });
    expect(await screen.findByText(/数据过期 · 最后成功/)).toBeVisible();
    expect(rowFor(1)).toBeVisible();
    expect(logsCalls()).toHaveLength(2);

    await queryClient.refetchQueries({ queryKey: ['logs'] });
    await waitFor(() => expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument());
    await waitFor(() => expect(screen.getByText('recovered log')).toBeVisible());

    const beforeVisibility = logsCalls().length;
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'hidden',
    });
    document.dispatchEvent(new Event('visibilitychange'));
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(logsCalls().length).toBe(beforeVisibility);
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'visible',
    });
    document.dispatchEvent(new Event('visibilitychange'));
    await waitFor(() => {
      expect(logsCalls().length).toBe(beforeVisibility + 1);
    });
    await waitFor(() => expect(screen.getByText('visible refresh')).toBeVisible());
    expect(String(logsCalls()[beforeVisibility]?.[0])).toContain('since_seq=2');
  });

  it('omits since_seq entirely when the initial page has a null cursor and never serializes an invalid cursor', async () => {
    const responses = [
      jsonResponse(200, logPageFixture([logEntryFixture({ seq: 1 })], null)),
      jsonResponse(
        200,
        logPageFixture([logEntryFixture({ seq: 2, message: 'newer log' })], null),
      ),
    ];
    stubApi({
      '/v1/logs': () => {
        const next = responses.shift();
        if (next === undefined) {
          throw new Error('unexpected extra /v1/logs request');
        }
        return next;
      },
    });
    const { queryClient } = renderApp('/logs');
    await screen.findByText('capture loop healthy');
    expect(String(logsCalls()[0]?.[0])).toBe('/v1/logs?limit=200');
    await queryClient.refetchQueries({ queryKey: ['logs'] });
    await waitFor(() => expect(logsCalls()).toHaveLength(2));
    expect(String(logsCalls()[1]?.[0])).toBe('/v1/logs?limit=200');
    expect(String(logsCalls()[1]?.[0])).not.toMatch(/since_seq|null|undefined|NaN/);
    await waitFor(() => expect(screen.getByText('newer log')).toBeVisible());
  });

  it('renders 404 logs_unavailable as a single capability-unavailable placeholder without retries or fake rows', async () => {
    stubApi({
      '/v1/logs': () =>
        jsonResponse(404, {
          error: {
            code: 'logs_unavailable',
            message: 'bounded diagnostic logs are not available in v0.3.3',
            request_id: 'req-logs-unavailable',
            timestamp: '2026-12-14T10:00:00Z',
          },
        }),
    });
    renderApp('/logs');

    const placeholder = await screen.findByTestId('data-table-unavailable');
    expect(placeholder).toBeVisible();
    expect(placeholder).toHaveTextContent('诊断日志能力不可用');
    expect(placeholder).toHaveTextContent(
      'logs_unavailable: bounded diagnostic logs are not available in v0.3.3（request_id: req-logs-unavailable）',
    );
    expect(screen.getAllByTestId('capability-unavailable')).toHaveLength(1);
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();
    expect(screen.queryByTestId('data-table-empty')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(document.querySelectorAll('[data-row-key]')).toHaveLength(0);
    expect(screen.queryByText(/数据过期/)).not.toBeInTheDocument();
    expect(logsCalls()).toHaveLength(1);

    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(logsCalls()).toHaveLength(1);
  });

  it('keeps 503 service_unavailable as a generic error rather than a capability placeholder', async () => {
    stubApi({
      '/v1/logs': () =>
        errorResponse(503, 'service_unavailable', 'logs unavailable'),
    });
    renderApp('/logs');

    const error = await screen.findByTestId('data-table-error');
    expect(error).toHaveTextContent('服务不可用：service_unavailable: logs unavailable');
    expect(error).toHaveTextContent('test-request');
    expect(screen.queryByTestId('data-table-unavailable')).not.toBeInTheDocument();
    expect(await screen.findByTestId('stale-banner')).toHaveTextContent('数据过期');
  });
});
