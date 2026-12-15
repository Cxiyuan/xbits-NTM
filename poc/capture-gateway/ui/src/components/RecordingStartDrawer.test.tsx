import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Message } from '@arco-design/web-react';
import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from '../test-utils/renderApp';
import {
  capabilitiesFixture,
  filterDetailFixture,
  filterListFixture,
  filterSpecFixture,
  filterStatusFixture,
  recordingListFixture,
  recordingStatusFixture,
} from '../test-utils/apiFixtures';
import { jsonResponse, stubApi, type RouteValue } from '../test-utils/stubApi';

interface PollingModule {
  readonly pollingQueryOptions: (intervalMs: number) => {
    readonly retry: number;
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

function writeErrorResponse(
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

function postRecordingCalls() {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === '/v1/recordings' &&
        (init?.method ?? 'GET') === 'POST',
    );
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

function setInput(testId: string, value: string): void {
  fireEvent.change(inputByTestId(testId), { target: { value } });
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

function availableRoutes(extra: Record<string, RouteValue> = {}) {
  return {
    '/v1/capture/capabilities': jsonResponse(
      200,
      capabilitiesFixture({ recordingAvailable: true }),
    ),
    '/v1/recordings': jsonResponse(200, recordingListFixture([])),
    '/v1/filters': jsonResponse(200, filterListFixture([])),
    ...extra,
  };
}

async function openStartDrawer(): Promise<void> {
  fireEvent.click(await screen.findByTestId('recording-start-open'));
  await screen.findByTestId('recording-start-content');
}

describe('RecordingStartDrawer P-4', () => {
  beforeEach(() => {
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(async () => {
    cleanup();
    Message.clear();
    await waitFor(
      () => {
        expect(document.querySelector('.arco-message')).toBeNull();
      },
      { timeout: 2000 },
    );
    sessionStore.clear();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('opens a 720px right Drawer, loads an existing filter spec, validates limits, submits the exact body with key+CSRF, closes on 202, messages, invalidates and highlights the new id, and resets for a fresh key', async () => {
    const detail = filterDetailFixture({
      id: 'filter-a',
      spec: filterSpecFixture({
        interface: 'eth0',
        rules: [
          {
            protocols: ['tcp'],
            src_cidrs: ['10.0.0.0/8'],
            dst_cidrs: ['192.168.1.0/24'],
            src_ports: ['1000'],
            dst_ports: ['443'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      }),
    });
    let resolveDetail!: (response: Response) => void;
    const detailPending = new Promise<Response>((resolve) => {
      resolveDetail = resolve;
    });
    let postCount = 0;
    const postBodies: unknown[] = [];
    const postHeaders: Headers[] = [];
    let listCount = 0;
    stubApi(
      availableRoutes({
        '/v1/filters': jsonResponse(
          200,
          filterListFixture([filterStatusFixture({ id: 'filter-a' })]),
        ),
        '/v1/filters/filter-a': () => detailPending,
        '/v1/recordings': () => {
          listCount += 1;
          return jsonResponse(
            200,
            recordingListFixture(
              postCount === 0
                ? [recordingStatusFixture({ id: 'rec-existing' })]
                : [
                    recordingStatusFixture({ id: 'rec-existing' }),
                    recordingStatusFixture({
                      id: postCount === 1 ? 'rec-new' : 'rec-new-2',
                      state: 'REQUESTED',
                    }),
                  ],
            ),
          );
        },
        'POST /v1/recordings': ({ init }) => {
          postCount += 1;
          postBodies.push(JSON.parse(String(init?.body)) as unknown);
          postHeaders.push(new Headers(init?.headers));
          return jsonResponse(
            202,
            recordingStatusFixture({
              id: postCount === 1 ? 'rec-new' : 'rec-new-2',
              state: 'REQUESTED',
            }),
          );
        },
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();

    await waitFor(() => {
      const drawer = document.querySelector('.arco-drawer') as HTMLElement | null;
      expect(drawer).not.toBeNull();
      expect(drawer?.style.width).toBe('720px');
    });
    expect(screen.getByTestId('recording-mode')).toHaveValue('triggered');
    expect(screen.getByTestId('recording-mode')).toBeDisabled();

    await chooseOption('recording-load-filter-select', 'filter-a');
    expect(await screen.findByTestId('recording-load-filter-loading')).toBeVisible();
    await act(async () => {
      resolveDetail(jsonResponse(200, detail));
      await detailPending;
    });
    await waitFor(() => {
      expect(inputByTestId('recording-filter-interface-input').value).toBe('eth0');
    });
    expect(inputByTestId('recording-filter-rule-src-cidrs-0').value).toBe('10.0.0.0/8');
    expect(inputByTestId('recording-filter-rule-dst-ports-0').value).toBe('443');
    expect(
      vi.mocked(fetch).mock.calls.some(
        ([input]) => String(input) === '/v1/filters/filter-a',
      ),
    ).toBe(true);

    fireEvent.click(screen.getByTestId('recording-start-submit'));
    expect(await screen.findByText('trigger 必填')).toBeVisible();
    expect(screen.getByText('duration_seconds 须为 1–600 的整数')).toBeVisible();
    expect(screen.getByText('ttl_seconds 须为正整数')).toBeVisible();
    expect(postRecordingCalls()).toHaveLength(0);

    setInput('recording-trigger', ' start ');
    setInput('recording-duration-seconds', '601');
    setInput('recording-ttl-seconds', '60');
    setInput('recording-snaplen', '63');
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    expect(
      await screen.findByText('snaplen 须为 64–262144 的整数'),
    ).toBeVisible();
    expect(postRecordingCalls()).toHaveLength(0);

    setInput('recording-duration-seconds', '600');
    setInput('recording-snaplen', '128');
    setInput('recording-max-bytes', '1000');
    setInput('recording-max-packets', '');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    await waitFor(() => expect(postRecordingCalls()).toHaveLength(1));
    expect(postBodies[0]).toEqual({
      filter: {
        interface: 'eth0',
        rules: [
          {
            protocols: ['tcp'],
            src_cidrs: ['10.0.0.0/8'],
            dst_cidrs: ['192.168.1.0/24'],
            src_ports: ['1000'],
            dst_ports: ['443'],
            direction: 'forward',
            any_endpoint: false,
          },
        ],
      },
      limits: {
        mode: 'triggered',
        trigger: 'start',
        duration_seconds: 600,
        max_bytes: 1000,
        snaplen: 128,
        ttl_seconds: 60,
      },
    });
    expect(JSON.stringify(postBodies[0])).not.toContain('max_packets');
    expect(JSON.stringify(postBodies[0])).not.toContain('ends_at');
    const firstHeaders = postHeaders[0]!;
    expect(firstHeaders.get('Idempotency-Key')).toBeTruthy();
    expect(firstHeaders.get('X-CSRF-Token')).toBe(
      SESSION_TEST_DOUBLE.csrf_token,
    );
    expect(firstHeaders.has('If-Match')).toBe(false);
    const firstKey = firstHeaders.get('Idempotency-Key');

    expect(await screen.findByText('已受理')).toBeVisible();
    await waitFor(() => {
      expect(screen.queryByTestId('recording-start-content')).not.toBeInTheDocument();
    });
    await waitFor(() => expect(listCount).toBeGreaterThanOrEqual(2));
    const highlighted = await screen.findByTestId('recording-id-rec-new');
    expect(highlighted).toHaveAttribute('data-highlighted', 'true');

    await openStartDrawer();
    expect(inputByTestId('recording-trigger').value).toBe('');
    expect(inputByTestId('recording-duration-seconds').value).toBe('');
    expect(inputByTestId('recording-ttl-seconds').value).toBe('');
    expect(inputByTestId('recording-filter-interface-input').value).toBe('');
    setInput('recording-trigger', 'start');
    setInput('recording-duration-seconds', '600');
    setInput('recording-ttl-seconds', '60');
    setInput('recording-max-bytes', '1000');
    setInput('recording-snaplen', '128');
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    await waitFor(() => expect(postRecordingCalls()).toHaveLength(2));
    const secondKey = postHeaders[1]!.get('Idempotency-Key');
    expect(secondKey).toBeTruthy();
    expect(secondKey).not.toBe(firstKey);
    expect(postHeaders[1]!.has('If-Match')).toBe(false);
  });

  it('shows filter detail load errors with retry without silently clearing the editor', async () => {
    let detailCalls = 0;
    const detail = filterDetailFixture({
      id: 'filter-retry',
      spec: filterSpecFixture({
        interface: 'ens3',
        rules: [
          {
            protocols: ['udp'],
            src_cidrs: [],
            dst_cidrs: [],
            src_ports: ['53'],
            dst_ports: [],
            direction: 'bidirectional',
            any_endpoint: true,
          },
        ],
      }),
    });
    stubApi(
      availableRoutes({
        '/v1/filters': jsonResponse(
          200,
          filterListFixture([filterStatusFixture({ id: 'filter-retry' })]),
        ),
        '/v1/filters/filter-retry': () => {
          detailCalls += 1;
          if (detailCalls === 1) {
            return writeErrorResponse(
              503,
              'SERVICE_UNAVAILABLE',
              'filter detail down',
              'req-filter-detail',
            );
          }
          return jsonResponse(200, detail);
        },
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    await chooseOption('recording-load-filter-select', 'filter-retry');

    const error = await screen.findByTestId('recording-load-filter-error');
    expect(error).toHaveTextContent('SERVICE_UNAVAILABLE: filter detail down');
    expect(error).toHaveTextContent('req-filter-detail');
    expect(inputByTestId('recording-filter-interface-input').value).toBe('');
    expect(screen.getByTestId('recording-load-filter-retry')).toBeVisible();
    fireEvent.click(screen.getByTestId('recording-load-filter-retry'));
    await waitFor(() => {
      expect(inputByTestId('recording-filter-interface-input').value).toBe('ens3');
    });
    expect(detailCalls).toBe(2);
    expect(screen.queryByTestId('recording-load-filter-error')).not.toBeInTheDocument();
  });

  it('toggles duration_seconds and ends_at mutually exclusively, clears the other field, and submits a valid ISO ends_at', async () => {
    const postBodies: unknown[] = [];
    stubApi(
      availableRoutes({
        'POST /v1/recordings': ({ init }) => {
          postBodies.push(JSON.parse(String(init?.body)) as unknown);
          return jsonResponse(
            202,
            recordingStatusFixture({ id: 'rec-ends', state: 'REQUESTED' }),
          );
        },
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();

    setInput('recording-duration-seconds', '120');
    expect(inputByTestId('recording-duration-seconds').value).toBe('120');
    await chooseOption('recording-end-mode', 'ends_at');
    expect(screen.queryByTestId('recording-duration-seconds')).not.toBeInTheDocument();
    expect(screen.getByTestId('recording-ends-at')).toBeVisible();

    await chooseOption('recording-end-mode', 'duration_seconds');
    expect(inputByTestId('recording-duration-seconds').value).toBe('');
    expect(screen.queryByTestId('recording-ends-at')).not.toBeInTheDocument();

    await chooseOption('recording-end-mode', 'ends_at');
    setInput('recording-trigger', 'start');
    setInput('recording-ttl-seconds', '30');
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    expect(await screen.findByText('ends_at 必填且须为有效时间')).toBeVisible();
    expect(postRecordingCalls()).toHaveLength(0);

    const dateInput = inputByTestId('recording-ends-at');
    fireEvent.mouseDown(dateInput);
    fireEvent.click(dateInput);
    await waitFor(() => {
      expect(document.querySelector('.arco-picker-container')).not.toBeNull();
    });
    const dayCell = [
      ...document.querySelectorAll<HTMLElement>(
        '.arco-picker-container .arco-picker-cell-in-view .arco-picker-date',
      ),
    ].find((node) => node.textContent?.trim() === '16');
    if (dayCell === undefined) {
      throw new Error('day 16 cell is missing');
    }
    fireEvent.click(dayCell);
    const confirm = document.querySelector<HTMLButtonElement>(
      '.arco-picker-container .arco-picker-btn-confirm',
    );
    expect(confirm).not.toBeNull();
    expect(confirm).not.toBeDisabled();
    fireEvent.click(confirm!);
    await waitFor(() => expect(postBodies).toHaveLength(0));
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    await waitFor(() => expect(postBodies).toHaveLength(1));
    const body = postBodies[0] as {
      limits: { ends_at?: string; duration_seconds?: number };
    };
    expect(body.limits.duration_seconds).toBeUndefined();
    expect(typeof body.limits.ends_at).toBe('string');
    expect(body.limits.ends_at).toMatch(
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
    );
    expect(Number.isNaN(Date.parse(body.limits.ends_at ?? ''))).toBe(false);
  });

  it('keeps the Drawer and all inputs on 422 and shows the shared error banner with code/message/request_id without guessing fields', async () => {
    stubApi(
      availableRoutes({
        'POST /v1/recordings': () =>
          writeErrorResponse(
            422,
            'validation_failed',
            'limits.trigger is invalid',
            'req-422',
          ),
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    setInput('recording-trigger', 'keep-me');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const banner = await screen.findByTestId('recording-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'validation');
    expect(banner).toHaveTextContent('提交内容无效');
    expect(banner).toHaveTextContent('validation_failed');
    expect(banner).toHaveTextContent('limits.trigger is invalid');
    expect(banner).toHaveTextContent('req-422');
    expect(banner).not.toHaveTextContent(/limits\.trigger 字段/);
    expect(screen.getByTestId('recording-start-content')).toBeVisible();
    expect(inputByTestId('recording-trigger').value).toBe('keep-me');
    expect(inputByTestId('recording-duration-seconds').value).toBe('30');
    expect(inputByTestId('recording-ttl-seconds').value).toBe('45');
    expect(postRecordingCalls()).toHaveLength(1);
  });

  it('shows 501/recorder_unavailable as neutral capability unavailable', async () => {
    stubApi(
      availableRoutes({
        'POST /v1/recordings': () =>
          writeErrorResponse(
            501,
            'recorder_unavailable',
            'recorder writer not built',
            'req-501',
          ),
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    setInput('recording-trigger', 'start');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const wrapper = await screen.findByTestId('recording-write-error');
    expect(wrapper).toHaveAttribute('data-error-kind', 'capability_unavailable');
    const neutral = within(wrapper).getByTestId('capability-unavailable');
    expect(neutral).toHaveTextContent('发起录制');
    expect(neutral).toHaveTextContent('能力不可用');
    expect(wrapper).toHaveTextContent('req-501');
    expect(document.querySelector('.arco-message')).toBeNull();
    expect(screen.queryByRole('button', { name: '重试' })).not.toBeInTheDocument();
    expect(screen.getByTestId('recording-start-content')).toBeVisible();
  });

  it('maps 409 to shared conflict behavior, refreshes the list and keeps the Drawer open', async () => {
    let listCalls = 0;
    stubApi(
      availableRoutes({
        '/v1/recordings': () => {
          listCalls += 1;
          return jsonResponse(200, recordingListFixture([]));
        },
        'POST /v1/recordings': () =>
          writeErrorResponse(
            409,
            'idempotency_conflict',
            'same key different body',
            'req-409',
          ),
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    await waitFor(() => expect(listCalls).toBeGreaterThanOrEqual(1));
    const before = listCalls;
    setInput('recording-trigger', 'start');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const banner = await screen.findByTestId('recording-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'idempotency_conflict');
    expect(banner).toHaveTextContent('提交状态异常，请刷新后重试');
    expect(banner).toHaveTextContent('req-409');
    await waitFor(() => expect(listCalls).toBeGreaterThan(before));
    expect(screen.getByTestId('recording-start-content')).toBeVisible();
    expect(inputByTestId('recording-trigger').value).toBe('start');
  });

  it('keeps inputs on 503, shows service unavailable+request_id, and retries the exact request with the same key', async () => {
    const keys: Array<string | null> = [];
    let attempts = 0;
    stubApi(
      availableRoutes({
        'POST /v1/recordings': ({ init }) => {
          attempts += 1;
          const headers = new Headers(init?.headers);
          keys.push(headers.get('Idempotency-Key'));
          expect(headers.has('If-Match')).toBe(false);
          if (attempts === 1) {
            return writeErrorResponse(
              503,
              'SERVICE_UNAVAILABLE',
              'recording store down',
              'req-503',
            );
          }
          return jsonResponse(
            202,
            recordingStatusFixture({ id: 'rec-retry', state: 'REQUESTED' }),
          );
        },
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    setInput('recording-trigger', 'retry-me');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const banner = await screen.findByTestId('recording-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('req-503');
    expect(inputByTestId('recording-trigger').value).toBe('retry-me');
    const retryButton = within(banner).getByRole('button', { name: '重试' });
    fireEvent.click(retryButton);

    await waitFor(() => expect(postRecordingCalls()).toHaveLength(2));
    expect(keys[0]).toBeTruthy();
    expect(keys[1]).toBe(keys[0]);
    await waitFor(() => {
      expect(screen.queryByTestId('recording-start-content')).not.toBeInTheDocument();
    });
  });

  it('maps a network failure to service unavailable with the same-key retry and ignores duplicate submits while pending', async () => {
    let resolvePost!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => {
      resolvePost = resolve;
    });
    let attempts = 0;
    const keys: Array<string | null> = [];
    stubApi(
      availableRoutes({
        'POST /v1/recordings': ({ init }) => {
          attempts += 1;
          keys.push(new Headers(init?.headers).get('Idempotency-Key'));
          if (attempts === 1) {
            return Promise.reject(new TypeError('network down'));
          }
          return pending;
        },
      }),
    );
    renderApp('/recordings');
    await openStartDrawer();
    setInput('recording-trigger', 'net');
    setInput('recording-duration-seconds', '30');
    setInput('recording-ttl-seconds', '45');
    fireEvent.click(screen.getByTestId('recording-start-submit'));

    const banner = await screen.findByTestId('recording-write-error');
    expect(banner).toHaveAttribute('data-error-kind', 'service_unavailable');
    expect(banner).toHaveTextContent('服务不可用');
    expect(banner).toHaveTextContent('未知');
    fireEvent.click(within(banner).getByRole('button', { name: '重试' }));
    await waitFor(() => expect(postRecordingCalls()).toHaveLength(2));
    expect(keys[1]).toBe(keys[0]);
    expect(screen.getByTestId('recording-start-submit')).toBeDisabled();
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    fireEvent.click(screen.getByTestId('recording-start-submit'));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(postRecordingCalls()).toHaveLength(2);
    resolvePost(
      jsonResponse(202, recordingStatusFixture({ id: 'rec-net', state: 'REQUESTED' })),
    );
    await waitFor(() => {
      expect(screen.queryByTestId('recording-start-content')).not.toBeInTheDocument();
    });
  });
});
