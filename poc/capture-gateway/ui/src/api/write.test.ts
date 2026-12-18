import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { ApiError } from './errors';
import {
  IdempotencyKeyManager,
  createIdempotencyKey,
  isRetryableSameKeyError,
  mapWriteError,
  redactWriteRequest,
  sendWrite,
  writeRequestFingerprint,
  writeRequestHeaders,
  type WriteRequest,
} from './write';
import { useWriteSubmission } from './useWriteSubmission';
import { sessionStore } from '../auth/session';
import { SESSION_TEST_DOUBLE } from '../test-utils/renderApp';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function errorEnvelope(
  status: number,
  code: string,
  message: string,
  requestId = 'req-write',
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

function apiError(status: number, code: string, message: string, requestId: string | null = 'req') {
  return new ApiError({ status, code, message, requestId });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const PUT_REQUEST: WriteRequest = {
  method: 'PUT',
  path: '/v1/filters/filter-a',
  body: { interface: 'eth0', rules: [] },
  ifMatch: '4',
};

const SENSITIVE_REQUEST: WriteRequest = {
  method: 'PUT',
  path: '/v1/system/ssh-maintenance',
  body: { enabled: true, admin_password: 'pw-a' },
  redactFields: ['admin_password'],
};

const SENSITIVE_REQUEST_B: WriteRequest = {
  ...SENSITIVE_REQUEST,
  body: { enabled: true, admin_password: 'pw-b' },
};

describe('Idempotency key manager and headers', () => {
  it('reuses one key for an identical method/path/body/If-Match and generates new keys on any change', () => {
    const manager = new IdempotencyKeyManager();
    const first = manager.keyFor(PUT_REQUEST);
    const reordered: WriteRequest = {
      method: 'PUT',
      path: '/v1/filters/filter-a',
      body: { rules: [], interface: 'eth0' },
      ifMatch: '4',
    };
    expect(manager.keyFor(reordered)).toBe(first);
    expect(manager.keyFor({ ...PUT_REQUEST, ifMatch: '5' })).not.toBe(first);
    const second = manager.peek();
    expect(second).not.toBeNull();
    expect(manager.keyFor({ ...PUT_REQUEST, body: { interface: 'eth1', rules: [] } })).not.toBe(
      second,
    );
    const beforePathChange = manager.peek();
    expect(manager.keyFor({ ...PUT_REQUEST, path: '/v1/filters/filter-b' })).not.toBe(
      beforePathChange,
    );
    manager.discard();
    expect(manager.peek()).toBeNull();
    expect(manager.keyFor(PUT_REQUEST)).not.toBe(first);
  });

  it('includes method, path, body and If-Match in the request fingerprint', () => {
    expect(writeRequestFingerprint(PUT_REQUEST)).not.toBe(
      writeRequestFingerprint({ ...PUT_REQUEST, ifMatch: '5' }),
    );
    expect(writeRequestFingerprint(PUT_REQUEST)).not.toBe(
      writeRequestFingerprint({ ...PUT_REQUEST, method: 'POST' }),
    );
  });

  it('generates UUIDs or a non-sensitive in-memory fallback key', () => {
    vi.stubGlobal('crypto', undefined);
    const first = createIdempotencyKey();
    const second = createIdempotencyKey();
    expect(first).toMatch(/^write-/);
    expect(second).toMatch(/^write-/);
    expect(first).not.toBe(second);
    vi.unstubAllGlobals();
    expect(createIdempotencyKey().length).toBeGreaterThan(8);
  });

  it('sends If-Match only when the caller declares it', () => {
    expect(writeRequestHeaders({ method: 'POST', path: '/v1/feeds/a/restart' }, 'key-1')).toEqual({
      'Idempotency-Key': 'key-1',
    });
    const headers = writeRequestHeaders(PUT_REQUEST, 'key-2');
    expect(headers).toEqual({
      'Idempotency-Key': 'key-2',
      'If-Match': '4',
    });
  });
});

describe('mapWriteError', () => {
  it('maps 409 idempotency_conflict to the refresh message and marks it non-retryable', () => {
    const info = mapWriteError(
      apiError(409, 'idempotency_conflict', 'key reused with a different body', 'req-409'),
    );
    expect(info).toMatchObject({
      kind: 'idempotency_conflict',
      title: '提交状态异常，请刷新后重试',
      code: 'idempotency_conflict',
      requestId: 'req-409',
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    });
  });

  it('maps generic 409 conflicts to a refreshable conflict', () => {
    const info = mapWriteError(apiError(409, 'revision_conflict', 'changed', 'req-c'));
    expect(info.kind).toBe('conflict');
    expect(info.refresh).toBe(true);
    expect(info.retryableSameKey).toBe(false);
  });

  it('maps 422 validation without guessing structured locators', () => {
    const info = mapWriteError(apiError(422, 'invalid_filter', 'rule invalid', 'req-422'));
    expect(info).toMatchObject({
      kind: 'validation',
      title: '提交内容无效',
      code: 'invalid_filter',
      rawMessage: 'rule invalid',
      requestId: 'req-422',
      retryableSameKey: false,
      neutral: false,
    });
    expect(info).not.toHaveProperty('details');
  });

  it('passes through valid filter 422 details only for invalid_filter', () => {
    const located = mapWriteError(
      new ApiError({
        status: 422,
        code: 'invalid_filter',
        message: 'rule 1 dst_ports invalid',
        requestId: 'req-422-details',
        details: { rule_index: 1, field: 'dst_ports' },
      }),
    );
    expect(located.kind).toBe('validation');
    expect(located.details).toEqual({ rule_index: 1, field: 'dst_ports' });
    expect(located.message).toBe('rule 1 dst_ports invalid');

    const otherCode = mapWriteError(
      new ApiError({
        status: 422,
        code: 'validation_failed',
        message: 'invalid',
        requestId: 'req-422-other',
        details: { rule_index: 0, field: 'src_cidrs' },
      }),
    );
    expect(otherCode).not.toHaveProperty('details');
  });

  it.each([
    [501, 'not_implemented', 'edit filter', '能力未实现'],
    [501, 'recorder_unavailable', 'recorder missing', '能力不可用'],
    [422, 'recorder_unavailable', 'recorder missing', '能力不可用'],
  ])(
    'maps %i/%s to neutral capability state with title %s',
    (status, code, message, title) => {
      const info = mapWriteError(apiError(status, code, message, 'req-501'));
      expect(info.kind).toBe('capability_unavailable');
      expect(info.neutral).toBe(true);
      expect(info.title).toBe(title);
      expect(info.refresh).toBe(false);
      expect(info.retryableSameKey).toBe(false);
      expect(info.requestId).toBe('req-501');
    },
  );

  it('maps 503 and network failures to retryable 服务不可用 with request_id', () => {
    const unavailable = mapWriteError(
      apiError(503, 'SERVICE_UNAVAILABLE', 'try later', 'req-503'),
    );
    expect(unavailable).toMatchObject({
      kind: 'service_unavailable',
      title: '服务不可用',
      requestId: 'req-503',
      retryableSameKey: true,
      neutral: false,
    });
    const network = mapWriteError(apiError(0, 'NETWORK_ERROR', 'fetch failed', null));
    expect(network).toMatchObject({
      kind: 'service_unavailable',
      title: '服务不可用',
      requestId: null,
      retryableSameKey: true,
    });
  });

  it('maps 412, 404, 403 and 401 to their documented copy and behavior', () => {
    const precondition = mapWriteError(
      apiError(412, 'precondition_failed', 'stale', 'req-412'),
    );
    expect(precondition).toMatchObject({
      kind: 'precondition_failed',
      title: '配置已被修改，请刷新后重试',
      refresh: true,
      requestId: 'req-412',
    });
    const notFound = mapWriteError(apiError(404, 'not_found', 'gone', 'req-404'));
    expect(notFound).toMatchObject({ kind: 'not_found', refresh: true, requestId: 'req-404' });
    const forbidden = mapWriteError(apiError(403, 'forbidden', 'denied', 'req-403'));
    expect(forbidden).toMatchObject({
      kind: 'forbidden',
      title: '无权限执行该操作',
      requestId: 'req-403',
      retryableSameKey: false,
    });
    const unauthorized = mapWriteError(apiError(401, 'unauthorized', 'expired', 'req-401'));
    expect(unauthorized).toMatchObject({
      kind: 'unauthorized',
      title: '登录已过期，请重新登录',
      requestId: 'req-401',
    });
  });

  it('only treats network/503 as same-key retryable errors', () => {
    expect(isRetryableSameKeyError(apiError(503, 'SERVICE_UNAVAILABLE', 'x'))).toBe(true);
    expect(isRetryableSameKeyError(apiError(0, 'NETWORK_ERROR', 'x'))).toBe(true);
    expect(isRetryableSameKeyError(apiError(422, 'invalid_filter', 'x'))).toBe(false);
    expect(isRetryableSameKeyError(apiError(409, 'conflict', 'x'))).toBe(false);
  });
});

describe('sensitive write redaction', () => {
  it('keeps the credential out of the fingerprint and treats a password edit as one intent', () => {
    const first = writeRequestFingerprint(SENSITIVE_REQUEST);
    const second = writeRequestFingerprint(SENSITIVE_REQUEST_B);
    expect(first).toBe(second);
    expect(first).not.toContain('pw-a');
    expect(first).not.toContain('pw-b');
    expect(first).toContain('<redacted>');
  });

  it('returns a retained copy with only the credential replaced', () => {
    const retained = redactWriteRequest(SENSITIVE_REQUEST);
    expect(JSON.stringify(retained)).not.toContain('pw-a');
    expect(retained.body).toEqual({ enabled: true, admin_password: '<redacted>' });
    expect(retained.path).toBe(SENSITIVE_REQUEST.path);
  });
});

describe('sendWrite', () => {
  it('writes once with headers/body, never auto-retries and discards the key on success', async () => {
    const request = vi.fn().mockResolvedValue({ ok: true });
    const manager = new IdempotencyKeyManager();
    const result = await sendWrite<{ ok: boolean }>(
      { request },
      PUT_REQUEST,
      manager,
    );
    expect(result.data).toEqual({ ok: true });
    expect(request).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledWith('/v1/filters/filter-a', {
      method: 'PUT',
      headers: {
        'Idempotency-Key': result.idempotencyKey,
        'If-Match': '4',
      },
      body: { interface: 'eth0', rules: [] },
    });
    expect(manager.peek()).toBeNull();
  });

  it('keeps the same key for 503 retry and discards it after terminal 4xx or success', async () => {
    const request = vi
      .fn()
      .mockRejectedValueOnce(apiError(503, 'SERVICE_UNAVAILABLE', 'busy'))
      .mockRejectedValueOnce(apiError(422, 'invalid_filter', 'bad'))
      .mockResolvedValueOnce({ ok: true });
    const manager = new IdempotencyKeyManager();

    await expect(sendWrite({ request }, PUT_REQUEST, manager)).rejects.toMatchObject({
      status: 503,
    });
    const firstKey = manager.peek();
    expect(firstKey).not.toBeNull();
    expect(request).toHaveBeenCalledTimes(1);
    await expect(sendWrite({ request }, PUT_REQUEST, manager)).rejects.toMatchObject({
      status: 422,
    });
    const secondHeaders = request.mock.calls[1]?.[1]?.headers as Record<string, string>;
    expect(secondHeaders['Idempotency-Key']).toBe(firstKey);
    expect(manager.peek()).toBeNull();

    await expect(sendWrite({ request }, PUT_REQUEST, manager)).resolves.toMatchObject({
      data: { ok: true },
    });
    const thirdHeaders = request.mock.calls[2]?.[1]?.headers as Record<string, string>;
    expect(thirdHeaders['Idempotency-Key']).not.toBe(firstKey);
    expect(manager.peek()).toBeNull();
  });
});

describe('useWriteSubmission', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    sessionStore.setSession(SESSION_TEST_DOUBLE);
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  function submissionHarness() {
    return renderHook(() => useWriteSubmission<{ ok: boolean }>());
  }

  function writeCalls() {
    return fetchMock.mock.calls.filter(
      ([, init]) => ((init as RequestInit | undefined)?.method ?? 'GET') === 'PUT',
    );
  }

  it('moves idle -> submitting -> success, blocks duplicate submissions and updates state', async () => {
    const pending = deferred<Response>();
    fetchMock.mockReturnValueOnce(pending.promise);
    const { result } = submissionHarness();
    expect(result.current.state.status).toBe('idle');

    let first: Promise<unknown> | undefined;
    act(() => {
      first = result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.status).toBe('submitting');
    const key = result.current.state.idempotencyKey;
    expect(key).not.toBeNull();

    let duplicate: Promise<unknown> | undefined;
    await act(async () => {
      duplicate = result.current.submit(PUT_REQUEST);
    });
    await expect(duplicate).resolves.toBeUndefined();
    expect(writeCalls()).toHaveLength(1);

    await act(async () => {
      pending.resolve(jsonResponse(200, { ok: true }));
      await first;
    });
    await waitFor(() => expect(result.current.state.status).toBe('success'));
    expect(result.current.state.data).toEqual({ ok: true });
    expect(result.current.state.errorInfo).toBeNull();

    const [url, init] = writeCalls()[0] as [string, RequestInit];
    expect(url).toBe('/v1/filters/filter-a');
    const headers = new Headers(init.headers);
    expect(headers.get('Idempotency-Key')).toBe(key);
    expect(headers.get('If-Match')).toBe('4');
    expect(headers.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(init.body).toBe(JSON.stringify(PUT_REQUEST.body));
  });

  it('retries 503 with the same key and new content with a new key, without automatic retries', async () => {
    fetchMock
      .mockResolvedValueOnce(errorEnvelope(503, 'SERVICE_UNAVAILABLE', 'busy', 'req-503'))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }))
      .mockResolvedValueOnce(errorEnvelope(503, 'SERVICE_UNAVAILABLE', 'busy', 'req-503b'))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.status).toBe('error');
    expect(result.current.state.errorInfo).toMatchObject({
      kind: 'service_unavailable',
      title: '服务不可用',
      requestId: 'req-503',
      retryableSameKey: true,
    });
    expect(writeCalls()).toHaveLength(1);
    const firstKey = new Headers(
      (writeCalls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');

    await act(async () => {
      await result.current.retry();
    });
    expect(result.current.state.status).toBe('success');
    expect(writeCalls()).toHaveLength(2);
    const retryKey = new Headers(
      (writeCalls()[1] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(retryKey).toBe(firstKey);

    const changed: WriteRequest = {
      ...PUT_REQUEST,
      body: { interface: 'eth1', rules: [] },
    };
    await act(async () => {
      await result.current.submit(changed);
    });
    expect(result.current.state.errorInfo?.retryableSameKey).toBe(true);
    expect(writeCalls()).toHaveLength(3);
    const changedKey = new Headers(
      (writeCalls()[2] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(changedKey).not.toBe(firstKey);

    await act(async () => {
      await result.current.retry();
    });
    expect(result.current.state.status).toBe('success');
    const changedRetryKey = new Headers(
      (writeCalls()[3] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(changedRetryKey).toBe(changedKey);
  });

  it('discards the key after terminal 4xx so the next identical submit gets a new key', async () => {
    fetchMock
      .mockResolvedValueOnce(errorEnvelope(422, 'invalid_filter', 'bad rule', 'req-422'))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.errorInfo).toMatchObject({
      title: '提交内容无效',
      code: 'invalid_filter',
      requestId: 'req-422',
      retryableSameKey: false,
    });
    expect(writeCalls()).toHaveLength(1);
    const firstKey = new Headers(
      (writeCalls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');

    await act(async () => {
      await result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.status).toBe('success');
    const secondKey = new Headers(
      (writeCalls()[1] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');
    expect(secondKey).not.toBe(firstKey);
  });

  it('never retains the admin password and refuses to replay a sensitive write', async () => {
    fetchMock.mockResolvedValue(
      errorEnvelope(503, 'SERVICE_UNAVAILABLE', 'busy', 'req-503-sensitive'),
    );
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(SENSITIVE_REQUEST);
    });
    expect(result.current.state.status).toBe('error');
    expect(JSON.stringify(result.current.state)).not.toContain('pw-a');
    expect(result.current.state.request?.body).toEqual({
      enabled: true,
      admin_password: '<redacted>',
    });
    expect(result.current.state.idempotencyKey).toBeNull();
    expect(writeCalls()).toHaveLength(1);
    const firstKey = new Headers(
      (writeCalls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');

    await act(async () => {
      await result.current.retry();
    });
    expect(writeCalls()).toHaveLength(1);
    expect(result.current.state.status).toBe('error');
    expect(result.current.state.errorInfo?.message).toBe(
      '请重新输入管理员密码后重试',
    );
    expect(result.current.state.errorInfo?.retryableSameKey).toBe(false);

    fetchMock.mockReset();
    fetchMock.mockResolvedValue(jsonResponse(200, { ok: true }));
    await act(async () => {
      await result.current.submit(SENSITIVE_REQUEST_B);
    });
    expect(writeCalls()).toHaveLength(1);
    const reentered = writeCalls()[0] as [string, RequestInit];
    expect(String(reentered[1].body)).toContain('pw-b');
    expect(new Headers(reentered[1].headers).get('Idempotency-Key')).not.toBe(firstKey);
    expect(result.current.state.status).toBe('success');
  });

  it('uses a fresh key when the password is re-entered without an explicit retry', async () => {
    fetchMock
      .mockResolvedValueOnce(errorEnvelope(503, 'SERVICE_UNAVAILABLE', 'busy', 'req-503a'))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(SENSITIVE_REQUEST);
    });
    const firstKey = new Headers(
      (writeCalls()[0] as [string, RequestInit])[1].headers,
    ).get('Idempotency-Key');

    await act(async () => {
      await result.current.submit(SENSITIVE_REQUEST_B);
    });
    expect(writeCalls()).toHaveLength(2);
    const reentered = writeCalls()[1] as [string, RequestInit];
    expect(String(reentered[1].body)).toContain('pw-b');
    expect(new Headers(reentered[1].headers).get('Idempotency-Key')).not.toBe(firstKey);
    expect(result.current.state.status).toBe('success');
  });

  it('renews CSRF once on 403, retries in place preserving session and input, and never logs out on a second 403', async () => {
    const renewed = { ...SESSION_TEST_DOUBLE, csrf_token: 'csrf-renewed-token' };
    fetchMock
      .mockResolvedValueOnce(errorEnvelope(403, 'CSRF_INVALID', 'csrf rejected', 'req-403a'))
      .mockResolvedValueOnce(jsonResponse(200, renewed))
      .mockResolvedValueOnce(errorEnvelope(403, 'CSRF_INVALID', 'still rejected', 'req-403b'));
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.status).toBe('error');
    expect(result.current.state.errorInfo).toMatchObject({
      kind: 'forbidden',
      title: '无权限执行该操作',
      requestId: 'req-403b',
    });
    expect(writeCalls()).toHaveLength(2);
    const [firstCall, retryCall] = writeCalls() as [string, RequestInit][];
    if (firstCall === undefined || retryCall === undefined) {
      throw new Error('expected original and retried write calls');
    }
    const firstHeaders = new Headers(firstCall[1].headers);
    const retryHeaders = new Headers(retryCall[1].headers);
    expect(firstHeaders.get('X-CSRF-Token')).toBe(SESSION_TEST_DOUBLE.csrf_token);
    expect(retryHeaders.get('X-CSRF-Token')).toBe('csrf-renewed-token');
    expect(retryHeaders.get('Idempotency-Key')).toBe(firstHeaders.get('Idempotency-Key'));
    expect(retryCall[1].body).toBe(firstCall[1].body);
    const renewCall = fetchMock.mock.calls.find(([url]) => url === '/v1/ui/session/renew');
    expect(renewCall).toBeDefined();
    expect(
      fetchMock.mock.calls.filter(([url]) => url === '/v1/ui/session/renew'),
    ).toHaveLength(1);
    expect(sessionStore.getSnapshot().status).toBe('authenticated');
    expect(sessionStore.getSnapshot().principal).toEqual(SESSION_TEST_DOUBLE.principal);
  });

  it('retries a single 403 after renewal and completes successfully', async () => {
    const renewed = { ...SESSION_TEST_DOUBLE, csrf_token: 'csrf-renewed-token' };
    fetchMock
      .mockResolvedValueOnce(errorEnvelope(403, 'CSRF_INVALID', 'csrf rejected', 'req-403'))
      .mockResolvedValueOnce(jsonResponse(200, renewed))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    const { result } = submissionHarness();

    await act(async () => {
      await result.current.submit(PUT_REQUEST);
    });
    expect(result.current.state.status).toBe('success');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(writeCalls()).toHaveLength(2);
    expect(sessionStore.getSnapshot().csrfToken).toBe('csrf-renewed-token');
    expect(sessionStore.getSnapshot().principal).toEqual(SESSION_TEST_DOUBLE.principal);
  });
});


describe('settings write error mapping', () => {
  it.each([
    ['settings_store_uninitialized', 409, 'conflict', false, true],
    ['settings_store_unavailable', 503, 'service_unavailable', true, false],
    ['connectivity_test_unavailable', 503, 'service_unavailable', false, false],
    ['settings_write_forbidden', 403, 'forbidden', false, false],
    ['settings_read_forbidden', 403, 'forbidden', false, false],
    ['CSRF_INVALID', 403, 'forbidden', false, false],
    ['idempotency_conflict', 409, 'idempotency_conflict', false, true],
    ['precondition_failed', 412, 'precondition_failed', false, true],
    ['invalid_settings', 422, 'validation', false, false],
    ['settings_operation_not_found', 404, 'not_found', false, true],
  ] as const)(
    'maps %s (%i) to %s with retryable=%s refresh=%s',
    (code, status, kind, retryableSameKey, refresh) => {
      const info = mapWriteError(apiError(status, code, 'error text'));
      expect(info.kind).toBe(kind);
      expect(info.code).toBe(code);
      expect(info.status).toBe(status);
      expect(info.retryableSameKey).toBe(retryableSameKey);
      expect(info.refresh).toBe(refresh);
      expect(info.message).toBe('error text');
    },
  );

  it('keeps settings-specific 403 titles and preserves CSRF generic title', () => {
    expect(mapWriteError(apiError(403, 'settings_write_forbidden', 'x')).title).toBe(
      '无权限修改系统设置',
    );
    expect(mapWriteError(apiError(403, 'settings_read_forbidden', 'x')).title).toBe(
      '无权限读取系统设置',
    );
    expect(mapWriteError(apiError(403, 'CSRF_INVALID', 'x')).title).toBe(
      '无权限执行该操作',
    );
  });

  it('attaches settings validation details only for 422 invalid_settings with settings shape', () => {
    const info = mapWriteError(
      new ApiError({
        status: 422,
        code: 'invalid_settings',
        message: 'capture.ring_mib out of range',
        requestId: 'req-422',
        details: { category: 'capture', field: 'ring_mib' },
      }),
    );
    expect(info.kind).toBe('validation');
    expect(info.details).toEqual({ category: 'capture', field: 'ring_mib' });
    expect(info.refresh).toBe(false);
    expect(info.retryableSameKey).toBe(false);

    const wrongShape = mapWriteError(
      new ApiError({
        status: 422,
        code: 'invalid_settings',
        message: 'bad',
        requestId: 'req-422b',
        details: { rule_index: 0, field: 'src_cidrs' },
      }),
    );
    expect(wrongShape).not.toHaveProperty('details');

    const wrongCode = mapWriteError(
      new ApiError({
        status: 422,
        code: 'validation_failed',
        message: 'bad',
        requestId: 'req-422c',
        details: { category: 'capture', field: 'ring_mib' },
      }),
    );
    expect(wrongCode).not.toHaveProperty('details');
  });
});
