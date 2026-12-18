import type { ApiClient, ApiRequestOptions } from './client';
import {
  ApiError,
  NETWORK_ERROR_CODE,
  isFilterValidationDetails,
  isSettingsValidationDetails,
  type ValidationDetails,
} from './errors';

/** Write request shape shared by the P-3 filter and P-5 feed flows. */
export interface WriteRequest {
  readonly method: 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  readonly path: string;
  readonly body?: unknown;
  /** Only set for endpoints that declare If-Match (filters/settings PUT). */
  readonly ifMatch?: string;
  /** Credential-checking writes keep the user on the page after a 401. */
  readonly authFailure?: 'global' | 'form';
  /**
   * Top-level body fields that must never be retained in state/refs or folded
   * into the Idempotency-Key fingerprint (for example `admin_password`).
   */
  readonly redactFields?: readonly string[];
}

/** Fixed placeholder for redacted body fields; never contains the value. */
export const REDACTED_FIELD_VALUE = '<redacted>';

export type WriteErrorKind =
  | 'service_unavailable'
  | 'capability_unavailable'
  | 'idempotency_conflict'
  | 'precondition_failed'
  | 'validation'
  | 'not_found'
  | 'forbidden'
  | 'unauthorized'
  | 'conflict'
  | 'error';

export interface WriteErrorInfo {
  readonly kind: WriteErrorKind;
  readonly title: string;
  readonly code: string;
  readonly message: string;
  readonly rawMessage: string;
  readonly requestId: string | null;
  readonly status: number;
  /** 503/network failures may be retried with the same Idempotency-Key. */
  readonly retryableSameKey: boolean;
  /** The caller should refresh the affected query after surfacing this error. */
  readonly refresh: boolean;
  /** Capability gaps are neutral, not failures. */
  readonly neutral: boolean;
  /** Valid semantic-422 locator (filter or settings shape); omitted otherwise. */
  readonly details?: ValidationDetails;
}

let fallbackKeyCounter = 0;

/** Per-intent Idempotency-Key generator; never persisted or logged. */
export function createIdempotencyKey(): string {
  const cryptoApi = globalThis.crypto;
  if (cryptoApi !== undefined && typeof cryptoApi.randomUUID === 'function') {
    return cryptoApi.randomUUID();
  }
  fallbackKeyCounter += 1;
  return `write-${Date.now().toString(36)}-${fallbackKeyCounter.toString(36)}`;
}

/** Canonical JSON so object key order cannot create a new request identity. */
function canonicalValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalValue);
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, entryValue]) => [key, canonicalValue(entryValue)]);
    return Object.fromEntries(entries);
  }
  return value;
}

/**
 * Return a copy safe to keep in React state or refs. Only the named top-level
 * fields are replaced; every other value is preserved verbatim.
 */
export function redactWriteRequest(request: WriteRequest): WriteRequest {
  const fields = request.redactFields ?? [];
  if (fields.length === 0 || request.body === undefined) {
    return request;
  }
  if (request.body === null || typeof request.body !== 'object' || Array.isArray(request.body)) {
    return request;
  }
  const body: Record<string, unknown> = {
    ...(request.body as Record<string, unknown>),
  };
  for (const field of fields) {
    if (Object.prototype.hasOwnProperty.call(body, field)) {
      body[field] = REDACTED_FIELD_VALUE;
    }
  }
  return { ...request, body };
}

export function writeRequestFingerprint(request: WriteRequest): string {
  const retained = redactWriteRequest(request);
  return JSON.stringify({
    method: request.method.toUpperCase(),
    path: request.path,
    body: retained.body === undefined ? null : canonicalValue(retained.body),
    ifMatch: request.ifMatch === undefined ? null : request.ifMatch,
  });
}

/**
 * Keeps one Idempotency-Key for one submission intent. A new key is generated
 * when the request identity changes; the caller discards it on success or a
 * terminal 4xx so the next submission starts with a fresh key.
 */
export class IdempotencyKeyManager {
  private pending: { readonly fingerprint: string; readonly key: string } | null = null;

  keyFor(request: WriteRequest): string {
    const fingerprint = writeRequestFingerprint(request);
    if (this.pending !== null && this.pending.fingerprint === fingerprint) {
      return this.pending.key;
    }
    const key = createIdempotencyKey();
    this.pending = { fingerprint, key };
    return key;
  }

  discard(): void {
    this.pending = null;
  }

  peek(): string | null {
    return this.pending?.key ?? null;
  }
}

export function writeRequestHeaders(
  request: WriteRequest,
  idempotencyKey: string,
): Record<string, string> {
  const headers: Record<string, string> = { 'Idempotency-Key': idempotencyKey };
  if (request.ifMatch !== undefined) {
    headers['If-Match'] = request.ifMatch;
  }
  return headers;
}

/** Map the contract's stable error codes / HTTP status into short Chinese copy. */
export function mapWriteError(error: ApiError): WriteErrorInfo {
  const requestId = error.requestId;
  const code = error.code;
  const rawMessage = error.message;
  if (error.status === 501 || code === 'recorder_unavailable') {
    return {
      kind: 'capability_unavailable',
      title: code === 'recorder_unavailable' ? '能力不可用' : '能力未实现',
      code,
      message: '当前版本未实现该操作',
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: false,
      neutral: true,
    };
  }
  if (code === 'settings_store_unavailable' || code === 'connectivity_test_unavailable') {
    return {
      kind: 'service_unavailable',
      title: code === 'connectivity_test_unavailable' ? '连通性测试不可用' : '设置存储不可用',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: code !== 'connectivity_test_unavailable',
      refresh: false,
      neutral: false,
    };
  }
  if (error.status === 503 || error.status === 0 || code === NETWORK_ERROR_CODE) {
    return {
      kind: 'service_unavailable',
      title: '服务不可用',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: true,
      refresh: false,
      neutral: false,
    };
  }
  if (code === 'settings_store_uninitialized') {
    return {
      kind: 'conflict',
      title: '设置存储未初始化，无法写入',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 409 && code === 'idempotency_conflict') {
    return {
      kind: 'idempotency_conflict',
      title: '提交状态异常，请刷新后重试',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 409) {
    return {
      kind: 'conflict',
      title: '状态冲突，请刷新后重试',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 412 || code === 'precondition_failed') {
    return {
      kind: 'precondition_failed',
      title: '配置已被修改，请刷新后重试',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 422) {
    const details = error.details;
    const locator =
      details !== undefined &&
      ((code === 'invalid_filter' && isFilterValidationDetails(details)) ||
        (code === 'invalid_settings' && isSettingsValidationDetails(details)))
        ? details
        : undefined;
    return {
      kind: 'validation',
      title: '提交内容无效',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: false,
      neutral: false,
      ...(locator === undefined ? {} : { details: locator }),
    };
  }
  if (code === 'settings_operation_not_found') {
    return {
      kind: 'not_found',
      title: '设置操作不存在或已过期',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 404) {
    return {
      kind: 'not_found',
      title: '资源不存在，已刷新',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 403) {
    const title =
      code === 'settings_write_forbidden'
        ? '无权限修改系统设置'
        : code === 'settings_read_forbidden'
          ? '无权限读取系统设置'
          : '无权限执行该操作';
    return {
      kind: 'forbidden',
      title,
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: false,
      neutral: false,
    };
  }
  if (error.status === 401) {
    return {
      kind: 'unauthorized',
      title: '登录已过期，请重新登录',
      code,
      message: rawMessage,
      rawMessage,
      requestId,
      status: error.status,
      retryableSameKey: false,
      refresh: false,
      neutral: false,
    };
  }
  return {
    kind: 'error',
    title: '提交失败',
    code,
    message: rawMessage,
    rawMessage,
    requestId,
    status: error.status,
    retryableSameKey: false,
    refresh: false,
    neutral: false,
  };
}

/**
 * Execute one write request with the intent key and endpoint-declared headers.
 * It never auto-retries; the ApiClient keeps only the existing single 403 CSRF
 * renewal. The key is discarded on success and terminal 4xx responses, and
 * retained for identical network/timeout/503 retries.
 */
export async function sendWrite<T>(
  client: Pick<ApiClient, 'request'>,
  request: WriteRequest,
  keyManager: IdempotencyKeyManager,
  signal?: AbortSignal,
): Promise<{ readonly data: T; readonly idempotencyKey: string }> {
  const idempotencyKey = keyManager.keyFor(request);
  const headers = writeRequestHeaders(request, idempotencyKey);
  const init: ApiRequestOptions = {
    method: request.method,
    headers,
    ...(request.body === undefined ? {} : { body: request.body }),
    ...(signal === undefined ? {} : { signal }),
    ...(request.authFailure === undefined
      ? {}
      : { authFailure: request.authFailure }),
  };
  try {
    const data = await client.request<T>(request.path, init);
    keyManager.discard();
    return { data, idempotencyKey };
  } catch (cause) {
    if (cause instanceof ApiError) {
      if (!isRetryableSameKeyError(cause)) {
        keyManager.discard();
      }
    } else {
      keyManager.discard();
    }
    throw cause;
  }
}

export function isRetryableSameKeyError(error: ApiError): boolean {
  return error.status === 0 || error.status === 503;
}
