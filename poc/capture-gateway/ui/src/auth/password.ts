import { ApiError, UNEXPECTED_RESPONSE_CODE } from '../api/errors';
import { createIdempotencyKey } from '../api/write';
import { apiClient, sessionStore } from './session';
import type { UiSessionPayload } from './sessionStore';

/**
 * ISO Phase 1 password change per contract 0.4.1. Generated bindings are
 * refreshed separately; these narrow types mirror the tracked request and
 * response shapes.
 */
export const UI_PASSWORD_PATH = '/v1/ui/password';

/** Local validation mirrors the length/confirmation rules only. */
export const MIN_PASSWORD_LENGTH = 12;

export interface PasswordChangeRequest {
  readonly current_password: string;
  readonly new_password: string;
  /** Required only for the first change while the account is UNCOMMISSIONED. */
  readonly bootstrap_token?: string;
}

export interface PasswordChangeResponse {
  readonly password_changed_at: string;
  /** This change's root re-derivation time, or null when root was not rotated. */
  readonly root_password_rotated_at: string | null;
  /** True only when an active SSH maintenance window re-derived root. */
  readonly root_password_rotated: boolean;
  readonly session: UiSessionPayload;
}

/**
 * Success copy for a committed password change. The rotated flag is the only
 * signal: an open SSH window re-derives root, a closed window defers it.
 */
export function passwordChangeSuccessMessage(rootRotated: boolean): string {
  return rootRotated
    ? '密码已更新，root 密码已同步重算'
    : '密码已更新；下次开启 SSH 维护时按新密码生成 root 密码';
}

export type PasswordChangeErrorKind =
  | 'capability_unavailable'
  | 'invalid_current_password'
  | 'account_unavailable'
  | 'validation'
  | 'error';

export type PasswordChangeField = 'current_password' | 'new_password';

export interface PasswordChangeError {
  readonly kind: PasswordChangeErrorKind;
  readonly message: string;
  /** Set when the gateway's 422 details point at a specific input. */
  readonly field?: PasswordChangeField;
}

/** Read the field-only 422 locator without guessing from the message. */
export function passwordValidationField(error: ApiError): PasswordChangeField | null {
  return error.field === 'current_password' || error.field === 'new_password'
    ? error.field
    : null;
}

/**
 * The page only needs a short, stable message. 404/501 is an explicit
 * capability gap: the caller must keep the local session untouched.
 */
export function describePasswordChangeError(
  error: ApiError,
  forced = false,
): PasswordChangeError {
  if (error.code === UNEXPECTED_RESPONSE_CODE) {
    // A 200 with a malformed body is not a success: the session was not
    // replaced, so never suggest that the password change was applied.
    return {
      kind: 'error',
      message: '改密响应不完整，请刷新后重新登录确认',
    };
  }
  if (error.status === 404 || error.status === 501) {
    return {
      kind: 'capability_unavailable',
      message: `网关未提供改密接口（HTTP ${error.status}）`,
    };
  }
  if (error.status === 422) {
    const field = passwordValidationField(error);
    if (field === 'new_password') {
      const message = error.message.trim();
      return {
        kind: 'validation',
        message: message === '' ? '新密码不符合要求' : message,
        field,
      };
    }
    if (field === 'current_password') {
      return { kind: 'validation', message: '当前密码不符合要求', field };
    }
    return { kind: 'validation', message: error.message };
  }
  if (error.status === 401) {
    return {
      kind: 'invalid_current_password',
      message: forced
        ? '当前密码或 bootstrap 令牌不正确'
        : '当前密码不正确',
    };
  }
  if (error.status === 403) {
    return { kind: 'account_unavailable', message: '账号不可用' };
  }
  if (error.code === 'root_password_rotation_failed') {
    return { kind: 'error', message: '改密失败，请重试' };
  }
  if (error.status === 409) {
    return {
      kind: 'error',
      message: '提交内容已变化，请重新提交',
    };
  }
  if (error.status === 503 || error.code === 'SERVICE_UNAVAILABLE') {
    return {
      kind: 'error',
      message: `服务不可用：${error.message}（${error.code}）`,
    };
  }
  return { kind: 'error', message: `${error.message}（${error.code}）` };
}

export function validateNewPassword(
  currentPassword: string,
  newPassword: string,
  confirmPassword: string,
): string | null {
  if (newPassword.length < MIN_PASSWORD_LENGTH) {
    return `新密码长度至少 ${MIN_PASSWORD_LENGTH} 位`;
  }
  if (newPassword === currentPassword) {
    return '新密码不得与当前密码相同';
  }
  if (confirmPassword !== newPassword) {
    return '两次输入的新密码不一致';
  }
  return null;
}

/**
 * POST /v1/ui/password and replace the in-memory session from the response.
 * The response never carries the root password; the UI only surfaces the
 * "root 密码已同步重算" notice and never a secret value.
 */
async function passwordRequestFingerprint(
  currentPassword: string,
  newPassword: string,
  bootstrapToken: string,
): Promise<string> {
  // Canonical tuple; only its digest is retained, never the form values.
  const canonical = JSON.stringify([currentPassword, newPassword, bootstrapToken]);
  const bytes = new TextEncoder().encode(canonical);
  const subtle = globalThis.crypto?.subtle;
  if (subtle !== undefined) {
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((value) => value.toString(16).padStart(2, '0'))
      .join('');
  }
  let first = 0x811c9dc5;
  let second = 0x01000193;
  for (const byte of bytes) {
    first = Math.imul(first ^ byte, 0x01000193) >>> 0;
    second = Math.imul(second ^ byte, 0x85ebca6b) >>> 0;
  }
  return `${first.toString(16).padStart(8, '0')}${second
    .toString(16)
    .padStart(8, '0')}`;
}

/**
 * Page-local Idempotency-Key lifecycle for POST /v1/ui/password. The same form
 * values reuse one key (including the client's CSRF retry); editing any value
 * starts a new intent. The key never enters storage or error copy.
 */
export class PasswordIdempotencyKey {
  private pending: { readonly fingerprint: string; readonly key: string } | null =
    null;

  async keyFor(
    currentPassword: string,
    newPassword: string,
    bootstrapToken: string,
  ): Promise<string> {
    const fingerprint = await passwordRequestFingerprint(
      currentPassword,
      newPassword,
      bootstrapToken,
    );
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

function isParseableTimestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.trim() !== '' &&
    Number.isFinite(Date.parse(value))
  );
}

/**
 * Contract 0.4.1 committed response. Every key is required, the timestamps
 * must be parseable, and the rotated flag must agree with the rotated-at
 * value; a malformed 200 must never be treated as success.
 */
export function validatePasswordChangeResponse(
  payload: unknown,
): payload is PasswordChangeResponse {
  if (payload === null || typeof payload !== 'object') {
    return false;
  }
  const record = payload as Record<string, unknown>;
  if (!isParseableTimestamp(record.password_changed_at)) {
    return false;
  }
  if (!Object.prototype.hasOwnProperty.call(record, 'root_password_rotated_at')) {
    return false;
  }
  const rotated = record.root_password_rotated;
  if (typeof rotated !== 'boolean') {
    return false;
  }
  const rotatedAt = record.root_password_rotated_at;
  if (rotated) {
    if (!isParseableTimestamp(rotatedAt)) {
      return false;
    }
  } else if (rotatedAt !== null) {
    return false;
  }
  const session = record.session;
  return session !== null && typeof session === 'object';
}

export async function changePassword(
  currentPassword: string,
  newPassword: string,
  bootstrapToken: string | undefined,
  idempotencyKey: string,
): Promise<PasswordChangeResponse> {
  const token = bootstrapToken?.trim() ?? '';
  const response = await apiClient.requestWithStatus<PasswordChangeResponse>(
    UI_PASSWORD_PATH,
    {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: {
        current_password: currentPassword,
        new_password: newPassword,
        ...(token === '' ? {} : { bootstrap_token: token }),
      } satisfies PasswordChangeRequest,
      csrfRetry: true,
      authFailure: 'form',
    },
  );
  const payload = response.body;
  if (response.status !== 200 || !validatePasswordChangeResponse(payload)) {
    // A 200 with a session is a committed password change, but only when the
    // whole shape is valid. Never replace the local session from a partial
    // body: the caller keeps the old session and shows an incomplete-response
    // error instead of success copy.
    throw new ApiError({
      status: response.status,
      code: UNEXPECTED_RESPONSE_CODE,
      message: '改密响应不完整，请刷新后重新登录确认',
      requestId: null,
    });
  }
  sessionStore.setSession({
    ...payload.session,
    password_change_required: false,
  });
  return payload;
}
