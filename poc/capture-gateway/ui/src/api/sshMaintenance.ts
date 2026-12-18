import { ApiError } from './errors';

/**
 * ISO Phase 1 SSH maintenance status per contract 0.4.1. Generated bindings are
 * refreshed separately; these narrow types mirror the tracked endpoint.
 */
export const SSH_MAINTENANCE_PATH = '/v1/system/ssh-maintenance';

export interface SshMaintenanceStatus {
  readonly enabled: boolean;
  readonly root_password_login: boolean;
  readonly expires_at: string | null;
  readonly opened_at: string | null;
  readonly opened_by: string | null;
  readonly last_auto_disabled_at: string | null;
  readonly server_time: string;
  readonly revision?: number;
  readonly disable_pending?: boolean;
}

export interface SshMaintenanceUpdate {
  readonly enabled: boolean;
  /** Required when opening: the gateway re-authenticates the admin. */
  readonly admin_password?: string;
  readonly hours?: number;
}

export type SshMaintenanceDisplayState =
  | 'enabled'
  | 'disabling'
  | 'auto_disabled'
  | 'disabled';

export type SshMaintenanceErrorKind = 'capability_unavailable' | 'error';

export interface SshMaintenanceLoadError {
  readonly kind: SshMaintenanceErrorKind;
  readonly message: string;
  readonly code: string;
  readonly requestId: string | null;
  readonly status: number;
}

export function isCapabilityMissing(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 404 || error.status === 501);
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function nullableTimestamp(value: unknown): value is string | null {
  return value === null || (typeof value === 'string' && !Number.isNaN(Date.parse(value)));
}

/**
 * Validate the exact agreed shape instead of guessing. A mismatch renders an
 * explicit contract-shape error, never a fabricated switch state.
 */
export function parseSshMaintenanceStatus(value: unknown): SshMaintenanceStatus | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null;
  }
  const candidate = value as Record<string, unknown>;
  if (
    typeof candidate.enabled !== 'boolean' ||
    typeof candidate.root_password_login !== 'boolean' ||
    typeof candidate.server_time !== 'string' ||
    Number.isNaN(Date.parse(candidate.server_time)) ||
    !nullableTimestamp(candidate.expires_at) ||
    !nullableTimestamp(candidate.opened_at) ||
    !nullableString(candidate.opened_by) ||
    !nullableTimestamp(candidate.last_auto_disabled_at) ||
    (candidate.revision !== undefined &&
      (typeof candidate.revision !== 'number' ||
        !Number.isInteger(candidate.revision) ||
        candidate.revision < 0)) ||
    (candidate.disable_pending !== undefined &&
      typeof candidate.disable_pending !== 'boolean')
  ) {
    return null;
  }
  return {
    enabled: candidate.enabled,
    root_password_login: candidate.root_password_login,
    expires_at: candidate.expires_at,
    opened_at: candidate.opened_at,
    opened_by: candidate.opened_by,
    last_auto_disabled_at: candidate.last_auto_disabled_at,
    server_time: candidate.server_time,
    ...(typeof candidate.revision === 'number'
      ? { revision: candidate.revision }
      : {}),
    ...(typeof candidate.disable_pending === 'boolean'
      ? { disable_pending: candidate.disable_pending }
      : {}),
  };
}

export function sshMaintenanceDisplayState(
  status: SshMaintenanceStatus,
): SshMaintenanceDisplayState {
  if (status.disable_pending === true) {
    return 'disabling';
  }
  if (status.enabled) {
    return 'enabled';
  }
  if (status.last_auto_disabled_at !== undefined && status.last_auto_disabled_at !== null) {
    const autoDisabledAt = Date.parse(status.last_auto_disabled_at);
    const openedAt =
      status.opened_at === undefined || status.opened_at === null
        ? Number.NaN
        : Date.parse(status.opened_at);
    // A later manual open/close cycle means the last automatic close is history,
    // not the current state.
    if (
      Number.isNaN(openedAt) ||
      (!Number.isNaN(autoDisabledAt) && autoDisabledAt >= openedAt)
    ) {
      return 'auto_disabled';
    }
  }
  return 'disabled';
}

export function sshMaintenanceStateLabel(state: SshMaintenanceDisplayState): string {
  switch (state) {
    case 'enabled':
      return '已开启';
    case 'disabling':
      return '关闭处理中';
    case 'auto_disabled':
      return '已自动关闭';
    case 'disabled':
      return '已关闭';
  }
}

/**
 * Server-relative countdown: `expires_at - server_time` removes the local clock
 * offset; only the time elapsed inside this browser tab is subtracted.
 */
export function sshMaintenanceRemainingSeconds(
  status: SshMaintenanceStatus,
  nowMs: number,
  receivedAtMs: number,
): number | null {
  if (!status.enabled || status.expires_at === undefined || status.expires_at === null) {
    return null;
  }
  const expiresAt = Date.parse(status.expires_at);
  const serverTime = Date.parse(status.server_time);
  if (Number.isNaN(expiresAt) || Number.isNaN(serverTime)) {
    return null;
  }
  const elapsed = Math.max(0, nowMs - receivedAtMs);
  return Math.max(0, Math.floor((expiresAt - serverTime - elapsed) / 1000));
}

export function formatRemainingTime(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) {
    return '未知';
  }
  const total = Math.floor(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  return [hours, minutes, secs]
    .map((value) => String(value).padStart(2, '0'))
    .join(':');
}

export function describeSshMaintenanceLoadError(
  error: ApiError,
): SshMaintenanceLoadError {
  if (isCapabilityMissing(error)) {
    return {
      kind: 'capability_unavailable',
      message: `网关未提供 SSH 维护接口（HTTP ${error.status}）`,
      code: error.code,
      requestId: error.requestId,
      status: error.status,
    };
  }
  if (error.status === 503 || error.code === 'SERVICE_UNAVAILABLE') {
    return {
      kind: 'error',
      message: `服务不可用：${error.message}`,
      code: error.code,
      requestId: error.requestId,
      status: error.status,
    };
  }
  return {
    kind: 'error',
    message: `${error.message}（${error.code}）`,
    code: error.code,
    requestId: error.requestId,
    status: error.status,
  };
}
