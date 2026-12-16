/**
 * Formatting helpers shared by every read-only view. `null` always means
 * "unknown" (the contract uses null for unknown and 0 for an observed zero).
 */
export const UNKNOWN_LABEL = '未知';

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return UNKNOWN_LABEL;
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(2)} ${BYTE_UNITS[unitIndex] ?? 'B'}`;
}

export function formatDuration(totalSeconds: number | null | undefined): string {
  if (
    totalSeconds === null ||
    totalSeconds === undefined ||
    !Number.isFinite(totalSeconds) ||
    totalSeconds < 0
  ) {
    return UNKNOWN_LABEL;
  }
  const seconds = Math.floor(totalSeconds);
  if (seconds < 60) {
    return `${seconds}s`;
  }
  if (seconds < 3600) {
    const minutes = Math.floor(seconds / 60);
    return `${minutes}m ${seconds % 60}s`;
  }
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${minutes}m`;
}

function pad(value: number): string {
  return value.toString().padStart(2, '0');
}

/** Render a timestamp as local `HH:mm:ss` for the global STALE bar. */
export function formatClockTime(value: string | Date | number | null | undefined): string {
  if (value === null || value === undefined) {
    return UNKNOWN_LABEL;
  }
  const parsed = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return UNKNOWN_LABEL;
  }
  return `${pad(parsed.getHours())}:${pad(parsed.getMinutes())}:${pad(parsed.getSeconds())}`;
}

/**
 * Render a contract `OperationError` (config revision_error/last_error) using
 * its stable code and message. `null`/absent keeps the caller-provided label
 * so a known absence ("无") is never confused with an unloaded snapshot.
 */
export function formatOperationError(
  error: { readonly code: string; readonly message: string } | null | undefined,
  absent: string,
): string {
  if (error === null || error === undefined) {
    return absent;
  }
  const code = error.code.trim() === '' ? UNKNOWN_LABEL : error.code;
  const message = error.message.trim() === '' ? UNKNOWN_LABEL : error.message;
  return `${code}: ${message}`;
}

/** Render a contract timestamp (RFC3339, UTC) as `YYYY-MM-DD HH:MM:SS UTC`. */
export function formatTimestamp(value: string | Date | number | null | undefined): string {
  if (value === null || value === undefined) {
    return UNKNOWN_LABEL;
  }
  const parsed = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return UNKNOWN_LABEL;
  }
  const date = `${parsed.getUTCFullYear()}-${pad(parsed.getUTCMonth() + 1)}-${pad(parsed.getUTCDate())}`;
  const time = `${pad(parsed.getUTCHours())}:${pad(parsed.getUTCMinutes())}:${pad(parsed.getUTCSeconds())}`;
  return `${date} ${time} UTC`;
}
