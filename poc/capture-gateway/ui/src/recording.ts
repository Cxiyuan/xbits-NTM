/**
 * The eight frozen `RecordingState` values from the capture-gateway contract.
 * Anything else is an unknown enum value and must stay visibly unknown rather
 * than borrowing a terminal/happy presentation.
 */
export const RECORDING_STATES = [
  'REQUESTED',
  'ARMING',
  'ACTIVE',
  'FINALIZING',
  'COMPLETED',
  'FAILED',
  'EXPIRED',
  'CANCELLED',
] as const;

export type RecordingStateName = (typeof RECORDING_STATES)[number];

/** States that are not terminal yet and therefore need active polling. */
export const ACTIVE_RECORDING_STATES = [
  'REQUESTED',
  'ARMING',
  'ACTIVE',
  'FINALIZING',
] as const;

export function isRecordingState(
  value: string | null | undefined,
): value is RecordingStateName {
  return (
    typeof value === 'string' &&
    (RECORDING_STATES as readonly string[]).includes(value)
  );
}

export function isActiveRecordingState(state: string | null | undefined): boolean {
  return (
    typeof state === 'string' &&
    (ACTIVE_RECORDING_STATES as readonly string[]).includes(state)
  );
}

export type RecordingStateSeverity = 'critical' | 'warning' | 'normal';

export function recordingStateSeverity(
  state: string | null | undefined,
): RecordingStateSeverity | null {
  if (!isRecordingState(state)) {
    return null;
  }
  if (state === 'COMPLETED') {
    return 'normal';
  }
  if (state === 'FAILED' || state === 'EXPIRED') {
    return 'critical';
  }
  return 'warning';
}

/**
 * Stable raw recording reason codes / legacy gateway sentences mapped to
 * user-readable Chinese copy. Unknown free-form messages are kept verbatim so
 * the UI never invents a diagnosis; callers may still show the raw value as
 * supporting evidence.
 */
const RECORDING_REASON_LABELS: Readonly<Record<string, string>> = Object.freeze({
  recorder_unavailable: '录制未实现（P1）',
  recording_unavailable: '录制未实现（P1）',
  'triggered recording writer is not implemented in P0':
    '触发式录制尚未实现（P0 能力边界）',
  'temporary recording is not implemented in P0': '临时录制尚未实现（P0）',
  'recorder writer not built': '录制写入器尚未实现',
  'manifest was never produced': '录制清单未生成',
});

/** Reason-coded values map to readable copy; free-form causes stay verbatim. */
export function formatRecordingReason(value: string | null | undefined): string {
  if (typeof value !== 'string' || value.trim() === '') {
    return '无';
  }
  const trimmed = value.trim();
  return RECORDING_REASON_LABELS[trimmed] ?? trimmed;
}

/** True when formatting changed the raw reason (used to keep raw evidence). */
export function hasReadableRecordingReason(
  value: string | null | undefined,
): boolean {
  if (typeof value !== 'string' || value.trim() === '') {
    return false;
  }
  return formatRecordingReason(value) !== value.trim();
}
