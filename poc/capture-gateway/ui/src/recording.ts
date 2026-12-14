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
