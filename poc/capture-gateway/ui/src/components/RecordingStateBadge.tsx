import {
  recordingStateSeverity,
  isRecordingState,
} from '../recording';

export interface RecordingStateBadgeProps {
  readonly state: string | null | undefined;
}

/**
 * Every one of the eight recording states is rendered with its own text and
 * severity. Non-terminal states are warnings (and are surfaced in the page
 * notice), COMPLETED is normal, FAILED/EXPIRED are critical, and unknown enum
 * values render as 未知 with critical severity.
 */
export function RecordingStateBadge({ state }: RecordingStateBadgeProps) {
  const severity = recordingStateSeverity(state);
  if (severity === null || !isRecordingState(state)) {
    return (
      <span
        className="state-badge state-badge--critical"
        data-severity="critical"
        data-state="UNKNOWN"
        data-raw-state={state ?? ''}
      >
        未知
      </span>
    );
  }
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-state={state}
    >
      {state}
    </span>
  );
}
