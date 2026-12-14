/**
 * The six frozen `FeedState` values. Anything else is an unknown enum value:
 * the contract has no "fallback to READY" behaviour, so an unknown state must
 * stay visibly unknown instead of borrowing a healthy presentation.
 */
export const FEED_STATES = [
  'CONFIGURED',
  'STARTING',
  'READY',
  'DEGRADED',
  'FAILED',
  'STOPPED',
] as const;

export type FeedStateName = (typeof FEED_STATES)[number];
export type FeedStateSeverity = 'critical' | 'warning' | 'normal';

export function isFeedState(value: string | null | undefined): value is FeedStateName {
  return typeof value === 'string' && (FEED_STATES as readonly string[]).includes(value);
}

export function feedStateSeverity(
  state: string | null | undefined,
): FeedStateSeverity | null {
  if (!isFeedState(state)) {
    return null;
  }
  if (state === 'READY') {
    return 'normal';
  }
  if (state === 'DEGRADED' || state === 'FAILED') {
    return 'critical';
  }
  return 'warning';
}

export interface FeedStateBadgeProps {
  readonly state: string | null | undefined;
}

/**
 * Non-READY feed states carry an inline marker at the row level. DEGRADED and
 * FAILED are critical; the remaining known non-READY states are warnings.
 * Unknown enum values are rendered as 未知 with critical severity.
 */
export function FeedStateBadge({ state }: FeedStateBadgeProps) {
  const severity = feedStateSeverity(state);
  if (severity === null || !isFeedState(state)) {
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
