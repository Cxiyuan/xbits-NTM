/**
 * `FanoutStatus` from the frozen contract. `frozen` is the normal value the
 * gateway currently reports for every feed; the four conflict values are the
 * only anomaly states.
 */
export const FANOUT_STATUSES = [
  'frozen',
  'missing',
  'duplicate',
  'invalid',
  'in_use',
] as const;

export const FANOUT_CONFLICT_STATUSES = [
  'missing',
  'duplicate',
  'invalid',
  'in_use',
] as const;

export type FanoutStatusName = (typeof FANOUT_STATUSES)[number];

export function isFanoutStatus(value: string | null | undefined): value is FanoutStatusName {
  return typeof value === 'string' && (FANOUT_STATUSES as readonly string[]).includes(value);
}

export function isFanoutConflict(value: string | null | undefined): boolean {
  return (
    typeof value === 'string' &&
    (FANOUT_CONFLICT_STATUSES as readonly string[]).includes(value)
  );
}

export interface FanoutStatusBadgeProps {
  readonly state: string | null | undefined;
}

/**
 * `frozen` renders normally. The four conflict values are critical inline.
 * Any other value is unknown and must stay visible as 未知.
 */
export function FanoutStatusBadge({ state }: FanoutStatusBadgeProps) {
  if (!isFanoutStatus(state)) {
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
  const severity = isFanoutConflict(state) ? 'critical' : 'normal';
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
