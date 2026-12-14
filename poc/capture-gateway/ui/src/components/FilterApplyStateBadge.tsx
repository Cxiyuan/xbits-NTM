/**
 * The gateway emits only APPLIED or PENDING for a filter's apply_state.
 * Anything else is an unknown enum value and renders as 未知 instead of
 * borrowing APPLIED or inventing another state.
 */
export const FILTER_APPLY_STATES = ['APPLIED', 'PENDING'] as const;

export type FilterApplyStateName = (typeof FILTER_APPLY_STATES)[number];

export function isFilterApplyState(
  value: string | null | undefined,
): value is FilterApplyStateName {
  return (
    typeof value === 'string' &&
    (FILTER_APPLY_STATES as readonly string[]).includes(value)
  );
}

export interface FilterApplyStateBadgeProps {
  readonly state: string | null | undefined;
}

export function FilterApplyStateBadge({ state }: FilterApplyStateBadgeProps) {
  if (!isFilterApplyState(state)) {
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
  const severity = state === 'APPLIED' ? 'normal' : 'warning';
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
