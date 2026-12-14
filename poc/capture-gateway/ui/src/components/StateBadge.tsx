/**
 * Degraded states that must stay visible at the top level of the console.
 * Anything else renders as a normal state; an empty value is UNKNOWN.
 */
export const CRITICAL_STATES = [
  'DEGRADED',
  'FAILED',
  'STALE',
  'OFFLINE',
  'NON_HA',
  'GAPS_DETECTED',
  'UNSYNCED',
  'UNKNOWN',
] as const;

export type CriticalState = (typeof CRITICAL_STATES)[number];
export type StateSeverity = 'critical' | 'normal';

export function normalizeState(state: string | null | undefined): string {
  const normalized = (state ?? '').trim().toUpperCase();
  return normalized.length === 0 ? 'UNKNOWN' : normalized;
}

export function stateSeverity(state: string | null | undefined): StateSeverity {
  const normalized = normalizeState(state);
  return (CRITICAL_STATES as readonly string[]).includes(normalized) ? 'critical' : 'normal';
}

export interface StateBadgeProps {
  readonly state: string | null | undefined;
}

export function StateBadge({ state }: StateBadgeProps) {
  const normalized = normalizeState(state);
  const severity = stateSeverity(normalized);
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-state={normalized}
    >
      {normalized}
    </span>
  );
}
