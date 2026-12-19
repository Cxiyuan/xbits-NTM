import type { ReactNode } from 'react';

type Severity = 'normal' | 'warning' | 'critical' | 'neutral';

function normalize(value: string | null | undefined): string {
  const text = (value ?? '').trim();
  return text.length === 0 ? 'UNKNOWN' : text;
}

function severityFor(state: string): Severity {
  switch (state) {
    case 'APPLIED':
    case 'HOT':
      return 'normal';
    case 'PENDING':
    case 'APPLYING':
    case 'ACCEPTED':
    case 'AWAITING_RESTART':
    case 'RESTART':
    case 'NEXT_RECORDING':
      return 'warning';
    case 'FAILED':
    case 'UNKNOWN':
      return 'critical';
    case 'SUPERSEDED':
      return 'neutral';
    default:
      return 'neutral';
  }
}

export interface SettingsStateBadgeProps {
  readonly state: string | null | undefined;
  readonly testId?: string;
  readonly label?: ReactNode;
}

/** First-class apply/operation state badge; UNKNOWN is never rendered green. */
export function SettingsApplyStateBadge({
  state,
  testId,
}: {
  readonly state: string | null | undefined;
  readonly testId?: string;
}) {
  const normalized = normalize(state);
  const severity = severityFor(normalized);
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-state={normalized}
      data-testid={testId}
    >
      {normalized}
    </span>
  );
}

export function ApplyModeBadge({
  mode,
  testId,
}: {
  readonly mode: string | null | undefined;
  readonly testId?: string;
}) {
  const normalized = normalize(mode);
  const severity = severityFor(normalized);
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-mode={normalized}
      data-testid={testId}
    >
      {normalized}
    </span>
  );
}

/** Platform connector health badge; UNKNOWN/DISCONNECTED are visibly non-green. */
export function PlatformHealthBadge({
  state,
  testId,
}: {
  readonly state: string | null | undefined;
  readonly testId?: string;
}) {
  const normalized = normalize(state);
  const severity: Severity =
    normalized === 'CONNECTED'
      ? 'normal'
      : normalized === 'DEGRADED'
        ? 'warning'
        : 'critical';
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-state={normalized}
      data-testid={testId}
    >
      {normalized}
    </span>
  );
}
