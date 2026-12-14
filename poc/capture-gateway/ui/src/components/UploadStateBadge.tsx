import { UNKNOWN_LABEL } from '../format';

export const UPLOAD_STATES = [
  'PENDING',
  'UPLOADING',
  'VERIFYING',
  'CONFIRMED',
  'RETRY_WAIT',
  'FAILED',
  'NOT_CONFIGURED',
] as const;

export type UploadStateName = (typeof UPLOAD_STATES)[number];

export function isUploadState(value: string | null | undefined): value is UploadStateName {
  return (
    typeof value === 'string' &&
    (UPLOAD_STATES as readonly string[]).includes(value)
  );
}

export type UploadStateSeverity = 'normal' | 'warning' | 'critical' | 'neutral';

export function uploadStateSeverity(
  state: string | null | undefined,
): UploadStateSeverity | null {
  if (!isUploadState(state)) {
    return null;
  }
  if (state === 'CONFIRMED') {
    return 'normal';
  }
  if (state === 'FAILED') {
    return 'critical';
  }
  if (state === 'NOT_CONFIGURED') {
    return 'neutral';
  }
  return 'warning';
}

export function UploadStateBadge({ state }: { readonly state: string | null | undefined }) {
  const severity = uploadStateSeverity(state);
  if (severity === null || !isUploadState(state)) {
    return (
      <span
        className="state-badge state-badge--critical"
        data-severity="critical"
        data-state="UNKNOWN"
        data-raw-state={state ?? ''}
      >
        {UNKNOWN_LABEL}
      </span>
    );
  }
  return (
    <span
      className={`state-badge state-badge--${severity}`}
      data-severity={severity}
      data-state={state}
    >
      {state === 'NOT_CONFIGURED' ? '未配置上传' : state}
    </span>
  );
}
