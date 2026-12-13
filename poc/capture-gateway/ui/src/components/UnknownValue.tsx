import { UNKNOWN_LABEL } from '../format';

export interface UnknownValueProps {
  readonly value: number | null | undefined;
  readonly format?: (value: number) => string;
}

/**
 * Distinguishes "unknown" (null) from a real observed zero (0). The two must
 * never collapse into the same rendering.
 */
export function UnknownValue({ value, format }: UnknownValueProps) {
  if (value === null || value === undefined) {
    return (
      <span className="unknown-value" data-unknown="true">
        {UNKNOWN_LABEL}
      </span>
    );
  }
  return (
    <span className="known-value" data-unknown="false">
      {format === undefined ? String(value) : format(value)}
    </span>
  );
}
