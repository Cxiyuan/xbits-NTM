export interface CapabilityUnavailableProps {
  readonly feature: string;
  readonly detail?: string;
  /** Neutral marker label; defaults to the generic capability gap wording. */
  readonly badge?: string;
}

/**
 * Honest placeholder for a capability that the frozen contract does not
 * expose yet. It never contains a number or a row that could be mistaken for
 * observed data.
 */
export function CapabilityUnavailable({
  feature,
  detail,
  badge = '能力不可用',
}: CapabilityUnavailableProps) {
  return (
    <div
      className="capability-unavailable"
      data-testid="capability-unavailable"
      role="status"
    >
      <span className="capability-unavailable__badge">{badge}</span>
      <span className="capability-unavailable__feature">{feature}</span>
      {detail === undefined ? null : (
        <span className="capability-unavailable__detail">{detail}</span>
      )}
    </div>
  );
}
