/**
 * Deployment-profile helpers shared by the read-only pages.
 *
 * The contract accepts only `16p` for new mutations. An existing `8p` record is
 * readable legacy history: the UI must show the raw API value unchanged and
 * label it as unsupported, never rewrite it or hide it.
 */
export const LEGACY_PROFILE = '8p';

const PROFILE_RANK: Readonly<Record<string, number>> = {
  disabled: 0,
  '8p': 1,
  '16p': 2,
};

export function profileRank(profile: string | null | undefined): number | null {
  if (profile === null || profile === undefined) {
    return null;
  }
  return PROFILE_RANK[profile] ?? null;
}

export function isLegacyProfile(profile: string | null | undefined): boolean {
  return profile === LEGACY_PROFILE;
}

/** True only when both values are known and the effective profile is weaker. */
export function isEffectiveProfileLower(
  requested: string | null | undefined,
  effective: string | null | undefined,
): boolean {
  const requestedRank = profileRank(requested);
  const effectiveRank = profileRank(effective);
  if (requestedRank === null || effectiveRank === null) {
    return false;
  }
  return effectiveRank < requestedRank;
}
