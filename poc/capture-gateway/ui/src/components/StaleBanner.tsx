import { formatClockTime } from '../format';

export interface StaleBannerProps {
  readonly lastSuccessAt: string | Date | null | undefined;
}

/** Shown whenever a view is rendering data that may no longer be current. */
export function StaleBanner({ lastSuccessAt }: StaleBannerProps) {
  return (
    <div className="stale-banner" role="status" data-testid="stale-banner">
      数据过期 · 最后成功 {formatClockTime(lastSuccessAt)}
    </div>
  );
}
