import { formatTimestamp } from '../format';

export interface StaleBannerProps {
  readonly lastSuccessAt: string | Date | null | undefined;
}

/** Shown whenever a view is rendering data that may no longer be current. */
export function StaleBanner({ lastSuccessAt }: StaleBannerProps) {
  return (
    <div className="stale-banner" role="status">
      数据可能已过期。最后成功刷新：{formatTimestamp(lastSuccessAt)}
    </div>
  );
}
