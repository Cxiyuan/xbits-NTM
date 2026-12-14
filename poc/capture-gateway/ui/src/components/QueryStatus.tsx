import type { ApiError } from '../api/errors';
import {
  capabilityUnavailableFeature,
  formatApiError,
  formatApiErrorDetail,
  isCapabilityUnavailable,
} from '../api/errors';
import type { PollingQueryResult } from '../api/usePollingQuery';
import { CapabilityUnavailable } from './CapabilityUnavailable';
import { StaleBanner } from './StaleBanner';

export interface QueryStatusProps {
  readonly query: Pick<
    PollingQueryResult<unknown>,
    'isStale' | 'lastSuccessAt' | 'error'
  >;
  /**
   * Set to false when the caller renders the same error inside its own table
   * state. The STALE banner still appears; only the duplicate text is hidden.
   */
  readonly showError?: boolean;
}

function ErrorNotice({ error }: { readonly error: ApiError }) {
  if (isCapabilityUnavailable(error)) {
    return (
      <CapabilityUnavailable
        feature={capabilityUnavailableFeature(error)}
        detail={formatApiErrorDetail(error)}
      />
    );
  }
  return (
    <div className="query-error" role="alert">
      {formatApiError(error)}
    </div>
  );
}

/**
 * Page-level polling status: a STALE banner after the retry ladder is
 * exhausted, plus the readable API error beside it. Existing data stays on
 * screen because the hooks keep the last successful payload.
 */
export function QueryStatus({ query, showError = true }: QueryStatusProps) {
  if (!query.isStale) {
    return null;
  }
  return (
    <>
      <StaleBanner lastSuccessAt={query.lastSuccessAt} />
      {query.error === null || !showError ? null : <ErrorNotice error={query.error} />}
    </>
  );
}
