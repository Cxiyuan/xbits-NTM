import type { ApiError } from '../api/errors';
import {
  capabilityUnavailableFeature,
  formatApiError,
  formatApiErrorDetail,
  isCapabilityUnavailable,
} from '../api/errors';
import type { PollingQueryResult } from '../api/usePollingQuery';
import { CapabilityUnavailable } from './CapabilityUnavailable';

export interface QueryStatusProps {
  readonly query: Pick<
    PollingQueryResult<unknown>,
    'isStale' | 'lastSuccessAt' | 'error'
  >;
  /**
   * Set to false when the caller renders the same error inside its own table
   * state. The shell owns the single global STALE bar.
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
 * Page-level error notice after the retry ladder is exhausted. The shell owns
 * the single global STALE bar; existing data stays on screen because the
 * hooks keep the last successful payload.
 */
export function QueryStatus({ query, showError = true }: QueryStatusProps) {
  if (!query.isStale) {
    return null;
  }
  if (query.error === null || !showError) {
    return null;
  }
  return (
    <ErrorNotice error={query.error} />
  );
}
