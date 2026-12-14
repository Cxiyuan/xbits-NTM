import type { ApiError } from '../api/errors';
import type { PollingQueryResult } from '../api/usePollingQuery';

function describeError(error: ApiError): string {
  const request = error.requestId === null ? '' : `（请求 ${error.requestId}）`;
  return `${error.code}: ${error.message}${request}`;
}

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

/**
 * Page-level polling status: a STALE banner after the retry ladder is
 * exhausted, plus the readable API error beside it. Existing data stays on
 * screen because the hooks keep the last successful payload.
 */
export function QueryStatus({ query, showError = true }: QueryStatusProps) {
  if (!query.isStale) {
    return null;
  }
  if (query.error === null || !showError) {
    return null;
  }
  return (
    <div className="query-error" role="alert">
      {describeError(query.error)}
    </div>
  );
}
