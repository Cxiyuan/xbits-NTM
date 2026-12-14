import type { ApiError } from '../api/errors';
import type { PollingQueryResult } from '../api/usePollingQuery';
import { StaleBanner } from './StaleBanner';

function describeError(error: ApiError): string {
  const request = error.requestId === null ? '' : `（请求 ${error.requestId}）`;
  return `${error.code}: ${error.message}${request}`;
}

export interface QueryStatusProps {
  readonly query: Pick<
    PollingQueryResult<unknown>,
    'isStale' | 'lastSuccessAt' | 'error'
  >;
}

/**
 * Page-level polling status: a STALE banner after the retry ladder is
 * exhausted, plus the readable API error beside it. Existing data stays on
 * screen because the hooks keep the last successful payload.
 */
export function QueryStatus({ query }: QueryStatusProps) {
  if (!query.isStale) {
    return null;
  }
  return (
    <>
      <StaleBanner lastSuccessAt={query.lastSuccessAt} />
      {query.error === null ? null : (
        <div className="query-error" role="alert">
          {describeError(query.error)}
        </div>
      )}
    </>
  );
}
