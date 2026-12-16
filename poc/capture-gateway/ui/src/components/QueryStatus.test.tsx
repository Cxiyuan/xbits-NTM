import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ApiError } from '../api/errors';
import { QueryStatus } from './QueryStatus';

function queryWith(error: ApiError) {
  return {
    isStale: true,
    lastSuccessAt: '2026-12-14T10:00:00Z',
    error,
  };
}

describe('QueryStatus', () => {
  it('shows 服务不可用 and request_id for a 503 query error', () => {
    render(
      <QueryStatus
        query={queryWith(
          new ApiError({
            status: 503,
            code: 'SERVICE_UNAVAILABLE',
            message: 'metrics unavailable',
            requestId: 'req-503',
          }),
        )}
      />,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('服务不可用');
    expect(alert).toHaveTextContent('SERVICE_UNAVAILABLE: metrics unavailable');
    expect(alert).toHaveTextContent('request_id: req-503');
    expect(screen.queryByTestId('stale-banner')).not.toBeInTheDocument();
  });

  it('shows 501/recorder_unavailable as capability unavailable, not a red failure', () => {
    render(
      <QueryStatus
        query={queryWith(
          new ApiError({
            status: 501,
            code: 'recorder_unavailable',
            message: 'recording is not implemented',
            requestId: 'req-501',
          }),
        )}
      />,
    );

    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByText('能力不可用')).toBeVisible();
    expect(screen.getByText('录制未实现（P1）')).toBeVisible();
    expect(screen.getByText(/req-501/)).toBeVisible();
  });
});
