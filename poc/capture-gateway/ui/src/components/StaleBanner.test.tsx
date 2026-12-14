import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { StaleBanner } from './StaleBanner';

describe('StaleBanner', () => {
  it('announces staleness with the last successful refresh time', () => {
    render(<StaleBanner lastSuccessAt="2026-12-13T18:00:05Z" />);
    const banner = screen.getByRole('status');
    expect(banner).toBeVisible();
    expect(banner.closest('[role="tooltip"]')).toBeNull();
    expect(banner).toHaveTextContent('数据可能已过期');
    expect(banner).toHaveTextContent('2026-12-13 18:00:05 UTC');
  });

  it('renders unknown when there has never been a successful refresh', () => {
    render(<StaleBanner lastSuccessAt={null} />);
    expect(screen.getByRole('status')).toHaveTextContent('未知');
  });
});
