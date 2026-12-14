import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { StaleBanner } from './StaleBanner';

describe('StaleBanner', () => {
  it('announces staleness with the last successful refresh time', () => {
    const date = new Date('2026-12-13T18:00:05Z');
    const clock = [date.getHours(), date.getMinutes(), date.getSeconds()]
      .map((part) => String(part).padStart(2, '0'))
      .join(':');
    render(<StaleBanner lastSuccessAt={date.toISOString()} />);
    const banner = screen.getByRole('status');
    expect(banner).toBeVisible();
    expect(banner.closest('[role="tooltip"]')).toBeNull();
    expect(banner).toHaveTextContent(`数据过期 · 最后成功 ${clock}`);
  });

  it('renders unknown when there has never been a successful refresh', () => {
    render(<StaleBanner lastSuccessAt={null} />);
    expect(screen.getByRole('status')).toHaveTextContent('未知');
  });
});
