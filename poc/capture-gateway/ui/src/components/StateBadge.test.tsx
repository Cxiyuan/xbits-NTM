import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { CRITICAL_STATES, StateBadge, normalizeState, stateSeverity } from './StateBadge';

describe('StateBadge', () => {
  it.each([...CRITICAL_STATES])('shows %s as a top-level critical state', (state) => {
    render(<StateBadge state={state} />);
    const badge = screen.getByText(state);
    expect(badge).toHaveAttribute('data-severity', 'critical');
    expect(badge.className).toContain('state-badge--critical');
  });

  it('keeps a critical state visible outside a tooltip', () => {
    render(<StateBadge state="DEGRADED" />);
    const badge = screen.getByText('DEGRADED');
    expect(badge).toBeVisible();
    expect(badge.closest('[role="tooltip"]')).toBeNull();
    expect(badge).not.toHaveAttribute('aria-hidden');
  });

  it('treats healthy states as normal', () => {
    render(<StateBadge state="RUNNING" />);
    expect(screen.getByText('RUNNING')).toHaveAttribute('data-severity', 'normal');
  });

  it('treats missing and unknown states as UNKNOWN critical', () => {
    const { unmount } = render(<StateBadge state={null} />);
    expect(screen.getByText('UNKNOWN')).toHaveAttribute('data-severity', 'critical');
    unmount();

    render(<StateBadge state="" />);
    expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
  });

  it('normalises case and whitespace', () => {
    expect(normalizeState(' degraded ')).toBe('DEGRADED');
    expect(stateSeverity('gaps_detected')).toBe('critical');
    expect(stateSeverity('ready')).toBe('normal');
  });
});
