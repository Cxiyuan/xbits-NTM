import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { UnknownValue } from './UnknownValue';

describe('UnknownValue', () => {
  it('renders null as unknown', () => {
    render(<UnknownValue value={null} />);
    expect(screen.getByText('未知')).toHaveAttribute('data-unknown', 'true');
  });

  it('renders undefined as unknown', () => {
    render(<UnknownValue value={undefined} />);
    expect(screen.getByText('未知')).toBeInTheDocument();
  });

  it('renders 0 as a real zero, never as unknown', () => {
    render(<UnknownValue value={0} />);
    expect(screen.getByText('0')).toHaveAttribute('data-unknown', 'false');
    expect(screen.getByText('0')).toBeVisible();
    expect(screen.queryByText('未知')).not.toBeInTheDocument();
  });

  it('applies a custom formatter to known values', () => {
    render(<UnknownValue value={1536} format={(value) => `${value} bytes`} />);
    expect(screen.getByText('1536 bytes')).toBeInTheDocument();
  });
});
