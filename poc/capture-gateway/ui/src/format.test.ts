import { describe, expect, it } from 'vitest';
import { formatBytes, formatDuration, formatTimestamp } from './format';

describe('formatBytes', () => {
  it('renders null and undefined as unknown', () => {
    expect(formatBytes(null)).toBe('未知');
    expect(formatBytes(undefined)).toBe('未知');
  });

  it('renders an observed zero as 0 B', () => {
    expect(formatBytes(0)).toBe('0 B');
  });

  it('renders byte values below 1 KiB verbatim', () => {
    expect(formatBytes(999)).toBe('999 B');
  });

  it('scales to KiB and MiB with two decimals', () => {
    expect(formatBytes(1536)).toBe('1.50 KiB');
    expect(formatBytes(3_145_728)).toBe('3.00 MiB');
  });

  it('rejects negative and non-finite values as unknown', () => {
    expect(formatBytes(-1)).toBe('未知');
    expect(formatBytes(Number.NaN)).toBe('未知');
  });
});

describe('formatDuration', () => {
  it('renders unknown for nullish values', () => {
    expect(formatDuration(null)).toBe('未知');
    expect(formatDuration(undefined)).toBe('未知');
  });

  it('renders zero and sub-minute durations in seconds', () => {
    expect(formatDuration(0)).toBe('0s');
    expect(formatDuration(45)).toBe('45s');
  });

  it('renders minutes and hours', () => {
    expect(formatDuration(90)).toBe('1m 30s');
    expect(formatDuration(5_400)).toBe('1h 30m');
  });

  it('rejects negative values as unknown', () => {
    expect(formatDuration(-5)).toBe('未知');
  });
});

describe('formatTimestamp', () => {
  it('renders contract timestamps in UTC', () => {
    expect(formatTimestamp('2026-12-13T18:00:05Z')).toBe('2026-12-13 18:00:05 UTC');
  });

  it('renders unknown for nullish values', () => {
    expect(formatTimestamp(null)).toBe('未知');
    expect(formatTimestamp(undefined)).toBe('未知');
  });

  it('renders unknown for unparseable input', () => {
    expect(formatTimestamp('not-a-timestamp')).toBe('未知');
  });
});
