import { describe, expect, it } from 'vitest';
import { NAV_ITEMS, selectNavKey } from './config';

describe('navigation', () => {
  it('exposes the six baseline routes', () => {
    expect(NAV_ITEMS.map((item) => item.path)).toEqual([
      '/',
      '/capture',
      '/filters',
      '/recordings',
      '/feeds',
      '/metrics',
    ]);
  });

  it('selects the matching nav entry', () => {
    expect(selectNavKey('/')).toBe('overview');
    expect(selectNavKey('/capture')).toBe('capture');
    expect(selectNavKey('/recordings/42')).toBe('recordings');
    expect(selectNavKey('/metrics')).toBe('metrics');
    expect(selectNavKey('/unknown')).toBe('overview');
  });
});
