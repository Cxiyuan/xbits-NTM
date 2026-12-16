import { describe, expect, it } from 'vitest';
import { NAV_GROUPS, NAV_ITEMS, selectNavKey, selectNavTitle } from './config';

describe('navigation', () => {
  it('exposes the grouped P2 menu items including the P-7 diagnostic logs entry', () => {
    expect(
      NAV_GROUPS.map((group) => ({
        label: group.label,
        items: group.items.map((item) => ({
          label: item.label,
          path: item.path,
        })),
      })),
    ).toEqual([
      {
        label: '运行',
        items: [{ label: '总览', path: '/' }],
      },
      {
        label: '采集',
        items: [
          { label: '采集', path: '/capture' },
          { label: '过滤器', path: '/filters' },
        ],
      },
      {
        label: '录制与引擎',
        items: [
          { label: '临时录制', path: '/recordings' },
          { label: '引擎与 Feed', path: '/feeds' },
        ],
      },
      {
        label: '诊断',
        items: [
          { label: '指标诊断', path: '/metrics' },
          { label: '诊断日志', path: '/logs' },
        ],
      },
      {
        label: '系统',
        items: [{ label: '系统设置', path: '/settings' }],
      },
    ]);
    expect(NAV_ITEMS.map((item) => item.path)).toEqual([
      '/',
      '/capture',
      '/filters',
      '/recordings',
      '/feeds',
      '/metrics',
      '/logs',
      '/settings',
    ]);
  });

  it('selects the matching nav entry and title', () => {
    expect(selectNavKey('/')).toBe('overview');
    expect(selectNavKey('/capture')).toBe('capture');
    expect(selectNavKey('/recordings/42')).toBe('recordings');
    expect(selectNavKey('/metrics')).toBe('metrics');
    expect(selectNavKey('/logs')).toBe('logs');
    expect(selectNavKey('/unknown')).toBe('overview');
    expect(selectNavTitle('/feeds')).toBe('引擎与 Feed');
    expect(selectNavTitle('/recordings')).toBe('临时录制');
    expect(selectNavTitle('/metrics')).toBe('指标诊断');
    expect(selectNavTitle('/logs')).toBe('诊断日志');
    expect(selectNavKey('/settings')).toBe('settings');
    expect(selectNavTitle('/settings')).toBe('系统设置');
  });
});
