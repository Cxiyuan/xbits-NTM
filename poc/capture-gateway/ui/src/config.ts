export { ROUTER_BASENAME, UI_BASE_PATH } from './auth/returnTo';

export interface NavItem {
  readonly key: string;
  /** Router-relative path (the router carries the `/ui` basename). */
  readonly path: string;
  readonly label: string;
}

export interface NavGroup {
  readonly key: string;
  readonly label: string;
  readonly items: readonly NavItem[];
}

export const NAV_GROUPS: readonly NavGroup[] = Object.freeze([
  {
    key: 'run',
    label: '运行',
    items: Object.freeze([{ key: 'overview', path: '/', label: '总览' }]),
  },
  {
    key: 'capture',
    label: '采集',
    items: Object.freeze([
      { key: 'capture', path: '/capture', label: '采集' },
      { key: 'filters', path: '/filters', label: '过滤器' },
    ]),
  },
  {
    key: 'recording',
    label: '录制与引擎',
    items: Object.freeze([
      { key: 'recordings', path: '/recordings', label: '临时录制' },
      { key: 'feeds', path: '/feeds', label: '引擎与 Feed' },
    ]),
  },
  {
    key: 'diagnostics',
    label: '诊断',
    items: Object.freeze([
      { key: 'metrics', path: '/metrics', label: '指标诊断' },
      { key: 'logs', path: '/logs', label: '诊断日志' },
    ]),
  },
  {
    key: 'system',
    label: '系统',
    items: Object.freeze([
      { key: 'settings', path: '/settings', label: '系统设置' },
    ]),
  },
]);

export const NAV_ITEMS: readonly NavItem[] = Object.freeze(
  NAV_GROUPS.flatMap((group) => group.items),
);

/** Current page title for the shell topbar. */
export function selectNavTitle(pathname: string): string {
  const key = selectNavKey(pathname);
  return NAV_ITEMS.find((item) => item.key === key)?.label ?? '总览';
}

/** Pick the nav entry matching a router pathname (longest prefix wins). */
export function selectNavKey(pathname: string): string {
  let best = 'overview';
  let bestLength = 0;
  for (const item of NAV_ITEMS) {
    if (item.path === '/') {
      if (pathname === '/' && bestLength === 0) {
        best = item.key;
      }
      continue;
    }
    const matches = pathname === item.path || pathname.startsWith(`${item.path}/`);
    if (matches && item.path.length > bestLength) {
      best = item.key;
      bestLength = item.path.length;
    }
  }
  return best;
}
