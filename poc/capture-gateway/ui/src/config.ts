export { ROUTER_BASENAME, UI_BASE_PATH } from './auth/returnTo';

export interface NavItem {
  readonly key: string;
  /** Router-relative path (the router carries the `/ui` basename). */
  readonly path: string;
  readonly label: string;
}

export const NAV_ITEMS: readonly NavItem[] = Object.freeze([
  { key: 'overview', path: '/', label: '总览' },
  { key: 'capture', path: '/capture', label: '采集' },
  { key: 'filters', path: '/filters', label: '过滤器' },
  { key: 'recordings', path: '/recordings', label: '录制' },
  { key: 'feeds', path: '/feeds', label: 'Feeds' },
  { key: 'metrics', path: '/metrics', label: '指标' },
]);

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

/**
 * CSS-variable namespace must match the key baked into the imported
 * `antd/dist/antd.css` build artifact, otherwise zeroRuntime styles resolve
 * against undefined `--ant-*` variables.
 */
export const ANTD_CSS_VAR_KEY = 'css-var-_R_0_';
