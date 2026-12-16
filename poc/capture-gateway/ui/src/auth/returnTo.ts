export const UI_BASE_PATH = '/ui';
export const ROUTER_BASENAME = '/ui';
export const LOGIN_ROUTE = '/login';

/**
 * Only same-origin, site-relative redirect targets are accepted: the value must
 * start with a single `/` and must not contain `//` (protocol-relative URLs),
 * backslashes, or control characters.
 */
export function sanitizeReturnTo(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (!trimmed.startsWith('/')) {
    return null;
  }
  if (trimmed.includes('//') || trimmed.includes('\\')) {
    return null;
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    return null;
  }
  if (
    decoded.includes('//') ||
    decoded.includes('\\') ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f]/.test(decoded)
  ) {
    return null;
  }
  return trimmed;
}

/** Build the in-router login target (no basename: the router already has it). */
export function loginRoutePath(returnTo: string): string {
  const safe = sanitizeReturnTo(returnTo) ?? `${UI_BASE_PATH}/`;
  return `${LOGIN_ROUTE}?return_to=${encodeURIComponent(safe)}`;
}

/** Build the browser-level login URL for hard redirects outside the router. */
export function loginBrowserPath(returnTo: string): string {
  const safe = sanitizeReturnTo(returnTo) ?? `${UI_BASE_PATH}/`;
  return `${UI_BASE_PATH}${LOGIN_ROUTE}?return_to=${encodeURIComponent(safe)}`;
}

/** Turn a site path such as `/ui/capture?tab=1` into the router path `/capture?tab=1`. */
export function toRouterPath(sitePath: string): string {
  if (sitePath === UI_BASE_PATH || sitePath === `${UI_BASE_PATH}/`) {
    return '/';
  }
  if (sitePath.startsWith(`${UI_BASE_PATH}/`)) {
    return sitePath.slice(UI_BASE_PATH.length);
  }
  return '/';
}

/** Current site path (including the `/ui` prefix) for a router location. */
export function sitePathFromRouterLocation(pathname: string, search: string): string {
  return `${UI_BASE_PATH}${pathname}${search}`;
}
