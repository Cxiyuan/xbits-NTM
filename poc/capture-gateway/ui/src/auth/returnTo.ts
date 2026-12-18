export const UI_BASE_PATH = '/ui';
export const ROUTER_BASENAME = '/ui';
export const LOGIN_ROUTE = '/login';
export const CHANGE_PASSWORD_ROUTE = '/change-password';

const MAX_RETURN_TO_DECODE_DEPTH = 8;

/** Returns true when a candidate layer is not a safe same-origin site path. */
function isUnsafeReturnTarget(candidate: string): boolean {
  if (!candidate.startsWith('/')) {
    return true;
  }
  if (candidate.includes('//') || candidate.includes('\\')) {
    return true;
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(candidate)) {
    return true;
  }
  return false;
}

/**
 * Only same-origin, site-relative redirect targets are accepted: the value must
 * start with a single `/` and must not contain `//` (protocol-relative URLs),
 * backslashes, or control characters. Every percent-decoded layer is validated
 * as well (with a bounded depth) so double-encoded or malformed encodings cannot
 * smuggle a different target, while the original trimmed path is preserved.
 */
export function sanitizeReturnTo(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  let current = trimmed;
  for (let depth = 0; depth <= MAX_RETURN_TO_DECODE_DEPTH; depth += 1) {
    if (isUnsafeReturnTarget(current)) {
      return null;
    }
    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return null;
    }
    if (decoded === current) {
      return trimmed;
    }
    current = decoded;
  }
  return null;
}

/** Build the in-router login target (no basename: the router already has it). */
export function loginRoutePath(returnTo: string): string {
  const safe = sanitizeReturnTo(returnTo) ?? `${UI_BASE_PATH}/`;
  return `${LOGIN_ROUTE}?return_to=${encodeURIComponent(safe)}`;
}

/** Build the in-router forced-password-change target with its return target. */
export function changePasswordRoutePath(returnTo: string): string {
  const safe = sanitizeReturnTo(returnTo) ?? `${UI_BASE_PATH}/`;
  return `${CHANGE_PASSWORD_ROUTE}?return_to=${encodeURIComponent(safe)}`;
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
