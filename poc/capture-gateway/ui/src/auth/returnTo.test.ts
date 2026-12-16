import { describe, expect, it } from 'vitest';
import {
  UI_BASE_PATH,
  loginBrowserPath,
  loginRoutePath,
  sanitizeReturnTo,
  sitePathFromRouterLocation,
  toRouterPath,
} from './returnTo';

describe('sanitizeReturnTo', () => {
  it('accepts site-relative paths with a query string', () => {
    expect(sanitizeReturnTo('/ui/capture?feed=1')).toBe('/ui/capture?feed=1');
    expect(sanitizeReturnTo('/ui/')).toBe('/ui/');
  });

  it('rejects empty and nullish values', () => {
    expect(sanitizeReturnTo(null)).toBeNull();
    expect(sanitizeReturnTo(undefined)).toBeNull();
    expect(sanitizeReturnTo('')).toBeNull();
    expect(sanitizeReturnTo('   ')).toBeNull();
  });

  it('rejects absolute URLs and relative paths without a leading slash', () => {
    expect(sanitizeReturnTo('https://evil.example/x')).toBeNull();
    expect(sanitizeReturnTo('capture')).toBeNull();
    expect(sanitizeReturnTo('/ui/login')).not.toBeNull();
    expect(sanitizeReturnTo('capture/')).toBeNull();
  });

  it('rejects protocol-relative and backslash tricks', () => {
    expect(sanitizeReturnTo('//evil.example/x')).toBeNull();
    expect(sanitizeReturnTo('/ui//evil')).toBeNull();
    expect(sanitizeReturnTo('/ui/\\evil')).toBeNull();
  });

  it('rejects control characters', () => {
    expect(sanitizeReturnTo('/ui/\ncapture')).toBeNull();
    expect(sanitizeReturnTo('/ui/\u0000')).toBeNull();
  });

  it('rejects javascript URLs, encoded tricks and malformed encoding', () => {
    expect(sanitizeReturnTo('javascript:alert(1)')).toBeNull();
    expect(sanitizeReturnTo('/%2f%2fevil.example/x')).toBeNull();
    expect(sanitizeReturnTo('/ui/%5cevil')).toBeNull();
    expect(sanitizeReturnTo('/ui/%0acapture')).toBeNull();
    expect(sanitizeReturnTo('/ui/%E0%A4%A')).toBeNull();
  });
});

describe('login path helpers', () => {
  it('builds an in-router login target with an encoded return_to', () => {
    expect(loginRoutePath('/ui/capture?feed=1')).toBe(
      '/login?return_to=%2Fui%2Fcapture%3Ffeed%3D1',
    );
  });

  it('builds a browser login URL under /ui', () => {
    expect(loginBrowserPath('/ui/metrics')).toBe('/ui/login?return_to=%2Fui%2Fmetrics');
  });

  it('falls back to the overview when the return target is unsafe', () => {
    expect(loginRoutePath('//evil.example')).toBe('/login?return_to=%2Fui%2F');
    expect(loginBrowserPath('https://evil.example')).toBe('/ui/login?return_to=%2Fui%2F');
  });
});

describe('router path conversion', () => {
  it('strips the /ui prefix for in-router navigation', () => {
    expect(toRouterPath(`${UI_BASE_PATH}/capture?tab=1`)).toBe('/capture?tab=1');
    expect(toRouterPath(UI_BASE_PATH)).toBe('/');
    expect(toRouterPath(`${UI_BASE_PATH}/`)).toBe('/');
    expect(toRouterPath('/somewhere-else')).toBe('/');
  });

  it('rebuilds the site path from a router location', () => {
    expect(sitePathFromRouterLocation('/', '')).toBe('/ui/');
    expect(sitePathFromRouterLocation('/capture', '?feed=2')).toBe('/ui/capture?feed=2');
  });
});
