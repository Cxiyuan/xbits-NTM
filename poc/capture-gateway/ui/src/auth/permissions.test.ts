import { describe, expect, it } from 'vitest';
import { hasSettingsPermission } from './permissions';
import type { Principal } from './sessionStore';

function principal(
  role: Principal['role'],
  permissions: Principal['permissions'],
): Principal {
  return {
    id: 'user-1',
    display_name: 'User One',
    role,
    permissions,
  };
}

describe('hasSettingsPermission', () => {
  it('grants read to operator and read+write to admin per contract 0.4.0', () => {
    const operator = principal('operator', ['settings:read']);
    expect(hasSettingsPermission(operator, 'settings:read')).toBe(true);
    expect(hasSettingsPermission(operator, 'settings:write')).toBe(false);

    const admin = principal('admin', ['settings:read', 'settings:write']);
    expect(hasSettingsPermission(admin, 'settings:read')).toBe(true);
    expect(hasSettingsPermission(admin, 'settings:write')).toBe(true);
  });

  it('handles missing permissions and null principals honestly', () => {
    expect(hasSettingsPermission(null, 'settings:read')).toBe(false);
    expect(hasSettingsPermission(undefined, 'settings:write')).toBe(false);
    const legacy = {
      id: 'legacy',
      display_name: 'Legacy',
      role: 'admin',
      permissions: undefined,
    } as unknown as Principal;
    expect(hasSettingsPermission(legacy, 'settings:read')).toBe(false);
  });
});
