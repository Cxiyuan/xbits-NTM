import type { SettingsPermission } from '../api/types';
import type { Principal } from './sessionStore';

/** True only when the contract session carries the exact settings permission. */
export function hasSettingsPermission(
  principal: Principal | null | undefined,
  permission: SettingsPermission,
): boolean {
  return (
    principal !== null &&
    principal !== undefined &&
    Array.isArray(principal.permissions) &&
    principal.permissions.includes(permission)
  );
}
