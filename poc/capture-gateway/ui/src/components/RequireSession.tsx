import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import {
  CHANGE_PASSWORD_ROUTE,
  changePasswordRoutePath,
  loginRoutePath,
  sitePathFromRouterLocation,
} from '../auth/returnTo';
import { useSession } from '../auth/useSession';

export interface RequireSessionProps {
  readonly children: ReactNode;
}

/**
 * Redirect anonymous visitors to /ui/login with a sanitised return target.
 * A session that still needs a bootstrap-password change is only allowed on
 * /ui/change-password; every other route keeps its original target.
 */
export function RequireSession({ children }: RequireSessionProps) {
  const session = useSession();
  const location = useLocation();
  if (session.status !== 'authenticated') {
    return (
      <Navigate
        to={loginRoutePath(sitePathFromRouterLocation(location.pathname, location.search))}
        replace
      />
    );
  }
  if (
    session.passwordChangeRequired &&
    location.pathname !== CHANGE_PASSWORD_ROUTE
  ) {
    return (
      <Navigate
        to={changePasswordRoutePath(
          sitePathFromRouterLocation(location.pathname, location.search),
        )}
        replace
      />
    );
  }
  return <>{children}</>;
}
