import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import { loginRoutePath, sitePathFromRouterLocation } from '../auth/returnTo';
import { useSession } from '../auth/useSession';

export interface RequireSessionProps {
  readonly children: ReactNode;
}

/** Redirect anonymous visitors to /ui/login with a sanitised return target. */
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
  return <>{children}</>;
}
