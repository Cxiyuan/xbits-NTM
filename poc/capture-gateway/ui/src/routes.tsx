import type { RouteObject } from 'react-router';
import { LOGIN_ROUTE } from './auth/returnTo';
import { AppShell } from './components/AppShell';
import { RequireSession } from './components/RequireSession';
import { ChangePasswordPage } from './pages/ChangePasswordPage';
import { LoginPage } from './pages/LoginPage';
import { LogsPage } from './pages/LogsPage';
import { CapturePage } from './pages/CapturePage';
import { FeedsPage } from './pages/FeedsPage';
import { FiltersPage } from './pages/FiltersPage';
import { MetricsPage } from './pages/MetricsPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { OverviewPage } from './pages/OverviewPage';
import { RecordingsPage } from './pages/RecordingsPage';
import { SettingsPage } from './pages/SettingsPage';

/**
 * `/ui/` overview, `/ui/capture`, `/ui/filters`, `/ui/recordings`,
 * `/ui/feeds`, `/ui/metrics`, `/ui/logs`, `/ui/settings`, `/ui/login`. The `/ui` prefix comes
 * from the router basename, so these paths are router-relative.
 */
export const appRoutes: RouteObject[] = [
  { path: LOGIN_ROUTE, element: <LoginPage /> },
  {
    element: (
      <RequireSession>
        <AppShell />
      </RequireSession>
    ),
    children: [
      { index: true, element: <OverviewPage /> },
      { path: 'capture', element: <CapturePage /> },
      { path: 'filters', element: <FiltersPage /> },
      { path: 'recordings', element: <RecordingsPage /> },
      { path: 'feeds', element: <FeedsPage /> },
      { path: 'metrics', element: <MetricsPage /> },
      { path: 'logs', element: <LogsPage /> },
      { path: 'settings', element: <SettingsPage /> },
      { path: 'change-password', element: <ChangePasswordPage /> },
    ],
  },
  { path: '*', element: <NotFoundPage /> },
];
