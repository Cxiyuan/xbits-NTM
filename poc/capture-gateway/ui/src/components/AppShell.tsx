import { Button, Menu } from '@arco-design/web-react';
import { useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { logout } from '../auth/session';
import { useSession } from '../auth/useSession';
import { hasSettingsPermission } from '../auth/permissions';
import {
  useAppliedConfig,
  useCaptureStatus,
  useDesiredConfig,
  useSettingsSummary,
} from '../api/queries';
import { useGlobalPollingStatus } from '../api/useGlobalPollingStatus';
import { useVisibilityRefresh } from '../polling';
import { NAV_GROUPS, selectNavKey, selectNavTitle } from '../config';
import { StateBadge } from './StateBadge';
import { StaleBanner } from './StaleBanner';

function configPending(
  desired: ReturnType<typeof useDesiredConfig>['data'],
  applied: ReturnType<typeof useAppliedConfig>['data'],
): boolean {
  const desiredRevisions = [
    desired?.desired_revision,
    applied?.desired_revision,
  ].filter((value): value is number => typeof value === 'number');
  const appliedRevisions = [
    desired?.applied_revision,
    applied?.applied_revision,
  ].filter((value): value is number => typeof value === 'number');
  const revisionMismatch = desiredRevisions.some((desiredRevision) =>
    appliedRevisions.some((appliedRevision) => desiredRevision !== appliedRevision),
  );
  const desiredHashes = [desired?.desired_hash, applied?.desired_hash].filter(
    (value): value is string => typeof value === 'string' && value !== '',
  );
  const appliedHashes = [desired?.applied_hash, applied?.applied_hash].filter(
    (value): value is string => typeof value === 'string' && value !== '',
  );
  const hashMismatch = desiredHashes.some((desiredHash) =>
    appliedHashes.some((appliedHash) => desiredHash !== appliedHash),
  );
  return revisionMismatch || hashMismatch;
}

/**
 * Authenticated shell. While a bootstrap-password change is outstanding the
 * navigation, header polling and protected queries are all disabled, but the
 * content subtree stays mounted so the change-password success notice survives
 * the transition back to the full shell.
 */
export function AppShell() {
  const session = useSession();
  const passwordOnly =
    session.status === 'authenticated' && session.passwordChangeRequired;

  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  useVisibilityRefresh(queryClient);
  const capture = useCaptureStatus(!passwordOnly);
  const desired = useDesiredConfig(!passwordOnly);
  const applied = useAppliedConfig(!passwordOnly);
  const settingsSummary = useSettingsSummary(
    !passwordOnly && hasSettingsPermission(session.principal, 'settings:read'),
  );
  const globalStatus = useGlobalPollingStatus();

  const activeKey = selectNavKey(location.pathname);
  const pageTitle = selectNavTitle(location.pathname);
  const pending = configPending(desired.data, applied.data);
  const summary = settingsSummary.data;
  const settingsPending =
    summary !== undefined &&
    summary.store_state === 'READY' &&
    Array.isArray(summary.pending_sections) &&
    Array.isArray(summary.pending_restart_sections) &&
    Array.isArray(summary.failed_sections) &&
    (summary.pending_sections.length > 0 ||
      summary.pending_restart_sections.length > 0 ||
      summary.failed_sections.length > 0);

  const handleLogout = (): void => {
    // Local state is cleared even if the DELETE fails; the redirect wins.
    void logout()
      .catch(() => undefined)
      .finally(() => {
        void navigate('/login', { replace: true });
      });
  };

  return (
    <div
      className={
        passwordOnly ? 'app-shell app-shell--password-only' : 'app-shell'
      }
    >
      {passwordOnly ? null : (
        <aside className="app-shell__sider" key="sider">
          <div className="app-shell__brand">探针控制台</div>
          <Menu mode="vertical" selectedKeys={[activeKey]}>
            {NAV_GROUPS.map((group) => (
              <Menu.ItemGroup key={group.key} title={group.label}>
                {group.items.map((item) => (
                  <Menu.Item key={item.key}>
                    <NavLink to={item.path}>{item.label}</NavLink>
                  </Menu.Item>
                ))}
              </Menu.ItemGroup>
            ))}
          </Menu>
        </aside>
      )}
      <div className="app-shell__main" key="main">
        {passwordOnly ? null : (
          <header className="app-shell__header" key="header">
            <span className="app-shell__page-title" data-testid="shell-page-title">
              {pageTitle}
            </span>
            <div className="app-shell__topbar-right">
              <span className="app-shell__service" data-testid="shell-service-state">
                <StateBadge state={capture.data?.service?.state} />
              </span>
              {pending ? (
                <Link
                  to="/capture"
                  className="config-pending-badge"
                  data-testid="config-pending-badge"
                >
                  配置待应用
                </Link>
              ) : null}
              {settingsPending ? (
                <Link
                  to="/settings"
                  className="settings-pending-badge"
                  data-testid="settings-pending-badge"
                >
                  系统设置待处理
                </Link>
              ) : null}
              <div className="app-shell__identity">
                <span data-testid="principal-name">
                  {session.principal?.display_name ?? '未知'}
                </span>
                <span className="app-shell__role" data-testid="principal-role">
                  {session.principal?.role ?? ''}
                </span>
                <Link
                  to="/change-password"
                  className="app-shell__account-link"
                  data-testid="account-change-password"
                >
                  修改密码
                </Link>
                <Button size="small" onClick={handleLogout}>
                  退出登录
                </Button>
              </div>
            </div>
          </header>
        )}
        {!passwordOnly && globalStatus.stale ? (
          <div
            className="app-shell__global-stale"
            data-testid="global-stale"
            key="stale"
          >
            <StaleBanner lastSuccessAt={globalStatus.lastSuccessAt} />
          </div>
        ) : null}
        <main className="app-shell__content" key="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
