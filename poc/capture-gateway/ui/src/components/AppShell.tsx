import { Button, Menu, Typography } from '@arco-design/web-react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { logout } from '../auth/session';
import { useSession } from '../auth/useSession';
import { NAV_ITEMS, selectNavKey } from '../config';

/** Left navigation + top bar shell shared by every authenticated route. */
export function AppShell() {
  const location = useLocation();
  const navigate = useNavigate();
  const session = useSession();

  const handleLogout = (): void => {
    // Local state is cleared even if the DELETE fails; the redirect wins.
    void logout()
      .catch(() => undefined)
      .finally(() => {
        void navigate('/login', { replace: true });
      });
  };

  return (
    <div className="app-shell">
      <aside className="app-shell__sider">
        <div className="app-shell__brand">Probe Console</div>
        <Menu mode="vertical" selectedKeys={[selectNavKey(location.pathname)]}>
          {NAV_ITEMS.map((item) => (
            <Menu.Item key={item.key}>
              <NavLink to={item.path}>{item.label}</NavLink>
            </Menu.Item>
          ))}
        </Menu>
      </aside>
      <div className="app-shell__main">
        <header className="app-shell__header">
          <Typography.Text bold>探针控制台</Typography.Text>
          <div className="app-shell__identity">
            <span data-testid="principal-name">{session.principal?.display_name ?? '未知'}</span>
            <span className="app-shell__role" data-testid="principal-role">
              {session.principal?.role ?? ''}
            </span>
            <Button size="small" onClick={handleLogout}>
              退出登录
            </Button>
          </div>
        </header>
        <main className="app-shell__content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
