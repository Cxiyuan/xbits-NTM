import { Button, Layout, Menu, Typography } from 'antd';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { logout } from '../auth/session';
import { useSession } from '../auth/useSession';
import { NAV_ITEMS, selectNavKey } from '../config';

const { Header, Sider, Content } = Layout;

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
    <Layout className="app-shell">
      <Sider width={216} theme="light" className="app-shell__sider">
        <div className="app-shell__brand">Probe Console</div>
        <Menu
          mode="inline"
          selectedKeys={[selectNavKey(location.pathname)]}
          items={NAV_ITEMS.map((item) => ({
            key: item.key,
            label: <NavLink to={item.path}>{item.label}</NavLink>,
          }))}
        />
      </Sider>
      <Layout>
        <Header className="app-shell__header">
          <Typography.Text strong>探针控制台</Typography.Text>
          <div className="app-shell__identity">
            <span data-testid="principal-name">{session.principal?.display_name ?? '未知'}</span>
            <span className="app-shell__role" data-testid="principal-role">
              {session.principal?.role ?? ''}
            </span>
            <Button size="small" onClick={handleLogout}>
              退出登录
            </Button>
          </div>
        </Header>
        <Content className="app-shell__content">
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  );
}
