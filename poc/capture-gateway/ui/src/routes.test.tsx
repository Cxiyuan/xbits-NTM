import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { sessionStore } from './auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from './test-utils/renderApp';

const ROUTES: ReadonlyArray<readonly [string, string]> = [
  ['/', '总览'],
  ['/capture', '采集'],
  ['/filters', '过滤器'],
  ['/recordings', '临时录制'],
  ['/feeds', '引擎与 Feed'],
  ['/metrics', '指标诊断'],
  ['/logs', '诊断日志'],
  ['/settings', '系统设置'],
];

function authenticate(): void {
  sessionStore.setSession(SESSION_TEST_DOUBLE);
}

function emptyJsonResponse(): Response {
  return new Response('{}', {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe('App routing', () => {
  beforeEach(() => {
    sessionStore.clear();
    // Every page reads frozen-contract endpoints. An empty object is enough
    // for the route shell tests and never becomes sample data. Return a fresh
    // Response per request because a body can only be read once.
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(() => Promise.resolve(emptyJsonResponse())),
    );
  });

  afterEach(() => {
    sessionStore.clear();
    vi.unstubAllGlobals();
  });

  it.each(ROUTES)('renders the %s page shell', (path, title) => {
    authenticate();
    renderApp(path);

    expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
    expect(screen.getByTestId('shell-page-title')).toHaveTextContent(title);
    expect(screen.queryByText('数据接入待 fixture')).not.toBeInTheDocument();
    expect(screen.queryByText(/：.*列表。$/)).not.toBeInTheDocument();
    const pageHeader = screen.getByTestId('page-layout').querySelector('.page-header');
    expect(pageHeader?.children).toHaveLength(1);
    expect(pageHeader).not.toHaveTextContent(/。$/);
  });

  it('renders the layout shell with navigation and the principal', () => {
    authenticate();
    renderApp('/');

    expect(screen.getByRole('link', { name: '总览' })).toHaveAttribute('href', '/');
    expect(screen.getByRole('link', { name: '过滤器' })).toHaveAttribute('href', '/filters');
    expect(screen.getByRole('link', { name: '临时录制' })).toHaveAttribute('href', '/recordings');
    expect(screen.getByRole('link', { name: '引擎与 Feed' })).toHaveAttribute('href', '/feeds');
    expect(screen.getByRole('link', { name: '指标诊断' })).toHaveAttribute('href', '/metrics');
    expect(screen.getByRole('link', { name: '诊断日志' })).toHaveAttribute('href', '/logs');
    expect(screen.getByRole('link', { name: '系统设置' })).toHaveAttribute('href', '/settings');
    expect(screen.getByText('探针控制台')).toBeVisible();
    for (const group of ['运行', '采集', '录制与引擎', '诊断', '系统']) {
      expect(
        screen.getByText(group, { selector: '.arco-menu-group-title span' }),
      ).toBeVisible();
    }
    expect(screen.getByTestId('principal-name')).toHaveTextContent('Operator One');
    expect(screen.getByTestId('principal-role')).toHaveTextContent('operator');
  });

  it('renders an explicit unavailable state instead of sample numbers', async () => {
    authenticate();
    renderApp('/capture');

    expect(screen.queryByRole('button', { name: /录制|应用|重启|下载/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/\d+%/)).not.toBeInTheDocument();
    expect((await screen.findAllByTestId('capability-unavailable')).length).toBeGreaterThan(0);
  });

  it('redirects anonymous visitors to /ui/login with return_to', () => {
    const { router } = renderApp('/metrics');

    expect(router.state.location.pathname).toBe('/login');
    expect(router.state.location.search).toBe('?return_to=%2Fui%2Fmetrics');
    expect(screen.getByRole('heading', { name: '登录探针控制台' })).toBeInTheDocument();
  });

  it('renders the login route', () => {
    renderApp('/login');

    expect(screen.getByLabelText('用户名')).toBeInTheDocument();
    expect(screen.getByLabelText('密码')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /登\s*录/ })).toBeInTheDocument();
  });

  it('renders a not-found page for unknown routes', () => {
    renderApp('/nope');

    expect(screen.getByRole('heading', { name: '页面不存在' })).toBeInTheDocument();
  });
});
