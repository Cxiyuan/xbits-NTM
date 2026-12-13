import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { sessionStore } from './auth/session';
import { SESSION_TEST_DOUBLE, renderApp } from './test-utils/renderApp';

const ROUTES: ReadonlyArray<readonly [string, string]> = [
  ['/', '总览'],
  ['/capture', '采集'],
  ['/filters', '过滤器'],
  ['/recordings', '录制'],
  ['/feeds', 'Feeds'],
  ['/metrics', '指标'],
];

function authenticate(): void {
  sessionStore.setSession(SESSION_TEST_DOUBLE);
}

describe('App routing', () => {
  beforeEach(() => {
    sessionStore.clear();
  });

  afterEach(() => {
    sessionStore.clear();
  });

  it.each(ROUTES)('renders the %s placeholder without data', (path, title) => {
    authenticate();
    renderApp(path);

    expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
    expect(screen.getByText('数据接入待 fixture')).toBeInTheDocument();
  });

  it('renders the layout shell with navigation and the principal', () => {
    authenticate();
    renderApp('/');

    expect(screen.getByRole('link', { name: '总览' })).toHaveAttribute('href', '/');
    expect(screen.getByRole('link', { name: '过滤器' })).toHaveAttribute('href', '/filters');
    expect(screen.getByTestId('principal-name')).toHaveTextContent('Operator One');
    expect(screen.getByTestId('principal-role')).toHaveTextContent('operator');
  });

  it('shows no fake action buttons or sample numbers', () => {
    authenticate();
    renderApp('/capture');

    expect(screen.queryByRole('button', { name: /录制|应用|重启|下载/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/\d+%/)).not.toBeInTheDocument();
  });

  it('redirects anonymous visitors to /ui/login with return_to', () => {
    const { router } = renderApp('/metrics');

    expect(router.state.location.pathname).toBe('/login');
    expect(router.state.location.search).toBe('?return_to=%2Fui%2Fmetrics');
    expect(screen.getByRole('heading', { name: '登录探针控制台' })).toBeInTheDocument();
  });

  it('renders the login route', () => {
    renderApp('/login');

    expect(screen.getByLabelText('访问令牌')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /登\s*录/ })).toBeInTheDocument();
  });

  it('renders a not-found page for unknown routes', () => {
    renderApp('/nope');

    expect(screen.getByRole('heading', { name: '页面不存在' })).toBeInTheDocument();
  });
});
