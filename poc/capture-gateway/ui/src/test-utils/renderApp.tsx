import { render } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ConfigProvider } from 'antd';
import { RouterProvider, createMemoryRouter } from 'react-router';
import { appRoutes } from '../routes';
import { ANTD_CSS_VAR_KEY } from '../config';
import type { UiSessionPayload } from '../auth/sessionStore';

/** Test double for the UiSession payload the gateway returns on login. */
export const SESSION_TEST_DOUBLE: UiSessionPayload = {
  csrf_token: 'csrf-test-token-value-0123456789abcdef',
  principal: { id: 'operator-1', display_name: 'Operator One', role: 'operator' },
  idle_expires_at: '2026-12-13T18:30:00Z',
  absolute_expires_at: '2026-12-13T22:00:00Z',
};

export function renderApp(initialEntry: string) {
  const router = createMemoryRouter(appRoutes, { initialEntries: [initialEntry] });
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const view = render(
    <ConfigProvider theme={{ zeroRuntime: true, cssVar: { key: ANTD_CSS_VAR_KEY } }}>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </ConfigProvider>,
  );
  return { router, queryClient, ...view };
}
