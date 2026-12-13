import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StyleProvider } from '@ant-design/cssinjs';
import { ConfigProvider } from 'antd';
import { BrowserRouter } from 'react-router';
import 'antd/dist/antd.css';
import './styles.css';
import { App } from './App';
import { ANTD_CSS_VAR_KEY, ROUTER_BASENAME } from './config';

// antd's zeroRuntime mode still registers the component CSS-variable blocks at
// runtime (ant-design/ant-design#60024). Their values are already baked into
// the imported antd.css, so send that duplicate cache to a detached container:
// the document keeps exactly one static stylesheet and strict CSP stays clean.
const styleContainer = document.createElement('div');
styleContainer.setAttribute('data-antd-runtime-cache', 'detached');

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 0,
      gcTime: 60_000,
    },
  },
});

const container = document.getElementById('root');
if (container === null) {
  throw new Error('root container is missing');
}

createRoot(container).render(
  <StrictMode>
    <StyleProvider container={styleContainer}>
      <ConfigProvider theme={{ zeroRuntime: true, cssVar: { key: ANTD_CSS_VAR_KEY } }}>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter basename={ROUTER_BASENAME}>
            <App />
          </BrowserRouter>
        </QueryClientProvider>
      </ConfigProvider>
    </StyleProvider>
  </StrictMode>,
);
