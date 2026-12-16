// Must be the first import: Arco's Message/Notification/Modal.confirm call
// `CopyReactDOM.render`, which React 19 removed until the adapter is applied.
import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/dist/css/arco.css';
import './styles.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter } from 'react-router';
import { App } from './App';
import { registerUnauthorizedListener } from './auth/session';
import { ROUTER_BASENAME } from './config';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 0,
      gcTime: 60_000,
    },
  },
});

registerUnauthorizedListener(() => {
  queryClient.clear();
});

const container = document.getElementById('root');
if (container === null) {
  throw new Error('root container is missing');
}

createRoot(container).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      {/* Avoid startTransition suspension of route changes under concurrent query retries. */}
      <BrowserRouter basename={ROUTER_BASENAME} useTransitions={false}>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
