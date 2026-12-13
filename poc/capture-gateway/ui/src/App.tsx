import { useRoutes } from 'react-router';
import { appRoutes } from './routes';

export function App() {
  return useRoutes(appRoutes);
}
