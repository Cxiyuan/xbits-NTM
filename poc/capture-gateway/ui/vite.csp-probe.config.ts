import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Test-only entry for the strict-CSP overlay probe. It shares the production
// provider stack and AntD stylesheet but is emitted to dist-csp/, so the
// packaged dist/ artifact never contains test scaffolding.
export default defineConfig({
  root: 'src/csp-probe',
  base: '/ui/',
  plugins: [react()],
  build: {
    outDir: '../../dist-csp',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2022',
  },
});
