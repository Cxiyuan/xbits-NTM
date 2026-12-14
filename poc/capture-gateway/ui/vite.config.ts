import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// The capture gateway serves these assets under /ui/ via go:embed, so every
// generated URL must be rooted at the same prefix.
export default defineConfig({
  base: '/ui/',
  plugins: [react()],
  resolve: {
    alias: {
      // Arco Drawer imports react-focus-lock at module scope even when
      // `focusLock` is disabled. The package embeds a documentation URL in a
      // console diagnostic that the offline bundle scan rejects; all app
      // wrappers pass `focusLock={false}`, and the shim fails if rendered.
      'react-focus-lock': fileURLToPath(
        new URL('./src/shims/reactFocusLock.tsx', import.meta.url),
      ),
    },
  },
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2022',
    emptyOutDir: true,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./vitest.setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    restoreMocks: true,
  },
});
