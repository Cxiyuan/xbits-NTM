import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// The capture gateway serves these assets under /ui/ via go:embed, so every
// generated URL must be rooted at the same prefix.
export default defineConfig({
  base: '/ui/',
  plugins: [react()],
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
