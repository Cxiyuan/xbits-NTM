import { defineConfig, type Plugin } from 'vitest/config';
import react from '@vitejs/plugin-react';

/**
 * Documentation links baked into third-party error messages are the only
 * external addresses the bundle would otherwise contain. An offline probe
 * appliance must not ship external addresses, so their scheme+origin is
 * stripped while the rest of the message stays readable. `check:scan` fails if
 * a new external address appears, forcing this list to be revisited.
 */
const DOCUMENTATION_ORIGINS = [
  'https://react.dev/errors/',
  'https://reactrouter.com/en/main/routers/picking-a-router',
  'https://github.com/ungap/url-search-params',
] as const;

function stripExternalDocumentationOrigins(): Plugin {
  return {
    name: 'xbits-strip-external-documentation-origins',
    enforce: 'post',
    renderChunk(code) {
      let next = code;
      for (const origin of DOCUMENTATION_ORIGINS) {
        next = next.split(origin).join(origin.replace('https://', ''));
      }
      return next === code ? null : { code: next, map: null };
    },
  };
}

// The capture gateway serves these assets under /ui/ via go:embed, so every
// generated URL must be rooted at the same prefix.
export default defineConfig({
  base: '/ui/',
  plugins: [react(), stripExternalDocumentationOrigins()],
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
