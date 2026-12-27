import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  resolve:
    mode === 'visual'
      ? {
          alias: [
            {
              find: './desktop',
              replacement: decodeURIComponent(
                new URL('./tests/visual-desktop.ts', import.meta.url).pathname,
              ).replace(/^\/(?=[A-Za-z]:)/, ''),
            },
          ],
        }
      : undefined,
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: '127.0.0.1',
    watch: { ignored: ['**/artifacts/**', '**/src-tauri/**', '**/.engine-build/**'] },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./tests/setup.ts'],
    include: ['tests/**/*.test.{ts,tsx}'],
  },
}));
