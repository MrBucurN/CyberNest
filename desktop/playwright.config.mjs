import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './visual-tests',
  testMatch: '*.spec.mjs',
  timeout: 90000,
  outputDir: './test-results',
  reporter: 'list',
  use: { channel: 'msedge', headless: true, baseURL: 'http://127.0.0.1:1421' },
  webServer: {
    command: 'pnpm dev --mode visual --port 1421',
    url: 'http://127.0.0.1:1421/visual.html',
    reuseExistingServer: false,
    timeout: 60000,
  },
});
