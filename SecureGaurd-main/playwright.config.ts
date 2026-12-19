import { defineConfig } from '@playwright/test';

// Core-journey browser test against the REAL stack: Vite dev server
// (proxies /api to the backend) + real backend + disposable Postgres
// seeded by backend/tests/journeySeed.js. CI job `browser-journey`
// provides TEST_DATABASE_URL; locally the same env must be set.
const appDbUrl = (() => {
  const u = new URL(process.env.TEST_DATABASE_URL || 'postgresql://postgres:postgres@localhost:5432/secureguard_test');
  u.username = 'sg_app_test';
  u.password = ['sg', 'app', 'test', 'pw'].join('-');
  return u.toString();
})();

export default defineConfig({
  testDir: './e2e',
  timeout: 180_000,
  retries: 0,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:5173',
    trace: 'retain-on-failure',
  },
  webServer: [
    {
      command: 'node server.js',
      cwd: './backend',
      url: 'http://127.0.0.1:5000/health',
      reuseExistingServer: false,
      timeout: 60_000,
      env: {
        ...process.env,
        PORT: '5000',
        DATABASE_URL: appDbUrl,
        JWT_SECRET: process.env.JWT_SECRET || 'ci-test-jwt-secret',
        JWT_REFRESH_SECRET: process.env.JWT_REFRESH_SECRET || 'ci-test-jwt-refresh-secret',
        ENCRYPTION_KEY: 'a'.repeat(64),
        FP_CLASSIFIER_URL: 'http://127.0.0.1:9',
        SCAN_LOCAL_BASE: process.env.SCAN_LOCAL_BASE || '/tmp/sg-fixture',
        NODE_ENV: 'test',
      },
    },
    {
      command: 'npx vite --host 127.0.0.1 --port 5173',
      url: 'http://127.0.0.1:5173',
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
