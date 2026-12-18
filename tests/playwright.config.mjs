// Playwright configuration for the accessibility sweep of the login theme (tests/a11y.spec.mjs), run by tests/theme.sh against the throw-away Keycloak it starts.
// No web server is started here: theme.sh owns Keycloak. The browsers are the fleet's five projects in CI (Chromium, Firefox, WebKit, a Pixel 7 and an iPhone 14
// viewport) and Chromium alone locally; E2E_BROWSERS=all|chromium overrides, as in @meddleware/frontend-config's definePlaywrightConfig.
import { defineConfig, devices } from '@playwright/test'

// Every browser in CI, one locally (fast), unless told otherwise.
const all = (process.env.E2E_BROWSERS ?? (process.env.CI ? 'all' : 'chromium')) === 'all'

export default defineConfig({
  testDir: '.',
  testMatch: 'a11y.spec.mjs',
  // The pages are small, but WebKit animates every scroll of the keyboard walk, so each test gets a generous limit.
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  // The realm's strict Content-Security-Policy refuses the inline style the shared suite adds to enlarge the text; the policy itself is checked by theme-check.mjs, so it is bypassed here.
  use: { bypassCSP: true },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
    ...(all
      ? [
          { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
          { name: 'webkit', use: { ...devices['Desktop Safari'] } },
          { name: 'mobile-chrome', use: { ...devices['Pixel 7'] } },
          { name: 'mobile-safari', use: { ...devices['iPhone 14'] } },
        ]
      : []),
  ],
})
