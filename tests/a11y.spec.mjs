// The fleet accessibility sweep (`defineA11ySuite` from @meddleware/frontend-config) over the pages of the login theme that need no registered key: every state in every
// colour mode and season at WCAG 2.2 AA and AAA, then at 320 CSS pixels, at 200 % text, in forced colours and with reduced motion, and a keyboard pass (audit F5, FU-0265).
// The pages that need a key (registration, the signed-in confirmation) are covered by theme-check.mjs, which drives a virtual security key in Chromium.
// Environment: KC (Keycloak's public base URL as the browser sees it, set by tests/theme.sh).
import { defineA11ySuite } from '@meddleware/frontend-config/a11y'

const KC = process.env.KC
if (!KC) throw new Error('KC is not set: run this through tests/theme.sh')

// Any application's sign-in will do: the test client `enrol` (PKCE S256). The `bootstrap` client reaches the one-time-password page.
const SIGN_IN = `${KC}/realms/meddleware/protocol/openid-connect/auth?client_id=enrol&response_type=code&scope=openid&redirect_uri=${encodeURIComponent(`${KC}/enrolled`)}&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256`
const BOOT = SIGN_IN.replace('client_id=enrol', 'client_id=bootstrap')

/**
 * Make the browser's key prompt fail the way a person's refusal or a browser without keys does, before any page script runs.
 * @param {import('@playwright/test').Page} page - the page to configure
 * @param {string} name - the DOMException name the prompt rejects with
 */
async function refuseKey(page, name) {
  await page.addInitScript((n) => {
    // The theme's script calls navigator.credentials.get; a rejection with this name is what the browser reports for that case.
    Object.defineProperty(navigator, 'credentials', { value: { get: () => Promise.reject(new DOMException('refused for the test', n)), create: () => Promise.reject(new DOMException('refused for the test', n)) }, configurable: true })
  }, name)
}

defineA11ySuite(
  {
    // The first page when the person cancels or the prompt times out: no username is asked, the page says the key was not used (a status region) and its button tries again.
    // The browser's reply is fixed here so every engine settles in the same state (a headless browser with no authenticator answers differently from one engine to the next).
    'key page (prompt cancelled)': async (page) => {
      await refuseKey(page, 'NotAllowedError')
      await page.goto(SIGN_IN)
      await page.waitForFunction(() => document.getElementById('kc-webauthn-status')?.textContent?.includes('not used'), null, { timeout: 20_000 })
    },
    // The first page when the browser cannot use a key at all: the server's own error page, with a button that asks again.
    'key page (passkey error)': async (page) => {
      await refuseKey(page, 'NotSupportedError')
      await page.goto(SIGN_IN)
      await page.getByRole('button', { name: 'Try again' }).waitFor({ timeout: 20_000 })
    },
    // The one-time-password page (first enrolment, break-glass).
    'one-time-password page': async (page) => {
      await page.goto(BOOT)
      await page.waitForSelector('#password')
    },
    // The same page after a wrong username and password: one generic message, the form still usable.
    'wrong credentials': async (page) => {
      await page.goto(BOOT)
      await page.fill('#username', 'nobody-here')
      await page.fill('#password', 'not-the-password')
      await page.click('#kc-login')
      await page.waitForSelector('#password')
      await page.waitForSelector('[role="alert"], .pf-m-danger, #input-error, #kc-error-message, .kc-feedback-text')
    },
    // The generic error page (an unknown client). A page with nothing to operate has no keyboard stop to check.
    'error page': async (page) => {
      await page.goto(`${KC}/realms/meddleware/protocol/openid-connect/auth?client_id=does-not-exist&response_type=code&redirect_uri=https%3A%2F%2Fexample.test%2F`)
      await page.waitForSelector('#kc-error-message')
    },
  },
  // AAA findings are reported, not gating, until the theme clears them; the AA checks gate.
  { aaa: 'report' },
)
