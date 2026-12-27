# Changelog

All notable changes to `accounts` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every release is a
patch bump, breaking changes included.

## [0.0.14] - 2026-12-27

### Added
- `realm/apply.py --remove-rehearsal`: delete the user `rehearsal` after a break-glass rehearsal. The name is fixed in the script, so it cannot delete an operator.

### Fixed
- Key registration: Enter in the name field starts the registration, like the button. It used to send the form without the key's answer, and the page then said the key could not be registered.

### Changed
- `realm/clients/relay-worker.json` holds the Worker's next public key beside the current one, for the key rotation of the 2026-12 rebuild. The next key's `kid` is its RFC 7638 thumbprint.
- `tests/lint-clients.py` refuses a published key set in which two keys share a `kid`, a key has none, or a private key is present.
- README: the read-only client `realm/apply.py` can sign in with (`KC_CLIENT_ID`, `KC_CLIENT_SECRET`) is documented.

## [0.0.13] - 2026-12-25

### Changed
- `docs/audit/accounts-audit.md`: finding F10 resolved. Ory is gone from the platform, and the logout egress rule names the console pods. No change to the image or the realm.
- This changelog: the registry clients entry (ADR-0016 stage 4) sat under a stray heading at the end; it is part of 0.0.3, where it was released.

## [0.0.12] - 2026-12-24

### Changed

- Base image: Keycloak 26.8.4 (pinned by digest), whose glibc, nss/nspr and sqlite-libs fix the HIGH advisories that failed the scan of the 26.8.3 base on 2026-12-24; a scan with no ignore list is clean.
- CI: the green-CI read is pinned to the web-foundation commit that refuses a tag on a commit that is not on main, even when the CI fallback would pass (workspace FU-0361).
- `.trivyignore` is empty again: the Keycloak 26.8.3 base carries the fixed glibc and no longer matches the Guava advisory, so the two reviewed exceptions (CVE-2026-136270 until 2026-12-26 and CVE-2026-102554 until 2027-01-27) are removed. A scan of the built image with no ignore list found no fixable critical or high finding (2026-12-21).
- CI: a release reads the green CI result instead of running CI again; the private-registry mirror job is removed (the private registry is filled on the node).
- Dependencies: an override gives postcss-html (stylelint's HTML/Vue syntax, development only) htmlparser2 ^12, so domutils is 4.1.2 and the high advisories of 2026-12-24 no longer fail the audit.

## [0.0.11] - 2026-12-19

### Changed

- Published from the GitHub organisation `meddleware-hq`: the repository moved, so the release signature, provenance and registry namespace follow. No code change.

### Added
- A scheduled drift check of the live realm (FU-0277). `realm/apply.py --dry-run` now reports clients and scopes as well as settings: a missing or disabled client, a changed grant, redirect, attribute or mapper audience, a lost default scope or mapper, a missing scope (it printed `create` for a missing client and still exited 0). It names what differs and never prints a value. A dry run needs no value for a `${NAME}` secret placeholder.
- A read-only way to run it: `KC_CLIENT_ID` and `KC_CLIENT_SECRET` sign in as a client of the realm by client credentials (no admin password) and permit nothing but `--dry-run`. `realm/clients/realm-drift.json` is that client: a service account with `view-realm`, `view-clients` and `view-events` only, and the `kc-admin-api` scope that Keycloak 26.8 requires on every admin API token (a token without it answers 401). The new client-file key `serviceAccountClientRoles` gives a service account client roles.
- Tests: `tests/baseline-test.py` covers each kind of client and scope drift, the placeholder and the read-only restrictions offline; `tests/smoke.sh` creates the client in a real Keycloak and proves the read-only dry run reads everything, reports a drifted setting and a deleted client, and refuses a real run.

## [0.0.10] - 2026-12-12

### Added
- The fleet accessibility sweep (`defineA11ySuite` from `@meddleware/frontend-config`) runs over the login theme's pages that need no registered key (the key page when the prompt is cancelled and when it errors, the one-time-password page, wrong credentials, the error page): WCAG 2.2 AA and AAA in light and dark and every season, 320 px reflow, 200 % text, forced colours, reduced motion, and a keyboard pass, in Chromium, Firefox, WebKit and a phone viewport in each engine (400 checks). It is part of `tests/theme.sh` and so of the `theme` CI job and the release gate (audit F5, FU-0265). `SWEEP_ONLY=1 tests/theme.sh` reruns only the sweep.

### Fixed
- The colour-scheme switch sits inside the page's footer landmark, so no page content is outside a landmark (the sweep's `region` finding: it was a fieldset between `main` and `footer`).
- The theme test reaches Keycloak at `localhost` on the published port instead of a host name mapped by Chromium alone, so every browser engine can run it.

## [0.0.9] - 2026-12-12

### Added
- The realm baseline (`BASELINE` in `realm/apply.py`) is explicit and read back after every apply: registration, password reset and "remember me" off, brute-force protection on (five failures, back-off up to 15 minutes, no permanent lock-out), SSO session idle 30 minutes and maximum 10 hours, access token 5 minutes, authorisation code 1 minute. The built-in `admin-cli` and `security-admin-console` clients no longer allow the password grant (audit F2, FU-0264).
- `tests/baseline-test.py` (offline, in CI) proves each drifted setting is named and a dry run writes nothing; `smoke.sh` checks the baseline, the holding flow and `--dry-run` against a real Keycloak (audit F2, F3).
- `tests/lint-clients.py` and its refusal test run in CI: every real client and scope file is checked against the platform's policy without a Keycloak (audit F4, FU-0265).
- `tests/theme.sh` runs in CI as the `theme` job, so the release gate runs it too; its tooling is pinned in `tests/package.json` and `tests/package-lock.json` and updated by Dependabot (audit F5, FU-0265).

### Changed
- `--dry-run` is a dry run: it reads only, prints `drift: ...` lines for the realm settings, security headers, flows, events, roles, built-in clients and account console, then what each client, scope and provider file would do, and exits 1 when anything differs (audit F3, FU-0264).
- The flow rebuild is fail-closed: the realm is bound to a `maintenance` flow that only denies while the sign-in flows are deleted and rebuilt, and the end state is read back. A run that stops half-way leaves every sign-in refused instead of bound to Keycloak's built-in username and password flow (audit F3).
- Documentation drift corrected (the Dockerfile comment, `CLAUDE.md`, the README's client list and its three missing variables) and `SECURITY.md` gains its Security model and Disclosure sections (audit F12, FU-0266).
- `.trivyignore` gains CVE-2026-136270 (glibc `AT_SECURE` in the base image's micro layer; not reachable by a non-root, read-only, no-new-privileges process) until 2026-12-26, accepted by the maintainer on 2026-12-12.
- `themeVersion` is 0.0.9.

## [0.0.8] - 2026-12-11

### Changed
- `themeVersion` is 0.0.8 (the cache-busting query strings change with every release).
- The Keycloak base is upstream's rebuild of 26.8.2 (digest `b12c63c2…`, built 2026-12-07). Its operating-system layer carries the fixed `sqlite-libs`, so the three `.trivyignore` entries for CVE-2026-119373, CVE-2026-119379 and CVE-2026-119586 are removed (the scan passes without them: FU-0227). The Guava exception stays until it expires or Keycloak bundles Guava 33.7.2.

### Fixed
- `tests/live-clients.py remove` (the conformance run's cleanup) deleted the client scope `relay:upload` even when the real realm owned it, which stopped the access-gate Worker's
  token requests (`Invalid scopes: relay:upload`) and so every relay request (HTTP 502) from 2026-12-05 until the realm was applied again on 2026-12-06. The helper now deletes the
  scope only when its own `create` made it. No image change: the helper is a test tool and is not shipped.

## [0.0.7] - 2026-12-05

### Fixed
- The sign-in footer named "Meddleware Limited", which is not the company's name. It now names the trading name, Meddleware, and adds the trading
  disclosure a company's website must show: "Meddleware is a trading name of Meddleware Ltd, registered in England and Wales, company no. 17599393.
  Registered office: 66 Paul Street, London EC2A 4NA." with the contact address, as an `<address>`. The wording is in `messages_en.properties`
  (`noticeOrganisation`, `noticeDisclosure`, `noticeContact`), copied from `@meddleware/design-tokens` `notice.json`.

## [0.0.6] - 2026-12-05

### Security
- `.trivyignore` accepts three HIGH `sqlite-libs` advisories of the Keycloak base image (CVE-2026-119373, CVE-2026-119379, CVE-2026-119586) until 2026-12-27: unreachable here (Keycloak does not load SQLite and the image has no sqlite3 tool), and upstream has no fixed image yet (FU-0227).

### Added
- **Wallet sign-in through the wallet provider (ADR-0016 stage 8, FU-0192), opt in.** `realm/apply.py --enable-idp wallet` creates or updates the identity provider in `realm/identity-providers/wallet.json` (an `oidc` provider for `wallet-oidc`: PKCE `S256`, signature checked against the provider's key set, no userinfo, scope `openid` only so an address is never requested, tokens not stored, email not trusted), its first-login flow `wallet-first-login` (one step: create the user; no review page, email, password or linking by username or email) and its mapper (the username is `w-` plus the provider's opaque `sub`). `${NAME}` is substituted from the environment as in a client file. `--disable-idp wallet` switches it off without deleting it, so the federated links survive. A plain run touches no identity provider, so the realm can be applied while the provider is not deployed. The smoke test checks the step; `integrations/wallet-brokering` in the workspace proves the whole flow.
- **A plain link "Sign in with your wallet" on the key page**, drawn only when an identity provider is enabled and visible (Keycloak's `social.providers`); no script, no style of its own, the strict policy intact. `tests/theme.sh` checks that it is absent with no provider, present (axe in both schemes, no policy violation, nothing stored, no username field) when one is enabled, and absent again after `--disable-idp`.
- **The acr proof.** A person who signed in with a wallet is not treated as phishing-resistant: with `acr_values=phr` requested, with the claim required, and from an existing session, Keycloak never issues `acr` `phr` for a brokered sign-in (the token carries `acr` `1`, or the sign-in ends with an error), while a passkey sign-in still does. Keycloak does not refuse the sign-in, so every relying party keeps checking `acr` (the consoles do, by the identity contract).
- Login events: `apply.py` keeps the realm's sign-ins, failed sign-ins, sign-outs, failed code exchanges and failed client logins for 30 days (no admin events, no successful client logins), and `apply.py --sign-ins DAYS` prints the counts per day and client (counts only: no user, address or session). It gives the operator an audit trail, and the console soak (FU-0225) a count that does not depend on anyone's memory. The smoke test checks both.
- `realm/scopes/*.json` (client scopes) and the machine client `relay-worker` (ADR-0016 stage 7): `private_key_jwt` with ES256, no browser flow, DPoP-bound five-minute `at+jwt` access tokens (RFC 9068, RFC 9449) with the audience mapper for the Walrus relay origin and the scope `relay:upload`. `realm/apply.py` now creates the scopes before the clients and applies a client's `defaultClientScopes` and `protocolMappers` by explicit calls (a client update does not replace them).
- Clients `content-hub-console` and `link-in-bio-console` for the two operator consoles' sign-in (ADR-0016 stage 6): confidential, authorization code with PKCE `S256`, `default.acr.values` `phr`, an exact redirect URI on the console's own host, and a back-channel logout URL inside the cluster. Their secrets come from `${CONTENT_HUB_CONSOLE_SECRET}` and `${LINK_IN_BIO_CONSOLE_SECRET}`.

### Changed
- `themeVersion` is 0.0.6 (the key page changed, so the cache-busting query strings change).

## [0.0.5] - 2026-11-27

### Changed
- **No username on the sign-in page (OWASP: a valid and an invalid credential look alike).** The realm's browser flow is now `passkey-first`: the key page opens the browser's key prompt by itself and the key (a resident credential) says who is signing in, so there is no username to be told is wrong. A first enrolment or break-glass uses the one-time-password page, reached only through the new client `bootstrap` (its own flow, `one-time-password`): one page with username and password, so a wrong username and a wrong password give the same message. `realm/apply.py --operator` prints the link; `realm/apply.py` rebuilds both flows on every run and resolves a client's `authenticationFlowBindingOverrides` written as `@<flow alias>`.
- The theme's stylesheet and script URLs carry `?v=<themeVersion>`: Keycloak's resource paths do not change when a theme changes and its static files are cached for 30 days, so a browser kept the previous release's CSS and JS beside the new templates (the colour switch appeared unstyled and inert). `themeVersion` must equal the newest released version (`tests/smoke.sh` checks).
- The colour-scheme switch is restyled as three pill-shaped choices.

### Removed
- The username page and the separate password page (replaced by the key page and the one-time-password page).

## [0.0.4] - 2026-11-27

### Changed
- Signing in is one press: the key page opens the browser's key prompt by itself as soon as it is shown (the person has just pressed Sign in), and a cancelled prompt, or a browser that needs a click first, is explained in a live region on the page with the button to try again, not sent to the server as an error. The username button reads "Sign in".

### Added
- A colour-scheme switch (System, Light, Dark) in the login pages' footer: native radio buttons; a choice lasts for the tab only (`sessionStorage`, written only when Light or Dark is picked), so a person who never uses it has nothing stored.

## [0.0.3] - 2026-11-27

### Added
- The login theme `meddleware` (`theme/meddleware/login`): every page of the passkey-only sign-in on the platform's design tokens, light and dark by the system setting, with no inline script, style or handler, no font, no image, no storage. The realm sends a strict Content-Security-Policy and uses the theme. `tests/theme.sh` checks every page with axe, for policy violations, storage and cookies.
- `realm/apply.py --add-key NAME`: ask an operator who has a key to register another at their next sign-in.

### Changed
- Keycloak's account console is disabled (it cannot run under the policy); keys are enrolled through the sign-in flow. The key registration page has a real, labelled name field instead of a browser prompt.

### Changed
- The user profile no longer requires first name, last name or email (a user without them was sent to an "update your profile" page at sign-in). `realm/apply.py --grant`, `--set-email` and the `grafana-admin` role; `realm/clients/grafana.json` (stage 5).
- The realm sets `ResidentKey: required` instead of the deprecated `RequireResidentKey`, and `AvoidSameAuthenticatorRegister` (the same physical key cannot be enrolled twice).

### Added
- `realm/clients/registry-{ci-push,node-pull,browser}.json`: the registry's three identities as Keycloak clients (ADR-0016 stage 4). `realm/apply.py --status` prints a user's credential types and bootstrap state.

## [0.0.2] - 2026-11-27

### Added
- `.trivyignore`: one reviewed, expiring exception (Guava CVE-2026-102554 in upstream Keycloak: not reachable, it needs Java deserialization of untrusted bytes), wired into the CI and release scans. `v0.0.1` was never published because that scan failed.

## [0.0.1] - 2026-11-27

### Added
- The image: Keycloak 26.8.2 (pinned by digest) with `kc.sh build --db=postgres --health-enabled --metrics-enabled`, started with `--optimized` on a read-only root filesystem.
- `realm/apply.py`: the realm as code (passkey-only browser flow with the bootstrap path, `acr` `phr`), clients from `realm/clients/*.json`, `--operator` and `--finish`.
- `tests/smoke.sh`, the CI workflow (realm checks, smoke, Trivy) and the release workflow (quay.io and Docker Hub, cosign, SBOM, provenance, private registry mirror).
