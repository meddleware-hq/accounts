# accounts

The Meddleware identity provider, as an image and a realm as code: upstream [Keycloak](https://www.keycloak.org) with its build-time options baked in, and the script that gives
it the platform's realm. It is the provider behind [Meddleware](https://meddleware.co.uk)'s sign-in for operators (the content hub, the Link in Bio console, Grafana, the container
registry) and for machines (the access-gate Worker). Services do not talk to Keycloak in a Keycloak-specific way: they follow the platform's
[identity contract](https://github.com/meddleware-hq/identity-contract), so another provider that passes its conformance suite can replace this one.

## What is here

| Path | What it is |
| --- | --- |
| `Dockerfile` | Upstream Keycloak pinned by digest, then `kc.sh build --db=postgres --health-enabled --metrics-enabled`. The result starts with `start --optimized` on a **read-only root filesystem**. |
| `realm/apply.py` | Realm as code through Keycloak's admin REST API (idempotent): the realm (with an explicit, read-back baseline: no registration or password reset, brute-force protection, set session and token lifetimes, no password grant on the built-in clients), `--dry-run` (reads only; prints every difference from what a run would make and exits 1 on any), the sign-in flows rebuilt behind a deny-everything holding flow (`maintenance`) so a failed run leaves sign-in refused, the passkey-only browser flow, the clients in `realm/clients/*.json`, and the operator (`--operator`, `--finish`). Identity providers only when asked for: `--enable-idp NAME` and `--disable-idp NAME`. |
| `realm/identity-providers/` | One Keycloak identity-provider representation per file, `${NAME}` substituted from the environment like a client file. Today `wallet.json`, the wallet provider ([`wallet-oidc`](https://github.com/meddleware-hq/wallet-oidc)); every setting and why is in [its README](realm/identity-providers/README.md). |
| `realm/clients/` | One Keycloak client representation per file (`"@<flow alias>"` in `authenticationFlowBindingOverrides` is resolved to the flow's id); `${NAME}` is replaced from the environment so secrets and public keys never sit in git. Today: the three registry identities (`registry-ci-push`, `registry-node-pull`, `registry-browser`: service accounts with a client secret, because `docker login` can only send a user name and a password; their tokens live 60 s and are never used, the token service only checks that the grant succeeds). `grafana` (stage 5) and the two operator consoles `content-hub-console` and `link-in-bio-console` (stage 6: confidential, code flow with PKCE, `acr` `phr`, back-channel logout to the console inside the cluster) are there too, and `relay-worker` (stage 7: the access-gate Worker's machine client, `private_key_jwt` with DPoP-bound tokens for the `relay:upload` scope in `realm/scopes/`; `bootstrap` is the operator's first-sign-in client). |
| `theme/meddleware/login/` | The login theme: page templates (username, password, key sign-in, key registration, errors, sign-out), `css/login.css` on `css/tokens.css` (vendored from `@meddleware/design-tokens`), `js/webauthn.js`, `js/theme-init.js`. |
| `tests/theme.sh` | Run `npm ci` in `tests/` first (`tests/package.json` pins Playwright, axe and the fleet configuration); it runs in CI and so in the release gate, and after the key-driven check it runs the fleet accessibility sweep (`tests/a11y.spec.mjs`; every fleet browser in CI, Chromium locally unless `E2E_BROWSERS=all`; `SWEEP_ONLY=1` runs only the sweep). Builds the image, applies the realm, and walks every sign-in page in a browser (virtual key): axe, Content-Security-Policy, storage, cookies, and the wallet link (absent, present once the provider is enabled, absent again); screenshots to `$OUT/shots`. |
| `tests/lint-clients.py`, `tests/lint-clients-test.sh` | The real client and scope files against the platform's policy (no implicit or direct grants, PKCE S256, exact https redirects, a passkey for people, DPoP and a signed key for the Worker), and the lint's own refusals; no Keycloak needed, run in CI. |
| `tests/smoke.sh` | Builds the image, starts it against a throw-away PostgreSQL, applies the realm twice, checks discovery, the flow, the realm baseline, the holding flow, `--dry-run` drift reporting, a client, the operator state and the opt-in identity-provider step. |
| `tests/baseline-test.py` | The realm baseline and the drift report against an in-memory fake of the admin API: each drifted setting is named, a dry run writes nothing. No Keycloak needed. |

## How sign-in works

- **Passkey only.** Operators sign in with a security key that verifies the user (WebAuthn passwordless, user verification required, a resident credential). There is no password and no email step.
  A successful sign-in has `acr` = `phr` (LoA 2), which is what the consoles require.
- **Enrolment and break-glass are one path, through its own client.** WebAuthn cannot enrol the first key, so a user with the attribute `bootstrap=true` signs in with a one-time password and then registers a key. That page is reached only
  through the client `bootstrap` (a flow-binding override to the flow `one-time-password`): `realm/apply.py --operator NAME` prints the link and the password (once), and a wrong username and a wrong password give the same message. After
  enrolment, `realm/apply.py --finish NAME` deletes the password and the marker; `realm/apply.py --sign-ins DAYS` counts the recent sign-ins, failures and sign-outs per day and client (the realm keeps login events for 30 days); a user without the marker is refused on that page even with a password. If the key is lost, `--operator NAME` deletes the lost credentials and arms the path again.
  An extra key for someone who already has one: `realm/apply.py --add-key NAME`, then they sign in at any application with the key they have. Keycloak's own account console is **disabled** (it cannot run under the strict policy below).
- **No username, and nothing to click.** The sign-in page is the key page: it opens the browser's key prompt by itself and the key (a resident credential) says who is signing in. So there is no username to be told is wrong (OWASP: a valid and an invalid credential look alike). If the browser needs a click first (Safari) or the prompt is cancelled, the page says so in a live region and the button tries again (no error page).
- **A colour-scheme switch** (System, Light, Dark; native radio buttons in the footer). System, the default, follows the device. A choice lasts for the tab (`sessionStorage`, key `mw-color-mode`, written only when Light or Dark is picked) so it survives the pages of one sign-in; nothing is stored for a person who never uses it (storage ledger B15).
- **A strict Content-Security-Policy and a login theme.** `theme/meddleware/login` (templates, one stylesheet on the platform's design tokens, two small scripts, no font, no image, no inline script or style) is the realm's login theme;
  the realm sends `default-src 'none'; script-src 'self'; style-src 'self'; ...`. `tests/theme.sh` walks every page with a virtual key: axe (light and dark), no policy violation, nothing stored.
- **A wallet is another way in, and a lower one (opt in).** When the realm has the identity provider `wallet` enabled (`realm/apply.py --enable-idp wallet`), the key page also shows one plain link, "Sign in with your wallet". It goes to the wallet provider,
  where the person signs a short message; Keycloak creates (or finds) a user named `w-` plus the provider's opaque identifier, with no email, no password and no address. Such a sign-in has `acr` `1`, **never** `phr`: Keycloak does not refuse it, so every
  application must check `acr` (the consoles do) and authorise by role or membership. An existing user is never linked automatically; an administrator links a wallet to a person. `--disable-idp wallet` switches it off and keeps every link. The
  whole flow, including the acr rule, is proved by `integrations/wallet-brokering` in the Meddleware workspace. See [`realm/identity-providers/README.md`](realm/identity-providers/README.md).
- **Machines** use a client with `private_key_jwt` (ES256) and DPoP-bound RFC 9068 access tokens; see the contract.

The full results of the spike that settled these choices are in the Meddleware workspace repository (ADR-0016, "Spike results").

## Run it

```bash
docker build -t accounts .
docker run --read-only --cap-drop ALL --tmpfs /tmp --tmpfs /opt/keycloak/data:rw,mode=1777 \
  -e KC_DB=postgres -e KC_DB_URL=jdbc:postgresql://HOST:5432/keycloak -e KC_DB_USERNAME=... -e KC_DB_PASSWORD=... \
  -e KC_HTTP_ENABLED=true -e KC_HOSTNAME=https://accounts.example.org -e KC_PROXY_HEADERS=xforwarded \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=... accounts
KC_URL=https://accounts.example.org KC_ADMIN=admin KC_ADMIN_PW=... python3 realm/apply.py --operator me
```

Use `sslmode=verify-full` (and `sslrootcert`) in the database URL for any database that is not on the same host. Port 9000 is the management port (`/health/ready`, `/metrics`): keep it off the
public Ingress.

## Configuration

| Variable | Used by | Meaning |
| --- | --- | --- |
| `KC_*` | the image | Keycloak's runtime options (database, hostname, proxy headers, bootstrap admin). Build-time options are fixed in the `Dockerfile`. |
| `KC_URL`, `KC_ADMIN`, `KC_ADMIN_PW`, `REALM`, `CLIENTS_DIR` | `realm/apply.py` | The server, an admin of the master realm, the realm name (default `meddleware`) and where client files are read. |
| `KC_CLIENT_ID`, `KC_CLIENT_SECRET` | `realm/apply.py` | Used instead of `KC_ADMIN` and `KC_ADMIN_PW` when set: a confidential client of the realm itself. A scheduled drift check runs with one whose service account can only view. |
| `SCOPES_DIR` | `realm/apply.py` | Where the client scopes are read: one file per scope (default `realm/scopes/`; tests point it elsewhere). |
| `KC_PUBLIC_URL` | `realm/apply.py` | The realm's public address (default `https://accounts.meddleware.co.uk`), used for the headers and the page policy the script sets. |
| `CSP_MODE` | `realm/apply.py` | `report-only` sends the strict page policy as a report-only header while it is being tried, leaving the old header in force; unset enforces it. |
| `IDPS_DIR`, `WALLET_OIDC_ISSUER`, `WALLET_OIDC_INTERNAL_BASE`, `WALLET_OIDC_CLIENT_SECRET` | `realm/apply.py --enable-idp wallet` | Where identity-provider files are read (default `realm/identity-providers`) and the three values `wallet.json` names: the provider's public origin, the address Keycloak calls inside the cluster, and the client secret. A plain run and `--disable-idp` need none of them. |

## Troubleshooting

- **`Read-only file system` at start:** the image was not built with `kc.sh build` (use this `Dockerfile`), or `/tmp` and `/opt/keycloak/data` are not writable volumes.
- **`apply.py: ... needs the environment variable X`:** a client file references `${X}`; export it (a missing variable stops the run on purpose).
- **`--enable-idp wallet` fails with `requires secure connections`:** the provider's internal address is plain `http` and its host does not resolve (to a private address) from Keycloak. Start the provider's Service first, or use the address the Service has.
- **A wallet sign-in ends with "User with username ... already exists":** a user named `w-<sub>` exists without a federated link (an administrator removed it). Nothing was linked: that is the design. Restore the link through the admin API (`POST /users/{id}/federated-identity/wallet`), or delete the user.
- **The wallet link is not on the key page:** the provider is not enabled, or its `hideOnLogin` is `true`. `python3 realm/apply.py --enable-idp wallet`.
- **The operator cannot sign in with the key:** the sign-in is usernameless, so the key must hold a resident (discoverable) credential for this realm (the realm requires that when a key is registered). If the key page says the key was not used, try again; if it keeps failing, the credential may be missing or not discoverable: run `--operator NAME` (it deletes the old credentials) and enrol again through the printed link.

## Licence

[0BSD](LICENSE). Keycloak itself is Apache-2.0 and is not modified.
