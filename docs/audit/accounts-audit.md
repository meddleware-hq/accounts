# Security Audit — `accounts`

**Classification:** Internal security review (first pass; the external review is informational under ADR-0009, gate G4 is not a launch gate)
**Project:** accounts  (the Meddleware identity provider as an image and a realm as code: upstream Keycloak with `kc.sh build`, the login theme
  `meddleware`, and `realm/apply.py`, which gives a running Keycloak the realm `meddleware`: a passkey-only browser flow, the clients, an opt-in wallet
  identity provider, the operator's enrolment and break-glass)
**Project type:** container image (upstream Keycloak 26.8.2 + a login theme of Freemarker templates, one stylesheet, three small scripts) + a Python
  realm script (standard library only) + realm files (JSON)
**Template:** AUDIT_TEMPLATE.md (2026-11-01) + AUDIT_TEMPLATE_AUTH.md (2026-10-08) + AUDIT_TEMPLATE_IMG.md (2026-10-08) +
  AUDIT_TEMPLATE_CONF.md (2026-11-26) + AUDIT_TEMPLATE_RFC.md (2026-11-19) + AUDIT_TEMPLATE_IOP.md (2026-11-19) +
  AUDIT_TEMPLATE_PRIV.md (2026-11-20) + AUDIT_TEMPLATE_A11Y.md (2026-11-01, the login theme only) + AUDIT_TEMPLATE_DOCS.md (2026-11-20).
  Not triggered: SITE (a login theme is not a generated documentation site); TS and VUE (the theme's scripts are plain browser JavaScript, no build step
  or package); RUST and GO (no such code); DB (the schema, its migrations and the one owner role are Keycloak's and the platform's database tier, see B.1);
  PROXY (nothing forwards); SC and SUI (no chain code here, the wallet's signature is checked in `wallet-oidc`); OPS, HOST and PLATFORM (the Keycloak
  deployment's cluster rows are cited from the workspace manifests and belong to `docs/audit/workspace-platform-audit.md`).
**Deployment status:** image `quay.io/meddleware/accounts` `0.0.7` (2026-12-05), pinned by digest `sha256:f92f79d8…` in `config/images.yaml` and
  `k8s/clusters/meddleware-org/auth/kustomization.yaml`. Keycloak runs on the testnet-stage cluster (stage 2, 2026-11-27); the wallet provider is enabled
  (stage 8, 2026-12-05). `main` is `1811c5e`, one test-helper commit after the tag. Live cluster state was not read for this pass.
**Review date:** 2026-12-10
**Reviewer:** Internal review
**Severity ceiling:** High — the realm decides who signs in to the operator consoles, Grafana and the registry's token path, and every sign-in depends on
  the image. A flaw in the passkey flow, a weakened client or a password path would let someone act as the operator. Realised ceiling at this pass: **Low**.
**Status:** first-pass baseline (2026-12-10); five findings OPEN with a proposed follow-up (F2 to F5, F12), four DEFERRED to open follow-ups, one ACCEPTED-RISK,
  three ADJUDICATED, three Positive

**Auth role(s):** the identity provider (token issuer, authorization server, WebAuthn relying party); this repository is its image, theme and configuration
**Identity provider:** Keycloak 26.8.2, realm `meddleware`, issuer `https://accounts.meddleware.co.uk/realms/meddleware`; the master realm and admin API are not
  routed from the internet (`k8s/base/auth/keycloak/ingress.yaml:59-92`)
**Token formats:** ID tokens and RFC 9068 `at+jwt` access tokens; `relay-worker` gets DPoP-bound tokens; browser sessions are Keycloak's five cookies (ledger B14)
**Signing / client credentials:** realm signing keys (in Keycloak's database); client secrets for `grafana`, the two consoles and the three registry identities
  (`${NAME}` in the client files, values from SOPS Secrets, never in git); the bootstrap admin (`keycloak-admin`); the one-time operator password
**Authorization model:** one realm role (`grafana-admin`); consoles authorise by OpenFGA membership; every relying party checks `acr` itself (A.I3)
**Images / base:** `quay.io/meddleware/accounts` (Docker Hub mirror), `0.0.1`–`0.0.7` (`0.0.1` was never published, its scan failed); base
  `quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e…` (one stage; the OS layer is `ubi9-micro`)
**Runtime user / FS:** uid 1000, `runAsNonRoot`; read-only root, `/tmp` and `/opt/keycloak/data` are 256 Mi `emptyDir` (`k8s/base/auth/keycloak/keycloak.yaml:42-48,151-169`)
**Deployed by:** `k8s/base/auth/keycloak/` + `k8s/clusters/meddleware-org/auth/`; digest from `config/images.yaml` (the base manifest still names tag `0.0.5`, F12)

**Front matter (DOCS, RFC, IOP, PRIV, CONF):**

| Field | Value |
| --- | --- |
| Documentation status | `check-docs.mjs --report accounts` (read-only, 2026-12-10): 49 files, 23 measured, 23 meet the thresholds, header and declaration docs 100 %, 0 TODOs, 0 broken links |
| Required documents | README, CHANGELOG, CONTRIBUTING, LICENSE (0BSD), CLAUDE.md, AGENTS.md present; SECURITY.md present but incomplete (F12) |
| Standards spoken | OpenID Connect Core and Discovery; RFC 6749, 7636, 7523, 9068, 9207, 9449; OpenID RP-Initiated and Back-Channel Logout; W3C WebAuthn; CSP; WCAG 2.2; RFC 9116 (ingress snippet) |
| Deviations | `plain` stays in Keycloak's discovery list; a client with `pkce.code.challenge.method=S256` still refuses it (contract section 3); no `amr` (optional in the contract) |
| Data a person can take away | none self-served (account console disabled, `apply.py:484-494`); the realm is code, users are in the database backup (B.IOP) |
| Personal data | operator and `w-<sub>` users, passkey credentials, federated links, sessions, 30 days of login events with the client address (P6) |
| Browser storage / other hosts | five Keycloak cookies (B14); `sessionStorage` `mw-color-mode` only after a choice (B15); no host loaded by a page (CSP), one footer link to `meddleware.co.uk` |
| Configuration surface | `KC_*`; `KC_URL`, `KC_ADMIN`, `KC_ADMIN_PW`, `REALM`, `CLIENTS_DIR`, `SCOPES_DIR`, `IDPS_DIR`, `KC_PUBLIC_URL`, `CSP_MODE`, the `${NAME}` variables (`apply.py:43-69`) |
| Echo check | a missing variable is named, never its value (`apply.py:314-315`); Keycloak's own `errorMessage` is repeated up to 200 characters (F13) |

---

## Executive summary

`accounts` is small and well documented. The sign-in design suits a single operator and a few machines: **no password and no username in the applications'
browser flow** (cookie, then WebAuthn passwordless with user verification and a resident key; `apply.py:276-289`), `acr` `phr` only after that step, a
bootstrap path for one client and one marked user (`apply.py:291-302`), PKCE S256 and exact redirect URIs on every browser client, no implicit or password
grants on the platform's own clients, a strict Content-Security-Policy on every page (`apply.py:52-53`), and a theme with no inline script, no font, no
third-party host and no storage before a choice. The image is upstream by digest, runs read-only and non-root, is scanned before it is signed, and is
signed, attested and Dependabot-updated. No secret is held in the repository.

The gaps are in what is not pinned or tested:

- **F1:** four HIGH base-image advisories are accepted only until **2026-12-27**; after that no image can be released unless Keycloak moves (FU-0218).
- **F2:** the realm baseline is partly Keycloak's defaults: the built-in `admin-cli` password grant, registration, brute-force detection and session
  lifetimes are neither set nor asserted. **F3:** the flow rebuild is not atomic and `--dry-run` still changes the realm.
- **F4, F5:** no test applies the real `realm/clients/*.json`, and the theme's browser test is outside CI and the release gate.
- **F12:** documentation drift and an incomplete `SECURITY.md`.

**Read:** all 49 repository files, the Keycloak manifests and policies, ADR-0016, the operations notes, the identity contract, the storage ledger and the
processing record. **Run:** a parse of `apply.py` and every JSON file, a one-off check of the eight client files, `check-docs.mjs --report`. **Not run:**
`smoke.sh`, `theme.sh` (they need containers and a browser), the conformance suite, anything against the cluster.

**Dispositions (16 findings, as of the first pass; F2 to F5 and F12 were resolved 2026-12-11, F5 partly; F10 resolved 2026-12-24):** RESOLVED 0 · DEFERRED 4 (F1, F6, F10, F11) · OPEN 5 (F2 to F5, F12) · ACCEPTED-RISK 1 (F7) · ADJUDICATED 3 (F8, F9, F13) ·
Positive 3 (F14 to F16). **Counts by severity:** Low 12 · Info 1 · Positive 3.

## Threat model / trust boundaries

| Actor | Holds / proves | Can do | Bounded by |
| --- | --- | --- | --- |
| Operator | a security key (a second is FU-0214); the node's SSH key | sign in to the consoles, Grafana, the registry | passkey with user verification, `acr` `phr`; consoles also need an OpenFGA tuple |
| Anyone on the internet | nothing | reach `/realms/meddleware/{protocol,broker,login-actions,.well-known}` and `/resources` | the Ingress path list, 10 requests a second per IP (burst 40) |
| A person with a wallet | a Sui key | become user `w-<sub>`, `acr` `1`, no role or membership | one-step first-login flow; relying parties check `acr` and a role or tuple (F7, F15) |
| Relying parties | client credentials, the JWKS | trust the realm's tokens | the identity contract; exact redirect URIs, PKCE, `acr` default `phr` |
| Machine clients | a private key or a shared secret | 60 s to 5 minute tokens | `private_key_jwt` + DPoP for the Worker; shared secrets only for the registry (F6) |
| Other pods in `auth` | network reach | call Keycloak | no same-namespace allow since 2026-12-24 (F10, resolved) |
| Upstream image, GitHub Actions, registries | code, build, publish | everything in the process | digest pin, Trivy, keyless signing, admission by digest (F1, F16) |
| The node's root | every Secret | reset any user (break-glass) | KEY_CUSTODY, FU-0013, FU-0217 |

### Identity and credential matrix (AUTH lens)

| Credential | Holder | Confers | Rotation / revocation |
| --- | --- | --- | --- |
| Operator passkey | the operator's key | sign in as the operator (`phr`) | second key (FU-0214); `--operator` deletes credentials and re-enrols |
| One-time operator password | stdout of `--operator`, once | the `bootstrap` page, then key registration | removed by `--finish`; 144 random bits (`apply.py:521`) |
| `keycloak-admin` | SOPS Secret (`KC_BOOTSTRAP_ADMIN_PASSWORD`) | the admin API (not routed) | rotated after first use by procedure; not verified live |
| Realm signing keys | Keycloak's database | mint tokens relying parties accept | Keycloak rotation; JWKS refetch on unknown `kid` |
| Client secrets (`grafana`, consoles) | SOPS Secrets | act as that client | rotate in the Secret, re-run `keycloak-live.sh realm` |
| Registry client secrets | SOPS, the old Hydra values | `client_credentials` for the token service's check | FU-0216 (not yet rotated) |
| `relay-worker` key | Worker secret | `private_key_jwt`, DPoP-bound relay tokens | two keys in the JWKS during rotation |

## Severity scale

Critical / High / Medium / Low / Info / Positive (unchanged across the corpus).

## Scope

**In scope (`main` = `1811c5e`):** `Dockerfile`, `.dockerignore`, `.trivyignore`, `realm/**`, `theme/meddleware/login/**`, `tests/**`, `.github/**`,
`README.md`, `CLAUDE.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`. **Read for context:** `k8s/base/auth/keycloak/*`, `k8s/base/auth/networkpolicy*.yaml`,
`k8s/base/auth/wallet-oidc/networkpolicy.yaml`, the `auth` overlay, ADR-0016, `docs/auth/{IDP_MIGRATION,OPERATIONS}.md`, `repos/identity-contract/docs/CONTRACT.md`,
`docs/legal/STORAGE_LEDGER.md`, draft 07. **Out of scope:** Keycloak's code, `wallet-oidc`, the contract's verifier and suite, the consoles and Grafana as
relying parties, the cluster, the live realm.

| Command (2026-12-10, read-only, hermetic) | Result |
| --- | --- |
| `ast.parse` of `realm/apply.py`; `json.load` of the 10 files under `realm/` | all parse |
| one-off check of the 8 `realm/clients/*.json` | no client sets implicit or direct grants; the four browser clients set PKCE S256 and one exact `https` redirect URI; the four machine clients have no redirect and no standard flow |
| `node scripts/check-docs.mjs --report accounts` | 23 of 23 measured files meet the thresholds |
| `bash -n tests/smoke.sh tests/theme.sh` | ok (`shellcheck` is not installed here) |
| `tests/smoke.sh`, `tests/theme.sh`, the conformance suite | **not run** (containers, a browser and the cluster were out of reach) |

## Findings

### F1 — Four HIGH advisories of the base image were accepted until 2026-12-27 (resolved 2026-12-21)
**Severity:** Low   **Disposition:** FIXED 2026-12-21 (the Keycloak 26.8.3 base carries the fixes; `.trivyignore` holds no entry; a scan with no ignore list is clean, FU-0218). New HIGH advisories in the 26.8.3 base (glibc, nss/nspr, sqlite-libs) failed CI on 2026-12-24; fixed the same day by the 26.8.4 base, whose scan with no ignore list is clean. Earlier: ACCEPTED-RISK 2026-12-11, renewed 2026-12-12 (FU-0218, FU-0227: the sqlite half is gone with the 2026-12-07 base rebuild; the Guava exception runs to 2027-01-27 and the glibc CVE-2026-136270 exception, accepted by the maintainer, to 2026-12-26)
**Where:** `.trivyignore:1-20`; `ci.yml` (scan job); `docker-publish.yml:119-130` (scan before signing).
**Issue:** `CVE-2026-102554` (Guava 33.6.0, Java deserialization of untrusted bytes) and `CVE-2026-119373`, `-119379`, `-119586` (`sqlite-libs` 3.34.1-11 in the OS
layer) are ignored with a specific reason and `exp:2026-12-27`: Keycloak neither loads SQLite nor deserializes untrusted streams from the network, and the
`ubi9-micro` base has no package manager, so this repository cannot fix them.
**Impact:** none while accepted. After 2026-12-27 the ignore lapses and both scans fail: no new image, including a security fix, until a Keycloak image carries
the fixes or the exception is renewed with a new reason.
**Remediation / evidence:** FU-0218 (by 2026-12-20: bump the base, re-run CI, delete or renew each entry, then the spike harness and `conformance`). Whether a
newer upstream image exists was not checked (no network).

### F2 — The realm baseline is partly Keycloak's defaults and is not asserted
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (FU-0264: `BASELINE` is set explicitly and read back by `ensure_realm`, `admin-cli` and `security-admin-console` refuse the password grant, `--dry-run` reports drift; live realm applied, then a clean dry run; `tests/baseline-test.py` and `smoke.sh` assert it. The live realm had brute-force protection off and a failure factor of 30: both now match the baseline)
**Where:** `realm/apply.py:139-180` (`ensure_realm`), `484-494` (`disable_account_console`).
**Issue:** the script sets a short list (TLS requirement, `acr.loa.map`, WebAuthn policy, theme, headers, user profile). It does not set or check (a) the
built-in client `admin-cli`, which Keycloak creates with Direct Access Grants (the password grant) on, nor `security-admin-console` (only `account` and
`account-console` are disabled); (b) `registrationAllowed`, `resetPasswordAllowed`, `bruteForceProtected`; (c) `ssoSessionIdleTimeout`, `ssoSessionMaxLifespan`
and the access-token lifespan. No test asserts any of them.
**Impact:** "no password path" rests on users having no password. After `--finish` that holds and wallet users have none. During an enrolment or break-glass
window the operator has a one-time password, and a password grant through `admin-cli` would bypass the `bootstrap` flow gate (it is bound to the `bootstrap`
client's browser flow); the token would be for `admin-cli`, not a console, so the exposure is small today.
**Not verified:** the live realm; these are Keycloak's defaults per its documentation.
**Remediation:** disable direct grants on `admin-cli` and the admin console client, set the registration, reset, brute-force and session values explicitly, read
them back in `smoke.sh`. Proposed as a new follow-up.

### F3 — The flow rebuild is not atomic, and `--dry-run` is not a dry run
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (FU-0264: the rebuild runs behind the deny-only `maintenance` flow and reads the result back, so a failed run leaves sign-in refused, not open to the built-in flow; `--dry-run` only reads and exits 1 on drift; `smoke.sh` proves a dry run repairs nothing)
**Where:** `realm/apply.py:253-307` (`ensure_flow`), `586` (help text), `619-624` (`main`).
**Issue:** every run points the realm at the built-in `browser` flow, deletes `passkey-first`, `one-time-password` and older flows, clears the clients' overrides,
then rebuilds. A failure in between (`die` on any HTTP error) leaves the built-in username-and-password flow bound. `--dry-run` says "realm and flow steps still
run": the realm, events, roles and flows change; only clients, scopes and the provider step are skipped.
**Impact:** a window of seconds on every run, or until the next good run after a failure. Relying parties require `acr` `phr`, which the built-in flow never gives,
and users have no password, so nobody is admitted; the risk is a half-applied realm and a misleading flag.
**Remediation:** build under temporary aliases, bind, then delete the old; make the realm steps honour `--dry-run` or rename it; add a smoke check that a failed
second run keeps `browserFlow` = `passkey-first`. Proposed as a new follow-up (with F2).

### F4 — No test applies the real client files
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (FU-0265: `tests/lint-clients.py` checks every real client and scope file against the policy, `tests/lint-clients-test.sh` proves it refuses each weakening, both run in `ci.yml`)
**Where:** `tests/smoke.sh:45` (`CLIENTS_DIR="$HERE/clients"`), `tests/theme.sh:43`, `ci.yml`.
**Issue:** smoke applies one fixture client; theme applies a copy of `bootstrap.json`. The eight real client files and `realm/scopes/relay-upload.json` are never
applied or linted in CI (`py_compile` and `shellcheck` do not read them): a JSON error, a missing variable or a weakened setting would pass CI.
**Impact:** the clients are the realm's trust edges. This pass checked them by hand (Scope table) and found them correct; nothing keeps them so.
**Remediation:** a hermetic lint that parses every client file and asserts the contract's rules per client type (no implicit or direct grants; PKCE S256 and an
exact `https` redirect on every standard-flow client; `acr` `phr` default on consoles; machine clients without redirects), run in `ci.yml`. Proposed as a new follow-up.

### F5 — The theme's browser test is outside CI and the release gate, and is narrower than the fleet sweep
**Severity:** Low   **Disposition:** RESOLVED 2026-12-12 (FU-0265: `tests/theme.sh` runs as the `theme` CI job and so in the release gate; the fleet sweep `defineA11ySuite` runs over every page that needs no key in Chromium, Firefox, WebKit and a phone viewport of each engine, 400 checks: AA and AAA, 320 px reflow, 200 % text, forced colours, reduced motion, keyboard; it found one real defect, the colour switch outside a landmark, fixed in 0.0.10)
**Where:** `tests/theme.sh:8-12` (needs `PLAYWRIGHT_FROM`, default the workspace's `repos/ui`), `tests/theme-check.mjs:19,27,63`, `ci.yml`, `docker-publish.yml` (`verify` calls CI).
**Issue:** CI runs the realm checks, smoke and Trivy. `theme.sh` (axe in both schemes, CSP violations, nothing stored, only Keycloak's cookies, the key sign-in, the
wallet link) runs only where the workspace is checked out, so a tag can ship a theme that fails axe or the policy. The check is narrower than the A11Y lens: axe
(WCAG 2.x AA, best-practice, enhanced contrast) in Chromium only; no 320 px reflow, 200 % text, forced-colours or reduced-motion run (the CSS has rules for both,
`login.css:143-146`); no support promise or `browserslist`; the shared `defineA11ySuite` is not used.
**Impact:** an accessibility or policy regression on the one page every operator sees would be found by a manual run, not a failing build.
**Remediation:** run `theme.sh` in a Playwright image in CI and adopt the fleet sweep. Proposed as a new follow-up (with F4).

### F6 — The registry identities use shared secrets with the old Hydra values
**Severity:** Low   **Disposition:** DEFERRED (FU-0216; FU-0009 for the CI credential)
**Where:** `realm/clients/registry-{ci-push,node-pull,browser}.json`; `k8s/base/auth/keycloak/client-secrets.map:5-8`.
**Issue:** the contract (section 5) allows a shared secret only for in-cluster clients and requires it be recorded. These are service accounts with a secret because
`docker login` can send only a user name and a password; they are recorded (README, D150). `registry-ci-push` is used from GitHub Actions, outside the cluster. The
values are the ones Hydra held, by design, and have not been rotated.
**Impact:** a value that leaked while valid in Hydra is valid here. Tokens live 60 s and the token service only checks the grant succeeds, which bounds what a secret buys.
**Remediation:** FU-0216 (rotate after a clean week); FU-0009 holds the registry credential inventory.

### F7 — Anyone with a wallet can create a realm user, at `acr` 1
**Severity:** Low   **Disposition:** ACCEPTED-RISK
**Where:** `realm/identity-providers/wallet.json`; `realm/apply.py:364-386`.
**Issue:** with the provider `wallet` enabled, every wallet that signs in becomes a Keycloak user `w-<sub>` (no email, password or role) at `acr` `1`; Keycloak does not
refuse a request for `phr`. There is no cap on users and no cleanup. `docs/auth/WALLET_PROVIDER.md` ("Users") records the control: the ingress limits.
**Impact:** database growth by someone who generates keys (bounded by 10 requests a second per IP at both Ingresses), and a population every relying party must treat
as having no authority. The consoles check `acr` and an OpenFGA tuple; Grafana's prepared phase-B values use `role_attribute_strict` and the `grafana-admin` role
(`post-bootstrap/_prepared/grafana-keycloak/values-phase-b.yaml:37-39`; `grafana-oidc-test.sh` asserts a user with no role is refused); the registry and the Worker use client
credentials only.
**Evidence:** accepted by design, documented; roles and tuples are the only authority. Open: no alert on user count; OQ3.

### F8 — The authenticator attachment is a browser hint, and the AAGUID list is empty
**Severity:** Low   **Disposition:** ADJUDICATED
**Where:** `realm/apply.py:146-152`; `docs/auth/OPERATIONS.md` "More passkeys" (FU-0219).
**Issue:** `cross-platform` attachment only steers which authenticators the browser offers; the server does not verify it, `AcceptableAaguids` is empty and attestation is
not requested.
**Impact:** enrolment needs an existing session (or the bootstrap path), so only an operator can add a credential; the exposure is a synced passkey, which makes a vendor
account part of the platform's security. Documented, with the AAGUID remedy. `ResidentKey: required` and `AvoidSameAuthenticatorRegister` are set.

### F9 — Administrative changes leave no Keycloak audit trail
**Severity:** Low   **Disposition:** ADJUDICATED (OQ1)
**Where:** `realm/apply.py:183-188` (`adminEventsEnabled: False`), comment `62-65`.
**Issue:** login events are kept 30 days; admin events are off for data minimisation. The AUTH lens asks that administrative changes (identities, credentials, roles) are logged with
actor and outcome. `--operator` deletes every credential of a user, `--grant` adds a role; neither leaves a Keycloak record (the record is shell history, the node's logs, git).
**Impact:** forensic only in a one-operator realm: after a compromise of the node or the admin password, user changes cannot be reconstructed from Keycloak.
**Remediation:** a decision (OQ1), not a fix: admin events without representation for 30 days add one row class to the privacy record.

### F10 — The `auth` namespace still allows all same-namespace traffic
**Severity:** Low   **Disposition:** RESOLVED (2026-12-24, with the Ory stack's removal, D216)
**Where:** `k8s/base/auth/networkpolicy.yaml` (`allow-auth-ingress`, `from: podSelector: {}`); header of `networkpolicy-identity.yaml:3-5`.
**Issue:** Keycloak and `wallet-oidc` have precise ingress and egress policies, but the Ory stack's rule that admits every pod of the namespace applies to them too; the
back-channel logout egress allows port 8080 of the whole `publishing` and `hosting` namespaces, not the two pods.
**Impact:** a compromised Ory pod could reach Keycloak's application port (the management port is limited to the scraper). The header says this lasts until stage 9.
**Remediation:** FU-0189 (stage 9 narrows the rule); then add pod selectors to the logout egress (S3).
**Evidence (2026-12-24):** the workspace removed the Ory stack (D216) and with it `allow-auth-ingress`'s same-namespace rule (`k8s/base/auth/networkpolicy.yaml` now allows only the realm-drift check to Keycloak inside the namespace); the logout egress of `keycloak-egress` names the pods `app=content-hub-admin` in `publishing` and `app=link-in-bio-admin` in `hosting` (`networkpolicy-identity.yaml`); `kubectl kustomize k8s/base/auth` renders. Applied at the rebuild.

### F11 — The privacy record and the storage ledger do not yet describe everything Keycloak holds
**Severity:** Low   **Disposition:** DEFERRED (FU-0194)
**Where:** draft 07 row P6; `STORAGE_LEDGER.md` B14; `apply.py:62-65,186`.
**Issue:** P6 correctly records 30-day login events (user id, client, time, client address). Not recorded: (a) Keycloak's event listeners also write to the pod log (the comment at
`apply.py:186` says the listener list, which logs to the server log, is kept; `KC_LOG=console`; not read live), whose retention is the kubelet's (about three days for the
ingress log, FU-0162; the pod log was not measured); (b) wallet-brokered users: a user `w-<sub>`, its federated link to the provider's opaque `sub`, and sessions; (c) Keycloak's
session rows (not read). B14 lists five cookies while `theme-check.mjs:133` accepts any `AUTH_SESSION_ID`, `KC_*` or `KEYCLOAK_*` name.
**Impact:** an incomplete record in a draft that is not yet published; no live harm. FU-0194 says the PRIV-lens entries come with this audit.
**Remediation:** FU-0194 (add the rows, measure the pod-log period, tighten the cookie regex to the five names).

### F12 — Documentation drift and an incomplete `SECURITY.md`
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (FU-0266: the Dockerfile comment, CLAUDE.md's path, the README's Worker client and the three missing variables, SECURITY.md's Security model and Disclosure sections; the base manifest's tag follows the release)
**Where:** `Dockerfile:26`; `CLAUDE.md:4`; `README.md:15`; `SECURITY.md`; `k8s/base/auth/keycloak/keycloak.yaml:53`.
**Issue:** (1) `Dockerfile:26` says the theme "is added here when the theme exists; until then the upstream theme runs": it is copied at line 20. (2) `CLAUDE.md:4` names
`post-bootstrap/_prepared/auth-keycloak`; the manifests are `k8s/base/auth/keycloak`. (3) `README.md:15` says "the Worker adds its own in stage 7": `relay-worker.json` is in the
repository. (4) The README's configuration table omits `SCOPES_DIR`, `CSP_MODE` and `KC_PUBLIC_URL` (`apply.py:49,59,165`). (5) `SECURITY.md` has Scope, Reporting and Supported
versions; the base template requires a Security model and a Disclosure section. (6) The base manifest names `accounts:0.0.5` while the pinned digest is 0.0.7 (the overlay wins,
so the running image is right; the tag is a reading trap).
**Impact:** a reader is misled about the theme, the path and an unset variable; the template's `SECURITY.md` rule is not met.
**Remediation:** edit the five places (not done: this pass may not change source). Proposed as a new follow-up with the `wallet-oidc` documentation findings.

### F13 — Two Info items: tags exist before the scan, and Keycloak's error text is repeated
**Severity:** Info   **Disposition:** ADJUDICATED
**Where:** `docker-publish.yml:95-134`; `realm/apply.py:100-109`.
**Issue:** (a) the image is pushed with its version and `latest` tags, then scanned by digest, then signed; a failed scan stops before signing but the tags exist (documented in
the workflow; the same shape as `wallet-oidc`). Deployments pin by digest and admission verifies signatures, so only a human pulling `latest` could get an unsigned image; the IMG
lens's "scan before sign" holds. (b) on a failed call `apply.py` prints Keycloak's `errorMessage` up to 200 characters; nothing it sends carries a credential inside a URL
(`wallet.json` has no userinfo in any URL), so the worst echo is a URL without credentials. A provider file that put a credential in a URL would be echoed.
**Impact:** none found.

### F14 — Positive: the sign-in flow, the policy and the theme
**Severity:** Positive
**Where:** `realm/apply.py:52-53,241-307,518-559`; `theme/meddleware/login/**`; `tests/theme-check.mjs`.
**Evidence:** no username, password or email step in the applications' flow; `acr` `phr` only after WebAuthn with user verification and a resident key; the password page is reached
through the `bootstrap` client's flow binding, gives one message for a wrong user and a wrong password and refuses an unmarked user; `--finish` refuses before a passkey exists
and deletes the password before the marker. The policy `default-src 'none'; script-src 'self'; style-src 'self'; …; frame-ancestors 'none'; object-src 'none'; base-uri 'none'` is
enforced unless `CSP_MODE=report-only` is set (unset fails closed); Keycloak's other headers are kept. Templates have no inline script, style or handler; dynamic values are data
attributes or auto-escaped expressions, and the `?no_esc` uses wrap `kcSanitize(...)` (`template.ftl:47`, `error.ftl:5-8`, `info.ftl:5-8`, `login.ftl:9`); `sessionStorage` is written only
after a choice (`theme-init.js`). Read, not run: `smoke.sh` and `theme.sh` were not executed; reliance on Keycloak's default HTML auto-escaping in `.ftl` files is not verified.

### F15 — Positive: a wallet is never `phr` and never auto-linked
**Severity:** Positive
**Where:** `realm/identity-providers/wallet.json`; `realm/apply.py:364-437`; `tests/smoke.sh`.
**Evidence:** a provider file naming a first-login flow outside `FIRST_LOGIN_FLOWS` is refused (a typo cannot fall back to Keycloak's email-linking flow); the flow has one step,
`idp-create-user-if-unique`, and every other execution is deleted on each run; the one mapper sets `w-${CLAIM.sub}`; scope is `openid` only so an address never reaches Keycloak;
`trustEmail` and `storeToken` are false; `--disable-idp` switches it off and keeps the links; a plain run touches no provider (smoke asserts it). The `acr` rule is proved by the
workspace test `integrations/wallet-brokering` (read, not run).

### F16 — Positive: the image and its release
**Severity:** Positive
**Where:** `Dockerfile`, `.github/workflows/*`, `.github/dependabot.yml`.
**Evidence:** base by digest, moved by Dependabot (docker and actions, weekly); every action by full SHA; `ci.yml` has `contents: read` and the release grants `id-token` and
`attestations` on the publish job only; Trivy (CRITICAL,HIGH, fixable, reviewed ignore file) runs before signing; keyless cosign signatures, an SPDX SBOM attestation and GitHub
provenance go to both registries; the verify command pins the workflow identity and tag refs; `.dockerignore` sends only `Dockerfile` and `theme/`; no secret in any layer; the pod runs
read-only, non-root, no capabilities, no service-account token.

---

## Section A — Invariant verification matrix

| # | Invariant | Enforced / asserted at | Proven by | Status |
| --- | --- | --- | --- | --- |
| I1 | The applications' browser flow has no password, username or email step | `apply.py:276-289` | `smoke.sh` (browserFlow), `theme-check.mjs:89` | HOLDS (but see F2 for `admin-cli`) |
| I2 | `acr` `phr` only after WebAuthn with user verification | `apply.py:146-152,289` | `theme-check.mjs:154`; spike (workspace) | HOLDS (not run here) |
| I3 | A wallet sign-in is never `phr` and never linked to an existing user | `apply.py:364-386`, `wallet.json` | `smoke.sh` flow check; `integrations/wallet-brokering` | HOLDS (F7, F15) |
| I4 | The password page belongs to the `bootstrap` client and a marked user | `apply.py:291-302,518-559` | `smoke.sh` (`--finish`), `theme-check.mjs:116-117,164` | HOLDS |
| I5 | Every page carries the strict CSP; no inline script or style | `apply.py:52-53,162-170` | `smoke.sh`, `theme-check.mjs:56,87` | HOLDS |
| I6 | No secret in git or output (except the one-time password, once) | `apply.py:310-317,538-539` | inspection | HOLDS (code-only) |
| I7 | Only the realm's protocol endpoints are routed publicly | `ingress.yaml:59-92` | inspection | HOLDS (code-only) |
| I8 | Every real client: PKCE S256, exact redirect, no implicit or password grant | `realm/clients/*.json` | `tests/lint-clients.py` (CI) | HOLDS (F4 resolved) |
| I9 | Registration, brute-force and session settings are as intended | `apply.py` `BASELINE` | `baseline-test.py`, `smoke.sh` | HOLDS |
| I10 | A failed or dry run never leaves the realm off the passkey flow | `apply.py` `HOLD_FLOW` | `smoke.sh` | HOLDS |
| I11 | The image runs read-only, non-root, no capability | `keycloak.yaml:42-48,151-157` | `smoke.sh` (`--read-only --cap-drop ALL`) | HOLDS (not run here) |
| I12 | Login events: 30 days, six types, no admin events | `apply.py:183-188` | `smoke.sh` (config read back) | HOLDS (F9) |
| I13 | The theme stores nothing before a choice and sets no cookie of its own | `theme-init.js` | `theme-check.mjs:58,133,186` | HOLDS (not run here) |
| I14 | Every sign-in page passes axe in both schemes | templates, CSS | `theme-check.mjs:63-65,193` (outside CI, F5) | HOLDS (not run here) |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk

| Dependency | Pinned | Liveness? | CVE / audit status | Notes |
| --- | --- | --- | --- | --- |
| Keycloak (upstream image) | `26.8.2@sha256:7e66a96e…` | every sign-in; fails closed | four HIGH accepted to 2026-12-27 (F1) | no upstream signature; digest pin plus Trivy is the control |
| PostgreSQL (shared tier) | database `keycloak`, role `keycloak_owner`, `verify-full` (`keycloak.yaml:68-69`) | sign-in; fails closed | the platform's | Keycloak migrates its own schema, so it holds the owner role (DB lens not triggered) |
| `apply.py` | Python 3 standard library only | none at run time | no third-party package | runs on the node |
| `postgres:18` (tests) | tag, not digest (`smoke.sh:37`, `theme.sh:32`) | tests only | n/a | discarded containers |
| GitHub Actions | all by full SHA (checkout v7.0.1, buildx 4.4.1, login 4.8.0, metadata 6.2.0, build-push 7.4.0, trivy 0.36.0, cosign 4.1.4, sbom 0.24.4, attest 4.2.2, oras 2.0.4) | release only | Dependabot weekly | |

### B.2 Publish authority, capabilities & secret custody

Image publish: `QUAY_*`, `DOCKERHUB_*` repository secrets (tokens; no OIDC publishing for these registries), on a `v*` tag after CI. Signing: keyless cosign, nothing to rotate. Private mirror:
`PRIVATE_REGISTRY_*`, a best-effort `continue-on-error` job (FU-0009). Keycloak admin, database role and client secrets: SOPS Secrets applied by the maintainer (`OPERATIONS.md`; FU-0216).
CI and release integrity: actions pinned (holds); least privilege (holds); tag-gated (holds; an idempotent re-run is not asserted); release gate equals CI (holds, `verify` calls `ci.yml`); Dependabot for docker and
actions (holds); secrets not echoed (holds); real funds and test-only modes N/A.

### B.AUTH-2 Client and authorization inventory

| Client | Type, grants, auth | Redirect URIs (exact) | Notes |
| --- | --- | --- | --- |
| `bootstrap` | public, code + PKCE S256, flow override `@one-time-password` | `https://meddleware.co.uk/` | enrolment and break-glass only |
| `grafana` | confidential, code + PKCE S256, `acr` default `phr`, token 300 s, `roles` mapper | `https://grafana.meddleware.co.uk/login/generic_oauth` | Grafana must use `role_attribute_strict` (F7) |
| `content-hub-console`, `link-in-bio-console` | confidential BFF, code + PKCE S256, `acr` `phr`, back-channel logout in-cluster, no refresh tokens | `https://hub.meddleware.co.uk/auth/callback`, `https://link-in-bio-admin.meddleware.co.uk/auth/callback` | post-logout lists carry the Access logout until stage 10 (FU-0179) |
| `registry-{ci-push,node-pull,browser}` | confidential service accounts, secret, 60 s | none | F6 |
| `relay-worker` | service account, `private_key_jwt` ES256, DPoP-bound `at+jwt`, 300 s, audience mapper, scope `relay:upload` | none | the contract's machine-client rule |

B.AUTH-3 (protocol conformance): Keycloak implements; the files configure. Discovery states `authorization_response_iss_parameter_supported` and S256 (`smoke.sh`); RFC 9068 and 9449 for `relay-worker` are
attributes in its file, proved by the contract suite in the workspace (not run here).

### B.IMG-1 Publish and attestation

SPDX SBOM by `anchore/sbom-action` as a cosign attestation (BuildKit's SBOM is off, reason in the workflow); BuildKit provenance `mode=max` and GitHub attestations on both registries; the verify command
pins `^https://github.com/meddleware-hq/accounts/\.github/workflows/docker-publish\.yml@refs/tags/v`. Single architecture `linux/amd64` by design. Deployment by digest from `config/images.yaml` (holds).
Admission coverage of the `auth` namespace is FU-0261.

### B.RFC-1 Standards inventory

| Standard | Role | Evidence |
| --- | --- | --- |
| OpenID Connect Core 1.0, Discovery 1.0 | configures | discovery read by `smoke.sh` (issuer, `iss` parameter, S256) |
| RFC 6749, 7636 | configures | S256 per client: `smoke.sh` (fixture), this pass's check (real files, F4) |
| RFC 7523, 9068, 9449, 9207 | configures | `relay-worker.json`; contract suite (not run here); `smoke.sh` for 9207 |
| OpenID RP-Initiated and Back-Channel Logout | configures | console clients; console tests (workspace) |
| W3C WebAuthn | relying party (Keycloak); `webauthn.js` calls `navigator.credentials` | `theme-check.mjs` with a virtual key (not run here) |
| W3C CSP, HTML, WCAG 2.2; RFC 9116 | theme; ingress snippet (`ingress.yaml:38-43`) | `theme-check.mjs`; `scripts/check-security-txt.sh` (workspace) |

Drafts relied on: none. Deviations: see the front matter.

### B.IOP, B.PRIV, B.A11Y, B.CONF, B.DOCS — inventories

**Export and exit (IOP).** The realm is code; users and credentials are in the `keycloak` database (platform backup; restore drill FU-0194). No self-service export. Services depend on the identity contract, not
Keycloak (exit register row "Keycloak"; the suite is the portability test). **Not drilled:** moving the passkeys. A WebAuthn credential is bound to the relying-party id (the issuer's hostname); a replacement
on the same hostname must import credential id, public key, user handle and counter. Unproven; OQ2. API stability: contract v1, patch-only versions until mainnet.
**Personal data (PRIV).** Operator user and credentials (P6, until deleted); `w-<sub>` users and links (no deletion path; not in P6, F11); login events (30 days, `eventsExpiration` 2592000; P6); pod-log lines
and session rows (not in P6, F11). Client side: the five cookies and one storage key; no request to another host. Logs were not read live.
**Accessibility (A11Y).** axe in light and dark per page, Chromium only, outside CI (F5); no reflow, text-size, forced-colours, motion or keyboard sweep; no Lighthouse floor; no `browserslist`. Known exceptions: none listed.
**Configuration (CONF).** Documented: `KC_*`, `KC_URL`, `KC_ADMIN`, `KC_ADMIN_PW`, `REALM`, `CLIENTS_DIR`, `IDPS_DIR` and the three wallet variables; undocumented in the README: `SCOPES_DIR`, `CSP_MODE`,
`KC_PUBLIC_URL` (F12). Defaults fail closed (`CSP_MODE` unset enforces; a missing client variable or an unknown first-login flow stops the run). Echo: F13.
**Documentation (DOCS).** Ledger and doc-lint figures in the front matter; commands run: Scope table; generated documentation: none.

## Section C — Test-coverage & hermetic/live split

### C.1 Coverage grade — C+ (read, not re-run)

| Dimension | Assessment |
| --- | --- |
| Happy path | covered: smoke (21 check lines: build, read-only start, twice-apply, discovery, flow, CSP, client, operator, provider) and theme (about 33 checks over every page) |
| Failure paths | partial: one message for a wrong user and a wrong password; `--finish` refuses; `--enable-idp` stops on missing variables; no test of a failed run (F3) |
| Boundary | none for sessions and lifetimes (F2) |
| Security-relevant | CSP, storage, cookies, `acr`; real client files untested (F4); no accessibility sweep beyond axe (F5) |

No unit-test framework: the script is exercised end to end. Fresh-run counts are not available (not run).

### C.2 Hermetic vs. live

| Path | Hermetic? | Where else |
| --- | --- | --- |
| Image build, read-only start, realm apply, flow, CSP | yes (smoke) | CI |
| Browser sign-in, enrolment, break-glass, theme pages | yes (`theme.sh`, workspace spike) | not in CI (F5) |
| Wallet brokering and the `acr` rule | yes (`integrations/wallet-brokering`) | workspace only |
| Contract conformance (DPoP, back-channel logout, issuer) | against a live issuer | `keycloak-live.sh conformance` on the node |
| Real clients against the live realm; passkey hardware | no | the maintainer's browsers (FU-0225) |

## Section D — Deployment-readiness gates

### pre-localnet
- [x] builds, parses and is scanned — `ci.yml` jobs realm, smoke, scan
- [x] no secrets in source — `${NAME}` substitution; the one JWK in `relay-worker.json` is public by design
- [x] deps install clean — no script dependency; the image is the digest-pinned upstream

### pre-testnet
- [x] `SECURITY.md` complete (Security model, Disclosure) — F12 (both sections are there)
- [x] realm baseline asserted (registration, brute force, sessions, `admin-cli`) — F2 (`BASELINE` in `realm/apply.py`; `tests/baseline-test.py` in CI)
- [x] real client files linted in CI — F4 (`tests/lint-clients.py` in `ci.yml`)
- [x] the theme's browser test in CI — F5 (the `theme` job in `ci.yml`)
- [x] image signed, SBOM and provenance attested, scanned before signing — F16

### pre-mainnet
- [x] base-image exceptions renewed or removed before their expiry — F1: Guava to 2027-01-27, glibc to 2026-12-26 (renew with a reason or remove when a Keycloak image carries the fixes)
- [x] a second security key enrolled (2026-12-27: each of the two keys signs in alone on the rebuilt node)
- [ ] break-glass durable and rehearsed — FU-0217
- [ ] registry secrets rotated — FU-0216, FU-0009
- [ ] console soak complete and Access removed — FU-0225, FU-0179; Grafana phase B — FU-0220
- [ ] privacy record rows for the identity layer — F11, FU-0194
- [ ] a restore drill that lists the `keycloak` database — FU-0194
- [ ] external review of the identity layer (informational) — FU-0018

## Cross-project themes

- **Supply chain & release integrity:** base by digest, actions by SHA, Dependabot weekly, signed and attested, one exception set with an expiry (F1).
- **Wire-format coupling:** the identity contract and its suite are the vectors; none here.
- **On-chain-truth boundary and chain-access layering:** N/A; a wallet identity is a pseudonymous login, never an authorisation (F7, F15).
- **Deployment readiness:** Section D. **Versioning:** patch-only until mainnet; no deprecation findings raised.

## Normative requirements (MUST / MUST NOT)

- **AUTH-M1, M3, M4** credential checks MUST stay in Keycloak and no password or email path may enter `passkey-first` (holds, I1; F2 asks the baseline be asserted).
- **AUTH-M2** secrets MUST stay out of git and output (holds, I6). **AUTH-M6** clients MUST use exact redirects, PKCE S256 and no implicit or password grant (holds, untested: F4).
- **IMG-M1, M5, M6, M7, M8** digest-pinned base, non-root read-only, deploy by digest, sign and attest, scan before signing with every exception expiring (all hold; F1 expires 2026-12-27).
- **PRIV-M** the processing record and the storage ledger MUST equal what is held (not yet: F11). **CONF-M** MUST NOT echo a configured value and MUST document every variable (F13, F12).
- **DOCS-M** headers and declaration docs everywhere (holds, 100 %); `SECURITY.md` MUST have the required sections (F12).

## Implementation suggestions (SHOULD / MAY)

- **S1** Pin the realm baseline and read it back in `smoke.sh`; test that a failed second run keeps `passkey-first` (F2, F3).
- **S2** Use the fleet's `defineA11ySuite`, add `browserslist`, run `theme.sh` in a Playwright image in CI (F5).
- **S3** Give the back-channel logout egress pod selectors (F10). **S4** Pin `postgres:18` by digest in the tests.
- **S5** Alert on user-count growth once wallet sign-in is public (F7). **S6** Record the operator keys' AAGUIDs and set the acceptable list with the second key (F8).

## Open questions (`OQ#`)

- **OQ1** Keep admin events off, or turn them on without representation for 30 days and add them to P6? (F9)
- **OQ2** Is a documented passkey-credential export and import path required for provider exit, or is "re-enrol every operator" the accepted exit? (B.IOP)
- **OQ3** Remove wallet-created users after a period without a sign-in, or keep them until someone asks? (F7, F11)

## Risks (residual)

- Upstream Keycloak is the single point of sign-in and ships on the vendor's schedule; a fix may wait for an image rebuild (F1).
- One replica on one node: an outage stops every console sign-in and the registry's token path (both fail closed).
- Passkey custody: one key until FU-0214; the break-glass depends on the node and the age keys (FU-0217).
- A wallet-user population that only grows (F7); the theme depends on Keycloak's template variables, and a Keycloak upgrade can break a page that only `theme.sh` (outside CI) would catch (F5).

## Re-verification log

- 2026-12-10 — first pass written from the files, manifests and documents named in Scope. Ran: `apply.py` parse, JSON parse of `realm/`, the one-off client check, `check-docs.mjs --report`. Not run: `smoke.sh`,
  `theme.sh`, the conformance suite, anything live. 16 findings: F1, F6, F10, F11 DEFERRED to open follow-ups; F2, F3, F4, F5, F12 OPEN; F7 ACCEPTED-RISK; F8, F9, F13 ADJUDICATED; F14 to F16 Positive.

- 2026-12-24 — F10 re-verified against the workspace (files only, nothing live): RESOLVED by the Ory removal (D216) and pod selectors on the logout egress (S3 done).

## Pre-save consistency checklist (this pass)

- [x] Section A statuses match the findings (I8, I9, I10 GAP beside OPEN F4, F2, F3); no RESOLVED finding exists to contradict. [x] The `**Template:**` line cites the base and every triggered lens at the registry date.
- [x] The four-part closing is in order and the open questions stay open. [x] Section D boxes match the findings they cite. [x] The executive summary matches the dispositions. [x] Counts come from commands run; the rest is marked not run.

## Record check 2026-12-26 (no new pass)

The tables brought in line with findings resolved earlier, each checked in the code and in CI: F2, F4, F5, F12: the four readiness gates that waited on them are ticked and invariant I8 reads HOLDS.
