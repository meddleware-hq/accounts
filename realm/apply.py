#!/usr/bin/env python3
"""Apply the Meddleware realm to a running Keycloak through its admin REST API (realm as code; ADR-0016, FU-0194).

It is idempotent for the realm, the browser flow and the clients (a client that exists is updated, a missing one is created) and it never deletes
a realm. What it builds:

  * realm `meddleware`: phishing-resistant level `phr` = LoA 2; WebAuthn passwordless policy with a security key (cross-platform attachment), user
    verification required and a resident key; unmanaged user attributes enabled for the admin (the bootstrap marker needs them);
  * browser flow `passkey-first` (see ensure_flow): no username step; the security key identifies the user (a resident credential, user verification required, level 2 = `phr`), with a
    one-time-password page (one form with username and password, generic errors) for a first enrolment and for break-glass, which sends the user to register a key;
  * login events kept for 30 days (ensure_events): who signed in or failed and when, nothing else, so a sign-in can be counted (`--sign-ins DAYS`) and a failed one can be seen;
  * Keycloak's account console disabled (it cannot run under the strict policy; see disable_account_console);
  * the realm roles in ROLES (`--grant NAME ROLE` gives one to a user; `--set-email NAME EMAIL` sets an email);
  * one client scope per file in `realm/scopes/*.json` (a ClientScopeRepresentation), made before the clients;
  * one client per file in `realm/clients/*.json` (a Keycloak ClientRepresentation). `${NAME}` in a file is replaced by the environment variable
    NAME, so secrets never sit in git (a public key set, such as a machine client's `jwks.string`, is public by design and is written in the file); a missing variable stops the run.
    `defaultClientScopes` (names) and `protocolMappers` in a client file are applied by explicit calls after the client exists.

  * identity providers (opt in, never part of a plain run): `--enable-idp NAME` creates or updates the provider from `realm/identity-providers/NAME.json` (a Keycloak IdentityProviderRepresentation, `${NAME}`
    substituted like a client file, with its `identityProviderMappers`) and builds the first-login flow the file names; `--disable-idp NAME` switches it off (the button disappears; nothing is deleted, so the
    federated links survive). A plain run touches no identity provider, so the realm can be applied while a provider is not deployed. See realm/identity-providers/README.md.

The operator user is created by `--operator <username>` (with the bootstrap attribute, a random one-time password printed once to stdout, and the
register-key required action). Re-running it for an existing user resets them to that bootstrap state, which is the break-glass: the lost credential
is deleted first.

    KC_URL=https://accounts.example KC_ADMIN=admin KC_ADMIN_PW=... python3 realm/apply.py [--operator NAME] [--enable-idp NAME | --disable-idp NAME] [--dry-run]

A scheduled drift check (FU-0277) runs `--dry-run` with a READ-ONLY identity instead of an admin: set KC_CLIENT_ID and KC_CLIENT_SECRET (the `realm-drift` client of the realm, whose service account
holds only view-realm, view-clients and view-events) and no KC_ADMIN. That mode refuses to do anything but `--dry-run`. In a dry run `${NAME}` in a client file needs no value (a placeholder is used: secrets are never compared).

Environment: KC_URL (base URL, default http://localhost:8080), KC_ADMIN and KC_ADMIN_PW (an admin of the master realm), REALM (default meddleware),
CLIENTS_DIR (default realm/clients), IDPS_DIR (default realm/identity-providers), plus whatever the client files reference. Exit status: 0 on success, 1 on any failed call or missing variable. No telemetry, no third-party call.
"""
import argparse
import glob
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

KC = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
REALM = os.environ.get("REALM", "meddleware")
HERE = os.path.dirname(os.path.abspath(__file__))
# Where the client files are read from (CLIENTS_DIR overrides it, for the smoke test's fixtures).
CLIENTS = os.environ.get("CLIENTS_DIR", os.path.join(HERE, "clients"))
# Where the client scopes are: one file per scope (SCOPES_DIR overrides it in tests).
SCOPES = os.environ.get("SCOPES_DIR", os.path.join(HERE, "scopes"))
# The Content-Security-Policy of every page the realm serves (the login pages and the account console): scripts and styles only from Keycloak's own origin, nothing inline, no plug-ins, no framing, no
# <base>. (No form-action: Chromium applies it to the redirect after a form post, which goes back to the application.) CSP_MODE=report-only sends it as a report-only header while it is being tried out.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'; "
       "frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
# The browser flows: the applications' one (cookie, then the key) and the one only the `bootstrap` client uses (the one-time-password page).
FLOW = "passkey-first"
KEY_FLOW = "Security key"
OTP_FLOW = "one-time-password"
# The one user name the break-glass rehearsal uses, and the only one `--remove-rehearsal` deletes.
REHEARSAL_USER = "rehearsal"
# The public address people use (the `--operator` output prints the enrolment link under it); the tests set their own.
PUBLIC_URL = os.environ.get("KC_PUBLIC_URL", "https://accounts.meddleware.co.uk").rstrip("/")
# Realm roles the platform's clients map to application roles (a client's `roles` claim). `grafana-admin`: Grafana Admin (stage 5, ADR-0016).
ROLES = ("grafana-admin",)
# The events Keycloak keeps: sign-ins and their failures, sign-outs, failed code exchanges and failed client logins. Successful client logins (a machine client asks for a token every few minutes) are
# not kept, and neither are admin events. They are deleted after EVENT_DAYS days (the operator's own audit trail, nothing more: docs/operations/PRIVACY_BY_DEFAULT.md of the workspace).
EVENT_TYPES = ("LOGIN", "LOGIN_ERROR", "LOGOUT", "LOGOUT_ERROR", "CODE_TO_TOKEN_ERROR", "CLIENT_LOGIN_ERROR")
EVENT_DAYS = 30
# Where the identity-provider files are: one per provider (IDPS_DIR overrides it in tests).
IDPS = os.environ.get("IDPS_DIR", os.path.join(HERE, "identity-providers"))
# The first-broker-login flows this script knows how to build, by alias. A provider file names its flow by alias; one not listed here is refused (a typo must not fall back to a flow that links by email).
WALLET_FLOW = "wallet-first-login"
FIRST_LOGIN_FLOWS = (WALLET_FLOW,)
# The realm's baseline: the settings that decide who can get in and for how long, written explicitly (never left to a Keycloak default that a release or a stray click can change) and read
# back after every apply. Sign-in is by security key only, so there is nothing to register, nothing to reset, and no "remember me"; failed password sign-ins (the bootstrap path) back off.
BASELINE = {
    "registrationAllowed": False, "registrationEmailAsUsername": False, "resetPasswordAllowed": False, "rememberMe": False, "editUsernameAllowed": False,
    "bruteForceProtected": True, "permanentLockout": False, "failureFactor": 5, "maxFailureWaitSeconds": 900,
    # A browser session idles out after 30 minutes and ends after 10 hours; a token lives 5 minutes; an authorisation code 1 minute.
    "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000, "accessTokenLifespan": 300, "accessCodeLifespan": 60,
}
# Keycloak's own clients in the realm: none of them needs the password grant (a username and password posted straight to the token endpoint, which skips the sign-in flow and its key).
BUILTIN_CLIENTS = ("admin-cli", "security-admin-console")
# The holding flow: it only denies. While the sign-in flows are rebuilt the realm is bound to it, so a failed or interrupted run leaves every sign-in refused, never the built-in username and password flow.
HOLD_FLOW = "maintenance"
# The admin token, fetched on first use.
_TOKEN = None
# True during `--dry-run`: a variable a client file needs may be missing (its value is never compared).
DRY = False
# What stands in for a missing `${NAME}` in a dry run; a compared value that equals it is skipped.
PLACEHOLDER = "dry-run-placeholder"


def die(message):
    """Print an error to standard error and stop with status 1."""
    sys.exit(f"apply.py: {message}")


def admin_token():
    """Return an access token for the admin API: the read-only client's (KC_CLIENT_ID, client credentials, from the realm itself) or an admin's (password grant on the master realm)."""
    # The read-only identity of the scheduled drift check: a confidential client of the realm whose service account can only view.
    if os.environ.get("KC_CLIENT_ID"):
        form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": os.environ["KC_CLIENT_ID"], "client_secret": os.environ["KC_CLIENT_SECRET"]}).encode()
        with urllib.request.urlopen(urllib.request.Request(KC + f"/realms/{REALM}/protocol/openid-connect/token", form), timeout=30) as resp:
            return json.load(resp)["access_token"]
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": os.environ["KC_ADMIN"], "password": os.environ["KC_ADMIN_PW"]}).encode()
    with urllib.request.urlopen(urllib.request.Request(KC + "/realms/master/protocol/openid-connect/token", body), timeout=30) as r:
        return json.load(r)["access_token"]


def api(method, path, body=None, allow=()):
    """One admin REST call; return the decoded JSON (or None). HTTP statuses in `allow` return None instead of stopping the run."""
    # The token is fetched once and reused for every call of the run (a run is short, well inside the token's lifetime).
    global _TOKEN
    _TOKEN = _TOKEN or admin_token()
    # A body is sent as JSON; a call with none (GET, DELETE) sends no data.
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(KC + "/admin" + path, method=method, data=data, headers={"Authorization": "Bearer " + _TOKEN, "Content-Type": "application/json"})
    try:
        # A timeout on every call: a hung Keycloak must stop the run, not hang it.
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        # The caller named the statuses it expects (a 404 while probing for the realm); anything else is a failure.
        if e.code in allow:
            return None
        # Keycloak explains a refusal in `errorMessage` (for example an identity-provider URL that is not https and does not resolve to a private address); it never echoes a secret, and 200 characters are enough.
        try:
            reason = json.loads(e.read()).get("errorMessage", "")[:200]
        except (ValueError, AttributeError):
            reason = ""
        die(f"{method} {path}: HTTP {e.code}" + (f": {reason}" if reason else ""))


def r(path):
    """The realm-relative admin path."""
    return f"/realms/{REALM}{path}"


def execution(flow, name, requirement, index=0):
    """Set the requirement of the index-th execution of `flow` whose display name, alias or provider id is `name`."""
    # An authenticator can appear more than once in a flow, so `index` picks which one; `seen` counts the matches so far.
    seen = 0
    path = r(f"/authentication/flows/{urllib.parse.quote(flow)}/executions")
    for e in api("GET", path):
        if name in (e.get("displayName"), e.get("alias"), e.get("providerId")):
            if seen == index:
                e["requirement"] = requirement
                api("PUT", path, e)
                return
            seen += 1
    die(f"no execution {name} in {flow}")


def configure(flow, provider, alias, config):
    """Attach a configuration to the first execution of `flow` with the given provider id."""
    # The execution to configure: the first one in the flow with this provider id.
    e = [x for x in api("GET", r(f"/authentication/flows/{urllib.parse.quote(flow)}/executions")) if x.get("providerId") == provider][0]
    api("POST", r(f"/authentication/executions/{e['id']}/config"), {"alias": alias, "config": config})


def ensure_realm():
    """Create the realm when it does not exist, then set the settings that make it the Meddleware realm."""
    # The settings this script owns; everything else in the realm is left as it is.
    settings = {
        "realm": REALM, "enabled": True, "sslRequired": "external",
        # `phr` is the platform's phishing-resistant level: LoA 2, reached only through the passkey path of the flow below.
        "attributes": {"acr.loa.map": json.dumps({"phr": "2"})},
        # A security key (roaming authenticator) with user verification and a resident credential (ADR-0016 Q3).
        "webAuthnPolicyPasswordlessAuthenticatorAttachment": "cross-platform", "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        # The login theme of the accounts repository (theme/meddleware/login) and the name it shows.
        "loginTheme": "meddleware", "displayName": "Meddleware",
        "webAuthnPolicyPasswordlessResidentKey": "required", "webAuthnPolicyPasswordlessRpEntityName": "Meddleware",
        # The same physical key cannot be registered twice (a second key must be a different one), so "two keys" always means two.
        "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister": True,
        **BASELINE,
    }
    # A 404 means the realm does not exist yet: create it with the settings; otherwise update the existing realm in place.
    if api("GET", r(""), allow=(404,)) is None:
        api("POST", "/realms", settings)
    else:
        current = api("GET", r(""))
        current.update({k: v for k, v in settings.items() if k != "attributes"})
        current.setdefault("attributes", {}).update(settings["attributes"])
        api("PUT", r(""), current)
    # The security headers: the realm's existing set, with the Content-Security-Policy replaced (a partial map would reset the others).
    realm = api("GET", r(""))
    headers = dict(realm.get("browserSecurityHeaders") or {})
    report_only = os.environ.get("CSP_MODE") == "report-only"
    # With CSP_MODE=report-only the strict policy is only reported while it is being tried, and the old header stays in force.
    headers["contentSecurityPolicy"] = "frame-src 'self'; frame-ancestors 'self'; object-src 'none';" if report_only else CSP
    headers["contentSecurityPolicyReportOnly"] = CSP if report_only else ""
    realm["browserSecurityHeaders"] = headers
    api("PUT", r(""), realm)
    # Attributes the admin sets (the bootstrap marker) are kept only when unmanaged attributes are enabled for admins.
    # The user profile decides which attributes survive a save; unmanaged ones are dropped unless this policy allows them.
    profile = api("GET", r("/users/profile"))
    profile["unmanagedAttributePolicy"] = "ADMIN_EDIT"
    # The operators are a handful of known people: no first name, last name or email is required of them. Left required, Keycloak interposes an "update your profile" page
    # (the VERIFY_PROFILE required action) in the sign-in of a user created without them, in front of every application's login.
    for attribute in profile.get("attributes", []):
        if attribute.get("name") in ("firstName", "lastName", "email"):
            attribute.pop("required", None)
    api("PUT", r("/users/profile"), profile)
    # Read back: a setting Keycloak ignored or reset must stop the run, not pass unnoticed.
    drift = baseline_drift(api("GET", r("")))
    if drift:
        die("the realm baseline did not take: " + "; ".join(drift))


def baseline_drift(realm):
    """The differences between a realm representation and BASELINE, as readable lines (empty when it matches)."""
    # A missing key counts as drift: an unset value is a default, and defaults are what the baseline replaces.
    return [f"{k}: want {want!r}, have {realm.get(k)!r}" for k, want in BASELINE.items() if realm.get(k) != want]


def ensure_builtin_clients():
    """Switch off the password grant on Keycloak's own clients in this realm (BUILTIN_CLIENTS)."""
    for client_id in BUILTIN_CLIENTS:
        found = api("GET", r("/clients?clientId=" + urllib.parse.quote(client_id)))
        # Only a client that exists and still allows the grant is written; the realm may not carry one of them.
        if found and found[0].get("directAccessGrantsEnabled"):
            found[0]["directAccessGrantsEnabled"] = False
            api("PUT", r(f"/clients/{found[0]['id']}"), found[0])


def drift():
    """Read the realm and list every way it differs from what a run would make it; changes nothing. Used by `--dry-run`."""
    out = []
    realm = api("GET", r(""), allow=(404,))
    # No realm: everything else is moot.
    if realm is None:
        return [f"realm {REALM} does not exist"]
    out += [f"realm {d}" for d in baseline_drift(realm)]
    # The security headers must carry the policy this script owns (the report-only mode is a deliberate, temporary exception).
    if os.environ.get("CSP_MODE") != "report-only" and (realm.get("browserSecurityHeaders") or {}).get("contentSecurityPolicy") != CSP:
        out.append("realm contentSecurityPolicy differs")
    flows = {f["alias"]: f for f in api("GET", r("/authentication/flows"))}
    # The realm must sign in with the passkey-first flow, and both flows must exist.
    for alias in (FLOW, OTP_FLOW):
        if alias not in flows:
            out.append(f"flow {alias} is missing")
    if flows.get(FLOW) and realm.get("browserFlow") != FLOW:
        out.append(f"realm browserFlow is {realm.get('browserFlow')!r}, want {FLOW!r}")
    events = api("GET", r("/events/config"))
    if not (events.get("eventsEnabled") and events.get("eventsExpiration") == EVENT_DAYS * 86400 and sorted(events.get("enabledEventTypes") or []) == sorted(EVENT_TYPES)):
        out.append("events configuration differs")
    existing_roles = {x["name"] for x in api("GET", r("/roles"))}
    out += [f"realm role {name} is missing" for name in ROLES if name not in existing_roles]
    for client_id in BUILTIN_CLIENTS + ("account", "account-console"):
        found = api("GET", r("/clients?clientId=" + urllib.parse.quote(client_id)))
        if not found:
            continue
        # The built-in clients must refuse the password grant; the account console must be off.
        if client_id in BUILTIN_CLIENTS and found[0].get("directAccessGrantsEnabled"):
            out.append(f"client {client_id} allows the password grant")
        if client_id not in BUILTIN_CLIENTS and found[0].get("enabled", True):
            out.append(f"client {client_id} is enabled")
    return out


def ensure_events():
    """Keep the realm's login events (EVENT_TYPES) for EVENT_DAYS days; nothing else is recorded."""
    cfg = api("GET", r("/events/config"))
    # Only the keys this script owns change; the listener list (which logs to the server log) is kept as it is.
    cfg.update({"eventsEnabled": True, "eventsExpiration": EVENT_DAYS * 86400, "enabledEventTypes": list(EVENT_TYPES), "adminEventsEnabled": False, "adminEventsDetailsEnabled": False})
    api("PUT", r("/events/config"), cfg)


def sign_ins(days):
    """Print how many sign-ins, failures and sign-outs each client had per day over the last `days` days. Counts only: no user, address or session is printed."""
    import collections
    import datetime
    # Keycloak filters by date (a day), newest first; one page of up to 5000 events covers the retention of a single-operator realm.
    since = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    kinds = "&".join("type=" + t for t in ("LOGIN", "LOGIN_ERROR", "LOGOUT"))
    events = api("GET", r(f"/events?{kinds}&dateFrom={since}&max=5000"))
    counts = collections.Counter()
    for e in events:
        day = datetime.datetime.fromtimestamp(e["time"] / 1000, datetime.timezone.utc).date().isoformat()
        counts[(day, e.get("clientId") or "?", e["type"])] += 1
    print(f"{'day':<12} {'client':<28} {'sign-ins':>8} {'failed':>7} {'sign-outs':>9}")
    for day, client in sorted({(d, c) for d, c, _ in counts}):
        print(f"{day:<12} {client:<28} {counts[(day, client, 'LOGIN')]:>8} {counts[(day, client, 'LOGIN_ERROR')]:>7} {counts[(day, client, 'LOGOUT')]:>9}")
    total = sum(v for (_, _, t), v in counts.items() if t == "LOGIN")
    print(f"total sign-ins since {since}: {total}")


def ensure_roles():
    """Create each realm role of ROLES that does not exist yet."""
    for name in ROLES:
        if api("GET", r(f"/roles/{urllib.parse.quote(name)}"), allow=(404,)) is None:
            api("POST", r("/roles"), {"name": name, "description": "Platform role (see realm/apply.py ROLES)"})


def grant(name, role):
    """Give a user a realm role from ROLES (idempotent); refuses a role this script does not manage."""
    if role not in ROLES:
        die(f"unknown role {role}; the roles are {', '.join(ROLES)}")
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    if not found:
        die(f"no user {name}")
    # The role representation Keycloak wants in the mapping request.
    rep = api("GET", r(f"/roles/{urllib.parse.quote(role)}"))
    api("POST", r(f"/users/{found[0]['id']}/role-mappings/realm"), [rep])
    print(f"user {name}: has role {role}")


def set_email(name, email):
    """Set a user's email (marked verified): applications that need one (Grafana) read it from the ID token."""
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    if not found:
        die(f"no user {name}")
    user = api("GET", r(f"/users/{found[0]['id']}"))
    user["email"], user["emailVerified"] = email, True
    api("PUT", r(f"/users/{found[0]['id']}"), user)
    print(f"user {name}: email set")


def ensure_flow():
    """(Re)build the two browser flows and make the passkey-first one the realm's browser flow.

    `passkey-first` (every application's sign-in) has no username step, so there is no username to be told is wrong (OWASP: a valid and an invalid credential look alike): the cookie, then the
    security key with no user identified yet. The key (a resident credential) says who is signing in, user verification is required, and a level-of-authentication condition makes the result
    `acr` = `phr` (level 2). An unknown or unusable key gives one generic failure.

    `one-time-password` is bound only to the client `bootstrap` (its flow-binding override, see ensure_clients): ONE page with username and password, so a wrong username and a wrong password give
    the same message. It exists for a first enrolment or break-glass: a user without the `bootstrap` marker is refused after the password, and a signed-in bootstrap user is sent to register a key
    by their required action. Nobody meets it by signing in to an application.

    Both are rebuilt on every run (they are small), so a change here reaches the realm by running this script. While the old ones are deleted and the new ones built the realm points at the
    `maintenance` flow, which only denies: a run that stops half-way leaves sign-in refused (and the next run repairs it), never open to the built-in username and password flow."""
    flows = api("GET", r("/authentication/flows"))
    # The holding flow is made once and kept: a single execution that refuses everyone.
    if not [f for f in flows if f["alias"] == HOLD_FLOW]:
        api("POST", r("/authentication/flows"), {"alias": HOLD_FLOW, "providerId": "basic-flow", "topLevel": True, "builtIn": False})
        api("POST", r(f"/authentication/flows/{urllib.parse.quote(HOLD_FLOW)}/executions/execution"), {"provider": "deny-access-authenticator"})
        execution(HOLD_FLOW, "deny-access-authenticator", "REQUIRED")
    old = [f for f in flows if f["alias"] in (FLOW, OTP_FLOW, KEY_FLOW, "passkey-browser")]
    # Bind the holding flow even when there is nothing old to delete, so the whole rebuild runs closed.
    realm = api("GET", r(""))
    realm["browserFlow"] = HOLD_FLOW
    api("PUT", r(""), realm)
    if old:
        # A client bound to a flow keeps the flow from being deleted: clear the override first (ensure_clients sets it again from the new flow's id).
        for c in api("GET", r("/clients")):
            if (c.get("authenticationFlowBindingOverrides") or {}).get("browser"):
                # An empty value for the key removes the override (an empty map would leave it in place).
                c["authenticationFlowBindingOverrides"] = {"browser": ""}
                api("PUT", r(f"/clients/{c['id']}"), c)
        for f in old:
            api("DELETE", r(f"/authentication/flows/{f['id']}"), allow=(404,))

    def sub(parent, alias):
        """Add a sub-flow called `alias` under `parent`."""
        api("POST", r(f"/authentication/flows/{urllib.parse.quote(parent)}/executions/flow"), {"alias": alias, "type": "basic-flow", "provider": "registration-page-form"})

    def add(flow, provider):
        """Add an execution of the authenticator `provider` to `flow`."""
        api("POST", r(f"/authentication/flows/{urllib.parse.quote(flow)}/executions/execution"), {"provider": provider})

    # The applications' flow: cookie, then the key (a conditional sub-flow: the level condition, then the key).
    api("POST", r("/authentication/flows"), {"alias": FLOW, "providerId": "basic-flow", "topLevel": True, "builtIn": False})
    add(FLOW, "auth-cookie")
    sub(FLOW, KEY_FLOW)
    sub(KEY_FLOW, "passkey-level")
    add("passkey-level", "conditional-level-of-authentication")
    add("passkey-level", "webauthn-authenticator-passwordless")
    execution(FLOW, "Cookie", "ALTERNATIVE")
    execution(FLOW, KEY_FLOW, "ALTERNATIVE")
    execution(KEY_FLOW, "passkey-level", "CONDITIONAL")
    execution("passkey-level", "conditional-level-of-authentication", "REQUIRED")
    execution("passkey-level", "webauthn-authenticator-passwordless", "REQUIRED")
    # Level 2 (`phr`) once the key succeeds.
    configure("passkey-level", "conditional-level-of-authentication", "loa-2", {"loa-condition-level": "2", "loa-max-age": "0"})

    # The bootstrap client's flow: the one-time-password page, then the gate that refuses anyone not marked `bootstrap`.
    api("POST", r("/authentication/flows"), {"alias": OTP_FLOW, "providerId": "basic-flow", "topLevel": True, "builtIn": False})
    add(OTP_FLOW, "auth-username-password-form")
    sub(OTP_FLOW, "bootstrap-gate")
    add("bootstrap-gate", "conditional-user-attribute")
    add("bootstrap-gate", "deny-access-authenticator")
    execution(OTP_FLOW, "auth-username-password-form", "REQUIRED")
    execution(OTP_FLOW, "bootstrap-gate", "CONDITIONAL")
    execution("bootstrap-gate", "conditional-user-attribute", "REQUIRED")
    execution("bootstrap-gate", "deny-access-authenticator", "REQUIRED")
    # The gate applies to a user who is NOT marked `bootstrap` (they are denied even with a correct password).
    configure("bootstrap-gate", "conditional-user-attribute", "not-bootstrap", {"attribute_name": "bootstrap", "attribute_expected_value": "true", "not": "true"})

    # Make the applications' flow the realm's browser flow (the realm representation is read, changed and written back whole).
    realm = api("GET", r(""))
    realm["browserFlow"] = FLOW
    api("PUT", r(""), realm)
    # Read back: the realm must now sign in with the passkey-first flow and nothing else.
    if api("GET", r("")).get("browserFlow") != FLOW:
        die(f"the realm's browser flow is not {FLOW} after the rebuild")


def substitute(text, path):
    """Replace every ${NAME} in a client file by the environment variable NAME; a missing variable stops the run (a client with a hole in it must not exist)."""
    def one(m):
        """Return the value for one ${NAME} match, JSON-escaped for its place inside a string."""
        if m.group(1) not in os.environ:
            # A dry run never writes the file's secrets and never compares them, so it needs no value for them.
            if DRY:
                return PLACEHOLDER
            die(f"{path} needs the environment variable {m.group(1)}")
        return json.dumps(os.environ[m.group(1)])[1:-1]
    return re.sub(r"\$\{([A-Z0-9_]+)\}", one, text)


# The client settings a dry run compares with the live client when the file names them: the ones that open or close a door.
CHECKED_CLIENT_KEYS = ("enabled", "publicClient", "clientAuthenticatorType", "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled", "frontchannelLogout")
# List-valued client settings, compared as sets.
CHECKED_CLIENT_LISTS = ("redirectUris", "webOrigins")


def same_value(want, have):
    """Whether a live value equals the file's: Keycloak stores client attributes as strings, so a number or boolean on either side is compared by its text. A placeholder (a secret) is never a difference."""
    if want == PLACEHOLDER:
        return True
    # A boolean or number in the file, or in the answer, is compared as lower-case text ("true" equals True, "300" equals 300).
    if isinstance(want, (bool, int, float)) or isinstance(have, (bool, int, float)):
        return str(want).lower() == str(have).lower()
    return want == have


def config_drift(label, want, have):
    """Name every key of `want` (a file's attributes or mapper config) whose live value differs; values are never printed (they can be keys)."""
    return [f"{label} setting {k} differs" for k, v in sorted((want or {}).items()) if not same_value(v, (have or {}).get(k))]


def client_drift(client, scopes, mappers, live):
    """Every way the live client differs from its file, as lines. A dry run reads three things: the client, its default scopes and its mappers (all need only the view-clients role)."""
    cid = client["clientId"]
    out = []
    if not live.get("enabled", True):
        out.append(f"client {cid} is disabled")
    out += [f"client {cid} setting {k} differs" for k in CHECKED_CLIENT_KEYS if k in client and not same_value(client[k], live.get(k))]
    out += [f"client {cid} setting {k} differs" for k in CHECKED_CLIENT_LISTS if k in client and sorted(client[k]) != sorted(live.get(k) or [])]
    out += config_drift(f"client {cid} attribute", client.get("attributes"), live.get("attributes"))
    # The scopes the file names must be default scopes of the client (the scope the Worker asks for was once removed by a test run, FU-0260).
    have = {x["name"] for x in api("GET", r(f"/clients/{live['id']}/default-client-scopes"))}
    out += [f"client {cid} lacks default scope {name}" for name in scopes if name not in have]
    live_mappers = {m["name"]: m for m in api("GET", r(f"/clients/{live['id']}/protocol-mappers/models"))}
    for m in mappers:
        if m["name"] not in live_mappers:
            out.append(f"client {cid} lacks mapper {m['name']}")
        else:
            out += config_drift(f"client {cid} mapper {m['name']}", m.get("config"), live_mappers[m["name"]].get("config"))
    return out


def ensure_clients(dry):
    """Create or update one client per realm/clients/*.json file. A dry run changes nothing and returns the differences it found (a missing, disabled or changed client, a lost scope or mapper)."""
    drifted = []
    # Sorted, so a run is deterministic and its output comparable.
    for path in sorted(glob.glob(os.path.join(CLIENTS, "*.json"))):
        client = json.loads(substitute(open(path).read(), path))
        # A flow-binding override names its flow by alias with a leading "@" (the id is only known after ensure_flow built it): resolve it.
        overrides = client.get("authenticationFlowBindingOverrides") or {}
        for binding, ref in list(overrides.items()):
            if str(ref).startswith("@"):
                flow = [f for f in api("GET", r("/authentication/flows")) if f["alias"] == ref[1:]]
                if not flow:
                    die(f"{path}: no flow {ref[1:]}")
                overrides[binding] = flow[0]["id"]
        # Scopes and mappers are applied by explicit calls below (a client update does not reliably replace them), so they are taken out of the body.
        scopes = client.pop("defaultClientScopes", [])
        mappers = client.pop("protocolMappers", [])
        # Roles of the realm-management client that the client's service account holds (`{"realm-management": ["view-realm"]}`): applied by explicit calls, not part of the client body.
        sa_roles = client.pop("serviceAccountClientRoles", {})
        # Clients are looked up by their public client id; Keycloak's internal id is what the update needs.
        found = api("GET", r("/clients?clientId=" + urllib.parse.quote(client["clientId"])))
        print(f"client {client['clientId']}: {'update' if found else 'create'}")
        # A dry run reports and changes nothing for clients.
        if dry:
            drifted += client_drift(client, scopes, mappers, found[0]) if found else [f"client {client['clientId']} is missing"]
            continue
        if found:
            # An existing client is replaced in place; its internal id does not change.
            api("PUT", r(f"/clients/{found[0]['id']}"), client)
            internal_id = found[0]["id"]
        else:
            # A new client gets its internal id from Keycloak, which is read back by the public client id.
            api("POST", r("/clients"), client)
            internal_id = api("GET", r("/clients?clientId=" + urllib.parse.quote(client["clientId"])))[0]["id"]
        # Scopes and mappers last, now that the client exists.
        ensure_client_scopes(internal_id, scopes)
        ensure_client_mappers(internal_id, mappers)
        ensure_service_account_roles(internal_id, sa_roles)
    return drifted


def ensure_service_account_roles(internal_id, wanted):
    """Give the client's service account the listed client roles (`{client id: [role names]}`), idempotently; a role that does not exist stops the run."""
    for owner, names in wanted.items():
        user = api("GET", r(f"/clients/{internal_id}/service-account-user"))
        owner_found = api("GET", r("/clients?clientId=" + urllib.parse.quote(owner)))
        if not owner_found:
            die(f"service account roles: no client {owner}")
        roles = []
        for name in names:
            role = api("GET", r(f"/clients/{owner_found[0]['id']}/roles/{urllib.parse.quote(name)}"), allow=(404,))
            if role is None:
                die(f"service account roles: client {owner} has no role {name}")
            roles.append(role)
        # Keycloak accepts a role the user already has.
        api("POST", r(f"/users/{user['id']}/role-mappings/clients/{owner_found[0]['id']}"), roles)


def strip_comments(value):
    """Return `value` without the documentation keys: JSON has no comments, so a provider file explains itself in keys that start with `_comment`, which never reach Keycloak."""
    if isinstance(value, dict):
        return {k: strip_comments(v) for k, v in value.items() if not k.startswith("_comment")}
    if isinstance(value, list):
        return [strip_comments(v) for v in value]
    return value


def ensure_first_login_flow(alias):
    """Make the first-broker-login flow `alias` exist with exactly one step: create the user when the username is free.

    There is no review-profile page, no email step, no password step and, above all, no step that links to an existing user: a username or an email that happens to match is never trusted (the
    provider's `sub` is the only fact). If the username is already taken by a user who is not linked to this provider, Keycloak's create step does not complete and the sign-in fails closed. The flow is
    reconciled in place rather than deleted and rebuilt, because Keycloak refuses to delete a flow that a provider still uses."""
    if alias not in FIRST_LOGIN_FLOWS:
        die(f"unknown first-login flow {alias} (this script builds: {', '.join(FIRST_LOGIN_FLOWS)})")
    quoted = urllib.parse.quote(alias)
    if not [f for f in api("GET", r("/authentication/flows")) if f["alias"] == alias]:
        api("POST", r("/authentication/flows"), {"alias": alias, "description": "First sign-in with a wallet: create the user, nothing else (never links to an existing user)", "providerId": "basic-flow", "topLevel": True, "builtIn": False})
    executions = api("GET", r(f"/authentication/flows/{quoted}/executions"))
    # Anything but the single create step is removed (a step added by hand, such as an email link, must not survive a run).
    for e in executions:
        if e.get("providerId") != "idp-create-user-if-unique":
            api("DELETE", r(f"/authentication/executions/{e['id']}"))
    if not [e for e in executions if e.get("providerId") == "idp-create-user-if-unique"]:
        api("POST", r(f"/authentication/flows/{quoted}/executions/execution"), {"provider": "idp-create-user-if-unique"})
    execution(alias, "idp-create-user-if-unique", "REQUIRED")
    # No password-update step after the registration (this user has no password and never will).
    e = [x for x in api("GET", r(f"/authentication/flows/{quoted}/executions")) if x.get("providerId") == "idp-create-user-if-unique"][0]
    if not e.get("authenticationConfig"):
        api("POST", r(f"/authentication/executions/{e['id']}/config"), {"alias": f"{alias}-create", "config": {"require.password.update.after.registration": "false"}})


def ensure_identity_provider(name, dry):
    """Create or update the identity provider in `IDPS/NAME.json`, its first-login flow and its mappers; the provider is left enabled as the file says."""
    # The name picks a file: letters, digits and hyphens only, so it can never be a path.
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        die(f"identity provider name {name!r}: lower-case letters, digits and hyphens only")
    path = os.path.join(IDPS, name + ".json")
    if not os.path.isfile(path):
        die(f"no identity provider file {path}")
    provider = strip_comments(json.loads(substitute(open(path).read(), path)))
    mappers = provider.pop("identityProviderMappers", [])
    alias = provider["alias"]
    flow = provider.get("firstBrokerLoginFlowAlias")
    # A provider without a flow of ours would use Keycloak's built-in first-login flow, which offers to link by email: refuse that.
    if flow not in FIRST_LOGIN_FLOWS:
        die(f"{path}: firstBrokerLoginFlowAlias must be one of {', '.join(FIRST_LOGIN_FLOWS)}")
    found = api("GET", r(f"/identity-provider/instances/{urllib.parse.quote(alias)}"), allow=(404,))
    print(f"identity provider {alias}: {'update' if found else 'create'}")
    # A dry run reports and changes nothing.
    if dry:
        return
    ensure_first_login_flow(flow)
    if found:
        api("PUT", r(f"/identity-provider/instances/{urllib.parse.quote(alias)}"), {**found, **provider})
    else:
        api("POST", r("/identity-provider/instances"), provider)
    # Mappers are matched by name within the provider, as a client's are.
    base = r(f"/identity-provider/instances/{urllib.parse.quote(alias)}/mappers")
    for mapper in mappers:
        body = {**mapper, "identityProviderAlias": alias}
        existing = [m for m in api("GET", base) if m["name"] == mapper["name"]]
        if existing:
            api("PUT", f"{base}/{existing[0]['id']}", {**body, "id": existing[0]["id"]})
        else:
            api("POST", base, body)


def disable_identity_provider(name):
    """Switch the identity provider `name` off: its button leaves the sign-in pages and its broker endpoint refuses. Nothing is deleted, so a person's federated link survives and works again when it is enabled."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        die(f"identity provider name {name!r}: lower-case letters, digits and hyphens only")
    found = api("GET", r(f"/identity-provider/instances/{urllib.parse.quote(name)}"), allow=(404,))
    # Not there (never enabled): the rollback is already true.
    if found is None:
        print(f"identity provider {name}: not present, nothing to disable")
        return
    # Keycloak returns the stored client secret masked, and takes the mask to mean "keep the secret".
    found["enabled"] = False
    api("PUT", r(f"/identity-provider/instances/{urllib.parse.quote(name)}"), found)
    print(f"identity provider {name}: disabled (the button is gone; federated links are kept)")


def ensure_scopes(dry):
    """Create or update one client scope per realm/scopes/*.json file (a ClientScopeRepresentation); a scope no file names is left alone. A dry run changes nothing and returns what differs."""
    drifted = []
    # Sorted, so a run is deterministic and its output comparable.
    for path in sorted(glob.glob(os.path.join(SCOPES, "*.json"))):
        scope = json.loads(open(path).read())
        # Scopes are looked up by name; Keycloak's internal id is what the update needs.
        found = [s for s in api("GET", r("/client-scopes")) if s["name"] == scope["name"]]
        print(f"scope {scope['name']}: {'update' if found else 'create'}")
        # A dry run reports and changes nothing for scopes.
        if dry:
            if not found:
                drifted.append(f"scope {scope['name']} is missing")
            else:
                drifted += config_drift(f"scope {scope['name']} attribute", scope.get("attributes"), found[0].get("attributes"))
                live_mappers = {m["name"] for m in api("GET", r(f"/client-scopes/{found[0]['id']}/protocol-mappers/models"))}
                drifted += [f"scope {scope['name']} lacks mapper {m['name']}" for m in scope.get("protocolMappers", []) if m["name"] not in live_mappers]
            continue
        if found:
            api("PUT", r(f"/client-scopes/{found[0]['id']}"), scope)
        else:
            api("POST", r("/client-scopes"), scope)
    return drifted


def ensure_client_scopes(internal_id, names):
    """Make each named scope a default scope of the client (idempotent: Keycloak accepts a repeat); a missing scope is an error, not a skip."""
    # Most clients name no scope: nothing to do (and no call to make).
    if not names:
        return
    # Every scope of the realm by name, to turn the names in the client file into Keycloak's ids.
    known = {s["name"]: s["id"] for s in api("GET", r("/client-scopes"))}
    for name in names:
        # A typo or a missing scope file stops the run rather than leaving the client without its scope.
        if name not in known:
            die(f"client scope {name} does not exist (add realm/scopes/*.json)")
        # Assigning is idempotent: Keycloak accepts a scope the client already has.
        api("PUT", r(f"/clients/{internal_id}/default-client-scopes/{known[name]}"))


def ensure_client_mappers(internal_id, mappers):
    """Create or update the client's protocol mappers by name; a mapper the file does not name is left alone."""
    for mapper in mappers:
        # Mappers are matched by name within the client.
        existing = [m for m in api("GET", r(f"/clients/{internal_id}/protocol-mappers/models")) if m["name"] == mapper["name"]]
        if existing:
            # An update must carry the mapper's own id.
            api("PUT", r(f"/clients/{internal_id}/protocol-mappers/models/{existing[0]['id']}"), {**mapper, "id": existing[0]["id"]})
        else:
            api("POST", r(f"/clients/{internal_id}/protocol-mappers/models"), mapper)


def disable_account_console():
    """Disable Keycloak's self-service account console (the clients `account` and `account-console`).

    The account console is a single-page app that needs inline scripts and styles, which the realm's strict Content-Security-Policy refuses (and the Ingress does not route it). Nothing in this platform
    needs it: keys are enrolled and added through the sign-in flow's own required action (`--operator`, `--add-key`), which the login theme serves under the policy."""
    # Both built-in clients: the old and the current account console.
    for client_id in ("account", "account-console"):
        found = api("GET", r("/clients?clientId=" + urllib.parse.quote(client_id)))
        if found and found[0].get("enabled", True):
            found[0]["enabled"] = False
            api("PUT", r(f"/clients/{found[0]['id']}"), found[0])


def add_key(name):
    """Ask a user (who already signs in with a key) to register another one at their next sign-in: sets the register-key required action; the user then signs in with the key they have, any application will do."""
    # The user must exist; their required actions are read first so an action already pending is kept.
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    if not found:
        die(f"no user {name}")
    user = api("GET", r(f"/users/{found[0]['id']}"))
    actions = set(user.get("requiredActions") or [])
    actions.add("webauthn-register-passwordless")
    user["requiredActions"] = sorted(actions)
    api("PUT", r(f"/users/{found[0]['id']}"), user)
    print(f"user {name}: will be asked to register another key at the next sign-in with the key they have (sign in at any application, for example Grafana's \"Sign in with Meddleware\")")


def enrol_url():
    """The link that starts a first enrolment or a break-glass: the `bootstrap` client's sign-in (the one-time-password page, then the key registration), landing on the platform's own site afterwards."""
    q = urllib.parse.urlencode({"client_id": "bootstrap", "response_type": "code", "scope": "openid", "redirect_uri": "https://meddleware.co.uk/", "state": "enrol",
                                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"})
    return f"{PUBLIC_URL}/realms/meddleware/protocol/openid-connect/auth?{q}"


def ensure_operator(name):
    """Create the operator (or reset them for break-glass) in the bootstrap state and print the one-time password once."""
    # 18 random bytes (144 bits) from the operating system: used once to enrol the key, then deleted by --finish.
    password = secrets.token_urlsafe(18)
    # The user may already exist (break-glass) or not (first enrolment).
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    # The bootstrap state: the marker that selects the bootstrap path, and the required action that registers the key.
    body = {"username": name, "enabled": True, "attributes": {"bootstrap": ["true"]}, "requiredActions": ["webauthn-register-passwordless"]}
    if found:
        uid = found[0]["id"]
        # Break-glass: the lost credentials (every key and any old password) go first.
        for c in api("GET", r(f"/users/{uid}/credentials")):
            api("DELETE", r(f"/users/{uid}/credentials/{c['id']}"))
        api("PUT", r(f"/users/{uid}"), {**found[0], **body})
    else:
        # A new user: create, then read back the id Keycloak assigned.
        api("POST", r("/users"), body)
        uid = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))[0]["id"]
    # The one-time password is permanent until --finish removes it (not marked temporary: Keycloak would then ask for a change first).
    api("PUT", r(f"/users/{uid}/reset-password"), {"type": "password", "value": password, "temporary": False})
    print(f"operator {name}: enrol the key at this link (username, this password, then the key): {enrol_url()}")
    print(f"operator {name}: bootstrap password (shown once), then run with --finish {name}: {password}")


def finish_operator(name):
    """After enrolment: delete the password and clear the bootstrap marker, leaving the passkey as the only credential."""
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    if not found:
        die(f"no user {name}")
    uid = found[0]["id"]
    creds = api("GET", r(f"/users/{uid}/credentials"))
    # Never close the bootstrap path before a key exists: that would lock the operator out.
    if not any(c["type"] == "webauthn-passwordless" for c in creds):
        die(f"{name} has no passkey yet: enrol first")
    for c in creds:
        if c["type"] == "password":
            api("DELETE", r(f"/users/{uid}/credentials/{c['id']}"))
    # Remove the marker last, after the password: the order never leaves a user with a password path and no marker.
    user = api("GET", r(f"/users/{uid}"))
    user.get("attributes", {}).pop("bootstrap", None)
    api("PUT", r(f"/users/{uid}"), user)
    print(f"operator {name}: bootstrap path closed; the passkey is the only credential")


def remove_rehearsal():
    """Delete the throw-away user of the break-glass rehearsal. The name is fixed here and is no argument, so this can never delete a real operator."""
    found = [u for u in api("GET", r("/users?exact=true&username=" + REHEARSAL_USER)) if u["username"] == REHEARSAL_USER]
    if not found:
        die(f"no user {REHEARSAL_USER}")
    api("DELETE", r(f"/users/{found[0]['id']}"))
    print(f"user {REHEARSAL_USER}: deleted (its entry on the security key stays until it is removed there)")


def status(name):
    """Print the sign-in state of a user without any secret: credential types and labels, the bootstrap marker, pending required actions."""
    found = api("GET", r("/users?exact=true&username=" + urllib.parse.quote(name)))
    if not found:
        die(f"no user {name}")
    uid = found[0]["id"]
    creds = api("GET", r(f"/users/{uid}/credentials"))
    print(f"user {name}: enabled={found[0].get('enabled')}")
    print("credentials: " + (", ".join(f"{c['type']} ({c.get('userLabel') or 'no label'})" for c in creds) or "none"))
    print(f"bootstrap marker: {'bootstrap' in (found[0].get('attributes') or {})}; required actions: {found[0].get('requiredActions') or 'none'}")


def main():
    """Parse the arguments and run the requested steps."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--operator", metavar="NAME", help="create or reset (break-glass) this user in the bootstrap state")
    ap.add_argument("--finish", metavar="NAME", help="close the bootstrap path of this user after they enrolled a key")
    ap.add_argument("--status", metavar="NAME", help="print this user's (or ALL users') credential types, bootstrap marker and required actions (no secrets)")
    ap.add_argument("--add-key", metavar="NAME", help="ask this user to register another security key at their next sign-in")
    ap.add_argument("--remove-rehearsal", action="store_true", help="delete the user `rehearsal` of the break-glass rehearsal (and no other)")
    ap.add_argument("--grant", nargs=2, metavar=("NAME", "ROLE"), help="give this user this realm role (one of ROLES)")
    ap.add_argument("--set-email", nargs=2, metavar=("NAME", "EMAIL"), help="set this user's email (marked verified)")
    ap.add_argument("--sign-ins", type=int, metavar="DAYS", help="print the sign-in, failure and sign-out counts per day and client over the last DAYS days (counts only)")
    ap.add_argument("--enable-idp", metavar="NAME", help="create or update this identity provider from realm/identity-providers/NAME.json (needs the variables the file names); a plain run never touches providers")
    ap.add_argument("--disable-idp", metavar="NAME", help="switch this identity provider off (rollback: the button disappears, the federated links are kept)")
    ap.add_argument("--dry-run", action="store_true", help="change nothing: print every difference between the realm and what a run would make it (realm baseline, flows, events, roles, built-in clients, clients, scopes); exit 1 when there is any")
    args = ap.parse_args()
    if args.enable_idp and args.disable_idp:
        die("--enable-idp and --disable-idp together: choose one")
    global DRY
    DRY = args.dry_run
    # The credentials come from the environment, never from arguments (they would show in process listings). The scheduled check's read-only client may only look.
    if os.environ.get("KC_CLIENT_ID"):
        if "KC_CLIENT_SECRET" not in os.environ:
            die("KC_CLIENT_SECRET is not set")
        if not args.dry_run or any((args.operator, args.finish, args.status, args.add_key, args.remove_rehearsal, args.grant, args.set_email, args.sign_ins, args.enable_idp, args.disable_idp)):
            die("a read-only client (KC_CLIENT_ID) can only run --dry-run")
    else:
        for var in ("KC_ADMIN", "KC_ADMIN_PW"):
            if var not in os.environ:
                die(f"{var} is not set")
    if args.status:
        # `--status ALL` lists every user instead of one.
        for u in (api("GET", r("/users?max=200")) if args.status == "ALL" else [{"username": args.status}]):
            status(u["username"])
        return
    if args.sign_ins:
        sign_ins(args.sign_ins)
        return
    if args.add_key:
        add_key(args.add_key)
        return
    if args.remove_rehearsal:
        remove_rehearsal()
        return
    if args.grant:
        ensure_roles()
        grant(*args.grant)
        return
    if args.set_email:
        set_email(*args.set_email)
        return
    if args.finish:
        finish_operator(args.finish)
        return
    # Rolling a provider back touches nothing else: the realm, the flows and the clients stay as they are.
    if args.disable_idp:
        disable_identity_provider(args.disable_idp)
        return
    # A dry run only reads: the drift list, then what each client, scope and provider file would do. It never creates a flow, a role or a setting.
    if args.dry_run:
        found = drift()
        # The scopes before the clients, as in a real run; both add what they find to the list.
        found += ensure_scopes(True)
        found += ensure_clients(True)
        for line in found:
            print("drift: " + line)
        if args.enable_idp:
            ensure_identity_provider(args.enable_idp, True)
        if args.operator:
            die("--operator changes the realm and cannot be a dry run")
        print(f"dry run: {len(found)} difference(s) in the realm" if found else "dry run: the realm matches")
        sys.exit(1 if found else 0)
    ensure_realm()
    ensure_events()
    ensure_roles()
    ensure_flow()
    ensure_scopes(False)
    ensure_clients(False)
    # Last of the realm steps, and only when asked for: the provider's flow and mappers need the realm to be in place.
    if args.enable_idp:
        ensure_identity_provider(args.enable_idp, False)
    ensure_builtin_clients()
    disable_account_console()
    if args.operator:
        ensure_operator(args.operator)


if __name__ == "__main__":
    main()
