"""Offline test of the realm baseline and the drift report in realm/apply.py (FU-0264): no Keycloak, no network.

The Keycloak admin API is replaced by a small in-memory fake, so the test proves what the script would send and report:
a matching realm is clean, each drifted setting is named, a dry run writes nothing, and the rebuild holds the realm closed.
Run: python3 tests/baseline-test.py"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("apply_realm", os.path.join(os.path.dirname(HERE), "realm", "apply.py"))
apply = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apply)

failures = []


def check(label, condition):
    """Print one result and remember a failure."""
    print(("  ok    " if condition else "  FAIL  ") + label)
    if not condition:
        failures.append(label)


class Fake:
    """A tiny realm: the representation, the flows, the clients, the events config and the roles; every write is recorded."""

    def __init__(self):
        """A realm that matches the baseline and the flows."""
        self.realm = {**apply.BASELINE, "browserFlow": apply.FLOW, "browserSecurityHeaders": {"contentSecurityPolicy": apply.CSP}}
        self.flows = [{"alias": apply.FLOW, "id": "f1"}, {"alias": apply.OTP_FLOW, "id": "f2"}]
        self.clients = [{"id": "c1", "clientId": c, "directAccessGrantsEnabled": False, "enabled": c not in ("account", "account-console")} for c in apply.BUILTIN_CLIENTS + ("account", "account-console")]
        self.events = {"eventsEnabled": True, "eventsExpiration": apply.EVENT_DAYS * 86400, "enabledEventTypes": list(apply.EVENT_TYPES)}
        self.roles = [{"name": n} for n in apply.ROLES]
        self.writes = []

    def api(self, method, path, body=None, allow=()):
        """Answer the reads the script makes and record every write."""
        if method != "GET":
            self.writes.append((method, path))
            return None
        if path.endswith("/authentication/flows"):
            return self.flows
        if path.endswith("/events/config"):
            return self.events
        if path.endswith("/roles"):
            return self.roles
        if "/clients?clientId=" in path:
            wanted = path.split("clientId=")[1]
            return [c for c in self.clients if c["clientId"] == wanted]
        return self.realm


# A realm that matches the baseline, the flows, the events and the roles is clean, and reading it writes nothing.
fake = Fake()
apply.api = fake.api
check("a realm that matches is clean", apply.drift() == [])
check("a clean dry run writes nothing", fake.writes == [])

# Each drifted baseline setting is named in exactly one line, and finding it never writes.
for key, bad in (("registrationAllowed", True), ("resetPasswordAllowed", True), ("bruteForceProtected", False), ("ssoSessionMaxLifespan", 864000), ("accessTokenLifespan", 3600)):
    fake = Fake()
    apply.api = fake.api
    fake.realm[key] = bad
    found = apply.drift()
    check(f"drift in {key} is named", len(found) == 1 and key in found[0])
    check(f"drift in {key} writes nothing", fake.writes == [])

# A missing key is a default, and defaults are what the baseline replaces.
fake = Fake()
apply.api = fake.api
del fake.realm["failureFactor"]
check("a missing baseline key is drift", any("failureFactor" in d for d in apply.drift()))

# The password grant on a built-in client is drift, and ensure_builtin_clients writes the one PUT that switches it off.
fake = Fake()
apply.api = fake.api
fake.clients[0]["directAccessGrantsEnabled"] = True
check("the password grant on a built-in client is drift", any("password grant" in d for d in apply.drift()))
fake.writes.clear()
apply.ensure_builtin_clients()
check("ensure_builtin_clients switches the grant off", fake.writes == [("PUT", "/realms/" + apply.REALM + "/clients/c1")])

# The realm must sign in with the passkey-first flow, not the built-in one.
fake = Fake()
apply.api = fake.api
fake.realm["browserFlow"] = "browser"
check("a realm on the built-in browser flow is drift", any("browserFlow" in d for d in apply.drift()))
# The account console client stays disabled.
fake = Fake()
apply.api = fake.api
fake.clients[2]["enabled"] = True
check("an enabled account console is drift", any("is enabled" in d for d in apply.drift()))
# A role the platform maps to an application role must exist.
fake = Fake()
apply.api = fake.api
fake.roles = []
check("a missing role is drift", any("role" in d for d in apply.drift()))
# The Content-Security-Policy the script owns must be the one the realm sends.
fake = Fake()
apply.api = fake.api
fake.realm["browserSecurityHeaders"]["contentSecurityPolicy"] = "default-src *"
check("a changed content security policy is drift", any("contentSecurityPolicy" in d for d in apply.drift()))


# ── clients, scopes and the read-only identity (FU-0277) ──────────────────────────────────────────────────────
import contextlib
import io

CLIENT_FILE = {"clientId": "relay-worker", "enabled": True, "publicClient": False, "serviceAccountsEnabled": True, "directAccessGrantsEnabled": False,
               "attributes": {"dpop.bound.access.tokens": "true", "access.token.lifespan": "300"}, "secret": apply.PLACEHOLDER}
MAPPERS = [{"name": "relay-audience", "config": {"included.custom.audience": "https://relay.example"}}]


class Live(Fake):
    """The realm of Fake plus one machine client with its default scopes and mappers, and one client scope."""

    def __init__(self):
        """The client matches its file, has the scope and the mapper."""
        super().__init__()
        self.live_client = {"id": "rw1", "clientId": "relay-worker", "enabled": True, "publicClient": False, "serviceAccountsEnabled": True, "directAccessGrantsEnabled": False,
                            "attributes": {"dpop.bound.access.tokens": "true", "access.token.lifespan": "300"}}
        self.clients.append(self.live_client)
        self.default_scopes = [{"name": "relay:upload"}]
        self.mappers = [{"name": "relay-audience", "config": {"included.custom.audience": "https://relay.example"}}]
        self.scopes = [{"id": "s1", "name": "relay:upload", "attributes": {"include.in.token.scope": "true"}}]

    def api(self, method, path, body=None, allow=()):
        """The reads of the client and scope checks, then Fake's."""
        if method == "GET" and path.endswith("/default-client-scopes"):
            return self.default_scopes
        if method == "GET" and path.endswith("/protocol-mappers/models"):
            return self.mappers
        if method == "GET" and path.endswith("/client-scopes"):
            return self.scopes
        return super().api(method, path, body, allow)


def client_drift(live):
    """The drift lines for the test client against the fake."""
    apply.api = live.api
    return apply.client_drift(dict(CLIENT_FILE), ["relay:upload"], MAPPERS, live.live_client)


live = Live()
check("a client that matches its file is clean", client_drift(live) == [])
live = Live()
live.default_scopes = []
check("a lost default scope is drift (the 2026-12-05 incident)", client_drift(live) == ["client relay-worker lacks default scope relay:upload"])
live = Live()
live.live_client["enabled"] = False
check("a disabled client is drift", any("disabled" in d for d in client_drift(live)))
live = Live()
live.live_client["directAccessGrantsEnabled"] = True
check("the password grant switched on is drift", client_drift(live) == ["client relay-worker setting directAccessGrantsEnabled differs"])
live = Live()
live.live_client["attributes"]["dpop.bound.access.tokens"] = "false"
check("DPoP binding switched off is drift, named without its value", client_drift(live) == ["client relay-worker attribute setting dpop.bound.access.tokens differs"])
live = Live()
live.mappers = []
check("a lost mapper is drift", client_drift(live) == ["client relay-worker lacks mapper relay-audience"])
live = Live()
live.mappers[0]["config"]["included.custom.audience"] = "https://elsewhere.example"
check("a changed audience is drift and its value is not printed", client_drift(live) == ["client relay-worker mapper relay-audience setting included.custom.audience differs"])
check("a number in a file equals its text in the answer", apply.same_value(300, "300") and apply.same_value(True, "true") and not apply.same_value(True, "false"))
check("a placeholder never differs", apply.same_value(apply.PLACEHOLDER, "anything"))

# Scopes and clients read from files: a missing scope or client is drift, a dry run writes nothing, and a missing secret variable is no error in a dry run.
import tempfile

with tempfile.TemporaryDirectory() as d:
    os.makedirs(d + "/scopes")
    os.makedirs(d + "/clients")
    json.dump({"name": "relay:upload", "attributes": {"include.in.token.scope": "true"}}, open(d + "/scopes/a.json", "w"))
    json.dump({"clientId": "relay-worker", "secret": "${NOT_SET_ANYWHERE}", "serviceAccountClientRoles": {"realm-management": ["view-realm"]}, "defaultClientScopes": ["relay:upload"]}, open(d + "/clients/a.json", "w"))
    apply.SCOPES, apply.CLIENTS = d + "/scopes", d + "/clients"
    apply.DRY = True
    quiet = io.StringIO()
    live = Live()
    apply.api = live.api
    with contextlib.redirect_stdout(quiet):
        clean = apply.ensure_scopes(True) == [] and apply.ensure_clients(True) == []
    check("scopes and clients that match are clean (no secret variable needed in a dry run)", clean)
    check("the dry run over files writes nothing", live.writes == [])
    live = Live()
    live.scopes = []
    live.clients = [c for c in live.clients if c["clientId"] != "relay-worker"]
    apply.api = live.api
    with contextlib.redirect_stdout(quiet):
        missing_scope, missing_client = apply.ensure_scopes(True), apply.ensure_clients(True)
    check("a missing scope is drift", missing_scope == ["scope relay:upload is missing"])
    check("a missing client is drift", missing_client == ["client relay-worker is missing"])
    live = Live()
    live.scopes[0]["attributes"]["include.in.token.scope"] = "false"
    apply.api = live.api
    with contextlib.redirect_stdout(quiet):
        changed = apply.ensure_scopes(True)
    check("a changed scope attribute is drift", changed == ["scope relay:upload attribute setting include.in.token.scope differs"])
    apply.DRY = False
    # Without the dry-run allowance a missing variable stops the run.
    try:
        apply.substitute("${NOT_SET_ANYWHERE}", "x.json")
        check("a missing variable stops a real run", False)
    except SystemExit:
        check("a missing variable stops a real run", True)

# The read-only client may only run --dry-run, and gets its token by client credentials from the realm itself.
for argv in (["--operator", "x"], ["--status", "ALL"], ["--sign-ins", "3"], []):
    os.environ.update({"KC_CLIENT_ID": "realm-drift", "KC_CLIENT_SECRET": "s"})
    os.environ.pop("KC_ADMIN", None)
    sys.argv = ["apply.py", *argv]
    try:
        apply.main()
        check(f"the read-only client refuses {argv or 'a real run'}", False)
    except SystemExit as e:
        check(f"the read-only client refuses {argv or 'a real run'}", "can only run --dry-run" in str(e))
captured = {}


class Resp(io.BytesIO):
    """A response the fake urlopen returns."""

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, *a):
        """Context manager exit."""
        return False


def fake_urlopen(req, timeout=0):
    """Record the token request and answer with a token."""
    captured["url"], captured["body"] = req.full_url, req.data.decode()
    return Resp(b'{"access_token": "t"}')


real_urlopen = apply.urllib.request.urlopen
apply.urllib.request.urlopen = fake_urlopen
check("the read-only token comes from the realm's own endpoint by client credentials", apply.admin_token() == "t" and captured["url"].endswith(f"/realms/{apply.REALM}/protocol/openid-connect/token")
      and "grant_type=client_credentials" in captured["body"] and "client_id=realm-drift" in captured["body"])
apply.urllib.request.urlopen = real_urlopen
for k in ("KC_CLIENT_ID", "KC_CLIENT_SECRET"):
    os.environ.pop(k, None)

# The rehearsal's clean-up deletes the one user with the fixed name, and stops when only another user comes back.
deleted = []


def users_api(users):
    """A stand-in for the admin API that answers the user search with `users` and records every delete."""
    def call(method, path, body=None, allow=()):
        """Record a delete, answer a read."""
        if method == "DELETE":
            deleted.append(path)
        return users
    return call


apply.api = users_api([{"id": "u1", "username": "rehearsal"}])
apply.remove_rehearsal()
check("the rehearsal user is deleted by id", len(deleted) == 1 and deleted[0].endswith("/users/u1"))
apply.api = users_api([{"id": "u2", "username": "meddler"}])
try:
    apply.remove_rehearsal()
    check("another user is never deleted", False)
except SystemExit:
    check("another user is never deleted", len(deleted) == 1)

# The values themselves are a decision: pin the ones that close doors.
check("the baseline closes registration and password reset", apply.BASELINE["registrationAllowed"] is False and apply.BASELINE["resetPasswordAllowed"] is False)
check("the baseline turns brute-force protection on", apply.BASELINE["bruteForceProtected"] is True)
check("the baseline is JSON-serialisable", json.dumps(apply.BASELINE))

print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
