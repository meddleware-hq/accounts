#!/usr/bin/env python3
"""Lint the realm's real client and scope files against the platform's policy, with no Keycloak and no network (FU-0265, audit F4).

The clients are the realm's trust edges. Every file under realm/clients/ and realm/scopes/ is parsed and checked, so a JSON error, a weakened
setting or a drifted file fails CI instead of reaching the realm. The rules, per client:

  * the file is valid JSON, its `clientId` equals the file name, and no other client uses the same id;
  * no implicit flow and no direct-access (password) grant, on any client;
  * a client with the standard (code) flow has PKCE `S256`, at least one redirect URI, every redirect URI an exact `https` address (no wildcard,
    no query or fragment) and no wildcard web origin; its post-logout URIs are `https` too;
  * a client without the standard flow has no redirect URIs (a machine client: a service account, no browser);
  * a confidential client has a secret or a key authenticator, never `publicClient: true` (the one public client is `bootstrap`, which is PKCE-only);
  * an operator console and Grafana (a browser sign-in by a person) default to `acr` `phr` (a passkey), and no client keeps refresh tokens;
  * the Worker's machine client authenticates with a signed key (`client-jwt`, ES256) and its tokens are DPoP-bound;
  * a client's published key set (`jwks.string`) parses, holds public keys only, and gives every key its own `kid`: Keycloak picks the verifying key
    by id, so of two keys with one id only the first would ever verify, and a key rotation (old and new key side by side) would fail.

Usage: python3 tests/lint-clients.py [clients_dir] [scopes_dir]   (exit 1 with every problem listed, 0 when clean)
"""
import glob
import json
import os
import sys

# The repository root, from this file's place.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The clients that are people's browser sign-ins and must ask for a passkey by default.
PERSON_CLIENTS = {"content-hub-console", "link-in-bio-console", "grafana"}
# The one public client (no secret): the first-enrolment page, protected by PKCE alone.
PUBLIC_CLIENTS = {"bootstrap"}


def load(path, problems):
    """The file's JSON, or None with the problem recorded."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as error:
        problems.append(f"{os.path.basename(path)}: not valid JSON ({error})")
        return None


def exact_https(uri):
    """True for an exact https address: a variable stands for one (`${NAME}`), a wildcard, a query or a fragment is refused."""
    if uri.startswith("${"):
        return True
    return uri.startswith("https://") and "*" not in uri and "?" not in uri and "#" not in uri


def check_client(name, c, problems):
    """Every rule for one client."""
    def bad(msg):
        """Record one problem, prefixed with the client file's name."""
        problems.append(f"{name}: {msg}")
    attrs = c.get("attributes", {}) or {}
    if c.get("clientId") != name:
        bad(f"clientId is {c.get('clientId')!r}, the file name says {name!r}")
    if c.get("protocol") != "openid-connect":
        bad("protocol is not openid-connect")
    if c.get("implicitFlowEnabled"):
        bad("the implicit flow is on")
    if c.get("directAccessGrantsEnabled"):
        bad("the direct-access (password) grant is on")
    if attrs.get("use.refresh.tokens", "false") != "false":
        bad("refresh tokens are on")
    code_flow = bool(c.get("standardFlowEnabled"))
    redirects = c.get("redirectUris", []) or []
    if code_flow:
        if attrs.get("pkce.code.challenge.method") != "S256":
            bad("the code flow has no PKCE S256")
        if not redirects:
            bad("the code flow has no redirect URI")
        for uri in redirects:
            if not exact_https(uri):
                bad(f"redirect URI {uri!r} is not an exact https address")
        if any(o == "*" for o in c.get("webOrigins", []) or []):
            bad("webOrigins holds a wildcard")
        for uri in (attrs.get("post.logout.redirect.uris") or "").split("##"):
            if uri and not exact_https(uri.split("?")[0]):
                bad(f"post-logout URI {uri!r} is not https")
    else:
        if redirects:
            bad("a client without the code flow has redirect URIs")
        if not c.get("serviceAccountsEnabled"):
            bad("a client with neither the code flow nor a service account can do nothing")
    if c.get("publicClient") and name not in PUBLIC_CLIENTS:
        bad("a public client that is not on the list of public clients")
    if not c.get("publicClient") and not (c.get("secret") or c.get("clientAuthenticatorType") == "client-jwt"):
        bad("a confidential client with no secret and no key authenticator")
    if name in PERSON_CLIENTS and attrs.get("default.acr.values") != "phr":
        bad("a person's sign-in does not default to acr phr (a passkey)")
    # The key set a machine client signs with. It is public and hand-edited at every key rotation, so it is parsed here as Keycloak would parse it.
    if attrs.get("jwks.string"):
        try:
            keys = json.loads(attrs["jwks.string"])["keys"]
            ids = [k.get("kid") for k in keys]
        except (ValueError, KeyError, TypeError, AttributeError):
            keys, ids = [], []
            bad("jwks.string is not a JSON Web Key Set")
        # Keycloak looks a key up by its id: a missing or shared id hides a key.
        if not all(ids) or len(set(ids)) != len(ids):
            bad("the key set has a key without a kid, or two keys with the same kid")
        # `d` is the private half (RFC 7518 section 6.2.2); it may never be in a file that is published.
        if any("d" in k for k in keys):
            bad("the key set holds a PRIVATE key")
    if name == "relay-worker":
        if c.get("clientAuthenticatorType") != "client-jwt" or attrs.get("token.endpoint.auth.signing.alg") != "ES256":
            bad("the Worker's client does not authenticate with an ES256 signed key")
        if attrs.get("dpop.bound.access.tokens") != "true":
            bad("the Worker's tokens are not DPoP-bound")


def main():
    """Lint every client and scope file; print the problems and return the exit status."""
    clients_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "realm", "clients")
    scopes_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "realm", "scopes")
    problems = []
    seen = {}
    client_files = sorted(glob.glob(os.path.join(clients_dir, "*.json")))
    if not client_files:
        problems.append(f"no client files in {clients_dir}")
    for path in client_files:
        name = os.path.basename(path)[: -len(".json")]
        c = load(path, problems)
        if c is None:
            continue
        if c.get("clientId") in seen:
            problems.append(f"{name}: clientId {c.get('clientId')!r} is also in {seen[c.get('clientId')]}")
        seen[c.get("clientId")] = name
        check_client(name, c, problems)
    for path in sorted(glob.glob(os.path.join(scopes_dir, "*.json"))):
        s = load(path, problems)
        if s is not None and (not s.get("name") or s.get("protocol") != "openid-connect"):
            problems.append(f"{os.path.basename(path)}: a scope needs a name and the openid-connect protocol")
    if problems:
        print("\n".join(f"FAIL {p}" for p in problems))
        return 1
    print(f"lint-clients: {len(client_files)} clients and their scopes follow the policy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
