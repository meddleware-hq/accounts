#!/usr/bin/env bash
# Smoke test of the image and the realm script: build the image, start it against a throw-away PostgreSQL, apply the realm, check the result.
#
#   tests/smoke.sh
#
# What it proves: `kc.sh build` works and the optimised image starts READ-ONLY with all capabilities dropped; realm/apply.py runs twice (idempotent); the
# discovery document names the issuer and offers S256; the passkey browser flow is the realm's browser flow; a client from a file (with a secret
# substituted from the environment) exists with PKCE S256 required; the operator is created in the bootstrap state and --finish refuses until a key exists; an identity provider is created
# only when asked for (--enable-idp wallet, which stops when its variables are missing), its first-login flow has the one create step, and --disable-idp switches it off without deleting it.
# The browser half (enrolment with a virtual security key, passkey sign-in, logout, break-glass) and the identity-contract conformance suite run in the
# Meddleware workspace (k8s/base/auth/tests/keycloak-spike), which builds this same Dockerfile.
#
# Environment: CONTAINER_TOOL (podman or docker). Needs python3 and curl. No registry login, no cluster. Exit status 0 when every check passed.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
TOOL="${CONTAINER_TOOL:-podman}"
ID="accounts-smoke-$$"
PORT=$(( 20000 + RANDOM % 15000 )); MPORT=$(( PORT + 1000 ))
PASS=0; FAIL=0
# ok <message>: count and print a passing check.
ok() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*"; }
# bad <message>: count and print a failing check.
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*" >&2; }
# cleanup: remove the containers, the network and the image.
cleanup() { "$TOOL" rm -fv "$ID-kc" "$ID-pg" > /dev/null 2>&1; "$TOOL" network rm "$ID" > /dev/null 2>&1; "$TOOL" rmi -f "localhost/$ID" > /dev/null 2>&1; }
trap cleanup EXIT
# rand: a random alphanumeric string of 24 characters.
rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 24; }

PGPW="$(rand)"; ADMINPW="$(rand)"; CONSOLE_SECRET="$(rand)"; export CONSOLE_SECRET
# The theme's version (appended to its CSS and JS URLs so browsers never keep an older release's files) must equal the newest released version in CHANGELOG.md.
THEME_V="$(sed -n 's/^themeVersion=//p' "$ROOT/theme/meddleware/login/theme.properties")"; CHANGELOG_V="$(sed -n 's/^## \[\([0-9][0-9.]*\)\].*/\1/p' "$ROOT/CHANGELOG.md" | head -1)"
[[ -n "$THEME_V" && "$THEME_V" == "$CHANGELOG_V" ]] && ok "themeVersion $THEME_V equals the newest CHANGELOG version" || bad "themeVersion '$THEME_V' differs from CHANGELOG '$CHANGELOG_V'"
"$TOOL" build -q -t "localhost/$ID" "$ROOT" > /dev/null && ok "image builds (kc.sh build)" || { bad "image build failed"; exit 1; }
"$TOOL" network create "$ID" > /dev/null
"$TOOL" run -d --name "$ID-pg" --network "$ID" -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_DB=keycloak docker.io/library/postgres:18 > /dev/null
for _ in $(seq 1 60); do "$TOOL" exec "$ID-pg" pg_isready -U postgres -d keycloak > /dev/null 2>&1 && break; sleep 1; done
"$TOOL" run -d --name "$ID-kc" --network "$ID" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 1g --tmpfs /tmp --tmpfs /opt/keycloak/data:rw,mode=1777 \
  -p "127.0.0.1:$PORT:8080" -p "127.0.0.1:$MPORT:9000" -e KC_DB=postgres -e "KC_DB_URL=jdbc:postgresql://$ID-pg:5432/keycloak" -e KC_DB_USERNAME=postgres -e "KC_DB_PASSWORD=$PGPW" \
  -e KC_HTTP_ENABLED=true -e "KC_HOSTNAME=http://localhost:$PORT" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$ADMINPW" "localhost/$ID" > /dev/null
ready=no; for _ in $(seq 1 180); do curl -sf -m 2 "http://127.0.0.1:$MPORT/health/ready" > /dev/null 2>&1 && { ready=yes; break; }; sleep 1; done
[[ "$ready" == yes ]] && ok "starts read-only (--optimized), ready" || { "$TOOL" logs "$ID-kc" 2>&1 | tail -15 >&2; bad "did not become ready"; exit 1; }

export KC_URL="http://localhost:$PORT" KC_ADMIN=admin KC_ADMIN_PW="$ADMINPW" CLIENTS_DIR="$HERE/clients"
python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 || bad "first apply.py run failed"
OUT="$(python3 "$ROOT/realm/apply.py" --operator operator 2>&1)" && ok "apply.py runs twice (idempotent)" || { printf '%s\n' "$OUT" >&2; bad "apply.py failed"; }
grep -q 'bootstrap password' <<< "$OUT" && ok "operator created in the bootstrap state, password shown once" || bad "no bootstrap password printed"
DISC="$(curl -s "http://127.0.0.1:$PORT/realms/meddleware/.well-known/openid-configuration")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["issuer"].endswith("/realms/meddleware") and "S256" in d["code_challenge_methods_supported"] and d["authorization_response_iss_parameter_supported"]' "$DISC" \
  && ok "discovery: issuer, S256, iss parameter" || bad "discovery document"
TOKEN="$(curl -s -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$ADMINPW" "http://127.0.0.1:$PORT/realms/master/protocol/openid-connect/token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
REALM="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["browserFlow"]=="passkey-first" and d["webAuthnPolicyPasswordlessUserVerificationRequirement"]=="required"' "$REALM" \
  && ok "browser flow is passkey-first (no username step); user verification required" || bad "realm settings"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["loginTheme"]=="meddleware" and "script-src '"'"'self'"'"'" in d["browserSecurityHeaders"]["contentSecurityPolicy"] and "unsafe-inline" not in d["browserSecurityHeaders"]["contentSecurityPolicy"]' "$REALM" \
  && ok "login theme meddleware and the strict Content-Security-Policy are set" || bad "theme or CSP not set"
# FU-0264: the explicit baseline is in force, the built-in clients refuse the password grant, the holding flow exists, and --dry-run reads only and reports drift.
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["registrationAllowed"] is False and d["resetPasswordAllowed"] is False and d["bruteForceProtected"] is True and d["ssoSessionIdleTimeout"]==1800 and d["ssoSessionMaxLifespan"]==36000 and d["accessTokenLifespan"]==300' "$REALM" \
  && ok "the realm baseline is explicit (no registration, no reset, brute-force protection, set lifetimes)" || bad "realm baseline"
BUILTIN="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/clients?clientId=admin-cli")"
python3 -c 'import json,sys; assert json.loads(sys.argv[1])[0]["directAccessGrantsEnabled"] is False' "$BUILTIN" && ok "the realm's built-in admin-cli refuses the password grant" || bad "admin-cli password grant"
HOLD="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/authentication/flows/maintenance/executions")"
python3 -c 'import json,sys; e=json.loads(sys.argv[1]); assert [x["providerId"] for x in e]==["deny-access-authenticator"] and e[0]["requirement"]=="REQUIRED"' "$HOLD" && ok "the holding flow only denies" || bad "holding flow"
python3 "$ROOT/realm/apply.py" --dry-run > /dev/null 2>&1 && ok "--dry-run on a matching realm exits 0" || bad "--dry-run reported drift on a fresh realm"
# Drift the realm by hand, then prove the dry run reports it without repairing it, and a real run repairs it.
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"registrationAllowed": true}' "http://127.0.0.1:$PORT/admin/realms/meddleware"
OUT="$(python3 "$ROOT/realm/apply.py" --dry-run 2>&1)" && bad "--dry-run exited 0 on a drifted realm" || { grep -q 'drift: realm registrationAllowed' <<< "$OUT" && ok "--dry-run exits non-zero and names the drifted setting" || bad "--dry-run drift output: $OUT"; }
STILL="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware" | python3 -c 'import json,sys; print(json.load(sys.stdin)["registrationAllowed"])')"
[[ "$STILL" == True ]] && ok "--dry-run changed nothing" || bad "--dry-run repaired the realm"
python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 && python3 "$ROOT/realm/apply.py" --dry-run > /dev/null 2>&1 && ok "a real run repairs the drift" || bad "a real run did not repair the drift"
# FU-0277: the read-only `realm-drift` client (view-realm, view-clients, view-events only) is what the scheduled drift check signs in with. It must see everything a dry run reads, report drift, and refuse to change anything.
DRIFT_DIR="$(mktemp -d)"; cp "$HERE"/clients/*.json "$ROOT/realm/clients/realm-drift.json" "$DRIFT_DIR/"
DRIFT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(20))')"
CLIENTS_DIR="$DRIFT_DIR" REALM_DRIFT_CLIENT_SECRET="$DRIFT_SECRET" python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 && ok "the realm-drift client is created with its three view roles" || bad "realm-drift client was not created"
RO=(env -u KC_ADMIN -u KC_ADMIN_PW "KC_CLIENT_ID=realm-drift" "KC_CLIENT_SECRET=$DRIFT_SECRET" "CLIENTS_DIR=$DRIFT_DIR")
OUT="$("${RO[@]}" python3 "$ROOT/realm/apply.py" --dry-run 2>&1)" && ok "the read-only client's dry run reads the whole realm and finds no drift" || { printf '%s\n' "$OUT" | tail -5 >&2; bad "read-only dry run on a matching realm"; }
"${RO[@]}" python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 && bad "the read-only client ran a real apply" || ok "the read-only client refuses a real run"
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"registrationAllowed": true}' "http://127.0.0.1:$PORT/admin/realms/meddleware"
OUT="$("${RO[@]}" python3 "$ROOT/realm/apply.py" --dry-run 2>&1)" && bad "read-only dry run exited 0 on a drifted realm" || { grep -q 'drift: realm registrationAllowed' <<< "$OUT" && ok "the read-only dry run exits non-zero and names the drifted setting" || bad "read-only drift output: $OUT"; }
# A client the files name that is gone is drift too (the realm's own clients and scopes, not only its settings).
python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 || bad "repair run failed"
CID="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/clients?clientId=console" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
curl -s -o /dev/null -X DELETE -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/clients/$CID"
OUT="$("${RO[@]}" python3 "$ROOT/realm/apply.py" --dry-run 2>&1)" && bad "a deleted client was not reported" || { grep -q 'drift: client console is missing' <<< "$OUT" && ok "a deleted client is reported as drift" || bad "missing-client output: $OUT"; }
python3 "$ROOT/realm/apply.py" > /dev/null 2>&1 && "${RO[@]}" python3 "$ROOT/realm/apply.py" --dry-run > /dev/null 2>&1 && ok "a real run restores it and the check is clean again" || bad "restore after the client was deleted"
rm -rf "$DRIFT_DIR"
ACCT="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/clients?clientId=account-console")"
python3 -c 'import json,sys; assert json.loads(sys.argv[1])[0]["enabled"] is False' "$ACCT" && ok "the account console client is disabled" || bad "account console still enabled"
# Login events: kept for 30 days, only the six types the script names, no admin events; and the counting command runs (counts only).
EVCFG="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/events/config")"
python3 -c 'import json,sys; c=json.loads(sys.argv[1]); assert c["eventsEnabled"] is True and c["eventsExpiration"]==2592000 and sorted(c["enabledEventTypes"])==sorted(["LOGIN","LOGIN_ERROR","LOGOUT","LOGOUT_ERROR","CODE_TO_TOKEN_ERROR","CLIENT_LOGIN_ERROR"]) and not c["adminEventsEnabled"]' "$EVCFG" && ok "login events are kept for 30 days, six types, no admin events" || bad "event settings"
python3 "$ROOT/realm/apply.py" --sign-ins 1 2>&1 | grep -q "total sign-ins since" && ok "--sign-ins prints counts" || bad "--sign-ins failed"
curl -s "http://127.0.0.1:$PORT/realms/meddleware/protocol/openid-connect/auth?client_id=console&response_type=code&redirect_uri=https%3A%2F%2Fconsole.example.test%2Fcallback&scope=openid&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256" | grep -q 'resources/.*/login/meddleware/css/login.css' \
  && ok "the sign-in page is served by the meddleware theme" || bad "the sign-in page does not use the theme"
CLIENT="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/clients?clientId=console")"
python3 -c 'import json,sys; c=json.loads(sys.argv[1])[0]; assert c["attributes"]["pkce.code.challenge.method"]=="S256"' "$CLIENT" && ok "client from file: PKCE S256 required" || bad "client"
OUT="$(python3 "$ROOT/realm/apply.py" --finish operator 2>&1)"; grep -q 'no passkey yet' <<< "$OUT" && ok "--finish refuses before a key is enrolled" || bad "--finish did not refuse"
# Identity providers (opt in): a plain run (above) made none; enabling needs the variables the file names; the first-login flow is one step; disabling keeps the provider and its flow.
IDPS="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/identity-provider/instances")"
python3 -c 'import json,sys; assert json.loads(sys.argv[1]) == []' "$IDPS" && ok "a plain apply.py run created no identity provider" || bad "a plain run touched the identity providers"
python3 "$ROOT/realm/apply.py" --enable-idp wallet > /dev/null 2>&1 && bad "--enable-idp wallet ran without the provider's variables" || ok "--enable-idp wallet stops when the provider's variables are missing"
IDP_ENV=(WALLET_OIDC_ISSUER=https://wallet.example.test WALLET_OIDC_INTERNAL_BASE=http://localhost:8080 WALLET_OIDC_CLIENT_SECRET="$(rand)")
OUT="$(env "${IDP_ENV[@]}" python3 "$ROOT/realm/apply.py" --enable-idp wallet 2>&1)" && ok "--enable-idp wallet creates the identity provider" || { printf '%s\n' "$OUT" | tail -3 >&2; bad "--enable-idp wallet failed"; }
IDP="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/identity-provider/instances/wallet")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); c=d["config"]; assert d["enabled"] and d["providerId"]=="oidc" and d["firstBrokerLoginFlowAlias"]=="wallet-first-login" and c["pkceMethod"]=="S256" and c["disableUserInfo"]=="true" and c["defaultScope"]=="openid" and c["clientSecret"]=="**********" and not d["trustEmail"] and not d["storeToken"]' "$IDP" \
  && ok "the wallet provider: oidc, PKCE S256, no userinfo, scope openid, secret not readable, email not trusted, token not stored" || bad "wallet provider settings"
FLOW="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/authentication/flows/wallet-first-login/executions")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert [e["providerId"] for e in d]==["idp-create-user-if-unique"] and d[0]["requirement"]=="REQUIRED"' "$FLOW" && ok "wallet-first-login has one step: create the user" || bad "first-login flow"
python3 "$ROOT/realm/apply.py" --disable-idp wallet > /dev/null 2>&1 && ok "--disable-idp wallet runs without the provider's variables" || bad "--disable-idp failed"
IDP="$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/admin/realms/meddleware/identity-provider/instances/wallet")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["enabled"] is False and d["alias"]=="wallet"' "$IDP" && ok "the provider is switched off, not deleted" || bad "disable"
echo ""; if (( FAIL == 0 )); then printf '[smoke] ALL PASSED (%d checks)\n' "$PASS"; else printf '[smoke] %d FAILED, %d passed\n' "$FAIL" "$PASS" >&2; exit 1; fi
