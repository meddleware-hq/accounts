#!/usr/bin/env bash
# The client lint must pass on the real files and fail, with a message, on each way to weaken a client (FU-0265). No Keycloak, no network.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINT="$HERE/lint-clients.py"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
pass=0; fail=0
# ok <label>: count and print a passing check.
ok()  { pass=$((pass + 1)); echo "  ok    $1"; }
# bad <label>: count and print a failing check.
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; }

# The real files are clean.
python3 "$LINT" >/dev/null && ok "the real client files follow the policy" || bad "the real client files follow the policy"

# A good code-flow client to weaken one way at a time.
good='{"clientId":"c1","protocol":"openid-connect","publicClient":false,"secret":"${C1_SECRET}","standardFlowEnabled":true,"implicitFlowEnabled":false,"directAccessGrantsEnabled":false,"redirectUris":["https://app.example.org/cb"],"webOrigins":[],"attributes":{"pkce.code.challenge.method":"S256","use.refresh.tokens":"false"}}'
# expect <label> <python edit of the dict d> <fragment the output must contain>
expect() {
  local label=$1 edit=$2 want=$3
  mkdir -p "$work/c" "$work/s"; rm -f "$work/c"/*.json
  python3 - "$work/c/c1.json" "$edit" <<PY
import json, sys
d = json.loads('''$good''')
exec(sys.argv[2])
json.dump(d, open(sys.argv[1], "w"))
PY
  out="$(python3 "$LINT" "$work/c" "$work/s" 2>&1 || true)"
  if [[ "$out" == *"$want"* ]]; then ok "$label"; else bad "$label (got: $out)"; fi
}
expect "a good client passes"                   "pass" "follow the policy"
expect "the implicit flow is refused"           "d['implicitFlowEnabled']=True" "implicit flow"
expect "the password grant is refused"          "d['directAccessGrantsEnabled']=True" "password"
expect "a missing PKCE is refused"              "d['attributes'].pop('pkce.code.challenge.method')" "PKCE"
expect "a wildcard redirect is refused"         "d['redirectUris']=['https://app.example.org/*']" "exact https"
expect "a plain http redirect is refused"       "d['redirectUris']=['http://app.example.org/cb']" "exact https"
expect "a redirect with a query is refused"     "d['redirectUris']=['https://app.example.org/cb?x=1']" "exact https"
expect "a wildcard web origin is refused"       "d['webOrigins']=['*']" "wildcard"
expect "refresh tokens are refused"             "d['attributes']['use.refresh.tokens']='true'" "refresh"
expect "a public client off the list is refused" "d['publicClient']=True" "public client"
expect "a client with no secret is refused"     "d.pop('secret')" "no secret"
expect "a machine client with a redirect"       "d['standardFlowEnabled']=False; d['serviceAccountsEnabled']=True" "redirect URIs"
expect "a client named differently is refused"  "d['clientId']='other'" "file name"
# Key sets: two keys with their own ids pass (a rotation), one shared id, a missing id, a private member and text that is no key set are refused.
expect "two keys with their own ids pass"       "d['attributes']['jwks.string']=json.dumps({'keys':[{'kid':'a'},{'kid':'b'}]})" "follow the policy"
expect "two keys with one id are refused"       "d['attributes']['jwks.string']=json.dumps({'keys':[{'kid':'a'},{'kid':'a'}]})" "same kid"
expect "a key without an id is refused"         "d['attributes']['jwks.string']=json.dumps({'keys':[{'kty':'EC'}]})" "without a kid"
expect "a private key in a key set is refused"  "d['attributes']['jwks.string']=json.dumps({'keys':[{'kid':'a','d':'x'}]})" "PRIVATE"
expect "a key set that does not parse is refused" "d['attributes']['jwks.string']='nonsense'" "not a JSON Web Key Set"
# A file that is not JSON.
mkdir -p "$work/c" "$work/s"; rm -f "$work/c"/*.json; echo '{ not json' > "$work/c/c1.json"
out="$(python3 "$LINT" "$work/c" "$work/s" 2>&1 || true)"
[[ "$out" == *"not valid JSON"* ]] && ok "a file that is not JSON is refused" || bad "a file that is not JSON is refused"
echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
