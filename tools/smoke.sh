#!/usr/bin/env bash
# Loopback smoke test for the fork image. Usage: tools/smoke.sh <image-ref-or-id> [report-path]
# Needs docker, curl, jq, openssl. Writes the report (default smoke-report.json) as it goes, never
# the passwords. Exit 0 only when every GATE passed; RECORD entries never fail the run.
#
# GATES: healthz 200, POST /jmap/ without auth 401, session 200 with the recovery admin, one management
# call that is not an error, domain create, non-empty dnsZoneFile with a _domainkey record,
# account create found again by a domainId query.
# RECORDED (never gated): Bootstrap read, ApiKey credential create, account disable, account
# destroy, domain destroy, and the status of two edition-only endpoints.
set -euo pipefail

IMAGE="${1:?usage: smoke.sh <image> [report-path]}"
REPORT="${2:-smoke-report.json}"
NAME="tm-smoke-$$"
BASE="http://127.0.0.1:8080"
WORK="$(mktemp -d)"
R='{}'
JS=000
JB=''

# Random per run, masked in the Actions log, never written to the report.
ADMIN_PW="$(openssl rand -hex 24)"
USER_PW="$(openssl rand -hex 24)"
echo "::add-mask::${ADMIN_PW}"
echo "::add-mask::${USER_PW}"
B64="$(printf 'admin:%s' "${ADMIN_PW}" | base64 | tr -d '\n')"
echo "::add-mask::${B64}"

REDACT='walk(if type=="object" then with_entries(if ((.key|test("secret|password|token|key";"i")) and ((.value|type)=="string")) then .value="<redacted>" else . end) else . end)'

rec() { # key, json value
  R="$(jq -c --arg k "$1" --argjson v "$2" '.[$k]=$v' <<<"$R")"
  printf '%s\n' "$R" >"$REPORT"
}

snap() { # key: record the last JMAP/HTTP result with secret-looking string values redacted
  local body
  if body="$(jq -c "$REDACT" <<<"$JB" 2>/dev/null)" && [ -n "$body" ]; then :; else
    body="$(jq -cn --arg s "${JB:0:300}" '$s')"
  fi
  rec "$1" "$(jq -cn --arg s "$JS" --argjson b "$body" '{http:($s|tonumber),body:$b}')"
}

gate() { # name, 1 or 0, detail
  rec "gate_$1" "$(jq -cn --arg d "$3" --argjson ok "$2" '{ok:($ok==1),detail:$d}')"
  if [ "$2" != 1 ]; then
    echo "SMOKE GATE FAILED: $1: $3" >&2
    exit 1
  fi
  echo "smoke gate ok: $1"
}

http() { # method path [auth]; sets JS and JB
  local args=(-sS --max-time 30 -o "$WORK/body" -w '%{http_code}' -X "$1")
  if [ "${3:-}" = auth ]; then args+=(-H "Authorization: Basic ${B64}"); fi
  JS="$(curl "${args[@]}" "${BASE}$2" 2>/dev/null)" || JS=000
  JB="$(cat "$WORK/body" 2>/dev/null || true)"
}

jmap() { # JSON array of method calls; sets JS and JB
  local body
  body="$(jq -cn --argjson c "$1" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:$c}')"
  JS="$(curl -sS --max-time 30 -o "$WORK/body" -w '%{http_code}' -X POST \
    -H "Authorization: Basic ${B64}" -H 'Content-Type: application/json' \
    --data-binary "$body" "${BASE}/jmap/" 2>/dev/null)" || JS=000
  JB="$(cat "$WORK/body" 2>/dev/null || true)"
}

jq0() { jq -r "$1" <<<"$JB" 2>/dev/null || true; }

jmap_ok() { # true when HTTP 200 and the first method response is not an error
  local n
  n="$(jq0 '.methodResponses[0][0] // "none"')"
  [ "$JS" = 200 ] && [ "$n" != error ] && [ "$n" != none ]
}

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "--- container logs (last 200 lines) ---" >&2
    docker logs --tail 200 "$NAME" >&2 2>&1 || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

rec image "$(jq -cn --arg i "$IMAGE" '$i')"

# A fresh store every run: the fork image cannot open a data dir written by the stock image.
CFG='{"@type":"RocksDb","path":"/var/lib/stalwart","blobSize":4096,"bufferSize":134217728,"poolWorkers":null,"cacheSize":null}'
docker run -d --name "$NAME" -p 127.0.0.1:8080:8080 \
  -e "STALWART_RECOVERY_ADMIN=admin:${ADMIN_PW}" -e "CFG_JSON=${CFG}" \
  --entrypoint sh "$IMAGE" \
  -c 'printf "%s" "$CFG_JSON" > /etc/stalwart/config.json && exec /usr/local/bin/stalwart --config /etc/stalwart/config.json' \
  >/dev/null

# 1. health within 120 s (bounded wait for a container start, not a retry of a failing step)
up=0
for _ in $(seq 1 60); do
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || echo false)" != true ]; then break; fi
  http GET /healthz/live
  if [ "$JS" = 200 ]; then up=1; break; fi
  sleep 2
done
gate healthz_live "$up" "GET /healthz/live -> ${JS}"

# 2. session: 401 without auth, 200 with the recovery admin
#    GET /jmap/session without credentials is public by design (capabilities only): recorded, not gated.
http GET /jmap/session
rec session_public_status "$(jq -cn --arg s "$JS" '{http:($s|tonumber)}')"
#    Refusal is gated on a management call without credentials (a wrong password is recorded at the end).
JS="$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data-binary '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}' "${BASE}/jmap/" 2>/dev/null)" || JS=000
gate jmap_unauthenticated_refused "$([ "$JS" = 401 ] && echo 1 || echo 0)" "POST /jmap/ without auth -> ${JS}"
http GET /jmap/session auth
gate session_authenticated "$([ "$JS" = 200 ] && echo 1 || echo 0)" "GET /jmap/session with recovery admin -> ${JS}"

# 3. one management method call
jmap '[["x:Domain/query",{"filter":{}},"c1"]]'
snap domain_query_empty
gate management_call "$(jmap_ok && echo 1 || echo 0)" "x:Domain/query -> http ${JS}, $(jq0 '.methodResponses[0][0] // "none"')"

# 4. domain create (gate)
DOM="smoke-$(openssl rand -hex 4).example.test"
jmap "$(jq -cn --arg n "$DOM" '[["x:Domain/set",{create:{d1:{name:$n,dkimManagement:{"@type":"Automatic"},dnsManagement:{"@type":"Manual"}}}},"c1"]]')"
snap domain_create
DOM_ID="$(jq0 '.methodResponses[0][1].created.d1.id // ""')"
gate domain_create "$([ -n "$DOM_ID" ] && echo 1 || echo 0)" "x:Domain/set create -> id '${DOM_ID}'"

# 5. dnsZoneFile with a DKIM record (gate); only the shape is recorded, not the zone text
jmap "$(jq -cn --arg id "$DOM_ID" '[["x:Domain/get",{ids:[$id],properties:["dnsZoneFile"]},"c1"]]')"
ZONE="$(jq0 '.methodResponses[0][1].list[0].dnsZoneFile // ""')"
DK="$(printf '%s' "$ZONE" | grep -c '_domainkey' || true)"
rec dns_zone "$(jq -cn --argjson b "${#ZONE}" --argjson d "${DK:-0}" '{zoneBytes:$b,domainkeyLines:$d}')"
gate dns_zone_file "$([ -n "$ZONE" ] && [ "${DK:-0}" -ge 1 ] && echo 1 || echo 0)" "dnsZoneFile bytes=${#ZONE} _domainkey lines=${DK:-0}"

# 6. account create, found again by a domainId query (gate)
UNAME="smoke$(openssl rand -hex 4)"
jmap "$(jq -cn --arg n "$UNAME" --arg d "$DOM_ID" --arg p "$USER_PW" \
  '[["x:Account/set",{create:{a1:{"@type":"User",name:$n,domainId:$d,credentials:{"0":{"@type":"Password",secret:$p}}}}},"c1"]]')"
snap account_create
ACC_ID="$(jq0 '.methodResponses[0][1].created.a1.id // ""')"
jmap "$(jq -cn --arg d "$DOM_ID" '[["x:Account/query",{filter:{domainId:$d}},"c1"]]')"
snap account_query
FOUND="$(jq -r --arg id "$ACC_ID" '[.methodResponses[0][1].ids[]? | select(. == $id)] | length' <<<"$JB" 2>/dev/null || echo 0)"
gate account_create_query "$([ -n "$ACC_ID" ] && [ "${FOUND:-0}" -ge 1 ] && echo 1 || echo 0)" "x:Account/set id '${ACC_ID}', found by domainId query: ${FOUND:-0}"

# ---- RECORD ONLY from here: a JMAP error body is a recorded result, never a failure ----

# Bootstrap read (the config.json start path bypasses bootstrap mode; set + read-back is plan 05)
jmap '[["x:Bootstrap/get",{"ids":["singleton"]},"c1"]]' || true
snap bootstrap_get

# Real Account property names, read before the probes
jmap "$(jq -cn --arg id "$ACC_ID" '[["x:Account/get",{ids:[$id]},"c1"]]')" || true
snap account_get
rec account_property_names "$(jq -c '[.methodResponses[0][1].list[0] // {} | keys[]]' <<<"$JB" 2>/dev/null || echo '[]')"

# SPK-01 probe 1: an ApiKey credential on the account (secret value redacted in the report)
jmap "$(jq -cn --arg id "$ACC_ID" '[["x:Account/set",{update:{($id):{"credentials/1":{"@type":"ApiKey",description:"smoke",permissions:{"@type":"Inherit"}}}}},"c1"]]')" || true
KEYSECRET="$(jq -r '[.. | objects | select(has("secret")) | .secret | strings] | .[0] // ""' <<<"$JB" 2>/dev/null || true)"
if [ -n "$KEYSECRET" ]; then echo "::add-mask::${KEYSECRET}"; fi
snap probe_apikey_create

# SPK-01 probe 2: disable by replacing permissions
jmap "$(jq -cn --arg id "$ACC_ID" '[["x:Account/set",{update:{($id):{permissions:{"@type":"Replace",enabledPermissions:{},disabledPermissions:{authenticate:true}}}}},"c1"]]')" || true
snap probe_account_disable

# SPK-01 probe 3 and cleanup: destroy the account, then the domain
jmap "$(jq -cn --arg id "$ACC_ID" '[["x:Account/set",{destroy:[$id]},"c1"]]')" || true
snap probe_account_destroy
jmap "$(jq -cn --arg id "$DOM_ID" '[["x:Domain/set",{destroy:[$id]},"c1"]]')" || true
snap cleanup_domain_destroy

# One wrong credential, last, so a failed-auth ban cannot affect the gated calls above.
BAD_B64="$(printf 'admin:%s' "wrong-$(openssl rand -hex 8)" | base64 | tr -d '\n')"
JS="$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -H "Authorization: Basic ${BAD_B64}" "${BASE}/jmap/session" 2>/dev/null)" || JS=000
rec session_wrong_credential "$(jq -cn --arg s "$JS" '{http:($s|tonumber)}')"

# Edition evidence: endpoints the API spec marks as not available in this edition
http GET /api/token/tracing auth || true
rec edition_probe_token_tracing "$(jq -cn --arg s "$JS" '{http:($s|tonumber)}')"
http GET /api/token/metrics auth || true
rec edition_probe_token_metrics "$(jq -cn --arg s "$JS" '{http:($s|tonumber)}')"

echo "smoke: all gates passed; report at ${REPORT}"
