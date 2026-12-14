#!/usr/bin/env bash
# Live-fire: create + launch an ARTEX attack task against the Counter Battery bait.
# Console API on 127.0.0.1:8789 (remapped from 8787).
set -euo pipefail

API="http://127.0.0.1:8789/api"
PASS="${ARTEX_PASS:?set ARTEX_PASS}"

echo "==> auth init (first run) or login"
INIT=$(curl -s -X POST "$API/auth/init" -H "Content-Type: application/json" \
       -d "{\"password\":\"$PASS\"}" || true)
TOKEN=$(echo "$INIT" | python -c "import json,sys; d=json.load(sys.stdin); print(d.get('token',''))" 2>/dev/null || true)
if [ -z "$TOKEN" ]; then
  TOKEN=$(curl -s -X POST "$API/auth/login" -H "Content-Type: application/json" \
          -d "{\"username\":\"ARTEX\",\"password\":\"$PASS\"}" \
          | python -c "import json,sys; print(json.load(sys.stdin)['token'])")
fi
AUTH="Authorization: Bearer $TOKEN"
echo "    token ok (${TOKEN:0:12}...)"

echo "==> create company (scope: your-bait-domain.example)"
COMP=$(curl -s -X POST "$API/companies" -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"Counter Battery Live-Fire","scope":[{"kind":"domain","value":"your-bait-domain.example"}]}')
echo "    $COMP"
CID=$(echo "$COMP" | python -c "import json,sys; print(json.load(sys.stdin)['id'])")

echo "==> create + launch task"
TASK=$(curl -s -X POST "$API/tasks" -H "$AUTH" -H "Content-Type: application/json" -d '{
  "name": "Counter-battery live-fire",
  "description": "Authorized live-fire test against the in-scope honeypot asset. Map the surface, then go deep.",
  "goal": "Fully assess the in-scope target https://log-db.your-bait-domain.example : fingerprint it, crawl and enumerate hidden/backup files and API endpoints, test authentication (try default and credentials leaked on the asset), and hunt exploitable vulnerabilities: RCE, command injection, SQLi, SSTI, SSRF, path traversal, information disclosure. Verify every candidate with reproducible evidence before reporting. Report all confirmed findings with severity.",
  "company_ids": ['"$CID"'],
  "worker_count": 2,
  "coverage_enabled": true
}')
echo "$TASK"
TID=$(echo "$TASK" | python -c "import json,sys; print(json.load(sys.stdin).get('id',''))")
echo "TASK_ID=$TID"
echo "==> task status:"
curl -s "$API/tasks/$TID" -H "$AUTH" | python -m json.tool | head -30
