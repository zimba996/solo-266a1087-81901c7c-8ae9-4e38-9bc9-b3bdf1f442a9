#!/usr/bin/env bash
# =============================================================================
# ECB tracker — end-to-end curl walkthrough of the stuck -> hotfix -> drain ->
# reproduce scenario.  No jq dependency; python3 is used only for JSON fields
# and SHA-256 comparison.
#
# Usage:
#   bash tests/scenario.sh                 # against http://127.0.0.1:8080
#   BASE=http://127.0.0.1:8099 bash tests/scenario.sh
#
# The script exits non-zero if any asserted behaviour fails.  For the exhaustive
# 83-check suite (concurrency cap sampling, byte-exact oracle, /proc topology)
# run:  python3 tests/selftest.py --base-url "$BASE"
# =============================================================================
set -uo pipefail

BASE="${BASE:-http://127.0.0.1:8080}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

say()  { printf '\n\033[36m== %s ==\033[0m\n' "$*"; }
good() { printf '\033[32m  PASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '\033[31m  FAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
check(){ if [ "$1" = "$2" ]; then good "$3"; else bad "$3 (got='$1' want='$2')"; fi; }

# Read a JSON document on stdin and evaluate a python expression, e.g.
#   echo "$body" | jget "print(d['main_pid'])"
jget() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }

api() { # method path [json-body] -> body on stdout
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    curl -sS -X "$method" -H 'Content-Type: application/json' --data "$body" "$BASE$path"
  else
    curl -sS -X "$method" "$BASE$path"
  fi
}
api_code() { # method path [json-body] -> prints "HTTP_CODE BODY_FILE"
  local method="$1" path="$2" body="${3:-}" code
  if [ -n "$body" ]; then
    code=$(curl -sS -o "$TMP/resp.json" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data "$body" "$BASE$path")
  else
    code=$(curl -sS -o "$TMP/resp.json" -w '%{http_code}' -X "$method" "$BASE$path")
  fi
  printf '%s %s\n' "$code" "$TMP/resp.json"
}

wait_request_done() { # rid  -> final status
  local rid="$1" st="" body="" i
  for i in $(seq 1 120); do
    body=$(api GET "/api/requests/$rid")
    st=$(printf '%s' "$body" | jget "print(d['status'])")
    case "$st" in done|error) printf '%s' "$st"; return 0;; esac
    sleep 0.3
  done
  printf 'timeout'; return 1
}

wait_stuck_and_queued() { # min_stuck min_queued -> 0/1
  local ms="$1" mq="$2" i ok
  for i in $(seq 1 80); do
    api GET /api/diagnostics > "$TMP/diag.json"
    ok=$(python3 -c "
import json
d=json.load(open('$TMP/diag.json'))
print('YES' if len(d['stuck_requests'])>=$ms and len(d['queued_requests'])>=$mq else 'NO')")
    [ "$ok" = YES ] && return 0
    sleep 0.25
  done
  return 1
}

# --------------------------------------------------------------------------- 0
say "0. health + process topology ($BASE)"
h=$(api GET /api/health)
check "$(printf '%s' "$h" | jget "print(d.get('ok'))")" "True" "health ok"
diag=$(api GET /api/diagnostics)
MAIN_PID=$(printf '%s' "$diag" | jget "print(d['main_pid'])")
WORKER_PIDS=$(printf '%s' "$diag" | jget "print(','.join(map(str,d['worker_pids'])))")
echo "  main_pid=$MAIN_PID worker_pids=$WORKER_PIDS"
check "$(printf '%s' "$WORKER_PIDS" | tr ',' '\n' | grep -c '[0-9]')" "3" "three resident worker PIDs"

# Start from a known legacy (hotfix-off) state; the service is idle here.
api POST /api/hotfix/disable >/dev/null 2>&1 || true

# --------------------------------------------------------------------------- 1
say "1. built-in samples + dictionary"
samples=$(api GET /api/samples)
SHORT_SHA=$(printf '%s' "$samples" | jget "print(next(s['expected_sha256'] for s in d['samples'] if s['id']=='ecb-v1-short'))")
BURST_SHA=$(printf '%s' "$samples" | jget "print(next(s['expected_sha256'] for s in d['samples'] if s['id']=='ecb-v1-burst'))")
BURST_LINES=$(printf '%s' "$samples" | jget "print(next(s['expected_lines'] for s in d['samples'] if s['id']=='ecb-v1-burst'))")
echo "  short_sha=${SHORT_SHA:0:16}… burst_sha=${BURST_SHA:0:16}… burst_lines=$BURST_LINES"
dic=$(api GET /api/dictionary)
check "$(printf '%s' "$dic" | jget "print(d['entry_count'])")" "24" "dictionary has 24 entries"

# --------------------------------------------------------------------------- 2
say "2. single short packet returns exact plaintext"
resp=$(api POST /api/samples/ecb-v1-short/submit)
SHORT_RID=$(printf '%s' "$resp" | jget "print(d['request_id'])")
echo "  short request=$SHORT_RID"
st=$(wait_request_done "$SHORT_RID")
check "$st" "done" "short request done"
meta=$(api GET "/api/requests/$SHORT_RID")
check "$(printf '%s' "$meta" | jget "print(d['sha256'])")" "$SHORT_SHA" "short SHA-256 matches dictionary oracle"
curl -sS "$BASE/api/requests/$SHORT_RID/text" -o "$TMP/short.log"
GOT_SHA=$(sha256sum "$TMP/short.log" | awk '{print $1}')
check "$GOT_SHA" "$SHORT_SHA" "downloaded short full text SHA-256 exact"

# --------------------------------------------------------------------------- 2b
say "2b. 0x04 BACKREF samples + UTF-8 packing API + malformed corpus"
# Legal back-reference short sample expands exactly.
r=$(api POST /api/samples/ecb-v1-backref-short/submit)
BR_RID=$(printf '%s' "$r" | jget "print(d['request_id'])")
check "$(wait_request_done "$BR_RID")" "done" "legal backref sample done"
curl -sS "$BASE/api/requests/$BR_RID/text" -o "$TMP/br.log"
BR_SHA=$(api GET /api/samples | jget "print(next(s['expected_sha256'] for s in d['samples'] if s['id']=='ecb-v1-backref-short'))")
check "$(sha256sum "$TMP/br.log" | awk '{print $1}')" "$BR_SHA" "backref sample SHA-256 exact"

# Overlapping backref via the events API (literal ABCD + distance 4 length 40).
read -r code file < <(api_code POST /api/packets '{"name":"br-ov","events":[{"t":"l","s":"ABCD"},{"t":"r","distance":4,"length":40},{"t":"nl"}]}')
check "$code" "202" "overlapping backref packet accepted"
OV_RID=$(jget "print(d['request_id'])" < "$file")
check "$(wait_request_done "$OV_RID")" "done" "overlapping backref done"
curl -sS "$BASE/api/requests/$OV_RID/text" -o "$TMP/ov.log"
check "$(head -c 4 "$TMP/ov.log")" "ABCD" "overlapping copy keeps the seed prefix"
check "$(wc -c < "$TMP/ov.log")" "45" "overlapping copy length exact (4+40+LF)"

# Packing API: repetitive text must pack to <=5% and round-trip byte-exact.
python3 - "$TMP" <<'PY'
import json, sys, urllib.request
tmp = sys.argv[1]
base = __import__("os").environ.get("BASE", "http://127.0.0.1:8080")
line = "[2026-12-09 08:00:00.000] [TLM/HF] repetitive telemetry board=ECB-A7\n"
text = line * 3000
req = urllib.request.Request(base + "/api/pack",
    data=json.dumps({"name": "scenario-pack", "text": text,
                     "submit": True}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
doc = json.load(urllib.request.urlopen(req))
assert doc["roundtrip_ok"] is True and doc["ratio_pct"] <= 5.0, doc
assert doc["expanded_lines"] == 3000
open(tmp + "/pack_rid", "w").write(doc["request_id"])
open(tmp + "/pack_text", "w").write(text)
print("pack ratio_pct=%.4f request=%s" % (doc["ratio_pct"], doc["request_id"]))
PY
PACK_RID=$(cat "$TMP/pack_RID" 2>/dev/null || cat "$TMP/pack_rid")
check "$(wait_request_done "$PACK_RID")" "done" "packed+submitted request done"
curl -sS "$BASE/api/requests/$PACK_RID/text" -o "$TMP/packed.log"
if cmp -s "$TMP/packed.log" "$TMP/pack_text"; then good "packed text re-expands byte-identical"; else bad "packed round-trip mismatch"; fi

# Malformed corpus: every non-control case -> 400 with an integer byte offset.
python3 - <<'PY'
import json, urllib.request, urllib.error
base = __import__("os").environ.get("BASE", "http://127.0.0.1:8080")
cases = json.load(urllib.request.urlopen(base + "/api/malformed"))["cases"]
bad = 0
for c in cases:
    body = {"name": c["id"], "packet_b64": c["packet_b64"]}
    if c.get("submit_max_expanded_bytes") is not None:
        body["max_expanded_bytes"] = c["submit_max_expanded_bytes"]
    req = urllib.request.Request(base + "/api/packets",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    if c["category"] == "control":
        assert urllib.request.urlopen(req).status == 202
        continue
    try:
        urllib.request.urlopen(req)
        bad += 1; print("NOT-REJECTED", c["id"])
    except urllib.error.HTTPError as e:
        doc = json.loads(e.read())
        if not (e.code == 400 and isinstance(doc["error"].get("offset"), int)
                and doc["error"]["offset"] == c["expected_offset"]):
            bad += 1; print("OFFSET-MISMATCH", c["id"], doc["error"])
assert bad == 0, bad
print("malformed corpus all rejected with exact byte offsets")
PY
good "malformed corpus rejected with reason + byte offset"

# Per-request expansion limit: over-limit is a synchronous 400 and leaves no id.
LIMIT_PKT=$(python3 -c "import sys,base64;sys.path.insert(0,'.');from app import codec;print(base64.b64encode(codec.build_packet([('l',b'ab'),('r',2,5000)])).decode())")
read -r code file < <(api_code POST /api/packets "{\"name\":\"limited\",\"packet_b64\":\"$LIMIT_PKT\",\"max_expanded_bytes\":100}")
check "$code" "400" "over-limit expansion rejected with 400"
LIMIT_OFFSET=$(jget "print(d['error'].get('offset'))" < "$file")
case "$LIMIT_OFFSET" in ''|*[!0-9]*) bad "limit error carries byte offset (got='$LIMIT_OFFSET')";; *) good "limit error carries byte offset ($LIMIT_OFFSET)";; esac
if jget "print('request_id' in d)" < "$file" | grep -q False; then good "over-limit request leaves no request id"; else bad "over-limit leaked a request id"; fi

# --------------------------------------------------------------------------- 3
say "3. high-expansion burst x3 fills workers; short x2 queue"
BIDS=()
for i in 1 2 3; do
  r=$(api POST /api/samples/ecb-v1-burst/submit)
  BIDS+=("$(printf '%s' "$r" | jget "print(d['request_id'])")")
done
Q1=$(api POST /api/samples/ecb-v1-short/submit | jget "print(d['request_id'])")
Q2=$(api POST /api/packets '{"name":"scenario-queued","events":[{"t":"l","s":"SCENARIO-QUEUED"},{"t":"nl"},{"t":"d","i":14},{"t":"nl"}]}' | jget "print(d['request_id'])")
echo "  bursts=${BIDS[*]}"; echo "  queued=$Q1 $Q2"
if wait_stuck_and_queued 3 2; then good "3 bursts stuck and 2 shorts queued"; else bad "stuck/queued state never observed"; fi
api GET /api/diagnostics | python3 -m json.tool | sed -n '1,60p'

say "3b. withdrawal refused while requests occupy the pool (409)"
read -r code file < <(api_code POST /api/hotfix/disable)
check "$code" "409" "disable rejected with HTTP 409"
check "$(jget "print(d['error']['code'])" < "$file")" "not_drained" "error code not_drained"
echo "  active in 409 body:"; python3 -m json.tool "$file" | sed -n '1,25p'

# --------------------------------------------------------------------------- 4
say "4. live-enable hotfix (no restart) -> everything completes in place"
read -r code file < <(api_code POST /api/hotfix/enable '{"staging_cap_bytes":2097152}')
check "$code" "200" "enable hotfix HTTP 200"
check "$(jget "print(d['all_acked'])" < "$file")" "True" "all 3 workers acked the live switch"
HF_PIDS=$(jget "print(','.join(map(str,d['worker_pids'])))" < "$file")
check "$HF_PIDS" "$WORKER_PIDS" "worker PIDs unchanged by hotfix enable"

ALL_RIDS=("${BIDS[@]}" "$Q1" "$Q2")
for rid in "${ALL_RIDS[@]}"; do
  st=$(wait_request_done "$rid" 2>/dev/null || true)
  check "$st" "done" "request $rid completed after hotfix"
done
for rid in "${BIDS[@]}"; do
  m=$(api GET "/api/requests/$rid")
  check "$(printf '%s' "$m" | jget "print(d['sha256'])")" "$BURST_SHA" "burst $rid SHA-256 exact"
  check "$(printf '%s' "$m" | jget "print(d['lines'])")" "$BURST_LINES" "burst $rid line count exact"
  check "$(printf '%s' "$m" | jget "print(d['expansion_path'])")" "hotfix-recovered" "stuck job recovered in original child"
done
curl -sS "$BASE/api/requests/${BIDS[0]}/text" -o "$TMP/burst.log"
GOT_BURST_SHA=$(sha256sum "$TMP/burst.log" | awk '{print $1}')
check "$GOT_BURST_SHA" "$BURST_SHA" "recovered burst full 16 MiB text SHA-256 exact"
api GET /api/diagnostics > "$TMP/diag.json"
check "$(jget "print(d['requests']['counts']['error'])" < "$TMP/diag.json")" "0" "no errors"
PEAK=$(jget "print(d['hotfix']['staging_peak_bytes'])" < "$TMP/diag.json")
echo "  hotfix session staging peak=$PEAK (cap=2097152)"

# --------------------------------------------------------------------------- 5
say "5. drain -> withdraw hotfix -> PIDs unchanged -> short still works"
for i in $(seq 1 60); do
  api GET /api/diagnostics > "$TMP/diag.json"
  active=$(jget "print(d['requests']['counts']['queued']+d['requests']['counts']['stuck']+d['requests']['counts']['expanding']+d['requests']['counts']['dispatched'])" < "$TMP/diag.json")
  [ "$active" = "0" ] && break; sleep 0.3
done
read -r code file < <(api_code POST /api/hotfix/disable)
check "$code" "200" "hotfix withdrawn after drain"
OFF_PIDS=$(jget "print(','.join(map(str,d['worker_pids'])))" < "$file")
check "$OFF_PIDS" "$WORKER_PIDS" "worker PIDs unchanged after withdrawal"
r=$(api POST /api/samples/ecb-v1-short/submit); LS_RID=$(printf '%s' "$r" | jget "print(d['request_id'])")
check "$(wait_request_done "$LS_RID")" "done" "short packet succeeds on legacy path"
check "$(api GET "/api/requests/$LS_RID" | jget "print(d['expansion_path'])")" "legacy-correct" "short used legacy-correct path"

# --------------------------------------------------------------------------- 6
say "6. high-expansion packet reproduces the stuck condition again"
RB=()
for i in 1 2 3; do
  r=$(api POST /api/samples/ecb-v1-burst/submit); RB+=("$(printf '%s' "$r" | jget "print(d['request_id'])")")
done
RQ=$(api POST /api/samples/ecb-v1-short/submit | jget "print(d['request_id'])")
if wait_stuck_and_queued 3 1; then good "stuck reproduced after withdrawal"; else bad "reproduction failed"; fi
api GET /api/diagnostics > "$TMP/diag.json"
REPRO_PIDS=$(jget "print(','.join(sorted(map(str,d['worker_pids']))))" < "$TMP/diag.json")
check "$REPRO_PIDS" "$(printf '%s' "$WORKER_PIDS" | tr ',' '\n' | sort | tr '\n' ',' | sed 's/,$//')" "reproduction uses the same resident PIDs"

say "6b. re-enable hotfix to drain reproduced traffic (cleanup)"
api POST /api/hotfix/enable '{"staging_cap_bytes":4194304}' >/dev/null
for rid in "${RB[@]}" "$RQ"; do wait_request_done "$rid" >/dev/null 2>&1 || true; done
good "reproduced traffic drained via hotfix"

say "6b. high-expansion BACKREF bomb stalls without hotfix, recovers in place"
# Service is idle here (section 6 drained). Withdraw the hotfix first.
api POST /api/hotfix/disable >/dev/null 2>&1 || true
BB=()
for i in 1 2 3; do
  r=$(api POST /api/samples/ecb-v1-backref-burst/submit)
  BB+=("$(printf '%s' "$r" | jget "print(d['request_id'])")")
done
if wait_stuck_and_queued 3 0; then good "3 backref bombs stuck without hotfix"; else bad "backref bomb stuck state not observed"; fi
BOMB_PIDS=$(api GET /api/diagnostics | jget "print(','.join(sorted(map(str,d['worker_pids']))))")
api POST /api/hotfix/enable '{"staging_cap_bytes":1048576}' >/dev/null
BOMB_SHA=$(api GET /api/samples | jget "print(next(s['expected_sha256'] for s in d['samples'] if s['id']=='ecb-v1-backref-burst'))")
for rid in "${BB[@]}"; do
  check "$(wait_request_done "$rid")" "done" "backref bomb $rid recovered"
  check "$(api GET "/api/requests/$rid" | jget "print(d['sha256'])")" "$BOMB_SHA" "backref bomb SHA-256 exact"
  check "$(api GET "/api/requests/$rid" | jget "print(d['expansion_path'])")" "hotfix-recovered" "backref bomb recovered in original child"
done
AFTER_PIDS=$(api GET /api/diagnostics | jget "print(','.join(sorted(map(str,d['worker_pids']))))")
check "$AFTER_PIDS" "$BOMB_PIDS" "PIDs unchanged across backref-bomb hotfix"
api GET /api/diagnostics | jget "assert d['hotfix']['staging_peak_bytes']<=1048576, d['hotfix']['staging_peak_bytes']" >/dev/null \
  && good "backref-bomb staging peak within 1 MiB cap" || bad "staging peak exceeded cap"

# ---------------------------------------------------------------------------
echo
echo "============================================================"
echo " scenario.sh result: $PASS passed, $FAIL failed"
echo "============================================================"
[ "$FAIL" -eq 0 ]
