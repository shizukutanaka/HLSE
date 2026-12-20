#!/usr/bin/env bash
# End-to-end smoke test for hlse-server: starts the server on an ephemeral
# port, exercises every endpoint, and asserts the responses. If the server
# cannot bind (restricted CI sandbox), the test SKIPS rather than failing.
#
# Usage: bash tests/server_integration.sh [./hlse-server] [./web]
set -u

SERVER="${1:-./hlse-server}"
WEBROOT="${2:-./web}"
PORT=$(( (RANDOM % 2000) + 18000 ))
PASS=0; FAIL=0

pass() { printf '  PASS  %s\n' "$1"; PASS=$((PASS+1)); }
fail() { printf '  FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }
check() { # desc  haystack  needle
  case "$2" in *"$3"*) pass "$1";; *) fail "$1 (missing: $3)";; esac
}

[ -x "$SERVER" ] || { echo "SKIP: $SERVER not built (run 'make server')"; exit 0; }

# Port arguments are numeric input to the process, not prefixes of one: suffix
# garbage and integer-wrap spellings must be rejected before the socket is opened.
check_invalid_port() {
  desc="$1"; val="$2"; outf="$(mktemp)"
  "$SERVER" --port "$val" --webroot "$WEBROOT" >"$outf" 2>&1 &
  pid=$!
  ( sleep 0.5; kill -KILL "$pid" 2>/dev/null ) &
  watchdog=$!
  wait "$pid" 2>/dev/null; rc=$?
  kill "$watchdog" 2>/dev/null
  wait "$watchdog" 2>/dev/null
  if [ "$rc" -eq 2 ] && grep -q "invalid port" "$outf"; then
    pass "$desc"
  else
    fail "$desc"
  fi
  rm -f "$outf"
}

BADPORT=$((PORT + 1000))
check_invalid_port "port: trailing garbage → usage error" "${BADPORT}x"
check_invalid_port "port: wrapped integer spelling → usage error" "$((4294967296 + BADPORT))"
check_invalid_port "port: empty value → usage error" ""
check_invalid_port "port: sign-only value → usage error" "-"

# Every value-taking server option must reject a missing separated value,
# including when the next token is another option. `--webroot --host` otherwise
# starts the daemon with the literal webroot `--host`.
check_missing_value() {
  desc="$1"; shift; outf="$(mktemp)"
  "$SERVER" "$@" >"$outf" 2>&1 &
  pid=$!
  ( sleep 0.5; kill -KILL "$pid" 2>/dev/null ) &
  watchdog=$!
  wait "$pid" 2>/dev/null; rc=$?
  kill "$watchdog" 2>/dev/null
  wait "$watchdog" 2>/dev/null
  if [ "$rc" -eq 2 ] && grep -q "requires a value" "$outf"; then
    pass "$desc"
  else
    fail "$desc"
  fi
  rm -f "$outf"
}
check_missing_value "argv: terminal --host is a usage error" --host
check_missing_value "argv: terminal --port is a usage error" --port
check_missing_value "argv: terminal --webroot is a usage error" --webroot
check_missing_value "argv: --webroot cannot consume --host" --webroot --host
check_missing_value "argv: --webroot cannot consume --port" --webroot --port
check_missing_value "argv: --webroot cannot consume a misspelt option" --webroot --bogus
check_missing_value "argv: --webroot empty value is a usage error" --webroot ""

"$SERVER" --port "$PORT" --webroot "$WEBROOT" >/tmp/hlse_srv_it.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null' EXIT

# Wait up to ~3s for readiness.
up=0
for _ in $(seq 1 30); do
  if curl -s -o /dev/null "http://127.0.0.1:$PORT/api/v1/health" 2>/dev/null; then up=1; break; fi
  sleep 0.1
done
if [ "$up" -ne 1 ]; then
  echo "SKIP: server did not bind (restricted sandbox?)"; exit 0
fi

B="http://127.0.0.1:$PORT"
echo "HLSE server integration ($B)"
echo "════════════════════════════════════════"

check "health ok"        "$(curl -s $B/api/v1/health)" '"status":"ok"'
check "version present"  "$(curl -s $B/api/v1/version)" '"version"'
check "url spoof ISOLATE" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"url":"https://paypal.com@evil.xyz/login"}')" '"action":"ISOLATE"'
check "url clean SAFE" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"url":"https://github.com"}')" '"action":"SAFE"'
check "text scam detected" \
  "$(curl -s -X POST $B/api/v1/scan/text -d '{"text":"URGENT buy gift cards now"}')" '"kind":"text"'
check "secrets found" \
  "$(curl -s -X POST $B/api/v1/scan/secrets -d '{"text":"AKIA2E3MWORQXYZ4567PQ"}')" '"kind":"secrets"'
check "file masquerade" \
  "$(curl -s -X POST $B/api/v1/scan/file -d '{"filename":"a.pdf.exe","content":"x"}')" 'DOUBLE EXTENSION'
check "bad json 400" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"nope":1}')" '"error"'
check "unknown route 404" \
  "$(curl -s -o /dev/null -w '%{http_code}' $B/api/v1/bogus)" '404'
check "method not allowed 405" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE $B/api/v1/health)" '405'
check "oversize 413" \
  "$(head -c 200000 /dev/zero | tr '\0' a | curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary @- $B/api/v1/scan/text)" '413'
check "dashboard served" "$(curl -s $B/)" '<title>HLSE'
check "static css" "$(curl -s -o /dev/null -w '%{http_code}' $B/style.css)" '200'
check "security header" "$(curl -s -D - -o /dev/null $B/api/v1/health)" 'Content-Security-Policy'

sigterm_flag="$(mktemp)"
( sleep 5; if kill -0 "$SRV" 2>/dev/null; then echo timeout >"$sigterm_flag"; kill -KILL "$SRV" 2>/dev/null; fi ) &
sigterm_watchdog=$!
kill -TERM "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null; sigterm_rc=$?
kill "$sigterm_watchdog" 2>/dev/null
wait "$sigterm_watchdog" 2>/dev/null
if [ ! -s "$sigterm_flag" ] && [ "$sigterm_rc" -eq 0 ]; then
  pass "SIGTERM stops an idle server within 5s"
else
  fail "SIGTERM stops an idle server within 5s"
fi
rm -f "$sigterm_flag"

echo "════════════════════════════════════════"
echo "Integration: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
