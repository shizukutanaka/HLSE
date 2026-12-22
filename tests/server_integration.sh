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

# Send exact HTTP wire images that curl correctly refuses or normalizes.
# The helper prints "<status> <response body>" for direct fixed-string checks;
# it does not decide success itself.
raw_post() {
  python3 - "$PORT" "$1" "${2:-}" <<'RAW_POST_PY'
import socket
import sys
import time

port = int(sys.argv[1])
mode = sys.argv[2]
arg = sys.argv[3]
body = b'{"url":"https://github.com"}'
length = str(len(body)).encode('ascii')
chunked = hex(len(body))[2:].encode('ascii') + b'\r\n' + body + b'\r\n0\r\n\r\n'
split_chunked = (b'5\r\n' + body[:5] + b'\r\n' +
                 hex(len(body) - 5)[2:].encode('ascii') + b';ignored=yes\r\n' +
                 body[5:] + b'\r\n0\r\nX-Trailer: discarded\r\n\r\n')
def exact_json_body(size):
    prefix = b'{"url":"https://github.com","pad":"'
    suffix = b'"}'
    return prefix + b'a' * (size - len(prefix) - len(suffix)) + suffix

def encode_chunks(data):
    out = b''
    for pos in range(0, len(data), 4096):
        part = data[pos:pos + 4096]
        out += hex(len(part))[2:].encode('ascii') + b'\r\n' + part + b'\r\n'
    return out + b'0\r\n\r\n'

payload = body
lines = []
if mode == 'exact':
    lines = [b'Content-Length: ' + length + b'\r\n']
elif mode == 'ows':
    lines = [b'content-length:   ' + length + b' \t\r\n']
elif mode == 'value':
    lines = [b'Content-Length: ' + arg.encode('latin1') + b'\r\n']
elif mode == 'incomplete':
    lines = [b'Content-Length: ' + str(len(body) + 1).encode('ascii') + b'\r\n']
elif mode == 'conflict':
    lines = [b'Content-Length: 1\r\n', b'Content-Length: ' + length + b'\r\n']
elif mode == 'identical':
    lines = [b'Content-Length: ' + length + b'\r\n'] * 2
elif mode == 'xcl':
    lines = [b'X-Content-Length: 1\r\n']
elif mode == 'none':
    lines = []
elif mode in ('header-exact-cap', 'header-over-one'):
    lines = [b'Content-Length: ' + length + b'\r\n', b'X-Pad: \r\n']
elif mode == 'header-over-many':
    lines = [b'Content-Length: ' + length + b'\r\n'] + [
        (b'X-H%03d: ' % i) + b'a' * 32 + b'\r\n' for i in range(220)
    ]
elif mode == 'header-over-one-delayed-fin':
    lines = [b'Content-Length: ' + length + b'\r\n', b'X-Pad: \r\n']
elif mode == 'header-over-large-body':
    large = b'x' * 65536
    lines = [b'Content-Length: ' + str(len(large)).encode('ascii') + b'\r\n',
             b'X-Pad: \r\n']
    payload = large
elif mode == 'host-duplicate-large-body':
    large = body + b' ' * 8192
    lines = [b'Host: example.com\r\n',
             b'Content-Length: ' + str(len(large)).encode('ascii') + b'\r\n']
    payload = large
elif mode == 'header-open-over':
    lines = []
elif mode == 'te-chunked':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = chunked
elif mode == 'te-split-trailer':
    lines = [b'tRaNsFeR-eNcOdInG:  cHuNkEd \t\r\n']
    payload = split_chunked
elif mode in ('te-ext-nul', 'te-ext-ctl', 'te-ext-del', 'te-ext-quoted-tab'):
    lines = [b'Transfer-Encoding: chunked\r\n']
    size_hex = hex(len(body))[2:].encode('ascii')
    if mode == 'te-ext-nul':
        size_line = size_hex + b';x=a\x00b'
    elif mode == 'te-ext-ctl':
        size_line = size_hex + b';x=a\x01b'
    elif mode == 'te-ext-del':
        size_line = size_hex + b';x=a\x7fb'
    else:
        size_line = size_hex + b';x="a\tb"'
    payload = size_line + b'\r\n' + body + b'\r\n0\r\n\r\n'
elif mode in ('te-trailer-nul-name', 'te-trailer-nul-value',
              'te-trailer-ctl-value', 'te-trailer-del-value',
              'te-trailer-tab-value', 'te-trailer-bare-lf',
              'te-trailer-boundary-nul'):
    lines = [b'Transfer-Encoding: chunked\r\n']
    if mode == 'te-trailer-nul-name':
        trailer = b'X-Ctr\x00ol: v\r\n\r\n'
    elif mode == 'te-trailer-nul-value':
        trailer = b'X-Control: va\x00l\r\n\r\n'
    elif mode == 'te-trailer-ctl-value':
        trailer = b'X-Control: va\x01l\r\n\r\n'
    elif mode == 'te-trailer-del-value':
        trailer = b'X-Control: va\x7fl\r\n\r\n'
    elif mode == 'te-trailer-tab-value':
        trailer = b'X-Control: va\tl\r\n\r\n'
    elif mode == 'te-trailer-bare-lf':
        trailer = b'X-Control: v\n\r\n'
    else:
        trailer = b'X-Control: v\r\n\r\x00\n'
    payload = (hex(len(body))[2:].encode('ascii') + b'\r\n' + body +
               b'\r\n0\r\n' + trailer)
elif mode == 'te-cl-precedence':
    lines = [b'Transfer-Encoding: chunked\r\n', b'Content-Length: 65537\r\n']
    payload = chunked
elif mode == 'te-cl-raw-exact':
    raw_json = body + b'\r\n'
    lines = [b'Transfer-Encoding: chunked\r\n',
             b'Content-Length: ' + str(len(raw_json)).encode('ascii') + b'\r\n']
    payload = raw_json
elif mode == 'te-param-valid':
    lines = [b'Transfer-Encoding: gzip; q=0.5, chunked\r\n']
    payload = chunked
elif mode == 'te-param-quoted-comma':
    lines = [b'Transfer-Encoding: x-coding; q="a,b", chunked\r\n']
    payload = chunked
elif mode == 'te-param-spaces':
    lines = [b'Transfer-Encoding: x-coding ; q = 0.5 , chunked\r\n']
    payload = chunked
elif mode == 'te-param-empty':
    lines = [b'Transfer-Encoding: x-coding;, chunked\r\n']
    payload = chunked
elif mode == 'te-param-bare':
    lines = [b'Transfer-Encoding: x-coding; q, chunked\r\n']
    payload = chunked
elif mode == 'te-param-unterminated':
    lines = [b'Transfer-Encoding: x-coding; q="abc, chunked\r\n']
    payload = chunked
elif mode == 'te-param-unquoted-space':
    lines = [b'Transfer-Encoding: x-coding; q=a b, chunked\r\n']
    payload = chunked
elif mode == 'te-multifield-unsupported':
    lines = [b'Transfer-Encoding: gzip\r\n', b'Transfer-Encoding: chunked\r\n']
    payload = chunked
elif mode == 'te-unsupported':
    lines = [b'Transfer-Encoding: gzip, chunked\r\n']
    payload = chunked
elif mode == 'te-nonfinal':
    lines = [b'Transfer-Encoding: chunked, gzip\r\n']
    payload = chunked
elif mode == 'te-unframed-coding':
    lines = [b'Transfer-Encoding: gzip\r\n']
    payload = chunked
elif mode == 'te-bad-chunk':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = b'ZZ\r\n' + body + b'\r\n0\r\n\r\n'
elif mode == 'te-bad-trailer':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = hex(len(body))[2:].encode('ascii') + b'\r\n' + body + b'\r\n0\r\nGarbage\r\n\r\n'
elif mode == 'te-incomplete':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = hex(len(body))[2:].encode('ascii') + b'\r\n' + body[:5]
elif mode == 'te-live-chunked':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = chunked
elif mode == 'te-cap-boundary':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = encode_chunks(exact_json_body(65536))
elif mode == 'te-cap-over':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = encode_chunks(exact_json_body(65537))
elif mode == 'te10-chunked':
    lines = [b'Transfer-Encoding: chunked\r\n']
    payload = chunked
elif mode == 'te10-gzip-chunked':
    lines = [b'Transfer-Encoding: gzip, chunked\r\n']
    payload = chunked
elif mode == 'te10-cl':
    lines = [b'Transfer-Encoding: chunked\r\n', b'Content-Length: 28\r\n']
    payload = chunked
elif mode == 'te10-control-cl':
    lines = [b'Content-Length: ' + length + b'\r\n']
else:
    raise SystemExit('unknown raw_post mode')

http10 = mode.startswith('te10-')
wire = (b'POST /api/v1/scan/url ' +
        (b'HTTP/1.0' if http10 else b'HTTP/1.1') + b'\r\n' +
        (b'' if http10 else b'Host: 127.0.0.1\r\n') + b''.join(lines) +
        b'Connection: close\r\n\r\n' + payload)
if mode in ('header-exact-cap', 'header-over-one', 'header-over-one-delayed-fin',
            'header-over-large-body'):
    header_len = wire.index(b'\r\n\r\n') + 4
    target = 8192 if mode == 'header-exact-cap' else 8193
    pad = target - header_len
    if pad < 0:
        raise SystemExit('header boundary fixture is already over target')
    marker = b'X-Pad: \r\n'
    pos = wire.index(marker) + len(b'X-Pad: ')
    wire = wire[:pos] + b'a' * pad + wire[pos:]
elif mode == 'header-open-over':
    # No header terminator and no EOF: the server must reject at its header
    # ceiling rather than continuing to consume the open stream silently.
    wire = (b'POST /api/v1/scan/url HTTP/1.1\r\n'
            b'Host: 127.0.0.1\r\n'
            b'X-Pad: ' + b'a' * 9000)
s = socket.create_connection(('127.0.0.1', port), timeout=3)
if mode == 'te-live-chunked':
    header_end = wire.index(b'\r\n\r\n') + 4
    first_chunk = hex(len(body))[2:].encode('ascii') + b'\r\n' + body[:5]
    rest = body[5:] + b'\r\n0\r\n\r\n'
    # Deliberately keep the write side open: a correct chunked reader must
    # complete at the terminal chunk, not wait for connection EOF.
    try:
        for part in (wire[:header_end], first_chunk, rest):
            s.sendall(part)
            time.sleep(0.05)
    except BrokenPipeError:
        pass
elif mode == 'header-open-over':
    s.sendall(wire)
    # Deliberately keep the write side open: a correct header-size limiter
    # must answer as soon as MAX_HEADER is exceeded, not wait for EOF.
else:
    s.sendall(wire)
    if mode == 'header-over-one-delayed-fin':
        # Model a client descheduled between send(2) and its half-close. The
        # server must not turn that ordinary scheduling race into a reset.
        time.sleep(0.1)
    s.shutdown(socket.SHUT_WR)
s.settimeout(3)
out = b''
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
except socket.timeout:
    pass
s.close()
parts = out.split(b'\r\n\r\n', 1)
first = parts[0].split(b'\r\n', 1)[0].split()
code = first[1].decode('ascii') if len(first) >= 2 else '000'
response_body = parts[1] if len(parts) == 2 else b''
sys.stdout.write(code + ' ' + response_body.decode('latin1', 'replace'))
RAW_POST_PY
}

# Send one complete request followed by bytes outside that message. The split
# modes first let the server consume the header block, then send the body and
# trailing bytes together. For chunked input the valid chunk extension is sized
# so that, when the encoded stream reaches the decoder in one staging read, the
# terminal blank line ends exactly at its 1024-byte boundary. The measurement
# probe showed that this leaves the trailing byte stream already delivered but
# outside the bytes consumed when the message completes. The helper reports
# transport facts; the expected values are fixed in the checks.
raw_after_message() {
  python3 - "$PORT" "$1" <<'RAW_AFTER_MESSAGE_PY'
import socket
import sys
import time

port = int(sys.argv[1])
mode = sys.argv[2]
body = b'{"url":"https://github.com"}'
pipelined = (b'GET /api/v1/health HTTP/1.1\r\n'
             b'Host: 127.0.0.1\r\n'
             b'Connection: close\r\n\r\n')

def aligned_chunks(with_trailer):
    terminal = b'0\r\nX-T: v\r\n\r\n' if with_trailer else b'0\r\n\r\n'
    size_hex = hex(len(body))[2:].encode('ascii')
    fixed = len(size_hex) + 2 + len(body) + 2 + len(terminal)
    ext_len = 1024 - fixed
    filler_len = ext_len - len(b';x=')
    if filler_len < 0:
        raise SystemExit('aligned chunk fixture impossible')
    encoded = (size_hex + b';x=' + b'a' * filler_len + b'\r\n' +
               body + b'\r\n' + terminal)
    if len(encoded) != 1024:
        raise SystemExit('aligned chunk fixture length mismatch')
    return encoded

def heads_for(framing):
    if framing == 'cl':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Content-Length: ' + str(len(body)).encode('ascii') + b'\r\n'
                b'Connection: close\r\n\r\n'), body
    if framing == 'te':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'), aligned_chunks(False)
    if framing == 'te-trailer':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'), aligned_chunks(True)
    raise SystemExit('unknown framing')

def extra_for(kind):
    if kind == 'garbage':
        return b'X'
    if kind == 'pipelined':
        return pipelined
    raise SystemExit('unknown trailing kind')

parts = mode.split('-')
arrival = parts[-2]
kind = parts[-1]
framing = '-'.join(parts[:-2])
head, framed = heads_for(framing)
extra = extra_for(kind)
if kind == 'pipelined':
    # Pipelining is the meaningful case before the first request has opted out
    # of persistence. The server still answers with Connection: close because
    # it implements exactly one request per connection.
    close_header = b'Connection: close\r\n'
    if close_header not in head:
        raise SystemExit('pipelined fixture lacks connection header')
    head = head.replace(close_header, b'', 1)

s = socket.create_connection(('127.0.0.1', port), timeout=3)
s.settimeout(3)
transport = 'eof'
send_error = ''
try:
    if arrival == 'split':
        s.sendall(head)
        time.sleep(0.05)
        s.sendall(framed + extra)
    elif arrival == 'coalesced':
        s.sendall(head + framed + extra)
    else:
        raise SystemExit('unknown arrival')
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError as exc:
        send_error = 'shutdown:' + type(exc).__name__
except OSError as exc:
    transport = 'send:' + type(exc).__name__

out = b''
if transport == 'eof':
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except ConnectionResetError:
        transport = 'reset'
    except socket.timeout:
        transport = 'timeout'
    except OSError as exc:
        transport = 'recv:' + type(exc).__name__
s.close()
if send_error and transport == 'eof':
    transport = send_error

parts = out.split(b'\r\n\r\n', 1)
first = parts[0].split(b'\r\n', 1)[0].split()
code = first[1].decode('ascii') if len(first) >= 2 else '000'
response_body = parts[1] if len(parts) == 2 else b''
length = None
for line in parts[0].split(b'\r\n')[1:]:
    if line.lower().startswith(b'content-length:'):
        try:
            length = int(line.split(b':', 1)[1].strip())
        except ValueError:
            pass
complete = 1 if length is not None and len(response_body) >= length else 0
responses = out.count(b'HTTP/1.1 ')
sys.stdout.write('%s responses=%d transport=%s complete=%d %s' %
                 (code, responses, transport, complete,
                  response_body.decode('latin1', 'replace')))
RAW_AFTER_MESSAGE_PY
}

# Send header-completeness probes whose wire image ends at EOF. Unlike
# raw_post, these requests intentionally omit the CRLFCRLF header terminator;
# the fixed expected result is part of each check below, not derived from the
# server's own classification.
raw_wire() {
  python3 - "$PORT" "$1" <<'RAW_WIRE_PY'
import socket
import sys

port = int(sys.argv[1])
mode = sys.argv[2]
request_line = b'GET /api/v1/health HTTP/1.1\r\n'
if mode == 'eof-empty':
    wire = b''
elif mode == 'eof-request-line-mid':
    wire = b'GET /api'
elif mode == 'eof-request-line-full':
    wire = request_line
elif mode == 'eof-header-mid':
    wire = request_line + b'Host: x'
elif mode == 'eof-header-line':
    wire = request_line + b'Host: x\r\n'
elif mode == 'eof-terminator-mid':
    wire = request_line + b'Host: x\r\n\r'
elif mode == 'eof-complete-get':
    wire = request_line + b'Host: x\r\n\r\n'
else:
    raise SystemExit('unknown raw_wire mode')

s = socket.create_connection(('127.0.0.1', port), timeout=3)
if wire:
    s.sendall(wire)
s.shutdown(socket.SHUT_WR)
s.settimeout(3)
out = b''
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
except socket.timeout:
    pass
s.close()
if not out:
    sys.stdout.write('000 <no-response>')
else:
    parts = out.split(b'\r\n\r\n', 1)
    first = parts[0].split(b'\r\n', 1)[0].split()
    code = first[1].decode('ascii') if len(first) >= 2 else '000'
    response_body = parts[1] if len(parts) == 2 else b''
    sys.stdout.write(code + ' ' + response_body.decode('latin1', 'replace'))
RAW_WIRE_PY
}

# Send request-line/header-grammar probes whose exact wire images curl either
# normalizes or refuses to emit. As above, expected results are fixed in the
# checks below rather than inferred from the server's own classification.
raw_grammar() {
  python3 - "$PORT" "$1" <<'RAW_GRAMMAR_PY'
import socket
import sys

port = int(sys.argv[1])
mode = sys.argv[2]
body = b'{"url":"https://github.com"}'

def wire_for(line, headers=b'', payload=b''):
    return (line + b'\r\nHost: x\r\nConnection: close\r\n' +
            headers + b'\r\n' + payload)

if mode == 'rl-valid-http10':
    wire = wire_for(b'GET /api/v1/health HTTP/1.0')
elif mode == 'rl-valid-lenient-ws':
    wire = wire_for(b'GET\t /api/v1/health  HTTP/1.1 ')
elif mode == 'rl-version-missing':
    wire = wire_for(b'GET /api/v1/health')
elif mode == 'rl-version-garbage':
    wire = wire_for(b'GET /api/v1/health BOGUS')
elif mode == 'rl-version-unsupported':
    wire = wire_for(b'GET /api/v1/health HTTP/2.0')
elif mode == 'rl-extra-token':
    wire = wire_for(b'GET /api/v1/health junk HTTP/1.1')
elif mode == 'rl-bare-lf':
    wire = wire_for(b'GET\n/api/v1/health\nHTTP/1.1')
elif mode == 'rl-nul-target':
    wire = wire_for(b'GET /api/v1/he\x00alth HTTP/1.1')
elif mode == 'rl-long-target':
    wire = wire_for(b'GET /' + b'a' * 1100 + b' HTTP/1.1')
elif mode == 'hf-ws-before-colon':
    wire = wire_for(b'GET /api/v1/health HTTP/1.1', b'X-Foo : bar\r\n')
elif mode == 'hf-no-colon':
    wire = wire_for(b'GET /api/v1/health HTTP/1.1', b'Garbage\r\n')
elif mode == 'hf-bare-lf-value':
    wire = wire_for(b'GET /api/v1/health HTTP/1.1', b'X-Foo: a\nb\r\n')
elif mode == 'hf-nul-value':
    wire = wire_for(b'GET /api/v1/health HTTP/1.1', b'X-Foo: a\x00b\r\n')
elif mode == 'hf-obsfold-te-param':
    chunk = hex(len(body))[2:].encode('ascii') + b'\r\n' + body + b'\r\n0\r\n\r\n'
    wire = wire_for(b'POST /api/v1/scan/url HTTP/1.1',
                    b'Transfer-Encoding: chunked\r\n\t;ext=x\r\n', chunk)
elif mode == 'hf-lf-hides-cl':
    wire = wire_for(b'POST /api/v1/scan/url HTTP/1.1',
                    b'X-Foo: a\nContent-Length: ' + str(len(body)).encode('ascii') + b'\r\n', body)
else:
    raise SystemExit('unknown raw_grammar mode')

s = socket.create_connection(('127.0.0.1', port), timeout=3)
s.sendall(wire)
s.shutdown(socket.SHUT_WR)
s.settimeout(3)
out = b''
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
except socket.timeout:
    pass
s.close()
if not out:
    sys.stdout.write('000 <no-response>')
else:
    parts = out.split(b'\r\n\r\n', 1)
    first = parts[0].split(b'\r\n', 1)[0].split()
    code = first[1].decode('ascii') if len(first) >= 2 else '000'
    response_body = parts[1] if len(parts) == 2 else b''
    sys.stdout.write(code + ' ' + response_body.decode('latin1', 'replace'))
RAW_GRAMMAR_PY
}

# Send Host-semantics probes whose exact header presence, multiplicity, and
# field value are fixed inputs. Expected results are fixed in the checks below;
# the helper only reports status and body.
raw_host() {
  python3 - "$PORT" "$1" <<'RAW_HOST_PY'
import socket
import sys

port = int(sys.argv[1])
mode = sys.argv[2]

def wire_for(version=b'HTTP/1.1', hosts=None, target=b'/api/v1/health'):
    if hosts is None:
        hosts = [b'Host: example.com']
    return (b'GET ' + target + b' ' + version + b'\r\n' +
            b''.join(h + b'\r\n' for h in hosts) +
            b'Connection: close\r\n\r\n')

if mode == 'missing-11':
    wire = wire_for(hosts=[])
elif mode == 'missing-12':
    wire = wire_for(version=b'HTTP/1.2', hosts=[])
elif mode == 'missing-10':
    wire = wire_for(version=b'HTTP/1.0', hosts=[])
elif mode == 'duplicate-identical':
    wire = wire_for(hosts=[b'Host: example.com', b'Host: example.com'])
elif mode == 'duplicate-mixed-case':
    wire = wire_for(hosts=[b'Host: example.com', b'hOsT: example.com'])
elif mode == 'duplicate-10':
    wire = wire_for(version=b'HTTP/1.0', hosts=[b'Host: example.com', b'Host: other.example'])
elif mode == 'empty':
    wire = wire_for(hosts=[b'Host:'])
elif mode == 'empty-ows':
    wire = wire_for(hosts=[b'Host:  \t'])
elif mode == 'valid-ipv6':
    wire = wire_for(hosts=[b'Host: [::ffff:192.0.2.1]:8080'])
elif mode == 'valid-ipvfuture':
    wire = wire_for(hosts=[b'Host: [v1.fe80::a+en1]'])
elif mode == 'valid-percent-port':
    wire = wire_for(hosts=[b'Host: ex%61mple.com:8080'])
elif mode == 'invalid-unbracketed-ipv6':
    wire = wire_for(hosts=[b'Host: ::1'])
elif mode == 'invalid-open-bracket':
    wire = wire_for(hosts=[b'Host: [::1'])
elif mode == 'invalid-bad-ipv6':
    wire = wire_for(hosts=[b'Host: [1::2::3]'])
elif mode == 'invalid-port-alpha':
    wire = wire_for(hosts=[b'Host: example.com:abc'])
elif mode == 'invalid-bad-percent':
    wire = wire_for(hosts=[b'Host: ex%zzmple.com'])
elif mode == 'invalid-slash':
    wire = wire_for(hosts=[b'Host: example.com/evil'])
elif mode == 'invalid-userinfo':
    wire = wire_for(hosts=[b'Host: user@example.com'])
elif mode == 'invalid-nonascii':
    wire = wire_for(hosts=['Host: bücher.example'.encode('utf-8')])
elif mode == 'invalid-internal-space':
    wire = wire_for(hosts=[b'Host: example .com'])
elif mode == 'absolute-valid-host':
    wire = wire_for(hosts=[b'Host: example.com'], target=b'http://example.com/api/v1/health')
elif mode == 'absolute-missing-host':
    wire = wire_for(hosts=[], target=b'http://example.com/api/v1/health')
else:
    raise SystemExit('unknown raw_host mode')

s = socket.create_connection(('127.0.0.1', port), timeout=3)
s.sendall(wire)
s.shutdown(socket.SHUT_WR)
s.settimeout(3)
out = b''
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
except socket.timeout:
    pass
s.close()
if not out:
    sys.stdout.write('000 <no-response>')
else:
    parts = out.split(b'\r\n\r\n', 1)
    first = parts[0].split(b'\r\n', 1)[0].split()
    code = first[1].decode('ascii') if len(first) >= 2 else '000'
    response_body = parts[1] if len(parts) == 2 else b''
    sys.stdout.write(code + ' ' + response_body.decode('latin1', 'replace'))
RAW_HOST_PY
}

# Exercise the two rejections emitted by the accept loop before a connection
# thread exists. Each scenario starts a fresh server so the fixed-window rate
# state and the externally created concurrency occupancy are independent of
# the order or count of the endpoint checks above. The client sends a maximum
# size request and delays its half-close: the rejection must remain complete
# and the connection must not reset merely because the accept loop never
# parsed that input.
raw_accept_rejection() {
  python3 - "$SERVER" "$WEBROOT" "$1" <<'RAW_ACCEPT_REJECTION_PY'
import os
import socket
import subprocess
import sys
import time

binary = sys.argv[1]
webroot = sys.argv[2]
mode = sys.argv[3]
if mode == 'rate':
    expected_status = 429
    expected_body = b'{"error":"rate limit exceeded, slow down"}'
elif mode == 'capacity':
    expected_status = 503
    expected_body = b'{"error":"server busy, try again shortly"}'
else:
    raise SystemExit('unknown raw_accept_rejection mode')


def unused_port():
    s = socket.socket()
    try:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]
    finally:
        s.close()


def wait_ready(proc, port):
    deadline = time.time() + 3
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError('server exited during startup')
        try:
            c = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            c.close()
            return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError('server did not become ready')


def consume_rate_window(port):
    # wait_ready is connection one in the fixed window; these complete health
    # requests are connections two through three hundred.
    health = (b'GET /api/v1/health HTTP/1.1\r\n'
              b'Host: 127.0.0.1\r\n'
              b'Connection: close\r\n\r\n')
    for _ in range(299):
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.settimeout(2)
        s.sendall(health)
        while s.recv(65536):
            pass
        s.close()


def open_capacity_fillers(port):
    # MAX_CONCURRENT is fixed at 64 by the server build. Each socket holds an
    # incomplete header block open, so the connection thread remains occupied
    # without any dependence on a response from the server. The fixed short
    # grace only allows the externally created burst to be accepted; the test
    # never infers occupancy from a rejection response.
    fillers = []
    for _ in range(64):
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.sendall(b'POST /api/v1/scan/url HTTP/1.1\r\n'
                  b'Host: 127.0.0.1\r\n'
                  b'X-Fill: ')
        fillers.append(s)
    time.sleep(0.25)
    return fillers


def rejection_exchange(port):
    body = b'x' * 65536
    wire = (b'POST /api/v1/scan/url HTTP/1.1\r\n'
            b'Host: 127.0.0.1\r\n'
            b'Content-Length: 65536\r\n\r\n' + body)
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    errors = []
    out = b''
    try:
        try:
            s.sendall(wire)
        except OSError as exc:
            errors.append('send:' + type(exc).__name__)
        time.sleep(0.1)
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError as exc:
            errors.append('shutdown:' + type(exc).__name__)
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                errors.append('recv:timeout')
                break
            except OSError as exc:
                errors.append('recv:' + type(exc).__name__)
                break
            if not chunk:
                break
            out += chunk
    finally:
        s.close()
    return out, errors


def complete_expected_response(data):
    if b'\r\n\r\n' not in data:
        return False
    head, response_body = data.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    try:
        status = int(lines[0].split(b' ', 2)[1])
    except (IndexError, ValueError):
        return False
    length = None
    for line in lines[1:]:
        if line.lower().startswith(b'content-length:'):
            try:
                length = int(line.split(b':', 1)[1].strip())
            except ValueError:
                pass
    return (status == expected_status and length == len(expected_body) and
            response_body == expected_body)


port = unused_port()
log = open(os.devnull, 'wb')
proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port),
                         '--webroot', webroot], stdout=log, stderr=log)
fillers = []
try:
    wait_ready(proc, port)
    if mode == 'rate':
        consume_rate_window(port)
    else:
        fillers = open_capacity_fillers(port)
    response, errors = rejection_exchange(port)
    if not errors and complete_expected_response(response):
        sys.stdout.write(str(expected_status) + ' ' + expected_body.decode('ascii'))
    else:
        sys.stdout.write('000 transport=' + ','.join(errors or ['none']) +
                         ' bytes=' + str(len(response)))
finally:
    for s in fillers:
        s.close()
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    log.close()
RAW_ACCEPT_REJECTION_PY
}

check "health ok"        "$(curl -s $B/api/v1/health)" '"status":"ok"'
check "version present"  "$(curl -s $B/api/v1/version)" '"version"'
check "url spoof ISOLATE" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"url":"https://paypal.com@evil.xyz/login"}')" '"action":"ISOLATE"'
check "url clean SAFE" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"url":"https://github.com"}')" '"action":"SAFE"'
check "url nested benign cannot hide top-level spoof" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"outer":{"url":"https://github.com"},"url":"https://paypal.com@evil.xyz/login"}')" '"action":"ISOLATE"'
check "url nested spoof cannot counterfeit top-level clean value" \
  "$(curl -s -X POST $B/api/v1/scan/url -d '{"outer":{"url":"https://paypal.com@evil.xyz/login"},"url":"https://github.com"}')" '"action":"SAFE"'
check "bare non-object scan body rejected" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST $B/api/v1/scan/url -d '"url":"https://paypal.com@evil.xyz/login"')" '400'
check "array scan body rejected" \
  "$(curl -s -o /dev/null -w '%{http_code}' -X POST $B/api/v1/scan/url -d '[{"url":"https://paypal.com@evil.xyz/login"}]')" '400'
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
check "EOF before any bytes closes without a response" \
  "$(raw_wire eof-empty)" '000 <no-response>'
check "EOF in request line rejects incomplete headers" \
  "$(raw_wire eof-request-line-mid)" '400 {"error":"incomplete request headers"}'
check "EOF after request line rejects incomplete headers" \
  "$(raw_wire eof-request-line-full)" '400 {"error":"incomplete request headers"}'
check "EOF in header line rejects incomplete headers" \
  "$(raw_wire eof-header-mid)" '400 {"error":"incomplete request headers"}'
check "EOF after header line rejects incomplete headers" \
  "$(raw_wire eof-header-line)" '400 {"error":"incomplete request headers"}'
check "EOF inside header terminator rejects incomplete headers" \
  "$(raw_wire eof-terminator-mid)" '400 {"error":"incomplete request headers"}'
check "EOF after complete GET headers remains valid" \
  "$(raw_wire eof-complete-get)" '200 {"status":"ok"'
check "request-line HTTP/1.0 remains valid" \
  "$(raw_grammar rl-valid-http10)" '200 {"status":"ok"'
check "request-line RFC-permitted whitespace leniency remains valid" \
  "$(raw_grammar rl-valid-lenient-ws)" '200 {"status":"ok"'
check "request-line missing version rejected" \
  "$(raw_grammar rl-version-missing)" '400 {"error":"malformed request line"}'
check "request-line garbage version rejected" \
  "$(raw_grammar rl-version-garbage)" '400 {"error":"malformed request line"}'
check "request-line unsupported major version rejected" \
  "$(raw_grammar rl-version-unsupported)" '505 {"error":"unsupported HTTP version"}'
check "request-line whitespace inside target rejected" \
  "$(raw_grammar rl-extra-token)" '400 {"error":"malformed request line"}'
check "request-line bare LF separators rejected" \
  "$(raw_grammar rl-bare-lf)" '400 {"error":"malformed request line"}'
check "request-line NUL reaches malformed-line classification" \
  "$(raw_grammar rl-nul-target)" '400 {"error":"malformed request line"}'
check "request-line overlong target rejected" \
  "$(raw_grammar rl-long-target)" '414 {"error":"request target exceeds limit"}'
check "header whitespace before colon rejected" \
  "$(raw_grammar hf-ws-before-colon)" '400 {"error":"malformed header field"}'
check "header line without colon rejected" \
  "$(raw_grammar hf-no-colon)" '400 {"error":"malformed header field"}'
check "header bare LF in value rejected" \
  "$(raw_grammar hf-bare-lf-value)" '400 {"error":"malformed header field"}'
check "header NUL reaches malformed-field classification" \
  "$(raw_grammar hf-nul-value)" '400 {"error":"malformed header field"}'
check "obs-folded transfer-encoding parameter rejected" \
  "$(raw_grammar hf-obsfold-te-param)" '400 {"error":"malformed header field"}'
check "bare LF cannot hide content-length framing" \
  "$(raw_grammar hf-lf-hides-cl)" '400 {"error":"malformed header field"}'
check "host missing in HTTP/1.1 rejected" \
  "$(raw_host missing-11)" '400 {"error":"missing or invalid Host"}'
check "host missing in same-major HTTP/1.x rejected" \
  "$(raw_host missing-12)" '400 {"error":"missing or invalid Host"}'
check "host missing in HTTP/1.0 remains valid" \
  "$(raw_host missing-10)" '200 {"status":"ok"'
check "duplicate identical host fields rejected" \
  "$(raw_host duplicate-identical)" '400 {"error":"missing or invalid Host"}'
check "duplicate mixed-case host fields rejected" \
  "$(raw_host duplicate-mixed-case)" '400 {"error":"missing or invalid Host"}'
check "duplicate host fields rejected in HTTP/1.0" \
  "$(raw_host duplicate-10)" '400 {"error":"missing or invalid Host"}'
check "empty host value remains RFC-valid" \
  "$(raw_host empty)" '200 {"status":"ok"'
check "OWS-only host value remains RFC-valid" \
  "$(raw_host empty-ows)" '200 {"status":"ok"'
check "IPv6 host literal with port remains valid" \
  "$(raw_host valid-ipv6)" '200 {"status":"ok"'
check "IPvFuture host literal remains valid" \
  "$(raw_host valid-ipvfuture)" '200 {"status":"ok"'
check "percent-encoded host with port remains valid" \
  "$(raw_host valid-percent-port)" '200 {"status":"ok"'
check "unbracketed IPv6 host rejected" \
  "$(raw_host invalid-unbracketed-ipv6)" '400 {"error":"missing or invalid Host"}'
check "unclosed host literal rejected" \
  "$(raw_host invalid-open-bracket)" '400 {"error":"missing or invalid Host"}'
check "malformed IPv6 host literal rejected" \
  "$(raw_host invalid-bad-ipv6)" '400 {"error":"missing or invalid Host"}'
check "nonnumeric host port rejected" \
  "$(raw_host invalid-port-alpha)" '400 {"error":"missing or invalid Host"}'
check "bad percent-encoding in host rejected" \
  "$(raw_host invalid-bad-percent)" '400 {"error":"missing or invalid Host"}'
check "slash in host value rejected" \
  "$(raw_host invalid-slash)" '400 {"error":"missing or invalid Host"}'
check "userinfo in host value rejected" \
  "$(raw_host invalid-userinfo)" '400 {"error":"missing or invalid Host"}'
check "raw non-ASCII host value rejected" \
  "$(raw_host invalid-nonascii)" '400 {"error":"missing or invalid Host"}'
check "internal whitespace in host value rejected" \
  "$(raw_host invalid-internal-space)" '400 {"error":"missing or invalid Host"}'
check "absolute-form with valid host keeps existing routing" \
  "$(raw_host absolute-valid-host)" '404 {"error":"no such resource"}'
check "absolute-form without host rejected" \
  "$(raw_host absolute-missing-host)" '400 {"error":"missing or invalid Host"}'
check "request header at exact cap accepted" \
  "$(raw_post header-exact-cap)" '200 {"kind":"url"'
check "request header one byte over cap rejected" \
  "$(raw_post header-over-one)" '431 {"error":"request headers exceed limit"}'
check "many request header lines over cap rejected" \
  "$(raw_post header-over-many)" '431 {"error":"request headers exceed limit"}'
check "unterminated over-cap header rejected before EOF" \
  "$(raw_post header-open-over)" '431 {"error":"request headers exceed limit"}'
check "over-cap header rejection survives a large unread body" \
  "$(raw_post header-over-large-body)" '431 {"error":"request headers exceed limit"}'
check "over-cap header rejection survives a delayed client half-close" \
  "$(raw_post header-over-one-delayed-fin)" '431 {"error":"request headers exceed limit"}'
check "duplicate Host rejection survives a large unread body" \
  "$(raw_post host-duplicate-large-body)" '400 {"error":"missing or invalid Host"}'
check "content-length exact positive" \
  "$(raw_post exact)" '200 {"kind":"url"'
check "content-length outer OWS positive" \
  "$(raw_post ows)" '200 {"kind":"url"'
check "content-length suffix garbage rejected" \
  "$(raw_post value 1x)" '400 {"error":"invalid Content-Length"}'
check "content-length signed value rejected" \
  "$(raw_post value +1)" '400 {"error":"invalid Content-Length"}'
check "content-length declared prefix is the whole body" \
  "$(raw_post value 1)" '400 {"error":"missing or invalid '"'"'url'"'"' field"}'
check "content-length EOF before declared length rejected" \
  "$(raw_post incomplete)" '400 {"error":"incomplete request body"}'
check "content-length conflicting duplicates rejected" \
  "$(raw_post conflict)" '400 {"error":"invalid Content-Length"}'
check "content-length identical duplicates rejected" \
  "$(raw_post identical)" '400 {"error":"invalid Content-Length"}'
check "x-content-length is not framing" \
  "$(raw_post xcl)" '400 {"error":"missing or invalid '"'"'url'"'"' field"}'
check "absent content-length means no body" \
  "$(raw_post none)" '400 {"error":"missing or invalid '"'"'url'"'"' field"}'
check "transfer-encoding chunked decodes to JSON" \
  "$(raw_post te-chunked)" '200 {"kind":"url"'
check "transfer-encoding split chunks/trailer decode" \
  "$(raw_post te-split-trailer)" '200 {"kind":"url"'
check "chunk extension NUL rejected" \
  "$(raw_post te-ext-nul)" '400 {"error":"invalid Transfer-Encoding"}'
check "chunk extension C0 control rejected" \
  "$(raw_post te-ext-ctl)" '400 {"error":"invalid Transfer-Encoding"}'
check "chunk extension DEL rejected" \
  "$(raw_post te-ext-del)" '400 {"error":"invalid Transfer-Encoding"}'
check "chunk extension quoted HTAB remains valid" \
  "$(raw_post te-ext-quoted-tab)" '200 {"kind":"url"'
check "transfer-encoding overrides content-length" \
  "$(raw_post te-cl-precedence)" '200 {"kind":"url"'
check "raw bytes do not satisfy chunked transfer-encoding" \
  "$(raw_post te-cl-raw-exact)" '400 {"error":"invalid Transfer-Encoding"}'
check "repeated transfer-encoding fields combine in order" \
  "$(raw_post te-multifield-unsupported)" '501 {"error":"unsupported Transfer-Encoding"}'
check "valid transfer-coding parameter remains unsupported" \
  "$(raw_post te-param-valid)" '501 {"error":"unsupported Transfer-Encoding"}'
check "quoted comma inside transfer-coding parameter is not a list split" \
  "$(raw_post te-param-quoted-comma)" '501 {"error":"unsupported Transfer-Encoding"}'
check "transfer-coding parameter BWS remains syntactically valid" \
  "$(raw_post te-param-spaces)" '501 {"error":"unsupported Transfer-Encoding"}'
check "empty transfer-coding parameter is malformed" \
  "$(raw_post te-param-empty)" '400 {"error":"invalid Transfer-Encoding"}'
check "bare transfer-coding parameter name is malformed" \
  "$(raw_post te-param-bare)" '400 {"error":"invalid Transfer-Encoding"}'
check "unterminated transfer-coding parameter quote is malformed" \
  "$(raw_post te-param-unterminated)" '400 {"error":"invalid Transfer-Encoding"}'
check "unquoted whitespace in transfer-coding parameter is malformed" \
  "$(raw_post te-param-unquoted-space)" '400 {"error":"invalid Transfer-Encoding"}'
check "transfer-encoding completes before connection EOF" \
  "$(raw_post te-live-chunked)" '200 {"kind":"url"'
check "content-length trailing bytes do not reset a split response" \
  "$(raw_after_message cl-split-garbage)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "content-length pipelined bytes are not answered or reset when split" \
  "$(raw_after_message cl-split-pipelined)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "content-length coalesced pipelined bytes remain one response" \
  "$(raw_after_message cl-coalesced-pipelined)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "chunked trailing bytes do not reset a split response" \
  "$(raw_after_message te-split-garbage)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "chunked pipelined bytes are not answered or reset when split" \
  "$(raw_after_message te-split-pipelined)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "chunked coalesced pipelined bytes remain one response" \
  "$(raw_after_message te-coalesced-pipelined)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'
check "chunked trailer trailing bytes do not reset a split response" \
  "$(raw_after_message te-trailer-split-garbage)" '200 responses=1 transport=eof complete=1 {"kind":"url","score":0,"severity":0,"action":"SAFE","reasons":[]}'

# Cross-endpoint close coverage uses the measurement probe against its own
# deterministic large-static webroot. The rows below are fixed facts (one
# uniform outcome in three iterations), not thresholds inferred by the probe.
endpoint_probe_json="$(mktemp)"
python3 "$(dirname "$0")/endpointclose_probe.py" "$SERVER" "$WEBROOT" 3 \
  'head-health:split-fast:garbage1::open,head-static-large:split-fast:garbage1::open,get-static-large:split-fast:pipelined::open,get-404:split-fast:garbage64::open,put-405:split-fast:pipelined::open,post-scan-text:split-head:pipelined:0.050:open,post-scan-secrets:split-fast:garbage1::open,post-scan-file:split-fast:pipelined::open,post-scan-badjson:split-fast:garbage1::open' \
  >"$endpoint_probe_json"
endpoint_close_matrix="$(python3 - "$endpoint_probe_json" <<'ENDPOINT_MATRIX_PY'
import json
import sys

with open(sys.argv[1], 'rb') as f:
    matrix = json.load(f)
for mode in sorted(matrix):
    rows = matrix[mode]
    if len(rows) != 1:
        print(mode + ' mixed rows=' + str(len(rows)))
        continue
    row = rows[0]
    print('%s outcome=%s status=%d responses=%d complete=%d count=%d rows=1 body_len=%d' %
          (mode, row['outcome'], row['status'], row['responses'],
           1 if row['complete'] else 0, row['count'], row['body_len']))
ENDPOINT_MATRIX_PY
)"
rm -f "$endpoint_probe_json"

check "HEAD health trailing bytes close without reset or body" \
  "$endpoint_close_matrix" 'head-health:split-fast:garbage1::open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 body_len=0'
check "HEAD large static trailing bytes close without reset or body" \
  "$endpoint_close_matrix" 'head-static-large:split-fast:garbage1::open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 body_len=0'
check "large static pipelined bytes close as one complete response" \
  "$endpoint_close_matrix" 'get-static-large:split-fast:pipelined::open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 body_len=1048576'
check "GET 404 trailing bytes close without reset" \
  "$endpoint_close_matrix" 'get-404:split-fast:garbage64::open outcome=ok-complete status=404 responses=1 complete=1 count=3 rows=1'
check "405 pipelined bytes close without reset" \
  "$endpoint_close_matrix" 'put-405:split-fast:pipelined::open outcome=ok-complete status=405 responses=1 complete=1 count=3 rows=1'
check "scan-text pipelined bytes split across head and body close cleanly" \
  "$endpoint_close_matrix" 'post-scan-text:split-head:pipelined:0.050:open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1'
check "scan-secrets trailing bytes close without reset" \
  "$endpoint_close_matrix" 'post-scan-secrets:split-fast:garbage1::open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1'
check "scan-file pipelined bytes close without reset" \
  "$endpoint_close_matrix" 'post-scan-file:split-fast:pipelined::open outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1'
check "scan endpoint 400 trailing bytes close without reset" \
  "$endpoint_close_matrix" 'post-scan-badjson:split-fast:garbage1::open outcome=ok-complete status=400 responses=1 complete=1 count=3 rows=1'

# Static-asset boundary and failure coverage uses a separate measurement probe
# because it must replace index.html with exactly sized files, an unreadable
# file, an absent file, and a directory. The probe verifies those filesystem
# preconditions itself before sending the fixed wire images. The rows here are
# fixed facts in the same way as the endpoint-close rows above.
staticcap_probe_json="$(mktemp)"
python3 "$(dirname "$0")/staticcap_probe.py" "$SERVER" "$WEBROOT" 3 \
  'cap:normal:get:none:fin,over-cap:normal:get:none:fin,empty:normal:get:none:fin,below-cap:normal:head:none:fin,small:absent:get:none:fin,small:unreadable:get:none:fin,small:unreadable:get:pipelined:open,small:directory:get:none:fin' \
  >"$staticcap_probe_json"
staticcap_matrix="$(python3 - "$staticcap_probe_json" <<'STATICCAP_MATRIX_PY'
import json
import sys

with open(sys.argv[1], 'rb') as f:
    matrix = json.load(f)
for mode in sorted(matrix):
    rows = matrix[mode]
    if len(rows) != 1:
        print(mode + ' mixed rows=' + str(len(rows)))
        continue
    row = rows[0]
    print('%s outcome=%s status=%d responses=%d complete=%d count=%d rows=1 cl=%d body_len=%d wire_body_len=%d' %
          (mode, row['outcome'], row['status'], row['responses'],
           1 if row['complete'] else 0, row['count'], row['content_length'],
           row['body_len'], row['wire_body_len']))
STATICCAP_MATRIX_PY
)"
rm -f "$staticcap_probe_json"

check "static asset exactly at 4 MiB cap is complete" \
  "$staticcap_matrix" 'cap:normal:get:none:fin outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 cl=4194304 body_len=4194304 wire_body_len=4194304'
check "static asset one byte over cap gets an explicit complete error" \
  "$staticcap_matrix" 'over-cap:normal:get:none:fin outcome=ok-complete status=404 responses=1 complete=1 count=3 rows=1 cl=29 body_len=29 wire_body_len=29'
check "empty static asset is a complete zero-length response" \
  "$staticcap_matrix" 'empty:normal:get:none:fin outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 cl=0 body_len=0 wire_body_len=0'
check "HEAD just below cap emits only headers with the declared length" \
  "$staticcap_matrix" 'below-cap:normal:head:none:fin outcome=ok-complete status=200 responses=1 complete=1 count=3 rows=1 cl=4194303 body_len=0 wire_body_len=0'
check "absent static asset is distinguished as not found" \
  "$staticcap_matrix" 'small:absent:get:none:fin outcome=ok-complete status=404 responses=1 complete=1 count=3 rows=1 cl=51 body_len=51 wire_body_len=51'
check "unreadable static asset is not misreported as absent" \
  "$staticcap_matrix" 'small:unreadable:get:none:fin outcome=ok-complete status=500 responses=1 complete=1 count=3 rows=1 cl=28 body_len=28 wire_body_len=28'
check "unreadable static asset closes cleanly after pipelined bytes" \
  "$staticcap_matrix" 'small:unreadable:get:pipelined:open outcome=ok-complete status=500 responses=1 complete=1 count=3 rows=1 cl=28 body_len=28 wire_body_len=28'
check "directory in static asset path gets an explicit complete error" \
  "$staticcap_matrix" 'small:directory:get:none:fin outcome=ok-complete status=404 responses=1 complete=1 count=3 rows=1 cl=29 body_len=29 wire_body_len=29'
check "unsupported transfer-encoding rejected" \
  "$(raw_post te-unsupported)" '501 {"error":"unsupported Transfer-Encoding"}'
check "non-final chunked transfer coding rejected" \
  "$(raw_post te-nonfinal)" '400 {"error":"invalid Transfer-Encoding"}'
check "unchunked transfer coding has no request framing" \
  "$(raw_post te-unframed-coding)" '400 {"error":"invalid Transfer-Encoding"}'
check "malformed chunk framing rejected" \
  "$(raw_post te-bad-chunk)" '400 {"error":"invalid Transfer-Encoding"}'
check "malformed chunked trailer field rejected" \
  "$(raw_post te-bad-trailer)" '400 {"error":"malformed header field"}'
check "trailer field-name NUL rejected" \
  "$(raw_post te-trailer-nul-name)" '400 {"error":"malformed header field"}'
check "trailer field-value NUL rejected" \
  "$(raw_post te-trailer-nul-value)" '400 {"error":"malformed header field"}'
check "trailer field-value C0 control rejected" \
  "$(raw_post te-trailer-ctl-value)" '400 {"error":"malformed header field"}'
check "trailer field-value DEL rejected" \
  "$(raw_post te-trailer-del-value)" '400 {"error":"malformed header field"}'
check "trailer field-value HTAB remains valid" \
  "$(raw_post te-trailer-tab-value)" '200 {"kind":"url"'
check "trailer bare LF rejected as chunk framing" \
  "$(raw_post te-trailer-bare-lf)" '400 {"error":"invalid Transfer-Encoding"}'
check "trailer terminator NUL rejected as chunk framing" \
  "$(raw_post te-trailer-boundary-nul)" '400 {"error":"invalid Transfer-Encoding"}'
check "incomplete chunked body rejected" \
  "$(raw_post te-incomplete)" '400 {"error":"incomplete request body"}'
check "chunked body at exact cap accepted" \
  "$(raw_post te-cap-boundary)" '200 {"kind":"url"'
check "chunked body one byte over cap rejected" \
  "$(raw_post te-cap-over)" '413 {"error":"request body exceeds limit"}'
check "HTTP/1.0 content-length request remains valid" \
  "$(raw_post te10-control-cl)" '200 {"kind":"url"'
check "HTTP/1.0 chunked transfer-encoding rejected" \
  "$(raw_post te10-chunked)" '400 {"error":"invalid Transfer-Encoding"}'
check "HTTP/1.0 unsupported coding still faulty before 501" \
  "$(raw_post te10-gzip-chunked)" '400 {"error":"invalid Transfer-Encoding"}'
check "HTTP/1.0 transfer-encoding with content-length rejected" \
  "$(raw_post te10-cl)" '400 {"error":"invalid Transfer-Encoding"}'
check "rate-limit rejection survives unread input" \
  "$(raw_accept_rejection rate)" '429 {"error":"rate limit exceeded, slow down"}'
check "capacity rejection survives unread input" \
  "$(raw_accept_rejection capacity)" '503 {"error":"server busy, try again shortly"}'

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
